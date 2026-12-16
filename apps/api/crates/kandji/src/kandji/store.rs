//! PostgreSQL persistence and schedule leasing for Kandji (Iru) runs: stores checks through the
//! connector contract, updates connection health, writes shared `device_rosters`, records run
//! receipts, and manages fenced schedule claims.

use chrono::{DateTime, Utc};
use open_compliance_connectors::device_roster;
use sqlx::{PgConnection, PgPool, types::Json};

use super::{
    COLLECTED, Collected, Config, Failure, Trigger,
    rules::{self, FILEVAULT_PARAMETERS, FILEVAULT_RULE, FileVaultParameters},
};
use crate::{
    access,
    connector_contract::{CheckResult, Provider, health, schedule::LEASE_SECONDS, store},
    connector_inventory, test_settings,
};

#[derive(Debug)]
pub enum RunError {
    Disconnected,
    Superseded,
    Store,
}

impl From<sqlx::Error> for RunError {
    fn from(_: sqlx::Error) -> Self {
        Self::Store
    }
}

impl From<store::StoreError> for RunError {
    fn from(_: store::StoreError) -> Self {
        Self::Store
    }
}

/// A run's hold on the workspace's schedule row and its connector inventory change fence: only the
/// newest claim from the same connected session may record.
#[derive(Clone, Debug)]
pub struct Claim {
    workspace: String,
    fence: i64,
    pub(crate) inventory_fence: Option<DateTime<Utc>>,
}

/// Whether a run finished without a connection or provider gap. Checks left undecided only by an
/// unset test setting do not mark the run incomplete.
pub(crate) fn run_complete(collected: &Collected, filevault: &CheckResult) -> bool {
    collected.failure.is_none() && filevault.collection().coverage.complete_for_connection()
}

/// Persists a run's check, health, receipt, device roster, and optional manual Activity event in
/// the caller's transaction after the caller has verified connection state and claim ownership.
pub(crate) async fn write_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    let receipt = &collected.receipt;
    let filevault = rules::filevault_result(
        config.workspace(),
        &receipt.inputs,
        &receipt.filevault,
        &collected.filevault_settings,
        collected.started_at,
    );
    let check_id = store::record(connection, config.workspace(), &filevault).await?;
    health::record_change(
        connection,
        config.workspace(),
        Provider::Kandji,
        collected.health,
    )
    .await?;
    let complete = run_complete(&collected, &filevault);
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO kandji_runs (workspace_id, api_host, trigger, requested_by_member_id,
             started_at, finished_at, outcome, complete, failure, check_id, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id",
    )
    .bind(config.workspace())
    .bind(config.api_host())
    .bind(match trigger {
        Trigger::Scheduled => "scheduled",
        Trigger::Manual => "manual",
    })
    .bind(member)
    .bind(collected.started_at)
    .bind(receipt.inputs.observed_at)
    .bind(receipt.overall_outcome().as_str())
    .bind(complete)
    .bind(collected.failure.map(Failure::as_str))
    .bind(&check_id)
    .bind(Json(receipt))
    .fetch_one(&mut *connection)
    .await?;
    let roster = rules::device_roster(&receipt.inputs);
    if roster.complete {
        device_roster::record_with_postures(
            connection,
            config.workspace(),
            Provider::Kandji,
            &roster,
            &rules::device_postures(&receipt.inputs),
        )
        .await?;
    } else {
        device_roster::record_incomplete(
            connection,
            config.workspace(),
            Provider::Kandji,
            roster.as_of,
        )
        .await?;
    }
    if let Some(member) = member {
        access::event(
            connection,
            config.workspace(),
            member,
            COLLECTED,
            Some(&check_id),
        )
        .await?;
    }
    Ok(id)
}

/// Stores a run in the caller's transaction: the FileVault check through the connector contract,
/// connection health, the receipt, the shared device roster, and (for manual runs) an Activity
/// event. Refused when the connector was disconnected while the run read.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    device_roster::lock(connection, config.workspace(), Provider::Kandji).await?;
    if connector_inventory::disconnected_held(connection, config.workspace(), Provider::Kandji)
        .await?
    {
        return Err(RunError::Disconnected);
    }
    write_run(connection, config, trigger, member, collected).await
}

/// Whether both the current test settings and the latest recorded run for `(workspace, api_host)`
/// had the required parameters decided for `rule_id`, so the rule counts toward connector coverage.
pub async fn rule_scope_decided(
    connection: &mut PgConnection,
    workspace: &str,
    api_host: &str,
    rule_id: &str,
) -> Result<bool, sqlx::Error> {
    if rule_id != FILEVAULT_RULE.id {
        return Ok(false);
    }
    let settings = test_settings::resolve(connection, workspace, &FILEVAULT_PARAMETERS).await?;
    if !FileVaultParameters::from_settings(&settings).decided() {
        return Ok(false);
    }
    let latest = sqlx::query_scalar::<_, Option<Json<FileVaultParameters>>>(
        "SELECT receipt #> '{inputs,parameters}' FROM kandji_runs
         WHERE workspace_id = $1 AND api_host = $2 ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(api_host)
    .fetch_optional(connection)
    .await?;
    Ok(latest
        .flatten()
        .is_some_and(|Json(parameters)| parameters.decided()))
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = kandji_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when enabled, due, connected, collection is not paused, and no
/// run holds the lease.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let connector_inventory::ConnectedFence::Connected(inventory_fence) =
        connector_inventory::connected_fence(&mut tx, workspace, Provider::Kandji).await?
    else {
        return Ok(None);
    };
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE kandji_check_schedules
         SET {TAKE}, next_due_at = statement_timestamp() + make_interval(hours => interval_hours)
         WHERE workspace_id = $2 AND enabled AND next_due_at <= statement_timestamp()
           AND (lease_until IS NULL OR lease_until <= statement_timestamp())
         RETURNING claim_fence"
    )))
    .bind(f64::from(LEASE_SECONDS))
    .bind(workspace)
    .fetch_optional(&mut *tx)
    .await?
    .map(|fence| Claim {
        workspace: workspace.to_owned(),
        fence,
        inventory_fence,
    });
    tx.commit().await?;
    Ok(claim)
}

pub(crate) async fn claim_now_with_fence(
    connection: &mut PgConnection,
    workspace: &str,
    inventory_fence: Option<DateTime<Utc>>,
) -> Result<Option<Claim>, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO kandji_check_schedules (workspace_id, lease_until, claim_fence)
         VALUES ($2, statement_timestamp() + make_interval(secs => $1), 1)
         ON CONFLICT (workspace_id) DO UPDATE SET {TAKE}
         WHERE kandji_check_schedules.lease_until IS NULL
            OR kandji_check_schedules.lease_until <= statement_timestamp()
         RETURNING claim_fence"
    )))
    .bind(f64::from(LEASE_SECONDS))
    .bind(workspace)
    .fetch_optional(connection)
    .await?
    .map(|fence| Claim {
        workspace: workspace.to_owned(),
        fence,
        inventory_fence,
    }))
}

/// Takes the lease for a manual run in the caller's transaction. Returns `None` while another
/// run holds the lease.
pub async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    let inventory_fence =
        connector_inventory::changed_at(connection, workspace, Provider::Kandji).await?;
    claim_now_with_fence(connection, workspace, inventory_fence).await
}

pub(crate) async fn lock_claim(
    connection: &mut PgConnection,
    claim: &Claim,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM kandji_check_schedules
         WHERE workspace_id = $1 AND claim_fence = $2
         FOR UPDATE",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .fetch_optional(connection)
    .await?
    .is_some())
}

pub(crate) async fn release(
    connection: &mut PgConnection,
    claim: &Claim,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE kandji_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}
