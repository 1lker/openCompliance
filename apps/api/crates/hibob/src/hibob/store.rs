//! PostgreSQL persistence and schedule leasing for HiBob runs: stores checks through the
//! connector contract, updates connection health, records run receipts, and manages fenced
//! schedule claims.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool, types::Json};

use super::{
    COLLECTED, Collected, Config, Failure, Trigger,
    rules::{self, ROSTER_PARAMETERS, ROSTER_RULE, RosterParameters},
};
use crate::{
    access,
    connector_contract::{CheckResult, Provider, health, schedule::LEASE_SECONDS, store},
    connector_inventory, hr_roster, test_settings,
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
    pub(crate) workspace: String,
    pub(crate) fence: i64,
    pub(crate) inventory_fence: Option<DateTime<Utc>>,
}

/// Whether a run finished without a connection or provider gap. Checks left undecided only by an
/// unset test setting do not mark the run incomplete.
pub(crate) fn run_complete(collected: &Collected, check: &CheckResult) -> bool {
    collected.failure.is_none() && check.collection().coverage.complete_for_connection()
}

/// The IDs of the people the next run should still see: those the workspace's latest run that read
/// everyone saw, and those it already missed. The service user of that run does not matter, because
/// the confirmation that nobody has left holds for the workspace, not for one service user. A run
/// that stopped early or missed a field is passed over, so it cannot make the next one forget
/// anyone.
pub(crate) async fn expected_people(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<String>, sqlx::Error> {
    let expected = sqlx::query_scalar::<_, Json<Vec<String>>>(
        "SELECT jsonb_path_query_array(receipt, '$.inputs.people[*].id')
                || (receipt #> '{inputs,noLongerShown}')
         FROM hibob_runs
         WHERE id = (SELECT max(id) FROM hibob_runs WHERE workspace_id = $1 AND complete)",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?;
    Ok(expected.map_or_else(Vec::new, |expected| expected.0))
}

/// Persists a run's check, health, receipt, and optional manual Activity event in
/// the caller's transaction after the caller has verified connection state and claim ownership.
pub(crate) async fn write_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    let receipt = &collected.receipt;
    let check = rules::roster_result(
        config.workspace(),
        &receipt.inputs,
        &receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    let check_id = store::record(connection, config.workspace(), &check).await?;
    health::record_change(
        connection,
        config.workspace(),
        Provider::Hibob,
        collected.health,
    )
    .await?;
    let complete = run_complete(&collected, &check);
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO hibob_runs (workspace_id, scope_id, trigger, requested_by_member_id,
             started_at, finished_at, outcome, complete, failure, check_id, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id",
    )
    .bind(config.workspace())
    .bind(config.scope_id())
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
    hr_roster::record(
        connection,
        config.workspace(),
        Provider::Hibob,
        &rules::roster(&receipt.inputs),
    )
    .await?;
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

/// Stores a run in the caller's transaction: the roster check through the connector
/// contract, connection health, the receipt, the shared people roster, and (for manual runs) an
/// Activity event. Refused when
/// the connector was disconnected while the run read.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    hr_roster::lock(connection, config.workspace(), Provider::Hibob).await?;
    if connector_inventory::disconnected_held(connection, config.workspace(), Provider::Hibob)
        .await?
    {
        return Err(RunError::Disconnected);
    }
    write_run(connection, config, trigger, member, collected).await
}

/// Whether both the current test settings and the latest recorded run for `(workspace, scope_id)`
/// had the required parameters decided for `rule_id`, so the rule counts toward connector coverage.
pub async fn rule_scope_decided(
    connection: &mut PgConnection,
    workspace: &str,
    scope_id: &str,
    rule_id: &str,
) -> Result<bool, sqlx::Error> {
    if rule_id != ROSTER_RULE.id {
        return Ok(false);
    }
    let settings = test_settings::resolve(connection, workspace, &ROSTER_PARAMETERS).await?;
    if !RosterParameters::from_settings(&settings).decided() {
        return Ok(false);
    }
    let latest = sqlx::query_scalar::<_, Option<Json<RosterParameters>>>(
        "SELECT receipt #> '{inputs,parameters}' FROM hibob_runs
         WHERE workspace_id = $1 AND scope_id = $2 ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(scope_id)
    .fetch_optional(connection)
    .await?;
    Ok(latest
        .flatten()
        .is_some_and(|Json(parameters)| parameters.decided()))
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = hibob_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when enabled, due, connected, collection is not paused, and no
/// run holds the lease.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let connector_inventory::ConnectedFence::Connected(inventory_fence) =
        connector_inventory::connected_fence(&mut tx, workspace, Provider::Hibob).await?
    else {
        return Ok(None);
    };
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE hibob_check_schedules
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
    Ok(crate::connector_contract::schedule::claim_manual(
        connection,
        crate::connector_contract::Provider::Hibob,
        workspace,
    )
    .await?
    .map(|fence| Claim {
        workspace: workspace.to_owned(),
        fence,
        inventory_fence,
    }))
}

pub(crate) async fn lock_claim(
    connection: &mut PgConnection,
    claim: &Claim,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM hibob_check_schedules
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
        "UPDATE hibob_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}
