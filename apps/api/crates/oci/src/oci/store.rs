//! PostgreSQL persistence and schedule leasing for OCI runs: stores checks through the
//! connector contract, updates connection health, records run receipts, and manages fenced
//! schedule claims.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool, types::Json};

use super::{
    COLLECTED, Collected, Config, Failure, Trigger, assets,
    rules::{self, Receipt},
};
use crate::{
    access,
    asset_inventory::systems::{Account, keep_accounts, reconcile_systems},
    connector_contract::{Provider, health, schedule::LEASE_SECONDS, store},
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
    pub(crate) workspace: String,
    pub(crate) fence: i64,
    pub(crate) inventory_fence: Option<DateTime<Utc>>,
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
    let mut check_ids = Vec::new();
    let mut complete = collected.failure.is_none();
    for (i, settings) in collected.settings.iter().enumerate() {
        let check = receipt.check(i, config.workspace(), settings, collected.started_at);
        complete &= check.collection().coverage.complete_for_connection();
        check_ids.push(store::record(connection, config.workspace(), &check).await?);
    }
    health::record_change(
        connection,
        config.workspace(),
        Provider::Oci,
        collected.health,
    )
    .await?;
    // The target names a region of the tenancy. The tenancy is the account, and one region of it is
    // read, so the buckets of a region the connector no longer reads leave the listing.
    reconcile_systems(
        connection,
        config.workspace(),
        Provider::Oci,
        Account {
            id: &config.tenancy,
            name: "",
        },
        collected.started_at,
        &assets::listings(receipt, &config.region),
    )
    .await?;
    keep_accounts(
        connection,
        config.workspace(),
        Provider::Oci,
        std::slice::from_ref(&config.tenancy),
    )
    .await?;

    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO oci_runs (workspace_id, target, trigger, requested_by_member_id,
             started_at, finished_at, outcome, complete, failure, check_ids, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id",
    )
    .bind(config.workspace())
    .bind(config.target())
    .bind(match trigger {
        Trigger::Scheduled => "scheduled",
        Trigger::Manual => "manual",
    })
    .bind(member)
    .bind(collected.started_at)
    .bind(receipt.observed_at)
    .bind(receipt.overall_outcome().as_str())
    .bind(complete)
    .bind(collected.failure.map(Failure::as_str))
    .bind(&check_ids)
    .bind(Json(receipt))
    .fetch_one(&mut *connection)
    .await?;
    if let Some(member) = member {
        access::event(
            connection,
            config.workspace(),
            member,
            COLLECTED,
            Some(&check_ids[0]),
        )
        .await?;
    }
    Ok(id)
}

/// Stores a run in the caller's transaction: the check through the connector contract, connection
/// health, the receipt, and (for manual runs) an Activity event. Refused when the connector was disconnected while the run read.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    connector_inventory::lock_provider(&mut *connection, config.workspace(), Provider::Oci).await?;
    if connector_inventory::disconnected_held(connection, config.workspace(), Provider::Oci).await?
    {
        return Err(RunError::Disconnected);
    }
    write_run(connection, config, trigger, member, collected).await
}

/// Whether both the current test settings and the latest recorded run for `(workspace, target)`
/// had the required parameters decided for `rule_id`, so the rule counts toward connector coverage.
pub async fn rule_scope_decided(
    connection: &mut PgConnection,
    workspace: &str,
    target: &str,
    rule_id: &str,
) -> Result<bool, sqlx::Error> {
    let Some(i) = rules::RULES.iter().position(|rule| rule.id == rule_id) else {
        return Ok(false);
    };
    let Some(p) = rules::PARAMETERS.iter().find(|p| p.rule_id == rule_id) else {
        return Ok(true);
    };
    let current = test_settings::resolve(connection, workspace, p)
        .await?
        .days(p.parameters[0].key);
    let latest = sqlx::query_scalar::<_, Json<Receipt>>(
        "SELECT receipt FROM oci_runs WHERE workspace_id=$1 AND target=$2 ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(target)
    .fetch_optional(connection)
    .await?;
    Ok(current.is_some() && latest.is_some_and(|Json(r)| r.limits[i] == current))
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = oci_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when enabled, due, connected, collection is not paused, and no
/// run holds the lease.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let connector_inventory::ConnectedFence::Connected(inventory_fence) =
        connector_inventory::connected_fence(&mut tx, workspace, Provider::Oci).await?
    else {
        return Ok(None);
    };
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE oci_check_schedules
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
        crate::connector_contract::Provider::Oci,
        workspace,
    )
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
        connector_inventory::changed_at(connection, workspace, Provider::Oci).await?;
    claim_now_with_fence(connection, workspace, inventory_fence).await
}

pub(crate) async fn lock_claim(
    connection: &mut PgConnection,
    claim: &Claim,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM oci_check_schedules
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
        "UPDATE oci_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}
