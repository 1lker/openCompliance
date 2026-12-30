//! PostgreSQL persistence for Tailscale runs: stores checks through the connector contract, updates
//! connection health, and records run receipts.

use sqlx::{PgConnection, types::Json};

use super::{
    COLLECTED, Collected, Config, Failure, Trigger,
    rules::{self, KEY_EXPIRY_PARAMETERS, KEY_EXPIRY_RULE, KeyExpiryParameters},
};
use crate::{
    access,
    connector_contract::{CheckResult, Provider, health, store},
    connector_inventory, test_settings,
    token_account::TokenAccount,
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

/// Whether a run finished without a connection or provider gap. Checks left undecided only by an
/// unset test setting do not mark the run incomplete.
pub(crate) fn run_complete(collected: &Collected, check: &CheckResult) -> bool {
    collected.failure.is_none() && check.collection().coverage.complete_for_connection()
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
    let check = rules::key_expiry_result(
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
        Provider::Tailscale,
        collected.health,
    )
    .await?;
    let complete = run_complete(&collected, &check);
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO tailscale_runs (workspace_id, scope_id, trigger, requested_by_member_id,
             started_at, finished_at, outcome, complete, failure, check_id, receipt)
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
    .bind(receipt.inputs.observed_at)
    .bind(receipt.overall_outcome().as_str())
    .bind(complete)
    .bind(collected.failure.map(Failure::as_str))
    .bind(&check_id)
    .bind(Json(receipt))
    .fetch_one(&mut *connection)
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

/// Stores a run in the caller's transaction: the device key expiry check through the connector
/// contract, connection health, the receipt, and (for manual runs) an Activity event. Refused when
/// the connector was disconnected while the run read.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    connector_inventory::lock_provider(connection, config.workspace(), Provider::Tailscale).await?;
    if connector_inventory::disconnected_held(connection, config.workspace(), Provider::Tailscale)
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
    if rule_id != KEY_EXPIRY_RULE.id {
        return Ok(false);
    }
    let settings = test_settings::resolve(connection, workspace, &KEY_EXPIRY_PARAMETERS).await?;
    if !KeyExpiryParameters::from_settings(&settings).decided() {
        return Ok(false);
    }
    let latest = sqlx::query_scalar::<_, Option<Json<KeyExpiryParameters>>>(
        "SELECT receipt #> '{inputs,parameters}' FROM tailscale_runs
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
