//! PostgreSQL persistence for Hetzner runs: stores checks through the connector contract, updates
//! connection health and records run receipts.

use sqlx::{PgConnection, types::Json};

use super::{COLLECTED, Collected, Config, Failure, TARGET, Trigger};
use crate::{
    access,
    connector_contract::{CheckResult, Provider, health, store},
    connector_inventory,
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

/// Whether a run finished without a connection or provider gap.
pub(crate) fn run_complete(collected: &Collected, check: &CheckResult) -> bool {
    collected.failure.is_none() && check.collection().coverage.complete_for_connection()
}

/// Persists a run's checks, health, receipt, and optional manual Activity event in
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
    let mut complete = true;
    for (i, settings) in collected.settings.iter().enumerate() {
        let check = receipt.inputs.result(
            config.workspace(),
            i,
            settings.clone(),
            collected.started_at,
        );
        complete &= run_complete(&collected, &check);
        check_ids.push(store::record(connection, config.workspace(), &check).await?);
    }
    health::record_change(
        connection,
        config.workspace(),
        Provider::Hetzner,
        collected.health,
    )
    .await?;

    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO hetzner_runs (workspace_id, target, trigger, requested_by_member_id,
             started_at, finished_at, outcome, complete, failure, check_ids, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id",
    )
    .bind(config.workspace())
    .bind(TARGET)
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
            check_ids.first().map(String::as_str),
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
    connector_inventory::lock_provider(&mut *connection, config.workspace(), Provider::Hetzner)
        .await?;
    if connector_inventory::disconnected_held(connection, config.workspace(), Provider::Hetzner)
        .await?
        || !config.still_set_up(connection).await?
    {
        return Err(RunError::Disconnected);
    }
    write_run(connection, config, trigger, member, collected).await
}
