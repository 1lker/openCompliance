//! PostgreSQL persistence for Terraform runs: stores checks through the connector contract, updates
//! connection health and records run receipts.

use sqlx::{PgConnection, types::Json};

use super::{
    COLLECTED, Collected, Config, Failure, Trigger,
    rules::{self, PARAMETERS, Parameters},
};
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
        Provider::Terraform,
        collected.health,
    )
    .await?;

    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO terraform_runs (workspace_id, target, trigger, requested_by_member_id,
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
    connector_inventory::lock_provider(&mut *connection, config.workspace(), Provider::Terraform)
        .await?;
    if connector_inventory::disconnected_held(connection, config.workspace(), Provider::Terraform)
        .await?
        || !config.still_set_up(connection).await?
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
    let Some(i) = PARAMETERS.iter().position(|p| p.rule_id == rule_id) else {
        return Ok(false);
    };
    let settings = rules::resolve(connection, workspace).await?;
    if !Parameters::from_settings(&settings).missing(i).is_empty() {
        return Ok(false);
    }
    let latest = sqlx::query_scalar::<_, Option<Json<Parameters>>>(
        "SELECT receipt #> '{inputs,parameters}' FROM terraform_runs
         WHERE workspace_id = $1 AND target = $2 ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(target)
    .fetch_optional(connection)
    .await?;
    Ok(latest
        .flatten()
        .is_some_and(|Json(parameters)| parameters.missing(i).is_empty()))
}
