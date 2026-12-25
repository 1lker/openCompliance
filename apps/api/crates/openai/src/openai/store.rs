//! PostgreSQL persistence for OpenAI runs: stores checks through the
//! connector contract, updates connection health, and records run receipts.

use sqlx::{PgConnection, types::Json};

use super::{
    COLLECTED, Collected, Config, Failure, Trigger,
    rules::{Assessment, PARAMETERS, Receipt},
};
use crate::{
    access,
    connector_contract::{Outcome, Provider, health, portable, store},
    test_settings,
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

/// Persists a run's check, health, receipt, and optional manual Activity event in
/// the caller's transaction after the caller has verified connection state and claim ownership.
pub(super) async fn write_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    let mut receipt = Receipt {
        assessments: Vec::new(),
        records: Vec::new(),
        error: collected.error,
    };
    let mut outcome = Outcome::Passed;
    let mut ids = Vec::new();
    for check in &collected.checks {
        let check_id = store::record(connection, config.workspace(), check).await?;
        ids.push(check_id.clone());
        if check.outcome() == Outcome::Failed
            || (check.outcome() == Outcome::InsufficientEvidence && outcome != Outcome::Failed)
        {
            outcome = check.outcome();
        }
        let c = check.collection();
        receipt.assessments.push(Assessment {
            rule_id: c.rule.id.into(),
            check_id,
            outcome: check.outcome(),
            coverage: c.coverage.state(),
            coverage_reasons: c.coverage.reasons().to_vec(),
            missing_parameters: check.blocking_settings().to_vec(),
        });
        receipt
            .records
            .push(portable::export(config.workspace(), check).map_err(|_| RunError::Store)?);
    }
    health::record_change(
        connection,
        config.workspace(),
        Provider::Openai,
        collected.health(),
    )
    .await?;
    let complete = collected.error.is_none();
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO openai_runs (workspace_id, target, trigger, requested_by_member_id,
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
    .bind(collected.observed_at)
    .bind(outcome.as_str())
    .bind(complete)
    .bind(collected.failure().map(Failure::as_str))
    .bind(&ids)
    .bind(Json(receipt))
    .fetch_one(&mut *connection)
    .await?;
    if let Some(member) = member {
        access::event(
            connection,
            config.workspace(),
            member,
            COLLECTED,
            ids.first().map(String::as_str),
        )
        .await?;
    }
    Ok(id)
}

/// Whether both the current test settings and the latest recorded run for `(workspace, target)`
/// had the required parameters decided for `rule_id`, so the rule counts toward connector coverage.
pub async fn rule_scope_decided(
    connection: &mut PgConnection,
    workspace: &str,
    target: &str,
    rule_id: &str,
) -> Result<bool, sqlx::Error> {
    let Some(p) = PARAMETERS.iter().find(|p| p.rule_id == rule_id) else {
        return Ok(false);
    };
    let settings = test_settings::resolve(connection, workspace, p).await?;
    if settings.all().iter().any(|s| s.state.value().is_none()) {
        return Ok(false);
    }
    sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT FROM jsonb_array_elements((
                SELECT receipt->'assessments' FROM openai_runs
                WHERE workspace_id = $1 AND target = $2 ORDER BY id DESC LIMIT 1
            )) a WHERE a->>'ruleId' = $3 AND a->'missingParameters' = '[]'::jsonb
        )",
    )
    .bind(workspace)
    .bind(target)
    .bind(rule_id)
    .fetch_one(connection)
    .await
}
