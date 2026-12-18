//! PostgreSQL persistence and schedule leasing for OpenAI runs: stores checks through the
//! connector contract, updates connection health, records run receipts, and manages fenced
//! schedule claims.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool, types::Json};

use super::{
    COLLECTED, Collected, Config, Failure, Trigger,
    rules::{Assessment, PARAMETERS, Receipt},
};
use crate::{
    access,
    connector_contract::{Outcome, Provider, health, portable, schedule::LEASE_SECONDS, store},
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

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = openai_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when enabled, due, connected, collection is not paused, and no
/// run holds the lease.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let connector_inventory::ConnectedFence::Connected(inventory_fence) =
        connector_inventory::connected_fence(&mut tx, workspace, Provider::Openai).await?
    else {
        return Ok(None);
    };
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE openai_check_schedules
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
        "INSERT INTO openai_check_schedules (workspace_id, lease_until, claim_fence)
         VALUES ($2, statement_timestamp() + make_interval(secs => $1), 1)
         ON CONFLICT (workspace_id) DO UPDATE SET {TAKE}
         WHERE openai_check_schedules.lease_until IS NULL
            OR openai_check_schedules.lease_until <= statement_timestamp()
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

pub(crate) async fn lock_claim(
    connection: &mut PgConnection,
    claim: &Claim,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM openai_check_schedules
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
        "UPDATE openai_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}
