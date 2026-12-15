//! PostgreSQL persistence and fenced schedule leasing for Snowflake runs.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool, types::Json};

use super::{
    COLLECTED, Collected, Config, Failure, Trigger,
    rules::{
        self, LEAVERS_RULE, LEAVERS_RULE_VERSION, MFA_RULE, MFA_RULE_VERSION, Outcome, Receipt,
        RuleSettings,
    },
};
use crate::{
    access,
    connector_contract::{CheckResult, Provider, health, schedule::LEASE_SECONDS, store},
    connector_inventory,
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

/// A run's hold on the workspace's Snowflake schedule row and its connector inventory fence.
#[derive(Clone, Debug)]
pub struct Claim {
    workspace: String,
    fence: i64,
    pub(crate) inventory_fence: Option<DateTime<Utc>>,
}

/// Summary returned after storing one completed Snowflake run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunSummary {
    pub id: i64,
    pub mfa_check_id: String,
    pub leavers_check_id: String,
    pub mfa_outcome: Outcome,
    pub leavers_outcome: Outcome,
    pub complete: bool,
}

/// Whether a run finished without a connection or provider gap.
pub(crate) fn run_complete(
    collected: &Collected,
    mfa: &CheckResult,
    leavers: &CheckResult,
) -> bool {
    collected.failure.is_none()
        && mfa.collection().coverage.complete_for_connection()
        && leavers.collection().coverage.complete_for_connection()
}

/// Persists both contract checks (`snowflake.users-mfa-or-sso@1` and
/// `snowflake.leavers-disabled@1`), connection health, `snowflake_runs` receipt row, and (for
/// manual runs) the `snowflake_collected` Activity event inside the caller's transaction.
pub(crate) async fn write_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    mut collected: Collected,
) -> Result<RunSummary, RunError> {
    let target_name = config.target_name();
    let mfa = rules::mfa_result(
        config.workspace(),
        config.account(),
        &target_name,
        &collected.receipt.inputs,
        &collected.receipt.mfa_assessment,
        collected.started_at,
    );
    let leavers = rules::leavers_result(
        config.workspace(),
        config.account(),
        &target_name,
        &collected.receipt.inputs,
        &collected.settings.leavers,
        collected.started_at,
    );
    let mfa_check_id = store::record(connection, config.workspace(), &mfa).await?;
    let leavers_check_id = store::record(connection, config.workspace(), &leavers).await?;
    collected.receipt.mfa_check_id = Some(mfa_check_id.clone());
    collected.receipt.leavers_check_id = Some(leavers_check_id.clone());
    health::record_change(
        connection,
        config.workspace(),
        Provider::Snowflake,
        collected.health,
    )
    .await?;

    let complete = run_complete(&collected, &mfa, &leavers);
    let receipt = &collected.receipt;
    let run_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO snowflake_runs
             (workspace_id, account, warehouse, trigger, requested_by_member_id,
              started_at, finished_at, outcome, mfa_outcome, leavers_outcome,
              complete, failure, mfa_check_id, leavers_check_id, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
         RETURNING id",
    )
    .bind(config.workspace())
    .bind(config.account())
    .bind(config.warehouse())
    .bind(match trigger {
        Trigger::Scheduled => "scheduled",
        Trigger::Manual => "manual",
    })
    .bind(member)
    .bind(collected.started_at)
    .bind(receipt.inputs.observed_at)
    .bind(receipt.overall_outcome().as_str())
    .bind(receipt.mfa_assessment.outcome.as_str())
    .bind(receipt.leavers_assessment.outcome.as_str())
    .bind(complete)
    .bind(collected.failure.map(Failure::as_str))
    .bind(&mfa_check_id)
    .bind(&leavers_check_id)
    .bind(Json(receipt))
    .fetch_one(&mut *connection)
    .await?;

    if let Some(member) = member {
        access::event(
            connection,
            config.workspace(),
            member,
            COLLECTED,
            Some(&mfa_check_id),
        )
        .await?;
    }

    Ok(RunSummary {
        id: run_id,
        mfa_check_id,
        leavers_check_id,
        mfa_outcome: receipt.mfa_assessment.outcome,
        leavers_outcome: receipt.leavers_assessment.outcome,
        complete,
    })
}

/// Stores a Snowflake run in the caller's transaction, refusing when disconnected.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<RunSummary, RunError> {
    connector_inventory::lock_provider(&mut *connection, config.workspace(), Provider::Snowflake)
        .await?;
    if connector_inventory::disconnected_held(connection, config.workspace(), Provider::Snowflake)
        .await?
    {
        return Err(RunError::Disconnected);
    }
    write_run(connection, config, trigger, member, collected).await
}

pub(crate) fn receipt_rule_decided(
    receipt: &Receipt,
    recorded_mfa_outcome: &str,
    recorded_leavers_outcome: &str,
    current_settings: &RuleSettings,
    rule_id: &str,
) -> bool {
    if receipt.mfa_rule_version != MFA_RULE_VERSION
        || receipt.leavers_rule_version != LEAVERS_RULE_VERSION
    {
        return false;
    }

    if rule_id == MFA_RULE.id {
        let recorded = match recorded_mfa_outcome {
            "passed" => Outcome::Passed,
            "failed" => Outcome::Failed,
            _ => return false,
        };
        let replayed = receipt.replay_mfa();
        return replayed.outcome == recorded;
    }

    if rule_id == LEAVERS_RULE.id {
        let recorded = match recorded_leavers_outcome {
            "passed" => Outcome::Passed,
            "failed" => Outcome::Failed,
            "not_applicable" => Outcome::NotApplicable,
            _ => return false,
        };
        let replayed = receipt.replay_leavers(&current_settings.leavers);
        return replayed.outcome == recorded;
    }

    false
}

/// Whether the latest recorded run for `(workspace, account)` reached a decided outcome for
/// `rule_id` and replays identically under current test settings.
pub async fn rule_scope_decided(
    connection: &mut PgConnection,
    workspace: &str,
    account: &str,
    rule_id: &str,
) -> Result<bool, sqlx::Error> {
    if rule_id != MFA_RULE.id && rule_id != LEAVERS_RULE.id {
        return Ok(false);
    }
    let current_settings = RuleSettings::resolve(connection, workspace).await?;
    let latest = sqlx::query_as::<_, (String, String, Json<serde_json::Value>)>(
        "SELECT mfa_outcome, leavers_outcome, receipt
         FROM snowflake_runs
         WHERE workspace_id = $1 AND account = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(account)
    .fetch_optional(&mut *connection)
    .await?;
    let Some((mfa_outcome, leavers_outcome, Json(raw_receipt))) = latest else {
        return Ok(false);
    };
    let Ok(receipt) = serde_json::from_value::<Receipt>(raw_receipt) else {
        return Ok(false);
    };
    Ok(receipt_rule_decided(
        &receipt,
        &mfa_outcome,
        &leavers_outcome,
        &current_settings,
        rule_id,
    ))
}

/// The enabled schedule interval in hours for `workspace`, if any.
pub async fn interval_hours(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<i32>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT interval_hours FROM snowflake_check_schedules
         WHERE workspace_id = $1 AND enabled",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

const TAKE: &str = "claim_fence = snowflake_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when enabled, due, connected, unpaused, and lease-free.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let connector_inventory::ConnectedFence::Connected(inventory_fence) =
        connector_inventory::lock_connected_fence(&mut tx, workspace, Provider::Snowflake).await?
    else {
        return Ok(None);
    };
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE snowflake_check_schedules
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
        "INSERT INTO snowflake_check_schedules (workspace_id, lease_until, claim_fence)
         VALUES ($2, statement_timestamp() + make_interval(secs => $1), 1)
         ON CONFLICT (workspace_id) DO UPDATE SET {TAKE}
         WHERE snowflake_check_schedules.lease_until IS NULL
            OR snowflake_check_schedules.lease_until <= statement_timestamp()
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

/// Takes the lease for a manual run in the caller's transaction.
pub async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    connector_inventory::lock_provider(&mut *connection, workspace, Provider::Snowflake).await?;
    let inventory_fence =
        connector_inventory::changed_at(connection, workspace, Provider::Snowflake).await?;
    claim_now_with_fence(connection, workspace, inventory_fence).await
}

pub(crate) async fn lock_claim(
    connection: &mut PgConnection,
    claim: &Claim,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM snowflake_check_schedules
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
        "UPDATE snowflake_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}
