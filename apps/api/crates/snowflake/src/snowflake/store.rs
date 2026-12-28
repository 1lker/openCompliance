//! PostgreSQL persistence for Snowflake runs.

use sqlx::{PgConnection, types::Json};

use super::{
    COLLECTED, Collected, Config, Failure, Trigger,
    rules::{
        self, LEAVERS_RULE, LEAVERS_RULE_VERSION, MFA_RULE, MFA_RULE_VERSION, Outcome, Receipt,
        RuleSettings,
    },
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
        || !config.still_set_up(connection).await?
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
