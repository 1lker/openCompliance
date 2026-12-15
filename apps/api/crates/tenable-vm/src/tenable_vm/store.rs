//! PostgreSQL persistence, vulnerability register feed integration, and fenced schedule leasing
//! for Tenable VM runs.
//!
//! Stores both contract check records (`tenable-vm.assets-scanned@1` and
//! `tenable-vm.critical-high-within-sla@1`), records connection health, persists full
//! offline-replayable run receipts in `tenable_vm_runs`, feeds open findings into the IAN-121
//! vulnerabilities register inside the same commit transaction, and fences schedule claims against
//! concurrent runs and connector disconnects.

use chrono::{DateTime, Utc};
use open_compliance_core::canonical_json::sha256_hex;
use sqlx::{PgConnection, PgPool, types::Json};

use super::{
    COLLECTED, Collected, Config, Failure, Trigger,
    rules::{
        self, Outcome, Receipt, RuleSettings, SCANNED_RULE, SCANNED_RULE_VERSION, SLA_RULE,
        SLA_RULE_VERSION, normalize_asset_overrides,
    },
};
use crate::{
    access,
    connector_contract::{CheckResult, Provider, health, schedule::LEASE_SECONDS, store},
    connector_inventory,
    vulnerability_feed::{self, FeedSyncSummary, SyncContext},
};

pub(crate) const TENABLE_VM_SCANNER_NAME: &str = "Tenable VM";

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

/// A run's hold on the workspace's Tenable VM schedule row and its connector inventory change
/// fence: only the newest claim from the same connected session may commit.
#[derive(Clone, Debug)]
pub struct Claim {
    workspace: String,
    fence: i64,
    pub(crate) inventory_fence: Option<DateTime<Utc>>,
}

/// Summary returned when one Tenable VM collection run is stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunSummary {
    pub id: i64,
    pub scanned_check_id: String,
    pub sla_check_id: String,
    pub scanned_outcome: Outcome,
    pub sla_outcome: Outcome,
    pub complete: bool,
    pub vulnerability_sync: FeedSyncSummary,
}

/// Whether a run finished without a connection or provider gap. Checks left undecided only by an
/// unset operator test setting do not mark the connection run incomplete.
pub(crate) fn run_complete(
    collected: &Collected,
    scanned: &CheckResult,
    sla: &CheckResult,
) -> bool {
    collected.failure.is_none()
        && scanned.collection().coverage.complete_for_connection()
        && sla.collection().coverage.complete_for_connection()
}

fn canonical_inputs_digest_hex(receipt: &Receipt) -> String {
    let mut value = serde_json::to_value(&receipt.inputs).unwrap_or(serde_json::Value::Null);
    value.sort_all_objects();
    let bytes = serde_json::to_vec(&value).unwrap_or_default();
    sha256_hex(&bytes)
}

/// Persists both contract checks, connection health, the `tenable_vm_runs` receipt row, the
/// IAN-121 vulnerabilities register feed sync, and (for manual runs) the `tenable_vm_collected`
/// Activity event inside the caller's transaction after connection state and claim ownership are
/// verified.
pub(crate) async fn write_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<RunSummary, RunError> {
    let receipt = &collected.receipt;
    let scanned = rules::scanned_result_with_judged(
        config.workspace(),
        &receipt.inputs,
        &receipt.scanned,
        &collected.scanned_judged,
        &collected.scanned_settings,
        collected.started_at,
    );
    let sla = rules::sla_result_with_judged(
        config.workspace(),
        &receipt.inputs,
        &receipt.sla,
        &collected.sla_judged,
        &collected.sla_settings,
        collected.started_at,
    );
    let scanned_check_id = store::record(connection, config.workspace(), &scanned).await?;
    let sla_check_id = store::record(connection, config.workspace(), &sla).await?;
    health::record_change(
        connection,
        config.workspace(),
        Provider::TenableVm,
        collected.health,
    )
    .await?;

    let complete = run_complete(&collected, &scanned, &sla);
    let scope_id = config.scope_id();
    let run_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO tenable_vm_runs
             (workspace_id, scope_id, deployment, trigger, requested_by_member_id,
              started_at, finished_at, outcome, scanned_outcome, sla_outcome,
              complete, failure, scanned_check_id, sla_check_id, vulnerability_batch_id, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, NULL, $15)
         RETURNING id",
    )
    .bind(config.workspace())
    .bind(&scope_id)
    .bind(config.deployment().as_str())
    .bind(match trigger {
        Trigger::Scheduled => "scheduled",
        Trigger::Manual => "manual",
    })
    .bind(member)
    .bind(collected.started_at)
    .bind(receipt.inputs.observed_at)
    .bind(receipt.overall_outcome().as_str())
    .bind(receipt.scanned.outcome.as_str())
    .bind(receipt.sla.outcome.as_str())
    .bind(complete)
    .bind(collected.failure.map(Failure::as_str))
    .bind(&scanned_check_id)
    .bind(&sla_check_id)
    .bind(Json(receipt))
    .fetch_one(&mut *connection)
    .await?;

    let findings = rules::vulnerability_feed_findings(&receipt.inputs);
    let scan_complete =
        complete && rules::scan_complete_for_feed(&receipt.inputs, collected.failure);
    let should_sync = !findings.is_empty() || scan_complete;

    let vulnerability_sync = if !should_sync {
        FeedSyncSummary::default()
    } else {
        let actor_member_id = match member {
            Some(actor) => Some(actor.to_owned()),
            None => {
                let schedule_actor = sqlx::query_scalar::<_, Option<String>>(
                    "SELECT updated_by_member_id FROM tenable_vm_check_schedules WHERE workspace_id = $1",
                )
                .bind(config.workspace())
                .fetch_optional(&mut *connection)
                .await?
                .flatten();
                vulnerability_feed::resolve_scheduled_actor(
                    connection,
                    config.workspace(),
                    schedule_actor.as_deref(),
                )
                .await?
            }
        };

        if let Some(actor) = actor_member_id.as_deref() {
            let close_missing_key_prefixes =
                vec![format!("tenable_vm:{}:", config.deployment().as_str())];
            let request_id = format!("tenable_vm:run:{run_id}");
            let snapshot_digest = canonical_inputs_digest_hex(receipt);
            let summary = vulnerability_feed::sync_scanner_findings(
                connection,
                &SyncContext {
                    workspace_id: config.workspace(),
                    scanner_name: TENABLE_VM_SCANNER_NAME,
                    actor_member_id: actor,
                    request_id: &request_id,
                    snapshot_digest_hex: &snapshot_digest,
                    scan_complete,
                    close_missing_key_prefixes: &close_missing_key_prefixes,
                },
                &findings,
            )
            .await?;
            if let Some(batch_id) = summary
                .batch_id
                .as_deref()
                .and_then(|id| id.parse::<i64>().ok())
            {
                sqlx::query(
                    "UPDATE tenable_vm_runs SET vulnerability_batch_id = $2
                     WHERE id = $1 AND workspace_id = $3",
                )
                .bind(run_id)
                .bind(batch_id)
                .bind(config.workspace())
                .execute(&mut *connection)
                .await?;
            }
            summary
        } else {
            tracing::warn!(
                "Tenable VM vulnerability register sync skipped because no workspace operator actor was found"
            );
            FeedSyncSummary::default()
        }
    };

    if let Some(member) = member {
        access::event(
            connection,
            config.workspace(),
            member,
            COLLECTED,
            Some(&scanned_check_id),
        )
        .await?;
    }

    Ok(RunSummary {
        id: run_id,
        scanned_check_id,
        sla_check_id,
        scanned_outcome: receipt.scanned.outcome,
        sla_outcome: receipt.sla.outcome,
        complete,
        vulnerability_sync,
    })
}

/// Stores a Tenable VM run in the caller's transaction. Serializes with concurrent first-ever
/// disconnects and refuses the write when the connector is disconnected in `connector_inventory`.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<RunSummary, RunError> {
    connector_inventory::lock_provider(&mut *connection, config.workspace(), Provider::TenableVm)
        .await?;
    if connector_inventory::disconnected_held(connection, config.workspace(), Provider::TenableVm)
        .await?
    {
        return Err(RunError::Disconnected);
    }
    write_run(connection, config, trigger, member, collected).await
}

/// Pure helper for [`rule_scope_decided`]: returns `true` only when the recorded run matches
/// current rule versions, current `scan_window_days` is set, recorded normalized
/// `in_scope_assets` equals current settings, the recorded outcome column is `"passed"` or
/// `"failed"`, and replaying the receipt under `current_settings` yields the exact same decided
/// outcome without introducing newly stale assets.
pub(crate) fn receipt_rule_decided(
    receipt: &Receipt,
    recorded_scanned_outcome: &str,
    recorded_sla_outcome: &str,
    current_settings: &RuleSettings,
    rule_id: &str,
) -> bool {
    if receipt.scanned_rule_version != SCANNED_RULE_VERSION
        || receipt.sla_rule_version != SLA_RULE_VERSION
    {
        return false;
    }
    let current_params = current_settings.parameters();
    let Some((replayed_scanned, replayed_sla)) =
        receipt.replay_assessments_with_settings(current_settings)
    else {
        return false;
    };

    if rule_id == SCANNED_RULE.id {
        if current_params.scanned.scan_window_days.is_none() {
            return false;
        }
        let recorded_overrides =
            normalize_asset_overrides(&receipt.inputs.parameters.scanned.in_scope_assets);
        if recorded_overrides != current_params.scanned.in_scope_assets {
            return false;
        }
        let recorded = match recorded_scanned_outcome {
            "passed" => Outcome::Passed,
            "failed" => Outcome::Failed,
            _ => return false,
        };
        return replayed_scanned.outcome == recorded
            && replayed_scanned.stale_assets == receipt.scanned.stale_assets;
    }

    if rule_id == SLA_RULE.id {
        if current_params.sla.scan_window_days.is_none() {
            return false;
        }
        let recorded_overrides =
            normalize_asset_overrides(&receipt.inputs.parameters.sla.in_scope_assets);
        if recorded_overrides != current_params.sla.in_scope_assets {
            return false;
        }
        let recorded = match recorded_sla_outcome {
            "passed" => Outcome::Passed,
            "failed" => Outcome::Failed,
            _ => return false,
        };
        return replayed_sla.outcome == recorded
            && replayed_sla.recently_scanned_assets == receipt.sla.recently_scanned_assets;
    }

    false
}

/// Whether the latest recorded run for `(workspace, scope_id)` reached a decided outcome
/// (`passed` or `failed`) for `rule_id` and replays identically under current test settings so
/// the rule counts toward connector coverage.
pub async fn rule_scope_decided(
    connection: &mut PgConnection,
    workspace: &str,
    scope_id: &str,
    rule_id: &str,
) -> Result<bool, sqlx::Error> {
    if rule_id != SCANNED_RULE.id && rule_id != SLA_RULE.id {
        return Ok(false);
    }
    let current_settings = RuleSettings::resolve(connection, workspace).await?;
    let latest = sqlx::query_as::<_, (String, String, Json<serde_json::Value>)>(
        "SELECT scanned_outcome, sla_outcome, receipt
         FROM tenable_vm_runs
         WHERE workspace_id = $1 AND scope_id = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(scope_id)
    .fetch_optional(&mut *connection)
    .await?;
    let Some((scanned_outcome, sla_outcome, Json(raw_receipt))) = latest else {
        return Ok(false);
    };
    let Ok(receipt) = serde_json::from_value::<Receipt>(raw_receipt) else {
        return Ok(false);
    };
    Ok(receipt_rule_decided(
        &receipt,
        &scanned_outcome,
        &sla_outcome,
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
        "SELECT interval_hours FROM tenable_vm_check_schedules
         WHERE workspace_id = $1 AND enabled",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = tenable_vm_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when enabled, due, connected, collection is not paused, and no
/// run holds the lease.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let connector_inventory::ConnectedFence::Connected(inventory_fence) =
        connector_inventory::lock_connected_fence(&mut tx, workspace, Provider::TenableVm).await?
    else {
        return Ok(None);
    };
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE tenable_vm_check_schedules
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
        "INSERT INTO tenable_vm_check_schedules (workspace_id, lease_until, claim_fence)
         VALUES ($2, statement_timestamp() + make_interval(secs => $1), 1)
         ON CONFLICT (workspace_id) DO UPDATE SET {TAKE}
         WHERE tenable_vm_check_schedules.lease_until IS NULL
            OR tenable_vm_check_schedules.lease_until <= statement_timestamp()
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

/// Takes the lease for a manual run in the caller's transaction. Returns `None` while another run
/// holds the lease.
pub async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    connector_inventory::lock_provider(&mut *connection, workspace, Provider::TenableVm).await?;
    let inventory_fence =
        connector_inventory::changed_at(connection, workspace, Provider::TenableVm).await?;
    claim_now_with_fence(connection, workspace, inventory_fence).await
}

pub(crate) async fn lock_claim(
    connection: &mut PgConnection,
    claim: &Claim,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM tenable_vm_check_schedules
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
        "UPDATE tenable_vm_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}
