//! Operator routes of the Tenable VM connection: read its configuration, permissions, parameters,
//! and latest run, trigger an asynchronous run (`202 Accepted`), and configure its schedule.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Postgres, Transaction, types::Json as Stored};
use utoipa::ToSchema;

use super::{
    Config, Failure, Trigger,
    model::{Deployment, PERM_ASSETS_AND_VULNS, PERM_SCANS_VIEW},
    rules::{self, Outcome, Receipt, RuleSettings, ScannedAssessment, SlaAssessment},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::{
        CoverageReason, CoverageState, Provider,
        health::{self, HealthState},
        schedule::INTERVAL_HOURS,
    },
    connector_inventory::{self, CollectionState, ConnectedFence},
    errors,
    vulnerability_feed::FeedSyncSummary,
};

/// Static non-secret display hint describing how the server loads Tenable VM API keys.
/// Never contains a host filesystem path, environment variable name, or secret value.
pub(crate) const CREDENTIAL_SOURCE_HINT: &str = "Tenable Vulnerability Management API keys";

/// Each Tenable VM read-only permission the connector requires and why.
pub(crate) const PERMISSION_PURPOSES: [(&str, &str); 2] = [
    (
        PERM_ASSETS_AND_VULNS,
        "Export asset inventory and vulnerability findings across all in-scope assets (FedRAMP GovCloud requires Administrator [64] for asset exports).",
    ),
    (
        PERM_SCANS_VIEW,
        "Read configured scan definitions and recent scan history for supplemental context.",
    ),
];

/// Activity event recorded when an operator saves or changes the Tenable VM schedule.
pub const SCHEDULE_CONFIGURED: &str = "tenable_vm_schedule_configured";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TenableVmOperatorRequest)]
pub struct OperatorRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TenableVmScheduleRequest)]
pub struct ScheduleRequest {
    workspace_id: String,
    member_id: String,
    interval_hours: i32,
    enabled: bool,
}

/// The workspace's Tenable VM schedule as an operator saved it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TenableVmSchedule)]
pub struct Schedule {
    pub enabled: bool,
    /// Hours between scheduled runs.
    pub interval_hours: i32,
}

/// One required Tenable VM read-only permission and whether the latest run held it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TenableVmPermission)]
pub struct Permission {
    pub permission: &'static str,
    pub purpose: &'static str,
    /// Whether the latest run succeeded under this permission; null before the first run, or when
    /// authentication failed before reading the endpoint.
    #[schema(required = true)]
    pub granted: Option<bool>,
}

/// Per-rule summary shown in the latest run's Tests table.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TenableVmTestSummary)]
pub struct TestSummary {
    pub rule_id: &'static str,
    pub title: &'static str,
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub check_id: String,
}

/// Current operator test parameters across both Tenable VM rules.
#[derive(Clone, Debug, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TenableVmParametersView)]
pub struct ParametersView {
    #[schema(required = true)]
    pub scan_window_days: Option<u16>,
    #[schema(required = true)]
    pub sla_scan_window_days: Option<u16>,
    #[schema(required = true)]
    pub critical_days: Option<u16>,
    #[schema(required = true)]
    pub high_days: Option<u16>,
    pub in_scope_assets: Vec<String>,
    pub sla_in_scope_assets: Vec<String>,
}

/// Latest recorded Tenable VM collection run, both rule assessments, and vulnerabilities register
/// sync.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TenableVmRun)]
pub struct Run {
    pub trigger: Trigger,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub outcome: Outcome,
    pub complete: bool,
    /// Why the run failed before completing exports; null when authentication succeeded.
    #[schema(required = true)]
    pub failure: Option<Failure>,
    pub scanned_check_id: String,
    pub sla_check_id: String,
    pub tests: Vec<TestSummary>,
    pub scanned: ScannedAssessment,
    pub sla: SlaAssessment,
    #[schema(required = true)]
    pub vulnerability_sync: Option<FeedSyncSummary>,
}

/// Full connection response for `GET /api/connectors/tenable-vm` and POST mutations.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TenableVmConnection)]
pub struct Connection {
    pub access: Member,
    /// Whether this workspace has Tenable VM configured in deployment settings.
    pub configured: bool,
    #[schema(required = true)]
    pub deployment: Option<Deployment>,
    #[schema(required = true)]
    pub scope_id: Option<String>,
    /// Static display hint describing where the server reads the API keys; never a host path or
    /// secret value.
    #[schema(required = true)]
    pub credential_source: Option<&'static str>,
    pub health: HealthState,
    /// Human-readable reason when `health` is degraded or revoked; null otherwise.
    #[schema(required = true)]
    pub health_reason: Option<String>,
    /// Machine-readable coverage reason recorded on health; null when verified, configured, or
    /// revoked.
    #[schema(required = true)]
    pub health_coverage_reason: Option<CoverageReason>,
    /// True when disconnected in the inventory: scheduled runs stop and Run now is refused.
    pub disconnected: bool,
    /// Null until an operator saves a schedule; no scheduled run starts before an operator enables
    /// it.
    #[schema(required = true)]
    pub schedule: Option<Schedule>,
    /// Null while the schedule is off or the connector is disconnected.
    #[schema(required = true)]
    pub next_run_at: Option<DateTime<Utc>>,
    /// Whether a run currently holds the schedule lease.
    pub running: bool,
    pub permissions: Vec<Permission>,
    pub parameters: ParametersView,
    #[schema(required = true)]
    pub latest_run: Option<Run>,
}

pub type TenableVm = Option<Extension<Arc<Config>>>;

/// The configuration of the member's own workspace; any other workspace sees none.
pub fn configured_for(tenable: &TenableVm, workspace: &str) -> Option<Arc<Config>> {
    tenable
        .as_ref()
        .map(|Extension(config)| config.clone())
        .filter(|config| config.workspace() == workspace)
}

/// The request names the signed-in member; naming any other workspace or member is refused.
fn same_member(member: &Member, workspace: &str, member_id: &str) -> Result<(), AppError> {
    if member.workspace_id != workspace || member.member_id != member_id {
        return Err(errors::forbidden(ErrorCode::PermissionDenied));
    }
    Ok(())
}

fn unread_permissions() -> Vec<Permission> {
    PERMISSION_PURPOSES
        .iter()
        .map(|(permission, purpose)| Permission {
            permission,
            purpose,
            granted: None,
        })
        .collect()
}

#[derive(FromRow)]
struct LatestRunRow {
    trigger: String,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    complete: bool,
    failure: Option<String>,
    scanned_check_id: String,
    sla_check_id: String,
    receipt: Stored<Receipt>,
    vulnerability_batch_id: Option<i64>,
    batch_created_count: Option<i32>,
    batch_updated_count: Option<i32>,
    batch_unchanged_count: Option<i32>,
    batch_closed_as_fixed_count: Option<i32>,
    batch_close_missing_applied: Option<bool>,
}

async fn latest_run_row(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    scope_id: &str,
) -> Result<Option<LatestRunRow>, sqlx::Error> {
    sqlx::query_as::<_, LatestRunRow>(
        "SELECT r.trigger, r.started_at, r.finished_at, r.complete, r.failure,
                r.scanned_check_id, r.sla_check_id, r.receipt,
                r.vulnerability_batch_id,
                b.created_count AS batch_created_count,
                b.updated_count AS batch_updated_count,
                b.unchanged_count AS batch_unchanged_count,
                b.closed_as_fixed_count AS batch_closed_as_fixed_count,
                b.close_missing_applied AS batch_close_missing_applied
         FROM tenable_vm_runs r
         LEFT JOIN vulnerability_import_batches b
           ON b.workspace_id = r.workspace_id AND b.id = r.vulnerability_batch_id
         WHERE r.workspace_id = $1 AND r.scope_id = $2
         ORDER BY r.id DESC
         LIMIT 1",
    )
    .bind(workspace)
    .bind(scope_id)
    .fetch_optional(&mut **tx)
    .await
}

#[derive(FromRow)]
struct ScheduleRow {
    interval_hours: Option<i32>,
    enabled: bool,
    next_due_at: Option<DateTime<Utc>>,
    running: bool,
}

async fn read_connection(
    tx: &mut Transaction<'_, Postgres>,
    config: Option<&Config>,
    member: Member,
) -> Result<Connection, sqlx::Error> {
    let Some(config) = config else {
        return Ok(Connection {
            access: member,
            configured: false,
            deployment: None,
            scope_id: None,
            credential_source: None,
            health: HealthState::NotConfigured,
            health_reason: None,
            health_coverage_reason: None,
            disconnected: false,
            schedule: None,
            next_run_at: None,
            running: false,
            permissions: unread_permissions(),
            parameters: ParametersView::default(),
            latest_run: None,
        });
    };

    let workspace = member.workspace_id.clone();
    let latest_health = health::latest(tx, &workspace, Provider::TenableVm).await?;
    let (health, health_coverage_reason) = match latest_health.state {
        HealthState::NotConfigured => (HealthState::Configured, None),
        recorded => (recorded, latest_health.reason),
    };

    let schedule_row = sqlx::query_as::<_, ScheduleRow>(
        "SELECT interval_hours, enabled, next_due_at,
                COALESCE(lease_until > statement_timestamp(), false) AS running
         FROM tenable_vm_check_schedules
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_optional(&mut **tx)
    .await?;

    let running = schedule_row.as_ref().is_some_and(|row| row.running);
    let next_due = schedule_row
        .as_ref()
        .and_then(|row| row.next_due_at.filter(|_| row.enabled));
    let schedule = schedule_row.and_then(|row| {
        row.interval_hours.map(|interval_hours| Schedule {
            enabled: row.enabled,
            interval_hours,
        })
    });

    let disconnected =
        connector_inventory::collection_state(tx, &workspace, Provider::TenableVm, true).await?
            == CollectionState::Disconnected;

    let rule_settings = RuleSettings::resolve(tx, &workspace).await?;
    let params = rule_settings.parameters();
    let parameters = ParametersView {
        scan_window_days: params.scanned.scan_window_days,
        sla_scan_window_days: params.sla.scan_window_days,
        critical_days: params.sla.critical_days,
        high_days: params.sla.high_days,
        in_scope_assets: params.scanned.in_scope_assets,
        sla_in_scope_assets: params.sla.in_scope_assets,
    };

    let scope_id = config.scope_id();
    let latest = latest_run_row(tx, &workspace, &scope_id).await?;
    let mut permissions = unread_permissions();
    let mut health_reason = None;

    let latest_run = latest.map(|row| {
        let Stored(receipt) = row.receipt;
        let failure: Option<Failure> = row
            .failure
            .and_then(|value| serde_json::from_value(serde_json::Value::String(value)).ok());

        if let Some(perm) = permissions.first_mut() {
            perm.granted = rules::assets_and_vulns_permission_granted(&receipt.inputs, failure);
        }
        if let Some(perm) = permissions.get_mut(1) {
            perm.granted = rules::scans_permission_granted(&receipt.inputs, failure);
        }

        if matches!(health, HealthState::Degraded | HealthState::Revoked) {
            health_reason = receipt.inputs.primary_error().map(|error| {
                rules::source_error_reason(error, &receipt.inputs.missing_permissions)
            });
        }

        let outcome = receipt.overall_outcome();
        let tests = vec![
            TestSummary {
                rule_id: rules::SCANNED_RULE.id,
                title: rules::SCANNED_RULE.title,
                outcome: receipt.scanned.outcome,
                coverage: receipt.scanned.coverage,
                coverage_reasons: receipt.scanned.coverage_reasons.clone(),
                missing_parameters: receipt.scanned.missing_parameters.clone(),
                check_id: row.scanned_check_id.clone(),
            },
            TestSummary {
                rule_id: rules::SLA_RULE.id,
                title: rules::SLA_RULE.title,
                outcome: receipt.sla.outcome,
                coverage: receipt.sla.coverage,
                coverage_reasons: receipt.sla.coverage_reasons.clone(),
                missing_parameters: receipt.sla.missing_parameters.clone(),
                check_id: row.sla_check_id.clone(),
            },
        ];
        let vulnerability_sync = row.vulnerability_batch_id.map(|batch_id| FeedSyncSummary {
            batch_id: Some(batch_id.to_string()),
            created_count: i64::from(row.batch_created_count.unwrap_or(0)),
            updated_count: i64::from(row.batch_updated_count.unwrap_or(0)),
            unchanged_count: i64::from(row.batch_unchanged_count.unwrap_or(0)),
            closed_as_fixed_count: i64::from(row.batch_closed_as_fixed_count.unwrap_or(0)),
            close_missing_applied: row.batch_close_missing_applied.unwrap_or(false),
        });

        Run {
            trigger: if row.trigger == "manual" {
                Trigger::Manual
            } else {
                Trigger::Scheduled
            },
            started_at: row.started_at,
            finished_at: row.finished_at,
            outcome,
            complete: row.complete,
            failure,
            scanned_check_id: row.scanned_check_id,
            sla_check_id: row.sla_check_id,
            tests,
            scanned: receipt.scanned,
            sla: receipt.sla,
            vulnerability_sync,
        }
    });

    Ok(Connection {
        access: member,
        configured: true,
        deployment: Some(config.deployment()),
        scope_id: Some(scope_id),
        credential_source: Some(CREDENTIAL_SOURCE_HINT),
        health,
        health_reason,
        health_coverage_reason,
        disconnected,
        schedule,
        next_run_at: next_due.filter(|_| !disconnected),
        running,
        permissions,
        parameters,
        latest_run,
    })
}

#[utoipa::path(
    get,
    path = "/api/connectors/tenable-vm",
    operation_id = "readTenableVmConnection",
    responses(
        (status = 200, description = "The workspace's Tenable VM connection, required read-only permissions, current test parameters, and latest run assessments", body = Connection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 500, description = "The connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    tenable: TenableVm,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&tenable, &member.workspace_id);
    let connection = read_connection(&mut tx, config.as_deref(), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[utoipa::path(
    post,
    path = "/api/connectors/tenable-vm/runs",
    operation_id = "runTenableVmCheck",
    request_body = OperatorRequest,
    responses(
        (status = 202, description = "The run started; the connection shows it in progress, and its result replaces the latest run when it ends", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Tenable VM connection is configured for this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress (tenable_vm_run_in_progress), the connector is disconnected in the inventory (connector_disconnected), or collection is paused (collection_paused)", body = ApiError),
        (status = 500, description = "The run could not be started", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    tenable: TenableVm,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Connection>), AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&tenable, &member.workspace_id).ok_or_else(errors::not_found)?;
    let deadline = super::deadline();
    let ConnectedFence::Connected(inventory_fence) =
        connector_inventory::lock_connected_fence(
            &mut tx,
            &member.workspace_id,
            Provider::TenableVm,
        )
        .await
        .map_err(errors::database_unavailable)?
    else {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    };
    let claim = super::store::claim_now_with_fence(&mut tx, &member.workspace_id, inventory_fence)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::TenableVmRunInProgress))?;
    let requested_by = member.member_id.clone();
    let connection = read_connection(&mut tx, Some(&config), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let pool = state.pool.clone();
    tokio::spawn(async move {
        super::run_logged(
            &pool,
            &config,
            &claim,
            deadline,
            Trigger::Manual,
            Some(requested_by.as_str()),
        )
        .await;
    });
    Ok((StatusCode::ACCEPTED, Json(connection)))
}

#[utoipa::path(
    post,
    path = "/api/connectors/tenable-vm/schedule",
    operation_id = "scheduleTenableVmCheck",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The schedule is saved; returns the updated connection", body = Connection),
        (status = 400, description = "Invalid request or schedule interval", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Tenable VM connection is configured for this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected in the inventory, so the schedule cannot be turned on (connector_disconnected)", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    tenable: TenableVm,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&tenable, &member.workspace_id).ok_or_else(errors::not_found)?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        connector_inventory::lock_provider(&mut tx, &member.workspace_id, Provider::TenableVm)
            .await
            .map_err(errors::database_unavailable)?;
        connector_inventory::require_connected(
            &mut tx,
            &member.workspace_id,
            Provider::TenableVm,
        )
        .await?;
    }
    sqlx::query(
        "INSERT INTO tenable_vm_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN tenable_vm_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(tenable_vm_check_schedules.next_due_at,
                            statement_timestamp() + make_interval(hours => EXCLUDED.interval_hours))
                 ELSE statement_timestamp()
             END,
             updated_by_member_id = EXCLUDED.updated_by_member_id,
             updated_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(payload.interval_hours)
    .bind(payload.enabled)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        SCHEDULE_CONFIGURED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let connection = read_connection(&mut tx, Some(&config), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}
