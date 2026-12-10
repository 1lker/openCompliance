//! Operator routes for the Microsoft Defender for Endpoint connection: read connection state and
//! latest run, start an on-demand collection run, and configure the workspace schedule.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction, types::Json as Stored};
use utoipa::ToSchema;

use super::{
    Config, Failure, PROVIDER, RunTrigger,
    auth::CredentialSource,
    rules::{self, Assessment, Outcome, Receipt, Settings},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::{
        health::{self, HealthState},
        schedule::INTERVAL_HOURS,
    },
    connector_inventory::{self, CollectionState},
    errors, test_settings,
};

/// Each strictly read-only WindowsDefenderATP and Microsoft Graph application permission this
/// connector uses and why. Write scopes (`Alert.ReadWrite.All`, `Machine.ReadWrite.All`,
/// `SecurityIncident.ReadWrite.All`) are never requested.
pub const PERMISSION_PURPOSES: [(&str, &str); 5] = [
    (
        rules::MACHINE_READ_ALL_PERMISSION,
        "Lists every machine in Microsoft Defender for Endpoint with its onboarding status, health status, exposure level, device value, tags and last-seen report, plus preview Authenticated Network Device Scan definitions and history (token scope https://api.securitycenter.microsoft.com/.default).",
    ),
    (
        rules::VULNERABILITY_READ_ALL_PERMISSION,
        "Reads per-machine software vulnerability assessment exports (GET /api/machines/SoftwareVulnerabilitiesByMachine) and recent Defender Vulnerability Management CVE updates (GET /api/vulnerabilities) (token scope https://api.securitycenter.microsoft.com/.default).",
    ),
    (
        rules::SECURITY_ALERT_READ_ALL_PERMISSION,
        "Lists unresolved Microsoft Defender for Endpoint security alerts from Microsoft Graph GET /v1.0/security/alerts_v2 strictly as read-only structured metadata (token scope https://graph.microsoft.com/.default).",
    ),
    (
        rules::SECURITY_INCIDENT_READ_ALL_PERMISSION,
        "Lists correlated Microsoft Defender XDR security incidents from Microsoft Graph GET /v1.0/security/incidents with Prefer: include-unknown-enum-members (token scope https://graph.microsoft.com/.default).",
    ),
    (
        rules::THREAT_HUNTING_READ_ALL_PERMISSION,
        "Optional read-only Microsoft Graph advanced hunting telemetry for DeviceInfo and DeviceTvmSoftwareVulnerabilitiesKB (token scope https://graph.microsoft.com/.default). Not required for core checks; an ungranted scope does not degrade connection health.",
    ),
];

/// Activity event recorded when an operator saves or changes the Defender schedule.
pub const SCHEDULE_CONFIGURED: &str = "microsoft_defender_endpoint_schedule_configured";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = MicrosoftDefenderEndpointOperatorRequest)]
pub struct OperatorRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = MicrosoftDefenderEndpointScheduleRequest)]
pub struct ScheduleRequest {
    workspace_id: String,
    member_id: String,
    interval_hours: i32,
    enabled: bool,
}

/// The workspace's Defender schedule as an operator saved it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MicrosoftDefenderEndpointSchedule)]
pub struct Schedule {
    enabled: bool,
    /// Hours between scheduled runs (`1..=168`).
    interval_hours: i32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MicrosoftDefenderEndpointPermission)]
pub struct Permission {
    permission: &'static str,
    purpose: &'static str,
    /// Whether this permission is optional; an ungranted optional permission never degrades
    /// connection health or blocks checks.
    optional: bool,
    /// Whether the latest run was allowed under this permission; null before Defender has answered.
    #[schema(required = true)]
    granted: Option<bool>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MicrosoftDefenderEndpointRun)]
pub struct Run {
    trigger: RunTrigger,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    outcome: Outcome,
    /// Why WindowsDefenderATP token acquisition failed before Defender could be called; null once a token was issued.
    #[schema(required = true)]
    failure: Option<Failure>,
    /// Why Microsoft Graph token acquisition failed before Graph Security endpoints could be called; null once a Graph token was issued or when Graph was not requested.
    #[schema(required = true)]
    graph_failure: Option<Failure>,
    /// Why `GET /api/machines` failed, if it did; null when machines were read cleanly (including when the device roster is missing or incomplete).
    #[schema(required = true)]
    machines_error: Option<rules::SourceError>,
    check_id: String,
    assessment: Assessment,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MicrosoftDefenderEndpointConnection)]
pub struct Connection {
    access: Member,
    /// Whether this workspace has a Microsoft Defender for Endpoint tenant configured.
    configured: bool,
    #[schema(required = true)]
    tenant_id: Option<String>,
    #[schema(required = true)]
    client_id: Option<String>,
    #[schema(required = true)]
    credential_source: Option<CredentialSource>,
    health: HealthState,
    /// True when disconnected in the connector inventory: scheduled runs stop and Run now is
    /// refused until reconnected.
    disconnected: bool,
    /// Null until an operator saves a schedule; no scheduled run starts before enabled.
    #[schema(required = true)]
    schedule: Option<Schedule>,
    /// Null while the schedule is off or the connector is disconnected.
    #[schema(required = true)]
    next_run_at: Option<DateTime<Utc>>,
    /// True while a run currently holds the workspace lease.
    running: bool,
    permissions: Vec<Permission>,
    /// Current resolved settings for the sensor coverage rule.
    settings: Settings,
    #[schema(required = true)]
    latest_run: Option<Run>,
}

pub type Defender = Option<Extension<Arc<Config>>>;

/// Returns the deployment configuration only when it belongs to `workspace`.
pub fn configured_for(defender: &Defender, workspace: &str) -> Option<Arc<Config>> {
    defender
        .as_ref()
        .map(|Extension(config)| config.clone())
        .filter(|config| config.workspace() == workspace)
}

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
            optional: *permission == rules::THREAT_HUNTING_READ_ALL_PERMISSION,
            granted: None,
        })
        .collect()
}

fn is_permission_error(error: Option<rules::SourceError>) -> bool {
    matches!(
        error,
        Some(
            rules::SourceError::ConsentMissing
                | rules::SourceError::PermissionDenied
                | rules::SourceError::WrongAudience
        )
    )
}

fn endpoint_permission_granted(error: Option<rules::SourceError>) -> Option<bool> {
    match error {
        None => Some(true),
        Some(
            rules::SourceError::ConsentMissing
            | rules::SourceError::PermissionDenied
            | rules::SourceError::WrongAudience,
        ) => Some(false),
        Some(_) => None,
    }
}

fn rules_permissions_granted(
    receipt: &Receipt,
    defender_failure: Option<Failure>,
) -> [(&'static str, Option<bool>); 5] {
    let mut machine = rules::permission_granted(&receipt.inputs, defender_failure);
    if let Some(sub) = receipt.asset_discovery.as_ref()
        && sub.settings.require_authenticated_network_scans != Some(false)
    {
        let asset_perm_denied = is_permission_error(sub.inputs.scan_definitions_error)
            || sub
                .inputs
                .scan_definitions
                .iter()
                .any(|def| is_permission_error(def.history_error));
        if asset_perm_denied {
            machine = Some(false);
        }
    }
    let vulnerability = if defender_failure == Some(Failure::ConsentMissing) {
        Some(false)
    } else if defender_failure.is_some() {
        None
    } else {
        receipt.vuln_freshness.as_ref().and_then(|sub| {
            let perm_denied = is_permission_error(sub.inputs.software_vulnerabilities_error)
                || is_permission_error(sub.inputs.vulnerabilities_error);
            if perm_denied {
                Some(false)
            } else if sub.inputs.software_vulnerabilities_error.is_none()
                && sub.inputs.software_vulnerabilities.is_some()
            {
                Some(true)
            } else {
                None
            }
        })
    };
    let security_alert = if receipt.graph_failure == Some(Failure::ConsentMissing) {
        Some(false)
    } else if receipt.graph_failure.is_some() {
        None
    } else {
        receipt
            .alerts_triaged
            .as_ref()
            .and_then(|sub| endpoint_permission_granted(sub.inputs.alerts_error))
    };
    let security_incident = if receipt.graph_failure == Some(Failure::ConsentMissing) {
        Some(false)
    } else if receipt.graph_failure.is_some() {
        None
    } else {
        receipt
            .incidents_handled
            .as_ref()
            .and_then(|sub| endpoint_permission_granted(sub.inputs.incidents_error))
    };
    let threat_hunting = receipt.hunting_permission_granted;
    [
        (rules::MACHINE_READ_ALL_PERMISSION, machine),
        (rules::VULNERABILITY_READ_ALL_PERMISSION, vulnerability),
        (rules::SECURITY_ALERT_READ_ALL_PERMISSION, security_alert),
        (
            rules::SECURITY_INCIDENT_READ_ALL_PERMISSION,
            security_incident,
        ),
        (rules::THREAT_HUNTING_READ_ALL_PERMISSION, threat_hunting),
    ]
}

#[derive(sqlx::FromRow)]
struct LatestRunRow {
    trigger: String,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    failure: Option<String>,
    check_id: String,
    receipt: Stored<Receipt>,
}

async fn latest_receipt(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    tenant_id: &str,
) -> Result<Option<LatestRunRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT trigger, started_at, finished_at, failure, check_id, receipt
         FROM microsoft_defender_endpoint_runs
         WHERE workspace_id = $1 AND tenant_id = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await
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
            tenant_id: None,
            client_id: None,
            credential_source: None,
            health: HealthState::NotConfigured,
            disconnected: false,
            schedule: None,
            next_run_at: None,
            running: false,
            permissions: unread_permissions(),
            settings: Settings::default(),
            latest_run: None,
        });
    };
    let workspace = member.workspace_id.clone();
    let health = match health::current(tx, &workspace, PROVIDER).await? {
        HealthState::NotConfigured => HealthState::Configured,
        recorded => recorded,
    };
    let row = sqlx::query_as::<_, (Option<i32>, bool, Option<DateTime<Utc>>, bool)>(
        "SELECT interval_hours, enabled, next_due_at,
                COALESCE(lease_until > statement_timestamp(), false)
         FROM microsoft_defender_endpoint_check_schedules
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_optional(&mut **tx)
    .await?;
    let running = row.is_some_and(|(_, _, _, running)| running);
    let next_due = row.and_then(|(_, enabled, next, _)| next.filter(|_| enabled));
    let schedule = row.and_then(|(interval_hours, enabled, _, _)| {
        interval_hours.map(|interval_hours| Schedule {
            enabled,
            interval_hours,
        })
    });
    let disconnected = connector_inventory::collection_state(tx, &workspace, PROVIDER, true)
        .await?
        == CollectionState::Disconnected;
    let resolved = test_settings::resolve(tx, &workspace, &rules::PARAMETERS).await?;
    let settings = Settings::from_test_settings(&resolved).unwrap_or_default();
    let latest = latest_receipt(tx, &workspace, config.tenant_id()).await?;
    let mut permissions = unread_permissions();
    let latest_run = latest.map(|row| {
        let Stored(receipt) = row.receipt;
        let failure: Option<Failure> = row
            .failure
            .and_then(|value| serde_json::from_value(serde_json::Value::String(value)).ok());
        let graph_failure = receipt.graph_failure;
        let machines_error = receipt.inputs.machines_error;
        let granted_map = rules_permissions_granted(&receipt, failure);
        for permission in &mut permissions {
            if let Some((_, granted)) = granted_map
                .iter()
                .find(|(name, _)| *name == permission.permission)
            {
                permission.granted = *granted;
            }
        }
        Run {
            trigger: if row.trigger == "manual" {
                RunTrigger::Manual
            } else {
                RunTrigger::Scheduled
            },
            started_at: row.started_at,
            finished_at: row.finished_at,
            outcome: receipt.assessment.outcome,
            failure,
            graph_failure,
            machines_error,
            check_id: row.check_id,
            assessment: receipt.assessment,
        }
    });
    Ok(Connection {
        access: member,
        configured: true,
        tenant_id: Some(config.tenant_id().to_owned()),
        client_id: Some(config.client_id().to_owned()),
        credential_source: Some(config.credential_source()),
        health,
        disconnected,
        schedule,
        next_run_at: next_due.filter(|_| !disconnected),
        running,
        permissions,
        settings,
        latest_run,
    })
}

#[utoipa::path(
    get,
    path = "/api/connectors/microsoft-defender-endpoint",
    operation_id = "readMicrosoftDefenderEndpointConnection",
    responses(
        (status = 200, description = "The workspace's Microsoft Defender for Endpoint connection, required permissions, current settings, and latest sensor-coverage run", body = Connection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 500, description = "The connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    defender: Defender,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&defender, &member.workspace_id);
    let connection = read_connection(&mut tx, config.as_deref(), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[utoipa::path(
    post,
    path = "/api/connectors/microsoft-defender-endpoint/runs",
    operation_id = "runMicrosoftDefenderEndpointNow",
    request_body = OperatorRequest,
    responses(
        (status = 202, description = "The run started; the connection shows it in progress, and its result replaces the latest run when it finishes", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Microsoft Defender for Endpoint tenant is connected to this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress (microsoft_defender_endpoint_run_in_progress), or the connector is disconnected in the inventory (connector_disconnected)", body = ApiError),
        (status = 500, description = "The run could not be started", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    defender: Defender,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Connection>), AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&defender, &member.workspace_id).ok_or_else(errors::not_found)?;
    let deadline = super::deadline();
    connector_inventory::require_connected(&mut tx, &member.workspace_id, PROVIDER).await?;
    let claim = super::claim_now(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::MicrosoftDefenderEndpointRunInProgress))?;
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
            RunTrigger::Manual,
            Some(requested_by.as_str()),
        )
        .await;
    });
    Ok((StatusCode::ACCEPTED, Json(connection)))
}

#[utoipa::path(
    post,
    path = "/api/connectors/microsoft-defender-endpoint/schedule",
    operation_id = "configureMicrosoftDefenderEndpointSchedule",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The schedule is saved; returns the updated connection", body = Connection),
        (status = 400, description = "Invalid request or schedule interval", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Microsoft Defender for Endpoint tenant is connected to this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected in the inventory, so the schedule cannot be turned on (connector_disconnected)", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    defender: Defender,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&defender, &member.workspace_id).ok_or_else(errors::not_found)?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        connector_inventory::require_connected(&mut tx, &member.workspace_id, PROVIDER).await?;
    }
    sqlx::query(
        "INSERT INTO microsoft_defender_endpoint_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN microsoft_defender_endpoint_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(
                     microsoft_defender_endpoint_check_schedules.next_due_at,
                     statement_timestamp() + make_interval(hours => EXCLUDED.interval_hours)
                 )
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
