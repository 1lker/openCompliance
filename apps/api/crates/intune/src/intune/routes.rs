//! Operator routes of the Microsoft Intune connection: read status, permissions, parameters, and
//! latest assessments; trigger an on-demand run; and configure the collection schedule.
//!
//! Disconnect and reconnect are managed centrally through `connector_inventory`; while
//! disconnected, on-demand runs and enabling the schedule are refused with `409 Conflict`.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use open_compliance_connectors::microsoft_graph::http_client as graph_client;
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction, types::Json as Stored};
use utoipa::ToSchema;

use super::{
    Config, CredentialSource, Failure, Trigger,
    rules::{
        self, AllParameters, AntimalwarePolicyAssessment, DefenderProtectionAssessment,
        DefenderTamperAssessment, DiskEncryptionAssessment, Outcome, Receipt, RuleSettings,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::{
        Provider,
        health::{self, HealthState},
        schedule::INTERVAL_HOURS,
    },
    connector_inventory::{self, CollectionState, ConnectedFence},
    errors,
};

/// The Activity event recorded when an operator saves or changes the Intune schedule.
pub const SCHEDULE_CONFIGURED: &str = "intune_schedule_configured";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = IntuneOperatorRequest)]
pub struct OperatorRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = IntuneScheduleRequest)]
pub struct ScheduleRequest {
    workspace_id: String,
    member_id: String,
    interval_hours: i32,
    enabled: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = IntuneSchedule)]
pub struct Schedule {
    enabled: bool,
    interval_hours: i32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = IntunePermissionStatus)]
pub struct PermissionStatus {
    permission: &'static str,
    unlocks: &'static str,
    licence: &'static str,
    /// Whether Microsoft Graph accepted this permission on the latest run; null before the first
    /// run or when sign-in failed before Graph answered.
    #[schema(required = true)]
    granted: Option<bool>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = IntuneTestView)]
pub struct TestView {
    rule_id: &'static str,
    title: &'static str,
    permissions: Vec<&'static str>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = IntuneRun)]
pub struct Run {
    trigger: Trigger,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    outcome: Outcome,
    complete: bool,
    #[schema(required = true)]
    failure: Option<Failure>,
    check_id: String,
    disk_encryption: DiskEncryptionAssessment,
    antimalware_policy: AntimalwarePolicyAssessment,
    defender_protection_state: DefenderProtectionAssessment,
    #[schema(required = true)]
    defender_tamper_protection: Option<DefenderTamperAssessment>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = IntuneConnection)]
pub struct Connection {
    access: Member,
    configured: bool,
    #[schema(required = true)]
    tenant_id: Option<String>,
    #[schema(required = true)]
    client_id: Option<String>,
    #[schema(required = true)]
    credential_source: Option<CredentialSource>,
    health: HealthState,
    disconnected: bool,
    #[schema(required = true)]
    schedule: Option<Schedule>,
    #[schema(required = true)]
    next_run_at: Option<DateTime<Utc>>,
    running: bool,
    tests: Vec<TestView>,
    permissions: Vec<PermissionStatus>,
    parameters: AllParameters,
    #[schema(required = true)]
    latest_run: Option<Run>,
}

type Intune = Option<Extension<Arc<Config>>>;

/// The configuration belonging to `workspace`; another workspace sees none.
pub fn configured_for(intune: &Intune, workspace: &str) -> Option<Arc<Config>> {
    intune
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

fn test_views() -> Vec<TestView> {
    rules::RULES
        .iter()
        .map(|rule| TestView {
            rule_id: rule.id,
            title: rule.title,
            permissions: rule.permissions.to_vec(),
        })
        .collect()
}

fn unread_permissions() -> Vec<PermissionStatus> {
    rules::PERMISSIONS
        .iter()
        .map(|item| PermissionStatus {
            permission: item.permission,
            unlocks: item.unlocks,
            licence: item.licence,
            granted: None,
        })
        .collect()
}

#[allow(clippy::type_complexity)]
async fn latest_receipt(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    tenant_id: &str,
) -> Result<
    Option<(
        String,
        DateTime<Utc>,
        DateTime<Utc>,
        bool,
        Option<String>,
        String,
        Stored<Receipt>,
    )>,
    sqlx::Error,
> {
    sqlx::query_as(
        "SELECT trigger, started_at, finished_at, complete, failure, check_id, receipt
         FROM intune_runs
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
            tests: test_views(),
            permissions: unread_permissions(),
            parameters: AllParameters::default(),
            latest_run: None,
        });
    };
    let workspace = member.workspace_id.clone();
    let health = match health::current(tx, &workspace, Provider::Intune).await? {
        HealthState::NotConfigured => HealthState::Configured,
        recorded => recorded,
    };
    let row = sqlx::query_as::<_, (Option<i32>, bool, Option<DateTime<Utc>>, bool)>(
        "SELECT interval_hours, enabled, next_due_at,
                COALESCE(lease_until > statement_timestamp(), false)
         FROM intune_check_schedules WHERE workspace_id = $1",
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
    let disconnected =
        connector_inventory::collection_state(tx, &workspace, Provider::Intune, true).await?
            == CollectionState::Disconnected;
    let settings = RuleSettings::resolve(tx, &workspace).await?;
    let parameters = settings.parameters();
    let latest = latest_receipt(tx, &workspace, config.tenant_id()).await?;
    let mut permissions = unread_permissions();
    let latest_run = latest.map(
        |(trigger, started_at, finished_at, complete, failure, check_id, Stored(receipt))| {
            let failure = failure.as_deref().and_then(Failure::parse);
            if failure.is_none() {
                let granted = rules::granted_permissions(&receipt.inputs);
                for permission in &mut permissions {
                    permission.granted = granted
                        .iter()
                        .find(|(name, _)| *name == permission.permission)
                        .and_then(|(_, granted)| *granted);
                }
            }
            let outcome = receipt.overall_outcome();
            Run {
                trigger: if trigger == "manual" {
                    Trigger::Manual
                } else {
                    Trigger::Scheduled
                },
                started_at,
                finished_at,
                outcome,
                complete,
                failure,
                check_id,
                disk_encryption: receipt.disk_encryption,
                antimalware_policy: receipt.antimalware_policy,
                defender_protection_state: receipt.defender_protection_state,
                defender_tamper_protection: receipt.defender_tamper_protection,
            }
        },
    );
    Ok(Connection {
        access: member,
        configured: true,
        tenant_id: Some(config.tenant_id().to_owned()),
        client_id: Some(config.credentials().client_id().to_owned()),
        credential_source: Some(CredentialSource::from(config.credentials().source())),
        health,
        disconnected,
        schedule,
        next_run_at: next_due.filter(|_| !disconnected),
        running,
        tests: test_views(),
        permissions,
        parameters,
        latest_run,
    })
}

#[utoipa::path(
    get,
    path = "/api/connectors/intune",
    operation_id = "readIntuneConnection",
    responses(
        (status = 200, description = "The workspace's Microsoft Intune connection, required read-only permissions, operator parameters, and latest check results", body = Connection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 500, description = "The connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    intune: Intune,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&intune, &member.workspace_id);
    let connection = read_connection(&mut tx, config.as_deref(), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[utoipa::path(
    post,
    path = "/api/connectors/intune/runs",
    operation_id = "runIntuneChecks",
    request_body = OperatorRequest,
    responses(
        (status = 202, description = "The run started; the connection shows it in progress, and its results replace the latest run when it finishes", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Microsoft Intune tenant is connected to this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress (intune_run_in_progress), or the connector is disconnected in the inventory (connector_disconnected)", body = ApiError),
        (status = 500, description = "The run could not be started", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    intune: Intune,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Connection>), AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&intune, &member.workspace_id).ok_or_else(errors::not_found)?;
    let ConnectedFence::Connected(inventory_fence) =
        connector_inventory::connected_fence(&mut tx, &member.workspace_id, Provider::Intune)
            .await
            .map_err(errors::database_unavailable)?
    else {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    };
    let client = graph_client().map_err(|_| AppError::internal(ErrorCode::ConnectorUnavailable))?;
    let deadline = super::deadline();
    let claim = super::claim_now_with_fence(&mut tx, &member.workspace_id, inventory_fence)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::IntuneRunInProgress))?;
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
            &client,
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
    path = "/api/connectors/intune/schedule",
    operation_id = "scheduleIntuneChecks",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The schedule is saved; the connection with it", body = Connection),
        (status = 400, description = "Invalid request or schedule interval", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Microsoft Intune tenant is connected to this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected in the inventory, so the schedule cannot be turned on (connector_disconnected)", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    intune: Intune,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&intune, &member.workspace_id).ok_or_else(errors::not_found)?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Intune)
            .await?;
    }
    sqlx::query(
        "INSERT INTO intune_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN intune_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(intune_check_schedules.next_due_at,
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
