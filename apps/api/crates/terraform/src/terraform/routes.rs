//! Operator routes of the Terraform connection: read its state and latest run, run its checks
//! now, and set its schedule.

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
    Config, Failure, Trigger,
    rules::{self, Assessment, Outcome, Parameters, Receipt},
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

/// Each Terraform credential the connector uses and why.
pub const PERMISSION_PURPOSES: [(&str, &str); 2] = [
    (
        rules::WORKSPACE_PERMISSION,
        "List workspaces with their apply settings, and projects. Give the token's team custom access: runs Read, variables and state No access.",
    ),
    (
        rules::MEMBER_PERMISSION,
        "Read the organization's sign-in policy, and the visible teams with their members. Every team has this; set the owners team to Visible.",
    ),
];

/// The activity event an operator's schedule change records.
pub const SCHEDULE_CONFIGURED: &str = "terraform_schedule_configured";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TerraformOperatorRequest)]
pub struct OperatorRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TerraformScheduleRequest)]
pub struct ScheduleRequest {
    workspace_id: String,
    member_id: String,
    interval_hours: i32,
    enabled: bool,
}

/// The workspace's schedule as an operator saved it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TerraformSchedule)]
pub struct Schedule {
    enabled: bool,
    /// Hours between scheduled runs.
    interval_hours: i32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TerraformPermission)]
pub struct Permission {
    permission: &'static str,
    purpose: &'static str,
    /// Whether the latest run was allowed under the permission; null before the first run, or when
    /// the run could not tell.
    #[schema(required = true)]
    granted: Option<bool>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TerraformRun)]
pub struct Run {
    trigger: Trigger,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    outcome: Outcome,
    /// Why the run failed before reading endpoints; null when the token was accepted.
    #[schema(required = true)]
    failure: Option<Failure>,
    results: Vec<RunResult>,
}
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as=TerraformRunResult)]
pub struct RunResult {
    check_id: String,
    assessment: Assessment,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TerraformConnection)]
pub struct Connection {
    access: Member,
    /// Whether this workspace has a Terraform organization configured.
    configured: bool,
    /// The Terraform organization the connection reads, as host and name.
    #[schema(required = true)]
    target: Option<String>,
    health: HealthState,
    /// Human-readable reason when `health` is degraded or revoked; null otherwise.
    #[schema(required = true)]
    health_reason: Option<String>,
    /// True when the connector was disconnected in the inventory: scheduled runs stop and Run now
    /// is refused until it is reconnected.
    disconnected: bool,
    /// Null until an operator saves a schedule; no scheduled run starts before an operator
    /// enables it.
    #[schema(required = true)]
    schedule: Option<Schedule>,
    /// Null while the schedule is off or the connector is disconnected.
    #[schema(required = true)]
    next_run_at: Option<DateTime<Utc>>,
    /// Whether a run is currently in progress.
    running: bool,
    permissions: Vec<Permission>,
    parameters: Parameters,
    /// What the latest run read of the organization itself; null before a run read it.
    #[schema(required = true)]
    organization: Option<OrganizationFacts>,
    #[schema(required = true)]
    latest_run: Option<Run>,
}

/// The organization as the latest run read it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TerraformOrganization)]
pub struct OrganizationFacts {
    /// Whether SAML single sign-on is on; null when Terraform did not say.
    #[schema(required = true)]
    sso_enabled: Option<bool>,
    /// How many workspaces the token's team can see; null when they were not all read.
    #[schema(required = true)]
    visible_workspaces: Option<usize>,
}

type Terraform = Option<Extension<Arc<Config>>>;

/// The configuration of the member's own workspace; any other workspace sees none.
pub fn configured_for(terraform: &Terraform, workspace: &str) -> Option<Arc<Config>> {
    terraform
        .as_ref()
        .map(|Extension(config)| config.clone())
        .filter(|config| config.workspace() == workspace)
}

/// The request names the signed-in member; one naming anyone else is refused.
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

#[allow(clippy::type_complexity)]
async fn latest_receipt(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    target: &str,
) -> Result<
    Option<(
        String,
        DateTime<Utc>,
        DateTime<Utc>,
        Option<String>,
        Vec<String>,
        Stored<Receipt>,
    )>,
    sqlx::Error,
> {
    sqlx::query_as(
        "SELECT trigger, started_at, finished_at, failure, check_ids, receipt
         FROM terraform_runs WHERE workspace_id = $1 AND target = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(target)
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
            target: None,
            health: HealthState::NotConfigured,
            health_reason: None,
            disconnected: false,
            schedule: None,
            next_run_at: None,
            running: false,
            permissions: unread_permissions(),
            parameters: Parameters::default(),
            organization: None,
            latest_run: None,
        });
    };
    let workspace = member.workspace_id.clone();
    let health = match health::current(tx, &workspace, Provider::Terraform).await? {
        HealthState::NotConfigured => HealthState::Configured,
        recorded => recorded,
    };
    let row = sqlx::query_as::<_, (Option<i32>, bool, Option<DateTime<Utc>>, bool)>(
        "SELECT interval_hours, enabled, next_due_at,
                COALESCE(lease_until > statement_timestamp(), false)
         FROM terraform_check_schedules WHERE workspace_id = $1",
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
        connector_inventory::collection_state(tx, &workspace, Provider::Terraform, true).await?
            == CollectionState::Disconnected;
    let settings = rules::resolve(tx, &workspace).await?;
    let parameters = Parameters::from_settings(&settings);
    let latest = latest_receipt(tx, &workspace, config.target()).await?;
    let mut permissions = unread_permissions();
    let mut health_reason = None;
    let mut organization = None;
    let latest_run = latest.map(
        |(trigger, started_at, finished_at, failure, check_ids, Stored(receipt))| {
            let failure: Option<Failure> = failure.and_then(|failure| {
                serde_json::from_value(serde_json::Value::String(failure)).ok()
            });
            if failure.is_none() {
                for (permission, granted) in permissions
                    .iter_mut()
                    .zip(rules::permissions_granted(&receipt.inputs))
                {
                    permission.granted = granted;
                }
            }
            let data = &receipt.inputs.data;
            organization = data
                .organization
                .as_ref()
                .ok()
                .map(|read| OrganizationFacts {
                    sso_enabled: read.sso,
                    visible_workspaces: data
                        .workspaces
                        .error
                        .is_none()
                        .then_some(data.workspaces.items.len()),
                });
            if matches!(health, HealthState::Degraded | HealthState::Revoked) {
                health_reason = rules::primary_source_error(&receipt.inputs)
                    .map(rules::source_error_reason)
                    .or_else(|| rules::hidden_part(&receipt.inputs).map(str::to_owned));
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
                failure,
                results: check_ids
                    .into_iter()
                    .zip(receipt.replay().into_iter().flatten())
                    .map(|(check_id, assessment)| RunResult {
                        check_id,
                        assessment,
                    })
                    .collect(),
            }
        },
    );
    Ok(Connection {
        access: member,
        configured: true,
        target: Some(config.target().to_owned()),
        health,
        health_reason,
        disconnected,
        schedule,
        next_run_at: next_due.filter(|_| !disconnected),
        running,
        permissions,
        parameters,
        organization,
        latest_run,
    })
}

#[utoipa::path(
    get,
    path = "/api/connectors/terraform",
    operation_id = "readTerraformConnection",
    responses(
        (status = 200, description = "The workspace's Terraform connection, required permissions, current check parameters, the organization, and latest run assessment", body = Connection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 500, description = "The connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    terraform: Terraform,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&terraform, &member.workspace_id);
    let connection = read_connection(&mut tx, config.as_deref(), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[utoipa::path(
    post,
    path = "/api/connectors/terraform/runs",
    operation_id = "runTerraformCheck",
    request_body = OperatorRequest,
    responses(
        (status = 202, description = "The run started; the connection shows it in progress, and its result replaces the latest run when it ends", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Terraform organization is connected to this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress (terraform_run_in_progress), or the connector is disconnected in the inventory (connector_disconnected)", body = ApiError),
        (status = 500, description = "The run could not be started", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    terraform: Terraform,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Connection>), AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&terraform, &member.workspace_id).ok_or_else(errors::not_found)?;
    let deadline = super::deadline();
    let ConnectedFence::Connected(inventory_fence) = connector_inventory::lock_connected_fence(
        &mut tx,
        &member.workspace_id,
        Provider::Terraform,
    )
    .await
    .map_err(errors::database_unavailable)?
    else {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    };
    let claim = super::store::claim_now_with_fence(&mut tx, &member.workspace_id, inventory_fence)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::TerraformRunInProgress))?;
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
    path = "/api/connectors/terraform/schedule",
    operation_id = "scheduleTerraformCheck",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The schedule is saved; the connection with it", body = Connection),
        (status = 400, description = "Invalid request or schedule interval", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Terraform organization is connected to this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected in the inventory, so the schedule cannot be turned on (connector_disconnected)", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    terraform: Terraform,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&terraform, &member.workspace_id).ok_or_else(errors::not_found)?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        connector_inventory::lock_provider(&mut tx, &member.workspace_id, Provider::Terraform)
            .await
            .map_err(errors::database_unavailable)?;
        connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Terraform)
            .await?;
    }
    sqlx::query(
        "INSERT INTO terraform_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN terraform_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(terraform_check_schedules.next_due_at,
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
