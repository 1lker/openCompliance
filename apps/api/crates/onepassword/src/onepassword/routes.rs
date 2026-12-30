//! Operator routes of the 1Password connection: read its state and latest run, trigger a manual
//! run, and configure its schedule.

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
    Config, Connector, Failure, PROVIDER, RunTrigger,
    rules::{
        self, Assessment, MfaAssessment, MfaParameters, Outcome, Parameters, Receipt, SourceError,
    },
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
    token_account::{self, TokenAccount, configured_for},
};

/// What each 1Password OAuth scope allows the connector to read.
pub const SCOPE_PURPOSES: [(&str, &str); 2] = [
    (
        rules::USERS_SCOPE,
        "List active and suspended 1Password users to match active workforce enrolment, leaver suspension, unmatched accounts, and active-account MFA status.",
    ),
    (
        rules::AUDIT_EVENTS_SCOPE,
        "Read 1Password audit events (120-day lookback) to judge unremediated MFA-disable events and record sign-in metadata; no vault item contents or secrets are read or stored.",
    ),
];

/// Activity event recorded when an operator saves or changes the 1Password schedule.
pub const SCHEDULE_CONFIGURED: &str = "onepassword_schedule_configured";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OnepasswordOperatorRequest)]
pub struct OperatorRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OnepasswordScheduleRequest)]
pub struct ScheduleRequest {
    workspace_id: String,
    member_id: String,
    interval_hours: i32,
    enabled: bool,
}

/// The workspace's 1Password schedule as an operator saved it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = OnepasswordSchedule)]
pub struct Schedule {
    enabled: bool,
    /// Hours between scheduled runs.
    interval_hours: i32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = OnepasswordScope)]
pub struct Scope {
    scope: &'static str,
    purpose: &'static str,
    /// Whether the latest run proved this scope granted or missing; null before the first run,
    /// when token issuance failed, or when an unrelated error left scope status unknown.
    #[schema(required = true)]
    granted: Option<bool>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = OnepasswordRun)]
pub struct Run {
    trigger: RunTrigger,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    outcome: Outcome,
    /// Why no token was obtained; null when a token was issued.
    #[schema(required = true)]
    failure: Option<Failure>,
    check_id: String,
    assessment: Assessment,
    /// Recorded check ID for `onepassword-mfa-not-disabled@1`, or null for legacy `@1` runs.
    #[schema(required = true)]
    mfa_check_id: Option<String>,
    /// Full assessment for `onepassword-mfa-not-disabled@1`, or null for legacy `@1` runs.
    #[schema(required = true)]
    mfa_assessment: Option<MfaAssessment>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = OnepasswordConnection)]
pub struct Connection {
    access: Member,
    /// Whether this workspace has a 1Password account connected: in the deployment settings or, on a
    /// server that hosts several workspaces, with the account ID, address and API client it saved.
    configured: bool,
    /// The 26-character 1Password Account ID.
    #[schema(required = true)]
    account_id: Option<String>,
    /// The 1Password regional HTTPS API base URL (for example `https://api.1password.com`).
    #[schema(required = true)]
    base_url: Option<String>,
    health: HealthState,
    /// True when disconnected on the Connectors screen: scheduled runs stop and Run now is refused.
    disconnected: bool,
    /// Null until an operator saves a schedule; no scheduled run starts before an operator enables
    /// it.
    #[schema(required = true)]
    schedule: Option<Schedule>,
    /// Null while the schedule is off or the connector is disconnected.
    #[schema(required = true)]
    next_run_at: Option<DateTime<Utc>>,
    /// Whether a run currently holds the schedule lease.
    running: bool,
    scopes: Vec<Scope>,
    /// Current operator parameters resolved from `onepassword-enrolment-and-leavers` settings; null where unset.
    parameters: Parameters,
    /// Current operator parameters resolved from `onepassword-mfa-not-disabled` settings; null where unset.
    mfa_parameters: MfaParameters,
    #[schema(required = true)]
    latest_run: Option<Run>,
}

pub type Onepassword = Option<Extension<Arc<Connector>>>;

/// The request body must name the signed-in member; naming any other workspace or member is
/// refused.
fn same_member(member: &Member, workspace: &str, member_id: &str) -> Result<(), AppError> {
    if member.workspace_id != workspace || member.member_id != member_id {
        return Err(errors::forbidden(ErrorCode::PermissionDenied));
    }
    Ok(())
}

fn unread_scopes() -> Vec<Scope> {
    SCOPE_PURPOSES
        .iter()
        .map(|(scope, purpose)| Scope {
            scope,
            purpose,
            granted: None,
        })
        .collect()
}

fn scope_granted(
    error: Option<SourceError>,
    token_scopes: Option<&[String]>,
    scope: &str,
) -> Option<bool> {
    match error {
        Some(SourceError::ScopeDenied) => Some(false),
        Some(SourceError::Authentication | SourceError::AccountMismatch) => None,
        None => Some(true),
        Some(_) => token_scopes
            .is_some_and(|scopes| scopes.iter().any(|item| item == scope))
            .then_some(true),
    }
}

#[allow(clippy::type_complexity)]
async fn latest_receipt(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    account_id: &str,
    base_url: &str,
) -> Result<
    Option<(
        String,
        DateTime<Utc>,
        DateTime<Utc>,
        Option<String>,
        String,
        Stored<Receipt>,
    )>,
    sqlx::Error,
> {
    sqlx::query_as(
        "SELECT trigger, started_at, finished_at, failure, check_id, receipt
         FROM onepassword_runs
         WHERE workspace_id = $1 AND account_id = $2 AND base_url = $3
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(account_id)
    .bind(base_url)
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
            account_id: None,
            base_url: None,
            health: HealthState::NotConfigured,
            disconnected: false,
            schedule: None,
            next_run_at: None,
            running: false,
            scopes: unread_scopes(),
            parameters: Parameters::default(),
            mfa_parameters: MfaParameters::default(),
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
         FROM onepassword_check_schedules WHERE workspace_id = $1",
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
    let settings = test_settings::resolve(tx, &workspace, &rules::PARAMETERS).await?;
    let parameters = Parameters::from_settings(&settings);
    let mfa_settings = test_settings::resolve(tx, &workspace, &rules::MFA_PARAMETERS).await?;
    let mfa_parameters = MfaParameters::from_settings(&mfa_settings);
    let latest = latest_receipt(tx, &workspace, config.target(), config.base_url()).await?;
    let mut scopes = unread_scopes();
    let latest_run = latest.map(
        |(trigger, started_at, finished_at, failure, check_id, Stored(receipt))| {
            let failure: Option<Failure> = failure.and_then(|failure| {
                serde_json::from_value(serde_json::Value::String(failure)).ok()
            });
            if failure.is_none() {
                let token_scopes = receipt.inputs.token_scopes.as_deref();
                scopes[0].granted =
                    scope_granted(receipt.inputs.users_error, token_scopes, rules::USERS_SCOPE);
                scopes[1].granted = scope_granted(
                    receipt.inputs.audit_events_error,
                    token_scopes,
                    rules::AUDIT_EVENTS_SCOPE,
                );
            }
            Run {
                trigger: if trigger == "manual" {
                    RunTrigger::Manual
                } else {
                    RunTrigger::Scheduled
                },
                started_at,
                finished_at,
                outcome: receipt.assessment.outcome,
                failure,
                check_id,
                assessment: receipt.assessment,
                mfa_check_id: receipt.mfa_check_id,
                mfa_assessment: receipt.mfa_assessment,
            }
        },
    );
    Ok(Connection {
        access: member,
        configured: true,
        account_id: Some(config.target().to_owned()),
        base_url: Some(config.base_url().to_owned()),
        health,
        disconnected,
        schedule,
        next_run_at: next_due.filter(|_| !disconnected),
        running,
        scopes,
        parameters,
        mfa_parameters,
        latest_run,
    })
}

#[utoipa::path(
    get,
    path = "/api/connectors/onepassword",
    operation_id = "readOnepasswordConnection",
    responses(
        (status = 200, description = "The workspace's 1Password connection, scopes, current parameters and latest run", body = Connection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 500, description = "The connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    onepassword: Onepassword,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&onepassword, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let connection = read_connection(&mut tx, config.as_deref(), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[utoipa::path(
    post,
    path = "/api/connectors/onepassword/runs",
    operation_id = "runOnepasswordNow",
    request_body = OperatorRequest,
    responses(
        (status = 202, description = "The run started; the connection shows it in progress, and its result replaces the latest run when it ends", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No 1Password account is connected to this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress (onepassword_run_in_progress), the connector is disconnected in the inventory (connector_disconnected), or collection is paused (collection_paused)", body = ApiError),
        (status = 500, description = "The run could not be started", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    onepassword: Onepassword,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Connection>), AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&onepassword, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    let deadline = super::deadline();
    connector_inventory::require_connected(&mut tx, &member.workspace_id, PROVIDER).await?;
    let claim = token_account::claim_now::<Config>(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::OnepasswordRunInProgress))?;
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
    path = "/api/connectors/onepassword/schedule",
    operation_id = "configureOnepasswordSchedule",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The schedule is saved; returns the updated connection", body = Connection),
        (status = 400, description = "Invalid request or schedule interval", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No 1Password account is connected to this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected in the inventory, so the schedule cannot be turned on (connector_disconnected)", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    onepassword: Onepassword,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&onepassword, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        connector_inventory::require_connected(&mut tx, &member.workspace_id, PROVIDER).await?;
    }
    sqlx::query(
        "INSERT INTO onepassword_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN onepassword_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(onepassword_check_schedules.next_due_at,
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
