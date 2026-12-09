//! Operator routes of the Jira Cloud + Jira Service Management connection: read its state and
//! latest run, trigger a manual run, and configure its schedule.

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
    AuthMode, Config, Failure, PROVIDER, RunTrigger,
    rules::{
        self, ApprovalFetch, Assessment, ChangelogFetch, Outcome, Parameters, Receipt,
        RemoteLinksFetch, SourceError,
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
};

/// What each read-only Atlassian scope allows the Jira Cloud connector to read.
pub const SCOPE_PURPOSES: [(&str, &str); 3] = [
    (
        rules::WORK_SCOPE,
        "Search issues in configured projects (GET /rest/api/3/search/jql), read status transition history (GET /rest/api/3/issue/{key}/changelog), and read remote pull request links (GET /rest/api/3/issue/{key}/remotelink).",
    ),
    (
        rules::SERVICEDESK_SCOPE,
        "Read Jira Service Management approval records for service_desk projects (GET /rest/servicedeskapi/request/{key}/approval: finalDecision, approvers, createdDate, and completedDate); not requested for other Jira project types.",
    ),
    (
        rules::USER_SCOPE,
        "Read requester and approver account identities (accountId and displayName) on issues, changelogs, and approval records so separation of duties can be verified without ambiguous display names.",
    ),
];

/// Activity event recorded when an operator saves or changes the Jira Cloud schedule.
pub const SCHEDULE_CONFIGURED: &str = "jira_schedule_configured";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JiraOperatorRequest)]
pub struct OperatorRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JiraScheduleRequest)]
pub struct ScheduleRequest {
    workspace_id: String,
    member_id: String,
    interval_hours: i32,
    enabled: bool,
}

/// The workspace's Jira Cloud schedule as an operator saved it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = JiraSchedule)]
pub struct Schedule {
    enabled: bool,
    /// Hours between scheduled runs.
    interval_hours: i32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = JiraScope)]
pub struct Scope {
    scope: &'static str,
    purpose: &'static str,
    /// Whether the latest run observed this scope succeed (`true`), refused (`false`), or did not
    /// exercise it (`null`).
    #[schema(required = true)]
    granted: Option<bool>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = JiraRun)]
pub struct Run {
    trigger: RunTrigger,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    outcome: Outcome,
    /// Why collection failed at token load, authentication, rate-limiting, or transport; null
    /// otherwise.
    #[schema(required = true)]
    failure: Option<Failure>,
    check_id: String,
    assessment: Assessment,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = JiraConnection)]
pub struct Connection {
    access: Member,
    /// Whether this workspace has a Jira Cloud site connected in deployment settings.
    configured: bool,
    /// Canonical lowercase Atlassian Cloud ID UUID.
    #[schema(required = true)]
    cloud_id: Option<String>,
    /// Optional display-only Jira Cloud site URL (`https://<subdomain>.atlassian.net`).
    #[schema(required = true)]
    site_url: Option<String>,
    /// Configured authentication mode (`scoped_api_token` or `oauth_bearer`); null while
    /// unconfigured.
    #[schema(required = true)]
    auth_mode: Option<AuthMode>,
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
    /// Current operator parameters resolved from the test's settings; null where unset.
    parameters: Parameters,
    #[schema(required = true)]
    latest_run: Option<Run>,
}

pub type Jira = Option<Extension<Arc<Config>>>;

/// The configuration of the member's own workspace; any other workspace sees none.
pub fn configured_for(jira: &Jira, workspace: &str) -> Option<Arc<Config>> {
    jira.as_ref()
        .map(|Extension(config)| config.clone())
        .filter(|config| config.workspace() == workspace)
}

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

fn scope_statuses(receipt: &Receipt, failure: Option<Failure>) -> Vec<Scope> {
    let mut scopes = unread_scopes();
    if failure.is_some() || !receipt.inputs.queried {
        return scopes;
    }

    let missing = |name: &str| receipt.inputs.missing_scopes.iter().any(|s| s == name);

    // 0: read:jira-work — check proven-before-missing so an already-proven scope is never
    // reported ungranted.
    let saw_changelog_ok = receipt
        .inputs
        .tickets
        .iter()
        .any(|ticket| matches!(ticket.changelog, ChangelogFetch::Ok { .. }));
    let saw_remote_links_ok = receipt
        .inputs
        .tickets
        .iter()
        .any(|ticket| matches!(ticket.remote_links, RemoteLinksFetch::Ok { .. }));
    let work_proven =
        receipt.inputs.listing_error.is_none() || saw_changelog_ok || saw_remote_links_ok;
    scopes[0].granted = if work_proven {
        Some(true)
    } else if missing(rules::WORK_SCOPE)
        || receipt.inputs.listing_error == Some(SourceError::ScopeDenied)
    {
        Some(false)
    } else {
        None
    };

    // 1: read:servicedesk-request — check proven-before-missing.
    let saw_jsm_ok = receipt
        .inputs
        .tickets
        .iter()
        .any(|ticket| matches!(ticket.approvals, ApprovalFetch::Ok { .. }));
    scopes[1].granted = if saw_jsm_ok {
        Some(true)
    } else if missing(rules::SERVICEDESK_SCOPE) {
        Some(false)
    } else {
        None
    };

    // 2: read:jira-user — include requester, changelog transition authors, and JSM approvers.
    let saw_user_identity = receipt.inputs.tickets.iter().any(|ticket| {
        ticket
            .requester
            .as_ref()
            .is_some_and(|actor| !actor.account_id.trim().is_empty())
            || match &ticket.changelog {
                ChangelogFetch::Ok { transitions } => transitions.iter().any(|transition| {
                    transition
                        .author
                        .as_ref()
                        .is_some_and(|actor| !actor.account_id.trim().is_empty())
                }),
                ChangelogFetch::Error { .. } => false,
            }
            || match &ticket.approvals {
                ApprovalFetch::Ok { records } => records.iter().any(|record| {
                    record.approvers.iter().any(|entry| {
                        entry
                            .actor
                            .as_ref()
                            .is_some_and(|actor| !actor.account_id.trim().is_empty())
                    })
                }),
                _ => false,
            }
    });
    scopes[2].granted = if saw_user_identity {
        Some(true)
    } else if missing(rules::USER_SCOPE) {
        Some(false)
    } else {
        None
    };

    scopes
}

#[allow(clippy::type_complexity)]
async fn latest_receipt(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    cloud_id: &str,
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
         FROM jira_runs
         WHERE workspace_id = $1 AND cloud_id = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(cloud_id)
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
            cloud_id: None,
            site_url: None,
            auth_mode: None,
            health: HealthState::NotConfigured,
            disconnected: false,
            schedule: None,
            next_run_at: None,
            running: false,
            scopes: unread_scopes(),
            parameters: Parameters::default(),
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
         FROM jira_check_schedules WHERE workspace_id = $1",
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
    let latest = latest_receipt(tx, &workspace, config.cloud_id()).await?;
    let mut scopes = unread_scopes();
    let latest_run = latest.map(
        |(trigger, started_at, finished_at, failure, check_id, Stored(receipt))| {
            let failure: Option<Failure> = failure.and_then(|failure| {
                serde_json::from_value(serde_json::Value::String(failure)).ok()
            });
            scopes = scope_statuses(&receipt, failure);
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
            }
        },
    );
    Ok(Connection {
        access: member,
        configured: true,
        cloud_id: Some(config.cloud_id().to_owned()),
        site_url: config.site_url().map(str::to_owned),
        auth_mode: Some(config.auth_mode()),
        health,
        disconnected,
        schedule,
        next_run_at: next_due.filter(|_| !disconnected),
        running,
        scopes,
        parameters,
        latest_run,
    })
}

#[utoipa::path(
    get,
    path = "/api/connectors/jira",
    operation_id = "readJiraConnection",
    responses(
        (status = 200, description = "The workspace's Jira Cloud connection, scopes, current parameters and latest run", body = Connection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 500, description = "The connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    jira: Jira,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&jira, &member.workspace_id);
    let connection = read_connection(&mut tx, config.as_deref(), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[utoipa::path(
    post,
    path = "/api/connectors/jira/runs",
    operation_id = "runJiraNow",
    request_body = OperatorRequest,
    responses(
        (status = 202, description = "The run started; the connection shows it in progress, and its result replaces the latest run when it ends", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Jira Cloud site is connected to this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress (jira_run_in_progress), collection is paused on a restored installation (collection_paused), or the connector is disconnected in the inventory (connector_disconnected)", body = ApiError),
        (status = 500, description = "The run could not be started", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    jira: Jira,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Connection>), AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&jira, &member.workspace_id).ok_or_else(errors::not_found)?;
    let deadline = super::deadline();
    connector_inventory::require_connected(&mut tx, &member.workspace_id, PROVIDER).await?;
    let claim = super::claim_now(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::JiraRunInProgress))?;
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
    path = "/api/connectors/jira/schedule",
    operation_id = "configureJiraSchedule",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The schedule is saved; returns the updated connection", body = Connection),
        (status = 400, description = "Invalid request or schedule interval", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Jira Cloud site is connected to this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected in the inventory, so the schedule cannot be turned on (connector_disconnected)", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    jira: Jira,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&jira, &member.workspace_id).ok_or_else(errors::not_found)?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        connector_inventory::require_connected(&mut tx, &member.workspace_id, PROVIDER).await?;
    }
    sqlx::query(
        "INSERT INTO jira_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN jira_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(jira_check_schedules.next_due_at,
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
