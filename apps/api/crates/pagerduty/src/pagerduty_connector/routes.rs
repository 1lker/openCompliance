//! Operator routes of the PagerDuty connection: read its state, scopes, and latest run, trigger a
//! manual run (`202 Accepted`), and configure its schedule.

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
    auth::{
        AuthMode, Region, SCOPE_AUDIT_RECORDS, SCOPE_ESCALATION_POLICIES, SCOPE_INCIDENT_REVIEWS,
        SCOPE_INCIDENTS, SCOPE_ONCALLS, SCOPE_SCHEDULES, SCOPE_SERVICES, SCOPE_USERS,
    },
    rules::{
        self, AuditTrailAssessment, IncidentOverviewRow, IncidentTimingsAssessment, Outcome,
        Parameters, PostIncidentReviewsAssessment, Receipt, RuleSettings,
        ServiceCoverageAssessment, SourceError, incident_overview_rows,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::{
        CoverageReason, CoverageState,
        health::{self, HealthState},
        schedule::INTERVAL_HOURS,
    },
    connector_inventory::{self, CollectionState},
    errors,
};

/// Every PagerDuty read-only scope (the six core scopes plus optional plan-gated
/// `incident_reviews.read` and `audit_records.read`), its plain-English purpose, and whether the
/// underlying API feature is gated by PagerDuty plan tier.
pub const SCOPE_PURPOSES: [(&str, &str, bool); 8] = [
    (
        SCOPE_SERVICES,
        "List PagerDuty services and their assigned escalation policies.",
        false,
    ),
    (
        SCOPE_ESCALATION_POLICIES,
        "Read escalation policies to verify each active service targets an on-call schedule.",
        false,
    ),
    (
        SCOPE_SCHEDULES,
        "Read on-call schedules referenced by escalation policies.",
        false,
    ),
    (
        SCOPE_ONCALLS,
        "Verify an active on-call responder is currently on call for each service schedule.",
        false,
    ),
    (
        SCOPE_USERS,
        "Resolve responder names for active on-call assignments.",
        false,
    ),
    (
        SCOPE_INCIDENTS,
        "List incidents and overview log entries to verify acknowledgement and resolution times.",
        false,
    ),
    (
        SCOPE_INCIDENT_REVIEWS,
        "Read post-incident reviews and follow-up action items for resolved major incidents.",
        true,
    ),
    (
        SCOPE_AUDIT_RECORDS,
        "Optional scope to check whether the PagerDuty account audit trail API is available on this plan.",
        true,
    ),
];

/// Activity event recorded when an operator saves or changes the PagerDuty schedule.
pub const SCHEDULE_CONFIGURED: &str = "pagerduty_schedule_configured";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyOperatorRequest)]
pub struct OperatorRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PagerdutyScheduleRequest)]
pub struct ScheduleRequest {
    workspace_id: String,
    member_id: String,
    interval_hours: i32,
    enabled: bool,
}

/// The workspace's PagerDuty schedule as an operator saved it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PagerdutySchedule)]
pub struct Schedule {
    enabled: bool,
    /// Hours between scheduled runs.
    interval_hours: i32,
}

/// Live permission state of one PagerDuty scope observed during the latest run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PagerdutyScopeState)]
pub enum ScopeState {
    Granted,
    Missing,
    PlanGated,
    Unchecked,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PagerdutyScope)]
pub struct Scope {
    pub scope: &'static str,
    pub purpose: &'static str,
    /// Whether the latest run succeeded under this scope; null before the first run, when the
    /// endpoint is plan-gated, or when authentication failed before reading endpoints.
    #[schema(required = true)]
    pub granted: Option<bool>,
    pub state: ScopeState,
    /// True when the underlying PagerDuty feature depends on the account's plan tier.
    pub plan_gated: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PagerdutyTestSummary)]
pub struct TestSummary {
    pub rule_id: &'static str,
    pub title: &'static str,
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    #[schema(required = true)]
    pub check_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PagerdutyRun)]
pub struct Run {
    pub trigger: RunTrigger,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub complete: bool,
    /// Why no credential or OAuth token could be obtained; null when requests reached PagerDuty.
    #[schema(required = true)]
    pub failure: Option<Failure>,
    pub service_coverage_check_id: String,
    #[schema(required = true)]
    pub incident_timings_check_id: Option<String>,
    #[schema(required = true)]
    pub post_incident_reviews_check_id: Option<String>,
    #[schema(required = true)]
    pub audit_trail_check_id: Option<String>,
    pub tests: Vec<TestSummary>,
    pub service_coverage: ServiceCoverageAssessment,
    pub incident_timings: IncidentTimingsAssessment,
    pub post_incident_reviews: PostIncidentReviewsAssessment,
    pub audit_trail: AuditTrailAssessment,
    pub incidents: Vec<IncidentOverviewRow>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PagerdutyConnection)]
pub struct Connection {
    access: Member,
    /// Whether this workspace has a PagerDuty account connected in deployment settings.
    configured: bool,
    #[schema(required = true)]
    region: Option<Region>,
    #[schema(required = true)]
    subdomain: Option<String>,
    #[schema(required = true)]
    auth_mode: Option<AuthMode>,
    #[schema(required = true)]
    target_id: Option<String>,
    /// Static display hint describing where the server reads the credential; never a raw host
    /// filesystem path or secret value.
    #[schema(required = true)]
    credential_source: Option<&'static str>,
    health: HealthState,
    #[schema(required = true)]
    health_reason: Option<CoverageReason>,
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
    parameters: Parameters,
    #[schema(required = true)]
    latest_run: Option<Run>,
}

pub type Pagerduty = Option<Extension<Arc<Config>>>;

/// The configuration of the member's own workspace; any other workspace sees none.
pub fn configured_for(pagerduty: &Pagerduty, workspace: &str) -> Option<Arc<Config>> {
    pagerduty
        .as_ref()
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
        .map(|(scope, purpose, plan_gated)| Scope {
            scope,
            purpose,
            granted: None,
            state: ScopeState::Unchecked,
            plan_gated: *plan_gated,
        })
        .collect()
}

fn apply_source_scope(scope: &mut Scope, error: Option<SourceError>, observed_any: bool) {
    match error {
        None => {
            scope.granted = Some(true);
            scope.state = ScopeState::Granted;
        }
        Some(SourceError::ScopeDenied) => {
            scope.granted = Some(false);
            scope.state = ScopeState::Missing;
        }
        Some(SourceError::PlanNotIncluded) => {
            scope.granted = None;
            scope.state = ScopeState::PlanGated;
        }
        Some(_) => {
            if observed_any {
                scope.granted = Some(true);
                scope.state = ScopeState::Granted;
            } else {
                scope.granted = None;
                scope.state = ScopeState::Unchecked;
            }
        }
    }
}

#[allow(clippy::type_complexity)]
async fn latest_receipt(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    target_id: &str,
) -> Result<
    Option<(
        String,
        DateTime<Utc>,
        DateTime<Utc>,
        bool,
        Option<String>,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Stored<Receipt>,
    )>,
    sqlx::Error,
> {
    sqlx::query_as(
        "SELECT trigger, started_at, finished_at, complete, failure,
                service_coverage_check_id, incident_timings_check_id,
                post_incident_reviews_check_id, audit_trail_check_id, receipt
         FROM pagerduty_runs
         WHERE workspace_id = $1 AND target_id = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(target_id)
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
            region: None,
            subdomain: None,
            auth_mode: None,
            target_id: None,
            credential_source: None,
            health: HealthState::NotConfigured,
            health_reason: None,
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
    let latest_health = health::latest(tx, &workspace, PROVIDER).await?;
    let (health, health_reason) = match latest_health.state {
        HealthState::NotConfigured => (HealthState::Configured, None),
        recorded => (recorded, latest_health.reason),
    };
    let row = sqlx::query_as::<_, (Option<i32>, bool, Option<DateTime<Utc>>, bool)>(
        "SELECT interval_hours, enabled, next_due_at,
                COALESCE(lease_until > statement_timestamp(), false)
         FROM pagerduty_check_schedules WHERE workspace_id = $1",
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
    let rule_settings = RuleSettings::resolve(tx, &workspace).await?;
    let parameters = rule_settings.parameters();
    let target_id = config.target_id();
    let latest = latest_receipt(tx, &workspace, &target_id).await?;
    let mut scopes = unread_scopes();
    let latest_run = latest.map(
        |(
            trigger,
            started_at,
            finished_at,
            complete,
            failure,
            service_coverage_check_id,
            incident_timings_check_id,
            post_incident_reviews_check_id,
            audit_trail_check_id,
            Stored(receipt),
        )| {
            let failure: Option<Failure> = failure.and_then(|failure| {
                serde_json::from_value(serde_json::Value::String(failure)).ok()
            });
            if failure.is_none() {
                apply_source_scope(
                    &mut scopes[0],
                    receipt.inputs.services_error,
                    !receipt.inputs.services.is_empty(),
                );
                apply_source_scope(
                    &mut scopes[1],
                    receipt.inputs.escalation_policies_error,
                    !receipt.inputs.escalation_policies.is_empty(),
                );
                apply_source_scope(
                    &mut scopes[2],
                    receipt.inputs.schedules_error,
                    !receipt.inputs.schedules.is_empty(),
                );
                apply_source_scope(
                    &mut scopes[3],
                    receipt.inputs.oncalls_error,
                    !receipt.inputs.oncalls.is_empty(),
                );
                apply_source_scope(
                    &mut scopes[4],
                    receipt.inputs.users_error,
                    !receipt.inputs.users.is_empty(),
                );
                let incidents_scope_error = match (
                    receipt.inputs.incidents_error,
                    receipt.inputs.incident_logs_error,
                ) {
                    (Some(SourceError::ScopeDenied), _) | (_, Some(SourceError::ScopeDenied)) => {
                        Some(SourceError::ScopeDenied)
                    }
                    (Some(SourceError::PlanNotIncluded), _)
                    | (_, Some(SourceError::PlanNotIncluded)) => Some(SourceError::PlanNotIncluded),
                    (Some(err), _) | (_, Some(err)) => Some(err),
                    (None, None) => None,
                };
                apply_source_scope(
                    &mut scopes[5],
                    incidents_scope_error,
                    receipt.inputs.incidents_error.is_none()
                        || !receipt.inputs.incidents.is_empty(),
                );
                let reviews_scope_error = match (
                    receipt.inputs.reviews_error,
                    receipt.inputs.action_items_error,
                ) {
                    (Some(SourceError::PlanNotIncluded), _)
                    | (_, Some(SourceError::PlanNotIncluded)) => Some(SourceError::PlanNotIncluded),
                    (Some(SourceError::ScopeDenied), _) | (_, Some(SourceError::ScopeDenied)) => {
                        Some(SourceError::ScopeDenied)
                    }
                    (Some(err), _) | (_, Some(err)) => Some(err),
                    (None, None) => None,
                };
                apply_source_scope(
                    &mut scopes[6],
                    reviews_scope_error,
                    receipt.inputs.reviews_error.is_none()
                        || !receipt.inputs.incident_reviews.is_empty()
                        || !receipt.inputs.action_items.is_empty(),
                );
                apply_source_scope(
                    &mut scopes[7],
                    receipt.inputs.audit_records_error,
                    !receipt.inputs.audit_records.is_empty(),
                );
            }
            let service_coverage = receipt.assessments.service_coverage;
            let incident_timings = receipt.assessments.incident_timings;
            let post_incident_reviews = receipt.assessments.post_incident_reviews;
            let audit_trail = receipt.assessments.audit_trail;
            let incidents = incident_overview_rows(
                &incident_timings,
                &post_incident_reviews,
                &receipt.parameters,
                &receipt.inputs,
            );
            let tests = vec![
                TestSummary {
                    rule_id: rules::SERVICE_ONCALL_COVERAGE.id,
                    title: rules::SERVICE_ONCALL_COVERAGE.title,
                    outcome: service_coverage.outcome,
                    coverage: service_coverage.coverage,
                    coverage_reasons: service_coverage.coverage_reasons.clone(),
                    check_id: Some(service_coverage_check_id.clone()),
                },
                TestSummary {
                    rule_id: rules::INCIDENT_TIMINGS.id,
                    title: rules::INCIDENT_TIMINGS.title,
                    outcome: incident_timings.outcome,
                    coverage: incident_timings.coverage,
                    coverage_reasons: incident_timings.coverage_reasons.clone(),
                    check_id: incident_timings_check_id.clone(),
                },
                TestSummary {
                    rule_id: rules::POST_INCIDENT_REVIEWS.id,
                    title: rules::POST_INCIDENT_REVIEWS.title,
                    outcome: post_incident_reviews.outcome,
                    coverage: post_incident_reviews.coverage,
                    coverage_reasons: post_incident_reviews.coverage_reasons.clone(),
                    check_id: post_incident_reviews_check_id.clone(),
                },
                TestSummary {
                    rule_id: rules::AUDIT_TRAIL.id,
                    title: rules::AUDIT_TRAIL.title,
                    outcome: audit_trail.outcome,
                    coverage: audit_trail.coverage,
                    coverage_reasons: audit_trail.coverage_reasons.clone(),
                    check_id: audit_trail_check_id.clone(),
                },
            ];
            Run {
                trigger: if trigger == "manual" {
                    RunTrigger::Manual
                } else {
                    RunTrigger::Scheduled
                },
                started_at,
                finished_at,
                complete,
                failure,
                service_coverage_check_id,
                incident_timings_check_id,
                post_incident_reviews_check_id,
                audit_trail_check_id,
                tests,
                service_coverage,
                incident_timings,
                post_incident_reviews,
                audit_trail,
                incidents,
            }
        },
    );
    Ok(Connection {
        access: member,
        configured: true,
        region: Some(config.region()),
        subdomain: config.subdomain().map(str::to_owned),
        auth_mode: Some(config.auth_mode()),
        target_id: Some(target_id),
        credential_source: Some(config.auth_mode().credential_source_hint()),
        health,
        health_reason,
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
    path = "/api/connectors/pagerduty",
    operation_id = "readPagerdutyConnection",
    responses(
        (status = 200, description = "The workspace's PagerDuty connection, scopes, current parameters and latest run", body = Connection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 500, description = "The connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    pagerduty: Pagerduty,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&pagerduty, &member.workspace_id);
    let connection = read_connection(&mut tx, config.as_deref(), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[utoipa::path(
    post,
    path = "/api/connectors/pagerduty/runs",
    operation_id = "runPagerdutyNow",
    request_body = OperatorRequest,
    responses(
        (status = 202, description = "The run started; the connection shows it in progress, and its result replaces the latest run when it ends", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No PagerDuty account is connected to this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress (pagerduty_run_in_progress), or the connector is disconnected in the inventory (connector_disconnected)", body = ApiError),
        (status = 500, description = "The run could not be started", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    pagerduty: Pagerduty,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Connection>), AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&pagerduty, &member.workspace_id).ok_or_else(errors::not_found)?;
    let deadline = super::deadline();
    connector_inventory::require_connected(&mut tx, &member.workspace_id, PROVIDER).await?;
    let claim = super::claim_now(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::PagerdutyRunInProgress))?;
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
    path = "/api/connectors/pagerduty/schedule",
    operation_id = "configurePagerdutySchedule",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The schedule is saved; returns the updated connection", body = Connection),
        (status = 400, description = "Invalid request or schedule interval", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No PagerDuty account is connected to this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected in the inventory, so the schedule cannot be turned on (connector_disconnected)", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    pagerduty: Pagerduty,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&pagerduty, &member.workspace_id).ok_or_else(errors::not_found)?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        connector_inventory::require_connected(&mut tx, &member.workspace_id, PROVIDER).await?;
    }
    sqlx::query(
        "INSERT INTO pagerduty_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN pagerduty_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(pagerduty_check_schedules.next_due_at,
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
