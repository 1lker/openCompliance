//! Operator routes for the Snowflake connector: read configuration, required roles with reasons,
//! latest run evidence, trigger an immediate collection (`202 Accepted`), and configure schedule.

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
    model::{
        PRIVILEGE_WAREHOUSE_USAGE, ROLE_GOVERNANCE_VIEWER, ROLE_OBJECT_VIEWER,
        ROLE_SECURITY_VIEWER, SourceError,
    },
    rules::{
        self, AdminHolder, EvaluatedUser, LEAVER_GRACE_DAYS, MAX_ROSTER_AGE_DAYS, Outcome, Receipt,
        RuleSettings,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::{
        CoverageReason, CoverageState, Provider,
        health::{self, HealthState},
        leavers as shared_leavers,
        schedule::INTERVAL_HOURS,
    },
    connector_inventory::{self, CollectionState, ConnectedFence},
    errors,
};

/// Static non-secret display hint; never exposes host paths, private keys, or JWTs.
pub(crate) const CREDENTIAL_SOURCE_HINT: &str = "Snowflake RSA key-pair PEM file (KEYPAIR_JWT)";

/// Narrowest read-only Snowflake database roles and warehouse privilege with their exact reasons.
pub(crate) const PERMISSION_PURPOSES: [(&str, &str); 4] = [
    (
        ROLE_SECURITY_VIEWER,
        "Read SNOWFLAKE.ACCOUNT_USAGE.USERS, GRANTS_TO_USERS, and LOGIN_HISTORY to verify MFA, disabled state, roles, and last login.",
    ),
    (
        ROLE_GOVERNANCE_VIEWER,
        "Verify Snowflake governance viewer role membership alongside ACCOUNT_USAGE security views without touching customer tables.",
    ),
    (
        ROLE_OBJECT_VIEWER,
        "Verify Snowflake object metadata viewer role membership without granting SELECT on customer tables.",
    ),
    (
        PRIVILEGE_WAREHOUSE_USAGE,
        "Execute read-only ACCOUNT_USAGE SQL API statements on the configured Snowflake warehouse without reading customer tables.",
    ),
];

/// Setup text listing each required Snowflake role and privilege with its reason.
pub(crate) const SETUP_GUIDE_TEXT: &str = "Create a custom read-only Snowflake role (e.g. OPEN_COMPLIANCE_READER) with an RSA key-pair service user (`TYPE = SERVICE`) and grant ONLY: \
1) `SNOWFLAKE.SECURITY_VIEWER` (read ACCOUNT_USAGE.USERS, GRANTS_TO_USERS, LOGIN_HISTORY for MFA, disabled state, last login, and role grants), \
2) `SNOWFLAKE.GOVERNANCE_VIEWER` (read governance metadata views without customer table access), \
3) `SNOWFLAKE.OBJECT_VIEWER` (read account object metadata views without customer table access), and \
4) `USAGE ON WAREHOUSE <warehouse>` (execute SQL API metadata queries). Do not grant table SELECT or ACCOUNTADMIN.";

/// Activity event recorded when an operator configures the Snowflake schedule.
pub const SCHEDULE_CONFIGURED: &str = "snowflake_schedule_configured";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SnowflakeOperatorRequest)]
pub struct OperatorRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SnowflakeScheduleRequest)]
pub struct ScheduleRequest {
    workspace_id: String,
    member_id: String,
    interval_hours: i32,
    enabled: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SnowflakeSchedule)]
pub struct Schedule {
    pub enabled: bool,
    pub interval_hours: i32,
}

/// Required Snowflake database role or privilege, why it is needed, and whether the latest run held it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SnowflakePermission)]
pub struct Permission {
    pub permission: &'static str,
    pub purpose: &'static str,
    #[schema(required = true)]
    pub granted: Option<bool>,
}

/// Per-rule summary shown in the latest run's Tests table.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SnowflakeTestSummary)]
pub struct TestSummary {
    pub rule_id: &'static str,
    pub title: &'static str,
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub check_id: String,
}

/// Current operator test parameters for Snowflake checks.
#[derive(Clone, Debug, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SnowflakeParametersView)]
pub struct ParametersView {
    #[schema(required = true)]
    pub leaver_grace_days: Option<u32>,
    #[schema(required = true)]
    pub max_roster_age_days: Option<u32>,
}

/// Latest recorded Snowflake collection run, evidence per user, admin role holders, and checks.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SnowflakeRun)]
pub struct Run {
    pub trigger: Trigger,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub outcome: Outcome,
    pub complete: bool,
    #[schema(required = true)]
    pub failure: Option<Failure>,
    pub mfa_check_id: String,
    pub leavers_check_id: String,
    pub total_users: usize,
    pub active_human_users: usize,
    pub mfa_or_sso_users: usize,
    pub failing_users: usize,
    pub admin_holders: Vec<AdminHolder>,
    pub users: Vec<EvaluatedUser>,
    pub missing_roles: Vec<String>,
    pub unreadable_views: Vec<String>,
    pub plan_limited_views: Vec<String>,
    pub tests: Vec<TestSummary>,
}

/// Full connection response for `GET /api/connectors/snowflake` and POST mutations.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SnowflakeConnection)]
pub struct Connection {
    pub access: Member,
    pub configured: bool,
    #[schema(required = true)]
    pub account: Option<String>,
    #[schema(required = true)]
    pub user: Option<String>,
    #[schema(required = true)]
    pub role: Option<String>,
    #[schema(required = true)]
    pub warehouse: Option<String>,
    #[schema(required = true)]
    pub credential_source: Option<&'static str>,
    pub setup_guide: &'static str,
    pub health: HealthState,
    #[schema(required = true)]
    pub health_reason: Option<String>,
    #[schema(required = true)]
    pub health_coverage_reason: Option<CoverageReason>,
    pub disconnected: bool,
    #[schema(required = true)]
    pub schedule: Option<Schedule>,
    #[schema(required = true)]
    pub next_run_at: Option<DateTime<Utc>>,
    pub running: bool,
    pub permissions: Vec<Permission>,
    pub parameters: ParametersView,
    #[schema(required = true)]
    pub latest_run: Option<Run>,
}

pub type Snowflake = Option<Extension<Arc<Config>>>;

pub fn configured_for(snowflake: &Snowflake, workspace: &str) -> Option<Arc<Config>> {
    snowflake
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
    mfa_check_id: String,
    leavers_check_id: String,
    receipt: Stored<Receipt>,
}

#[derive(FromRow)]
struct ScheduleRow {
    interval_hours: Option<i32>,
    enabled: bool,
    next_due_at: Option<DateTime<Utc>>,
    running: bool,
}

async fn latest_run_row(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    account: &str,
) -> Result<Option<LatestRunRow>, sqlx::Error> {
    sqlx::query_as::<_, LatestRunRow>(
        "SELECT trigger, started_at, finished_at, complete, failure,
                mfa_check_id, leavers_check_id, receipt
         FROM snowflake_runs
         WHERE workspace_id = $1 AND account = $2
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(workspace)
    .bind(account)
    .fetch_optional(&mut **tx)
    .await
}

fn health_reason_text(receipt: &Receipt, failure: Option<Failure>) -> Option<String> {
    if let Some(fail) = failure {
        return Some(
            match fail {
                Failure::KeyUnreadable => "Snowflake RSA private key file could not be read.",
                Failure::AuthenticationFailed => {
                    "Snowflake rejected the KEYPAIR_JWT authentication token."
                }
                Failure::RateLimited => {
                    "Snowflake SQL API rate-limited requests beyond the retry budget."
                }
                Failure::Unavailable => "Snowflake SQL API could not be reached.",
            }
            .to_owned(),
        );
    }
    let c = &receipt.inputs.collection;
    if !c.missing_roles.is_empty() {
        return Some(format!(
            "Missing required Snowflake role(s) or privilege: {}",
            c.missing_roles.join(", ")
        ));
    }
    if !c.plan_limited_views.is_empty() {
        return Some(format!(
            "Snowflake edition/plan lacks required view(s): {}",
            c.plan_limited_views.join(", ")
        ));
    }
    if !c.unreadable_views.is_empty() {
        return Some(format!(
            "Unreadable Snowflake view(s): {}",
            c.unreadable_views.join(", ")
        ));
    }
    let err = c
        .role_check_error
        .or(c.users_error)
        .or(c.grants_error)
        .or(c.login_history_error);
    err.map(|e| match e {
        SourceError::Authentication => "Snowflake authentication failed.".to_owned(),
        SourceError::MissingPermission => "Snowflake permission denied.".to_owned(),
        SourceError::OutOfLicence => "Snowflake plan lacks required view.".to_owned(),
        SourceError::RateLimit => "Snowflake SQL API rate-limited.".to_owned(),
        SourceError::PageLimit => "Snowflake partition count exceeded page limit.".to_owned(),
        SourceError::ResponseTooLarge => "Snowflake response exceeded size cap.".to_owned(),
        SourceError::SourceUnavailable => "Snowflake SQL API statement failed.".to_owned(),
    })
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
            account: None,
            user: None,
            role: None,
            warehouse: None,
            credential_source: None,
            setup_guide: SETUP_GUIDE_TEXT,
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
    let latest_health = health::latest(tx, &workspace, Provider::Snowflake).await?;
    let (health, health_coverage_reason) = match latest_health.state {
        HealthState::NotConfigured => (HealthState::Configured, None),
        recorded => (recorded, latest_health.reason),
    };

    let schedule_row = sqlx::query_as::<_, ScheduleRow>(
        "SELECT interval_hours, enabled, next_due_at,
                COALESCE(lease_until > statement_timestamp(), false) AS running
         FROM snowflake_check_schedules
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
        connector_inventory::collection_state(tx, &workspace, Provider::Snowflake, true).await?
            == CollectionState::Disconnected;

    let rule_settings = RuleSettings::resolve(tx, &workspace).await?;
    let parameters = ParametersView {
        leaver_grace_days: shared_leavers::grace_days(&rule_settings.leavers),
        max_roster_age_days: shared_leavers::max_roster_age_days(&rule_settings.leavers),
    };

    let latest = latest_run_row(tx, &workspace, config.account()).await?;
    let mut permissions = unread_permissions();
    let mut health_reason = None;

    let latest_run = latest.map(|row| {
        let Stored(receipt) = row.receipt;
        let failure: Option<Failure> = row
            .failure
            .and_then(|value| serde_json::from_value(serde_json::Value::String(value)).ok());

        let c = &receipt.inputs.collection;
        if let Some(perm) = permissions.first_mut() {
            perm.granted = c.role_check.security_viewer;
        }
        if let Some(perm) = permissions.get_mut(1) {
            perm.granted = c.role_check.governance_viewer;
        }
        if let Some(perm) = permissions.get_mut(2) {
            perm.granted = c.role_check.object_viewer;
        }
        if let Some(perm) = permissions.get_mut(3) {
            perm.granted = if c
                .missing_roles
                .iter()
                .any(|r| r == PRIVILEGE_WAREHOUSE_USAGE)
            {
                Some(false)
            } else if c.role_check.security_viewer.is_some()
                || c.role_check.governance_viewer.is_some()
                || c.role_check.object_viewer.is_some()
            {
                Some(true)
            } else {
                None
            };
        }

        if matches!(health, HealthState::Degraded | HealthState::Revoked) {
            health_reason = health_reason_text(&receipt, failure);
        }

        let outcome = receipt.overall_outcome();
        let tests = vec![
            TestSummary {
                rule_id: rules::MFA_RULE.id,
                title: rules::MFA_RULE.title,
                outcome: receipt.mfa_assessment.outcome,
                coverage: receipt.mfa_assessment.coverage,
                coverage_reasons: receipt.mfa_assessment.coverage_reasons.clone(),
                missing_parameters: Vec::new(),
                check_id: row.mfa_check_id.clone(),
            },
            TestSummary {
                rule_id: rules::LEAVERS_RULE.id,
                title: rules::LEAVERS_RULE.title,
                outcome: receipt.leavers_assessment.outcome,
                coverage: receipt.leavers_assessment.coverage,
                coverage_reasons: receipt.leavers_assessment.coverage_reasons.clone(),
                missing_parameters: receipt
                    .leavers_assessment
                    .blocking_settings
                    .iter()
                    .map(|k| {
                        if k == LEAVER_GRACE_DAYS.key {
                            LEAVER_GRACE_DAYS.label.to_owned()
                        } else if k == MAX_ROSTER_AGE_DAYS.key {
                            MAX_ROSTER_AGE_DAYS.label.to_owned()
                        } else {
                            k.clone()
                        }
                    })
                    .collect(),
                check_id: row.leavers_check_id.clone(),
            },
        ];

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
            mfa_check_id: row.mfa_check_id,
            leavers_check_id: row.leavers_check_id,
            total_users: receipt.mfa_assessment.total_users,
            active_human_users: receipt.mfa_assessment.active_human_users,
            mfa_or_sso_users: receipt.mfa_assessment.mfa_or_sso_users,
            failing_users: receipt.mfa_assessment.failing_users,
            admin_holders: receipt.mfa_assessment.admin_holders,
            users: receipt.mfa_assessment.evaluated_users,
            missing_roles: receipt.inputs.collection.missing_roles,
            unreadable_views: receipt.inputs.collection.unreadable_views,
            plan_limited_views: receipt.inputs.collection.plan_limited_views,
            tests,
        }
    });

    Ok(Connection {
        access: member,
        configured: true,
        account: Some(config.account().to_owned()),
        user: Some(config.user().to_owned()),
        role: Some(config.role().to_owned()),
        warehouse: Some(config.warehouse().to_owned()),
        credential_source: Some(CREDENTIAL_SOURCE_HINT),
        setup_guide: SETUP_GUIDE_TEXT,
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
    path = "/api/connectors/snowflake",
    operation_id = "readSnowflakeConnection",
    responses(
        (status = 200, description = "The workspace's Snowflake connection, required read-only roles with reasons, current test parameters, and latest run evidence", body = Connection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 500, description = "The connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    snowflake: Snowflake,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&snowflake, &member.workspace_id);
    let connection = read_connection(&mut tx, config.as_deref(), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[utoipa::path(
    post,
    path = "/api/connectors/snowflake/runs",
    operation_id = "runSnowflakeCheck",
    request_body = OperatorRequest,
    responses(
        (status = 202, description = "The run started; the connection shows it in progress, and its result replaces the latest run when it ends", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Snowflake connection is configured for this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress (snowflake_run_in_progress), the connector is disconnected in the inventory (connector_disconnected), or collection is paused (collection_paused)", body = ApiError),
        (status = 500, description = "The run could not be started", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    snowflake: Snowflake,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Connection>), AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&snowflake, &member.workspace_id).ok_or_else(errors::not_found)?;
    let deadline = super::deadline();
    let ConnectedFence::Connected(inventory_fence) = connector_inventory::lock_connected_fence(
        &mut tx,
        &member.workspace_id,
        Provider::Snowflake,
    )
    .await
    .map_err(errors::database_unavailable)?
    else {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    };
    let claim = super::store::claim_now_with_fence(&mut tx, &member.workspace_id, inventory_fence)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::SnowflakeRunInProgress))?;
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
    path = "/api/connectors/snowflake/schedule",
    operation_id = "scheduleSnowflakeCheck",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The schedule is saved; returns the updated connection", body = Connection),
        (status = 400, description = "Invalid request or schedule interval", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Snowflake connection is configured for this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected in the inventory, so the schedule cannot be turned on (connector_disconnected)", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    snowflake: Snowflake,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&snowflake, &member.workspace_id).ok_or_else(errors::not_found)?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        connector_inventory::lock_provider(&mut tx, &member.workspace_id, Provider::Snowflake)
            .await
            .map_err(errors::database_unavailable)?;
        connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Snowflake)
            .await?;
    }
    sqlx::query(
        "INSERT INTO snowflake_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN snowflake_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(snowflake_check_schedules.next_due_at,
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
