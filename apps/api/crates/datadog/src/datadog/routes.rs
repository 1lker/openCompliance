//! Operator routes of the Datadog connection: read its state and latest run, trigger a manual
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
    Config, Failure, PROVIDER, RunTrigger,
    rules::{self, Assessment, Outcome, Parameters, Receipt, SourceError},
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

/// What each read-only Datadog RBAC permission allows the connector to read (verified from
/// `https://docs.datadoghq.com/account_management/rbac/permissions.md`, read 2026-12-08).
pub const SCOPE_PURPOSES: [(&str, &str); 4] = [
    (
        rules::PERM_LOGS_READ_CONFIG,
        "Read log index names, filters, Standard and Flex Logs retention days, and daily rate-limit status without reading raw log contents.",
    ),
    (
        rules::PERM_LOGS_READ_ARCHIVES,
        "Read configured log archive destinations (S3, Azure Blob, GCS), queries, and archive delivery health state (WORKING, FAILING, UNKNOWN).",
    ),
    (
        rules::PERM_SECURITY_RULES_READ,
        "List Cloud SIEM security detection rules, enabled states, rule types, and case severities.",
    ),
    (
        rules::PERM_MONITORS_READ,
        "List Datadog alerting monitors (including log, audit, and event alert monitors), active/muted status, and overall alert state.",
    ),
];

/// Activity event recorded when an operator saves or changes the Datadog schedule.
pub const SCHEDULE_CONFIGURED: &str = "datadog_schedule_configured";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DatadogOperatorRequest)]
pub struct OperatorRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DatadogScheduleRequest)]
pub struct ScheduleRequest {
    workspace_id: String,
    member_id: String,
    interval_hours: i32,
    enabled: bool,
}

/// The workspace's Datadog schedule as an operator saved it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = DatadogSchedule)]
pub struct Schedule {
    enabled: bool,
    /// Hours between scheduled runs.
    interval_hours: i32,
}

/// One read-only Datadog permission required by the connector and its observed grant status.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = DatadogPermission)]
pub struct Permission {
    permission: &'static str,
    purpose: &'static str,
    /// Whether the latest run's endpoint call was allowed under this permission; null before the
    /// first run or when authentication, licensing, or network errors prevented checking it.
    #[schema(required = true)]
    granted: Option<bool>,
}

/// Explicit read outcome of one Datadog API endpoint on a recorded run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DatadogEndpointReadStatus)]
pub enum EndpointReadStatus {
    /// The endpoint was read in full without errors or pagination truncation.
    Readable,
    /// Page 0 reported the product is not enabled on this Datadog plan (HTTP 404 or entitlement 403).
    NotLicensed,
    /// A paginated endpoint stopped before its final page (`PaginationGap`).
    Truncated,
    /// The endpoint could not be read (auth failure, missing permission, rate limit, 5xx, or invalid response).
    Unreadable,
}

/// Explicit per-endpoint read statuses for the four Datadog API endpoints read on a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DatadogEndpointStatuses)]
pub struct EndpointStatuses {
    pub indexes: EndpointReadStatus,
    pub archives: EndpointReadStatus,
    pub security_rules: EndpointReadStatus,
    pub monitors: EndpointReadStatus,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = DatadogRun)]
pub struct Run {
    trigger: RunTrigger,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    outcome: Outcome,
    /// Why the run stopped before reading endpoints; null when authentication succeeded.
    #[schema(required = true)]
    failure: Option<Failure>,
    check_id: String,
    endpoint_status: EndpointStatuses,
    assessment: Assessment,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = DatadogConnection)]
pub struct Connection {
    access: Member,
    /// Whether this workspace has a Datadog site connected in deployment settings.
    configured: bool,
    /// The connected Datadog site parameter, such as `datadoghq.com` or `datadoghq.eu`.
    #[schema(required = true)]
    site: Option<String>,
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
    permissions: Vec<Permission>,
    /// Current operator parameters resolved from the test's settings; null where unset.
    parameters: Parameters,
    #[schema(required = true)]
    latest_run: Option<Run>,
}

pub type DatadogConfig = Option<Extension<Arc<Config>>>;

/// The configuration of the member's own workspace; any other workspace sees none.
pub fn configured_for(datadog: &DatadogConfig, workspace: &str) -> Option<Arc<Config>> {
    datadog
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

fn unread_permissions() -> Vec<Permission> {
    SCOPE_PURPOSES
        .iter()
        .map(|(permission, purpose)| Permission {
            permission,
            purpose,
            granted: None,
        })
        .collect()
}

fn permission_granted(error: Option<SourceError>, observed_items: bool) -> Option<bool> {
    match error {
        None => Some(true),
        Some(SourceError::PermissionDenied) => Some(false),
        Some(SourceError::PaginationGap) if observed_items => Some(true),
        Some(_) => None,
    }
}

fn endpoint_read_status(
    run_failed: bool,
    error: Option<SourceError>,
    empty_items: bool,
) -> EndpointReadStatus {
    if run_failed {
        return EndpointReadStatus::Unreadable;
    }
    match error {
        None => EndpointReadStatus::Readable,
        Some(SourceError::PlanNotIncluded) if empty_items => EndpointReadStatus::NotLicensed,
        Some(SourceError::PaginationGap) => EndpointReadStatus::Truncated,
        Some(_) => EndpointReadStatus::Unreadable,
    }
}

#[allow(clippy::type_complexity)]
async fn latest_receipt(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    site: &str,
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
         FROM datadog_runs
         WHERE workspace_id = $1 AND site = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(site)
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
            site: None,
            health: HealthState::NotConfigured,
            disconnected: false,
            schedule: None,
            next_run_at: None,
            running: false,
            permissions: unread_permissions(),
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
         FROM datadog_check_schedules WHERE workspace_id = $1",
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
    let latest = latest_receipt(tx, &workspace, config.site()).await?;
    let mut permissions = unread_permissions();
    let latest_run = latest.map(
        |(trigger, started_at, finished_at, failure, check_id, Stored(receipt))| {
            let failure: Option<Failure> = failure.and_then(|failure| {
                serde_json::from_value(serde_json::Value::String(failure)).ok()
            });
            let run_failed = failure.is_some();
            if !run_failed {
                permissions[0].granted = permission_granted(receipt.inputs.indexes_error, false);
                permissions[1].granted = permission_granted(receipt.inputs.archives_error, false);
                permissions[2].granted = permission_granted(
                    receipt.inputs.security_rules_error,
                    !receipt.inputs.security_rules.is_empty(),
                );
                permissions[3].granted = permission_granted(
                    receipt.inputs.monitors_error,
                    !receipt.inputs.monitors.is_empty(),
                );
            }
            let endpoint_status = EndpointStatuses {
                indexes: endpoint_read_status(
                    run_failed,
                    receipt.inputs.indexes_error,
                    receipt.inputs.indexes.is_empty(),
                ),
                archives: endpoint_read_status(
                    run_failed,
                    receipt.inputs.archives_error,
                    receipt.inputs.archives.is_empty(),
                ),
                security_rules: endpoint_read_status(
                    run_failed,
                    receipt.inputs.security_rules_error,
                    receipt.inputs.security_rules.is_empty(),
                ),
                monitors: endpoint_read_status(
                    run_failed,
                    receipt.inputs.monitors_error,
                    receipt.inputs.monitors.is_empty(),
                ),
            };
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
                endpoint_status,
                assessment: receipt.assessment,
            }
        },
    );
    Ok(Connection {
        access: member,
        configured: true,
        site: Some(config.site().to_owned()),
        health,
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
    path = "/api/connectors/datadog",
    operation_id = "readDatadogConnection",
    responses(
        (status = 200, description = "The workspace's Datadog connection, permissions, current parameters and latest run", body = Connection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 500, description = "The connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    datadog: DatadogConfig,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&datadog, &member.workspace_id);
    let connection = read_connection(&mut tx, config.as_deref(), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[utoipa::path(
    post,
    path = "/api/connectors/datadog/runs",
    operation_id = "runDatadogNow",
    request_body = OperatorRequest,
    responses(
        (status = 202, description = "The run started; the connection shows it in progress, and its result replaces the latest run when it ends", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Datadog site is connected to this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress (datadog_run_in_progress), collection is paused (collection_paused), or the connector is disconnected in the inventory (connector_disconnected)", body = ApiError),
        (status = 500, description = "The run could not be started", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    datadog: DatadogConfig,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Connection>), AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&datadog, &member.workspace_id).ok_or_else(errors::not_found)?;
    let deadline = super::deadline();
    connector_inventory::require_connected(&mut tx, &member.workspace_id, PROVIDER).await?;
    let claim = super::claim_now(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::DatadogRunInProgress))?;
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
    path = "/api/connectors/datadog/schedule",
    operation_id = "configureDatadogSchedule",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The schedule is saved; returns the updated connection", body = Connection),
        (status = 400, description = "Invalid request or schedule interval", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No Datadog site is connected to this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected in the inventory, so the schedule cannot be turned on (connector_disconnected)", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    datadog: DatadogConfig,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&datadog, &member.workspace_id).ok_or_else(errors::not_found)?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        connector_inventory::require_connected(&mut tx, &member.workspace_id, PROVIDER).await?;
    }
    sqlx::query(
        "INSERT INTO datadog_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN datadog_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(datadog_check_schedules.next_due_at,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_read_status_and_permission_granted_cover_all_read_states() {
        for empty_items in [false, true] {
            assert_eq!(
                endpoint_read_status(false, None, empty_items),
                EndpointReadStatus::Readable
            );
            assert_eq!(
                endpoint_read_status(false, Some(SourceError::PaginationGap), empty_items),
                EndpointReadStatus::Truncated
            );
        }

        assert_eq!(
            endpoint_read_status(false, Some(SourceError::PlanNotIncluded), true),
            EndpointReadStatus::NotLicensed
        );
        assert_eq!(
            endpoint_read_status(false, Some(SourceError::PlanNotIncluded), false),
            EndpointReadStatus::Unreadable
        );

        let unreadable_errors = [
            SourceError::Authentication,
            SourceError::PermissionDenied,
            SourceError::ForbiddenAmbiguous,
            SourceError::RateLimited,
            SourceError::Unavailable,
            SourceError::InvalidResponse,
        ];
        for error in unreadable_errors {
            for empty_items in [false, true] {
                assert_eq!(
                    endpoint_read_status(false, Some(error), empty_items),
                    EndpointReadStatus::Unreadable,
                    "error={error:?} empty_items={empty_items}"
                );
            }
        }

        for error in [
            None,
            Some(SourceError::PlanNotIncluded),
            Some(SourceError::PaginationGap),
            Some(SourceError::PermissionDenied),
            Some(SourceError::Unavailable),
        ] {
            for empty_items in [false, true] {
                assert_eq!(
                    endpoint_read_status(true, error, empty_items),
                    EndpointReadStatus::Unreadable,
                    "run_failed=true error={error:?} empty_items={empty_items}"
                );
            }
        }

        assert_eq!(permission_granted(None, false), Some(true));
        assert_eq!(permission_granted(None, true), Some(true));
        assert_eq!(
            permission_granted(Some(SourceError::PermissionDenied), false),
            Some(false)
        );
        assert_eq!(
            permission_granted(Some(SourceError::PermissionDenied), true),
            Some(false)
        );
        assert_eq!(
            permission_granted(Some(SourceError::PaginationGap), true),
            Some(true)
        );
        assert_eq!(
            permission_granted(Some(SourceError::PaginationGap), false),
            None
        );
        for error in [
            SourceError::Authentication,
            SourceError::ForbiddenAmbiguous,
            SourceError::PlanNotIncluded,
            SourceError::RateLimited,
            SourceError::Unavailable,
            SourceError::InvalidResponse,
        ] {
            assert_eq!(permission_granted(Some(error), false), None);
            assert_eq!(permission_granted(Some(error), true), None);
        }
    }
}
