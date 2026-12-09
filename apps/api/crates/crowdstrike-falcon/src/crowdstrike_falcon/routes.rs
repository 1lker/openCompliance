//! Operator routes of the CrowdStrike Falcon connection: read its state and latest run, trigger a
//! manual run, and configure its schedule.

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
    errors,
};

/// What each CrowdStrike Falcon read-only API scope allows the connector to read.
/// `Hosts: READ` remains at index 0 as the core host-listing scope.
pub const SCOPE_PURPOSES: [(&str, &str); 6] = [
    (
        rules::HOSTS_SCOPE,
        "List every host in the Falcon tenant with its serial number, hostname, product type, groups, tags, sensor update policy assignment, agent version, reduced functionality mode, and last_seen timestamp.",
    ),
    (
        rules::ALERTS_SCOPE,
        "Query non-closed Falcon alerts and hydrate alert metadata without raw command lines to verify triage SLAs.",
    ),
    (
        rules::ASSETS_SCOPE,
        "List Falcon Discover host discovery entities to verify automated asset discovery recency.",
    ),
    (
        rules::NETWORK_SCANNING_SCOPE,
        "Optional scope to read Falcon Network Scan configurations and scan runs when network scans are required.",
    ),
    (
        rules::SENSOR_UPDATE_POLICIES_SCOPE,
        "Read Falcon sensor update policies to verify sensor uninstall and maintenance protection is enabled.",
    ),
    (
        rules::VULNERABILITIES_SCOPE,
        "List Falcon Spotlight vulnerability evaluations to verify active cloud vulnerability scanning.",
    ),
];

/// Activity event recorded when an operator saves or changes the CrowdStrike Falcon schedule.
pub const SCHEDULE_CONFIGURED: &str = "crowdstrike_falcon_schedule_configured";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CrowdstrikeFalconOperatorRequest)]
pub struct OperatorRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CrowdstrikeFalconScheduleRequest)]
pub struct ScheduleRequest {
    workspace_id: String,
    member_id: String,
    interval_hours: i32,
    enabled: bool,
}

/// The workspace's CrowdStrike Falcon schedule as an operator saved it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CrowdstrikeFalconSchedule)]
pub struct Schedule {
    enabled: bool,
    /// Hours between scheduled runs.
    interval_hours: i32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CrowdstrikeFalconScope)]
pub struct Scope {
    scope: &'static str,
    purpose: &'static str,
    /// Whether the latest run's host listing was allowed under this scope; null before the first
    /// run or when token issuance failed before CrowdStrike answered on scopes.
    #[schema(required = true)]
    granted: Option<bool>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CrowdstrikeFalconRun)]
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
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CrowdstrikeFalconConnection)]
pub struct Connection {
    access: Member,
    /// Whether this workspace has a CrowdStrike Falcon tenant connected in deployment settings.
    configured: bool,
    /// The tenant's CrowdStrike cloud base URL, such as `https://api.crowdstrike.com`.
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
    /// Current operator parameters resolved from the test's settings; null where unset.
    parameters: Parameters,
    #[schema(required = true)]
    latest_run: Option<Run>,
}

pub type CrowdstrikeFalcon = Option<Extension<Arc<Config>>>;

/// The configuration of the member's own workspace; any other workspace sees none.
pub fn configured_for(falcon: &CrowdstrikeFalcon, workspace: &str) -> Option<Arc<Config>> {
    falcon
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
        .map(|(scope, purpose)| Scope {
            scope,
            purpose,
            granted: None,
        })
        .collect()
}

#[allow(clippy::type_complexity)]
async fn latest_receipt(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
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
         FROM crowdstrike_falcon_runs
         WHERE workspace_id = $1 AND base_url = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(base_url)
    .fetch_optional(&mut **tx)
    .await
}

fn scope_granted(error: Option<SourceError>, observed_any: bool) -> Option<bool> {
    match error {
        Some(SourceError::ScopeDenied) => Some(false),
        None => Some(true),
        Some(_) => observed_any.then_some(true),
    }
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
            base_url: None,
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
         FROM crowdstrike_falcon_check_schedules WHERE workspace_id = $1",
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
    let rule_settings = rules::RuleSettings::resolve(tx, &workspace).await?;
    let parameters = Parameters::from_settings(&rule_settings.sensor_coverage);
    let require_network_scans = rule_settings.require_network_scans();
    let latest = latest_receipt(tx, &workspace, config.base_url()).await?;
    let mut scopes = unread_scopes();
    let latest_run = latest.map(
        |(trigger, started_at, finished_at, failure, check_id, Stored(receipt))| {
            let failure: Option<Failure> = failure.and_then(|failure| {
                serde_json::from_value(serde_json::Value::String(failure)).ok()
            });
            if failure.is_none() {
                scopes[0].granted =
                    scope_granted(receipt.inputs.hosts_error, !receipt.inputs.hosts.is_empty());
                if receipt.inputs.multi_rule_collected {
                    scopes[1].granted = scope_granted(
                        receipt.inputs.alerts_error,
                        !receipt.inputs.alerts.is_empty(),
                    );
                    scopes[2].granted = scope_granted(
                        receipt.inputs.discover_hosts_error,
                        !receipt.inputs.discover_hosts.is_empty(),
                    );
                    scopes[3].granted = match receipt.inputs.netscan_error {
                        Some(SourceError::ScopeDenied) if !require_network_scans => None,
                        other => scope_granted(
                            other,
                            !receipt.inputs.netscan_scans.is_empty()
                                || !receipt.inputs.netscan_runs.is_empty(),
                        ),
                    };
                    scopes[4].granted = scope_granted(
                        receipt.inputs.sensor_update_policies_error,
                        !receipt.inputs.sensor_update_policies.is_empty(),
                    );
                    scopes[5].granted = scope_granted(
                        receipt.inputs.spotlight_vulnerabilities_error,
                        !receipt.inputs.spotlight_vulnerabilities.is_empty(),
                    );
                }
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
            }
        },
    );
    Ok(Connection {
        access: member,
        configured: true,
        base_url: Some(config.base_url().to_owned()),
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
    path = "/api/connectors/crowdstrike-falcon",
    operation_id = "readCrowdstrikeFalconConnection",
    responses(
        (status = 200, description = "The workspace's CrowdStrike Falcon connection, scopes, current parameters and latest run", body = Connection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 500, description = "The connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    falcon: CrowdstrikeFalcon,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&falcon, &member.workspace_id);
    let connection = read_connection(&mut tx, config.as_deref(), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[utoipa::path(
    post,
    path = "/api/connectors/crowdstrike-falcon/runs",
    operation_id = "runCrowdstrikeFalconNow",
    request_body = OperatorRequest,
    responses(
        (status = 202, description = "The run started; the connection shows it in progress, and its result replaces the latest run when it ends", body = Connection),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No CrowdStrike Falcon tenant is connected to this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress (crowdstrike_falcon_run_in_progress), or the connector is disconnected in the inventory (connector_disconnected)", body = ApiError),
        (status = 500, description = "The run could not be started", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    falcon: CrowdstrikeFalcon,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Connection>), AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&falcon, &member.workspace_id).ok_or_else(errors::not_found)?;
    let deadline = super::deadline();
    connector_inventory::require_connected(&mut tx, &member.workspace_id, PROVIDER).await?;
    let claim = super::claim_now(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::CrowdstrikeFalconRunInProgress))?;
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
    path = "/api/connectors/crowdstrike-falcon/schedule",
    operation_id = "configureCrowdstrikeFalconSchedule",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The schedule is saved; returns the updated connection", body = Connection),
        (status = 400, description = "Invalid request or schedule interval", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role, member or request origin was refused", body = ApiError),
        (status = 404, description = "No CrowdStrike Falcon tenant is connected to this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected in the inventory, so the schedule cannot be turned on (connector_disconnected)", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    falcon: CrowdstrikeFalcon,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    same_member(&member, &payload.workspace_id, &payload.member_id)?;
    let config = configured_for(&falcon, &member.workspace_id).ok_or_else(errors::not_found)?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        connector_inventory::require_connected(&mut tx, &member.workspace_id, PROVIDER).await?;
    }
    sqlx::query(
        "INSERT INTO crowdstrike_falcon_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, $2, $3, statement_timestamp(), $4)
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours,
             enabled = EXCLUDED.enabled,
             next_due_at = CASE
                 WHEN crowdstrike_falcon_check_schedules.enabled AND EXCLUDED.enabled
                 THEN least(crowdstrike_falcon_check_schedules.next_due_at,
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
