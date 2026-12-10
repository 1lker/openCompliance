//! The Microsoft Entra ID connection for operators: what is connected, the latest result with
//! the outcome per account, Run now and the schedule.

use std::{collections::BTreeSet, sync::Arc};

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;

use super::{
    Config,
    auth::{AuthError, CredentialSource},
    roster::{self, Decision, Entry},
    rules::{self, Evidence, Permission},
    schedule, valid_guid,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    admin_roster,
    checks::CheckStatus,
    connector_contract::{
        CoverageReason, CoverageState, Provider,
        health::{self, HealthState},
        identity_evidence::{Difference, DifferenceKind},
        schedule::INTERVAL_HOURS,
    },
    errors,
};

pub use crate::admin_roster::Change;

/// The activity event an operator's schedule change records.
pub const SCHEDULE_CONFIGURED: &str = "entra_schedule_configured";

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = EntraRun)]
pub(crate) struct RunView {
    started_at: DateTime<Utc>,
    #[schema(required = true)]
    finished_at: Option<DateTime<Utc>>,
    /// Whether every part of the tenant was read in full. Empty while running.
    #[schema(required = true)]
    complete: Option<bool>,
    /// The coverage of the check the run stored. Empty while running and when it stored none.
    #[schema(required = true)]
    coverage: Option<CoverageState>,
    /// Why the run got no token, if it got none.
    #[schema(required = true)]
    sign_in_failure: Option<AuthError>,
    /// True when an operator chose Run now.
    requested: bool,
    /// True while the run is unfinished and its lease has not expired.
    running: bool,
}

/// The workspace's schedule as an operator saved it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = EntraSchedule)]
pub(crate) struct ScheduleView {
    enabled: bool,
    interval_hours: i32,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = EntraScheduleRequest)]
pub struct ScheduleRequest {
    interval_hours: i32,
    enabled: bool,
}

/// A roster decision for one account.
#[allow(dead_code)]
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraRosterChange)]
enum EntraRosterChangeSchema {
    Expected,
    Excluded,
    Removed,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = EntraRosterRequest)]
pub struct RosterRequest {
    #[schema(value_type = EntraRosterChangeSchema)]
    change: Change,
    /// Required for an exclusion.
    #[serde(default)]
    reason: Option<String>,
    /// The last day an exclusion covers, today or later. Required for an exclusion.
    #[serde(default)]
    expires_on: Option<NaiveDate>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = EntraTest)]
pub(crate) struct TestView {
    rule_id: &'static str,
    title: &'static str,
}

/// The latest recorded result and the evidence per account it was decided on.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = EntraResult)]
pub(crate) struct ResultView {
    result: CheckStatus,
    coverage: CoverageState,
    coverage_reasons: Vec<CoverageReason>,
    checked_at: DateTime<Utc>,
    check_id: String,
    #[schema(required = true)]
    evidence: Option<Evidence>,
}

/// The connection as the operator sees it. When the connector is not configured for this
/// workspace only `configured: false`, the test and the permissions are returned.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = EntraConnection)]
pub struct Connection {
    access: Member,
    configured: bool,
    test: TestView,
    /// Every application permission the rule reads with, the fact it unlocks and its licence.
    permissions: Vec<Permission>,
    /// How far registration details can lag behind a change, as Microsoft documents it.
    registration_lag_hours: i32,
    #[schema(required = true)]
    tenant_id: Option<String>,
    #[schema(required = true)]
    client_id: Option<String>,
    #[schema(required = true)]
    credential_source: Option<CredentialSource>,
    /// How many accounts are confirmed in the administrator roster.
    selected_accounts: usize,
    /// Null until an operator saves a schedule; no scheduled run starts before that.
    #[schema(required = true)]
    schedule: Option<ScheduleView>,
    health: HealthState,
    /// True when the connector was disconnected on the Connectors screen.
    disconnected: bool,
    #[schema(required = true)]
    last_run: Option<RunView>,
    #[schema(required = true)]
    next_run_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    result: Option<ResultView>,
    roster: Vec<Entry>,
}

#[derive(FromRow)]
struct RunRow {
    started_at: DateTime<Utc>,
    finished_at: Option<DateTime<Utc>>,
    complete: Option<bool>,
    coverage: Option<String>,
    sign_in_failure: Option<String>,
    requested: bool,
    running: bool,
}

#[derive(FromRow)]
struct ResultRow {
    result: CheckStatus,
    coverage: String,
    coverage_reasons: Vec<String>,
    checked_at: DateTime<Utc>,
    check_id: String,
}

fn test() -> TestView {
    TestView {
        rule_id: rules::RULE.id,
        title: rules::RULE.title,
    }
}

pub fn configured_for(
    config: Option<Extension<Arc<Config>>>,
    workspace: &str,
) -> Option<Arc<Config>> {
    config
        .map(|Extension(config)| config)
        .filter(|config| config.workspace == workspace)
}

async fn disconnected(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM connector_inventory
                        WHERE workspace_id = $1 AND provider = $2 AND disconnected_at IS NOT NULL)",
    )
    .bind(workspace)
    .bind(Provider::Entra.as_str())
    .fetch_one(connection)
    .await
}

#[utoipa::path(
    get,
    path = "/api/connectors/entra",
    operation_id = "getEntraConnection",
    responses(
        (status = 200, description = "The Microsoft Entra ID connection and the latest result with the outcome per selected account", body = Connection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 404, description = "The public demo has no Microsoft Entra ID connection", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Some(config) = configured_for(config, &member.workspace_id) else {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(Connection {
            access: member,
            configured: false,
            test: test(),
            permissions: rules::PERMISSIONS.to_vec(),
            registration_lag_hours: rules::REGISTRATION_LAG_HOURS,
            tenant_id: None,
            client_id: None,
            credential_source: None,
            selected_accounts: 0,
            schedule: None,
            health: HealthState::NotConfigured,
            disconnected: false,
            last_run: None,
            next_run_at: None,
            result: None,
            roster: Vec::new(),
        }));
    };
    let connection = describe(&mut tx, member, &config)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

/// Reconciles stored run evidence differences with the workspace's current roster:
/// - For pre-PR stored runs that predated the persisted `differences` field, derives open
///   differences uniformly against `roster` as of `as_of`.
/// - For all runs, ensures any guest or service principal still marked `Expected` in `roster`
///   surfaces as a `Removed` difference so it never reads as confirmed or selected.
fn reconcile_evidence_differences(
    evidence: &mut Evidence,
    missing_differences: bool,
    roster: &[Entry],
    as_of: DateTime<Utc>,
) {
    let non_member_ids: BTreeSet<&str> = evidence
        .other_holders
        .iter()
        .filter(|holder| {
            matches!(
                holder.kind,
                rules::HolderKind::Guest | rules::HolderKind::ServicePrincipal
            )
        })
        .map(|holder| holder.object_id.as_str())
        .collect();
    if missing_differences {
        let expected_ids: BTreeSet<&str> = roster
            .iter()
            .filter(|entry| entry.decision == Decision::Expected)
            .map(|entry| entry.object_id.as_str())
            .collect();
        let active_excluded_ids: BTreeSet<&str> = roster
            .iter()
            .filter(|entry| {
                entry.decision == Decision::Excluded
                    && entry.expires_on.is_some_and(|expires_on| {
                        admin_roster::is_exclusion_in_force(expires_on, as_of)
                    })
                    && !expected_ids.contains(entry.object_id.as_str())
            })
            .map(|entry| entry.object_id.as_str())
            .collect();
        let observed_members = evidence
            .accounts
            .iter()
            .filter(|account| !account.roles.is_empty())
            .map(|account| account.object_id.as_str())
            .chain(
                evidence
                    .other_holders
                    .iter()
                    .filter(|holder| {
                        matches!(
                            holder.kind,
                            rules::HolderKind::NotSelected | rules::HolderKind::Excluded
                        ) && !holder.roles.is_empty()
                    })
                    .map(|holder| holder.object_id.as_str()),
            );
        let mut diffs = admin_roster::timed_differences(
            expected_ids.iter().copied(),
            &active_excluded_ids,
            observed_members,
            false,
        );
        let no_role_ids: BTreeSet<&str> = evidence
            .accounts
            .iter()
            .filter(|account| account.excluded == Some(rules::Exclusion::NoRole))
            .map(|account| account.object_id.as_str())
            .collect();
        diffs.extend(
            expected_ids
                .iter()
                .copied()
                .filter(|id| no_role_ids.contains(id) || non_member_ids.contains(id))
                .map(|id| Difference {
                    user_id: id.to_owned(),
                    kind: DifferenceKind::Removed,
                }),
        );
        admin_roster::sort_and_dedup_differences(&mut diffs);
        evidence.differences = diffs;
    } else {
        let non_member_expected: Vec<Difference> = roster
            .iter()
            .filter(|entry| {
                entry.decision == Decision::Expected
                    && non_member_ids.contains(entry.object_id.as_str())
            })
            .map(|entry| Difference {
                user_id: entry.object_id.clone(),
                kind: DifferenceKind::Removed,
            })
            .collect();
        if !non_member_expected.is_empty() {
            evidence.differences.extend(non_member_expected);
            admin_roster::sort_and_dedup_differences(&mut evidence.differences);
        }
    }
}

/// The configured connection of the member's workspace, read in the caller's transaction.
async fn describe(
    tx: &mut sqlx::PgConnection,
    member: Member,
    config: &Config,
) -> Result<Connection, sqlx::Error> {
    let workspace = &member.workspace_id;
    let last_run = sqlx::query_as::<_, RunRow>(
        "SELECT run.started_at, run.finished_at, run.complete, record.coverage,
                run.sign_in_failure, run.requested_by_member_id IS NOT NULL AS requested,
                run.finished_at IS NULL AND run.lease_expires_at > statement_timestamp() AS running
         FROM entra_runs run
         LEFT JOIN connector_check_records record
           ON (record.workspace_id, record.check_id) = (run.workspace_id, run.check_id)
         WHERE run.workspace_id = $1 AND run.tenant_id = $2 ORDER BY run.id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(&config.tenant_id)
    .fetch_optional(&mut *tx)
    .await?;
    let disconnected = disconnected(&mut *tx, workspace).await?;
    let saved = schedule::read(&mut *tx, workspace).await?;
    let next_run_at = if disconnected {
        None
    } else {
        schedule::next_run_at(&mut *tx, config).await?
    };
    let health = match health::current(&mut *tx, workspace, Provider::Entra).await? {
        HealthState::NotConfigured => HealthState::Configured,
        recorded => recorded,
    };
    let row = sqlx::query_as::<_, ResultRow>(
        "SELECT checks.status AS result, record.coverage, record.coverage_reasons,
                checks.checked_at, record.check_id
         FROM connector_check_records record
         JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
         WHERE record.workspace_id = $1 AND record.provider = $2 AND record.target_id = $3
           AND record.rule_id = $4
         ORDER BY checks.checked_at DESC, record.check_id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(Provider::Entra.as_str())
    .bind(&config.tenant_id)
    .bind(rules::RULE.id)
    .fetch_optional(&mut *tx)
    .await?;
    // The evidence the shown check was decided on, from the run that stored it.
    let stored_evidence = match &row {
        Some(row) => sqlx::query_scalar::<_, serde_json::Value>(
            "SELECT evidence FROM entra_runs
             WHERE workspace_id = $1 AND tenant_id = $2 AND check_id = $3
             ORDER BY id DESC LIMIT 1",
        )
        .bind(workspace)
        .bind(&config.tenant_id)
        .bind(&row.check_id)
        .fetch_optional(&mut *tx)
        .await?
        .and_then(|raw| {
            let missing_differences = raw.get("differences").is_none();
            serde_json::from_value::<Evidence>(raw)
                .ok()
                .map(|evidence| (evidence, missing_differences))
        }),
        None => None,
    };
    let roster = roster::entries(&mut *tx, workspace).await?;
    let non_member_ids: BTreeSet<&str> = stored_evidence
        .as_ref()
        .map(|(evidence, _)| {
            evidence
                .other_holders
                .iter()
                .filter(|holder| {
                    matches!(
                        holder.kind,
                        rules::HolderKind::Guest | rules::HolderKind::ServicePrincipal
                    )
                })
                .map(|holder| holder.object_id.as_str())
                .collect()
        })
        .unwrap_or_default();
    let selected_accounts = roster
        .iter()
        .filter(|entry| {
            entry.decision == Decision::Expected
                && !non_member_ids.contains(entry.object_id.as_str())
        })
        .count();
    let evidence = stored_evidence.map(|(mut evidence, missing_differences)| {
        reconcile_evidence_differences(&mut evidence, missing_differences, &roster, Utc::now());
        evidence
    });
    Ok(Connection {
        access: member,
        configured: true,
        test: test(),
        permissions: rules::PERMISSIONS.to_vec(),
        registration_lag_hours: rules::REGISTRATION_LAG_HOURS,
        tenant_id: Some(config.tenant_id.clone()),
        client_id: Some(config.credentials.client_id().to_owned()),
        credential_source: Some(config.credentials.source()),
        selected_accounts,
        schedule: saved.map(|(enabled, interval_hours)| ScheduleView {
            enabled,
            interval_hours,
        }),
        health,
        disconnected,
        last_run: last_run.map(|run| RunView {
            started_at: run.started_at,
            finished_at: run.finished_at,
            complete: run.complete,
            coverage: run.coverage.as_deref().and_then(CoverageState::parse),
            sign_in_failure: run.sign_in_failure.as_deref().and_then(AuthError::parse),
            requested: run.requested,
            running: run.running,
        }),
        next_run_at,
        result: row.map(|row| ResultView {
            result: row.result,
            coverage: CoverageState::parse(&row.coverage).unwrap_or(CoverageState::Unknown),
            coverage_reasons: row
                .coverage_reasons
                .iter()
                .filter_map(|reason| CoverageReason::parse(reason))
                .collect(),
            checked_at: row.checked_at,
            check_id: row.check_id,
            evidence,
        }),
        roster,
    })
}

#[utoipa::path(
    put,
    path = "/api/connectors/entra/schedule",
    operation_id = "configureEntraSchedule",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The schedule was saved; the connection with it", body = Connection),
        (status = 400, description = "Invalid interval", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Cross-origin request refused", body = ApiError),
        (status = 404, description = "The connector is not configured for this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(config, &member.workspace_id).ok_or_else(errors::not_found)?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        crate::connector_inventory::require_connected(
            &mut tx,
            &member.workspace_id,
            Provider::Entra,
        )
        .await?;
    }
    schedule::save(
        &mut tx,
        &member.workspace_id,
        payload.interval_hours,
        payload.enabled,
        &member.member_id,
    )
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
    let connection = describe(&mut tx, member, &config)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = EntraRunStarted)]
pub struct RunStarted {
    access: Member,
    run_id: String,
}

#[utoipa::path(
    post,
    path = "/api/connectors/entra/runs",
    operation_id = "runEntraTest",
    responses(
        (status = 202, description = "The run started; its result appears on the connection when it finishes", body = RunStarted),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Cross-origin request refused", body = ApiError),
        (status = 404, description = "The connector is not configured for this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress, or the connector is disconnected", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<RunStarted>), AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Some(config) = configured_for(config, &member.workspace_id) else {
        return Err(errors::not_found());
    };
    crate::connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Entra)
        .await?;
    let client =
        schedule::client().map_err(|_| AppError::internal(ErrorCode::ConnectorUnavailable))?;
    let claim = schedule::claim_requested(&mut tx, &config, &member.member_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::EntraRunInProgress))?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let run_id = claim.id.to_string();
    let pool = state.pool.clone();
    tokio::spawn(async move { schedule::execute_logged(&pool, &config, &client, &claim).await });
    Ok((
        StatusCode::ACCEPTED,
        Json(RunStarted {
            access: member,
            run_id,
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/api/connectors/entra/roster/{objectId}",
    operation_id = "decideEntraRoster",
    params(("objectId" = String, Path, description = "The Microsoft Entra object ID (GUID) of the account")),
    request_body = RosterRequest,
    responses(
        (status = 200, description = "The decision is recorded; the next run evaluates the roster as it now stands", body = Connection),
        (status = 400, description = "Invalid object ID, reason or expiry", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Role or request origin was refused", body = ApiError),
        (status = 404, description = "The connector is not configured for this workspace", body = ApiError),
        (status = 409, description = "The account has no roster entry to remove", body = ApiError),
        (status = 500, description = "The decision could not be recorded", body = ApiError)
    )
)]
pub async fn decide(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    Path(object_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RosterRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(config, &member.workspace_id).ok_or_else(errors::not_found)?;
    let Json(payload) = payload.map_err(|rejection| {
        if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
            AppError::payload_too_large(ErrorCode::InvalidRequest)
        } else {
            errors::invalid()
        }
    })?;
    if !valid_guid(&object_id) {
        return Err(errors::invalid());
    }
    let object_id = object_id.to_ascii_lowercase();
    let validated = admin_roster::validate_timed_change(
        &mut tx,
        payload.change,
        payload.reason.as_deref(),
        payload.expires_on,
        Some(admin_roster::RFC3339_MAX_DATE),
    )
    .await?;
    let workspace = member.workspace_id.clone();
    roster::lock(&mut tx, &workspace)
        .await
        .map_err(errors::database_unavailable)?;
    let decision_id = roster::apply(&mut tx, &workspace, &member.member_id, &object_id, validated)
        .await
        .map_err(errors::database_input)?
        .ok_or_else(|| errors::conflict(ErrorCode::RosterEntryNotFound))?;
    admin_roster::record_decision_event(
        &mut tx,
        &workspace,
        &member.member_id,
        roster::CHANGED,
        decision_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let connection = describe(&mut tx, member, &config)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[cfg(test)]
mod serialisation_tests;
