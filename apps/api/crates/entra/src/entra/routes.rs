//! The Microsoft Entra ID connection for operators: what is connected, the latest result with
//! the outcome per account, Run now and the schedule.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;

use super::{
    Config,
    auth::{AuthError, CredentialSource},
    collect,
    constants::{ENTRA_ID_P2_LICENCE, IDENTITY_RISK_EVENT_READ},
    rules::{self, Evidence, Permission},
    schedule,
    source::{Fetch, SourceError},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    checks::CheckStatus,
    connector_contract::{
        CoverageReason, CoverageState, Provider,
        health::{self, HealthState},
        schedule::INTERVAL_HOURS,
    },
    errors,
};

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
    /// How many accounts the server's settings select.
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
        }));
    };
    let connection = describe(&mut tx, member, &config)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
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
    let evidence = match &row {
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
        .and_then(|value| serde_json::from_value::<Evidence>(value).ok()),
        None => None,
    };
    Ok(Connection {
        access: member,
        configured: true,
        test: test(),
        permissions: rules::PERMISSIONS.to_vec(),
        registration_lag_hours: rules::REGISTRATION_LAG_HOURS,
        tenant_id: Some(config.tenant_id.clone()),
        client_id: Some(config.credentials.client_id().to_owned()),
        credential_source: Some(config.credentials.source()),
        selected_accounts: config.accounts.len(),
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

/// Result of probing Microsoft Graph v1.0 for optional application permission tenant admin consent
/// (following W17-I's Verify consent pattern).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphConsent {
    /// Microsoft Graph probe succeeded with a `"value"` array.
    Granted,
    /// Microsoft Graph refused the read (missing admin consent or required tenant licence).
    Missing,
    /// Microsoft Graph rejected the bearer token (expired/invalid credential, never missing permission).
    CredentialExpired,
    /// Microsoft Graph throttled the probe (HTTP 429 past retry budget/deadline).
    RateLimited,
    /// Microsoft Graph could not be reached or answered with an unexpected payload/error.
    Unavailable,
}

/// Consent verification outcome for `IdentityRiskEvent.Read.All` (Microsoft Entra ID Protection).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RiskDetectionsConsentCheck {
    pub permission: &'static str,
    pub licence: &'static str,
    pub consent: GraphConsent,
    pub missing_permissions: Vec<String>,
}

impl RiskDetectionsConsentCheck {
    /// Whether `IdentityRiskEvent.Read.All` consent and Entra ID Protection availability succeeded.
    pub fn complete(&self) -> bool {
        self.consent == GraphConsent::Granted && self.missing_permissions.is_empty()
    }
}

/// Probes Microsoft Graph v1.0 once (`GET /v1.0/identityProtection/riskDetections?$top=1&$select=id`)
/// to confirm `IdentityRiskEvent.Read.All` tenant admin consent and Entra ID Protection availability
/// without requesting PII.
pub async fn check_risk_detections_consent(fetch: &impl Fetch) -> GraphConsent {
    match fetch.get(collect::risk_detections_probe_url()).await {
        Ok(body) if body["value"].is_array() => GraphConsent::Granted,
        Ok(_) => GraphConsent::Unavailable,
        Err(SourceError::Refused) => GraphConsent::Missing,
        Err(SourceError::Unauthorized) => GraphConsent::CredentialExpired,
        Err(SourceError::RateLimited) => GraphConsent::RateLimited,
        Err(_) => GraphConsent::Unavailable,
    }
}

/// Verifies `IdentityRiskEvent.Read.All` consent and reports it under `missing_permissions` when
/// refused rather than failing collection of unrelated Entra ID rules.
pub async fn verify_risk_detections_consent_with(fetch: &impl Fetch) -> RiskDetectionsConsentCheck {
    let consent = check_risk_detections_consent(fetch).await;
    let missing_permissions = if consent == GraphConsent::Missing {
        vec![IDENTITY_RISK_EVENT_READ.to_owned()]
    } else {
        Vec::new()
    };
    RiskDetectionsConsentCheck {
        permission: IDENTITY_RISK_EVENT_READ,
        licence: ENTRA_ID_P2_LICENCE,
        consent,
        missing_permissions,
    }
}

#[cfg(test)]
mod serialisation_tests;
