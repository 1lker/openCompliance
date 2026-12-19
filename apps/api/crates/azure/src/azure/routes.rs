//! The Azure connection for operators: what is connected and the latest result of each test
//! per subscription, Verify connection, Run now and the schedule.

use std::{collections::BTreeMap, sync::Arc};

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::FromRow;
use utoipa::ToSchema;

use super::{
    Config,
    auth::{self, AuthError, CredentialSource},
    collect::{self, Refusal},
    groups::GroupDirectory,
    rules, schedule,
    source::{Arm, Fetch, SourceError, list_all},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    checks::CheckStatus,
    connector_contract::{
        CoverageReason, CoverageState, Provider,
        health::{self, HealthChange, HealthState},
        schedule::INTERVAL_HOURS,
    },
    errors,
};

/// The activity event an operator's schedule change records.
pub const SCHEDULE_CONFIGURED: &str = "azure_schedule_configured";

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureRun)]
pub(crate) struct RunView {
    started_at: DateTime<Utc>,
    #[schema(required = true)]
    finished_at: Option<DateTime<Utc>>,
    /// Whether every subscription and every test read its full scope. Empty while running.
    #[schema(required = true)]
    complete: Option<bool>,
    #[schema(required = true)]
    subscriptions: Option<i32>,
    /// True when an operator chose Run now.
    requested: bool,
    /// True while the run is unfinished and its lease, which it renews after each subscription,
    /// has not expired. A run cut off by a restart is unfinished but no longer running once its
    /// lease expires, and Run now closes it and admits a new one.
    running: bool,
}

/// The workspace's schedule as an operator saved it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureSchedule)]
pub(crate) struct ScheduleView {
    enabled: bool,
    interval_hours: i32,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = AzureScheduleRequest)]
pub struct ScheduleRequest {
    interval_hours: i32,
    enabled: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureTestResult)]
pub(crate) struct TestResult {
    rule_id: String,
    title: String,
    result: CheckStatus,
    coverage: CoverageState,
    coverage_reasons: Vec<CoverageReason>,
    checked_at: DateTime<Utc>,
    check_id: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureSubscription)]
pub(crate) struct SubscriptionResults {
    subscription_id: String,
    /// The newest display name Azure reported, or the ID when no run has read it.
    subscription_name: String,
    tests: Vec<TestResult>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureTest)]
pub(crate) struct TestView {
    rule_id: &'static str,
    title: &'static str,
}

/// The connection as the operator sees it. When the connector is not configured for this
/// workspace only `configured: false` and the tests are returned.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureConnection)]
pub struct Connection {
    access: Member,
    configured: bool,
    tests: Vec<TestView>,
    #[schema(required = true)]
    tenant_id: Option<String>,
    /// The configured subscription IDs.
    subscriptions: Vec<String>,
    #[schema(required = true)]
    client_id: Option<String>,
    #[schema(required = true)]
    credential_source: Option<CredentialSource>,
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
    results: Vec<SubscriptionResults>,
}

#[derive(FromRow)]
struct RunRow {
    started_at: DateTime<Utc>,
    finished_at: Option<DateTime<Utc>>,
    complete: Option<bool>,
    subscriptions: Option<i32>,
    requested: bool,
    running: bool,
}

#[derive(FromRow)]
struct ResultRow {
    target_id: String,
    rule_id: String,
    result: CheckStatus,
    coverage: String,
    coverage_reasons: Vec<String>,
    checked_at: DateTime<Utc>,
    check_id: String,
}

fn tests() -> Vec<TestView> {
    rules::RULES
        .iter()
        .map(|rule| TestView {
            rule_id: rule.id,
            title: rule.title,
        })
        .collect()
}

fn order(rule_id: &str) -> usize {
    rules::RULES
        .iter()
        .position(|rule| rule.id == rule_id)
        .unwrap_or(usize::MAX)
}

pub fn configured_for(
    config: Option<Extension<Arc<Config>>>,
    workspace: &str,
) -> Option<Arc<Config>> {
    config
        .map(|Extension(config)| config)
        .filter(|config| config.workspace == workspace)
}

impl Config {
    /// Use the same read-only target checks as Verify without persisting a health observation.
    pub async fn verify_credential(&self) -> bool {
        matches!(read_azure(self,None).await, Ok((CredentialState::Accepted,_,checks))
        if !checks.is_empty() && verified_health(&checks).state==HealthState::Verified)
    }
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
    .bind(Provider::Azure.as_str())
    .fetch_one(connection)
    .await
}

#[utoipa::path(
    get,
    path = "/api/connectors/azure",
    operation_id = "getAzureConnection",
    responses(
        (status = 200, description = "The Azure connection and the latest result of each test per subscription", body = Connection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 404, description = "The public demo has no Azure connection", body = ApiError)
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
            tests: tests(),
            tenant_id: None,
            subscriptions: Vec::new(),
            client_id: None,
            credential_source: None,
            schedule: None,
            health: HealthState::NotConfigured,
            disconnected: false,
            last_run: None,
            next_run_at: None,
            results: Vec::new(),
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
        "SELECT started_at, finished_at, complete, subscriptions,
                requested_by_member_id IS NOT NULL AS requested,
                finished_at IS NULL AND lease_expires_at > statement_timestamp() AS running
         FROM azure_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(&mut *tx)
    .await?;
    let disconnected = disconnected(&mut *tx, workspace).await?;
    let saved = schedule::read(&mut *tx, workspace).await?;
    let next_run_at = if disconnected {
        None
    } else {
        schedule::next_run_at(&mut *tx, config).await?
    };
    let health = match health::current(&mut *tx, workspace, Provider::Azure).await? {
        HealthState::NotConfigured => HealthState::Configured,
        recorded => recorded,
    };
    let rows = sqlx::query_as::<_, ResultRow>(
        "SELECT DISTINCT ON (record.target_id, record.rule_id)
                record.target_id, record.rule_id, checks.status AS result,
                record.coverage, record.coverage_reasons, checks.checked_at, record.check_id
         FROM connector_check_records record
         JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
         WHERE record.workspace_id = $1 AND record.provider = $2 AND record.target_id = ANY($3)
         ORDER BY record.target_id, record.rule_id, checks.checked_at DESC, record.check_id DESC",
    )
    .bind(workspace)
    .bind(Provider::Azure.as_str())
    .bind(&config.subscriptions)
    .fetch_all(&mut *tx)
    .await?;
    // A run that could not read a subscription records its ID as the name, so the heading
    // keeps the newest name Azure itself reported.
    let names: BTreeMap<String, String> = sqlx::query_as::<_, (String, String)>(
        "SELECT DISTINCT ON (record.target_id) record.target_id, record.target_name
         FROM connector_check_records record
         JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
         WHERE record.workspace_id = $1 AND record.provider = $2 AND record.target_id = ANY($3)
           AND record.target_name <> record.target_id
         ORDER BY record.target_id, checks.checked_at DESC, record.check_id DESC",
    )
    .bind(workspace)
    .bind(Provider::Azure.as_str())
    .bind(&config.subscriptions)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .collect();
    let mut results: BTreeMap<String, SubscriptionResults> = BTreeMap::new();
    for row in rows {
        let title = rules::RULES
            .iter()
            .find(|rule| rule.id == row.rule_id)
            .map_or_else(|| row.rule_id.clone(), |rule| rule.title.to_owned());
        let subscription =
            results
                .entry(row.target_id.clone())
                .or_insert_with(|| SubscriptionResults {
                    subscription_name: names
                        .get(&row.target_id)
                        .cloned()
                        .unwrap_or_else(|| row.target_id.clone()),
                    subscription_id: row.target_id.clone(),
                    tests: Vec::new(),
                });
        subscription.tests.push(TestResult {
            rule_id: row.rule_id,
            title,
            result: row.result,
            coverage: CoverageState::parse(&row.coverage).unwrap_or(CoverageState::Unknown),
            coverage_reasons: row
                .coverage_reasons
                .iter()
                .filter_map(|reason| CoverageReason::parse(reason))
                .collect(),
            checked_at: row.checked_at,
            check_id: row.check_id,
        });
    }
    let results = results
        .into_values()
        .map(|mut subscription| {
            subscription.tests.sort_by_key(|test| order(&test.rule_id));
            subscription
        })
        .collect();
    Ok(Connection {
        access: member,
        configured: true,
        tests: tests(),
        tenant_id: Some(config.tenant_id.clone()),
        subscriptions: config.subscriptions.clone(),
        client_id: config.credentials.client_id().map(str::to_owned),
        credential_source: Some(config.credentials.source()),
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
            subscriptions: run.subscriptions,
            requested: run.requested,
            running: run.running,
        }),
        next_run_at,
        results,
    })
}

#[utoipa::path(
    put,
    path = "/api/connectors/azure/schedule",
    operation_id = "configureAzureSchedule",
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
            Provider::Azure,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AzureCredentialState)]
pub enum CredentialState {
    Accepted,
    /// The secret, certificate or Azure CLI login could not be read on the server.
    Unreadable,
    /// Microsoft Entra ID or the Azure CLI refused the credential.
    Refused,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AzureSubscriptionAccess)]
pub enum SubscriptionAccess {
    Readable,
    /// Azure did not return the subscription to this identity.
    Unreadable,
    /// The subscription belongs to another tenant; it is refused.
    OtherTenant,
    /// The subscription is not Enabled.
    NotEnabled,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureSubscriptionVerification)]
pub struct SubscriptionCheck {
    subscription_id: String,
    subscription_name: String,
    access: SubscriptionAccess,
    /// Permissions the shipped tests read with that the identity lacks here.
    missing_permissions: Vec<String>,
    /// False when the identity's permissions at this subscription could not be read.
    permissions_read: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureVerification)]
pub struct Verification {
    access: Member,
    checked_at: DateTime<Utc>,
    credential_source: CredentialSource,
    /// The Azure identity used for this verification (signed-in CLI user or service principal ID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity: Option<String>,
    credential: CredentialState,
    health: HealthState,
    /// Every permission the shipped tests read with.
    required_permissions: Vec<&'static str>,
    subscriptions: Vec<SubscriptionCheck>,
}

/// Whether an Azure RBAC action pattern (`*` matches any run of characters, case ignored)
/// matches the permission. Blank patterns never grant any permission.
pub fn action_matches(pattern: &str, permission: &str) -> bool {
    let pattern = pattern.trim().to_ascii_lowercase();
    let permission = permission.trim().to_ascii_lowercase();
    if pattern.is_empty() || permission.is_empty() {
        return false;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let (first, rest) = parts.split_first().unwrap_or((&"", &[]));
    let Some(mut remainder) = permission.strip_prefix(first) else {
        return false;
    };
    let Some((last, middle)) = rest.split_last() else {
        return remainder.is_empty();
    };
    for part in middle {
        match remainder.find(part) {
            Some(index) => remainder = &remainder[index + part.len()..],
            None => return false,
        }
    }
    remainder.ends_with(last)
}

/// The required permissions the effective permissions at a scope do not grant. An action
/// is granted when one permission entry allows it and does not exclude it.
pub fn missing_permissions(effective: &Value, required: &[&str]) -> Vec<String> {
    let entries: Vec<&Value> = effective["value"]
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    let patterns = |entry: &Value, key: &str| -> Vec<String> {
        entry[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    };
    required
        .iter()
        .filter(|permission| {
            !entries.iter().any(|entry| {
                patterns(entry, "actions")
                    .iter()
                    .any(|action| action_matches(action, permission))
                    && !patterns(entry, "notActions")
                        .iter()
                        .any(|action| action_matches(action, permission))
            })
        })
        .map(|permission| (*permission).to_owned())
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphConsent {
    /// Microsoft Graph `User.Read.All` probe succeeded with a `"value"` array.
    Granted,
    /// Microsoft Graph refused the read (missing `User.Read.All` admin consent).
    Missing,
    /// Microsoft Graph rejected the bearer token (expired/invalid credential, never missing permission).
    CredentialExpired,
    /// Microsoft Graph throttled the probe (HTTP 429 past retry budget/deadline).
    RateLimited,
    /// Microsoft Graph could not be reached or answered with an unexpected payload/error.
    Unavailable,
}

#[derive(Debug)]
pub struct VerificationChecks {
    pub subscriptions: Vec<SubscriptionCheck>,
    pub graph_consent: Option<GraphConsent>,
}

/// Probes Microsoft Graph v1.0 once to confirm `User.Read.All` tenant admin consent.
async fn check_graph_consent(fetch: &impl Fetch) -> GraphConsent {
    match fetch.get_graph(collect::graph_users_probe_url()).await {
        Ok(body) if body["value"].is_array() => GraphConsent::Granted,
        Ok(_) => GraphConsent::Unavailable,
        Err(SourceError::PermissionDenied) => GraphConsent::Missing,
        Err(SourceError::CredentialExpired) => GraphConsent::CredentialExpired,
        Err(SourceError::RateLimited) => GraphConsent::RateLimited,
        Err(_) => GraphConsent::Unavailable,
    }
}

/// Reads each configured subscription, its effective ARM permissions, and (when at least one
/// subscription is readable) Microsoft Graph `User.Read.All` tenant admin consent.
pub async fn verify_checks_with(fetch: &impl Fetch, config: &Config) -> VerificationChecks {
    let required = rules::permissions();
    let mut checks = Vec::new();
    for id in &config.subscriptions {
        let (subscription, refusal) = collect::subscription(fetch, id, &config.tenant_id).await;
        let access = match &refusal {
            None => SubscriptionAccess::Readable,
            Some(Refusal::Unreadable(_)) => SubscriptionAccess::Unreadable,
            Some(Refusal::OtherTenant) => SubscriptionAccess::OtherTenant,
            Some(Refusal::NotEnabled(_)) => SubscriptionAccess::NotEnabled,
        };
        // Every page of the identity's permissions; a gap leaves them unread.
        let (permissions_read, missing) = if refusal.is_none() {
            let listing = list_all(fetch, collect::permissions_url(id)).await;
            if listing.gap.is_none() {
                let effective = serde_json::json!({ "value": listing.items });
                (true, missing_permissions(&effective, &required))
            } else {
                (false, Vec::new())
            }
        } else {
            (false, Vec::new())
        };
        checks.push(SubscriptionCheck {
            subscription_id: subscription.id,
            subscription_name: subscription.name,
            access,
            missing_permissions: missing,
            permissions_read,
        });
    }
    let has_readable = checks
        .iter()
        .any(|check| check.access == SubscriptionAccess::Readable);
    let graph_consent = if has_readable {
        let consent = check_graph_consent(fetch).await;
        for check in checks
            .iter_mut()
            .filter(|check| check.access == SubscriptionAccess::Readable)
        {
            match consent {
                GraphConsent::Granted => {}
                GraphConsent::Missing => {
                    if !check
                        .missing_permissions
                        .iter()
                        .any(|permission| permission == rules::GRAPH_USER_READ_ALL)
                    {
                        check
                            .missing_permissions
                            .push(rules::GRAPH_USER_READ_ALL.to_owned());
                    }
                }
                GraphConsent::CredentialExpired
                | GraphConsent::RateLimited
                | GraphConsent::Unavailable => {
                    check.permissions_read = false;
                }
            }
        }
        Some(consent)
    } else {
        None
    };
    VerificationChecks {
        subscriptions: checks,
        graph_consent,
    }
}

/// Reads each configured subscription, its effective ARM permissions, and Microsoft Graph
/// `User.Read.All` consent, naming what each subscription lacks.
pub async fn verify_with(fetch: &impl Fetch, config: &Config) -> Vec<SubscriptionCheck> {
    verify_checks_with(fetch, config).await.subscriptions
}

impl SubscriptionCheck {
    pub fn access(&self) -> SubscriptionAccess {
        self.access
    }

    pub fn missing_permissions(&self) -> &[String] {
        &self.missing_permissions
    }

    pub fn permissions_read(&self) -> bool {
        self.permissions_read
    }

    /// Whether the permissions were read and none is missing.
    pub fn complete(&self) -> bool {
        self.permissions_read && self.missing_permissions.is_empty()
    }
}

impl Verification {
    pub fn new(
        access: Member,
        credential_source: CredentialSource,
        credential: CredentialState,
        health: HealthState,
        subscriptions: Vec<SubscriptionCheck>,
    ) -> Self {
        Self {
            access,
            checked_at: Utc::now(),
            credential_source,
            identity: None,
            credential,
            health,
            required_permissions: rules::all_permissions(),
            subscriptions,
        }
    }

    pub fn with_identity(mut self, identity: Option<String>) -> Self {
        self.identity = identity;
        self
    }
}

pub fn verified_health(subscriptions: &[SubscriptionCheck]) -> HealthChange {
    let missing = subscriptions
        .iter()
        .any(|check| !check.missing_permissions.is_empty());
    let unread = subscriptions
        .iter()
        .any(|check| check.access != SubscriptionAccess::Readable || !check.permissions_read);
    if missing || unread {
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(if missing {
                CoverageReason::MissingPermission
            } else {
                CoverageReason::SourceUnavailable
            }),
        }
    } else {
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        }
    }
}

#[utoipa::path(
    post,
    path = "/api/connectors/azure/verify",
    operation_id = "verifyAzureConnection",
    responses(
        (status = 200, description = "Whether the identity can be used and which permissions each subscription lacks", body = Verification),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Cross-origin request refused", body = ApiError),
        (status = 404, description = "The connector is not configured for this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected, or was disconnected while it was verified", body = ApiError)
    )
)]
pub async fn verify(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<Verification>, AppError> {
    verify_reading_inner(&state, config, &headers, read_azure_default).await
}

async fn read_azure_default(config: &Config) -> Result<ReadingWithIdentity, AppError> {
    read_azure(config, None).await
}

/// Runs `verify` against an explicit ARM/Graph origin override for tests.
#[cfg(any(test, feature = "test-support"))]
pub async fn verify_with_arm_origin(
    state: &AppState,
    config: Option<Extension<Arc<Config>>>,
    headers: &HeaderMap,
    arm_origin: &str,
) -> Result<Json<Verification>, AppError> {
    let origin = arm_origin.to_owned();
    verify_reading_inner(state, config, headers, async move |cfg| {
        read_azure(cfg, Some(origin)).await
    })
    .await
}

/// What Verify connection read: whether the credential was accepted, and each subscription.
#[cfg(any(test, feature = "test-support"))]
pub(crate) type Reading = (CredentialState, Vec<SubscriptionCheck>);

/// What `verify_reading_inner` receives: credential state, resolved identity, and subscriptions.
type ReadingWithIdentity = (CredentialState, Option<String>, Vec<SubscriptionCheck>);

/// Verify connection's reads of Azure: a token for the identity, then each configured
/// subscription and the identity's permissions there.
async fn read_azure(
    config: &Config,
    arm_origin_override: Option<String>,
) -> Result<ReadingWithIdentity, AppError> {
    let client =
        schedule::client().map_err(|_| AppError::internal(ErrorCode::ConnectorUnavailable))?;
    Ok(
        match auth::token(&client, &config.tenant_id, &config.credentials).await {
            Ok(token) => {
                let identity = auth::token_identity(&token, &config.credentials);
                let graph_token =
                    auth::graph_token(&client, &config.tenant_id, &config.credentials).await;
                #[allow(unused_mut)]
                let mut arm = Arm::with_graph(client, token, graph_token);
                #[cfg(any(test, feature = "test-support"))]
                if let Some(origin) = arm_origin_override {
                    arm = arm.with_arm_origin(&origin).with_graph_origin(&origin);
                }
                #[cfg(not(any(test, feature = "test-support")))]
                let _ = arm_origin_override;
                (
                    CredentialState::Accepted,
                    identity,
                    verify_with(&arm, config).await,
                )
            }
            Err(error) => (
                match error {
                    AuthError::Unreadable => CredentialState::Unreadable,
                    AuthError::Refused => CredentialState::Refused,
                    AuthError::Unavailable | AuthError::ResponseTooLarge => {
                        CredentialState::Unavailable
                    }
                },
                None,
                Vec::new(),
            ),
        },
    )
}

/// Verify connection with the given reads of Azure, which run only while the connector is
/// connected, and records the health they show.
#[cfg(any(test, feature = "test-support"))]
pub async fn verify_reading(
    state: &AppState,
    config: Option<Extension<Arc<Config>>>,
    headers: &HeaderMap,
    read: impl AsyncFnOnce(&Config) -> Result<Reading, AppError>,
) -> Result<Json<Verification>, AppError> {
    verify_reading_inner(state, config, headers, async move |cfg| {
        let (credential, subscriptions) = read(cfg).await?;
        Ok((credential, None, subscriptions))
    })
    .await
}

async fn verify_reading_inner(
    state: &AppState,
    config: Option<Extension<Arc<Config>>>,
    headers: &HeaderMap,
    read: impl AsyncFnOnce(&Config) -> Result<ReadingWithIdentity, AppError>,
) -> Result<Json<Verification>, AppError> {
    state.access.require_origin(headers)?;
    let member = access::current_member(state, headers).await?;
    let config = configured_for(config, &member.workspace_id).ok_or_else(errors::not_found)?;
    // A disconnected connector is not read. The inventory row's change time fences the
    // health write against a disconnect, or a disconnect and reconnect, during the reads.
    let fence = {
        let mut connection = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        crate::connector_inventory::require_connected(
            &mut connection,
            &member.workspace_id,
            Provider::Azure,
        )
        .await?;
        crate::connector_inventory::changed_at(
            &mut connection,
            &member.workspace_id,
            Provider::Azure,
        )
        .await
        .map_err(errors::database_unavailable)?
    };
    let (credential, identity, subscriptions) = read(config.as_ref()).await?;
    let change = match credential {
        CredentialState::Accepted => verified_health(&subscriptions),
        CredentialState::Unavailable => HealthChange {
            state: HealthState::Degraded,
            reason: Some(SourceError::Unavailable.reason()),
        },
        CredentialState::Unreadable | CredentialState::Refused => HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        },
    };
    // The reads ran with no transaction open; the write rechecks the member and the connector.
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, state, headers, &member).await?;
    crate::connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Azure)
        .await?;
    if crate::connector_inventory::changed_at(&mut tx, &member.workspace_id, Provider::Azure)
        .await
        .map_err(errors::database_unavailable)?
        != fence
    {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }
    health::record_change(&mut tx, &member.workspace_id, Provider::Azure, change)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(
        Verification::new(
            member,
            config.credentials.source(),
            credential,
            change.state,
            subscriptions,
        )
        .with_identity(identity),
    ))
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureRunStarted)]
pub struct RunStarted {
    access: Member,
    run_id: String,
}

#[utoipa::path(
    post,
    path = "/api/connectors/azure/runs",
    operation_id = "runAzureTests",
    responses(
        (status = 202, description = "The run started; its results appear on the connection when it finishes", body = RunStarted),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Cross-origin request refused", body = ApiError),
        (status = 404, description = "The connector is not configured for this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress, or the connector is disconnected", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    entra_groups: Option<Extension<Arc<dyn GroupDirectory>>>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<RunStarted>), AppError> {
    run_now_inner(
        &state,
        config,
        entra_groups,
        &headers,
        |pool, config, client, claim, groups| {
            tokio::spawn(async move {
                schedule::execute_logged(&pool, &config, &client, &claim, groups.as_deref()).await
            });
        },
    )
    .await
}

/// Performs the `Run now` authorization, connection and claim checks, then invokes `spawn` to
/// execute the claimed run. Tests use this to drive the real route flow with a recorded [`Fetch`].
#[cfg(any(test, feature = "test-support"))]
pub async fn run_now_with<F>(
    state: &AppState,
    config: Option<Extension<Arc<Config>>>,
    entra_groups: Option<Extension<Arc<dyn GroupDirectory>>>,
    headers: &HeaderMap,
    spawn: F,
) -> Result<(StatusCode, Json<RunStarted>), AppError>
where
    F: FnOnce(
        sqlx::PgPool,
        Arc<Config>,
        reqwest::Client,
        schedule::Claim,
        Option<Arc<dyn GroupDirectory>>,
    ),
{
    run_now_inner(state, config, entra_groups, headers, spawn).await
}

async fn run_now_inner<F>(
    state: &AppState,
    config: Option<Extension<Arc<Config>>>,
    entra_groups: Option<Extension<Arc<dyn GroupDirectory>>>,
    headers: &HeaderMap,
    spawn: F,
) -> Result<(StatusCode, Json<RunStarted>), AppError>
where
    F: FnOnce(
        sqlx::PgPool,
        Arc<Config>,
        reqwest::Client,
        schedule::Claim,
        Option<Arc<dyn GroupDirectory>>,
    ),
{
    state.access.require_origin(headers)?;
    let (mut tx, member) = access::guard(state, headers).await?;
    let Some(config) = configured_for(config, &member.workspace_id) else {
        return Err(errors::not_found());
    };
    crate::connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Azure)
        .await?;
    let client =
        schedule::client().map_err(|_| AppError::internal(ErrorCode::ConnectorUnavailable))?;
    let claim = schedule::claim_requested(&mut tx, &config, &member.member_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::AzureRunInProgress))?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let run_id = claim.id.to_string();
    spawn(
        state.pool.clone(),
        config,
        client,
        claim,
        entra_groups.map(|Extension(g)| g),
    );
    Ok((
        StatusCode::ACCEPTED,
        Json(RunStarted {
            access: member,
            run_id,
        }),
    ))
}
