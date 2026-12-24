//! The Google Cloud connection for operators: what is connected and the latest result of
//! each test per project, Verify connection and Run now.

use std::{collections::BTreeMap, sync::Arc};

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    Config, Scope,
    auth::{self, AuthError, CredentialSource},
    collect,
    essential_eight::EssentialEightSettings,
    exclusions::{self, Exclusion},
    rules, schedule,
    source::{Fetch, Google, RESOURCE_MANAGER, Request, SourceError, TokenScope},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    checks::{CheckStatus, result_counts},
    connector_contract::{
        CoverageReason, CoverageState, Provider,
        health::{self, HealthChange, HealthState},
        schedule::INTERVAL_HOURS,
    },
    connector_inventory, errors,
};

/// The activity event an operator's schedule change records.
pub(crate) const SCHEDULE_CONFIGURED: &str = "google_cloud_schedule_configured";

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = GoogleCloudScopeKind)]
pub(crate) enum ScopeKind {
    Projects,
    Organization,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleCloudRun)]
pub(crate) struct RunView {
    started_at: DateTime<Utc>,
    #[schema(required = true)]
    finished_at: Option<DateTime<Utc>>,
    /// Whether every project and every test read its full scope. Empty while running.
    #[schema(required = true)]
    complete: Option<bool>,
    #[schema(required = true)]
    projects: Option<i32>,
    /// True when an operator chose Run now.
    requested: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleCloudTestResult)]
pub(crate) struct TestResult {
    rule_id: String,
    title: String,
    result: CheckStatus,
    coverage: CoverageState,
    coverage_reasons: Vec<CoverageReason>,
    checked_at: DateTime<Utc>,
    /// The result no longer counts: it is too old, or since it was read a member disconnected the
    /// source, turned it off or removed its settings.
    lapsed: bool,
    check_id: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleCloudProject)]
pub(crate) struct ProjectResults {
    project_id: String,
    project_name: String,
    tests: Vec<TestResult>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleCloudTest)]
pub(crate) struct TestView {
    rule_id: &'static str,
    title: &'static str,
}

/// The connection as the operator sees it. When the connector is not configured for this
/// workspace only `configured: false` and the tests are returned.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleCloudConnection)]
pub struct Connection {
    access: Member,
    configured: bool,
    tests: Vec<TestView>,
    #[schema(required = true)]
    scope_kind: Option<ScopeKind>,
    /// The configured project IDs, or the organization ID.
    scope: Vec<String>,
    #[schema(required = true)]
    service_account: Option<String>,
    #[schema(required = true)]
    credential_source: Option<CredentialSource>,
    /// The schedule an operator saved; empty until one is saved.
    #[schema(required = true)]
    schedule: Option<schedule::Schedule>,
    health: HealthState,
    /// True when the connector was disconnected on the Connectors screen. No scheduled run
    /// starts, and Run now and Verify are refused, until it is reconnected.
    disconnected: bool,
    #[schema(required = true)]
    last_run: Option<RunView>,
    /// In projects scope only the configured projects; in organization scope the projects the
    /// latest complete walk listed, so a project that was deleted or moved out of the
    /// organization stops showing its last result. Until a walk completes, every project a run
    /// has recorded. A project no run has read has its ID for a name and no tests.
    projects: Vec<ProjectResults>,
    /// Organization scope: the projects and folders an administrator left out, each with a reason.
    left_out: Vec<exclusions::ExclusionView>,
}

#[derive(FromRow)]
struct RunRow {
    started_at: DateTime<Utc>,
    finished_at: Option<DateTime<Utc>>,
    complete: Option<bool>,
    projects: Option<i32>,
    requested: bool,
}

#[derive(FromRow)]
struct ResultRow {
    target_id: String,
    target_name: String,
    rule_id: String,
    result: CheckStatus,
    coverage: String,
    coverage_reasons: Vec<String>,
    checked_at: DateTime<Utc>,
    lapsed: bool,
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

pub fn configured_for(
    config: Option<Extension<Arc<Config>>>,
    workspace: &str,
) -> Option<Arc<Config>> {
    config
        .map(|Extension(config)| config)
        .filter(|config| config.workspace == workspace)
}

impl Config {
    /// Use the same read-only target checks as Verify, without what is left out and without
    /// persisting a health observation.
    pub async fn verify_credential(&self, left_out: &[Exclusion]) -> bool {
        let Ok(client) = schedule::client() else {
            return false;
        };
        let Ok(auth) = auth::tokens_with_identity(&client, &self.credentials).await else {
            return false;
        };
        reads_every_target(&Google::new(client, auth.tokens), &self.scope, left_out).await
    }
}

/// Whether each project of `scope` that is not left out grants everything the tests need.
pub async fn reads_every_target(
    fetch: &impl Fetch,
    scope: &Scope,
    left_out: &[Exclusion],
) -> bool {
    let (projects, complete) =
        verify_with_parameters(fetch, scope, &EssentialEightSettings::defaults(), left_out).await;
    verified_health(&projects, complete).state == HealthState::Verified
}

#[utoipa::path(
    get,
    path = "/api/connectors/google-cloud",
    operation_id = "getGoogleCloudConnection",
    responses(
        (status = 200, description = "The Google Cloud connection and the latest result of each test per project", body = Connection),
        (status = 401, description = "A session is required", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(config, &member.workspace_id);
    let connection = read_connection(&mut tx, config.as_deref(), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

pub(super) async fn read_connection(
    tx: &mut PgConnection,
    config: Option<&Config>,
    member: Member,
) -> Result<Connection, sqlx::Error> {
    let Some(config) = config else {
        return Ok(Connection {
            access: member,
            configured: false,
            tests: tests(),
            scope_kind: None,
            scope: Vec::new(),
            service_account: None,
            credential_source: None,
            schedule: None,
            health: HealthState::NotConfigured,
            disconnected: false,
            last_run: None,
            projects: Vec::new(),
            left_out: Vec::new(),
        });
    };
    let workspace = &member.workspace_id.clone();
    let last_run = sqlx::query_as::<_, RunRow>(
        "SELECT started_at, finished_at, complete, projects,
                requested_by_member_id IS NOT NULL AS requested
         FROM google_cloud_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(&mut *tx)
    .await?;
    let disconnected =
        connector_inventory::disconnected_held(&mut *tx, workspace, Provider::GoogleCloud).await?;
    // While disconnected no scheduled run starts, so the page shows no next run.
    let saved = schedule::read(&mut *tx, workspace)
        .await?
        .map(|saved| schedule::Schedule {
            next_run_at: saved.next_run_at.filter(|_| !disconnected),
            ..saved
        });
    // Its settings are present here: with no health recorded yet it is set up and not checked, never "not
    // connected", which is what the page showed while the Connectors list said otherwise.
    let health = match health::current(&mut *tx, workspace, Provider::GoogleCloud).await? {
        HealthState::NotConfigured => HealthState::Configured,
        recorded => recorded,
    };
    let left_out = match &config.scope {
        Scope::Projects(_) => Vec::new(),
        Scope::Organization(_) => exclusions::views(&mut *tx, workspace).await?,
    };
    let in_scope = match &config.scope {
        Scope::Projects(ids) => Some(ids.clone()),
        Scope::Organization(_) => {
            sqlx::query_scalar::<_, Vec<String>>(
                "SELECT ARRAY(
                     SELECT project FROM unnest(run.listed_projects) project
                     WHERE NOT EXISTS (
                         SELECT 1 FROM connector_repositories_left known
                         WHERE (known.workspace_id, known.provider, known.repository_id)
                               = ($1, $2, project) AND known.returned_at IS NULL))
                 FROM google_cloud_runs run
                 WHERE workspace_id = $1 AND listed_projects IS NOT NULL
                 ORDER BY id DESC LIMIT 1",
            )
            .bind(workspace)
            .bind(Provider::GoogleCloud.as_str())
            .fetch_optional(&mut *tx)
            .await?
        }
    };
    // Asked of the newest results only: a long history would run the rule over every stored one.
    let counts = result_counts(
        "newest.workspace_id",
        "newest.provider",
        "newest.target_id",
        "newest.result::text",
        "newest.checked_at",
    );
    let rows = sqlx::query_as::<_, ResultRow>(sqlx::AssertSqlSafe(format!(
        "SELECT newest.*, NOT {counts} AS lapsed FROM (
         SELECT DISTINCT ON (record.target_id, record.rule_id)
                record.workspace_id, record.provider,
                record.target_id, record.target_name, record.rule_id, checks.status AS result,
                record.coverage, record.coverage_reasons, checks.checked_at, record.check_id
         FROM connector_check_records record
         JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
         WHERE record.workspace_id = $1 AND record.provider = $2
           AND ($3::text[] IS NULL OR record.target_id = ANY($3))
         ORDER BY record.target_id, record.rule_id, checks.checked_at DESC, record.check_id DESC
         ) newest
         ORDER BY newest.target_id, newest.rule_id",
    )))
    .bind(workspace)
    .bind(Provider::GoogleCloud.as_str())
    .bind(&in_scope)
    .fetch_all(&mut *tx)
    .await?;
    let mut projects: BTreeMap<String, ProjectResults> = BTreeMap::new();
    for row in rows {
        let order = rules::RULES
            .iter()
            .position(|rule| rule.id == row.rule_id)
            .unwrap_or(usize::MAX);
        let title = rules::RULES
            .iter()
            .find(|rule| rule.id == row.rule_id)
            .map_or_else(|| row.rule_id.clone(), |rule| rule.title.to_owned());
        let project = projects
            .entry(row.target_id.clone())
            .or_insert_with(|| ProjectResults {
                project_id: row.target_id.clone(),
                project_name: row.target_name.clone(),
                tests: Vec::new(),
            });
        let position = project
            .tests
            .iter()
            .position(|test| {
                rules::RULES
                    .iter()
                    .position(|rule| rule.id == test.rule_id)
                    .unwrap_or(usize::MAX)
                    > order
            })
            .unwrap_or(project.tests.len());
        project.tests.insert(
            position,
            TestResult {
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
                lapsed: row.lapsed,
                check_id: row.check_id,
            },
        );
    }
    // A project without a result keeps a test from passing, so it is named by its ID too.
    for id in in_scope.into_iter().flatten() {
        projects
            .entry(id.clone())
            .or_insert_with(|| ProjectResults {
                project_id: id.clone(),
                project_name: id,
                tests: Vec::new(),
            });
    }
    let (scope_kind, scope) = match &config.scope {
        Scope::Projects(ids) => (ScopeKind::Projects, ids.clone()),
        Scope::Organization(id) => (ScopeKind::Organization, vec![id.clone()]),
    };
    Ok(Connection {
        access: member,
        configured: true,
        tests: tests(),
        scope_kind: Some(scope_kind),
        scope,
        service_account: config.credentials.service_account().map(str::to_owned),
        credential_source: Some(config.credentials.source()),
        schedule: saved,
        health,
        disconnected,
        last_run: last_run.map(|run| RunView {
            started_at: run.started_at,
            finished_at: run.finished_at,
            complete: run.complete,
            projects: run.projects,
            requested: run.requested,
        }),
        projects: projects.into_values().collect(),
        left_out,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = GoogleCloudCredentialState)]
pub(crate) enum CredentialState {
    Accepted,
    /// No credential could be read on the server.
    Unreadable,
    /// Google refused the credential or the impersonation.
    Refused,
    Unavailable,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleCloudProjectAccess)]
pub struct ProjectAccess {
    project_id: String,
    project_name: String,
    /// False when Google refused or could not answer the permission check.
    reachable: bool,
    /// Permissions the shipped tests need that the service account lacks here.
    missing_permissions: Vec<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleCloudVerification)]
pub struct Verification {
    access: Member,
    checked_at: DateTime<Utc>,
    credential: CredentialState,
    /// The Google Cloud identity (service account email) used for this verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity: Option<String>,
    /// When impersonating a service account, the source identity that requested the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_identity: Option<String>,
    health: HealthState,
    /// Every permission the shipped tests read with.
    required_permissions: Vec<&'static str>,
    projects: Vec<ProjectAccess>,
    /// False when the organization walk could not list every project.
    projects_complete: bool,
}

/// The permissions among `permissions` the service account holds on a project, folder or
/// organization, by `testIamPermissions`; None when Google could not answer.
async fn granted_on(
    fetch: &impl Fetch,
    resource: &str,
    permissions: &[&str],
) -> Option<Vec<String>> {
    let granted = fetch
        .fetch(Request::Read {
            url: format!("{RESOURCE_MANAGER}/{resource}:testIamPermissions"),
            body: json!({ "permissions": permissions }),
            scope: TokenScope::ReadOnly,
        })
        .await
        .ok()?;
    Some(
        granted["permissions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|permission| permission.as_str().map(str::to_owned))
            .collect(),
    )
}

/// Checks each required permission on each project with `testIamPermissions` using default
/// Essential Eight settings (opt-in log-content permissions excluded). In organization scope it
/// also checks the permission to read the policy of each folder and of the organization above the
/// project, once per folder, because the basic-roles test reads them.
pub async fn verify_with(fetch: &impl Fetch, scope: &Scope) -> (Vec<ProjectAccess>, bool) {
    verify_with_parameters(fetch, scope, &EssentialEightSettings::defaults(), &[]).await
}

/// Checks each permission Verify probes for `scope` and `e8_settings` on each project with
/// `testIamPermissions`. Opt-in `logging.logEntries.list` is probed only when
/// `app_control_log_window_hours` is set on `google-cloud.cloud-logging-app-control-events`.
pub(crate) async fn verify_with_parameters(
    fetch: &impl Fetch,
    scope: &Scope,
    e8_settings: &EssentialEightSettings,
    left_out: &[Exclusion],
) -> (Vec<ProjectAccess>, bool) {
    let required = rules::permissions_for(scope, e8_settings);
    let on_project: Vec<&str> = required
        .iter()
        .copied()
        .filter(|permission| !rules::is_inherited(permission))
        .collect();
    let listed = collect::projects_leaving_out(fetch, scope, left_out).await;
    let mut ancestors: BTreeMap<String, Option<Vec<String>>> = BTreeMap::new();
    let mut projects = Vec::new();
    for project in listed.projects {
        let mut reachable = true;
        let mut missing: Vec<String> = Vec::new();
        match granted_on(fetch, &format!("projects/{}", project.id), &on_project).await {
            Some(granted) => missing.extend(
                on_project
                    .iter()
                    .filter(|permission| !granted.iter().any(|held| held == *permission))
                    .map(|permission| (*permission).to_owned()),
            ),
            None => reachable = false,
        }
        for resource in project.ancestors.iter().flatten() {
            let permission = if resource.starts_with("organizations/") {
                rules::ORGANIZATION_POLICY_PERMISSION
            } else {
                rules::FOLDER_POLICY_PERMISSION
            };
            let granted = match ancestors.get(resource) {
                Some(known) => known.clone(),
                None => {
                    let asked = granted_on(fetch, resource, &[permission]).await;
                    ancestors.insert(resource.clone(), asked.clone());
                    asked
                }
            };
            match granted {
                Some(granted) if granted.iter().any(|held| held == permission) => {}
                Some(_) => {
                    if !missing.iter().any(|held| held == permission) {
                        missing.push(permission.to_owned());
                    }
                }
                None => reachable = false,
            }
        }
        projects.push(ProjectAccess {
            project_id: project.id,
            project_name: project.name,
            reachable,
            missing_permissions: if reachable { missing } else { Vec::new() },
        });
    }
    (projects, listed.gaps.is_empty())
}

fn has_required_missing(project: &ProjectAccess) -> bool {
    project
        .missing_permissions
        .iter()
        .any(|permission| !rules::is_opt_in(permission))
}

pub fn verified_health(projects: &[ProjectAccess], complete: bool) -> HealthChange {
    let degraded = !complete
        || projects
            .iter()
            .any(|project| !project.reachable || has_required_missing(project));
    if projects.is_empty() || degraded {
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(if projects.iter().any(has_required_missing) {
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
    path = "/api/connectors/google-cloud/verify",
    operation_id = "verifyGoogleCloudConnection",
    responses(
        (status = 200, description = "Whether the service account can be used and which permissions each project lacks", body = Verification),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Cross-origin request refused", body = ApiError),
        (status = 404, description = "The connector is not configured for this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected, or was disconnected while it was verified (connector_disconnected)", body = ApiError)
    )
)]
pub async fn verify(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<Verification>, AppError> {
    verify_inner(&state, config, &headers, None).await
}

/// Runs `verify` against an explicit Google API origin override for tests.
#[cfg(any(test, feature = "test-support"))]
pub async fn verify_with_origin(
    state: &AppState,
    config: Option<Extension<Arc<Config>>>,
    headers: &HeaderMap,
    origin: &str,
) -> Result<Json<Verification>, AppError> {
    verify_inner(state, config, headers, Some(origin)).await
}

async fn verify_inner(
    state: &AppState,
    config: Option<Extension<Arc<Config>>>,
    headers: &HeaderMap,
    origin_override: Option<&str>,
) -> Result<Json<Verification>, AppError> {
    state.access.require_origin(headers)?;
    let member = access::current_member(state, headers).await?;
    let config = configured_for(config, &member.workspace_id).ok_or_else(errors::not_found)?;
    // A disconnected connector is not read. The inventory row's change time fences the health
    // write against a disconnect, or a disconnect and reconnect, during the reads.
    let (e8_settings, left_out, fence) = {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        connector_inventory::require_connected(
            &mut conn,
            &member.workspace_id,
            Provider::GoogleCloud,
        )
        .await?;
        let fence =
            connector_inventory::changed_at(&mut conn, &member.workspace_id, Provider::GoogleCloud)
                .await
                .map_err(errors::database_unavailable)?;
        let settings =
            EssentialEightSettings::resolve_cloud_logging(&mut conn, &member.workspace_id)
                .await
                .map_err(errors::database_unavailable)?;
        let left_out = exclusions::standing(&mut conn, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?;
        (settings, left_out, fence)
    };
    let client =
        schedule::client().map_err(|_| AppError::internal(ErrorCode::ConnectorUnavailable))?;
    let (credential, identity, source_identity, projects, complete) =
        match auth::tokens_with_identity(&client, &config.credentials).await {
            Ok(verified) => {
                #[allow(unused_mut)]
                let mut google = Google::new(client, verified.tokens);
                #[cfg(any(test, feature = "test-support"))]
                if let Some(origin) = origin_override {
                    google = google.with_origin(origin);
                }
                #[cfg(not(any(test, feature = "test-support")))]
                let _ = origin_override;
                let (projects, complete) =
                    verify_with_parameters(&google, &config.scope, &e8_settings, &left_out).await;
                (
                    CredentialState::Accepted,
                    verified.identity,
                    verified.source_identity,
                    projects,
                    complete,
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
                None,
                Vec::new(),
                false,
            ),
        };
    let change = match credential {
        CredentialState::Accepted => verified_health(&projects, complete),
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
    connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::GoogleCloud)
        .await?;
    if connector_inventory::changed_at(&mut tx, &member.workspace_id, Provider::GoogleCloud)
        .await
        .map_err(errors::database_unavailable)?
        != fence
    {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }
    health::record_change(&mut tx, &member.workspace_id, Provider::GoogleCloud, change)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(Verification {
        access: member,
        checked_at: Utc::now(),
        credential,
        identity,
        source_identity,
        health: change.state,
        required_permissions: rules::permissions_for(&config.scope, &e8_settings),
        projects,
        projects_complete: complete,
    }))
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleCloudRunStarted)]
pub struct RunStarted {
    access: Member,
    run_id: String,
}

#[utoipa::path(
    post,
    path = "/api/connectors/google-cloud/runs",
    operation_id = "runGoogleCloudTests",
    responses(
        (status = 202, description = "The run started; its results appear on the connection as each project is read", body = RunStarted),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Cross-origin request refused", body = ApiError),
        (status = 404, description = "The connector is not configured for this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress (google_cloud_run_in_progress), or the connector is disconnected in the inventory (connector_disconnected)", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<RunStarted>), AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(config, &member.workspace_id).ok_or_else(errors::not_found)?;
    let client =
        schedule::client().map_err(|_| AppError::internal(ErrorCode::ConnectorUnavailable))?;
    connector_inventory::lock_provider(&mut tx, &member.workspace_id, Provider::GoogleCloud)
        .await
        .map_err(errors::database_unavailable)?;
    connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::GoogleCloud)
        .await?;
    let id = schedule::claim_requested(&mut tx, &config, &member.member_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::GoogleCloudRunInProgress))?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let pool = state.pool.clone();
    tokio::spawn(async move { schedule::execute_logged(&pool, &config, &client, id).await });
    Ok((
        StatusCode::ACCEPTED,
        Json(RunStarted {
            access: member,
            run_id: id.to_string(),
        }),
    ))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GoogleCloudScheduleRequest)]
pub struct ScheduleRequest {
    interval_hours: i32,
    enabled: bool,
}

#[utoipa::path(
    put,
    path = "/api/connectors/google-cloud/schedule",
    operation_id = "configureGoogleCloudSchedule",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The schedule was saved; the connection with it", body = Connection),
        (status = 400, description = "Invalid interval", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Cross-origin request refused", body = ApiError),
        (status = 404, description = "The connector is not configured for this workspace", body = ApiError)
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
    schedule::save(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        payload.interval_hours,
        payload.enabled,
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
    let connection = read_connection(&mut tx, Some(&config), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(connection))
}

#[cfg(test)]
mod tests {
    use super::{CoverageReason, HealthState, ProjectAccess, verified_health};

    #[test]
    fn p1_281_8_gcp_missing_opt_in_log_entries_permission_never_degrades_verify_health() {
        let opt_in_only = vec![ProjectAccess {
            project_id: "northwind-prod-421".to_owned(),
            project_name: "Northwind production".to_owned(),
            reachable: true,
            missing_permissions: vec!["logging.logEntries.list".to_owned()],
        }];
        let healthy = verified_health(&opt_in_only, true);
        assert_eq!(
            healthy.state,
            HealthState::Verified,
            "missing opt-in logging.logEntries.list must never degrade GCP connector health: {healthy:?}"
        );
        assert_eq!(healthy.reason, None);

        let required_missing = vec![ProjectAccess {
            project_id: "northwind-prod-421".to_owned(),
            project_name: "Northwind production".to_owned(),
            reachable: true,
            missing_permissions: vec!["logging.sinks.list".to_owned()],
        }];
        let degraded = verified_health(&required_missing, true);
        assert_eq!(degraded.state, HealthState::Degraded);
        assert_eq!(degraded.reason, Some(CoverageReason::MissingPermission));
    }
}
