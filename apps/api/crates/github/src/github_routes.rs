use std::{
    fs, io,
    num::NonZeroU64,
    path::PathBuf,
    sync::{Arc, RwLock},
    time::Duration,
};

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use reqwest::Certificate;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, AccessPolicy, Member},
    config::{Lookup, invalid_setting, setting},
    connection_wait,
    connector_contract::health::HealthState,
    connector_inventory::SecretProblem,
    errors,
    github_approval::Outcome,
    github_inventory::{self, Gate, reload_unreadable_key},
    github_repositories::{self, SelectedRepository},
    github_schedule::PREPARE_TIMEOUT,
    github_store,
    github_transport::{
        AppCredentials, CaptureError, GitHubServer, GitHubTransport, InstalledRepository,
        Repository, SourceError, WindowCaptures, WindowSource, certificate_authorities,
    },
    github_window_store::{self, CollectionWindow, WindowStoreError},
    validation,
};

pub mod coverage;
pub mod retrospective;
mod window_parts;

use window_parts::{WindowParts, WindowSummary};

/// Where the bootstrap private key was read from: the setting's name, never its value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum KeySource {
    Setting(&'static str),
    File(String),
}

/// The private key source calls sign with, and the inventory reference it was read from.
#[derive(Clone)]
pub struct ActiveKey {
    pub credentials: Result<Arc<AppCredentials>, SecretProblem>,
    /// The inventory's secret reference; None for the environment bootstrap.
    pub reference: Option<String>,
}

/// The deployment's GitHub connection, held in `AppState::github`.
pub fn connection(state: &AppState) -> Option<&Connection> {
    state
        .github
        .as_deref()
        .and_then(|github| github.downcast_ref::<Connection>())
}

pub struct Connection {
    workspace: String,
    /// `OPEN_COMPLIANCE_GITHUB_REPOSITORY` of a deployment that collected one repository
    /// before repositories were selected by ID. It is read only until that repository is
    /// selected at upgrade.
    bootstrap_repository: Option<(String, String)>,
    app_id: NonZeroU64,
    installation_id: NonZeroU64,
    /// The environment bootstrap key. A key that cannot be read does not stop the server.
    bootstrap: Result<Arc<AppCredentials>, SecretProblem>,
    active: RwLock<ActiveKey>,
    key_source: KeySource,
    secret_directory: Option<PathBuf>,
    transport: GitHubTransport,
}

impl Connection {
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_test(
        workspace: String,
        credentials: AppCredentials,
        transport: GitHubTransport,
    ) -> Self {
        Self::assemble(
            workspace,
            Some(("northwind", "payments-api")),
            Ok(credentials),
            (
                KeySource::Setting("OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY"),
                None,
            ),
            transport,
        )
    }

    fn assemble(
        workspace: String,
        repository: Option<(&str, &str)>,
        bootstrap: Result<AppCredentials, (NonZeroU64, NonZeroU64, SecretProblem)>,
        (key_source, secret_directory): (KeySource, Option<PathBuf>),
        transport: GitHubTransport,
    ) -> Self {
        let ((app_id, installation_id), bootstrap) = match bootstrap {
            Ok(credentials) => (
                (credentials.app_id(), credentials.installation_id()),
                Ok(Arc::new(credentials)),
            ),
            Err((app_id, installation_id, problem)) => ((app_id, installation_id), Err(problem)),
        };
        Self {
            workspace,
            bootstrap_repository: repository
                .map(|(owner, name)| (owner.to_owned(), name.to_owned())),
            app_id,
            installation_id,
            active: RwLock::new(ActiveKey {
                credentials: bootstrap.clone(),
                reference: None,
            }),
            bootstrap,
            key_source,
            secret_directory,
            transport,
        }
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    pub fn installation_id(&self) -> NonZeroU64 {
        self.installation_id
    }

    /// The key every later source call uses, until the next [`Self::use_key`].
    pub fn active(&self) -> ActiveKey {
        match self.active.read() {
            Ok(active) => active.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// The credentials the next source call uses. A key that cannot be read fails the call
    /// as an authentication failure.
    pub fn credentials(&self) -> Result<Arc<AppCredentials>, SourceError> {
        self.active()
            .credentials
            .map_err(|_| SourceError::Authentication)
    }

    /// Replaces the key for every later source call without a restart.
    pub fn use_key(&self, key: ActiveKey) {
        match self.active.write() {
            Ok(mut current) => *current = key,
            Err(poisoned) => *poisoned.into_inner() = key,
        }
    }

    /// Whether the key in force could not be read, so a source call would fail.
    pub(crate) fn key_unreadable(&self) -> bool {
        self.active().credentials.is_err()
    }

    /// Replaces a key that could not be read, and only such a key: a rotation or a scheduled
    /// run that stored a readable key while this one was being read is not overwritten.
    pub fn restore_key(&self, key: ActiveKey) {
        let mut current = match self.active.write() {
            Ok(current) => current,
            Err(poisoned) => poisoned.into_inner(),
        };
        if current.credentials.is_err() {
            *current = key;
        }
    }

    /// The environment bootstrap, in force while the inventory names no reference.
    pub fn bootstrap_key(&self) -> ActiveKey {
        ActiveKey {
            credentials: self.bootstrap.clone(),
            reference: None,
        }
    }

    /// The same App and installation signed with another private key.
    pub fn credentials_with_key(&self, pem: &[u8]) -> Result<AppCredentials, SourceError> {
        AppCredentials::new(self.app_id, self.installation_id, pem)
    }

    pub(crate) fn key_source(&self) -> &KeySource {
        &self.key_source
    }

    /// The directory a rotated private key reference must resolve inside, when configured.
    pub fn secret_directory(&self) -> Option<&std::path::Path> {
        self.secret_directory.as_deref()
    }

    pub(crate) fn transport(&self) -> &GitHubTransport {
        &self.transport
    }

    /// Prepares a window of the bootstrap repository by its name, before it is selected.
    pub(crate) async fn prepare_window(&self) -> Result<WindowSource, SourceError> {
        let repository = self.repository().ok_or(SourceError::Configuration)?;
        self.transport
            .prepare_window(&*self.credentials()?, &repository)
            .await
    }

    /// Prepares a window of one selected repository: the token reaches only that ID.
    pub(crate) async fn prepare_selected(
        &self,
        repository_id: NonZeroU64,
    ) -> Result<WindowSource, SourceError> {
        self.transport
            .prepare_selected(&*self.credentials()?, repository_id)
            .await
    }

    /// Every repository the installation reaches.
    pub(crate) async fn list_installation(&self) -> Result<Vec<InstalledRepository>, SourceError> {
        self.transport
            .list_installation(&*self.credentials()?)
            .await
    }

    pub(crate) async fn capture_window(
        &self,
        source: &WindowSource,
        from: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<WindowCaptures, SourceError> {
        self.transport
            .capture_prepared_window(source, from, until)
            .await
    }

    /// The bootstrap repository, while the deployment still names one.
    pub(crate) fn repository(&self) -> Option<Repository<'_>> {
        self.bootstrap_repository
            .as_ref()
            .map(|(owner, name)| Repository { owner, name })
    }

    /// The bootstrap repository as `owner/name`.
    pub(crate) fn bootstrap_name(&self) -> Option<String> {
        self.repository()
            .map(|repository| format!("{}/{}", repository.owner, repository.name))
    }

    pub(crate) fn take_rate_limit_wait(&self) -> Option<Duration> {
        self.transport.take_rate_limit_wait()
    }

    /// The pieces that prove the installation can read the configured repository.
    pub fn verification_parts(&self) -> (&GitHubTransport, Option<Repository<'_>>) {
        (&self.transport, self.repository())
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Connection {
    pub fn fixture(
        workspace: String,
        credentials: AppCredentials,
        transport: GitHubTransport,
    ) -> Self {
        Self::assemble(
            workspace,
            Some(("example", "app")),
            Ok(credentials),
            (
                KeySource::Setting("OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY"),
                None,
            ),
            transport,
        )
    }

    pub fn fixture_for(
        workspace: String,
        repository: (&str, &str),
        credentials: AppCredentials,
        transport: GitHubTransport,
        secret_directory: Option<PathBuf>,
    ) -> Self {
        Self::assemble(
            workspace,
            Some(repository),
            Ok(credentials),
            (
                KeySource::File("/run/secrets/github_app_key".into()),
                secret_directory,
            ),
            transport,
        )
    }

    /// A connection of a deployment that names no bootstrap repository.
    pub fn fixture_without_repository(
        workspace: String,
        credentials: AppCredentials,
        transport: GitHubTransport,
    ) -> Self {
        Self::assemble(
            workspace,
            None,
            Ok(credentials),
            (
                KeySource::Setting("OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY"),
                None,
            ),
            transport,
        )
    }

    /// A connection whose bootstrap key file could not be read at start.
    pub fn fixture_without_bootstrap_key(
        workspace: String,
        transport: GitHubTransport,
        secret_directory: Option<PathBuf>,
    ) -> Self {
        Self::assemble(
            workspace,
            Some(("example", "app")),
            Err((
                NonZeroU64::new(1).expect("nonzero"),
                NonZeroU64::new(2).expect("nonzero"),
                SecretProblem::Unreadable,
            )),
            (
                KeySource::File("/run/secrets/github_app_key".into()),
                secret_directory,
            ),
            transport,
        )
    }
}

/// The address of a GitHub other than github.com.
pub const ADDRESS_SETTING: &str = "OPEN_COMPLIANCE_GITHUB_URL";
/// The PEM file with the authority that signed that GitHub's certificate, when no public one did.
pub const AUTHORITY_SETTING: &str = "OPEN_COMPLIANCE_GITHUB_CA_FILE";
/// Deployment setting naming the workspace that owns the GitHub connection.
pub const WORKSPACE_SETTING: &str = "OPEN_COMPLIANCE_GITHUB_WORKSPACE";

pub fn configure(policy: &AccessPolicy, oidc_configured: bool) -> io::Result<Option<Connection>> {
    configure_with(policy, oidc_configured, &setting)
}

/// [`configure`] reading each setting through `read`.
pub fn configure_with(
    policy: &AccessPolicy,
    oidc_configured: bool,
    read: Lookup<'_>,
) -> io::Result<Option<Connection>> {
    let workspace = read(WORKSPACE_SETTING);
    let repo = read("OPEN_COMPLIANCE_GITHUB_REPOSITORY");
    let app_id = read("OPEN_COMPLIANCE_GITHUB_APP_ID");
    let installation_id = read("OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID");
    let pem = read("OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY");
    let file = read("OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE");

    if workspace.is_none()
        && repo.is_none()
        && app_id.is_none()
        && installation_id.is_none()
        && pem.is_none()
        && file.is_none()
    {
        return Ok(None);
    }
    // An App saved from the page and not installed yet is a connection still being made, not a
    // refused one: the page asks for the install, which brings the installation's ID.
    if installation_id.is_none() && app_id.is_some() && repo.is_none() {
        return Ok(None);
    }
    if policy.public_demo {
        return Err(io::Error::other(
            "GitHub capture is unavailable in public demo mode",
        ));
    }
    if !oidc_configured {
        return Err(io::Error::other(
            "configure shared OIDC sign-in before enabling GitHub capture",
        ));
    }

    let workspace = workspace
        .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
        .ok_or_else(|| {
            invalid_setting(
                WORKSPACE_SETTING,
                "must name the private workspace that owns the GitHub connection",
            )
        })?;
    // Read only to select the repository an earlier version collected, at upgrade.
    let repository = repo
        .as_deref()
        .map(|repo| {
            repo.split_once('/')
                .filter(|(owner, name)| Repository { owner, name }.valid())
                .ok_or_else(|| {
                    invalid_setting(
                        "OPEN_COMPLIANCE_GITHUB_REPOSITORY",
                        "must be a repository as owner/name",
                    )
                })
        })
        .transpose()?;
    let app_id = app_id.and_then(|id| id.parse().ok()).ok_or_else(|| {
        invalid_setting(
            "OPEN_COMPLIANCE_GITHUB_APP_ID",
            "must be the GitHub App's numeric ID",
        )
    })?;
    let installation_id = installation_id
        .and_then(|id| id.parse().ok())
        .ok_or_else(|| {
            invalid_setting(
                "OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID",
                "must be the numeric ID of the App's installation",
            )
        })?;
    let (server, authorities) = configured_server(read)?;
    // A connector secret never stops the server: a key that cannot be read leaves GitHub
    // failing until the inventory's active reference, or a fixed bootstrap, can be read.
    let (key, key_source) = match (pem, file) {
        (Some(pem), None) => (
            Ok(pem.into_bytes()),
            KeySource::Setting("OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY"),
        ),
        (None, Some(file)) => (
            fs::read(&file).map_err(|_| SecretProblem::Unreadable),
            KeySource::File(file),
        ),
        _ => {
            return Err(invalid_setting(
                "OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE",
                "or OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY must be set, and not both",
            ));
        }
    };
    let bootstrap = key
        .and_then(|key| {
            AppCredentials::new(app_id, installation_id, &key)
                .map_err(|_| SecretProblem::InvalidKey)
        })
        .map_err(|problem| (app_id, installation_id, problem));

    Ok(Some(Connection::assemble(
        workspace,
        repository,
        bootstrap,
        (
            key_source,
            crate::connector_inventory::secret_reference::configured_directory()?,
        ),
        GitHubTransport::for_server(server, authorities).map_err(io::Error::other)?,
    )))
}

/// The GitHub the settings name, github.com without an address, and the certificate authorities
/// trusted for a GitHub of the company's own.
pub(crate) fn configured_server(read: Lookup<'_>) -> io::Result<(GitHubServer, Vec<Certificate>)> {
    let server = match read(ADDRESS_SETTING) {
        None => GitHubServer::github_com(),
        Some(address) => GitHubServer::parse(&address).ok_or_else(|| {
            invalid_setting(
                ADDRESS_SETTING,
                "must be the https address of your GitHub, such as https://github.example.com, without a path",
            )
        })?,
    };
    let authorities = match read(AUTHORITY_SETTING) {
        Some(file) if !server.is_github_com() => fs::read(file)
            .ok()
            .and_then(|pem| certificate_authorities(&pem))
            .ok_or_else(|| {
                invalid_setting(
                    AUTHORITY_SETTING,
                    "must name a PEM file with the certificate of the authority that signed your GitHub's own",
                )
            })?,
        _ => Vec::new(),
    };
    Ok((server, authorities))
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionStatus {
    workspace_id: String,
    member_id: String,
    configured: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    repository: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifyConnectionRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum Reachability {
    Reachable,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionVerification {
    workspace_id: String,
    member_id: String,
    reachability: Reachability,
    coverage: CollectionCoverage,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct CollectionCoverage {
    /// Exclusive end of the last complete collection window, when recorded.
    #[schema(required = true)]
    checkpoint: Option<DateTime<Utc>>,
    /// Latest recorded collection attempt, including an incomplete attempt.
    #[schema(required = true)]
    last_window: Option<CoverageWindow>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct CoverageWindow {
    from: DateTime<Utc>,
    until: DateTime<Utc>,
    recorded_at: DateTime<Utc>,
    complete: bool,
    #[schema(required = true)]
    reason: Option<&'static str>,
}

impl From<github_window_store::RecordedWindow> for CoverageWindow {
    fn from(window: github_window_store::RecordedWindow) -> Self {
        let reason = window.failure.map(|failure| {
            let error = serde_json::from_value(serde_json::Value::String(failure))
                .unwrap_or(SourceError::Unavailable);
            source_status(error).1
        });
        Self {
            from: window.from,
            until: window.until,
            recorded_at: window.recorded_at,
            complete: reason.is_none(),
            reason,
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CaptureRequest {
    workspace_id: String,
    pull_request: u32,
    /// Selected repository ID, as a decimal string. Optional while one repository is selected.
    repository_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CaptureResult {
    check_id: String,
    outcome: Outcome,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WindowRequest {
    workspace_id: String,
    /// Required when backfillRunId is supplied.
    member_id: Option<String>,
    /// Decimal history run ID. Requires a non-null memberId.
    backfill_run_id: Option<String>,
    /// Selected repository ID, as a decimal string. Optional while one repository is selected.
    repository_id: Option<String>,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum WindowStatus {
    Complete,
    Incomplete,
}

#[derive(Serialize, ToSchema)]
pub struct WindowResult {
    status: WindowStatus,
    checkpoint: Option<DateTime<Utc>>,
    captured: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
}

#[derive(Serialize, ToSchema)]
#[serde(untagged)]
pub enum WindowReplyBody {
    Result(WindowResult),
    Error(ApiError),
}

type WindowReply = (StatusCode, Json<WindowReplyBody>);

pub fn denied() -> AppError {
    errors::forbidden(ErrorCode::PermissionDenied)
}

/// The workspace's connection, ready to sign: a key that could not be read is read again
/// first, so a restored key file reaches manual collection without a restart.
pub(crate) async fn connection_for<'a>(
    state: &'a AppState,
    member: &Member,
    workspace_id: &str,
) -> Result<&'a Connection, AppError> {
    if member.workspace_id != workspace_id {
        return Err(denied());
    }
    let connection = connection(state)
        .filter(|item| item.workspace == member.workspace_id)
        .ok_or_else(errors::not_found)?;
    if connection.key_unreadable() {
        let mut database = connection_wait::acquire(&state.pool)
            .await
            .map_err(errors::database_unavailable)?;
        reload_unreadable_key(&mut database, connection)
            .await
            .map_err(errors::database_unavailable)?;
    }
    Ok(connection)
}

/// The repository a manual collection reads: one selected by ID, or, while nothing in the
/// installation is decided, the bootstrap repository by name.
#[derive(Clone)]
enum Target {
    Bootstrap,
    Selected(SelectedRepository),
}

/// Resolves the repository a manual collection asks for. Without an ID the one selected
/// repository is meant; a repository that is not selected in this workspace is refused, and
/// so is the bootstrap repository once any repository of the installation is decided.
async fn target(
    pool: &PgPool,
    connection: &Connection,
    workspace: &str,
    requested: Option<&str>,
) -> Result<Target, AppError> {
    let requested = requested
        .map(|value| {
            value
                .bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| value.parse::<NonZeroU64>().ok())
                .flatten()
                .ok_or_else(errors::invalid)
        })
        .transpose()?;
    let mut database = pool.acquire().await.map_err(errors::database_unavailable)?;
    let mut selected =
        github_repositories::selected(&mut database, workspace, connection.installation_id())
            .await
            .map_err(errors::database_unavailable)?;
    match requested {
        Some(id) => selected
            .into_iter()
            .find(|repository| repository.id == id)
            .map(Target::Selected)
            .ok_or_else(not_selected),
        None if selected.len() == 1 => Ok(Target::Selected(selected.remove(0))),
        None if selected.is_empty()
            && connection.repository().is_some()
            && github_repositories::nothing_decided(
                &mut database,
                workspace,
                connection.installation_id(),
            )
            .await
            .map_err(errors::database_unavailable)? =>
        {
            Ok(Target::Bootstrap)
        }
        None if selected.is_empty() => Err(not_selected()),
        None => Err(errors::invalid_code(ErrorCode::RepositoryRequired)),
    }
}

fn not_selected() -> AppError {
    errors::conflict(ErrorCode::ConnectorRepositoryNotSelected)
}

/// A disconnected connector, or a selection without the repository, starts no collection.
/// Checked before the upstream call so GitHub is not asked in vain.
async fn may_collect(
    pool: &PgPool,
    connection: &Connection,
    target: &Target,
) -> Result<(), AppError> {
    let mut database = pool.acquire().await.map_err(errors::database_unavailable)?;
    require_collecting(&mut database, connection, target).await
}

/// The same check inside the transaction that stores the work: the inventory row and the
/// selected repository's row are held `FOR SHARE`, so a disconnect, scope change or decision
/// committed meanwhile waits for the write, and one committed before it refuses the write.
async fn require_collecting(
    database: &mut sqlx::PgConnection,
    connection: &Connection,
    target: &Target,
) -> Result<(), AppError> {
    let (workspace, installation) = (connection.workspace(), connection.installation_id());
    if let Target::Selected(repository) = target {
        crate::connector_inventory::require_connected(
            database,
            workspace,
            crate::connector_contract::Provider::Github,
        )
        .await?;
        return if github_repositories::still_selected(
            database,
            workspace,
            installation,
            repository.id,
        )
        .await
        .map_err(errors::database_unavailable)?
        {
            Ok(())
        } else {
            Err(not_selected())
        };
    }
    match crate::github_inventory::gate(database, connection)
        .await
        .map_err(errors::database_unavailable)?
    {
        Gate::Collect => {}
        Gate::Disconnected => {
            return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
        }
        Gate::NotSelected => return Err(not_selected()),
    }
    if github_repositories::nothing_decided(database, workspace, installation)
        .await
        .map_err(errors::database_unavailable)?
    {
        Ok(())
    } else {
        Err(not_selected())
    }
}

fn source_error_code(error: SourceError) -> (StatusCode, ErrorCode) {
    match error {
        SourceError::RateLimited => (StatusCode::TOO_MANY_REQUESTS, ErrorCode::SourceRateLimited),
        SourceError::ScopeDenied => (StatusCode::BAD_GATEWAY, ErrorCode::SourceScopeUnavailable),
        SourceError::Authentication => (
            StatusCode::BAD_GATEWAY,
            ErrorCode::SourceAuthenticationFailed,
        ),
        SourceError::InvalidResponse | SourceError::ResponseTooLarge => {
            (StatusCode::BAD_GATEWAY, ErrorCode::SourceCoverageIncomplete)
        }
        SourceError::PageLimit => (StatusCode::BAD_GATEWAY, ErrorCode::SourcePageLimit),
        SourceError::WindowLimit => (StatusCode::BAD_GATEWAY, ErrorCode::SourceWindowLimit),
        _ => (StatusCode::BAD_GATEWAY, ErrorCode::SourceUnavailable),
    }
}

pub(crate) fn source_status(error: SourceError) -> (StatusCode, &'static str) {
    let (status, code) = source_error_code(error);
    (status, code.as_str())
}

pub(crate) fn source_error(error: SourceError) -> AppError {
    let (status, code) = source_error_code(error);
    AppError::new(status, code)
}

#[utoipa::path(
    get,
    path = "/api/connectors/github",
    responses(
        (status = 200, description = "GitHub connector status for the operator's workspace", body = ConnectionStatus),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "Unavailable in public demo mode", body = ApiError)
    )
)]
pub async fn status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ConnectionStatus>, AppError> {
    let member = access::current_member(&state, &headers).await?;
    let connection = connection(&state).filter(|item| item.workspace == member.workspace_id);
    Ok(Json(ConnectionStatus {
        workspace_id: member.workspace_id,
        member_id: member.member_id,
        configured: connection.is_some(),
        repository: connection.and_then(|item| item.bootstrap_name()),
    }))
}

#[utoipa::path(
    post,
    path = "/api/connectors/github/verify",
    operation_id = "verifyGitHubConnection",
    request_body = VerifyConnectionRequest,
    responses(
        (status = 200, description = "GitHub repository reachability and recorded collection coverage for the verified scope", body = ConnectionVerification),
        (status = 400, description = "Invalid verification request", body = ApiError),
        (status = 401, description = "A current session is required", body = ApiError),
        (status = 403, description = "Scope, role, actor binding, or request origin was refused", body = ApiError),
        (status = 404, description = "No connection in this scope", body = ApiError),
        (status = 409, description = "The GitHub connector is disconnected", body = ApiError),
        (status = 429, description = "GitHub rate limited the verification", body = ApiError),
        (status = 502, description = "GitHub could not verify the configured repository or read scopes", body = ApiError),
        (status = 500, description = "The current session or recorded coverage could not be read", body = ApiError)
    )
)]
pub async fn verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<VerifyConnectionRequest>, JsonRejection>,
) -> Result<Json<ConnectionVerification>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    if member.member_id != payload.member_id {
        return Err(denied());
    }
    let connection = connection_for(&state, &member, &payload.workspace_id).await?;
    {
        let mut database = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        if github_inventory::disconnected(&mut database, connection)
            .await
            .map_err(errors::database_unavailable)?
        {
            return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
        }
    }
    if let Some(repository) = connection.repository() {
        let observation_order = coverage::reserve_observation_order(&state.pool).await?;
        let outcome = match connection.credentials() {
            Ok(credentials) => tokio::time::timeout(
                Duration::from_secs(30),
                connection
                    .transport
                    .verify_repository(&credentials, &repository),
            )
            .await
            .map_err(|_| None)
            .and_then(|result| result.map_err(Some)),
            Err(error) => Err(Some(error)),
        };

        // Recheck the operator before disclosing even a provider error or recording health.
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(errors::database_unavailable)?;
        access::require_same_member(&mut tx, &state, &headers, &member).await?;
        if github_inventory::gate(&mut tx, connection)
            .await
            .map_err(errors::database_unavailable)?
            == Gate::Disconnected
        {
            return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
        }
        let repository_id = match outcome {
            Ok(repository_id) => repository_id,
            Err(error) => {
                let (change, failure) = match error {
                    Some(error) => (github_inventory::source_health(error), source_error(error)),
                    None => (
                        github_inventory::timeout_health(),
                        AppError::bad_gateway(ErrorCode::SourceTimeout),
                    ),
                };
                github_inventory::record_health(&mut tx, &member.workspace_id, change)
                    .await
                    .map_err(errors::database_unavailable)?;
                tx.commit().await.map_err(errors::database_unavailable)?;
                return Err(failure);
            }
        };
        let coverage = coverage::record_observation(
            &mut tx,
            &state.access,
            &member,
            connection,
            repository_id,
            observation_order,
        )
        .await?;
        // The first verification after the upgrade selects the bootstrap repository by its ID.
        if let Some(name) = connection.bootstrap_name() {
            github_repositories::select_at_upgrade(
                &mut tx,
                &member.workspace_id,
                connection.installation_id(),
                repository_id,
                &name,
                Some(&member.member_id),
            )
            .await
            .map_err(errors::database_unavailable)?;
        }
        github_inventory::record_health(
            &mut tx,
            &member.workspace_id,
            github_inventory::verified_health(),
        )
        .await
        .map_err(errors::database_unavailable)?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(ConnectionVerification {
            workspace_id: member.workspace_id,
            member_id: member.member_id,
            reachability: Reachability::Reachable,
            coverage,
        }));
    }

    // Without the legacy bootstrap repository setting, verify every selected repository or, when
    // none is selected yet, the installation itself.
    let selected = {
        let mut database = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        github_repositories::selected(
            &mut database,
            &member.workspace_id,
            connection.installation_id(),
        )
        .await
        .map_err(errors::database_unavailable)?
    };
    let outcome = match connection.credentials() {
        Err(error) => Err((github_inventory::source_health(error), source_error(error))),
        Ok(credentials) if selected.is_empty() => {
            match tokio::time::timeout(
                Duration::from_secs(30),
                connection.transport.list_installation(&credentials),
            )
            .await
            {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(error)) => {
                    Err((github_inventory::source_health(error), source_error(error)))
                }
                Err(_) => Err((
                    github_inventory::timeout_health(),
                    AppError::bad_gateway(ErrorCode::SourceTimeout),
                )),
            }
        }
        Ok(credentials) => {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            let mut reached = false;
            let mut errors = Vec::new();
            let mut timed_out = false;
            for repository in &selected {
                match tokio::time::timeout_at(
                    deadline,
                    connection
                        .transport
                        .verify_selected(&credentials, repository.id),
                )
                .await
                {
                    Ok(Ok(())) => reached = true,
                    Ok(Err(error)) => errors.push(error),
                    Err(_) => {
                        timed_out = true;
                        errors.push(SourceError::Unavailable);
                        break;
                    }
                }
            }
            if errors.is_empty() {
                Ok(())
            } else {
                let change = github_inventory::probe_health(&errors, reached);
                let failure =
                    if timed_out && errors.iter().all(|err| *err == SourceError::Unavailable) {
                        AppError::bad_gateway(ErrorCode::SourceTimeout)
                    } else {
                        source_error(github_inventory::worst_source_error(&errors))
                    };
                Err((change, failure))
            }
        }
    };

    // Recheck the operator before disclosing even a provider error or recording health.
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    if github_inventory::gate(&mut tx, connection)
        .await
        .map_err(errors::database_unavailable)?
        == Gate::Disconnected
    {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }
    match outcome {
        Ok(()) => {
            github_inventory::record_health(
                &mut tx,
                &member.workspace_id,
                github_inventory::verified_health(),
            )
            .await
            .map_err(errors::database_unavailable)?;
            let coverage = coverage::selected_coverage(
                &mut tx,
                &member.workspace_id,
                connection.installation_id(),
            )
            .await?;
            tx.commit().await.map_err(errors::database_unavailable)?;
            Ok(Json(ConnectionVerification {
                workspace_id: member.workspace_id,
                member_id: member.member_id,
                reachability: Reachability::Reachable,
                coverage,
            }))
        }
        Err((change, failure)) => {
            github_inventory::record_health(&mut tx, &member.workspace_id, change)
                .await
                .map_err(errors::database_unavailable)?;
            tx.commit().await.map_err(errors::database_unavailable)?;
            Err(failure)
        }
    }
}

#[utoipa::path(
    post,
    path = "/api/connectors/github/capture",
    request_body = CaptureRequest,
    responses(
        (status = 200, description = "Stored or existing evidence for the captured change", body = CaptureResult),
        (status = 400, description = "Invalid capture request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Scope, role, or request origin was refused", body = ApiError),
        (status = 404, description = "No connection in the workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected or its selection leaves out the configured repository", body = ApiError),
        (status = 429, description = "GitHub rate limited the call", body = ApiError),
        (status = 502, description = "GitHub could not supply the pull request", body = ApiError)
    )
)]
pub async fn capture(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CaptureRequest>, JsonRejection>,
) -> Result<Json<CaptureResult>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    let number = NonZeroU64::new(u64::from(payload.pull_request))
        .ok_or_else(|| errors::invalid_code(ErrorCode::InvalidPullRequest))?;
    let member = access::current_member(&state, &headers).await?;
    let connection = connection_for(&state, &member, &payload.workspace_id).await?;
    let target = target(
        &state.pool,
        connection,
        &member.workspace_id,
        payload.repository_id.as_deref(),
    )
    .await?;
    may_collect(&state.pool, connection, &target).await?;
    let upstream = match connection.credentials() {
        Ok(credentials) => tokio::time::timeout(Duration::from_secs(30), async {
            match &target {
                Target::Bootstrap => {
                    let repository = connection
                        .repository()
                        .ok_or(CaptureError::Source(SourceError::Configuration))?;
                    let full_name = format!("{}/{}", repository.owner, repository.name);
                    let captured = connection
                        .transport
                        .capture(&credentials, repository, number)
                        .await?;
                    Ok((captured, full_name))
                }
                Target::Selected(selected) => {
                    let source = connection
                        .prepare_selected(selected.id)
                        .await
                        .map_err(CaptureError::Source)?;
                    let captured = connection.transport.capture_from(&source, number).await?;
                    Ok((captured, source.full_name().to_owned()))
                }
            }
        })
        .await
        .map_err(|_| None)
        .and_then(|result: Result<_, CaptureError>| result.map_err(Some)),
        Err(error) => Err(Some(CaptureError::Source(error))),
    };

    // The upstream request runs without a DB lock. Recheck the same session when storing.
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    require_collecting(&mut tx, connection, &target).await?;
    let (captured, full_name) = match upstream {
        Ok(result) => result,
        Err(Some(CaptureError::PullRequestNotFound)) => {
            return Err(AppError::bad_gateway(ErrorCode::PullRequestNotFound));
        }
        Err(Some(CaptureError::Source(error))) => {
            github_inventory::record_health(
                &mut tx,
                &member.workspace_id,
                github_inventory::source_health(error),
            )
            .await
            .map_err(errors::database_unavailable)?;
            tx.commit().await.map_err(errors::database_unavailable)?;
            return Err(source_error(error));
        }
        Err(None) => {
            github_inventory::record_health(
                &mut tx,
                &member.workspace_id,
                github_inventory::timeout_health(),
            )
            .await
            .map_err(errors::database_unavailable)?;
            tx.commit().await.map_err(errors::database_unavailable)?;
            return Err(AppError::bad_gateway(ErrorCode::SourceTimeout));
        }
    };
    let Some((owner, name)) = full_name.split_once('/') else {
        github_inventory::record_health(
            &mut tx,
            &member.workspace_id,
            github_inventory::source_health(SourceError::InvalidResponse),
        )
        .await
        .map_err(errors::database_unavailable)?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Err(source_error(SourceError::InvalidResponse));
    };
    let repository = Repository { owner, name };
    let partial_errors: Vec<SourceError> = [captured.review_failure, captured.dismissal_failure]
        .into_iter()
        .flatten()
        .collect();
    let health_change = github_inventory::partial_source_health(&partial_errors);
    let stored = github_store::store_capture(
        &mut tx,
        state.evidence_store.as_ref(),
        &member.workspace_id,
        &repository,
        number,
        captured,
    )
    .await
    .map_err(|_| AppError::internal(ErrorCode::CaptureUnavailable))?;
    github_inventory::record_health(&mut tx, &member.workspace_id, health_change)
        .await
        .map_err(errors::database_unavailable)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "github_evidence_captured",
        Some(&stored.check_id),
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(CaptureResult {
        check_id: stored.check_id,
        outcome: stored.outcome,
    }))
}

#[utoipa::path(
    post,
    path = "/api/connectors/github/window",
    request_body = WindowRequest,
    responses(
        (status = 200, description = "Collection coverage and durable checkpoint", body = WindowResult),
        (status = 400, description = "Invalid or future collection window", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Scope, role, or request origin was refused", body = ApiError),
        (status = 404, description = "No connection or matching backfill run in the workspace", body = ApiError),
        (status = 409, description = "Checkpoint conflict, changed backfill scope, a disconnected connector or a selection without the configured repository", body = WindowReplyBody),
        (status = 429, description = "GitHub rate limited the request", body = ApiError),
        (status = 502, description = "GitHub could not start collection", body = ApiError)
    )
)]
pub async fn capture_window(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<WindowRequest>, JsonRejection>,
) -> Result<WindowReply, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    if payload.backfill_run_id.is_some() && payload.member_id.is_none() {
        return Err(errors::invalid());
    }
    if payload.from >= payload.until
        || !payload.from.timestamp_subsec_nanos().is_multiple_of(1_000)
        || !payload.until.timestamp_subsec_nanos().is_multiple_of(1_000)
    {
        return Err(errors::invalid_code(ErrorCode::InvalidCollectionWindow));
    }
    let member = access::current_member(&state, &headers).await?;
    if payload
        .member_id
        .as_deref()
        .is_some_and(|expected| expected != member.member_id)
    {
        return Err(denied());
    }
    if !github_window_store::has_ended(&state.pool, payload.until)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::invalid_code(ErrorCode::InvalidCollectionWindow));
    }
    let connection = connection_for(&state, &member, &payload.workspace_id).await?;
    let target = target(
        &state.pool,
        connection,
        &member.workspace_id,
        payload.repository_id.as_deref(),
    )
    .await?;
    may_collect(&state.pool, connection, &target).await?;
    let installation_id = connection.installation_id();
    let backfill = if let Some(run_id) = payload.backfill_run_id.as_deref() {
        let run = backfill_scope(&state.pool, &member.workspace_id, run_id).await?;
        if installation_id != run.installation_id
            || matches!(&target, Target::Selected(selected) if selected.id != run.repository_id)
        {
            return Err(errors::conflict(ErrorCode::BackfillScopeChanged));
        }
        if payload.from < run.window_from || payload.until >= run.due_at {
            return Err(errors::invalid_code(ErrorCode::InvalidCollectionWindow));
        }
        Some(run)
    } else {
        None
    };
    let prepared = tokio::time::timeout(PREPARE_TIMEOUT, async {
        match &target {
            Target::Bootstrap => connection.prepare_window().await,
            Target::Selected(selected) => connection.prepare_selected(selected.id).await,
        }
    })
    .await
    .map_err(|_| None)
    .and_then(|result| result.map_err(Some));

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    require_collecting(&mut tx, connection, &target).await?;
    let prepared = match prepared {
        Ok(prepared) => prepared,
        Err(error) => {
            let (change, failure) = match error {
                Some(error) => (github_inventory::source_health(error), source_error(error)),
                None => (
                    github_inventory::timeout_health(),
                    AppError::bad_gateway(ErrorCode::SourceTimeout),
                ),
            };
            github_inventory::record_health(&mut tx, &member.workspace_id, change)
                .await
                .map_err(errors::database_unavailable)?;
            tx.commit().await.map_err(errors::database_unavailable)?;
            return Err(failure);
        }
    };
    if backfill
        .as_ref()
        .is_some_and(|run| prepared.repository_id != run.repository_id)
    {
        return Err(errors::conflict(ErrorCode::BackfillScopeChanged));
    }
    let Some((owner, name)) = prepared.full_name().split_once('/') else {
        github_inventory::record_health(
            &mut tx,
            &member.workspace_id,
            github_inventory::source_health(SourceError::InvalidResponse),
        )
        .await
        .map_err(errors::database_unavailable)?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Err(source_error(SourceError::InvalidResponse));
    };
    let window = CollectionWindow {
        range: payload.from..payload.until,
        first_start: backfill.map(|run| run.window_from),
    };
    match github_window_store::preflight(
        &mut tx,
        &member.workspace_id,
        installation_id,
        prepared.repository_id,
        &window,
    )
    .await
    {
        Ok(Some(replay)) => return finish_window(tx, &member, replay.into()).await,
        Ok(None) => tx.commit().await.map_err(errors::database_unavailable)?,
        Err(error) => return window_error(error),
    }

    window_parts::collect(
        WindowParts {
            state: &state,
            headers: &headers,
            member: &member,
            connection,
            target: &target,
            source: &prepared,
            repository: Repository { owner, name },
            first_start: window.first_start,
        },
        payload.from,
        payload.until,
    )
    .await
}

struct BackfillScope {
    installation_id: NonZeroU64,
    repository_id: NonZeroU64,
    window_from: DateTime<Utc>,
    due_at: DateTime<Utc>,
}

fn parse_backfill_run_id(run_id: &str) -> Result<i64, AppError> {
    validation::parse_positive_id(run_id)
        .ok_or_else(|| errors::invalid_code(ErrorCode::InvalidBackfillRun))
}

async fn backfill_scope(
    pool: &PgPool,
    workspace: &str,
    run_id: &str,
) -> Result<BackfillScope, AppError> {
    let run_id = parse_backfill_run_id(run_id)?;
    let (installation, repository, window_from, due_at): (String, String, _, _) = sqlx::query_as(
        "SELECT installation_id::text, repository_id::text, window_from, due_at
         FROM github_scheduled_check_runs
         WHERE workspace_id = $1 AND id = $2 AND reason = 'source_window_limit'",
    )
    .bind(workspace)
    .bind(run_id)
    .fetch_optional(pool)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    let invalid_scope = || AppError::internal(ErrorCode::CollectionUnavailable);
    Ok(BackfillScope {
        installation_id: installation.parse().map_err(|_| invalid_scope())?,
        repository_id: repository.parse().map_err(|_| invalid_scope())?,
        window_from,
        due_at,
    })
}

fn window_error(error: WindowStoreError) -> Result<WindowReply, AppError> {
    match error {
        WindowStoreError::NonContiguous(checkpoint) => Ok((
            StatusCode::CONFLICT,
            Json(WindowReplyBody::Result(WindowResult {
                status: WindowStatus::Incomplete,
                checkpoint: Some(checkpoint),
                captured: 0,
                reason: Some("non_contiguous_window"),
            })),
        )),
        _ => Err(AppError::internal(ErrorCode::CollectionUnavailable)),
    }
}

async fn finish_window(
    mut tx: Transaction<'_, Postgres>,
    member: &Member,
    outcome: WindowSummary,
) -> Result<WindowReply, AppError> {
    let reason = outcome.reason;
    let mut health_change = github_inventory::run_health(outcome.complete, reason);
    if !outcome.complete && outcome.captured > 0 && health_change.state == HealthState::Revoked {
        health_change.state = HealthState::Degraded;
    }
    github_inventory::record_health(&mut tx, &member.workspace_id, health_change)
        .await
        .map_err(errors::database_unavailable)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "github_window_collected",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::OK,
        Json(WindowReplyBody::Result(WindowResult {
            status: if outcome.complete {
                WindowStatus::Complete
            } else {
                WindowStatus::Incomplete
            },
            checkpoint: outcome.checkpoint,
            captured: outcome.captured,
            reason,
        })),
    ))
}
