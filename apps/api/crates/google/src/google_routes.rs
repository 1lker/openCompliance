pub mod collect;
pub mod grant;
pub mod roster;
pub mod screen;

use std::{io, sync::Arc};

use axum::{
    Extension, Form, Json,
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use oauth2::{AuthorizationCode, ClientSecret, CsrfToken, PkceCodeChallenge, PkceCodeVerifier};
use open_compliance_connectors::{
    oauth_return_page::ReturnPage,
    people_source::{AccountState, DirectoryAccount, ReadFailure},
};
use open_compliance_core::route_guard::{Cause, Refusal};
use open_compliance_google_workspace::{
    Directory, Scope, SourceError,
    oauth::{OAuth, RefreshError},
    valid_customer,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use crate::{
    AppError, AppState, ErrorCode, access,
    config::{Lookup, setting},
    connector_contract::{
        Provider,
        health::{self, HealthState},
    },
    errors, validation,
};

const CALLBACK: &str = "/api/connectors/google-workspace/callback";
/// Where the browser lands when the guard refuses the consent's completion.
const SCREEN: &str = "/google-workspace";
/// The search parameter of [`SCREEN`] that names why the consent was not completed.
const CONSENT_ERROR: &str = "consentError";
pub(crate) const CONSENTED: &str = "google_workspace_consented";

#[derive(Clone)]
pub struct AlertCenterConfig {
    credentials_file: std::path::PathBuf,
    delegated_admin: String,
    client: open_compliance_google_workspace::alert_center::AlertCenterClient,
}

impl std::fmt::Debug for AlertCenterConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AlertCenterConfig")
            .field("delegated_admin", &self.delegated_admin)
            .finish_non_exhaustive()
    }
}

impl AlertCenterConfig {
    pub fn new(
        credentials_file: std::path::PathBuf,
        delegated_admin: String,
        client: open_compliance_google_workspace::alert_center::AlertCenterClient,
    ) -> Self {
        Self {
            credentials_file,
            delegated_admin,
            client,
        }
    }

    pub(crate) async fn collect(
        &self,
        customer: &str,
    ) -> open_compliance_google_workspace::alert_center::AlertCenterReading {
        use open_compliance_google_workspace::alert_center::{
            AlertCenterError, AlertCenterReading, ServiceAccountKey,
        };
        let secret = match open_compliance_connectors::secret_file::read(&self.credentials_file)
            .await
        {
            Ok(secret) => secret,
            Err(_) => return AlertCenterReading::Attempted(Err(AlertCenterError::Configuration)),
        };
        let key = match ServiceAccountKey::from_json(secret.as_str()) {
            Ok(key) => key,
            Err(error) => return AlertCenterReading::Attempted(Err(error)),
        };
        drop(secret);
        AlertCenterReading::Attempted(
            self.client
                .list_alerts(customer, &key, &self.delegated_admin)
                .await,
        )
    }
}

pub struct Config {
    workspace: String,
    customer: String,
    /// The retired `OPEN_COMPLIANCE_GOOGLE_USER_IDS` list; it only seeds the roster once.
    legacy_user_ids: Option<Vec<String>>,
    secret_file: String,
    fingerprint: Vec<u8>,
    oauth: OAuth,
    secret: ClientSecret,
    directory: Directory,
    /// Present when the server encryption secret is set up: consent then keeps a sealed refresh
    /// token and collection can run on a schedule.
    seal: Option<grant::TokenSeal>,
    /// Opt-in service-account credentials with domain-wide delegation strictly for
    /// `https://www.googleapis.com/auth/apps.alerts`.
    alert_center: Option<AlertCenterConfig>,
}

impl Config {
    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    pub fn customer(&self) -> &str {
        &self.customer
    }

    pub fn client(&self) -> (&OAuth, &ClientSecret) {
        (&self.oauth, &self.secret)
    }

    pub(crate) fn directory(&self) -> &Directory {
        &self.directory
    }

    pub(crate) fn seal(&self) -> Option<&grant::TokenSeal> {
        self.seal.as_ref()
    }

    /// Whether this server can use a stored grant without a browser.
    pub fn unattended_available(&self) -> bool {
        self.seal.is_some()
    }

    pub fn legacy_user_ids(&self) -> Option<&[String]> {
        self.legacy_user_ids.as_deref()
    }

    pub fn alert_center(&self) -> Option<&AlertCenterConfig> {
        self.alert_center.as_ref()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_alert_center(mut self, alert_center: Option<AlertCenterConfig>) -> Self {
        self.alert_center = alert_center;
        self
    }

    pub(crate) async fn collect_alert_center(
        &self,
    ) -> open_compliance_google_workspace::alert_center::AlertCenterReading {
        match &self.alert_center {
            Some(alert_center) => alert_center.collect(&self.customer).await,
            None => {
                open_compliance_google_workspace::alert_center::AlertCenterReading::NotConfigured
            }
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(workspace: String, secret_file: &str) -> Arc<Self> {
        Arc::new(Self::synthetic(
            workspace,
            secret_file,
            OAuth::new(
                "fixture",
                "http://localhost:3000/api/connectors/google-workspace/callback",
            )
            .unwrap(),
            Directory::new().unwrap(),
            None,
        ))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn synthetic(
        workspace: String,
        secret_file: &str,
        oauth: OAuth,
        directory: Directory,
        seal: Option<grant::TokenSeal>,
    ) -> Self {
        Self {
            workspace,
            customer: "C01abc".into(),
            legacy_user_ids: None,
            secret_file: secret_file.to_owned(),
            fingerprint: vec![1; 32],
            oauth,
            secret: ClientSecret::new("fixture-client-secret".into()),
            directory,
            seal,
            alert_center: None,
        }
    }

    /// Where the client secret was read from; the value itself stays in memory only.
    pub fn secret_file(&self) -> &str {
        &self.secret_file
    }

    pub fn load(policy: &access::AccessPolicy, shared_oidc: bool) -> io::Result<Option<Arc<Self>>> {
        Self::from_settings(policy, shared_oidc, &setting)
    }

    /// The connector read through `read`, which gives a setting by its full name. None when no
    /// setting of the connector is set, an error when they are incomplete or malformed, so the
    /// server does not start the connector with a setting it would ignore. A refused setting is
    /// a [`ConfigError`] inside the error, which names the setting or the cause.
    pub fn from_settings(
        policy: &access::AccessPolicy,
        shared_oidc: bool,
        read: Lookup<'_>,
    ) -> io::Result<Option<Arc<Self>>> {
        let keys = [WORKSPACE, CUSTOMER, CLIENT_ID, CLIENT_SECRET_FILE];
        let values = keys.map(|key| value(read, key));
        let legacy = value(read, USER_IDS);
        let ac_file = value(read, ALERT_CENTER_CREDENTIALS_FILE);
        let ac_admin = value(read, ALERT_CENTER_DELEGATED_ADMIN);
        if values.iter().all(Option::is_none)
            && legacy.is_none()
            && ac_file.is_none()
            && ac_admin.is_none()
        {
            return Ok(None);
        }
        if policy.public_demo {
            return Err(ConfigError::PublicDemo.into());
        }
        if !shared_oidc {
            return Err(ConfigError::SignInRequired.into());
        }
        let refused = |setting: &'static str, problem: &'static str| {
            io::Error::from(ConfigError::Setting { setting, problem })
        };
        if let Some((key, _)) = keys
            .into_iter()
            .zip(&values)
            .find(|(_, value)| value.is_none())
        {
            return Err(refused(
                key,
                "is required for the Google Workspace connector",
            ));
        }
        let [workspace, customer, client, file] = values.map(Option::unwrap_or_default);
        if !crate::valid_id(&workspace) || workspace == access::DEMO_WORKSPACE {
            return Err(refused(
                WORKSPACE,
                "must name the private workspace that owns the connector",
            ));
        }
        if !valid_customer(&customer) {
            return Err(refused(
                CUSTOMER,
                "must be the Google Workspace customer ID (letters, digits, '-' or '_'), not my_customer",
            ));
        }
        let alert_center = match (ac_file, ac_admin) {
            (None, None) => None,
            (Some(file), Some(admin)) => {
                let file = file.trim();
                let admin = admin.trim();
                if file.is_empty() {
                    return Err(refused(
                        ALERT_CENTER_CREDENTIALS_FILE,
                        "must name the service account key file",
                    ));
                }
                if !open_compliance_google_workspace::alert_center::valid_email(admin) {
                    return Err(refused(
                        ALERT_CENTER_DELEGATED_ADMIN,
                        "must be the email address of the administrator the service account acts as",
                    ));
                }
                Some(AlertCenterConfig::new(
                    std::path::PathBuf::from(file),
                    admin.to_owned(),
                    open_compliance_google_workspace::alert_center::AlertCenterClient::new()
                        .map_err(|_| io::Error::other("no HTTPS client for Google Workspace"))?,
                ))
            }
            (Some(_), None) => {
                return Err(refused(
                    ALERT_CENTER_DELEGATED_ADMIN,
                    "is required with OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_CREDENTIALS_FILE",
                ));
            }
            (None, Some(_)) => {
                return Err(refused(
                    ALERT_CENTER_CREDENTIALS_FILE,
                    "is required with OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_DELEGATED_ADMIN",
                ));
            }
        };
        let legacy_user_ids = legacy
            .map(|ids| {
                Scope::new(
                    customer.clone(),
                    ids.split(',').map(|s| s.trim().to_owned()).collect(),
                )
                .map(|scope| scope.user_ids().to_vec())
                .map_err(|_| {
                    refused(
                        USER_IDS,
                        "must list distinct Google user IDs separated by commas",
                    )
                })
            })
            .transpose()?;
        let redirect = format!("{}{CALLBACK}", policy.origin());
        let fingerprint = Sha256::digest(serde_json::to_vec(&(
            &customer, &workspace, &client, &redirect,
        ))?)
        .to_vec();
        let secret = std::fs::read_to_string(&file)
            .map_err(|_| refused(CLIENT_SECRET_FILE, "could not be read"))?;
        if secret.trim().is_empty() {
            return Err(refused(CLIENT_SECRET_FILE, "names an empty file"));
        }
        let oauth = if client.trim().is_empty() {
            Err(refused(CLIENT_ID, "must be the OAuth client ID"))
        } else {
            OAuth::new(&client, &redirect).map_err(|_| {
                refused(
                    "APP_ORIGIN",
                    "must be an HTTPS origin, or a loopback HTTP origin, for the Google Workspace OAuth redirect",
                )
            })
        }?;
        let seal = crate::server_secret::configure()?.map(|secret| grant::TokenSeal::new(&secret));
        Ok(Some(Arc::new(Self {
            workspace,
            customer,
            legacy_user_ids,
            secret_file: file,
            fingerprint,
            oauth,
            secret: ClientSecret::new(secret.trim().to_owned()),
            directory: Directory::new()
                .map_err(|_| io::Error::other("no HTTPS client for Google Workspace"))?,
            seal,
            alert_center,
        })))
    }
}

const WORKSPACE: &str = "OPEN_COMPLIANCE_GOOGLE_WORKSPACE";
const CUSTOMER: &str = "OPEN_COMPLIANCE_GOOGLE_CUSTOMER";
const CLIENT_ID: &str = "OPEN_COMPLIANCE_GOOGLE_CLIENT_ID";
const CLIENT_SECRET_FILE: &str = "OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE";
const USER_IDS: &str = "OPEN_COMPLIANCE_GOOGLE_USER_IDS";
const ALERT_CENTER_CREDENTIALS_FILE: &str = "OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_CREDENTIALS_FILE";
const ALERT_CENTER_DELEGATED_ADMIN: &str = "OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_DELEGATED_ADMIN";

/// Why the Google Workspace settings were refused. It names the setting or the cause and holds
/// no value of a setting or a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    PublicDemo,
    SignInRequired,
    /// A setting is missing or holds something the connector cannot use.
    Setting {
        setting: &'static str,
        problem: &'static str,
    },
}

impl ConfigError {
    /// The refusal inside an error [`Config::from_settings`] returned, when it is one.
    pub fn of(error: &io::Error) -> Option<Self> {
        error.get_ref()?.downcast_ref::<Self>().copied()
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PublicDemo => formatter
                .write_str("the Google Workspace connector is unavailable in public demo mode"),
            Self::SignInRequired => formatter.write_str(
                "configure shared OIDC sign-in before enabling the Google Workspace connector",
            ),
            Self::Setting { setting, problem } => write!(formatter, "{setting} {problem}"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl From<ConfigError> for io::Error {
    fn from(error: ConfigError) -> Self {
        io::Error::other(error)
    }
}

#[cfg(test)]
mod config_tests;

/// One setting; an empty value, which is how the compose file passes an unset one, counts as
/// unset.
fn value(read: Lookup<'_>, key: &str) -> Option<String> {
    read(key).filter(|value| !value.is_empty())
}

pub(crate) async fn lock_policy(
    state: &AppState,
    tx: &mut sqlx::PgConnection,
) -> Result<(), AppError> {
    let authorized = access::sign_in_is_current(tx, &state.access)
        .await
        .map_err(errors::database_unavailable)?;
    if !authorized {
        return Err(hidden());
    }
    Ok(())
}

pub(crate) async fn lock_session(
    state: &AppState,
    headers: &HeaderMap,
    tx: &mut sqlx::PgConnection,
) -> Result<(), AppError> {
    lock_policy(state, tx).await?;
    let session = state.access.session_digest(headers).ok_or_else(hidden)?;
    sqlx::query_scalar::<_, i32>(
        "SELECT 1 FROM sessions WHERE digest=$1 AND expires_at>statement_timestamp() FOR SHARE",
    )
    .bind(session.as_slice())
    .fetch_optional(tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(hidden)?;
    Ok(())
}

/// Ends every consent of the workspace still waiting for Google's answer: its state can no
/// longer complete. A disconnect calls it under the connector row lock.
pub(crate) async fn end_pending_consents(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE sessions SET google_pkce_verifier=NULL,google_state_digest=NULL,
                google_consent_scope=NULL,google_consent_expires_at=NULL
         WHERE workspace_id=$1 AND google_state_digest IS NOT NULL",
    )
    .bind(workspace)
    .execute(connection)
    .await?;
    Ok(())
}

pub(crate) fn hidden() -> AppError {
    errors::not_found()
}

fn invalid_consent() -> AppError {
    errors::invalid_code(ErrorCode::InvalidGoogleConsent)
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GoogleConsentStart {
    pub authorization_url: String,
}

#[utoipa::path(post,path="/api/connectors/google-workspace/start",operation_id="startGoogleWorkspaceConsent",
responses((status=200,description="One-time operator consent URL",body=GoogleConsentStart),(status=401,description="Sign-in required"),(status=403,description="Origin refused"),(status=404,description="Connector unavailable in this workspace"),(status=409,description="The connector is disconnected")))]
pub async fn start(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<GoogleConsentStart>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = config
        .filter(|c| c.workspace == member.workspace_id)
        .ok_or_else(hidden)?;
    crate::connector_inventory::require_connected(
        &mut tx,
        &member.workspace_id,
        Provider::GoogleWorkspace,
    )
    .await?;
    lock_policy(&state, &mut tx).await?;
    let session = state.access.session_digest(&headers).ok_or_else(hidden)?;
    let nonce =
        access::random_token().map_err(|_| AppError::internal(ErrorCode::EntropyUnavailable))?;
    let digest = access::digest_token(&nonce).ok_or_else(invalid_consent)?;
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let url = config
        .oauth
        .authorization_url(CsrfToken::new(nonce), challenge, config.seal.is_some())
        .map_err(|_| invalid_consent())?;
    let changed=sqlx::query("UPDATE sessions SET google_state_digest=$2,google_pkce_verifier=$3,google_consent_scope=$4,google_consent_expires_at=statement_timestamp()+interval '10 minutes' WHERE digest=$1 AND expires_at>statement_timestamp()")
        .bind(session.as_slice())
        .bind(digest.as_slice())
        .bind(verifier.secret())
        .bind(&config.fingerprint)
        .execute(&mut *tx).await.map_err(errors::database_unavailable)?;
    if changed.rows_affected() != 1 {
        return Err(hidden());
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(GoogleConsentStart {
        authorization_url: url.to_string(),
    }))
}

/// What Google sends back to the callback: the code and state of an approved consent, or the
/// error of one the administrator cancelled.
#[derive(Deserialize)]
pub struct Return {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[schema(as = GoogleConsentCallback)]
pub struct Callback {
    pub state: String,
    pub code: String,
}

fn valid_callback(state: &str, code: &str) -> bool {
    access::digest_token(state).is_some()
        && !code.is_empty()
        && code.len() <= 2048
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./~".contains(&b))
}

/// Clears a pending consent started with `state` so a cancelled or invalid callback cannot be
/// completed later, matching the single-use guarantee of other refusals.
async fn clear_pending_consent(pool: &sqlx::PgPool, config: &Config, state: Option<&str>) {
    let Some(digest) = state.and_then(access::digest_token) else {
        return;
    };
    let _ = sqlx::query(
        "UPDATE sessions
         SET google_pkce_verifier = NULL,
             google_state_digest = NULL,
             google_consent_scope = NULL,
             google_consent_expires_at = NULL
         WHERE workspace_id = $1
           AND google_state_digest = $2
           AND google_consent_scope = $3",
    )
    .bind(&config.workspace)
    .bind(digest.as_slice())
    .bind(&config.fingerprint)
    .execute(pool)
    .await;
}

// The top-level cross-site redirect cannot carry the Strict session cookie. An
// explicit same-origin form submission restores the original session binding.
#[utoipa::path(
    get,
    path = "/api/connectors/google-workspace/callback",
    operation_id = "returnGoogleWorkspaceConsent",
    params(
        ("code" = Option<String>, Query),
        ("state" = Option<String>, Query),
        ("error" = Option<String>, Query),
    ),
    responses(
        (status = 200, description = "Same-origin consent confirmation", body = String, content_type = "text/html"),
        (status = 303, description = "The consent was cancelled or its answer is invalid; back to the Google Workspace screen, which names the reason in the consentError search parameter"),
        (status = 404, description = "No Google Workspace connector on this server"),
    )
)]
pub async fn callback(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    input: Result<Query<Return>, QueryRejection>,
) -> Response {
    let Some(Extension(config)) = config else {
        return hidden().into_response();
    };
    let Ok(Query(input)) = input else {
        return consent_refused("invalid_google_consent");
    };
    if let Some(error) = input.error.as_deref() {
        clear_pending_consent(&state.pool, &config, input.state.as_deref()).await;
        return consent_refused(match error {
            "access_denied" => "google_consent_cancelled",
            "" => "invalid_google_consent",
            _ => "google_not_connected",
        });
    }
    let (Some(consent_state), Some(code)) = (input.state.as_deref(), input.code.as_deref()) else {
        clear_pending_consent(&state.pool, &config, input.state.as_deref()).await;
        return consent_refused("invalid_google_consent");
    };
    if !valid_callback(consent_state, code) {
        clear_pending_consent(&state.pool, &config, Some(consent_state)).await;
        return consent_refused("invalid_google_consent");
    }
    ReturnPage {
        title: "Google Workspace consent",
        heading: "Finish connecting Google Workspace",
        next: "Google approved the read-only access. Choose the button to return to Google Workspace in Open Compliance and start the first collection.",
        button: "Collect administrator evidence",
        action: "/api/connectors/google-workspace/complete",
        screen: SCREEN,
    }
    .response(consent_state, code)
}

/// A stored run receipt: an administrator collection, or a collection of the earlier selected
/// super-admin list.
#[derive(Serialize, ToSchema)]
#[serde(untagged)]
#[allow(dead_code)]
#[schema(as = GoogleRunReceipt)]
pub(crate) enum AnyReceipt {
    Administrators(collect::Receipt),
    SelectedList(open_compliance_google_workspace::portable::Receipt),
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GoogleRun {
    pub id: String,
    #[schema(value_type=collect::Receipt)]
    pub receipt: Value,
    /// Evidence check recorded for this run.
    pub check_id: String,
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GoogleRecordedRun {
    id: String,
    recorded_at: chrono::DateTime<chrono::Utc>,
    #[schema(value_type=AnyReceipt)]
    pub receipt: Value,
    /// Evidence check recorded for this run; absent until a stored receipt is replayed.
    #[schema(required = true)]
    check_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct GoogleLatestRun {
    #[schema(required = true)]
    pub latest: Option<GoogleRecordedRun>,
    /// Connection health, recorded separately from every check outcome.
    health: HealthState,
    /// What Google refused in the collection now running or last run since the server started,
    /// with the cause Google named. Not evidence: it tells the screen what to ask for.
    refusals: Vec<open_compliance_google_workspace::refusals::Refusal>,
}

/// Back to the Google Workspace screen, naming why the consent did not finish.
fn consent_refused(reason: &'static str) -> Response {
    Redirect::to(&format!("{SCREEN}?{CONSENT_ERROR}={reason}")).into_response()
}

/// The guard's refusal of the consent's completion, which the browser submits as a page: back to
/// the Google Workspace screen with what stopped it.
pub fn consent_not_allowed(refusal: Refusal) -> Response {
    consent_refused(match refusal.cause() {
        Cause::SessionEnded => "google_session_ended",
        Cause::RoleNotAllowed => "google_role_not_allowed",
        Cause::OriginNotAllowed => "google_origin_refused",
        Cause::Unavailable => "google_not_connected",
    })
}

/// Maps a completion handler error to the static reason shown on the Google Workspace screen.
fn consent_error_reason(error: &AppError) -> &'static str {
    if error.status() == StatusCode::UNAUTHORIZED {
        return "google_session_ended";
    }
    match error.code() {
        ErrorCode::RoleNotAllowed => "google_role_not_allowed",
        ErrorCode::OriginNotAllowed => "google_origin_refused",
        ErrorCode::InvalidGoogleConsent => "invalid_google_consent",
        ErrorCode::GoogleExchangeFailed => "google_exchange_failed",
        ErrorCode::ConnectorDisconnected => "google_disconnected",
        _ => "google_not_connected",
    }
}

#[utoipa::path(post,path="/api/connectors/google-workspace/complete",operation_id="completeGoogleWorkspaceConsent",
request_body(content=Callback,content_type="application/x-www-form-urlencoded"),
responses((status=200,description="Saved scoped Directory run",body=GoogleRun),(status=303,description="Back to the Google Workspace screen: after the run is saved, when the browser submitted the consent page's form; and when the session ended, the member's role may not connect, or the request did not come from the application's own page, with the consentError search parameter naming which"),(status=400,description="Expired or invalid consent"),(status=401,description="Sign-in required"),(status=403,description="The member's role stopped admitting the connection while it was made; nothing was stored"),(status=404,description="Connector unavailable"),(status=409,description="The connector is disconnected; nothing was stored"),(status=502,description="Exchange failed")))]
pub async fn complete(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
    Form(input): Form<Callback>,
) -> Result<Response, AppError> {
    // The consent page's form is a page the browser submits: it goes back to the screen, which
    // reads the run it just saved or shows why the consent did not finish.
    let is_browser = browser_page(&headers);
    // The page has no script, and the completion reads Google before it answers, so a second
    // press of its button arrives while the first is still at work. The second must not read as
    // an expired consent, and the first must not stop when the browser leaves it for the second.
    let key = state
        .access
        .session_digest(&headers)
        .zip(access::digest_token(&input.state))
        .map(|(session, consent)| (session.to_vec(), consent.to_vec()));
    let (finished, earlier) = tokio::sync::watch::channel(None);
    if let Some(key) = &key {
        let earlier = {
            let mut completions = COMPLETIONS.lock().unwrap_or_else(|held| held.into_inner());
            match completions.get(key) {
                Some(earlier) => Some(earlier.clone()),
                None => {
                    completions.insert(key.clone(), earlier);
                    None
                }
            }
        };
        if let Some(mut earlier) = earlier {
            let saved = tokio::time::timeout(
                REPEAT_WAIT,
                earlier.wait_for(|outcome: &Option<bool>| outcome.is_some()),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .is_some_and(|outcome| *outcome == Some(true));
            return if saved && is_browser {
                Ok(Redirect::to(SCREEN).into_response())
            } else if is_browser {
                Ok(consent_refused("invalid_google_consent"))
            } else {
                Err(invalid_consent())
            };
        }
    }
    let outcome = Outcome {
        key,
        finished,
        told: false,
    };
    let run = async move {
        let result = complete_run(&state, config, &headers, input).await;
        outcome.tell(result.is_ok());
        result
    };
    // A browser's completion runs in its own task, so the run is stored also when the browser
    // drops this request for its repeat. The task keeps the route's admission, which
    // `access::guard` reads. Any other caller is served in place, with everything its request
    // carries.
    let result = match open_compliance_core::route_guard::ADMISSION.try_with(|admission| *admission)
    {
        Ok(admission) if is_browser => {
            tokio::spawn(open_compliance_core::route_guard::ADMISSION.scope(admission, run))
                .await
                .unwrap_or_else(|_| Err(AppError::internal(ErrorCode::GoogleCheckUnavailable)))
        }
        _ => run.await,
    };
    match result {
        Ok(_) if is_browser => Ok(Redirect::to(SCREEN).into_response()),
        Ok(run) => Ok(Json(run).into_response()),
        Err(error) if is_browser => Ok(consent_refused(consent_error_reason(&error))),
        Err(error) => Err(error),
    }
}

/// How long a repeat of a completion waits for the first, and how long a stored run keeps
/// answering repeats.
const REPEAT_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// A completion's outcome once it is known: whether its run was stored.
type Completion = tokio::sync::watch::Receiver<Option<bool>>;

/// Completions at work or just stored, by the session and consent they belong to, so only the
/// browser that started a consent can meet its completion again.
type Completions = std::sync::Mutex<std::collections::HashMap<(Vec<u8>, Vec<u8>), Completion>>;
static COMPLETIONS: std::sync::LazyLock<Completions> = std::sync::LazyLock::new(Default::default);

fn forget_completion(key: &(Vec<u8>, Vec<u8>)) {
    COMPLETIONS
        .lock()
        .unwrap_or_else(|held| held.into_inner())
        .remove(key);
}

/// Tells waiting repeats how a completion ended. One that ends without telling (it was dropped
/// or it panicked) counts as not stored, so no entry outlives its completion.
struct Outcome {
    key: Option<(Vec<u8>, Vec<u8>)>,
    finished: tokio::sync::watch::Sender<Option<bool>>,
    told: bool,
}

impl Outcome {
    /// A stored run answers repeats a little longer; a failed one is forgotten at once, so a
    /// later repeat is refused as a used consent.
    fn tell(mut self, stored: bool) {
        self.told = true;
        self.finished.send_replace(Some(stored));
        match self.key.take() {
            Some(key) if stored => {
                tokio::spawn(async move {
                    tokio::time::sleep(REPEAT_WAIT).await;
                    forget_completion(&key);
                });
            }
            Some(key) => forget_completion(&key),
            None => {}
        }
    }
}

impl Drop for Outcome {
    fn drop(&mut self) {
        if !self.told {
            self.finished.send_replace(Some(false));
            if let Some(key) = &self.key {
                forget_completion(key);
            }
        }
    }
}

async fn complete_run(
    state: &AppState,
    config: Option<Extension<Arc<Config>>>,
    headers: &HeaderMap,
    input: Callback,
) -> Result<GoogleRun, AppError> {
    let (config, member, verifier, connector_changed_at) =
        consume(state, config, headers, &input).await?;
    let grant = config
        .oauth
        .exchange(
            AuthorizationCode::new(input.code),
            PkceCodeVerifier::new(verifier),
            &config.secret,
        )
        .await
        .map_err(|_| AppError::bad_gateway(ErrorCode::GoogleExchangeFailed))?;
    let (expected, required_policy_schemas) = {
        let mut connection = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        let expected = roster::read(&mut connection, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?
            .expected();
        let required_policy_schemas = crate::test_settings::resolve(
            &mut connection,
            &member.workspace_id,
            &crate::connector_contract::google_directory::essential_eight::PARAMETERS[0],
        )
        .await
        .map_err(errors::database_unavailable)?
        .names(
            crate::connector_contract::google_directory::essential_eight::REQUIRED_POLICY_SCHEMAS
                .key,
        )
        .unwrap_or_default();
        (expected, required_policy_schemas)
    };
    let started_at = chrono::Utc::now();
    let open_compliance_google_workspace::oauth::Grant {
        access: directory_grant,
        refresh,
        scopes,
    } = grant;
    let (collection, reading, essential_eight, system_alerts) = directory_grant
        .collect_all_with_policy_schemas(
            &config.directory,
            &config.customer,
            &expected,
            &scopes,
            &required_policy_schemas,
        )
        .await;
    let alert_center = config.collect_alert_center().await;

    let (mut tx, current) = access::guard(state, headers).await?;
    if current.workspace_id != member.workspace_id || current.member_id != member.member_id {
        return Err(hidden());
    }
    // A disconnect since the consent started stops the run it would have stored, even when
    // the connector was reconnected since: the connector row, locked before the session as a
    // disconnect locks it, must be the one this consent was consumed under.
    crate::connector_inventory::require_connected(
        &mut tx,
        &current.workspace_id,
        Provider::GoogleWorkspace,
    )
    .await?;
    if crate::connector_inventory::changed_at(
        &mut tx,
        &current.workspace_id,
        Provider::GoogleWorkspace,
    )
    .await
    .map_err(errors::database_unavailable)?
        != connector_changed_at
    {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }
    lock_session(state, headers, &mut tx).await?;
    // Acquire L3(S, CR) -> L3(S, PR) and perform ALL `checks` (CR.0) writes (`record_tests` +
    // admin check) and `google_admin_accounts` (PR.2) writes strictly BEFORE any `access_events`
    // (`CONSENTED` / `COLLECTED`, L3(S, AL)) insert per `open_compliance_audit::evidence_retention::engine`.
    for class in ["connector_receipts", "people_records"] {
        sqlx::query(
            "SELECT pg_advisory_xact_lock_shared(
                 hashtextextended('evidence-retention-rule:' || $1 || ':' || $2, 0)
             )",
        )
        .bind(&current.workspace_id)
        .bind(class)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    // A grant this consent replaces is not revoked at Google: revoking removes the client's
    // whole grant for that Google account, which would also end the token just stored.
    let mut consented = false;
    if let (Some(seal), Some(refresh)) = (config.seal.as_ref(), refresh.as_ref()) {
        crate::google_schedule::schedule_grant(&mut tx, &current.workspace_id)
            .await
            .map_err(errors::database_unavailable)?;
        grant::store(
            &mut tx,
            seal,
            &current.workspace_id,
            &current.member_id,
            refresh,
            &scopes,
        )
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| AppError::internal(ErrorCode::GoogleGrantUnavailable))?;
        consented = true;
    }
    collect::record_tests(
        &mut tx,
        &current.workspace_id,
        &config.customer,
        &reading,
        &essential_eight,
        &system_alerts,
        &alert_center,
        &scopes,
        started_at,
    )
    .await
    .map_err(record_failure)?;
    let recorded = collect::record_with_consent_event(
        &mut tx,
        &current.workspace_id,
        &config.customer,
        collect::Trigger::Consent {
            member: &current.member_id,
        },
        &collection,
        &reading.users,
        &scopes,
        collect::health_after(&collection),
        started_at,
        consented,
    )
    .await
    .map_err(record_failure)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(GoogleRun {
        id: recorded.id.to_string(),
        receipt: recorded.receipt,
        check_id: recorded.check_id,
    })
}

/// Whether the request is a page the browser navigates to, determined by the shared RFC 9110
/// `Accept` negotiation helper.
fn browser_page(headers: &HeaderMap) -> bool {
    open_compliance_connectors::http::accepts_html_page(headers)
}

fn record_failure(error: collect::RecordError) -> AppError {
    match error {
        collect::RecordError::Database(error) => errors::database_unavailable(error),
        collect::RecordError::Check => AppError::internal(ErrorCode::GoogleCheckUnavailable),
    }
}

pub async fn consume(
    state: &AppState,
    config: Option<Extension<Arc<Config>>>,
    headers: &HeaderMap,
    input: &Callback,
) -> Result<
    (
        Arc<Config>,
        access::Member,
        String,
        Option<chrono::DateTime<chrono::Utc>>,
    ),
    AppError,
> {
    state.access.require_origin(headers)?;
    let (mut tx, member) = access::guard(state, headers).await?;
    let config = config
        .filter(|c| c.workspace == member.workspace_id)
        .ok_or_else(hidden)?;
    lock_policy(state, &mut tx).await?;
    // Read before the session row, in the order a disconnect locks them.
    let connector_changed_at = crate::connector_inventory::changed_at(
        &mut tx,
        &member.workspace_id,
        Provider::GoogleWorkspace,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let session = state.access.session_digest(headers).ok_or_else(hidden)?;
    let digest = access::digest_token(&input.state).ok_or_else(invalid_consent)?;
    if input.code.is_empty() || input.code.len() > 2048 {
        return Err(invalid_consent());
    }
    let verifier: String = sqlx::query_scalar(
        "SELECT google_pkce_verifier FROM sessions
         WHERE digest=$1 AND google_state_digest=$2 AND google_consent_scope=$3
           AND google_consent_expires_at>statement_timestamp() AND expires_at>statement_timestamp()
         FOR UPDATE",
    )
    .bind(session.as_slice())
    .bind(digest.as_slice())
    .bind(&config.fingerprint)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(invalid_consent)?;
    sqlx::query("UPDATE sessions SET google_pkce_verifier=NULL,google_state_digest=NULL,google_consent_scope=NULL,google_consent_expires_at=NULL WHERE digest=$1")
        .bind(session.as_slice())
        .execute(&mut *tx).await.map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((config.0, member, verifier, connector_changed_at))
}

#[utoipa::path(get,path="/api/connectors/google-workspace/latest",operation_id="getLatestGoogleWorkspaceRun",
responses((status=200,description="Most recent scoped run, with coverage separate from check outcome",body=GoogleLatestRun),(status=401,description="Sign-in required"),(status=404,description="Operator access required")))]
pub async fn latest(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<GoogleLatestRun>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let latest = sqlx::query_as::<_, GoogleRecordedRun>(
        "SELECT id::text, recorded_at, receipt, check_id FROM google_directory_runs WHERE workspace_id=$1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&member.workspace_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let health = health::current(&mut tx, &member.workspace_id, Provider::GoogleWorkspace)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(GoogleLatestRun {
        latest,
        health,
        // Google's refusals belong to the workspace the connector reads for.
        refusals: config
            .filter(|config| config.workspace == member.workspace_id)
            .map(|_| open_compliance_google_workspace::refusals::recent())
            .unwrap_or_default(),
    }))
}

#[utoipa::path(post,path="/api/connectors/google-workspace/runs/{id}/export",operation_id="exportGoogleDirectoryRun",
params(("id"=String,Path,description="Stored Google Directory run ID")),
responses((status=200,description="Portable normalized receipt with X-Content-SHA256 integrity pin",body=open_compliance_google_workspace::portable::Bundle,content_type="application/json",headers(("X-Content-SHA256"=String,description="SHA-256 of the complete download, prefixed by sha256:"))),
(status=400,description="Invalid run ID"),(status=401,description="Sign-in required"),(status=403,description="Origin refused"),(status=404,description="Run outside operator scope"),(status=422,description="Stored receipt cannot be exported")))]
pub async fn export(
    State(state): State<AppState>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    use open_compliance_google_workspace::portable::{self, Bundle};
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    lock_session(&state, &headers, &mut tx).await?;
    let number = validation::parse_positive_id(&id)
        .ok_or_else(|| errors::invalid_code(ErrorCode::InvalidRunId))?;
    let refused = || errors::unprocessable(ErrorCode::GoogleExportUnavailable);
    let (recorded_at, receipt): (chrono::DateTime<chrono::Utc>, Option<Value>) = sqlx::query_as(
        "SELECT recorded_at, CASE WHEN octet_length(receipt::text)<=$3 THEN receipt END
         FROM google_directory_runs WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&member.workspace_id)
    .bind(number)
    .bind(portable::MAX_BYTES as i32)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(hidden)?;
    let bundle = Bundle {
        format: portable::FORMAT.into(),
        workspace_id: member.workspace_id.clone(),
        run_id: id,
        recorded_at,
        receipt: serde_json::from_value(receipt.ok_or_else(refused)?).map_err(|_| refused())?,
    };
    bundle.replay().map_err(|_| refused())?;
    let bytes = serde_json::to_vec(&bundle).map_err(|_| refused())?;
    if bytes.len() > portable::MAX_BYTES {
        return Err(refused());
    }
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "evidence_exported",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let hash = portable::digest(&bytes);
    let digest_header = axum::http::HeaderValue::from_str(&hash).map_err(|_| refused())?;
    Ok(open_compliance_core::attachment::response_with_headers(
        "application/json",
        "google-directory-run.json",
        bytes,
        [(
            header::HeaderName::from_static("x-content-sha256"),
            digest_header,
        )],
    ))
}

pub async fn review_accounts(
    config: &Config,
    pool: &sqlx::PgPool,
) -> Option<Vec<open_compliance_connectors::ReviewIdentity>> {
    let grant = {
        let mut db = pool.acquire().await.ok()?;
        grant::read(&mut db, config.workspace(), false)
            .await
            .ok()??
    };
    let token = grant.token(config.seal()?, config.workspace())?;
    let (client, secret) = config.client();
    let (access, _) = client.refresh(&token, secret).await.ok()?;
    let users = access
        .review_users(config.directory(), config.customer())
        .await
        .ok()?;
    Some(
        users
            .into_iter()
            .map(|u| open_compliance_connectors::ReviewIdentity {
                subject: None,
                account: u.user_id,
                user_name: None,
                display_name: u.name.and_then(|n| n.full_name),
                email: u.primary_email,
                roles: vec![if u.super_admin { "Super admin" } else { "User" }.to_owned()],
                mfa: Some(u.enrolled),
                last_activity: u.last_login_time.filter(|t| t.timestamp() > 0),
            })
            .collect(),
    )
}

/// Every account of the connected directory, for the people list.
pub async fn directory_people(
    config: &Config,
    pool: &sqlx::PgPool,
) -> Result<Vec<DirectoryAccount>, ReadFailure> {
    let grant = {
        let mut db = pool.acquire().await.map_err(|_| ReadFailure::Unavailable)?;
        grant::read(&mut db, config.workspace(), false)
            .await
            .map_err(|_| ReadFailure::Unavailable)?
            .ok_or(ReadFailure::NotConnected)?
    };
    let token = config
        .seal()
        .and_then(|seal| grant.token(seal, config.workspace()))
        .ok_or(ReadFailure::Refused)?;
    let (client, secret) = config.client();
    let failure = |error: SourceError| match error {
        SourceError::Authentication | SourceError::ScopeDenied => ReadFailure::Refused,
        SourceError::RateLimited => ReadFailure::RateLimited,
        _ => ReadFailure::Unavailable,
    };
    let (access, _) = client
        .refresh(&token, secret)
        .await
        .map_err(|error| match error {
            RefreshError::Refused => ReadFailure::Refused,
            _ => ReadFailure::Unavailable,
        })?;
    let people = access
        .people(config.directory(), config.customer())
        .await
        .map_err(failure)?;
    Ok(people
        .into_iter()
        .map(|person| {
            let (department, title) = person.position();
            let (department, title) = (department.map(str::to_owned), title.map(str::to_owned));
            let (state, source_status) = if person.suspended {
                (AccountState::Suspended, "SUSPENDED")
            } else if person.archived {
                (AccountState::Suspended, "ARCHIVED")
            } else {
                (AccountState::Active, "ACTIVE")
            };
            DirectoryAccount {
                id: person.user_id,
                email: person.primary_email,
                display_name: person.name.and_then(|name| name.full_name),
                department,
                title,
                state,
                source_status: source_status.to_owned(),
                guest: false,
                start_date: None,
                created_on: person.creation_time.map(|at| at.date_naive()),
                state_since: None,
            }
        })
        .collect())
}
