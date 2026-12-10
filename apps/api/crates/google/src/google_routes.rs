pub mod collect;
pub mod grant;
pub mod roster;
pub mod screen;

use std::{io, sync::Arc};

use axum::{
    Extension, Form, Json,
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use oauth2::{AuthorizationCode, ClientSecret, CsrfToken, PkceCodeChallenge, PkceCodeVerifier};
use open_compliance_core::route_guard::{Cause, Refusal};
use open_compliance_google_workspace::{Directory, Scope, oauth::OAuth, valid_customer};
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
    /// server does not start with a setting it would ignore.
    pub fn from_settings(
        policy: &access::AccessPolicy,
        shared_oidc: bool,
        read: Lookup<'_>,
    ) -> io::Result<Option<Arc<Self>>> {
        let keys = ["WORKSPACE", "CUSTOMER", "CLIENT_ID", "CLIENT_SECRET_FILE"];
        let values = keys.map(|key| value(read, &format!("OPEN_COMPLIANCE_GOOGLE_{key}")));
        let legacy = value(read, "OPEN_COMPLIANCE_GOOGLE_USER_IDS");
        let ac_file = value(read, "OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_CREDENTIALS_FILE");
        let ac_admin = value(read, "OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_DELEGATED_ADMIN");
        if values.iter().all(Option::is_none)
            && legacy.is_none()
            && ac_file.is_none()
            && ac_admin.is_none()
        {
            return Ok(None);
        }
        let invalid = || io::Error::other("Invalid Google Workspace connector configuration");
        let [Some(workspace), Some(customer), Some(client), Some(file)] = values else {
            return Err(invalid());
        };
        if !shared_oidc
            || policy.public_demo
            || !crate::valid_id(&workspace)
            || workspace == access::DEMO_WORKSPACE
            || !valid_customer(&customer)
        {
            return Err(invalid());
        }
        let alert_center = match (ac_file, ac_admin) {
            (None, None) => None,
            (Some(file), Some(admin)) => {
                let file = file.trim();
                let admin = admin.trim();
                if file.is_empty()
                    || !open_compliance_google_workspace::alert_center::valid_email(admin)
                {
                    return Err(invalid());
                }
                Some(AlertCenterConfig::new(
                    std::path::PathBuf::from(file),
                    admin.to_owned(),
                    open_compliance_google_workspace::alert_center::AlertCenterClient::new()
                        .map_err(|_| invalid())?,
                ))
            }
            _ => return Err(invalid()),
        };
        let legacy_user_ids = legacy
            .map(|ids| {
                Scope::new(
                    customer.clone(),
                    ids.split(',').map(|s| s.trim().to_owned()).collect(),
                )
                .map(|scope| scope.user_ids().to_vec())
                .map_err(|_| invalid())
            })
            .transpose()?;
        let redirect = format!("{}{CALLBACK}", policy.origin());
        let fingerprint = Sha256::digest(serde_json::to_vec(&(
            &customer, &workspace, &client, &redirect,
        ))?)
        .to_vec();
        let secret = std::fs::read_to_string(&file).map_err(|_| invalid())?;
        if secret.trim().is_empty() {
            return Err(invalid());
        }
        let seal = crate::server_secret::configure()?.map(|secret| grant::TokenSeal::new(&secret));
        Ok(Some(Arc::new(Self {
            workspace,
            customer,
            legacy_user_ids,
            secret_file: file,
            fingerprint,
            oauth: OAuth::new(&client, &redirect).map_err(|_| invalid())?,
            secret: ClientSecret::new(secret.trim().to_owned()),
            directory: Directory::new().map_err(|_| invalid())?,
            seal,
            alert_center,
        })))
    }
}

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
    let html = format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Google Workspace consent</title><main><h1>Google Workspace</h1><form method="post" action="/api/connectors/google-workspace/complete"><input type="hidden" name="state" value="{}"><input type="hidden" name="code" value="{}"><button>Collect administrator evidence</button></form></main></html>"#,
        consent_state, code
    );
    (
        [
            (header::REFERRER_POLICY, "origin"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
            ),
        ],
        Html(html),
    )
        .into_response()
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
    match complete_run(&state, config, &headers, input).await {
        Ok(_) if is_browser => Ok(Redirect::to(SCREEN).into_response()),
        Ok(run) => Ok(Json(run).into_response()),
        Err(error) if is_browser => Ok(consent_refused(consent_error_reason(&error))),
        Err(error) => Err(error),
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

/// Splits `input` on ASCII `delimiter`, ignoring delimiters inside RFC 9110 quoted strings.
fn split_unquoted(input: &str, delimiter: u8) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = input.as_bytes();
    let mut start = 0;
    let mut in_quotes = false;
    let mut escaped = false;
    for (index, &byte) in bytes.iter().enumerate() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_quotes = false;
            }
        } else if byte == b'"' {
            in_quotes = true;
        } else if byte == delimiter {
            parts.push(&input[start..index]);
            start = index + 1;
        }
    }
    parts.push(&input[start..]);
    parts
}

/// Parses an RFC 9110 §12.4.2 quality value (`0`..=`1` with up to 3 decimal digits) into a
/// milli-weight in `0..=1000`.
fn parse_qvalue(raw: &str) -> Option<u16> {
    let bytes = raw.as_bytes();
    match bytes {
        [b'0'] => Some(0),
        [b'1'] => Some(1000),
        [b'0', b'.', frac @ ..] if frac.len() <= 3 && frac.iter().all(u8::is_ascii_digit) => {
            let mut weight = 0u16;
            let mut scale = 100u16;
            for &digit in frac {
                weight += u16::from(digit - b'0') * scale;
                scale /= 10;
            }
            Some(weight)
        }
        [b'1', b'.', frac @ ..] if frac.len() <= 3 && frac.iter().all(|&b| b == b'0') => Some(1000),
        _ => None,
    }
}

/// Parses one comma-delimited entry of an HTTP `Accept` header into `(media_type, weight)`.
/// Returns `None` for empty entries or entries with a malformed `q` parameter.
fn parse_media_range(raw: &str) -> Option<(&str, u16)> {
    let segments = split_unquoted(raw, b';');
    let media_type = segments.first()?.trim();
    if media_type.is_empty() {
        return None;
    }
    let mut weight = 1000u16;
    let mut saw_q = false;
    for parameter in &segments[1..] {
        let parameter = parameter.trim();
        if parameter.is_empty() {
            continue;
        }
        let Some((name, value)) = parameter.split_once('=') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("q") {
            if saw_q {
                return None;
            }
            weight = parse_qvalue(value.trim())?;
            saw_q = true;
        }
    }
    Some((media_type, weight))
}

/// Whether the request is a page the browser navigates to, which asks for `text/html` with a
/// non-zero RFC 9110 quality weight (and does not prefer `application/json` strictly over it).
fn browser_page(headers: &HeaderMap) -> bool {
    let mut html_weight: Option<u16> = None;
    let mut json_weight: Option<u16> = None;
    for value in headers.get_all(header::ACCEPT) {
        let Ok(accept) = value.to_str() else {
            continue;
        };
        for item in split_unquoted(accept, b',') {
            let Some((media_type, weight)) = parse_media_range(item) else {
                continue;
            };
            if media_type.eq_ignore_ascii_case("text/html") {
                html_weight = Some(html_weight.map_or(weight, |current| current.max(weight)));
            } else if media_type.eq_ignore_ascii_case("application/json") {
                json_weight = Some(json_weight.map_or(weight, |current| current.max(weight)));
            }
        }
    }
    html_weight.is_some_and(|html| html > 0 && html >= json_weight.unwrap_or(0))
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
    Ok(Json(GoogleLatestRun { latest, health }))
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
    Ok((
        [
            (header::CONTENT_TYPE, "application/json"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"google-directory-run.json\"",
            ),
            (
                header::HeaderName::from_static("x-content-sha256"),
                hash.as_str(),
            ),
        ],
        bytes,
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderMap, HeaderValue, header};

    use super::browser_page;

    fn headers_with(accepts: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in accepts {
            headers.append(header::ACCEPT, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn browser_page_accepts_html_media_ranges_across_case_and_multiple_headers() {
        for accepts in [
            &["text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"][..],
            &["text/html"],
            &["Text/HTML"],
            &["TEXT/html; charset=utf-8; Q=0.8"],
            &["text/html; level=1; q=0.5"],
            &["text/html;q=0.001"],
            &["application/xml", "text/html;q=0.9"],
            &["application/json;q=0.5", "text/html;q=0.8"],
            &["application/json;q=0", "text/html;q=0.1"],
            &["text/html;q=0.5, application/json;q=0.5"],
            &["application/json", "Text/HTML"],
        ] {
            assert!(
                browser_page(&headers_with(accepts)),
                "expected browser_page=true for {accepts:?}"
            );
        }
    }

    #[test]
    fn browser_page_rejects_zero_weight_non_html_and_json_preferred_accept_headers() {
        for accepts in [
            &[][..],
            &["application/json"],
            &["*/*"],
            &["text/*"],
            &["application/xhtml+xml"],
            &["text/html;q=0"],
            &["text/html;q=0.0"],
            &["text/html;q=0.000"],
            &["text/html; Q=0"],
            &["application/json, text/html;q=0"],
            &["application/json, text/html;q=0.1"],
            &["application/json", "text/html;q=0"],
            &["application/json", "text/html;q=0.1"],
            &["text/html-sandboxed"],
            &["application/vnd.text/html"],
            &["text/plain; note=\"a, text/html\""],
            &["text/html;q=invalid"],
            &["text/html;q=1.5"],
            &["text/html;q=0.0001"],
            &["text/html;q=0.5;q=0.8"],
        ] {
            assert!(
                !browser_page(&headers_with(accepts)),
                "expected browser_page=false for {accepts:?}"
            );
        }
    }
}
