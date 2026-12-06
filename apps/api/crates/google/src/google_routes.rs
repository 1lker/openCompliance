pub mod collect;
pub mod grant;
pub mod roster;
pub mod screen;

use std::{io, sync::Arc};

use axum::{
    Extension, Form, Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use oauth2::{AuthorizationCode, ClientSecret, CsrfToken, PkceCodeChallenge, PkceCodeVerifier};
use open_compliance_core::route_guard::{Cause, Refusal};
use open_compliance_google_workspace::{
    Directory, Scope, oauth::OAuth, users::Parameters, valid_customer,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use crate::{
    ApiFailure, AppState, access, api_error,
    config::{Lookup, setting},
    connector_contract::{
        Provider,
        health::{self, HealthState},
    },
};

const CALLBACK: &str = "/api/connectors/google-workspace/callback";
/// Where the browser lands when the guard refuses the consent's completion.
const SCREEN: &str = "/google-workspace";
/// The search parameter of [`SCREEN`] that names why the consent was not completed.
const CONSENT_ERROR: &str = "consentError";
pub(crate) const CONSENTED: &str = "google_workspace_consented";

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
    /// What the operator decided for the tests that read the full user list.
    parameters: Parameters,
    /// Present when the server encryption secret is set up: consent then keeps a sealed refresh
    /// token and collection can run on a schedule.
    seal: Option<grant::TokenSeal>,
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

    pub(crate) fn parameters(&self) -> &Parameters {
        &self.parameters
    }

    pub(crate) fn seal(&self) -> Option<&grant::TokenSeal> {
        self.seal.as_ref()
    }

    pub fn legacy_user_ids(&self) -> Option<&[String]> {
        self.legacy_user_ids.as_deref()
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
            parameters: Parameters::default(),
            seal,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_parameters(mut self, parameters: Parameters) -> Self {
        self.parameters = parameters;
        self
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
    fn from_settings(
        policy: &access::AccessPolicy,
        shared_oidc: bool,
        read: Lookup<'_>,
    ) -> io::Result<Option<Arc<Self>>> {
        let keys = ["WORKSPACE", "CUSTOMER", "CLIENT_ID", "CLIENT_SECRET_FILE"];
        let values = keys.map(|key| value(read, &format!("OPEN_COMPLIANCE_GOOGLE_{key}")));
        let legacy = value(read, "OPEN_COMPLIANCE_GOOGLE_USER_IDS");
        let user_test_settings = USER_TEST_SETTINGS
            .iter()
            .any(|key| value(read, key).is_some());
        if values.iter().all(Option::is_none) && legacy.is_none() && !user_test_settings {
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
        let parameters = load_parameters(read)?;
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
            parameters,
            seal,
        })))
    }
}

const EXCLUDED_ACCOUNTS: &str = "OPEN_COMPLIANCE_GOOGLE_EXCLUDED_ACCOUNTS";
const BREAK_GLASS_ACCOUNTS: &str = "OPEN_COMPLIANCE_GOOGLE_BREAK_GLASS_ACCOUNTS";
const MIN_SUPER_ADMINS: &str = "OPEN_COMPLIANCE_GOOGLE_MIN_SUPER_ADMINS";
const MAX_SUPER_ADMINS: &str = "OPEN_COMPLIANCE_GOOGLE_MAX_SUPER_ADMINS";
const LEAVER_GRACE_DAYS: &str = "OPEN_COMPLIANCE_GOOGLE_LEAVER_GRACE_DAYS";
const USER_TEST_SETTINGS: [&str; 5] = [
    EXCLUDED_ACCOUNTS,
    BREAK_GLASS_ACCOUNTS,
    MIN_SUPER_ADMINS,
    MAX_SUPER_ADMINS,
    LEAVER_GRACE_DAYS,
];

/// One setting; an empty value, which is how the compose file passes an unset one, counts as
/// unset.
fn value(read: Lookup<'_>, key: &str) -> Option<String> {
    read(key).filter(|value| !value.is_empty())
}

/// A list setting of Directory user IDs separated by commas. Unset means none.
fn user_id_list(read: Lookup<'_>, key: &str) -> Vec<String> {
    value(read, key)
        .map(|ids| ids.split(',').map(|id| id.trim().to_owned()).collect())
        .unwrap_or_default()
}

fn not_user_ids(key: &str) -> io::Error {
    io::Error::other(format!(
        "{key} must list Google Directory user IDs separated by commas"
    ))
}

/// A count setting, or `default` when it is unset.
fn count(read: Lookup<'_>, key: &str, default: usize) -> io::Result<usize> {
    value(read, key).map_or(Ok(default), |value| {
        value
            .trim()
            .parse()
            .map_err(|_| io::Error::other(format!("{key} must be a whole number of accounts")))
    })
}

/// A number of whole days, or `None` when it is unset: a setting with no default.
fn days(read: Lookup<'_>, key: &str) -> io::Result<Option<u32>> {
    value(read, key)
        .map(|value| {
            value
                .trim()
                .parse()
                .map_err(|_| io::Error::other(format!("{key} must be a whole number of days")))
        })
        .transpose()
}

/// The optional settings of the tests over the full user list. Each unset setting keeps the
/// default the library documents, or stays unset where it has none, and each refusal names the
/// setting.
fn load_parameters(read: Lookup<'_>) -> io::Result<Parameters> {
    let min = count(read, MIN_SUPER_ADMINS, Parameters::DEFAULT_MIN_SUPER_ADMINS)?;
    let max = count(read, MAX_SUPER_ADMINS, Parameters::DEFAULT_MAX_SUPER_ADMINS)?;
    let grace = days(read, LEAVER_GRACE_DAYS)?;
    Parameters::new(user_id_list(read, EXCLUDED_ACCOUNTS))
        .map_err(|_| not_user_ids(EXCLUDED_ACCOUNTS))?
        .with_break_glass_accounts(user_id_list(read, BREAK_GLASS_ACCOUNTS))
        .map_err(|_| not_user_ids(BREAK_GLASS_ACCOUNTS))?
        .with_super_admin_limits(min, max)
        .map(|parameters| parameters.with_leaver_grace_days(grace))
        .map_err(|_| {
            io::Error::other(format!(
                "{MIN_SUPER_ADMINS} must not be above {MAX_SUPER_ADMINS}"
            ))
        })
}

pub(crate) async fn lock_policy(
    state: &AppState,
    tx: &mut sqlx::PgConnection,
) -> Result<(), ApiFailure> {
    let authorized = access::sign_in_is_current(tx, &state.access)
        .await
        .map_err(access::unavailable)?;
    if !authorized {
        return Err(hidden());
    }
    Ok(())
}

pub(crate) async fn lock_session(
    state: &AppState,
    headers: &HeaderMap,
    tx: &mut sqlx::PgConnection,
) -> Result<(), ApiFailure> {
    lock_policy(state, tx).await?;
    let session = state.access.session_digest(headers).ok_or_else(hidden)?;
    sqlx::query_scalar::<_, i32>(
        "SELECT 1 FROM sessions WHERE digest=$1 AND expires_at>statement_timestamp() FOR SHARE",
    )
    .bind(session.as_slice())
    .fetch_optional(tx)
    .await
    .map_err(access::unavailable)?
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

pub(crate) fn hidden() -> ApiFailure {
    api_error(StatusCode::NOT_FOUND, "not_found")
}
fn invalid() -> ApiFailure {
    api_error(StatusCode::BAD_REQUEST, "invalid_google_consent")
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
) -> Result<Json<GoogleConsentStart>, ApiFailure> {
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
    let nonce = access::random_token()
        .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "entropy_unavailable"))?;
    let digest = access::digest_token(&nonce).ok_or_else(invalid)?;
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let url = config
        .oauth
        .authorization_url(CsrfToken::new(nonce), challenge, config.seal.is_some())
        .map_err(|_| invalid())?;
    let changed=sqlx::query("UPDATE sessions SET google_state_digest=$2,google_pkce_verifier=$3,google_consent_scope=$4,google_consent_expires_at=statement_timestamp()+interval '10 minutes' WHERE digest=$1 AND expires_at>statement_timestamp()")
        .bind(session.as_slice())
        .bind(digest.as_slice())
        .bind(verifier.secret())
        .bind(&config.fingerprint)
        .execute(&mut *tx).await.map_err(access::unavailable)?;
    if changed.rows_affected() != 1 {
        return Err(hidden());
    }
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(GoogleConsentStart {
        authorization_url: url.to_string(),
    }))
}

#[derive(Deserialize, ToSchema)]
#[schema(as = GoogleConsentCallback)]
pub struct Callback {
    pub state: String,
    pub code: String,
}

// The top-level cross-site redirect cannot carry the Strict session cookie. An
// explicit same-origin form submission restores the original session binding.
#[utoipa::path(get,path="/api/connectors/google-workspace/callback",operation_id="returnGoogleWorkspaceConsent",
params(("code"=String, Query),("state"=String, Query)),
responses((status=200,description="Same-origin consent confirmation",body=String,content_type="text/html"),(status=400,description="Invalid Google consent response")))]
pub async fn callback(Query(input): Query<Callback>) -> Result<Response, ApiFailure> {
    if access::digest_token(&input.state).is_none()
        || input.code.is_empty()
        || input.code.len() > 2048
        || !input
            .code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./~".contains(&b))
    {
        return Err(invalid());
    }
    let html = format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Google Workspace consent</title><main><h1>Google Workspace</h1><form method="post" action="/api/connectors/google-workspace/complete"><input type="hidden" name="state" value="{}"><input type="hidden" name="code" value="{}"><button>Collect administrator evidence</button></form></main></html>"#,
        input.state, input.code
    );
    Ok((
        [
            (header::REFERRER_POLICY, "origin"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
            ),
        ],
        Html(html),
    )
        .into_response())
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

/// The guard's refusal of the consent's completion, which the browser submits as a page: back to
/// the Google Workspace screen with what stopped it.
pub fn consent_not_allowed(refusal: Refusal) -> Response {
    let reason = match refusal.cause() {
        Cause::SessionEnded => "google_session_ended",
        Cause::RoleNotAllowed => "google_role_not_allowed",
        Cause::OriginNotAllowed => "google_origin_refused",
        Cause::Unavailable => "google_not_connected",
    };
    Redirect::to(&format!("{SCREEN}?{CONSENT_ERROR}={reason}")).into_response()
}

#[utoipa::path(post,path="/api/connectors/google-workspace/complete",operation_id="completeGoogleWorkspaceConsent",
request_body(content=Callback,content_type="application/x-www-form-urlencoded"),
responses((status=200,description="Saved scoped Directory run",body=GoogleRun),(status=303,description="Back to the Google Workspace screen: after the run is saved, when the browser submitted the consent page's form; and when the session ended, the member's role may not connect, or the request did not come from the application's own page, with the consentError search parameter naming which"),(status=400,description="Expired or invalid consent"),(status=401,description="Sign-in required"),(status=403,description="The member's role stopped admitting the connection while it was made; nothing was stored"),(status=404,description="Connector unavailable"),(status=409,description="The connector is disconnected; nothing was stored"),(status=502,description="Exchange failed")))]
pub async fn complete(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
    Form(input): Form<Callback>,
) -> Result<Response, ApiFailure> {
    let (config, member, verifier, connector_changed_at) =
        consume(&state, config, &headers, &input).await?;
    let grant = config
        .oauth
        .exchange(
            AuthorizationCode::new(input.code),
            PkceCodeVerifier::new(verifier),
            &config.secret,
        )
        .await
        .map_err(|_| api_error(StatusCode::BAD_GATEWAY, "google_exchange_failed"))?;
    let expected = {
        let mut connection = state.pool.acquire().await.map_err(access::unavailable)?;
        roster::read(&mut connection, &member.workspace_id)
            .await
            .map_err(access::unavailable)?
            .expected()
    };
    let started_at = chrono::Utc::now();
    let open_compliance_google_workspace::oauth::Grant {
        access: directory_grant,
        refresh,
        scopes,
    } = grant;
    let (collection, reading) = directory_grant
        .collect_all(&config.directory, &config.customer, &expected, &scopes)
        .await;

    let (mut tx, current) = access::guard(&state, &headers).await?;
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
    .map_err(access::unavailable)?
        != connector_changed_at
    {
        return Err(api_error(StatusCode::CONFLICT, "connector_disconnected"));
    }
    lock_session(&state, &headers, &mut tx).await?;
    // A grant this consent replaces is not revoked at Google: revoking removes the client's
    // whole grant for that Google account, which would also end the token just stored.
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
        .map_err(access::unavailable)?
        .ok_or_else(|| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "google_grant_unavailable",
            )
        })?;
        access::event(
            &mut tx,
            &current.workspace_id,
            &current.member_id,
            CONSENTED,
            None,
        )
        .await
        .map_err(access::unavailable)?;
    }
    let recorded = collect::record(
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
    )
    .await
    .map_err(record_failure)?;
    collect::record_tests(
        &mut tx,
        &current.workspace_id,
        &config.customer,
        &reading,
        &config.parameters,
        &scopes,
        started_at,
    )
    .await
    .map_err(record_failure)?;
    tx.commit().await.map_err(access::unavailable)?;
    // The consent page's form is a page the browser submits: it goes back to the screen, which
    // reads the run it just saved.
    if browser_page(&headers) {
        return Ok(Redirect::to(SCREEN).into_response());
    }
    Ok(Json(GoogleRun {
        id: recorded.id.to_string(),
        receipt: recorded.receipt,
        check_id: recorded.check_id,
    })
    .into_response())
}

/// Whether the request is a page the browser navigates to, which asks for HTML first.
fn browser_page(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| accept.contains("text/html"))
}

fn record_failure(error: collect::RecordError) -> ApiFailure {
    match error {
        collect::RecordError::Database(error) => access::unavailable(error),
        collect::RecordError::Check => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "google_check_unavailable",
        ),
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
    ApiFailure,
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
    .map_err(access::unavailable)?;
    let session = state.access.session_digest(headers).ok_or_else(hidden)?;
    let digest = access::digest_token(&input.state).ok_or_else(invalid)?;
    if input.code.is_empty() || input.code.len() > 2048 {
        return Err(invalid());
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
    .map_err(access::unavailable)?
    .ok_or_else(invalid)?;
    sqlx::query("UPDATE sessions SET google_pkce_verifier=NULL,google_state_digest=NULL,google_consent_scope=NULL,google_consent_expires_at=NULL WHERE digest=$1")
        .bind(session.as_slice())
        .execute(&mut *tx).await.map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok((config.0, member, verifier, connector_changed_at))
}

#[utoipa::path(get,path="/api/connectors/google-workspace/latest",operation_id="getLatestGoogleWorkspaceRun",
responses((status=200,description="Most recent scoped run, with coverage separate from check outcome",body=GoogleLatestRun),(status=401,description="Sign-in required"),(status=404,description="Operator access required")))]
pub async fn latest(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<GoogleLatestRun>, ApiFailure> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let latest=sqlx::query_as::<_,GoogleRecordedRun>("SELECT id::text, recorded_at, receipt, check_id FROM google_directory_runs WHERE workspace_id=$1 ORDER BY id DESC LIMIT 1")
        .bind(&member.workspace_id).fetch_optional(&mut *tx).await.map_err(access::unavailable)?;
    let health = health::current(&mut tx, &member.workspace_id, Provider::GoogleWorkspace)
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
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
) -> Result<Response, ApiFailure> {
    use open_compliance_google_workspace::portable::{self, Bundle};
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    lock_session(&state, &headers, &mut tx).await?;
    let number = id
        .parse::<i64>()
        .ok()
        .filter(|n| *n > 0 && n.to_string() == id)
        .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "invalid_run_id"))?;
    let refused = || {
        api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "google_export_unavailable",
        )
    };
    let (recorded_at, receipt): (chrono::DateTime<chrono::Utc>, Option<Value>) = sqlx::query_as(
        "SELECT recorded_at, CASE WHEN octet_length(receipt::text)<=$3 THEN receipt END
         FROM google_directory_runs WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&member.workspace_id)
    .bind(number)
    .bind(portable::MAX_BYTES as i32)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?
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
    .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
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
mod tests;
