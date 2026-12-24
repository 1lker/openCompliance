//! Sign-in with an identity provider that a workspace administrator connected in Settings:
//! Google, or any OpenID Connect provider (Keycloak, Okta, Auth0).
//!
//! It sits beside the server's own sign-in (a link, a password, a passkey) on a server without
//! shared sign-in, and its button is on the sign-in page. The provider says who somebody is;
//! who is a member stays here. An account that is already linked to a member signs that member
//! in. Any other account gets in only when the provider says its email is verified and that
//! email is the contact email of exactly one member, who is linked to it from then on. Nobody
//! becomes a member by signing in, and an account that is linked never moves to another member.
//! The provider keeps its own second step; this server asks for none after it.

use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Redirect, Response},
};
use chrono::{DateTime, Utc};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, LocalMethod, Member, ended as access_ended},
    errors, net_guard,
    oidc_provider::{self, Config, PendingLogin, Provider},
    oidc_store,
    server_secret::{EncryptionSecret, Purpose},
    signin_throttle::{self, PeerAddr, SignInThrottle},
    validation,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool, types::Json as Stored};
use utoipa::ToSchema;

use super::{Attempt, offered, unavailable};
use crate::{
    members::{store, types::MemberError},
    oidc_routes,
};

/// Google's issuer. Its connection needs only the client's ID and secret.
const GOOGLE_ISSUER: &str = "https://accounts.google.com";
/// How long a sign-in may stay at the provider. The same number is in the table's default.
const FLOW_SECONDS: u32 = 5 * 60;
/// Sign-ins that may be at a provider at once, on the whole server and from one address. Anybody
/// may start one, so the table that keeps them has a ceiling: at either, a new sign-in takes the
/// place of the oldest one waiting, so nobody is kept from starting by what others left open.
const WAITING_SIGN_INS: i64 = 2000;
const SOURCE_SIGN_INS: i64 = 100;
/// The longest name on a provider's sign-in button.
const LABEL_MAX_CHARS: usize = 60;
const CLIENT_ID_MAX_BYTES: usize = 512;
const CLIENT_SECRET_MAX_BYTES: usize = 1024;
const ISSUER_MAX_BYTES: usize = 2048;

/// Where the sign-in page says that the provider's sign-in did not finish. No session starts.
const FAILED_REDIRECT: &str = "/?signIn=provider_failed";
const NOT_A_MEMBER_REDIRECT: &str = "/?signIn=provider_no_member";
const ACCESS_ENDED_REDIRECT: &str = "/?signIn=access_ended";

/// A kind of provider a workspace connects. One connection of each.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum SignInProviderKind {
    /// Google accounts, personal or of a Google Workspace.
    Google,
    /// Any OpenID Connect provider, named by its issuer.
    Oidc,
}

impl SignInProviderKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::Oidc => "oidc",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "google" => Some(Self::Google),
            "oidc" => Some(Self::Oidc),
            _ => None,
        }
    }
}

#[derive(sqlx::FromRow)]
struct Connection {
    workspace_id: String,
    kind: String,
    issuer: String,
    client_id: String,
    client_secret: Vec<u8>,
    secret_sealed: bool,
    revision: String,
}

/// What a sealed client secret is bound to: its workspace, kind and issuer. A row whose issuer
/// was changed in the database no longer opens, so the secret is never sent to another address
/// than the one it was saved for.
fn secret_aad(workspace: &str, kind: &str, issuer: &str) -> Vec<u8> {
    [workspace, kind, issuer].join("\0").into_bytes()
}

/// The client secret as it is used. A sealed one needs the encryption secret it was sealed
/// under; without it the connection signs nobody in.
fn usable_secret(encryption: Option<&EncryptionSecret>, connection: &Connection) -> Option<String> {
    if !connection.secret_sealed {
        return String::from_utf8(connection.client_secret.clone()).ok();
    }
    encryption?.open_for(
        Purpose::SignInProviderSecret,
        &secret_aad(
            &connection.workspace_id,
            &connection.kind,
            &connection.issuer,
        ),
        &connection.client_secret,
        |plain| String::from_utf8(plain.to_vec()).ok(),
    )
}

/// The address a provider sends the browser back to. It is registered with the provider.
fn redirect_url(state: &AppState) -> String {
    format!("{}/api/sign-in/provider/callback", state.access.origin())
}

/// Reads the provider's own description of itself and builds the client for it. An issuer an
/// administrator typed is checked first: it must be a public https address (or, on a server
/// that itself runs on plain http on this machine, a local one).
async fn discover(
    state: &AppState,
    kind: SignInProviderKind,
    issuer: &str,
    client_id: &str,
    secret: &str,
) -> Option<Provider> {
    // A server on plain http is on this machine (the origin rule allows no other), and there a
    // provider on this machine may be tried out. Everywhere else the provider is reached at
    // public addresses only: its issuer, and every address its description names, each time a
    // connection is made.
    let local_try_out = !state.access.secure() && issuer.starts_with("http://");
    if kind == SignInProviderKind::Oidc {
        net_guard::resolve_and_validate_http_url(
            issuer,
            net_guard::HttpGuardPolicy {
                allow_loopback: local_try_out,
            },
        )
        .await
        .ok()?;
    }
    let config = Config {
        issuer,
        client_id,
        client_secret: Some(secret),
        redirect_uri: &redirect_url(state),
        required_acr: None,
        allow_loopback_http: !state.access.secure(),
    };
    if local_try_out {
        Provider::discover(config).await.ok()
    } else {
        Provider::discover_public(config).await.ok()
    }
}

/// How long a provider's description and signing keys are used before they are read again.
const DISCOVERY_KEPT: Duration = Duration::from_secs(60 * 60);

/// The clients of the connections that signed somebody in lately, by the connection's revision:
/// a saved change has another revision, so it never meets the client of the one before.
static DISCOVERED: LazyLock<Mutex<HashMap<String, Discovered>>> = LazyLock::new(Mutex::default);

/// A provider's client, and when it was built.
type Discovered = (Instant, Arc<Provider>);

/// How long a provider that did not answer is left alone. Anybody may start a sign-in, so a
/// provider that is down is asked again at most this often, not once for every start.
const UNREACHABLE_KEPT: Duration = Duration::from_secs(30);
static UNREACHABLE: LazyLock<Mutex<HashMap<String, Instant>>> = LazyLock::new(Mutex::default);

fn keep_discovered(revision: &str, provider: Arc<Provider>) {
    let mut kept = DISCOVERED.lock().unwrap_or_else(|p| p.into_inner());
    kept.retain(|_, (since, _)| since.elapsed() < DISCOVERY_KEPT);
    // A handful of connections on a server; anything past that is not worth keeping.
    if kept.len() >= 64 {
        kept.clear();
    }
    kept.insert(revision.to_owned(), (Instant::now(), provider));
}

fn forget_discovered(revision: &str) {
    DISCOVERED
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(revision);
}

async fn discovered(
    state: &AppState,
    encryption: Option<&EncryptionSecret>,
    connection: &Connection,
) -> Option<Arc<Provider>> {
    let kept = DISCOVERED
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&connection.revision)
        .filter(|(since, _)| since.elapsed() < DISCOVERY_KEPT)
        .map(|(_, provider)| provider.clone());
    if let Some(provider) = kept {
        return Some(provider);
    }
    {
        let mut unreachable = UNREACHABLE.lock().unwrap_or_else(|p| p.into_inner());
        unreachable.retain(|_, since| since.elapsed() < UNREACHABLE_KEPT);
        if unreachable.contains_key(&connection.revision) {
            return None;
        }
    }
    let kind = SignInProviderKind::parse(&connection.kind)?;
    let secret = usable_secret(encryption, connection)?;
    let Some(provider) = discover(
        state,
        kind,
        &connection.issuer,
        &connection.client_id,
        &secret,
    )
    .await
    else {
        let mut unreachable = UNREACHABLE.lock().unwrap_or_else(|p| p.into_inner());
        if unreachable.len() < 64 {
            unreachable.insert(connection.revision.clone(), Instant::now());
        }
        return None;
    };
    let provider = Arc::new(provider);
    keep_discovered(&connection.revision, provider.clone());
    Some(provider)
}

/// A provider on the sign-in page.
#[derive(Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct SignInProviderOption {
    #[schema(value_type = SignInProviderKind)]
    kind: String,
    /// The name on its button, for a provider that is not Google.
    #[schema(required = true)]
    label: Option<String>,
}

/// The providers the sign-in page offers: each kind that exactly one workspace of the server
/// has connected, since a sign-in starts before anybody says which workspace they mean.
pub(super) async fn offered_providers(
    pool: &PgPool,
) -> Result<Vec<SignInProviderOption>, AppError> {
    sqlx::query_as(
        "SELECT kind, min(label) AS label FROM workspace_sign_in_providers
         GROUP BY kind HAVING count(*) = 1 ORDER BY kind",
    )
    .fetch_all(pool)
    .await
    .map_err(errors::database_unavailable)
}

/// The one connection of `kind` on the server, when exactly one workspace has it.
async fn only_connection(pool: &PgPool, kind: &str) -> Result<Option<Connection>, AppError> {
    let mut connections = sqlx::query_as::<_, Connection>(
        "SELECT workspace_id, kind, issuer, client_id, client_secret, secret_sealed, revision
         FROM workspace_sign_in_providers WHERE kind = $1 ORDER BY workspace_id LIMIT 2",
    )
    .bind(kind)
    .fetch_all(pool)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(connections.pop().filter(|_| connections.is_empty()))
}

// ---- Settings ----

/// A connected provider, as Settings shows it. The client secret is never read back.
#[derive(Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct SignInProviderView {
    #[schema(value_type = SignInProviderKind)]
    kind: String,
    issuer: String,
    client_id: String,
    /// The name on its sign-in button, for a provider that is not Google.
    #[schema(required = true)]
    label: Option<String>,
    updated_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SignInProviderSettings {
    access: Member,
    /// Whether this server signs members in through providers connected here at all: not with
    /// shared sign-in, and not on a server that hosts several companies.
    offered: bool,
    /// Whether the server has an encryption secret, so it keeps sign-in secrets encrypted.
    seals_secrets: bool,
    /// The address to register with the provider as the redirect address of its client.
    redirect_url: String,
    providers: Vec<SignInProviderView>,
}

async fn settings(
    connection: &mut PgConnection,
    state: &AppState,
    seals_secrets: bool,
    actor: Member,
) -> Result<Json<SignInProviderSettings>, AppError> {
    let providers = sqlx::query_as(
        "SELECT kind, issuer, client_id, label, updated_at FROM workspace_sign_in_providers
         WHERE workspace_id = $1 ORDER BY kind",
    )
    .bind(&actor.workspace_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(Json(SignInProviderSettings {
        access: actor,
        offered: !state.access.public_demo && offered(state),
        seals_secrets,
        redirect_url: redirect_url(state),
        providers,
    }))
}

#[utoipa::path(
    get, path = "/api/workspace/sign-in-providers", operation_id = "readSignInProviders",
    responses(
        (status = 200, description = "The sign-in providers this workspace connected", body = SignInProviderSettings),
        (status = 401, description = "Session is missing or expired", body = ApiError),
        (status = 403, description = "Only an administrator reads the sign-in providers", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    encryption: Option<Extension<Arc<EncryptionSecret>>>,
    headers: HeaderMap,
) -> Result<Json<SignInProviderSettings>, AppError> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    settings(&mut tx, &state, encryption.is_some(), actor).await
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignInProviderUpdate {
    kind: SignInProviderKind,
    /// The provider's issuer address, exactly as the provider states it. Left out for Google.
    #[serde(default)]
    #[schema(max_length = 2048)]
    issuer: Option<String>,
    #[schema(max_length = 512)]
    client_id: String,
    /// Left out to keep the saved secret, which only a connection to the same issuer may.
    #[serde(default)]
    #[schema(max_length = 1024)]
    client_secret: Option<String>,
    /// The name on the sign-in button. Left out for Google.
    #[serde(default)]
    #[schema(max_length = 60)]
    label: Option<String>,
}

fn printable(value: &str, max_bytes: usize) -> Option<&str> {
    let value = value.trim();
    (!value.is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control))
        .then_some(value)
}

fn provider_unreachable() -> AppError {
    errors::unprocessable(ErrorCode::SignInProviderUnreachable)
}

/// Connects a provider or changes its connection. The provider is read at its issuer before
/// anything is saved, so a connection that is kept has answered once. Changing the issuer or
/// the client ends the sessions that were opened through a provider.
#[utoipa::path(
    put, path = "/api/workspace/sign-in-providers", operation_id = "saveSignInProvider",
    request_body = SignInProviderUpdate,
    responses(
        (status = 200, description = "Saved. The provider's button is on the sign-in page from now on", body = SignInProviderSettings),
        (status = 400, description = "Invalid request: a field is missing or too long, the secret was left out for a new connection or a changed issuer, or another connection already uses the issuer", body = ApiError),
        (status = 401, description = "Session is missing or expired", body = ApiError),
        (status = 403, description = "Only a member with the Administrator permissions connects a sign-in provider", body = ApiError),
        (status = 404, description = "This server does not sign members in through providers connected in Settings", body = ApiError),
        (status = 422, description = "`sign_in_provider_unreachable`: the provider did not describe itself at the issuer address, or the address is not a public https address", body = ApiError)
    )
)]
pub async fn save(
    State(state): State<AppState>,
    encryption: Option<Extension<Arc<EncryptionSecret>>>,
    headers: HeaderMap,
    input: Result<Json<SignInProviderUpdate>, JsonRejection>,
) -> Result<Json<SignInProviderSettings>, AppError> {
    let expected = access::current_member(&state, &headers).await?;
    if state.access.public_demo || !offered(&state) {
        return Err(errors::not_found());
    }
    let Json(input) = input.map_err(|_| errors::invalid())?;
    let encryption = encryption.as_ref().map(|Extension(secret)| secret.as_ref());
    let kind = input.kind;
    let client_id = printable(&input.client_id, CLIENT_ID_MAX_BYTES).ok_or_else(errors::invalid)?;
    let (issuer, label) = match kind {
        SignInProviderKind::Google => {
            if input.issuer.is_some() || input.label.is_some() {
                return Err(errors::invalid());
            }
            (GOOGLE_ISSUER, None)
        }
        SignInProviderKind::Oidc => {
            let issuer = input
                .issuer
                .as_deref()
                .and_then(|issuer| printable(issuer, ISSUER_MAX_BYTES))
                .filter(|issuer| issuer.trim_end_matches('/') != GOOGLE_ISSUER)
                .ok_or_else(errors::invalid)?;
            let label = input
                .label
                .as_deref()
                .and_then(|label| validation::single_line_text(label, LABEL_MAX_CHARS))
                .ok_or_else(errors::invalid)?;
            (issuer, Some(label))
        }
    };
    let workspace = &expected.workspace_id;
    // A saved secret is kept only for the issuer it was saved for: otherwise whoever may change
    // the connection could have it sent to an address of their own.
    let secret = match &input.client_secret {
        Some(secret) => printable(secret, CLIENT_SECRET_MAX_BYTES)
            .ok_or_else(errors::invalid)?
            .to_owned(),
        None => {
            let saved = sqlx::query_as::<_, Connection>(
                "SELECT workspace_id, kind, issuer, client_id, client_secret, secret_sealed, revision
                 FROM workspace_sign_in_providers WHERE workspace_id = $1 AND kind = $2",
            )
            .bind(workspace)
            .bind(kind.as_str())
            .fetch_optional(&state.pool)
            .await
            .map_err(errors::database_unavailable)?
            .filter(|saved| saved.issuer == issuer)
            .ok_or_else(errors::invalid)?;
            usable_secret(encryption, &saved).ok_or_else(errors::invalid)?
        }
    };
    // The provider is asked with no transaction open.
    let provider = discover(&state, kind, issuer, client_id, &secret)
        .await
        .ok_or_else(provider_unreachable)?;
    let (kept, sealed) = match encryption {
        Some(encryption) => (
            encryption
                .seal_for(
                    Purpose::SignInProviderSecret,
                    &secret_aad(workspace, kind.as_str(), issuer),
                    secret.as_bytes(),
                )
                .map_err(|_| AppError::internal(ErrorCode::SealFailed))?,
            true,
        ),
        None => (secret.into_bytes(), false),
    };
    let revision = access::random_token().map_err(|_| unavailable())?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &expected).await?;
    access::lock_workspace(&mut tx, workspace)
        .await
        .map_err(errors::database_unavailable)?;
    if !access::local_sign_in_is_current(&mut tx, &state.access).await? {
        return Err(errors::not_found());
    }
    let before: Option<(String, String)> = sqlx::query_as(
        "SELECT issuer, client_id FROM workspace_sign_in_providers
         WHERE workspace_id = $1 AND kind = $2 FOR UPDATE",
    )
    .bind(workspace)
    .bind(kind.as_str())
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    // A secret kept from the saved connection belongs to the issuer read above; if that changed
    // in between, the save starts over.
    if input.client_secret.is_none()
        && before.as_ref().map(|(issuer, _)| issuer.as_str()) != Some(issuer)
    {
        return Err(errors::invalid());
    }
    sqlx::query(
        "INSERT INTO workspace_sign_in_providers
             (workspace_id, kind, issuer, client_id, client_secret, secret_sealed, label, revision)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (workspace_id, kind) DO UPDATE
         SET issuer = EXCLUDED.issuer, client_id = EXCLUDED.client_id,
             client_secret = EXCLUDED.client_secret, secret_sealed = EXCLUDED.secret_sealed,
             label = EXCLUDED.label, revision = EXCLUDED.revision,
             updated_at = statement_timestamp()",
    )
    .bind(workspace)
    .bind(kind.as_str())
    .bind(issuer)
    .bind(client_id)
    .bind(kept)
    .bind(sealed)
    .bind(&label)
    .bind(&revision)
    .execute(&mut *tx)
    .await
    .map_err(|error| match &error {
        // Another connection of this workspace already uses the issuer.
        sqlx::Error::Database(database) if database.is_unique_violation() => errors::invalid(),
        _ => errors::database_unavailable(error),
    })?;
    // Sign-ins on their way to the provider started under the connection as it was.
    sqlx::query("DELETE FROM provider_sign_ins WHERE workspace_id = $1 AND kind = $2")
        .bind(workspace)
        .bind(kind.as_str())
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    if before
        .as_ref()
        .is_some_and(|(was_issuer, was_client)| was_issuer != issuer || was_client != client_id)
    {
        end_provider_sessions(&mut tx, workspace).await?;
    }
    access::event(
        &mut tx,
        workspace,
        &expected.member_id,
        "sign_in_providers_changed",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let result = settings(&mut tx, &state, encryption.is_some(), expected).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    keep_discovered(&revision, Arc::new(provider));
    Ok(result)
}

/// Ends every session of the workspace that a connected provider opened. A session does not say
/// which provider opened it, so with two connected both end.
async fn end_provider_sessions(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), AppError> {
    sqlx::query("DELETE FROM sessions WHERE workspace_id = $1 AND local_method = 'provider'")
        .bind(workspace)
        .execute(connection)
        .await
        .map(|_| ())
        .map_err(errors::database_unavailable)
}

/// Removes a provider's connection: its button leaves the sign-in page and the sessions opened
/// through a provider end. Which account belongs to which member is kept, so connecting the
/// same provider again signs the same members in.
#[utoipa::path(
    delete, path = "/api/workspace/sign-in-providers/{kind}", operation_id = "removeSignInProvider",
    params(("kind" = SignInProviderKind, Path, description = "The kind of provider to remove")),
    responses(
        (status = 200, description = "Removed", body = SignInProviderSettings),
        (status = 401, description = "Session is missing or expired", body = ApiError),
        (status = 403, description = "Only a member with the Administrator permissions removes a sign-in provider", body = ApiError),
        (status = 404, description = "The workspace has no connection of this kind", body = ApiError)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    encryption: Option<Extension<Arc<EncryptionSecret>>>,
    headers: HeaderMap,
    Path(kind): Path<String>,
) -> Result<Json<SignInProviderSettings>, AppError> {
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    let kind = SignInProviderKind::parse(&kind).ok_or_else(errors::not_found)?;
    let removed = sqlx::query(
        "DELETE FROM workspace_sign_in_providers WHERE workspace_id = $1 AND kind = $2",
    )
    .bind(&actor.workspace_id)
    .bind(kind.as_str())
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if removed.rows_affected() != 1 {
        return Err(errors::not_found());
    }
    end_provider_sessions(&mut tx, &actor.workspace_id).await?;
    access::event(
        &mut tx,
        &actor.workspace_id,
        &actor.member_id,
        "sign_in_providers_changed",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let result = settings(&mut tx, &state, encryption.is_some(), actor).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(result)
}

// ---- Sign-in ----

fn flow_cookie_name(state: &AppState) -> &'static str {
    if state.access.secure() {
        "__Host-oc_provider_flow"
    } else {
        "oc_loopback_provider_flow"
    }
}

/// The cookie that binds a sign-in at a provider to the browser that started it. The browser
/// comes back from another site, so it is `SameSite=Lax`.
fn flow_cookie(state: &AppState, value: &str, max_age: u32) -> HeaderValue {
    let secure = if state.access.secure() {
        "; Secure"
    } else {
        ""
    };
    let mut cookie = HeaderValue::from_str(&format!(
        "{}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}",
        flow_cookie_name(state),
    ))
    .expect("Internal provider flow cookie is valid ASCII");
    cookie.set_sensitive(true);
    cookie
}

fn state_digest(state: &str) -> [u8; 32] {
    Sha256::digest(state.as_bytes()).into()
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProviderSignInStart {
    kind: SignInProviderKind,
    /// Same-origin workspace path to open after sign-in; anything else falls back to the
    /// member's start screen.
    #[serde(default)]
    #[schema(max_length = 2048)]
    return_to: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct ProviderSignInRedirect {
    /// The provider's sign-in address for this sign-in. The page sends the browser there.
    url: String,
}

/// Starts a sign-in at a connected provider: answers the provider's address for it and binds
/// it to this browser for five minutes.
#[utoipa::path(
    post, path = "/api/sign-in/provider", operation_id = "startProviderSignIn",
    request_body = ProviderSignInStart,
    responses(
        (status = 200, description = "The provider's sign-in address; a cookie binds the sign-in to this browser", body = ProviderSignInRedirect),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "No provider of this kind is connected, or the server signs in another way", body = ApiError),
        (status = 429, description = "This address started too many sign-ins at a provider, or made too many failed sign-in attempts; Retry-After says when to try again", body = ApiError),
        (status = 500, description = "The sign-in could not be started: the provider did not answer", body = ApiError)
    )
)]
pub async fn start(
    State(state): State<AppState>,
    throttle: Option<Extension<SignInThrottle>>,
    encryption: Option<Extension<Arc<EncryptionSecret>>>,
    peer: PeerAddr,
    headers: HeaderMap,
    input: Result<Json<ProviderSignInStart>, JsonRejection>,
) -> Result<(HeaderMap, Json<ProviderSignInRedirect>), AppError> {
    state.access.require_private_mode()?;
    if !offered(&state) {
        return Err(errors::not_found());
    }
    state.access.require_origin(&headers)?;
    // Counted before anything is read: starting a sign-in proves nothing and keeps a row.
    let source = throttle
        .as_ref()
        .and_then(|Extension(throttle)| throttle.provider_start_source(peer, &headers));
    if let Some((Extension(throttle), source)) = throttle.as_ref().zip(source) {
        throttle.admit_provider_start(source)?;
    }
    let attempt = Attempt::new(throttle, peer, &headers);
    attempt.admit_source()?;
    let Json(input) = input.map_err(|_| errors::invalid())?;
    let source = source.map(|source| signin_throttle::counted_source(source).to_string());
    let connection = only_connection(&state.pool, input.kind.as_str())
        .await?
        .ok_or_else(errors::not_found)?;
    let encryption = encryption.as_ref().map(|Extension(secret)| secret.as_ref());
    let provider = discovered(&state, encryption, &connection)
        .await
        .ok_or_else(unavailable)?;
    let mut login = provider.begin();
    login.pending.set_return_to(
        input
            .return_to
            .as_deref()
            .and_then(oidc_provider::safe_return_to),
    );
    let browser = access::random_token().map_err(|_| unavailable())?;
    let browser_digest = access::digest_token(&browser).expect("Generated token is valid");
    let previous = state.access.normal_digest(&headers);

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    if !access::local_sign_in_is_current(&mut tx, &state.access).await? {
        return Err(errors::not_found());
    }
    // The connection first, as a change or a removal holds it before the sign-ins under it:
    // a start that swept first could hold rows the change is about to delete while waiting
    // for the connection the change holds. One changed or removed in between starts nothing.
    let held: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM workspace_sign_in_providers
         WHERE workspace_id = $1 AND kind = $2 AND revision = $3 FOR KEY SHARE",
    )
    .bind(&connection.workspace_id)
    .bind(&connection.kind)
    .bind(&connection.revision)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if held.is_none() {
        return Err(errors::not_found());
    }
    // Sign-ins that ran out are swept here, leaving alone any that another request holds.
    sqlx::query(
        "DELETE FROM provider_sign_ins WHERE state_digest IN (
             SELECT state_digest FROM provider_sign_ins
             WHERE expires_at <= statement_timestamp() FOR UPDATE SKIP LOCKED)",
    )
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    // Starts from one address take turns, so its count is exact when its row is added.
    if let Some(source) = &source {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('provider_sign_in:' || $1, 0))")
            .bind(source)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
    }
    // Room for this one: the address's oldest go first, then the server's. They are counted
    // first and only as many as must go are taken, so a start locks no row it leaves.
    let (waiting, from_source): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE source = $1) FROM provider_sign_ins",
    )
    .bind(&source)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let from_source = (from_source - (SOURCE_SIGN_INS - 1)).max(0);
    if from_source > 0 {
        sqlx::query(
            "DELETE FROM provider_sign_ins WHERE state_digest IN (
                 SELECT state_digest FROM provider_sign_ins WHERE source = $1
                 ORDER BY expires_at, state_digest LIMIT $2 FOR UPDATE SKIP LOCKED)",
        )
        .bind(&source)
        .bind(from_source)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    let from_all = (waiting - from_source - (WAITING_SIGN_INS - 1)).max(0);
    if from_all > 0 {
        sqlx::query(
            "DELETE FROM provider_sign_ins WHERE state_digest IN (
                 SELECT state_digest FROM provider_sign_ins
                 ORDER BY expires_at, state_digest LIMIT $1 FOR UPDATE SKIP LOCKED)",
        )
        .bind(from_all)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    // Only under the connection as it was read: one changed or removed in between starts nothing.
    let started = sqlx::query(
        "INSERT INTO provider_sign_ins
             (state_digest, browser_digest, workspace_id, kind, revision, pending,
              previous_session_digest, source)
         SELECT $1, $2, workspace_id, kind, revision, $3, $4, $5
         FROM workspace_sign_in_providers
         WHERE workspace_id = $6 AND kind = $7 AND revision = $8",
    )
    .bind(state_digest(login.pending.state()).as_slice())
    .bind(browser_digest.as_slice())
    .bind(Stored(&login.pending))
    .bind(previous.as_ref().map(|digest| digest.as_slice()))
    .bind(&source)
    .bind(&connection.workspace_id)
    .bind(&connection.kind)
    .bind(&connection.revision)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if started.rows_affected() != 1 {
        return Err(errors::not_found());
    }
    tx.commit().await.map_err(errors::database_unavailable)?;

    let mut cookies = HeaderMap::new();
    cookies.append(
        header::SET_COOKIE,
        flow_cookie(&state, &browser, FLOW_SECONDS),
    );
    Ok((
        cookies,
        Json(ProviderSignInRedirect {
            url: login.authorization_url.into(),
        }),
    ))
}

#[derive(Deserialize)]
pub struct ProviderCallback {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

#[derive(sqlx::FromRow)]
struct Started {
    workspace_id: String,
    kind: String,
    revision: String,
    pending: Stored<PendingLogin>,
    previous_session_digest: Option<Vec<u8>>,
}

/// Sends the browser back to the sign-in page, which says why no session started, and takes
/// the flow cookie away.
fn back_to_sign_in(state: &AppState, target: &str) -> Response {
    let mut response = Redirect::to(target).into_response();
    response
        .headers_mut()
        .append(header::SET_COOKIE, flow_cookie(state, "", 0));
    response
}

/// Where the provider sends the browser back to. Checks what the provider says with the
/// provider itself, finds the member the account belongs to, and opens their session.
#[utoipa::path(
    get, path = "/api/sign-in/provider/callback", operation_id = "finishProviderSignIn",
    params(
        ("state" = Option<String>, Query, description = "The sign-in this answers, as the provider returns it"),
        ("code" = Option<String>, Query, description = "The provider's one-time code for it")
    ),
    responses(
        (status = 303, description = "Session opened (lands on the validated return path, or the member's start screen). An account no member has is linked to the one member whose contact email is the account's verified email. No session, and a redirect to the sign-in page that says so, when the sign-in did not finish at the provider or was not started by this browser (`signIn=provider_failed`), when the account belongs to no member (`signIn=provider_no_member`), or when the reviewer's audit access has ended (`signIn=access_ended`)"),
        (status = 404, description = "The server signs in another way", body = ApiError)
    )
)]
pub async fn callback(
    State(state): State<AppState>,
    encryption: Option<Extension<Arc<EncryptionSecret>>>,
    headers: HeaderMap,
    payload: Result<Query<ProviderCallback>, QueryRejection>,
) -> Result<Response, AppError> {
    state.access.require_private_mode()?;
    if !offered(&state) {
        return Err(errors::not_found());
    }
    let failed = || Ok(back_to_sign_in(&state, FAILED_REDIRECT));
    // A sign-in the person gave up at the provider comes back without a code.
    let Ok(Query(ProviderCallback {
        state: Some(callback_state),
        code: Some(code),
    })) = payload
    else {
        return failed();
    };
    if callback_state.len() > 256 || code.is_empty() || code.len() > 4096 {
        return failed();
    }
    let Some(browser_digest) =
        access::unique_cookie(&headers, flow_cookie_name(&state)).and_then(access::digest_token)
    else {
        return failed();
    };
    // Taken once: a second answer to the same sign-in finds nothing.
    let Some(started) = sqlx::query_as::<_, Started>(
        "DELETE FROM provider_sign_ins
         WHERE state_digest = $1 AND browser_digest = $2 AND expires_at > statement_timestamp()
         RETURNING workspace_id, kind, revision, pending, previous_session_digest",
    )
    .bind(state_digest(&callback_state).as_slice())
    .bind(browser_digest.as_slice())
    .fetch_optional(&state.pool)
    .await
    .map_err(errors::database_unavailable)?
    else {
        return failed();
    };
    let Some(connection) = sqlx::query_as::<_, Connection>(
        "SELECT workspace_id, kind, issuer, client_id, client_secret, secret_sealed, revision
         FROM workspace_sign_in_providers
         WHERE workspace_id = $1 AND kind = $2 AND revision = $3",
    )
    .bind(&started.workspace_id)
    .bind(&started.kind)
    .bind(&started.revision)
    .fetch_optional(&state.pool)
    .await
    .map_err(errors::database_unavailable)?
    else {
        return failed();
    };
    let encryption = encryption.as_ref().map(|Extension(secret)| secret.as_ref());
    let Some(provider) = discovered(&state, encryption, &connection).await else {
        return failed();
    };
    let return_to = started.pending.0.return_to().map(str::to_owned);
    // The provider is asked with no transaction open.
    let Ok(identity) = provider
        .complete(code, &callback_state, started.pending.0)
        .await
    else {
        // Its signing keys may have changed since they were read.
        forget_discovered(&connection.revision);
        return failed();
    };
    let workspace = &connection.workspace_id;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    if !access::local_sign_in_is_current(&mut tx, &state.access).await? {
        return failed();
    }
    let mut member = oidc_store::member(&mut tx, workspace, &identity.issuer, &identity.subject)
        .await
        .map_err(errors::database_unavailable)?;
    if member.is_none()
        && let Some(email) = identity.email.as_deref()
        && (connection.kind != SignInProviderKind::Google.as_str()
            || oidc_provider::google_runs_mailbox(email, identity.hosted_domain.as_deref()))
        && let Some(candidate) = member_with_email(&mut tx, workspace, email).await?
    {
        // Refused when the member already has an account of this provider, or the account went
        // to a member a moment ago: a link never moves.
        match store::link_identity(
            &mut tx,
            workspace,
            &candidate,
            &identity.issuer,
            &identity.subject,
            None,
            None,
        )
        .await
        {
            Ok(()) => {
                // The member's row is held now, so a deactivation waits or went first. An email
                // changed, or SAML required, while the provider was answering links nobody when
                // that change is committed by now; a directory change still on its way is not
                // waited for.
                if member_with_email(&mut tx, workspace, email)
                    .await?
                    .as_deref()
                    != Some(candidate.as_str())
                {
                    tx.rollback().await.map_err(errors::database_unavailable)?;
                    return Ok(back_to_sign_in(&state, NOT_A_MEMBER_REDIRECT));
                }
                member =
                    oidc_store::member(&mut tx, workspace, &identity.issuer, &identity.subject)
                        .await
                        .map_err(errors::database_unavailable)?;
            }
            Err(MemberError::IdentityTaken | MemberError::NotFound) => {}
            Err(error) => return Err(error.into()),
        }
    }
    // The connection is held as it was: a change or a removal waits, or went first and nothing
    // above is kept. It is held after the member's row, the order a change takes them in (the
    // administrator's own row, then the connection), so an administrator who signs in through
    // the provider while saving it in another tab makes neither request wait on the other.
    let current: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM workspace_sign_in_providers
         WHERE workspace_id = $1 AND kind = $2 AND revision = $3 FOR SHARE",
    )
    .bind(workspace)
    .bind(&connection.kind)
    .bind(&connection.revision)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if current.is_none() {
        tx.rollback().await.map_err(errors::database_unavailable)?;
        return failed();
    }
    let Some(member) = member else {
        tx.rollback().await.map_err(errors::database_unavailable)?;
        return Ok(back_to_sign_in(&state, NOT_A_MEMBER_REDIRECT));
    };
    if access_ended::has_ended(&mut tx, &member.workspace_id, &member.member_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        tx.rollback().await.map_err(errors::database_unavailable)?;
        return Ok(back_to_sign_in(&state, ACCESS_ENDED_REDIRECT));
    }
    let Ok(session) = access::open_local_session(
        &mut tx,
        &state,
        &headers,
        &member.workspace_id,
        &member.member_id,
        LocalMethod::Provider(identity.second_factor),
    )
    .await
    else {
        // A member whose company requires SAML signs in there.
        tx.rollback().await.map_err(errors::database_unavailable)?;
        return failed();
    };
    if let Some(previous) = started
        .previous_session_digest
        .and_then(|digest| <[u8; 32]>::try_from(digest).ok())
    {
        access::end_session(&mut tx, &previous)
            .await
            .map_err(errors::database_unavailable)?;
    }
    oidc_store::sync_sign_in_profile(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        identity.display_name.as_deref(),
        identity.email.as_deref(),
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let target = oidc_routes::landing(&member, return_to.as_deref());
    let mut response = Redirect::to(&target).into_response();
    response.headers_mut().extend(session);
    response
        .headers_mut()
        .append(header::SET_COOKIE, flow_cookie(&state, "", 0));
    Ok(response)
}

/// The one member of the workspace whose contact email is `email`, when exactly one active
/// member has it and their company does not require SAML of them.
async fn member_with_email(
    connection: &mut PgConnection,
    workspace: &str,
    email: &str,
) -> Result<Option<String>, AppError> {
    let mut members: Vec<String> = sqlx::query_scalar(concat!(
        "SELECT m.member_id
         FROM effective_workspace_members m
         JOIN workspace_member_profiles p USING (workspace_id, member_id)
         WHERE m.workspace_id = $1 AND lower(btrim(p.contact_email)) = lower($2)
           AND p.deactivated_at IS NULL AND NOT ",
        saml_only!(),
        "
         ORDER BY m.member_id LIMIT 2"
    ))
    .bind(workspace)
    .bind(email)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(members.pop().filter(|_| members.is_empty()))
}
