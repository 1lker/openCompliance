//! Sign-in for AI assistants: OAuth 2.1 for the MCP server, for ChatGPT, claude.ai and other
//! clients that cannot send a pasted token. The deployment is its own authorization server, and
//! its `APP_ORIGIN` is the issuer.
//!
//! 1. The client reads the protected resource metadata (RFC 9728) and the authorization server
//!    metadata (RFC 8414) from `/.well-known/` (`route_guard::WELL_KNOWN`).
//! 2. It registers itself (RFC 7591) with its name and where the member's browser returns. A
//!    client is public: it proves each code with PKCE (S256), never with a secret.
//! 3. It sends the member's browser to Settings, AI assistants, which asks the signed-in member to
//!    allow it, and returns the browser with a one-time code and the issuer (RFC 9207). A client
//!    that asks for the `write` scope is also asked about changes: the member allows them
//!    separately, and without that the connection only reads.
//! 4. It trades the code for an access token and a refresh token. The access token is an AI
//!    assistant token of the member, which lapses within the hour; each refresh replaces both on
//!    the same token row. The connection is listed and revoked with the member's other AI
//!    assistant tokens, and reads, or changes, exactly what a pasted token with the same grant
//!    does.

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{Query, Request, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Postgres, Transaction};
use url::Url;
use utoipa::{IntoParams, ToSchema};

use open_compliance_core::{
    api_tokens::{self, Settings},
    signin_throttle::{FormShare, PeerAddr, SignInThrottle},
};

use super::{SERVER_PATH, enabled, token_scopes, write_tools};
use crate::{
    AppError, AppState, ErrorCode,
    access::{self, Member},
    api_tokens::settings,
    errors, limits, validation,
};

/// The web app's page that asks the member to allow a client: Settings, AI assistants.
pub const AUTHORIZATION_PATH: &str = "/settings/ai-assistants";
const TOKEN_PATH: &str = "/api/oauth/token";
const REGISTRATION_PATH: &str = "/api/oauth/register";
/// The scope every connection holds: read the workspace as the member, through the MCP server.
const READ_SCOPE: &str = "read";
/// The scope of a connection whose member allowed changes: also call the MCP server's tools that
/// change the workspace, as the member. Granted only when the client asks for it.
const WRITE_SCOPE: &str = "write";
/// How long an access token works before its client refreshes it.
const ACCESS_SECONDS: i64 = 60 * 60;
/// How long a one-time code may wait to be traded.
const CODE_SECONDS: i64 = 5 * 60;
/// Registration needs no session: the deployment takes at most this many new clients an hour. A
/// client that registers again with the same metadata gets its earlier registration and is not
/// counted, so a flood of new names cannot keep ChatGPT or claude.ai from reconnecting.
const CLIENTS_PER_HOUR: i64 = 500;
/// What one address may register of it: a tenth of the hour, so that no stranger uses it up for
/// everyone, and enough for an office that connects its assistants on one day.
const CLIENT_SHARE: FormShare = FormShare {
    per_hour: 50,
    per_day: 200,
};
/// The name [`CLIENT_SHARE`] is counted under. A client registers with the deployment, before any
/// workspace is known.
const CLIENT_FORM: &str = "oauth_client";
const EVERY_WORKSPACE: &str = "";
/// How long a client that did not get the answer to a refresh may ask for it again.
const REFRESH_RETRY_SECONDS: i64 = 60;
/// How long a used refresh token is remembered at least: a later refresh of the connection forgets
/// older ones.
const USED_REFRESH_DAYS: i32 = 30;
const REDIRECT_URIS_MAX: usize = 5;
const REDIRECT_URI_MAX: usize = 2000;
const STATE_MAX: usize = 1000;
const REFRESH_PREFIX: &str = "ocr_";
const CLIENT_PREFIX: &str = "occ_";
/// The name a client that gives none is listed under.
const UNNAMED_CLIENT: &str = "AI assistant";

fn issuer(state: &AppState) -> &str {
    state.access.origin()
}

/// The MCP server's address, which a connection's tokens are for (its `resource` and audience).
fn resource(state: &AppState) -> String {
    format!("{}{SERVER_PATH}", issuer(state))
}

fn same_resource(state: &AppState, asked: &str) -> bool {
    asked.strip_suffix('/').unwrap_or(asked) == resource(state)
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    (
        status,
        Json(json!({"error": error, "error_description": description})),
    )
        .into_response()
}

/// The protected resource metadata of the MCP server (RFC 9728).
#[derive(Serialize, ToSchema)]
pub struct ProtectedResource {
    resource: String,
    authorization_servers: Vec<String>,
    scopes_supported: [&'static str; 2],
    bearer_methods_supported: [&'static str; 1],
    resource_name: &'static str,
}

#[utoipa::path(
    get, path = "/api/oauth/protected-resource", operation_id = "readOauthProtectedResource",
    responses(
        (status = 200, description = "The MCP server's protected resource metadata (RFC 9728), also served at /.well-known/oauth-protected-resource", body = ProtectedResource),
        (status = 404, description = "Sign-in for AI assistants is unavailable in this mode", body = crate::ApiError)
    )
)]
pub async fn protected_resource(
    State(state): State<AppState>,
) -> Result<Json<ProtectedResource>, AppError> {
    state.access.require_private_mode()?;
    Ok(Json(ProtectedResource {
        resource: resource(&state),
        authorization_servers: vec![issuer(&state).to_owned()],
        scopes_supported: [READ_SCOPE, WRITE_SCOPE],
        bearer_methods_supported: ["header"],
        resource_name: "Open Compliance",
    }))
}

/// The deployment's authorization server metadata (RFC 8414).
#[derive(Serialize, ToSchema)]
pub struct AuthorizationServer {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    registration_endpoint: String,
    scopes_supported: [&'static str; 2],
    response_types_supported: [&'static str; 1],
    grant_types_supported: [&'static str; 2],
    code_challenge_methods_supported: [&'static str; 1],
    token_endpoint_auth_methods_supported: [&'static str; 1],
    authorization_response_iss_parameter_supported: bool,
}

#[utoipa::path(
    get, path = "/api/oauth/authorization-server", operation_id = "readOauthAuthorizationServer",
    responses(
        (status = 200, description = "The authorization server metadata (RFC 8414), also served at /.well-known/oauth-authorization-server", body = AuthorizationServer),
        (status = 404, description = "Sign-in for AI assistants is unavailable in this mode", body = crate::ApiError)
    )
)]
pub async fn authorization_server(
    State(state): State<AppState>,
) -> Result<Json<AuthorizationServer>, AppError> {
    state.access.require_private_mode()?;
    let issuer = issuer(&state);
    Ok(Json(AuthorizationServer {
        issuer: issuer.to_owned(),
        authorization_endpoint: format!("{issuer}{AUTHORIZATION_PATH}"),
        token_endpoint: format!("{issuer}{TOKEN_PATH}"),
        registration_endpoint: format!("{issuer}{REGISTRATION_PATH}"),
        scopes_supported: [READ_SCOPE, WRITE_SCOPE],
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none"],
        authorization_response_iss_parameter_supported: true,
    }))
}

/// Where a client may send the member's browser back: an HTTPS address, a loopback HTTP address
/// (a desktop client), or an app's own scheme. Never a script, a file or data.
fn valid_redirect_uri(value: &str) -> bool {
    if value.len() > REDIRECT_URI_MAX {
        return false;
    }
    let Ok(url) = Url::parse(value) else {
        return false;
    };
    if url.fragment().is_some() || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    match url.scheme() {
        "https" => url.host().is_some(),
        "http" => {
            matches!(url.host(), Some(url::Host::Domain("localhost")))
                || matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
                || matches!(url.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback())
        }
        "javascript" | "data" | "file" | "vbscript" | "about" | "blob" | "ftp" | "ws" | "wss" => {
            false
        }
        _ => true,
    }
}

#[derive(Deserialize, ToSchema)]
pub struct ClientRegistration {
    redirect_uris: Vec<String>,
    client_name: Option<String>,
}

/// A registered client (RFC 7591).
#[derive(Serialize, ToSchema)]
pub struct RegisteredClient {
    client_id: String,
    client_id_issued_at: i64,
    client_name: String,
    redirect_uris: Vec<String>,
    grant_types: [&'static str; 2],
    response_types: [&'static str; 1],
    token_endpoint_auth_method: &'static str,
}

#[utoipa::path(
    post, path = "/api/oauth/register", operation_id = "registerOauthClient",
    request_body = ClientRegistration,
    responses(
        (status = 201, description = "The client is registered as a public client: it proves each code with PKCE. Any other metadata it sent is ignored", body = RegisteredClient),
        (status = 400, description = "invalid_redirect_uri or invalid_client_metadata, as RFC 7591 names them", body = Object),
        (status = 404, description = "Sign-in for AI assistants is unavailable in this mode", body = crate::ApiError),
        (status = 429, description = "The deployment took as many new clients as it takes in an hour, or from this address", body = Object)
    )
)]
pub async fn register(
    State(state): State<AppState>,
    throttle: Option<Extension<SignInThrottle>>,
    peer: PeerAddr,
    headers: HeaderMap,
    payload: Result<Json<ClientRegistration>, JsonRejection>,
) -> Result<Response, AppError> {
    state.access.require_private_mode()?;
    let Ok(Json(input)) = payload else {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "Send a JSON object with redirect_uris.",
        ));
    };
    if input.redirect_uris.is_empty()
        || input.redirect_uris.len() > REDIRECT_URIS_MAX
        || !input
            .redirect_uris
            .iter()
            .all(|uri| valid_redirect_uri(uri))
    {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "Give one to five redirect URIs: HTTPS, loopback HTTP, or an app's own scheme.",
        ));
    }
    let name = input
        .client_name
        .as_deref()
        .and_then(|name| validation::person_name(name, limits::TITLE_MAX))
        .unwrap_or_else(|| UNNAMED_CLIENT.to_owned());
    let drawn = api_tokens::draw()?;
    let id = format!("{CLIENT_PREFIX}{}", &drawn.secret[..32]);
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    // One registration at a time counts the hour's clients, so the limit holds under a burst.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('oauth_clients'))")
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    // A client registering again with the same name and addresses gets the client it has: it holds
    // no secret, and PKCE proves each code. Repeats cost nothing against the limit.
    let earlier = sqlx::query_as::<_, (String, i64)>(
        "SELECT id, extract(epoch FROM created_at)::bigint FROM oauth_clients
         WHERE name = $1 AND redirect_uris = $2 ORDER BY created_at LIMIT 1",
    )
    .bind(&name)
    .bind(&input.redirect_uris)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((id, issued_at)) = earlier {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(registered(id, issued_at, name, input.redirect_uris));
    }
    // An address that cannot be told, behind a proxy that names none, has the hour's limit only.
    if let Some(Extension(throttle)) = &throttle
        && let Some(source) = throttle.visitor_source(peer, &headers)
        && throttle
            .admit_public_form(source, EVERY_WORKSPACE, CLIENT_FORM, CLIENT_SHARE)
            .is_err()
    {
        return Ok(too_many_clients());
    }
    // A client no member allowed within a day is dropped, so registrations nobody used do not pile up.
    sqlx::query(
        "DELETE FROM oauth_clients k
         WHERE k.created_at < statement_timestamp() - interval '1 day'
           AND NOT EXISTS (SELECT 1 FROM oauth_authorization_codes c WHERE c.client_id = k.id)
           AND NOT EXISTS (SELECT 1 FROM oauth_grants g WHERE g.client_id = k.id)",
    )
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let recent = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM oauth_clients
         WHERE created_at > statement_timestamp() - interval '1 hour'",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if recent >= CLIENTS_PER_HOUR {
        return Ok(too_many_clients());
    }
    let issued_at = sqlx::query_scalar::<_, i64>(
        "INSERT INTO oauth_clients (id, name, redirect_uris) VALUES ($1, $2, $3)
         RETURNING extract(epoch FROM created_at)::bigint",
    )
    .bind(&id)
    .bind(&name)
    .bind(&input.redirect_uris)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(registered(id, issued_at, name, input.redirect_uris))
}

fn too_many_clients() -> Response {
    oauth_error(
        StatusCode::TOO_MANY_REQUESTS,
        "temporarily_unavailable",
        "Too many clients registered in the last hour. Try again later.",
    )
}

fn registered(id: String, issued_at: i64, name: String, redirect_uris: Vec<String>) -> Response {
    (
        StatusCode::CREATED,
        Json(RegisteredClient {
            client_id: id,
            client_id_issued_at: issued_at,
            client_name: name,
            redirect_uris,
            grant_types: ["authorization_code", "refresh_token"],
            response_types: ["code"],
            token_endpoint_auth_method: "none",
        }),
    )
        .into_response()
}

/// The authorization request as the client sent it in the browser's address.
#[derive(Clone, Default, Deserialize, IntoParams, ToSchema)]
#[into_params(parameter_in = Query)]
pub struct AuthorizationRequest {
    client_id: Option<String>,
    redirect_uri: Option<String>,
    response_type: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    state: Option<String>,
    resource: Option<String>,
    /// The scopes the client asks for, separated by spaces. Every connection reads; one that asks
    /// for `write` asks the member to allow changes too. Any other scope is ignored.
    scope: Option<String>,
}

/// A request whose client and return address are known: the browser may go back to it.
struct Checked {
    client_id: String,
    client_name: String,
    redirect_uri: String,
    code_challenge: String,
    state: Option<String>,
    /// The client asks for the `write` scope.
    requests_changes: bool,
    /// What is wrong with the request, as the error the client is sent back with.
    problem: Option<&'static str>,
}

fn s256_challenge(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Checks the request. A client or return address the server does not know is refused here and
/// the browser stays: sending it to an address no client registered would make the server an
/// open redirect. Anything else wrong is a problem the client hears about.
async fn check(
    connection: &mut PgConnection,
    state: &AppState,
    request: &AuthorizationRequest,
) -> Result<Checked, AppError> {
    let client_id = request
        .client_id
        .as_deref()
        .filter(|id| {
            id.strip_prefix(CLIENT_PREFIX)
                .is_some_and(|rest| api_tokens::is_drawn_part(rest, 32))
        })
        .ok_or_else(|| errors::invalid_code(ErrorCode::OauthClientUnknown))?;
    let (client_name, redirect_uris) = sqlx::query_as::<_, (String, Vec<String>)>(
        "SELECT name, redirect_uris FROM oauth_clients WHERE id = $1",
    )
    .bind(client_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(|| errors::invalid_code(ErrorCode::OauthClientUnknown))?;
    let redirect_uri = match request.redirect_uri.as_deref() {
        Some(asked) => redirect_uris.iter().find(|uri| *uri == asked).cloned(),
        None if redirect_uris.len() == 1 => redirect_uris.first().cloned(),
        None => None,
    }
    .ok_or_else(|| errors::invalid_code(ErrorCode::OauthRedirectUnregistered))?;
    let code_challenge = request.code_challenge.clone().unwrap_or_default();
    let problem = if request.response_type.as_deref() != Some("code") {
        Some("unsupported_response_type")
    } else if request.code_challenge_method.as_deref() != Some("S256")
        || !s256_challenge(&code_challenge)
        || request
            .state
            .as_ref()
            .is_some_and(|value| value.len() > STATE_MAX)
    {
        Some("invalid_request")
    } else if request
        .resource
        .as_deref()
        .is_some_and(|asked| !same_resource(state, asked))
    {
        Some("invalid_target")
    } else {
        None
    };
    Ok(Checked {
        client_id: client_id.to_owned(),
        client_name,
        redirect_uri,
        code_challenge,
        state: request
            .state
            .clone()
            .filter(|value| value.len() <= STATE_MAX),
        requests_changes: request
            .scope
            .as_deref()
            .is_some_and(|scope| scope.split(' ').any(|asked| asked == WRITE_SCOPE)),
        problem,
    })
}

/// The address the browser returns to, with the answer and the issuer (RFC 9207).
fn returning(state: &AppState, checked: &Checked, answer: &[(&str, &str)]) -> String {
    let mut url = Url::parse(&checked.redirect_uri).expect("A registered redirect URI parses");
    {
        let mut query = url.query_pairs_mut();
        for (key, value) in answer {
            query.append_pair(key, value);
        }
        if let Some(value) = &checked.state {
            query.append_pair("state", value);
        }
        query.append_pair("iss", issuer(state));
    }
    url.into()
}

/// What the member is asked to allow.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizationPrompt {
    access: Member,
    /// The name the client registered with, as the member's tokens list will show it.
    client_name: String,
    /// Where the browser returns: the redirect URI's scheme and host.
    returns_to: String,
    /// Whether the client also asks to change the workspace (the `write` scope) and the member's
    /// role may make a change through it. The member allows that separately, with `allowChanges`;
    /// without it the connection only reads.
    requests_changes: bool,
    /// Whether the workspace's MCP server is on. While it is off, the client cannot be allowed.
    enabled: bool,
    /// What is wrong with the request, as the error the client is sent back with; null when the
    /// member may allow it.
    #[schema(required = true)]
    problem: Option<&'static str>,
}

fn returns_to(redirect_uri: &str) -> String {
    Url::parse(redirect_uri).map_or_else(
        |_| redirect_uri.to_owned(),
        |url| match url.host_str() {
            Some(host) => format!("{}://{host}", url.scheme()),
            None => format!("{}:", url.scheme()),
        },
    )
}

#[utoipa::path(
    get, path = "/api/oauth/authorize", operation_id = "readOauthAuthorization",
    params(AuthorizationRequest),
    responses(
        (status = 200, description = "The client asking to read the workspace as the signed-in member, whether it also asks to change it, where the browser returns, and whether the request can be allowed", body = AuthorizationPrompt),
        (status = 400, description = "The client is not registered (oauth_client_unknown), or the return address is not one it registered (oauth_redirect_unregistered): the browser must not return to it", body = crate::ApiError),
        (status = 404, description = "Sign-in for AI assistants is unavailable in this mode", body = crate::ApiError),
        (status = 500, description = "The request could not be read", body = crate::ApiError)
    )
)]
pub async fn read_authorization(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(request): Query<AuthorizationRequest>,
) -> Result<Json<AuthorizationPrompt>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let checked = check(&mut tx, &state, &request).await?;
    let enabled = enabled(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let requests_changes = checked.requests_changes && write_tools::may_change(&member);
    Ok(Json(AuthorizationPrompt {
        access: member,
        client_name: checked.client_name,
        returns_to: returns_to(&checked.redirect_uri),
        requests_changes,
        enabled,
        problem: checked.problem,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorizationDecision {
    /// The authorization request as the browser's address carried it.
    request: AuthorizationRequest,
    /// The member allows the client (true) or refuses it (false).
    allow: bool,
    /// With `allow`, the member also allows the client to change the workspace, as it asked
    /// (`requestsChanges`). False unless set: the connection only reads. Refused as an invalid
    /// request unless `requestsChanges` is true.
    #[serde(default)]
    allow_changes: bool,
    /// Also allow record creation, edits and status changes. Requires allowChanges and fresh consent.
    #[serde(default)]
    allow_record_changes: bool,
    /// Include the additional registers. Requires allowRecordChanges and fresh consent.
    #[serde(default)]
    allow_extended_records: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizationAnswer {
    access: Member,
    /// Where the browser goes next: the client's return address with a one-time code, or with
    /// the error.
    redirect_to: String,
}

#[utoipa::path(
    post, path = "/api/oauth/authorize", operation_id = "decideOauthAuthorization",
    request_body = AuthorizationDecision,
    responses(
        (status = 200, description = "Allowed: the return address carries a one-time code for the client, minutes long. Refused, or a request the client got wrong: it carries the error. Nothing is recorded until the client trades the code", body = AuthorizationAnswer),
        (status = 400, description = "Invalid request (also allowChanges when requestsChanges is false), an unknown client (oauth_client_unknown), or a return address it did not register (oauth_redirect_unregistered)", body = crate::ApiError),
        (status = 403, description = "Request origin is not allowed", body = crate::ApiError),
        (status = 404, description = "Sign-in for AI assistants is unavailable in this mode", body = crate::ApiError),
        (status = 409, description = "The workspace's MCP server is off (ai_assistant_access_off)", body = crate::ApiError),
        (status = 500, description = "The decision could not be recorded", body = crate::ApiError)
    )
)]
pub async fn decide_authorization(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<AuthorizationDecision>, JsonRejection>,
) -> Result<Json<AuthorizationAnswer>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let checked = check(&mut tx, &state, &input.request).await?;
    let redirect_to = if let Some(problem) = checked.problem {
        returning(&state, &checked, &[("error", problem)])
    } else if !input.allow {
        returning(&state, &checked, &[("error", "access_denied")])
    } else {
        if (input.allow_extended_records && !input.allow_record_changes)
            || (input.allow_record_changes && !input.allow_changes)
            || (input.allow_changes
                && !(checked.requests_changes && write_tools::may_change(&member)))
        {
            return Err(errors::invalid());
        }
        if !enabled(&mut tx, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?
        {
            return Err(errors::conflict(ErrorCode::AiAssistantAccessOff));
        }
        let code = api_tokens::draw()?;
        sqlx::query(
            "INSERT INTO oauth_authorization_codes
                 (code_digest, workspace_id, member_id, client_id, redirect_uri, code_challenge,
                  expires_at, allows_changes, allows_record_changes, allows_extended_records)
             VALUES ($1, $2, $3, $4, $5, $6, statement_timestamp() + make_interval(secs => $7),
                     $8, $9, $10)",
        )
        .bind(&code.secret_digest)
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&checked.client_id)
        .bind(&checked.redirect_uri)
        .bind(&checked.code_challenge)
        .bind(CODE_SECONDS as f64)
        .bind(input.allow_changes)
        .bind(input.allow_record_changes)
        .bind(input.allow_extended_records)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        returning(&state, &checked, &[("code", &code.secret)])
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(AuthorizationAnswer {
        access: member,
        redirect_to,
    }))
}

/// Seconds until the access token stops: its hour, or the connection's end when that comes first.
const EXPIRES_IN: &str = "GREATEST(0, floor(extract(epoch FROM
    LEAST(secret_expires_at, expires_at) - statement_timestamp())))::bigint";

/// A token response (RFC 6749 section 5.1).
#[derive(Serialize, ToSchema)]
pub struct TokenAnswer {
    access_token: String,
    token_type: &'static str,
    expires_in: i64,
    refresh_token: String,
    scope: &'static str,
}

fn invalid_grant(description: &str) -> Response {
    oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", description)
}

fn refresh_value(drawn: &api_tokens::Drawn) -> String {
    format!("{REFRESH_PREFIX}{}_{}", drawn.public_id, drawn.secret)
}

/// The scopes a connection holds, as a token response names them.
fn granted(allows_changes: bool) -> &'static str {
    if allows_changes {
        "read write"
    } else {
        READ_SCOPE
    }
}

fn answer(
    access_token: String,
    expires_in: i64,
    refresh: &api_tokens::Drawn,
    allows_changes: bool,
) -> Response {
    Json(TokenAnswer {
        access_token,
        token_type: "Bearer",
        expires_in,
        refresh_token: refresh_value(refresh),
        scope: granted(allows_changes),
    })
    .into_response()
}

/// The PKCE verifier proves the challenge: base64url(SHA-256(verifier)).
fn verifier_proves(verifier: &str, challenge: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
        && URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) == challenge
}

#[utoipa::path(
    post, path = "/api/oauth/token", operation_id = "issueOauthToken",
    request_body(content = String, description = "application/x-www-form-urlencoded: grant_type authorization_code (code, code_verifier, client_id, redirect_uri) or refresh_token (refresh_token, client_id); resource, when sent, names the MCP server", content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "An access token of the member who allowed the client, which reads the workspace through the MCP server for an hour, and the refresh token that draws the next one. The first is recorded in Activity as a token the member created", body = TokenAnswer),
        (status = 400, description = "invalid_request, invalid_grant, invalid_target or unsupported_grant_type, as RFC 6749 names them. A code traded twice also revokes the token it was traded for", body = Object),
        (status = 404, description = "Sign-in for AI assistants is unavailable in this mode", body = crate::ApiError)
    )
)]
pub async fn token(
    State(state): State<AppState>,
    extension: Option<Extension<Settings>>,
    body: Bytes,
) -> Result<Response, AppError> {
    state.access.require_private_mode()?;
    let form: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(&body).into_owned().collect();
    let field = |name: &str| form.get(name).map(String::as_str).filter(|v| !v.is_empty());
    if field("resource").is_some_and(|asked| !same_resource(&state, asked)) {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            "This server issues tokens for its MCP server only.",
        ));
    }
    let (Some(grant_type), Some(client_id)) = (field("grant_type"), field("client_id")) else {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Send grant_type and client_id.",
        ));
    };
    let settings = settings(extension);
    match grant_type {
        "authorization_code" => {
            let (Some(code), Some(verifier)) = (field("code"), field("code_verifier")) else {
                return Ok(oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "Send code and code_verifier.",
                ));
            };
            trade_code(
                &state,
                settings,
                client_id,
                code,
                verifier,
                field("redirect_uri"),
            )
            .await
        }
        "refresh_token" => {
            let Some(refresh) = field("refresh_token") else {
                return Ok(oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "Send refresh_token.",
                ));
            };
            refresh_connection(&state, settings, client_id, refresh).await
        }
        _ => Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "Use authorization_code or refresh_token.",
        )),
    }
}

#[derive(sqlx::FromRow)]
struct StoredCode {
    workspace_id: String,
    member_id: String,
    client_id: String,
    client_name: String,
    redirect_uri: String,
    code_challenge: String,
    expired: bool,
    used: bool,
    api_token_id: Option<i64>,
    allows_changes: bool,
    allows_record_changes: bool,
    allows_extended_records: bool,
}

async fn member_exists(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<bool, AppError> {
    if open_compliance_core::platform::require_active(connection, workspace)
        .await
        .is_err()
    {
        return Ok(false);
    }
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM workspace_members WHERE workspace_id = $1 AND member_id = $2 FOR SHARE",
    )
    .bind(workspace)
    .bind(member)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .is_some())
}

/// Holds the member a code belongs to and says whether they are still one. Removing a member holds
/// them before their codes and tokens, so a trade does the same, or the two could wait for each
/// other.
async fn hold_code_member(connection: &mut PgConnection, code: &str) -> Result<bool, AppError> {
    let owner: Option<(String, String)> = sqlx::query_as(
        "SELECT workspace_id, member_id FROM oauth_authorization_codes WHERE code_digest = $1",
    )
    .bind(api_tokens::digest(code))
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    match owner {
        Some((workspace, member)) => member_exists(connection, &workspace, &member).await,
        None => Ok(false),
    }
}

/// The same for the connection a refresh token belongs to, its current one or one used before.
async fn hold_connection_member(
    connection: &mut PgConnection,
    refresh_public_id: &str,
) -> Result<bool, AppError> {
    let owner: Option<(String, String)> = sqlx::query_as(
        "SELECT t.workspace_id, t.created_by_member_id FROM api_tokens t
         WHERE (t.workspace_id, t.id) IN (
             SELECT workspace_id, api_token_id FROM oauth_grants WHERE refresh_public_id = $1
             UNION ALL
             SELECT workspace_id, api_token_id FROM oauth_used_refresh_tokens
             WHERE refresh_public_id = $1)",
    )
    .bind(refresh_public_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    match owner {
        Some((workspace, member)) => member_exists(connection, &workspace, &member).await,
        None => Ok(false),
    }
}

/// Revokes the token of a connection, which stops its reads and refreshes, and records it under
/// its member.
async fn end_connection(
    connection: &mut PgConnection,
    workspace: &str,
    token: i64,
    member: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH ended AS (
             UPDATE api_tokens
             SET revoked_at = statement_timestamp(), revoked_by_member_id = created_by_member_id
             WHERE workspace_id = $1 AND id = $2 AND revoked_at IS NULL
             RETURNING id)
         INSERT INTO access_events (workspace_id, member_id, kind, api_token_id)
         SELECT $1, $3, 'api_token_revoked', id FROM ended",
    )
    .bind(workspace)
    .bind(token)
    .bind(member)
    .execute(connection)
    .await?;
    Ok(())
}

async fn trade_code(
    state: &AppState,
    settings: Settings,
    client_id: &str,
    code: &str,
    verifier: &str,
    redirect_uri: Option<&str>,
) -> Result<Response, AppError> {
    if !api_tokens::is_drawn_part(code, api_tokens::SECRET_DIGITS) {
        return Ok(invalid_grant("The code is not valid."));
    }
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    let is_member = hold_code_member(&mut tx, code).await?;
    let Some(stored) = sqlx::query_as::<_, StoredCode>(
        "SELECT c.workspace_id, c.member_id, c.client_id, k.name AS client_name, c.redirect_uri,
                c.code_challenge, c.expires_at <= statement_timestamp() AS expired,
                c.used_at IS NOT NULL AS used, c.api_token_id, c.allows_changes, c.allows_record_changes, c.allows_extended_records
         FROM oauth_authorization_codes c JOIN oauth_clients k ON k.id = c.client_id
         WHERE c.code_digest = $1
         FOR UPDATE OF c",
    )
    .bind(api_tokens::digest(code))
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    else {
        return Ok(invalid_grant("The code is not valid."));
    };
    if stored.used {
        // A code presented twice was seen by someone else: the token it bought stops working.
        if let Some(token) = stored.api_token_id {
            end_connection(&mut tx, &stored.workspace_id, token, &stored.member_id)
                .await
                .map_err(errors::database_unavailable)?;
            tracing::warn!(
                workspace = %stored.workspace_id,
                token,
                "A sign-in code was traded twice; its token is revoked"
            );
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(invalid_grant("The code was used already."));
    }
    if stored.expired
        || stored.client_id != client_id
        || redirect_uri.is_some_and(|uri| uri != stored.redirect_uri)
        || !verifier_proves(verifier, &stored.code_challenge)
    {
        // A code gets one attempt: whoever holds it cannot try other verifiers.
        sqlx::query("DELETE FROM oauth_authorization_codes WHERE code_digest = $1")
            .bind(api_tokens::digest(code))
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(invalid_grant(
            "The code, its client, its redirect URI or its verifier do not match.",
        ));
    }
    if !is_member {
        return Ok(invalid_grant("The member is no longer in the workspace."));
    }
    let access = api_tokens::mint()?;
    let refresh = api_tokens::draw()?;
    let (token_id, expires_in) = sqlx::query_as::<_, (i64, i64)>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO api_tokens (workspace_id, public_id, secret_digest, name, scopes,
                                 created_by_member_id, expires_at, request_id, secret_expires_at, allows_record_changes, allows_extended_records)
         VALUES ($1, $2, $3, $4, $5::text[], $6,
                 statement_timestamp() + make_interval(days => LEAST($7,
                     (SELECT api_access_max_days FROM workspace_periods WHERE workspace_id = $1))), $8,
                 statement_timestamp() + make_interval(secs => $9), $10, $11)
         RETURNING id, {EXPIRES_IN}"
    )))
    .bind(&stored.workspace_id)
    .bind(&access.public_id)
    .bind(&access.secret_digest)
    .bind(&stored.client_name)
    .bind(&token_scopes(stored.allows_changes)[..])
    .bind(&stored.member_id)
    .bind(settings.default_days)
    .bind(format!("oauth-{}", refresh.public_id))
    .bind(ACCESS_SECONDS as f64)
    .bind(stored.allows_record_changes)
    .bind(stored.allows_extended_records)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query(
        "INSERT INTO oauth_grants
             (workspace_id, api_token_id, client_id, refresh_public_id, refresh_digest)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&stored.workspace_id)
    .bind(token_id)
    .bind(&stored.client_id)
    .bind(&refresh.public_id)
    .bind(&refresh.secret_digest)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query(
        "UPDATE oauth_authorization_codes SET used_at = statement_timestamp(), api_token_id = $2
         WHERE code_digest = $1",
    )
    .bind(api_tokens::digest(code))
    .bind(token_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, api_token_id)
         VALUES ($1, $2, 'api_token_created', $3)",
    )
    .bind(&stored.workspace_id)
    .bind(&stored.member_id)
    .bind(token_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(answer(
        access.value,
        expires_in,
        &refresh,
        stored.allows_changes,
    ))
}

#[derive(sqlx::FromRow)]
struct StoredGrant {
    workspace_id: String,
    api_token_id: i64,
    client_id: String,
    refresh_digest: Vec<u8>,
    lapsed: bool,
    allows_changes: bool,
}

async fn refresh_connection(
    state: &AppState,
    settings: Settings,
    client_id: &str,
    presented: &str,
) -> Result<Response, AppError> {
    let parts = presented
        .strip_prefix(REFRESH_PREFIX)
        .and_then(|rest| rest.split_once('_'))
        .filter(|(public_id, secret)| {
            api_tokens::is_drawn_part(public_id, api_tokens::PUBLIC_DIGITS)
                && api_tokens::is_drawn_part(secret, api_tokens::SECRET_DIGITS)
        });
    let Some((public_id, secret)) = parts else {
        return Ok(invalid_grant("The refresh token is not valid."));
    };
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    let is_member = hold_connection_member(&mut tx, public_id).await?;
    let stored = sqlx::query_as::<_, StoredGrant>(
        "SELECT g.workspace_id, g.api_token_id, g.client_id, g.refresh_digest,
                t.revoked_at IS NOT NULL OR t.expires_at <= statement_timestamp() AS lapsed,
                'ai_assistant_write' = ANY (t.scopes) AS allows_changes
         FROM oauth_grants g
         JOIN api_tokens t ON t.workspace_id = g.workspace_id AND t.id = g.api_token_id
         WHERE g.refresh_public_id = $1
         FOR UPDATE OF g, t",
    )
    .bind(public_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let Some(stored) = stored.filter(|stored| api_tokens::proves(secret, &stored.refresh_digest))
    else {
        return used_refresh(tx, client_id, public_id, secret, is_member).await;
    };
    if stored.lapsed || stored.client_id != client_id {
        return Ok(invalid_grant(
            "The connection was revoked or expired, or belongs to another client. Connect again.",
        ));
    }
    if !is_member {
        return Ok(invalid_grant("The member is no longer in the workspace."));
    }
    let salt = api_tokens::draw()?.secret;
    let api_tokens::Successors { access, refresh } = api_tokens::successors(
        public_id,
        secret,
        &salt,
        api_tokens::draw()?.public_id,
        api_tokens::draw()?.public_id,
    )?;
    sqlx::query(
        "WITH forgotten AS (
             DELETE FROM oauth_used_refresh_tokens
             WHERE workspace_id = $3 AND api_token_id = $4
               AND used_at < statement_timestamp() - make_interval(days => $6))
         INSERT INTO oauth_used_refresh_tokens
             (refresh_public_id, refresh_digest, workspace_id, api_token_id, successor_salt)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(public_id)
    .bind(&stored.refresh_digest)
    .bind(&stored.workspace_id)
    .bind(stored.api_token_id)
    .bind(&salt)
    .bind(USED_REFRESH_DAYS)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    // A connection in use stays connected: each refresh moves its end to the deployment's default
    // token life from now, and never past the longest life the server or the workspace gives a token.
    let expires_in = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE api_tokens
         SET public_id = $3, secret_digest = $4,
             secret_expires_at = statement_timestamp() + make_interval(secs => $5),
             expires_at = GREATEST(expires_at, LEAST(
                 statement_timestamp() + make_interval(days => $6),
                 created_at + make_interval(days => LEAST($7,
                     (SELECT api_access_max_days FROM workspace_periods WHERE workspace_id = $1)))))
         WHERE workspace_id = $1 AND id = $2
         RETURNING {EXPIRES_IN}"
    )))
    .bind(&stored.workspace_id)
    .bind(stored.api_token_id)
    .bind(&access.public_id)
    .bind(&access.secret_digest)
    .bind(ACCESS_SECONDS as f64)
    .bind(settings.default_days)
    .bind(settings.max_days)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query(
        "UPDATE oauth_grants SET refresh_public_id = $3, refresh_digest = $4
         WHERE workspace_id = $1 AND api_token_id = $2",
    )
    .bind(&stored.workspace_id)
    .bind(stored.api_token_id)
    .bind(&refresh.public_id)
    .bind(&refresh.secret_digest)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(answer(
        access.value,
        expires_in,
        &refresh,
        stored.allows_changes,
    ))
}

#[derive(sqlx::FromRow)]
struct UsedRefresh {
    workspace_id: String,
    api_token_id: i64,
    client_id: String,
    member_id: String,
    used_digest: Vec<u8>,
    successor_salt: String,
    /// Whether the token was traded within the retry window.
    recent: bool,
    /// Whether the access token it was traded for has made a request.
    answered: bool,
    lapsed: bool,
    allows_changes: bool,
    refresh_public_id: String,
    refresh_digest: Vec<u8>,
    access_public_id: String,
    access_digest: Vec<u8>,
    expires_in: i64,
}

/// Answers a refresh token that is not a connection's current one. A client that asks again soon
/// after a trade, before using what it was traded for, gets the same tokens. One used longer ago
/// ends the connection, and the member connects the client again. The caller holds the member.
async fn used_refresh(
    mut tx: Transaction<'static, Postgres>,
    client_id: &str,
    public_id: &str,
    secret: &str,
    is_member: bool,
) -> Result<Response, AppError> {
    let used = sqlx::query_as::<_, UsedRefresh>(sqlx::AssertSqlSafe(format!(
        "SELECT u.workspace_id, u.api_token_id, g.client_id, t.created_by_member_id AS member_id,
                u.refresh_digest AS used_digest, u.successor_salt,
                u.used_at > statement_timestamp() - make_interval(secs => $2) AS recent,
                COALESCE(t.last_used_at >= u.used_at, false) AS answered,
                t.revoked_at IS NOT NULL OR t.expires_at <= statement_timestamp() AS lapsed,
                'ai_assistant_write' = ANY (t.scopes) AS allows_changes,
                g.refresh_public_id, g.refresh_digest,
                t.public_id AS access_public_id, t.secret_digest AS access_digest,
                {EXPIRES_IN} AS expires_in
         FROM oauth_used_refresh_tokens u
         JOIN oauth_grants g USING (workspace_id, api_token_id)
         JOIN api_tokens t ON t.workspace_id = u.workspace_id AND t.id = u.api_token_id
         WHERE u.refresh_public_id = $1
         FOR UPDATE OF g, t"
    )))
    .bind(public_id)
    .bind(REFRESH_RETRY_SECONDS as f64)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .filter(|used| api_tokens::proves(secret, &used.used_digest));
    let Some(used) = used.filter(|used| used.client_id == client_id && !used.lapsed) else {
        return Ok(invalid_grant("The refresh token is not valid."));
    };
    if !used.recent {
        end_connection(
            &mut tx,
            &used.workspace_id,
            used.api_token_id,
            &used.member_id,
        )
        .await
        .map_err(errors::database_unavailable)?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        tracing::warn!(
            workspace = %used.workspace_id,
            token = used.api_token_id,
            "A used refresh token was presented again; its connection is ended"
        );
        return Ok(invalid_grant(
            "The refresh token was used already. Connect again.",
        ));
    }
    let next = api_tokens::successors(
        public_id,
        secret,
        &used.successor_salt,
        used.access_public_id,
        used.refresh_public_id,
    )?;
    // Only the trade that made the connection's current tokens can be answered again.
    if used.answered
        || next.refresh.secret_digest != used.refresh_digest
        || next.access.secret_digest != used.access_digest
        || !is_member
    {
        return Ok(invalid_grant("The refresh token was used already."));
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(answer(
        next.access.value,
        used.expires_in,
        &next.refresh,
        used.allows_changes,
    ))
}

/// Tells a client the MCP server refused without a current token where to sign in: the
/// `WWW-Authenticate` challenge names the protected resource metadata (RFC 9728 section 5.1) and
/// every scope the server grants, so a client may ask for changes; the member's consent still
/// starts at read only.
pub async fn challenge(request: Request, next: Next) -> Response {
    let origin = request
        .extensions()
        .get::<AppState>()
        .map(|state| issuer(state).to_owned());
    let presented = request.headers().contains_key(header::AUTHORIZATION);
    let mut response = next.run(request).await;
    if response.status() == StatusCode::UNAUTHORIZED
        && let Some(origin) = origin
    {
        let error = if presented {
            ", error=\"invalid_token\""
        } else {
            ""
        };
        let value = format!(
            "Bearer resource_metadata=\"{origin}/.well-known/oauth-protected-resource{SERVER_PATH}\", scope=\"{}\"{error}",
            granted(true)
        );
        if let Ok(value) = HeaderValue::from_str(&value) {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, value);
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_verifier_proves_its_s256_challenge_and_nothing_else() {
        // RFC 7636 appendix B.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(s256_challenge(challenge));
        assert!(verifier_proves(verifier, challenge));
        assert!(!verifier_proves(&verifier.replace('d', "e"), challenge));
        assert!(!verifier_proves("short", challenge));
    }

    #[test]
    fn redirect_uris_are_https_loopback_http_or_an_apps_own_scheme() {
        for good in [
            "https://chatgpt.com/connector_platform_oauth_redirect",
            "https://claude.ai/api/mcp/auth_callback",
            "http://127.0.0.1:33418/callback",
            "http://localhost:6274/oauth/callback",
            "http://[::1]:8080/cb",
            "cursor://anysphere.cursor-retrieval/oauth/callback",
        ] {
            assert!(valid_redirect_uri(good), "{good}");
        }
        for bad in [
            "http://example.com/callback",
            "https://example.com/cb#fragment",
            "https://user:pass@example.com/cb",
            "javascript:alert(1)",
            "data:text/html,hi",
            "file:///etc/passwd",
            "not a url",
        ] {
            assert!(!valid_redirect_uri(bad), "{bad}");
        }
    }

    #[test]
    fn the_return_address_is_shown_by_scheme_and_host() {
        assert_eq!(
            returns_to("https://chatgpt.com/connector_platform_oauth_redirect"),
            "https://chatgpt.com"
        );
        assert_eq!(
            returns_to("cursor://anysphere.cursor-retrieval/oauth"),
            "cursor://anysphere.cursor-retrieval"
        );
    }
}
