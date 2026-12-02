use std::{env, fs, io};

use axum::{
    Form, Json,
    extract::{
        Query, State,
        rejection::{FormRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    ApiError, ApiFailure, AppState, access, api_error,
    oidc_provider::{Config, Provider},
    oidc_store,
};

#[derive(Serialize, ToSchema)]
pub(crate) struct AuthOptions {
    oidc: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StartLogin {
    workspace_id: String,
}

#[derive(Deserialize)]
pub(crate) struct Callback {
    state: String,
    code: String,
}

pub(crate) fn setting(key: &str) -> Option<String> {
    env::var(key).ok().filter(|value| !value.is_empty())
}

pub(crate) async fn configure(
    policy: &access::AccessPolicy,
) -> Result<Option<(Provider, access::OidcSessionPolicy)>, io::Error> {
    let issuer = setting("OPEN_COMPLIANCE_OIDC_ISSUER");
    let client_id = setting("OPEN_COMPLIANCE_OIDC_CLIENT_ID");
    let secret = setting("OPEN_COMPLIANCE_OIDC_CLIENT_SECRET");
    let secret_file = setting("OPEN_COMPLIANCE_OIDC_CLIENT_SECRET_FILE");
    let assurance = setting("OPEN_COMPLIANCE_OIDC_REQUIRED_ACR");
    if issuer.is_none()
        && client_id.is_none()
        && secret.is_none()
        && secret_file.is_none()
        && assurance.is_none()
    {
        return Ok(None);
    }
    if policy.public_demo {
        return Err(io::Error::other("OIDC is unavailable in public demo mode"));
    }
    let required = || {
        io::Error::other(
            "OIDC requires issuer, client ID, client secret, and required ACR settings",
        )
    };
    let issuer = issuer.ok_or_else(required)?;
    let client_id = client_id.ok_or_else(required)?;
    let assurance = assurance.ok_or_else(required)?;
    let secret = match (secret, secret_file) {
        (Some(secret), None) => secret,
        (None, Some(path)) => fs::read_to_string(path)
            .map_err(|_| io::Error::other("could not read the OIDC client secret file"))?
            .trim()
            .to_owned(),
        (Some(_), Some(_)) => {
            return Err(io::Error::other(
                "provide the OIDC client secret through one source",
            ));
        }
        (None, None) => return Err(required()),
    };
    if secret.is_empty() {
        return Err(required());
    }

    let redirect = format!("{}/api/oidc/callback", policy.origin());
    Provider::discover(Config {
        issuer: &issuer,
        client_id: &client_id,
        client_secret: Some(&secret),
        redirect_uri: &redirect,
        required_acr: Some(&assurance),
        allow_loopback_http: !policy.secure()
            && setting("OPEN_COMPLIANCE_OIDC_ALLOW_LOOPBACK_HTTP").as_deref() == Some("true"),
    })
    .await
    .map(|provider| {
        Some((
            provider,
            access::OidcSessionPolicy {
                issuer,
                acr: assurance,
            },
        ))
    })
    .map_err(|_| io::Error::other("could not initialize the configured OIDC provider"))
}

fn failed() -> ApiFailure {
    api_error(StatusCode::UNAUTHORIZED, "identity_sign_in_failed")
}

fn flow_cookie_name(policy: &access::AccessPolicy) -> &'static str {
    if policy.secure() {
        "__Host-oc_oidc_flow"
    } else {
        "oc_loopback_oidc_flow"
    }
}

fn flow_cookie(
    policy: &access::AccessPolicy,
    value: &str,
    max_age: u32,
) -> Result<HeaderValue, ApiFailure> {
    let secure = if policy.secure() { "; Secure" } else { "" };
    let cookie = format!(
        "{}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}",
        flow_cookie_name(policy),
    );
    let mut header = HeaderValue::from_str(&cookie)
        .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "access_unavailable"))?;
    header.set_sensitive(true);
    Ok(header)
}

#[utoipa::path(
    get,
    path = "/api/authentication",
    responses((status = 200, description = "Available sign-in method", body = AuthOptions))
)]
pub(crate) async fn options(State(state): State<AppState>) -> Json<AuthOptions> {
    Json(AuthOptions {
        oidc: state.oidc.is_some(),
    })
}

#[utoipa::path(
    post,
    path = "/api/oidc/start",
    request_body(content = StartLogin, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 303, description = "Redirect to the identity provider"),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "OIDC is unavailable", body = ApiError)
    )
)]
pub(crate) async fn start(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Form<StartLogin>, FormRejection>,
) -> Result<Response, ApiFailure> {
    state.access.require_private_mode()?;
    let provider = state
        .oidc
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "not_found"))?;
    state.access.require_origin(&headers)?;
    let Form(payload) =
        payload.map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_request"))?;
    if !crate::valid_id(&payload.workspace_id) {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid_request"));
    }

    let attempt = provider.begin();
    let browser_state = attempt.pending.state();
    let cookie = flow_cookie(&state.access, browser_state, 5 * 60)?;
    oidc_store::start(
        &state.pool,
        browser_state,
        &payload.workspace_id,
        &attempt.pending,
    )
    .await
    .map_err(access::unavailable)?;
    let mut response = Redirect::to(attempt.authorization_url.as_str()).into_response();
    response.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(response)
}

#[utoipa::path(
    get,
    path = "/api/oidc/callback",
    responses(
        (status = 303, description = "App session created"),
        (status = 401, description = "Identity sign-in was invalid or unavailable", body = ApiError),
        (status = 404, description = "OIDC is unavailable", body = ApiError)
    )
)]
pub(crate) async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Query<Callback>, QueryRejection>,
) -> Result<Response, ApiFailure> {
    state.access.require_private_mode()?;
    let provider = state
        .oidc
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "not_found"))?;
    let Query(payload) = payload.map_err(|_| failed())?;
    if payload.state.len() > 256
        || payload.code.is_empty()
        || payload.code.len() > 4096
        || access::unique_cookie(&headers, flow_cookie_name(&state.access))
            != Some(payload.state.as_str())
    {
        return Err(failed());
    }

    let attempt = oidc_store::consume(&state.pool, &payload.state)
        .await
        .map_err(access::unavailable)?
        .ok_or_else(failed)?;
    let identity = provider
        .complete(payload.code, &payload.state, attempt.pending.0)
        .await
        .map_err(|_| failed())?;
    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    let member = oidc_store::member(
        &mut tx,
        &attempt.workspace_id,
        &identity.issuer,
        &identity.subject,
    )
    .await
    .map_err(access::unavailable)?
    .ok_or_else(failed)?;
    let token = access::random_token()
        .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "access_unavailable"))?;
    let digest = access::digest_token(&token).expect("Generated token is valid");
    let policy = state.access.oidc.as_ref().ok_or_else(failed)?;
    sqlx::query(
        "INSERT INTO sessions (digest, workspace_id, member_id, authentication_method, identity_issuer, identity_subject, identity_acr)
         VALUES ($1, $2, $3, 'oidc', $4, $5, $6)",
    )
    .bind(digest.as_slice())
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&identity.issuer)
    .bind(&identity.subject)
    .bind(&policy.acr)
    .execute(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "signed_in",
        None,
    )
    .await
    .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;

    let mut response = Redirect::to("/").into_response();
    let [(name, value)] = state.access.cookie(&token, 8 * 60 * 60);
    response.headers_mut().append(name, value);
    response
        .headers_mut()
        .append(header::SET_COOKIE, flow_cookie(&state.access, "", 0)?);
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    Ok(response)
}
