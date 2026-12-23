use std::{fs, io};

use axum::{
    Extension, Form, Json,
    extract::{
        Query, Request, State,
        rejection::{FormRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
};
use open_compliance_core::signin_throttle::{PeerAddr, SignInThrottle};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, ended as access_ended},
    config::setting,
    errors,
    members::store,
    oidc_provider::{self, Config, Provider},
    oidc_store,
};

/// Where an identity sign-in lands when the reviewer's audit access has ended. The sign-in
/// screen explains it; no session starts.
const ACCESS_ENDED_REDIRECT: &str = "/?signIn=access_ended";

/// Where an identity sign-in lands when the identity belongs to no member of the workspace and
/// claims no invitation. The sign-in screen says to ask an administrator for one; no session starts.
const NOT_A_MEMBER_REDIRECT: &str = "/?signIn=not_a_member";

/// Where a sign-in started from an invitation link lands when the invitation has expired, was
/// used, or was replaced by a newer one. The sign-in screen says to ask for a new link.
const INVITATION_INVALID_REDIRECT: &str = "/?signIn=invitation_invalid";

/// Where a sign-in lands that the identity provider did not finish, such as one cancelled there,
/// or that was refused. The sign-in screen says to try again; no session starts.
pub(crate) const NOT_FINISHED_REDIRECT: &str = "/?signIn=not_finished";

/// Longest `state` and authorization code a callback is read with, in bytes.
const STATE_MAX: usize = 256;
const CODE_MAX: usize = 4096;

/// Where a reviewer lands after signing in: My work, their start screen. Every other member opens the home
/// path, where an operator starts and a role without the overview is sent on to its start screen.
const REVIEWER_START: &str = "/my-work";

/// Where a member lands once an identity sign-in has started their session: the validated
/// same-origin workspace path they opened, or the role's default start screen otherwise.
pub(crate) fn landing(member: &access::Member, return_to: Option<&str>) -> String {
    if let Some(target) = return_to.and_then(oidc_provider::safe_return_to) {
        return target;
    }
    if member.is_reviewer() {
        REVIEWER_START.to_owned()
    } else {
        "/".to_owned()
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuthOptions {
    oidc: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    saml: bool,
    /// With identity sign-in, the workspace's ID when the deployment holds exactly one, so the
    /// sign-in screen need not ask for it.
    #[schema(required = true)]
    workspace_id: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StartLogin {
    /// The workspace to sign in to. Left out when `invitation` is given: the invitation names it.
    #[serde(default)]
    workspace_id: Option<String>,
    /// The code of the invitation link the person opened. Their first identity sign-in links
    /// their identity to the invited member.
    #[serde(default)]
    invitation: Option<String>,
    /// Same-origin workspace path to open after sign-in; anything else falls back to the member's start screen.
    #[serde(default)]
    return_to: Option<String>,
}

#[derive(Deserialize)]
pub struct Callback {
    state: String,
    /// Missing when the identity provider ended the sign-in, such as one cancelled there.
    code: Option<String>,
}

pub struct ProviderSettings {
    issuer: String,
    client_id: String,
    assurance: String,
    secret: String,
    redirect: String,
    allow_loopback_http: bool,
}

impl ProviderSettings {
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn config(&self) -> Config<'_> {
        Config {
            issuer: &self.issuer,
            client_id: &self.client_id,
            client_secret: Some(&self.secret),
            redirect_uri: &self.redirect,
            required_acr: Some(&self.assurance),
            allow_loopback_http: self.allow_loopback_http,
        }
    }
}

enum AuthenticationSettings {
    Preview { explicit: bool },
    Oidc(ProviderSettings),
}

fn configuration(policy: &access::AccessPolicy) -> io::Result<AuthenticationSettings> {
    let mode = setting("OPEN_COMPLIANCE_AUTH_MODE");
    let issuer = setting("OPEN_COMPLIANCE_OIDC_ISSUER");
    let client_id = setting("OPEN_COMPLIANCE_OIDC_CLIENT_ID");
    let secret = setting("OPEN_COMPLIANCE_OIDC_CLIENT_SECRET");
    let secret_file = setting("OPEN_COMPLIANCE_OIDC_CLIENT_SECRET_FILE");
    let assurance = setting("OPEN_COMPLIANCE_OIDC_REQUIRED_ACR");
    let loopback_http = setting("OPEN_COMPLIANCE_OIDC_ALLOW_LOOPBACK_HTTP");
    let provider_settings = [
        &issuer,
        &client_id,
        &secret,
        &secret_file,
        &assurance,
        &loopback_http,
    ]
    .into_iter()
    .any(Option::is_some);
    match mode.as_deref() {
        None | Some("preview") => {
            if provider_settings || (policy.secure() && mode.is_none()) {
                return Err(io::Error::other(
                    "set OPEN_COMPLIANCE_AUTH_MODE explicitly for shared or HTTPS sign-in",
                ));
            }
            return Ok(AuthenticationSettings::Preview {
                explicit: mode.is_some(),
            });
        }
        Some("oidc") => {}
        Some(_) => {
            return Err(io::Error::other(
                "OPEN_COMPLIANCE_AUTH_MODE must be oidc or preview",
            ));
        }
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

    Ok(AuthenticationSettings::Oidc(ProviderSettings {
        issuer,
        client_id,
        assurance,
        secret,
        redirect: format!("{}/api/oidc/callback", policy.origin()),
        allow_loopback_http: !policy.secure() && loopback_http.as_deref() == Some("true"),
    }))
}

pub enum AuthenticationMode {
    Preview { explicit: bool },
    Oidc,
}

/// Applies the startup static rules without activating the session policy.
pub fn check_configuration(policy: &access::AccessPolicy) -> io::Result<AuthenticationMode> {
    match configuration(policy)? {
        AuthenticationSettings::Preview { explicit } => {
            Ok(AuthenticationMode::Preview { explicit })
        }
        AuthenticationSettings::Oidc(settings) => {
            settings.config().validate().map_err(io::Error::other)?;
            Ok(AuthenticationMode::Oidc)
        }
    }
}

/// Provider settings for a live deployment check, when shared OIDC sign-in is configured.
pub fn live_provider_settings(
    policy: &access::AccessPolicy,
) -> io::Result<Option<ProviderSettings>> {
    match configuration(policy)? {
        AuthenticationSettings::Preview { .. } => Ok(None),
        AuthenticationSettings::Oidc(settings) => Ok(Some(settings)),
    }
}

pub async fn configure(
    policy: &access::AccessPolicy,
    pool: &PgPool,
) -> Result<Option<(Provider, access::OidcSessionPolicy)>, io::Error> {
    let settings = match configuration(policy)? {
        AuthenticationSettings::Preview { explicit } => {
            if !policy.public_demo
                && oidc_store::activate_policy(pool, None, explicit)
                    .await
                    .map_err(|_| io::Error::other("could not activate the authentication policy"))?
                    .is_none()
            {
                return Err(io::Error::other(
                    "explicit authentication mode is required on a database configured for OIDC",
                ));
            }
            return Ok(None);
        }
        AuthenticationSettings::Oidc(settings) => settings,
    };
    let provider = Provider::discover(settings.config())
        .await
        .map_err(|_| io::Error::other("could not initialize the configured OIDC provider"))?;
    let mut fingerprint = Sha256::new();
    for field in [
        &settings.issuer,
        &settings.client_id,
        &settings.assurance,
        &settings.redirect,
    ] {
        fingerprint.update((field.len() as u64).to_be_bytes());
        fingerprint.update(field.as_bytes());
    }
    let fingerprint = fingerprint.finalize();
    let generation = oidc_store::activate_policy(pool, Some(fingerprint.as_slice()), false)
        .await
        .map_err(|_| io::Error::other("could not activate the authentication policy"))?
        .ok_or_else(|| io::Error::other("could not activate the authentication policy"))?;
    Ok(Some((
        provider,
        access::OidcSessionPolicy {
            issuer: settings.issuer,
            acr: settings.assurance,
            generation,
        },
    )))
}

fn failed() -> AppError {
    errors::unauthorized(ErrorCode::IdentitySignInFailed)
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
) -> Result<HeaderValue, AppError> {
    let secure = if policy.secure() { "; Secure" } else { "" };
    let cookie = format!(
        "{}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}",
        flow_cookie_name(policy),
    );
    let mut header = HeaderValue::from_str(&cookie)
        .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    header.set_sensitive(true);
    Ok(header)
}

#[utoipa::path(
    get,
    path = "/api/authentication",
    responses((status = 200, description = "Available sign-in method", body = AuthOptions))
)]
pub async fn options(State(state): State<AppState>) -> Json<AuthOptions> {
    let saml = !state.access.public_demo
        && state.oidc.is_none()
        && state.access.oidc.is_none()
        // Shared hosting offers workspace-ID sign-in independently of any company's
        // configuration. Only SAML start checks the selected workspace's connection.
        && (state.access.multi_workspace || sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM workspace_saml WHERE tested_at IS NOT NULL)
                AND EXISTS(SELECT 1 FROM oidc_session_policy WHERE id AND fingerprint IS NULL)",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap_or(false));
    // Even the first company on a shared installation must not be identified to visitors.
    let workspace_id = if !state.access.multi_workspace && (state.oidc.is_some() || saml) {
        only_workspace(&state.pool).await
    } else {
        None
    };
    Json(AuthOptions {
        oidc: state.oidc.is_some(),
        saml,
        workspace_id,
    })
}

/// The ID of the deployment's one workspace, when it holds exactly one. A failed read names none;
/// the sign-in screen then asks for it.
async fn only_workspace(pool: &PgPool) -> Option<String> {
    let workspaces: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT workspace_id FROM workspace_members ORDER BY workspace_id LIMIT 2",
    )
    .fetch_all(pool)
    .await
    .ok()?;
    match <[String; 1]>::try_from(workspaces) {
        Ok([workspace]) => Some(workspace),
        Err(_) => None,
    }
}

#[utoipa::path(
    post,
    path = "/api/oidc/start",
    request_body(content = StartLogin, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 303, description = "Redirect to the identity provider, or to the sign-in screen with `signIn=invitation_invalid` when the invitation has expired, was used or was replaced"),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "OIDC is unavailable", body = ApiError),
        (status = 429, description = "This address started too many sign-ins; Retry-After says when to try again", body = ApiError)
    )
)]
pub async fn start(
    State(state): State<AppState>,
    throttle: Option<Extension<SignInThrottle>>,
    peer: PeerAddr,
    headers: HeaderMap,
    payload: Result<Form<StartLogin>, FormRejection>,
) -> Result<Response, AppError> {
    state.access.require_private_mode()?;
    let provider = state.oidc.as_ref().ok_or_else(errors::not_found)?;
    state.access.require_origin(&headers)?;
    // Counted before anything is read: starting a sign-in proves nothing and keeps a row.
    if let Some(Extension(throttle)) = throttle.as_ref()
        && let Some(source) = throttle.provider_start_source(peer, &headers)
    {
        throttle.admit_provider_start(source)?;
    }
    let Form(payload) = payload.map_err(|_| errors::invalid())?;
    let invitation = match payload.invitation.as_deref() {
        None => None,
        Some(code) => Some(access::digest_token(code).ok_or_else(errors::invalid)?),
    };
    let workspace_id = match invitation {
        Some(digest) => {
            let mut connection = state
                .pool
                .acquire()
                .await
                .map_err(errors::database_unavailable)?;
            match store::invitation_workspace(&mut connection, digest.as_slice())
                .await
                .map_err(errors::database_unavailable)?
            {
                Some(workspace) => workspace,
                None => return Ok(Redirect::to(INVITATION_INVALID_REDIRECT).into_response()),
            }
        }
        None => payload.workspace_id.clone().ok_or_else(errors::invalid)?,
    };
    if !crate::valid_id(&workspace_id) {
        return Err(errors::invalid());
    }

    if state.access.multi_workspace {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        open_compliance_core::platform::require_active(&mut conn, &workspace_id)
            .await
            .map_err(|_| failed())?;
    }
    let mut attempt = provider.begin();
    let return_to = payload
        .return_to
        .as_deref()
        .and_then(oidc_provider::safe_return_to);
    attempt.pending.set_return_to(return_to);
    let policy = state.access.oidc.as_ref().ok_or_else(failed)?;
    let browser_secret =
        access::random_token().map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    let browser_digest = access::digest_token(&browser_secret).expect("Generated token is valid");
    let previous = state.access.normal_digest(&headers);
    let cookie = flow_cookie(&state.access, &browser_secret, 5 * 60)?;
    oidc_store::start(
        &state.pool,
        attempt.pending.state(),
        browser_digest.as_slice(),
        &attempt.pending,
        oidc_store::StartContext {
            workspace: &workspace_id,
            generation: policy.generation,
            previous_session_digest: previous.as_ref().map(|digest| digest.as_slice()),
            invitation_digest: invitation.as_ref().map(|digest| digest.as_slice()),
        },
    )
    .await
    .map_err(errors::database_unavailable)?;
    let mut response = Redirect::to(attempt.authorization_url.as_str()).into_response();
    response.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(response)
}

/// Pins `Referrer-Policy: no-referrer` on every `/api/oidc/callback` response (redirects and error
/// refusals alike) so the callback URL's `code` and `state` query parameters are never echoed in a
/// same-origin `Referer` header.
pub(crate) async fn no_referrer(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

#[utoipa::path(
    get,
    path = "/api/oidc/callback",
    responses(
        (status = 303, description = "App session created (lands on the validated return path, or My work for a reviewer and Home for other roles). A first sign-in of an identity no member has links it to the invited member it claims, by the invitation code the sign-in started from or, without one, by a verified email that is the contact email of exactly one invited member. No session when the reviewer's audit access has ended (`signIn=access_ended`), when the invitation the sign-in started from is no longer valid (`signIn=invitation_invalid`), when the identity belongs to no member and claims no invitation (`signIn=not_a_member`), or when the sign-in was cancelled at the provider or refused (`signIn=not_finished`), each a redirect to the sign-in screen"),
        (status = 404, description = "OIDC is unavailable", body = ApiError)
    )
)]
pub async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Query<Callback>, QueryRejection>,
) -> Result<Response, AppError> {
    // The browser shows this answer as a page, so a refusal leads back to the sign-in screen.
    let (payload, attempt) = match take_attempt(&state, &headers, payload).await {
        Err(refusal) if refusal.status() == StatusCode::UNAUTHORIZED => {
            tracing::info!("Identity sign-in not finished: no waiting attempt matches");
            return Ok(Redirect::to(NOT_FINISHED_REDIRECT).into_response());
        }
        taken => taken?,
    };
    let reason = match payload.code {
        Some(code) if !code.is_empty() && code.len() <= CODE_MAX => {
            match finish(&state, &headers, code, &payload.state, attempt).await {
                Err(refusal) if refusal.answer.status() == StatusCode::UNAUTHORIZED => {
                    refusal.reason
                }
                answer => return answer.map_err(|refusal| refusal.answer),
            }
        }
        _ => "the provider returned no code",
    };
    tracing::info!("Identity sign-in not finished: {reason}");
    // The attempt is used up, so its cookie goes too.
    Ok((
        [(header::SET_COOKIE, flow_cookie(&state.access, "", 0)?)],
        Redirect::to(NOT_FINISHED_REDIRECT),
    )
        .into_response())
}

/// Takes the waiting sign-in attempt this browser started, which can be used once.
async fn take_attempt(
    state: &AppState,
    headers: &HeaderMap,
    payload: Result<Query<Callback>, QueryRejection>,
) -> Result<(Callback, oidc_store::LoginAttempt), AppError> {
    state.access.require_private_mode()?;
    if state.oidc.is_none() {
        return Err(errors::not_found());
    }
    let Query(payload) = payload.map_err(|_| failed())?;
    if payload.state.len() > STATE_MAX {
        return Err(failed());
    }
    let browser_digest = access::unique_cookie(headers, flow_cookie_name(&state.access))
        .and_then(access::digest_token)
        .ok_or_else(failed)?;
    let policy = state.access.oidc.as_ref().ok_or_else(failed)?;
    let attempt = oidc_store::consume(
        &state.pool,
        &payload.state,
        browser_digest.as_slice(),
        policy.generation,
    )
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(failed)?;
    Ok((payload, attempt))
}

/// Why an attempt did not finish: the answer to give, and a fixed reason for the server log.
struct Refusal {
    answer: AppError,
    reason: &'static str,
}

impl From<AppError> for Refusal {
    fn from(answer: AppError) -> Self {
        Self {
            answer,
            reason: "the identity was refused",
        }
    }
}

async fn finish(
    state: &AppState,
    headers: &HeaderMap,
    code: String,
    state_token: &str,
    attempt: oidc_store::LoginAttempt,
) -> Result<Response, Refusal> {
    let provider = state.oidc.as_ref().ok_or_else(errors::not_found)?;
    let policy = state.access.oidc.as_ref().ok_or_else(failed)?;
    let return_to = attempt.pending.0.return_to().map(str::to_owned);
    let identity = provider
        .complete(code, state_token, attempt.pending.0)
        .await
        .map_err(|error| match error {
            oidc_provider::Error::Transport => Refusal {
                answer: failed(),
                reason: "the provider could not be reached or gave no usable answer",
            },
            _ => failed().into(),
        })?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    if !oidc_store::require_current_policy(&mut tx, policy.generation)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(failed().into());
    }
    open_compliance_core::platform::require_active(&mut tx, &attempt.workspace_id)
        .await
        .map_err(|_| failed())?;
    let mut member = oidc_store::member(
        &mut tx,
        &attempt.workspace_id,
        &identity.issuer,
        &identity.subject,
    )
    .await
    .map_err(errors::database_unavailable)?;
    if member.is_none() {
        let claim = match (
            attempt.invitation_digest.as_deref(),
            identity.email.as_deref(),
        ) {
            (Some(digest), _) => Some(store::InvitationClaim::Code(digest)),
            (None, Some(email)) => Some(store::InvitationClaim::VerifiedEmail(email)),
            (None, None) => None,
        };
        if let Some(claim) = claim
            && store::accept_identity_invitation(
                &mut tx,
                &attempt.workspace_id,
                &identity.issuer,
                &identity.subject,
                claim,
            )
            .await
            .map_err(AppError::from)?
            .is_some()
        {
            member = oidc_store::member(
                &mut tx,
                &attempt.workspace_id,
                &identity.issuer,
                &identity.subject,
            )
            .await
            .map_err(errors::database_unavailable)?;
        }
    }
    let Some(member) = member else {
        tx.rollback().await.map_err(errors::database_unavailable)?;
        let target = if attempt.invitation_digest.is_some() {
            INVITATION_INVALID_REDIRECT
        } else {
            NOT_A_MEMBER_REDIRECT
        };
        let mut response = Redirect::to(target).into_response();
        response
            .headers_mut()
            .append(header::SET_COOKIE, flow_cookie(&state.access, "", 0)?);
        return Ok(response);
    };
    if access_ended::has_ended(&mut tx, &member.workspace_id, &member.member_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        let mut response = Redirect::to(ACCESS_ENDED_REDIRECT).into_response();
        response
            .headers_mut()
            .append(header::SET_COOKIE, flow_cookie(&state.access, "", 0)?);
        return Ok(response);
    }
    let token =
        access::random_token().map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    let digest = access::digest_token(&token).expect("Generated token is valid");
    sqlx::query(
        "INSERT INTO sessions (digest, workspace_id, member_id, authentication_method, identity_issuer, identity_subject, identity_acr, oidc_generation)
         VALUES ($1, $2, $3, 'oidc', $4, $5, $6, $7)",
    )
    .bind(digest.as_slice())
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&identity.issuer)
    .bind(&identity.subject)
    .bind(&policy.acr)
    .bind(policy.generation)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let previous = attempt
        .previous_session_digest
        .map(|digest| <[u8; 32]>::try_from(digest).map_err(|_| failed()))
        .transpose()?;
    if let Some(previous) = previous {
        access::end_session(&mut tx, &previous)
            .await
            .map_err(errors::database_unavailable)?;
    }
    access::end_browser_sessions(&mut tx, &state.access, headers).await?;
    oidc_store::sync_sign_in_profile(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        identity.display_name.as_deref(),
        identity.email.as_deref(),
    )
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query(
        "INSERT INTO member_sign_in_factors (workspace_id, member_id, second_factor)
         VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id, member_id) DO UPDATE
         SET second_factor = EXCLUDED.second_factor, signed_in_at = EXCLUDED.signed_in_at",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(identity.second_factor)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "signed_in",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let target = landing(&member, return_to.as_deref());
    let mut response = Redirect::to(&target).into_response();
    let [(name, value)] = state.access.cookie(&token, access::SESSION_MAX_AGE_SECONDS);
    response.headers_mut().append(name, value);
    response.headers_mut().append(
        header::SET_COOKIE,
        state.access.partitioned_cookie("embed", "", 0),
    );
    response
        .headers_mut()
        .append(header::SET_COOKIE, flow_cookie(&state.access, "", 0)?);
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::landing;
    use crate::access::{Member, Role};

    #[test]
    fn an_identity_sign_in_lands_a_reviewer_on_my_work_and_every_other_role_on_the_home_path() {
        let landing_of = |role| landing(&Member::new("northwind", "priya-shah", role, &[]), None);
        assert_eq!(landing_of(Role::Reviewer), "/my-work");
        for role in [Role::Operator, Role::Tester, Role::Participant] {
            assert_eq!(landing_of(role), "/", "{role:?}");
        }
    }

    #[test]
    fn an_identity_sign_in_accepts_same_origin_workspace_return_paths() {
        let accepted = [
            "/controls",
            "/controls?control=ctrl-1",
            "/evidence?check=chk-1&revision=rev-2",
            "/evidence?afterCheckedAt=2026-01-10T00%3A00%3A00Z&q=acme+corp",
            "/audit-engagements?engagement=eng-1&item=item-1",
            "/notifications?status=failed&page=2",
            "/my-work",
            "/?view=controls&control=ctrl-1",
        ];
        for role in [
            Role::Operator,
            Role::Reviewer,
            Role::Tester,
            Role::Participant,
        ] {
            let member = Member::new("northwind", "priya-shah", role, &[]);
            for path in accepted {
                assert_eq!(landing(&member, Some(path)), path, "{role:?} {path}");
            }
        }
    }

    #[tokio::test]
    async fn an_identity_sign_in_refuses_unsafe_return_paths_and_falls_back_to_start_screen() {
        let overlong = format!("/controls?control={}", "a".repeat(1024));
        let refused = [
            "",
            "/",
            "/?",
            "/?signIn=access_ended",
            "/?view=overview",
            "/?view=controls&signIn=access_ended",
            "controls",
            "./controls",
            "../controls",
            "https://evil.example/controls",
            "http://evil.example/controls",
            "http://127.0.0.1:3000/controls",
            "javascript:alert(1)",
            "data:text/html,hi",
            "//evil.example/controls",
            "///evil.example/controls",
            "/\\evil.example/controls",
            "/controls\\..\\evil",
            "/\t/evil.example",
            "/\n/evil.example",
            "/controls\r\nLocation: https://evil.example",
            "/controls\0",
            "/controls with space",
            "/controls#section",
            "/caf\u{00e9}",
            "/controls/../api/oidc/callback",
            "/controls/./foo",
            "/..",
            "/a//b",
            "/%2f/evil.example",
            "/%2F/evil.example",
            "/%5cevil.example",
            "/%2e%2e/api/session",
            "/%0d%0aLocation:https://evil.example",
            "/%+1/controls",
            "/%ZZ/controls",
            "/http:evil.example",
            "/api",
            "/api/",
            "/api/oidc/callback",
            "/api/oidc/start",
            "/API/session",
            "/assets",
            "/assets/app.js",
            "/Assets/index.js",
            overlong.as_str(),
        ];
        for (role, expected) in [
            (Role::Reviewer, "/my-work"),
            (Role::Operator, "/"),
            (Role::Tester, "/"),
            (Role::Participant, "/"),
        ] {
            let member = Member::new("northwind", "priya-shah", role, &[]);
            for path in refused {
                assert_eq!(landing(&member, Some(path)), expected, "{role:?} {path:?}");
            }
        }

        crate::saml::check_saml_assertions().await;
    }
}
