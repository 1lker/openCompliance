use super::*;
use crate::{oidc_provider, oidc_routes, oidc_store, valid_id};
use axum::{
    Extension, Form,
    extract::{Path, Request},
    http::{HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};

use open_compliance_core::signin_throttle::{PeerAddr, SamlEndpoint, SignInThrottle};
const SKEW_SECONDS: i64 = 120;
/// Where an administrator's connection test lands when it was cancelled at the provider or
/// refused. The SAML row of the workspace settings says so.
const TEST_NOT_FINISHED_REDIRECT: &str = "/settings/workspace#saml-test=not_finished";

/// Where a sign-in lands when the account the company's service vouched for belongs to no member.
/// The sign-in screen says to ask an administrator; no session starts.
const NO_MEMBER_REDIRECT: &str = "/?signIn=provider_no_member";

/// Why an answer that never reached the sign-in ends it, as the web app reads it.
const TOO_MANY_ATTEMPTS: &str = "too_many_attempts";
const SERVER_BUSY: &str = "server_busy";
const NOT_FINISHED: &str = "not_finished";

/// The cookie of an attempt, on a server with HTTPS and on one without.
const SECURE_FLOW: &str = "__Host-oc_saml";
const LOOPBACK_FLOW: &str = "oc_loopback_saml";

/// Stands before the secret in the cookie of an administrator's connection test, so that an answer
/// which ends before the attempt is read still leads back to the settings.
const TEST_MARK: &str = "test.";

#[derive(Serialize, ToSchema)]
pub struct SamlRedirect {
    location: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    access: Option<access::Member>,
}

fn refused() -> AppError {
    errors::unauthorized(ErrorCode::IdentitySignInFailed)
}
fn flow_name(state: &AppState) -> &'static str {
    if state.access.secure() {
        SECURE_FLOW
    } else {
        LOOPBACK_FLOW
    }
}

/// The digest of the secret in this browser's attempt cookie.
fn flow_digest(state: &AppState, headers: &HeaderMap) -> Option<[u8; 32]> {
    let value = access::unique_cookie(headers, flow_name(state))?;
    access::digest_token(value.strip_prefix(TEST_MARK).unwrap_or(value))
}

/// Whether the attempt this browser started last is an administrator's connection test.
fn is_test(headers: &HeaderMap) -> bool {
    [SECURE_FLOW, LOOPBACK_FLOW].iter().any(|name| {
        access::unique_cookie(headers, name).is_some_and(|value| value.starts_with(TEST_MARK))
    })
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SamlStart {
    workspace_id: String,
    return_to: Option<String>,
}

#[utoipa::path(get,path="/api/saml/{workspace}/metadata",params(("workspace"=String, Path)),operation_id="samlMetadata",responses((status=200,body=String,content_type="application/samlmetadata+xml")))]
pub async fn metadata(
    State(state): State<AppState>,
    Path(w): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    state.access.require_private_mode()?;
    if !valid_id(&w) {
        return Err(errors::invalid());
    }
    let (entity, acs) = endpoints(&state, &w);
    Ok((
        [(header::CONTENT_TYPE, "application/samlmetadata+xml")],
        sp::sp_metadata_xml(&entity, &acs),
    ))
}

#[utoipa::path(post,path="/api/saml/start",operation_id="startSaml",request_body=SamlStart,responses((status=200,body=SamlRedirect)))]
pub async fn start(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: PeerAddr,
    Extension(throttle): Extension<SignInThrottle>,
    Json(input): Json<SamlStart>,
) -> Result<Response, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    throttle.admit_saml(SamlEndpoint::Start, throttle.source_ip(peer, &headers))?;
    if !valid_id(&input.workspace_id) {
        return Err(errors::invalid());
    }
    let mut tx = state.pool.begin().await.map_err(db_error)?;
    access::require_current_sign_in(&mut tx, &state.access).await?;
    open_compliance_core::platform::require_active(&mut tx, &input.workspace_id)
        .await
        .map_err(|_| refused())?;
    let response = begin(
        &mut tx,
        &state,
        &input.workspace_id,
        state.access.normal_digest(&headers),
        None,
        input
            .return_to
            .as_deref()
            .and_then(oidc_provider::safe_return_to),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(response)
}

#[utoipa::path(post,path="/api/workspace/saml/test",operation_id="testSaml",responses((status=200,body=SamlRedirect)))]
pub async fn test_connection(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    let response = begin(
        &mut tx,
        &state,
        &actor.workspace_id,
        None,
        Some(actor.clone()),
        None,
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(response)
}

async fn begin(
    db: &mut PgConnection,
    state: &AppState,
    w: &str,
    previous: Option<[u8; 32]>,
    test: Option<access::Member>,
    target: Option<String>,
) -> Result<Response, AppError> {
    if state.access.oidc.is_some() || state.oidc.is_some() {
        return Err(errors::not_found());
    }
    let c = connection(db, w).await?.ok_or_else(|| {
        // A signed-in administrator testing an absent connection still has a valid session.
        if test.is_some() {
            errors::not_found()
        } else {
            refused()
        }
    })?;
    if test.is_none() && c.tested_at.is_none() {
        return Err(refused());
    }
    let idp = parse(&c.metadata_xml)?;
    let (entity, acs) = endpoints(state, w);
    let id = format!("_{}", token()?);
    let secret = token()?;
    let xml = sp::authn_request_xml(
        &id,
        &sp::format_instant(Utc::now().timestamp()),
        &entity,
        &acs,
        &idp.sso_redirect_url,
    );
    let location = sp::redirect_url(&idp.sso_redirect_url, &xml, &id).map_err(|_| refused())?;
    sqlx::query("DELETE FROM saml_requests WHERE expires_at<=now()")
        .execute(&mut *db)
        .await
        .map_err(db_error)?;
    sqlx::query(
        "INSERT INTO saml_requests (request_id,workspace_id,revision,browser_digest,test_member,return_to,previous_session_digest)
         VALUES ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(id)
    .bind(w)
    .bind(c.sign_in_revision.ok_or_else(refused)?)
    .bind(Sha256::digest(secret.as_bytes()).as_slice())
    .bind(test.as_ref().map(|member|&member.member_id))
    .bind(target)
    .bind(previous.as_ref().map(|digest|digest.as_slice()))
    .execute(db).await.map_err(db_error)?;
    let mark = if test.is_some() { TEST_MARK } else { "" };
    let cookie = flow_cookie(state, &format!("{mark}{secret}"), 300)?;
    Ok((
        [(header::SET_COOKIE, cookie)],
        Json(SamlRedirect {
            location,
            access: test,
        }),
    )
        .into_response())
}

fn flow_cookie(state: &AppState, value: &str, age: u32) -> Result<HeaderValue, AppError> {
    let flags = if state.access.secure() {
        "None; Secure"
    } else {
        "Lax"
    };
    let mut cookie = HeaderValue::from_str(&format!(
        "{}={value}; Path=/; HttpOnly; Max-Age={age}; SameSite={flags}",
        flow_name(state)
    ))
    .map_err(|_| refused())?;
    cookie.set_sensitive(true);
    Ok(cookie)
}

#[derive(Deserialize, ToSchema)]
pub struct SamlPost {
    #[serde(rename = "SAMLResponse")]
    response: String,
    #[serde(rename = "RelayState")]
    relay: Option<String>,
    confirm: Option<String>,
}

// SAML's own attributes carry no namespace. `Node::attribute` with a bare name also
// matches a prefixed one, such as `x:Destination`, so compare the namespace too.
fn unqualified<'a>(node: roxmltree::Node<'a, '_>, name: &str) -> Option<&'a str> {
    node.attributes()
        .find(|a| a.namespace().is_none() && a.name() == name)
        .map(|a| a.value())
}

// The verifier also supports response-only signatures. Require an assertion signature
// and never treat a solicited assertion as an unsolicited IdP launch.
fn verify(xml: &str, expect: &sp::Expect<'_>) -> Result<sp::Assertion, AppError> {
    let doc = roxmltree::Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 50000,
            entity_resolver: None,
        },
    )
    .map_err(|_| refused())?;
    let root = doc.root_element();
    let assertion = root
        .children()
        .find(|n| n.has_tag_name(("urn:oasis:names:tc:SAML:2.0:assertion", "Assertion")))
        .ok_or_else(refused)?;
    if !assertion
        .children()
        .any(|n| n.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "Signature")))
        || unqualified(root, "Destination") != Some(expect.acs_url)
        || unqualified(root, "InResponseTo") != expect.request_id
        || assertion
            .descendants()
            .filter_map(|n| unqualified(n, "InResponseTo"))
            .any(|id| Some(id) != expect.request_id)
        || doc.descendants().any(|n| n.ancestors().nth(64).is_some())
    {
        return Err(refused());
    }
    let result = sp::verify_response_xml(xml, expect).map_err(|_| refused())?;
    if result.not_on_or_after_unix > expect.now_unix + 3600 {
        return Err(refused());
    }
    Ok(result)
}

/// The two readers of untrusted XML, for the fuzz harness (`scripts/security-scan/fuzz`). cargo-fuzz
/// sets `fuzzing`; no other build has this module.
#[cfg(fuzzing)]
pub mod fuzzing {
    use nornir_auth_saml::sp;

    pub fn verify(xml: &str, expect: &sp::Expect<'_>) -> Option<sp::Assertion> {
        super::verify(xml, expect).ok()
    }

    pub fn metadata(xml: &str) {
        let _ = super::super::parse(xml);
    }
}

fn attribute<'a>(assertion: &'a sp::Assertion, key: &str) -> Result<&'a str, AppError> {
    match assertion.attributes.get(key).map(Vec::as_slice) {
        Some([value]) if !value.trim().is_empty() && !value.chars().any(char::is_control) => {
            Ok(value.trim())
        }
        _ => Err(refused()),
    }
}

// Bound work on untrusted XML independently from the runtime blocking pool.
// Wait briefly in FIFO order and distinguish overload from invalid credentials.
async fn verifier_permit(
    verifiers: &tokio::sync::Semaphore,
) -> Result<tokio::sync::SemaphorePermit<'_>, AppError> {
    match tokio::time::timeout(std::time::Duration::from_millis(500), verifiers.acquire()).await {
        Ok(Ok(permit)) => Ok(permit),
        _ => Err(AppError::service_unavailable(ErrorCode::AccessUnavailable)
            .with_header(header::RETRY_AFTER, HeaderValue::from_static("1"))),
    }
}

// Run before the Form extractor reads or decodes any of the request body.
pub(crate) async fn throttle_acs(
    peer: PeerAddr,
    Extension(throttle): Extension<SignInThrottle>,
    request: Request,
    next: Next,
) -> Response {
    let source = throttle.source_ip(peer, request.headers());
    let is_test = is_test(request.headers());
    let answer = match throttle.admit_saml(SamlEndpoint::Callback, source) {
        Ok(()) => next.run(request).await,
        Err(refusal) => refusal.into_response(),
    };
    back_to_start(answer, is_test)
}

/// The browser shows the answer to the provider's form as a page. A refusal or a fault, also one
/// that came before the form was read, leads to the sign-in screen or, for an administrator's
/// connection test, to the workspace settings, which say why.
fn back_to_start(answer: Response, is_test: bool) -> Response {
    let status = answer.status();
    let reason = if status == StatusCode::TOO_MANY_REQUESTS {
        TOO_MANY_ATTEMPTS
    } else if status.is_server_error() {
        SERVER_BUSY
    } else if status.is_client_error() {
        NOT_FINISHED
    } else {
        return answer;
    };
    tracing::info!(status = status.as_u16(), "SAML sign-in not finished");
    let target = if is_test {
        format!("/settings/workspace#saml-test={reason}")
    } else {
        format!("/?signIn={reason}")
    };
    let mut back = Redirect::to(&target).into_response();
    if let Some(wait) = answer.headers().get(header::RETRY_AFTER) {
        back.headers_mut().insert(header::RETRY_AFTER, wait.clone());
    }
    back
}

#[utoipa::path(post,path="/api/saml/{workspace}/acs",params(("workspace"=String,Path)),operation_id="consumeSaml",
    request_body(content=SamlPost,content_type="application/x-www-form-urlencoded"),
    responses((status=303,description="Verified assertion, or a sign-in that was cancelled at the provider or refused: back to the sign-in screen (`signIn=not_finished`, `signIn=provider_no_member` when the account belongs to no member, `signIn=too_many_attempts` or `signIn=server_busy`), or to the workspace settings for an administrator's connection test"),(status=200,description="Confirm an IdP launch")))]
pub async fn consume(
    State(state): State<AppState>,
    Path(w): Path<String>,
    headers: HeaderMap,
    Form(post): Form<SamlPost>,
) -> Result<Response, AppError> {
    // The browser shows this answer as a page, so a refusal leads back to the screen the sign-in
    // started from.
    let relay = post.relay.clone();
    match finish(state.clone(), w.clone(), headers.clone(), post).await {
        Err(refusal) if refusal.status() == StatusCode::UNAUTHORIZED => {
            let ended = end_attempt(&state, &w, &headers, relay.as_deref()).await?;
            let Some(was_test) = ended else {
                tracing::info!("SAML sign-in not finished: no waiting attempt matches");
                return Ok(Redirect::to(oidc_routes::NOT_FINISHED_REDIRECT).into_response());
            };
            tracing::info!("SAML sign-in not finished: cancelled at the provider or refused");
            let target = if was_test {
                TEST_NOT_FINISHED_REDIRECT
            } else {
                oidc_routes::NOT_FINISHED_REDIRECT
            };
            Ok((
                [(header::SET_COOKIE, flow_cookie(&state, "", 0)?)],
                Redirect::to(target),
            )
                .into_response())
        }
        answer => answer,
    }
}

/// Uses up the waiting sign-in this browser started, when the answer names it. The answer is
/// whether it was an administrator's connection test, or `None` when no attempt matches.
async fn end_attempt(
    state: &AppState,
    w: &str,
    headers: &HeaderMap,
    relay: Option<&str>,
) -> Result<Option<bool>, AppError> {
    // PostgreSQL text holds no NUL, so an answer with one names no attempt.
    let relay = relay.filter(|relay| valid_id(w) && !relay.contains('\0'));
    let Some((request, secret)) = relay.zip(flow_digest(state, headers)) else {
        return Ok(None);
    };
    sqlx::query_scalar(
        "DELETE FROM saml_requests WHERE workspace_id=$1 AND request_id=$2 AND browser_digest=$3
         RETURNING test_member IS NOT NULL",
    )
    .bind(w)
    .bind(request)
    .bind(secret.as_slice())
    .fetch_optional(&state.pool)
    .await
    .map_err(db_error)
}

async fn finish(
    state: AppState,
    w: String,
    headers: HeaderMap,
    post: SamlPost,
) -> Result<Response, AppError> {
    state.access.require_private_mode()?;
    if state.access.oidc.is_some() || state.oidc.is_some() || !valid_id(&w) {
        return Err(refused());
    }
    let c = connection(&mut *state.pool.acquire().await.map_err(db_error)?, &w)
        .await?
        .ok_or_else(refused)?;
    let binding = c.sign_in_revision.ok_or_else(refused)?;
    let (entity, acs) = endpoints(&state, &w);
    let encoded: String = post.response.split_ascii_whitespace().collect();
    let xml = String::from_utf8(STANDARD.decode(&encoded).map_err(|_| refused())?)
        .map_err(|_| refused())?;
    static VERIFIERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let permit = verifier_permit(&VERIFIERS).await?;
    let (a, request) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let idp = parse(&c.metadata_xml)?;
        let doc = roxmltree::Document::parse_with_options(
            &xml,
            roxmltree::ParsingOptions {
                allow_dtd: false,
                nodes_limit: 50000,
                entity_resolver: None,
            },
        )
        .map_err(|_| refused())?;
        let request = unqualified(doc.root_element(), "InResponseTo").map(str::to_owned);
        let assertion = verify(
            &xml,
            &sp::Expect {
                idp_entity_id: &idp.entity_id,
                sp_entity_id: &entity,
                acs_url: &acs,
                request_id: request.as_deref(),
                now_unix: Utc::now().timestamp(),
                skew_secs: SKEW_SECONDS,
                certificates_der: &idp.certificates_der,
            },
        )?;
        Ok::<_, AppError>((assertion, request))
    })
    .await
    .map_err(|_| refused())??;
    let email = attribute(&a, &c.email_attribute)?.to_ascii_lowercase();
    let name = attribute(&a, &c.name_attribute)?;
    if email.len() > open_compliance_core::limits::EMAIL_MAX
        || !email.is_ascii()
        || email.matches('@').count() != 1
        || email.starts_with('@')
        || !c.domains.iter().any(|d| email.ends_with(&format!("@{d}")))
        || name.chars().count() > open_compliance_core::limits::TITLE_MAX
    {
        return Err(refused());
    }
    if request.is_none() {
        if !c.allow_idp_initiated || c.tested_at.is_none() {
            return Err(refused());
        }
        if post.confirm.as_deref() != Some("yes") {
            return Ok(confirm_page::response(&headers, &email, &encoded));
        }
        state.access.require_origin(&headers)?;
    }
    let mut tx = state.pool.begin().await.map_err(db_error)?;
    access::require_current_sign_in(&mut tx, &state.access).await?;
    open_compliance_core::platform::require_active(&mut tx, &w)
        .await
        .map_err(|_| refused())?;
    access::lock_workspace(&mut tx, &w)
        .await
        .map_err(db_error)?;
    if connection(&mut tx, &w)
        .await?
        .and_then(|live| live.sign_in_revision)
        .as_deref()
        != Some(binding.as_str())
    {
        return Err(refused());
    }
    let (test_member, target, previous) = if let Some(id) = request {
        if post.relay.as_deref() != Some(&id) {
            return Err(refused());
        }
        let secret = flow_digest(&state, &headers).ok_or_else(refused)?;
        sqlx::query_as::<_, (Option<String>, Option<String>, Option<Vec<u8>>)>(
            "DELETE FROM saml_requests WHERE workspace_id=$1 AND request_id=$2
             AND browser_digest=$3 AND revision=$4 AND expires_at>statement_timestamp()
             RETURNING test_member, return_to, previous_session_digest",
        )
        .bind(&w)
        .bind(id)
        .bind(secret.as_slice())
        .bind(&binding)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?
        .ok_or_else(refused)?
    } else {
        (None, None, None)
    };
    let members = sqlx::query_as::<_,access::Member>(
        "SELECT m.* FROM effective_workspace_members m
        JOIN workspace_member_profiles p USING(workspace_id,member_id)
        WHERE m.workspace_id=$1 AND lower(btrim(p.contact_email))=$2 AND p.deactivated_at IS NULL LIMIT 2",
    )
        .bind(&w).bind(&email).fetch_all(&mut *tx).await.map_err(db_error)?;
    if members.is_empty() && test_member.is_none() && c.tested_at.is_some() {
        // The company's sign-in service vouched for this person, but nobody added them here.
        // The attempt is used up, so its cookie goes too.
        tx.commit().await.map_err(db_error)?;
        tracing::info!("SAML sign-in not finished: the account belongs to no member");
        return Ok((
            [(header::SET_COOKIE, flow_cookie(&state, "", 0)?)],
            Redirect::to(NO_MEMBER_REDIRECT),
        )
            .into_response());
    }
    let [member] = members.as_slice() else {
        return Err(refused());
    };
    let id = &member.member_id;
    // A first sign-in writes the membership row (`first_signed_in_at`, set by the `signed_in`
    // event), and the access-code sign-in holds it before it consumes its code: deleting the codes
    // first would let each wait for the row the other holds, and one would fail as a deadlock.
    // A member who has signed in before is not locked: their own requests hold the row shared, and
    // some then wait for the workspace row this sign-in already holds.
    sqlx::query(
        "SELECT 1 FROM workspace_members
         WHERE workspace_id=$1 AND member_id=$2 AND first_signed_in_at IS NULL
         FOR NO KEY UPDATE",
    )
    .bind(&w)
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    if access::ended::has_ended(&mut tx, &w, id)
        .await
        .map_err(db_error)?
    {
        return Err(refused());
    }
    sqlx::query("DELETE FROM saml_assertions WHERE expires_at<=now()")
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    // Retain the replay claim throughout the verifier’s clock tolerance.
    let claimed = sqlx::query(
        "INSERT INTO saml_assertions(workspace_id,assertion_digest,expires_at)
        SELECT $1,$2,to_timestamp($3) WHERE to_timestamp($3)>statement_timestamp() ON CONFLICT DO NOTHING",
    )
        .bind(&w).bind(Sha256::digest(a.assertion_id.as_bytes()).as_slice()).bind((a.not_on_or_after_unix+SKEW_SECONDS) as f64)
        .execute(&mut *tx).await.map_err(db_error)?;
    if claimed.rows_affected() != 1 {
        return Err(refused());
    }
    let clear_flow = flow_cookie(&state, "", 0)?;
    if let Some(expected) = test_member {
        if expected != *id || !member.has_workspace_administration() {
            return Err(refused());
        }
        sqlx::query("UPDATE workspace_saml SET tested_at=now() WHERE workspace_id=$1")
            .bind(&w)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        return Ok((
            [(header::SET_COOKIE, clear_flow)],
            Redirect::to("/settings/workspace"),
        )
            .into_response());
    }
    if c.tested_at.is_none() {
        return Err(refused());
    }
    let secret = token()?;
    // The Strict session cookie is normally absent from an IdP POST.
    if let Some(previous) = previous {
        let digest: [u8; 32] = previous.try_into().map_err(|_| refused())?;
        access::end_session(&mut tx, &digest)
            .await
            .map_err(db_error)?;
    }
    access::end_browser_sessions(&mut tx, &state.access, &headers).await?;
    sqlx::query("INSERT INTO sessions (digest,workspace_id,member_id,authentication_method,saml_revision) VALUES ($1,$2,$3,'saml',$4)")
        .bind(Sha256::digest(secret.as_bytes()).as_slice()).bind(&w).bind(id).bind(binding)
        .execute(&mut *tx).await.map_err(db_error)?;
    sqlx::query("DELETE FROM identity_invitations WHERE workspace_id=$1 AND member_id=$2")
        .bind(&w)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    sqlx::query("DELETE FROM access_codes WHERE workspace_id=$1 AND member_id=$2")
        .bind(&w)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    oidc_store::sync_sign_in_profile(&mut tx, &w, id, Some(name), None)
        .await
        .map_err(db_error)?;
    sqlx::query("DELETE FROM member_sign_in_factors WHERE workspace_id=$1 AND member_id=$2")
        .bind(&w)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    access::event(&mut tx, &w, id, "signed_in", None)
        .await
        .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    let mut response =
        Redirect::to(&oidc_routes::landing(member, target.as_deref())).into_response();
    let [(name, value)] = state
        .access
        .cookie(&secret, access::SESSION_MAX_AGE_SECONDS);
    response.headers_mut().append(name, value);
    response.headers_mut().append(
        header::SET_COOKIE,
        state.access.partitioned_cookie("embed", "", 0),
    );
    response
        .headers_mut()
        .append(header::SET_COOKIE, clear_flow);
    Ok(response)
}

#[cfg(test)]
pub(crate) async fn check_saml_assertions() {
    use nornir_auth_saml::test_support::{
        ResponseParams, Sign, attacker_key, idp_cert_der, response_xml, sign_response,
        sign_response_with_key,
    };

    let pool = tokio::sync::Semaphore::new(0);
    let (queued, ()) = tokio::join!(biased; verifier_permit(&pool), async { pool.add_permits(1) });
    let _held = queued.unwrap();
    let busy = verifier_permit(&pool).await.unwrap_err();
    assert_eq!(busy.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(busy.into_response().headers()[header::RETRY_AFTER], "1");

    let now = 1_800_000_000;
    let certs = [idp_cert_der()];
    let expect = sp::Expect {
        idp_entity_id: "issuer",
        sp_entity_id: "workspace",
        acs_url: "https://example.org/acs",
        request_id: None,
        now_unix: now,
        skew_secs: SKEW_SECONDS,
        certificates_der: &certs,
    };
    let valid = ResponseParams::new("issuer", "user", "workspace", expect.acs_url, now);
    let xml = response_xml(&valid);
    let sign = |params: ResponseParams| sign_response(&response_xml(&params), Sign::Assertion);
    let signed = sign(valid.clone());
    assert!(verify(&signed, &expect).is_ok());

    let solicited = sign(ResponseParams {
        in_response_to: Some("_request".into()),
        ..valid.clone()
    });
    let requested = sp::Expect {
        request_id: Some("_request"),
        ..expect.clone()
    };
    assert!(verify(&solicited, &requested).is_ok());
    let within_skew = sign(ResponseParams {
        not_before: now + 119,
        ..valid.clone()
    });
    assert!(verify(&within_skew, &expect).is_ok());

    let (other_key, other_cert) = attacker_key();
    let untrusted = sign_response_with_key(&xml, Sign::Assertion, &other_key, &other_cert);
    let wrong_audience = sp::Expect {
        sp_entity_id: "other",
        ..expect.clone()
    };
    let mut rejected = vec![
        ("unsigned", xml.clone(), &expect),
        (
            "response signature only",
            sign_response(&xml, Sign::Response),
            &expect,
        ),
        ("untrusted signing key", untrusted, &expect),
        (
            "modified NameID",
            signed.replace(">user<", ">other<"),
            &expect,
        ),
        ("wrong audience", signed.clone(), &wrong_audience),
        ("unsolicited request binding", solicited, &expect),
        (
            "future NotBefore",
            sign(ResponseParams {
                not_before: now + 121,
                ..valid.clone()
            }),
            &expect,
        ),
        (
            "excessive lifetime",
            sign(ResponseParams {
                not_on_or_after: now + 3601,
                ..valid.clone()
            }),
            &expect,
        ),
        (
            "wrong issuer",
            sign(ResponseParams {
                issuer: "other".into(),
                ..valid.clone()
            }),
            &expect,
        ),
        (
            "wrong destination",
            sign(ResponseParams {
                destination: Some("https://example.org/other".into()),
                ..valid.clone()
            }),
            &expect,
        ),
        (
            "wrong recipient",
            sign(ResponseParams {
                recipient: "https://example.org/other".into(),
                ..valid.clone()
            }),
            &expect,
        ),
    ];

    // Expire each signed deadline independently.
    for element in ["saml:Conditions", "saml:SubjectConfirmationData"] {
        let mut expired = xml.clone();
        let start = expired.find(&format!("<{element} ")).unwrap();
        let deadline = sp::format_instant(valid.not_on_or_after);
        let pos = start + expired[start..].find(&deadline).unwrap();
        expired.replace_range(pos..pos + deadline.len(), &sp::format_instant(now - 121));
        rejected.push((element, sign_response(&expired, Sign::Assertion), &expect));
    }

    // Preserve the valid assertion signature while changing its envelope.
    assert_eq!(
        verify(&signed, &expect).unwrap().assertion_id,
        valid.assertion_id
    );
    let start = signed.find("<saml:Assertion ").unwrap();
    let end = signed.find("</samlp:Response>").unwrap();
    let assertion = &signed[start..end];
    for (name, replacement) in [
        (
            "second assertion",
            format!(r#"<saml:Assertion ID="_second" Version="2.0"/>{assertion}"#),
        ),
        (
            "wrapped assertion",
            format!("<samlp:Extensions>{assertion}</samlp:Extensions>"),
        ),
        (
            "duplicate ID",
            format!(
                r#"<samlp:Extensions ID="{}"/>{assertion}"#,
                valid.assertion_id
            ),
        ),
    ] {
        rejected.push((name, signed.replace(assertion, &replacement), &expect));
    }

    let namespaced_destination =
        signed.replacen("Destination=", r#"xmlns:x="urn:other" x:Destination="#, 1);
    rejected.push(("namespaced destination", namespaced_destination, &expect));

    for (name, response, policy) in rejected {
        assert!(verify(&response, policy).is_err(), "accepted {name}");
    }
}
