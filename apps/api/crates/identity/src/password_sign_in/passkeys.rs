//! Passkeys: signing in with one touch, on a server without an identity provider.
//!
//! A member who is signed in adds a passkey under their account: their device makes a key for
//! this server and keeps the private half. From then on the sign-in page asks the device, the
//! device checks it is them (a fingerprint, a face or its PIN) and signs the server's challenge,
//! and the server finds whose key signed it. Nobody types an email: the key says who it is. The
//! server keeps the public key only, and requires the device's check on every use, so a passkey
//! is both factors in one step.

use std::time::Duration;

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header},
};
use chrono::{DateTime, Utc};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, AccessPolicy, LocalMethod, Member, ended::AccessEndedRefusal},
    errors, server_secret,
    signin_throttle::{self, PeerAddr, SignInThrottle},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, types::Json as Kept};
use utoipa::ToSchema;
use webauthn_rs::prelude::{
    DiscoverableAuthentication, Passkey, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Url, Uuid, Webauthn, WebauthnBuilder,
};

use super::{Attempt, offered, offered_under, refused, unavailable, wrong_proof};

/// How long a device has to answer once a passkey is asked for.
const ANSWER_SECONDS: u32 = 5 * 60;
/// How long after signing in a member who already has a password or a passkey may add another way
/// in, or remove a passkey.
pub(super) const RECENT_MINUTES: i32 = 10;
/// Passkeys one member may have.
const MEMBER_PASSKEYS: i64 = 10;
/// Passkey sign-ins that may be waiting for their device at once, on the whole server. Anybody
/// may start one, so the table that keeps them has a ceiling.
const WAITING_SIGN_INS: i64 = 2000;
/// And from one address. At either ceiling a new sign-in takes the place of the oldest one
/// waiting, of that address or of the server: nobody is kept from starting by what others left
/// open, and the table stays as small.
const SOURCE_SIGN_INS: i64 = 20;
/// The longest name a member may give a passkey.
const NAME_MAX_CHARS: usize = 80;

/// The site passkeys are made for, when a browser would make one for it: an `https` address
/// with a host name, or `localhost`. A browser refuses a passkey for a bare IP address.
fn relying_party(origin: &str) -> Option<Webauthn> {
    let origin = Url::parse(origin).ok()?;
    let host = origin.domain()?.to_owned();
    if origin.scheme() != "https" && host != "localhost" {
        return None;
    }
    WebauthnBuilder::new(&host, &origin)
        .ok()?
        .rp_name("Open Compliance")
        .timeout(Duration::from_secs(u64::from(ANSWER_SECONDS)))
        .build()
        .ok()
}

/// Whether this server signs members in by passkey: where it signs in by password, and at an
/// address a browser makes passkeys for.
pub(crate) fn passkeys_offered(policy: &AccessPolicy) -> bool {
    offered_under(policy) && relying_party(policy.origin()).is_some()
}

fn site(state: &AppState) -> Option<Webauthn> {
    offered(state)
        .then(|| relying_party(state.access.origin()))
        .flatten()
}

/// One of the member's passkeys, as their account page lists it.
#[derive(Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyView {
    id: String,
    /// The member's own name for it.
    name: String,
    created_at: DateTime<Utc>,
    last_used_at: Option<DateTime<Utc>>,
}

pub(super) async fn passkeys_of(
    connection: &mut PgConnection,
    member: &Member,
) -> Result<Vec<PasskeyView>, AppError> {
    sqlx::query_as(
        "SELECT id, name, created_at, last_used_at FROM member_passkeys
         WHERE workspace_id = $1 AND member_id = $2 ORDER BY created_at, id",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Whether the member may add a passkey now, and why not otherwise. A member with no password
/// and no passkey adds their first as they set a first password: their session is all the
/// server has. One who already has either adds another only right after signing in, so a
/// session somebody else got hold of later cannot be turned into a way back in.
pub(super) async fn may_add(
    connection: &mut PgConnection,
    state: &AppState,
    headers: &HeaderMap,
    member: &Member,
) -> Result<(), AppError> {
    let (saml_only, has_password, passkeys): (bool, bool, i64) = sqlx::query_as(concat!(
        "SELECT ",
        saml_only!(),
        ",
                EXISTS (SELECT 1 FROM member_passwords w
                        WHERE (w.workspace_id, w.member_id) = (m.workspace_id, m.member_id)
                          AND w.confirmed_at IS NOT NULL),
                (SELECT count(*) FROM member_passkeys k
                 WHERE (k.workspace_id, k.member_id) = (m.workspace_id, m.member_id))
         FROM workspace_members m
         LEFT JOIN workspace_member_profiles p
           ON (p.workspace_id, p.member_id) = (m.workspace_id, m.member_id)
         WHERE m.workspace_id = $1 AND m.member_id = $2"
    ))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .unwrap_or((false, false, 0));
    if saml_only {
        return Err(errors::conflict(ErrorCode::SignInMethodUnavailable));
    }
    if passkeys >= MEMBER_PASSKEYS {
        return Err(errors::conflict(ErrorCode::PasskeyLimitReached));
    }
    if (has_password || passkeys > 0)
        && !access::signed_in_within(connection, state, headers, RECENT_MINUTES).await?
    {
        return Err(errors::conflict(ErrorCode::SignInAgainRequired));
    }
    Ok(())
}

/// Whether the member may remove a passkey now: only right after signing in, as for adding one,
/// because the next way in would count as the member's first once the last passkey is gone. A
/// member who signs in another way here can add none, so nothing is asked of them.
async fn may_remove(
    connection: &mut PgConnection,
    state: &AppState,
    headers: &HeaderMap,
    member: &Member,
) -> Result<(), AppError> {
    let saml_only: Option<bool> = sqlx::query_scalar(concat!(
        "SELECT ",
        saml_only!(),
        " FROM workspace_member_profiles p WHERE p.workspace_id = $1 AND p.member_id = $2"
    ))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if offered(state)
        && saml_only != Some(true)
        && !access::signed_in_within(connection, state, headers, RECENT_MINUTES).await?
    {
        return Err(errors::conflict(ErrorCode::SignInAgainRequired));
    }
    Ok(())
}

/// Whether the member has a passkey.
pub(super) async fn any(connection: &mut PgConnection, member: &Member) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM member_passkeys WHERE workspace_id = $1 AND member_id = $2)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// What the member's device needs to make a passkey: the options of
/// `navigator.credentials.create`, with every binary value in base64url.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyCreation {
    access: Member,
    #[schema(value_type = Object)]
    public_key: serde_json::Value,
}

fn random<const N: usize>() -> Result<[u8; N], AppError> {
    let mut bytes = [0u8; N];
    server_secret::fill_random(&mut bytes).map_err(|_| unavailable())?;
    Ok(bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Starts adding a passkey: answers what the member's device needs and keeps the challenge for
/// five minutes. Nothing signs in until `confirm` has checked the device's answer.
#[utoipa::path(
    post, path = "/api/account/passkeys", operation_id = "startPasskey",
    responses(
        (status = 200, description = "The options the device makes the passkey with", body = PasskeyCreation),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "The request origin is not allowed, or the session is not the member's own", body = ApiError),
        (status = 409, description = "`sign_in_method_unavailable`: this server signs in another way, or its address is one browsers make no passkeys for. `sign_in_again_required`: the member already has a password or a passkey and signed in more than ten minutes ago. `passkey_limit_reached`: the member has ten passkeys", body = ApiError),
        (status = 500, description = "The passkey could not be started", body = ApiError)
    )
)]
pub async fn start(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<PasskeyCreation>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let site = site(&state).ok_or_else(|| errors::conflict(ErrorCode::SignInMethodUnavailable))?;
    may_add(&mut tx, &state, &headers, &member).await?;
    let kept: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT credential_id, user_handle FROM member_passkeys
         WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    // The device knows the member by this handle, the same for every passkey of theirs, so a
    // device that already holds one replaces it and does not keep two.
    let handle = match kept.first() {
        Some((_, handle)) => Uuid::from_slice(handle).map_err(|_| unavailable())?,
        None => Uuid::from_bytes(random()?),
    };
    let email = super::contact_email(&mut tx, &member).await?;
    let shown = member.display_name.as_deref().unwrap_or("Member");
    let (creation, registration) = site
        .start_passkey_registration(
            handle,
            email.as_deref().unwrap_or(shown),
            shown,
            Some(kept.into_iter().map(|(id, _)| id).collect()),
        )
        .map_err(|_| unavailable())?;
    let mut public_key = serde_json::to_value(creation.public_key).map_err(|_| unavailable())?;
    // The sign-in page names nobody, so the device has to find the passkey by itself: it must
    // keep one it can find (a discoverable credential), which the library only prefers.
    let selection = public_key
        .get_mut("authenticatorSelection")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(unavailable)?;
    selection.insert("residentKey".to_owned(), "required".into());
    selection.insert("requireResidentKey".to_owned(), true.into());
    sqlx::query(
        "INSERT INTO passkey_registrations (workspace_id, member_id, user_handle, state)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (workspace_id, member_id) DO UPDATE
         SET user_handle = EXCLUDED.user_handle, state = EXCLUDED.state,
             expires_at = statement_timestamp() + interval '5 minutes'",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(handle.as_bytes().as_slice())
    .bind(Kept(&registration))
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PasskeyCreation {
        access: member,
        public_key,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewPasskey {
    /// The member's own name for the passkey, such as the device it is on.
    #[schema(min_length = 1, max_length = 80)]
    name: String,
    /// What `navigator.credentials.create` answered, with every binary value in base64url.
    #[schema(value_type = Object)]
    credential: serde_json::Value,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyAdded {
    access: Member,
    passkey: PasskeyView,
}

/// Finishes adding a passkey: checks the device's answer against the challenge kept by `start`
/// and keeps the public key.
#[utoipa::path(
    post, path = "/api/account/passkeys/confirm", operation_id = "confirmPasskey",
    request_body = NewPasskey,
    responses(
        (status = 200, description = "The passkey is added", body = PasskeyAdded),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "The request origin is not allowed, or the session is not the member's own", body = ApiError),
        (status = 404, description = "No passkey is waiting for its device; start again", body = ApiError),
        (status = 409, description = "`sign_in_method_unavailable`: this server signs in another way. `passkey_already_added`: this passkey is already on an account. `passkey_limit_reached`: the member has ten passkeys", body = ApiError),
        (status = 422, description = "`credentials_invalid`: the device's answer does not match what was asked", body = ApiError),
        (status = 500, description = "The passkey could not be kept", body = ApiError)
    )
)]
pub async fn confirm(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<NewPasskey>, JsonRejection>,
) -> Result<Json<PasskeyAdded>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let site = site(&state).ok_or_else(|| errors::conflict(ErrorCode::SignInMethodUnavailable))?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let name = input.name.trim();
    if name.is_empty() || name.chars().count() > NAME_MAX_CHARS {
        return Err(errors::invalid());
    }
    let answer: RegisterPublicKeyCredential =
        serde_json::from_value(input.credential).map_err(|_| errors::invalid())?;
    // Two answers to one challenge take turns on its row, and the second finds nothing
    // waiting. The challenge is answered once: it stays used when the answer is refused.
    let waiting: Option<(Vec<u8>, Kept<PasskeyRegistration>)> = sqlx::query_as(
        "DELETE FROM passkey_registrations
         WHERE workspace_id = $1 AND member_id = $2 AND expires_at > statement_timestamp()
         RETURNING user_handle, state",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let Some((handle, Kept(registration))) = waiting else {
        return Err(errors::not_found());
    };
    // What `start` checked is checked again: the answer may come minutes later, and by then the
    // member may have ten passkeys or have signed in too long ago.
    if let Err(refusal) = may_add(&mut tx, &state, &headers, &member).await {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Err(refusal);
    }
    let Ok(passkey) = site.finish_passkey_registration(&answer, &registration) else {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Err(wrong_proof());
    };
    let id = hex(&random::<16>()?);
    // A passkey says whose it is, so it is never on two accounts.
    let view: Option<PasskeyView> = sqlx::query_as(
        "INSERT INTO member_passkeys (id, workspace_id, member_id, credential_id, user_handle, passkey, name)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (credential_id) DO NOTHING
         RETURNING id, name, created_at, last_used_at",
    )
    .bind(&id)
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(passkey.cred_id().as_slice())
    .bind(&handle)
    .bind(Kept(&passkey))
    .bind(name)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let Some(passkey) = view else {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Err(errors::conflict(ErrorCode::PasskeyAlreadyAdded));
    };
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "passkey_added",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PasskeyAdded {
        access: member,
        passkey,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasskeyRemoval {
    #[schema(min_length = 32, max_length = 32)]
    id: String,
}

/// Removes one of the member's passkeys. Whoever signed in with it may still hold a session, so
/// the member's other sessions end.
#[utoipa::path(
    post, path = "/api/account/passkeys/remove", operation_id = "removePasskey",
    request_body = PasskeyRemoval,
    responses(
        (status = 204, description = "The passkey is removed and the member's other sessions are ended"),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "The request origin is not allowed, or the session is not the member's own", body = ApiError),
        (status = 404, description = "The member has no such passkey", body = ApiError),
        (status = 409, description = "`sign_in_again_required`: a passkey is removed within ten minutes of signing in", body = ApiError),
        (status = 500, description = "The passkey could not be removed", body = ApiError)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<PasskeyRemoval>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let removed = sqlx::query(
        "DELETE FROM member_passkeys WHERE id = $1 AND workspace_id = $2 AND member_id = $3",
    )
    .bind(&input.id)
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .rows_affected();
    if removed == 0 {
        return Err(errors::not_found());
    }
    // A refusal drops the transaction, and the passkey stays.
    may_remove(&mut tx, &state, &headers, &member).await?;
    access::end_other_sessions(
        &mut tx,
        &state,
        &headers,
        &member.workspace_id,
        &member.member_id,
    )
    .await?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "passkey_removed",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes every passkey of a member with whatever was waiting for one, for a member who takes
/// their account back by replacing a password they no longer know.
pub(super) async fn remove_all(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<(), AppError> {
    sqlx::query("DELETE FROM passkey_registrations WHERE workspace_id = $1 AND member_id = $2")
        .bind(workspace)
        .bind(member)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    let removed =
        sqlx::query("DELETE FROM member_passkeys WHERE workspace_id = $1 AND member_id = $2")
            .bind(workspace)
            .bind(member)
            .execute(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?
            .rows_affected();
    if removed > 0 {
        access::event(connection, workspace, member, "passkey_removed", None)
            .await
            .map_err(errors::database_unavailable)?;
    }
    Ok(())
}

/// What the browser asks a device with: the options of `navigator.credentials.get`, with every
/// binary value in base64url. It names no passkey, so the device offers the ones it holds for
/// this site.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyRequest {
    #[schema(value_type = Object)]
    public_key: serde_json::Value,
}

/// Starts a passkey sign-in: answers the challenge for the device to sign and names it in the
/// browser's sign-in step cookie for five minutes.
#[utoipa::path(
    post, path = "/api/sign-in/passkey", operation_id = "startPasskeySignIn",
    responses(
        (status = 200, description = "The challenge for the device; the step cookie names it", body = PasskeyRequest),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Passkey sign-in is unavailable in this mode", body = ApiError),
        (status = 429, description = "Too many failed sign-in attempts; Retry-After says when to try again", body = ApiError),
        (status = 500, description = "The sign-in could not be started", body = ApiError)
    )
)]
pub async fn sign_in(
    State(state): State<AppState>,
    throttle: Option<Extension<SignInThrottle>>,
    peer: PeerAddr,
    headers: HeaderMap,
) -> Result<(HeaderMap, Json<PasskeyRequest>), AppError> {
    state.access.require_private_mode()?;
    let site = site(&state).ok_or_else(errors::not_found)?;
    state.access.require_origin(&headers)?;
    let attempt = Attempt::new(throttle, peer, &headers);
    attempt.admit_source()?;
    let source = attempt
        .source
        .map(|source| signin_throttle::counted_source(source).to_string());
    let (request, authentication) = site
        .start_discoverable_authentication()
        .map_err(|_| unavailable())?;
    let token = access::random_token().map_err(|_| unavailable())?;
    let digest = access::digest_token(&token).expect("Generated token is valid");

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    if !access::local_sign_in_is_current(&mut tx, &state.access).await? {
        return Err(errors::not_found());
    }
    // Sign-ins that ran out are swept here, leaving alone any that another request holds.
    sqlx::query(
        "DELETE FROM passkey_sign_ins WHERE digest IN (
             SELECT digest FROM passkey_sign_ins
             WHERE expires_at <= statement_timestamp() FOR UPDATE SKIP LOCKED)",
    )
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    // Starts from one address take turns, so its count is exact when its row is added.
    if let Some(source) = &source {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('passkey_sign_in:' || $1, 0))")
            .bind(source)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
    }
    // Room for this one: the address's oldest go first, then the server's. They are counted
    // first and only as many as must go are taken, so a start locks no row it leaves.
    let (waiting, from_source): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE source = $1) FROM passkey_sign_ins",
    )
    .bind(&source)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let from_source = (from_source - (SOURCE_SIGN_INS - 1)).max(0);
    if from_source > 0 {
        sqlx::query(
            "DELETE FROM passkey_sign_ins WHERE digest IN (
                 SELECT digest FROM passkey_sign_ins WHERE source = $1
                 ORDER BY expires_at, digest LIMIT $2 FOR UPDATE SKIP LOCKED)",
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
            "DELETE FROM passkey_sign_ins WHERE digest IN (
                 SELECT digest FROM passkey_sign_ins
                 ORDER BY expires_at, digest LIMIT $1 FOR UPDATE SKIP LOCKED)",
        )
        .bind(from_all)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    sqlx::query("INSERT INTO passkey_sign_ins (digest, state, source) VALUES ($1, $2, $3)")
        .bind(digest.as_slice())
        .bind(Kept(&authentication))
        .bind(&source)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let mut cookies = HeaderMap::new();
    cookies.append(
        header::SET_COOKIE,
        state.access.sign_in_step_cookie(&token, ANSWER_SECONDS),
    );
    Ok((
        cookies,
        Json(PasskeyRequest {
            public_key: serde_json::to_value(request.public_key).map_err(|_| unavailable())?,
        }),
    ))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasskeyAnswer {
    /// What `navigator.credentials.get` answered, with every binary value in base64url.
    #[schema(value_type = Object)]
    credential: serde_json::Value,
}

#[derive(sqlx::FromRow)]
struct KeptPasskey {
    id: String,
    workspace_id: String,
    member_id: String,
    user_handle: Vec<u8>,
    passkey: Kept<Passkey>,
}

/// Finishes a passkey sign-in: the device's signature over the challenge of this browser's
/// step, by a passkey the server keeps. Opens the session.
#[utoipa::path(
    post, path = "/api/sign-in/passkey/finish", operation_id = "finishPasskeySignIn",
    request_body = PasskeyAnswer,
    responses(
        (status = 204, description = "Session cookie issued"),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "`credentials_invalid`: the server keeps no such passkey, the answer does not match the challenge, or the step has run out. `sign_in_required`: the company is suspended or signs in with SAML only. Or the reviewer's audit access has ended: then the explanation is included and no session starts", body = AccessEndedRefusal),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Passkey sign-in is unavailable in this mode", body = ApiError),
        (status = 429, description = "Too many failed sign-in attempts; Retry-After says when to try again", body = ApiError),
        (status = 500, description = "Session could not be created", body = ApiError)
    )
)]
pub async fn finish(
    State(state): State<AppState>,
    throttle: Option<Extension<SignInThrottle>>,
    peer: PeerAddr,
    headers: HeaderMap,
    payload: Result<Json<PasskeyAnswer>, JsonRejection>,
) -> Result<(StatusCode, HeaderMap), AppError> {
    state.access.require_private_mode()?;
    let site = site(&state).ok_or_else(errors::not_found)?;
    state.access.require_origin(&headers)?;
    let attempt = Attempt::new(throttle, peer, &headers);
    attempt.admit_source()?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let answer: PublicKeyCredential =
        serde_json::from_value(input.credential).map_err(|_| errors::invalid())?;
    let step = state
        .access
        .sign_in_step_digest(&headers)
        .ok_or_else(refused)?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    if !access::local_sign_in_is_current(&mut tx, &state.access).await? {
        return Err(errors::not_found());
    }
    // A challenge is answered once: it is gone whatever the answer turns out to be. Two answers
    // to one challenge take turns on its row, and the second finds nothing.
    let challenge: Option<Kept<DiscoverableAuthentication>> = sqlx::query_scalar(
        "DELETE FROM passkey_sign_ins
         WHERE digest = $1 AND expires_at > statement_timestamp() RETURNING state",
    )
    .bind(step.as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let Some(Kept(authentication)) = challenge else {
        return Err(refused());
    };
    // Whatever checking the answer writes is undone when the sign-in is refused; the use of the
    // challenge is kept either way.
    let mut checking = sqlx::Acquire::begin(&mut tx)
        .await
        .map_err(errors::database_unavailable)?;
    let opened = accepted(
        &mut checking,
        &state,
        &headers,
        &site,
        &answer,
        authentication,
    )
    .await;
    let cookies = match opened {
        Ok(cookies) => {
            checking
                .commit()
                .await
                .map_err(errors::database_unavailable)?;
            cookies
        }
        Err(refusal) => {
            if refusal.wrong_answer {
                // A wrong answer counts against the address it came from (no member is named
                // until a passkey has signed), before the challenge's row is let go.
                if let Some((throttle, source)) = attempt.throttle.as_ref().zip(attempt.source)
                    && let Some(summary) = throttle.record_failure(source, None)
                {
                    super::record_limit(&state, summary);
                }
            }
            checking
                .rollback()
                .await
                .map_err(errors::database_unavailable)?;
            tx.commit().await.map_err(errors::database_unavailable)?;
            return Err(refusal.error);
        }
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    let mut cookies = cookies;
    cookies.append(header::SET_COOKIE, state.access.sign_in_step_cookie("", 0));
    Ok((StatusCode::NO_CONTENT, cookies))
}

/// Why a passkey answer opened no session.
struct Refusal {
    error: AppError,
    /// Whether the answer itself was wrong, which counts as a failed attempt. Any other refusal
    /// (the passkey signed, and the session could not be opened) does not.
    wrong_answer: bool,
}

impl Refusal {
    fn wrong() -> Self {
        Self {
            error: refused(),
            wrong_answer: true,
        }
    }

    fn failed(error: AppError) -> Self {
        Self {
            error,
            wrong_answer: false,
        }
    }
}

/// Checks the device's answer against the challenge and the passkey it names, and opens the
/// member's session.
async fn accepted(
    tx: &mut PgConnection,
    state: &AppState,
    headers: &HeaderMap,
    site: &Webauthn,
    answer: &PublicKeyCredential,
    authentication: DiscoverableAuthentication,
) -> Result<HeaderMap, Refusal> {
    let database = |error| Refusal::failed(errors::database_unavailable(error));
    let (handle, credential) = site
        .identify_discoverable_authentication(answer)
        .map_err(|_| Refusal::wrong())?;
    let owner: Option<(String, String)> = sqlx::query_as(
        "SELECT workspace_id, member_id FROM member_passkeys WHERE credential_id = $1",
    )
    .bind(credential)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database)?;
    let Some((workspace, member)) = owner else {
        return Err(Refusal::wrong());
    };
    // The member's row first, as every sign-in holds it, then the passkey under it: a removal
    // waits for the sign-in or the sign-in finds the passkey gone.
    if !access::hold_membership(tx, &workspace, &member)
        .await
        .map_err(Refusal::failed)?
    {
        return Err(Refusal::wrong());
    }
    let kept: Option<KeptPasskey> = sqlx::query_as(
        "SELECT id, workspace_id, member_id, user_handle, passkey FROM member_passkeys
         WHERE credential_id = $1 AND workspace_id = $2 AND member_id = $3 FOR UPDATE",
    )
    .bind(credential)
    .bind(&workspace)
    .bind(&member)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database)?;
    let Some(kept) = kept.filter(|kept| kept.user_handle == handle.as_bytes()) else {
        return Err(Refusal::wrong());
    };
    let Kept(mut passkey) = kept.passkey;
    let result = site
        .finish_discoverable_authentication_v2(answer, authentication, &passkey)
        .map_err(|_| Refusal::wrong())?;
    if !result.user_verified() {
        return Err(Refusal::wrong());
    }
    // The signature counter and the backup flags move with each use.
    passkey.update_credential(&result);
    sqlx::query(
        "UPDATE member_passkeys SET passkey = $2, last_used_at = statement_timestamp() WHERE id = $1",
    )
    .bind(&kept.id)
    .bind(Kept(&passkey))
    .execute(&mut *tx)
    .await
    .map_err(database)?;
    access::open_local_session(
        tx,
        state,
        headers,
        &kept.workspace_id,
        &kept.member_id,
        LocalMethod::Passkey,
    )
    .await
    .map_err(Refusal::failed)
}
