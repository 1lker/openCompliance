//! Signing in with a password and a second step, on a server without an identity provider.
//!
//! A member who is signed in (by an administrator's link, the first time) sets a password and
//! an authenticator app under their account, and gets one-time recovery codes. From then on they
//! sign in with their work email and password, then a code from the app or a recovery code. A
//! password alone never opens a session. Passwords are kept as Argon2id hashes, the authenticator
//! secret sealed under the server's encryption secret when it has one, recovery codes as digests.

mod factors;
mod guessable;

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header},
};
use chrono::{DateTime, Utc};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, LocalMethod, Member, ended::AccessEndedRefusal},
    errors,
    outbound_mail::Mailer,
    server_secret::{EncryptionSecret, Purpose},
    signin_throttle::{self, MemberTarget, PeerAddr, SignInThrottle, ThrottledSummary},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use tokio::sync::Semaphore;
use utoipa::ToSchema;

#[cfg(any(test, feature = "test-support"))]
pub use factors::current_totp_code;
use factors::{PASSWORD_MAX_BYTES, PasswordHash, acceptable_password};

/// How long a browser that gave the right password has for its second step.
const STEP_SECONDS: u32 = 5 * 60;
/// Wrong codes one password step accepts before it must start again.
const STEP_TRIES: i16 = 5;
/// How long after a sign-in by an administrator's link the member may replace a password they
/// no longer know.
const RESET_MINUTES: i32 = 10;
/// How long a password check waits for its turn before the server says it is busy.
const TURN_WAIT: Duration = Duration::from_secs(10);

/// Whether this server signs members in by password at all: only without an identity provider,
/// never on the example or demo servers, whose members are not real, and not on a server that
/// hosts several companies, where an email alone does not say which company's member signs in.
fn offered(state: &AppState) -> bool {
    offered_under(&state.access)
}

/// Whether a server with this policy lets members sign in with a password or a passkey.
pub(crate) fn offered_under(policy: &access::AccessPolicy) -> bool {
    policy.oidc.is_none() && !policy.approval_example && !policy.multi_workspace
}

fn refused() -> AppError {
    errors::unauthorized(ErrorCode::CredentialsInvalid)
}

/// A wrong password or code from a member who is signed in. Not 401, which says the session ended.
fn wrong_proof() -> AppError {
    errors::unprocessable(ErrorCode::CredentialsInvalid)
}

fn unavailable() -> AppError {
    AppError::internal(ErrorCode::AccessUnavailable)
}

/// The member's authenticator secret is sealed under an encryption secret this server does not
/// have now, so no code from the app can be checked. Recovery codes and links still work.
fn authenticator_unreadable() -> AppError {
    AppError::internal(ErrorCode::AuthenticatorUnreadable)
}

/// One attempt against the sign-in limits (`signin_throttle`): failures per source address, and
/// per password or per member's second step within a window. Both are counted under names of
/// their own, apart from the limit on an administrator's link, so nobody who only knows a
/// member's email can use them up to keep the member from signing in by link.
struct Attempt {
    throttle: Option<SignInThrottle>,
    source: Option<IpAddr>,
}

/// Where the failures of one kind of attempt are counted.
#[derive(Clone)]
struct Counted {
    /// The count with a member's limit.
    near: MemberTarget,
    /// For a count that is kept per address, the wider one over all addresses.
    everywhere: Option<MemberTarget>,
}

impl Counted {
    /// One count for all addresses, with a member's limit.
    fn one(workspace: &str, name: &str) -> Self {
        Self {
            near: member_target(workspace, name),
            everywhere: None,
        }
    }

    /// What the attempts are about, whichever address they come from.
    fn name(&self) -> &MemberTarget {
        self.everywhere.as_ref().unwrap_or(&self.near)
    }

    /// Counts a failure at once and without waiting for anything. When that uses a limit up, the
    /// answer is what Activity should record, for `member`, the member the attempt was about,
    /// when there is one.
    fn failed(
        &self,
        throttle: &SignInThrottle,
        source: IpAddr,
        member: Option<MemberTarget>,
    ) -> Option<ThrottledSummary> {
        let near = throttle.record_failure(source, Some(&self.near));
        let everywhere = self
            .everywhere
            .as_ref()
            .and_then(|count| throttle.record_failure_everywhere(source, count));
        let mut summary = near.or(everywhere)?;
        summary.target = summary.target.and(member);
        Some(summary)
    }
}

impl Attempt {
    fn new(
        throttle: Option<Extension<SignInThrottle>>,
        peer: PeerAddr,
        headers: &HeaderMap,
    ) -> Self {
        let throttle = throttle.map(|Extension(throttle)| throttle);
        let source = throttle
            .as_ref()
            .map(|throttle| throttle.source_ip(peer, headers));
        Self { throttle, source }
    }

    fn admit_source(&self) -> Result<(), AppError> {
        match self.throttle.as_ref().zip(self.source) {
            Some((throttle, source)) => throttle.check_source(source).map_or(Ok(()), |retry| {
                Err(access::ended::rate_limited_error(retry))
            }),
            None => Ok(()),
        }
    }

    fn admit(&self, counted: &Counted) -> Result<(), AppError> {
        let Some(throttle) = self.throttle.as_ref() else {
            return Ok(());
        };
        throttle
            .check_member(&counted.near)
            .or_else(|| {
                let everywhere = counted.everywhere.as_ref()?;
                throttle.check_everywhere(everywhere)
            })
            .map_or(Ok(()), |retry| {
                Err(access::ended::rate_limited_error(retry))
            })
    }

    /// Where wrong passwords for an email are counted: under the email, whether a member has it
    /// or not, so the limit runs out the same way for both and the answer does not tell them
    /// apart. Each address has a count of its own, so wrong ones from one address leave the
    /// others their attempts; a wider one covers all addresses together.
    fn password_count(&self, email: &str) -> Counted {
        let digest = Sha256::digest(email.as_bytes());
        let mut name = String::from("password:");
        for byte in &digest[..16] {
            name.push_str(&format!("{byte:02x}"));
        }
        let near = match self.source {
            Some(source) => format!("{name}@{}", signin_throttle::counted_source(source)),
            None => name.clone(),
        };
        Counted {
            near: member_target("", &near),
            everywhere: Some(member_target("", &name)),
        }
    }

    /// Counts a failure, as [`Counted::failed`] does.
    fn count(&self, counted: &Counted, member: Option<MemberTarget>) -> Option<ThrottledSummary> {
        let (throttle, source) = self.throttle.as_ref().zip(self.source)?;
        counted.failed(throttle, source, member)
    }

    /// Counts a failure and records in Activity a limit it used up.
    fn failed(&self, state: &AppState, counted: &Counted, member: Option<MemberTarget>) {
        if let Some(summary) = self.count(counted, member) {
            record_limit(state, summary);
        }
    }

    fn succeeded(&self, counted: &Counted) {
        if let Some(throttle) = self.throttle.as_ref() {
            for count in std::iter::once(&counted.near).chain(&counted.everywhere) {
                throttle.clear_member(count);
            }
        }
    }

    /// Starts the one password check under way for `counted`, and one of the few for this
    /// source address when `from_source`. A burst of guesses is answered one at a time, so
    /// each wrong one is counted before the next is admitted and the limits hold. The check is
    /// over when the request has answered and the password work has ended, whichever is later;
    /// one whose request was given up before it answered counts as a failure, so giving up is
    /// no way around the limits.
    fn begin(
        &self,
        state: &AppState,
        counted: &Counted,
        from_source: bool,
    ) -> Result<Arc<UnderWay>, AppError> {
        let source = self.source.filter(|_| from_source);
        let mut under_way = UNDER_WAY
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let busy = under_way.names.contains(counted.name())
            || source.is_some_and(|source| {
                under_way.sources.get(&source).copied().unwrap_or(0) >= SOURCE_CHECKS
            });
        if busy {
            return Err(access::ended::rate_limited_error(1));
        }
        under_way.names.insert(counted.name().clone());
        if let Some(source) = source {
            *under_way.sources.entry(source).or_insert(0) += 1;
        }
        Ok(Arc::new(UnderWay {
            counted: counted.clone(),
            source,
            answered: AtomicBool::new(false),
            given_up: self
                .throttle
                .clone()
                .zip(self.source)
                .map(|(throttle, source)| GivenUp {
                    throttle,
                    source,
                    state: state.clone(),
                    member: Mutex::new(None),
                }),
        }))
    }

    /// Admits one counted password check and starts it. The limit is asked again once the
    /// check has its turn, so the one before it has been counted by then.
    fn begin_counted(
        &self,
        state: &AppState,
        counted: &Counted,
        from_source: bool,
    ) -> Result<Arc<UnderWay>, AppError> {
        self.admit(counted)?;
        let under_way = self.begin(state, counted, from_source)?;
        let source = if from_source {
            self.admit_source()
        } else {
            Ok(())
        };
        if let Err(refusal) = source.and_then(|()| self.admit(counted)) {
            under_way.answered();
            return Err(refusal);
        }
        Ok(under_way)
    }
}

/// Records in Activity a limit that was just used up. The limit reports itself once, so the
/// record is written on its own, where a request given up at that moment cannot take it along.
fn record_limit(state: &AppState, summary: ThrottledSummary) {
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => {
            let state = state.clone();
            runtime.spawn(async move {
                signin_throttle::record_throttled_event(&state, &summary).await;
            });
        }
        Err(_) => tracing::warn!(
            scope = summary.scope.as_str(),
            attempts = summary.attempts,
            source = %summary.source,
            "Sign-in attempts throttled; the event could not be recorded in Activity"
        ),
    }
}

/// Password checks one source address may have under way at once.
const SOURCE_CHECKS: u8 = 4;

#[derive(Default)]
struct ChecksUnderWay {
    names: HashSet<MemberTarget>,
    sources: HashMap<IpAddr, u8>,
}

static UNDER_WAY: LazyLock<Mutex<ChecksUnderWay>> = LazyLock::new(Mutex::default);

/// A password check under way. The request and the password work each hold it, and it is over
/// when both have let go.
struct UnderWay {
    counted: Counted,
    source: Option<IpAddr>,
    /// Whether the request got as far as its answer, which counts its own failure.
    answered: AtomicBool,
    /// Where a check that never answered is counted as a failure.
    given_up: Option<GivenUp>,
}

/// What counting a check that never answered needs, and recording in Activity a limit it used
/// up, for the member the check was about once that is known.
struct GivenUp {
    throttle: SignInThrottle,
    source: IpAddr,
    state: AppState,
    member: Mutex<Option<MemberTarget>>,
}

impl GivenUp {
    fn member(&self) -> Option<MemberTarget> {
        self.member
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }
}

impl UnderWay {
    /// The member this check is about, for Activity.
    fn about(&self, member: &MemberTarget) {
        if let Some(given_up) = self.given_up.as_ref() {
            *given_up
                .member
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(member.clone());
        }
    }

    /// The request has its answer (or is about to count its failure itself).
    fn answered(&self) {
        self.answered.store(true, Ordering::Release);
    }
}

impl Drop for UnderWay {
    fn drop(&mut self) {
        // A request given up while its password was being checked never learned the result,
        // but it used a check: it counts like a wrong password, before the next one is let in.
        if !self.answered.load(Ordering::Acquire)
            && let Some(given_up) = self.given_up.as_ref()
            && let Some(summary) =
                self.counted
                    .failed(&given_up.throttle, given_up.source, given_up.member())
        {
            record_limit(&given_up.state, summary);
        }
        let mut under_way = UNDER_WAY
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        under_way.names.remove(self.counted.name());
        if let Some(source) = self.source
            && let Some(count) = under_way.sources.get_mut(&source)
        {
            *count -= 1;
            if *count == 0 {
                under_way.sources.remove(&source);
            }
        }
    }
}

fn member_target(workspace: &str, member: &str) -> MemberTarget {
    MemberTarget {
        workspace_id: workspace.to_owned(),
        member_id: member.to_owned(),
    }
}

/// Where a signed-in member's wrong current passwords and wrong confirming codes are counted.
/// No member ID holds a colon, so the name is nobody's.
fn proof_count(workspace: &str, member: &str) -> Counted {
    Counted::one(workspace, &format!("proof:{member}"))
}

/// Where wrong second steps of a member's sign-in are counted: apart from their own account
/// page, so somebody who has the password but not the app cannot keep the member from changing
/// that password.
fn step_count(workspace: &str, member: &str) -> Counted {
    Counted::one(workspace, &format!("step:{member}"))
}

fn secret_aad(workspace: &str, member: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(workspace.len() + member.len() + 1);
    aad.extend_from_slice(workspace.as_bytes());
    aad.push(0);
    aad.extend_from_slice(member.as_bytes());
    aad
}

/// The authenticator secret as it is kept, and whether it is sealed.
fn kept_secret(
    encryption: Option<&EncryptionSecret>,
    workspace: &str,
    member: &str,
    secret: &[u8],
) -> Result<(Vec<u8>, bool), AppError> {
    match encryption {
        Some(encryption) => encryption
            .seal_for(
                Purpose::MemberTotpSecret,
                &secret_aad(workspace, member),
                secret,
            )
            .map(|sealed| (sealed, true))
            .map_err(|_| AppError::internal(ErrorCode::SealFailed)),
        None => Ok((secret.to_vec(), false)),
    }
}

/// The authenticator secret as it is used. A sealed one needs the encryption secret it was
/// sealed under; without it nobody is admitted.
fn usable_secret(
    encryption: Option<&EncryptionSecret>,
    workspace: &str,
    member: &str,
    kept: &[u8],
    sealed: bool,
) -> Option<Vec<u8>> {
    if !sealed {
        return Some(kept.to_vec());
    }
    encryption?.open_for(
        Purpose::MemberTotpSecret,
        &secret_aad(workspace, member),
        kept,
        |plain| Some(plain.to_vec()),
    )
}

/// Password checks that run at once: each takes about 19 MiB and a core for a moment, so a
/// burst waits its turn instead of taking the server's memory. Sign-ins and signed-in members
/// wait in lines of their own, so a flood of sign-in attempts does not keep a member from
/// changing their password.
static SIGN_IN_CHECKS: Semaphore = Semaphore::const_new(4);
static MEMBER_CHECKS: Semaphore = Semaphore::const_new(2);

/// Runs one piece of password work off the request threads, in its turn. The turn belongs to
/// the work itself, so a request that is given up does not free it while the work still runs;
/// a request that has waited too long for a turn is told to come back.
async fn in_turn<T: Send + 'static>(
    checks: &'static Semaphore,
    under_way: Option<&Arc<UnderWay>>,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, AppError> {
    let turn = tokio::time::timeout(TURN_WAIT, checks.acquire())
        .await
        .map_err(|_| access::ended::rate_limited_error(TURN_WAIT.as_secs()))?
        .map_err(|_| unavailable())?;
    let under_way = under_way.cloned();
    tokio::task::spawn_blocking(move || {
        let (_turn, _under_way) = (turn, under_way);
        work()
    })
    .await
    .map_err(|_| unavailable())
}

/// Hashes a signed-in member's new password.
async fn hashed(
    under_way: Option<&Arc<UnderWay>>,
    password: String,
) -> Result<PasswordHash, AppError> {
    in_turn(&MEMBER_CHECKS, under_way, move || {
        factors::hash_password(&password)
    })
    .await?
    .ok_or_else(unavailable)
}

async fn matches(
    checks: &'static Semaphore,
    under_way: &Arc<UnderWay>,
    password: String,
    kept: PasswordHash,
) -> Result<bool, AppError> {
    in_turn(checks, Some(under_way), move || {
        factors::password_matches(&password, &kept)
    })
    .await
}

/// A member whose company signs in with SAML only, and who is not its recovery member, has no
/// use for a password: the second step would refuse them. A condition on the profile `p`.
macro_rules! saml_only {
    () => {
        "EXISTS (
            SELECT 1 FROM workspace_saml s
            WHERE s.workspace_id = p.workspace_id AND s.enforced
              AND saml_domain_matches(p.contact_email, s.domains)
              AND s.recovery_member <> p.member_id)"
    };
}

pub(crate) use saml_only;

// After `saml_only!`, which the passkey and reset queries use too.
pub mod passkeys;
pub mod providers;
pub mod reset;

#[derive(sqlx::FromRow)]
struct Kept {
    password_hash: Vec<u8>,
    password_salt: Vec<u8>,
    memory_kib: i32,
    passes: i32,
    lanes: i32,
    totp_secret: Vec<u8>,
    totp_sealed: bool,
    totp_last_step: i64,
    confirmed: bool,
}

impl Kept {
    fn password(&self) -> PasswordHash {
        PasswordHash {
            hash: self.password_hash.clone(),
            salt: self.password_salt.clone(),
            memory_kib: u32::try_from(self.memory_kib).unwrap_or(u32::MAX),
            passes: u32::try_from(self.passes).unwrap_or(u32::MAX),
            lanes: u32::try_from(self.lanes).unwrap_or(u32::MAX),
        }
    }
}

/// The member's password row, held until the transaction ends.
async fn held(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<Option<Kept>, AppError> {
    sqlx::query_as::<_, Kept>(
        "SELECT password_hash, password_salt, memory_kib, passes, lanes, totp_secret, totp_sealed,
                totp_last_step, confirmed_at IS NOT NULL AS confirmed
         FROM member_passwords WHERE workspace_id = $1 AND member_id = $2 FOR UPDATE",
    )
    .bind(workspace)
    .bind(member)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn replace_recovery_codes(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<Vec<String>, AppError> {
    let codes = factors::new_recovery_codes().ok_or_else(unavailable)?;
    let digests: Vec<Vec<u8>> = codes
        .iter()
        .filter_map(|code| factors::recovery_code_digest(workspace, member, code))
        .map(|digest| digest.to_vec())
        .collect();
    if digests.len() != codes.len() {
        return Err(unavailable());
    }
    sqlx::query("DELETE FROM member_recovery_codes WHERE workspace_id = $1 AND member_id = $2")
        .bind(workspace)
        .bind(member)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    sqlx::query(
        "INSERT INTO member_recovery_codes (workspace_id, member_id, digest)
         SELECT $1, $2, digest FROM unnest($3::bytea[]) AS digest",
    )
    .bind(workspace)
    .bind(member)
    .bind(&digests)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(codes)
}

/// What the sign-in page offers besides what the deployment's mode already says.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SignInOptions {
    /// Whether members can sign in with their email and password here.
    password: bool,
    /// Whether members can sign in with a passkey here: wherever they can with a password, when
    /// the server's address is one a browser makes passkeys for.
    passkey: bool,
    /// Whether a member who forgot their password can ask for a reset link by email: wherever
    /// they sign in with a password, when the server can send email.
    password_reset: bool,
    /// The identity providers a workspace administrator connected in Settings, each with a
    /// button on the sign-in page.
    providers: Vec<providers::SignInProviderOption>,
}

#[utoipa::path(
    get, path = "/api/sign-in", operation_id = "readSignInOptions",
    responses(
        (status = 200, description = "What the sign-in page offers", body = SignInOptions),
        (status = 500, description = "The sign-in options could not be read", body = ApiError)
    )
)]
pub async fn options(
    State(state): State<AppState>,
    mailer: Option<Extension<Mailer>>,
) -> Result<Json<SignInOptions>, AppError> {
    let mut password = !state.access.public_demo && offered(&state);
    if password {
        // The same question the sign-in itself asks, so the page never offers what is refused.
        // Only read here: a server that has never chosen a mode signs in by itself.
        password = sqlx::query_scalar::<_, bool>(
            "SELECT fingerprint IS NULL FROM oidc_session_policy WHERE id",
        )
        .fetch_optional(&state.pool)
        .await
        .map_err(errors::database_unavailable)?
        .unwrap_or(true);
    }
    let providers = if password {
        providers::offered_providers(&state.pool).await?
    } else {
        Vec::new()
    };
    Ok(Json(SignInOptions {
        password,
        passkey: password && passkeys::passkeys_offered(&state.access),
        password_reset: password && mailer.is_some(),
        providers,
    }))
}

/// A member's own sign-in methods, for their account page.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccountSignIn {
    access: Member,
    /// Whether this server signs members in by password at all.
    offered: bool,
    /// Whether the member can sign in through their company's SAML connection.
    company_sign_in: bool,
    /// The email the member signs in with, when they have one. A password needs it.
    email: Option<String>,
    /// The member's password, when one is set and its authenticator app confirmed.
    password: Option<PasswordState>,
    /// Whether this session may replace a password the member no longer knows: it was opened
    /// by an administrator's link a moment ago.
    can_replace: bool,
    /// Whether this server signs members in by passkey, and this member among them.
    passkeys_offered: bool,
    /// The member's passkeys, oldest first.
    passkeys: Vec<passkeys::PasskeyView>,
    /// Whether the member may add a passkey now. One who already has a password or a passkey
    /// adds another only within ten minutes of signing in.
    can_add_passkey: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PasswordState {
    changed_at: DateTime<Utc>,
    /// One-time recovery codes not used yet.
    recovery_codes_left: i64,
}

async fn contact_email(
    connection: &mut PgConnection,
    member: &Member,
) -> Result<Option<String>, AppError> {
    sqlx::query_scalar::<_, Option<String>>(
        "SELECT nullif(lower(btrim(contact_email)), '') FROM workspace_member_profiles
         WHERE workspace_id = $1 AND member_id = $2 AND deactivated_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_optional(connection)
    .await
    .map(Option::flatten)
    .map_err(errors::database_unavailable)
}

#[utoipa::path(
    get, path = "/api/account/sign-in", operation_id = "readAccountSignIn",
    responses(
        (status = 200, description = "The member's own sign-in methods", body = AccountSignIn),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 500, description = "The sign-in methods could not be read", body = ApiError)
    )
)]
pub async fn show(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AccountSignIn>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let email = contact_email(&mut tx, &member).await?;
    let password = sqlx::query_as::<_, (DateTime<Utc>, i64)>(
        "SELECT p.password_changed_at,
                (SELECT count(*) FROM member_recovery_codes c
                 WHERE (c.workspace_id, c.member_id) = (p.workspace_id, p.member_id))
         FROM member_passwords p
         WHERE p.workspace_id = $1 AND p.member_id = $2 AND p.confirmed_at IS NOT NULL",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .map(|(changed_at, recovery_codes_left)| PasswordState {
        changed_at,
        recovery_codes_left,
    });
    // A member whose company signs in with SAML only is not offered a password.
    let (saml_only, company_sign_in) = sqlx::query_as::<_, (bool, bool)>(concat!(
        "SELECT ",
        saml_only!(),
        ", EXISTS (
            SELECT 1 FROM workspace_saml s
            WHERE s.workspace_id = p.workspace_id AND s.tested_at IS NOT NULL
              AND saml_domain_matches(p.contact_email, s.domains))
          FROM workspace_member_profiles p WHERE p.workspace_id = $1 AND p.member_id = $2"
    ))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .unwrap_or_default();
    let offered = offered(&state) && !saml_only;
    let can_replace = offered
        && password.is_some()
        && access::opened_by_link_within(&mut tx, &state, &headers, RESET_MINUTES).await?;
    let passkeys_offered = offered && passkeys::passkeys_offered(&state.access);
    let passkeys = passkeys::passkeys_of(&mut tx, &member).await?;
    let can_add_passkey = passkeys_offered
        && member.embedded_origin.is_none()
        && passkeys::may_add(&mut tx, &state, &headers, &member)
            .await
            .is_ok();
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(AccountSignIn {
        access: member,
        offered,
        company_sign_in,
        email,
        password,
        can_replace,
        passkeys_offered,
        passkeys,
        can_add_passkey,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewPassword {
    /// At least 12 characters. Any characters; length is what counts.
    #[schema(min_length = 12, max_length = 256)]
    password: String,
}

/// What an authenticator app needs to start showing this member's codes. Shown once.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorSetup {
    access: Member,
    /// The secret, for an app that takes it typed (base32).
    secret: String,
    /// The same as an address an authenticator app opens.
    uri: String,
    /// The address as a QR code: rows of `1` (dark) and `0` (light).
    qr: Vec<String>,
}

/// What setting a password needs from the member's record: the email they will sign in with,
/// and whether a password they already have is being replaced.
struct Setup {
    email: String,
    replaces: bool,
}

/// Whether another current member on this server, in any workspace, has the email that `member`
/// signs in with or is about to. A password sign-in names nobody but the email, so a member with a
/// password has theirs alone. Whoever asks about one email waits for the other's transaction, so
/// two members never get it at once.
pub(crate) async fn is_sign_in_email_shared(
    connection: &mut PgConnection,
    email: &str,
    workspace: &str,
    member: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('sign-in-email:' || lower(btrim($1)), 0))",
    )
    .bind(email)
    .execute(&mut *connection)
    .await?;
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM workspace_member_profiles p
             JOIN effective_workspace_members m USING (workspace_id, member_id)
             WHERE lower(btrim(p.contact_email)) = lower(btrim($1)) AND p.deactivated_at IS NULL
               AND (p.workspace_id, p.member_id) <> ($2, $3))",
    )
    .bind(email)
    .bind(workspace)
    .bind(member)
    .fetch_one(connection)
    .await
}

/// The email the member signs in with. A password needs one, and one no other member has,
/// because the email is all a sign-in gives to say who it is. A member whose company signs in
/// with SAML only gets none.
async fn sign_in_email(connection: &mut PgConnection, member: &Member) -> Result<String, AppError> {
    let email = contact_email(connection, member)
        .await?
        .ok_or_else(|| errors::conflict(ErrorCode::MemberEmailMissing))?;
    let saml_only: bool = sqlx::query_scalar(concat!(
        "SELECT ",
        saml_only!(),
        "
         FROM workspace_member_profiles p WHERE p.workspace_id = $1 AND p.member_id = $2"
    ))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(|| errors::conflict(ErrorCode::MemberEmailMissing))?;
    if saml_only {
        return Err(errors::conflict(ErrorCode::SignInMethodUnavailable));
    }
    if is_sign_in_email_shared(connection, &email, &member.workspace_id, &member.member_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::conflict(ErrorCode::MemberEmailShared));
    }
    Ok(email)
}

/// Whether the member may set a password now. Asked before the password is hashed, so a
/// refusal costs nothing, and again inside the transaction that keeps it.
async fn setup_allowed(
    connection: &mut PgConnection,
    state: &AppState,
    headers: &HeaderMap,
    member: &Member,
) -> Result<Setup, AppError> {
    let email = sign_in_email(connection, member).await?;
    let replaces = held(connection, &member.workspace_id, &member.member_id)
        .await?
        .is_some_and(|kept| kept.confirmed);
    // A password the member no longer knows is replaced only right after an administrator's
    // link signed them in: the link is what the server trusts then.
    if replaces && !access::opened_by_link_within(connection, state, headers, RESET_MINUTES).await?
    {
        return Err(errors::conflict(ErrorCode::PasswordAlreadySet));
    }
    if !replaces {
        recent_beside_passkey(connection, state, headers, member).await?;
    }
    Ok(Setup { email, replaces })
}

/// Beside a passkey, as for another passkey, a password is added only by a member who signed in
/// a moment ago.
async fn recent_beside_passkey(
    connection: &mut PgConnection,
    state: &AppState,
    headers: &HeaderMap,
    member: &Member,
) -> Result<(), AppError> {
    if passkeys::any(connection, member).await?
        && !access::signed_in_within(connection, state, headers, passkeys::RECENT_MINUTES).await?
    {
        return Err(errors::conflict(ErrorCode::SignInAgainRequired));
    }
    Ok(())
}

/// Starts setting a password: keeps it unconfirmed and answers the authenticator secret. Nobody
/// signs in with it until `confirm` has seen a code from the app. A member who has a password
/// changes it with `change`; one who no longer knows it sets a new one here within ten minutes
/// of signing in by an administrator's link, which removes the old one, its authenticator app
/// and its recovery codes.
#[utoipa::path(
    post, path = "/api/account/password", operation_id = "startPassword",
    request_body = NewPassword,
    responses(
        (status = 200, description = "The password is kept until an authenticator code confirms it", body = AuthenticatorSetup),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "The request origin is not allowed, or the session is not the member's own", body = ApiError),
        (status = 409, description = "`sign_in_method_unavailable`: this server signs in another way. `member_email_missing`: the member has no email to sign in with. `member_email_shared`: another member has the same email. `password_already_set`: change the password instead, or sign in by a new link to replace one that is forgotten. `sign_in_again_required`: a member with a passkey sets a password within ten minutes of signing in", body = ApiError),
        (status = 422, description = "`password_too_short`; `password_guessable`: a common password, or one made of the member's email, the workspace's name or the product's", body = ApiError),
        (status = 429, description = "The server is busy checking passwords; Retry-After says when to try again", body = ApiError),
        (status = 500, description = "The password could not be kept", body = ApiError)
    )
)]
pub async fn start(
    State(state): State<AppState>,
    encryption: Option<Extension<Arc<EncryptionSecret>>>,
    throttle: Option<Extension<SignInThrottle>>,
    peer: PeerAddr,
    headers: HeaderMap,
    payload: Result<Json<NewPassword>, JsonRejection>,
) -> Result<Json<AuthenticatorSetup>, AppError> {
    let member = access::current_member(&state, &headers).await?;
    if !offered(&state) {
        return Err(errors::conflict(ErrorCode::SignInMethodUnavailable));
    }
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    if !acceptable_password(&input.password) {
        return Err(errors::unprocessable(ErrorCode::PasswordTooShort));
    }
    {
        let mut connection = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        setup_allowed(&mut connection, &state, &headers, &member).await?;
        guessable::refuse_guessable(
            &mut connection,
            &member.workspace_id,
            &member.member_id,
            &input.password,
        )
        .await?;
    }
    // The slow work holds no database connection, and a member has one piece of it under way
    // at a time, so one member's burst does not take every other member's turn. Nothing is
    // proved here, so nothing is counted.
    let under_way = Attempt::new(throttle, peer, &headers).begin(
        &state,
        &proof_count(&member.workspace_id, &member.member_id),
        false,
    )?;
    under_way.answered();
    let password = hashed(Some(&under_way), input.password).await?;
    drop(under_way);
    let secret = factors::new_totp_secret().ok_or_else(unavailable)?;
    let (kept, sealed) = kept_secret(
        encryption.as_ref().map(|Extension(secret)| secret.as_ref()),
        &member.workspace_id,
        &member.member_id,
        &secret,
    )?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    let setup = setup_allowed(&mut tx, &state, &headers, &member).await?;
    if setup.replaces {
        // This transaction shares the member's row since it read the session, and every
        // sign-in holds that row alone: a sign-in under way had finished before this began,
        // and the next one waits and finds nothing to sign in with.
        // The recovery codes and any pending second step go with the row they belong to.
        sqlx::query("DELETE FROM member_passwords WHERE workspace_id = $1 AND member_id = $2")
            .bind(&member.workspace_id)
            .bind(&member.member_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        // Taking the account back takes every way in with it: a passkey somebody else added
        // would sign them in again. They go before the sessions do: a passkey sign-in under
        // way has opened its session by now, or finds its passkey gone.
        passkeys::remove_all(&mut tx, &member.workspace_id, &member.member_id).await?;
        // Whoever set the password that is now gone may still hold a session: all of the
        // member's sessions end but this one.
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
            "password_removed",
            None,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    let kept_rows = sqlx::query(
        "INSERT INTO member_passwords (workspace_id, member_id, password_hash, password_salt,
             memory_kib, passes, lanes, totp_secret, totp_sealed)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (workspace_id, member_id) DO UPDATE
         SET password_hash = EXCLUDED.password_hash, password_salt = EXCLUDED.password_salt,
             memory_kib = EXCLUDED.memory_kib, passes = EXCLUDED.passes, lanes = EXCLUDED.lanes,
             totp_secret = EXCLUDED.totp_secret, totp_sealed = EXCLUDED.totp_sealed,
             totp_last_step = 0, created_at = statement_timestamp(),
             password_changed_at = statement_timestamp()
         WHERE member_passwords.confirmed_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&password.hash)
    .bind(&password.salt)
    .bind(i32::try_from(password.memory_kib).unwrap_or(i32::MAX))
    .bind(i32::try_from(password.passes).unwrap_or(i32::MAX))
    .bind(i32::try_from(password.lanes).unwrap_or(i32::MAX))
    .bind(&kept)
    .bind(sealed)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .rows_affected();
    if kept_rows != 1 {
        return Err(errors::conflict(ErrorCode::PasswordAlreadySet));
    }
    tx.commit().await.map_err(errors::database_unavailable)?;

    let secret = factors::base32(&secret);
    let issuer = member
        .workspace_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or("Open Compliance");
    let uri = factors::otpauth_uri(issuer, &setup.email, &secret);
    let qr = factors::qr_rows(&uri).ok_or_else(unavailable)?;
    Ok(Json(AuthenticatorSetup {
        access: member,
        secret,
        uri,
        qr,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthenticatorCode {
    /// The six digits the authenticator app shows now.
    #[schema(min_length = 6, max_length = 6, pattern = "^[0-9]{6}$")]
    code: String,
}

/// The member's one-time recovery codes. Shown once: only their digests are kept.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryCodes {
    access: Member,
    codes: Vec<String>,
}

/// Confirms the password with a first code from the authenticator app, and answers the recovery codes.
#[utoipa::path(
    post, path = "/api/account/password/confirm", operation_id = "confirmPassword",
    request_body = AuthenticatorCode,
    responses(
        (status = 200, description = "The password and the authenticator app are set; the recovery codes, once", body = RecoveryCodes),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "The request origin is not allowed, or the session is not the member's own", body = ApiError),
        (status = 404, description = "No password is waiting to be confirmed", body = ApiError),
        (status = 409, description = "`sign_in_method_unavailable`, `member_email_missing`, `member_email_shared` or `sign_in_again_required`, as when the password was started", body = ApiError),
        (status = 422, description = "`credentials_invalid`: the code is not the app's current one", body = ApiError),
        (status = 429, description = "Too many wrong codes; Retry-After says when to try again", body = ApiError),
        (status = 500, description = "The password could not be confirmed", body = ApiError)
    )
)]
pub async fn confirm(
    State(state): State<AppState>,
    encryption: Option<Extension<Arc<EncryptionSecret>>>,
    throttle: Option<Extension<SignInThrottle>>,
    peer: PeerAddr,
    headers: HeaderMap,
    payload: Result<Json<AuthenticatorCode>, JsonRejection>,
) -> Result<Json<RecoveryCodes>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    if !offered(&state) {
        return Err(errors::conflict(ErrorCode::SignInMethodUnavailable));
    }
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    // Asked again: the member's email may have changed, or gone to another member too, since
    // the password was started.
    sign_in_email(&mut tx, &member).await?;
    // The code is held to the same ten minutes as the password it confirms.
    recent_beside_passkey(&mut tx, &state, &headers, &member).await?;
    let attempt = Attempt::new(throttle, peer, &headers);
    let counted = proof_count(&member.workspace_id, &member.member_id);
    attempt.admit(&counted)?;
    let kept = held(&mut tx, &member.workspace_id, &member.member_id)
        .await?
        .filter(|kept| !kept.confirmed)
        .ok_or_else(errors::not_found)?;
    // Asked again while the password row is held, and a wrong code is counted before the row is let
    // go: codes sent side by side take turns here and cannot get ahead of the count.
    attempt.admit(&counted)?;
    let secret = usable_secret(
        encryption.as_ref().map(|Extension(secret)| secret.as_ref()),
        &member.workspace_id,
        &member.member_id,
        &kept.totp_secret,
        kept.totp_sealed,
    )
    .ok_or_else(authenticator_unreadable)?;
    let Some(step) = factors::accepted_totp_step(&secret, &input.code, Utc::now().timestamp(), 0)
    else {
        let member = member_target(&member.workspace_id, &member.member_id);
        let limit_reached = attempt.count(&counted, Some(member));
        drop(tx);
        if let Some(summary) = limit_reached {
            record_limit(&state, summary);
        }
        return Err(wrong_proof());
    };
    sqlx::query(
        "UPDATE member_passwords SET confirmed_at = statement_timestamp(), totp_last_step = $3
         WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(step)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let codes = replace_recovery_codes(&mut tx, &member.workspace_id, &member.member_id).await?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "password_set",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    attempt.succeeded(&counted);
    Ok(Json(RecoveryCodes {
        access: member,
        codes,
    }))
}

/// The member proving who they are with their current password, before a change to how they
/// sign in. The check runs with no transaction open, so it holds no database connection while
/// it hashes; [`Proof::still_kept`] then makes sure, inside the transaction that writes, that the
/// password proved is still the one kept.
struct Proof {
    attempt: Attempt,
    counted: Counted,
    hash: Vec<u8>,
}

impl Proof {
    async fn of(
        state: &AppState,
        attempt: Attempt,
        member: &Member,
        current_password: String,
    ) -> Result<Self, AppError> {
        if !offered(state) {
            return Err(errors::conflict(ErrorCode::SignInMethodUnavailable));
        }
        if current_password.len() > PASSWORD_MAX_BYTES {
            return Err(errors::invalid());
        }
        let counted = proof_count(&member.workspace_id, &member.member_id);
        let under_way = attempt.begin_counted(state, &counted, false)?;
        under_way.about(&member_target(&member.workspace_id, &member.member_id));
        let hash = Self::checked(
            state,
            &attempt,
            &counted,
            &under_way,
            member,
            current_password,
        )
        .await;
        under_way.answered();
        Ok(Self {
            attempt,
            counted,
            hash: hash?,
        })
    }

    /// The hash of the password the member proved they know.
    async fn checked(
        state: &AppState,
        attempt: &Attempt,
        counted: &Counted,
        under_way: &Arc<UnderWay>,
        member: &Member,
        current_password: String,
    ) -> Result<Vec<u8>, AppError> {
        let kept = {
            let mut connection = state
                .pool
                .acquire()
                .await
                .map_err(errors::database_unavailable)?;
            held(&mut connection, &member.workspace_id, &member.member_id)
                .await?
                .filter(|kept| kept.confirmed)
                .ok_or_else(errors::not_found)?
        };
        if !matches(&MEMBER_CHECKS, under_way, current_password, kept.password()).await? {
            let member = member_target(&member.workspace_id, &member.member_id);
            under_way.answered();
            attempt.failed(state, counted, Some(member));
            return Err(wrong_proof());
        }
        Ok(kept.password_hash)
    }

    /// Holds the member's password row until the transaction ends, and refuses when the
    /// password proved a moment ago has been changed or removed since.
    async fn still_kept(&self, tx: &mut PgConnection, member: &Member) -> Result<(), AppError> {
        sqlx::query_scalar::<_, i32>(
            "SELECT 1 FROM member_passwords
             WHERE workspace_id = $1 AND member_id = $2 AND password_hash = $3
               AND confirmed_at IS NOT NULL
             FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&self.hash)
        .fetch_optional(tx)
        .await
        .map_err(errors::database_unavailable)?
        .map(|_| ())
        .ok_or_else(wrong_proof)
    }

    fn done(self) {
        self.attempt.succeeded(&self.counted);
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordChange {
    #[schema(max_length = 256)]
    current_password: String,
    #[schema(min_length = 12, max_length = 256)]
    new_password: String,
}

/// Changes the password. The authenticator app and the recovery codes stay; the member's other
/// sessions end.
#[utoipa::path(
    put, path = "/api/account/password", operation_id = "changePassword",
    request_body = PasswordChange,
    responses(
        (status = 204, description = "The password changed and the member's other sessions ended"),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "The request origin is not allowed, or the session is not the member's own", body = ApiError),
        (status = 404, description = "No password is set", body = ApiError),
        (status = 409, description = "`sign_in_method_unavailable`", body = ApiError),
        (status = 422, description = "`credentials_invalid`: the current password is wrong. `password_too_short`; `password_guessable`: a common password, or one made of the member's email, the workspace's name or the product's", body = ApiError),
        (status = 429, description = "Too many wrong passwords, or the server is busy checking passwords; Retry-After says when to try again", body = ApiError),
        (status = 500, description = "The password could not be changed", body = ApiError)
    )
)]
pub async fn change(
    State(state): State<AppState>,
    throttle: Option<Extension<SignInThrottle>>,
    peer: PeerAddr,
    headers: HeaderMap,
    payload: Result<Json<PasswordChange>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    let member = access::current_member(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    if !acceptable_password(&input.new_password) {
        return Err(errors::unprocessable(ErrorCode::PasswordTooShort));
    }
    {
        let mut connection = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        guessable::refuse_guessable(
            &mut connection,
            &member.workspace_id,
            &member.member_id,
            &input.new_password,
        )
        .await?;
    }
    let attempt = Attempt::new(throttle, peer, &headers);
    let proof = Proof::of(&state, attempt, &member, input.current_password).await?;
    let password = hashed(None, input.new_password).await?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    proof.still_kept(&mut tx, &member).await?;
    sqlx::query(
        "UPDATE member_passwords
         SET password_hash = $3, password_salt = $4, memory_kib = $5, passes = $6, lanes = $7,
             password_changed_at = statement_timestamp()
         WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&password.hash)
    .bind(&password.salt)
    .bind(i32::try_from(password.memory_kib).unwrap_or(i32::MAX))
    .bind(i32::try_from(password.passes).unwrap_or(i32::MAX))
    .bind(i32::try_from(password.lanes).unwrap_or(i32::MAX))
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    // A second step under way and a reset link not used yet go with the password they were
    // made for.
    for gone in [
        "DELETE FROM sign_in_challenges WHERE workspace_id = $1 AND member_id = $2",
        "DELETE FROM password_resets WHERE workspace_id = $1 AND member_id = $2",
    ] {
        sqlx::query(gone)
            .bind(&member.workspace_id)
            .bind(&member.member_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
    }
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
        "password_changed",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    proof.done();
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CurrentPassword {
    #[schema(max_length = 256)]
    current_password: String,
}

/// Removes the password, the authenticator app and the recovery codes, and ends the member's
/// other sessions. The member signs in by an administrator's link again until they set a new
/// password.
#[utoipa::path(
    post, path = "/api/account/password/remove", operation_id = "removePassword",
    request_body = CurrentPassword,
    responses(
        (status = 204, description = "The password, the authenticator app and the recovery codes are removed, and the member's other sessions ended"),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "The request origin is not allowed, or the session is not the member's own", body = ApiError),
        (status = 404, description = "No password is set", body = ApiError),
        (status = 409, description = "`sign_in_method_unavailable`", body = ApiError),
        (status = 422, description = "`credentials_invalid`: the current password is wrong", body = ApiError),
        (status = 429, description = "Too many wrong passwords, or the server is busy checking passwords; Retry-After says when to try again", body = ApiError),
        (status = 500, description = "The password could not be removed", body = ApiError)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    throttle: Option<Extension<SignInThrottle>>,
    peer: PeerAddr,
    headers: HeaderMap,
    payload: Result<Json<CurrentPassword>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    let member = access::current_member(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let attempt = Attempt::new(throttle, peer, &headers);
    let proof = Proof::of(&state, attempt, &member, input.current_password).await?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    proof.still_kept(&mut tx, &member).await?;
    // The recovery codes and any pending second step go with the row they belong to.
    sqlx::query("DELETE FROM member_passwords WHERE workspace_id = $1 AND member_id = $2")
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    // A session opened with the password that is now gone ends with it.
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
        "password_removed",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    proof.done();
    Ok(StatusCode::NO_CONTENT)
}

/// Replaces the recovery codes: the old ones stop working.
#[utoipa::path(
    post, path = "/api/account/recovery-codes", operation_id = "replaceRecoveryCodes",
    request_body = CurrentPassword,
    responses(
        (status = 200, description = "New recovery codes, once; the old ones no longer work", body = RecoveryCodes),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "The request origin is not allowed, or the session is not the member's own", body = ApiError),
        (status = 404, description = "No password is set", body = ApiError),
        (status = 409, description = "`sign_in_method_unavailable`", body = ApiError),
        (status = 422, description = "`credentials_invalid`: the current password is wrong", body = ApiError),
        (status = 429, description = "Too many wrong passwords, or the server is busy checking passwords; Retry-After says when to try again", body = ApiError),
        (status = 500, description = "The recovery codes could not be replaced", body = ApiError)
    )
)]
pub async fn replace_codes(
    State(state): State<AppState>,
    throttle: Option<Extension<SignInThrottle>>,
    peer: PeerAddr,
    headers: HeaderMap,
    payload: Result<Json<CurrentPassword>, JsonRejection>,
) -> Result<Json<RecoveryCodes>, AppError> {
    let member = access::current_member(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let attempt = Attempt::new(throttle, peer, &headers);
    let proof = Proof::of(&state, attempt, &member, input.current_password).await?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    proof.still_kept(&mut tx, &member).await?;
    let codes = replace_recovery_codes(&mut tx, &member.workspace_id, &member.member_id).await?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "recovery_codes_replaced",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    proof.done();
    Ok(Json(RecoveryCodes {
        access: member,
        codes,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordSignIn {
    /// The member's work email.
    #[schema(max_length = 254)]
    email: String,
    #[schema(max_length = 256)]
    password: String,
}

/// What the browser does after the password was right.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SignInStep {
    /// Always `code`: ask for the authenticator code or a recovery code.
    step: &'static str,
}

#[derive(sqlx::FromRow)]
struct Candidate {
    workspace_id: String,
    member_id: String,
    password_hash: Vec<u8>,
    password_salt: Vec<u8>,
    memory_kib: i32,
    passes: i32,
    lanes: i32,
}

/// The first step: the email and the password. A right password opens no session; it starts
/// the second step, which the browser carries in an HttpOnly cookie for five minutes. Every
/// refusal is the same answer after the same work, whether the email is known or not. The
/// email signs in the one member who has it; wrong passwords are counted under the email.
#[utoipa::path(
    post, path = "/api/sign-in/password", operation_id = "signInWithPassword",
    request_body = PasswordSignIn,
    responses(
        (status = 200, description = "The password is right; the second step is owed", body = SignInStep),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "`credentials_invalid`: the email or the password is wrong", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Password sign-in is unavailable in this mode", body = ApiError),
        (status = 429, description = "Too many failed sign-in attempts, or the server is busy checking passwords; Retry-After says when to try again", body = ApiError),
        (status = 500, description = "The sign-in could not be checked", body = ApiError)
    )
)]
pub async fn sign_in(
    State(state): State<AppState>,
    throttle: Option<Extension<SignInThrottle>>,
    peer: PeerAddr,
    headers: HeaderMap,
    payload: Result<Json<PasswordSignIn>, JsonRejection>,
) -> Result<(HeaderMap, Json<SignInStep>), AppError> {
    state.access.require_private_mode()?;
    if !offered(&state) {
        return Err(errors::not_found());
    }
    state.access.require_origin(&headers)?;
    let attempt = Attempt::new(throttle, peer, &headers);
    attempt.admit_source()?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let email = input.email.trim().to_lowercase();
    if email.is_empty()
        || email.len() > open_compliance_core::limits::EMAIL_MAX
        || input.password.len() > PASSWORD_MAX_BYTES
    {
        return Err(errors::invalid());
    }
    let counted = attempt.password_count(&email);
    let under_way = attempt.begin_counted(&state, &counted, true)?;
    let step = password_step(
        &state,
        &attempt,
        &counted,
        &under_way,
        &email,
        input.password,
    )
    .await;
    under_way.answered();
    step
}

/// The first step of a sign-in, once it has its turn: checks the password and starts the second
/// step for the browser.
async fn password_step(
    state: &AppState,
    attempt: &Attempt,
    counted: &Counted,
    under_way: &Arc<UnderWay>,
    email: &str,
    password: String,
) -> Result<(HeaderMap, Json<SignInStep>), AppError> {
    // Who the email names is read in a transaction that ends before the password work, so a
    // burst of sign-ins never holds the database's few connections while it hashes.
    let mut candidates = {
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(errors::database_unavailable)?;
        if !access::local_sign_in_is_current(&mut tx, &state.access).await? {
            return Err(errors::not_found());
        }
        sqlx::query_as::<_, Candidate>(concat!(
            "SELECT w.workspace_id, w.member_id, w.password_hash, w.password_salt, w.memory_kib,
                    w.passes, w.lanes
             FROM member_passwords w
             JOIN effective_workspace_members m USING (workspace_id, member_id)
             JOIN workspace_member_profiles p USING (workspace_id, member_id)
             WHERE lower(btrim(p.contact_email)) = lower($1) AND p.deactivated_at IS NULL
               AND w.confirmed_at IS NOT NULL AND NOT ",
            saml_only!(),
            "
             ORDER BY w.workspace_id, w.member_id LIMIT 2"
        ))
        .bind(email)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
    };
    // An email signs in the one member who has a password under it. One that two such members
    // have signs in neither, like one nobody has, and every case costs exactly one password
    // check. (Nobody sets a password under an email another member has; see `sign_in_email`.)
    let candidate = if candidates.len() == 1 {
        candidates.pop()
    } else {
        None
    };
    let member = candidate
        .as_ref()
        .map(|candidate| member_target(&candidate.workspace_id, &candidate.member_id));
    if let Some(member) = member.as_ref() {
        under_way.about(member);
    }
    let proved = match candidate {
        Some(candidate) => {
            let kept = PasswordHash {
                hash: candidate.password_hash.clone(),
                salt: candidate.password_salt,
                memory_kib: u32::try_from(candidate.memory_kib).unwrap_or(u32::MAX),
                passes: u32::try_from(candidate.passes).unwrap_or(u32::MAX),
                lanes: u32::try_from(candidate.lanes).unwrap_or(u32::MAX),
            };
            matches(&SIGN_IN_CHECKS, under_way, password, kept)
                .await?
                .then_some(candidate.password_hash)
        }
        None => {
            in_turn(&SIGN_IN_CHECKS, Some(under_way), move || {
                factors::spend_a_check(&password)
            })
            .await?;
            None
        }
    };
    let (Some(member), Some(proved)) = (member.clone(), proved) else {
        under_way.answered();
        attempt.failed(state, counted, member);
        return Err(refused());
    };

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
    // The member's row first, as every sign-in holds it, then the password row, and only for the
    // password that was just proved: one changed or removed while it was being checked starts
    // nothing.
    let still_kept = access::hold_membership(&mut tx, &member.workspace_id, &member.member_id)
        .await?
        && sqlx::query_scalar::<_, i32>(
            "SELECT 1 FROM member_passwords
         WHERE workspace_id = $1 AND member_id = $2 AND password_hash = $3
           AND confirmed_at IS NOT NULL
         FOR NO KEY UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&proved)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .is_some();
    // The email too: a change of it holds the member's row, so it waits and then ends this step,
    // or went first and is seen here.
    let still_theirs = still_kept
        && sqlx::query_scalar::<_, i32>(
            "SELECT 1 FROM workspace_member_profiles
             WHERE workspace_id = $1 AND member_id = $2
               AND lower(btrim(contact_email)) = lower($3)",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(email)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .is_some();
    if !still_theirs {
        drop(tx);
        under_way.answered();
        attempt.failed(state, counted, Some(member));
        return Err(refused());
    }
    // One pending step per member: a new right password replaces the one before.
    sqlx::query("DELETE FROM sign_in_challenges WHERE workspace_id = $1 AND member_id = $2")
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    // Steps that ran out are swept here, leaving alone any that another request holds.
    sqlx::query(
        "DELETE FROM sign_in_challenges WHERE digest IN (
             SELECT digest FROM sign_in_challenges
             WHERE expires_at <= statement_timestamp() FOR UPDATE SKIP LOCKED)",
    )
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query(
        "INSERT INTO sign_in_challenges (digest, workspace_id, member_id) VALUES ($1, $2, $3)",
    )
    .bind(digest.as_slice())
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    attempt.succeeded(counted);

    let mut cookies = HeaderMap::new();
    cookies.append(
        header::SET_COOKIE,
        state.access.sign_in_step_cookie(&token, STEP_SECONDS),
    );
    Ok((cookies, Json(SignInStep { step: "code" })))
}

/// What a right second step leaves to keep.
struct Stepped {
    /// The last 30-second step a code was accepted for: a code is never accepted twice.
    totp_step: i64,
    used_recovery_code: bool,
}

/// Checks a member's second step: the code their authenticator app shows now, or one of their
/// unused recovery codes, which is used up here. The caller holds the member's password row,
/// keeps what a right step answers, and counts a wrong one before it lets the row go.
async fn second_step(
    connection: &mut PgConnection,
    encryption: Option<&EncryptionSecret>,
    workspace: &str,
    member: &str,
    kept: &Kept,
    code: Option<&str>,
    recovery_code: Option<&str>,
) -> Result<Option<Stepped>, AppError> {
    if let Some(code) = code {
        let secret = usable_secret(
            encryption,
            workspace,
            member,
            &kept.totp_secret,
            kept.totp_sealed,
        )
        .ok_or_else(authenticator_unreadable)?;
        return Ok(factors::accepted_totp_step(
            &secret,
            code,
            Utc::now().timestamp(),
            kept.totp_last_step,
        )
        .map(|totp_step| Stepped {
            totp_step,
            used_recovery_code: false,
        }));
    }
    let Some(digest) =
        recovery_code.and_then(|code| factors::recovery_code_digest(workspace, member, code))
    else {
        return Ok(None);
    };
    let used = sqlx::query(
        "DELETE FROM member_recovery_codes
         WHERE workspace_id = $1 AND member_id = $2 AND digest = $3",
    )
    .bind(workspace)
    .bind(member)
    .bind(digest.as_slice())
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?
    .rows_affected();
    Ok((used == 1).then_some(Stepped {
        totp_step: kept.totp_last_step,
        used_recovery_code: true,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecondStep {
    /// The six digits the authenticator app shows now.
    #[serde(default)]
    #[schema(required = false, min_length = 6, max_length = 6)]
    code: Option<String>,
    /// One of the member's unused recovery codes, in place of `code`.
    #[serde(default)]
    #[schema(required = false, max_length = 32)]
    recovery_code: Option<String>,
}

/// The second step: a code from the authenticator app, or a recovery code, for the browser that
/// just gave the right password. Opens the session.
#[utoipa::path(
    post, path = "/api/sign-in/code", operation_id = "signInWithCode",
    request_body = SecondStep,
    responses(
        (status = 204, description = "Session cookie issued"),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "`credentials_invalid`: the code is wrong or was used, or the password step has run out. `sign_in_required`: the company is suspended or signs in with SAML only. Or the reviewer's audit access has ended: then the explanation is included and no session starts", body = AccessEndedRefusal),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Password sign-in is unavailable in this mode", body = ApiError),
        (status = 429, description = "Too many failed sign-in attempts; Retry-After says when to try again", body = ApiError),
        (status = 500, description = "Session could not be created", body = ApiError)
    )
)]
pub async fn finish(
    State(state): State<AppState>,
    encryption: Option<Extension<Arc<EncryptionSecret>>>,
    throttle: Option<Extension<SignInThrottle>>,
    peer: PeerAddr,
    headers: HeaderMap,
    payload: Result<Json<SecondStep>, JsonRejection>,
) -> Result<(StatusCode, HeaderMap), AppError> {
    state.access.require_private_mode()?;
    if !offered(&state) {
        return Err(errors::not_found());
    }
    state.access.require_origin(&headers)?;
    let attempt = Attempt::new(throttle, peer, &headers);
    attempt.admit_source()?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    if input.code.is_some() == input.recovery_code.is_some() {
        return Err(errors::invalid());
    }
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
    let Some((workspace, member)) = sqlx::query_as::<_, (String, String)>(
        "SELECT workspace_id, member_id FROM sign_in_challenges
         WHERE digest = $1 AND expires_at > statement_timestamp()",
    )
    .bind(step.as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    else {
        return Err(refused());
    };
    let counted = step_count(&workspace, &member);
    attempt.admit(&counted)?;
    // The member's row first, as every sign-in holds it, then what depends on it.
    if !access::hold_membership(&mut tx, &workspace, &member).await? {
        return Err(refused());
    }
    let kept = held(&mut tx, &workspace, &member)
        .await?
        .filter(|kept| kept.confirmed);
    // The step is read again under the member's row: a second request with the same cookie
    // waits here and then finds the step gone.
    let pending: Option<i16> = sqlx::query_scalar(
        "SELECT failures FROM sign_in_challenges
         WHERE digest = $1 AND expires_at > statement_timestamp() FOR UPDATE",
    )
    .bind(step.as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let (Some(kept), Some(failures)) = (kept, pending) else {
        return Err(refused());
    };
    // Asked again now that the step is held, and a wrong code is counted before it is let go:
    // codes sent side by side take turns here and cannot get ahead of the count.
    attempt.admit(&counted)?;

    let stepped = second_step(
        &mut tx,
        encryption.as_ref().map(|Extension(secret)| secret.as_ref()),
        &workspace,
        &member,
        &kept,
        input.code.as_deref(),
        input.recovery_code.as_deref(),
    )
    .await?;

    let Some(stepped) = stepped else {
        // Counted and recorded before anything more is awaited, so a request given up now
        // cannot lose the count.
        if let Some(summary) = attempt.count(&counted, Some(member_target(&workspace, &member))) {
            record_limit(&state, summary);
        }
        // The wrong try is kept, so five of them end this password step.
        let keep_the_try = if failures + 1 >= STEP_TRIES {
            "DELETE FROM sign_in_challenges WHERE digest = $1"
        } else {
            "UPDATE sign_in_challenges SET failures = failures + 1 WHERE digest = $1"
        };
        sqlx::query(keep_the_try)
            .bind(step.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Err(refused());
    };

    sqlx::query(
        "UPDATE member_passwords SET totp_last_step = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&workspace)
    .bind(&member)
    .bind(stepped.totp_step)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query("DELETE FROM sign_in_challenges WHERE workspace_id = $1 AND member_id = $2")
        .bind(&workspace)
        .bind(&member)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    if stepped.used_recovery_code {
        access::event(&mut tx, &workspace, &member, "recovery_code_used", None)
            .await
            .map_err(errors::database_unavailable)?;
    }
    let mut cookies = access::open_local_session(
        &mut tx,
        &state,
        &headers,
        &workspace,
        &member,
        LocalMethod::Password,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    attempt.succeeded(&counted);
    cookies.append(header::SET_COOKIE, state.access.sign_in_step_cookie("", 0));
    Ok((StatusCode::NO_CONTENT, cookies))
}
