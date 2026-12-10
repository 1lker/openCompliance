use std::{fmt::Write, io};

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Postgres, Transaction};
use url::{Host, Url};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    capabilities::{self, Capability, Grant, Preset, Reach},
    errors, oidc_store,
    route_guard::{self, Admission},
    signin_throttle::{self, MemberTarget, PeerAddr, SignInThrottle},
    valid_id,
};
use ended::AccessEndedRefusal;

pub mod ended;

pub const DEMO_WORKSPACE: &str = "demo";
/// The workspace the approval example seeds.
pub const WORKSPACE: &str = "approval-example";
/// Matches the default expiry of the sessions table.
pub const SESSION_MAX_AGE_SECONDS: u32 = 8 * 60 * 60;

#[derive(Clone)]
pub struct AccessPolicy {
    origin: HeaderValue,
    secure: bool,
    pub public_demo: bool,
    pub approval_example: bool,
    pub oidc: Option<OidcSessionPolicy>,
}

#[derive(Clone)]
pub struct OidcSessionPolicy {
    pub issuer: String,
    pub acr: String,
    pub generation: i64,
}

impl AccessPolicy {
    pub fn new(origin: &str, seed_demo: bool, public_demo: bool) -> io::Result<Self> {
        let valid_origin = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "APP_ORIGIN must be an HTTPS origin or a loopback HTTP origin",
            )
        };
        let url = Url::parse(origin).map_err(|_| valid_origin())?;
        let loopback = match url.host() {
            Some(Host::Domain("localhost")) => true,
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        };
        let secure = url.scheme() == "https";
        if !(secure || (url.scheme() == "http" && loopback))
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(valid_origin());
        }
        if public_demo && !(seed_demo && loopback) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PUBLIC_DEMO requires DEMO_DATA and a loopback APP_ORIGIN",
            ));
        }

        Ok(Self {
            origin: HeaderValue::from_str(&url.origin().ascii_serialization())
                .map_err(|_| valid_origin())?,
            secure,
            public_demo,
            approval_example: false,
            oidc: None,
        })
    }

    pub fn origin(&self) -> &str {
        self.origin.to_str().expect("Configured origin uses ASCII")
    }

    pub fn secure(&self) -> bool {
        self.secure
    }

    pub fn require_private_mode(&self) -> Result<(), AppError> {
        if self.public_demo {
            Err(errors::not_found())
        } else {
            Ok(())
        }
    }

    pub fn require_origin(&self, headers: &HeaderMap) -> Result<(), AppError> {
        let mut values = headers.get_all(header::ORIGIN).iter();
        if values.next() == Some(&self.origin) && values.next().is_none() {
            Ok(())
        } else {
            Err(errors::forbidden(ErrorCode::OriginNotAllowed))
        }
    }

    fn cookie_name(&self) -> &'static str {
        if self.secure {
            "__Host-oc_session"
        } else {
            "oc_loopback_session"
        }
    }

    pub fn cookie(&self, value: &str, max_age: u32) -> [(header::HeaderName, HeaderValue); 1] {
        let secure = if self.secure { "; Secure" } else { "" };
        let cookie = format!(
            "{}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Strict{secure}",
            self.cookie_name(),
        );
        let mut value =
            HeaderValue::from_str(&cookie).expect("Internal session cookie is valid ASCII");
        value.set_sensitive(true);
        [(header::SET_COOKIE, value)]
    }

    pub fn session_digest(&self, headers: &HeaderMap) -> Option<[u8; 32]> {
        digest_token(unique_cookie(headers, self.cookie_name())?)
    }
}

pub fn unique_cookie<'a>(headers: &'a HeaderMap, cookie_name: &str) -> Option<&'a str> {
    let mut matches = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|part| part.trim().split_once('='))
        .filter_map(|(name, value)| (name == cookie_name).then_some(value));
    let token = matches.next()?;
    matches.next().is_none().then_some(token)
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "lowercase")]
#[sqlx(type_name = "workspace_role", rename_all = "lowercase")]
pub enum Role {
    Operator,
    Reviewer,
    Tester,
    Participant,
}

/// Which risks an internal member may read from the risk register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RiskReadScope<'a> {
    /// Program management reaches every risk in the workspace.
    Workspace,
    /// Approval without program management reads risks they own or that have an acceptance
    /// proposal (pending or decided).
    OwnedOrAcceptance(&'a str),
    /// Any other internal member reads only risks whose latest revision names them as owner.
    Owned(&'a str),
}

/// A member of a workspace. An internal member (role `operator`) holds one or more presets of the
/// permission matrix; an external member holds none.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct Member {
    pub workspace_id: String,
    pub member_id: String,
    pub role: Role,
    pub presets: Vec<Preset>,
}

/// The member as the API answers with it: the presets with the capabilities they grant, read
/// from the matrix, so the web app hides what the member may not do without a list of its own.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = Member)]
struct MemberView<'a> {
    workspace_id: &'a str,
    member_id: &'a str,
    role: Role,
    /// Left out for an external member, who holds none.
    #[schema(required = false)]
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    presets: &'a [Preset],
    /// What the presets grant, each capability at its widest reach. Left out for an external
    /// member.
    #[schema(required = false)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    capabilities: Vec<Grant>,
}

impl Member {
    pub fn new(workspace_id: &str, member_id: &str, role: Role, presets: &[Preset]) -> Self {
        Self {
            workspace_id: workspace_id.to_owned(),
            member_id: member_id.to_owned(),
            role,
            presets: if role == Role::Operator {
                presets.to_vec()
            } else {
                Vec::new()
            },
        }
    }

    fn view(&self) -> MemberView<'_> {
        MemberView {
            workspace_id: &self.workspace_id,
            member_id: &self.member_id,
            role: self.role,
            presets: &self.presets,
            capabilities: self.capabilities(),
        }
    }
}

impl Serialize for Member {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.view().serialize(serializer)
    }
}

impl utoipa::PartialSchema for Member {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        <MemberView<'static> as utoipa::PartialSchema>::schema()
    }
}

impl ToSchema for Member {
    fn name() -> std::borrow::Cow<'static, str> {
        <MemberView<'static> as ToSchema>::name()
    }

    fn schemas(
        schemas: &mut Vec<(
            String,
            utoipa::openapi::RefOr<utoipa::openapi::schema::Schema>,
        )>,
    ) {
        <MemberView<'static> as ToSchema>::schemas(schemas);
    }
}

/// What a member may do once a route has admitted them, read from the permission matrix.
/// Handlers ask these instead of comparing roles or presets.
impl Member {
    /// An internal member who reads every record of the workspace, not only those shared with
    /// or assigned to them: one whose contribution reaches past their assigned work, or who
    /// manages the program.
    pub fn is_operator(&self) -> bool {
        self.role == Role::Operator
            && (self.reach(Capability::ProgramManagement).is_some()
                || self
                    .reach(Capability::Contribution)
                    .is_some_and(|reach| reach >= Reach::OwnControls))
    }

    /// How far the member's presets reach with `capability`; `None` for an external member.
    pub fn reach(&self, capability: Capability) -> Option<Reach> {
        if self.role == Role::Operator {
            capabilities::reach(&self.presets, capability)
        } else {
            None
        }
    }

    /// Every capability the member holds, at its widest reach.
    pub fn capabilities(&self) -> Vec<Grant> {
        if self.role == Role::Operator {
            capabilities::held(&self.presets)
        } else {
            Vec::new()
        }
    }

    /// The member's own ID when their contribution reaches only their assigned work, or only
    /// the controls they own: the narrow scope of a contribution route. `None` when it reaches
    /// the whole workspace.
    pub fn contribution_scope(&self) -> Option<&str> {
        (self.reach(Capability::Contribution) != Some(Reach::Workspace))
            .then_some(self.member_id.as_str())
    }

    /// Reads only what an audit engagement or a grant shares with them.
    pub fn is_reviewer(&self) -> bool {
        self.role == Role::Reviewer
    }

    /// Refuses with `route_guard::WRONG_ROLE` unless the member holds `role`, for a route whose
    /// action, named in the request body, decides the role it needs.
    pub fn require_role(&self, role: Role) -> Result<(), AppError> {
        if self.role == role {
            Ok(())
        } else {
            Err(route_guard::wrong_role_error())
        }
    }

    /// The member's own ID when they read only what is shared with them as a reviewer.
    pub fn reviewer_scope(&self) -> Option<&str> {
        self.is_reviewer().then_some(self.member_id.as_str())
    }

    /// The member's own ID when the only checks they read are those their open remediation tasks
    /// name: an internal member whose contribution reaches only the work assigned to them.
    pub fn task_scope(&self) -> Option<&str> {
        (!self.is_operator() && self.reach(Capability::Contribution) == Some(Reach::AssignedWork))
            .then_some(self.member_id.as_str())
    }

    /// Approves policies, vendors, check exceptions and risk acceptances.
    pub fn has_approval(&self) -> bool {
        self.reach(Capability::Approval) == Some(Reach::Workspace)
    }

    /// Reads the workspace's vendor register and every examined document of a vendor review:
    /// program management, contribution past assigned work, or approval.
    pub fn reads_workspace_vendors(&self) -> bool {
        self.is_operator() || self.has_approval()
    }

    /// Reads checks that carry an exception proposal without reading every workspace check:
    /// an approval-only internal member.
    pub fn exception_approval_scope(&self) -> bool {
        !self.is_operator() && self.has_approval()
    }

    /// Which risks this member may read from the risk register. Refuses external roles with
    /// `route_guard::WRONG_ROLE`.
    pub fn risk_read_scope(&self) -> Result<RiskReadScope<'_>, AppError> {
        if self.role != Role::Operator {
            return Err(route_guard::wrong_role_error());
        }
        if self.reach(Capability::ProgramManagement) == Some(Reach::Workspace) {
            Ok(RiskReadScope::Workspace)
        } else if self.has_approval() {
            Ok(RiskReadScope::OwnedOrAcceptance(self.member_id.as_str()))
        } else {
            Ok(RiskReadScope::Owned(self.member_id.as_str()))
        }
    }

    /// Reads restricted identifying requester details and manages data subject requests.
    pub fn has_privacy(&self) -> bool {
        self.reach(Capability::Privacy) == Some(Reach::Workspace)
    }

    /// Places and releases legal holds overriding evidence retention rules.
    pub fn has_legal_hold(&self) -> bool {
        self.reach(Capability::LegalHold) == Some(Reach::Workspace)
    }

    /// Reads workspace-wide data subject request counts and pseudonymised status records.
    pub fn is_dsr_operator(&self) -> bool {
        self.role == Role::Operator
            && (self.reach(Capability::Privacy).is_some()
                || self.reach(Capability::ProgramManagement).is_some()
                || self.reach(Capability::WorkspaceAdministration).is_some()
                || self
                    .reach(Capability::Contribution)
                    .is_some_and(|reach| reach >= Reach::OwnControls))
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SignIn {
    code: String,
    /// Optional workspace target for per-member sign-in throttling.
    #[serde(default)]
    #[schema(required = false)]
    workspace_id: Option<String>,
    /// Optional member target for per-member sign-in throttling.
    #[serde(default)]
    #[schema(required = false)]
    member_id: Option<String>,
}

impl SignIn {
    fn explicit_target(&self) -> Result<Option<MemberTarget>, AppError> {
        match (self.workspace_id.as_deref(), self.member_id.as_deref()) {
            (None, None) => Ok(None),
            (Some(workspace_id), Some(member_id))
                if valid_id(workspace_id) && valid_id(member_id) =>
            {
                Ok(Some(MemberTarget {
                    workspace_id: workspace_id.to_owned(),
                    member_id: member_id.to_owned(),
                }))
            }
            _ => Err(errors::invalid()),
        }
    }
}

pub fn random_token() -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)?;
    let mut token = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(token, "{byte:02x}").expect("Formatting into a string cannot fail");
    }
    Ok(token)
}

pub fn digest_token(token: &str) -> Option<[u8; 32]> {
    (token.len() == 64
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then(|| Sha256::digest(token.as_bytes()).into())
}

fn unauthorized() -> AppError {
    errors::unauthorized(ErrorCode::SignInRequired)
}

/// The member of a current session. A reviewer whose audit access has ended is refused with
/// `access_ended`; `GET /api/session` explains why and ends their sessions.
async fn session_member(
    connection: &mut PgConnection,
    policy: &AccessPolicy,
    headers: &HeaderMap,
) -> Result<Option<Member>, AppError> {
    let member = session_holder(connection, policy, headers).await?;
    if let Some(member) = &member
        && member.role == Role::Reviewer
        && ended::has_ended(connection, &member.workspace_id, &member.member_id)
            .await
            .map_err(errors::database_unavailable)?
    {
        return Err(errors::unauthorized(ErrorCode::AccessEnded));
    }
    Ok(member)
}

/// The member of a current session, read with the session in one snapshot, holding the
/// membership row until the transaction ends.
///
/// The row is locked first, by its own statement. A statement that locks the membership row
/// while it reads the session waits for a role change in progress and then returns the new role
/// with the session row as it was before that change, although the change deleted the session
/// in the same commit. The read that follows the lock starts after whatever the lock waited for.
async fn session_holder(
    connection: &mut PgConnection,
    policy: &AccessPolicy,
    headers: &HeaderMap,
) -> Result<Option<Member>, AppError> {
    let Some(digest) = policy.session_digest(headers) else {
        return Ok(None);
    };
    let locked = sqlx::query_scalar::<_, bool>(
        "SELECT true FROM sessions s
         JOIN workspace_members m USING (workspace_id, member_id)
         WHERE s.digest = $1
         FOR SHARE OF m",
    )
    .bind(digest.as_slice())
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if locked.is_none() {
        return Ok(None);
    }
    sqlx::query_as(
        "SELECT m.workspace_id, m.member_id, m.role, m.presets
         FROM sessions s
         JOIN workspace_members m USING (workspace_id, member_id)
         WHERE s.digest = $1 AND s.expires_at > statement_timestamp()
           AND (
               ($2::text IS NULL AND s.authentication_method = 'preview'
                AND NOT EXISTS (SELECT 1 FROM oidc_session_policy WHERE fingerprint IS NOT NULL))
               OR (s.authentication_method = 'oidc' AND s.identity_issuer = $2 AND s.identity_acr = $3
                   AND s.oidc_generation = $4 AND EXISTS (
                       SELECT 1 FROM oidc_session_policy WHERE fingerprint IS NOT NULL AND generation = $4
                   ))
           )",
    )
    .bind(digest.as_slice())
    .bind(policy.oidc.as_ref().map(|config| config.issuer.as_str()))
    .bind(policy.oidc.as_ref().map(|config| config.acr.as_str()))
    .bind(policy.oidc.as_ref().map(|config| config.generation))
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Hold the sign-in policy row in share mode until the transaction ends, so a change of
/// sign-in mode cannot commit between the session check and this transaction's writes.
/// Refuses a session issued under a mode that is no longer current.
pub async fn require_current_sign_in(
    connection: &mut PgConnection,
    policy: &AccessPolicy,
) -> Result<(), AppError> {
    if sign_in_is_current(connection, policy)
        .await
        .map_err(errors::database_unavailable)?
    {
        Ok(())
    } else {
        Err(unauthorized())
    }
}

/// The check behind `require_current_sign_in`, for a caller that answers with its own errors.
pub async fn sign_in_is_current(
    connection: &mut PgConnection,
    policy: &AccessPolicy,
) -> Result<bool, sqlx::Error> {
    match &policy.oidc {
        Some(config) => oidc_store::require_current_policy(connection, config.generation).await,
        None => oidc_store::require_preview_policy(connection).await,
    }
}

/// The member's role is admitted by the route being served, and the member belongs to a private
/// workspace. A role the route does not admit is refused with `route_guard::WRONG_ROLE`.
fn admitted(member: &Member, admission: Admission) -> Result<(), AppError> {
    if member.workspace_id == DEMO_WORKSPACE {
        return Err(errors::not_found());
    }
    if !admission.admits.admits(member) {
        return Err(route_guard::wrong_role_error());
    }
    Ok(())
}

fn undeclared() -> AppError {
    tracing::error!("A handler asked for access outside a declared route");
    AppError::internal(ErrorCode::AccessUnavailable)
}

/// The check `route_guard` applies before a handler runs: private mode, the request origin of a
/// write, a current session under the sign-in policy, and the route's roles.
pub(crate) async fn admit(
    state: &AppState,
    headers: &HeaderMap,
    admission: Admission,
) -> Result<(), AppError> {
    state.access.require_private_mode()?;
    if admission.write {
        state.access.require_origin(headers)?;
    }
    let mut connection = state
        .pool
        .acquire()
        .await
        .map_err(errors::database_unavailable)?;
    let member = session_member(&mut connection, &state.access, headers)
        .await?
        .ok_or_else(unauthorized)?;
    if admission.record_refusal && member.workspace_id != DEMO_WORKSPACE {
        return Ok(());
    }
    admitted(&member, admission)
}

/// The one guard of a route's transaction. It reads the session again inside the transaction,
/// holding the membership row, applies the route's declared requirement, and for a write holds
/// the sign-in policy row until the transaction ends.
pub async fn guard(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Transaction<'static, Postgres>, Member), AppError> {
    let admission = route_guard::admission().ok_or_else(undeclared)?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    let member = transaction_member(&mut tx, state, headers, admission).await?;
    admitted(&member, admission)?;
    Ok((tx, member))
}

/// `guard` for membership administration: a write locks the session's workspace row before any
/// membership row, so concurrent membership changes in one workspace run one after another.
pub async fn guard_locking_workspace(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Transaction<'static, Postgres>, Member), AppError> {
    let admission = route_guard::admission().ok_or_else(undeclared)?;
    let digest = state
        .access
        .session_digest(headers)
        .ok_or_else(unauthorized)?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    if admission.write {
        let workspace =
            sqlx::query_scalar::<_, String>("SELECT workspace_id FROM sessions WHERE digest = $1")
                .bind(digest.as_slice())
                .fetch_optional(&mut *tx)
                .await
                .map_err(errors::database_unavailable)?
                .ok_or_else(unauthorized)?;
        lock_workspace(&mut tx, &workspace)
            .await
            .map_err(errors::database_unavailable)?;
    }
    let member = transaction_member(&mut tx, state, headers, admission).await?;
    admitted(&member, admission)?;
    Ok((tx, member))
}

/// The outcome of `guard_recording_refusal`.
pub enum Guarded {
    Admitted(Transaction<'static, Postgres>, Member),
    /// The route does not admit the member's role: the caller records the attempt in this
    /// transaction and answers with `route_guard::WRONG_ROLE`.
    WrongRole(Transaction<'static, Postgres>, Member),
}

/// `guard` for a route declared with `Requirement::MembersRecordingRefusals`.
pub async fn guard_recording_refusal(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Guarded, AppError> {
    let admission = route_guard::admission().ok_or_else(undeclared)?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    let member = transaction_member(&mut tx, state, headers, admission).await?;
    match admitted(&member, admission) {
        Ok(()) => Ok(Guarded::Admitted(tx, member)),
        Err(failure) if failure.status() == route_guard::WRONG_ROLE => {
            Ok(Guarded::WrongRole(tx, member))
        }
        Err(failure) => Err(failure),
    }
}

/// The admitted member of the route being served, for a handler that does slow work before it
/// opens the transaction that writes. That transaction calls `require_same_member` first.
pub async fn current_member(state: &AppState, headers: &HeaderMap) -> Result<Member, AppError> {
    let (tx, member) = guard(state, headers).await?;
    tx.rollback().await.map_err(errors::database_unavailable)?;
    Ok(member)
}

/// Inside a later transaction: the session still belongs to `expected`, whose role the route
/// still admits; for a write, the sign-in policy row is held until the transaction ends.
pub async fn require_same_member(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    headers: &HeaderMap,
    expected: &Member,
) -> Result<(), AppError> {
    let admission = route_guard::admission().ok_or_else(undeclared)?;
    let member = transaction_member(tx, state, headers, admission).await?;
    admitted(&member, admission)?;
    if member.workspace_id != expected.workspace_id || member.member_id != expected.member_id {
        return Err(errors::forbidden(ErrorCode::SessionChanged));
    }
    Ok(())
}

async fn transaction_member(
    tx: &mut PgConnection,
    state: &AppState,
    headers: &HeaderMap,
    admission: Admission,
) -> Result<Member, AppError> {
    let member = session_member(tx, &state.access, headers)
        .await?
        .ok_or_else(unauthorized)?;
    if admission.write {
        require_current_sign_in(tx, &state.access).await?;
    }
    Ok(member)
}

pub async fn require_workspace_role(
    connection: &mut PgConnection,
    workspace: &str,
    member_id: &str,
    role: Role,
) -> Result<(), AppError> {
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM workspace_members
         WHERE workspace_id = $1 AND member_id = $2 AND role = $3 FOR SHARE",
    )
    .bind(workspace)
    .bind(member_id)
    .bind(role)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    Ok(())
}

/// Refuses as not found unless `member_id` is a member of `workspace` whom `admits` admits by
/// their role and presets, and holds their row against a concurrent change until the
/// transaction ends: for naming the owner or assignee of a record, who must be able to act on it.
pub async fn require_admitted_member(
    connection: &mut PgConnection,
    workspace: &str,
    member_id: &str,
    admits: &route_guard::Admits,
) -> Result<(), AppError> {
    let (role, presets) = sqlx::query_as::<_, (Role, Vec<Preset>)>(
        "SELECT role, presets FROM workspace_members
         WHERE workspace_id = $1 AND member_id = $2 FOR SHARE",
    )
    .bind(workspace)
    .bind(member_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    if admits.admits(&Member::new(workspace, member_id, role, &presets)) {
        Ok(())
    } else {
        Err(errors::not_found())
    }
}

pub async fn event(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    kind: &str,
    check_id: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, check_id) VALUES ($1, $2, $3, $4)",
    )
    .bind(workspace)
    .bind(member)
    .bind(kind)
    .bind(check_id)
    .execute(connection)
    .await?;
    Ok(())
}

#[utoipa::path(
    get,
    path = "/api/session",
    responses(
        (status = 200, description = "Current workspace membership", body = Member),
        (status = 401, description = "A session is required, or the reviewer's audit access has ended: then the explanation is included and every session of the reviewer has ended", body = AccessEndedRefusal),
        (status = 404, description = "Sessions are unavailable in demo mode", body = ApiError),
        (status = 500, description = "Session could not be checked", body = ApiError)
    )
)]
pub async fn current_session(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Member>, AppError> {
    state.access.require_private_mode()?;
    let mut connection = state
        .pool
        .acquire()
        .await
        .map_err(errors::database_unavailable)?;
    let member = session_holder(&mut connection, &state.access, &headers)
        .await?
        .ok_or_else(unauthorized)?;
    refuse_ended_access(&mut connection, &member.workspace_id, &member.member_id).await?;
    Ok(Json(member))
}

/// Refuses a reviewer whose audit access has ended, with the explanation, after ending their sessions.
async fn refuse_ended_access(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<(), AppError> {
    match ended::explanation(connection, workspace, member)
        .await
        .map_err(errors::database_unavailable)?
    {
        Some(explanation) => {
            ended::end_sessions(connection, workspace, member)
                .await
                .map_err(errors::database_unavailable)?;
            Err(ended::access_ended_error(explanation))
        }
        None => Ok(()),
    }
}

#[utoipa::path(
    post,
    path = "/api/session",
    request_body = SignIn,
    responses(
        (status = 204, description = "Session cookie issued"),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Code is invalid, expired, or already used, or the reviewer's audit access has ended: then the explanation is included and no session starts", body = AccessEndedRefusal),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Access-code sign-in is unavailable in this mode", body = ApiError),
        (status = 429, description = "Too many failed sign-in attempts; Retry-After says when to try again", body = ApiError),
        (status = 500, description = "Session could not be created", body = ApiError)
    )
)]
pub async fn sign_in(
    State(state): State<AppState>,
    peer: PeerAddr,
    throttle: Option<Extension<SignInThrottle>>,
    headers: HeaderMap,
    payload: Result<Json<SignIn>, JsonRejection>,
) -> Result<(StatusCode, [(header::HeaderName, HeaderValue); 1]), AppError> {
    state.access.require_private_mode()?;
    if state.access.oidc.is_some() {
        return Err(errors::not_found());
    }
    state.access.require_origin(&headers)?;

    let throttle = throttle.map(|Extension(throttle)| throttle);
    let source_ip = throttle
        .as_ref()
        .map(|throttle| throttle.source_ip(peer, &headers));
    if let (Some(throttle), Some(source)) = (throttle.as_ref(), source_ip)
        && let Some(retry_after) = throttle.check_source(source)
    {
        return Err(ended::rate_limited_error(retry_after));
    }

    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    let explicit_target = payload.explicit_target()?;
    if let (Some(throttle), Some(target)) = (throttle.as_ref(), explicit_target.as_ref())
        && let Some(retry_after) = throttle.check_member(target)
    {
        return Err(ended::rate_limited_error(retry_after));
    }

    let record_failure = |target: Option<&MemberTarget>| {
        throttle
            .as_ref()
            .zip(source_ip)
            .and_then(|(throttle, source)| throttle.record_failure(source, target))
    };

    let Some(code) = digest_token(&payload.code) else {
        if let Some(summary) = record_failure(explicit_target.as_ref()) {
            signin_throttle::record_throttled_event(&state.pool, &summary).await;
        }
        return Err(unauthorized());
    };
    let token = random_token().map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    let digest = digest_token(&token).expect("Generated token is valid");

    let mut transaction = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    if !oidc_store::require_preview_policy(&mut transaction)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::not_found());
    }
    // Issuance and revocation lock the membership before the dependent rows.
    let matched = sqlx::query_as::<_, (String, String, bool)>(
        "SELECT c.workspace_id, c.member_id, c.expires_at > statement_timestamp()
         FROM access_codes c
         JOIN workspace_members m USING (workspace_id, member_id)
         WHERE c.digest = $1
         FOR SHARE OF m",
    )
    .bind(code.as_slice())
    .fetch_optional(&mut *transaction)
    .await
    .map_err(errors::database_unavailable)?;

    let Some((workspace_id, member_id, active)) = matched else {
        transaction
            .rollback()
            .await
            .map_err(errors::database_unavailable)?;
        if let Some(summary) = record_failure(explicit_target.as_ref()) {
            signin_throttle::record_throttled_event(&state.pool, &summary).await;
        }
        return Err(unauthorized());
    };

    let matched_target = MemberTarget {
        workspace_id,
        member_id,
    };

    // If the caller named a different member, refuse without consuming the code and attribute
    // the failure to the claimed target.
    if let Some(claimed) = explicit_target.as_ref()
        && claimed != &matched_target
    {
        transaction
            .rollback()
            .await
            .map_err(errors::database_unavailable)?;
        if let Some(summary) = record_failure(Some(claimed)) {
            signin_throttle::record_throttled_event(&state.pool, &summary).await;
        }
        return Err(unauthorized());
    }

    // Check the per-member limit before consuming a valid code (or rejecting an expired one),
    // so a legitimate code still works once the throttle window expires.
    if let Some(throttle) = throttle.as_ref()
        && let Some(retry_after) = throttle.check_member(&matched_target)
    {
        transaction
            .rollback()
            .await
            .map_err(errors::database_unavailable)?;
        return Err(ended::rate_limited_error(retry_after));
    }

    if !active {
        transaction
            .rollback()
            .await
            .map_err(errors::database_unavailable)?;
        if let Some(summary) = record_failure(Some(&matched_target)) {
            signin_throttle::record_throttled_event(&state.pool, &summary).await;
        }
        return Err(unauthorized());
    }

    let member = sqlx::query_as::<_, (String, String)>(
        "WITH consumed AS (
            DELETE FROM access_codes WHERE digest = $1 AND expires_at > statement_timestamp()
            RETURNING workspace_id, member_id
         )
         INSERT INTO sessions (digest, workspace_id, member_id)
         SELECT $2, workspace_id, member_id FROM consumed
         RETURNING workspace_id, member_id",
    )
    .bind(code.as_slice())
    .bind(digest.as_slice())
    .fetch_optional(&mut *transaction)
    .await
    .map_err(errors::database_unavailable)?;

    let Some(member) = member else {
        transaction
            .rollback()
            .await
            .map_err(errors::database_unavailable)?;
        if let Some(summary) = record_failure(Some(&matched_target)) {
            signin_throttle::record_throttled_event(&state.pool, &summary).await;
        }
        return Err(unauthorized());
    };

    if let Some(explanation) = ended::explanation(&mut transaction, &member.0, &member.1)
        .await
        .map_err(errors::database_unavailable)?
    {
        transaction
            .rollback()
            .await
            .map_err(errors::database_unavailable)?;
        if let Some(summary) = record_failure(Some(&matched_target)) {
            signin_throttle::record_throttled_event(&state.pool, &summary).await;
        }
        return Err(ended::access_ended_error(explanation));
    }
    if let Some(previous) = state.access.session_digest(&headers) {
        end_session(&mut transaction, &previous)
            .await
            .map_err(errors::database_unavailable)?;
    }
    event(&mut transaction, &member.0, &member.1, "signed_in", None)
        .await
        .map_err(errors::database_unavailable)?;
    // After the previous session has ended with its own record, and under the membership
    // lock, the same order as a role change or a deactivation of this member.
    oidc_store::purge_expired_member_credentials(&mut transaction, &member.0, &member.1)
        .await
        .map_err(errors::database_unavailable)?;
    transaction
        .commit()
        .await
        .map_err(errors::database_unavailable)?;

    if let Some(throttle) = throttle.as_ref() {
        throttle.clear_member(&matched_target);
    }

    Ok((
        StatusCode::NO_CONTENT,
        state.access.cookie(&token, SESSION_MAX_AGE_SECONDS),
    ))
}

#[utoipa::path(
    delete,
    path = "/api/session",
    responses(
        (status = 204, description = "Session ended"),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Sessions are unavailable in demo mode", body = ApiError),
        (status = 500, description = "Session could not be ended", body = ApiError)
    )
)]
pub async fn sign_out(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<(StatusCode, [(header::HeaderName, HeaderValue); 1]), AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    if let Some(digest) = state.access.session_digest(&headers) {
        let mut transaction = state
            .pool
            .begin()
            .await
            .map_err(errors::database_unavailable)?;
        end_session(&mut transaction, &digest)
            .await
            .map_err(errors::database_unavailable)?;
        transaction
            .commit()
            .await
            .map_err(errors::database_unavailable)?;
    }
    Ok((StatusCode::NO_CONTENT, state.access.cookie("", 0)))
}

#[derive(Debug)]
pub enum SessionError {
    Token,
    Database(sqlx::Error),
}

impl From<sqlx::Error> for SessionError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Token => "could not generate a session token",
            Self::Database(_) => "could not open a session",
        })
    }
}

impl std::error::Error for SessionError {}

/// Opens a preview session for an existing member and returns its bearer token.
/// Returns `None` when the member does not exist.
pub async fn open_preview_session(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<Option<String>, SessionError> {
    let token = random_token().map_err(|_| SessionError::Token)?;
    let digest = digest_token(&token).ok_or(SessionError::Token)?;
    let opened = sqlx::query(
        "INSERT INTO sessions (digest, workspace_id, member_id)
         SELECT $1, workspace_id, member_id FROM workspace_members
         WHERE workspace_id = $2 AND member_id = $3",
    )
    .bind(digest.as_slice())
    .bind(workspace)
    .bind(member)
    .execute(connection)
    .await?;
    Ok((opened.rows_affected() == 1).then_some(token))
}

/// Ends a session and returns the workspace and member it belonged to.
pub async fn end_session(
    connection: &mut PgConnection,
    digest: &[u8; 32],
) -> Result<Option<(String, String)>, sqlx::Error> {
    let ended = sqlx::query_as::<_, (String, String)>(
        "DELETE FROM sessions WHERE digest = $1 RETURNING workspace_id, member_id",
    )
    .bind(digest.as_slice())
    .fetch_optional(&mut *connection)
    .await?;
    if let Some((workspace, member)) = &ended {
        event(connection, workspace, member, "signed_out", None).await?;
    }
    Ok(ended)
}

pub async fn grant(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    role: Role,
    check: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    if check.is_some() && role != Role::Reviewer {
        return Err(io::Error::other("only reviewers can receive a check grant").into());
    }
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(workspace)
        .execute(&mut *connection)
        .await?;
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, member_id, role) VALUES ($1, $2, $3)
         ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .bind(member)
    .bind(role)
    .execute(&mut *connection)
    .await?;
    let current = sqlx::query_scalar::<_, Role>(
        "SELECT role FROM workspace_members WHERE workspace_id = $1 AND member_id = $2 FOR UPDATE",
    )
    .bind(workspace)
    .bind(member)
    .fetch_optional(&mut *connection)
    .await?;
    if current != Some(role) {
        return Err(
            io::Error::other("existing membership has a different role; revoke it first").into(),
        );
    }
    if let Some(check_id) = check {
        sqlx::query(
            "INSERT INTO review_grants (workspace_id, member_id, check_id)
             VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(workspace)
        .bind(member)
        .bind(check_id)
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

/// Membership changes lock the workspace row first, then membership rows. Every path that
/// adds, demotes or removes a member takes this lock, so the last-operator rule is checked
/// against a count no concurrent transaction can change.
pub async fn lock_workspace(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT 1 FROM workspaces WHERE id = $1 FOR NO KEY UPDATE")
        .bind(workspace)
        .execute(connection)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_uses_a_host_only_secure_cookie() {
        let policy = AccessPolicy::new("https://evidence.example", false, false).unwrap();
        let [(_, cookie)] = policy.cookie("value", 60);
        assert_eq!(
            cookie.to_str().unwrap(),
            "__Host-oc_session=value; Path=/; Max-Age=60; HttpOnly; SameSite=Strict; Secure"
        );
        assert!(cookie.is_sensitive());

        let mut headers = HeaderMap::new();
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evidence.example"),
        );
        assert!(policy.require_origin(&headers).is_ok());
        headers.append(
            header::ORIGIN,
            HeaderValue::from_static("https://evidence.example"),
        );
        assert!(policy.require_origin(&headers).is_err());
    }

    #[test]
    fn insecure_origins_and_unseeded_public_demos_are_rejected() {
        assert!(AccessPolicy::new("http://evidence.example", false, false).is_err());
        assert!(AccessPolicy::new("https://evidence.example/path", false, false).is_err());
        assert!(AccessPolicy::new("https://evidence.example", true, true).is_err());
        assert!(AccessPolicy::new("http://127.0.0.1:3000", false, true).is_err());
        assert!(AccessPolicy::new("http://127.0.0.1:3000", true, true).is_ok());
    }

    #[test]
    fn risk_read_scope_limits_non_managers_to_owned_risks_and_refuses_external_roles() {
        let manager = Member::new("ws", "mgr", Role::Operator, &[Preset::ComplianceManager]);
        assert_eq!(manager.risk_read_scope().unwrap(), RiskReadScope::Workspace);
        assert!(manager.has_approval());
        assert!(manager.reads_workspace_vendors());
        assert!(!manager.exception_approval_scope());

        let approver = Member::new("ws", "apr", Role::Operator, &[Preset::Approver]);
        assert_eq!(
            approver.risk_read_scope().unwrap(),
            RiskReadScope::OwnedOrAcceptance("apr")
        );
        assert!(approver.has_approval());
        assert!(approver.reads_workspace_vendors());
        assert!(approver.exception_approval_scope());
        assert!(!approver.is_operator());

        for (member_id, preset) in [
            ("owner", Preset::ControlOwner),
            ("contrib", Preset::Contributor),
            ("admin", Preset::Administrator),
        ] {
            let member = Member::new("ws", member_id, Role::Operator, &[preset]);
            assert_eq!(
                member.risk_read_scope().unwrap(),
                RiskReadScope::Owned(member_id)
            );
            assert!(!member.has_approval());
            assert!(!member.exception_approval_scope());
        }

        for role in [Role::Reviewer, Role::Tester, Role::Participant] {
            let external = Member::new("ws", "ext", role, &[]);
            assert!(external.risk_read_scope().is_err());
            assert!(!external.has_approval());
            assert!(!external.reads_workspace_vendors());
            assert!(!external.exception_approval_scope());
        }
    }
}
