use axum::{Json, extract::State, http::HeaderMap};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    capabilities::{self, Capability, Grant, Preset, Reach},
    errors,
    route_guard::{self, Admission},
};
use ended::AccessEndedRefusal;

pub mod ended;
mod guard;
mod policy;
mod sessions;

pub use guard::*;
pub use policy::*;
pub use sessions::*;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "lowercase")]
#[sqlx(type_name = "workspace_role", rename_all = "lowercase")]
pub enum Role {
    Operator,
    Reviewer,
    Tester,
    Participant,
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

pub(super) fn unauthorized() -> AppError {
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

/// The member's role is admitted by the route being served, and the member belongs to a private
/// workspace. A role the route does not admit is refused with `route_guard::WRONG_ROLE`.
pub(super) fn admitted(member: &Member, admission: Admission) -> Result<(), AppError> {
    if member.workspace_id == DEMO_WORKSPACE {
        return Err(errors::not_found());
    }
    if !admission.admits.admits(member) {
        return Err(route_guard::wrong_role_error());
    }
    Ok(())
}

pub(super) fn undeclared() -> AppError {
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

pub(super) async fn transaction_member(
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
    sessions::refuse_ended_access(&mut connection, &member.workspace_id, &member.member_id).await?;
    Ok(Json(member))
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderValue, header};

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
}
