use axum::{Json, extract::State, http::HeaderMap};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    capabilities::{self, Capability, Grant, Preset, Reach},
    config::DueSoonWindow,
    due_soon, errors,
    route_guard::{self, Admission},
};
use ended::AccessEndedRefusal;

pub mod assistant;
pub mod ended;
mod guard;
mod policy;
pub mod saml;
mod sessions;
#[cfg(test)]
mod tests;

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
    pub custom_role_name: Option<String>,
    custom_grants: Option<sqlx::types::Json<Vec<Grant>>>,
    /// What the member is called: their display name, else their contact email. `None` when the
    /// member has neither, and for a member read without a session.
    #[sqlx(default)]
    pub display_name: Option<String>,
    /// What the workspace is called. `None` until an administrator sets it.
    #[sqlx(default)]
    pub workspace_name: Option<String>,
    #[sqlx(default)]
    pub embedded_origin: Option<String>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    custom_role_name: Option<&'a str>,
    /// What the presets and optional custom role grant, each capability at its widest reach. Left out for an external
    /// member.
    #[schema(required = false)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    capabilities: Vec<Grant>,
    /// The member's display name, else their contact email; left out when they have neither.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    display_name: Option<&'a str>,
    /// The workspace's display name; left out until an administrator sets it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    workspace_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    embedded_origin: Option<&'a str>,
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
            custom_grants: None,
            custom_role_name: None,
            display_name: None,
            workspace_name: None,
            embedded_origin: None,
        }
    }

    fn view(&self) -> MemberView<'_> {
        MemberView {
            workspace_id: &self.workspace_id,
            member_id: &self.member_id,
            role: self.role,
            presets: &self.presets,
            custom_role_name: self.custom_role_name.as_deref(),
            capabilities: self.capabilities(),
            display_name: self.display_name.as_deref(),
            workspace_name: self.workspace_name.as_deref(),
            embedded_origin: self.embedded_origin.as_deref(),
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

    /// A member of the organisation itself, whatever they may do: not an outside auditor, a tester
    /// or a participant. It says nothing about what they may read.
    pub fn is_internal(&self) -> bool {
        self.role == Role::Operator
    }

    /// How far the member's combined permissions reach with `capability`; `None` for an external member.
    pub fn reach(&self, capability: Capability) -> Option<Reach> {
        if self.role == Role::Operator {
            let custom = self
                .custom_grants
                .as_deref()
                .into_iter()
                .flatten()
                .filter(|g| g.capability == capability && known_grant(g))
                .map(|g| g.reach)
                .max();
            capabilities::reach(&self.presets, capability).max(custom)
        } else {
            None
        }
    }

    /// Every capability the member holds, at its widest reach.
    pub fn capabilities(&self) -> Vec<Grant> {
        capabilities::CAPABILITIES
            .into_iter()
            .filter_map(|capability| {
                self.reach(capability)
                    .map(|reach| Grant { capability, reach })
            })
            .collect()
    }

    /// Check both definition and assignment against the current actor, including reach.
    pub fn may_delegate(&self, grants: &[Grant]) -> bool {
        self.has_workspace_administration()
            && !grants.is_empty()
            && grants.iter().enumerate().all(|(i, grant)| {
                known_grant(grant)
                    && self.reach(grant.capability) >= Some(grant.reach)
                    && !grants[..i]
                        .iter()
                        .any(|other| other.capability == grant.capability)
            })
    }

    /// Whether the member has the Administrator preset itself, not a custom role that grants as much.
    pub fn has_administrator_preset(&self) -> bool {
        self.is_internal() && self.presets.contains(&Preset::Administrator)
    }

    /// Whether this administrator may manage `other`, or give somebody what `other` holds: only
    /// what they hold themselves. The Administrator preset is free to give out every role, so
    /// only its holders manage or make another holder, whatever a custom role adds up to.
    pub fn may_manage(&self, other: &Member) -> bool {
        if self.has_administrator_preset() {
            return true;
        }
        let held = other.capabilities();
        !other.has_administrator_preset() && (held.is_empty() || self.may_delegate(&held))
    }

    /// Whether this member may make a sign-in link for `other`: an administrator for a member they
    /// may manage, a program manager for a reviewer.
    pub fn may_make_link_for(&self, other: &Member) -> bool {
        (self.has_workspace_administration() && self.may_manage(other))
            || (other.role == Role::Reviewer && route_guard::MANAGE_PROGRAM.admits(self))
    }

    /// The presets this administrator may give, as [`Self::may_manage`] compares them.
    pub fn givable_presets(&self) -> Vec<Preset> {
        capabilities::PRESETS
            .into_iter()
            .filter(|preset| {
                self.may_manage(&Member::new(
                    &self.workspace_id,
                    &self.member_id,
                    Role::Operator,
                    &[*preset],
                ))
            })
            .collect()
    }

    /// The member's own ID when their contribution reaches only their assigned work, or only
    /// the controls they own: the narrow scope of a contribution route. `None` when it reaches
    /// the whole workspace.
    pub fn contribution_scope(&self) -> Option<&str> {
        (self.reach(Capability::Contribution) != Some(Reach::Workspace))
            .then_some(self.member_id.as_str())
    }

    /// The member's own ID when they do not manage the program: of its follow-ups and treatment plan
    /// items they read and finish only the ones they own. `None` when they manage all of them.
    pub fn program_work_scope(&self) -> Option<&str> {
        (self.reach(Capability::ProgramManagement) != Some(Reach::Workspace))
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

    /// Manages workspace members, connectors, and the workspace activity log.
    pub fn has_workspace_administration(&self) -> bool {
        self.reach(Capability::WorkspaceAdministration) == Some(Reach::Workspace)
    }

    /// Reads every access review and the documents made from them: program management.
    pub fn reads_access_reviews(&self) -> bool {
        self.reach(Capability::ProgramManagement) == Some(Reach::Workspace)
    }

    /// Reads uploaded evidence documents and versions across the workspace, except those made from
    /// an access review ([`Self::reads_access_reviews`]).
    pub fn reads_uploaded_documents(&self) -> bool {
        self.reach(Capability::Contribution)
            .is_some_and(|reach| reach >= Reach::OwnControls)
    }

    /// Sees what a document linked to any record is called. Program management alone opens every
    /// record that links documents, but no document. An approver also sees the names on the records
    /// approval opens (`document_access::NamesDocuments::APPROVAL_OPENS`).
    pub fn sees_document_names(&self) -> bool {
        self.reads_uploaded_documents()
            || self.reach(Capability::ProgramManagement) != Some(Reach::Workspace)
    }

    /// Reads all connector check receipts across the workspace.
    pub fn reads_workspace_checks(&self) -> bool {
        self.is_operator()
    }

    /// Reads workspace member records, directory accounts, HR rosters, and people imports.
    pub fn reads_people_records(&self) -> bool {
        self.has_workspace_administration()
    }

    /// Reads the workspace activity log.
    pub fn reads_activity_log(&self) -> bool {
        self.has_workspace_administration()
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

fn known_grant(grant: &Grant) -> bool {
    capabilities::MATRIX
        .iter()
        .any(|(_, row)| row.contains(grant))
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
    let member = match assistant::current() {
        Some(assistant) => assistant::member(connection, &assistant).await?,
        None if crate::api_tokens::delegated() => {
            Some(crate::api_tokens::delegated_member(connection).await?)
        }
        None => session_holder(connection, policy, headers).await?,
    };
    if let Some(member) = &member {
        crate::platform::require_active(connection, &member.workspace_id).await?;
    }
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
    // The privacy upgrade reads ordinary sessions before 0504 adds the embedding
    // columns. Only the embedded path may name those columns directly. Both paths
    // check the cookie binding and sign-in policy in the same membership snapshot.
    macro_rules! session_sql {
        ($origin:literal, $binding:literal) => {
            concat!(
                "SELECT m.*, ",
                crate::profile_display_name_sql!("p"),
                " AS display_name, w.display_name AS workspace_name, ",
                $origin,
                " AS embedded_origin
         FROM sessions s
         JOIN effective_workspace_members m USING (workspace_id, member_id)
         LEFT JOIN workspace_member_profiles p
           ON p.workspace_id = m.workspace_id AND p.member_id = m.member_id
         JOIN workspaces w ON w.id = m.workspace_id
         LEFT JOIN workspace_saml saml ON saml.workspace_id=m.workspace_id
         WHERE s.digest = $1
           AND s.expires_at > statement_timestamp()
           AND EXISTS (SELECT 1 FROM workspace_lifecycle l WHERE l.workspace_id = s.workspace_id AND l.suspended_at IS NULL)
           AND (
               (s.authentication_method = 'oidc' AND s.identity_issuer = $2 AND s.identity_acr = $3
                AND s.oidc_generation = $4 AND EXISTS (
                    SELECT 1 FROM oidc_session_policy WHERE fingerprint IS NOT NULL AND generation = $4
                ))
               OR ($2::text IS NULL AND s.authentication_method = 'saml' AND EXISTS (
                    SELECT 1 FROM oidc_session_policy pcy
                    WHERE pcy.id AND pcy.fingerprint IS NULL
                      AND s.saml_revision = saml.revision || ':' || pcy.generation::text
                ))
               OR ($2::text IS NULL AND s.authentication_method = 'preview'
                   AND NOT EXISTS (SELECT 1 FROM oidc_session_policy WHERE fingerprint IS NOT NULL)
                   AND (saml.enforced IS NOT TRUE OR (saml.recovery_member=m.member_id
                        AND 'administrator' = ANY(m.presets))
                        OR NOT saml_domain_matches(p.contact_email,saml.domains)))
           ) AND ",
                $binding
            )
        };
    }
    let sql = if policy.uses_embed_cookie(headers) {
        session_sql!(
            "s.embedded_origin",
            "s.embedded_origin = ANY(w.frame_origins)
             AND EXISTS (SELECT 1 FROM api_tokens t WHERE t.workspace_id=s.workspace_id
               AND t.id=s.embedded_token_id AND t.revoked_at IS NULL
               AND t.expires_at>statement_timestamp() AND 'embed_sign_in'=ANY(t.scopes))"
        )
    } else {
        // A missing column and a direct session both have no origin. An embedded
        // session presented under the ordinary cookie name must still be rejected.
        session_sql!("NULL::text", "to_jsonb(s)->>'embedded_origin' IS NULL")
    };
    sqlx::query_as(sql)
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
fn admitted(member: &Member, admission: Admission) -> Result<(), AppError> {
    if member.workspace_id == DEMO_WORKSPACE {
        return Err(errors::not_found());
    }
    if (admission.direct_only && member.embedded_origin.is_some())
        || !admission.admits.admits(member)
    {
        return Err(route_guard::wrong_role_error());
    }
    Ok(())
}

fn undeclared() -> AppError {
    tracing::error!("A handler asked for access outside a declared route");
    AppError::internal(ErrorCode::AccessUnavailable)
}

/// The check `route_guard` applies before a handler runs: private mode, the request origin of a
/// write (an AI assistant's change has no browser and no origin), a current session under the
/// sign-in policy, and the route's roles. Answers the due-soon window of the member's workspace,
/// where `server_window` is the server's.
pub(crate) async fn admit(
    state: &AppState,
    headers: &HeaderMap,
    admission: Admission,
    server_window: Option<DueSoonWindow>,
) -> Result<Option<DueSoonWindow>, AppError> {
    state.access.require_private_mode()?;
    assistant::refuse_write(admission.write)?;
    if admission.write && !assistant::is_change() {
        state.access.require_origin(headers)?;
    }
    let mut connection = crate::connection_wait::acquire(&state.pool)
        .await
        .map_err(errors::database_unavailable)?;
    let member = session_member(&mut connection, &state.access, headers)
        .await?
        .ok_or_else(unauthorized)?;
    if !admission.record_refusal || member.workspace_id == DEMO_WORKSPACE {
        admitted(&member, admission)?;
    }
    due_soon::window(&mut connection, &member.workspace_id, server_window)
        .await
        .map_err(errors::database_unavailable)
}

/// Resolve the tenant through the same live membership and sign-in checks as the API.
pub(crate) async fn embedded_frame_origins(
    state: &AppState,
    headers: &HeaderMap,
) -> Option<Vec<String>> {
    let mut conn = state.pool.acquire().await.ok()?;
    let member = session_member(&mut conn, &state.access, headers)
        .await
        .ok()??;
    Some(vec![member.embedded_origin?])
}

/// The workspace and member of a current session, read as the guard reads it, for a layer that
/// keeps answers per member (`read_only_cache`). `None` when the session cannot be read: the
/// request then goes on to its route, which answers it as it always does.
pub async fn session_owner(state: &AppState, headers: &HeaderMap) -> Option<(String, String)> {
    let mut connection = state.pool.acquire().await.ok()?;
    let member = session_member(&mut connection, &state.access, headers)
        .await
        .ok()??;
    Some((member.workspace_id, member.member_id))
}

async fn transaction_member(
    tx: &mut PgConnection,
    state: &AppState,
    headers: &HeaderMap,
    admission: Admission,
) -> Result<Member, AppError> {
    assistant::refuse_write(admission.write)?;
    let member = session_member(tx, &state.access, headers)
        .await?
        .ok_or_else(unauthorized)?;
    if admission.write {
        require_current_sign_in(tx, &state.access).await?;
    }
    assistant::mark_change(tx).await?;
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

/// Bind personal actions to the browser session admitted by guard, never a delegated principal.
pub fn personal_session(state: &AppState, headers: &HeaderMap) -> Result<String, AppError> {
    if assistant::current().is_some() || crate::api_tokens::delegated() {
        return Err(route_guard::wrong_role_error());
    }
    state
        .access
        .session_digest(headers)
        .map(|digest| crate::canonical_json::sha256_hex(&digest))
        .ok_or_else(unauthorized)
}

#[cfg(test)]
mod custom_role_tests {
    use super::*;

    const OWN: Grant = Grant {
        capability: Capability::Contribution,
        reach: Reach::OwnControls,
    };
    const ALL: Grant = Grant {
        capability: Capability::Contribution,
        reach: Reach::Workspace,
    };

    #[test]
    fn delegation_requires_administration_and_the_requested_reach() {
        let mut admin = Member::new(
            "w",
            "a",
            Role::Operator,
            &[Preset::Administrator, Preset::ControlOwner],
        );
        assert!(admin.may_delegate(&[OWN]));
        assert!(!admin.may_delegate(&[ALL]));
        assert!(!admin.may_delegate(&[]));
        assert!(!admin.may_delegate(&[OWN, OWN]));
        assert!(!admin.may_delegate(&[Grant {
            capability: Capability::LegalHold,
            reach: Reach::AssignedWork
        }]));
        admin.presets = vec![Preset::ComplianceManager];
        assert!(!admin.may_delegate(&[OWN]));
    }

    #[test]
    fn guard_and_session_use_widest_reach_and_revoke_immediately() {
        let mut member = Member::new("w", "m", Role::Operator, &[Preset::Contributor]);
        assert!(!route_guard::OWN_CONTROLS.admits(&member));
        member.custom_grants = Some(sqlx::types::Json(vec![OWN]));
        assert!(route_guard::OWN_CONTROLS.admits(&member));
        assert!(!route_guard::ADMINISTER_AND_OWN_CONTROLS.admits(&member));
        assert!(!route_guard::APPROVE.admits(&member));
        assert_eq!(member.view().capabilities, vec![OWN]);
        member.custom_grants = None;
        assert!(!route_guard::OWN_CONTROLS.admits(&member));
        assert!(route_guard::ASSIGNED_WORK.admits(&member));
    }

    #[test]
    fn external_members_and_invalid_matrix_cells_fail_closed() {
        let mut member = Member::new("w", "m", Role::Reviewer, &[]);
        member.custom_grants = Some(sqlx::types::Json(vec![ALL]));
        assert!(member.capabilities().is_empty());
        assert!(!route_guard::ASSIGNED_WORK.admits(&member));
        let mut internal = Member::new("w", "m", Role::Operator, &[Preset::Contributor]);
        internal.custom_grants = Some(sqlx::types::Json(vec![Grant {
            capability: Capability::ProgramManagement,
            reach: Reach::OwnControls,
        }]));
        assert!(!internal.is_operator());
        assert!(!route_guard::MANAGE_PROGRAM.admits(&internal));
    }
}
