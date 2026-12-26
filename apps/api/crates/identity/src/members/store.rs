use std::collections::HashSet;

use chrono::{DateTime, Utc};
use sqlx::PgConnection;

use super::types::{
    MemberError, MemberRow, MemberStandingTotals, NewMember, SignInSetup, base_member_id,
    member_id_search_prefix, suffixed_member_id,
};
use crate::{
    AppError, ErrorCode,
    access::{self, Member, Role},
    capabilities::Preset,
    errors,
    my_name::managed_by_directory,
    oidc_store,
    password_sign_in::is_sign_in_email_shared,
    password_sign_in::saml_only,
    people::profile_display_name_sql,
    roles,
};

pub use crate::access::lock_workspace;

pub struct IssuedCode {
    pub code: String,
    pub expires_at: DateTime<Utc>,
}

/// Minutes a sign-in code lasts for a member who has signed in before, and for the codes the
/// `issue-access` command prints on the deployment host.
pub const SIGN_IN_CODE_MINUTES: i32 = 15;
/// Minutes an invitation lasts: a code issued in the app to a member who has never signed in.
/// The person often reads it later, so it lasts seven days; it still works once.
pub const INVITATION_CODE_MINUTES: i32 = 7 * 24 * 60;

/// How long a new sign-in code lasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeLifetime {
    SignIn,
    Invitation,
}

impl CodeLifetime {
    const fn minutes(self) -> i32 {
        match self {
            Self::SignIn => SIGN_IN_CODE_MINUTES,
            Self::Invitation => INVITATION_CODE_MINUTES,
        }
    }

    /// An invitation for a member who has never signed in, otherwise a sign-in code.
    pub async fn for_member(
        connection: &mut PgConnection,
        workspace: &str,
        member: &str,
    ) -> Result<Self, sqlx::Error> {
        let signed_in: bool = sqlx::query_scalar(
            "SELECT first_signed_in_at IS NOT NULL FROM workspace_members
             WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(workspace)
        .bind(member)
        .fetch_optional(connection)
        .await?
        .unwrap_or(false);
        Ok(if signed_in {
            Self::SignIn
        } else {
            Self::Invitation
        })
    }
}

struct Event<'a> {
    workspace: &'a str,
    member: &'a str,
    kind: &'a str,
    actor: Option<&'a str>,
    check: Option<&'a str>,
    previous_role: Option<Role>,
    role: Option<Role>,
    previous_presets: Option<&'a [Preset]>,
    presets: Option<&'a [Preset]>,
}

async fn record(connection: &mut PgConnection, event: Event<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO access_events
             (workspace_id, member_id, kind, check_id, actor_member_id, previous_role, role,
              previous_presets, presets, api_token_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9,
                 NULLIF(current_setting('app.scim_token', true), '')::bigint)",
    )
    .bind(event.workspace)
    .bind(event.member)
    .bind(event.kind)
    .bind(event.check)
    .bind(event.actor)
    .bind(event.previous_role)
    .bind(event.role)
    .bind(event.previous_presets)
    .bind(event.presets)
    .execute(connection)
    .await?;
    Ok(())
}

pub(crate) async fn locked_role(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<Role, MemberError> {
    sqlx::query_scalar(
        "SELECT role FROM workspace_members WHERE workspace_id = $1 AND member_id = $2 FOR UPDATE",
    )
    .bind(workspace)
    .bind(member)
    .fetch_optional(connection)
    .await?
    .ok_or(MemberError::NotFound)
}

/// The role and presets of a member, holding the membership row until the transaction ends.
async fn locked_membership(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<(Role, Vec<Preset>), MemberError> {
    sqlx::query_as(
        "SELECT role, presets FROM workspace_members
         WHERE workspace_id = $1 AND member_id = $2 FOR UPDATE",
    )
    .bind(workspace)
    .bind(member)
    .fetch_optional(connection)
    .await?
    .ok_or(MemberError::NotFound)
}

/// Refuses a change that would leave the workspace without an administrator: an internal
/// member who holds the Administrator preset. Call after `lock_workspace` in the same
/// transaction.
async fn keep_an_administrator(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<(), MemberError> {
    let others: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM workspace_members
             WHERE workspace_id = $1 AND role = 'operator' AND member_id <> $2
               AND 'administrator' = ANY(presets)
         ) AND NOT EXISTS (
             SELECT 1 FROM workspace_saml WHERE workspace_id=$1 AND recovery_member=$2
         )",
    )
    .bind(workspace)
    .bind(member)
    .fetch_one(connection)
    .await?;
    if others {
        Ok(())
    } else {
        Err(MemberError::LastOperator)
    }
}

fn administers(role: Role, presets: &[Preset]) -> bool {
    role == Role::Operator && presets.contains(&Preset::Administrator)
}

/// Replaces any pending sign-in code of an existing member with a new one-time code.
/// Only the digest is stored; the code is returned once to the caller.
pub async fn issue_code(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    actor: Option<&str>,
    check: Option<&str>,
    lifetime: CodeLifetime,
) -> Result<IssuedCode, MemberError> {
    if !oidc_store::require_preview_policy(connection).await? {
        return Err(MemberError::SignInMethodUnavailable);
    }
    locked_role(connection, workspace, member).await?;
    let code = access::random_token().map_err(|_| MemberError::Entropy)?;
    let digest = access::digest_token(&code).ok_or(MemberError::Entropy)?;
    sqlx::query("DELETE FROM access_codes WHERE workspace_id = $1 AND member_id = $2")
        .bind(workspace)
        .bind(member)
        .execute(&mut *connection)
        .await?;
    let expires_at = sqlx::query_scalar(
        "INSERT INTO access_codes (digest, workspace_id, member_id, expires_at)
         VALUES ($1, $2, $3, statement_timestamp() + make_interval(mins => $4))
         RETURNING expires_at",
    )
    .bind(digest.as_slice())
    .bind(workspace)
    .bind(member)
    .bind(lifetime.minutes())
    .fetch_one(&mut *connection)
    .await?;
    record(
        connection,
        Event {
            workspace,
            member,
            kind: "access_issued",
            actor,
            check,
            previous_role: None,
            role: None,
            previous_presets: None,
            presets: None,
        },
    )
    .await?;
    Ok(IssuedCode { code, expires_at })
}

/// Answers a repeated add or reissue. The first response's code is stored only as a digest,
/// so it cannot be returned again: while the member's code is still unused it is replaced by
/// a new one, and once it was used there is nothing to return. The caller first checks that the
/// actor may act for the member.
pub async fn replace_unused_code(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    actor: &str,
) -> Result<Option<IssuedCode>, MemberError> {
    let invitation: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM identity_invitations WHERE workspace_id = $1 AND member_id = $2
         )",
    )
    .bind(workspace)
    .bind(member)
    .fetch_one(&mut *connection)
    .await?;
    if invitation {
        return issue_identity_invitation(connection, workspace, member, actor)
            .await
            .map(Some);
    }
    let unused: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM access_codes WHERE workspace_id = $1 AND member_id = $2)",
    )
    .bind(workspace)
    .bind(member)
    .fetch_one(&mut *connection)
    .await?;
    if !unused {
        return Ok(None);
    }
    let lifetime = CodeLifetime::for_member(connection, workspace, member).await?;
    issue_code(connection, workspace, member, Some(actor), None, lifetime)
        .await
        .map(Some)
}

/// Ends the unused sign-in links of `member` after their role, presets or custom role changed. A
/// link stays while whoever made it may still make one for the member as they are now
/// ([`link_stands`]), so an invitation keeps working while an administrator sets up the person
/// they just invited.
pub async fn end_outgrown_links(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<(), sqlx::Error> {
    // An embedded sign-in was allowed by a comparison with the rights the member had then.
    sqlx::query("DELETE FROM embed_links WHERE workspace_id = $1 AND member_id = $2")
        .bind(workspace)
        .bind(member)
        .execute(&mut *connection)
        .await?;
    end_unless_standing(connection, workspace, member).await
}

/// Ends the unused sign-in links `issuer` made for others, after their own role, presets or custom
/// role changed or their membership ended. The ones they may still make stay.
pub async fn end_links_made_by(
    connection: &mut PgConnection,
    workspace: &str,
    issuer: &str,
) -> Result<(), sqlx::Error> {
    let made_for: Vec<String> = sqlx::query_scalar(
        "SELECT open.member_id FROM (
             SELECT member_id FROM access_codes WHERE workspace_id = $1
             UNION SELECT member_id FROM identity_invitations WHERE workspace_id = $1) open
         WHERE open.member_id <> $2 AND $2 = (
             SELECT actor_member_id FROM access_events e
             WHERE e.workspace_id = $1 AND e.member_id = open.member_id AND e.kind = 'access_issued'
             ORDER BY e.id DESC LIMIT 1)
         ORDER BY open.member_id",
    )
    .bind(workspace)
    .bind(issuer)
    .fetch_all(&mut *connection)
    .await?;
    for member in made_for {
        end_unless_standing(connection, workspace, &member).await?;
    }
    Ok(())
}

/// Who made the member's latest sign-in link: a member, or `Some(None)` for a command on the server.
pub async fn link_made_by(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<Option<Option<String>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT actor_member_id FROM access_events
         WHERE workspace_id = $1 AND member_id = $2 AND kind = 'access_issued'
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(member)
    .fetch_optional(connection)
    .await
}

/// Whether whoever made the member's latest link may still make one, as both are now
/// ([`Member::may_make_link_for`]). A command on the server may make one for anyone.
async fn link_stands(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<bool, sqlx::Error> {
    let issuer = match link_made_by(connection, workspace, member).await? {
        Some(Some(issuer)) if issuer != member => issuer,
        Some(None) => return Ok(true),
        Some(Some(_)) | None => return Ok(false),
    };
    let people: Vec<Member> = sqlx::query_as(
        "SELECT * FROM effective_workspace_members WHERE workspace_id = $1 AND member_id IN ($2, $3)",
    )
    .bind(workspace)
    .bind(member)
    .bind(&issuer)
    .fetch_all(connection)
    .await?;
    let find = |id: &str| people.iter().find(|person| person.member_id == id);
    Ok(find(&issuer)
        .zip(find(member))
        .is_some_and(|(issuer, member)| issuer.may_make_link_for(member)))
}

async fn end_unless_standing(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<(), sqlx::Error> {
    if link_stands(connection, workspace, member).await? {
        return Ok(());
    }
    for ended in [
        "DELETE FROM access_codes WHERE workspace_id = $1 AND member_id = $2",
        "DELETE FROM identity_invitations WHERE workspace_id = $1 AND member_id = $2",
    ] {
        sqlx::query(ended)
            .bind(workspace)
            .bind(member)
            .execute(&mut *connection)
            .await?;
    }
    Ok(())
}

/// Issues an invitation to a member of a workspace that signs in through an identity provider
/// and has no linked identity yet. The first identity sign-in that presents its code links that
/// identity to the member. It replaces an earlier invitation of the member, works once and lasts
/// as long as an access-code invitation. Only its digest is stored; the code is returned once.
pub async fn issue_identity_invitation(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    actor: &str,
) -> Result<IssuedCode, MemberError> {
    locked_role(connection, workspace, member).await?;
    let linked: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM oidc_identities WHERE workspace_id = $1 AND member_id = $2)",
    )
    .bind(workspace)
    .bind(member)
    .fetch_one(&mut *connection)
    .await?;
    if linked {
        return Err(MemberError::IdentityTaken);
    }
    let code = access::random_token().map_err(|_| MemberError::Entropy)?;
    let digest = access::digest_token(&code).ok_or(MemberError::Entropy)?;
    sqlx::query("DELETE FROM identity_invitations WHERE workspace_id = $1 AND member_id = $2")
        .bind(workspace)
        .bind(member)
        .execute(&mut *connection)
        .await?;
    let expires_at = sqlx::query_scalar(
        "INSERT INTO identity_invitations (digest, workspace_id, member_id, expires_at)
         VALUES ($1, $2, $3, statement_timestamp() + make_interval(mins => $4))
         RETURNING expires_at",
    )
    .bind(digest.as_slice())
    .bind(workspace)
    .bind(member)
    .bind(INVITATION_CODE_MINUTES)
    .fetch_one(&mut *connection)
    .await?;
    record(
        connection,
        Event {
            workspace,
            member,
            kind: "access_issued",
            actor: Some(actor),
            check: None,
            previous_role: None,
            role: None,
            previous_presets: None,
            presets: None,
        },
    )
    .await?;
    Ok(IssuedCode { code, expires_at })
}

/// The workspace a live identity invitation belongs to.
pub async fn invitation_workspace(
    connection: &mut PgConnection,
    digest: &[u8],
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT workspace_id FROM identity_invitations
         WHERE digest = $1 AND expires_at > statement_timestamp()",
    )
    .bind(digest)
    .fetch_optional(connection)
    .await
}

/// How an identity sign-in claims a member's invitation.
pub enum InvitationClaim<'a> {
    /// The digest of the code in the invitation link the sign-in started from.
    Code(&'a [u8]),
    /// The email address the provider verified, which must be the contact email of exactly one
    /// invited member. An email alone never grants access: the administrator's invitation does.
    VerifiedEmail(&'a str),
}

/// Links a provider identity that belongs to no member yet to the invited member it claims, ends
/// the invitation, and returns the member. `None` when no live invitation matches, more than one
/// invited member has that email, or the identity or the member is already linked.
pub async fn accept_identity_invitation(
    connection: &mut PgConnection,
    workspace: &str,
    issuer: &str,
    subject: &str,
    claim: InvitationClaim<'_>,
) -> Result<Option<String>, MemberError> {
    let candidates: Vec<String> = match claim {
        InvitationClaim::Code(digest) => {
            sqlx::query_scalar(
                "SELECT i.member_id FROM identity_invitations i
                 JOIN workspace_members m USING (workspace_id, member_id)
                 WHERE i.digest = $1 AND i.workspace_id = $2
                   AND i.expires_at > statement_timestamp()
                 FOR UPDATE OF m, i",
            )
            .bind(digest)
            .bind(workspace)
            .fetch_all(&mut *connection)
            .await?
        }
        InvitationClaim::VerifiedEmail(email) => {
            sqlx::query_scalar(
                "SELECT i.member_id FROM identity_invitations i
                 JOIN workspace_members m USING (workspace_id, member_id)
                 JOIN workspace_member_profiles p USING (workspace_id, member_id)
                 WHERE i.workspace_id = $1 AND i.expires_at > statement_timestamp()
                   AND lower(p.contact_email) = lower($2)
                 ORDER BY i.member_id
                 FOR UPDATE OF m, i",
            )
            .bind(workspace)
            .bind(email)
            .fetch_all(&mut *connection)
            .await?
        }
    };
    let [member] = candidates.as_slice() else {
        return Ok(None);
    };
    match link_identity(connection, workspace, member, issuer, subject, None, None).await {
        Ok(()) => Ok(Some(member.clone())),
        Err(MemberError::IdentityTaken) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Links an external identity to an existing member.
pub async fn link_identity(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    issuer: &str,
    subject: &str,
    actor: Option<&str>,
    check: Option<&str>,
) -> Result<(), MemberError> {
    locked_role(connection, workspace, member).await?;
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM oidc_identities
             WHERE workspace_id = $1 AND issuer = $2 AND (subject = $3 OR member_id = $4)
         )",
    )
    .bind(workspace)
    .bind(issuer)
    .bind(subject)
    .bind(member)
    .fetch_one(&mut *connection)
    .await?;
    if taken {
        return Err(MemberError::IdentityTaken);
    }
    oidc_store::link(connection, workspace, member, issuer, subject)
        .await
        .map_err(|error| match &error {
            // Another sign-in linked this identity a moment ago.
            sqlx::Error::Database(database) if database.is_unique_violation() => {
                MemberError::IdentityTaken
            }
            _ => MemberError::InputDatabase(error),
        })?;
    // A linked member needs no invitation, however the link was made.
    sqlx::query("DELETE FROM identity_invitations WHERE workspace_id = $1 AND member_id = $2")
        .bind(workspace)
        .bind(member)
        .execute(&mut *connection)
        .await?;
    record(
        connection,
        Event {
            workspace,
            member,
            kind: "oidc_identity_linked",
            actor,
            check,
            previous_role: None,
            role: None,
            previous_presets: None,
            presets: None,
        },
    )
    .await
    .map_err(Into::into)
}

/// Writes the profile of an active member and clears an earlier deactivation.
pub async fn save_profile(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    display_name: &str,
    contact_email: Option<&str>,
    actor: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO workspace_member_profiles
             (workspace_id, member_id, display_name, contact_email, created_by_member_id, created_at)
         VALUES ($1, $2, $3, $4, $5, statement_timestamp())
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET
             display_name = EXCLUDED.display_name, contact_email = EXCLUDED.contact_email,
             created_by_member_id = EXCLUDED.created_by_member_id,
             created_at = statement_timestamp(),
             deactivated_by_member_id = NULL, deactivated_at = NULL,
             retention_due_at = NULL, tombstoned_at = NULL",
    )
    .bind(workspace)
    .bind(member)
    .bind(display_name)
    .bind(contact_email)
    .bind(actor)
    .execute(connection)
    .await?;
    Ok(())
}

fn escape_like_prefix(prefix: &str) -> String {
    let mut pattern = String::with_capacity(prefix.len() + 1);
    for ch in prefix.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            pattern.push('\\');
        }
        pattern.push(ch);
    }
    pattern.push('%');
    pattern
}

/// Whether a member who has not been deactivated already has this contact email, in any letter
/// case: an invited member who has not signed in yet counts. `except` is a member whose own
/// address does not count: the one being changed.
pub(crate) async fn email_taken(
    connection: &mut PgConnection,
    workspace: &str,
    email: &str,
    except: Option<&str>,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM workspace_members m
             JOIN workspace_member_profiles p USING (workspace_id, member_id)
             WHERE m.workspace_id = $1 AND lower(btrim(p.contact_email)) = lower(btrim($2))
               AND m.member_id IS DISTINCT FROM $3
         )",
    )
    .bind(workspace)
    .bind(email)
    .bind(except)
    .fetch_one(connection)
    .await
}

/// Allocates the next free member ID for `workspace` inside the caller's workspace-locked
/// transaction. Checks both active memberships and historical member profiles so a generated ID
/// never collides with a deactivated member's attribution.
pub(crate) async fn allocate_member_id(
    connection: &mut PgConnection,
    workspace: &str,
    contact_email: Option<&str>,
    display_name: &str,
) -> Result<String, sqlx::Error> {
    let base = base_member_id(contact_email, display_name);
    let prefix = member_id_search_prefix(&base);
    let like_pattern = escape_like_prefix(&prefix);
    let taken: HashSet<String> = sqlx::query_scalar(
        "SELECT member_id FROM workspace_members
          WHERE workspace_id = $1 AND member_id LIKE $2 ESCAPE '\\'
         UNION
         SELECT member_id FROM workspace_member_profiles
          WHERE workspace_id = $1 AND member_id LIKE $2 ESCAPE '\\'",
    )
    .bind(workspace)
    .bind(&like_pattern)
    .fetch_all(connection)
    .await?
    .into_iter()
    .collect();
    if !taken.contains(&base) {
        return Ok(base);
    }
    for suffix in 2u64.. {
        let candidate = suffixed_member_id(&base, suffix);
        if !taken.contains(&candidate) {
            return Ok(candidate);
        }
    }
    unreachable!("u64 suffix space cannot be exhausted by finite database rows")
}

/// Adds a member with a profile, then sets up their sign-in method. A member ID that was
/// deactivated earlier can be added again; its earlier records keep their attribution.
pub async fn add(
    connection: &mut PgConnection,
    input: &NewMember,
    actor: &str,
    sign_in: SignInSetup<'_>,
) -> Result<Option<IssuedCode>, MemberError> {
    let workspace = input.workspace_id.as_str();
    let member = input.member_id.as_str();
    let presets: Vec<Preset> = sqlx::query_scalar(
        "INSERT INTO workspace_members (workspace_id, member_id, role, presets)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT DO NOTHING RETURNING presets",
    )
    .bind(workspace)
    .bind(member)
    .bind(input.role)
    .bind(&input.presets)
    .fetch_optional(&mut *connection)
    .await
    .map_err(MemberError::InputDatabase)?
    .ok_or(MemberError::MemberExists)?;
    save_profile(
        connection,
        workspace,
        member,
        &input.display_name,
        input.contact_email.as_deref(),
        Some(actor),
    )
    .await
    .map_err(MemberError::InputDatabase)?;
    record(
        connection,
        Event {
            workspace,
            member,
            kind: "member_added",
            actor: Some(actor),
            check: None,
            previous_role: None,
            role: Some(input.role),
            previous_presets: None,
            presets: Some(&presets),
        },
    )
    .await?;
    match sign_in {
        SignInSetup::Provisioned => Ok(None),
        SignInSetup::AccessCode => issue_code(
            connection,
            workspace,
            member,
            Some(actor),
            None,
            CodeLifetime::Invitation,
        )
        .await
        .map(Some),
        SignInSetup::IdentityInvitation => {
            issue_identity_invitation(connection, workspace, member, actor)
                .await
                .map(Some)
        }
        SignInSetup::Identity { issuer, subject } => {
            link_identity(
                connection,
                workspace,
                member,
                issuer,
                subject,
                Some(actor),
                None,
            )
            .await?;
            Ok(None)
        }
    }
}

/// Changes a role, or an internal member's presets, in place. Sessions end so the member signs
/// in again under the new role, grants that only the previous role could hold end with it, and so
/// do unused sign-in links ([`end_outgrown_links`]).
/// Empty `presets` keep an internal member's presets, and give a member who becomes internal
/// those of an internal member added without presets.
pub async fn change_role(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    role: Role,
    presets: &[Preset],
    actor: &str,
) -> Result<(), MemberError> {
    let (previous, previous_presets) = locked_membership(connection, workspace, member).await?;
    let kept = if presets.is_empty() && previous == role {
        previous_presets.as_slice()
    } else {
        presets
    };
    if previous == role && kept == previous_presets.as_slice() {
        return Err(MemberError::RoleUnchanged);
    }
    if administers(previous, &previous_presets)
        && !(role == Role::Operator && (kept.is_empty() || kept.contains(&Preset::Administrator)))
    {
        keep_an_administrator(connection, workspace, member).await?;
    }
    // An audit access that ended by its date ends for good before the new role hides that it did.
    access::ended::end_sessions(&mut *connection, workspace, member).await?;
    set_membership_actor(connection, Some(actor)).await?;
    let presets: Vec<Preset> = sqlx::query_scalar(
        "UPDATE workspace_members SET role = $3, presets = $4
         WHERE workspace_id = $1 AND member_id = $2 RETURNING presets",
    )
    .bind(workspace)
    .bind(member)
    .bind(role)
    .bind(kept)
    .fetch_one(&mut *connection)
    .await
    .map_err(MemberError::InputDatabase)?;
    sqlx::query("DELETE FROM sessions WHERE workspace_id = $1 AND member_id = $2")
        .bind(workspace)
        .bind(member)
        .execute(&mut *connection)
        .await?;
    end_outgrown_links(connection, workspace, member).await?;
    end_links_made_by(connection, workspace, member).await?;
    let lost_grants: &[&str] = match previous {
        Role::Reviewer => &[
            "DELETE FROM review_grants WHERE workspace_id = $1 AND member_id = $2",
            "DELETE FROM audit_engagement_reviewers WHERE workspace_id = $1 AND member_id = $2",
        ],
        Role::Tester => {
            &["DELETE FROM external_finding_assignments WHERE workspace_id = $1 AND member_id = $2"]
        }
        Role::Participant => &["DELETE FROM policy_acknowledgement_grants
             WHERE workspace_id = $1 AND recipient_member_id = $2"],
        Role::Operator => &[],
    };
    for statement in lost_grants {
        sqlx::query(*statement)
            .bind(workspace)
            .bind(member)
            .execute(&mut *connection)
            .await?;
    }
    record(
        connection,
        Event {
            workspace,
            member,
            kind: "member_role_changed",
            actor: Some(actor),
            check: None,
            previous_role: Some(previous),
            role: Some(role),
            previous_presets: Some(&previous_presets),
            presets: Some(&presets),
        },
    )
    .await
    .map_err(Into::into)
}

/// What a change of a member's email did.
#[derive(Debug, Eq, PartialEq)]
pub enum EmailChange {
    /// The member already had exactly this email.
    Unchanged,
    /// Their first email, or the same address written differently: it opens and ends nothing.
    Written,
    /// Another address took the place of the one they had, and everything sent to the old one or
    /// started with it has ended. The caller ends the member's sessions.
    Replaced { previous: String },
}

/// Gives an open member another contact email, or their first. It is also what they sign in with
/// when they use a password, so no other member may have it, and a member the identity provider
/// provisions (SCIM) keeps the one it sends. Their password and second step stay as they are.
/// Activity names who changed it for whom, without the addresses. Call after `lock_workspace` in
/// the same transaction: two members given one address at once would each miss the other.
/// `local_sign_in` says that this server signs members in itself, so that the accounts linked to
/// them are those of the workspace's own providers (Google and the like).
pub async fn change_email(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    email: &str,
    actor: &Member,
    local_sign_in: bool,
) -> Result<EmailChange, MemberError> {
    locked_role(connection, workspace, member).await?;
    keep_to_own_rights(connection, workspace, member, actor).await?;
    if managed_by_directory(connection, workspace, member).await? {
        return Err(MemberError::ManagedByDirectory);
    }
    let previous = sqlx::query_scalar::<_, Option<String>>(
        "SELECT contact_email FROM workspace_member_profiles
         WHERE workspace_id = $1 AND member_id = $2 FOR UPDATE",
    )
    .bind(workspace)
    .bind(member)
    .fetch_optional(&mut *connection)
    .await?
    .flatten();
    if previous.as_deref() == Some(email) {
        return Ok(EmailChange::Unchanged);
    }
    if email_taken(connection, workspace, email, Some(member)).await? {
        return Err(MemberError::MemberExists);
    }
    let replaced: Option<String> = sqlx::query_scalar(
        "SELECT CASE WHEN NULLIF(lower(btrim($1)), '') <> lower(btrim($2)) THEN btrim($1) END",
    )
    .bind(&previous)
    .bind(email)
    .fetch_one(&mut *connection)
    .await?;
    // A member who signs in with a password keeps to the rule under which it was set.
    if (replaced.is_some() || previous.is_none())
        && has_password(connection, workspace, member).await?
        && is_sign_in_email_shared(connection, email, workspace, member).await?
    {
        return Err(MemberError::EmailUnavailable);
    }
    sqlx::query(
        "INSERT INTO workspace_member_profiles
             (workspace_id, member_id, contact_email, created_by_member_id, created_at)
         VALUES ($1, $2, $3, $4, statement_timestamp())
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET contact_email = EXCLUDED.contact_email",
    )
    .bind(workspace)
    .bind(member)
    .bind(email)
    .bind(&actor.member_id)
    .execute(&mut *connection)
    .await
    .map_err(MemberError::InputDatabase)?;
    // The person People lists for this member has the same address, as when SCIM changes it.
    sqlx::query(
        "UPDATE policy_directory_people SET email = $3, updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(member)
    .bind(email)
    .execute(&mut *connection)
    .await
    .map_err(MemberError::InputDatabase)?;
    record(
        connection,
        Event {
            workspace,
            member,
            kind: "member_email_changed",
            actor: Some(&actor.member_id),
            check: None,
            previous_role: None,
            role: None,
            previous_presets: None,
            presets: None,
        },
    )
    .await?;
    let Some(previous) = replaced else {
        return Ok(EmailChange::Written);
    };
    end_what_address_opened(connection, workspace, member, local_sign_in).await?;
    Ok(EmailChange::Replaced { previous })
}

/// Ends what was sent to an address the member no longer has, or started with it. The caller ends
/// their sessions.
pub(crate) async fn end_what_address_opened(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    local_sign_in: bool,
) -> Result<(), sqlx::Error> {
    // Whoever reads the old mailbox may hold an unused link, and a sign-in may have been started
    // with the old address.
    for ended in [
        "DELETE FROM access_codes WHERE workspace_id = $1 AND member_id = $2",
        "DELETE FROM identity_invitations WHERE workspace_id = $1 AND member_id = $2",
        "DELETE FROM password_resets WHERE workspace_id = $1 AND member_id = $2",
        "DELETE FROM sign_in_challenges WHERE workspace_id = $1 AND member_id = $2",
        "DELETE FROM embed_links WHERE workspace_id = $1 AND member_id = $2",
    ] {
        sqlx::query(ended)
            .bind(workspace)
            .bind(member)
            .execute(&mut *connection)
            .await?;
    }
    // An account of a provider the workspace connected was linked because it has the old address.
    // The one that has the new address is linked at its first sign-in. With shared sign-in the
    // account is the member's only way in, and it was linked by an invitation: it stays.
    if local_sign_in {
        sqlx::query("DELETE FROM oidc_identities WHERE workspace_id = $1 AND member_id = $2")
            .bind(workspace)
            .bind(member)
            .execute(&mut *connection)
            .await?;
    }
    Ok(())
}

/// Whether the member signs in with a password.
pub(crate) async fn has_password(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM member_passwords
         WHERE workspace_id = $1 AND member_id = $2 AND confirmed_at IS NOT NULL)",
    )
    .bind(workspace)
    .bind(member)
    .fetch_one(connection)
    .await
}

/// Those of `members` who may do more than `actor`, who therefore may not manage them. Nobody is
/// compared with themselves.
pub async fn beyond_rights(
    connection: &mut PgConnection,
    workspace: &str,
    members: &[&str],
    actor: &Member,
) -> Result<Vec<String>, sqlx::Error> {
    let held: Vec<Member> = sqlx::query_as(
        "SELECT * FROM effective_workspace_members WHERE workspace_id = $1 AND member_id = ANY($2)",
    )
    .bind(workspace)
    .bind(members)
    .fetch_all(connection)
    .await?;
    Ok(held
        .into_iter()
        .filter(|held| held.member_id != actor.member_id && !actor.may_manage(held))
        .map(|held| held.member_id)
        .collect())
}

/// Refuses an administrator by custom role who would manage somebody with permissions they lack.
/// The Administrator preset may manage anyone: it also gives out every role.
pub async fn keep_to_own_rights(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    actor: &Member,
) -> Result<(), MemberError> {
    if beyond_rights(connection, workspace, &[member], actor)
        .await?
        .is_empty()
    {
        Ok(())
    } else {
        Err(MemberError::HasMoreRights)
    }
}

/// Refuses an `actor` who just gave `member`, themselves included, more than they held when they
/// asked. It reads the stored role, so presets the database filled in count too. The refusal
/// rolls the caller's transaction back.
pub async fn gave_own_rights(
    connection: &mut PgConnection,
    member: &str,
    actor: &Member,
) -> Result<(), MemberError> {
    let given: Member = sqlx::query_as(
        "SELECT * FROM effective_workspace_members WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&actor.workspace_id)
    .bind(member)
    .fetch_one(connection)
    .await?;
    if actor.may_manage(&given) {
        Ok(())
    } else {
        Err(MemberError::GivesMoreRights)
    }
}

/// [`change_role`] by an administrator, within their own rights.
pub async fn change_role_as(
    connection: &mut PgConnection,
    actor: &Member,
    member: &str,
    role: Role,
    presets: &[Preset],
) -> Result<(), MemberError> {
    let workspace = &actor.workspace_id;
    keep_to_own_rights(connection, workspace, member, actor).await?;
    change_role(
        connection,
        workspace,
        member,
        role,
        presets,
        &actor.member_id,
    )
    .await?;
    gave_own_rights(connection, member, actor).await
}

/// [`deactivate`] by an administrator, within their own rights.
pub async fn deactivate_as(
    connection: &mut PgConnection,
    actor: &Member,
    member: &str,
) -> Result<(), MemberError> {
    keep_to_own_rights(connection, &actor.workspace_id, member, actor).await?;
    deactivate(connection, &actor.workspace_id, member, &actor.member_id).await
}

/// Ends a member's access: sessions, pending codes, linked identities and every grant end
/// with the membership row. Records they authored keep their member ID, and the profile
/// stays so the name remains readable.
pub async fn deactivate(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    actor: &str,
) -> Result<(), MemberError> {
    let (role, presets) = locked_membership(connection, workspace, member).await?;
    if administers(role, &presets) {
        keep_an_administrator(connection, workspace, member).await?;
    }
    end_access(connection, workspace, member, Some(actor)).await?;
    Ok(())
}

/// What came of opening a closed membership again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reopened {
    Opened,
    /// Somebody added the member again meanwhile.
    AlreadyOpen,
    /// It cannot be opened as it was: the custom role is gone, which would leave the member with
    /// more access than before, or the member's details were erased.
    Lost,
}

/// Opens again a membership that was closed by mistake, with the role it had. The sign-in methods
/// ended with it, so the member signs in again with a new invitation. Refuses an actor who may not
/// give the role it had. Call after `lock_workspace` in the same
/// transaction.
pub async fn reopen(
    connection: &mut PgConnection,
    actor: &Member,
    member: &str,
    role: Role,
    presets: &[Preset],
    custom_role: Option<&str>,
) -> Result<Reopened, AppError> {
    let workspace = actor.workspace_id.as_str();
    let is_open: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM workspace_members WHERE workspace_id = $1 AND member_id = $2)",
    )
    .bind(workspace)
    .bind(member)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if is_open {
        return Ok(Reopened::AlreadyOpen);
    }
    let custom_role = match custom_role {
        None => None,
        Some(id) => match roles::delegable(connection, actor, id).await {
            Ok(Some(role)) => Some((id, role)),
            Ok(None) => return Ok(Reopened::Lost),
            Err(refusal) if refusal.code() == ErrorCode::RoleNotAllowed => {
                return Err(errors::conflict(ErrorCode::CustomRoleBeyondMember));
            }
            Err(failure) => return Err(failure),
        },
    };
    let kept: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM workspace_member_profiles
                        WHERE workspace_id = $1 AND member_id = $2 AND tombstoned_at IS NULL)",
    )
    .bind(workspace)
    .bind(member)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if !kept {
        return Ok(Reopened::Lost);
    }
    // One live membership per address, as when a member is added.
    let is_taken = access::is_address_taken(&mut *connection, workspace, member)
        .await
        .map_err(errors::database_unavailable)?;
    if is_taken {
        return Err(errors::conflict(ErrorCode::MemberExists));
    }
    let presets: Vec<Preset> = sqlx::query_scalar(
        "INSERT INTO workspace_members (workspace_id, member_id, role, presets, custom_role_id)
         VALUES ($1, $2, $3, $4, $5) RETURNING presets",
    )
    .bind(workspace)
    .bind(member)
    .bind(role)
    .bind(presets)
    .bind(custom_role.as_ref().map(|(id, _)| *id))
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    gave_own_rights(connection, member, actor).await?;
    sqlx::query(
        "UPDATE workspace_member_profiles
         SET deactivated_by_member_id = NULL, deactivated_at = NULL, retention_due_at = NULL
         WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(member)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    record(
        connection,
        Event {
            workspace,
            member,
            kind: "member_added",
            actor: Some(&actor.member_id),
            check: None,
            previous_role: None,
            role: Some(role),
            previous_presets: None,
            presets: Some(&presets),
        },
    )
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((_, role)) = custom_role {
        roles::record_assigned(connection, actor, member, &role).await?;
    }
    Ok(Reopened::Opened)
}

// The trigger records the same actor when this write also clears a custom role.
async fn set_membership_actor(
    connection: &mut PgConnection,
    actor: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT set_config('app.membership_actor', $1, true)")
        .bind(actor.unwrap_or_default())
        .execute(connection)
        .await?;
    Ok(())
}

/// Shared revoke step for the CLI recovery path and deactivation: the membership and the member's
/// own API tokens and assistant connections end for good. The CLI path is the
/// recovery tool, so it is not limited by the last-operator rule.
pub async fn end_access(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    actor: Option<&str>,
) -> Result<bool, sqlx::Error> {
    set_membership_actor(connection, actor).await?;
    let deleted =
        sqlx::query("DELETE FROM workspace_members WHERE workspace_id = $1 AND member_id = $2")
            .bind(workspace)
            .bind(member)
            .execute(&mut *connection)
            .await?;
    if deleted.rows_affected() == 0 {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO workspace_member_profiles
             (workspace_id, member_id, deactivated_by_member_id, deactivated_at)
         VALUES ($1, $2, $3, statement_timestamp())
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET
             deactivated_by_member_id = EXCLUDED.deactivated_by_member_id,
             deactivated_at = EXCLUDED.deactivated_at,
             tombstoned_at = NULL",
    )
    .bind(workspace)
    .bind(member)
    .bind(actor)
    .execute(&mut *connection)
    .await?;
    access::ended::end_tokens(&mut *connection, workspace, member, actor).await?;
    end_links_made_by(connection, workspace, member).await?;
    record(
        connection,
        Event {
            workspace,
            member,
            kind: "access_revoked",
            actor,
            check: None,
            previous_role: None,
            role: None,
            previous_presets: None,
            presets: None,
        },
    )
    .await?;
    Ok(true)
}

/// A listed member with the totals of each group of the listed search.
#[derive(sqlx::FromRow)]
pub(crate) struct ListedMember {
    #[sqlx(flatten)]
    pub(crate) member: MemberRow,
    #[sqlx(flatten)]
    pub(crate) totals: MemberStandingTotals,
}

/// One page of members: those who need an action first, then the active ones, then the
/// deactivated ones, each in member ID order. `after` is the standing rank and member ID of the
/// last member of the previous page, as that page listed it, so a member whose standing changed
/// since then does not hide the rest of a group. A member whose standing moved to a later group
/// can be listed again on a later page; the members screen reads from the first page after a
/// change of standing. `settled` names members who never need an action, the example roster.
pub(crate) async fn page(
    connection: &mut PgConnection,
    workspace: &str,
    after: Option<(i32, &str)>,
    only: Option<&[&str]>,
    search: Option<&str>,
    settled: &[&str],
    limit: i64,
) -> Result<Vec<ListedMember>, sqlx::Error> {
    sqlx::query_as(concat!(
        "WITH link_events AS (
         SELECT member_id,
                max(id) FILTER (WHERE kind = 'access_issued')
                    > COALESCE(max(id) FILTER (WHERE kind = 'member_added'), 0) AS issued
         FROM access_events
         WHERE workspace_id = $1 AND kind IN ('access_issued', 'member_added')
         GROUP BY member_id
         ),
         members AS (
         SELECT *,
                CASE WHEN role IS NULL THEN 2
                     WHEN last_signed_in_at IS NULL AND NOT (member_id = ANY($6)) THEN 0
                     ELSE 1 END AS standing_rank
         FROM (
             SELECT COALESCE(m.member_id, p.member_id) AS member_id,
                    ",
        profile_display_name_sql!("p"),
        " AS display_name, p.contact_email, m.role,
                    COALESCE(m.presets, '{}') AS presets, m.custom_role_name,
                    CASE WHEN m.member_id IS NULL THEN p.deactivated_at END AS deactivated_at,
                    CASE WHEN m.member_id IS NULL THEN p.retention_due_at END AS retention_due_at,
                    CASE WHEN m.member_id IS NULL THEN p.tombstoned_at END AS tombstoned_at,
                    EXISTS (
                        SELECT 1 FROM oidc_identities i
                        WHERE i.workspace_id = $1 AND i.member_id = m.member_id
                    ) AS identity_linked,
                    GREATEST(
                        (SELECT max(c.expires_at) FROM access_codes c
                         WHERE c.workspace_id = $1 AND c.member_id = m.member_id
                           AND c.expires_at > statement_timestamp()),
                        (SELECT i.expires_at FROM identity_invitations i
                         WHERE i.workspace_id = $1 AND i.member_id = m.member_id
                           AND i.expires_at > statement_timestamp())
                    ) AS code_expires_at,
                    COALESCE(l.issued, FALSE) AS invitation_issued,
                    EXISTS (
                        SELECT 1 FROM member_passwords w
                        WHERE w.workspace_id = $1 AND w.member_id = m.member_id
                          AND w.confirmed_at IS NOT NULL
                    ) AND NOT ",
        saml_only!(),
        " AS has_password,
                    EXISTS (
                        SELECT 1 FROM member_passkeys k
                        WHERE k.workspace_id = $1 AND k.member_id = m.member_id
                    ) AND NOT ",
        saml_only!(),
        " AS has_passkey,
                    GREATEST(
                        (SELECT e.occurred_at FROM access_events e
                         WHERE e.workspace_id = $1 AND e.kind = 'signed_in'
                           AND e.member_id = COALESCE(m.member_id, p.member_id)
                         ORDER BY e.occurred_at DESC LIMIT 1),
                        (SELECT e.occurred_at FROM access_events e
                         WHERE e.workspace_id = $1 AND e.kind = 'example_role_switched'
                           AND e.member_id = COALESCE(m.member_id, p.member_id)
                         ORDER BY e.occurred_at DESC LIMIT 1)
                    ) AS last_signed_in_at,
                    (SELECT f.second_factor FROM member_sign_in_factors f
                     WHERE f.workspace_id = $1 AND f.member_id = m.member_id) AS second_factor
             FROM (SELECT * FROM effective_workspace_members WHERE workspace_id = $1) m
             FULL JOIN (SELECT * FROM workspace_member_profiles WHERE workspace_id = $1) p
                 USING (member_id)
             LEFT JOIN link_events l ON l.member_id = m.member_id
         ) unranked
         ),
         listed AS (
         SELECT *,
                count(*) FILTER (WHERE standing_rank = 0) OVER () AS needs_action,
                count(*) FILTER (WHERE standing_rank = 1) OVER () AS active,
                count(*) FILTER (WHERE standing_rank = 2) OVER () AS deactivated
         FROM members
         WHERE ($3::text[] IS NULL OR member_id = ANY($3))
           AND ($4::text IS NULL
                OR strpos(lower(COALESCE(display_name, '')), lower($4)) > 0
                OR strpos(lower(COALESCE(contact_email, '')), lower($4)) > 0)
         )
         SELECT member_id, display_name, contact_email, role, presets, custom_role_name,
                deactivated_at, identity_linked, code_expires_at, invitation_issued, last_signed_in_at,
                has_password, has_passkey, second_factor, retention_due_at, tombstoned_at,
                (ARRAY['needs_action', 'active', 'deactivated'])[standing_rank + 1] AS standing,
                needs_action, active, deactivated
         FROM listed
         WHERE ($2::text IS NULL OR (standing_rank, member_id) > ($7::int4, $2))
         ORDER BY standing_rank, member_id LIMIT $5"
    ))
    .bind(workspace)
    .bind(after.map(|(_, member)| member))
    .bind(only)
    .bind(search)
    .bind(limit)
    .bind(settled)
    .bind(after.map(|(rank, _)| rank))
    .fetch_all(connection)
    .await
}

pub async fn row(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<MemberRow, MemberError> {
    page(connection, workspace, None, Some(&[member]), None, &[], 1)
        .await?
        .pop()
        .map(|listed| listed.member)
        .ok_or(MemberError::NotFound)
}
