use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::HeaderMap,
};
use open_compliance_core::outbound_mail::Mailer;
use serde::Deserialize;
use sqlx::{Postgres, Transaction};

use super::{
    email_changed::EmailChanged,
    replay::{self, Request},
    store,
    types::{
        AddMember, ChangeEmail, ChangeRole, MemberChange, MemberDirectory, MemberError, MemberRow,
        MemberStanding, NewMember, OneTimeCode, OperatorRequest, SignInMethod, SignInSetup,
    },
};
use crate::{
    ApiError, AppError, AppState,
    access::{self, AccessPolicy, Member},
    assignment_members, errors, limits,
    members::example_roster as roster,
    password_sign_in, valid_id, validation,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryQuery {
    after: Option<String>,
    search: Option<String>,
    ids: Option<String>,
}

fn body<T>(payload: Result<Json<T>, JsonRejection>) -> Result<T, AppError> {
    payload
        .map(|Json(value)| value)
        .map_err(|_| errors::invalid())
}

fn target(member_id: &str) -> Result<&str, AppError> {
    valid_id(member_id)
        .then_some(member_id)
        .ok_or_else(errors::not_found)
}

/// Example roster members stay as the example defines them.
pub fn changeable<'a>(
    policy: &AccessPolicy,
    actor: &Member,
    member: &'a str,
) -> Result<&'a str, AppError> {
    if roster::is_roster_member(policy, &actor.workspace_id, member) {
        return Err(MemberError::ExampleRosterMember.into());
    }
    Ok(member)
}

/// Reads a member list cursor, `<standing rank>:<member id>`, as the previous page's `nextAfter`
/// wrote it.
fn page_cursor(cursor: &str) -> Option<(i32, &str)> {
    let (rank, member) = cursor.split_once(':')?;
    let rank = match rank {
        "0" => 0,
        "1" => 1,
        "2" => 2,
        _ => return None,
    };
    valid_id(member).then_some((rank, member))
}

fn mark_roster(policy: &AccessPolicy, workspace: &str, mut member: MemberRow) -> MemberRow {
    member.example_roster = roster::is_roster_member(policy, workspace, &member.member_id);
    if member.example_roster && member.standing == MemberStanding::NeedsAction {
        member.standing = MemberStanding::Active;
    }
    if !password_sign_in::offered_under(policy) {
        member.has_password = false;
    }
    if !password_sign_in::passkeys::passkeys_offered(policy) {
        member.has_passkey = false;
    }
    member
}

fn sign_in_method(state: &AppState) -> SignInMethod {
    SignInMethod::for_policy(&state.access)
}

async fn finish(
    state: &AppState,
    mut tx: Transaction<'static, Postgres>,
    actor: Member,
    member: &str,
    code: Option<store::IssuedCode>,
) -> Result<Json<MemberChange>, AppError> {
    let member = mark_roster(
        &state.access,
        &actor.workspace_id,
        store::row(&mut tx, &actor.workspace_id, member).await?,
    );
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(MemberChange {
        access: actor,
        member,
        access_code: code.map(|issued| OneTimeCode {
            code: issued.code,
            expires_at: issued.expires_at,
        }),
    }))
}

#[utoipa::path(
    get, path = "/api/members", operation_id = "listWorkspaceMembers",
    params(
        ("after" = Option<String>, Query, description = "Copy nextAfter from the preceding page"),
        ("search" = Option<String>, Query, description = "Text the display name or contact email contains, ignoring case; at most 254 characters"),
        ("ids" = Option<String>, Query, description = "Comma-separated member IDs, up to one directory page")
    ),
    responses(
        (status = 200, description = "Up to 30 active and deactivated members of the operator workspace: those who were invited and have not signed in yet, then the active ones, then the deactivated ones, each in member ID order, with the totals of each group", body = MemberDirectory),
        (status = 400, description = "Invalid page cursor or search", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only operators manage members", body = ApiError),
        (status = 404, description = "Member management unavailable in this mode", body = ApiError),
        (status = 500, description = "Members could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<DirectoryQuery>, QueryRejection>,
) -> Result<Json<MemberDirectory>, AppError> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let after = match query.after.as_deref() {
        None => None,
        Some(cursor) => Some(page_cursor(cursor).ok_or_else(errors::invalid)?),
    };
    let search = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|search| !search.is_empty());
    if search.is_some_and(|value| value.contains('\0') || value.chars().count() > limits::EMAIL_MAX)
    {
        return Err(errors::invalid());
    }
    let page_size = assignment_members::PAGE_SIZE;
    let ids = query
        .ids
        .as_deref()
        .map(|ids| ids.split(',').collect::<Vec<_>>());
    if ids
        .as_ref()
        .is_some_and(|ids| ids.len() > page_size || ids.iter().any(|id| !valid_id(id)))
    {
        return Err(errors::invalid());
    }
    let mut members = store::page(
        &mut tx,
        &actor.workspace_id,
        after,
        ids.as_deref(),
        search,
        &roster::roster_member_ids(&state.access, &actor.workspace_id),
        (page_size + 1) as i64,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let next_after = if members.len() > page_size {
        members.truncate(page_size);
        members.last().map(|listed| {
            format!(
                "{}:{}",
                listed.member.standing.rank(),
                listed.member.member_id
            )
        })
    } else {
        None
    };
    let totals = members.first().map(|listed| listed.totals);
    let shown: Vec<&str> = members
        .iter()
        .map(|listed| listed.member.member_id.as_str())
        .collect();
    let beyond = store::beyond_rights(&mut tx, &actor.workspace_id, &shown, &actor)
        .await
        .map_err(errors::database_unavailable)?;
    let members = members
        .into_iter()
        .map(|listed| {
            let mut member = mark_roster(&state.access, &actor.workspace_id, listed.member);
            member.has_more_rights = beyond.contains(&member.member_id);
            member
        })
        .collect();
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(MemberDirectory {
        givable_presets: actor.givable_presets(),
        access: actor,
        sign_in_method: sign_in_method(&state),
        members,
        totals,
        next_after,
    }))
}

#[utoipa::path(
    post, path = "/api/members", operation_id = "addWorkspaceMember",
    request_body = AddMember,
    responses(
        (status = 200, description = "Member added. The one-time invitation code is included once; it works once and lasts seven days. In OIDC mode it is included when no subject was given, and the first identity sign-in that presents it links the identity. Repeating a request ID with the same request returns the member; while the earlier code is unused it is replaced by a new one, and once it was used no code is returned.", body = MemberChange),
        (status = 400, description = "Invalid member ID, name, email, identity or request ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only operators manage members, or the request origin or session binding is wrong", body = ApiError),
        (status = 404, description = "Member management unavailable in this scope", body = ApiError),
        (status = 409, description = "Member ID, identity or contact email already in use by a member who is not deactivated, the role has permissions the administrator lacks, or the request ID was used for a different request", body = ApiError),
        (status = 500, description = "Member could not be added", body = ApiError)
    )
)]
pub async fn add(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<AddMember>, JsonRejection>,
) -> Result<Json<MemberChange>, AppError> {
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    let valid = body(payload)?.validate(&actor)?;
    let sign_in = match (&state.access.oidc, valid.oidc_subject.as_deref()) {
        (None, None) => SignInSetup::AccessCode,
        (Some(policy), Some(subject)) => SignInSetup::Identity {
            issuer: &policy.issuer,
            subject,
        },
        (Some(_), None) => SignInSetup::IdentityInvitation,
        (None, Some(_)) => return Err(errors::invalid()),
    };
    let (member_id, code) = if let Some(member_id) =
        replay::replayed_add(&mut tx, &actor, &valid).await?
    {
        store::keep_to_own_rights(&mut tx, &actor.workspace_id, &member_id, &actor).await?;
        let code =
            store::replace_unused_code(&mut tx, &actor.workspace_id, &member_id, &actor.member_id)
                .await?;
        (member_id, code)
    } else {
        // One live membership per address: a second one would send a second invitation, and two
        // open identity invitations for one email match neither.
        if let Some(email) = valid.contact_email.as_deref()
            && store::email_taken(&mut tx, &actor.workspace_id, email, None)
                .await
                .map_err(errors::database_unavailable)?
        {
            return Err(MemberError::MemberExists.into());
        }
        let generated_member_id = valid.new_member_id.is_none();
        let member_id = match valid.new_member_id {
            Some(id) => id,
            None => store::allocate_member_id(
                &mut tx,
                &actor.workspace_id,
                valid.contact_email.as_deref(),
                &valid.display_name,
            )
            .await
            .map_err(errors::database_unavailable)?,
        };
        let input = NewMember {
            workspace_id: valid.workspace_id,
            member_id,
            display_name: valid.display_name,
            contact_email: valid.contact_email,
            role: valid.role,
            presets: valid.presets,
        };
        let code = store::add(&mut tx, &input, &actor.member_id, sign_in).await?;
        store::gave_own_rights(&mut tx, &input.member_id, &actor).await?;
        let request = Request::Add {
            member_id: &input.member_id,
            generated_member_id,
            display_name: &input.display_name,
            contact_email: input.contact_email.as_deref(),
            role: input.role,
            presets: &input.presets,
            oidc_subject: valid.oidc_subject.as_deref(),
        };
        replay::record(&mut tx, &actor, &valid.request_id, &request).await?;
        (input.member_id, code)
    };
    finish(&state, tx, actor, &member_id, code).await
}

#[utoipa::path(
    post, path = "/api/members/{memberId}/access-code", operation_id = "reissueMemberAccessCode",
    params(("memberId" = String, Path, description = "Member in the operator workspace")),
    request_body = OperatorRequest,
    responses(
        (status = 200, description = "Earlier code replaced; the new one-time code is included once. It lasts seven days for a member who has never signed in (an invitation) and 15 minutes for one who has. When the workspace signs in with OIDC, it is an invitation whose first identity sign-in links the member's identity, for a member with no linked identity. Repeating a request ID with the same request replaces a code that is still unused with another new one, and returns no code once it was used.", body = MemberChange),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only operators manage members, or the request origin or session binding is wrong", body = ApiError),
        (status = 404, description = "Member unavailable in this scope", body = ApiError),
        (status = 409, description = "The workspace signs in with OIDC and the member's identity is already linked, the member has permissions the administrator lacks or belongs to the example roster, or the request ID was used for a different request", body = ApiError),
        (status = 500, description = "Code could not be issued", body = ApiError)
    )
)]
pub async fn reissue_code(
    State(state): State<AppState>,
    Path(member_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<Json<MemberChange>, AppError> {
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    let request_id = body(payload)?.check(&actor)?;
    let member = changeable(&state.access, &actor, target(&member_id)?)?;
    // Also on a repeated request, which hands out a new code.
    store::keep_to_own_rights(&mut tx, &actor.workspace_id, member, &actor).await?;
    let request = Request::IssueCode { member_id: member };
    let code = if replay::is_replay(&mut tx, &actor, &request_id, &request).await? {
        store::replace_unused_code(&mut tx, &actor.workspace_id, member, &actor.member_id).await?
    } else if state.access.oidc.is_some() {
        let code = store::issue_identity_invitation(
            &mut tx,
            &actor.workspace_id,
            member,
            &actor.member_id,
        )
        .await?;
        replay::record(&mut tx, &actor, &request_id, &request).await?;
        Some(code)
    } else {
        let lifetime = store::CodeLifetime::for_member(&mut tx, &actor.workspace_id, member)
            .await
            .map_err(errors::database_unavailable)?;
        let code = store::issue_code(
            &mut tx,
            &actor.workspace_id,
            member,
            Some(&actor.member_id),
            None,
            lifetime,
        )
        .await?;
        replay::record(&mut tx, &actor, &request_id, &request).await?;
        Some(code)
    };
    finish(&state, tx, actor, member, code).await
}

#[utoipa::path(
    post, path = "/api/members/{memberId}/role", operation_id = "changeMemberRole",
    params(("memberId" = String, Path, description = "Member in the operator workspace")),
    request_body = ChangeRole,
    responses(
        (status = 200, description = "Role changed; the member's sessions and grants of the previous role ended, and so did unused sign-in links whose maker may no longer make them. Repeating a request ID with the same request returns the member.", body = MemberChange),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only operators manage members, or the request origin or session binding is wrong", body = ApiError),
        (status = 404, description = "Member unavailable in this scope", body = ApiError),
        (status = 409, description = "Role unchanged, the workspace would have no operator, the member or the new role has permissions the administrator lacks, the member belongs to the example roster, or the request ID was used for a different request", body = ApiError),
        (status = 500, description = "Role could not be changed", body = ApiError)
    )
)]
pub async fn change_role(
    State(state): State<AppState>,
    Path(member_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ChangeRole>, JsonRejection>,
) -> Result<Json<MemberChange>, AppError> {
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    let ChangeRole {
        workspace_id,
        member_id: actor_id,
        request_id,
        role,
        presets,
    } = body(payload)?;
    let presets = super::types::valid_presets(role, presets)?;
    let request_id = OperatorRequest {
        workspace_id,
        member_id: actor_id,
        request_id,
    }
    .check(&actor)?;
    let member = changeable(&state.access, &actor, target(&member_id)?)?;
    let request = Request::ChangeRole {
        member_id: member,
        role,
        presets: &presets,
    };
    if !replay::is_replay(&mut tx, &actor, &request_id, &request).await? {
        store::change_role_as(&mut tx, &actor, member, role, &presets).await?;
        replay::record(&mut tx, &actor, &request_id, &request).await?;
    }
    finish(&state, tx, actor, member, None).await
}

#[utoipa::path(
    post, path = "/api/members/{memberId}/email", operation_id = "changeMemberEmail",
    params(("memberId" = String, Path, description = "Member in the operator workspace")),
    request_body = ChangeEmail,
    responses(
        (status = 200, description = "Email saved. When it replaced another address, the member's unused sign-in links, invitation, password reset link and sessions ended, except the session that made the change, and so did the link to their account of a provider connected in the workspace; their password, second step and passkeys stay. Both addresses are then told by email that it changed, without the other address, when the server can send email. Saving the email they already have changes nothing. Repeating a request ID with the same request returns the member.", body = MemberChange),
        (status = 400, description = "Invalid email or request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only operators manage members, or the request origin or session binding is wrong", body = ApiError),
        (status = 404, description = "Member unavailable in this scope", body = ApiError),
        (status = 409, description = "`member_exists`: another member who is not deactivated has this email. `person_managed_elsewhere`: the identity provider provisions this member and sets their email. `member_email_unavailable`: this member cannot have this email. `member_has_more_rights`: the member has permissions the administrator's custom role lacks. Or the member belongs to the example roster, or the request ID was used for a different request", body = ApiError),
        (status = 500, description = "Email could not be saved", body = ApiError)
    )
)]
pub async fn change_email(
    State(state): State<AppState>,
    mailer: Option<Extension<Mailer>>,
    Path(member_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ChangeEmail>, JsonRejection>,
) -> Result<Json<MemberChange>, AppError> {
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    let ChangeEmail {
        workspace_id,
        member_id: actor_id,
        request_id,
        contact_email,
    } = body(payload)?;
    let request_id = OperatorRequest {
        workspace_id,
        member_id: actor_id,
        request_id,
    }
    .check(&actor)?;
    let email = validation::valid_email(&contact_email).ok_or_else(errors::invalid)?;
    let member = changeable(&state.access, &actor, target(&member_id)?)?;
    let request = Request::ChangeEmail {
        member_id: member,
        contact_email: &email,
    };
    let mut told = None;
    if !replay::is_replay(&mut tx, &actor, &request_id, &request).await? {
        let change = store::change_email(
            &mut tx,
            &actor.workspace_id,
            member,
            &email,
            &actor,
            state.access.oidc.is_none(),
        )
        .await?;
        if let store::EmailChange::Replaced { previous } = change {
            // Administrators who change their own keep the session they do it in: one without a
            // password would otherwise need the server's console to get back in.
            access::end_other_sessions(&mut tx, &state, &headers, &actor.workspace_id, member)
                .await?;
            if let Some(Extension(mailer)) = mailer {
                let mail = EmailChanged::read(&mut tx, &actor.workspace_id, member, previous)
                    .await
                    .map_err(errors::database_unavailable)?;
                told = Some((mailer, mail));
            }
        }
        replay::record(&mut tx, &actor, &request_id, &request).await?;
    }
    let changed = finish(&state, tx, actor, member, None).await?;
    // The change is saved whether or not the mail server takes the emails, and does not wait.
    if let Some((mailer, mail)) = told {
        tokio::spawn(async move { mail.send(&mailer).await });
    }
    Ok(changed)
}

#[utoipa::path(
    post, path = "/api/members/{memberId}/deactivate", operation_id = "deactivateMember",
    params(("memberId" = String, Path, description = "Member in the operator workspace")),
    request_body = OperatorRequest,
    responses(
        (status = 200, description = "Sessions, codes, identities and grants ended; earlier records stay attributed. Repeating a request ID with the same request returns the member.", body = MemberChange),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only operators manage members, or the request origin or session binding is wrong", body = ApiError),
        (status = 404, description = "Member unavailable in this scope", body = ApiError),
        (status = 409, description = "The workspace would have no operator, the member has permissions the administrator lacks or belongs to the example roster, or the request ID was used for a different request", body = ApiError),
        (status = 500, description = "Member could not be deactivated", body = ApiError)
    )
)]
pub async fn deactivate(
    State(state): State<AppState>,
    Path(member_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<OperatorRequest>, JsonRejection>,
) -> Result<Json<MemberChange>, AppError> {
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    let request_id = body(payload)?.check(&actor)?;
    let member = changeable(&state.access, &actor, target(&member_id)?)?;
    let request = Request::Deactivate { member_id: member };
    if !replay::is_replay(&mut tx, &actor, &request_id, &request).await? {
        store::deactivate_as(&mut tx, &actor, member).await?;
        replay::record(&mut tx, &actor, &request_id, &request).await?;
    }
    finish(&state, tx, actor, member, None).await
}
