use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use sqlx::{Postgres, Transaction};

use super::{
    store,
    types::{
        AddMember, Binding, ChangeRole, MemberChange, MemberDirectory, MemberError, OneTimeCode,
        SignInMethod, SignInSetup,
    },
};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error, assignment_members, valid_id,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectoryQuery {
    after: Option<String>,
}

fn invalid() -> ApiFailure {
    api_error(StatusCode::BAD_REQUEST, "invalid_request")
}

fn body<T>(payload: Result<Json<T>, JsonRejection>) -> Result<T, ApiFailure> {
    payload.map(|Json(value)| value).map_err(|_| invalid())
}

fn target(member_id: &str) -> Result<&str, ApiFailure> {
    valid_id(member_id)
        .then_some(member_id)
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "not_found"))
}

fn sign_in_method(state: &AppState) -> SignInMethod {
    if state.access.oidc.is_some() {
        SignInMethod::Oidc
    } else {
        SignInMethod::AccessCode
    }
}

async fn finish(
    mut tx: Transaction<'static, Postgres>,
    actor: Member,
    member: &str,
    code: Option<store::IssuedCode>,
) -> Result<Json<MemberChange>, ApiFailure> {
    let member = store::row(&mut tx, &actor.workspace_id, member).await?;
    tx.commit().await.map_err(access::unavailable)?;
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
    params(("after" = Option<String>, Query, description = "Copy nextAfter from the preceding page")),
    responses(
        (status = 200, description = "Up to 30 active and deactivated members of the operator workspace in member ID order", body = MemberDirectory),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only operators manage members", body = ApiError),
        (status = 404, description = "Member management unavailable in this mode", body = ApiError),
        (status = 500, description = "Members could not be read", body = ApiError)
    )
)]
pub(crate) async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<DirectoryQuery>, QueryRejection>,
) -> Result<Json<MemberDirectory>, ApiFailure> {
    let (mut tx, actor) = access::member_manager(&state, &headers, false).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    if query.after.as_deref().is_some_and(|id| !valid_id(id)) {
        return Err(invalid());
    }
    let page_size = assignment_members::PAGE_SIZE;
    let mut members = store::page(
        &mut tx,
        &actor.workspace_id,
        query.after.as_deref(),
        None,
        (page_size + 1) as i64,
    )
    .await
    .map_err(access::unavailable)?;
    let next_after = if members.len() > page_size {
        members.truncate(page_size);
        members.last().map(|member| member.member_id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(MemberDirectory {
        access: actor,
        sign_in_method: sign_in_method(&state),
        members,
        next_after,
    }))
}

#[utoipa::path(
    post, path = "/api/members", operation_id = "addWorkspaceMember",
    request_body = AddMember,
    responses(
        (status = 200, description = "Member added. In access-code mode the one-time code is included once.", body = MemberChange),
        (status = 400, description = "Invalid member ID, name, email or identity", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only operators manage members, or the request origin or session binding is wrong", body = ApiError),
        (status = 404, description = "Member management unavailable in this scope", body = ApiError),
        (status = 409, description = "Member ID or identity already in use", body = ApiError),
        (status = 500, description = "Member could not be added", body = ApiError)
    )
)]
pub(crate) async fn add(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<AddMember>, JsonRejection>,
) -> Result<Json<MemberChange>, ApiFailure> {
    let (mut tx, actor) = access::member_manager(&state, &headers, true).await?;
    let (input, subject) = body(payload)?.validate(&actor)?;
    let sign_in = match (&state.access.oidc, subject.as_deref()) {
        (None, None) => SignInSetup::AccessCode,
        (Some(policy), Some(subject)) => SignInSetup::Identity {
            issuer: &policy.issuer,
            subject,
        },
        _ => return Err(invalid()),
    };
    let code = store::add(&mut tx, &input, &actor.member_id, sign_in).await?;
    finish(tx, actor, &input.member_id, code).await
}

#[utoipa::path(
    post, path = "/api/members/{memberId}/access-code", operation_id = "reissueMemberAccessCode",
    params(("memberId" = String, Path, description = "Member in the operator workspace")),
    request_body = Binding,
    responses(
        (status = 200, description = "Earlier code replaced; the new one-time code is included once", body = MemberChange),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only operators manage members, or the request origin or session binding is wrong", body = ApiError),
        (status = 404, description = "Member unavailable in this scope", body = ApiError),
        (status = 409, description = "The workspace signs in with OIDC", body = ApiError),
        (status = 500, description = "Code could not be issued", body = ApiError)
    )
)]
pub(crate) async fn reissue_code(
    State(state): State<AppState>,
    Path(member_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<Binding>, JsonRejection>,
) -> Result<Json<MemberChange>, ApiFailure> {
    let (mut tx, actor) = access::member_manager(&state, &headers, true).await?;
    body(payload)?.check(&actor)?;
    let member = target(&member_id)?;
    if state.access.oidc.is_some() {
        return Err(MemberError::SignInMethodUnavailable.into());
    }
    let code = store::issue_code(
        &mut tx,
        &actor.workspace_id,
        member,
        Some(&actor.member_id),
        None,
    )
    .await?;
    finish(tx, actor, member, Some(code)).await
}

#[utoipa::path(
    post, path = "/api/members/{memberId}/role", operation_id = "changeMemberRole",
    params(("memberId" = String, Path, description = "Member in the operator workspace")),
    request_body = ChangeRole,
    responses(
        (status = 200, description = "Role changed; the member's sessions ended and grants of the previous role ended", body = MemberChange),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only operators manage members, or the request origin or session binding is wrong", body = ApiError),
        (status = 404, description = "Member unavailable in this scope", body = ApiError),
        (status = 409, description = "Role unchanged, or the workspace would have no operator", body = ApiError),
        (status = 500, description = "Role could not be changed", body = ApiError)
    )
)]
pub(crate) async fn change_role(
    State(state): State<AppState>,
    Path(member_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ChangeRole>, JsonRejection>,
) -> Result<Json<MemberChange>, ApiFailure> {
    let (mut tx, actor) = access::member_manager(&state, &headers, true).await?;
    let request = body(payload)?;
    Binding {
        workspace_id: request.workspace_id,
        member_id: request.member_id,
    }
    .check(&actor)?;
    let member = target(&member_id)?;
    store::change_role(
        &mut tx,
        &actor.workspace_id,
        member,
        request.role,
        &actor.member_id,
    )
    .await?;
    finish(tx, actor, member, None).await
}

#[utoipa::path(
    post, path = "/api/members/{memberId}/deactivate", operation_id = "deactivateMember",
    params(("memberId" = String, Path, description = "Member in the operator workspace")),
    request_body = Binding,
    responses(
        (status = 200, description = "Sessions, codes, identities and grants ended; earlier records stay attributed", body = MemberChange),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only operators manage members, or the request origin or session binding is wrong", body = ApiError),
        (status = 404, description = "Member unavailable in this scope", body = ApiError),
        (status = 409, description = "The workspace would have no operator", body = ApiError),
        (status = 500, description = "Member could not be deactivated", body = ApiError)
    )
)]
pub(crate) async fn deactivate(
    State(state): State<AppState>,
    Path(member_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<Binding>, JsonRejection>,
) -> Result<Json<MemberChange>, ApiFailure> {
    let (mut tx, actor) = access::member_manager(&state, &headers, true).await?;
    body(payload)?.check(&actor)?;
    let member = target(&member_id)?;
    store::deactivate(&mut tx, &actor.workspace_id, member, &actor.member_id).await?;
    finish(tx, actor, member, None).await
}
