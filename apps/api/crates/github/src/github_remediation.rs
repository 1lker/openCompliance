use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connection_wait, errors,
    github_remediation_store::{self as store, Assignment, Proof, Task},
    github_routes, validation,
};

#[derive(Deserialize)]
pub struct HistoryQuery {
    before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RemediationResponse {
    workspace_id: String,
    member_id: String,
    tasks: Vec<Task>,
    next_before: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssignRequest {
    workspace_id: String,
    member_id: String,
    request_id: String,
    failure_run_id: String,
    failure_check_id: String,
    owner_member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VerifyRequest {
    workspace_id: String,
    member_id: String,
    proof_run_id: String,
    proof_check_id: String,
}

#[utoipa::path(
    get,
    path = "/api/remediations/github",
    operation_id = "remediationHistory",
    params(("before" = Option<String>, Query, description = "Return tasks before this workspace task ID")),
    responses(
        (status = 200, description = "Workspace remediation tasks", body = RemediationResponse),
        (status = 400, description = "Invalid history cursor", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "Unavailable in public demo mode", body = ApiError),
        (status = 500, description = "Remediation could not be read", body = ApiError)
    )
)]
pub async fn history(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<HistoryQuery>, QueryRejection>,
) -> Result<Json<RemediationResponse>, AppError> {
    let member = access::current_member(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let before = query
        .before
        .as_deref()
        .map(validation::positive_id)
        .transpose()?;
    let mut tx = connection_wait::begin(&state.pool)
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    let page = store::read(&mut tx, &member.workspace_id, before)
        .await
        .map_err(store_error)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RemediationResponse {
        workspace_id: member.workspace_id,
        member_id: member.member_id,
        tasks: page.tasks,
        next_before: page.next_before,
    }))
}

#[utoipa::path(
    post,
    path = "/api/remediations/github",
    operation_id = "assignRemediation",
    request_body = AssignRequest,
    responses(
        (status = 200, description = "Assigned open remediation task", body = Task),
        (status = 400, description = "Invalid assignment or owner", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Scope, role, member, or origin was refused", body = ApiError),
        (status = 404, description = "Failure is unavailable in this workspace", body = ApiError),
        (status = 409, description = "Assignment conflicts with the existing remediation", body = ApiError),
        (status = 500, description = "Remediation could not be saved", body = ApiError)
    )
)]
pub async fn assign(
    State(state): State<AppState>,
    headers: HeaderMap,
    input: Result<Json<AssignRequest>, JsonRejection>,
) -> Result<Json<Task>, AppError> {
    let Json(input) = input.map_err(|_| errors::invalid())?;
    let failure_run_id = validation::positive_id(&input.failure_run_id)?;
    if !crate::valid_id(&input.request_id)
        || !valid_check_id(&input.failure_check_id)
        || !crate::valid_id(&input.owner_member_id)
    {
        return Err(errors::invalid());
    }
    let (mut tx, member) =
        mutation(&state, &headers, &input.workspace_id, &input.member_id).await?;
    let task = store::assign(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        Assignment {
            request_id: input.request_id,
            failure_run_id,
            failure_check_id: input.failure_check_id,
            owner_member_id: input.owner_member_id,
        },
    )
    .await
    .map_err(store_error)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(task))
}

#[utoipa::path(
    post,
    path = "/api/remediations/github/{id}/verify",
    operation_id = "verifyRemediation",
    params(("id" = String, Path, description = "Decimal workspace remediation task ID")),
    request_body = VerifyRequest,
    responses(
        (status = 200, description = "Remediation verified by a later passing check", body = Task),
        (status = 400, description = "Invalid verification request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Scope, role, member, or origin was refused", body = ApiError),
        (status = 404, description = "Task is unavailable in this workspace", body = ApiError),
        (status = 409, description = "Proof is unavailable, ineligible, or conflicts with an existing verification", body = ApiError),
        (status = 500, description = "Remediation could not be verified", body = ApiError)
    )
)]
pub async fn verify(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    input: Result<Json<VerifyRequest>, JsonRejection>,
) -> Result<Json<Task>, AppError> {
    let Json(input) = input.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&id)?;
    let run_id = validation::positive_id(&input.proof_run_id)?;
    if !valid_check_id(&input.proof_check_id) {
        return Err(errors::invalid());
    }
    let (mut tx, member) =
        mutation(&state, &headers, &input.workspace_id, &input.member_id).await?;
    let task = store::verify(
        &mut tx,
        state.evidence_store.as_ref(),
        &member.workspace_id,
        &member.member_id,
        id,
        Proof {
            run_id,
            check_id: input.proof_check_id,
        },
    )
    .await
    .map_err(store_error)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(task))
}

async fn mutation(
    state: &AppState,
    headers: &HeaderMap,
    workspace: &str,
    member_id: &str,
) -> Result<(Transaction<'static, Postgres>, Member), AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(headers)?;
    let member = access::current_member(state, headers).await?;
    if member.workspace_id != workspace || member.member_id != member_id {
        return Err(github_routes::denied());
    }
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, state, headers, &member).await?;
    Ok((tx, member))
}

fn valid_check_id(value: &str) -> bool {
    value
        .strip_prefix("github-approval-")
        .is_some_and(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

fn store_error(error: store::Error) -> AppError {
    match error {
        store::Error::NotFound => errors::not_found(),
        store::Error::InvalidOwner => errors::invalid_code(ErrorCode::InvalidRemediationOwner),
        store::Error::InvalidProof => errors::conflict(ErrorCode::InvalidRemediationProof),
        store::Error::Conflict => errors::conflict(ErrorCode::RemediationConflict),
        store::Error::InputStorage(error) => errors::database_input(error),
        store::Error::Storage(error) => errors::database_unavailable(error),
    }
}
