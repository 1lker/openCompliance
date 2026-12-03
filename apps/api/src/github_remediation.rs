use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use utoipa::ToSchema;

use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error,
    github_remediation_store::{self as store, Assignment, Proof, Task},
    github_routes,
};

#[derive(Deserialize)]
pub(crate) struct HistoryQuery {
    before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RemediationResponse {
    workspace_id: String,
    member_id: String,
    owners: Vec<String>,
    tasks: Vec<Task>,
    next_before: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AssignRequest {
    workspace_id: String,
    member_id: String,
    request_id: String,
    failure_run_id: String,
    failure_check_id: String,
    owner_member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VerifyRequest {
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
        (status = 200, description = "Workspace remediation tasks and eligible owners", body = RemediationResponse),
        (status = 400, description = "Invalid history cursor", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "Unavailable in public demo mode", body = ApiError),
        (status = 500, description = "Remediation could not be read", body = ApiError)
    )
)]
pub(crate) async fn history(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<HistoryQuery>, QueryRejection>,
) -> Result<Json<RemediationResponse>, ApiFailure> {
    let member = github_routes::operator(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid_request())?;
    let before = query.before.as_deref().map(parse_id).transpose()?;
    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    github_routes::require_same_operator(&mut tx, &state.access, &headers, &member).await?;
    let page = store::read(&mut tx, &member.workspace_id, before)
        .await
        .map_err(store_error)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(RemediationResponse {
        workspace_id: member.workspace_id,
        member_id: member.member_id,
        owners: page.owners,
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
pub(crate) async fn assign(
    State(state): State<AppState>,
    headers: HeaderMap,
    input: Result<Json<AssignRequest>, JsonRejection>,
) -> Result<Json<Task>, ApiFailure> {
    let Json(input) = input.map_err(|_| invalid_request())?;
    let failure_run_id = parse_id(&input.failure_run_id)?;
    if !crate::valid_id(&input.request_id)
        || !valid_check_id(&input.failure_check_id)
        || !crate::valid_id(&input.owner_member_id)
    {
        return Err(invalid_request());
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
    tx.commit().await.map_err(access::unavailable)?;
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
pub(crate) async fn verify(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    input: Result<Json<VerifyRequest>, JsonRejection>,
) -> Result<Json<Task>, ApiFailure> {
    let Json(input) = input.map_err(|_| invalid_request())?;
    let id = parse_id(&id)?;
    let run_id = parse_id(&input.proof_run_id)?;
    if !valid_check_id(&input.proof_check_id) {
        return Err(invalid_request());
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
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(task))
}

async fn mutation(
    state: &AppState,
    headers: &HeaderMap,
    workspace: &str,
    member_id: &str,
) -> Result<(Transaction<'static, Postgres>, Member), ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(headers)?;
    let member = github_routes::operator(state, headers).await?;
    if member.workspace_id != workspace || member.member_id != member_id {
        return Err(github_routes::denied());
    }
    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    github_routes::require_same_operator_for_write(&mut tx, &state.access, headers, &member)
        .await?;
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

fn parse_id(value: &str) -> Result<i64, ApiFailure> {
    value
        .parse()
        .ok()
        .filter(|id| *id > 0 && value.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or_else(invalid_request)
}

fn invalid_request() -> ApiFailure {
    api_error(StatusCode::BAD_REQUEST, "invalid_request")
}

fn store_error(error: store::Error) -> ApiFailure {
    match error {
        store::Error::NotFound => api_error(StatusCode::NOT_FOUND, "not_found"),
        store::Error::InvalidOwner => {
            api_error(StatusCode::BAD_REQUEST, "invalid_remediation_owner")
        }
        store::Error::InvalidProof => api_error(StatusCode::CONFLICT, "invalid_remediation_proof"),
        store::Error::Conflict => api_error(StatusCode::CONFLICT, "remediation_conflict"),
        store::Error::Storage(error) => access::unavailable(error),
    }
}

#[cfg(test)]
mod tests;
