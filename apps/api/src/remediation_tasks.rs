//! Remediation tasks for failed checks from every connector: owner, due date fixed when
//! recorded, and closure only by a later complete passing run of the same rule and target.

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use utoipa::ToSchema;

use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error, github_routes, valid_id,
};

mod store;

pub(crate) use store::RemediationTask;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ListQuery {
    before: Option<String>,
    check_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RemediationTaskPage {
    workspace_id: String,
    member_id: String,
    tasks: Vec<RemediationTask>,
    next_before: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AssignRemediationTask {
    workspace_id: String,
    member_id: String,
    request_id: String,
    check_id: String,
    owner_member_id: String,
    /// Day the fix is due (UTC). Fixed when the task is first recorded.
    due_on: NaiveDate,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RecordRemediationProof {
    workspace_id: String,
    member_id: String,
    /// A later complete, passing check of the same rule and target.
    proof_check_id: String,
}

#[utoipa::path(
    get, path = "/api/remediations", operation_id = "listRemediationTasks",
    params(("before" = Option<String>, Query, description = "Return tasks before this task ID"),
           ("checkId" = Option<String>, Query, description = "Only the task of this failed check")),
    responses(
        (status = 200, description = "Remediation tasks of every check source, newest first", body = RemediationTaskPage),
        (status = 400, description = "Invalid cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator role required", body = ApiError),
        (status = 500, description = "Tasks unavailable", body = ApiError)
    )
)]
pub(crate) async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ListQuery>, QueryRejection>,
) -> Result<Json<RemediationTaskPage>, ApiFailure> {
    let Query(query) = query.map_err(|_| invalid_request())?;
    let before = query.before.as_deref().map(parse_id).transpose()?;
    if query
        .check_id
        .as_deref()
        .is_some_and(|check| !valid_check(check))
    {
        return Err(invalid_request());
    }
    let member = github_routes::operator(&state, &headers).await?;
    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    let (tasks, next_before) = store::list(
        &mut tx,
        &member.workspace_id,
        before,
        query.check_id.as_deref(),
    )
    .await
    .map_err(store_error)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(RemediationTaskPage {
        workspace_id: member.workspace_id,
        member_id: member.member_id,
        tasks,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/remediations", operation_id = "assignRemediationTask",
    request_body = AssignRemediationTask,
    responses(
        (status = 200, description = "RemediationTask assigned, reassigned or replayed for the same request", body = RemediationTask),
        (status = 400, description = "Invalid request, owner or a due date before today (UTC)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session or operator role refused", body = ApiError),
        (status = 404, description = "Check unavailable in this workspace", body = ApiError),
        (status = 409, description = "Check not failed, due date fixed, task closed or request reused", body = ApiError),
        (status = 500, description = "RemediationTask could not be recorded", body = ApiError)
    )
)]
pub(crate) async fn assign(
    State(state): State<AppState>,
    headers: HeaderMap,
    input: Result<Json<AssignRemediationTask>, JsonRejection>,
) -> Result<Json<RemediationTask>, ApiFailure> {
    let Json(input) = input.map_err(|_| invalid_request())?;
    if !valid_id(&input.request_id)
        || !valid_id(&input.owner_member_id)
        || !valid_check(&input.check_id)
    {
        return Err(invalid_request());
    }
    let (mut tx, member) =
        mutation(&state, &headers, &input.workspace_id, &input.member_id).await?;
    let task = store::assign(
        &mut tx,
        &member,
        store::Assignment {
            request_id: input.request_id,
            check_id: input.check_id,
            owner_member_id: input.owner_member_id,
            due_on: input.due_on,
        },
    )
    .await
    .map_err(store_error)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(task))
}

#[utoipa::path(
    post, path = "/api/remediations/{id}/proof", operation_id = "recordRemediationProof",
    params(("id" = String, Path, description = "Remediation task ID")),
    request_body = RecordRemediationProof,
    responses(
        (status = 200, description = "RemediationTask closed by a later complete passing check", body = RemediationTask),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session or operator role refused", body = ApiError),
        (status = 404, description = "RemediationTask or check unavailable in this workspace", body = ApiError),
        (status = 409, description = "Proof is not a later complete passing run of the same subject, or conflicts", body = ApiError),
        (status = 500, description = "Proof could not be recorded", body = ApiError)
    )
)]
pub(crate) async fn prove(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    input: Result<Json<RecordRemediationProof>, JsonRejection>,
) -> Result<Json<RemediationTask>, ApiFailure> {
    let Json(input) = input.map_err(|_| invalid_request())?;
    let id = parse_id(&id)?;
    if !valid_check(&input.proof_check_id) {
        return Err(invalid_request());
    }
    let (mut tx, member) =
        mutation(&state, &headers, &input.workspace_id, &input.member_id).await?;
    let task = store::prove(&mut tx, &member, id, &input.proof_check_id)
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
    state.access.require_origin(headers)?;
    let member = github_routes::operator(state, headers).await?;
    if member.workspace_id != workspace {
        return Err(api_error(StatusCode::NOT_FOUND, "not_found"));
    }
    if member.member_id != member_id {
        return Err(github_routes::denied());
    }
    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    github_routes::require_same_operator_for_write(&mut tx, &state.access, headers, &member)
        .await?;
    Ok((tx, member))
}

fn valid_check(value: &str) -> bool {
    (1..=256).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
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
        store::Error::NotEligible => api_error(StatusCode::CONFLICT, "remediation_not_eligible"),
        store::Error::DueDateFixed => api_error(StatusCode::CONFLICT, "due_date_fixed"),
        store::Error::InvalidDueDate => api_error(StatusCode::BAD_REQUEST, "invalid_due_date"),
        store::Error::InvalidProof => api_error(StatusCode::CONFLICT, "invalid_remediation_proof"),
        store::Error::Conflict => api_error(StatusCode::CONFLICT, "remediation_conflict"),
        store::Error::Storage(error) => access::unavailable(error),
    }
}

#[cfg(test)]
mod tests;
