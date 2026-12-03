//! Remediation tasks for every source of a failed check or finding: owner, due date fixed when
//! recorded, and closure by a later complete passing run of the same subject (automated sources)
//! or by a recorded fix with an evidence document (other sources).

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
    api_error,
    control_register::{invalid as invalid_request, positive_id},
    github_routes, valid_id,
};

pub(crate) mod store;

pub(crate) use store::{RemediationTask, SourceKind};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ListQuery {
    before: Option<String>,
    check_id: Option<String>,
    source_kind: Option<SourceKind>,
    source_id: Option<String>,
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
    source_kind: SourceKind,
    /// The failed check, the check with the noted exception, or the finding.
    source_id: String,
    owner_member_id: String,
    /// Day the fix is due (UTC). Fixed when the task is first recorded.
    due_on: NaiveDate,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RecordRemediationFix {
    workspace_id: String,
    member_id: String,
    /// Evidence document of the fix.
    document_id: String,
    document_version: i32,
}

#[utoipa::path(
    get, path = "/api/remediations", operation_id = "listRemediationTasks",
    params(("before" = Option<String>, Query, description = "Return tasks before this task ID"),
           ("checkId" = Option<String>, Query, description = "Only the tasks of this check's subject: its rule and target for a connector check"),
           ("sourceKind" = Option<SourceKind>, Query, description = "Only the tasks of this source kind; requires sourceId"),
           ("sourceId" = Option<String>, Query, description = "Only the tasks of this source's subject")),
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
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let filter = match (
        query.check_id.as_deref(),
        query.source_kind,
        query.source_id.as_deref(),
    ) {
        (None, None, None) => store::Filter::All,
        (Some(check), None, None) if valid_check(check) => store::Filter::Check(check),
        (None, Some(kind), Some(source)) if valid_check(source) => {
            store::Filter::Source(kind, source)
        }
        _ => return Err(invalid_request()),
    };
    let member = github_routes::operator(&state, &headers).await?;
    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    let (tasks, next_before) = store::list(&mut tx, &member.workspace_id, before, filter)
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
        (status = 200, description = "Task of the source's subject opened, reassigned, returned or replayed for the same request", body = RemediationTask),
        (status = 400, description = "Invalid request, owner or a due date before today (UTC)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session or operator role refused", body = ApiError),
        (status = 404, description = "Source unavailable in this workspace", body = ApiError),
        (status = 409, description = "Source not failing or already fixed, due date fixed, or request reused", body = ApiError),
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
        || !valid_check(&input.source_id)
    {
        return Err(invalid_request());
    }
    let (mut tx, member) =
        mutation(&state, &headers, &input.workspace_id, &input.member_id).await?;
    let task = store::open(
        &mut tx,
        &member,
        store::Opening {
            request_id: input.request_id,
            source_kind: input.source_kind,
            source_id: input.source_id,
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
    post, path = "/api/remediations/{id}/fix", operation_id = "recordRemediationFix",
    params(("id" = String, Path, description = "Remediation task ID")),
    request_body = RecordRemediationFix,
    responses(
        (status = 200, description = "Task closed with the evidence document of the fix", body = RemediationTask),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session or operator role refused", body = ApiError),
        (status = 404, description = "Task or document version unavailable in this workspace", body = ApiError),
        (status = 409, description = "The source closes only by a later complete passing run, or the task closed with other evidence", body = ApiError),
        (status = 500, description = "Fix could not be recorded", body = ApiError)
    )
)]
pub(crate) async fn fix(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    input: Result<Json<RecordRemediationFix>, JsonRejection>,
) -> Result<Json<RemediationTask>, ApiFailure> {
    let Json(input) = input.map_err(|_| invalid_request())?;
    let id = positive_id(&id)?;
    let document = positive_id(&input.document_id)?;
    if input.document_version < 1 {
        return Err(invalid_request());
    }
    let (mut tx, member) =
        mutation(&state, &headers, &input.workspace_id, &input.member_id).await?;
    let task = store::fix(&mut tx, &member, id, document, input.document_version)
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

fn store_error(error: store::Error) -> ApiFailure {
    match error {
        store::Error::NotFound => api_error(StatusCode::NOT_FOUND, "not_found"),
        store::Error::InvalidOwner => {
            api_error(StatusCode::BAD_REQUEST, "invalid_remediation_owner")
        }
        store::Error::NotEligible => api_error(StatusCode::CONFLICT, "remediation_not_eligible"),
        store::Error::DueDateFixed => api_error(StatusCode::CONFLICT, "due_date_fixed"),
        store::Error::InvalidDueDate => api_error(StatusCode::BAD_REQUEST, "invalid_due_date"),
        store::Error::Conflict => api_error(StatusCode::CONFLICT, "remediation_conflict"),
        store::Error::Storage(error) => access::unavailable(error),
    }
}

#[cfg(test)]
mod tests;
