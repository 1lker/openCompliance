//! Remediation tasks for every source of a failed check or finding: owner, due date fixed when
//! recorded, and closure by a later complete passing run of the same subject (automated sources),
//! by a recorded fix with an evidence document (findings and noted exceptions), or by an
//! operator's decision with a note (vendor findings).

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
    control_register::{TEXT_MAX, invalid as invalid_request, positive_id, text},
    github_routes, valid_id,
};

pub(crate) mod constants;
pub(crate) mod store;

pub(crate) use store::{DueDateDefaults, RemediationTask, Severity, SourceKind};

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
    /// The failed check, the check with the noted exception, the finding, or the vendor finding.
    source_id: String,
    owner_member_id: String,
    /// How urgent the fix is. Fixed when the task is first recorded.
    severity: Severity,
    /// Day the fix is due (UTC); the severity's default when absent. Fixed when the task is first
    /// recorded.
    due_on: Option<NaiveDate>,
    /// Why the due date differs from the severity's default; required when it does.
    due_reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DueDateQuery {
    source_kind: SourceKind,
    source_id: String,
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

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CloseRemediationTask {
    workspace_id: String,
    member_id: String,
    /// Why the task can close, up to 2,000 characters.
    note: String,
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
        (status = 400, description = "Invalid request or owner, a due date before today (UTC), or a due date other than the default without a reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session or operator role refused", body = ApiError),
        (status = 404, description = "Source unavailable in this workspace", body = ApiError),
        (status = 409, description = "Source not failing or already fixed, severity or due date fixed, or request reused", body = ApiError),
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
    let due_reason = input
        .due_reason
        .as_deref()
        .map(|reason| text(reason, TEXT_MAX))
        .transpose()?;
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
            severity: input.severity,
            due_on: input.due_on,
            due_reason,
        },
    )
    .await
    .map_err(store_error)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(task))
}

#[utoipa::path(
    get, path = "/api/remediations/due-dates", operation_id = "getRemediationDueDates",
    params(("sourceKind" = SourceKind, Query, description = "Source kind of the record a task would be opened from"),
           ("sourceId" = String, Query, description = "The failed check, the check with the noted exception, or the finding")),
    responses(
        (status = 200, description = "Default due date of each severity for a source that can take a task now", body = DueDateDefaults),
        (status = 400, description = "Invalid source", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator role required", body = ApiError),
        (status = 404, description = "Source unavailable in this workspace", body = ApiError),
        (status = 409, description = "Source not failing or already fixed", body = ApiError),
        (status = 500, description = "Due dates unavailable", body = ApiError)
    )
)]
pub(crate) async fn due_dates(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<DueDateQuery>, QueryRejection>,
) -> Result<Json<DueDateDefaults>, ApiFailure> {
    let Query(query) = query.map_err(|_| invalid_request())?;
    if !valid_check(&query.source_id) {
        return Err(invalid_request());
    }
    let member = github_routes::operator(&state, &headers).await?;
    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    let defaults = store::due_date_defaults(
        &mut tx,
        &member.workspace_id,
        query.source_kind,
        &query.source_id,
    )
    .await
    .map_err(store_error)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(defaults))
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

#[utoipa::path(
    post, path = "/api/remediations/{id}/close", operation_id = "closeRemediationTask",
    params(("id" = String, Path, description = "Remediation task ID")),
    request_body = CloseRemediationTask,
    responses(
        (status = 200, description = "Task closed by decision with the note, or replayed with the same note", body = RemediationTask),
        (status = 400, description = "Invalid request or a missing note", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session or operator role refused", body = ApiError),
        (status = 404, description = "Task unavailable in this workspace", body = ApiError),
        (status = 409, description = "The source closes by a passing run or by fix evidence, or the task closed with another note", body = ApiError),
        (status = 500, description = "Closure could not be recorded", body = ApiError)
    )
)]
pub(crate) async fn close(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    input: Result<Json<CloseRemediationTask>, JsonRejection>,
) -> Result<Json<RemediationTask>, ApiFailure> {
    let Json(input) = input.map_err(|_| invalid_request())?;
    let id = positive_id(&id)?;
    let note = text(&input.note, TEXT_MAX)?;
    let (mut tx, member) =
        mutation(&state, &headers, &input.workspace_id, &input.member_id).await?;
    let task = store::close(&mut tx, &member, id, &note)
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
        store::Error::SeverityFixed => api_error(StatusCode::CONFLICT, "severity_fixed"),
        store::Error::InvalidDueDate => api_error(StatusCode::BAD_REQUEST, "invalid_due_date"),
        store::Error::DueReasonRequired => {
            api_error(StatusCode::BAD_REQUEST, "due_reason_required")
        }
        store::Error::Conflict => api_error(StatusCode::CONFLICT, "remediation_conflict"),
        store::Error::Storage(error) => access::unavailable(error),
    }
}

#[cfg(test)]
pub(crate) mod tests;
