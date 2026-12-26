//! Remediation tasks for every source of a failed check or finding: owner, due date fixed when
//! recorded, and closure by a later complete passing run of the same subject (automated sources),
//! by a fix its assignee recorded with an evidence document and program management verified
//! (external findings, vendor findings, and noted exceptions), or by an operator's decision with
//! a note (control reviews, or vendor findings when no fix is recorded).

use axum::{
    Extension, Json,
    body::Body,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connection_wait, errors,
    evidence_documents::{
        self, Classification, DocumentUpload, NewDocumentFields, OwnerCheck, names_as_seen_by,
        settings::DocumentLimits,
    },
    github_inventory, github_routes,
    limits::{TEXT_MAX, TITLE_MAX},
    people, valid_id,
    validation::{positive_id, text},
};

pub mod ad_hoc;
pub mod constants;
pub mod control_reviews;
pub mod store;

pub use store::{
    DueDateDefaults, REMEDIATION_OWNERS, RemediationClosureWithoutProof, RemediationListStatus,
    RemediationTask, Severity, SourceKind,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListQuery {
    before: Option<String>,
    check_id: Option<String>,
    source_kind: Option<SourceKind>,
    source_id: Option<String>,
    status: Option<RemediationListStatus>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RemediationTaskPage {
    workspace_id: String,
    member_id: String,
    tasks: Vec<RemediationTask>,
    next_before: Option<String>,
    /// Whether the check named by `checkId` can take a new task now: it failed, no later run
    /// proved it fixed and no closed task settled it. Null without `checkId`, and for a member who
    /// does not manage the program and so opens no task.
    takes_task: Option<bool>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AssignRemediationTask {
    workspace_id: String,
    member_id: String,
    request_id: String,
    source_kind: SourceKind,
    /// The failed check, the check with the noted exception, the finding, or the vendor finding.
    source_id: String,
    owner_member_id: String,
    /// How urgent the fix is. Required when opening a new task and fixed once recorded; omitted
    /// when reassigning a migrated GitHub task that carries no severity.
    #[serde(default)]
    severity: Option<Severity>,
    /// Day the fix is due (UTC); the severity's default when absent. Fixed when the task is first
    /// recorded.
    due_on: Option<NaiveDate>,
    /// Why the due date differs from the severity's default; required when it does.
    #[schema(max_length = 2000)]
    due_reason: Option<String>,
    /// Who owned the source's open task when it was read; empty when it had no open task or no
    /// owner. When somebody else owns it by now, nothing is recorded and the answer is 409
    /// `revision_changed`. Without it, the task goes to the new owner whoever has it.
    #[serde(default)]
    expected_owner_member_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DueDateQuery {
    source_kind: SourceKind,
    source_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordRemediationFix {
    workspace_id: String,
    member_id: String,
    /// Evidence document of the fix.
    document_id: String,
    document_version: i32,
}

/// The query of a fix document upload, as for any document upload.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FixDocumentFile {
    workspace_id: String,
    member_id: String,
    request_id: String,
    title: String,
    classification: Classification,
    file_name: String,
    sha256: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifyRemediationFix {
    workspace_id: String,
    member_id: String,
    /// The task's `fixedAt` as it was read; a decision on a fix that was replaced since is refused.
    #[schema(required = true, value_type = DateTime<Utc>)]
    #[serde(default)]
    expected_fixed_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SendBackRemediationFix {
    workspace_id: String,
    member_id: String,
    /// The task's `fixedAt` as it was read; a decision on a fix that was replaced since is refused.
    #[schema(required = true, value_type = DateTime<Utc>)]
    #[serde(default)]
    expected_fixed_at: Option<DateTime<Utc>>,
    /// Why the recorded fix is sent back to the assignee, up to 2,000 characters.
    #[schema(max_length = 2000)]
    reason: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CloseRemediationTask {
    workspace_id: String,
    member_id: String,
    /// Why the task can close, up to 2,000 characters.
    #[schema(max_length = 2000)]
    note: String,
    /// Close the task as not relevant, with the note as its justification. Allowed on vendor
    /// finding and data subject request tasks only, and not by the task's own
    /// assignee while another member manages the program.
    #[serde(default)]
    not_relevant: bool,
}

#[utoipa::path(
    get, path = "/api/remediations", operation_id = "listRemediationTasks",
    params(("before" = Option<String>, Query, description = "Return tasks before this task ID"),
           ("checkId" = Option<String>, Query, description = "Only the tasks of this check's subject: its rule and target for a connector check"),
           ("sourceKind" = Option<SourceKind>, Query, description = "Only the tasks of this source kind; requires sourceId"),
           ("sourceId" = Option<String>, Query, description = "Only the tasks of this source's subject"),
           ("status" = Option<RemediationListStatus>, Query, description = "Filter by lifecycle state: open (open or awaiting fix verification) or closed (verified or closed without proof)")),
    responses(
        (status = 200, description = "Remediation tasks of every check source, newest first", body = RemediationTaskPage),
        (status = 400, description = "Invalid cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator role required", body = ApiError),
        (status = 500, description = "Tasks unavailable", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ListQuery>, QueryRejection>,
) -> Result<Json<RemediationTaskPage>, AppError> {
    let Query(query) = query.map_err(|_| errors::invalid())?;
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
        _ => return Err(errors::invalid()),
    };
    let member = access::current_member(&state, &headers).await?;
    let github_installation = github_inventory::current_installation(&state, &member.workspace_id);
    let mut tx = connection_wait::begin(&state.pool)
        .await
        .map_err(errors::database_unavailable)?;
    let (mut tasks, next_before) = store::list(
        &mut tx,
        &member.workspace_id,
        member.contribution_scope(),
        before,
        filter,
        query.status,
        github_installation,
    )
    .await
    .map_err(store_error)?;
    let takes_task = match filter {
        store::Filter::Check(check) if member.program_work_scope().is_none() => Some(
            store::takes_task(&mut tx, &member.workspace_id, check, github_installation)
                .await
                .map_err(store_error)?,
        ),
        _ => None,
    };
    names_as_seen_by(&member, &mut tasks);
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RemediationTaskPage {
        workspace_id: member.workspace_id,
        member_id: member.member_id,
        tasks,
        next_before,
        takes_task,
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
        (status = 409, description = "Source not failing or already fixed, severity or due date fixed, request reused, another owner than the expected one, or a new owner asked for a task whose fix is recorded", body = ApiError),
        (status = 500, description = "RemediationTask could not be recorded", body = ApiError)
    )
)]
pub async fn assign(
    State(state): State<AppState>,
    headers: HeaderMap,
    input: Result<Json<AssignRemediationTask>, JsonRejection>,
) -> Result<Json<RemediationTask>, AppError> {
    let Json(input) = input.map_err(|_| errors::invalid())?;
    if !valid_id(&input.request_id)
        || !valid_id(&input.owner_member_id)
        || !valid_check(&input.source_id)
        || input
            .expected_owner_member_id
            .as_ref()
            .is_some_and(|owner| !owner.is_empty() && !valid_id(owner))
    {
        return Err(errors::invalid());
    }
    let due_reason = input
        .due_reason
        .as_deref()
        .map(|reason| text(reason, TEXT_MAX))
        .transpose()?;
    let (mut tx, member) =
        mutation(&state, &headers, &input.workspace_id, &input.member_id).await?;
    let github_installation = github_inventory::current_installation(&state, &member.workspace_id);
    let mut task = store::open(
        &mut tx,
        &member,
        store::Opening {
            request_id: input.request_id,
            source_kind: input.source_kind.for_new_task(),
            source_id: input.source_id,
            owner_member_id: input.owner_member_id,
            severity: input.severity,
            due_on: input.due_on,
            due_reason,
            expected_owner_member_id: input.expected_owner_member_id,
            automatic: false,
        },
        github_installation,
    )
    .await
    .map_err(store_error)?;
    names_as_seen_by(&member, [&mut task]);
    tx.commit().await.map_err(errors::database_unavailable)?;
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
pub async fn due_dates(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<DueDateQuery>, QueryRejection>,
) -> Result<Json<DueDateDefaults>, AppError> {
    let Query(query) = query.map_err(|_| errors::invalid())?;
    if !valid_check(&query.source_id) {
        return Err(errors::invalid());
    }
    let member = access::current_member(&state, &headers).await?;
    let github_installation = github_inventory::current_installation(&state, &member.workspace_id);
    let mut tx = connection_wait::begin(&state.pool)
        .await
        .map_err(errors::database_unavailable)?;
    let defaults = store::due_date_defaults(
        &mut tx,
        &member.workspace_id,
        query.source_kind.for_new_task(),
        &query.source_id,
        github_installation,
    )
    .await
    .map_err(store_error)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(defaults))
}

#[utoipa::path(
    post, path = "/api/remediations/{id}/fix", operation_id = "recordRemediationFix",
    params(("id" = String, Path, description = "Remediation task ID")),
    request_body = RecordRemediationFix,
    responses(
        (status = 200, description = "Fix recorded or replaced with its evidence document, or replayed with the same version; the task stays open until program management verifies it", body = RemediationTask),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session or operator role refused", body = ApiError),
        (status = 404, description = "Task or document version unavailable in this workspace, or the task is assigned to another member", body = ApiError),
        (status = 409, description = "The source closes only by a later complete passing run, the task was already verified with other evidence, or the member is not the task's assignee (who records the fix)", body = ApiError),
        (status = 500, description = "Fix could not be recorded", body = ApiError)
    )
)]
pub async fn fix(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    input: Result<Json<RecordRemediationFix>, JsonRejection>,
) -> Result<Json<RemediationTask>, AppError> {
    let Json(input) = input.map_err(|_| errors::invalid())?;
    let id = positive_id(&id)?;
    let document = positive_id(&input.document_id)?;
    if input.document_version < 1 {
        return Err(errors::invalid());
    }
    let (mut tx, member) =
        mutation(&state, &headers, &input.workspace_id, &input.member_id).await?;
    let mut task = store::fix(&mut tx, &member, id, document, input.document_version)
        .await
        .map_err(store_error)?;
    names_as_seen_by(&member, [&mut task]);
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(task))
}

#[utoipa::path(
    post, path = "/api/remediations/{id}/verify", operation_id = "verifyRemediationFix",
    params(("id" = String, Path, description = "Remediation task ID")),
    request_body = VerifyRemediationFix,
    responses(
        (status = 200, description = "The recorded fix verified, which closes the task, or the task already verified", body = RemediationTask),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session or program management refused", body = ApiError),
        (status = 404, description = "Task unavailable in this workspace", body = ApiError),
        (status = 409, description = "No fix is recorded yet, the source closes by a passing run or a decision, or the member recorded the fix while another member holds program management", body = ApiError),
        (status = 500, description = "Verification could not be recorded", body = ApiError)
    )
)]
pub async fn verify(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    input: Result<Json<VerifyRemediationFix>, JsonRejection>,
) -> Result<Json<RemediationTask>, AppError> {
    let Json(input) = input.map_err(|_| errors::invalid())?;
    let id = positive_id(&id)?;
    let (mut tx, member) =
        mutation(&state, &headers, &input.workspace_id, &input.member_id).await?;
    let mut task = store::verify(&mut tx, &member, id, input.expected_fixed_at)
        .await
        .map_err(store_error)?;
    names_as_seen_by(&member, [&mut task]);
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(task))
}

#[utoipa::path(
    post, path = "/api/remediations/{id}/send-back", operation_id = "sendBackRemediationFix",
    params(("id" = String, Path, description = "Remediation task ID")),
    request_body = SendBackRemediationFix,
    responses(
        (status = 200, description = "The recorded fix sent back with its reason; the task returns to open while history keeps the returned fix", body = RemediationTask),
        (status = 400, description = "Invalid request or a missing reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session or program management refused", body = ApiError),
        (status = 404, description = "Task unavailable in this workspace", body = ApiError),
        (status = 409, description = "No fix is recorded yet, the task is already verified, or the source closes by a passing run or a decision", body = ApiError),
        (status = 500, description = "Send-back could not be recorded", body = ApiError)
    )
)]
pub async fn send_back(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    input: Result<Json<SendBackRemediationFix>, JsonRejection>,
) -> Result<Json<RemediationTask>, AppError> {
    let Json(input) = input.map_err(|_| errors::invalid())?;
    let id = positive_id(&id)?;
    let reason = text(&input.reason, TEXT_MAX)?;
    let (mut tx, member) =
        mutation(&state, &headers, &input.workspace_id, &input.member_id).await?;
    let mut task = store::send_back(&mut tx, &member, id, &reason, input.expected_fixed_at)
        .await
        .map_err(store_error)?;
    names_as_seen_by(&member, [&mut task]);
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(task))
}

#[utoipa::path(
    get, path = "/api/remediations/{id}", operation_id = "readRemediationTask",
    params(("id" = String, Path, description = "Remediation task ID")),
    responses(
        (status = 200, description = "The task, with the result and observations of the check it names", body = RemediationTask),
        (status = 400, description = "Invalid task ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role refused", body = ApiError),
        (status = 404, description = "Task unavailable in this workspace, or assigned to another member", body = ApiError),
        (status = 500, description = "Task unavailable", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<RemediationTask>, AppError> {
    let id = positive_id(&id)?;
    let member = access::current_member(&state, &headers).await?;
    let mut tx = connection_wait::begin(&state.pool)
        .await
        .map_err(errors::database_unavailable)?;
    let mut task = store::read(&mut tx, &member, id)
        .await
        .map_err(store_error)?;
    names_as_seen_by(&member, [&mut task]);
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(task))
}

#[utoipa::path(
    post, path = "/api/remediations/{id}/documents", operation_id = "uploadRemediationFixDocument",
    params(
        ("id" = String, Path, description = "Remediation task ID"),
        ("workspaceId" = String, Query, description = "Active workspace"),
        ("memberId" = String, Query, description = "Signed-in member"),
        ("requestId" = String, Query, description = "Idempotency key for this upload"),
        ("title" = String, Query, description = "Document title"),
        ("classification" = Classification, Query, description = "Document classification"),
        ("fileName" = String, Query, description = "Original file name"),
        ("sha256" = String, Query, description = "SHA-256 of the file computed by the client, prefixed with sha256:")
    ),
    request_body(content = Vec<u8>, description = "The original file bytes. Content-Type must be on the allow-list, and the file name extension and contents must match it.", content_type = "application/octet-stream"),
    responses(
        (status = 200, description = "Original upload for the exact request", body = DocumentUpload),
        (status = 201, description = "Fix document and its first version stored for the assignee to record as the fix; the member who assigned the task owns it", body = DocumentUpload),
        (status = 400, description = "Invalid metadata, file name or empty file, or the declared hash does not match the bytes", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Task unavailable in this workspace, or assigned to another member", body = ApiError),
        (status = 409, description = "The task closes by a passing run or a decision, is already verified, the member is not the task's assignee, or the request ID belongs to a different upload", body = ApiError),
        (status = 413, description = "File exceeds the configured size limit", body = ApiError),
        (status = 415, description = "File type is not on the allow-list, or the file name or contents do not match it", body = ApiError),
        (status = 422, description = "The malware scanner found something in the file (file_malware_found) or could not look into all of it (file_not_scannable); nothing was stored", body = ApiError),
        (status = 500, description = "Document could not be stored", body = ApiError),
        (status = 503, description = "Private document storage is not configured, or the malware scanner did not answer (malware_scanner_unavailable)", body = ApiError)
    )
)]
pub async fn upload(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<FixDocumentFile>, QueryRejection>,
    body: Body,
) -> Result<(StatusCode, Json<DocumentUpload>), AppError> {
    let id = positive_id(&id)?;
    let input = query.ok().map(|Query(input)| input);
    // The body streams with no pooled connection held: access is checked before it is read and
    // again, in the transaction that stores it, after it arrived.
    let (tx, member, _) = upload_scope(&state, &headers, id, input.as_ref()).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let input = input.ok_or_else(errors::invalid)?;
    evidence_documents::storage(&state)?;
    let limits = evidence_documents::configured(limits);
    let received = evidence_documents::receive(
        &state,
        &member,
        &limits,
        &headers,
        &input.file_name,
        Some(&input.sha256),
        body,
    )
    .await?;
    let (tx, member, owner) = upload_scope(&state, &headers, id, Some(&input)).await?;
    let title = text(&input.title, TITLE_MAX)?;
    let role = member.role;
    let key = format!("remediation-task-{id}-{}", input.request_id);
    let (status, Json(mut upload)) = evidence_documents::create_document(
        &state,
        tx,
        member,
        NewDocumentFields {
            title: &title,
            classification: input.classification,
            owner_member_id: &owner,
            request_id: &key,
            evidence_request: None,
            api_token_id: None,
        },
        received,
        OwnerCheck::FromRecord,
    )
    .await?;
    people::as_seen_by(role, [&mut upload]);
    Ok((status, Json(upload)))
}

/// The member bound to a fix document upload for task `id`, and who will own the document.
async fn upload_scope(
    state: &AppState,
    headers: &HeaderMap,
    id: i64,
    input: Option<&FixDocumentFile>,
) -> Result<(Transaction<'static, Postgres>, Member, String), AppError> {
    let (mut tx, member) = access::guard(state, headers).await?;
    let input = input.ok_or_else(errors::invalid)?;
    evidence_documents::bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let owner = store::fix_document_owner(&mut tx, &member, id)
        .await
        .map_err(store_error)?;
    Ok((tx, member, owner))
}

#[utoipa::path(
    post, path = "/api/remediations/{id}/close", operation_id = "closeRemediationTask",
    params(("id" = String, Path, description = "Remediation task ID")),
    request_body = CloseRemediationTask,
    responses(
        (status = 200, description = "Task closed by decision (or without proof while its connector is disconnected or its test passed with resources left out) with the note, or replayed with the same note", body = RemediationTask),
        (status = 400, description = "Invalid request or a missing note", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session or operator role refused", body = ApiError),
        (status = 404, description = "Task unavailable in this workspace", body = ApiError),
        (status = 409, description = "The connector is still connected (connector_connected), a fix document is already recorded awaiting verification (remediation_fix_recorded), the source closes only by fix evidence (remediation_not_eligible), or the task was already verified or closed by proof or another note (remediation_conflict)", body = ApiError),
        (status = 500, description = "Closure could not be recorded", body = ApiError)
    )
)]
pub async fn close(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    input: Result<Json<CloseRemediationTask>, JsonRejection>,
) -> Result<Json<RemediationTask>, AppError> {
    let Json(input) = input.map_err(|_| errors::invalid())?;
    let id = positive_id(&id)?;
    let note = text(&input.note, TEXT_MAX)?;
    let (mut tx, member) =
        close_mutation(&state, &headers, &input.workspace_id, &input.member_id).await?;
    let mut task = store::close(&mut tx, &member, id, &note, input.not_relevant)
        .await
        .map_err(store_error)?;
    names_as_seen_by(&member, [&mut task]);
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(task))
}

/// Like [`mutation`], but acquires `FOR SHARE` on the `workspaces` row before
/// `require_same_member` locks `workspace_members`. Preserving the global
/// `workspaces -> workspace_members` lock order (matching `access::guard_locking_workspace`)
/// prevents deadlocks with membership/connector workspace locks while serializing Slack
/// close-without-proof against Slack connect/disconnect (`FOR NO KEY UPDATE` on `workspaces`;
/// PostgreSQL Explicit Locking:
/// <https://www.postgresql.org/docs/current/explicit-locking.html#LOCKING-ROWS>).
async fn close_mutation(
    state: &AppState,
    headers: &HeaderMap,
    workspace: &str,
    member_id: &str,
) -> Result<(Transaction<'static, Postgres>, Member), AppError> {
    state.access.require_origin(headers)?;
    let member = access::current_member(state, headers).await?;
    if member.workspace_id != workspace {
        return Err(errors::not_found());
    }
    if member.member_id != member_id {
        return Err(github_routes::denied());
    }
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    sqlx::query("SELECT 1 FROM workspaces WHERE id = $1 FOR SHARE")
        .bind(&member.workspace_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, state, headers, &member).await?;
    Ok((tx, member))
}

async fn mutation(
    state: &AppState,
    headers: &HeaderMap,
    workspace: &str,
    member_id: &str,
) -> Result<(Transaction<'static, Postgres>, Member), AppError> {
    let member = access::current_member(state, headers).await?;
    if member.workspace_id != workspace {
        return Err(errors::not_found());
    }
    if member.member_id != member_id {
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

pub fn valid_check(value: &str) -> bool {
    (1..=256).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

/// Tells `owner` that the member gave them the task `id`, unless they took it themselves.
pub async fn tell_owner(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: i64,
    owner: &str,
) -> Result<(), AppError> {
    store::tell_owner(tx, &member.workspace_id, id, Some(&member.member_id), owner)
        .await
        .map_err(store_error)
}

fn store_error(error: store::Error) -> AppError {
    match error {
        // Another member's task reads as not found, as another member's evidence request does.
        store::Error::NotFound | store::Error::NotAssigned => errors::not_found(),
        store::Error::InvalidOwner => errors::invalid_code(ErrorCode::InvalidRemediationOwner),
        store::Error::SeverityRequired => errors::invalid(),
        store::Error::NotEligible => errors::conflict(ErrorCode::RemediationNotEligible),
        store::Error::DueDateFixed => errors::conflict(ErrorCode::DueDateFixed),
        store::Error::SeverityFixed => errors::conflict(ErrorCode::SeverityFixed),
        store::Error::InvalidDueDate => errors::invalid_code(ErrorCode::InvalidDueDate),
        store::Error::DueReasonRequired => errors::invalid_code(ErrorCode::DueReasonRequired),
        store::Error::Conflict => errors::conflict(ErrorCode::RemediationConflict),
        store::Error::NotFixed => errors::conflict(ErrorCode::RemediationNotFixed),
        store::Error::FixVersionRequired => {
            errors::invalid_code(ErrorCode::ExpectedFixedAtRequired)
        }
        store::Error::FixChanged | store::Error::OwnerChanged => {
            errors::conflict(ErrorCode::RevisionChanged)
        }
        store::Error::NotAssignee => errors::conflict(ErrorCode::RemediationNotAssignee),
        store::Error::FixRecorded => errors::conflict(ErrorCode::RemediationFixRecorded),
        store::Error::SelfVerification => errors::conflict(ErrorCode::RemediationSelfVerification),
        store::Error::ConnectorConnected => errors::conflict(ErrorCode::ConnectorConnected),
        store::Error::InputStorage(error) => errors::database_input(error),
        store::Error::Storage(error) => errors::database_unavailable(error),
    }
}
