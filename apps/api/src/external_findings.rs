use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member, Role},
    api_error,
    control_register::positive_id,
    evidence_documents::{self, settings::DocumentLimits},
    evidence_store::validate_digest,
    page_cursor::{AfterQuery, after_cursor},
    people::{self, NamesPeople, PersonRef, person_sql},
    valid_id,
};

pub(crate) mod report_files;

use report_files::ReportFile;

const FINDING_SCOPE: &str = "f.workspace_id = $1 AND ($2 OR EXISTS (
    SELECT 1 FROM external_finding_assignments a
    WHERE a.workspace_id = f.workspace_id AND a.finding_id = f.id AND a.member_id = $3
))";
const PAGE_SIZE: usize = 50;
/// Report columns with the stored original report file, if any, for a report aliased `r`.
pub(crate) const REPORT_COLUMNS: &str = "r.id, r.finding_id, r.revision_number,
    r.recorded_by_member_id, r.assessed_on, r.recorded_at, r.document_reference,
    r.document_digest, r.summary, r.outcome,
    (SELECT json_build_object('id', f.id::text, 'fileName', f.file_name, 'sizeBytes', f.size_bytes,
         'contentType', f.content_type, 'digest', 'sha256:' || f.content_digest,
         'uploadedAt', f.uploaded_at)
     FROM external_finding_report_files f
     WHERE (f.workspace_id, f.finding_id, f.id) = (r.workspace_id, r.finding_id, r.file_id)) AS file";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct FindingRequestBinding {
    workspace_id: String,
    member_id: String,
    request_id: String,
}

impl FindingRequestBinding {
    fn authorize(&self, member: &Member) -> Result<(), ApiFailure> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(api_error(StatusCode::FORBIDDEN, "session_binding_mismatch"));
        }
        if !valid_id(&self.request_id) {
            return Err(invalid_request());
        }
        Ok(())
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CreateFinding {
    #[serde(flatten)]
    binding: FindingRequestBinding,
    title: String,
    scope: String,
    tester_member_id: String,
    remediation_owner_member_id: String,
}

#[derive(Clone, Copy, PartialEq, Deserialize, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "external_report_outcome", rename_all = "snake_case")]
enum ReportOutcome {
    FindingConfirmed,
    Resolved,
    StillOpen,
    Inconclusive,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RecordReport {
    #[serde(flatten)]
    binding: FindingRequestBinding,
    assessed_on: NaiveDate,
    /// Opaque reference to a document the testing organization keeps. Send it with
    /// documentDigest only when the report stays with the custodian.
    document_reference: Option<String>,
    /// SHA-256 of the exact document bytes the custodian keeps, prefixed with sha256:. Never sent
    /// with reportFileId: the server computes a stored file's digest itself.
    document_digest: Option<String>,
    /// The original report file uploaded to this finding by the same tester.
    report_file_id: Option<String>,
    summary: String,
    outcome: ReportOutcome,
}

/// Where the report's bytes are: stored by the server, or kept by the custodian.
enum ReportDocument {
    Stored(i64),
    Custodian { reference: String, digest: String },
}

impl RecordReport {
    fn document(&self) -> Result<ReportDocument, ApiFailure> {
        match (
            &self.document_reference,
            &self.document_digest,
            &self.report_file_id,
        ) {
            (None, None, Some(file)) => Ok(ReportDocument::Stored(positive_id(file)?)),
            (Some(reference), Some(digest), None)
                if !reference.is_empty()
                    && reference.len() <= 160
                    && reference
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
                    && digest
                        .strip_prefix("sha256:")
                        .is_some_and(|digest| validate_digest(digest).is_ok()) =>
            {
                Ok(ReportDocument::Custodian {
                    reference: reference.clone(),
                    digest: digest.clone(),
                })
            }
            _ => Err(invalid_request()),
        }
    }
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Finding {
    id: String,
    workspace_id: String,
    title: String,
    scope: String,
    created_by_member_id: String,
    tester_member_id: String,
    remediation_owner_member_id: String,
    created_at: DateTime<Utc>,
    #[sqlx(json)]
    created_by: PersonRef,
    /// The tester by display name.
    #[sqlx(json)]
    tester: PersonRef,
    /// The remediation owner by display name.
    #[sqlx(json)]
    remediation_owner: PersonRef,
}

/// The finding's people by display name, selected next to the columns of `external_findings f`.
macro_rules! finding_people {
    () => {
        concat!(
            person_sql!("f.workspace_id", "f.created_by_member_id"),
            " AS created_by, ",
            person_sql!("f.workspace_id", "f.tester_member_id"),
            " AS tester, ",
            person_sql!("f.workspace_id", "f.remediation_owner_member_id"),
            " AS remediation_owner"
        )
    };
}
const FINDING_PEOPLE: &str = finding_people!();

impl NamesPeople for Finding {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![
            &mut self.created_by,
            &mut self.tester,
            &mut self.remediation_owner,
        ]
    }
}

impl Finding {
    fn matches(&self, input: &CreateFinding) -> bool {
        self.title == input.title
            && self.scope == input.scope
            && self.tester_member_id == input.tester_member_id
            && self.remediation_owner_member_id == input.remediation_owner_member_id
    }
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Report {
    id: String,
    finding_id: String,
    revision_number: i32,
    recorded_by_member_id: String,
    assessed_on: NaiveDate,
    recorded_at: DateTime<Utc>,
    /// Custodian reference of a report that stays with the custodian; absent when the file is stored.
    #[serde(skip_serializing_if = "Option::is_none")]
    document_reference: Option<String>,
    /// SHA-256 of the report bytes, prefixed with sha256:. For a stored file the server computed it.
    document_digest: String,
    summary: String,
    outcome: ReportOutcome,
    /// The member who recorded the report, by display name.
    #[sqlx(json)]
    recorded_by: PersonRef,
    /// The stored original report file, when the tester attached one.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    file: Option<ReportFile>,
}

/// The recorder of a report of `external_finding_reports r`, by display name.
pub(crate) const RECORDED_BY: &str = concat!(
    person_sql!("r.workspace_id", "r.recorded_by_member_id"),
    " AS recorded_by"
);

impl NamesPeople for Report {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.recorded_by]
    }
}

impl Report {
    fn matches(&self, input: &RecordReport) -> bool {
        self.assessed_on == input.assessed_on
            && self.document_reference == input.document_reference
            && (input.document_digest.is_none()
                || input.document_digest.as_ref() == Some(&self.document_digest))
            && self.file.as_ref().map(|file| file.id.as_str()) == input.report_file_id.as_deref()
            && self.summary == input.summary
            && self.outcome == input.outcome
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FindingDetails {
    #[serde(flatten)]
    finding: Finding,
    reports: Vec<Report>,
    next_before_revision: Option<i32>,
    /// Limits for attaching the original report file; null when private document storage is
    /// not configured, so only the custodian reference can be recorded.
    #[schema(required = true)]
    report_file_limits: Option<DocumentLimits>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ReportPageQuery {
    before_revision: Option<i32>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FindingPage {
    findings: Vec<Finding>,
    next_after: Option<String>,
}

#[utoipa::path(
    get, path = "/api/external-findings", operation_id = "listExternalFindings",
    params(("after" = Option<String>, Query, description = "Use nextAfter from the preceding page")),
    responses(
        (status = 200, description = "Finding scopes visible to this member", body = FindingPage),
        (status = 400, description = "Invalid cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "External findings unavailable", body = ApiError)
    )
)]
pub(crate) async fn list(
    State(state): State<AppState>,
    page: Result<Query<AfterQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<FindingPage>, ApiFailure> {
    let (mut tx, member) = authorize(&state, &headers, None).await?;
    let after = after_cursor(page)?;
    let query = format!(
        "SELECT f.*, {FINDING_PEOPLE} FROM external_findings f WHERE {FINDING_SCOPE}
         AND ($4::text IS NULL OR f.id > $4) ORDER BY f.id LIMIT $5"
    );
    let mut findings = sqlx::query_as::<_, Finding>(&query)
        .bind(&member.workspace_id)
        .bind(member.role == Role::Operator)
        .bind(&member.member_id)
        .bind(after)
        .bind(PAGE_SIZE as i64 + 1)
        .fetch_all(&mut *tx)
        .await
        .map_err(access::unavailable)?;
    let next_after = if findings.len() > PAGE_SIZE {
        findings.truncate(PAGE_SIZE);
        findings.last().map(|finding| finding.id.clone())
    } else {
        None
    };
    event(&mut tx, &member, "external_finding_read", None).await?;
    tx.commit().await.map_err(access::unavailable)?;
    people::as_seen_by(member.role, &mut findings);
    Ok(Json(FindingPage {
        findings,
        next_after,
    }))
}

#[utoipa::path(
    post, path = "/api/external-findings", operation_id = "createExternalFinding",
    request_body = CreateFinding,
    responses(
        (status = 201, description = "Finding assigned to a tester and remediation owner", body = Finding),
        (status = 200, description = "Original finding returned for an identical retry", body = Finding),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Request origin or session binding refused", body = ApiError),
        (status = 404, description = "Finding or members unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID already used for different inputs", body = ApiError)
    )
)]
pub(crate) async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateFinding>, JsonRejection>,
) -> Result<(StatusCode, Json<Finding>), ApiFailure> {
    let (mut tx, member) = authorize(&state, &headers, Some(Role::Operator)).await?;
    let Json(mut input) = payload.map_err(|_| invalid_request())?;
    input.binding.authorize(&member)?;
    input.title = required_text(input.title, 160)?;
    input.scope = required_text(input.scope, 2000)?;
    if !valid_id(&input.tester_member_id) || !valid_id(&input.remediation_owner_member_id) {
        return Err(invalid_request());
    }
    let finding = sqlx::query_as::<_, Finding>(concat!(
        "SELECT f.*, ",
        finding_people!(),
        " FROM external_findings f
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3"
    ))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.binding.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    if let Some(finding) = finding {
        return retry_finding(tx, finding, &input).await;
    }
    for (id, role) in [
        (&input.tester_member_id, Role::Tester),
        (&input.remediation_owner_member_id, Role::Operator),
    ] {
        access::require_workspace_role(&mut tx, &member.workspace_id, id, role).await?;
    }
    let finding = sqlx::query_as::<_, Finding>(
        concat!(
            "INSERT INTO external_findings AS f
            (workspace_id, created_by_member_id, request_id, title, scope, tester_member_id, remediation_owner_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (workspace_id, created_by_member_id, request_id) DO NOTHING RETURNING *, ",
            finding_people!()
        ),
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.binding.request_id)
    .bind(&input.title)
    .bind(&input.scope)
    .bind(&input.tester_member_id)
    .bind(&input.remediation_owner_member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    let Some(finding) = finding else {
        let committed = sqlx::query_as::<_, Finding>(concat!(
            "SELECT f.*, ",
            finding_people!(),
            " FROM external_findings f
             WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3"
        ))
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&input.binding.request_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(access::unavailable)?;
        return retry_finding(tx, committed, &input).await;
    };
    sqlx::query(
        "INSERT INTO external_finding_assignments (workspace_id, finding_id, member_id)
         VALUES ($1, $2, $3)",
    )
    .bind(&member.workspace_id)
    .bind(&finding.id)
    .bind(&finding.tester_member_id)
    .execute(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    event(
        &mut tx,
        &member,
        "external_finding_created",
        Some(&finding.id),
    )
    .await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok((StatusCode::CREATED, Json(finding)))
}

async fn retry_finding(
    tx: Transaction<'static, Postgres>,
    finding: Finding,
    input: &CreateFinding,
) -> Result<(StatusCode, Json<Finding>), ApiFailure> {
    if !finding.matches(input) {
        return Err(conflict("request_id_reused"));
    }
    tx.commit().await.map_err(access::unavailable)?;
    Ok((StatusCode::OK, Json(finding)))
}

#[utoipa::path(
    get, path = "/api/external-findings/{id}", operation_id = "getExternalFinding",
    params(
        ("id" = String, Path, description = "External finding ID"),
        ("beforeRevision" = Option<i32>, Query, description = "Use nextBeforeRevision from the preceding page")
    ),
    responses(
        (status = 200, description = "Finding and up to 50 dated reports, newest revision first", body = FindingDetails),
        (status = 400, description = "Invalid report cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Finding unavailable in this scope", body = ApiError)
    )
)]
pub(crate) async fn read(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    Path(id): Path<String>,
    page: Result<Query<ReportPageQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<FindingDetails>, ApiFailure> {
    let (mut tx, member) = authorize(&state, &headers, None).await?;
    let mut finding = scoped_finding(&mut tx, &member, &id, false).await?;
    let Query(page) = page.map_err(|_| invalid_request())?;
    if page.before_revision.is_some_and(|revision| revision <= 0) {
        return Err(invalid_request());
    }
    let mut reports = sqlx::query_as::<_, Report>(&format!(
        "SELECT {REPORT_COLUMNS}, {RECORDED_BY} FROM external_finding_reports r
         WHERE r.workspace_id = $1 AND r.finding_id = $2
           AND ($3::integer IS NULL OR r.revision_number < $3)
         ORDER BY r.revision_number DESC LIMIT $4"
    ))
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(page.before_revision)
    .bind(PAGE_SIZE as i64 + 1)
    .fetch_all(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    let next_before_revision = if reports.len() > PAGE_SIZE {
        reports.truncate(PAGE_SIZE);
        reports.last().map(|report| report.revision_number)
    } else {
        None
    };
    event(&mut tx, &member, "external_finding_read", Some(&id)).await?;
    tx.commit().await.map_err(access::unavailable)?;
    people::as_seen_by(member.role, [&mut finding]);
    people::as_seen_by(member.role, &mut reports);
    let report_file_limits = state
        .evidence_store
        .is_some()
        .then(|| evidence_documents::configured(limits));
    Ok(Json(FindingDetails {
        finding,
        reports,
        next_before_revision,
        report_file_limits,
    }))
}

#[utoipa::path(
    post, path = "/api/external-findings/{id}/reports", operation_id = "recordExternalFindingReport",
    params(("id" = String, Path, description = "External finding ID")),
    request_body = RecordReport,
    responses(
        (status = 201, description = "Original report or retest appended", body = Report),
        (status = 200, description = "Original report returned for an identical retry", body = Report),
        (status = 400, description = "Invalid input, a digest sent with a stored file, or a report file this tester did not upload to this finding", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Request origin or session binding refused", body = ApiError),
        (status = 404, description = "Finding unavailable in this scope", body = ApiError),
        (status = 409, description = "Report sequence, date, or request ID conflict", body = ApiError)
    )
)]
pub(crate) async fn record_report(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordReport>, JsonRejection>,
) -> Result<(StatusCode, Json<Report>), ApiFailure> {
    let (mut tx, member) = authorize(&state, &headers, Some(Role::Tester)).await?;
    let Json(mut input) = payload.map_err(|_| invalid_request())?;
    input.binding.authorize(&member)?;
    input.summary = required_text(input.summary, 2000)?;
    let document = input.document()?;
    if !(1..=9999).contains(&input.assessed_on.year()) {
        return Err(invalid_request());
    }
    // Serialize retries and appends to the same finding before inspecting its report history.
    scoped_finding(&mut tx, &member, &id, true).await?;
    let replay = sqlx::query_as::<_, Report>(&format!(
        "SELECT {REPORT_COLUMNS}, {RECORDED_BY} FROM external_finding_reports r
         WHERE r.workspace_id = $1 AND r.finding_id = $2 AND r.recorded_by_member_id = $3
           AND r.request_id = $4"
    ))
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&member.member_id)
    .bind(&input.binding.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    if let Some(mut report) = replay {
        if !report.matches(&input) {
            return Err(conflict("request_id_reused"));
        }
        tx.commit().await.map_err(access::unavailable)?;
        people::as_seen_by(member.role, [&mut report]);
        return Ok((StatusCode::OK, Json(report)));
    }

    let prior = sqlx::query_as::<_, (i32, NaiveDate)>(
        "SELECT revision_number, assessed_on FROM external_finding_reports
         WHERE workspace_id = $1 AND finding_id = $2 ORDER BY revision_number DESC LIMIT 1",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    let revision = match prior {
        None if input.outcome == ReportOutcome::FindingConfirmed => 1,
        None => return Err(conflict("original_report_required")),
        Some(_) if input.outcome == ReportOutcome::FindingConfirmed => {
            return Err(conflict("original_report_already_recorded"));
        }
        Some((_, date)) if input.assessed_on < date => {
            return Err(conflict("retest_precedes_prior_assessment"));
        }
        Some((number, _)) => number
            .checked_add(1)
            .ok_or_else(|| conflict("report_limit_reached"))?,
    };
    let (reference, digest, file) = match document {
        ReportDocument::Stored(file) => (None, None, Some(file)),
        ReportDocument::Custodian { reference, digest } => (Some(reference), Some(digest), None),
    };
    // A stored file's digest comes from the row the upload recorded, never from the request.
    let mut report = sqlx::query_as::<_, Report>(&format!(
        "WITH r AS (
             INSERT INTO external_finding_reports
                 (workspace_id, finding_id, revision_number, recorded_by_member_id, request_id,
                  assessed_on, document_reference, document_digest, summary, outcome, file_id)
             SELECT $1, $2, $3, $4, $5, $6, $7, COALESCE('sha256:' || f.content_digest, $8), $9, $10, f.id
             FROM (SELECT) one
             LEFT JOIN external_finding_report_files f
               ON (f.workspace_id, f.finding_id, f.id, f.uploaded_by_member_id) = ($1, $2, $11, $4)
             WHERE ($11::bigint IS NULL) = (f.id IS NULL)
             RETURNING *
         )
         SELECT {REPORT_COLUMNS}, {RECORDED_BY} FROM r"
    ))
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(revision)
    .bind(&member.member_id)
    .bind(&input.binding.request_id)
    .bind(input.assessed_on)
    .bind(reference)
    .bind(digest)
    .bind(&input.summary)
    .bind(input.outcome)
    .bind(file)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?
    .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "report_file_unavailable"))?;
    event(&mut tx, &member, "external_report_recorded", Some(&id)).await?;
    tx.commit().await.map_err(access::unavailable)?;
    people::as_seen_by(member.role, [&mut report]);
    Ok((StatusCode::CREATED, Json(report)))
}

async fn scoped_finding(
    connection: &mut PgConnection,
    member: &Member,
    id: &str,
    lock: bool,
) -> Result<Finding, ApiFailure> {
    let lock = if lock { "FOR UPDATE OF f" } else { "" };
    let query = format!(
        "SELECT f.*, {FINDING_PEOPLE} FROM external_findings f WHERE {FINDING_SCOPE} AND f.id = $4 {lock}"
    );
    sqlx::query_as(&query)
        .bind(&member.workspace_id)
        .bind(member.role == Role::Operator)
        .bind(&member.member_id)
        .bind(id)
        .fetch_optional(connection)
        .await
        .map_err(access::unavailable)?
        .ok_or_else(not_found)
}

async fn authorize(
    state: &AppState,
    headers: &HeaderMap,
    mutation_role: Option<Role>,
) -> Result<(Transaction<'static, Postgres>, Member), ApiFailure> {
    state.access.require_private_mode()?;
    if mutation_role.is_some() {
        state.access.require_origin(headers)?;
    }
    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    let sign_in_required = || api_error(StatusCode::UNAUTHORIZED, "sign_in_required");
    let member = access::member(&mut tx, &state.access, headers)
        .await?
        .ok_or_else(sign_in_required)?;
    if member.role == Role::Reviewer || mutation_role.is_some_and(|role| role != member.role) {
        return Err(not_found());
    }
    if mutation_role.is_some() {
        access::require_current_sign_in(&mut tx, &state.access).await?;
    }
    Ok((tx, member))
}

async fn event(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    finding: Option<&str>,
) -> Result<(), ApiFailure> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, external_finding_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(finding)
    .execute(connection)
    .await
    .map_err(access::unavailable)?;
    Ok(())
}

fn required_text(text: String, max: usize) -> Result<String, ApiFailure> {
    let text = text.trim();
    if text.is_empty() || text.contains('\0') || text.chars().count() > max {
        return Err(invalid_request());
    }
    Ok(text.to_owned())
}

fn invalid_request() -> ApiFailure {
    api_error(StatusCode::BAD_REQUEST, "invalid_request")
}

fn not_found() -> ApiFailure {
    api_error(StatusCode::NOT_FOUND, "not_found")
}

fn conflict(reason: &'static str) -> ApiFailure {
    api_error(StatusCode::CONFLICT, reason)
}

#[cfg(test)]
mod tests;
