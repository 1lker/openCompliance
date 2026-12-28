use std::collections::BTreeSet;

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
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    checks::{REMEDIATION_OWNERS, TASK_OPEN},
    errors::{
        conflict, database_input, database_unavailable, forbidden, invalid, invalid_code, not_found,
    },
    evidence_documents::{self, settings::DocumentLimits},
    evidence_store::validate_digest,
    limits::{TEXT_MAX, TITLE_MAX},
    notices::{self, Change},
    people::{self, NamesPeople, PersonRef, person_sql},
    route_guard::{Admits, MANAGE_PROGRAM},
    valid_id,
    validation::{positive_id, text},
};

pub mod report_files;
pub mod retest;
pub mod templates;

use report_files::ReportFile;

/// Who reads findings: those who manage the program, and testers within [`FINDING_SCOPE`].
pub const FINDING_READERS: Admits = MANAGE_PROGRAM.or(&[Role::Tester]);
const FINDING_SCOPE: &str = "f.workspace_id = $1 AND ($2 OR EXISTS (
    SELECT 1 FROM external_finding_assignments a
    WHERE a.workspace_id = f.workspace_id AND a.finding_id = f.id AND a.member_id = $3
))";
const FINDING_LATEST_OUTCOME_JOIN: &str = "LEFT JOIN LATERAL (
    SELECT r.outcome FROM external_finding_reports r
    WHERE r.workspace_id = f.workspace_id AND r.finding_id = f.id
    ORDER BY r.revision_number DESC LIMIT 1
) latest ON TRUE";
const FINDING_FILTER: &str = "($4::text IS NULL
     OR strpos(lower(f.title), lower($4)) > 0
     OR strpos(lower(f.scope), lower($4)) > 0)
AND ($5::text[] IS NULL
     OR COALESCE(latest.outcome::text, 'awaiting_report') = ANY($5))";
const AWAITING_REPORT_STATUS: &str = "awaiting_report";
const VALID_FINDING_STATUSES: [&str; 5] = [
    AWAITING_REPORT_STATUS,
    "finding_confirmed",
    "still_open",
    "inconclusive",
    "resolved",
];
const PAGE_SIZE: usize = 50;
/// Report columns with the stored original report file, if any, for a report aliased `r`.
pub const REPORT_COLUMNS: &str = "r.id, r.finding_id, r.revision_number,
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
    fn authorize(&self, member: &Member) -> Result<(), AppError> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(forbidden(ErrorCode::SessionBindingMismatch));
        }
        if !valid_id(&self.request_id) {
            return Err(invalid());
        }
        Ok(())
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateFinding {
    #[serde(flatten)]
    binding: FindingRequestBinding,
    title: String,
    scope: String,
    tester_member_id: String,
    remediation_owner_member_id: String,
    /// Start a new occurrence of a resolved or verified finding.
    regression_of: Option<String>,
}

/// The fields of a finding that change; a field left out keeps its value, and no field is null. Title and scope
/// change only until the first report is recorded, because that report was written against them. The tester and
/// the remediation owner change at any time. A recorded report revision never changes.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateFinding {
    #[serde(flatten)]
    binding: FindingRequestBinding,
    #[serde(default, deserialize_with = "present")]
    #[schema(nullable = false)]
    title: Option<String>,
    #[serde(default, deserialize_with = "present")]
    #[schema(nullable = false)]
    scope: Option<String>,
    /// A member with the tester role. The finding leaves the previous tester's assignments.
    #[serde(default, deserialize_with = "present")]
    #[schema(nullable = false)]
    tester_member_id: Option<String>,
    /// An operator who owns the finding's remediation. The finding's open remediation task moves with it while
    /// the previous owner holds it and no fix is recorded on it.
    #[serde(default, deserialize_with = "present")]
    #[schema(nullable = false)]
    remediation_owner_member_id: Option<String>,
    /// The finding as it was read. When a field this edit changes has another value by now, nothing
    /// changes and the answer is 409 `revision_changed`. Without it, the edit replaces whatever is there.
    expected: Option<ExpectedFinding>,
}

/// The values of a finding that an edit was made on.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpectedFinding {
    title: String,
    scope: String,
    tester_member_id: String,
    remediation_owner_member_id: String,
}

/// A field of [`UpdateFinding`] that is sent names its new value: `null` is refused, because no field is cleared.
fn present<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

/// One edit of a finding: its fields before and after.
#[derive(sqlx::FromRow)]
struct FindingEdit {
    title_before: String,
    title_after: String,
    scope_before: String,
    scope_after: String,
    tester_before: String,
    tester_after: String,
    remediation_owner_before: String,
    remediation_owner_after: String,
}

impl FindingEdit {
    /// True when `input` asks for exactly this edit: each field it names has the value the edit left, and each field
    /// it leaves out was not changed by it.
    fn matches(&self, input: &UpdateFinding) -> bool {
        fn same(asked: Option<&String>, before: &str, after: &str) -> bool {
            asked.map_or(before == after, |value| value == after)
        }
        same(input.title.as_ref(), &self.title_before, &self.title_after)
            && same(input.scope.as_ref(), &self.scope_before, &self.scope_after)
            && same(
                input.tester_member_id.as_ref(),
                &self.tester_before,
                &self.tester_after,
            )
            && same(
                input.remediation_owner_member_id.as_ref(),
                &self.remediation_owner_before,
                &self.remediation_owner_after,
            )
    }
}

#[derive(Clone, Copy, PartialEq, Deserialize, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "external_report_outcome", rename_all = "snake_case")]
pub enum ReportOutcome {
    FindingConfirmed,
    Resolved,
    StillOpen,
    Inconclusive,
}

impl ReportOutcome {
    const fn as_str(self) -> &'static str {
        match self {
            Self::FindingConfirmed => "finding_confirmed",
            Self::Resolved => "resolved",
            Self::StillOpen => "still_open",
            Self::Inconclusive => "inconclusive",
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecordReport {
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
    fn document(&self) -> Result<ReportDocument, AppError> {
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
            _ => Err(invalid()),
        }
    }
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    // Used for retry matching only. History checks access to each linked finding.
    #[serde(skip)]
    regression_of: Option<String>,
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
    /// Outcome of the newest report on this finding; absent before the first report.
    #[serde(skip_serializing_if = "Option::is_none")]
    latest_outcome: Option<ReportOutcome>,
}

/// The outcome of the newest report on `external_findings f`, or SQL null before the first report.
const LATEST_OUTCOME: &str = "(SELECT r.outcome FROM external_finding_reports r
    WHERE r.workspace_id = f.workspace_id AND r.finding_id = f.id
    ORDER BY r.revision_number DESC LIMIT 1) AS latest_outcome";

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
        self.regression_of == input.regression_of
            && self.title == input.title
            && self.scope == input.scope
            && self.tester_member_id == input.tester_member_id
            && self.remediation_owner_member_id == input.remediation_owner_member_id
    }
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Report {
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
pub const RECORDED_BY: &str = concat!(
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
pub struct FindingDetails {
    #[serde(flatten)]
    finding: Finding,
    reports: Vec<Report>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    recurrences: Vec<FindingRecurrence>,
    next_before_revision: Option<i32>,
    /// Whether the finding waits for its tester's retest: it is not resolved and its verified fix stands.
    waits_for_retest: bool,
    /// Limits for attaching the original report file; null when private document storage is
    /// not configured, so only the custodian reference can be recorded.
    #[schema(required = true)]
    report_file_limits: Option<DocumentLimits>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportPageQuery {
    before_revision: Option<i32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListFindingsQuery {
    after: Option<String>,
    q: Option<String>,
    status: Option<String>,
}

fn parse_status_filter(raw: Option<&str>) -> Result<Option<Vec<String>>, AppError> {
    let Some(raw) = raw.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let mut parsed = BTreeSet::new();
    for part in raw.split(',') {
        if !VALID_FINDING_STATUSES.contains(&part) {
            return Err(invalid());
        }
        parsed.insert(part.to_owned());
    }
    Ok(Some(parsed.into_iter().collect()))
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FindingPage {
    access: Member,
    findings: Vec<Finding>,
    total: i64,
    next_after: Option<String>,
}

#[utoipa::path(
    get, path = "/api/external-findings", operation_id = "listExternalFindings",
    params(
        ("after" = Option<String>, Query, description = "Use nextAfter from the preceding page"),
        ("q" = Option<String>, Query, description = "Case-insensitive text search across finding title and scope"),
        ("status" = Option<String>, Query, description = "Comma-separated statuses: awaiting_report, finding_confirmed, still_open, inconclusive, resolved")
    ),
    responses(
        (status = 200, description = "Finding scopes visible to this member", body = FindingPage),
        (status = 400, description = "Invalid cursor or filter", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "External findings unavailable", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    page: Result<Query<ListFindingsQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<FindingPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(page) = page.map_err(|_| invalid())?;
    let after = match page.after {
        Some(after) if after.contains('\0') => return Err(invalid()),
        Some(after) if after.is_empty() => None,
        after => after,
    };
    let search = match page.q.as_deref() {
        None => None,
        Some(raw) if raw.contains('\0') => return Err(invalid()),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.chars().count() > TITLE_MAX {
                return Err(invalid());
            } else {
                Some(trimmed.to_owned())
            }
        }
    };
    let statuses = parse_status_filter(page.status.as_deref())?;
    let total = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM external_findings f {FINDING_LATEST_OUTCOME_JOIN}
         WHERE {FINDING_SCOPE} AND {FINDING_FILTER}"
    )))
    .bind(&member.workspace_id)
    .bind(member.is_operator())
    .bind(&member.member_id)
    .bind(search.as_deref())
    .bind(statuses.as_deref())
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let query = format!(
        "SELECT f.*, {FINDING_PEOPLE}, latest.outcome AS latest_outcome
         FROM external_findings f {FINDING_LATEST_OUTCOME_JOIN}
         WHERE {FINDING_SCOPE} AND {FINDING_FILTER}
           AND ($6::text IS NULL OR f.id > $6)
         ORDER BY f.id LIMIT $7"
    );
    let mut findings = sqlx::query_as::<_, Finding>(sqlx::AssertSqlSafe(&query[..]))
        .bind(&member.workspace_id)
        .bind(member.is_operator())
        .bind(&member.member_id)
        .bind(search.as_deref())
        .bind(statuses.as_deref())
        .bind(after)
        .bind(PAGE_SIZE as i64 + 1)
        .fetch_all(&mut *tx)
        .await
        .map_err(database_unavailable)?;
    let next_after = if findings.len() > PAGE_SIZE {
        findings.truncate(PAGE_SIZE);
        findings.last().map(|finding| finding.id.clone())
    } else {
        None
    };
    // Search suggestions also use this list. Only opening a finding records a read.
    tx.commit().await.map_err(database_unavailable)?;
    people::as_seen_by(member.role, &mut findings);
    Ok(Json(FindingPage {
        access: member,
        findings,
        total,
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
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateFinding>, JsonRejection>,
) -> Result<(StatusCode, Json<Finding>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    input.title = text(&input.title, TITLE_MAX)?;
    input.scope = text(&input.scope, TEXT_MAX)?;
    if input
        .regression_of
        .as_deref()
        .is_some_and(|id| !valid_id(id))
        || !valid_id(&input.tester_member_id)
        || !valid_id(&input.remediation_owner_member_id)
    {
        return Err(invalid());
    }
    let finding = sqlx::query_as::<_, Finding>(sqlx::AssertSqlSafe(format!(
        "SELECT f.*, {FINDING_PEOPLE}, {LATEST_OUTCOME} FROM external_findings f
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3"
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.binding.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    if let Some(finding) = finding {
        return retry_finding(tx, finding, &input).await;
    }
    if let Some(previous) = &input.regression_of {
        require_remediated(&mut tx, &member, previous).await?;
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
            (workspace_id, created_by_member_id, request_id, title, scope, tester_member_id, remediation_owner_member_id, regression_of)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (workspace_id, created_by_member_id, request_id) DO NOTHING RETURNING *, ",
            finding_people!(),
            ", NULL::external_report_outcome AS latest_outcome"
        ),
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.binding.request_id)
    .bind(&input.title)
    .bind(&input.scope)
    .bind(&input.tester_member_id)
    .bind(&input.remediation_owner_member_id)
    .bind(&input.regression_of)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_input)?;
    let Some(finding) = finding else {
        let committed = sqlx::query_as::<_, Finding>(sqlx::AssertSqlSafe(format!(
            "SELECT f.*, {FINDING_PEOPLE}, {LATEST_OUTCOME} FROM external_findings f
             WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3"
        )))
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&input.binding.request_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(database_unavailable)?;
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
    .map_err(database_input)?;
    tell_tester(&mut tx, &member, &finding).await?;
    event(
        &mut tx,
        &member,
        "external_finding_created",
        Some(&finding.id),
    )
    .await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok((StatusCode::CREATED, Json(finding)))
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FindingRecurrence {
    id: String,
    title: String,
    earlier: bool,
    recorded_at: DateTime<Utc>,
}

async fn require_remediated(
    connection: &mut PgConnection,
    member: &Member,
    previous: &str,
) -> Result<(), AppError> {
    // Serialize against report appends, then read the latest committed outcome.
    scoped_finding(connection, member, previous, true).await?;
    let eligible: bool = sqlx::query_scalar(
        "SELECT COALESCE((
            SELECT outcome = 'resolved' FROM external_finding_reports
            WHERE workspace_id = $1 AND finding_id = $2 ORDER BY revision_number DESC LIMIT 1
         ), false) OR EXISTS (
            SELECT 1 FROM remediation_tasks task
            WHERE task.workspace_id = $1 AND task.source_kind = 'external_finding'
              AND task.source_id = $2 AND task.verified_at IS NOT NULL
              AND NOT EXISTS (
                  SELECT 1 FROM external_finding_reports r WHERE r.workspace_id = $1
                  AND r.finding_id = $2 AND r.recorded_at > task.verified_at
              )
              AND NOT EXISTS (
                  SELECT 1 FROM remediation_tasks newer WHERE newer.workspace_id = $1
                  AND newer.source_kind = 'external_finding' AND newer.source_id = $2
                  AND newer.verified_at IS NULL
              )
         )",
    )
    .bind(&member.workspace_id)
    .bind(previous)
    .fetch_one(connection)
    .await
    .map_err(database_unavailable)?;
    if !eligible {
        return Err(invalid());
    }
    Ok(())
}

async fn retry_finding(
    tx: Transaction<'static, Postgres>,
    finding: Finding,
    input: &CreateFinding,
) -> Result<(StatusCode, Json<Finding>), AppError> {
    if !finding.matches(input) {
        return Err(conflict(ErrorCode::RequestIdReused));
    }
    tx.commit().await.map_err(database_unavailable)?;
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
pub async fn read(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    Path(id): Path<String>,
    page: Result<Query<ReportPageQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<FindingDetails>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let mut finding = scoped_finding(&mut tx, &member, &id, false).await?;
    let Query(page) = page.map_err(|_| invalid())?;
    if page.before_revision.is_some_and(|revision| revision <= 0) {
        return Err(invalid());
    }
    let mut reports = sqlx::query_as::<_, Report>(sqlx::AssertSqlSafe(format!(
        "SELECT {REPORT_COLUMNS}, {RECORDED_BY} FROM external_finding_reports r
         WHERE r.workspace_id = $1 AND r.finding_id = $2
           AND ($3::integer IS NULL OR r.revision_number < $3)
         ORDER BY r.revision_number DESC LIMIT $4"
    )))
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(page.before_revision)
    .bind(PAGE_SIZE as i64 + 1)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let next_before_revision = if reports.len() > PAGE_SIZE {
        reports.truncate(PAGE_SIZE);
        reports.last().map(|report| report.revision_number)
    } else {
        None
    };
    let recurrences = sqlx::query_as::<_, FindingRecurrence>(sqlx::AssertSqlSafe(format!(
        "SELECT f.id, f.title, COALESCE(f.id = $4, false) AS earlier,
                CASE WHEN f.id = $4 THEN $6 ELSE f.created_at END AS recorded_at
         FROM external_findings f WHERE {FINDING_SCOPE}
           AND (f.id = $4 OR f.regression_of = $5)
         ORDER BY recorded_at DESC, f.id"
    )))
    .bind(&member.workspace_id)
    .bind(member.is_operator())
    .bind(&member.member_id)
    .bind(&finding.regression_of)
    .bind(&id)
    .bind(finding.created_at)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let waits_for_retest = retest::waits_for_retest(&mut tx, &member.workspace_id, &id)
        .await
        .map_err(database_unavailable)?;
    record_read(&mut tx, &member, &id)
        .await
        .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    people::as_seen_by(member.role, [&mut finding]);
    people::as_seen_by(member.role, &mut reports);
    let report_file_limits = evidence_documents::offered(&state, limits);
    Ok(Json(FindingDetails {
        finding,
        recurrences,
        reports,
        next_before_revision,
        waits_for_retest,
        report_file_limits,
    }))
}

#[utoipa::path(
    put, path = "/api/external-findings/{id}", operation_id = "updateExternalFinding",
    params(("id" = String, Path, description = "External finding ID")),
    request_body = UpdateFinding,
    responses(
        (status = 200, description = "Finding as edited, or as it stands for an identical retry", body = Finding),
        (status = 400, description = "Invalid input, no field to change, or one member as both tester and remediation owner", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed, request origin or session binding refused", body = ApiError),
        (status = 404, description = "Finding or members unavailable in this scope", body = ApiError),
        (status = 409, description = "Title or scope changed after the original report, a field to change no longer has its expected value, or request ID already used for different inputs", body = ApiError)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateFinding>, JsonRejection>,
) -> Result<Json<Finding>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    input.title = input
        .title
        .as_deref()
        .map(|title| text(title, TITLE_MAX))
        .transpose()?;
    input.scope = input
        .scope
        .as_deref()
        .map(|scope| text(scope, TEXT_MAX))
        .transpose()?;
    let named = [&input.tester_member_id, &input.remediation_owner_member_id];
    if named
        .iter()
        .any(|person| person.as_deref().is_some_and(|person| !valid_id(person)))
    {
        return Err(invalid());
    }
    if input.title.is_none() && input.scope.is_none() && named.iter().all(|person| person.is_none())
    {
        return Err(invalid());
    }
    // Serialize edits with report appends, so title and scope never change after a report written against them.
    let mut finding = scoped_finding(&mut tx, &member, &id, true).await?;
    let replay = sqlx::query_as::<_, FindingEdit>(
        "SELECT title_before, title_after, scope_before, scope_after, tester_before, tester_after,
                remediation_owner_before, remediation_owner_after
         FROM external_finding_edits
         WHERE workspace_id = $1 AND finding_id = $2 AND edited_by_member_id = $3 AND request_id = $4",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&member.member_id)
    .bind(&input.binding.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    if let Some(edit) = replay {
        if !edit.matches(&input) {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(database_unavailable)?;
        people::as_seen_by(member.role, [&mut finding]);
        return Ok(Json(finding));
    }

    let title = input.title.take().unwrap_or_else(|| finding.title.clone());
    let scope = input.scope.take().unwrap_or_else(|| finding.scope.clone());
    let tester = input
        .tester_member_id
        .take()
        .unwrap_or_else(|| finding.tester_member_id.clone());
    let owner = input
        .remediation_owner_member_id
        .take()
        .unwrap_or_else(|| finding.remediation_owner_member_id.clone());
    if let Some(expected) = &input.expected {
        // A field that already has the value asked for overwrites nothing.
        let replaced = |read: &str, now: &str, asked: &str| now != read && now != asked;
        if replaced(&expected.title, &finding.title, &title)
            || replaced(&expected.scope, &finding.scope, &scope)
            || replaced(
                &expected.tester_member_id,
                &finding.tester_member_id,
                &tester,
            )
            || replaced(
                &expected.remediation_owner_member_id,
                &finding.remediation_owner_member_id,
                &owner,
            )
        {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
    }
    // Every edit keeps its request ID, one that changes nothing included, so the ID never applies other values
    // later; a refused edit rolls back with it.
    sqlx::query(
        "INSERT INTO external_finding_edits
             (workspace_id, finding_id, edited_by_member_id, request_id, title_before, title_after,
              scope_before, scope_after, tester_before, tester_after,
              remediation_owner_before, remediation_owner_after)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&member.member_id)
    .bind(&input.binding.request_id)
    .bind(&finding.title)
    .bind(&title)
    .bind(&finding.scope)
    .bind(&scope)
    .bind(&finding.tester_member_id)
    .bind(&tester)
    .bind(&finding.remediation_owner_member_id)
    .bind(&owner)
    .execute(&mut *tx)
    .await
    .map_err(database_input)?;
    let wording_changes = title != finding.title || scope != finding.scope;
    let tester_changes = tester != finding.tester_member_id;
    let owner_changes = owner != finding.remediation_owner_member_id;
    if !wording_changes && !tester_changes && !owner_changes {
        tx.commit().await.map_err(database_unavailable)?;
        people::as_seen_by(member.role, [&mut finding]);
        return Ok(Json(finding));
    }
    if wording_changes && finding.latest_outcome.is_some() {
        return Err(conflict(ErrorCode::OriginalReportAlreadyRecorded));
    }
    if tester == owner || tester == finding.created_by_member_id {
        return Err(invalid());
    }
    // A member named before keeps the finding even after their role changed; a newly named one must hold the role.
    if tester_changes {
        access::require_workspace_role(&mut tx, &member.workspace_id, &tester, Role::Tester)
            .await?;
    }
    if owner_changes {
        access::require_workspace_role(&mut tx, &member.workspace_id, &owner, Role::Operator)
            .await?;
    }
    let mut edited = sqlx::query_as::<_, Finding>(sqlx::AssertSqlSafe(format!(
        "UPDATE external_findings AS f
         SET title = $3, scope = $4, tester_member_id = $5, remediation_owner_member_id = $6
         WHERE f.workspace_id = $1 AND f.id = $2
         RETURNING f.*, {FINDING_PEOPLE}, {LATEST_OUTCOME}"
    )))
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&title)
    .bind(&scope)
    .bind(&tester)
    .bind(&owner)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_input)?;
    if tester_changes {
        // The finding is in exactly one tester's assignments; a tester who left the workspace took theirs along.
        sqlx::query(
            "INSERT INTO external_finding_assignments (workspace_id, finding_id, member_id)
             VALUES ($1, $2, $3)
             ON CONFLICT (workspace_id, finding_id) DO UPDATE SET member_id = EXCLUDED.member_id",
        )
        .bind(&member.workspace_id)
        .bind(&id)
        .bind(&tester)
        .execute(&mut *tx)
        .await
        .map_err(database_input)?;
        tell_tester(&mut tx, &member, &edited).await?;
    }
    if owner_changes {
        move_open_task(
            &mut tx,
            &member,
            &id,
            &finding.remediation_owner_member_id,
            &owner,
        )
        .await?;
    }
    event(&mut tx, &member, "external_finding_updated", Some(&id)).await?;
    tx.commit().await.map_err(database_unavailable)?;
    people::as_seen_by(member.role, [&mut edited]);
    Ok(Json(edited))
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
pub async fn record_report(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordReport>, JsonRejection>,
) -> Result<(StatusCode, Json<Report>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    input.summary = text(&input.summary, TEXT_MAX)?;
    let document = input.document()?;
    if !(1..=9999).contains(&input.assessed_on.year()) {
        return Err(invalid());
    }
    // Serialize retries and appends to the same finding before inspecting its report history.
    let finding = scoped_finding(&mut tx, &member, &id, true).await?;
    let replay = sqlx::query_as::<_, Report>(sqlx::AssertSqlSafe(format!(
        "SELECT {REPORT_COLUMNS}, {RECORDED_BY} FROM external_finding_reports r
         WHERE r.workspace_id = $1 AND r.finding_id = $2 AND r.recorded_by_member_id = $3
           AND r.request_id = $4"
    )))
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&member.member_id)
    .bind(&input.binding.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    if let Some(mut report) = replay {
        if !report.matches(&input) {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(database_unavailable)?;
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
    .map_err(database_unavailable)?;
    let revision = match prior {
        None if input.outcome == ReportOutcome::FindingConfirmed => 1,
        None => return Err(conflict(ErrorCode::OriginalReportRequired)),
        Some(_) if input.outcome == ReportOutcome::FindingConfirmed => {
            return Err(conflict(ErrorCode::OriginalReportAlreadyRecorded));
        }
        Some((_, date)) if input.assessed_on < date => {
            return Err(conflict(ErrorCode::RetestPrecedesPriorAssessment));
        }
        Some((number, _)) => number
            .checked_add(1)
            .ok_or_else(|| conflict(ErrorCode::ReportLimitReached))?,
    };
    let (reference, digest, file) = match document {
        ReportDocument::Stored(file) => (None, None, Some(file)),
        ReportDocument::Custodian { reference, digest } => (Some(reference), Some(digest), None),
    };
    // A stored file's digest comes from the row the upload recorded, never from the request.
    let mut report = sqlx::query_as::<_, Report>(sqlx::AssertSqlSafe(format!(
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
    )))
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
    .map_err(database_input)?
    .ok_or_else(|| invalid_code(ErrorCode::ReportFileUnavailable))?;
    tell_reported(&mut tx, &member, &finding, revision, input.outcome).await?;
    event(&mut tx, &member, "external_report_recorded", Some(&id)).await?;
    tx.commit().await.map_err(database_unavailable)?;
    people::as_seen_by(member.role, [&mut report]);
    Ok((StatusCode::CREATED, Json(report)))
}

/// Moves the finding's open remediation task to its new remediation owner, as a reassignment does, and records the
/// assignment in the task's history. The task follows the finding when it is still with the previous remediation
/// owner, when it has no owner, or when an earlier change of the finding's owner left it behind (the finding moved
/// away from the task's owner after the task was given to them, and the task did not follow, for example because
/// that new owner could not own a task). A task given directly to another member since stays with them, and a
/// reassignment's rules hold: a task whose fix is recorded waits for verification with the member who recorded it, a
/// closed task keeps its owner, and a member who may not own a remediation task ([`REMEDIATION_OWNERS`]) is never
/// given one.
async fn move_open_task(
    connection: &mut PgConnection,
    member: &Member,
    finding: &str,
    previous_owner: &str,
    owner: &str,
) -> Result<(), AppError> {
    let moved: Vec<(i64, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH moved AS (
             UPDATE remediation_tasks task
             SET owner_member_id = $5, assigned_by = $3, assigned_at = statement_timestamp()
             WHERE (task.workspace_id, task.source_kind, task.source_id) = ($1, 'external_finding', $2)
               AND task.fixed_at IS NULL AND {TASK_OPEN}
               AND task.owner_member_id IS DISTINCT FROM $5
               AND (
                   task.owner_member_id IS NULL
                   OR task.owner_member_id = $4
                   OR EXISTS (
                       SELECT 1 FROM external_finding_edits edit
                       WHERE (edit.workspace_id, edit.finding_id) = ($1, $2)
                         AND edit.remediation_owner_before = task.owner_member_id
                         AND edit.remediation_owner_after <> task.owner_member_id
                         AND edit.edited_at > task.assigned_at
                   )
               )
               AND EXISTS (
                   SELECT 1 FROM workspace_members new_owner
                   WHERE (new_owner.workspace_id, new_owner.member_id) = ($1, $5) AND {admitted}
               )
             RETURNING task.workspace_id, task.id
         ), recorded AS (
             INSERT INTO remediation_task_history (workspace_id, task_id, kind, actor_member_id, owner_member_id)
             SELECT workspace_id, id, 'assigned', $3, $5 FROM moved
         )
         SELECT moved.id, finding.title FROM moved
         JOIN external_findings finding ON (finding.workspace_id, finding.id) = ($1, $2)",
        admitted = REMEDIATION_OWNERS.member_sql("new_owner"),
    )))
    .bind(&member.workspace_id)
    .bind(finding)
    .bind(&member.member_id)
    .bind(previous_owner)
    .bind(owner)
    .fetch_all(&mut *connection)
    .await
    .map_err(database_input)?;
    for (id, title) in moved {
        notices::assigned(
            &mut *connection,
            Change {
                workspace: &member.workspace_id,
                actor: Some(&member.member_id),
                kind: "remediation_task",
                id: &id.to_string(),
                title: &title,
                link: &format!("/my-work?peek=remediation_task%3A{id}"),
            },
            owner,
        )
        .await
        .map_err(database_unavailable)?;
    }
    Ok(())
}

/// Tells the tester that the finding is theirs to report on.
async fn tell_tester(
    connection: &mut PgConnection,
    member: &Member,
    finding: &Finding,
) -> Result<(), AppError> {
    notices::assigned(
        connection,
        Change {
            workspace: &member.workspace_id,
            actor: Some(&member.member_id),
            kind: "external_finding",
            id: &finding.id,
            title: &finding.title,
            link: &format!("/audits/findings?finding={}", finding.id),
        },
        &finding.tester_member_id,
    )
    .await
    .map_err(database_unavailable)
}

/// Tells the member who gave the finding to its tester, and the one who answers for its fix, what the
/// tester's report came to. When neither manages the program any more, everyone who does is told.
async fn tell_reported(
    connection: &mut PgConnection,
    member: &Member,
    finding: &Finding,
    revision: i32,
    outcome: ReportOutcome,
) -> Result<(), AppError> {
    let told: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT member.member_id FROM workspace_members member
         WHERE member.workspace_id = $1 AND {}
           AND member.member_id IN ($5, COALESCE(
             (SELECT edited_by_member_id FROM external_finding_edits
              WHERE (workspace_id, finding_id) = ($1, $2) AND tester_before <> tester_after
                AND tester_after = $3
              ORDER BY edited_at DESC LIMIT 1),
             $4))",
        MANAGE_PROGRAM.member_sql("member")
    )))
    .bind(&member.workspace_id)
    .bind(&finding.id)
    .bind(&finding.tester_member_id)
    .bind(&finding.created_by_member_id)
    .bind(&finding.remediation_owner_member_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    notices::finding_reported(
        connection,
        Change {
            workspace: &member.workspace_id,
            actor: Some(&member.member_id),
            kind: "external_finding",
            id: &finding.id,
            title: &finding.title,
            link: &format!("/audits/findings?finding={}", finding.id),
        },
        revision,
        outcome.as_str(),
        told,
    )
    .await
    .map_err(database_unavailable)
}

/// Tells the tester of `finding` that the fix verified on the remediation task `task` is ready for their
/// retest. A finding without a report waits for its first one, and a resolved one for nothing.
pub async fn tell_retest_ready(
    connection: &mut PgConnection,
    member: &Member,
    finding: &str,
    task: i64,
) -> Result<(), sqlx::Error> {
    let due: Option<(String, String)> = sqlx::query_as(
        "SELECT finding.title, finding.tester_member_id FROM external_findings finding
         WHERE finding.workspace_id = $1 AND finding.id = $2 AND (
             SELECT report.outcome FROM external_finding_reports report
             WHERE (report.workspace_id, report.finding_id) = (finding.workspace_id, finding.id)
             ORDER BY report.revision_number DESC LIMIT 1) <> 'resolved'",
    )
    .bind(&member.workspace_id)
    .bind(finding)
    .fetch_optional(&mut *connection)
    .await?;
    let Some((title, tester)) = due else {
        return Ok(());
    };
    notices::retest_ready(
        connection,
        Change {
            workspace: &member.workspace_id,
            actor: Some(&member.member_id),
            kind: "external_finding",
            id: finding,
            title: &title,
            link: &format!("/audits/findings?finding={finding}"),
        },
        &task.to_string(),
        &tester,
    )
    .await
}

/// Whether `member` may open the finding, by the rule of the routes that read it: a program manager
/// opens every one, a tester those assigned to them.
pub async fn finding_open_to(
    connection: &mut PgConnection,
    member: &Member,
    id: &str,
) -> Result<bool, sqlx::Error> {
    if !FINDING_READERS.admits(member) {
        return Ok(false);
    }
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM external_findings f WHERE {FINDING_SCOPE} AND f.id = $4)"
    )))
    .bind(&member.workspace_id)
    .bind(member.is_operator())
    .bind(&member.member_id)
    .bind(id)
    .fetch_one(connection)
    .await
}

async fn scoped_finding(
    connection: &mut PgConnection,
    member: &Member,
    id: &str,
    lock: bool,
) -> Result<Finding, AppError> {
    let lock = if lock { "FOR UPDATE OF f" } else { "" };
    let query = format!(
        "SELECT f.*, {FINDING_PEOPLE}, {LATEST_OUTCOME} FROM external_findings f WHERE {FINDING_SCOPE} AND f.id = $4 {lock}"
    );
    sqlx::query_as(sqlx::AssertSqlSafe(&query[..]))
        .bind(&member.workspace_id)
        .bind(member.is_operator())
        .bind(&member.member_id)
        .bind(id)
        .fetch_optional(connection)
        .await
        .map_err(database_unavailable)?
        .ok_or_else(not_found)
}

async fn event(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    finding: Option<&str>,
) -> Result<(), AppError> {
    insert_event(connection, member, kind, finding)
        .await
        .map_err(database_unavailable)
}

/// Records that `member` read what the finding is about, on the finding or through their task.
pub async fn record_read(
    connection: &mut PgConnection,
    member: &Member,
    finding: &str,
) -> Result<(), sqlx::Error> {
    insert_event(connection, member, "external_finding_read", Some(finding)).await
}

async fn insert_event(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    finding: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, external_finding_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(finding)
    .execute(connection)
    .await?;
    Ok(())
}
