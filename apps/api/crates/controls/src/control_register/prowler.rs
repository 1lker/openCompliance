pub mod offline;
mod report;

use std::io;

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;

use super::{
    ControlActivity, ControlQuery, PAGE_SIZE, record_activity,
    retirement::require_not_retired,
    revisions::{current_revision, require_control},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    config::setting,
    errors::{self, conflict, forbidden, invalid, invalid_code, not_found},
    people::{NamesPeople, PersonRef, person_sql},
    valid_id,
    validation::positive_id,
};
pub use report::ReportedVerdict;
use report::{CHECK_ID, ReportError};

// A source byte can occupy six bytes in a JSON string. Reserve space for the attachment fields.
pub const BODY_LIMIT: usize = 6 * report::MAX_REPORT_BYTES + 2048;
macro_rules! columns {
    () => {
        "id::text AS id,control_revision,scanner_version,account_id,check_id,resource_id,
    observed_at,source_digest,reported_verdict,reported_coverage,submitted_by_member_id,recorded_at,
    CASE WHEN recorded_at-observed_at > interval '24 hours' THEN 'stale' ELSE 'recent' END AS freshness_at_import"
    };
}

/// A result as it is retained and pinned: without the people it names.
pub const FIELDS: &str = concat!(columns!(), ",NULL::jsonb AS submitted_by");

/// A result with its submitter by display name, for the control's own list.
const NAMED_FIELDS: &str = concat!(
    columns!(),
    ",",
    person_sql!(
        "control_prowler_evidence.workspace_id",
        "control_prowler_evidence.submitted_by_member_id"
    ),
    " AS submitted_by"
);

#[derive(Clone)]
pub struct ImportScope {
    pub workspace: String,
    pub account_id: String,
}

impl ImportScope {
    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    fn account_for(&self, member: &Member) -> Option<&str> {
        (self.workspace == member.workspace_id).then_some(self.account_id.as_str())
    }
}

pub fn configure() -> io::Result<Option<ImportScope>> {
    match (
        setting("OPEN_COMPLIANCE_PROWLER_WORKSPACE"),
        setting("OPEN_COMPLIANCE_PROWLER_AWS_ACCOUNT"),
    ) {
        (None, None) => Ok(None),
        (Some(workspace), Some(account_id))
            if valid_id(&workspace)
                && workspace != access::DEMO_WORKSPACE
                && report::valid_account_id(&account_id) =>
        {
            Ok(Some(ImportScope {
                workspace,
                account_id,
            }))
        }
        _ => Err(io::Error::other(
            "Configure a workspace and AWS account together for Prowler evidence import",
        )),
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttachProwlerEvidence {
    workspace_id: String,
    member_id: String,
    request_id: String,
    expected_revision: i32,
    /// Operator-reported completeness. Omission records unknown coverage.
    collection_complete: Option<bool>,
    /// Exact UTF-8 Prowler JSON-OCSF report text, up to 256 KiB.
    report: String,
}

impl AttachProwlerEvidence {
    fn validate(&self, member: &Member) -> Result<(), AppError> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(forbidden(ErrorCode::SessionBindingMismatch));
        }
        if !valid_id(&self.request_id) || self.expected_revision < 1 {
            return Err(invalid());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Deserialize, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum ReportedCoverage {
    Complete,
    Partial,
    Unknown,
}

impl From<Option<bool>> for ReportedCoverage {
    fn from(complete: Option<bool>) -> Self {
        match complete {
            Some(true) => Self::Complete,
            Some(false) => Self::Partial,
            None => Self::Unknown,
        }
    }
}

#[derive(Deserialize, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum FreshnessAtImport {
    Recent,
    Stale,
}

#[derive(Deserialize, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProwlerEvidence {
    id: String,
    control_revision: i32,
    scanner_version: String,
    account_id: String,
    check_id: String,
    resource_id: String,
    pub observed_at: DateTime<Utc>,
    source_digest: String,
    reported_verdict: ReportedVerdict,
    reported_coverage: ReportedCoverage,
    freshness_at_import: FreshnessAtImport,
    submitted_by_member_id: String,
    /// The submitter by display name. People by name are left out of what an engagement pins and
    /// of the handoff export, which keeps its format.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    submitted_by: Option<PersonRef>,
    recorded_at: DateTime<Utc>,
}

impl NamesPeople for ProwlerEvidence {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.submitted_by.iter_mut().collect()
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProwlerEvidencePage {
    access: Member,
    evidence: Vec<ProwlerEvidence>,
    #[schema(required = true)]
    configured_account_id: Option<String>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct ProwlerEvidenceResponse {
    access: Member,
    evidence: ProwlerEvidence,
}

#[utoipa::path(
    get, path = "/api/controls/{id}/prowler-evidence", operation_id = "listProwlerControlEvidence",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 retained Prowler evidence records across control revisions", body = ProwlerEvidencePage),
        (status = 400, description = "Invalid control ID or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 500, description = "Prowler evidence could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    scope: Option<Extension<ImportScope>>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<ProwlerEvidencePage>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    require_control(&mut tx, &member, id, false).await?;
    let mut evidence = sqlx::query_as::<_, ProwlerEvidence>(sqlx::AssertSqlSafe(format!(
        "SELECT {NAMED_FIELDS} FROM control_prowler_evidence
         WHERE workspace_id=$1 AND control_id=$2 AND ($3::bigint IS NULL OR id<$3)
         ORDER BY control_prowler_evidence.id DESC LIMIT $4"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if evidence.len() > PAGE_SIZE {
        evidence.truncate(PAGE_SIZE);
        evidence.last().map(|item| item.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    let configured_account_id = scope
        .as_ref()
        .and_then(|scope| scope.account_for(&member))
        .map(str::to_owned);
    Ok(Json(ProwlerEvidencePage {
        access: member,
        evidence,
        configured_account_id,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/controls/{id}/prowler-evidence", operation_id = "attachProwlerControlEvidence",
    params(("id" = String, Path, description = "Control ID")),
    request_body = AttachProwlerEvidence,
    responses(
        (status = 200, description = "Original scanner report attachment for the exact request", body = ProwlerEvidenceResponse),
        (status = 201, description = "Reported scanner result attached to the current control revision", body = ProwlerEvidenceResponse),
        (status = 400, description = "Invalid, unsupported, suppressed, incomplete-format, or out-of-scope report", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Control or import unavailable in this scope", body = ApiError),
        (status = 409, description = "Stale control revision, changed request, or duplicate report", body = ApiError),
        (status = 500, description = "Prowler evidence could not be recorded", body = ApiError)
    )
)]
pub async fn attach(
    State(state): State<AppState>,
    Path(id): Path<String>,
    scope: Option<Extension<ImportScope>>,
    headers: HeaderMap,
    payload: Result<Json<AttachProwlerEvidence>, JsonRejection>,
) -> Result<(StatusCode, Json<ProwlerEvidenceResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.validate(&member)?;
    require_control(&mut tx, &member, id, true).await?;
    super::revisions::require_own_control(&mut tx, &member, id).await?;
    let source_digest = report::source_digest(&input.report).map_err(report_error)?;
    let coverage = ReportedCoverage::from(input.collection_complete);
    let saved = sqlx::query_as::<_, ProwlerEvidence>(sqlx::AssertSqlSafe(format!(
        "SELECT {NAMED_FIELDS} FROM control_prowler_evidence
         WHERE workspace_id=$1 AND control_id=$2 AND submitted_by_member_id=$3 AND request_id=$4"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some(evidence) = saved {
        if evidence.control_revision != input.expected_revision
            || evidence.source_digest != source_digest
            || evidence.reported_coverage != coverage
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(ProwlerEvidenceResponse {
                access: member,
                evidence,
            }),
        ));
    }

    require_not_retired(&mut tx, &member, id).await?;
    let account_id = scope
        .as_ref()
        .and_then(|scope| scope.account_for(&member))
        .ok_or_else(not_found)?;
    if current_revision(&mut tx, &member, id).await? != input.expected_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    let finding = report::parse(&input.report, account_id).map_err(report_error)?;
    let recorded_at: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    if finding.observed_at > recorded_at {
        return Err(invalid_code(ErrorCode::ProwlerObservationInFuture));
    }
    let evidence = sqlx::query_as::<_, ProwlerEvidence>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO control_prowler_evidence
             (workspace_id,control_id,control_revision,scanner_version,account_id,check_id,resource_id,
              observed_at,source_digest,reported_verdict,reported_coverage,submitted_by_member_id,recorded_at,request_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
         ON CONFLICT (workspace_id,control_id,control_revision,source_digest) DO NOTHING
         RETURNING {NAMED_FIELDS}"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(input.expected_revision)
    .bind(finding.scanner_version)
    .bind(account_id)
    .bind(CHECK_ID)
    .bind(finding.resource_id)
    .bind(finding.observed_at)
    .bind(source_digest)
    .bind(finding.verdict)
    .bind(coverage)
    .bind(&member.member_id)
    .bind(recorded_at)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?
    .ok_or_else(|| conflict(ErrorCode::ProwlerReportAlreadyAttached))?;
    record_activity(
        &mut tx,
        &member,
        id,
        input.expected_revision,
        ControlActivity::EvidenceAttached,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(ProwlerEvidenceResponse {
            access: member,
            evidence,
        }),
    ))
}

fn report_error(error: ReportError) -> AppError {
    invalid_code(match error {
        ReportError::Invalid => ErrorCode::InvalidProwlerReport,
        ReportError::Unsupported => ErrorCode::UnsupportedProwlerReport,
        ReportError::Missing => ErrorCode::ProwlerFindingMissing,
        ReportError::Ambiguous => ErrorCode::ProwlerReportAmbiguous,
        ReportError::WrongScope => ErrorCode::ProwlerScopeMismatch,
        ReportError::Suppressed => ErrorCode::ProwlerFindingSuppressed,
    })
}
