//! Searchable, filterable, cursor-paged candidate catalog across every evidence kind an audit
//! engagement can hold.

use axum::{
    Json,
    extract::{Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_controls::prowler_imports::{
    parser::ReportedVerdict as ProwlerReportedVerdict, store as prowler_store,
    types::EffectiveVerdict,
};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::{IntoParams, ToSchema};

use super::controls::PinnedControlApplicability;
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    checks::{self, SelfReportedSource},
    connector_contract::Provider,
    control_register::{
        program_risks::{RiskLevel, RiskTreatmentStrategy},
        prowler::{
            FreshnessAtImport, ReportedCoverage, ReportedVerdict as LegacyProwlerReportedVerdict,
        },
    },
    errors::{self, invalid},
    external_findings::ReportOutcome,
    governance::{
        internal_audits::InternalAuditStatus, management_reviews::ManagementReviewStatus,
        nonconformities::NonconformityStatus,
    },
    remediation_tasks::Severity,
};

/// Maximum UTF-8 byte length of an `afterKey` cursor component.
const MAX_CURSOR_KEY_LEN: usize = 512;

/// Filter tokens accepted by the `kind` query parameter (`prowler` matches both Prowler kinds).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FilterKind {
    Check,
    Report,
    ManualEvidence,
    DocumentVersion,
    EvidenceRequestUpload,
    Control,
    Prowler,
    Policy,
    Risk,
    InternalAudit,
    ManagementReview,
    Nonconformity,
    ApplicabilityStatement,
}

impl FilterKind {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "check" => Some(Self::Check),
            "report" => Some(Self::Report),
            "manual_evidence" => Some(Self::ManualEvidence),
            "document_version" => Some(Self::DocumentVersion),
            "evidence_request_upload" => Some(Self::EvidenceRequestUpload),
            "control" => Some(Self::Control),
            "prowler" => Some(Self::Prowler),
            "policy" => Some(Self::Policy),
            "risk" => Some(Self::Risk),
            "internal_audit" => Some(Self::InternalAudit),
            "management_review" => Some(Self::ManagementReview),
            "nonconformity" => Some(Self::Nonconformity),
            "applicability_statement" => Some(Self::ApplicabilityStatement),
            _ => None,
        }
    }
}

/// Concrete item kind discriminator returned on each candidate and cursor.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceCandidateItemKind {
    Check,
    Report,
    ManualEvidence,
    DocumentVersion,
    EvidenceRequestUpload,
    Control,
    ProwlerFinding,
    ProwlerEvidence,
    Policy,
    Risk,
    InternalAudit,
    ManagementReview,
    Nonconformity,
    ApplicabilityStatement,
}

impl EvidenceCandidateItemKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Report => "report",
            Self::ManualEvidence => "manual_evidence",
            Self::DocumentVersion => "document_version",
            Self::EvidenceRequestUpload => "evidence_request_upload",
            Self::Control => "control",
            Self::ProwlerFinding => "prowler_finding",
            Self::ProwlerEvidence => "prowler_evidence",
            Self::Policy => "policy",
            Self::Risk => "risk",
            Self::InternalAudit => "internal_audit",
            Self::ManagementReview => "management_review",
            Self::Nonconformity => "nonconformity",
            Self::ApplicabilityStatement => "applicability_statement",
        }
    }
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct EvidenceCandidatesQuery {
    /// Page size from 1 to 100. Defaults to 25.
    #[param(minimum = 1, maximum = 100)]
    limit: Option<u16>,
    /// Text matched case-insensitively across candidate titles, references and identifiers.
    search: Option<String>,
    /// Comma-separated evidence kinds to keep: check, report, manual_evidence, document_version,
    /// evidence_request_upload, control, prowler, policy, risk, internal_audit, management_review,
    /// nonconformity, applicability_statement. Absent keeps every kind.
    kind: Option<String>,
    /// Comma-separated check results to keep: passed, failed, insufficient_evidence,
    /// not_applicable. Restricts results to check-backed kinds while active.
    result: Option<String>,
    /// Copy sortAt verbatim from nextCursor. Requires afterKind and afterKey.
    after_sort_at: Option<DateTime<Utc>>,
    /// Copy kind from nextCursor. Requires afterSortAt and afterKey.
    after_kind: Option<EvidenceCandidateItemKind>,
    /// Copy key from nextCursor. Requires afterSortAt and afterKind.
    after_key: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceCandidateCursor {
    sort_at: DateTime<Utc>,
    kind: EvidenceCandidateItemKind,
    key: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceCandidatePage {
    access: Member,
    items: Vec<EvidenceCandidate>,
    #[schema(required = true)]
    next_cursor: Option<EvidenceCandidateCursor>,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceCandidate {
    /// Stable unique key within (workspace, kind); matches cursor `key`.
    key: String,
    /// Ordering timestamp used by server pagination (newest first).
    sort_at: DateTime<Utc>,
    /// Primary display title for the row.
    title: String,
    /// Discriminated metadata and identifiers required to pin the record and run period preview.
    #[sqlx(json)]
    detail: EvidenceCandidateDetail,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EvidenceCandidateDetail {
    Check {
        #[serde(rename = "checkId")]
        check_id: String,
        repository: String,
        #[serde(rename = "checkedAt")]
        checked_at: DateTime<Utc>,
        status: checks::CheckStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schema(nullable = false)]
        provider: Option<Provider>,
        #[serde(
            default,
            rename = "selfReported",
            skip_serializing_if = "Option::is_none"
        )]
        #[schema(nullable = false)]
        self_reported: Option<SelfReportedSource>,
    },
    Report {
        #[serde(rename = "findingId")]
        finding_id: String,
        #[serde(rename = "reportId")]
        report_id: String,
        #[serde(rename = "findingTitle")]
        finding_title: String,
        #[serde(rename = "revisionNumber")]
        revision_number: i32,
        #[serde(rename = "assessedOn")]
        assessed_on: NaiveDate,
        outcome: ReportOutcome,
        #[serde(
            default,
            rename = "documentReference",
            skip_serializing_if = "Option::is_none"
        )]
        #[schema(nullable = false)]
        document_reference: Option<String>,
        #[serde(default, rename = "fileName", skip_serializing_if = "Option::is_none")]
        #[schema(nullable = false)]
        file_name: Option<String>,
    },
    ManualEvidence {
        #[serde(rename = "controlId")]
        control_id: String,
        #[serde(rename = "controlTitle")]
        control_title: String,
        #[serde(rename = "controlRevision")]
        control_revision: i32,
        #[serde(rename = "manualEvidenceId")]
        manual_evidence_id: String,
        #[serde(rename = "evidenceOn")]
        evidence_on: NaiveDate,
        #[serde(rename = "documentReference")]
        document_reference: String,
    },
    DocumentVersion {
        #[serde(rename = "controlId")]
        control_id: String,
        #[serde(rename = "controlTitle")]
        control_title: String,
        #[serde(rename = "controlRevision")]
        control_revision: i32,
        #[serde(rename = "pinId")]
        pin_id: String,
        #[serde(rename = "documentId")]
        document_id: String,
        version: i32,
        #[serde(rename = "fileName")]
        file_name: String,
        #[serde(rename = "evidenceOn")]
        evidence_on: NaiveDate,
        #[serde(rename = "newerVersionExists")]
        newer_version_exists: bool,
        #[serde(
            default,
            rename = "uploadedThrough",
            skip_serializing_if = "Option::is_none"
        )]
        #[schema(nullable = false)]
        uploaded_through: Option<String>,
    },
    EvidenceRequestUpload {
        #[serde(rename = "controlId")]
        control_id: String,
        #[serde(rename = "controlTitle")]
        control_title: String,
        #[serde(rename = "controlRevision")]
        control_revision: i32,
        #[serde(rename = "evidenceRequestId")]
        evidence_request_id: String,
        attempt: i32,
        #[serde(rename = "documentId")]
        document_id: String,
        version: i32,
        #[serde(rename = "fileName")]
        file_name: String,
        #[serde(rename = "evidenceOn")]
        evidence_on: NaiveDate,
        #[serde(
            default,
            rename = "reviewDecision",
            skip_serializing_if = "Option::is_none"
        )]
        #[schema(nullable = false)]
        review_decision: Option<String>,
        #[serde(
            default,
            rename = "uploadedThrough",
            skip_serializing_if = "Option::is_none"
        )]
        #[schema(nullable = false)]
        uploaded_through: Option<String>,
    },
    Control {
        #[serde(rename = "controlId")]
        control_id: String,
        revision: i32,
        applicability: PinnedControlApplicability,
        #[serde(rename = "nextReviewOn")]
        next_review_on: NaiveDate,
        #[serde(rename = "revisedAt")]
        revised_at: DateTime<Utc>,
    },
    ProwlerFinding {
        #[serde(rename = "checkId")]
        check_id: String,
        #[serde(rename = "scanId")]
        scan_id: String,
        #[serde(rename = "findingId")]
        finding_id: String,
        #[serde(rename = "prowlerCheckId")]
        prowler_check_id: String,
        region: String,
        service: String,
        #[serde(rename = "resourceId")]
        resource_id: String,
        status: checks::CheckStatus,
        #[serde(rename = "reportedVerdict")]
        reported_verdict: ProwlerReportedVerdict,
        #[serde(rename = "exceptionActive")]
        exception_active: bool,
        #[serde(rename = "effectiveVerdict")]
        effective_verdict: EffectiveVerdict,
        #[serde(rename = "rawStatusCode")]
        raw_status_code: String,
        #[serde(rename = "scannerSuppressed")]
        scanner_suppressed: bool,
        #[serde(rename = "observedAt")]
        observed_at: DateTime<Utc>,
        superseded: bool,
    },
    ProwlerEvidence {
        #[serde(rename = "controlId")]
        control_id: String,
        #[serde(rename = "controlTitle")]
        control_title: String,
        #[serde(rename = "controlRevision")]
        control_revision: i32,
        #[serde(rename = "prowlerEvidenceId")]
        prowler_evidence_id: String,
        #[serde(rename = "prowlerCheckId")]
        prowler_check_id: String,
        #[serde(rename = "resourceId")]
        resource_id: String,
        #[serde(rename = "reportedVerdict")]
        reported_verdict: LegacyProwlerReportedVerdict,
        #[serde(rename = "reportedCoverage")]
        reported_coverage: ReportedCoverage,
        #[serde(rename = "freshnessAtImport")]
        freshness_at_import: FreshnessAtImport,
        #[serde(rename = "observedAt")]
        observed_at: DateTime<Utc>,
    },
    Policy {
        #[serde(rename = "policyId")]
        policy_id: String,
        #[serde(rename = "latestPublishedRevision")]
        latest_published_revision: i32,
        #[serde(rename = "effectiveFrom")]
        #[schema(required = true)]
        effective_from: Option<NaiveDate>,
        #[serde(rename = "lastPublishedAt")]
        last_published_at: DateTime<Utc>,
        #[serde(rename = "retiredAt")]
        #[schema(required = true)]
        retired_at: Option<DateTime<Utc>>,
    },
    Risk {
        #[serde(rename = "riskId")]
        risk_id: String,
        revision: i32,
        #[schema(required = true)]
        likelihood: Option<RiskLevel>,
        #[schema(required = true)]
        impact: Option<RiskLevel>,
        #[serde(rename = "treatmentStrategy")]
        #[schema(required = true)]
        treatment_strategy: Option<RiskTreatmentStrategy>,
        #[serde(rename = "revisedAt")]
        revised_at: DateTime<Utc>,
    },
    InternalAudit {
        #[serde(rename = "auditId")]
        audit_id: String,
        revision: i32,
        status: InternalAuditStatus,
        #[serde(rename = "plannedDate")]
        planned_date: NaiveDate,
        #[serde(rename = "auditDate")]
        #[schema(required = true)]
        audit_date: Option<NaiveDate>,
        #[serde(rename = "revisedAt")]
        revised_at: DateTime<Utc>,
    },
    ManagementReview {
        #[serde(rename = "reviewId")]
        review_id: String,
        revision: i32,
        status: ManagementReviewStatus,
        #[serde(rename = "reviewDate")]
        review_date: NaiveDate,
        #[serde(rename = "revisedAt")]
        revised_at: DateTime<Utc>,
    },
    Nonconformity {
        #[serde(rename = "nonconformityId")]
        nonconformity_id: String,
        revision: i32,
        status: NonconformityStatus,
        severity: Severity,
        #[serde(rename = "discoveredOn")]
        discovered_on: NaiveDate,
        #[serde(rename = "dueOn")]
        due_on: NaiveDate,
        #[serde(rename = "revisedAt")]
        revised_at: DateTime<Utc>,
    },
    ApplicabilityStatement {
        #[serde(rename = "statementId")]
        statement_id: String,
        #[serde(rename = "entryCount")]
        entry_count: i32,
        #[serde(rename = "createdAt")]
        created_at: DateTime<Utc>,
    },
}

impl EvidenceCandidateDetail {
    fn kind(&self) -> EvidenceCandidateItemKind {
        match self {
            Self::Check { .. } => EvidenceCandidateItemKind::Check,
            Self::Report { .. } => EvidenceCandidateItemKind::Report,
            Self::ManualEvidence { .. } => EvidenceCandidateItemKind::ManualEvidence,
            Self::DocumentVersion { .. } => EvidenceCandidateItemKind::DocumentVersion,
            Self::EvidenceRequestUpload { .. } => EvidenceCandidateItemKind::EvidenceRequestUpload,
            Self::Control { .. } => EvidenceCandidateItemKind::Control,
            Self::ProwlerFinding { .. } => EvidenceCandidateItemKind::ProwlerFinding,
            Self::ProwlerEvidence { .. } => EvidenceCandidateItemKind::ProwlerEvidence,
            Self::Policy { .. } => EvidenceCandidateItemKind::Policy,
            Self::Risk { .. } => EvidenceCandidateItemKind::Risk,
            Self::InternalAudit { .. } => EvidenceCandidateItemKind::InternalAudit,
            Self::ManagementReview { .. } => EvidenceCandidateItemKind::ManagementReview,
            Self::Nonconformity { .. } => EvidenceCandidateItemKind::Nonconformity,
            Self::ApplicabilityStatement { .. } => {
                EvidenceCandidateItemKind::ApplicabilityStatement
            }
        }
    }
}

fn parse_kind_filter(raw: &str) -> Result<Vec<FilterKind>, AppError> {
    let mut kinds = Vec::new();
    for part in raw.split(',') {
        let kind = FilterKind::parse(part).ok_or_else(invalid)?;
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    Ok(kinds)
}

fn parse_result_filter(raw: &str) -> Result<Vec<checks::CheckStatus>, AppError> {
    let mut statuses = Vec::new();
    for part in raw.split(',') {
        let status = serde_json::from_value::<checks::CheckStatus>(serde_json::Value::from(part))
            .map_err(|_| invalid())?;
        if !statuses.contains(&status) {
            statuses.push(status);
        }
    }
    Ok(statuses)
}

fn parse_cursor(
    after_sort_at: Option<DateTime<Utc>>,
    after_kind: Option<EvidenceCandidateItemKind>,
    after_key: Option<String>,
) -> Result<Option<EvidenceCandidateCursor>, AppError> {
    match (after_sort_at, after_kind, after_key) {
        (None, None, None) => Ok(None),
        (Some(sort_at), Some(kind), Some(key)) => {
            if !sort_at.timestamp_subsec_nanos().is_multiple_of(1_000) {
                return Err(invalid());
            }
            if key.is_empty() || key.len() > MAX_CURSOR_KEY_LEN || key.contains('\0') {
                return Err(invalid());
            }
            Ok(Some(EvidenceCandidateCursor { sort_at, kind, key }))
        }
        _ => Err(invalid()),
    }
}

fn active_branches(
    workspace_id: &str,
    kinds: Option<&[FilterKind]>,
    has_result_filter: bool,
) -> Vec<EvidenceCandidateItemKind> {
    let allows = |target: FilterKind| kinds.is_none_or(|list| list.contains(&target));
    let allow_prowler = workspace_id != access::DEMO_WORKSPACE && allows(FilterKind::Prowler);

    let mut branches = Vec::new();
    if allows(FilterKind::Check) {
        branches.push(EvidenceCandidateItemKind::Check);
    }
    if allow_prowler {
        branches.push(EvidenceCandidateItemKind::ProwlerFinding);
        branches.push(EvidenceCandidateItemKind::ProwlerEvidence);
    }
    if !has_result_filter {
        if allows(FilterKind::Report) {
            branches.push(EvidenceCandidateItemKind::Report);
        }
        if allows(FilterKind::ManualEvidence) {
            branches.push(EvidenceCandidateItemKind::ManualEvidence);
        }
        if allows(FilterKind::DocumentVersion) {
            branches.push(EvidenceCandidateItemKind::DocumentVersion);
        }
        if allows(FilterKind::EvidenceRequestUpload) {
            branches.push(EvidenceCandidateItemKind::EvidenceRequestUpload);
        }
        if allows(FilterKind::Control) {
            branches.push(EvidenceCandidateItemKind::Control);
        }
        if allows(FilterKind::Policy) {
            branches.push(EvidenceCandidateItemKind::Policy);
        }
        if allows(FilterKind::Risk) {
            branches.push(EvidenceCandidateItemKind::Risk);
        }
        if allows(FilterKind::InternalAudit) {
            branches.push(EvidenceCandidateItemKind::InternalAudit);
        }
        if allows(FilterKind::ManagementReview) {
            branches.push(EvidenceCandidateItemKind::ManagementReview);
        }
        if allows(FilterKind::Nonconformity) {
            branches.push(EvidenceCandidateItemKind::Nonconformity);
        }
        if allows(FilterKind::ApplicabilityStatement) {
            branches.push(EvidenceCandidateItemKind::ApplicabilityStatement);
        }
    }
    branches
}

#[derive(Clone, Copy, Debug, Default)]
struct QueryBindLayout {
    search: Option<usize>,
    cursor: Option<(usize, usize, usize)>,
    results: Option<usize>,
    prowler: Option<(usize, usize, usize, usize)>,
}

fn cursor_predicate(
    cursor_params: Option<(usize, usize, usize)>,
    sort_expr: &str,
    kind: &str,
    key_expr: &str,
) -> String {
    let Some((p_sort, p_kind, p_key)) = cursor_params else {
        return String::new();
    };
    format!(
        "AND {sort_expr} <= ${p_sort}
         AND ({sort_expr} < ${p_sort}
              OR ('{kind}' > ${p_kind}::text
                  OR ('{kind}' = ${p_kind}::text AND {key_expr} > ${p_key}::text)))"
    )
}

fn branch_sql(kind: EvidenceCandidateItemKind, layout: QueryBindLayout) -> String {
    let kind_str = kind.as_str();
    match kind {
        EvidenceCandidateItemKind::Check => {
            let self_reported = checks::self_reported_json("$1", "c.id");
            let search_filter = layout
                .search
                .map(|p| {
                    format!(
                        "AND (strpos(lower(c.title), lower(${p})) > 0
                              OR strpos(lower(c.repository), lower(${p})) > 0
                              OR strpos(lower(c.id), lower(${p})) > 0)"
                    )
                })
                .unwrap_or_default();
            let result_filter = layout
                .results
                .map(|p| format!("AND c.status = ANY(${p}::check_status[])"))
                .unwrap_or_default();
            let cursor = cursor_predicate(layout.cursor, "c.checked_at", kind_str, "c.id");
            format!(
                "(SELECT c.id AS item_key,
                         c.checked_at AS sort_at,
                         c.title AS title,
                         'check'::text AS item_kind,
                         (
                             jsonb_build_object(
                                 'kind', 'check',
                                 'checkId', c.id,
                                 'repository', c.repository,
                                 'checkedAt', c.checked_at,
                                 'status', c.status::text
                             )
                             || CASE WHEN rec.provider IS NULL THEN '{{}}'::jsonb
                                     ELSE jsonb_build_object('provider', rec.provider::text) END
                             || CASE WHEN sr.self_reported IS NULL THEN '{{}}'::jsonb
                                     ELSE jsonb_build_object('selfReported', sr.self_reported) END
                         ) AS detail
                  FROM (
                      SELECT c.id, c.title, c.repository, c.checked_at, c.status
                      FROM checks c
                      WHERE c.workspace_id = $1
                        AND c.tombstoned_at IS NULL
                        AND NOT EXISTS (
                            SELECT 1 FROM prowler_scan_findings pf
                            WHERE pf.workspace_id = $1 AND pf.check_id = c.id
                        )
                        {search_filter}
                        {result_filter}
                        {cursor}
                      ORDER BY c.checked_at DESC, c.id ASC
                      LIMIT $2
                  ) c
                  LEFT JOIN connector_check_records rec
                    ON rec.workspace_id = $1 AND rec.check_id = c.id
                  CROSS JOIN LATERAL (SELECT {self_reported} AS self_reported) sr)"
            )
        }
        EvidenceCandidateItemKind::ProwlerFinding => {
            let (p_latest, p_checks, p_check_regions, p_services) = layout
                .prowler
                .expect("prowler scope bind parameters must be allocated for ProwlerFinding");
            let active_exception = prowler_store::ACTIVE_EXCEPTION_SQL;
            let search_filter = layout
                .search
                .map(|p| {
                    format!(
                        "AND (strpos(lower(f.check_title), lower(${p})) > 0
                              OR strpos(lower(f.prowler_check_id), lower(${p})) > 0
                              OR strpos(lower(f.region), lower(${p})) > 0
                              OR strpos(lower(f.service), lower(${p})) > 0
                              OR strpos(lower(f.resource_id), lower(${p})) > 0
                              OR strpos(lower(f.check_id), lower(${p})) > 0)"
                    )
                })
                .unwrap_or_default();
            let cursor = cursor_predicate(layout.cursor, "f.observed_at", kind_str, "f.check_id");
            let (
                inner_select_status,
                inner_join_checks,
                inner_result_filter,
                outer_join_checks,
                status_expr,
            ) = if let Some(p_res) = layout.results {
                (
                    ", c.status",
                    "JOIN checks c ON (c.workspace_id, c.id) = (f.workspace_id, f.check_id)",
                    format!("AND c.status = ANY(${p_res}::check_status[])"),
                    "",
                    "f.status::text",
                )
            } else {
                (
                    "",
                    "",
                    String::new(),
                    "JOIN checks c ON c.workspace_id = $1 AND c.id = f.check_id",
                    "c.status::text",
                )
            };
            format!(
                "(SELECT f.check_id AS item_key,
                         f.observed_at AS sort_at,
                         f.check_title AS title,
                         'prowler_finding'::text AS item_kind,
                         jsonb_build_object(
                             'kind', 'prowler_finding',
                             'checkId', f.check_id,
                             'scanId', f.scan_id::text,
                             'findingId', f.id::text,
                             'prowlerCheckId', f.prowler_check_id,
                             'region', f.region,
                             'service', f.service,
                             'resourceId', f.resource_id,
                             'status', {status_expr},
                             'reportedVerdict', f.reported_verdict,
                             'exceptionActive', exc.exception_active,
                             'effectiveVerdict', CASE
                                 WHEN f.reported_verdict = 'pass' THEN 'passed'
                                 WHEN f.reported_verdict = 'insufficient_evidence' THEN 'insufficient_evidence'
                                 WHEN f.reported_verdict = 'fail' AND exc.exception_active THEN 'excepted'
                                 ELSE 'failed'
                             END,
                             'rawStatusCode', f.raw_status_code,
                             'scannerSuppressed', f.scanner_suppressed,
                             'observedAt', f.observed_at,
                             'superseded', COALESCE(
                                 f.scan_id <> latest.latest_scan_id
                                 OR (
                                     ${p_latest}::bigint IS NOT NULL
                                     AND f.scan_id <> ${p_latest}
                                     AND (
                                         f.prowler_check_id = ANY(${p_checks}::text[])
                                         OR (f.prowler_check_id || '@' || f.region) = ANY(${p_check_regions}::text[])
                                         OR f.service = ANY(${p_services}::text[])
                                     )
                                 ),
                                 false
                             )
                         ) AS detail
                  FROM (
                      SELECT f.workspace_id, f.id, f.scan_id, f.check_id, f.check_title,
                             f.prowler_check_id, f.region, f.service, f.resource_id,
                             f.reported_verdict, f.raw_status_code, f.scanner_suppressed,
                             f.observed_at{inner_select_status}
                      FROM prowler_scan_findings f
                      {inner_join_checks}
                      WHERE f.workspace_id = $1
                        {search_filter}
                        {inner_result_filter}
                        {cursor}
                      ORDER BY f.observed_at DESC, f.check_id ASC
                      LIMIT $2
                  ) f
                  {outer_join_checks}
                  CROSS JOIN LATERAL (SELECT {active_exception} AS exception_active) exc
                  CROSS JOIN LATERAL (
                      SELECT l.scan_id AS latest_scan_id
                      FROM prowler_scan_findings l
                      WHERE l.workspace_id = $1
                        AND l.prowler_check_id = f.prowler_check_id
                        AND l.region = f.region
                        AND l.resource_id = f.resource_id
                      ORDER BY l.observed_at DESC, l.scan_id DESC, l.id DESC
                      LIMIT 1
                  ) latest)"
            )
        }
        EvidenceCandidateItemKind::ProwlerEvidence => {
            let key_expr =
                "(p.control_id::text || ':' || p.control_revision::text || ':' || p.id::text)";
            let cursor = cursor_predicate(layout.cursor, "p.observed_at", kind_str, key_expr);
            let result_filter = layout
                .results
                .map(|p| {
                    format!(
                        "AND (CASE p.reported_verdict WHEN 'pass' THEN 'passed' ELSE 'failed' END)::check_status = ANY(${p}::check_status[])"
                    )
                })
                .unwrap_or_default();
            if let Some(p_search) = layout.search {
                format!(
                    "(SELECT {key_expr} AS item_key,
                             p.observed_at AS sort_at,
                             ('Prowler result ' || p.id::text) AS title,
                             'prowler_evidence'::text AS item_kind,
                             jsonb_build_object(
                                 'kind', 'prowler_evidence',
                                 'controlId', p.control_id::text,
                                 'controlTitle', p.control_title,
                                 'controlRevision', p.control_revision,
                                 'prowlerEvidenceId', p.id::text,
                                 'prowlerCheckId', p.check_id,
                                 'resourceId', p.resource_id,
                                 'reportedVerdict', p.reported_verdict,
                                 'reportedCoverage', p.reported_coverage,
                                 'freshnessAtImport', CASE
                                     WHEN p.recorded_at - p.observed_at > interval '24 hours' THEN 'stale'
                                     ELSE 'recent'
                                 END,
                                 'observedAt', p.observed_at
                             ) AS detail
                      FROM (
                          SELECT p.control_id, p.control_revision, p.id, p.check_id, p.resource_id,
                                 p.reported_verdict, p.reported_coverage, p.recorded_at, p.observed_at,
                                 COALESCE(rev.definition->>'title', ctrl.title) AS control_title
                          FROM control_prowler_evidence p
                          JOIN program_controls ctrl
                            ON (ctrl.workspace_id, ctrl.id) = (p.workspace_id, p.control_id)
                          LEFT JOIN program_control_revisions rev
                            ON (rev.workspace_id, rev.control_id, rev.revision)
                             = (p.workspace_id, p.control_id, p.control_revision)
                          WHERE p.workspace_id = $1
                            AND (strpos(lower(p.check_id), lower(${p_search})) > 0
                                 OR strpos(lower(p.resource_id), lower(${p_search})) > 0
                                 OR strpos(lower(COALESCE(rev.definition->>'title', ctrl.title)), lower(${p_search})) > 0
                                 OR strpos(lower(p.id::text), lower(${p_search})) > 0
                                 OR strpos(lower('Prowler result ' || p.id::text), lower(${p_search})) > 0)
                            {result_filter}
                            {cursor}
                          ORDER BY p.observed_at DESC, {key_expr} ASC
                          LIMIT $2
                      ) p)"
                )
            } else {
                format!(
                    "(SELECT {key_expr} AS item_key,
                             p.observed_at AS sort_at,
                             ('Prowler result ' || p.id::text) AS title,
                             'prowler_evidence'::text AS item_kind,
                             jsonb_build_object(
                                 'kind', 'prowler_evidence',
                                 'controlId', p.control_id::text,
                                 'controlTitle', COALESCE(rev.definition->>'title', ctrl.title),
                                 'controlRevision', p.control_revision,
                                 'prowlerEvidenceId', p.id::text,
                                 'prowlerCheckId', p.check_id,
                                 'resourceId', p.resource_id,
                                 'reportedVerdict', p.reported_verdict,
                                 'reportedCoverage', p.reported_coverage,
                                 'freshnessAtImport', CASE
                                     WHEN p.recorded_at - p.observed_at > interval '24 hours' THEN 'stale'
                                     ELSE 'recent'
                                 END,
                                 'observedAt', p.observed_at
                             ) AS detail
                      FROM (
                          SELECT p.control_id, p.control_revision, p.id, p.check_id,
                                 p.resource_id, p.reported_verdict, p.reported_coverage,
                                 p.recorded_at, p.observed_at
                          FROM control_prowler_evidence p
                          WHERE p.workspace_id = $1
                            {result_filter}
                            {cursor}
                          ORDER BY p.observed_at DESC, {key_expr} ASC
                          LIMIT $2
                      ) p
                      JOIN program_controls ctrl
                        ON ctrl.workspace_id = $1 AND ctrl.id = p.control_id
                      LEFT JOIN program_control_revisions rev
                        ON rev.workspace_id = $1
                       AND rev.control_id = p.control_id
                       AND rev.revision = p.control_revision)"
                )
            }
        }
        EvidenceCandidateItemKind::Report => {
            let key_expr = "(r.finding_id || ':' || r.id)";
            let cursor = cursor_predicate(layout.cursor, "r.recorded_at", kind_str, key_expr);
            if let Some(p_search) = layout.search {
                format!(
                    "(SELECT {key_expr} AS item_key,
                             r.recorded_at AS sort_at,
                             r.finding_title AS title,
                             'report'::text AS item_kind,
                             (
                                 jsonb_build_object(
                                     'kind', 'report',
                                     'findingId', r.finding_id,
                                     'reportId', r.id,
                                     'findingTitle', r.finding_title,
                                     'revisionNumber', r.revision_number,
                                     'assessedOn', r.assessed_on,
                                     'outcome', r.outcome::text
                                 )
                                 || CASE WHEN r.document_reference IS NULL THEN '{{}}'::jsonb
                                         ELSE jsonb_build_object('documentReference', r.document_reference) END
                                 || CASE WHEN r.file_name IS NULL THEN '{{}}'::jsonb
                                         ELSE jsonb_build_object('fileName', r.file_name) END
                             ) AS detail
                      FROM (
                          SELECT r.finding_id, r.id, r.revision_number, r.assessed_on, r.recorded_at,
                                 r.outcome, r.document_reference, f.title AS finding_title, rf.file_name
                          FROM external_finding_reports r
                          JOIN external_findings f
                            ON (f.workspace_id, f.id) = (r.workspace_id, r.finding_id)
                          LEFT JOIN external_finding_report_files rf
                            ON (rf.workspace_id, rf.finding_id, rf.id) = (r.workspace_id, r.finding_id, r.file_id)
                          WHERE r.workspace_id = $1
                            AND (strpos(lower(f.title), lower(${p_search})) > 0
                                 OR strpos(lower(COALESCE(r.document_reference, '')), lower(${p_search})) > 0
                                 OR strpos(lower(COALESCE(rf.file_name, '')), lower(${p_search})) > 0
                                 OR strpos(lower(r.summary), lower(${p_search})) > 0
                                 OR strpos(lower(r.finding_id), lower(${p_search})) > 0
                                 OR strpos(lower(r.id), lower(${p_search})) > 0)
                            {cursor}
                          ORDER BY r.recorded_at DESC, {key_expr} ASC
                          LIMIT $2
                      ) r)"
                )
            } else {
                format!(
                    "(SELECT {key_expr} AS item_key,
                             r.recorded_at AS sort_at,
                             f.title AS title,
                             'report'::text AS item_kind,
                             (
                                 jsonb_build_object(
                                     'kind', 'report',
                                     'findingId', r.finding_id,
                                     'reportId', r.id,
                                     'findingTitle', f.title,
                                     'revisionNumber', r.revision_number,
                                     'assessedOn', r.assessed_on,
                                     'outcome', r.outcome::text
                                 )
                                 || CASE WHEN r.document_reference IS NULL THEN '{{}}'::jsonb
                                         ELSE jsonb_build_object('documentReference', r.document_reference) END
                                 || CASE WHEN rf.file_name IS NULL THEN '{{}}'::jsonb
                                         ELSE jsonb_build_object('fileName', rf.file_name) END
                             ) AS detail
                      FROM (
                          SELECT r.finding_id, r.id, r.revision_number, r.assessed_on,
                                 r.recorded_at, r.outcome, r.document_reference, r.file_id
                          FROM external_finding_reports r
                          WHERE r.workspace_id = $1
                            {cursor}
                          ORDER BY r.recorded_at DESC, {key_expr} ASC
                          LIMIT $2
                      ) r
                      JOIN external_findings f
                        ON f.workspace_id = $1 AND f.id = r.finding_id
                      LEFT JOIN external_finding_report_files rf
                        ON rf.workspace_id = $1
                       AND rf.finding_id = r.finding_id
                       AND rf.id = r.file_id)"
                )
            }
        }
        EvidenceCandidateItemKind::ManualEvidence => {
            let key_expr = "(e.control_id::text || ':' || e.id::text)";
            let cursor = cursor_predicate(layout.cursor, "e.recorded_at", kind_str, key_expr);
            if let Some(p_search) = layout.search {
                format!(
                    "(SELECT {key_expr} AS item_key,
                             e.recorded_at AS sort_at,
                             e.title AS title,
                             'manual_evidence'::text AS item_kind,
                             jsonb_build_object(
                                 'kind', 'manual_evidence',
                                 'controlId', e.control_id::text,
                                 'controlTitle', e.control_title,
                                 'controlRevision', e.control_revision,
                                 'manualEvidenceId', e.id::text,
                                 'evidenceOn', e.evidence_on,
                                 'documentReference', e.document_reference
                             ) AS detail
                      FROM (
                          SELECT e.control_id, e.id, e.title, e.control_revision, e.evidence_on,
                                 e.document_reference, e.recorded_at,
                                 COALESCE(rev.definition->>'title', ctrl.title) AS control_title
                          FROM control_manual_evidence e
                          JOIN program_controls ctrl
                            ON (ctrl.workspace_id, ctrl.id) = (e.workspace_id, e.control_id)
                          LEFT JOIN program_control_revisions rev
                            ON (rev.workspace_id, rev.control_id, rev.revision)
                             = (e.workspace_id, e.control_id, e.control_revision)
                          WHERE e.workspace_id = $1
                            AND (strpos(lower(e.title), lower(${p_search})) > 0
                                 OR strpos(lower(e.document_reference), lower(${p_search})) > 0
                                 OR strpos(lower(COALESCE(rev.definition->>'title', ctrl.title)), lower(${p_search})) > 0)
                            {cursor}
                          ORDER BY e.recorded_at DESC, {key_expr} ASC
                          LIMIT $2
                      ) e)"
                )
            } else {
                format!(
                    "(SELECT {key_expr} AS item_key,
                             e.recorded_at AS sort_at,
                             e.title AS title,
                             'manual_evidence'::text AS item_kind,
                             jsonb_build_object(
                                 'kind', 'manual_evidence',
                                 'controlId', e.control_id::text,
                                 'controlTitle', COALESCE(rev.definition->>'title', ctrl.title),
                                 'controlRevision', e.control_revision,
                                 'manualEvidenceId', e.id::text,
                                 'evidenceOn', e.evidence_on,
                                 'documentReference', e.document_reference
                             ) AS detail
                      FROM (
                          SELECT e.control_id, e.id, e.title, e.control_revision,
                                 e.evidence_on, e.document_reference, e.recorded_at
                          FROM control_manual_evidence e
                          WHERE e.workspace_id = $1
                            {cursor}
                          ORDER BY e.recorded_at DESC, {key_expr} ASC
                          LIMIT $2
                      ) e
                      JOIN program_controls ctrl
                        ON ctrl.workspace_id = $1 AND ctrl.id = e.control_id
                      LEFT JOIN program_control_revisions rev
                        ON rev.workspace_id = $1
                       AND rev.control_id = e.control_id
                       AND rev.revision = e.control_revision)"
                )
            }
        }
        EvidenceCandidateItemKind::DocumentVersion => {
            let key_expr = "(p.control_id::text || ':' || p.id::text)";
            let cursor = cursor_predicate(layout.cursor, "p.pinned_at", kind_str, key_expr);
            if let Some(p_search) = layout.search {
                format!(
                    "(SELECT {key_expr} AS item_key,
                             p.pinned_at AS sort_at,
                             p.doc_title AS title,
                             'document_version'::text AS item_kind,
                             (
                                 jsonb_build_object(
                                     'kind', 'document_version',
                                     'controlId', p.control_id::text,
                                     'controlTitle', p.control_title,
                                     'controlRevision', p.control_revision,
                                     'pinId', p.id::text,
                                     'documentId', p.document_id::text,
                                     'version', p.document_version,
                                     'fileName', p.file_name,
                                     'evidenceOn', p.evidence_on,
                                     'newerVersionExists', latest.version > p.document_version
                                 )
                                 || CASE WHEN token.name IS NULL THEN '{{}}'::jsonb
                                         ELSE jsonb_build_object('uploadedThrough', token.name) END
                             ) AS detail
                      FROM (
                          SELECT p.control_id, p.control_revision, p.id, p.document_id,
                                 p.document_version, p.evidence_on, p.pinned_at,
                                 d.title AS doc_title, v.file_name, v.api_token_id,
                                 COALESCE(rev.definition->>'title', ctrl.title) AS control_title
                          FROM control_document_pins p
                          JOIN evidence_documents d
                            ON (d.workspace_id, d.id) = (p.workspace_id, p.document_id)
                          JOIN evidence_document_versions v
                            ON (v.workspace_id, v.document_id, v.version)
                             = (p.workspace_id, p.document_id, p.document_version)
                          JOIN program_controls ctrl
                            ON (ctrl.workspace_id, ctrl.id) = (p.workspace_id, p.control_id)
                          LEFT JOIN program_control_revisions rev
                            ON (rev.workspace_id, rev.control_id, rev.revision)
                             = (p.workspace_id, p.control_id, p.control_revision)
                          WHERE p.workspace_id = $1
                            AND v.tombstoned_at IS NULL
                            AND (strpos(lower(d.title), lower(${p_search})) > 0
                                 OR strpos(lower(v.file_name), lower(${p_search})) > 0
                                 OR strpos(lower(COALESCE(rev.definition->>'title', ctrl.title)), lower(${p_search})) > 0)
                            {cursor}
                          ORDER BY p.pinned_at DESC, {key_expr} ASC
                          LIMIT $2
                      ) p
                      CROSS JOIN LATERAL (
                          SELECT max(l.version) AS version
                          FROM evidence_document_versions l
                          WHERE l.workspace_id = $1 AND l.document_id = p.document_id
                      ) latest
                      LEFT JOIN api_tokens token
                        ON token.workspace_id = $1 AND token.id = p.api_token_id)"
                )
            } else {
                format!(
                    "(SELECT {key_expr} AS item_key,
                             p.pinned_at AS sort_at,
                             d.title AS title,
                             'document_version'::text AS item_kind,
                             (
                                 jsonb_build_object(
                                     'kind', 'document_version',
                                     'controlId', p.control_id::text,
                                     'controlTitle', COALESCE(rev.definition->>'title', ctrl.title),
                                     'controlRevision', p.control_revision,
                                     'pinId', p.id::text,
                                     'documentId', p.document_id::text,
                                     'version', p.document_version,
                                     'fileName', v.file_name,
                                     'evidenceOn', p.evidence_on,
                                     'newerVersionExists', latest.version > p.document_version
                                 )
                                 || CASE WHEN token.name IS NULL THEN '{{}}'::jsonb
                                         ELSE jsonb_build_object('uploadedThrough', token.name) END
                             ) AS detail
                      FROM (
                          SELECT p.control_id, p.control_revision, p.id,
                                 p.document_id, p.document_version, p.evidence_on, p.pinned_at
                          FROM control_document_pins p
                          WHERE p.workspace_id = $1
                            AND EXISTS (
                                SELECT 1 FROM evidence_document_versions live_v
                                WHERE live_v.workspace_id = p.workspace_id
                                  AND live_v.document_id = p.document_id
                                  AND live_v.version = p.document_version
                                  AND live_v.tombstoned_at IS NULL
                            )
                            {cursor}
                          ORDER BY p.pinned_at DESC, {key_expr} ASC
                          LIMIT $2
                      ) p
                      JOIN evidence_documents d
                        ON d.workspace_id = $1 AND d.id = p.document_id
                      JOIN evidence_document_versions v
                        ON v.workspace_id = $1
                       AND v.document_id = p.document_id
                       AND v.version = p.document_version
                       AND v.tombstoned_at IS NULL
                      JOIN program_controls ctrl
                        ON ctrl.workspace_id = $1 AND ctrl.id = p.control_id
                      LEFT JOIN program_control_revisions rev
                        ON rev.workspace_id = $1
                       AND rev.control_id = p.control_id
                       AND rev.revision = p.control_revision
                      CROSS JOIN LATERAL (
                          SELECT max(l.version) AS version
                          FROM evidence_document_versions l
                          WHERE l.workspace_id = $1 AND l.document_id = p.document_id
                      ) latest
                      LEFT JOIN api_tokens token
                        ON token.workspace_id = $1 AND token.id = v.api_token_id)"
                )
            }
        }
        EvidenceCandidateItemKind::EvidenceRequestUpload => {
            let key_expr = "(s.control_id::text || ':' || s.evidence_request_id::text || ':' || s.attempt::text)";
            let cursor = cursor_predicate(layout.cursor, "s.submitted_at", kind_str, key_expr);
            if let Some(p_search) = layout.search {
                format!(
                    "(SELECT {key_expr} AS item_key,
                             s.submitted_at AS sort_at,
                             s.title AS title,
                             'evidence_request_upload'::text AS item_kind,
                             (
                                 jsonb_build_object(
                                     'kind', 'evidence_request_upload',
                                     'controlId', s.control_id::text,
                                     'controlTitle', s.control_title,
                                     'controlRevision', s.control_revision,
                                     'evidenceRequestId', s.evidence_request_id::text,
                                     'attempt', s.attempt,
                                     'documentId', s.document_id::text,
                                     'version', s.document_version,
                                     'fileName', s.file_name,
                                     'evidenceOn', s.evidence_on
                                 )
                                 || CASE WHEN s.review_decision IS NULL THEN '{{}}'::jsonb
                                         ELSE jsonb_build_object('reviewDecision', s.review_decision::text) END
                                 || CASE WHEN token.name IS NULL THEN '{{}}'::jsonb
                                         ELSE jsonb_build_object('uploadedThrough', token.name) END
                             ) AS detail
                      FROM (
                          SELECT s.control_id, s.control_revision, s.evidence_request_id, s.attempt,
                                 s.document_id, s.document_version, s.evidence_on, s.submitted_at,
                                 s.title, v.file_name, v.api_token_id,
                                 rev.decision AS review_decision,
                                 COALESCE(crev.definition->>'title', ctrl.title) AS control_title
                          FROM control_evidence_request_submissions s
                          JOIN evidence_documents d
                            ON (d.workspace_id, d.id) = (s.workspace_id, s.document_id)
                          JOIN evidence_document_versions v
                            ON (v.workspace_id, v.document_id, v.version)
                             = (s.workspace_id, s.document_id, s.document_version)
                          JOIN program_controls ctrl
                            ON (ctrl.workspace_id, ctrl.id) = (s.workspace_id, s.control_id)
                          LEFT JOIN program_control_revisions crev
                            ON (crev.workspace_id, crev.control_id, crev.revision)
                             = (s.workspace_id, s.control_id, s.control_revision)
                          LEFT JOIN control_evidence_request_reviews rev
                            ON (rev.workspace_id, rev.control_id, rev.evidence_request_id, rev.attempt)
                             = (s.workspace_id, s.control_id, s.evidence_request_id, s.attempt)
                          WHERE s.workspace_id = $1
                            AND s.document_id IS NOT NULL
                            AND v.tombstoned_at IS NULL
                            AND (rev.decision IS NULL OR rev.decision NOT IN ('returned', 'rejected'))
                            AND (strpos(lower(s.title), lower(${p_search})) > 0
                                 OR strpos(lower(d.title), lower(${p_search})) > 0
                                 OR strpos(lower(v.file_name), lower(${p_search})) > 0
                                 OR strpos(lower(COALESCE(crev.definition->>'title', ctrl.title)), lower(${p_search})) > 0)
                            {cursor}
                          ORDER BY s.submitted_at DESC, {key_expr} ASC
                          LIMIT $2
                      ) s
                      LEFT JOIN api_tokens token
                        ON token.workspace_id = $1 AND token.id = s.api_token_id)"
                )
            } else {
                format!(
                    "(SELECT {key_expr} AS item_key,
                             s.submitted_at AS sort_at,
                             s.title AS title,
                             'evidence_request_upload'::text AS item_kind,
                             (
                                 jsonb_build_object(
                                     'kind', 'evidence_request_upload',
                                     'controlId', s.control_id::text,
                                     'controlTitle', COALESCE(crev.definition->>'title', ctrl.title),
                                     'controlRevision', s.control_revision,
                                     'evidenceRequestId', s.evidence_request_id::text,
                                     'attempt', s.attempt,
                                     'documentId', s.document_id::text,
                                     'version', s.document_version,
                                     'fileName', v.file_name,
                                     'evidenceOn', s.evidence_on
                                 )
                                 || CASE WHEN rev.decision IS NULL THEN '{{}}'::jsonb
                                         ELSE jsonb_build_object('reviewDecision', rev.decision::text) END
                                 || CASE WHEN token.name IS NULL THEN '{{}}'::jsonb
                                         ELSE jsonb_build_object('uploadedThrough', token.name) END
                             ) AS detail
                      FROM (
                          SELECT s.control_id, s.control_revision, s.evidence_request_id, s.attempt,
                                 s.document_id, s.document_version, s.evidence_on, s.submitted_at,
                                 s.title
                          FROM control_evidence_request_submissions s
                          WHERE s.workspace_id = $1
                            AND s.document_id IS NOT NULL
                            AND EXISTS (
                                SELECT 1 FROM evidence_document_versions live_v
                                WHERE live_v.workspace_id = s.workspace_id
                                  AND live_v.document_id = s.document_id
                                  AND live_v.version = s.document_version
                                  AND live_v.tombstoned_at IS NULL
                            )
                            AND NOT EXISTS (
                                SELECT 1 FROM control_evidence_request_reviews rejected_rev
                                WHERE (rejected_rev.workspace_id, rejected_rev.control_id,
                                       rejected_rev.evidence_request_id, rejected_rev.attempt)
                                    = (s.workspace_id, s.control_id, s.evidence_request_id, s.attempt)
                                  AND rejected_rev.decision IN ('returned', 'rejected')
                            )
                            {cursor}
                          ORDER BY s.submitted_at DESC, {key_expr} ASC
                          LIMIT $2
                      ) s
                      JOIN evidence_document_versions v
                        ON v.workspace_id = $1
                       AND v.document_id = s.document_id
                       AND v.version = s.document_version
                       AND v.tombstoned_at IS NULL
                      JOIN program_controls ctrl
                        ON ctrl.workspace_id = $1 AND ctrl.id = s.control_id
                      LEFT JOIN program_control_revisions crev
                        ON crev.workspace_id = $1
                       AND crev.control_id = s.control_id
                       AND crev.revision = s.control_revision
                      LEFT JOIN control_evidence_request_reviews rev
                        ON rev.workspace_id = $1
                       AND rev.control_id = s.control_id
                       AND rev.evidence_request_id = s.evidence_request_id
                       AND rev.attempt = s.attempt
                      LEFT JOIN api_tokens token
                        ON token.workspace_id = $1 AND token.id = v.api_token_id)"
                )
            }
        }
        EvidenceCandidateItemKind::Control => {
            let sort_expr = "COALESCE(latest.revised_at, c.created_at)";
            let cursor = cursor_predicate(layout.cursor, sort_expr, kind_str, "c.id::text");
            let search_filter = layout
                .search
                .map(|p| {
                    format!(
                        "AND (strpos(lower(COALESCE(latest.definition->>'title', c.title)), lower(${p})) > 0
                              OR strpos(lower(COALESCE(latest.definition->>'objective', c.objective)), lower(${p})) > 0
                              OR strpos(lower(COALESCE(latest.definition->>'scope', c.scope)), lower(${p})) > 0
                              OR strpos(lower(c.id::text), lower(${p})) > 0)"
                    )
                })
                .unwrap_or_default();
            format!(
                "(SELECT c.id::text AS item_key,
                         c.revised_at AS sort_at,
                         c.title AS title,
                         'control'::text AS item_kind,
                         jsonb_build_object(
                             'kind', 'control',
                             'controlId', c.id::text,
                             'revision', c.revision,
                             'applicability', c.applicability::text,
                             'nextReviewOn', c.next_review_on,
                             'revisedAt', c.revised_at
                         ) AS detail
                  FROM (
                      SELECT c.id,
                             COALESCE(latest.revision, 1) AS revision,
                             COALESCE(latest.definition->>'title', c.title) AS title,
                             COALESCE((latest.definition->>'applicability')::control_applicability, c.applicability) AS applicability,
                             COALESCE((latest.definition->>'nextReviewOn')::date, c.next_review_on) AS next_review_on,
                             {sort_expr} AS revised_at
                      FROM program_controls c
                      LEFT JOIN LATERAL (
                          SELECT r.revision, r.definition, r.revised_at
                          FROM program_control_revisions r
                          WHERE (r.workspace_id, r.control_id) = (c.workspace_id, c.id)
                          ORDER BY r.revision DESC
                          LIMIT 1
                      ) latest ON TRUE
                      WHERE c.workspace_id = $1
                        {search_filter}
                        {cursor}
                      ORDER BY {sort_expr} DESC, c.id::text ASC
                      LIMIT $2
                  ) c)"
            )
        }
        EvidenceCandidateItemKind::Policy => {
            let cursor =
                cursor_predicate(layout.cursor, "pub.published_at", kind_str, "pol.id::text");
            if let Some(p_search) = layout.search {
                format!(
                    "(SELECT pol.id::text AS item_key,
                             pol.published_at AS sort_at,
                             pol.title AS title,
                             'policy'::text AS item_kind,
                             jsonb_build_object(
                                 'kind', 'policy',
                                 'policyId', pol.id::text,
                                 'latestPublishedRevision', pol.latest_published_revision,
                                 'effectiveFrom', sched.effective_from,
                                 'lastPublishedAt', pol.published_at,
                                 'retiredAt', pol.retired_at
                             ) AS detail
                      FROM (
                          SELECT pol.id, pol.retired_at, head.title,
                                 pub.revision AS latest_published_revision, pub.published_at
                          FROM program_policies pol
                          JOIN LATERAL (
                              SELECT revision, title
                              FROM program_policy_revisions
                              WHERE (workspace_id, policy_id) = (pol.workspace_id, pol.id)
                              ORDER BY revision DESC
                              LIMIT 1
                          ) head ON TRUE
                          JOIN LATERAL (
                              SELECT revision, published_at
                              FROM program_policy_publications
                              WHERE (workspace_id, policy_id) = (pol.workspace_id, pol.id)
                              ORDER BY revision DESC
                              LIMIT 1
                          ) pub ON TRUE
                          WHERE pol.workspace_id = $1
                            AND strpos(lower(head.title), lower(${p_search})) > 0
                            {cursor}
                          ORDER BY pub.published_at DESC, pol.id::text ASC
                          LIMIT $2
                      ) pol
                      LEFT JOIN program_policy_review_schedule sched
                        ON sched.workspace_id = $1 AND sched.policy_id = pol.id)"
                )
            } else {
                format!(
                    "(SELECT pol.id::text AS item_key,
                             pol.published_at AS sort_at,
                             head.title AS title,
                             'policy'::text AS item_kind,
                             jsonb_build_object(
                                 'kind', 'policy',
                                 'policyId', pol.id::text,
                                 'latestPublishedRevision', pol.latest_published_revision,
                                 'effectiveFrom', sched.effective_from,
                                 'lastPublishedAt', pol.published_at,
                                 'retiredAt', pol.retired_at
                             ) AS detail
                      FROM (
                          SELECT pol.id, pol.retired_at,
                                 pub.revision AS latest_published_revision, pub.published_at
                          FROM program_policies pol
                          JOIN LATERAL (
                              SELECT revision, published_at
                              FROM program_policy_publications
                              WHERE (workspace_id, policy_id) = (pol.workspace_id, pol.id)
                              ORDER BY revision DESC
                              LIMIT 1
                          ) pub ON TRUE
                          WHERE pol.workspace_id = $1
                            {cursor}
                          ORDER BY pub.published_at DESC, pol.id::text ASC
                          LIMIT $2
                      ) pol
                      JOIN LATERAL (
                          SELECT title
                          FROM program_policy_revisions
                          WHERE workspace_id = $1 AND policy_id = pol.id
                          ORDER BY revision DESC
                          LIMIT 1
                      ) head ON TRUE
                      LEFT JOIN program_policy_review_schedule sched
                        ON sched.workspace_id = $1 AND sched.policy_id = pol.id)"
                )
            }
        }
        EvidenceCandidateItemKind::Risk => {
            let search_filter = layout
                .search
                .map(|p| {
                    format!(
                        "AND (strpos(lower(snap.title), lower(${p})) > 0
                              OR strpos(lower(snap.risk_statement), lower(${p})) > 0)"
                    )
                })
                .unwrap_or_default();
            let cursor = cursor_predicate(layout.cursor, "snap.revised_at", kind_str, "r.id::text");
            format!(
                "(SELECT r.id::text AS item_key,
                         r.revised_at AS sort_at,
                         r.title AS title,
                         'risk'::text AS item_kind,
                         jsonb_build_object(
                             'kind', 'risk',
                             'riskId', r.id::text,
                             'revision', r.revision,
                             'likelihood', r.likelihood::text,
                             'impact', r.impact::text,
                             'treatmentStrategy', r.treatment_strategy::text,
                             'revisedAt', r.revised_at
                         ) AS detail
                  FROM (
                      SELECT r.id, snap.revision, snap.title, snap.likelihood, snap.impact,
                             snap.treatment_strategy, snap.revised_at
                      FROM program_risks r
                      JOIN LATERAL (
                          SELECT revision, title, risk_statement, likelihood, impact,
                                 treatment_strategy, revised_at
                          FROM program_risk_snapshots s
                          WHERE (s.workspace_id, s.risk_id) = (r.workspace_id, r.id)
                          ORDER BY s.revision DESC
                          LIMIT 1
                      ) snap ON TRUE
                      WHERE r.workspace_id = $1
                        {search_filter}
                        {cursor}
                      ORDER BY snap.revised_at DESC, r.id::text ASC
                      LIMIT $2
                  ) r)"
            )
        }
        EvidenceCandidateItemKind::InternalAudit => {
            let search_filter = layout
                .search
                .map(|p| {
                    format!(
                        "AND (strpos(lower(rev.title), lower(${p})) > 0
                              OR strpos(lower(rev.scope), lower(${p})) > 0)"
                    )
                })
                .unwrap_or_default();
            let cursor = cursor_predicate(layout.cursor, "rev.revised_at", kind_str, "a.id::text");
            format!(
                "(SELECT a.id::text AS item_key,
                         a.revised_at AS sort_at,
                         a.title AS title,
                         'internal_audit'::text AS item_kind,
                         jsonb_build_object(
                             'kind', 'internal_audit',
                             'auditId', a.id::text,
                             'revision', a.revision,
                             'status', a.status,
                             'plannedDate', a.planned_date,
                             'auditDate', a.audit_date,
                             'revisedAt', a.revised_at
                         ) AS detail
                  FROM (
                      SELECT a.id, rev.revision, rev.title, rev.status, rev.planned_date,
                             rev.audit_date, rev.revised_at
                      FROM internal_audits a
                      JOIN LATERAL (
                          SELECT revision, title, scope, status, planned_date, audit_date, revised_at
                          FROM internal_audit_revisions rev
                          WHERE (rev.workspace_id, rev.audit_id) = (a.workspace_id, a.id)
                          ORDER BY rev.revision DESC
                          LIMIT 1
                      ) rev ON TRUE
                      WHERE a.workspace_id = $1
                        {search_filter}
                        {cursor}
                      ORDER BY rev.revised_at DESC, a.id::text ASC
                      LIMIT $2
                  ) a)"
            )
        }
        EvidenceCandidateItemKind::ManagementReview => {
            let search_filter = layout
                .search
                .map(|p| format!("AND strpos(lower(rev.title), lower(${p})) > 0"))
                .unwrap_or_default();
            let cursor = cursor_predicate(layout.cursor, "rev.revised_at", kind_str, "m.id::text");
            format!(
                "(SELECT m.id::text AS item_key,
                         m.revised_at AS sort_at,
                         m.title AS title,
                         'management_review'::text AS item_kind,
                         jsonb_build_object(
                             'kind', 'management_review',
                             'reviewId', m.id::text,
                             'revision', m.revision,
                             'status', m.status,
                             'reviewDate', m.review_date,
                             'revisedAt', m.revised_at
                         ) AS detail
                  FROM (
                      SELECT m.id, rev.revision, rev.title, rev.status, rev.review_date, rev.revised_at
                      FROM management_reviews m
                      JOIN LATERAL (
                          SELECT revision, title, status, review_date, revised_at
                          FROM management_review_revisions rev
                          WHERE (rev.workspace_id, rev.review_id) = (m.workspace_id, m.id)
                          ORDER BY rev.revision DESC
                          LIMIT 1
                      ) rev ON TRUE
                      WHERE m.workspace_id = $1
                        {search_filter}
                        {cursor}
                      ORDER BY rev.revised_at DESC, m.id::text ASC
                      LIMIT $2
                  ) m)"
            )
        }
        EvidenceCandidateItemKind::Nonconformity => {
            let search_filter = layout
                .search
                .map(|p| {
                    format!(
                        "AND (strpos(lower(rev.title), lower(${p})) > 0
                              OR strpos(lower(rev.description), lower(${p})) > 0)"
                    )
                })
                .unwrap_or_default();
            let cursor = cursor_predicate(layout.cursor, "rev.revised_at", kind_str, "nc.id::text");
            format!(
                "(SELECT nc.id::text AS item_key,
                         nc.revised_at AS sort_at,
                         nc.title AS title,
                         'nonconformity'::text AS item_kind,
                         jsonb_build_object(
                             'kind', 'nonconformity',
                             'nonconformityId', nc.id::text,
                             'revision', nc.revision,
                             'status', nc.status,
                             'severity', nc.severity,
                             'discoveredOn', nc.discovered_on,
                             'dueOn', nc.due_on,
                             'revisedAt', nc.revised_at
                         ) AS detail
                  FROM (
                      SELECT nc.id, nc.discovered_on, rev.revision, rev.title, rev.status,
                             rev.severity, rev.due_on, rev.revised_at
                      FROM nonconformities nc
                      JOIN LATERAL (
                          SELECT revision, title, description, status, severity, due_on, revised_at
                          FROM nonconformity_revisions rev
                          WHERE (rev.workspace_id, rev.nonconformity_id) = (nc.workspace_id, nc.id)
                          ORDER BY rev.revision DESC
                          LIMIT 1
                      ) rev ON TRUE
                      WHERE nc.workspace_id = $1
                        {search_filter}
                        {cursor}
                      ORDER BY rev.revised_at DESC, nc.id::text ASC
                      LIMIT $2
                  ) nc)"
            )
        }
        EvidenceCandidateItemKind::ApplicabilityStatement => {
            let search_filter = layout
                .search
                .map(|p| format!("AND strpos(lower(s.title), lower(${p})) > 0"))
                .unwrap_or_default();
            let cursor = cursor_predicate(layout.cursor, "s.created_at", kind_str, "s.id::text");
            format!(
                "(SELECT s.id::text AS item_key,
                         s.created_at AS sort_at,
                         s.title AS title,
                         'applicability_statement'::text AS item_kind,
                         jsonb_build_object(
                             'kind', 'applicability_statement',
                             'statementId', s.id::text,
                             'entryCount', s.entry_count,
                             'createdAt', s.created_at
                         ) AS detail
                  FROM (
                      SELECT s.id, s.title, s.created_at, counts.entry_count
                      FROM program_applicability_statements s
                      CROSS JOIN LATERAL (
                          SELECT count(*)::integer AS entry_count
                          FROM applicability_statement_entries e
                          WHERE (e.workspace_id, e.statement_id) = (s.workspace_id, s.id)
                      ) counts
                      WHERE s.workspace_id = $1
                        AND counts.entry_count >= 1
                        {search_filter}
                        {cursor}
                      ORDER BY s.created_at DESC, s.id::text ASC
                      LIMIT $2
                  ) s)"
            )
        }
    }
}

fn build_query_sql(branches: &[EvidenceCandidateItemKind], layout: QueryBindLayout) -> String {
    let union_body = branches
        .iter()
        .map(|branch| branch_sql(*branch, layout))
        .collect::<Vec<_>>()
        .join("\nUNION ALL\n");

    format!(
        "WITH candidates AS (\n{union_body}\n)
         SELECT item_key AS key, sort_at, title, detail
         FROM candidates
         ORDER BY sort_at DESC, item_kind ASC, item_key ASC
         LIMIT $2"
    )
}

#[utoipa::path(
    get,
    path = "/api/audit-engagements/evidence-candidates",
    operation_id = "listAuditEngagementEvidenceCandidates",
    params(EvidenceCandidatesQuery),
    responses(
        (status = 200, description = "Searchable, filterable page of evidence candidates across all engagement evidence kinds, newest first", body = EvidenceCandidatePage),
        (status = 400, description = "Invalid page size, search, kind, result or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 500, description = "Evidence candidates could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<EvidenceCandidatesQuery>, QueryRejection>,
) -> Result<Json<EvidenceCandidatePage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let limit = query.limit.unwrap_or(checks::DEFAULT_PAGE_SIZE);
    if !(1..=checks::MAX_PAGE_SIZE).contains(&limit) {
        return Err(invalid());
    }
    if query
        .search
        .as_deref()
        .is_some_and(|raw| raw.contains('\0'))
    {
        return Err(invalid());
    }
    let search = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let kinds = query.kind.as_deref().map(parse_kind_filter).transpose()?;
    let results = query
        .result
        .as_deref()
        .map(parse_result_filter)
        .transpose()?;
    let cursor = parse_cursor(query.after_sort_at, query.after_kind, query.after_key)?;

    let branches = active_branches(&member.workspace_id, kinds.as_deref(), results.is_some());
    if branches.is_empty() {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(EvidenceCandidatePage {
            access: member,
            items: Vec::new(),
            next_cursor: None,
        }));
    }

    let has_prowler_finding = branches.contains(&EvidenceCandidateItemKind::ProwlerFinding);
    let latest_scope = if has_prowler_finding {
        Some(
            prowler_store::workspace_latest_not_assessed_scope(&mut tx, &member.workspace_id)
                .await?,
        )
    } else {
        None
    };

    let mut next_param = 3usize;
    let search_param = search.map(|_| {
        let p = next_param;
        next_param += 1;
        p
    });
    let cursor_params = cursor.as_ref().map(|_| {
        let base = next_param;
        next_param += 3;
        (base, base + 1, base + 2)
    });
    let results_param = results.as_ref().map(|_| {
        let p = next_param;
        next_param += 1;
        p
    });
    let prowler_params = has_prowler_finding.then(|| {
        let base = next_param;
        next_param += 4;
        (base, base + 1, base + 2, base + 3)
    });
    let layout = QueryBindLayout {
        search: search_param,
        cursor: cursor_params,
        results: results_param,
        prowler: prowler_params,
    };

    let sql = build_query_sql(&branches, layout);
    let mut sql_query = sqlx::query_as::<_, EvidenceCandidate>(&sql)
        .bind(&member.workspace_id)
        .bind(i64::from(limit) + 1);
    if let Some(search) = search {
        sql_query = sql_query.bind(search);
    }
    if let Some(cursor) = cursor.as_ref() {
        sql_query = sql_query
            .bind(cursor.sort_at)
            .bind(cursor.kind.as_str())
            .bind(cursor.key.as_str());
    }
    if let Some(statuses) = results {
        sql_query = sql_query.bind(statuses);
    }
    if let Some(scope) = latest_scope.as_ref() {
        sql_query = sql_query
            .bind(scope.latest_scan_id)
            .bind(&scope.checks)
            .bind(&scope.check_regions)
            .bind(&scope.services);
    }

    let mut items = sql_query
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;

    let limit_usize = usize::from(limit);
    let next_cursor = if items.len() > limit_usize {
        items.truncate(limit_usize);
        items.last().map(|item| EvidenceCandidateCursor {
            sort_at: item.sort_at,
            kind: item.detail.kind(),
            key: item.key.clone(),
        })
    } else {
        None
    };

    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(EvidenceCandidatePage {
        access: member,
        items,
        next_cursor,
    }))
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use serde_json::json;

    use super::*;

    #[test]
    fn kind_and_result_filters_validate_and_deduplicate() {
        assert_eq!(
            parse_kind_filter("check,prowler,check,applicability_statement").unwrap(),
            vec![
                FilterKind::Check,
                FilterKind::Prowler,
                FilterKind::ApplicabilityStatement,
            ]
        );
        for bad in [
            "",
            ",",
            "check,",
            ",check",
            "check,,report",
            "prowler_finding",
            "prowler_evidence",
            "unknown",
        ] {
            assert!(
                parse_kind_filter(bad).is_err(),
                "expected error for {bad:?}"
            );
        }

        assert_eq!(
            parse_result_filter("failed,passed,failed").unwrap(),
            vec![checks::CheckStatus::Failed, checks::CheckStatus::Passed]
        );
        for bad in ["", "failed,", ",passed", "pass", "excepted", "unknown"] {
            assert!(
                parse_result_filter(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn cursor_validation_requires_complete_microsecond_tuple() {
        let valid_time = Utc.with_ymd_and_hms(2026, 1, 10, 12, 0, 0).unwrap();
        let sub_micro_time = valid_time + chrono::Duration::nanoseconds(1);

        assert_eq!(parse_cursor(None, None, None).unwrap(), None);
        assert_eq!(
            parse_cursor(
                Some(valid_time),
                Some(EvidenceCandidateItemKind::ProwlerFinding),
                Some("chk-1".to_owned()),
            )
            .unwrap(),
            Some(EvidenceCandidateCursor {
                sort_at: valid_time,
                kind: EvidenceCandidateItemKind::ProwlerFinding,
                key: "chk-1".to_owned(),
            })
        );

        // Partial tuples rejected.
        assert!(parse_cursor(Some(valid_time), None, None).is_err());
        assert!(
            parse_cursor(
                Some(valid_time),
                Some(EvidenceCandidateItemKind::Check),
                None
            )
            .is_err()
        );
        assert!(
            parse_cursor(
                None,
                Some(EvidenceCandidateItemKind::Check),
                Some("k".to_owned()),
            )
            .is_err()
        );

        // Non-microsecond timestamp rejected.
        assert!(
            parse_cursor(
                Some(sub_micro_time),
                Some(EvidenceCandidateItemKind::Check),
                Some("k".to_owned()),
            )
            .is_err()
        );

        // Invalid kind deserialization and invalid keys rejected.
        assert!(serde_json::from_str::<EvidenceCandidateItemKind>("\"prowler\"").is_err());
        assert!(
            parse_cursor(
                Some(valid_time),
                Some(EvidenceCandidateItemKind::Check),
                Some(String::new()),
            )
            .is_err()
        );
        assert!(
            parse_cursor(
                Some(valid_time),
                Some(EvidenceCandidateItemKind::Check),
                Some("a".repeat(MAX_CURSOR_KEY_LEN + 1)),
            )
            .is_err()
        );
        assert!(
            parse_cursor(
                Some(valid_time),
                Some(EvidenceCandidateItemKind::Check),
                Some("bad\0key".to_owned()),
            )
            .is_err()
        );
    }

    #[test]
    fn query_sql_bounds_branches_and_omits_unused_predicates() {
        let all = active_branches("ws", None, false);

        let page1_sql = build_query_sql(
            &all,
            QueryBindLayout {
                search: None,
                cursor: None,
                results: None,
                prowler: Some((3, 4, 5, 6)),
            },
        );
        assert!(!page1_sql.contains("strpos("));
        assert!(!page1_sql.contains("prowler_ranked"));
        assert!(!page1_sql.contains("prowler_effective"));
        assert!(!page1_sql.contains("<="));
        // 14 inner branch LIMIT $2 + 1 outer LIMIT $2.
        assert_eq!(page1_sql.matches("LIMIT $2").count(), 15);

        let page2_sql = build_query_sql(
            &all,
            QueryBindLayout {
                search: Some(3),
                cursor: Some((4, 5, 6)),
                results: None,
                prowler: Some((7, 8, 9, 10)),
            },
        );
        assert!(page2_sql.contains("AND c.checked_at <= $4"));
        assert!(page2_sql.contains("AND f.observed_at <= $4"));
        assert!(
            page2_sql.contains("strpos(lower('Prowler result ' || p.id::text), lower($3)) > 0")
        );
    }

    #[test]
    fn active_branches_handles_demo_workspace_and_result_short_circuit() {
        assert_eq!(active_branches("ws", None, false).len(), 14);
        assert_eq!(
            active_branches(access::DEMO_WORKSPACE, None, false).len(),
            12
        );
        assert!(
            active_branches(access::DEMO_WORKSPACE, Some(&[FilterKind::Prowler]), false).is_empty()
        );
        assert!(active_branches("ws", Some(&[FilterKind::Policy]), true).is_empty());
        assert_eq!(
            active_branches("ws", Some(&[FilterKind::Prowler]), true),
            vec![
                EvidenceCandidateItemKind::ProwlerFinding,
                EvidenceCandidateItemKind::ProwlerEvidence,
            ]
        );
        assert_eq!(
            active_branches("ws", None, true),
            vec![
                EvidenceCandidateItemKind::Check,
                EvidenceCandidateItemKind::ProwlerFinding,
                EvidenceCandidateItemKind::ProwlerEvidence,
            ]
        );
    }

    #[test]
    fn detail_variants_roundtrip_camel_case_json() {
        let samples = [
            json!({
                "kind": "check",
                "checkId": "chk-1",
                "repository": "acme/api",
                "checkedAt": "2026-01-10T00:00:00Z",
                "status": "passed",
                "provider": "github"
            }),
            json!({
                "kind": "report",
                "findingId": "f-1",
                "reportId": "r-1",
                "findingTitle": "Pen test",
                "revisionNumber": 1,
                "assessedOn": "2026-01-10",
                "outcome": "finding_confirmed",
                "fileName": "report.pdf"
            }),
            json!({
                "kind": "manual_evidence",
                "controlId": "1",
                "controlTitle": "Access control",
                "controlRevision": 2,
                "manualEvidenceId": "10",
                "evidenceOn": "2026-01-10",
                "documentReference": "REF-1.pdf"
            }),
            json!({
                "kind": "document_version",
                "controlId": "1",
                "controlTitle": "Access control",
                "controlRevision": 2,
                "pinId": "5",
                "documentId": "9",
                "version": 1,
                "fileName": "evidence.pdf",
                "evidenceOn": "2026-01-10",
                "newerVersionExists": true,
                "uploadedThrough": "ci-bot"
            }),
            json!({
                "kind": "evidence_request_upload",
                "controlId": "1",
                "controlTitle": "Access control",
                "controlRevision": 2,
                "evidenceRequestId": "14",
                "attempt": 1,
                "documentId": "19",
                "version": 1,
                "fileName": "request-upload.pdf",
                "evidenceOn": "2026-01-10",
                "reviewDecision": "accepted"
            }),
            json!({
                "kind": "control",
                "controlId": "1",
                "revision": 2,
                "applicability": "applicable",
                "nextReviewOn": "2026-06-01",
                "revisedAt": "2026-01-10T00:00:00Z"
            }),
            json!({
                "kind": "prowler_finding",
                "checkId": "prw-1",
                "scanId": "2",
                "findingId": "3",
                "prowlerCheckId": "s3_bucket_public_access",
                "region": "us-east-1",
                "service": "s3",
                "resourceId": "arn:aws:s3:::bucket",
                "status": "failed",
                "reportedVerdict": "fail",
                "exceptionActive": true,
                "effectiveVerdict": "excepted",
                "rawStatusCode": "FAIL",
                "scannerSuppressed": false,
                "observedAt": "2026-01-10T00:00:00Z",
                "superseded": true
            }),
            json!({
                "kind": "prowler_evidence",
                "controlId": "1",
                "controlTitle": "S3",
                "controlRevision": 2,
                "prowlerEvidenceId": "4",
                "prowlerCheckId": "s3_account_level_public_access_blocks",
                "resourceId": "arn:aws:s3:us-east-1:111122223333:account",
                "reportedVerdict": "pass",
                "reportedCoverage": "complete",
                "freshnessAtImport": "recent",
                "observedAt": "2026-01-10T00:00:00Z"
            }),
            json!({
                "kind": "policy",
                "policyId": "1",
                "latestPublishedRevision": 1,
                "effectiveFrom": "2026-01-01",
                "lastPublishedAt": "2026-01-10T00:00:00Z",
                "retiredAt": null
            }),
            json!({
                "kind": "risk",
                "riskId": "1",
                "revision": 1,
                "likelihood": "medium",
                "impact": "high",
                "treatmentStrategy": "mitigate",
                "revisedAt": "2026-01-10T00:00:00Z"
            }),
            json!({
                "kind": "internal_audit",
                "auditId": "1",
                "revision": 1,
                "status": "completed",
                "plannedDate": "2026-01-05",
                "auditDate": "2026-01-08",
                "revisedAt": "2026-01-10T00:00:00Z"
            }),
            json!({
                "kind": "management_review",
                "reviewId": "1",
                "revision": 1,
                "status": "completed",
                "reviewDate": "2026-01-09",
                "revisedAt": "2026-01-10T00:00:00Z"
            }),
            json!({
                "kind": "nonconformity",
                "nonconformityId": "1",
                "revision": 1,
                "status": "open",
                "severity": "high",
                "discoveredOn": "2026-01-02",
                "dueOn": "2026-02-01",
                "revisedAt": "2026-01-10T00:00:00Z"
            }),
            json!({
                "kind": "applicability_statement",
                "statementId": "1",
                "entryCount": 5,
                "createdAt": "2026-01-10T00:00:00Z"
            }),
        ];

        assert_eq!(samples.len(), 14);
        for sample in samples {
            let decoded: EvidenceCandidateDetail = serde_json::from_value(sample.clone()).unwrap();
            let encoded = serde_json::to_value(&decoded).unwrap();
            assert_eq!(encoded, sample);
            assert_eq!(encoded["kind"], decoded.kind().as_str());
        }
    }
}
