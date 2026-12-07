//! Request, response, and error types for full Prowler AWS scan imports.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use utoipa::ToSchema;

use super::{
    catalog::{FrameworkTagKind, ProwlerCheckScope},
    parser::{ParseError, ReportedVerdict},
    versions,
};
use crate::{ApiFailure, access::Member, framework_packs::Origin};

/// Structured error body returned by full Prowler scan import routes.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProwlerImportErrorBody {
    pub error: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supported_range: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supported_versions: Option<Vec<&'static str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_account_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_account_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// HTTP failure carrying a status code and a [`ProwlerImportErrorBody`].
#[derive(Debug)]
pub struct ProwlerImportFailure(pub StatusCode, pub Box<ProwlerImportErrorBody>);

impl ProwlerImportFailure {
    pub fn simple(status: StatusCode, error: &'static str) -> Self {
        Self(
            status,
            Box::new(ProwlerImportErrorBody {
                error,
                max_bytes: None,
                report_version: None,
                supported_range: None,
                supported_versions: None,
                report_provider: None,
                report_account_id: None,
                expected_account_id: None,
                detail: None,
            }),
        )
    }

    pub fn oversized(max_bytes: usize) -> Self {
        Self(
            StatusCode::PAYLOAD_TOO_LARGE,
            Box::new(ProwlerImportErrorBody {
                error: "prowler_report_too_large",
                max_bytes: Some(max_bytes),
                report_version: None,
                supported_range: None,
                supported_versions: None,
                report_provider: None,
                report_account_id: None,
                expected_account_id: None,
                detail: None,
            }),
        )
    }

    pub fn account_mismatch(report_account_id: String, expected_account_id: String) -> Self {
        Self(
            StatusCode::UNPROCESSABLE_ENTITY,
            Box::new(ProwlerImportErrorBody {
                error: "prowler_account_mismatch",
                max_bytes: None,
                report_version: None,
                supported_range: None,
                supported_versions: None,
                report_provider: None,
                report_account_id: Some(report_account_id),
                expected_account_id: Some(expected_account_id),
                detail: None,
            }),
        )
    }

    pub fn from_parse_error(error: ParseError) -> Self {
        match error {
            ParseError::Oversized { max_bytes } => Self::oversized(max_bytes),
            ParseError::Truncated => {
                Self::simple(StatusCode::BAD_REQUEST, "prowler_report_truncated")
            }
            ParseError::Malformed => {
                Self::simple(StatusCode::BAD_REQUEST, "prowler_report_malformed")
            }
            ParseError::Empty => Self::simple(StatusCode::BAD_REQUEST, "prowler_report_empty"),
            ParseError::UnsupportedVersion {
                report_version,
                supported_range,
                supported_versions,
            } => Self(
                StatusCode::UNPROCESSABLE_ENTITY,
                Box::new(ProwlerImportErrorBody {
                    error: "unsupported_prowler_version",
                    max_bytes: None,
                    report_version: Some(report_version),
                    supported_range: Some(supported_range),
                    supported_versions: Some(supported_versions),
                    report_provider: None,
                    report_account_id: None,
                    expected_account_id: None,
                    detail: None,
                }),
            ),
            ParseError::UnsupportedProvider { report_provider } => Self(
                StatusCode::UNPROCESSABLE_ENTITY,
                Box::new(ProwlerImportErrorBody {
                    error: "unsupported_prowler_provider",
                    max_bytes: None,
                    report_version: None,
                    supported_range: None,
                    supported_versions: None,
                    report_provider: Some(report_provider),
                    report_account_id: None,
                    expected_account_id: None,
                    detail: None,
                }),
            ),
            ParseError::AccountMismatch {
                report_account,
                expected_account,
            } => Self::account_mismatch(report_account, expected_account),
            ParseError::SchemaMismatch { detail } => Self(
                StatusCode::BAD_REQUEST,
                Box::new(ProwlerImportErrorBody {
                    error: "prowler_schema_mismatch",
                    max_bytes: None,
                    report_version: None,
                    supported_range: None,
                    supported_versions: None,
                    report_provider: None,
                    report_account_id: None,
                    expected_account_id: None,
                    detail: Some(detail),
                }),
            ),
        }
    }
}

impl From<ApiFailure> for ProwlerImportFailure {
    fn from((status, Json(error)): ApiFailure) -> Self {
        Self::simple(status, error.error)
    }
}

impl IntoResponse for ProwlerImportFailure {
    fn into_response(self) -> Response {
        (self.0, Json(*self.1)).into_response()
    }
}

/// Where the workspace's expected AWS account for Prowler imports comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[schema(as = ProwlerAccountSource)]
pub enum AccountSource {
    AwsConnector,
    ProwlerSettings,
    Unconfigured,
}

impl AccountSource {
    pub fn as_stored_str(self) -> Option<&'static str> {
        match self {
            Self::AwsConnector => Some("aws_connector"),
            Self::ProwlerSettings => Some("prowler_settings"),
            Self::Unconfigured => None,
        }
    }
}

/// Dimension of an expected-scope assessment row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[schema(as = ProwlerScopeItemKind)]
pub enum ScopeItemKind {
    Check,
    Region,
    Service,
    CheckRegion,
}

impl ScopeItemKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Region => "region",
            Self::Service => "service",
            Self::CheckRegion => "check_region",
        }
    }
}

/// Whether an expected-scope item had any observed findings in a scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[schema(as = ProwlerAssessmentState)]
pub enum AssessmentState {
    Assessed,
    NotAssessed,
}

impl AssessmentState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Assessed => "assessed",
            Self::NotAssessed => "not_assessed",
        }
    }
}

/// Raw stored verdict of an assessed expected-scope item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[schema(as = ProwlerScopeVerdict)]
pub enum ScopeVerdict {
    Passed,
    Failed,
    InsufficientEvidence,
}

impl ScopeVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::InsufficientEvidence => "insufficient_evidence",
        }
    }
}

/// Live verdict accounting for active approved IAN-101 exceptions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ProwlerEffectiveVerdict)]
pub enum EffectiveVerdict {
    Passed,
    Failed,
    Excepted,
    InsufficientEvidence,
}

/// Operator review state of one Prowler compliance tag suggestion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[schema(as = ProwlerSuggestionStatus)]
pub enum SuggestionStatus {
    Pending,
    Confirmed,
    Dismissed,
}

/// Operator decision on a pending Prowler compliance tag suggestion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ProwlerSuggestionDecisionAction)]
pub enum SuggestionDecisionAction {
    Confirm,
    Dismiss,
}

/// One verified Prowler release and its authoritative documentation links.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ProwlerSupportedRelease)]
pub struct SupportedReleaseView {
    pub version: &'static str,
    pub release_date: &'static str,
    pub ocsf_version: &'static str,
    pub release_notes_url: &'static str,
    pub reporting_docs_url: &'static str,
    pub mutelist_docs_url: &'static str,
    pub ocsf_schema_url: &'static str,
}

/// Lists every verified Prowler release in release order.
pub fn supported_releases_view() -> Vec<SupportedReleaseView> {
    versions::SUPPORTED_RELEASES
        .iter()
        .map(|release| SupportedReleaseView {
            version: release.version,
            release_date: release.release_date,
            ocsf_version: release.ocsf_version,
            release_notes_url: release.release_notes_url,
            reporting_docs_url: release.reporting_docs_url,
            mutelist_docs_url: release.mutelist_docs_url,
            ocsf_schema_url: release.ocsf_schema_url,
        })
        .collect()
}

/// Workspace Prowler full-scan import settings and resolved expected AWS account.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProwlerImportSettings {
    #[schema(required = true)]
    pub expected_account_id: Option<String>,
    pub account_source: AccountSource,
    #[schema(required = true)]
    pub configured_aws_connector_account_id: Option<String>,
    #[schema(required = true)]
    pub declared_account_id: Option<String>,
    pub account_locked: bool,
    pub expected_checks: Vec<String>,
    pub expected_regions: Vec<String>,
    pub expected_services: Vec<String>,
    #[schema(required = true)]
    pub updated_by_member_id: Option<String>,
    #[schema(required = true)]
    pub updated_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProwlerImportSettingsResponse {
    pub access: Member,
    pub settings: ProwlerImportSettings,
    pub supported_version_range: &'static str,
    pub supported_releases: Vec<SupportedReleaseView>,
}

/// Request body for `PUT /api/prowler-imports/settings`.
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateProwlerImportSettingsRequest {
    /// Declared fallback 12-digit AWS account ID when no AWS connector is configured.
    /// Omit to leave unchanged; send `null` to clear before any scan is imported.
    #[serde(default, deserialize_with = "stated_optional_string")]
    #[schema(value_type = Option<String>)]
    pub aws_account_id: Option<Option<String>>,
    #[serde(default)]
    pub expected_checks: Vec<String>,
    #[serde(default)]
    pub expected_regions: Vec<String>,
    #[serde(default)]
    pub expected_services: Vec<String>,
    /// Optional Open Compliance AWS catalog rule IDs expanded into `expectedChecks`.
    #[serde(default)]
    pub catalog_rule_ids: Vec<String>,
}

fn stated_optional_string<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogQuery {
    pub version: Option<String>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProwlerCatalogMatchedControl {
    pub control_id: String,
    pub title: String,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProwlerCatalogCheckView {
    pub prowler_check_id: &'static str,
    pub service: &'static str,
    pub scope_kind: ProwlerCheckScope,
    pub min_prowler_version: &'static str,
    pub catalog_rule_id: &'static str,
    pub catalog_rule_version: &'static str,
    pub matched_controls: Vec<ProwlerCatalogMatchedControl>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProwlerCatalogResponse {
    pub access: Member,
    pub version: &'static str,
    pub supported_version_range: &'static str,
    pub supported_releases: Vec<SupportedReleaseView>,
    pub checks: Vec<ProwlerCatalogCheckView>,
    pub services: Vec<&'static str>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportUploadQuery {
    pub file_name: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListScansQuery {
    pub after: Option<String>,
}

/// One imported Prowler scan with observation-time supersession status.
#[derive(Clone, Debug, Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProwlerScanImportSummary {
    pub id: String,
    pub source_digest: String,
    pub source_size_bytes: i32,
    pub file_name: String,
    pub scanner_version: String,
    pub ocsf_schema_version: String,
    pub account_id: String,
    pub account_source: AccountSource,
    pub observed_from: DateTime<Utc>,
    pub observed_at: DateTime<Utc>,
    pub finding_count: i32,
    pub passed_count: i32,
    pub failed_count: i32,
    pub muted_count: i32,
    pub insufficient_evidence_count: i32,
    pub expected_checks: Vec<String>,
    pub expected_regions: Vec<String>,
    pub expected_services: Vec<String>,
    pub imported_by_member_id: String,
    pub imported_at: DateTime<Utc>,
    pub is_latest_by_observation_time: bool,
    #[schema(required = true)]
    pub superseded_by_scan_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProwlerScanImportPage {
    pub access: Member,
    pub imports: Vec<ProwlerScanImportSummary>,
    #[schema(required = true)]
    pub next_after: Option<String>,
}

/// Assessment of one expected check, region, service, or `(check, region)` pair.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProwlerScopeAssessmentView {
    pub item_kind: ScopeItemKind,
    pub item_key: String,
    #[schema(required = true)]
    pub catalog_rule_id: Option<String>,
    pub assessment_state: AssessmentState,
    #[schema(required = true)]
    pub verdict: Option<ScopeVerdict>,
    #[schema(required = true)]
    pub effective_verdict: Option<EffectiveVerdict>,
    pub finding_count: i32,
    pub passed_count: i32,
    pub failed_count: i32,
    pub muted_count: i32,
    pub excepted_count: i32,
    pub insufficient_evidence_count: i32,
}

#[derive(Clone, Debug, Default, Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProwlerFrameworkSuggestionCounts {
    pub total: i64,
    pub pending: i64,
    pub confirmed: i64,
    pub dismissed: i64,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProwlerScanImportResponse {
    pub access: Member,
    pub deduplicated: bool,
    pub import: ProwlerScanImportSummary,
    pub scope_assessments: Vec<ProwlerScopeAssessmentView>,
    pub framework_suggestions: ProwlerFrameworkSuggestionCounts,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProwlerScanImportDetailResponse {
    pub access: Member,
    pub import: ProwlerScanImportSummary,
    pub scope_assessments: Vec<ProwlerScopeAssessmentView>,
    pub framework_suggestions: ProwlerFrameworkSuggestionCounts,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListFindingsQuery {
    pub check_id: Option<String>,
    pub region: Option<String>,
    pub service: Option<String>,
    pub verdict: Option<ReportedVerdict>,
    pub suppressed: Option<bool>,
    pub control_id: Option<String>,
    pub after: Option<String>,
}

/// One imported Prowler finding enriched with live IAN-101 exception and supersession status.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProwlerFindingView {
    pub id: String,
    pub scan_id: String,
    pub finding_index: i32,
    pub finding_uid: String,
    pub prowler_check_id: String,
    #[schema(required = true)]
    pub catalog_rule_id: Option<String>,
    #[schema(required = true)]
    pub catalog_rule_version: Option<String>,
    pub region: String,
    pub service: String,
    pub resource_id: String,
    #[schema(required = true)]
    pub resource_type: Option<String>,
    pub check_title: String,
    pub observed_at: DateTime<Utc>,
    pub raw_status_code: String,
    pub scanner_suppressed: bool,
    #[schema(required = true)]
    pub suppression_note: Option<String>,
    pub reported_verdict: ReportedVerdict,
    pub exception_active: bool,
    pub effective_verdict: EffectiveVerdict,
    pub counts_as_failure: bool,
    pub superseded: bool,
    #[schema(required = true)]
    pub superseded_by_scan_id: Option<String>,
    pub check_id: String,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProwlerFindingsPage {
    pub access: Member,
    pub findings: Vec<ProwlerFindingView>,
    #[schema(required = true)]
    pub next_after: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControlProwlerFindingsQuery {
    #[serde(default)]
    pub include_superseded: bool,
    pub after: Option<String>,
}

/// Live summary of Prowler evidence and expected-scope coverage for one control.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProwlerControlFindingsSummary {
    pub passing_count: i64,
    pub failing_count: i64,
    pub excepted_count: i64,
    pub insufficient_evidence_count: i64,
    pub not_assessed_count: i64,
    pub has_passing_evidence: bool,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProwlerControlFindingsResponse {
    pub access: Member,
    pub control_id: String,
    pub catalog_rule_ids: Vec<String>,
    pub summary: ProwlerControlFindingsSummary,
    pub scope_assessments: Vec<ProwlerScopeAssessmentView>,
    pub findings: Vec<ProwlerFindingView>,
    #[schema(required = true)]
    pub next_after: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListSuggestionsQuery {
    pub framework: Option<FrameworkTagKind>,
    pub status: Option<SuggestionStatus>,
    pub after: Option<String>,
}

/// One Prowler compliance tag suggestion stored for explicit operator review.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProwlerFrameworkSuggestionView {
    pub id: String,
    pub scan_id: String,
    pub prowler_check_id: String,
    pub framework: FrameworkTagKind,
    pub source_framework_key: String,
    pub source_requirement_code: String,
    #[schema(required = true)]
    pub suggested_pack_framework: Option<String>,
    #[schema(required = true)]
    pub suggested_pack_edition: Option<String>,
    #[schema(required = true)]
    pub suggested_requirement_identifier: Option<String>,
    pub status: SuggestionStatus,
    #[schema(required = true)]
    pub confirmed_control_id: Option<String>,
    #[schema(required = true)]
    pub confirmed_control_revision: Option<i32>,
    #[schema(required = true)]
    pub confirmed_requirement_id: Option<String>,
    #[schema(required = true)]
    pub decided_by_member_id: Option<String>,
    #[schema(required = true)]
    pub decided_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProwlerFrameworkSuggestionsPage {
    pub access: Member,
    pub suggestions: Vec<ProwlerFrameworkSuggestionView>,
    #[schema(required = true)]
    pub next_after: Option<String>,
}

/// Request body for `POST /api/prowler-imports/{id}/framework-suggestions/{suggestion_id}/decision`.
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DecideProwlerFrameworkSuggestionRequest {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    pub decision: SuggestionDecisionAction,
    #[serde(default)]
    pub control_id: Option<String>,
    #[serde(default)]
    pub expected_revision: Option<i32>,
    #[serde(default)]
    pub pack_origin: Option<Origin>,
    #[serde(default)]
    pub pack_framework: Option<String>,
    #[serde(default)]
    pub pack_edition: Option<String>,
    #[serde(default)]
    pub requirement_identifier: Option<String>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DecideProwlerFrameworkSuggestionResponse {
    pub access: Member,
    pub suggestion: ProwlerFrameworkSuggestionView,
}
