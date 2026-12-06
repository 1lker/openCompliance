//! Public request/response DTOs and finding types for platform migrations.

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    access::Member, audit_engagement::period::EvidenceWindow, evidence_documents::Classification,
    people::PersonRef,
};

/// Supported source platform for migration imports.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MigrationSourcePlatform {
    CisoAssistant,
    Drata,
}

impl MigrationSourcePlatform {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CisoAssistant => super::constants::SOURCE_PLATFORM_CISO_ASSISTANT,
            Self::Drata => super::constants::SOURCE_PLATFORM_DRATA,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ciso_assistant" => Some(Self::CisoAssistant),
            "drata" => Some(Self::Drata),
            _ => None,
        }
    }
}

/// Request body to open a staged chunked upload session (`POST /api/migrations/uploads`).
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateMigrationUploadRequest {
    pub source_platform: MigrationSourcePlatform,
    pub file_name: Option<String>,
}

/// State of a staged chunked migration upload (`POST /api/migrations/uploads` and
/// `PUT /api/migrations/uploads/{uploadId}/chunks`).
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MigrationUploadSession {
    pub access: Member,
    pub upload_id: String,
    pub source_platform: MigrationSourcePlatform,
    #[schema(required = true)]
    pub file_name: Option<String>,
    pub uploaded_bytes: u64,
    pub chunk_count: i32,
    pub max_chunk_bytes: usize,
    #[schema(required = true)]
    pub max_staged_archive_bytes: Option<u64>,
}

/// Selected observation period applied to migrated evidence dates using `EvidenceWindow` semantics.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MigrationObservationPeriod {
    /// Half-open UTC date interval `[periodFrom, periodUntil)`.
    #[serde(rename_all = "camelCase")]
    Period {
        period_from: NaiveDate,
        period_until: NaiveDate,
    },
    /// Point-in-time UTC cutoff `<= asOfOn`.
    #[serde(rename_all = "camelCase")]
    AsOf { as_of_on: NaiveDate },
}

impl MigrationObservationPeriod {
    pub(crate) fn into_window(self) -> Option<EvidenceWindow> {
        match self {
            Self::Period {
                period_from,
                period_until,
            } if period_from < period_until => {
                Some(EvidenceWindow::period(period_from, period_until))
            }
            Self::AsOf { as_of_on } => EvidenceWindow::as_of(as_of_on),
            Self::Period { .. } => None,
        }
    }

    pub fn from_columns(
        period_from: Option<NaiveDate>,
        period_until: Option<NaiveDate>,
        as_of_on: Option<NaiveDate>,
    ) -> Option<Self> {
        match (period_from, period_until, as_of_on) {
            (Some(period_from), Some(period_until), None) => Some(Self::Period {
                period_from,
                period_until,
            }),
            (None, None, Some(as_of_on)) => Some(Self::AsOf { as_of_on }),
            _ => None,
        }
    }

    pub fn to_columns(self) -> (Option<NaiveDate>, Option<NaiveDate>, Option<NaiveDate>) {
        match self {
            Self::Period {
                period_from,
                period_until,
            } => (Some(period_from), Some(period_until), None),
            Self::AsOf { as_of_on } => (None, None, Some(as_of_on)),
        }
    }
}

/// Category of an unresolved or provenance-only migration finding.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MigrationFindingCategory {
    MissingLink,
    UnsupportedField,
    UnsupportedEntity,
    OutsidePeriod,
    ValidationRejected,
    NoInferredPass,
}

impl MigrationFindingCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MissingLink => "missing_link",
            Self::UnsupportedField => "unsupported_field",
            Self::UnsupportedEntity => "unsupported_entity",
            Self::OutsidePeriod => "outside_period",
            Self::ValidationRejected => "validation_rejected",
            Self::NoInferredPass => "no_inferred_pass",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "missing_link" => Some(Self::MissingLink),
            "unsupported_field" => Some(Self::UnsupportedField),
            "unsupported_entity" => Some(Self::UnsupportedEntity),
            "outside_period" => Some(Self::OutsidePeriod),
            "validation_rejected" => Some(Self::ValidationRejected),
            "no_inferred_pass" => Some(Self::NoInferredPass),
            _ => None,
        }
    }
}

/// Whether a preserved item will be newly created or reused from an earlier import.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MigrationRecordAction {
    Create,
    Reuse,
}

/// Whether a persisted link in a migration report was created or reused by that import run.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MigrationLinkDisposition {
    Created,
    Reused,
}

impl MigrationLinkDisposition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Reused => "reused",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "created" => Some(Self::Created),
            "reused" => Some(Self::Reused),
            _ => None,
        }
    }
}

/// Persisted import run status.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MigrationImportStatus {
    Completed,
}

impl MigrationImportStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "completed" => Some(Self::Completed),
            _ => None,
        }
    }
}

/// Record counts shared by previews and persisted import reports.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MigrationCounts {
    pub controls_created: i64,
    pub controls_reused: i64,
    pub evidence_documents_created: i64,
    pub evidence_documents_reused: i64,
    pub evidence_versions_created: i64,
    pub evidence_versions_reused: i64,
    pub control_document_pins_created: i64,
    pub control_document_pins_reused: i64,
    pub policies_created: i64,
    pub policies_reused: i64,
    pub requirement_mappings_created: i64,
    pub requirement_mappings_reused: i64,
    pub policy_control_links_created: i64,
    pub policy_control_links_reused: i64,
    pub missing_links: i64,
    pub unsupported_items: i64,
    pub outside_period_evidence: i64,
    pub provenance_only_items: i64,
}

pub(crate) fn checked_inc(counter: &mut i64) -> Result<(), ()> {
    *counter = counter.checked_add(1).ok_or(())?;
    Ok(())
}

/// One record or link that will be preserved during migration preview.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MigrationPreviewPreservedItem {
    pub source_entity_type: String,
    pub source_id: String,
    #[schema(required = true)]
    pub source_version: Option<String>,
    #[schema(required = true)]
    pub source_code: Option<String>,
    pub label: String,
    pub target_entity_type: String,
    pub action: MigrationRecordAction,
    #[schema(required = true)]
    pub existing_target_id: Option<String>,
    #[schema(required = true)]
    pub governing_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub content_digest: Option<String>,
    #[schema(required = true)]
    pub detail: Option<String>,
    #[schema(required = true)]
    pub framework_key: Option<String>,
}

/// One finding raised in preview (missing link, unsupported field/file/entity, outside period,
/// or no-inferred-pass provenance item).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MigrationFindingItem {
    pub source_entity_type: String,
    pub source_id: String,
    pub source_label: String,
    pub category: MigrationFindingCategory,
    pub reason_code: String,
    pub detail: String,
    #[schema(required = true)]
    pub governing_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub framework_key: Option<String>,
}

/// Dry-run preview returned by `POST /api/migrations/preview`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MigrationPreviewResponse {
    pub access: Member,
    pub source_platform: MigrationSourcePlatform,
    pub source_workspace_id: String,
    #[schema(required = true)]
    pub source_workspace_name: Option<String>,
    #[schema(required = true)]
    pub archive_file_name: Option<String>,
    /// SHA-256 of the uploaded archive prefixed with `sha256:`.
    pub archive_digest: String,
    pub already_imported: bool,
    #[schema(required = true)]
    pub existing_import_id: Option<String>,
    #[schema(required = true)]
    pub observation_period: Option<MigrationObservationPeriod>,
    pub include_outside_period_evidence: bool,
    pub default_classification: Classification,
    pub default_next_review_on: NaiveDate,
    pub counts: MigrationCounts,
    pub preserved_records: Vec<MigrationPreviewPreservedItem>,
    pub missing_links: Vec<MigrationFindingItem>,
    pub unsupported_items: Vec<MigrationFindingItem>,
    pub outside_period_evidence: Vec<MigrationFindingItem>,
    pub provenance_only_items: Vec<MigrationFindingItem>,
}

/// Summary of one persisted platform migration run.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MigrationImportSummary {
    pub id: String,
    pub source_platform: MigrationSourcePlatform,
    pub source_workspace_id: String,
    #[schema(required = true)]
    pub source_workspace_name: Option<String>,
    #[schema(required = true)]
    pub archive_file_name: Option<String>,
    /// SHA-256 of the imported archive prefixed with `sha256:`.
    pub archive_digest: String,
    #[schema(required = true)]
    pub observation_period: Option<MigrationObservationPeriod>,
    pub include_outside_period_evidence: bool,
    pub default_classification: Classification,
    pub default_next_review_on: NaiveDate,
    pub status: MigrationImportStatus,
    pub imported_at: DateTime<Utc>,
    pub imported_by_member_id: String,
    pub imported_by: PersonRef,
    pub counts: MigrationCounts,
}

/// Paged list of past migrations in the workspace (`GET /api/migrations`).
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MigrationImportPage {
    pub access: Member,
    pub document_storage_available: bool,
    pub max_archive_bytes: usize,
    pub max_chunk_bytes: usize,
    #[schema(required = true)]
    pub max_staged_archive_bytes: Option<u64>,
    pub max_evidence_file_bytes: usize,
    pub allowed_evidence_types: Vec<String>,
    pub imports: Vec<MigrationImportSummary>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

/// One migrated record link in a persisted post-import report.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MigrationSourceLink {
    pub id: String,
    pub source_entity_type: String,
    pub source_id: String,
    #[schema(required = true)]
    pub source_version: Option<String>,
    #[schema(required = true)]
    pub source_code: Option<String>,
    pub source_label: String,
    pub target_entity_type: String,
    pub target_id: String,
    #[schema(required = true)]
    pub target_version_or_revision: Option<String>,
    #[schema(required = true)]
    pub content_digest: Option<String>,
    pub disposition: MigrationLinkDisposition,
    #[schema(required = true)]
    pub framework_key: Option<String>,
}

/// One unresolved or provenance-only item in a persisted post-import report.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MigrationUnresolvedItem {
    pub id: String,
    pub source_entity_type: String,
    pub source_id: String,
    pub source_label: String,
    pub category: MigrationFindingCategory,
    pub reason_code: String,
    pub detail: String,
    #[schema(required = true)]
    pub governing_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub framework_key: Option<String>,
}

/// Persisted post-import report (`POST /api/migrations` and `GET /api/migrations/{id}`).
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MigrationReportResponse {
    pub access: Member,
    pub already_imported: bool,
    pub import: MigrationImportSummary,
    pub source_links: Vec<MigrationSourceLink>,
    #[schema(required = true)]
    pub next_after_link_id: Option<String>,
    pub unresolved_items: Vec<MigrationUnresolvedItem>,
    #[schema(required = true)]
    pub next_after_unresolved_id: Option<String>,
}
