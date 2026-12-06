//! Safe bounded parser and typed DTOs for Drata Public API v2 migration snapshots.
//!
//! Supported formats:
//! - Gzipped tar bundle (`.tar.gz`) containing `drata-snapshot.json` plus optional downloaded
//!   evidence and policy HTML payloads under `files/...` (produced by [`super::drata_fetch`]).
//! - Standalone JSON snapshot (`.json`) containing `drata-snapshot.json` directly (metadata and
//!   inline `BUILDER` policy HTML, without bundled binary files).
//!
//! DTO shapes, enum values, and `expand[]` caps follow Drata's published Public API v2 OpenAPI
//! `3.0.0` reference (read `2026-12-06`):
//! - <https://developers.drata.com/openapi/reference/v2/overview/>
//! - <https://developers.drata.com/page-data/openapi/reference/v2/overview/page-data.json>
//! - <https://developers.drata.com/openapi/reference/v2/tag/Frameworks/>
//! - <https://developers.drata.com/openapi/reference/v2/tag/Controls/>
//! - <https://developers.drata.com/openapi/reference/v2/tag/Evidence/>
//! - <https://developers.drata.com/openapi/reference/v2/tag/Policies/>
//! - <https://developers.drata.com/openapi/reference/v2/tag/Monitoring-Tests/>
//! - <https://developers.drata.com/openapi/reference/v2/tag/Audits/>
//! - <https://help.drata.com/en/articles/6695964-drata-public-api>

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, BufReader, Cursor, Read},
    path::{Component, Path},
};

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use url::Url;

use crate::evidence_store;

use super::{
    archive::{
        ArchiveError, AttachmentPayload, sanitize_json_value, sanitize_multiline,
        sanitize_single_line, truncate_chars,
    },
    constants::{MAX_BACKUP_JSON_BYTES, max_tar_bytes_for_compressed},
};

const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

/// Canonical snapshot JSON file name inside a `.tar.gz` bundle.
pub const DRATA_SNAPSHOT_JSON_NAME: &str = "drata-snapshot.json";

/// Canonical directory prefix for bundled evidence and policy files inside a `.tar.gz` bundle.
pub const DRATA_BUNDLE_FILES_PREFIX: &str = "files/";

/// Current Drata snapshot bundle schema version.
pub const DRATA_SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// Documented Drata Public API v2 `expand[]` subcollection preview cap (`10` items).
/// Source: Drata Public API v2 OpenAPI `3.0.0` specification
/// (`https://developers.drata.com/page-data/openapi/reference/v2/overview/page-data.json`,
/// `EvidenceResponsePublicV2Dto`, `ControlResponsePublicV2Dto`, `FrameworkRequirementPublicV2Dto`).
pub const DRATA_EXPAND_CAP: usize = 10;

/// One regular file bundled under `files/...` inside a Drata `.tar.gz` snapshot archive.
#[derive(Clone, Debug)]
pub struct DrataBundledFile {
    pub bundle_path: String,
    pub file_name: String,
    pub payload: AttachmentPayload,
}

/// Parsed and sanitized Drata Public API v2 snapshot ready for dry-run planning.
#[derive(Clone, Debug)]
pub struct ParsedDrataSnapshot {
    /// Lowercase 64-hex SHA-256 of the uploaded snapshot file bytes.
    pub archive_digest: String,
    pub source_workspace_id: String,
    pub source_workspace_name: Option<String>,
    pub snapshot: DrataSnapshotDocument,
    /// Bundled files keyed by normalized relative path (`files/...`).
    pub bundled_files: BTreeMap<String, DrataBundledFile>,
}

/// Top-level `drata-snapshot.json` document captured read-only from Drata Public API v2.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrataSnapshotDocument {
    pub schema_version: u32,
    pub source_platform: String,
    #[serde(default = "default_api_version")]
    pub api_version: String,
    #[serde(default)]
    pub api_base_url: Option<String>,
    #[serde(default)]
    pub captured_at: Option<String>,
    pub workspace: DrataWorkspace,
    #[serde(default)]
    pub users: Vec<DrataUser>,
    #[serde(default)]
    pub frameworks: Vec<DrataFramework>,
    #[serde(default)]
    pub controls: Vec<DrataControl>,
    #[serde(default)]
    pub evidence: Vec<DrataEvidence>,
    #[serde(default)]
    pub policies: Vec<DrataPolicy>,
    #[serde(default)]
    pub monitoring_tests: Vec<DrataMonitoringTest>,
    #[serde(default)]
    pub audits: Vec<DrataAudit>,
    #[serde(default)]
    pub unsupported_entities: Vec<DrataUnsupportedEntity>,
}

fn default_api_version() -> String {
    "v2".to_owned()
}

/// `WorkspaceResponsePublicV2Dto` from `GET /workspaces`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrataWorkspace {
    pub id: u64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub primary: Option<bool>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub scoped_personnel_count: Option<u64>,
}

/// `UserResponsePublicV2Dto` / `UserCompactResponsePublicV2Dto` from `GET /users`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrataUser {
    pub id: u64,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub first_name: Option<String>,
    #[serde(default)]
    pub last_name: Option<String>,
}

/// Drata subcollection envelope carrying an optional `totalCount` alongside expanded items.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(
    rename_all = "camelCase",
    bound(deserialize = "T: Deserialize<'de>")
)]
pub struct DrataSubcollection<T> {
    #[serde(default = "Vec::new")]
    pub data: Vec<T>,
    #[serde(default)]
    pub total_count: Option<u64>,
}

impl<T> Default for DrataSubcollection<T> {
    fn default() -> Self {
        Self {
            data: Vec::new(),
            total_count: None,
        }
    }
}

impl<T> DrataSubcollection<T> {
    /// Returns `true` when Drata reported more items in `totalCount` than were materialized in `data`.
    pub fn is_truncated(&self) -> bool {
        let len = u64::try_from(self.data.len()).unwrap_or(u64::MAX);
        self.total_count.is_some_and(|total| total > len)
    }

    /// Best-known total item count using `totalCount` when present and at least `data.len()`.
    pub fn effective_count(&self) -> u64 {
        let len = u64::try_from(self.data.len()).unwrap_or(u64::MAX);
        self.total_count.map_or(len, |total| total.max(len))
    }
}

/// Compact control reference used inside Drata `expand[]` subcollections.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrataControlCompact {
    pub id: u64,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

/// `FrameworkResponsePublicV2Dto` from `GET /workspaces/{workspaceId}/frameworks`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrataFramework {
    pub id: u64,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub is_enabled: Option<bool>,
    #[serde(default)]
    pub is_ready: Option<bool>,
    #[serde(default)]
    pub num_in_scope_controls: Option<u64>,
    #[serde(default)]
    pub num_in_scope_requirements: Option<u64>,
    #[serde(default)]
    pub num_ready_in_scope_requirements: Option<u64>,
    #[serde(default)]
    pub requirements: Vec<DrataFrameworkRequirement>,
}

/// `FrameworkRequirementPublicV2Dto` from
/// `GET /workspaces/{workspaceId}/frameworks/{frameworkId}/requirements` paired with full
/// paginated control IDs from `.../requirements/{requirementId}/controls`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrataFrameworkRequirement {
    pub id: u64,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub additional_info: Option<String>,
    #[serde(default)]
    pub custom_fields: Vec<Value>,
    /// Full control IDs reconciled from `GET .../requirements/{requirementId}/controls`.
    #[serde(default)]
    pub control_ids: Vec<u64>,
    /// Optional expanded control previews if populated directly from `?expand[]=controls`.
    #[serde(default)]
    pub controls: Vec<DrataControlCompact>,
    /// Set to `true` if the snapshot relied on capped `?expand[]=controls` (10-item cap without `totalCount`).
    #[serde(default)]
    pub controls_truncated: bool,
}

/// `ControlRequirementResponsePublicV2Dto` from `controls?expand[]=requirements` or
/// `GET /workspaces/{workspaceId}/controls/{controlId}/requirements`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrataControlRequirement {
    pub id: u64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub framework_id: Option<u64>,
    #[serde(default)]
    pub framework_tag: Option<String>,
    #[serde(default)]
    pub archived_at: Option<String>,
    #[serde(default)]
    pub rationale: Option<String>,
}

/// `ControlEvidenceIdsResponsePublicV2Dto` from `controls?expand[]=evidenceIds`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrataControlEvidenceIds {
    #[serde(default)]
    pub valid_external_evidence_ids: Vec<u64>,
    #[serde(default)]
    pub invalid_external_evidence_ids: Vec<u64>,
    #[serde(default)]
    pub valid_report_ids: Vec<u64>,
    #[serde(default)]
    pub invalid_report_ids: Vec<u64>,
}

/// `ControlTestIdsResponsePublicV2Dto` from `controls?expand[]=testIds`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrataControlTestIds {
    #[serde(default)]
    pub passing: Vec<u64>,
    #[serde(default)]
    pub failing: Vec<u64>,
    #[serde(default)]
    pub monitored: Vec<u64>,
}

/// `ControlFlagsResponsePublicV2Dto` from `controls?expand[]=flags`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrataControlFlags {
    #[serde(default)]
    pub has_evidence: Option<bool>,
    #[serde(default)]
    pub has_policy: Option<bool>,
    #[serde(default)]
    pub is_ready: Option<bool>,
    #[serde(default)]
    pub has_ticket: Option<bool>,
    #[serde(default)]
    pub has_owner: Option<bool>,
    #[serde(default)]
    pub is_monitored: Option<bool>,
}

/// `ControlResponsePublicV2Dto` from `GET /workspaces/{workspaceId}/controls`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrataControl {
    pub id: u64,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub control_template_id: Option<u64>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub activity: Option<String>,
    #[serde(default)]
    pub question: Option<String>,
    #[serde(default)]
    pub archived_at: Option<String>,
    #[serde(default)]
    pub rationale: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub owners: Option<DrataSubcollection<DrataUser>>,
    #[serde(default)]
    pub requirements: Vec<DrataControlRequirement>,
    #[serde(default)]
    pub evidence_ids: Option<DrataControlEvidenceIds>,
    #[serde(default)]
    pub test_ids: Option<DrataControlTestIds>,
    #[serde(default)]
    pub flags: Option<DrataControlFlags>,
    #[serde(default)]
    pub framework_tags: Vec<String>,
    #[serde(default)]
    pub topics: Vec<String>,
    #[serde(default)]
    pub custom_fields: Vec<Value>,
    #[serde(default)]
    pub notes: Vec<Value>,
    #[serde(default)]
    pub tickets: Vec<Value>,
}

/// `EvidenceResponsePublicV2Dto` from `GET /workspaces/{workspaceId}/evidence`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrataEvidence {
    pub id: u64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub implementation_guidance: Option<String>,
    #[serde(default)]
    pub evidence_template_code: Option<String>,
    #[serde(default)]
    pub renewal_date: Option<String>,
    #[serde(default)]
    pub renewal_schedule_type: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub safe_base_sync_status: Option<String>,
    #[serde(default)]
    pub artifact_safe_basesync_status: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub owners: Option<DrataSubcollection<DrataUser>>,
    #[serde(default)]
    pub controls: Option<DrataSubcollection<DrataControlCompact>>,
    #[serde(default)]
    pub artifacts: Option<DrataSubcollection<DrataEvidenceArtifact>>,
}

/// `EvidenceArtifactResponsePublicV2Dto` from
/// `GET /workspaces/{workspaceId}/evidence/{evidenceId}/artifacts`, with locally materialized
/// bundle integrity metadata (signed `source` URLs are intentionally never persisted).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrataEvidenceArtifact {
    pub id: u64,
    #[serde(default = "default_artifact_version")]
    pub artifact_version: i32,
    #[serde(default)]
    pub artifact_type: String,
    #[serde(default)]
    pub artifact_name: Option<String>,
    #[serde(default)]
    pub extension: Option<String>,
    /// Backdated effective/collection date when present; takes precedence over `createdAt`.
    #[serde(default)]
    pub filed_at: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub archived_at: Option<String>,
    /// Relative path inside the `.tar.gz` bundle (e.g. `files/evidence/701/8001_v1_report.pdf`).
    #[serde(default)]
    pub bundle_path: Option<String>,
    /// Optional expected lowercase 64-hex SHA-256 recorded by `drata_fetch` at download time.
    #[serde(default)]
    pub sha256: Option<String>,
    /// Optional expected byte length recorded by `drata_fetch` at download time.
    #[serde(default)]
    pub size_bytes: Option<u64>,
}

fn default_artifact_version() -> i32 {
    1
}

/// `PolicyResponsePublicV2Dto` from `GET /policies` + `GET /policies/{policyId}?expand[]=controls`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrataPolicy {
    pub id: u64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub disclaimer: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub current_version_id: Option<u64>,
    #[serde(default)]
    pub owner: Option<DrataUser>,
    #[serde(default)]
    pub controls: Vec<DrataControlCompact>,
    /// `Some(false)` signals the snapshot only called `GET /policies` without per-policy
    /// `GET /policies/{policyId}?expand[]=controls` (`controls` is omitted from `PolicyListExpandEnum`).
    #[serde(default)]
    pub controls_expanded: Option<bool>,
    #[serde(default)]
    pub groups: Vec<Value>,
    #[serde(default)]
    pub custom_fields: Vec<Value>,
    #[serde(default)]
    pub week_time_frame_slas: Vec<Value>,
    #[serde(default)]
    pub grace_period_slas: Vec<Value>,
    #[serde(default)]
    pub p3_matrix_slas: Vec<Value>,
    #[serde(default)]
    pub versions: Vec<DrataPolicyVersion>,
    #[serde(default)]
    pub language_versions: Vec<Value>,
}

/// `PolicyVersionResponsePublicV2Dto` from `GET /policies/{policyId}/policy-versions`, optionally
/// carrying `Accept: text/html` body inline or via `htmlBundlePath`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrataPolicyVersion {
    pub id: u64,
    #[serde(default = "default_policy_version_num")]
    pub version: i32,
    #[serde(default)]
    pub sub_version: i32,
    #[serde(default)]
    pub current: Option<bool>,
    /// `BUILDER`, `UPLOADED`, or `EXTERNAL` (`PolicyTypeEnum`).
    #[serde(rename = "type", default)]
    pub policy_type: String,
    /// `NEEDS_APPROVAL`, `APPROVED`, `PUBLISHED`, `DRAFT`, or `DISCARDED` (`PolicyVersionStatusEnum`).
    #[serde(default)]
    pub policy_version_status: Option<String>,
    #[serde(default)]
    pub approved_at: Option<String>,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub renewal_date: Option<String>,
    #[serde(default)]
    pub change_summary: Option<String>,
    #[serde(default)]
    pub changes_explanation: Option<String>,
    #[serde(default)]
    pub original_file_name: Option<String>,
    /// Authored HTML from `GET /policies/{id}/policy-versions/{versionId}` (`Accept: text/html`).
    #[serde(default)]
    pub html_content: Option<String>,
    /// Relative path inside the `.tar.gz` bundle holding the `Accept: text/html` body.
    #[serde(default)]
    pub html_bundle_path: Option<String>,
    #[serde(default)]
    pub owner: Option<DrataUser>,
}

fn default_policy_version_num() -> i32 {
    1
}

/// `MonitoringTestResponsePublicV2Dto` from `GET /workspaces/{workspaceId}/monitoring-tests`.
///
/// Uses workspace-scoped `testId` (NOT account-wide `id`) per Drata API v2 OpenAPI specification.
/// Never creates passing Open Compliance checks — always reported as `NoInferredPass` provenance.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrataMonitoringTest {
    pub test_id: u64,
    #[serde(default)]
    pub id: Option<u64>,
    #[serde(default)]
    pub parent_test_id: Option<u64>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    /// `READY`, `PASSED`, `FAILED`, `ERROR`, or `PREAUDIT` (`CheckResultStatusEnum`).
    #[serde(default)]
    pub check_result_status: Option<String>,
    /// `UNUSED`, `NEW`, `ENABLED`, `DISABLED`, or `TESTING` (`CheckStatusEnum`).
    #[serde(default)]
    pub check_status: Option<String>,
    /// `DRATA`, `CUSTOM`, `EXTERNAL`, `ACORN`, or `DRATA_LIBRARY` (`TestSourceEnum`).
    #[serde(default)]
    pub test_source: Option<String>,
    #[serde(default)]
    pub draft: Option<bool>,
    #[serde(default)]
    pub last_passed_at: Option<String>,
    #[serde(default)]
    pub failed_since: Option<String>,
    #[serde(default)]
    pub controls: Vec<DrataControlCompact>,
}

/// `AuditItemResponsePublicV2Dto` from `GET /workspaces/{workspaceId}/audits`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrataAudit {
    pub id: String,
    #[serde(default)]
    pub framework_type: Option<String>,
    #[serde(default)]
    pub start_date: Option<String>,
    #[serde(default)]
    pub end_date: Option<String>,
    /// `PREPARING`, `ACTIVE`, or `COMPLETED`.
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub completed_at: Option<String>,
    #[serde(default)]
    pub audit_type: Option<String>,
    #[serde(default)]
    pub is_internal_audit: Option<bool>,
}

/// Explicit out-of-scope Drata entity captured in a snapshot for operator visibility in preview
/// and post-import reports (e.g. `vendor`, `risk`, `asset`, `personnel`, `device`, `access_review`,
/// `audit_request`, `task`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DrataUnsupportedEntity {
    pub entity_type: String,
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub detail: Option<String>,
}

struct RawTarMember {
    segments: Vec<String>,
    payload: AttachmentPayload,
}

struct BoundedReader<R> {
    inner: R,
    bytes_read: u64,
    limit: u64,
    exceeded: bool,
}

impl<R: Read> BoundedReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            bytes_read: 0,
            limit,
            exceeded: false,
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.exceeded {
            return Err(io::Error::other("archive_too_large"));
        }
        let n = self.inner.read(buf)?;
        if n == 0 {
            return Ok(0);
        }
        let next = self
            .bytes_read
            .checked_add(u64::try_from(n).unwrap_or(u64::MAX))
            .ok_or_else(|| {
                self.exceeded = true;
                io::Error::other("archive_too_large")
            })?;
        if next > self.limit {
            self.exceeded = true;
            return Err(io::Error::other("archive_too_large"));
        }
        self.bytes_read = next;
        Ok(n)
    }
}

struct Sha256Reader<R> {
    inner: R,
    hasher: Sha256,
}

impl<R: Read> Sha256Reader<R> {
    fn new(inner: R, prefix: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(prefix);
        Self { inner, hasher }
    }

    fn finish_hex(mut self) -> Result<String, ArchiveError> {
        // Drain any remaining unread bytes (e.g. trailing gzip padding) so the digest matches
        // the exact uploaded file bytes.
        io::copy(&mut self, &mut io::sink())
            .map_err(|_| ArchiveError::Invalid("snapshot stream could not be read"))?;
        Ok(format!("{:x}", self.hasher.finalize()))
    }
}

impl<R: Read> Read for Sha256Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

/// Parses an in-memory Drata API v2 snapshot (either `.tar.gz` bundle or standalone `.json`).
/// Enforces bounded decompression using [`max_tar_bytes_for_compressed`] and
/// [`MAX_BACKUP_JSON_BYTES`].
pub fn parse_drata_snapshot(bytes: &[u8]) -> Result<ParsedDrataSnapshot, ArchiveError> {
    if bytes.is_empty() {
        return Err(ArchiveError::Empty);
    }
    let total_bytes = u64::try_from(bytes.len()).map_err(|_| ArchiveError::TooLarge)?;
    parse_drata_snapshot_reader(Cursor::new(bytes), total_bytes)
}

/// Parses a Drata API v2 snapshot stored on disk (used for chunked/large uploads), streaming
/// `.tar.gz` entries without buffering the full decompressed tar stream into memory.
pub fn parse_drata_snapshot_file(path: &Path) -> Result<ParsedDrataSnapshot, ArchiveError> {
    let file =
        File::open(path).map_err(|_| ArchiveError::Invalid("snapshot file could not be opened"))?;
    let total_bytes = file
        .metadata()
        .map_err(|_| ArchiveError::Invalid("snapshot file metadata could not be read"))?
        .len();
    if total_bytes == 0 {
        return Err(ArchiveError::Empty);
    }
    parse_drata_snapshot_reader(BufReader::new(file), total_bytes)
}

/// Parses a Drata API v2 snapshot from any `Read` stream (either `.tar.gz` bundle or plain `.json`),
/// hashing raw input bytes while streaming.
pub fn parse_drata_snapshot_reader<R: Read>(
    mut reader: R,
    total_bytes: u64,
) -> Result<ParsedDrataSnapshot, ArchiveError> {
    if total_bytes == 0 {
        return Err(ArchiveError::Empty);
    }
    let mut magic = [0_u8; 2];
    let mut magic_len = 0;
    while magic_len < magic.len() {
        let n = reader
            .read(&mut magic[magic_len..])
            .map_err(|_| ArchiveError::Invalid("snapshot stream could not be read"))?;
        if n == 0 {
            break;
        }
        magic_len += n;
    }
    if magic_len == 0 {
        return Err(ArchiveError::Empty);
    }

    let hashing = Sha256Reader::new(reader, &magic[..magic_len]);
    if magic_len == 2 && magic == GZIP_MAGIC {
        let max_tar_bytes = max_tar_bytes_for_compressed(total_bytes).ok_or(ArchiveError::TooLarge)?;
        parse_drata_tar_gz(magic, hashing, max_tar_bytes)
    } else {
        parse_drata_plain_json(&magic[..magic_len], hashing)
    }
}

fn parse_drata_plain_json<R: Read>(
    prefix: &[u8],
    mut hashing: Sha256Reader<R>,
) -> Result<ParsedDrataSnapshot, ArchiveError> {
    let remaining_limit = MAX_BACKUP_JSON_BYTES
        .saturating_sub(prefix.len())
        .checked_add(1)
        .and_then(|v| u64::try_from(v).ok())
        .ok_or(ArchiveError::TooLarge)?;
    let mut bytes = Vec::with_capacity(prefix.len());
    bytes.extend_from_slice(prefix);
    (&mut hashing)
        .take(remaining_limit)
        .read_to_end(&mut bytes)
        .map_err(|_| ArchiveError::Invalid("snapshot JSON could not be read"))?;
    if bytes.len() > MAX_BACKUP_JSON_BYTES {
        return Err(ArchiveError::TooLarge);
    }
    let archive_digest = hashing.finish_hex()?;
    let trimmed_start = bytes.iter().copied().find(|b| !b.is_ascii_whitespace());
    if trimmed_start != Some(b'{') {
        return Err(ArchiveError::Invalid(
            "Drata snapshot must be a .tar.gz bundle or JSON object",
        ));
    }
    let snapshot = parse_and_sanitize_snapshot_json(&bytes)?;
    build_parsed_snapshot(archive_digest, snapshot, BTreeMap::new())
}

fn parse_drata_tar_gz<R: Read>(
    magic: [u8; 2],
    mut hashing: Sha256Reader<R>,
    max_tar_bytes: u64,
) -> Result<ParsedDrataSnapshot, ArchiveError> {
    let raw_members = {
        let chained = Cursor::new(magic).chain(&mut hashing);
        let decoder = GzDecoder::new(chained);
        let bounded = BoundedReader::new(decoder, max_tar_bytes);
        read_tar_members_streaming(bounded)?
    };
    let archive_digest = hashing.finish_hex()?;
    if raw_members.is_empty() {
        return Err(ArchiveError::Invalid("archive contains no files"));
    }

    let strip_prefix = common_single_root_prefix(&raw_members);
    let mut normalized_paths = BTreeSet::new();
    let mut snapshot_json: Option<Vec<u8>> = None;
    let mut bundled_files = BTreeMap::new();

    for member in raw_members {
        let rel_segments = if strip_prefix {
            &member.segments[1..]
        } else {
            &member.segments[..]
        };
        if rel_segments.is_empty() {
            return Err(ArchiveError::Invalid("archive contains an empty file path"));
        }
        let path = rel_segments.join("/");
        if !normalized_paths.insert(path.clone()) {
            return Err(ArchiveError::Invalid(
                "archive contains duplicate file paths",
            ));
        }

        if path == DRATA_SNAPSHOT_JSON_NAME {
            match member.payload {
                AttachmentPayload::Bytes(bytes) => {
                    if bytes.len() > MAX_BACKUP_JSON_BYTES {
                        return Err(ArchiveError::TooLarge);
                    }
                    snapshot_json = Some(bytes);
                }
                AttachmentPayload::Oversized { .. } => return Err(ArchiveError::TooLarge),
            }
        } else if let Some(rest) = path.strip_prefix(DRATA_BUNDLE_FILES_PREFIX) {
            if rest.is_empty() {
                return Err(ArchiveError::Invalid("invalid bundled file path in archive"));
            }
            let file_name = rel_segments
                .last()
                .cloned()
                .unwrap_or_else(|| rest.to_owned());
            bundled_files.insert(
                path.clone(),
                DrataBundledFile {
                    bundle_path: path,
                    file_name,
                    payload: member.payload,
                },
            );
        }
    }

    let json_bytes = snapshot_json.ok_or(ArchiveError::Invalid(
        "archive is missing drata-snapshot.json",
    ))?;
    let snapshot = parse_and_sanitize_snapshot_json(&json_bytes)?;
    build_parsed_snapshot(archive_digest, snapshot, bundled_files)
}

fn read_tar_members_streaming<R: Read>(
    bounded: BoundedReader<R>,
) -> Result<Vec<RawTarMember>, ArchiveError> {
    let mut archive = tar::Archive::new(bounded);
    let mut members = Vec::new();
    let read_result: Result<(), ArchiveError> = (|| {
        let entries = archive
            .entries()
            .map_err(|_| ArchiveError::Invalid("corrupt tar archive"))?;
        for entry_result in entries {
            let mut entry =
                entry_result.map_err(|_| ArchiveError::Invalid("corrupt tar entry"))?;
            let entry_type = entry.header().entry_type();
            if entry_type.is_dir() {
                continue;
            }
            if !entry_type.is_file() {
                return Err(ArchiveError::Invalid(
                    "archive contains a symlink, hardlink, or non-regular entry",
                ));
            }
            let path_bytes = entry.path_bytes().into_owned();
            let raw_path = std::str::from_utf8(&path_bytes)
                .map_err(|_| ArchiveError::Invalid("archive entry path is not valid UTF-8"))?;
            let segments = normalize_relative_path(raw_path)?;
            let declared_size = entry
                .header()
                .size()
                .map_err(|_| ArchiveError::Invalid("invalid tar entry size"))?;

            let payload = if declared_size > evidence_store::MAX_OBJECT_BYTES as u64 {
                let mut sink = io::sink();
                io::copy(&mut entry, &mut sink)
                    .map_err(|_| ArchiveError::Invalid("failed reading tar entry"))?;
                AttachmentPayload::Oversized { declared_size }
            } else {
                let capacity =
                    usize::try_from(declared_size).map_err(|_| ArchiveError::TooLarge)?;
                let mut bytes = Vec::with_capacity(capacity);
                entry
                    .read_to_end(&mut bytes)
                    .map_err(|_| ArchiveError::Invalid("failed reading tar entry"))?;
                if bytes.len() as u64 != declared_size {
                    return Err(ArchiveError::Invalid("tar entry truncated"));
                }
                AttachmentPayload::Bytes(bytes)
            };
            members.push(RawTarMember { segments, payload });
        }
        Ok(())
    })();

    let mut inner = archive.into_inner();
    if inner.exceeded {
        return Err(ArchiveError::TooLarge);
    }
    read_result?;

    // Drain any trailing gzip bytes through the bounded reader to refuse trailing gzip bombs.
    if io::copy(&mut inner, &mut io::sink()).is_err() {
        return Err(if inner.exceeded {
            ArchiveError::TooLarge
        } else {
            ArchiveError::Invalid("corrupt gzip stream")
        });
    }
    if inner.exceeded {
        return Err(ArchiveError::TooLarge);
    }

    Ok(members)
}

fn parse_and_sanitize_snapshot_json(bytes: &[u8]) -> Result<DrataSnapshotDocument, ArchiveError> {
    let mut doc: DrataSnapshotDocument = serde_json::from_slice(bytes)
        .map_err(|_| ArchiveError::Invalid("drata-snapshot.json is not a valid Drata snapshot"))?;

    if doc.schema_version != DRATA_SNAPSHOT_SCHEMA_VERSION {
        return Err(ArchiveError::Invalid(
            "unsupported Drata snapshot schemaVersion",
        ));
    }

    doc.source_platform = sanitize_single_line(&doc.source_platform).to_ascii_lowercase();
    if doc.source_platform != "drata" {
        return Err(ArchiveError::Invalid(
            "snapshot sourcePlatform must be drata",
        ));
    }

    doc.api_version = sanitize_single_line(&doc.api_version).to_ascii_lowercase();
    if doc.api_version != "v2" {
        return Err(ArchiveError::Invalid("snapshot apiVersion must be v2"));
    }

    if doc.workspace.id == 0 {
        return Err(ArchiveError::Invalid(
            "Drata workspace id must be positive",
        ));
    }

    if let Some(raw_url) = doc.api_base_url.as_deref() {
        let clean = sanitize_single_line(raw_url);
        if clean.is_empty() {
            doc.api_base_url = None;
        } else {
            let parsed = Url::parse(&clean)
                .map_err(|_| ArchiveError::Invalid("snapshot apiBaseUrl is invalid"))?;
            if !matches!(parsed.scheme(), "https" | "http")
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.query().is_some()
                || parsed.fragment().is_some()
            {
                return Err(ArchiveError::Invalid(
                    "snapshot apiBaseUrl must not contain credentials or query parameters",
                ));
            }
            doc.api_base_url = Some(clean);
        }
    }

    doc.captured_at = opt_single_line(doc.captured_at);
    doc.workspace.name = opt_single_line(doc.workspace.name).map(|n| truncate_chars(&n, 255));
    doc.workspace.description = opt_multiline(doc.workspace.description);
    doc.workspace.url = opt_single_line(doc.workspace.url);

    for user in &mut doc.users {
        sanitize_user(user);
    }

    for fw in &mut doc.frameworks {
        fw.tag = opt_single_line(fw.tag);
        fw.slug = opt_single_line(fw.slug);
        fw.name = sanitize_single_line(&fw.name);
        fw.description = opt_multiline(fw.description);
        for req in &mut fw.requirements {
            req.code = sanitize_single_line(&req.code);
            req.name = opt_single_line(req.name);
            req.description = opt_multiline(req.description);
            req.category = opt_single_line(req.category);
            req.additional_info = opt_multiline(req.additional_info);
            req.custom_fields = req
                .custom_fields
                .drain(..)
                .map(|v| sanitize_json_value(v, false))
                .collect();
            for ctrl in &mut req.controls {
                sanitize_control_compact(ctrl);
            }
        }
    }

    for ctrl in &mut doc.controls {
        ctrl.code = opt_single_line(ctrl.code);
        ctrl.slug = opt_single_line(ctrl.slug);
        ctrl.name = sanitize_single_line(&ctrl.name);
        ctrl.description = opt_multiline(ctrl.description);
        ctrl.activity = opt_multiline(ctrl.activity);
        ctrl.question = opt_multiline(ctrl.question);
        ctrl.archived_at = opt_single_line(ctrl.archived_at);
        ctrl.rationale = opt_multiline(ctrl.rationale);
        ctrl.created_at = opt_single_line(ctrl.created_at);
        ctrl.updated_at = opt_single_line(ctrl.updated_at);
        if let Some(owners) = &mut ctrl.owners {
            for owner in &mut owners.data {
                sanitize_user(owner);
            }
        }
        for req in &mut ctrl.requirements {
            req.name = opt_single_line(req.name);
            req.code = opt_single_line(req.code);
            req.framework_tag = opt_single_line(req.framework_tag);
            req.archived_at = opt_single_line(req.archived_at);
            req.rationale = opt_multiline(req.rationale);
        }
        ctrl.framework_tags = ctrl
            .framework_tags
            .drain(..)
            .map(|t| sanitize_single_line(&t))
            .filter(|t| !t.is_empty())
            .collect();
        ctrl.topics = ctrl
            .topics
            .drain(..)
            .map(|t| sanitize_single_line(&t))
            .filter(|t| !t.is_empty())
            .collect();
        ctrl.custom_fields = ctrl
            .custom_fields
            .drain(..)
            .map(|v| sanitize_json_value(v, false))
            .collect();
        ctrl.notes = ctrl
            .notes
            .drain(..)
            .map(|v| sanitize_json_value(v, true))
            .collect();
        ctrl.tickets = ctrl
            .tickets
            .drain(..)
            .map(|v| sanitize_json_value(v, false))
            .collect();
    }

    for ev in &mut doc.evidence {
        ev.name = sanitize_single_line(&ev.name);
        ev.description = opt_multiline(ev.description);
        ev.implementation_guidance = opt_multiline(ev.implementation_guidance);
        ev.evidence_template_code = opt_single_line(ev.evidence_template_code);
        ev.renewal_date = opt_single_line(ev.renewal_date);
        ev.renewal_schedule_type = opt_single_line(ev.renewal_schedule_type);
        ev.status = opt_single_line(ev.status);
        ev.safe_base_sync_status = opt_single_line(ev.safe_base_sync_status);
        ev.artifact_safe_basesync_status = opt_single_line(ev.artifact_safe_basesync_status);
        ev.created_at = opt_single_line(ev.created_at);
        ev.updated_at = opt_single_line(ev.updated_at);
        if let Some(owners) = &mut ev.owners {
            for owner in &mut owners.data {
                sanitize_user(owner);
            }
        }
        if let Some(controls) = &mut ev.controls {
            for ctrl in &mut controls.data {
                sanitize_control_compact(ctrl);
            }
        }
        if let Some(artifacts) = &mut ev.artifacts {
            for artifact in &mut artifacts.data {
                artifact.artifact_type = sanitize_single_line(&artifact.artifact_type);
                artifact.artifact_name = opt_single_line(artifact.artifact_name);
                artifact.extension = opt_single_line(artifact.extension);
                artifact.filed_at = opt_single_line(artifact.filed_at);
                artifact.created_at = opt_single_line(artifact.created_at);
                artifact.archived_at = opt_single_line(artifact.archived_at);
                artifact.sha256 = opt_single_line(artifact.sha256).map(|h| {
                    h.trim_start_matches("sha256:")
                        .trim()
                        .to_ascii_lowercase()
                });
                if let Some(raw_bundle_path) = artifact.bundle_path.take() {
                    let normalized = normalize_bundle_path(&raw_bundle_path)?;
                    artifact.bundle_path = Some(normalized);
                }
            }
        }
    }

    for pol in &mut doc.policies {
        pol.name = sanitize_single_line(&pol.name);
        pol.description = opt_multiline(pol.description);
        pol.disclaimer = opt_multiline(pol.disclaimer);
        pol.scope = opt_single_line(pol.scope);
        pol.status = opt_single_line(pol.status);
        if let Some(owner) = &mut pol.owner {
            sanitize_user(owner);
        }
        for ctrl in &mut pol.controls {
            sanitize_control_compact(ctrl);
        }
        pol.groups = pol
            .groups
            .drain(..)
            .map(|v| sanitize_json_value(v, false))
            .collect();
        pol.custom_fields = pol
            .custom_fields
            .drain(..)
            .map(|v| sanitize_json_value(v, false))
            .collect();
        pol.week_time_frame_slas = pol
            .week_time_frame_slas
            .drain(..)
            .map(|v| sanitize_json_value(v, false))
            .collect();
        pol.grace_period_slas = pol
            .grace_period_slas
            .drain(..)
            .map(|v| sanitize_json_value(v, false))
            .collect();
        pol.p3_matrix_slas = pol
            .p3_matrix_slas
            .drain(..)
            .map(|v| sanitize_json_value(v, false))
            .collect();
        pol.language_versions = pol
            .language_versions
            .drain(..)
            .map(|v| sanitize_json_value(v, false))
            .collect();
        for ver in &mut pol.versions {
            ver.policy_type = sanitize_single_line(&ver.policy_type);
            ver.policy_version_status = opt_single_line(ver.policy_version_status);
            ver.approved_at = opt_single_line(ver.approved_at);
            ver.published_at = opt_single_line(ver.published_at);
            ver.renewal_date = opt_single_line(ver.renewal_date);
            ver.change_summary = opt_multiline(ver.change_summary);
            ver.changes_explanation = opt_multiline(ver.changes_explanation);
            ver.original_file_name = opt_single_line(ver.original_file_name);
            if let Some(raw_html_path) = ver.html_bundle_path.take() {
                let normalized = normalize_bundle_path(&raw_html_path)?;
                ver.html_bundle_path = Some(normalized);
            }
            if let Some(owner) = &mut ver.owner {
                sanitize_user(owner);
            }
            // Note: `ver.html_content` is intentionally NOT pre-stripped so
            // `html::convert_policy_html` detects and reports disallowed control characters.
        }
    }

    for test in &mut doc.monitoring_tests {
        test.name = sanitize_single_line(&test.name);
        test.description = opt_multiline(test.description);
        test.check_result_status = opt_single_line(test.check_result_status);
        test.check_status = opt_single_line(test.check_status);
        test.test_source = opt_single_line(test.test_source);
        test.last_passed_at = opt_single_line(test.last_passed_at);
        test.failed_since = opt_single_line(test.failed_since);
        for ctrl in &mut test.controls {
            sanitize_control_compact(ctrl);
        }
    }

    for audit in &mut doc.audits {
        audit.id = sanitize_single_line(&audit.id);
        audit.framework_type = opt_single_line(audit.framework_type);
        audit.start_date = opt_single_line(audit.start_date);
        audit.end_date = opt_single_line(audit.end_date);
        audit.status = opt_single_line(audit.status);
        audit.completed_at = opt_single_line(audit.completed_at);
        audit.audit_type = opt_single_line(audit.audit_type);
    }

    for entity in &mut doc.unsupported_entities {
        entity.entity_type = sanitize_single_line(&entity.entity_type).to_ascii_lowercase();
        entity.id = sanitize_single_line(&entity.id);
        entity.name = opt_single_line(entity.name);
        entity.detail = opt_single_line(entity.detail);
    }

    Ok(doc)
}

fn build_parsed_snapshot(
    archive_digest: String,
    snapshot: DrataSnapshotDocument,
    bundled_files: BTreeMap<String, DrataBundledFile>,
) -> Result<ParsedDrataSnapshot, ArchiveError> {
    let source_workspace_id = truncate_chars(&snapshot.workspace.id.to_string(), 255);
    let source_workspace_name = snapshot.workspace.name.clone();
    Ok(ParsedDrataSnapshot {
        archive_digest,
        source_workspace_id,
        source_workspace_name,
        snapshot,
        bundled_files,
    })
}

fn sanitize_user(user: &mut DrataUser) {
    user.email = opt_single_line(user.email.take()).map(|e| e.to_ascii_lowercase());
    user.first_name = opt_single_line(user.first_name.take());
    user.last_name = opt_single_line(user.last_name.take());
}

fn sanitize_control_compact(ctrl: &mut DrataControlCompact) {
    ctrl.code = opt_single_line(ctrl.code.take());
    ctrl.name = opt_single_line(ctrl.name.take());
}

fn opt_single_line(value: Option<String>) -> Option<String> {
    value
        .as_deref()
        .map(sanitize_single_line)
        .filter(|s| !s.is_empty())
}

fn opt_multiline(value: Option<String>) -> Option<String> {
    value
        .as_deref()
        .map(sanitize_multiline)
        .filter(|s| !s.is_empty())
}

fn normalize_relative_path(raw_path: &str) -> Result<Vec<String>, ArchiveError> {
    if raw_path.is_empty()
        || raw_path.contains('\0')
        || raw_path.contains('\\')
        || raw_path.starts_with('/')
    {
        return Err(ArchiveError::Invalid("archive contains an unsafe path"));
    }
    let mut segments = Vec::new();
    for component in Path::new(raw_path).components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => {
                let text = part
                    .to_str()
                    .ok_or(ArchiveError::Invalid("archive path is not valid UTF-8"))?;
                if text.is_empty() {
                    return Err(ArchiveError::Invalid(
                        "archive contains an empty path segment",
                    ));
                }
                segments.push(text.to_owned());
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ArchiveError::Invalid(
                    "archive contains a path traversal or absolute path",
                ));
            }
        }
    }
    if segments.is_empty() {
        return Err(ArchiveError::Invalid("archive contains an empty file path"));
    }
    Ok(segments)
}

fn normalize_bundle_path(raw_path: &str) -> Result<String, ArchiveError> {
    let segments = normalize_relative_path(raw_path)
        .map_err(|_| ArchiveError::Invalid("snapshot contains an unsafe bundlePath"))?;
    let joined = segments.join("/");
    if !joined.starts_with(DRATA_BUNDLE_FILES_PREFIX) {
        return Err(ArchiveError::Invalid(
            "snapshot bundlePath must live under files/",
        ));
    }
    Ok(joined)
}

fn common_single_root_prefix(members: &[RawTarMember]) -> bool {
    let Some(first) = members.first() else {
        return false;
    };
    if first.segments.len() < 2 {
        return false;
    }
    let root = &first.segments[0];
    if root == "files" {
        return false;
    }
    members
        .iter()
        .all(|member| member.segments.len() >= 2 && member.segments[0] == *root)
}

/// Deterministic recorded Drata Public API v2 snapshot builders for unit, router, and DB tests.
///
/// All records are synthetic fixtures constructed strictly from Drata's published Public API v2
/// OpenAPI `3.0.0` reference (`https://developers.drata.com/openapi/reference/v2/overview/` and
/// `https://developers.drata.com/page-data/openapi/reference/v2/overview/page-data.json`); no live
/// Drata account or real customer data is used.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    use serde_json::json;

    use crate::{evidence_store, platform_migration::test_support::build_tar_gz};

    use super::DRATA_SNAPSHOT_JSON_NAME;

    /// Synthetic control IDs in [`recorded_drata_v2_bundle`].
    pub const DRATA_CTRL_ACCESS_ID: u64 = 501;
    pub const DRATA_CTRL_ARCHIVED_ID: u64 = 502;
    /// Synthetic evidence IDs in [`recorded_drata_v2_bundle`].
    pub const DRATA_EV_VALID_ID: u64 = 701;
    pub const DRATA_EV_OUTSIDE_BEFORE_ID: u64 = 702;
    pub const DRATA_EV_OUTSIDE_UNTIL_ID: u64 = 703;
    pub const DRATA_EV_URL_ID: u64 = 704;
    pub const DRATA_EV_XLSX_ID: u64 = 705;
    pub const DRATA_EV_MISSING_FILE_ID: u64 = 706;
    pub const DRATA_EV_OVERSIZED_ID: u64 = 707;
    /// Synthetic policy IDs in [`recorded_drata_v2_bundle`].
    pub const DRATA_POLICY_BUILDER_ID: u64 = 301;
    pub const DRATA_POLICY_UPLOADED_ID: u64 = 302;
    /// Synthetic monitoring test IDs (`testId`, workspace-scoped) in [`recorded_drata_v2_bundle`].
    pub const DRATA_TEST_PASSED_ID: u64 = 9001;
    pub const DRATA_TEST_FAILED_ID: u64 = 9002;

    /// Builds a comprehensive recorded Drata Public API v2 `.tar.gz` snapshot bundle covering:
    /// - Shipped framework matches (`SOC_2` -> `aicpa-soc2-security`, `ISO270012022` -> `iso-iec-27001`),
    ///   section requirement (`CC6`), unmapped code (`PI1.2`), and unmapped framework (`HIPAA`).
    /// - Active (`DCF-1002`) and archived/excluded (`DCF-1099`) controls, multi-owner warning,
    ///   unresolved owner email fallback, and unsupported control fields (`customFields`, `topics`).
    /// - Valid `S3_FILE` PDF with backdated `filedAt` governing over `createdAt`, outside-period
    ///   evidence (before `periodFrom` and at half-open `periodUntil`), non-`S3_FILE` (`URL`)
    ///   artifact, disallowed `.xlsx` file, missing bundled file, and oversized (> 8 MiB) PDF.
    /// - `BUILDER` policy converted from HTML to plain-text draft + `policy_control_link`, and
    ///   unsupported `UPLOADED` binary-only policy with skipped link.
    /// - `PASSED` and `FAILED` Drata monitoring tests + `isReady: true` flags + `ACTIVE` audit
    ///   recorded strictly as `no_inferred_pass` provenance (never creating passing checks).
    /// - Out-of-scope Drata entity (`vendor`).
    pub fn recorded_drata_v2_bundle() -> Vec<u8> {
        let valid_pdf = b"%PDF-1.7\n% Northwind synthetic Drata Q3 2026 access review sign-off\n";
        let q1_pdf = b"%PDF-1.7\n% Northwind synthetic Drata Q1 2026 historical access review\n";
        let q4_txt = b"Northwind synthetic Q4 boundary evidence dated 2026-10-01\n";
        let fake_xlsx = b"PK\x03\x04synthetic-xlsx-not-allowed-in-evidence-store";
        let mut oversized_pdf = b"%PDF-1.7\n".to_vec();
        oversized_pdf.resize(evidence_store::MAX_OBJECT_BYTES + 9, b'0');

        let valid_path = "files/evidence/701/8001_v1_q3-access-review.pdf";
        let q1_path = "files/evidence/702/8002_v1_q1-access-review.pdf";
        let q4_path = "files/evidence/703/8003_v1_q4-boundary.txt";
        let xlsx_path = "files/evidence/705/8005_v1_access-matrix.xlsx";
        let missing_path = "files/evidence/706/8006_v1_missing-signoff.pdf";
        let oversized_path = "files/evidence/707/8007_v1_oversized-export.pdf";

        let snapshot = json!({
            "schemaVersion": 1,
            "sourcePlatform": "drata",
            "apiVersion": "v2",
            "apiBaseUrl": "https://public-api.drata.com/public/v2",
            "capturedAt": "2026-09-15T12:00:00Z",
            "workspace": {
                "id": 101,
                "name": "Northwind Security Program",
                "primary": true
            },
            "users": [
                {
                    "id": 1,
                    "email": "priya@northwind.example",
                    "firstName": "Priya",
                    "lastName": "Shah"
                },
                {
                    "id": 2,
                    "email": "former-owner@northwind.example",
                    "firstName": "Alex",
                    "lastName": "Rivera"
                }
            ],
            "frameworks": [
                {
                    "id": 10,
                    "tag": "SOC_2",
                    "slug": "soc-2",
                    "name": "SOC 2",
                    "description": "AICPA Trust Services Criteria",
                    "isEnabled": true,
                    "isReady": true,
                    "numInScopeControls": 2,
                    "numInScopeRequirements": 3,
                    "numReadyInScopeRequirements": 3,
                    "requirements": [
                        {
                            "id": 1001,
                            "code": "CC6.1",
                            "name": "Logical access controls",
                            "controlIds": [DRATA_CTRL_ACCESS_ID]
                        },
                        {
                            "id": 1002,
                            "code": "CC6",
                            "name": "Logical and physical access section",
                            "controlIds": [DRATA_CTRL_ACCESS_ID]
                        },
                        {
                            "id": 1003,
                            "code": "PI1.2",
                            "name": "Processing integrity outside security scope",
                            "controlIds": [DRATA_CTRL_ACCESS_ID]
                        }
                    ]
                },
                {
                    "id": 11,
                    "tag": "ISO270012022",
                    "slug": "iso-27001-2022",
                    "name": "ISO/IEC 27001:2022",
                    "isEnabled": true,
                    "isReady": false,
                    "requirements": [
                        {
                            "id": 1101,
                            "code": "A.5.15",
                            "name": "Access control",
                            "controlIds": [DRATA_CTRL_ACCESS_ID]
                        }
                    ]
                },
                {
                    "id": 12,
                    "tag": "HIPAA",
                    "slug": "hipaa",
                    "name": "HIPAA",
                    "isEnabled": true,
                    "isReady": false,
                    "requirements": [
                        {
                            "id": 1201,
                            "code": "164.312(a)(1)",
                            "name": "Access control",
                            "controlIds": [DRATA_CTRL_ACCESS_ID]
                        }
                    ]
                }
            ],
            "controls": [
                {
                    "id": DRATA_CTRL_ACCESS_ID,
                    "code": "DCF-1002",
                    "slug": "quarterly-production-access-review",
                    "controlTemplateId": 1002,
                    "name": "Quarterly production access review",
                    "description": "Review privileged production accounts every quarter and remove stale access.",
                    "activity": "Production IAM and database access review",
                    "question": "Are privileged production accounts reviewed quarterly?",
                    "archivedAt": null,
                    "rationale": null,
                    "createdAt": "2026-01-10T09:00:00Z",
                    "updatedAt": "2026-08-15T12:00:00Z",
                    "owners": {
                        "data": [
                            { "id": 1, "email": "priya@northwind.example" },
                            { "id": 2, "email": "former-owner@northwind.example" }
                        ],
                        "totalCount": 2
                    },
                    "requirements": [
                        { "id": 1001, "name": "CC6.1", "frameworkId": 10 },
                        { "id": 1101, "name": "A.5.15", "frameworkId": 11 }
                    ],
                    "evidenceIds": {
                        "validExternalEvidenceIds": [
                            DRATA_EV_VALID_ID,
                            DRATA_EV_OUTSIDE_BEFORE_ID,
                            DRATA_EV_OUTSIDE_UNTIL_ID,
                            DRATA_EV_URL_ID,
                            DRATA_EV_XLSX_ID,
                            DRATA_EV_MISSING_FILE_ID,
                            DRATA_EV_OVERSIZED_ID
                        ],
                        "invalidExternalEvidenceIds": [],
                        "validReportIds": [],
                        "invalidReportIds": []
                    },
                    "testIds": {
                        "passing": [DRATA_TEST_PASSED_ID],
                        "failing": [DRATA_TEST_FAILED_ID],
                        "monitored": [DRATA_TEST_PASSED_ID, DRATA_TEST_FAILED_ID]
                    },
                    "flags": {
                        "hasEvidence": true,
                        "hasPolicy": true,
                        "isReady": true,
                        "hasTicket": false,
                        "hasOwner": true,
                        "isMonitored": true
                    },
                    "frameworkTags": ["SOC_2", "ISO270012022"],
                    "topics": ["SECURITY"],
                    "customFields": [{ "name": "tier", "value": "tier-1" }]
                },
                {
                    "id": DRATA_CTRL_ARCHIVED_ID,
                    "code": "DCF-1099",
                    "slug": "legacy-vpn-token-rotation",
                    "controlTemplateId": null,
                    "name": "Legacy VPN token rotation",
                    "description": "Rotate hardware VPN tokens for legacy bastion hosts.",
                    "archivedAt": "2026-05-01T00:00:00Z",
                    "rationale": "Superseded by SSO zero-trust proxy.",
                    "createdAt": "2025-01-05T09:00:00Z",
                    "updatedAt": "2026-05-01T00:00:00Z",
                    "owners": {
                        "data": [
                            { "id": 2, "email": "former-owner@northwind.example" }
                        ],
                        "totalCount": 1
                    },
                    "flags": {
                        "hasEvidence": false,
                        "hasPolicy": false,
                        "isReady": false
                    }
                }
            ],
            "evidence": [
                {
                    "id": DRATA_EV_VALID_ID,
                    "name": "Q3 production access review sign-off",
                    "evidenceTemplateCode": "REQ-12",
                    "renewalDate": "2026-11-15",
                    "renewalScheduleType": "THREE_MONTHS",
                    "status": "READY",
                    "createdAt": "2026-08-20T09:00:00Z",
                    "owners": {
                        "data": [{ "id": 1, "email": "priya@northwind.example" }],
                        "totalCount": 1
                    },
                    "controls": {
                        "data": [{ "id": DRATA_CTRL_ACCESS_ID, "code": "DCF-1002", "name": "Quarterly production access review" }],
                        "totalCount": 1
                    },
                    "artifacts": {
                        "data": [
                            {
                                "id": 8001,
                                "artifactVersion": 1,
                                "artifactType": "S3_FILE",
                                "artifactName": "q3-access-review",
                                "extension": "pdf",
                                "filedAt": "2026-08-15T14:30:00Z",
                                "createdAt": "2026-08-20T09:00:00Z",
                                "archivedAt": null,
                                "bundlePath": valid_path,
                                "sha256": evidence_store::sha256(valid_pdf),
                                "sizeBytes": valid_pdf.len()
                            }
                        ],
                        "totalCount": 1
                    }
                },
                {
                    "id": DRATA_EV_OUTSIDE_BEFORE_ID,
                    "name": "Q1 historical access review",
                    "status": "EXPIRED",
                    "createdAt": "2026-03-10T10:00:00Z",
                    "controls": {
                        "data": [{ "id": DRATA_CTRL_ACCESS_ID }],
                        "totalCount": 1
                    },
                    "artifacts": {
                        "data": [
                            {
                                "id": 8002,
                                "artifactVersion": 1,
                                "artifactType": "S3_FILE",
                                "artifactName": "q1-access-review",
                                "extension": "pdf",
                                "filedAt": "2026-03-10T10:00:00Z",
                                "createdAt": "2026-03-10T10:00:00Z",
                                "bundlePath": q1_path,
                                "sha256": evidence_store::sha256(q1_pdf),
                                "sizeBytes": q1_pdf.len()
                            }
                        ],
                        "totalCount": 1
                    }
                },
                {
                    "id": DRATA_EV_OUTSIDE_UNTIL_ID,
                    "name": "Q4 access review boundary check",
                    "status": "READY",
                    "createdAt": "2026-10-01T00:00:00Z",
                    "controls": {
                        "data": [{ "id": DRATA_CTRL_ACCESS_ID }],
                        "totalCount": 1
                    },
                    "artifacts": {
                        "data": [
                            {
                                "id": 8003,
                                "artifactVersion": 1,
                                "artifactType": "S3_FILE",
                                "artifactName": "q4-boundary",
                                "extension": "txt",
                                "filedAt": "2026-10-01T00:00:00Z",
                                "createdAt": "2026-10-01T00:00:00Z",
                                "bundlePath": q4_path,
                                "sha256": evidence_store::sha256(q4_txt),
                                "sizeBytes": q4_txt.len()
                            }
                        ],
                        "totalCount": 1
                    }
                },
                {
                    "id": DRATA_EV_URL_ID,
                    "name": "External ticket link evidence",
                    "status": "READY",
                    "createdAt": "2026-08-18T12:00:00Z",
                    "controls": {
                        "data": [{ "id": DRATA_CTRL_ACCESS_ID }],
                        "totalCount": 1
                    },
                    "artifacts": {
                        "data": [
                            {
                                "id": 8004,
                                "artifactVersion": 1,
                                "artifactType": "URL",
                                "artifactName": "jira-access-ticket",
                                "filedAt": "2026-08-18T12:00:00Z",
                                "createdAt": "2026-08-18T12:00:00Z"
                            }
                        ],
                        "totalCount": 1
                    }
                },
                {
                    "id": DRATA_EV_XLSX_ID,
                    "name": "Spreadsheet access matrix",
                    "status": "READY",
                    "createdAt": "2026-08-19T12:00:00Z",
                    "controls": {
                        "data": [{ "id": DRATA_CTRL_ACCESS_ID }],
                        "totalCount": 1
                    },
                    "artifacts": {
                        "data": [
                            {
                                "id": 8005,
                                "artifactVersion": 1,
                                "artifactType": "S3_FILE",
                                "artifactName": "access-matrix",
                                "extension": "xlsx",
                                "filedAt": "2026-08-19T12:00:00Z",
                                "createdAt": "2026-08-19T12:00:00Z",
                                "bundlePath": xlsx_path,
                                "sha256": evidence_store::sha256(fake_xlsx),
                                "sizeBytes": fake_xlsx.len()
                            }
                        ],
                        "totalCount": 1
                    }
                },
                {
                    "id": DRATA_EV_MISSING_FILE_ID,
                    "name": "Missing bundle artifact",
                    "status": "READY",
                    "createdAt": "2026-08-21T12:00:00Z",
                    "controls": {
                        "data": [{ "id": DRATA_CTRL_ACCESS_ID }],
                        "totalCount": 1
                    },
                    "artifacts": {
                        "data": [
                            {
                                "id": 8006,
                                "artifactVersion": 1,
                                "artifactType": "S3_FILE",
                                "artifactName": "missing-signoff",
                                "extension": "pdf",
                                "filedAt": "2026-08-21T12:00:00Z",
                                "createdAt": "2026-08-21T12:00:00Z",
                                "bundlePath": missing_path
                            }
                        ],
                        "totalCount": 1
                    }
                },
                {
                    "id": DRATA_EV_OVERSIZED_ID,
                    "name": "Oversized audit export",
                    "status": "READY",
                    "createdAt": "2026-08-22T12:00:00Z",
                    "controls": {
                        "data": [{ "id": DRATA_CTRL_ACCESS_ID }],
                        "totalCount": 1
                    },
                    "artifacts": {
                        "data": [
                            {
                                "id": 8007,
                                "artifactVersion": 1,
                                "artifactType": "S3_FILE",
                                "artifactName": "oversized-export",
                                "extension": "pdf",
                                "filedAt": "2026-08-22T12:00:00Z",
                                "createdAt": "2026-08-22T12:00:00Z",
                                "bundlePath": oversized_path,
                                "sizeBytes": oversized_pdf.len()
                            }
                        ],
                        "totalCount": 1
                    }
                }
            ],
            "policies": [
                {
                    "id": DRATA_POLICY_BUILDER_ID,
                    "name": "Access Control Policy",
                    "status": "ACTIVE",
                    "currentVersionId": 3011,
                    "owner": { "id": 1, "email": "priya@northwind.example" },
                    "controls": [
                        { "id": DRATA_CTRL_ACCESS_ID, "code": "DCF-1002", "name": "Quarterly production access review" }
                    ],
                    "controlsExpanded": true,
                    "versions": [
                        {
                            "id": 3011,
                            "version": 1,
                            "subVersion": 0,
                            "current": true,
                            "type": "BUILDER",
                            "policyVersionStatus": "PUBLISHED",
                            "approvedAt": "2026-08-01T11:00:00Z",
                            "publishedAt": "2026-08-01T12:00:00Z",
                            "renewalDate": "2027-08-01",
                            "htmlContent": "<h1>Access Control Policy</h1><p>Production systems require least-privilege access and quarterly access review.</p>"
                        }
                    ]
                },
                {
                    "id": DRATA_POLICY_UPLOADED_ID,
                    "name": "Uploaded Security Handbook",
                    "status": "ACTIVE",
                    "currentVersionId": 3021,
                    "owner": { "id": 1, "email": "priya@northwind.example" },
                    "controls": [
                        { "id": DRATA_CTRL_ACCESS_ID, "code": "DCF-1002", "name": "Quarterly production access review" }
                    ],
                    "controlsExpanded": true,
                    "versions": [
                        {
                            "id": 3021,
                            "version": 1,
                            "subVersion": 0,
                            "current": true,
                            "type": "UPLOADED",
                            "policyVersionStatus": "PUBLISHED",
                            "publishedAt": "2026-08-02T12:00:00Z",
                            "originalFileName": "security-handbook.pdf"
                        }
                    ]
                }
            ],
            "monitoringTests": [
                {
                    "testId": DRATA_TEST_PASSED_ID,
                    "id": 99001,
                    "name": "MFA enabled on production IdP accounts",
                    "description": "Verifies MFA enforcement on identity provider accounts.",
                    "checkResultStatus": "PASSED",
                    "checkStatus": "ENABLED",
                    "testSource": "DRATA",
                    "draft": false,
                    "lastPassedAt": "2026-09-14T23:00:00Z",
                    "controls": [
                        { "id": DRATA_CTRL_ACCESS_ID, "code": "DCF-1002", "name": "Quarterly production access review" }
                    ]
                },
                {
                    "testId": DRATA_TEST_FAILED_ID,
                    "id": 99002,
                    "name": "Production database encryption at rest",
                    "description": "Verifies storage encryption on production databases.",
                    "checkResultStatus": "FAILED",
                    "checkStatus": "ENABLED",
                    "testSource": "DRATA",
                    "draft": false,
                    "failedSince": "2026-09-10T04:00:00Z",
                    "controls": [
                        { "id": DRATA_CTRL_ACCESS_ID, "code": "DCF-1002", "name": "Quarterly production access review" }
                    ]
                }
            ],
            "audits": [
                {
                    "id": "a1b2c3d4-0000-4000-8000-000000000001",
                    "frameworkType": "SOC_2_TYPE_2",
                    "startDate": "2026-07-01",
                    "endDate": "2026-09-30",
                    "status": "ACTIVE"
                }
            ],
            "unsupportedEntities": [
                {
                    "entityType": "vendor",
                    "id": "4001",
                    "name": "Acme Cloud Infrastructure",
                    "detail": "Drata vendor register records are outside v1 migration scope."
                }
            ]
        });

        let json_bytes = serde_json::to_vec_pretty(&snapshot).expect("serialize drata fixture");
        build_tar_gz(&[
            (DRATA_SNAPSHOT_JSON_NAME, &json_bytes),
            (valid_path, valid_pdf),
            (q1_path, q1_pdf),
            (q4_path, q4_txt),
            (xlsx_path, fake_xlsx),
            (oversized_path, &oversized_pdf),
        ])
    }

    /// Builds a minimal standalone JSON Drata API v2 snapshot (no `.tar.gz` binary files) with one
    /// control, one shipped framework mapping, one inline `BUILDER` policy, and one `PASSED`
    /// monitoring test (provenance only).
    pub fn recorded_drata_v2_json() -> Vec<u8> {
        let snapshot = json!({
            "schemaVersion": 1,
            "sourcePlatform": "drata",
            "apiVersion": "v2",
            "apiBaseUrl": "https://public-api.drata.com/public/v2",
            "capturedAt": "2026-09-15T12:00:00Z",
            "workspace": {
                "id": 101,
                "name": "Northwind Security Program",
                "primary": true
            },
            "users": [
                { "id": 1, "email": "priya@northwind.example", "firstName": "Priya", "lastName": "Shah" }
            ],
            "frameworks": [
                {
                    "id": 10,
                    "tag": "SOC_2",
                    "slug": "soc-2",
                    "name": "SOC 2",
                    "isEnabled": true,
                    "isReady": false,
                    "requirements": [
                        {
                            "id": 1001,
                            "code": "CC6.1",
                            "name": "Logical access controls",
                            "controlIds": [DRATA_CTRL_ACCESS_ID]
                        }
                    ]
                }
            ],
            "controls": [
                {
                    "id": DRATA_CTRL_ACCESS_ID,
                    "code": "DCF-1002",
                    "name": "Quarterly production access review",
                    "description": "Review privileged production accounts every quarter.",
                    "owners": {
                        "data": [{ "id": 1, "email": "priya@northwind.example" }],
                        "totalCount": 1
                    },
                    "flags": { "isReady": true }
                }
            ],
            "policies": [
                {
                    "id": DRATA_POLICY_BUILDER_ID,
                    "name": "Access Control Policy",
                    "status": "ACTIVE",
                    "currentVersionId": 3011,
                    "owner": { "id": 1, "email": "priya@northwind.example" },
                    "controls": [{ "id": DRATA_CTRL_ACCESS_ID, "code": "DCF-1002" }],
                    "controlsExpanded": true,
                    "versions": [
                        {
                            "id": 3011,
                            "version": 1,
                            "subVersion": 0,
                            "current": true,
                            "type": "BUILDER",
                            "policyVersionStatus": "PUBLISHED",
                            "publishedAt": "2026-08-01T12:00:00Z",
                            "htmlContent": "<h1>Access Control Policy</h1><p>Least-privilege production access.</p>"
                        }
                    ]
                }
            ],
            "monitoringTests": [
                {
                    "testId": DRATA_TEST_PASSED_ID,
                    "name": "MFA enabled on production IdP accounts",
                    "checkResultStatus": "PASSED",
                    "checkStatus": "ENABLED",
                    "testSource": "DRATA",
                    "draft": false,
                    "controls": [{ "id": DRATA_CTRL_ACCESS_ID }]
                }
            ]
        });
        serde_json::to_vec_pretty(&snapshot).expect("serialize drata json fixture")
    }

    /// Builds a minimal Drata `.tar.gz` bundle for incremental re-import testing: when
    /// `include_v2_artifact` is `true`, adds a second `S3_FILE` version (`artifactVersion: 2`)
    /// on the same Drata evidence/artifact while reusing control/document/v1/policy identically.
    pub fn build_minimal_drata_update_bundle(include_v2_artifact: bool) -> Vec<u8> {
        let v1_pdf = b"%PDF-1.7\n% Northwind synthetic Drata Q3 2026 access review sign-off\n";
        let v2_pdf = b"%PDF-1.7\n% Northwind synthetic Drata Q3 2026 access review sign-off v2\n";
        let v1_path = "files/evidence/701/8001_v1_q3-access-review.pdf";
        let v2_path = "files/evidence/701/8001_v2_q3-access-review-v2.pdf";

        let mut artifacts = vec![json!({
            "id": 8001,
            "artifactVersion": 1,
            "artifactType": "S3_FILE",
            "artifactName": "q3-access-review",
            "extension": "pdf",
            "filedAt": "2026-08-15T14:30:00Z",
            "createdAt": "2026-08-20T09:00:00Z",
            "bundlePath": v1_path,
            "sha256": evidence_store::sha256(v1_pdf),
            "sizeBytes": v1_pdf.len()
        })];
        if include_v2_artifact {
            artifacts.push(json!({
                "id": 8001,
                "artifactVersion": 2,
                "artifactType": "S3_FILE",
                "artifactName": "q3-access-review-v2",
                "extension": "pdf",
                "filedAt": "2026-09-10T10:00:00Z",
                "createdAt": "2026-09-10T10:00:00Z",
                "bundlePath": v2_path,
                "sha256": evidence_store::sha256(v2_pdf),
                "sizeBytes": v2_pdf.len()
            }));
        }

        let snapshot = json!({
            "schemaVersion": 1,
            "sourcePlatform": "drata",
            "apiVersion": "v2",
            "apiBaseUrl": "https://public-api.drata.com/public/v2",
            "capturedAt": if include_v2_artifact { "2026-09-15T12:00:00Z" } else { "2026-08-25T12:00:00Z" },
            "workspace": {
                "id": 101,
                "name": "Northwind Security Program",
                "primary": true
            },
            "users": [
                { "id": 1, "email": "priya@northwind.example", "firstName": "Priya", "lastName": "Shah" }
            ],
            "controls": [
                {
                    "id": DRATA_CTRL_ACCESS_ID,
                    "code": "DCF-1002",
                    "name": "Quarterly production access review",
                    "description": "Review privileged production accounts every quarter.",
                    "owners": {
                        "data": [{ "id": 1, "email": "priya@northwind.example" }],
                        "totalCount": 1
                    },
                    "evidenceIds": {
                        "validExternalEvidenceIds": [DRATA_EV_VALID_ID]
                    }
                }
            ],
            "evidence": [
                {
                    "id": DRATA_EV_VALID_ID,
                    "name": "Q3 production access review sign-off",
                    "controls": {
                        "data": [{ "id": DRATA_CTRL_ACCESS_ID }],
                        "totalCount": 1
                    },
                    "artifacts": {
                        "data": artifacts,
                        "totalCount": if include_v2_artifact { 2 } else { 1 }
                    }
                }
            ],
            "policies": [
                {
                    "id": DRATA_POLICY_BUILDER_ID,
                    "name": "Access Control Policy",
                    "status": "ACTIVE",
                    "currentVersionId": 3011,
                    "owner": { "id": 1, "email": "priya@northwind.example" },
                    "controls": [{ "id": DRATA_CTRL_ACCESS_ID }],
                    "controlsExpanded": true,
                    "versions": [
                        {
                            "id": 3011,
                            "version": 1,
                            "subVersion": 0,
                            "current": true,
                            "type": "BUILDER",
                            "policyVersionStatus": "PUBLISHED",
                            "publishedAt": "2026-08-01T12:00:00Z",
                            "htmlContent": "<h1>Access Control Policy</h1><p>Least-privilege production access.</p>"
                        }
                    ]
                }
            ]
        });

        let json_bytes = serde_json::to_vec_pretty(&snapshot).expect("serialize update fixture");
        let mut entries: Vec<(&str, &[u8])> = vec![
            (DRATA_SNAPSHOT_JSON_NAME, &json_bytes),
            (v1_path, v1_pdf),
        ];
        if include_v2_artifact {
            entries.push((v2_path, v2_pdf));
        }
        build_tar_gz(&entries)
    }
}
