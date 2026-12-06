//! Limits and bounds for platform migrations, each reusing an existing Open Compliance constant.

use crate::{
    access,
    control_register::{self, policies},
    evidence_documents, evidence_store,
};

/// Source platform identifier for CISO Assistant `clica.py backup-full` archives.
pub const SOURCE_PLATFORM_CISO_ASSISTANT: &str = "ciso_assistant";

/// Source platform identifier for Drata API v2 snapshot exports.
pub const SOURCE_PLATFORM_DRATA: &str = "drata";

/// Largest compressed migration archive accepted in a single HTTP request (and largest single chunk
/// accepted by the chunked upload endpoint), in bytes.
/// Reuses `evidence_store::MAX_OBJECT_BYTES` (8 MiB), matching `deploy/nginx/open-compliance.conf.template`
/// `client_max_body_size 8388608`.
pub const MAX_ARCHIVE_UPLOAD_BYTES: usize = evidence_store::MAX_OBJECT_BYTES;

/// Largest decompressed tar stream accepted from a single-request migration archive, in bytes.
/// Matches `portable_bundle::MAX_ARCHIVE_BYTES` (16 MiB) in `apps/api/crates/github/src/portable_bundle.rs`,
/// allowing an oversized (> 8 MiB) evidence attachment test entry to be inspected and reported
/// rather than crashing decompression, while refusing gzip bombs.
pub const MAX_ARCHIVE_TAR_BYTES: usize = 16 * 1024 * 1024;

/// Maximum tar decompression expansion factor derived from the existing single-request ratio
/// (`MAX_ARCHIVE_TAR_BYTES / MAX_ARCHIVE_UPLOAD_BYTES` = 2), so streamed chunked archives larger
/// than 8 MiB compressed can also exceed 16 MiB decompressed while gzip bombs are still refused.
pub const TAR_EXPANSION_FACTOR: u64 = (MAX_ARCHIVE_TAR_BYTES / MAX_ARCHIVE_UPLOAD_BYTES) as u64;

/// Maximum decompressed tar stream size allowed for a compressed archive of `compressed_bytes`.
/// Returns `None` on arithmetic overflow.
pub fn max_tar_bytes_for_compressed(compressed_bytes: u64) -> Option<u64> {
    compressed_bytes
        .checked_mul(TAR_EXPANSION_FACTOR)
        .map(|scaled| scaled.max(MAX_ARCHIVE_TAR_BYTES as u64))
}

/// Lifetime of an idle staged chunked upload session before automatic cleanup, in seconds.
/// Reuses `access::SESSION_MAX_AGE_SECONDS` (8 hours).
pub const UPLOAD_SESSION_TTL_SECONDS: i64 = access::SESSION_MAX_AGE_SECONDS as i64;

/// Largest decompressed `backup.json.gz` or `drata-snapshot.json` payload accepted from a
/// migration archive, in bytes. Reuses `evidence_store::MAX_OBJECT_BYTES` (8 MiB), matching
/// `portable_bundle` `capture.json`.
pub const MAX_BACKUP_JSON_BYTES: usize = evidence_store::MAX_OBJECT_BYTES;

/// Largest `backup-manifest.jsonl` payload accepted from a migration archive, in bytes.
/// Reuses `evidence_store::MAX_OBJECT_BYTES` (8 MiB).
pub const MAX_MANIFEST_BYTES: usize = evidence_store::MAX_OBJECT_BYTES;

/// Default page size for `GET /api/migrations`. Reuses `control_register::PAGE_SIZE` (30).
pub const DEFAULT_LIST_PAGE_SIZE: usize = control_register::PAGE_SIZE;

/// Maximum page size for `GET /api/migrations`. Reuses `checks::MAX_PAGE_SIZE` (100).
pub const MAX_LIST_PAGE_SIZE: usize = 100;

/// Default page size for report lists (`sourceLinks` / `unresolvedItems`) on `GET /api/migrations/{id}`.
pub const DEFAULT_REPORT_PAGE_SIZE: usize = 200;

/// Maximum page size for report lists on `GET /api/migrations/{id}`.
pub const MAX_REPORT_PAGE_SIZE: usize = 500;

/// Control and document title character limit. Reuses `control_register::TITLE_MAX` (160).
pub const TITLE_MAX: usize = control_register::TITLE_MAX;

/// Control objective, scope, rationale, and detail character limit. Reuses `control_register::TEXT_MAX` (2000).
pub const TEXT_MAX: usize = control_register::TEXT_MAX;

/// Plain-text policy character limit. Reuses `control_register::policies::CONTENT_MAX` (16,000).
pub const POLICY_CONTENT_MAX: usize = policies::CONTENT_MAX;

/// Optional external control code character limit. Reuses `control_register::EXTERNAL_CODE_MAX` (64).
pub const EXTERNAL_CODE_MAX: usize = control_register::EXTERNAL_CODE_MAX;

/// Evidence file name character limit. Reuses `evidence_documents::FILE_NAME_LIMIT` (255).
pub const FILE_NAME_MAX: usize = evidence_documents::FILE_NAME_LIMIT;

/// Source ID and label storage limit in `migration_source_links` and `migration_unresolved_items`.
pub const SOURCE_ID_MAX: usize = 512;

/// Fallback workspace identifier when a source export carries no workspace identifier.
pub const DEFAULT_SOURCE_WORKSPACE_ID: &str = "default";

/// Prefix for `request_id` values written by migrations, used by the partial unique dedup indexes
/// for platform migrations.
pub const MIGRATION_REQUEST_PREFIX: &str = "migration:";
