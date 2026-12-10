//! Limits and bounds for platform migrations, each reusing an existing Open Compliance constant.

use crate::{
    access,
    control_register::{self, policies},
    evidence_documents, evidence_store, limits,
};

/// Source platform identifier for CISO Assistant `clica.py backup-full` archives.
pub(crate) const SOURCE_PLATFORM_CISO_ASSISTANT: &str = "ciso_assistant";

/// Source platform identifier for Drata API v2 snapshot exports.
pub(crate) const SOURCE_PLATFORM_DRATA: &str = "drata";

/// Largest compressed migration archive accepted in a single HTTP request (and largest single chunk
/// accepted by the chunked upload endpoint), in bytes.
/// Reuses `evidence_store::MAX_OBJECT_BYTES` (8 MiB), matching `deploy/nginx/open-compliance.conf.template`
/// `client_max_body_size 8388608`.
pub(crate) const MAX_ARCHIVE_UPLOAD_BYTES: usize = evidence_store::MAX_OBJECT_BYTES;

/// Largest decompressed tar stream accepted from a single-request migration archive (and maximum
/// per-entry tar read guard for staged multi-part uploads), in bytes.
/// Matches `portable_bundle::MAX_ARCHIVE_BYTES` (16 MiB) in `apps/api/crates/github/src/portable_bundle.rs`,
/// allowing an oversized (> 8 MiB) evidence attachment test entry to be inspected and reported
/// rather than crashing decompression, while refusing gzip bombs.
pub const MAX_ARCHIVE_TAR_BYTES: usize = 16 * 1024 * 1024;

/// Lifetime of an idle staged chunked upload session before automatic cleanup, in seconds.
/// Reuses `access::SESSION_MAX_AGE_SECONDS` (8 hours).
pub(crate) const UPLOAD_SESSION_TTL_SECONDS: i64 = access::SESSION_MAX_AGE_SECONDS as i64;

/// Largest decompressed `backup.json.gz` or `drata-snapshot.json` payload accepted from a
/// migration archive, in bytes. Reuses `evidence_store::MAX_OBJECT_BYTES` (8 MiB), matching
/// `portable_bundle` `capture.json`.
pub const MAX_BACKUP_JSON_BYTES: usize = evidence_store::MAX_OBJECT_BYTES;

/// Largest `backup-manifest.jsonl` payload accepted from a migration archive, in bytes.
/// Reuses `evidence_store::MAX_OBJECT_BYTES` (8 MiB).
pub const MAX_MANIFEST_BYTES: usize = evidence_store::MAX_OBJECT_BYTES;

/// Default page size for `GET /api/migrations`. Reuses `control_register::PAGE_SIZE` (30).
pub(crate) const DEFAULT_LIST_PAGE_SIZE: usize = control_register::PAGE_SIZE;

/// Maximum page size for `GET /api/migrations`. Reuses `checks::MAX_PAGE_SIZE` (100).
pub(crate) const MAX_LIST_PAGE_SIZE: usize = 100;

/// Default page size for report lists (`sourceLinks` / `unresolvedItems`) on `GET /api/migrations/{id}`.
pub(crate) const DEFAULT_REPORT_PAGE_SIZE: usize = 200;

/// Maximum page size for report lists on `GET /api/migrations/{id}`.
pub(crate) const MAX_REPORT_PAGE_SIZE: usize = 500;

/// Control and document title character limit. Reuses `limits::TITLE_MAX` (160).
pub const TITLE_MAX: usize = limits::TITLE_MAX;

/// Control objective, scope, rationale, and detail character limit. Reuses `limits::TEXT_MAX` (2000).
pub const TEXT_MAX: usize = limits::TEXT_MAX;

/// Plain-text policy character limit. Reuses `control_register::policies::CONTENT_MAX` (16,000).
pub(crate) const POLICY_CONTENT_MAX: usize = policies::CONTENT_MAX;

/// Optional external control code character limit. Reuses `limits::EXTERNAL_CODE_MAX` (64).
pub const EXTERNAL_CODE_MAX: usize = limits::EXTERNAL_CODE_MAX;

/// Evidence file name character limit. Reuses `evidence_documents::FILE_NAME_LIMIT` (255).
pub(crate) const FILE_NAME_MAX: usize = evidence_documents::FILE_NAME_LIMIT;

/// Source ID and label storage limit in `migration_source_links` and `migration_unresolved_items`.
pub(crate) const SOURCE_ID_MAX: usize = 512;

/// Fallback workspace identifier when a source export carries no workspace identifier.
pub(crate) const DEFAULT_SOURCE_WORKSPACE_ID: &str = "default";

/// Prefix for `request_id` values written by migrations, used by the partial unique dedup indexes
/// for platform migrations.
pub(crate) const MIGRATION_REQUEST_PREFIX: &str = "migration:";
