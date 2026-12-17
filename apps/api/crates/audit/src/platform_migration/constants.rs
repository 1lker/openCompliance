//! Limits and bounds for platform migrations, each reusing an existing Open Compliance constant.

use crate::{access, control_register, evidence_store, limits};

pub use open_compliance_parsers::platform_migration::constants::{
    DEFAULT_SOURCE_WORKSPACE_ID, MAX_ARCHIVE_TAR_BYTES, MAX_BACKUP_JSON_BYTES, MAX_MANIFEST_BYTES,
    POLICY_CONTENT_MAX,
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

/// Lifetime of an idle staged chunked upload session before automatic cleanup, in seconds.
/// Reuses `access::SESSION_MAX_AGE_SECONDS` (8 hours).
pub(crate) const UPLOAD_SESSION_TTL_SECONDS: i64 = access::SESSION_MAX_AGE_SECONDS as i64;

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

/// Optional external control code character limit. Reuses `limits::EXTERNAL_CODE_MAX` (64).
pub const EXTERNAL_CODE_MAX: usize = limits::EXTERNAL_CODE_MAX;

/// Source ID and label storage limit in `migration_source_links` and `migration_unresolved_items`.
pub(crate) const SOURCE_ID_MAX: usize = 512;

/// Prefix for `request_id` values written by migrations, used by the partial unique dedup indexes
/// for platform migrations.
pub(crate) const MIGRATION_REQUEST_PREFIX: &str = "migration:";
