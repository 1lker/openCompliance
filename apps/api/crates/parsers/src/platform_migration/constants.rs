use crate::evidence_store;

/// Largest decompressed tar stream accepted from a single-request migration archive (and maximum
/// per-entry tar read guard for staged multi-part uploads), in bytes.
/// Matches `portable_bundle::MAX_ARCHIVE_BYTES` (16 MiB) in `apps/api/crates/github/src/portable_bundle.rs`,
/// allowing an oversized (> 8 MiB) evidence attachment test entry to be inspected and reported
/// rather than crashing decompression, while refusing gzip bombs.
pub const MAX_ARCHIVE_TAR_BYTES: usize = 16 * 1024 * 1024;

/// What the files of any staged migration archive may hold in memory together, in bytes.
pub const HELD_BYTES_FLOOR: u64 = 256 * 1024 * 1024;

/// How many times its compressed size a larger staged archive may hold in memory.
pub const HELD_BYTES_PER_COMPRESSED: u64 = 4;

/// Largest decompressed `backup.json.gz` or `drata-snapshot.json` payload accepted from a
/// migration archive, in bytes. Reuses `evidence_store::MAX_OBJECT_BYTES` (8 MiB), matching
/// `portable_bundle` `capture.json`.
pub const MAX_BACKUP_JSON_BYTES: usize = evidence_store::MAX_OBJECT_BYTES;

/// Largest `backup-manifest.jsonl` payload accepted from a migration archive, in bytes.
/// Reuses `evidence_store::MAX_OBJECT_BYTES` (8 MiB).
pub const MAX_MANIFEST_BYTES: usize = evidence_store::MAX_OBJECT_BYTES;

/// Fallback workspace identifier when a source export carries no workspace identifier.
pub const DEFAULT_SOURCE_WORKSPACE_ID: &str = "default";

/// Plain-text policy character limit. Reuses `control_register::policies::CONTENT_MAX` (16,000).
pub const POLICY_CONTENT_MAX: usize = crate::control_register::policies::CONTENT_MAX;
