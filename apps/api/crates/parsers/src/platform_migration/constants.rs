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

/// Longest path of a file in a migration archive, in bytes. Linux opens no longer path
/// (`PATH_MAX`), so no export that was written from files has one.
pub const ENTRY_PATH_BYTES_MAX: usize = 4096;

/// What an entry of an archive counts for beside its content, in bytes: what the reader and the
/// lists made from it keep for the entry itself.
pub const HELD_BYTES_PER_ENTRY: u64 = 512;

/// How many copies of an entry's path the reader keeps at once: the path among the known names, the
/// attachment's own and the keys it is found under, its file name, and its parts.
pub const HELD_PATH_COPIES: u64 = 6;

/// What each part of an entry's path counts for beside its text, in bytes: a `String` and its
/// allocation.
pub const HELD_BYTES_PER_PATH_PART: u64 = 64;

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
