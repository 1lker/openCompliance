//! Workspace-scoped staged chunked uploads for large platform migration archives (IAN-436).
//!
//! Upload session metadata lives in `migration_upload_sessions` (keyed by `(workspace_id, id)`),
//! while raw archive bytes are spooled into private (`0600`) files inside an owner-only (`0700`)
//! staging directory on disk. Each chunk HTTP request obeys `MAX_ARCHIVE_UPLOAD_BYTES` (8 MiB,
//! matching nginx `client_max_body_size 8388608`), while total staged size is unbounded unless the
//! deployment configures `OPEN_COMPLIANCE_MIGRATION_MAX_ARCHIVE_BYTES`.

use std::{
    env,
    fs::{self, DirBuilder, File, Metadata, OpenOptions},
    io::{self, Seek, SeekFrom, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use axum::Extension;
use ring::rand::{SecureRandom, SystemRandom};
use sqlx::{FromRow, PgConnection};

use crate::{
    AppError, ErrorCode,
    access::Member,
    config::{Lookup, invalid_setting, setting},
    errors::{self, not_found},
};

use super::{
    constants::{MAX_ARCHIVE_UPLOAD_BYTES, UPLOAD_SESSION_TTL_SECONDS},
    types::{MigrationSourcePlatform, MigrationUploadSession},
};

/// Optional deployment cap on total staged archive bytes for chunked migration uploads.
/// When unset, no artificial total cap is applied beyond per-chunk (8 MiB), per-file (<= 8 MiB),
/// metadata JSON (8 MiB), and host disk limits.
pub(crate) const MAX_ARCHIVE_BYTES_SETTING: &str = "OPEN_COMPLIANCE_MIGRATION_MAX_ARCHIVE_BYTES";

/// Optional deployment directory for staged chunked migration upload files.
/// Defaults to one fixed owner-only `0700` directory inside `std::env::temp_dir()`, so a staged
/// upload survives an app restart within its session lifetime and the expiry sweep finds the
/// files of sessions staged before an unclean stop.
pub(crate) const UPLOAD_DIRECTORY_SETTING: &str = "OPEN_COMPLIANCE_MIGRATION_UPLOAD_DIRECTORY";

/// Deployment configuration for staged chunked migration uploads.
#[derive(Clone, Debug)]
pub struct MigrationUploadConfig {
    directory: PathBuf,
    max_staged_archive_bytes: Option<u64>,
}

impl Default for MigrationUploadConfig {
    fn default() -> Self {
        Self {
            directory: default_upload_directory(),
            max_staged_archive_bytes: None,
        }
    }
}

impl MigrationUploadConfig {
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn max_staged_archive_bytes(&self) -> Option<u64> {
        self.max_staged_archive_bytes
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn for_tests(directory: PathBuf, max_staged_archive_bytes: Option<u64>) -> Self {
        Self {
            directory,
            max_staged_archive_bytes,
        }
    }
}

/// Reads optional migration upload settings once at startup and validates any configured directory
/// or byte limit before serving requests.
pub fn configure() -> io::Result<MigrationUploadConfig> {
    configure_from(&setting)
}

pub(crate) fn configure_from(lookup: Lookup<'_>) -> io::Result<MigrationUploadConfig> {
    let max_staged_archive_bytes = lookup(MAX_ARCHIVE_BYTES_SETTING)
        .map(|value| {
            value
                .parse::<u64>()
                .ok()
                .filter(|bytes| *bytes > 0)
                .ok_or_else(|| {
                    invalid_setting(
                        MAX_ARCHIVE_BYTES_SETTING,
                        "must be a whole number of bytes greater than zero",
                    )
                })
        })
        .transpose()?;

    let directory = match lookup(UPLOAD_DIRECTORY_SETTING) {
        Some(raw) => {
            let path = PathBuf::from(raw);
            ensure_private_directory(&path)?;
            path
        }
        None => {
            // The default folder is checked at startup too, so a folder another local user owns
            // is reported once in the log with the setting that fixes it, not only as a failed upload.
            let directory = default_upload_directory();
            if let Err(error) = ensure_private_directory(&directory) {
                log_unusable_directory(&directory, &error);
            }
            directory
        }
    };

    Ok(MigrationUploadConfig {
        directory,
        max_staged_archive_bytes,
    })
}

pub(crate) fn configured(
    extension: Option<Extension<MigrationUploadConfig>>,
) -> MigrationUploadConfig {
    extension.map_or_else(MigrationUploadConfig::default, |Extension(config)| config)
}

fn default_upload_directory() -> PathBuf {
    let uid = rustix::process::getuid().as_raw();
    env::temp_dir().join(format!("open-compliance-migration-uploads-{uid}"))
}

/// Validates that `upload_id` is a server-generated 32-character lowercase hexadecimal identifier.
pub(crate) fn is_valid_upload_id(upload_id: &str) -> bool {
    upload_id.len() == 32
        && upload_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn generate_upload_id() -> Result<String, AppError> {
    let rng = SystemRandom::new();
    let mut bytes = [0_u8; 16];
    rng.fill(&mut bytes)
        .map_err(|_| AppError::internal(ErrorCode::MigrationFailed))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

pub(crate) fn staged_file_path(config: &MigrationUploadConfig, upload_id: &str) -> PathBuf {
    debug_assert!(is_valid_upload_id(upload_id));
    config.directory.join(format!("{upload_id}.part"))
}

fn is_private_owned(metadata: &Metadata) -> bool {
    let current_uid = rustix::process::getuid().as_raw();
    metadata.uid() == current_uid && (metadata.permissions().mode() & 0o077 == 0)
}

/// Logs that `directory` cannot stage migration uploads, naming the setting that moves them.
pub(crate) fn log_unusable_directory(directory: &Path, error: &io::Error) {
    tracing::error!(
        directory = %directory.display(),
        %error,
        setting = UPLOAD_DIRECTORY_SETTING,
        "Migration uploads cannot be staged in this folder: it must be a folder only this server's user owns and can read. Set {UPLOAD_DIRECTORY_SETTING} to such a folder."
    );
}

pub(crate) fn ensure_private_directory(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.is_dir() || !is_private_owned(&metadata) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "migration upload directory must be an owner-only private directory",
                ));
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            DirBuilder::new().recursive(true).mode(0o700).create(path)?;
            let metadata = fs::symlink_metadata(path)?;
            if !metadata.is_dir() || !is_private_owned(&metadata) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "migration upload directory must be an owner-only private directory",
                ));
            }
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// Creates a new empty `0600` staged upload file inside the private staging directory.
pub(crate) fn create_staged_file(
    config: &MigrationUploadConfig,
    upload_id: &str,
) -> io::Result<PathBuf> {
    ensure_private_directory(&config.directory)?;
    let path = staged_file_path(config, upload_id);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&path)?;
    Ok(path)
}

/// Writes `bytes` at `offset` in a private regular staged upload file, verifying file ownership,
/// mode, and inode stability against symlink swaps.
pub(crate) fn write_chunk_at_offset(
    config: &MigrationUploadConfig,
    upload_id: &str,
    offset: u64,
    bytes: &[u8],
) -> io::Result<()> {
    ensure_private_directory(&config.directory)?;
    let path = staged_file_path(config, upload_id);
    let entry = fs::symlink_metadata(&path)?;
    if !entry.is_file() || !is_private_owned(&entry) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "staged upload must be a private regular file",
        ));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&path)?;
    let opened = file.metadata()?;
    if !opened.is_file()
        || !is_private_owned(&opened)
        || entry.dev() != opened.dev()
        || entry.ino() != opened.ino()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "staged upload file changed during open",
        ));
    }
    let new_len = offset
        .checked_add(bytes.len() as u64)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "upload offset overflow"))?;
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(bytes)?;
    file.set_len(new_len)?;
    file.flush()
}

/// Opens a staged upload file for streaming read, verifying regular-file permissions, inode
/// stability, and expected byte length.
pub(crate) fn open_staged_file_for_read(
    config: &MigrationUploadConfig,
    upload_id: &str,
    expected_bytes: u64,
) -> io::Result<File> {
    ensure_private_directory(&config.directory)?;
    let path = staged_file_path(config, upload_id);
    let entry = fs::symlink_metadata(&path)?;
    if !entry.is_file() || !is_private_owned(&entry) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "staged upload must be a private regular file",
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&path)?;
    let opened = file.metadata()?;
    if !opened.is_file()
        || !is_private_owned(&opened)
        || entry.dev() != opened.dev()
        || entry.ino() != opened.ino()
        || opened.len() != expected_bytes
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "staged upload file metadata mismatch",
        ));
    }
    Ok(file)
}

/// Best-effort deletion of the staged `.part` files no upload session names (`live` holds every
/// session ID there is) that were last written more than the session lifetime ago: a file left by
/// a server stopped between creating it and recording its session, which the expiry sweep, going
/// by session rows, never reaches.
pub(crate) fn remove_orphan_staged_files(
    config: &MigrationUploadConfig,
    live: &std::collections::HashSet<String>,
) {
    let Ok(entries) = fs::read_dir(&config.directory) else {
        return;
    };
    let lifetime = std::time::Duration::from_secs(UPLOAD_SESSION_TTL_SECONDS.unsigned_abs());
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(upload_id) = name.to_str().and_then(|name| name.strip_suffix(".part")) else {
            continue;
        };
        if !is_valid_upload_id(upload_id) || live.contains(upload_id) {
            continue;
        }
        let stale = entry
            .metadata()
            .ok()
            .filter(|metadata| metadata.is_file())
            .and_then(|metadata| metadata.modified().ok())
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age > lifetime);
        if stale {
            remove_staged_file(config, upload_id);
        }
    }
}

/// Every upload session ID there is, in any workspace: the staged files the orphan sweep keeps.
pub(crate) async fn live_session_ids(
    connection: &mut PgConnection,
) -> Result<std::collections::HashSet<String>, AppError> {
    let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM migration_upload_sessions")
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(ids.into_iter().collect())
}

/// Best-effort deletion of a staged upload file on disk.
pub(crate) fn remove_staged_file(config: &MigrationUploadConfig, upload_id: &str) {
    if !is_valid_upload_id(upload_id) {
        return;
    }
    let path = staged_file_path(config, upload_id);
    let _ = fs::remove_file(path);
}

#[derive(Clone, Debug, FromRow)]
pub(crate) struct UploadSessionRow {
    pub(crate) id: String,
    pub(crate) source_platform: String,
    pub(crate) file_name: Option<String>,
    pub(crate) total_bytes: i64,
    pub(crate) chunk_count: i32,
    pub(crate) expired: bool,
}

impl UploadSessionRow {
    pub(crate) fn platform(&self) -> Result<MigrationSourcePlatform, AppError> {
        MigrationSourcePlatform::parse(&self.source_platform).ok_or_else(|| {
            errors::database_unavailable(sqlx::Error::Protocol("unknown platform".into()))
        })
    }

    pub(crate) fn total_bytes_u64(&self) -> Result<u64, AppError> {
        u64::try_from(self.total_bytes).map_err(|_| {
            errors::database_unavailable(sqlx::Error::Protocol("negative upload bytes".into()))
        })
    }

    pub(crate) fn into_dto(
        self,
        access: Member,
        config: &MigrationUploadConfig,
    ) -> Result<MigrationUploadSession, AppError> {
        let source_platform = self.platform()?;
        let uploaded_bytes = self.total_bytes_u64()?;
        Ok(MigrationUploadSession {
            access,
            upload_id: self.id,
            source_platform,
            file_name: self.file_name,
            uploaded_bytes,
            chunk_count: self.chunk_count,
            max_chunk_bytes: MAX_ARCHIVE_UPLOAD_BYTES,
            max_staged_archive_bytes: config.max_staged_archive_bytes,
        })
    }
}

/// Purges expired upload session rows across all workspaces and returns their IDs so the caller
/// can unlink their `.part` files on disk.
pub(crate) async fn purge_expired_sessions(
    connection: &mut PgConnection,
) -> Result<Vec<String>, AppError> {
    sqlx::query_scalar::<_, String>(
        "DELETE FROM migration_upload_sessions
         WHERE updated_at < statement_timestamp() - make_interval(secs => $1::double precision)
         RETURNING id",
    )
    .bind(UPLOAD_SESSION_TTL_SECONDS as f64)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Inserts a new workspace-scoped upload session row.
pub(crate) async fn insert_session(
    connection: &mut PgConnection,
    member: &Member,
    upload_id: &str,
    source_platform: MigrationSourcePlatform,
    file_name: Option<&str>,
) -> Result<UploadSessionRow, AppError> {
    sqlx::query_as::<_, UploadSessionRow>(
        "INSERT INTO migration_upload_sessions (
             workspace_id, id, source_platform, file_name, created_by_member_id
         )
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, source_platform, file_name, total_bytes, chunk_count, false AS expired",
    )
    .bind(&member.workspace_id)
    .bind(upload_id)
    .bind(source_platform.as_str())
    .bind(file_name)
    .bind(&member.member_id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_input)
}

/// Reads an active (non-expired) upload session scoped strictly to `member.workspace_id`.
/// Another workspace's upload, an expired upload, or a missing upload all answer `404 not_found`.
pub(crate) async fn read_session(
    connection: &mut PgConnection,
    member: &Member,
    upload_id: &str,
    for_update: bool,
) -> Result<UploadSessionRow, AppError> {
    let lock = if for_update { " FOR UPDATE" } else { "" };
    let row = sqlx::query_as::<_, UploadSessionRow>(sqlx::AssertSqlSafe(format!(
        "SELECT id, source_platform, file_name, total_bytes, chunk_count,
                (updated_at < statement_timestamp() - make_interval(secs => $3::double precision)) AS expired
         FROM migration_upload_sessions
         WHERE workspace_id = $1 AND id = $2{lock}"
    )))
    .bind(&member.workspace_id)
    .bind(upload_id)
    .bind(UPLOAD_SESSION_TTL_SECONDS as f64)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    if row.expired {
        return Err(not_found());
    }
    Ok(row)
}

/// Updates an existing session's byte count and chunk count after writing a chunk to disk.
pub(crate) async fn advance_session(
    connection: &mut PgConnection,
    member: &Member,
    upload_id: &str,
    new_total_bytes: i64,
    new_chunk_count: i32,
) -> Result<UploadSessionRow, AppError> {
    sqlx::query_as::<_, UploadSessionRow>(
        "UPDATE migration_upload_sessions
         SET total_bytes = $3,
             chunk_count = $4,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2
         RETURNING id, source_platform, file_name, total_bytes, chunk_count, false AS expired",
    )
    .bind(&member.workspace_id)
    .bind(upload_id)
    .bind(new_total_bytes)
    .bind(new_chunk_count)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_input)?
    .ok_or_else(not_found)
}

/// Deletes a session scoped strictly to `member.workspace_id`, returning `404 not_found` if
/// absent or owned by another workspace.
pub(crate) async fn delete_session(
    connection: &mut PgConnection,
    member: &Member,
    upload_id: &str,
) -> Result<(), AppError> {
    let deleted = sqlx::query_scalar::<_, String>(
        "DELETE FROM migration_upload_sessions
         WHERE workspace_id = $1 AND id = $2
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(upload_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_input)?;
    if deleted.is_none() {
        return Err(not_found());
    }
    Ok(())
}
