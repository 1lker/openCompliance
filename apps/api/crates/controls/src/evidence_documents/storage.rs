use axum::{http::HeaderMap, response::Response};
use open_compliance_core::{document_access::readable_sql, file_pieces::FilePieces};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};

use super::{
    DOCUMENT_FIELDS, VERSION_FIELDS,
    types::{Document, StoredBlobRow},
};
use crate::{
    AppError, AppState, ErrorCode,
    access::{self, Guarded, Member},
    errors::{conflict, database_unavailable, not_found},
    evidence_store::{EvidenceStore, cleanup_unreferenced_blobs},
    route_guard,
    validation::positive_id,
};

/// The stored file for a digest, sent in pieces, without holding a database row lock across disk
/// I/O. If it cannot be read, re-checks `tombstoned_at` on the owning row and maps a tombstoned row
/// to `409 evidence_tombstoned`, while preserving `500` (`unavailable_code`) when the row is still
/// live, missing, or the fallback lookup fails.
pub async fn stored_pieces_or_tombstoned<'e, E>(
    executor: E,
    store: &EvidenceStore,
    row: StoredBlobRow<'_>,
    digest: &str,
    unavailable_code: ErrorCode,
) -> Result<FilePieces, AppError>
where
    E: sqlx::PgExecutor<'e>,
{
    match store.pieces(digest).await {
        Ok(file) => Ok(file),
        Err(_) => Err(unreadable(executor, row, unavailable_code).await),
    }
}

/// [`stored_pieces_or_tombstoned`] for work that needs the whole file in memory.
pub async fn read_stored_or_tombstoned<'e, E>(
    executor: E,
    store: &EvidenceStore,
    row: StoredBlobRow<'_>,
    digest: &str,
    unavailable_code: ErrorCode,
) -> Result<Vec<u8>, AppError>
where
    E: sqlx::PgExecutor<'e>,
{
    match store.read(digest).await {
        Ok(bytes) => Ok(bytes),
        Err(_) => Err(unreadable(executor, row, unavailable_code).await),
    }
}

/// Why the stored file of `row` could not be read.
async fn unreadable<'e, E>(
    executor: E,
    row: StoredBlobRow<'_>,
    unavailable_code: ErrorCode,
) -> AppError
where
    E: sqlx::PgExecutor<'e>,
{
    let tombstoned: bool = match row {
        StoredBlobRow::DocumentVersion {
            workspace_id,
            document_id,
            version,
        } => {
            sqlx::query_scalar::<_, bool>(
                "SELECT tombstoned_at IS NOT NULL
             FROM evidence_document_versions
             WHERE workspace_id = $1 AND document_id = $2 AND version = $3",
            )
            .bind(workspace_id)
            .bind(document_id)
            .bind(version)
            .fetch_optional(executor)
            .await
        }
        StoredBlobRow::DocumentRedaction {
            workspace_id,
            redaction_id,
        } => {
            sqlx::query_scalar::<_, bool>(
                "SELECT tombstoned_at IS NOT NULL
             FROM evidence_redactions
             WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace_id)
            .bind(redaction_id)
            .fetch_optional(executor)
            .await
        }
        StoredBlobRow::ProwlerScanImport {
            workspace_id,
            scan_id,
        } => {
            sqlx::query_scalar::<_, bool>(
                "SELECT tombstoned_at IS NOT NULL
             FROM prowler_scan_imports
             WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace_id)
            .bind(scan_id)
            .fetch_optional(executor)
            .await
        }
    }
    .ok()
    .flatten()
    .unwrap_or(false);
    if tombstoned {
        return conflict(ErrorCode::EvidenceTombstoned);
    }
    tracing::error!(
        code = unavailable_code.as_str(),
        "Stored evidence bytes are missing or changed"
    );
    AppError::internal(unavailable_code)
}

/// The stored bytes for a digest, checked against it on read.
pub async fn read_stored(store: &EvidenceStore, digest: &str) -> Result<Vec<u8>, AppError> {
    store.read(digest).await.map_err(|_| {
        tracing::error!("Stored evidence document bytes are missing or changed");
        AppError::internal(ErrorCode::DocumentUnavailable)
    })
}

/// The stored file for a digest, checked against it and sent in pieces.
pub async fn stored_pieces(store: &EvidenceStore, digest: &str) -> Result<FilePieces, AppError> {
    store.pieces(digest).await.map_err(|_| {
        tracing::error!("Stored evidence document bytes are missing or changed");
        AppError::internal(ErrorCode::DocumentUnavailable)
    })
}

/// Response headers that keep a stored document from rendering or running in the browser.
pub fn attachment(
    content_type: &str,
    file_name: &str,
    bytes: impl Into<axum::body::Body>,
) -> Response {
    open_compliance_core::attachment::response(content_type, file_name, bytes)
}

/// A document in the member's workspace. Another workspace's document, or one the member may not
/// read, is reported exactly like a missing one.
pub(crate) async fn workspace_document(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    lock: bool,
) -> Result<Document, AppError> {
    let lock = if lock { "FOR UPDATE OF d" } else { "" };
    let readable = readable_sql(member, "d.workspace_id", "d.id");
    sqlx::query_as::<_, Document>(sqlx::AssertSqlSafe(format!(
        "SELECT {DOCUMENT_FIELDS}, current.version_count, {VERSION_FIELDS}
         FROM evidence_documents d
         CROSS JOIN LATERAL (
             SELECT count(*)::integer AS version_count FROM evidence_document_versions c
             WHERE (c.workspace_id, c.document_id) = (d.workspace_id, d.id)
         ) current
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version) = (d.workspace_id, d.id, current.version_count)
         WHERE (d.workspace_id, d.id) = ($1, $2) AND {readable} {lock}"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)
}

/// Whether the version exists in the member's workspace.
pub async fn version_exists(
    connection: &mut PgConnection,
    member: &Member,
    document: i64,
    version: i32,
) -> Result<bool, AppError> {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM evidence_document_versions
         WHERE (workspace_id, document_id, version) = ($1, $2, $3))",
    )
    .bind(&member.workspace_id)
    .bind(document)
    .bind(version)
    .fetch_one(connection)
    .await
    .map_err(database_unavailable)
}

/// Signed-in operator outside the demo workspace. Any other role is refused with 403 and
/// the attempt is recorded, before the document ID is read; a target document outside the
/// member's workspace stays a 404.
pub async fn documents_operator(
    state: &AppState,
    headers: &HeaderMap,
    document: Option<&str>,
) -> Result<(Transaction<'static, Postgres>, Member), AppError> {
    let (mut tx, member) = match access::guard_recording_refusal(state, headers).await? {
        Guarded::Admitted(tx, member) => return Ok((tx, member)),
        Guarded::WrongRole(tx, member) => (tx, member),
    };
    // The refusal is the same whether or not the document exists; the record names it only when
    // it is one of the workspace's documents.
    let mut named = None;
    if let Some(id) = document.and_then(|id| positive_id(id).ok()) {
        named = sqlx::query_scalar::<_, i64>(
            "SELECT id FROM evidence_documents WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_unavailable)?;
    }
    Err(deny(tx, &member, named, None).await)
}

/// Records the refused attempt and returns the refusal.
pub async fn deny(
    mut tx: Transaction<'static, Postgres>,
    member: &Member,
    document: Option<i64>,
    version: Option<i32>,
) -> AppError {
    let recorded = async {
        record(&mut tx, member, "document_access_denied", document, version).await?;
        tx.commit().await.map_err(database_unavailable)
    }
    .await;
    match recorded {
        Ok(()) => AppError::new(route_guard::WRONG_ROLE, ErrorCode::DocumentAccessDenied),
        Err(failure) => failure,
    }
}

pub(crate) async fn record(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    document: Option<i64>,
    version: Option<i32>,
) -> Result<(), AppError> {
    insert_event(connection, member, kind, None, document, version).await
}

/// Records an operator download of a document version (or its redacted derivative) in Activity.
pub async fn record_download(
    connection: &mut PgConnection,
    member: &Member,
    document: i64,
    version: i32,
) -> Result<(), AppError> {
    record(
        connection,
        member,
        "document_downloaded",
        Some(document),
        Some(version),
    )
    .await
}

/// Records a version read through an audit engagement, naming the engagement it was read for.
pub async fn record_engagement_download(
    connection: &mut PgConnection,
    member: &Member,
    engagement_id: &str,
    document: i64,
    version: i32,
) -> Result<(), AppError> {
    insert_event(
        connection,
        member,
        "document_downloaded",
        Some(engagement_id),
        Some(document),
        Some(version),
    )
    .await
}

async fn insert_event(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    engagement_id: Option<&str>,
    document: Option<i64>,
    version: Option<i32>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events
             (workspace_id, member_id, kind, audit_engagement_id, document_id, document_version)
         VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(engagement_id)
    .bind(document)
    .bind(version)
    .execute(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(())
}

pub fn storage(state: &AppState) -> Result<&EvidenceStore, AppError> {
    state
        .evidence_store
        .as_ref()
        .ok_or_else(|| AppError::service_unavailable(ErrorCode::DocumentStorageUnavailable))
}

/// Removes an object no version row, report file or capture names. A failed check keeps the object.
pub async fn discard_unreferenced_object(pool: &PgPool, store: &EvidenceStore, digest: &str) {
    discard_unreferenced(pool, store, digest).await;
}

/// Holds a transaction-scoped shared advisory lock on `digest` until the caller's transaction
/// commits or rolls back, so `discard_unreferenced` cannot remove an object that a concurrent
/// uncommitted upload has written and is about to commit.
pub async fn lock_evidence_object_shared(
    connection: &mut PgConnection,
    digest: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock_shared(hashtextextended('evidence-object:' || $1, 0))",
    )
    .bind(digest)
    .execute(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(())
}

/// Removes an object no live record names. The caller must have rolled back or dropped its own
/// transaction first: the removal waits for every transaction that holds the shared lock on `digest`.
/// A failed check keeps the object.
pub(crate) async fn discard_unreferenced(pool: &PgPool, store: &EvidenceStore, digest: &str) {
    cleanup_unreferenced_blobs(pool, Some(store), &[digest.to_owned()]).await;
}

/// Test-only entry point for `discard_unreferenced`, used by DB concurrency and pool-deadlock tests.
#[cfg(any(test, feature = "test-support"))]
pub async fn discard_unreferenced_for_test(pool: &PgPool, store: &EvidenceStore, digest: &str) {
    discard_unreferenced(pool, store, digest).await;
}
