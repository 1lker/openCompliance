use axum::{
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Response},
};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};

use super::{
    DOCUMENT_FIELDS, VERSION_FIELDS,
    types::{Document, StoredBlobRow},
};
use crate::{
    AppError, AppState, ErrorCode,
    access::{self, Guarded, Member},
    errors::{conflict, database_unavailable, not_found},
    evidence_store::EvidenceStore,
    route_guard,
    validation::positive_id,
};

/// Reads stored bytes from `EvidenceStore` without holding a database row lock across disk I/O.
/// If the read fails, re-checks `tombstoned_at` on the owning row and maps a tombstoned row to
/// `409 evidence_tombstoned`, while preserving `500` (`unavailable_code`) when the row is still
/// live, missing, or the fallback lookup fails.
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
    if let Ok(bytes) = store.read(digest).await {
        return Ok(bytes);
    }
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
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }
    tracing::error!(
        code = unavailable_code.as_str(),
        "Stored evidence bytes are missing or changed"
    );
    Err(AppError::internal(unavailable_code))
}

/// The stored bytes for a digest, checked against it on read.
pub async fn read_stored(store: &EvidenceStore, digest: &str) -> Result<Vec<u8>, AppError> {
    store.read(digest).await.map_err(|_| {
        tracing::error!("Stored evidence document bytes are missing or changed");
        AppError::internal(ErrorCode::DocumentUnavailable)
    })
}

/// Response headers that keep a stored document from rendering or running in the browser.
pub fn attachment(content_type: &str, file_name: &str, bytes: Vec<u8>) -> Response {
    let content_type = HeaderValue::from_str(content_type)
        .unwrap_or(HeaderValue::from_static("application/octet-stream"));
    let disposition = HeaderValue::from_str(&content_disposition(file_name))
        .unwrap_or(HeaderValue::from_static("attachment"));
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CONTENT_DISPOSITION, disposition),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("sandbox; default-src 'none'"),
            ),
        ],
        bytes,
    )
        .into_response()
}

fn content_disposition(file_name: &str) -> String {
    let fallback: String = file_name
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || "-_. ".contains(character) {
                character
            } else {
                '_'
            }
        })
        .collect();
    let mut encoded = String::new();
    for byte in file_name.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    format!("attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}")
}

/// A document in the member's workspace. Another workspace's document is reported exactly
/// like a missing one.
pub(super) async fn workspace_document(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    lock: bool,
) -> Result<Document, AppError> {
    let lock = if lock { "FOR UPDATE OF d" } else { "" };
    sqlx::query_as::<_, Document>(&format!(
        "SELECT {DOCUMENT_FIELDS}, current.version_count, {VERSION_FIELDS}
         FROM evidence_documents d
         CROSS JOIN LATERAL (
             SELECT count(*)::integer AS version_count FROM evidence_document_versions c
             WHERE (c.workspace_id, c.document_id) = (d.workspace_id, d.id)
         ) current
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version) = (d.workspace_id, d.id, current.version_count)
         WHERE (d.workspace_id, d.id) = ($1, $2) {lock}"
    ))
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

/// Removes an object no version row, report file or capture names. Acquires an exclusive
/// transaction-scoped advisory lock on `digest` so every in-flight writer holding the shared lock
/// commits or rolls back before references are checked and no new writer writes `digest` while it
/// is being removed. The caller must have rolled back or dropped its own transaction first. A
/// failed check keeps the object.
pub(crate) async fn discard_unreferenced(pool: &PgPool, store: &EvidenceStore, digest: &str) {
    let Ok(mut tx) = pool.begin().await else {
        tracing::error!("Evidence document object references could not be checked");
        return;
    };
    if sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('evidence-object:' || $1, 0))")
        .bind(digest)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        tracing::error!("Evidence document object references could not be checked");
        return;
    }
    let referenced = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
             SELECT 1 FROM evidence_document_versions
             WHERE content_digest = $1 AND tombstoned_at IS NULL
         )
         OR EXISTS (
             SELECT 1 FROM evidence_redactions
             WHERE redacted_content_digest = $1 AND tombstoned_at IS NULL
         )
         OR EXISTS (
             SELECT 1 FROM external_finding_report_files
             WHERE content_digest = $1
         )
         OR EXISTS (
             SELECT 1 FROM github_change_captures
             WHERE artifact_digest = $1 AND tombstoned_at IS NULL
         )
         OR EXISTS (
             SELECT 1 FROM prowler_scan_imports
             WHERE source_sha256 = $1 AND tombstoned_at IS NULL
         )",
    )
    .bind(digest)
    .fetch_one(&mut *tx)
    .await;
    match referenced {
        Ok(false) => {
            if store.remove(digest).await.is_err() {
                tracing::error!("An unreferenced evidence document object could not be removed");
            }
        }
        Ok(true) => {}
        Err(_) => tracing::error!("Evidence document object references could not be checked"),
    }
    let _ = tx.commit().await;
}

/// Test-only entry point for `discard_unreferenced`, used by DB concurrency and pool-deadlock tests.
#[cfg(any(test, feature = "test-support"))]
pub async fn discard_unreferenced_for_test(pool: &PgPool, store: &EvidenceStore, digest: &str) {
    discard_unreferenced(pool, store, digest).await;
}
