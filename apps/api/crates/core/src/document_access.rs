//! Who may read an evidence document beyond the route that serves it. Every query that takes a
//! document ID from a member or shows a document's content asks here.

use sqlx::PgConnection;

use crate::{
    AppError,
    access::Member,
    errors::{database_unavailable, not_found},
};

/// SQL: whether `member` may read the document `id` of `workspace`. A document made from an access
/// review holds the review's accounts, so only those who read every review read it.
pub fn readable_sql(member: &Member, workspace: &str, id: &str) -> String {
    if member.reads_access_reviews() {
        return "TRUE".to_owned();
    }
    format!(
        "NOT EXISTS (SELECT 1 FROM access_review_evidence review
                     WHERE (review.workspace_id, review.document_id) = ({workspace}, {id}))"
    )
}

/// Whether the member may read the document; true for one that does not exist.
pub async fn is_readable(
    connection: &mut PgConnection,
    member: &Member,
    document: i64,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {}",
        readable_sql(member, "$1::text", "$2::bigint")
    )))
    .bind(&member.workspace_id)
    .bind(document)
    .fetch_one(connection)
    .await
}

/// Whether the member may name the document for others to read: only one they may open themselves
/// through `/documents`; true for one that does not exist.
pub async fn is_nameable(
    connection: &mut PgConnection,
    member: &Member,
    document: i64,
) -> Result<bool, sqlx::Error> {
    Ok(member.reads_uploaded_documents() && is_readable(connection, member, document).await?)
}

/// Checks a document the member names ([`is_nameable`]). Every other answers exactly like a
/// missing one.
pub async fn require_nameable(
    connection: &mut PgConnection,
    member: &Member,
    document: i64,
) -> Result<(), AppError> {
    if is_nameable(connection, member, document)
        .await
        .map_err(database_unavailable)?
    {
        Ok(())
    } else {
        Err(not_found())
    }
}

/// Reports a document the member may not read exactly like a missing one.
pub async fn require_readable(
    connection: &mut PgConnection,
    member: &Member,
    document: i64,
) -> Result<(), AppError> {
    if is_readable(connection, member, document)
        .await
        .map_err(database_unavailable)?
    {
        Ok(())
    } else {
        Err(not_found())
    }
}

/// A response record that names linked documents.
pub trait NamesDocuments {
    /// Whether approval alone opens these records, to decide on them. An approver then sees the
    /// names in them, whatever else their role adds.
    const APPROVAL_OPENS: bool = false;

    /// Every title and file name of a linked document in the record.
    fn document_names(&mut self) -> Vec<&mut Option<String>>;
}

/// Leaves the titles and file names of linked documents out of `records` unless `member` sees them
/// ([`Member::sees_document_names`], [`NamesDocuments::APPROVAL_OPENS`]). The link itself stays, so the record still says it has one.
pub fn names_as_seen_by<'a, T: NamesDocuments + 'a>(
    member: &Member,
    records: impl IntoIterator<Item = &'a mut T>,
) {
    if member.sees_document_names() || (T::APPROVAL_OPENS && member.has_approval()) {
        return;
    }
    for record in records {
        for name in record.document_names() {
            *name = None;
        }
    }
}
