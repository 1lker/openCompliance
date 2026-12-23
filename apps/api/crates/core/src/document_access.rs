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
