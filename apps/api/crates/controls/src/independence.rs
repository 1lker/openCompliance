//! Attribute work to the service, but count its original issuer as the same
//! person for review, even after rotation or the issuer's departure.
use crate::{AppError, access::Member, errors};
use sqlx::PgConnection;

/// All arguments are internal SQL expressions. A missing service identity
/// cannot establish independence.
pub(crate) fn predicate(workspace: &str, actor: &str, reviewer: &str) -> String {
    format!(
        "({actor} <> {reviewer} AND ({actor} NOT LIKE 'service:%' OR EXISTS (
            SELECT 1 FROM api_tokens issuer
            WHERE issuer.workspace_id={workspace} AND issuer.id=issuer.service_account_id
              AND 'service:' || issuer.id={actor} AND issuer.created_by_member_id<>{reviewer}
        )))"
    )
}

pub(crate) async fn independent(
    conn: &mut PgConnection,
    actor: &str,
    reviewer: &Member,
) -> Result<bool, AppError> {
    if !actor.starts_with("service:") {
        return Ok(actor != reviewer.member_id);
    }
    let check = predicate("$1::text", "$2::text", "$3::text");
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {check}")))
        .bind(&reviewer.workspace_id)
        .bind(actor)
        .bind(&reviewer.member_id)
        .fetch_one(conn)
        .await
        .map_err(errors::database_unavailable)
}
