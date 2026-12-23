//! Activity events of program records: scope entries, frameworks and people.

use crate::{
    access::Member,
    errors::{self, AppError},
};
use sqlx::PgConnection;

/// Records what happened to a scope entry; the event reads the entry's current name.
pub(crate) async fn scope_entry(
    connection: &mut PgConnection,
    member: &Member,
    kind: &'static str,
    entry_id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, scope_entry_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(entry_id)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// What one event says about a framework or a person, as it was at that moment.
pub(crate) struct ProgramRecord<'a> {
    pub(crate) kind: &'static str,
    pub(crate) id: i64,
    pub(crate) name: &'a str,
    pub(crate) previous: Option<&'a str>,
    pub(crate) current: Option<&'a str>,
}

pub(crate) async fn program_record(
    connection: &mut PgConnection,
    member: &Member,
    record: ProgramRecord<'_>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, program_record)
         VALUES ($1, $2, $3, jsonb_build_object(
             'id', $4::bigint::text, 'displayName', $5::text,
             'previousName', $6::text, 'currentName', $7::text))",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(record.kind)
    .bind(record.id)
    .bind(record.name)
    .bind(record.previous)
    .bind(record.current)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}
