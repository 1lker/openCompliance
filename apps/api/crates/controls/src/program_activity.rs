//! Activity events of program records: scope entries, frameworks, people and the leaver deadline.

use crate::{
    access::Member,
    errors::{self, AppError},
};
use serde::Serialize;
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

/// What one event says about a framework, by its name at that moment, about a person, by IDs
/// only: the reader names people from the register, where a name is corrected and erased, or about a
/// setting, by its values.
#[derive(Serialize)]
#[serde(untagged, rename_all_fields = "camelCase")]
pub(crate) enum ProgramRecord<'a> {
    Framework {
        id: String,
        display_name: &'a str,
    },
    /// A record named as it was at that moment, such as one of the workspace's own lists.
    Named {
        id: String,
        display_name: &'a str,
    },
    Person {
        id: String,
        /// Their manager before and after the change; both absent when it is about nothing else.
        previous_id: Option<String>,
        current_id: Option<String>,
    },
    Setting {
        id: &'static str,
        previous_name: String,
        current_name: String,
    },
}

impl<'a> ProgramRecord<'a> {
    pub(crate) fn named(id: i64, display_name: &'a str) -> Self {
        Self::Named {
            id: id.to_string(),
            display_name,
        }
    }

    pub(crate) fn person(id: i64) -> Self {
        Self::Person {
            id: id.to_string(),
            previous_id: None,
            current_id: None,
        }
    }
}

pub(crate) async fn program_record(
    connection: &mut PgConnection,
    member: &Member,
    kind: &'static str,
    record: ProgramRecord<'_>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, program_record)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(sqlx::types::Json(record))
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}
