//! The program responsibilities as an audit reads them: who held each one on the last day of a
//! period (or today, while the period runs) and every change of holder inside the period.
//!
//! Nothing is copied: `program_responsibility_changes` and the membership events only ever gain
//! rows, so what a period shows stops changing once the period has ended.

use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::ResponsibilityKey;
use crate::{
    AppError, errors,
    people::{NamesPeople, PersonRef, person_json},
};

/// The most holder changes one period lists, newest first.
const CHANGES_MAX: i64 = 500;

/// One responsibility as it stood on the period's reading day.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PeriodResponsibility {
    key: ResponsibilityKey,
    name: String,
    description: String,
    /// Who held it on the reading day; null when nobody did, also when the last holder had left
    /// the workspace.
    #[schema(required = true)]
    holder: Option<PersonRef>,
    /// When that holder took it.
    #[schema(required = true)]
    held_since: Option<DateTime<Utc>>,
}

/// One change of holder inside the period.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PeriodHolderChange {
    key: ResponsibilityKey,
    /// The responsibility's name when the holder changed.
    name: String,
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    holder: Option<PersonRef>,
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    previous_holder: Option<PersonRef>,
    changed_at: DateTime<Utc>,
}

/// The responsibilities for a period.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PeriodResponsibilities {
    period_from: NaiveDate,
    period_until: NaiveDate,
    /// The UTC day the holders are read on: the period's last day, or today while it runs.
    as_of: NaiveDate,
    /// Every responsibility, in the shipped order.
    responsibilities: Vec<PeriodResponsibility>,
    /// Holder changes from the period's first day through the reading day, newest first (at
    /// most 500).
    changes: Vec<PeriodHolderChange>,
}

impl NamesPeople for PeriodResponsibilities {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people: Vec<&mut PersonRef> = Vec::new();
        for responsibility in &mut self.responsibilities {
            people.extend(responsibility.holder.iter_mut());
        }
        for change in &mut self.changes {
            people.extend(change.holder.iter_mut());
            people.extend(change.previous_holder.iter_mut());
        }
        people
    }
}

#[derive(FromRow)]
struct StandingRow {
    responsibility: String,
    name: String,
    description: String,
    #[sqlx(json(nullable))]
    holder: Option<PersonRef>,
    held_since: Option<DateTime<Utc>>,
}

/// Who held each responsibility of workspace `$1`, step by step, through the UTC day `$2`: every
/// recorded change, and the days the recorded holder left the workspace or came back to it.
/// Leaving writes no change, so the holder can still hand their items over, but nobody holds a
/// responsibility after their access has ended.
const STEPS: &str = "changes AS (
        SELECT *, lead(changed_at) OVER (PARTITION BY responsibility ORDER BY revision) AS next_at
        FROM program_responsibility_changes
        WHERE workspace_id = $1
          AND changed_at < (($2::date + 1)::timestamp AT TIME ZONE 'UTC')
    ), membership AS (
        SELECT changes.*, event.id AS event_id, event.occurred_at,
               event.kind = 'access_revoked' AS gone,
               lag(event.kind = 'access_revoked', 1, false) OVER (
                   PARTITION BY changes.id ORDER BY event.occurred_at, event.id
               ) AS was_gone
        FROM changes
        JOIN access_events event
          ON event.workspace_id = $1 AND event.member_id = changes.holder_member_id
         AND event.kind IN ('access_revoked', 'member_added', 'access_issued')
         AND event.occurred_at > changes.changed_at
         AND (changes.next_at IS NULL OR event.occurred_at < changes.next_at)
         AND event.occurred_at < (($2::date + 1)::timestamp AT TIME ZONE 'UTC')
    ), moves AS (
        SELECT responsibility, name, description, holder_member_id, changed_at,
               0 AS source, id AS source_id
        FROM changes
        UNION ALL
        SELECT responsibility, name, description, CASE WHEN NOT gone THEN holder_member_id END,
               occurred_at, 1, event_id
        FROM membership WHERE gone <> was_gone
    ), steps AS (
        SELECT *, row_number() OVER history AS step,
               lag(holder_member_id) OVER history AS previous_holder_member_id
        FROM moves
        WINDOW history AS (PARTITION BY responsibility ORDER BY changed_at, source, source_id)
    )";

/// The responsibilities of `workspace` for the period `from..=until` (UTC days).
pub async fn read(
    connection: &mut PgConnection,
    workspace: &str,
    from: NaiveDate,
    until: NaiveDate,
) -> Result<PeriodResponsibilities, AppError> {
    let as_of: NaiveDate = sqlx::query_scalar(
        "SELECT LEAST($1::date, (statement_timestamp() AT TIME ZONE 'UTC')::date)",
    )
    .bind(until)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    // A holder holds from the step that gave them the responsibility: the first step after the
    // last one that named somebody else or nobody.
    let standing = sqlx::query_as::<_, StandingRow>(sqlx::AssertSqlSafe(format!(
        "WITH {STEPS}, latest AS (
             SELECT DISTINCT ON (responsibility) * FROM steps
             ORDER BY responsibility, step DESC
         )
         SELECT latest.responsibility, latest.name, latest.description, {holder} AS holder,
                CASE WHEN latest.holder_member_id IS NOT NULL THEN (
                    SELECT min(held.changed_at) FROM steps held
                    WHERE held.responsibility = latest.responsibility
                      AND held.step > COALESCE((
                          SELECT max(other.step) FROM steps other
                          WHERE other.responsibility = latest.responsibility
                            AND other.holder_member_id IS DISTINCT FROM latest.holder_member_id
                      ), 0)
                ) END AS held_since
         FROM latest",
        holder = person_json("$1", "latest.holder_member_id"),
    )))
    .bind(workspace)
    .bind(as_of)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let changes = sqlx::query_as::<_, PeriodHolderChange>(sqlx::AssertSqlSafe(format!(
        "WITH {STEPS}
         SELECT change.responsibility AS key, change.name, {holder} AS holder,
                {previous} AS previous_holder, change.changed_at
         FROM steps change
         WHERE change.holder_member_id IS DISTINCT FROM change.previous_holder_member_id
           AND change.changed_at >= ($3::date::timestamp AT TIME ZONE 'UTC')
         ORDER BY change.changed_at DESC, change.responsibility, change.step DESC
         LIMIT {CHANGES_MAX}",
        holder = person_json("$1", "change.holder_member_id"),
        previous = person_json("$1", "change.previous_holder_member_id"),
    )))
    .bind(workspace)
    .bind(as_of)
    .bind(from)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut standing: Vec<(ResponsibilityKey, StandingRow)> = standing
        .into_iter()
        .filter_map(|row| Some((ResponsibilityKey::parse(&row.responsibility)?, row)))
        .collect();
    let responsibilities = ResponsibilityKey::ALL
        .into_iter()
        .map(|key| {
            match standing
                .iter()
                .position(|(held, _)| *held == key)
                .map(|index| standing.swap_remove(index).1)
            {
                Some(row) => PeriodResponsibility {
                    key,
                    name: row.name,
                    description: row.description,
                    holder: row.holder,
                    held_since: row.held_since,
                },
                None => PeriodResponsibility {
                    key,
                    name: key.default_name().to_owned(),
                    description: key.default_description().to_owned(),
                    holder: None,
                    held_since: None,
                },
            }
        })
        .collect();
    Ok(PeriodResponsibilities {
        period_from: from,
        period_until: until,
        as_of,
        responsibilities,
        changes,
    })
}
