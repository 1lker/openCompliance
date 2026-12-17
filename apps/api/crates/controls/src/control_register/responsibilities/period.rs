//! The program responsibilities as an audit reads them: who held each one on the last day of a
//! period (or today, while the period runs) and every change of holder inside the period.
//!
//! Nothing is copied: `program_responsibility_changes` only ever gains rows, so what a period
//! shows stops changing once the period has ended.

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
    /// Who held it on the reading day; null when nobody did.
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
    // A holder holds from the change that gave them the responsibility: the first change after
    // the last one that named somebody else.
    let standing = sqlx::query_as::<_, StandingRow>(sqlx::AssertSqlSafe(format!(
        "WITH seen AS (
             SELECT * FROM program_responsibility_changes
             WHERE workspace_id = $1
               AND changed_at < (($2::date + 1)::timestamp AT TIME ZONE 'UTC')
         ), latest AS (
             SELECT DISTINCT ON (responsibility) * FROM seen
             ORDER BY responsibility, revision DESC
         )
         SELECT latest.responsibility, latest.name, latest.description, {holder} AS holder,
                CASE WHEN latest.holder_member_id IS NOT NULL THEN (
                    SELECT min(held.changed_at) FROM seen held
                    WHERE held.responsibility = latest.responsibility
                      AND held.revision > COALESCE((
                          SELECT max(other.revision) FROM seen other
                          WHERE other.responsibility = latest.responsibility
                            AND other.holder_member_id IS DISTINCT FROM latest.holder_member_id
                      ), 0)
                ) END AS held_since
         FROM latest",
        holder = person_json("latest.workspace_id", "latest.holder_member_id"),
    )))
    .bind(workspace)
    .bind(as_of)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let changes = sqlx::query_as::<_, PeriodHolderChange>(sqlx::AssertSqlSafe(format!(
        "SELECT change.responsibility AS key, change.name, {holder} AS holder,
                {previous} AS previous_holder, change.changed_at
         FROM program_responsibility_changes change
         WHERE change.workspace_id = $1
           AND change.holder_member_id IS DISTINCT FROM change.previous_holder_member_id
           AND change.changed_at >= ($2::date::timestamp AT TIME ZONE 'UTC')
           AND change.changed_at < (($3::date + 1)::timestamp AT TIME ZONE 'UTC')
         ORDER BY change.changed_at DESC, change.id DESC
         LIMIT {CHANGES_MAX}",
        holder = person_json("change.workspace_id", "change.holder_member_id"),
        previous = person_json("change.workspace_id", "change.previous_holder_member_id"),
    )))
    .bind(workspace)
    .bind(from)
    .bind(as_of)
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
