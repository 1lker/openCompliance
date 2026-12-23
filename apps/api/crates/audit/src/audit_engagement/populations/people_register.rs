//! People who joined or left during the period, from the People register. The register is kept
//! by hand or imported, so the product cannot show it is complete: these populations are
//! recorded as unverified, never as complete.

use chrono::{DateTime, NaiveDate, NaiveTime, Utc};
use serde_json::json;
use sqlx::PgConnection;

use super::{Built, NewRow, PopulationCompleteness, PopulationKind};
use crate::{AppError, errors};

pub(super) async fn build(
    connection: &mut PgConnection,
    workspace: &str,
    kind: PopulationKind,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Result<Built, AppError> {
    let (column, rule) = match kind {
        PopulationKind::PeopleLeft => (
            "left_on",
            "Every person in the People register whose last day falls in the period.",
        ),
        _ => (
            "joined_on",
            "Every person in the People register whose first day falls in the period.",
        ),
    };
    // A reviewer is the outside auditor: signing in put them in the register, not joining the company.
    // Dates are whole UTC days: a day belongs to the period when it starts inside it.
    let rows = sqlx::query_as::<_, (i64, String, Option<String>, NaiveDate)>(sqlx::AssertSqlSafe(
        format!(
            "SELECT id, display_name, department, {column}
             FROM policy_directory_people person
             WHERE workspace_id = $1 AND {column} IS NOT NULL
               AND NOT EXISTS (
                   SELECT 1 FROM workspace_members member
                   WHERE (member.workspace_id, member.member_id)
                       = (person.workspace_id, person.member_id)
                     AND member.role = 'reviewer')
               AND {column}::timestamp AT TIME ZONE 'UTC' >= $2
               AND {column}::timestamp AT TIME ZONE 'UTC' < $3
             ORDER BY {column}, id"
        ),
    ))
    .bind(workspace)
    .bind(from)
    .bind(until)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .map(|(id, name, department, day)| NewRow {
        item_key: format!("person:{id}"),
        label: name.chars().take(300).collect(),
        occurred_at: day.and_time(NaiveTime::MIN).and_utc(),
        facts: json!({
            "personId": id.to_string(),
            "department": department,
            "date": day,
        }),
    })
    .collect();
    Ok(Built {
        until,
        source_key: "people_register".to_owned(),
        source_label: "People register".to_owned(),
        rule: rule.to_owned(),
        rows,
        completeness: PopulationCompleteness::Unverified,
        gaps: Vec::new(),
    })
}
