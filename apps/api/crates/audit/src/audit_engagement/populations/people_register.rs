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
    // Signing in puts every member in the register. For a reviewer whom the register knows from nothing
    // else that says that the outside auditor got an account, not that somebody joined. Anything the
    // workspace recorded about them (a roster or directory entry, a department, a manager) keeps them
    // in: they may be an employee who audits internally.
    // Dates are whole UTC days: a day belongs to the period when it starts inside it.
    let people = sqlx::query_as::<_, (i64, String, Option<String>, NaiveDate, bool)>(
        sqlx::AssertSqlSafe(format!(
            "SELECT person.id, person.display_name, person.department, person.{column},
                    person.external_ref IS NULL AND person.department IS NULL
                    AND person.manager_id IS NULL
                    AND EXISTS (
                        SELECT 1 FROM workspace_members member
                        WHERE (member.workspace_id, member.member_id)
                            = (person.workspace_id, person.member_id)
                          AND member.role = 'reviewer')
                    AND NOT EXISTS (
                        SELECT 1 FROM scim_users provisioned
                        WHERE (provisioned.workspace_id, provisioned.member_id)
                            = (person.workspace_id, person.member_id))
             FROM policy_directory_people person
             WHERE person.workspace_id = $1 AND person.{column} IS NOT NULL
               AND person.{column}::timestamp AT TIME ZONE 'UTC' >= $2
               AND person.{column}::timestamp AT TIME ZONE 'UTC' < $3
             ORDER BY person.{column}, person.id"
        )),
    )
    .bind(workspace)
    .bind(from)
    .bind(until)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let found = people.len();
    let rows: Vec<NewRow> = people
        .into_iter()
        .filter(|(.., is_only_a_reviewer_account)| !is_only_a_reviewer_account)
        .map(|(id, name, department, day, _)| NewRow {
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
    let left_out = found - rows.len();
    Ok(Built {
        until,
        source_key: "people_register".to_owned(),
        source_label: "People register".to_owned(),
        rule: format!(
            "{rule} Reviewer accounts about whom the register holds nothing but the sign-in are left \
             out: {left_out} in this period."
        ),
        rows,
        completeness: PopulationCompleteness::Unverified,
        gaps: Vec::new(),
    })
}
