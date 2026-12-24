//! The people list a workspace keeps by hand, as what its people tests judge by when it has no HR
//! system and no directory as its source of people.
//!
//! Nothing outside the app vouches for such a list, so a member does: they confirm, with a reason,
//! that it holds everyone who works here and everyone who left. The confirmation ends by itself
//! after [`CONFIRMED_DAYS`] days, can be withdrawn before, and is not read while the workspace has
//! a source of people. Without one in force the tests have no people list, as before.

use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_core::people::{NamesPeople, PersonRef, person_sql};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, types::Json};
use utoipa::ToSchema;

use crate::{
    connector_contract::Provider,
    hr_roster::{Person, Recorded, Roster, Status},
};

/// How long a confirmation holds.
pub const CONFIRMED_DAYS: i32 = 90;

/// The provider a result names for this list: the app's own people records.
pub const PROVIDER: Provider = Provider::PeopleJoins;

/// What a result calls this list. [`used_by_check`] finds the results that name it.
pub const SOURCE_NAME: &str = "People (kept by hand)";

/// One confirmation of the list, in force or not.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PeopleListConfirmation)]
pub struct Confirmation {
    pub id: i64,
    pub reason: String,
    pub confirmed_by: PersonRef,
    pub confirmed_at: DateTime<Utc>,
    /// When it ends by itself.
    pub ends_at: DateTime<Utc>,
    #[schema(required = true)]
    pub withdrawn_by: Option<PersonRef>,
    #[schema(required = true)]
    pub withdrawn_at: Option<DateTime<Utc>>,
}

impl NamesPeople for Confirmation {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        std::iter::once(&mut self.confirmed_by)
            .chain(self.withdrawn_by.as_mut())
            .collect()
    }
}

impl Confirmation {
    /// Whether the tests could judge by the list at `moment` on the strength of this confirmation.
    pub fn in_force_at(&self, moment: DateTime<Utc>) -> bool {
        self.confirmed_at <= moment
            && moment < self.ends_at
            && self.withdrawn_at.is_none_or(|withdrawn| moment < withdrawn)
    }
}

#[derive(FromRow)]
struct ConfirmationRow {
    id: i64,
    reason: String,
    confirmed_by: Json<PersonRef>,
    confirmed_at: DateTime<Utc>,
    ends_at: DateTime<Utc>,
    withdrawn_by: Option<Json<PersonRef>>,
    withdrawn_at: Option<DateTime<Utc>>,
}

/// Every confirmation of the workspace's list, newest first.
pub async fn confirmations(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<Confirmation>, sqlx::Error> {
    let rows: Vec<ConfirmationRow> = sqlx::query_as(concat!(
        "SELECT id, reason, confirmed_at, ends_at, withdrawn_at, ",
        person_sql!("$1", "confirmed_by_member_id"),
        " AS confirmed_by, ",
        person_sql!("$1", "withdrawn_by_member_id"),
        " AS withdrawn_by
         FROM people_list_confirmations WHERE workspace_id = $1 ORDER BY id DESC"
    ))
    .bind(workspace)
    .fetch_all(connection)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| Confirmation {
            id: row.id,
            reason: row.reason,
            confirmed_by: row.confirmed_by.0,
            confirmed_at: row.confirmed_at,
            ends_at: row.ends_at,
            withdrawn_by: row.withdrawn_by.map(|person| person.0),
            withdrawn_at: row.withdrawn_at,
        })
        .collect())
}

/// Confirms the list for [`CONFIRMED_DAYS`] days. It replaces the confirmation before it.
pub async fn confirm(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    reason: &str,
) -> Result<(), sqlx::Error> {
    withdraw(&mut *connection, workspace, member).await?;
    sqlx::query(
        "INSERT INTO people_list_confirmations
             (workspace_id, reason, confirmed_by_member_id, ends_at)
         VALUES ($1, $2, $3, statement_timestamp() + make_interval(days => $4))",
    )
    .bind(workspace)
    .bind(reason)
    .bind(member)
    .bind(CONFIRMED_DAYS)
    .execute(connection)
    .await?;
    Ok(())
}

/// Ends the confirmation in force. Returns false when there is none.
pub async fn withdraw(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE people_list_confirmations
         SET withdrawn_by_member_id = $2, withdrawn_at = statement_timestamp()
         WHERE workspace_id = $1 AND withdrawn_at IS NULL AND ends_at > statement_timestamp()",
    )
    .bind(workspace)
    .bind(member)
    .execute(connection)
    .await?
    .rows_affected()
        > 0)
}

/// Whether a result judged by this list: it names the list in what it observed, or saved it as the
/// source of its people. The app's own people tests save [`PROVIDER`] with every list they read,
/// so only the name tells there.
pub async fn used_by_check(
    connection: &mut PgConnection,
    workspace: &str,
    check_id: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM observations
             WHERE workspace_id = $1 AND check_id = $2
               AND (strpos(detail, $3) > 0 OR strpos(source, $3) > 0))
         OR EXISTS (
             SELECT 1 FROM connector_check_records
             WHERE workspace_id = $1 AND check_id = $2 AND provider <> $4
               AND strpos(record::text, '\"' || $4 || '\"') > 0)",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(SOURCE_NAME)
    .bind(PROVIDER.as_str())
    .fetch_one(connection)
    .await
}

#[derive(FromRow)]
struct ListedPerson {
    id: i64,
    email: Option<String>,
    department: Option<String>,
    active: bool,
    joined_on: Option<NaiveDate>,
    left_on: Option<NaiveDate>,
    started: bool,
}

/// The list as it is now, while a confirmation of it is in force. An entry whose details were
/// erased names nobody and is left out.
pub(crate) async fn confirmed_roster(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Recorded>, sqlx::Error> {
    let read_at: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT statement_timestamp() FROM people_list_confirmations
         WHERE workspace_id = $1 AND withdrawn_at IS NULL AND ends_at > statement_timestamp()
         LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(&mut *connection)
    .await?;
    let Some(as_of) = read_at else {
        return Ok(None);
    };
    let people: Vec<ListedPerson> = sqlx::query_as(
        "SELECT id, email, department, active, left_on,
                CASE WHEN joined_on_known THEN joined_on END AS joined_on,
                NOT joined_on_known OR joined_on <= (statement_timestamp() AT TIME ZONE 'UTC')::date
                    AS started
         FROM policy_directory_people
         WHERE workspace_id = $1 AND details_erased_at IS NULL
         ORDER BY id",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await?;
    Ok(Some(Recorded {
        provider: PROVIDER,
        roster: Roster {
            as_of,
            complete: true,
            people: people.into_iter().map(person).collect(),
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    }))
}

fn person(listed: ListedPerson) -> Person {
    let (status, source_status) = if !listed.active {
        (Status::Leaver, "Left")
    } else if listed.started {
        (Status::Active, "Works here")
    } else {
        (Status::NotStarted, "Not started")
    };
    Person {
        id: listed.id.to_string(),
        status,
        source_status: source_status.to_owned(),
        start_date: listed.joined_on,
        end_date: listed.left_on,
        work_email: listed.email,
        manager_id: None,
        department: listed.department,
        title: None,
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    }
}
