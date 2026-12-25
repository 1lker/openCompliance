//! Marks the accounts of an open review whose person has left or is about to. The mark is worked
//! out on every read, so somebody who came back loses it, and it decides nothing.

use std::collections::HashMap;

use chrono::Utc;
use open_compliance_connectors::hr_roster::{self, MatchKey, Status};

use super::*;

/// Whether the person has left or still works here with a last day ahead.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessReviewDepartureState {
    Left,
    Leaving,
}

/// What the people records say about the person an account belongs to.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessReviewDeparture {
    pub state: AccessReviewDepartureState,
    /// Their last day. Null for a viewer who may not read when people leave.
    #[schema(required = true)]
    pub last_day: Option<NaiveDate>,
}

#[derive(FromRow)]
struct Owner {
    account_id: String,
    email: Option<String>,
    left_on: Option<NaiveDate>,
}

/// The one person each account belongs to, by the rule of the accounts under People: somebody who
/// works here comes before people who left, and an account of more than one person is nobody's.
/// A leaver also owns none that may be somebody else's by now: one of another member who still
/// belongs to the workspace, or one under an address the source of people lists for a newer account.
const OWNERS: &str = "WITH accounts AS (
         SELECT id, array_append(linked_members, member_id) AS members,
                ARRAY[lower(btrim(email)), lower(btrim(account))] AS names
         FROM access_review_accounts
         WHERE workspace_id = $1 AND review_id = $2
           AND service_account_id IS NULL AND removed_on IS NULL
           AND member_id IS DISTINCT FROM $3 AND $3 <> ALL(linked_members)
     ), matches AS (
         SELECT account.id AS account_id, account.members, person.*
         FROM accounts account
         JOIN policy_directory_people person
           ON person.workspace_id = $1 AND person.details_erased_at IS NULL
          AND (person.member_id = ANY(account.members)
               OR lower(btrim(person.email)) = ANY(account.names))
     ), owners AS (
         SELECT account_id,
                CASE WHEN count(*) FILTER (WHERE active) = 1 THEN min(id) FILTER (WHERE active)
                     WHEN count(*) = 1 THEN min(id) END AS person_id
         FROM matches GROUP BY account_id
     )
     SELECT person.account_id::text AS account_id, person.email, person.left_on
     FROM owners
     JOIN matches person ON (person.account_id, person.id) = (owners.account_id, owners.person_id)
     WHERE person.active
        OR (NOT EXISTS (
                SELECT 1 FROM workspace_members present
                WHERE present.workspace_id = $1 AND present.member_id = ANY(person.members)
                  AND present.member_id IS DISTINCT FROM person.member_id)
            AND NOT EXISTS (
                SELECT 1 FROM people_source_accounts listed
                WHERE listed.workspace_id = $1 AND lower(listed.email) = lower(btrim(person.email))
                  AND listed.state IN ('active', 'not_started')
                  AND (listed.created_on > person.left_on
                       OR (starts_with(person.external_ref, listed.provider || ':')
                           AND person.external_ref <> listed.provider || ':' || listed.account_id))
                  AND (SELECT decision.decision FROM people_source_decisions decision
                       WHERE (decision.workspace_id, decision.provider, decision.account_id)
                             = ($1, listed.provider, listed.account_id)
                       ORDER BY decision.id DESC LIMIT 1) IS DISTINCT FROM 'left'))";

/// Sets the departure of each account of the open review `id`. The viewer's own accounts get none.
///
/// Every reviewer learns that somebody left, because the decision rests on it. The day is for those
/// who read the leavers under People, and a last day ahead only for those who read the people
/// records it comes from.
pub(super) async fn mark(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    accounts: &mut [AccessReviewAccount],
) -> Result<(), sqlx::Error> {
    let owners: HashMap<String, Owner> = sqlx::query_as::<_, Owner>(OWNERS)
        .bind(&member.workspace_id)
        .bind(id)
        .bind(&member.member_id)
        .fetch_all(&mut *connection)
        .await?
        .into_iter()
        .map(|owner| (owner.account_id.clone(), owner))
        .collect();
    let now = Utc::now();
    let today = now.date_naive();
    let recorded = if member.reads_people_records() && !owners.is_empty() {
        hr_roster::latest_for_checks(connection, &member.workspace_id, now).await?
    } else {
        hr_roster::Latest::None
    };
    let roster = recorded.single().map(|recorded| &recorded.roster);
    let planned = |owner: &Owner| {
        let person = roster?.find(MatchKey::WorkEmail, owner.email.as_deref()?)?;
        person
            .end_date
            .filter(|day| person.status == Status::Active && *day >= today)
    };
    for account in accounts {
        account.departure = owners
            .get(&account.id)
            .and_then(|owner| match owner.left_on {
                Some(day) if day <= today => Some(AccessReviewDeparture {
                    state: AccessReviewDepartureState::Left,
                    last_day: manages_program(member).then_some(day),
                }),
                Some(_) => None,
                None => planned(owner).map(|day| AccessReviewDeparture {
                    state: AccessReviewDepartureState::Leaving,
                    last_day: Some(day),
                }),
            });
    }
    Ok(())
}
