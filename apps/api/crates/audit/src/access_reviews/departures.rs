//! Marks the accounts of a review whose person has left or is about to. While the review is open the
//! mark is worked out on every read, so somebody who is reopened in the people
//! records loses it. A decision stores what its
//! decider could see, which is what the signed-off review shows. It proposes: all it stops is keeping the
//! access of somebody who left in one decision with other accounts.

use std::collections::HashMap;

use chrono::Utc;
use open_compliance_connectors::hr_roster::{self, MatchKey, Status};

use super::*;

/// Whether the person has left, or what the HR system's last day says about somebody it still calls
/// active: that it has passed, or that it is today or ahead.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum AccessReviewDepartureState {
    Left,
    LastDayPassed,
    Leaving,
}

/// What the people records say about the person an account belongs to.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessReviewDeparture {
    pub state: AccessReviewDepartureState,
    /// Their last day. Null for a viewer who may not read when people leave, or when the HR system
    /// names none.
    #[schema(required = true)]
    pub last_day: Option<NaiveDate>,
    /// The people records say that they left, but the HR system, read after their last day, still
    /// calls them active. False for a viewer who may not read the people records.
    pub hr_active: bool,
    /// Only the HR system says so, which only those who read the people records may know.
    #[serde(default, skip_serializing)]
    #[schema(ignore)]
    pub(super) hr_only: bool,
}

impl AccessReviewDeparture {
    /// What `member` may read of a mark that a decision stored, or none.
    pub(super) fn seen_by(mut self, member: &Member) -> Option<Self> {
        let reads_people = member.reads_people_records();
        if self.hr_only && !reads_people {
            return None;
        }
        self.hr_active &= reads_people;
        if !self.hr_only && !manages_program(member) {
            self.last_day = None;
        }
        Some(self)
    }

    /// Whether both say the same to who reads them.
    pub(super) fn reads_like(&self, other: &Self) -> bool {
        (self.state, self.last_day, self.hr_active)
            == (other.state, other.last_day, other.hr_active)
    }
}

#[derive(FromRow)]
struct Owner {
    account_id: String,
    email: Option<String>,
    left_on: Option<NaiveDate>,
    /// The first day, when somebody recorded it.
    joined_on: Option<NaiveDate>,
}

/// The departures of a review's accounts, as one viewer may know them.
#[derive(Default)]
pub(super) struct Departures {
    /// With the last day of everybody, also when the viewer may not read it.
    by_account: HashMap<String, AccessReviewDeparture>,
    /// Whether the viewer reads the day that the people records name.
    shows_days: bool,
    /// The workspace has a source of people, but its list is missing, incomplete or too old to say
    /// who left or is leaving. Only for a viewer who reads the people records.
    pub(super) unread: bool,
}

impl Departures {
    pub(super) fn of(&self, account_id: &str) -> Option<AccessReviewDeparture> {
        let mut departure = self.by_account.get(account_id)?.clone();
        if !self.shows_days && !departure.hr_only {
            departure.last_day = None;
        }
        Some(departure)
    }

    /// What a decision of this viewer on the account stores, with the day also when they may not read
    /// it.
    pub(super) fn to_store(&self, account_id: &str) -> Option<&AccessReviewDeparture> {
        self.by_account.get(account_id)
    }

    /// Whether the account's mark is `shown`, the one its reviewer read: a decision never says that
    /// they knew what they had not seen.
    pub(super) fn is_shown(&self, account_id: &str, shown: Option<&AccessReviewDeparture>) -> bool {
        match (self.of(account_id), shown) {
            (None, None) => true,
            (Some(now), Some(shown)) => now.reads_like(shown),
            _ => false,
        }
    }

    /// Whether the viewer sees that the account's person is gone. Somebody who is only leaving does
    /// not count: a refusal must not tell of a departure that is still planned.
    pub(super) fn gone(&self, account_id: &str) -> bool {
        self.by_account
            .get(account_id)
            .is_some_and(|departure| departure.state != AccessReviewDepartureState::Leaving)
    }
}

/// The departures that the decisions of the signed-off review `id` stored, for this viewer.
pub(super) async fn read_stored(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<Departures, sqlx::Error> {
    let rows: Vec<(
        String,
        AccessReviewDepartureState,
        Option<NaiveDate>,
        bool,
        bool,
    )> = sqlx::query_as(
        "SELECT id::text, departure_state, departure_last_day, departure_hr_only,
                departure_hr_active
         FROM access_review_accounts
         WHERE workspace_id = $1 AND review_id = $2 AND departure_state IS NOT NULL
           AND member_id IS DISTINCT FROM $3 AND $3 <> ALL(linked_members)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .fetch_all(connection)
    .await?;
    let by_account = rows
        .into_iter()
        .filter_map(|(account, state, last_day, hr_only, hr_active)| {
            let departure = AccessReviewDeparture {
                state,
                last_day,
                hr_active,
                hr_only,
            };
            Some((account, departure.seen_by(member)?))
        })
        .collect();
    Ok(Departures {
        by_account,
        shows_days: true,
        unread: false,
    })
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
     SELECT person.account_id::text AS account_id, person.email, person.left_on,
            CASE WHEN person.joined_on_known THEN person.joined_on END AS joined_on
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

/// Reads the departures of the open review `id`. The viewer's own accounts get none.
///
/// Every reviewer learns that somebody the people records list as a leaver left, because the
/// decision rests on it. The day is for those who read the leavers under People. A last day ahead and
/// what only the HR system says are for those who read the people records.
pub(super) async fn read(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<Departures, sqlx::Error> {
    let owners: Vec<Owner> = sqlx::query_as(OWNERS)
        .bind(&member.workspace_id)
        .bind(id)
        .bind(&member.member_id)
        .fetch_all(&mut *connection)
        .await?;
    if owners.is_empty() {
        return Ok(Departures::default());
    }
    let now = Utc::now();
    let today = now.date_naive();
    let latest = hr_roster::latest_for_checks(&mut *connection, &member.workspace_id, now).await?;
    let recorded = latest.single();
    let reads_people = member.reads_people_records();
    let unread = reads_people
        && match recorded {
            Some(recorded) => !recorded.roster.complete,
            None => !hr_roster::connected_hr_systems(connection, &member.workspace_id)
                .await?
                .is_empty(),
        };
    let by_account = owners
        .into_iter()
        .filter_map(|owner| {
            let listed = recorded.and_then(|recorded| {
                let email = owner.email.as_deref()?;
                recorded.roster.find(MatchKey::WorkEmail, email)
            });
            // Only somebody who reopens the person in People takes the mark off: an HR system that
            // lags behind says active for a while after somebody left.
            let hr_active = |left_on: NaiveDate| {
                reads_people
                    && recorded.is_some_and(|recorded| {
                        hr_roster::is_provider(recorded.provider)
                            && recorded.roster.as_of.date_naive() > left_on
                    })
                    && listed.is_some_and(|person| {
                        person.status == Status::Active
                            && person.end_date.is_none_or(|day| day >= today)
                    })
            };
            let departure = match owner.left_on {
                // A read of the people list records a last day ahead of time.
                Some(day) if day > today => reads_people.then_some(AccessReviewDeparture {
                    state: AccessReviewDepartureState::Leaving,
                    hr_active: false,
                    last_day: Some(day),
                    hr_only: true,
                }),
                Some(day) => Some(AccessReviewDeparture {
                    state: AccessReviewDepartureState::Left,
                    hr_active: hr_active(day),
                    last_day: Some(day),
                    hr_only: false,
                }),
                None if reads_people => listed.and_then(|person| by_hr(person, &owner, today)),
                None => None,
            };
            departure.map(|departure| (owner.account_id, departure))
        })
        .collect();
    Ok(Departures {
        by_account,
        shows_days: manages_program(member),
        unread,
    })
}

/// What the source of people says about somebody the people records list as working here.
fn by_hr(
    person: &hr_roster::Person,
    owner: &Owner,
    today: NaiveDate,
) -> Option<AccessReviewDeparture> {
    let last_day = person.end_date;
    // They started again after the last day the source still names.
    if last_day.is_some_and(|day| owner.joined_on.is_some_and(|joined| joined > day)) {
        return None;
    }
    let state = match (person.status, last_day) {
        (Status::Active | Status::Leaver, Some(day)) if day >= today => {
            AccessReviewDepartureState::Leaving
        }
        (Status::Leaver, _) => AccessReviewDepartureState::Left,
        (Status::Active, Some(_)) => AccessReviewDepartureState::LastDayPassed,
        _ => return None,
    };
    Some(AccessReviewDeparture {
        state,
        last_day,
        hr_active: false,
        hr_only: true,
    })
}
