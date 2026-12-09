//! The people roster of an HR system, in one shape for every HR connector and every test that
//! joins people with identity providers, devices, training or background checks.
//!
//! A roster read in part is never a roster: [`Roster::complete`] is false whenever a listing
//! stopped early or a field could not be read, and a test that reads such a roster records
//! insufficient evidence instead of deciding on the people it happened to see.
//!
//! Each HR connector records the roster of every run with [`record`], and a test of another
//! connector reads it with [`latest`], so it never reads an HR system directly and any later HR
//! connector serves it.

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, types::Json};
use utoipa::ToSchema;

use crate::connector_contract::Provider;

/// Where a person stands in the HR system, as each system's own status maps to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = HrPersonStatus)]
pub enum Status {
    /// Employed and working.
    Active,
    /// Hired or accepted, not yet started.
    NotStarted,
    /// Employment ended.
    Leaver,
    /// A status the connector does not map; the person counts as neither active nor a leaver.
    Other,
}

/// One person of the roster. No personal email, address, birth date or pay is read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = HrPerson)]
pub struct Person {
    /// The HR system's own ID of the person.
    pub id: String,
    pub status: Status,
    /// The status exactly as the HR system named it.
    pub source_status: String,
    #[schema(required = true)]
    pub start_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub end_date: Option<NaiveDate>,
    #[schema(required = true)]
    pub work_email: Option<String>,
    /// The HR system's ID of the person's manager.
    #[schema(required = true)]
    pub manager_id: Option<String>,
    #[schema(required = true)]
    pub department: Option<String>,
    #[schema(required = true)]
    pub title: Option<String>,
}

/// The field a people test joins another source's records to the roster by. The research names
/// it `matchKey` and states no default, so a join with no key chosen stays undecided.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = HrMatchKey)]
pub enum MatchKey {
    /// The person's work email, compared without regard to case.
    WorkEmail,
    /// The HR system's own ID of the person.
    PersonId,
}

impl Person {
    /// The value a join compares for this person, or `None` when the person has none.
    pub fn key(&self, key: MatchKey) -> Option<String> {
        match key {
            MatchKey::WorkEmail => self
                .work_email
                .as_deref()
                .map(str::trim)
                .filter(|email| !email.is_empty())
                .map(str::to_ascii_lowercase),
            MatchKey::PersonId => Some(self.id.clone()),
        }
    }
}

/// Every person of one HR system as one run read them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = HrRoster)]
pub struct Roster {
    pub as_of: DateTime<Utc>,
    /// Whether every person and every field the roster holds was read in full.
    pub complete: bool,
    pub people: Vec<Person>,
}

/// The people who joined or left in a period, with the dates the HR system holds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = HrJoinersAndLeavers)]
pub struct JoinersAndLeavers {
    /// People whose start date falls in the period, earliest first.
    pub joiners: Vec<Person>,
    /// People whose end date falls in the period, earliest first.
    pub leavers: Vec<Person>,
}

impl Roster {
    /// The joiners and leavers from `from` to `to`, both days included. `None` when the roster
    /// was not read in full: a partial list would leave people out of the auditor's sample.
    pub fn joiners_and_leavers(&self, from: NaiveDate, to: NaiveDate) -> Option<JoinersAndLeavers> {
        if !self.complete {
            return None;
        }
        let within = |day: Option<NaiveDate>| day.is_some_and(|day| from <= day && day <= to);
        let mut joiners: Vec<Person> = self
            .people
            .iter()
            .filter(|person| within(person.start_date))
            .cloned()
            .collect();
        let mut leavers: Vec<Person> = self
            .people
            .iter()
            .filter(|person| within(person.end_date))
            .cloned()
            .collect();
        joiners.sort_by(|a, b| (a.start_date, &a.id).cmp(&(b.start_date, &b.id)));
        leavers.sort_by(|a, b| (a.end_date, &a.id).cmp(&(b.end_date, &b.id)));
        Some(JoinersAndLeavers { joiners, leavers })
    }

    /// The person whose `key` matches `value`. `None` when the roster was not read in full,
    /// when nobody matches or when more than one person does: a partial roster or an ambiguous
    /// match decides nothing.
    pub fn find(&self, key: MatchKey, value: &str) -> Option<&Person> {
        if !self.complete {
            return None;
        }
        let value = match key {
            MatchKey::WorkEmail => value.trim().to_ascii_lowercase(),
            MatchKey::PersonId => value.to_owned(),
        };
        let mut matches = self
            .people
            .iter()
            .filter(|person| person.key(key).as_deref() == Some(value.as_str()));
        let first = matches.next()?;
        matches.next().is_none().then_some(first)
    }
}

/// A roster an HR connector recorded, and the connector that read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recorded {
    pub provider: Provider,
    pub roster: Roster,
}

/// Records `roster` as the latest one `provider` read for `workspace`, in the caller's
/// transaction. It replaces an earlier one, also when it was read in part, since the HR system's
/// people are then not known; it never replaces a roster read later.
pub async fn record(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    roster: &Roster,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (workspace_id, provider) DO UPDATE
         SET as_of = EXCLUDED.as_of, complete = EXCLUDED.complete, roster = EXCLUDED.roster
         WHERE hr_rosters.as_of <= EXCLUDED.as_of",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(roster.as_of)
    .bind(roster.complete)
    .bind(Json(roster))
    .execute(connection)
    .await?;
    Ok(())
}

/// The roster the people tests of `workspace` read: the one an active HR connector read last,
/// skipping any HR provider disconnected in `connector_inventory`. `None` before any active HR
/// connector recorded one.
pub async fn latest(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Recorded>, sqlx::Error> {
    let row = sqlx::query_as::<_, (String, Json<Roster>)>(
        "SELECT provider, roster
         FROM hr_rosters
         WHERE workspace_id = $1
           AND NOT EXISTS (
               SELECT 1
               FROM connector_inventory ci
               WHERE ci.workspace_id = hr_rosters.workspace_id
                 AND ci.provider = hr_rosters.provider
                 AND ci.disconnected_at IS NOT NULL
           )
         ORDER BY as_of DESC, provider
         LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?;
    row.map(|(provider, Json(roster))| {
        Provider::parse(&provider)
            .map(|provider| Recorded { provider, roster })
            .ok_or_else(|| sqlx::Error::Decode("unknown HR roster provider".into()))
    })
    .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn person(id: &str, start: Option<&str>, end: Option<&str>, email: Option<&str>) -> Person {
        Person {
            id: id.to_owned(),
            status: if end.is_some() {
                Status::Leaver
            } else {
                Status::Active
            },
            source_status: "ACTIVE".to_owned(),
            start_date: start.map(|day| day.parse().unwrap()),
            end_date: end.map(|day| day.parse().unwrap()),
            work_email: email.map(str::to_owned),
            manager_id: None,
            department: None,
            title: None,
        }
    }

    fn roster(complete: bool) -> Roster {
        Roster {
            as_of: Utc::now(),
            complete,
            people: vec![
                person(
                    "w2",
                    Some("2026-03-02"),
                    None,
                    Some("Ana@Northwind.example"),
                ),
                person(
                    "w1",
                    Some("2026-01-05"),
                    None,
                    Some("ben@northwind.example"),
                ),
                person(
                    "w3",
                    Some("2024-06-01"),
                    Some("2026-02-27"),
                    Some("cleo@northwind.example"),
                ),
                person("w4", Some("2025-12-31"), None, None),
            ],
        }
    }

    fn day(value: &str) -> NaiveDate {
        value.parse().unwrap()
    }

    #[test]
    fn joiners_and_leavers_are_the_people_whose_dates_fall_in_the_period() {
        let listed = roster(true)
            .joiners_and_leavers(day("2026-01-01"), day("2026-03-31"))
            .unwrap();
        let ids = |people: &[Person]| people.iter().map(|p| p.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&listed.joiners), ["w1", "w2"]);
        assert_eq!(ids(&listed.leavers), ["w3"]);
    }

    #[test]
    fn a_roster_not_read_in_full_lists_no_joiners_or_leavers() {
        assert_eq!(
            roster(false).joiners_and_leavers(day("2026-01-01"), day("2026-03-31")),
            None
        );
    }

    #[test]
    fn a_join_by_work_email_ignores_case_and_refuses_an_ambiguous_match() {
        let mut roster = roster(true);
        assert_eq!(
            roster
                .find(MatchKey::WorkEmail, "ana@northwind.example")
                .map(|p| p.id.as_str()),
            Some("w2")
        );
        assert_eq!(
            roster.find(MatchKey::WorkEmail, "nobody@northwind.example"),
            None
        );
        roster
            .people
            .push(person("w5", None, None, Some("ana@northwind.example")));
        assert_eq!(
            roster.find(MatchKey::WorkEmail, "ana@northwind.example"),
            None
        );
    }

    #[test]
    fn a_roster_not_read_in_full_matches_nobody() {
        assert_eq!(
            roster(false).find(MatchKey::WorkEmail, "ana@northwind.example"),
            None
        );
        assert_eq!(roster(false).find(MatchKey::PersonId, "w2"), None);
    }

    #[test]
    fn both_days_of_the_period_count_and_one_person_can_join_and_leave_in_it() {
        let mut roster = roster(true);
        roster.people.push(person(
            "w6",
            Some("2026-01-01"),
            Some("2026-03-31"),
            Some("fen@northwind.example"),
        ));
        let listed = roster
            .joiners_and_leavers(day("2026-01-01"), day("2026-03-31"))
            .unwrap();
        let ids = |people: &[Person]| people.iter().map(|p| p.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&listed.joiners), ["w6", "w1", "w2"]);
        assert_eq!(ids(&listed.leavers), ["w3", "w6"]);
        let one_day = roster
            .joiners_and_leavers(day("2026-03-02"), day("2026-03-02"))
            .unwrap();
        assert_eq!(ids(&one_day.joiners), ["w2"]);
    }
}
