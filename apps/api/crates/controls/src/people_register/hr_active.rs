//! Leavers whom the HR system lists as active. A sync never opens a departure again, because an HR
//! system that lags behind says active for a while after somebody left. So whoever may undo the
//! departure is told, and decides.

use std::collections::{BTreeSet, HashMap};

use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_connectors::{
    connector_contract::Provider,
    hr_roster::{self, MatchKey, Person, Status, source_name},
};
use serde::Serialize;
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{AppError, errors};

/// What the HR system says about somebody the directory lists as a leaver.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HrListedActive {
    /// The HR systems that list them as active, by name.
    pub sources: Vec<String>,
    /// The HR systems that list them as left, by name: with one here, the systems disagree.
    pub left_sources: Vec<String>,
    /// The first day it states, when that is after their last day here: they came back. Null when it
    /// states none, and then it may only lag behind.
    #[schema(required = true)]
    pub since: Option<NaiveDate>,
    /// The first day it states, when that is still ahead: they are due to come back, and there is
    /// nothing to record until then. Null with `since`.
    #[schema(required = true)]
    pub starts_on: Option<NaiveDate>,
    /// When the HR system was read.
    pub read_at: DateTime<Utc>,
}

/// What the HR list says about the leavers of a workspace.
#[derive(Default)]
pub struct HrAnswer {
    /// By person, who is listed as active.
    pub active: HashMap<i64, HrListedActive>,
    /// When the list was read, when that is too long ago to compare it with the leavers.
    pub outdated_as_of: Option<DateTime<Utc>>,
}

/// What one HR system says about somebody.
struct Statement {
    provider: Provider,
    status: Status,
    start: Option<NaiveDate>,
    end: Option<NaiveDate>,
}

impl Statement {
    /// The first day it states, when that is after `left_on`: another start, also one still ahead.
    fn new_start(&self, left_on: NaiveDate) -> Option<NaiveDate> {
        self.start.filter(|day| *day > left_on)
    }

    /// Whether it lists them as working, not past a last day it states itself.
    fn is_active(&self, left_on: NaiveDate, today: NaiveDate) -> bool {
        let is_over = self.end.is_some_and(|day| {
            day < today && self.new_start(left_on).is_none_or(|start| day >= start)
        });
        self.status == Status::Active && !is_over
    }
}

fn statements(listed: &Person, only: Provider) -> Vec<Statement> {
    if listed.sources.is_empty() {
        return vec![Statement {
            provider: only,
            status: listed.status,
            start: listed.start_date,
            end: listed.end_date,
        }];
    }
    listed
        .sources
        .iter()
        .map(|source| Statement {
            provider: source.provider,
            status: source.status,
            start: source.start_date,
            end: source.end_date,
        })
        .collect()
}

#[derive(sqlx::FromRow)]
struct LeaverRow {
    id: i64,
    external_ref: Option<String>,
    email: Option<String>,
    left_on: NaiveDate,
}

fn provider_of(external_ref: &str) -> &str {
    external_ref
        .split_once(':')
        .map_or("", |(provider, _)| provider)
}

/// The leavers of `workspace`, or only `person`, whom the HR system lists as active in a complete and
/// recent list read after their last day. Nobody while an identity provider is the source of people.
///
/// Somebody is matched by the ID the HR system gave them. Only who has none from it is matched by
/// email, since an address can pass to somebody else, and never while somebody who works here has it.
pub async fn listed_active(
    connection: &mut PgConnection,
    workspace: &str,
    person: Option<i64>,
) -> Result<HrAnswer, AppError> {
    let leavers: Vec<LeaverRow> = sqlx::query_as(
        "SELECT person.id, person.external_ref, person.email, person.left_on
         FROM policy_directory_people person
         WHERE person.workspace_id = $1 AND NOT person.active AND person.left_on IS NOT NULL
           AND person.details_erased_at IS NULL AND ($2::bigint IS NULL OR person.id = $2)
           AND NOT EXISTS (
               SELECT 1 FROM policy_directory_people other
               WHERE other.workspace_id = person.workspace_id AND other.active
                 AND lower(btrim(other.email)) = lower(btrim(person.email)))",
    )
    .bind(workspace)
    .bind(person)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if leavers.is_empty() {
        return Ok(HrAnswer::default());
    }
    let now = Utc::now();
    let latest = hr_roster::latest_for_checks(connection, workspace, now)
        .await
        .map_err(errors::database_unavailable)?;
    let Some(recorded) = latest
        .single()
        .filter(|recorded| hr_roster::is_provider(recorded.provider))
    else {
        return Ok(HrAnswer::default());
    };
    if !recorded.roster.complete {
        return Ok(HrAnswer {
            outdated_as_of: recorded
                .roster
                .sources
                .iter()
                .filter(|source| source.outdated)
                .map(|source| source.as_of)
                .min(),
            ..HrAnswer::default()
        });
    }
    let refs = |listed: &Person| -> BTreeSet<String> {
        std::iter::once(listed.source_external_ref(recorded.provider))
            .chain(
                listed
                    .sources
                    .iter()
                    .map(|source| format!("{}:{}", source.provider.as_str(), source.person_id)),
            )
            .collect()
    };
    let mut by_ref: HashMap<String, &Person> = HashMap::new();
    for listed in &recorded.roster.people {
        by_ref.extend(refs(listed).into_iter().map(|key| (key, listed)));
    }
    let today = now.date_naive();
    let active = leavers
        .into_iter()
        .filter(|leaver| recorded.roster.as_of.date_naive() > leaver.left_on)
        .filter_map(|leaver| {
            let own_ref = leaver.external_ref.as_deref().unwrap_or_default();
            let listed = by_ref.get(own_ref).copied().or_else(|| {
                recorded
                    .roster
                    .find(MatchKey::WorkEmail, leaver.email.as_deref()?)
                    .filter(|listed| {
                        refs(listed)
                            .iter()
                            .all(|key| provider_of(key) != provider_of(own_ref))
                    })
            })?;
            let (active, left): (Vec<_>, Vec<_>) = statements(listed, recorded.provider)
                .into_iter()
                .partition(|said| said.is_active(leaver.left_on, today));
            (!active.is_empty()).then(|| {
                let names = |said: &[Statement]| {
                    said.iter()
                        .map(|said| source_name(said.provider).to_owned())
                        .collect()
                };
                let (begun, ahead): (Vec<_>, Vec<_>) = active
                    .iter()
                    .filter_map(|said| said.new_start(leaver.left_on))
                    .partition(|day| *day <= today);
                let since = begun.into_iter().max();
                let listed = HrListedActive {
                    since,
                    starts_on: ahead.into_iter().min().filter(|_| since.is_none()),
                    sources: names(&active),
                    left_sources: names(&left),
                    read_at: recorded.roster.as_of,
                };
                (leaver.id, listed)
            })
        })
        .collect();
    Ok(HrAnswer {
        active,
        outdated_as_of: None,
    })
}
