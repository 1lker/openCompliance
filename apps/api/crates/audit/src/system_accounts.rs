//! The accounts people hold in the connected systems, on one list: whose each account is, whether
//! two-factor sign-in is on, how far its role reaches, and when its access ended. `schedule` reads
//! the systems every day through the connections an access review reads.
//!
//! What a system does not state stays unknown here: a missing second factor is never "off", a role
//! whose reach nobody states is never "usual", and an account that matches no single person of the
//! directory is nobody's. An account counts as closed only when a complete read no longer lists it.

use axum::{
    Json,
    extract::{Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_connectors::connector_inventory::accounts::READERS;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::{IntoParams, ToSchema};

use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    access_reviews::live::{Connections, Source},
    errors::{self, database_unavailable},
    limits::TITLE_MAX,
    new_hires::before_other_came_sql,
    validation,
};

pub mod history;
pub mod reach;
pub mod schedule;

use reach::RoleReach;

/// Accounts on one page.
const PAGE_SIZE: i64 = 50;

/// The last page the list answers for.
const PAGE_MAX: i64 = 100_000;

/// Whether an account still works.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum SystemAccountState {
    /// The system lists it and does not say that it is blocked.
    Open,
    /// The system lists it as an account that cannot sign in.
    Blocked,
    /// The last complete read no longer lists it, but does not show every role either: a group whose
    /// members are unknown, or a level above what is read, may still give access.
    Unlisted,
    /// The last complete read no longer lists it.
    Closed,
}

/// Which accounts the list shows. Every filter but `ended` leaves out accounts whose access ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SystemAccountFilter {
    #[default]
    Open,
    /// Still open although their person left.
    Left,
    /// Accounts whose role reaches far.
    HighAccess,
    /// The system says that two-factor sign-in is off.
    NoMfa,
    /// The system does not say whether two-factor sign-in is on.
    MfaUnknown,
    /// Accounts that match no single person of the directory.
    NoPerson,
    /// Blocked or closed.
    Ended,
}

impl SystemAccountFilter {
    fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Left => "left",
            Self::HighAccess => "high_access",
            Self::NoMfa => "no_mfa",
            Self::MfaUnknown => "mfa_unknown",
            Self::NoPerson => "no_person",
            Self::Ended => "ended",
        }
    }
}

/// The directory person an account belongs to.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SystemAccountPerson {
    pub id: String,
    pub display_name: String,
    #[schema(required = true)]
    pub email: Option<String>,
    /// The day they left; null while they work here.
    #[schema(required = true)]
    pub left_on: Option<NaiveDate>,
}

/// One account in one connected system.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SystemAccount {
    pub id: String,
    pub provider: String,
    /// The system's own ID of the account where it states one, which a review may have kept as its name.
    #[serde(skip)]
    pub account_key: String,
    /// What the system calls the account.
    pub account: String,
    #[schema(required = true)]
    pub display_name: Option<String>,
    #[schema(required = true)]
    pub email: Option<String>,
    /// Whose account it is; null when it matches nobody in the directory, or more than one person.
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    pub person: Option<SystemAccountPerson>,
    /// Whether it matches more than one person, so it is not said whose it is.
    pub several_people: bool,
    /// The roles and groups the system states; empty when it states none.
    pub roles: Vec<String>,
    pub reach: RoleReach,
    /// Whether two-factor sign-in is on; null when the system does not say.
    #[schema(required = true)]
    pub mfa: Option<bool>,
    #[schema(required = true)]
    pub last_activity: Option<DateTime<Utc>>,
    pub state: SystemAccountState,
    /// The first read that listed it, which says nothing about when it was created.
    pub first_listed_at: DateTime<Utc>,
    pub last_listed_at: DateTime<Utc>,
    /// The first read that found it blocked, or no longer listed. Null while it is open, and when it
    /// was already blocked at the first read, because nobody saw when that happened.
    #[schema(required = true)]
    pub ended_at: Option<DateTime<Utc>>,
    /// The latest entry of its history, which `readSystemAccountHistory` takes. Null when none is kept.
    #[schema(required = true)]
    pub history_id: Option<String>,
}

/// A connected system and how current its accounts are here.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SystemAccountSource {
    pub provider: String,
    /// When the shown accounts were read; null when none were read through this connection yet.
    #[schema(required = true)]
    pub read_at: Option<DateTime<Utc>>,
    /// Whether the latest attempt read nothing. The accounts shown are then those of `readAt`.
    pub failed: bool,
    /// Whether the shown accounts include a group or domain whose members the system does not name.
    pub members_unnamed: bool,
}

/// Counts over every account of the list, before any filter. All but `ended` leave out accounts
/// whose access ended.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SystemAccountSummary {
    pub open: i64,
    pub left: i64,
    pub high_access: i64,
    pub no_mfa: i64,
    pub mfa_unknown: i64,
    pub no_person: i64,
    pub ended: i64,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SystemAccountPage {
    pub access: Member,
    pub accounts: Vec<SystemAccount>,
    pub sources: Vec<SystemAccountSource>,
    pub summary: SystemAccountSummary,
    /// Accounts matching the filters.
    pub total: i64,
    pub page: i64,
    pub page_size: i64,
    /// The first read whose list is kept, from which `listPastSystemAccounts` has an answer.
    #[schema(required = true)]
    pub history_since: Option<DateTime<Utc>>,
}

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct SystemAccountQuery {
    /// Search an account, its name, email or roles, or its person's name or email.
    pub q: Option<String>,
    /// `open` (default), `left`, `high_access`, `no_mfa`, `mfa_unknown`, `no_person` or `ended`.
    #[param(inline)]
    pub show: Option<SystemAccountFilter>,
    /// Only the accounts of this connected system.
    pub provider: Option<String>,
    /// 1-based page of up to 50 accounts.
    pub page: Option<String>,
}

/// SQL: whether a `system_accounts` row (`account`) is a person's (`person`, of the directory), by
/// their workspace member or their email.
pub(crate) const PERSON_ACCOUNT: &str = "(person.member_id = ANY(account.linked_members)
     OR lower(btrim(person.email)) IN
         (lower(account.email), lower(COALESCE(account.user_name, account.account))))";

/// SQL: whether a `system_accounts` row (`account`) that matches `person`, whose details are erased,
/// may be `other`'s and so stays. One linked to `other` does, and one that is not known to have ended.
/// It `began` and `ended` at those times (expressions); an entry of its history (`account`) is judged
/// the same way.
pub(crate) fn of_other(began: &str, ended: &str) -> String {
    let others = PERSON_ACCOUNT.replace("person.", "other.");
    let before_other_came = before_other_came_sql(
        &format!("({began} AT TIME ZONE 'UTC')::date"),
        &format!("({ended} AT TIME ZONE 'UTC')::date"),
    );
    format!(
        "(other.active OR other.details_erased_at IS NULL) AND {others}
         AND ((other.member_id = ANY(account.linked_members)) IS TRUE OR NOT {before_other_came})"
    )
}

/// SQL: the person of each row of `connected` in workspace `$1`, as `owners`. A row is a person's by
/// their workspace member or their email. Someone who works here comes before people who left, and
/// when that leaves more than one person the row is nobody's.
const OWNERS: &str = "matches AS (
         SELECT account.id AS account_id, person.id, person.active
         FROM connected account
         CROSS JOIN LATERAL unnest(account.linked_members) AS linked(member_id)
         JOIN policy_directory_people person
           ON (person.workspace_id, person.member_id) = ($1, linked.member_id)
         WHERE person.details_erased_at IS NULL
         UNION
         SELECT account.id, person.id, person.active
         FROM connected account
         CROSS JOIN LATERAL (VALUES (lower(account.email)),
                 (lower(COALESCE(account.user_name, account.account)))) AS known(email)
         JOIN policy_directory_people person
           ON person.workspace_id = $1 AND lower(btrim(person.email)) = known.email
         WHERE person.details_erased_at IS NULL
     ), owners AS (
         SELECT account_id,
                CASE WHEN count(*) FILTER (WHERE active) = 1 THEN min(id) FILTER (WHERE active)
                     WHEN count(*) = 1 THEN min(id) END AS person_id
         FROM matches GROUP BY account_id";

/// SQL: the accounts of the systems connected now (`$2`, each with the scope in `$3`)
/// in workspace `$1`, each with its person.
///
/// `only` narrows the accounts (`account`) that are matched at all.
fn accounts_sql(only: &str) -> String {
    format!(
        "WITH connected AS (
         SELECT account.*, account.last_listed_at < source.read_at AS is_unlisted
         FROM unnest($2::text[], $3::text[]) AS shown(provider, scope)
         JOIN system_account_sources source
           ON (source.workspace_id, source.provider, source.scope)
              = ($1, shown.provider, shown.scope)
         JOIN system_accounts account
           ON (account.workspace_id, account.provider) = (source.workspace_id, source.provider)
             AND account.superseded_at IS NULL
         WHERE {only}
     ), {OWNERS}
     ), listed AS (
         SELECT account.*, person.id AS person_id, person.display_name AS person_name,
                person.email AS person_email, person.left_on,
                owners.account_id IS NOT NULL AND person.id IS NULL AS several_people,
                CASE WHEN account.closed_at IS NOT NULL THEN 'closed'
                     WHEN account.blocked THEN 'blocked'
                     WHEN account.is_unlisted THEN 'unlisted' ELSE 'open' END AS state
         FROM connected account
         LEFT JOIN owners ON owners.account_id = account.id
         LEFT JOIN policy_directory_people person
           ON (person.workspace_id, person.id) = ($1, owners.person_id)
     )"
    )
}

/// SQL: a `SystemAccount` from each row of `listed`.
const SELECTED: &str =
    "SELECT id::text AS id, provider, account_key, account, display_name, email, several_people, roles, reach,
                mfa, last_activity, state, first_listed_at, last_listed_at,
                COALESCE(blocked_at, closed_at) AS ended_at,
                (SELECT past.id::text FROM system_account_history past
                 WHERE (past.workspace_id, past.provider, past.account_key)
                       = (listed.workspace_id, listed.provider, listed.account_key)
                 ORDER BY past.last_read_at DESC LIMIT 1) AS history_id,
                CASE WHEN person_id IS NOT NULL THEN jsonb_build_object(
                    'id', person_id::text, 'displayName', person_name, 'email', person_email,
                    'leftOn', left_on) END AS person
         FROM listed";

/// SQL: whether a row of `listed` is in the filter `$4`, the system `$5` and the search `$6`.
const MATCHING: &str = "CASE $4
             WHEN 'left' THEN state IN ('open', 'unlisted') AND left_on IS NOT NULL
             WHEN 'high_access' THEN state IN ('open', 'unlisted') AND reach = 'high'
             WHEN 'no_mfa' THEN state IN ('open', 'unlisted') AND mfa IS FALSE
             WHEN 'mfa_unknown' THEN state IN ('open', 'unlisted') AND mfa IS NULL
             WHEN 'no_person' THEN state IN ('open', 'unlisted') AND person_id IS NULL
             WHEN 'ended' THEN state IN ('blocked', 'closed')
             ELSE state IN ('open', 'unlisted') END
         AND ($5::text IS NULL OR provider = $5)
         AND ($6::text IS NULL OR strpos(lower(concat_ws(' ', account, display_name, email,
                 person_name, person_email, array_to_string(roles, ' '))), $6) > 0)";

#[derive(FromRow)]
struct SourceRow {
    provider: String,
    scope: Option<String>,
    read_at: Option<DateTime<Utc>>,
    failed: bool,
    members_unnamed: bool,
}

/// The systems connected now, each with how current its list is, and the connection every shown list
/// has to come from.
async fn sources(
    db: &mut PgConnection,
    state: &AppState,
    connections: &Connections,
    workspace: &str,
) -> Result<(Vec<SystemAccountSource>, Vec<String>, Vec<String>), AppError> {
    let rows = sqlx::query_as::<_, SourceRow>(
        "SELECT provider, scope, read_at, failed,
                EXISTS (SELECT 1 FROM system_accounts account
                        WHERE (account.workspace_id, account.provider) = (source.workspace_id, source.provider)
                          AND account.last_listed_at = source.read_at AND account.superseded_at IS NULL
                          AND account.provider IN ('google_cloud', 'azure')
                          AND account.account ~ '^(group|domain|principalSet):') AS members_unnamed
         FROM system_account_sources source
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_all(&mut *db)
    .await
    .map_err(database_unavailable)?;
    let (mut sources, mut shown, mut through) = (Vec::new(), Vec::new(), Vec::new());
    for &known in READERS {
        let row = rows.iter().find(|row| row.provider == known.as_str());
        let (current, is_unreadable) = match connections
            .source(&mut *db, state, workspace, known)
            .await
            .map_err(database_unavailable)?
        {
            Source::NotConnected => continue,
            Source::Unreadable => (None, true),
            Source::Connected(reader) => (
                Some(
                    schedule::connection(&mut *db, state, connections, workspace, known, &reader)
                        .await
                        .map_err(database_unavailable)?
                        .scope,
                ),
                false,
            ),
        };
        // With nothing to compare it to, the list of an unreadable source could be another one's.
        let kept = row.filter(|row| current.is_some() && current == row.scope);
        if let Some(scope) = current.filter(|_| kept.is_some()) {
            shown.push(known.as_str().to_owned());
            through.push(scope);
        }
        sources.push(SystemAccountSource {
            provider: known.as_str().to_owned(),
            read_at: kept.and_then(|row| row.read_at),
            failed: is_unreadable || row.is_some_and(|row| row.failed),
            members_unnamed: kept.is_some_and(|row| row.members_unnamed),
        });
    }
    Ok((sources, shown, through))
}

/// Every account of one person in the systems connected now, those still open first, how current each
/// system's list is, and whether an account is left out because it matches somebody else as well.
pub async fn of_person(
    db: &mut PgConnection,
    state: &AppState,
    connections: &Connections,
    workspace: &str,
    person: i64,
) -> Result<(Vec<SystemAccount>, Vec<SystemAccountSource>, bool), AppError> {
    let (sources, shown, through) = sources(&mut *db, state, connections, workspace).await?;
    let matching = sqlx::query_as::<_, SystemAccount>(sqlx::AssertSqlSafe(format!(
        "{} {SELECTED}
         WHERE person_id = $4 OR several_people
         ORDER BY state IN ('blocked', 'closed'), provider, lower(account), id",
        accounts_sql(&format!(
            "EXISTS (SELECT 1 FROM policy_directory_people person
                     WHERE (person.workspace_id, person.id) = ($1, $4) AND {PERSON_ACCOUNT})"
        ))
    )))
    .bind(workspace)
    .bind(&shown)
    .bind(&through)
    .bind(person)
    .fetch_all(db)
    .await
    .map_err(database_unavailable)?;
    let matched = matching.len();
    let accounts: Vec<_> = matching
        .into_iter()
        .filter(|account| !account.several_people)
        .collect();
    let is_left_out = accounts.len() < matched;
    Ok((accounts, sources, is_left_out))
}

/// A list's search text in lower case.
fn search_of(raw: Option<&str>) -> Result<Option<String>, AppError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some(text) => validation::single_line_text(text, TITLE_MAX)
            .map(|text| Some(text.to_lowercase()))
            .ok_or_else(errors::invalid),
    }
}

/// A list's 1-based page.
fn page_of(raw: Option<&str>) -> Result<i64, AppError> {
    let page = raw.map_or(Ok(1), validation::positive_id)?;
    if page > PAGE_MAX {
        return Err(errors::invalid());
    }
    Ok(page)
}

#[utoipa::path(
    get,
    path = "/api/program/accounts",
    operation_id = "listSystemAccounts",
    params(SystemAccountQuery),
    responses(
        (status = 200, description = "Up to 50 accounts of the connected systems, first those still open for someone who left, then by person", body = SystemAccountPage),
        (status = 400, description = "Invalid filter or page", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 500, description = "Accounts could not be read", body = ApiError)
    )
)]
pub async fn list(
    connections: Connections,
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<SystemAccountQuery>, QueryRejection>,
) -> Result<Json<SystemAccountPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let search = search_of(query.q.as_deref())?;
    let page = page_of(query.page.as_deref())?;
    let show = query.show.unwrap_or_default().as_str();
    let workspace = member.workspace_id.as_str();
    let (sources, shown, through) = sources(&mut tx, &state, &connections, workspace).await?;

    let accounts_sql = accounts_sql("true");
    let summary = sqlx::query_as::<_, SystemAccountSummary>(sqlx::AssertSqlSafe(format!(
        "{accounts_sql}
         SELECT count(*) FILTER (WHERE state IN ('open', 'unlisted')) AS open,
                count(*) FILTER (WHERE state IN ('open', 'unlisted') AND left_on IS NOT NULL) AS left,
                count(*) FILTER (WHERE state IN ('open', 'unlisted') AND reach = 'high') AS high_access,
                count(*) FILTER (WHERE state IN ('open', 'unlisted') AND mfa IS FALSE) AS no_mfa,
                count(*) FILTER (WHERE state IN ('open', 'unlisted') AND mfa IS NULL) AS mfa_unknown,
                count(*) FILTER (WHERE state IN ('open', 'unlisted') AND person_id IS NULL) AS no_person,
                count(*) FILTER (WHERE state IN ('blocked', 'closed')) AS ended
         FROM listed"
    )))
    .bind(workspace)
    .bind(&shown)
    .bind(&through)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "{accounts_sql} SELECT count(*) FROM listed WHERE {MATCHING}"
    )))
    .bind(workspace)
    .bind(&shown)
    .bind(&through)
    .bind(show)
    .bind(query.provider.as_deref())
    .bind(&search)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let accounts = sqlx::query_as::<_, SystemAccount>(sqlx::AssertSqlSafe(format!(
        "{accounts_sql} {SELECTED}
         WHERE {MATCHING}
         ORDER BY (state IN ('open', 'unlisted') AND left_on IS NOT NULL) DESC,
                  CASE WHEN $4 = 'ended' THEN COALESCE(blocked_at, closed_at) END DESC NULLS LAST,
                  person_id IS NULL, lower(COALESCE(person_name, display_name, account)), person_id,
                  provider, id
         LIMIT $7 OFFSET $8"
    )))
    .bind(workspace)
    .bind(&shown)
    .bind(&through)
    .bind(show)
    .bind(query.provider.as_deref())
    .bind(&search)
    .bind(PAGE_SIZE)
    .bind((page - 1) * PAGE_SIZE)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let history_since = history::known_since(&mut tx, workspace).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(SystemAccountPage {
        access: member,
        accounts,
        sources,
        summary,
        total,
        page,
        page_size: PAGE_SIZE,
        history_since,
    }))
}
