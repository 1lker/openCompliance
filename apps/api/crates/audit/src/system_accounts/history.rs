//! What the connected systems said about each account over time, so "who was an administrator in
//! May" has an answer.
//!
//! Only complete reads count. Each entry covers the reads that listed an account under the same name,
//! with the same roles and the same state, and names the reads around it, because a change happened somewhere between
//! two of them. Time without a read is reported as a gap and never filled.

use axum::{
    Json,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Months, NaiveDate, NaiveTime, Utc};
use open_compliance_connectors::connector_contract::Provider;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::{IntoParams, ToSchema};

use super::{PAGE_SIZE, PERSON_ACCOUNT, SystemAccountPerson, page_of, reach::RoleReach, search_of};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    errors::{self, database_unavailable},
    new_hires::first_day_sql,
    validation,
};

/// How long an entry is kept after the last read it covers, and a read after it was made. Three
/// years cover one certification cycle.
const KEPT_MONTHS: i32 = 36;

/// The longest time between two reads that is not a gap. Reads are a day apart, and a failed one is
/// tried again within the hour.
const GAP_AFTER_HOURS: i32 = 36;

/// The most entries the history of one account shows, the latest first.
const ENTRIES_MAX: i64 = 100;

/// Which past accounts the list shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PastSystemAccountFilter {
    #[default]
    All,
    /// Accounts whose role reached far and that could sign in.
    HighAccess,
}

/// What a system said about one account over a stretch of reads.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PastSystemAccount {
    pub id: String,
    pub provider: String,
    /// What the system called the account; null once the details of its person were erased.
    #[schema(required = true)]
    pub account: Option<String>,
    #[schema(required = true)]
    pub display_name: Option<String>,
    #[schema(required = true)]
    pub email: Option<String>,
    /// Whose account it was by the directory of today, of the people who worked here then; null when it
    /// matches nobody, or more than one person.
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    pub person: Option<SystemAccountPerson>,
    /// Whether it matches more than one person, so it is not said whose it is.
    pub several_people: bool,
    /// The roles and groups the system stated; empty when it stated none, or once they were erased.
    pub roles: Vec<String>,
    pub reach: RoleReach,
    /// Whether the system listed it as an account that cannot sign in.
    pub blocked: bool,
    /// The last read before, which did not say so. Null when no earlier read that covered the account is kept.
    #[schema(required = true)]
    pub not_before: Option<DateTime<Utc>>,
    pub first_read_at: DateTime<Utc>,
    pub last_read_at: DateTime<Utc>,
    /// The next read of this connection, which no longer said so. Null when there was none, and when it
    /// did not cover the account.
    #[schema(required = true)]
    pub changed_by: Option<DateTime<Utc>>,
    /// The next read, when it no longer covered the account. Nobody knows what happened to it since.
    #[schema(required = true)]
    pub unread_since: Option<DateTime<Utc>>,
    /// The next read, when it no longer listed the account but does not show every role: a group or a
    /// role above may still give access.
    #[schema(required = true)]
    pub unlisted_since: Option<DateTime<Utc>>,
    /// The later read that did show that such an account's access ended. Null while none did.
    #[schema(required = true)]
    pub closed_at: Option<DateTime<Utc>>,
    /// Whether the system's latest complete read still said so.
    pub current: bool,
}

/// Time without a complete read, in which nobody knows what a system would have said.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SystemAccountGap {
    pub provider: String,
    /// The last read before it.
    pub from: DateTime<Utc>,
    /// The first read after it; null while there is none.
    #[schema(required = true)]
    pub until: Option<DateTime<Utc>>,
}

/// An AWS account that was added to the connection later than the first read.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AddedAwsAccount {
    pub id: String,
    /// The first read that covered it.
    pub since: DateTime<Utc>,
}

/// Accounts nobody knows about any more, although their system is read.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UncertainSystemAccounts {
    pub provider: String,
    /// The first read that no longer told.
    pub since: DateTime<Utc>,
    pub accounts: i64,
}

/// From when on the accounts of a system are known.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SystemAccountKnowledge {
    pub provider: String,
    pub since: DateTime<Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PastSystemAccountPage {
    pub access: Member,
    pub accounts: Vec<PastSystemAccount>,
    /// Every system whose accounts were ever read, also one that is no longer connected.
    pub systems: Vec<SystemAccountKnowledge>,
    /// The AWS accounts not covered from the start of the month on, although AWS was read before.
    pub aws_accounts: Vec<AddedAwsAccount>,
    /// The gaps that reach into the month.
    pub gaps: Vec<SystemAccountGap>,
    /// The accounts that were read before and not in all of the month, because the reads no longer covered them.
    pub unread: Vec<UncertainSystemAccounts>,
    /// The accounts no longer listed in all of the month whose access may have remained.
    pub unlisted: Vec<UncertainSystemAccounts>,
    /// Entries matching the filters.
    pub total: i64,
    /// Entries of the month before any filter.
    pub unfiltered: i64,
    pub page: i64,
    pub page_size: i64,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SystemAccountHistory {
    pub access: Member,
    /// Up to 100 entries, the latest first.
    pub entries: Vec<PastSystemAccount>,
    /// The gaps since the first entry shown.
    pub gaps: Vec<SystemAccountGap>,
}

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct PastSystemAccountQuery {
    /// The month in UTC, such as `2026-05`; not a later one than this month.
    pub month: String,
    /// Search an account, its name, email or roles, or its person's name or email.
    pub q: Option<String>,
    /// `all` (default) or `high_access`.
    #[param(inline)]
    pub show: Option<PastSystemAccountFilter>,
    /// Only the accounts of this system.
    pub provider: Option<String>,
    /// 1-based page of up to 50 entries.
    pub page: Option<String>,
}

/// SQL: the person of each row of `connected` in workspace `$1`, as `owners`, by their workspace
/// member or their email. An address or a login can be given to somebody else, so nobody counts who
/// came after the row was last seen (`seen_until`), and somebody who left before it was first seen
/// (`seen_from`) counts only when nobody else is known. More than one person leaves the row nobody's.
fn past_owners() -> String {
    let first_day = first_day_sql("person");
    format!(
        "matches AS (
         SELECT DISTINCT account.id AS account_id, person.id,
                COALESCE(person.left_on >= (account.seen_from AT TIME ZONE 'UTC')::date, true) AS was_here
         FROM connected account
         CROSS JOIN LATERAL (
             SELECT linked.* FROM unnest(account.linked_members) AS member(id)
             JOIN policy_directory_people linked ON (linked.workspace_id, linked.member_id) = ($1, member.id)
             UNION
             SELECT known.* FROM (VALUES (lower(account.email)),
                     (lower(COALESCE(account.user_name, account.account)))) AS address(email)
             JOIN policy_directory_people known
               ON known.workspace_id = $1 AND lower(btrim(known.email)) = address.email
         ) AS person
         WHERE person.details_erased_at IS NULL
           AND COALESCE({first_day} <= (account.seen_until AT TIME ZONE 'UTC')::date, true)
     ), owners AS (
         SELECT account_id,
                CASE WHEN count(*) FILTER (WHERE was_here) = 1 THEN min(id) FILTER (WHERE was_here)
                     WHEN count(*) = 1 THEN min(id) END AS person_id
         FROM matches GROUP BY account_id"
    )
}

/// SQL: whether the read `earlier` covered `account`. Only AWS can be read in part.
pub(crate) const COVERED: &str =
    "(account.provider <> 'aws' OR position('/' IN account.account_key) = 0
     OR COALESCE(split_part(account.account_key, '/', 1) = ANY(earlier.aws_accounts), false))";

/// SQL: a `PastSystemAccount` from each row (`account`) of `connected`, with its person from `past_owners`.
fn selected() -> String {
    format!(
    "SELECT account.id::text AS id, account.provider, account.account, account.display_name,
        account.email, account.roles, account.reach, account.blocked,
        account.first_read_at, account.last_read_at, account.unread_since,
        account.unlisted_since, account.closed_at,
        owners.account_id IS NOT NULL AND person.id IS NULL AS several_people,
        CASE WHEN person.id IS NOT NULL THEN jsonb_build_object(
            'id', person.id::text, 'displayName', person.display_name, 'email', person.email,
            'leftOn', person.left_on) END AS person,
        (SELECT CASE WHEN earlier.scope = account.scope AND {COVERED} AND NOT EXISTS (
                    SELECT 1 FROM system_account_history unread
                    WHERE (unread.workspace_id, unread.provider, unread.account_key)
                          = (account.workspace_id, account.provider, account.account_key)
                      AND unread.unread_since <= earlier.read_at
                      AND NOT EXISTS (
                          SELECT 1 FROM system_account_history again
                          WHERE (again.workspace_id, again.provider, again.account_key)
                                = (unread.workspace_id, unread.provider, unread.account_key)
                            AND again.first_read_at BETWEEN unread.unread_since AND earlier.read_at))
                THEN earlier.read_at END
         FROM system_account_reads earlier
         WHERE (earlier.workspace_id, earlier.provider) = (account.workspace_id, account.provider)
           AND earlier.read_at < account.first_read_at
         ORDER BY earlier.read_at DESC LIMIT 1) AS not_before,
        (SELECT CASE WHEN later.scope = account.scope AND account.unread_since IS NULL THEN later.read_at END
         FROM system_account_reads later
         WHERE (later.workspace_id, later.provider) = (account.workspace_id, account.provider)
           AND later.read_at > account.last_read_at
         ORDER BY later.read_at LIMIT 1) AS changed_by,
        NOT EXISTS (
            SELECT 1 FROM system_account_reads later
            WHERE (later.workspace_id, later.provider) = (account.workspace_id, account.provider)
              AND later.read_at > account.last_read_at) AS current
     FROM connected account
     LEFT JOIN owners ON owners.account_id = account.id
     LEFT JOIN policy_directory_people person
       ON (person.workspace_id, person.id) = ($1, owners.person_id)"
    )
}

/// SQL: what reads said about the accounts in a month, from `$2` until before `$3`. The month starts
/// with what the last read before it said, since no read says when in between that ended. It ends just
/// before `$3`, so that nobody whose first day that is counts as here already.
const IN_MONTH: &str = "SELECT account.*, GREATEST(account.first_read_at, $2) AS seen_from,
            LEAST(account.last_read_at, $3 - interval '1 microsecond') AS seen_until
     FROM system_account_history account
     WHERE account.workspace_id = $1 AND account.first_read_at < $3
       AND account.last_read_at >= COALESCE(
           (SELECT max(read.read_at) FROM system_account_reads read
            WHERE (read.workspace_id, read.provider) = (account.workspace_id, account.provider)
              AND read.read_at <= $2), $2)";

/// SQL: whether a `PastSystemAccount` is in the filter `$4`, the system `$5` and the search `$6`.
const MATCHING: &str = "(NOT $4 OR (reach = 'high' AND NOT blocked))
     AND ($5::text IS NULL OR provider = $5)
     AND ($6::text IS NULL OR strpos(lower(concat_ws(' ', account, display_name, email,
             person->>'displayName', person->>'email', array_to_string(roles, ' '))), $6) > 0)";

/// The first read of any system whose list is kept.
pub(super) async fn known_since(
    db: &mut PgConnection,
    workspace: &str,
) -> Result<Option<DateTime<Utc>>, AppError> {
    sqlx::query_scalar("SELECT min(read_at) FROM system_account_reads WHERE workspace_id = $1")
        .bind(workspace)
        .fetch_one(db)
        .await
        .map_err(database_unavailable)
}

/// The times without a read of `provider`, or of any system, that reach into the time from `from`
/// until `until`.
async fn gaps(
    db: &mut PgConnection,
    workspace: &str,
    provider: Option<&str>,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Result<Vec<SystemAccountGap>, AppError> {
    sqlx::query_as(
        r#"SELECT provider, read_at AS "from", next_at AS until
           FROM (SELECT provider, read_at,
                        lead(read_at) OVER (PARTITION BY provider ORDER BY read_at) AS next_at
                 FROM system_account_reads
                 WHERE workspace_id = $1 AND ($2::text IS NULL OR provider = $2)) AS read
           WHERE COALESCE(next_at, statement_timestamp()) - read_at > make_interval(hours => $5)
             AND read_at < $4 AND COALESCE(next_at, statement_timestamp()) > $3
           ORDER BY provider, read_at"#,
    )
    .bind(workspace)
    .bind(provider)
    .bind(from)
    .bind(until)
    .bind(GAP_AFTER_HOURS)
    .fetch_all(db)
    .await
    .map_err(database_unavailable)
}

/// The accounts in doubt from `since` on, the name of the column that says so, in the time from `from`
/// until `until`: those not listed again by then, and not known to be closed. A group of Azure that is no
/// longer listed leaves nothing in doubt. An erased person's are
/// left out, because nobody can tell any more whether such an account was listed again.
async fn uncertain(
    db: &mut PgConnection,
    workspace: &str,
    since: &'static str,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Result<Vec<UncertainSystemAccounts>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT provider, {since} AS since, count(*) AS accounts
         FROM system_account_history past
         WHERE workspace_id = $1 AND {since} < $3 AND account IS NOT NULL AND NOT blocked
           AND (closed_at IS NULL OR closed_at > $2)
           AND NOT (provider = 'azure' AND starts_with(account, 'group:') AND unread_since IS NULL)
           AND NOT EXISTS (
               SELECT 1 FROM system_account_history again
               WHERE (again.workspace_id, again.provider, again.account_key)
                     = (past.workspace_id, past.provider, past.account_key)
                 AND again.first_read_at > past.last_read_at AND again.first_read_at <= $2)
         GROUP BY provider, {since} ORDER BY {since}, provider"
    )))
    .bind(workspace)
    .bind(from)
    .bind(until)
    .fetch_all(db)
    .await
    .map_err(database_unavailable)
}

/// The start of a month such as `2026-05` and of the one after it, in UTC.
fn month_of(raw: &str) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let first = NaiveDate::parse_from_str(&format!("{raw}-01"), "%Y-%m-%d").ok()?;
    let start = first.and_time(NaiveTime::MIN).and_utc();
    let is_canonical = first.format("%Y-%m").to_string() == raw;
    (is_canonical && start <= Utc::now())
        .then(|| Some((start, start.checked_add_months(Months::new(1))?)))
        .flatten()
}

#[utoipa::path(
    get,
    path = "/api/program/accounts/history",
    operation_id = "listPastSystemAccounts",
    params(PastSystemAccountQuery),
    responses(
        (status = 200, description = "Up to 50 entries of what the connected systems said about their accounts in a month, by person. An account whose roles changed in the month has one entry for each. Only complete reads count, and the time without one is named", body = PastSystemAccountPage),
        (status = 400, description = "Invalid month, filter or page", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 500, description = "The history could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<PastSystemAccountQuery>, QueryRejection>,
) -> Result<Json<PastSystemAccountPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let (from, until) = month_of(&query.month).ok_or_else(errors::invalid)?;
    let search = search_of(query.q.as_deref())?;
    let page = page_of(query.page.as_deref())?;
    let only_high = query.show.unwrap_or_default() == PastSystemAccountFilter::HighAccess;
    let workspace = member.workspace_id.as_str();
    let past = format!(
        "WITH connected AS ({IN_MONTH}), {}), past AS ({})",
        past_owners(),
        selected()
    );
    let (unfiltered, total): (i64, i64) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{past} SELECT count(*), count(*) FILTER (WHERE {MATCHING}) FROM past"
    )))
    .bind(workspace)
    .bind(from)
    .bind(until)
    .bind(only_high)
    .bind(query.provider.as_deref())
    .bind(&search)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let accounts = sqlx::query_as::<_, PastSystemAccount>(sqlx::AssertSqlSafe(format!(
        "{past} SELECT * FROM past WHERE {MATCHING}
         ORDER BY account IS NULL, person IS NULL,
                  lower(COALESCE(person->>'displayName', display_name, account)), person->>'id',
                  provider, account, first_read_at, id
         LIMIT $7 OFFSET $8"
    )))
    .bind(workspace)
    .bind(from)
    .bind(until)
    .bind(only_high)
    .bind(query.provider.as_deref())
    .bind(&search)
    .bind(PAGE_SIZE)
    .bind((page - 1) * PAGE_SIZE)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let systems = sqlx::query_as::<_, SystemAccountKnowledge>(
        "SELECT provider, min(read_at) AS since FROM system_account_reads
         WHERE workspace_id = $1 GROUP BY provider ORDER BY provider",
    )
    .bind(workspace)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let aws_accounts = sqlx::query_as::<_, AddedAwsAccount>(
        "SELECT covered.id, min(read.read_at) AS since
         FROM system_account_reads read CROSS JOIN unnest(read.aws_accounts) AS covered(id)
         WHERE (read.workspace_id, read.provider) = ($1, 'aws')
         GROUP BY covered.id
         HAVING min(read.read_at) > $2 AND min(read.read_at) > (
             SELECT min(read_at) FROM system_account_reads
             WHERE (workspace_id, provider) = ($1, 'aws'))
         ORDER BY since, covered.id",
    )
    .bind(workspace)
    .bind(from)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let gaps = gaps(&mut tx, workspace, None, from, until).await?;
    let unread = uncertain(&mut tx, workspace, "unread_since", from, until).await?;
    let unlisted = uncertain(&mut tx, workspace, "unlisted_since", from, until).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(PastSystemAccountPage {
        access: member,
        accounts,
        systems,
        aws_accounts,
        gaps,
        unread,
        unlisted,
        total,
        unfiltered,
        page,
        page_size: PAGE_SIZE,
    }))
}

#[utoipa::path(
    get,
    path = "/api/program/accounts/history/{id}",
    operation_id = "readSystemAccountHistory",
    params(("id" = String, Path, description = "ID of any entry of the account")),
    responses(
        (status = 200, description = "Every entry kept of the same account, the latest first, and the time without a complete read", body = SystemAccountHistory),
        (status = 400, description = "Invalid ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Entry unavailable in this scope", body = ApiError),
        (status = 500, description = "The history could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<SystemAccountHistory>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let workspace = member.workspace_id.as_str();
    let entries = sqlx::query_as::<_, PastSystemAccount>(sqlx::AssertSqlSafe(format!(
        "WITH connected AS (
             SELECT account.*, account.first_read_at AS seen_from, account.last_read_at AS seen_until
             FROM system_account_history named
             JOIN system_account_history account
               ON (account.workspace_id, account.provider, account.account_key)
                  = (named.workspace_id, named.provider, named.account_key)
             WHERE (named.workspace_id, named.id) = ($1, $2)
             ORDER BY account.last_read_at DESC LIMIT $3
         ), {})
         {} ORDER BY account.last_read_at DESC",
        past_owners(),
        selected()
    )))
    .bind(workspace)
    .bind(id)
    .bind(ENTRIES_MAX)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let Some(first) = entries.last() else {
        return Err(errors::not_found());
    };
    let gaps = gaps(
        &mut tx,
        workspace,
        Some(&first.provider),
        first.first_read_at,
        Utc::now(),
    )
    .await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(SystemAccountHistory {
        access: member,
        entries,
        gaps,
    }))
}

/// Adds a complete read that `system_accounts` already holds. An entry goes on only when the read
/// before was of the same connection and said the same, whatever happened in between. A member linked
/// to a login that had none is filled in; any other change of who it is starts a new entry, so that an
/// earlier month keeps the name it had. Another name for the AWS account a login is in is not one.
pub(super) async fn record(
    db: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    scope: &str,
    aws_accounts: &[String],
    read_at: DateTime<Utc>,
) -> Result<(), AppError> {
    for statement in [
        "UPDATE system_account_history past
         SET last_read_at = $4, reach = kept.reach,
             linked_members = kept.linked_members
         FROM system_accounts kept
         WHERE (kept.workspace_id, kept.provider, kept.last_listed_at) = ($1, $2, $4)
           AND (past.workspace_id, past.provider, past.account_key, past.scope)
               = ($1, $2, kept.account_key, $3)
           AND past.last_read_at = (SELECT max(read_at) FROM system_account_reads
                                    WHERE (workspace_id, provider) = ($1, $2) AND read_at < $4)
           AND past.blocked = kept.blocked
           AND COALESCE(past.user_name, past.account) = COALESCE(kept.user_name, kept.account)
           AND (past.display_name, past.email)
               IS NOT DISTINCT FROM (kept.display_name, kept.email)
           AND past.linked_members IN (kept.linked_members, '{}')
           AND past.roles = ARRAY(SELECT DISTINCT role COLLATE \"C\"
                                  FROM unnest(kept.roles) AS role ORDER BY 1)",
        "INSERT INTO system_account_history
             (workspace_id, provider, scope, account_key, account, user_name, display_name, email,
              linked_members, roles, reach, blocked, first_read_at, last_read_at, erased_person_id)
         SELECT $1, $2, $3, kept.account_key, kept.account, kept.user_name, kept.display_name,
                kept.email, kept.linked_members,
                ARRAY(SELECT DISTINCT role COLLATE \"C\" FROM unnest(kept.roles) AS role ORDER BY 1),
                kept.reach, kept.blocked, $4, $4, kept.erased_person_id
         FROM system_accounts kept
         WHERE (kept.workspace_id, kept.provider, kept.last_listed_at) = ($1, $2, $4)
           AND NOT EXISTS (
               SELECT 1 FROM system_account_history past
               WHERE (past.workspace_id, past.provider, past.account_key, past.last_read_at)
                     = ($1, $2, kept.account_key, $4))",
        // While the list does not show every role, a missing account is neither open nor closed.
        "UPDATE system_account_history past SET unlisted_since = $4
         FROM system_accounts kept
         WHERE (kept.workspace_id, kept.provider) = ($1, $2) AND kept.last_listed_at < $4
           AND kept.closed_at IS NULL AND kept.superseded_at IS NULL
           AND (past.workspace_id, past.provider, past.account_key, past.last_read_at)
               = ($1, $2, kept.account_key, kept.last_listed_at)
           AND past.unlisted_since IS NULL",
        "UPDATE system_account_history past SET closed_at = $4
         FROM system_accounts kept
         WHERE (kept.workspace_id, kept.provider, kept.closed_at) = ($1, $2, $4)
           AND (past.workspace_id, past.provider, past.account_key, past.last_read_at)
               = ($1, $2, kept.account_key, kept.last_listed_at)
           AND past.unlisted_since < $4",
        // A group of Azure goes from the list once its members are listed, or it holds no role any more.
        "UPDATE system_account_history past SET unlisted_since = $4
         FROM system_accounts kept
         WHERE (kept.workspace_id, kept.provider, kept.superseded_at) = ($1, $2, $4)
           AND $2 = 'azure' AND starts_with(kept.account, 'group:')
           AND (past.workspace_id, past.provider, past.account_key, past.last_read_at, past.scope)
               = ($1, $2, kept.account_key, kept.last_listed_at, $3)
           AND past.unlisted_since IS NULL",
        // The read says nothing about the other accounts it did not cover.
        "UPDATE system_account_history past SET unread_since = $4
         FROM system_accounts kept
         WHERE (kept.workspace_id, kept.provider, kept.superseded_at) = ($1, $2, $4)
           AND (past.workspace_id, past.provider, past.account_key, past.last_read_at)
               = ($1, $2, kept.account_key, kept.last_listed_at)
           AND past.unlisted_since IS DISTINCT FROM $4",
        "INSERT INTO system_account_reads (workspace_id, provider, scope, read_at, aws_accounts)
         VALUES ($1, $2, $3, $4, CASE WHEN $2 = 'aws' THEN $5 END) ON CONFLICT DO NOTHING",
    ] {
        sqlx::query(statement)
            .bind(workspace)
            .bind(provider.as_str())
            .bind(scope)
            .bind(read_at)
            .bind(aws_accounts)
            .execute(&mut *db)
            .await
            .map_err(database_unavailable)?;
    }
    Ok(())
}

/// Clears the details of erased people from what is kept, and drops what is older than it is kept.
/// An open legal hold on people's records keeps every old entry of the workspace.
pub(super) async fn tidy(
    db: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<(), AppError> {
    clear_erased(&mut *db, workspace, Some(provider)).await?;
    for (table, column) in [
        ("system_account_history", "last_read_at"),
        ("system_account_reads", "read_at"),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table}
             WHERE (workspace_id, provider) = ($1, $2)
               AND {column} < statement_timestamp() - make_interval(months => $3)
               AND NOT EXISTS (
                   SELECT 1 FROM evidence_legal_holds hold
                   WHERE hold.workspace_id = $1 AND hold.evidence_class = 'people_records'
                     AND hold.released_at IS NULL)"
        )))
        .bind(workspace)
        .bind(provider.as_str())
        .bind(KEPT_MONTHS)
        .execute(&mut *db)
        .await
        .map_err(database_unavailable)?;
    }
    Ok(())
}

/// SQL: whether an entry (`past`) is what the list of accounts (`kept`) says now.
const LIVE: &str = "(kept.workspace_id, kept.provider, kept.account_key, kept.last_listed_at)
         = (past.workspace_id, past.provider, past.account_key, past.last_read_at)
     AND kept.closed_at IS NULL AND kept.superseded_at IS NULL";

/// SQL: `super::of_other` for an entry (`account`). It ended with the read that found something else, but
/// not where the reads stopped covering the account or could not say that its access ended.
pub(crate) fn of_other() -> String {
    super::of_other(
        "account.first_read_at",
        "(CASE WHEN account.closed_at IS NOT NULL THEN account.closed_at
               WHEN COALESCE(account.unlisted_since, account.unread_since) IS NULL THEN (
                   SELECT min(later.read_at) FROM system_account_reads later
                   WHERE (later.workspace_id, later.provider) = (account.workspace_id, account.provider)
                     AND later.read_at > account.last_read_at) END)",
    )
}

/// SQL: whether two entries of one account (aliases) have a gap between them: a complete read that
/// covered the account and did not list it. Whoever has the account after one may be somebody else.
fn gap_between(one: &str, two: &str) -> String {
    let covered = COVERED.replace("account.", &format!("{one}."));
    format!(
        "EXISTS (
             SELECT 1 FROM system_account_reads earlier
             WHERE (earlier.workspace_id, earlier.provider) = ({one}.workspace_id, {one}.provider)
               AND earlier.read_at > LEAST({one}.last_read_at, {two}.last_read_at)
               AND earlier.read_at < GREATEST({one}.first_read_at, {two}.first_read_at)
               AND {covered}
               AND NOT EXISTS (
                   SELECT 1 FROM system_account_history listed
                   WHERE (listed.workspace_id, listed.provider, listed.account_key)
                         = ({one}.workspace_id, {one}.provider, {one}.account_key)
                     AND earlier.read_at BETWEEN listed.first_read_at AND listed.last_read_at))"
    )
}

/// SQL: whether an entry (alias) is of an account that came back as somebody else's: it began after
/// `left_on`, the last day of the person who had the account, and has a gap to every entry from
/// their time and none of the names.
pub(crate) fn came_back(entry: &str, left_on: &str) -> String {
    let gap = gap_between("theirs", entry);
    format!(
        "((SELECT bool_and({gap} AND NOT COALESCE(
                      ARRAY[lower(theirs.account), lower(theirs.user_name), lower(theirs.email)]
                      && ARRAY[lower({entry}.account), lower({entry}.user_name), lower({entry}.email)], false))
           FROM system_account_history theirs
           WHERE (theirs.workspace_id, theirs.provider, theirs.account_key)
                 = ({entry}.workspace_id, {entry}.provider, {entry}.account_key)
             AND (theirs.first_read_at AT TIME ZONE 'UTC')::date <= {left_on}
             AND ({entry}.first_read_at AT TIME ZONE 'UTC')::date > {left_on}) IS TRUE)"
    )
}

/// Marks the entries of a person whose details are erased: those `theirs` says are theirs (a
/// condition on `account` and `person`), and of the same accounts the ones under another name before
/// and after, where they worked here then and no read missed the account in between. An entry that may
/// be somebody else's (`of_other`) is left alone, and so is what lies beyond it.
pub(crate) async fn mark_erased(
    db: &mut PgConnection,
    workspace: &str,
    person: i64,
    theirs: &str,
) -> Result<(), AppError> {
    let of_other = of_other();
    let first_day = first_day_sql("person");
    let gap = gap_between("own", "past");
    for statement in [
        format!(
            "UPDATE system_account_history account SET erased_person_id = person.id
             FROM policy_directory_people person
             WHERE account.workspace_id = $1 AND {theirs}"
        ),
        format!(
            "WITH others AS (
                 SELECT account.id FROM system_account_history account
                 JOIN policy_directory_people person ON (person.workspace_id, person.id) = ($1, $2)
                 WHERE account.workspace_id = $1 AND EXISTS (
                     SELECT 1 FROM policy_directory_people other
                     WHERE other.workspace_id = $1 AND other.id <> $2 AND {of_other}))
             UPDATE system_account_history past SET erased_person_id = $2
             FROM system_account_history own
             JOIN policy_directory_people person ON (person.workspace_id, person.id) = ($1, $2)
             WHERE (own.workspace_id, own.erased_person_id) = ($1, $2) AND past.erased_person_id IS NULL
               AND (past.first_read_at AT TIME ZONE 'UTC')::date <= person.left_on
               AND COALESCE((past.last_read_at AT TIME ZONE 'UTC')::date >= {first_day}, true)
               AND (past.workspace_id, past.provider, past.account_key)
                   = (own.workspace_id, own.provider, own.account_key)
               AND past.id NOT IN (SELECT id FROM others)
               AND (lower(past.email) = lower(own.email) OR NOT {gap})
               AND NOT EXISTS (
                   SELECT 1 FROM system_account_history between_them
                   WHERE (between_them.workspace_id, between_them.provider, between_them.account_key)
                         = (own.workspace_id, own.provider, own.account_key)
                     AND between_them.first_read_at > LEAST(past.first_read_at, own.first_read_at)
                     AND between_them.first_read_at < GREATEST(past.first_read_at, own.first_read_at)
                     AND between_them.id IN (SELECT id FROM others))"
        ),
        // The list marks the account as well, so that its next entries are marked.
        format!(
            "UPDATE system_accounts kept SET erased_person_id = $2
             FROM system_account_history past
             WHERE (past.workspace_id, past.erased_person_id) = ($1, $2) AND {LIVE}"
        ),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .bind(workspace)
            .bind(person)
            .execute(&mut *db)
            .await
            .map_err(database_unavailable)?;
    }
    Ok(())
}

/// Takes the names, logins and roles out of the entries an erasure marked, once they are over: the
/// list of accounts says something else by now, or no longer holds the account. How far its role
/// reached and when stay, under no name, so that a month still counts everyone who had high access.
/// Only the entry the list says now loses its mark with the account, when that is somebody's who
/// works here. An open legal hold on the person keeps the details.
pub(crate) async fn clear_erased(
    db: &mut PgConnection,
    workspace: &str,
    provider: Option<Provider>,
) -> Result<(), AppError> {
    for statement in [
        format!(
            "UPDATE system_account_history past SET erased_person_id = NULL
             FROM system_accounts kept
             WHERE past.workspace_id = $1 AND ($2::text IS NULL OR past.provider = $2)
               AND past.erased_person_id IS NOT NULL AND kept.erased_person_id IS NULL AND {LIVE}"
        ),
        format!(
            "UPDATE system_account_history account
             SET account_key = 'erased:' || account.id, account = NULL, user_name = NULL,
                 display_name = NULL, email = NULL, linked_members = '{{}}', roles = '{{}}'
             WHERE account.workspace_id = $1 AND ($2::text IS NULL OR account.provider = $2)
               AND account.erased_person_id IS NOT NULL AND account.account IS NOT NULL
               AND NOT EXISTS (
                   SELECT 1 FROM system_accounts kept WHERE {})
               AND NOT EXISTS (
                   SELECT 1 FROM evidence_legal_holds hold
                   WHERE hold.workspace_id = account.workspace_id
                     AND hold.evidence_class = 'people_records' AND hold.released_at IS NULL
                     AND (hold.record_id IS NULL OR EXISTS (
                         SELECT 1 FROM policy_directory_people person
                         WHERE person.workspace_id = account.workspace_id
                           AND hold.record_id IN ('person:' || person.id, 'member:' || person.member_id)
                           AND (person.id = account.erased_person_id OR {PERSON_ACCOUNT}))))",
            LIVE.replace("past.", "account.")
        ),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .bind(workspace)
            .bind(provider.map(Provider::as_str))
            .execute(&mut *db)
            .await
            .map_err(database_unavailable)?;
    }
    Ok(())
}
