//! Lists a workspace sends from its own systems, for custom tests to judge or to compare a connected
//! source with ([`crate::custom_tests`]). People who manage the program name a list; a script sends
//! its records through an API token that holds the push scope for that list, and can read nothing
//! back. Each send replaces the whole list, and only the latest one is kept.
//!
//! A send states when the records were read, how many there are and whether they are the whole list.
//! The product can't check that last statement, so the evidence of a test names the token that made
//! it. A list that was never sent, is empty, is not whole or is too old decides nothing.
//!
//! The records may describe people, so they are people records: a retention rule, an erasure and a
//! legal hold name one as `custom_list_record:<id>`.

use std::{
    collections::{BTreeMap, HashSet},
    fmt,
};

use axum::{
    Json,
    body::Bytes,
    extract::{
        Path, Query, State,
        rejection::{BytesRejection, JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
};
use chrono::{DateTime, Duration, SubsecRound, Utc};
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection, Postgres, Transaction, types::Json as DbJson};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    checks::PASS_COUNTS_DAYS,
    control_register::{PAGE_SIZE, TITLE_MAX},
    custom_rules::IDEMPOTENCY_KEY_HEADER,
    custom_tests::source::{Operator, ValueType},
    errors::{conflict, database_input, database_unavailable, invalid_code, not_found},
    program_activity::{ProgramRecord, program_record},
    valid_id, validation,
};
use open_compliance_core::api_tokens::{self, ApiToken};

/// The most lists a workspace keeps.
const LISTS_MAX: i64 = 20;
/// The most records one send holds.
const RECORDS_MAX: usize = 5_000;
/// The most different columns the records of one send hold.
const COLUMNS_MAX: usize = 20;
/// The longest text in a column.
const VALUE_MAX: usize = 500;
/// How long after a send the next one of the same list is accepted.
const SEND_EVERY_MINUTES: i64 = 5;
/// A list that shrank to this part of the send before, or below, is said to have shrunk.
const SHRUNK_TO_ONE_IN: i32 = 2;

/// What the values of a column are; text when they differ.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CustomListColumnType)]
pub enum ColumnType {
    YesNo,
    Number,
    Text,
}

impl ColumnType {
    /// What a receipt calls its values.
    pub(crate) fn text(self) -> &'static str {
        match self {
            Self::YesNo => "yes or no",
            Self::Number => "numbers",
            Self::Text => "text",
        }
    }

    /// How a condition of a test may compare the column, and with what.
    pub(crate) fn choices(self) -> (&'static [Operator], ValueType) {
        use Operator::*;
        match self {
            Self::YesNo => (&[Is, IsSet, IsNotSet], ValueType::YesNo),
            Self::Number => (
                &[AtLeast, AtMost, Is, IsNot, IsSet, IsNotSet],
                ValueType::Number,
            ),
            Self::Text => (
                &[
                    Is,
                    IsNot,
                    Contains,
                    DoesNotContain,
                    StartsWith,
                    IsSet,
                    IsNotSet,
                ],
                ValueType::Text,
            ),
        }
    }
}

/// A column of a list's records.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CustomListColumn)]
pub struct Column {
    pub name: String,
    /// The type its values have, or had when it last held any; null while it never held one.
    #[serde(rename = "type")]
    #[schema(required = true)]
    pub kind: Option<ColumnType>,
}

/// SQL: whether a record was erased since the latest send, so that the list is no longer whole.
/// Reads `list`.
const ERASED: &str = "(SELECT count(*) FROM custom_list_records record
      WHERE record.workspace_id = list.workspace_id AND record.list_id = list.id
        AND record.left_at IS NULL) < list.record_count";

/// The latest send of a list, as a test reads it.
#[derive(Clone, Debug, FromRow)]
pub(crate) struct Sent {
    pub list_id: i64,
    pub name: String,
    pub read_at: DateTime<Utc>,
    pub complete: bool,
    pub erased: bool,
    pub record_count: i32,
    previous_count: Option<i32>,
    token_name: String,
    #[sqlx(json)]
    pub columns: Vec<Column>,
}

fn outdated(read_at: DateTime<Utc>) -> bool {
    read_at < Utc::now() - Duration::days(i64::from(PASS_COUNTS_DAYS))
}

/// The number of records before, when the list shrank by a lot since.
fn shrunk_from(record_count: i32, previous_count: Option<i32>) -> Option<i32> {
    previous_count.filter(|previous| {
        *previous > 0 && i64::from(record_count) * i64::from(SHRUNK_TO_ONE_IN) <= (*previous).into()
    })
}

impl Sent {
    /// Whether the records are older than a result may be to still count.
    pub fn outdated(&self) -> bool {
        outdated(self.read_at)
    }

    /// Who sent the list and what they stated, as the evidence of a test says it.
    pub fn statement(&self) -> String {
        let Self {
            name,
            token_name,
            record_count,
            ..
        } = self;
        let whole = if self.complete { "are" } else { "are not" };
        let mut statement = format!(
            "\"{name}\": the API token \"{token_name}\" sent {record_count} records and stated \
             that they {whole} the whole list."
        );
        if let Some(previous) = shrunk_from(self.record_count, self.previous_count) {
            statement += &format!(" The send before held {previous}.");
        }
        if self.erased {
            statement += " Some of them were erased since.";
        }
        statement
    }
}

/// One record of a list.
#[derive(Clone, Debug, FromRow)]
pub(crate) struct ListRecord {
    pub id: String,
    pub record_key: String,
    pub name: Option<String>,
    pub email: Option<String>,
    pub serial_number: Option<String>,
    #[sqlx(json)]
    pub fields: Map<String, Value>,
}

/// The latest send of a list; `None` when it was never sent or there is no such list. With `hold`,
/// no other send is stored until the caller's transaction ends.
pub(crate) async fn latest_send(
    connection: &mut PgConnection,
    workspace: &str,
    list: Option<i64>,
    hold: bool,
) -> Result<Option<Sent>, sqlx::Error> {
    if hold {
        sqlx::query("SELECT 1 FROM custom_lists WHERE workspace_id = $1 AND id = $2 FOR SHARE")
            .bind(workspace)
            .bind(list)
            .execute(&mut *connection)
            .await?;
    }
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT list.id AS list_id, list.name, list.read_at, list.complete, {ERASED} AS erased,
                list.record_count, list.previous_count, token.name AS token_name,
                list.columns
         FROM custom_lists list
         JOIN api_tokens token
           ON (token.workspace_id, token.id) = (list.workspace_id, list.api_token_id)
         WHERE list.workspace_id = $1 AND list.id = $2"
    )))
    .bind(workspace)
    .bind(list)
    .fetch_optional(connection)
    .await
}

/// The records of a list's latest send, by name.
pub(crate) async fn records(
    connection: &mut PgConnection,
    workspace: &str,
    list: Option<i64>,
) -> Result<Vec<ListRecord>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id::text AS id, record_key, name, email, serial_number, fields
         FROM custom_list_records
         WHERE workspace_id = $1 AND list_id = $2 AND left_at IS NULL
         ORDER BY COALESCE(name, email, record_key), id",
    )
    .bind(workspace)
    .bind(list)
    .fetch_all(connection)
    .await
}

/// A list that was sent at least once, as the form of a custom test offers it.
#[derive(FromRow)]
pub(crate) struct SentList {
    pub id: String,
    pub name: String,
    pub read_at: DateTime<Utc>,
    pub complete: bool,
    pub record_count: i32,
    pub columns: DbJson<Vec<Column>>,
    pub has_name: bool,
    pub has_email: bool,
    pub has_serial_number: bool,
}

pub(crate) async fn sent_lists(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<SentList>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT list.id::text AS id, list.name, list.read_at,
                list.complete AND NOT {ERASED} AS complete, list.record_count, list.columns,
                COALESCE(held.has_name, FALSE) AS has_name,
                COALESCE(held.has_email, FALSE) AS has_email,
                COALESCE(held.has_serial_number, FALSE) AS has_serial_number
         FROM custom_lists list
         LEFT JOIN LATERAL (
             SELECT bool_or(record.name IS NOT NULL) AS has_name,
                    bool_or(record.email IS NOT NULL) AS has_email,
                    bool_or(record.serial_number IS NOT NULL) AS has_serial_number
             FROM custom_list_records record
             WHERE record.workspace_id = $1 AND record.list_id = list.id
               AND record.left_at IS NULL
         ) held ON TRUE
         WHERE list.workspace_id = $1 AND list.read_at IS NOT NULL
         ORDER BY lower(list.name), list.id"
    )))
    .bind(workspace)
    .fetch_all(connection)
    .await
}

/// The name of a list a test is about to use, which can't be removed until the caller's transaction
/// ends.
pub(crate) async fn name_for_use(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT name FROM custom_lists WHERE workspace_id = $1 AND id = $2 FOR KEY SHARE",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(connection)
    .await
}

/// A test or an API token that uses a list.
#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CustomListUse)]
pub struct ListUse {
    id: String,
    name: String,
}

/// The latest send of a list.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CustomListSend)]
pub struct LatestSend {
    /// When the sender read the records from their system.
    read_at: DateTime<Utc>,
    received_at: DateTime<Utc>,
    /// Whether the sender stated that the records are the whole list.
    complete: bool,
    /// Whether some of the records were erased since, so that the list is no longer whole.
    erased: bool,
    /// Whether the records are too old for a test to decide on.
    outdated: bool,
    record_count: i32,
    /// How many records the send before held, when this one holds half of them or fewer.
    #[schema(required = true)]
    shrunk_from: Option<i32>,
    /// The API token that sent it.
    token_name: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CustomList {
    id: String,
    name: String,
    created_at: DateTime<Utc>,
    /// Null before the first send.
    #[schema(required = true)]
    latest: Option<LatestSend>,
    columns: Vec<Column>,
    /// The tests in use that read the list. It can't be removed while there are any.
    tests: Vec<ListUse>,
    /// The API tokens that may send it.
    tokens: Vec<ListUse>,
}

#[derive(FromRow)]
struct ListRow {
    id: String,
    name: String,
    created_at: DateTime<Utc>,
    read_at: Option<DateTime<Utc>>,
    received_at: Option<DateTime<Utc>>,
    complete: Option<bool>,
    erased: Option<bool>,
    record_count: Option<i32>,
    previous_count: Option<i32>,
    token_name: Option<String>,
    columns: DbJson<Vec<Column>>,
    tests: DbJson<Vec<ListUse>>,
    tokens: DbJson<Vec<ListUse>>,
}

impl From<ListRow> for CustomList {
    fn from(row: ListRow) -> Self {
        let latest = || {
            let (read_at, record_count) = (row.read_at?, row.record_count?);
            Some(LatestSend {
                read_at,
                received_at: row.received_at?,
                complete: row.complete?,
                erased: row.erased.unwrap_or_default(),
                outdated: outdated(read_at),
                record_count,
                shrunk_from: shrunk_from(record_count, row.previous_count),
                token_name: row.token_name.clone()?,
            })
        };
        Self {
            latest: latest(),
            id: row.id,
            name: row.name,
            created_at: row.created_at,
            columns: row.columns.0,
            tests: row.tests.0,
            tokens: row.tokens.0,
        }
    }
}

/// SQL: the tests in use whose conditions name `list`, as a JSON array.
const TESTS: &str =
    "(SELECT COALESCE(jsonb_agg(jsonb_build_object('id', rule.id, 'name', rule.title)
                                                ORDER BY lower(rule.title), rule.id), '[]'::jsonb)
      FROM custom_rules rule
      WHERE rule.workspace_id = list.workspace_id AND rule.retired_at IS NULL
        AND list.id::text IN (rule.conditions->'sourceList'->>'id',
                              rule.conditions->'comparedWith'->'sourceList'->>'id'))";

async fn stored_lists(
    connection: &mut PgConnection,
    workspace: &str,
    id: Option<i64>,
) -> Result<Vec<CustomList>, AppError> {
    let rows: Vec<ListRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT list.id::text AS id, list.name, list.created_at, list.read_at, list.received_at,
                list.complete, {ERASED} AS erased, list.record_count, list.previous_count,
                sender.name AS token_name, list.columns, {TESTS} AS tests,
                (SELECT COALESCE(jsonb_agg(jsonb_build_object('id', token.id::text,
                                                              'name', token.name)
                                           ORDER BY lower(token.name), token.id), '[]'::jsonb)
                 FROM api_token_custom_lists granted
                 JOIN api_tokens token
                   ON (token.workspace_id, token.id) = (granted.workspace_id, granted.token_id)
                 WHERE granted.workspace_id = $1 AND granted.list_id = list.id
                   AND token.revoked_at IS NULL
                   AND (token.expires_at IS NULL OR token.expires_at > statement_timestamp()))
                    AS tokens
         FROM custom_lists list
         LEFT JOIN api_tokens sender
           ON (sender.workspace_id, sender.id) = (list.workspace_id, list.api_token_id)
         WHERE list.workspace_id = $1 AND ($2::bigint IS NULL OR list.id = $2)
         ORDER BY lower(list.name), list.id"
    )))
    .bind(workspace)
    .bind(id)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(rows.into_iter().map(CustomList::from).collect())
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CustomLists {
    access: Member,
    lists: Vec<CustomList>,
}

#[utoipa::path(
    get, path = "/api/custom-lists", operation_id = "listCustomLists", tag = "custom_rules",
    responses(
        (status = 200, description = "The lists the workspace sends from its own systems, by name, each with its latest send and the tests that read it", body = CustomLists),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 500, description = "The lists could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<CustomLists>, AppError> {
    let (mut tx, access) = access::guard(&state, &headers).await?;
    let lists = stored_lists(&mut tx, &access.workspace_id, None).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(CustomLists { access, lists }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateCustomList {
    request_id: String,
    /// What the list holds, such as `Badge system`. It can't change later.
    #[schema(min_length = 1, max_length = 160)]
    name: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SavedCustomList {
    access: Member,
    list: CustomList,
}

#[utoipa::path(
    post, path = "/api/custom-lists", operation_id = "createCustomList", tag = "custom_rules",
    request_body = CreateCustomList,
    responses(
        (status = 200, description = "List added and recorded in Activity. It holds nothing until an API token sends it. Repeating the request ID with the same request returns the list", body = SavedCustomList),
        (status = 400, description = "Invalid name or request ID", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 409, description = "custom_list_name_taken: another list has the name; custom_list_limit: the workspace has 20 lists; request_id_reused: the request ID was used for a different request", body = ApiError),
        (status = 500, description = "The list could not be added", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateCustomList>, JsonRejection>,
) -> Result<Json<SavedCustomList>, AppError> {
    // One list is added at a time, so the limit holds.
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid_code(ErrorCode::InvalidCustomList))?;
    let name = validation::single_line_text(&input.name, TITLE_MAX)
        .filter(|_| valid_id(&input.request_id))
        .ok_or_else(|| invalid_code(ErrorCode::InvalidCustomList))?;
    let earlier: Option<(i64, bool)> = sqlx::query_as(
        "SELECT id, name = $4 FROM custom_lists
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
    )
    .bind(&actor.workspace_id)
    .bind(&actor.member_id)
    .bind(&input.request_id)
    .bind(&name)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let id = match earlier {
        Some((id, true)) => id,
        Some((_, false)) => return Err(conflict(ErrorCode::RequestIdReused)),
        None => {
            let (lists, taken): (i64, bool) = sqlx::query_as(
                "SELECT count(*), COALESCE(bool_or(lower(name) = lower($2)), FALSE)
                 FROM custom_lists WHERE workspace_id = $1",
            )
            .bind(&actor.workspace_id)
            .bind(&name)
            .fetch_one(&mut *tx)
            .await
            .map_err(database_unavailable)?;
            if taken {
                return Err(conflict(ErrorCode::CustomListNameTaken));
            }
            if lists >= LISTS_MAX {
                return Err(conflict(ErrorCode::CustomListLimit));
            }
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO custom_lists (workspace_id, name, created_by_member_id, request_id)
                 VALUES ($1, $2, $3, $4) RETURNING id",
            )
            .bind(&actor.workspace_id)
            .bind(&name)
            .bind(&actor.member_id)
            .bind(&input.request_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(database_input)?;
            program_record(
                &mut tx,
                &actor,
                "custom_list_created",
                ProgramRecord::named(id, &name),
            )
            .await?;
            id
        }
    };
    let list = stored_lists(&mut tx, &actor.workspace_id, Some(id))
        .await?
        .pop()
        .ok_or_else(not_found)?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(SavedCustomList {
        access: actor,
        list,
    }))
}

/// Takes the lock every deletion of people records takes, so that no hold is placed on a record
/// while it is deleted, then the lock on their retention rule: the order
/// `open_compliance_audit::evidence_retention::engine` documents.
async fn lock_people_records(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), AppError> {
    for statement in [
        "SELECT pg_advisory_xact_lock(
             hashtextextended('evidence-retention-lifecycle:' || $1 || ':people_records', 0))",
        "SELECT pg_advisory_xact_lock_shared(
             hashtextextended('evidence-retention-rule:' || $1 || ':people_records', 0))",
    ] {
        sqlx::query(statement)
            .bind(workspace)
            .execute(&mut *connection)
            .await
            .map_err(database_unavailable)?;
    }
    Ok(())
}

/// SQL: whether a legal hold covers `record`.
const HELD: &str = "EXISTS (
    SELECT 1 FROM evidence_legal_holds hold
    WHERE hold.workspace_id = record.workspace_id AND hold.evidence_class = 'people_records'
      AND hold.released_at IS NULL
      AND (hold.record_id IS NULL OR hold.record_id = 'custom_list_record:' || record.id::text))";

#[utoipa::path(
    delete, path = "/api/custom-lists/{listId}", operation_id = "removeCustomList",
    tag = "custom_rules",
    params(("listId" = String, Path, description = "The list's identifier")),
    responses(
        (status = 200, description = "List removed with its records and recorded in Activity. Tokens can no longer send it. Results of retired tests stay", body = CustomLists),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Unknown list, or unavailable in the public demo", body = ApiError),
        (status = 409, description = "custom_list_in_use: a test in use reads the list; custom_list_held: a legal hold covers one of its records", body = ApiError),
        (status = 500, description = "The list could not be removed", body = ApiError)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<CustomLists>, AppError> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    let id = path
        .ok()
        .and_then(|Path(id)| validation::positive_id(&id).ok())
        .ok_or_else(not_found)?;
    lock_people_records(&mut tx, &actor.workspace_id).await?;
    // Waits for a test that is being saved with this list.
    let name: String = sqlx::query_scalar(
        "SELECT name FROM custom_lists WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&actor.workspace_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)?;
    let (used, held): (bool, bool) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {TESTS} <> '[]'::jsonb,
                EXISTS (SELECT 1 FROM custom_list_records record
                        WHERE record.workspace_id = $1 AND record.list_id = $2 AND {HELD})
         FROM custom_lists list WHERE list.workspace_id = $1 AND list.id = $2"
    )))
    .bind(&actor.workspace_id)
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    if used {
        return Err(conflict(ErrorCode::CustomListInUse));
    }
    if held {
        return Err(conflict(ErrorCode::CustomListHeld));
    }
    sqlx::query("DELETE FROM custom_lists WHERE workspace_id = $1 AND id = $2")
        .bind(&actor.workspace_id)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(database_unavailable)?;
    program_record(
        &mut tx,
        &actor,
        "custom_list_removed",
        ProgramRecord::named(id, &name),
    )
    .await?;
    let lists = stored_lists(&mut tx, &actor.workspace_id, None).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(CustomLists {
        access: actor,
        lists,
    }))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FindRecords {
    /// Text any value of the record holds, such as a person's email. Case does not count. Without
    /// it, the first records of every list.
    #[serde(default)]
    search: String,
}

/// A record of a list that holds the text, named the way an erasure or a legal hold names it.
#[derive(Serialize, FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FoundListRecord {
    /// The people record: `custom_list_record:<id>`.
    record_id: String,
    list_name: String,
    /// The record's ID in the system it comes from.
    record_key: String,
    #[schema(required = true)]
    name: Option<String>,
    #[schema(required = true)]
    email: Option<String>,
    #[schema(required = true)]
    serial_number: Option<String>,
    /// Every column the record holds, as it was sent.
    #[sqlx(json)]
    #[schema(value_type = HashMap<String, Object>)]
    fields: Map<String, Value>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FoundListRecords {
    access: Member,
    /// The first 30.
    records: Vec<FoundListRecord>,
    /// Whether more records hold the text.
    has_more: bool,
}

#[utoipa::path(
    get, path = "/api/custom-lists/records", operation_id = "findCustomListRecords",
    tag = "custom_rules",
    params(FindRecords),
    responses(
        (status = 200, description = "Records of the workspace's own lists that hold the text, to answer or erase what a person asks about", body = FoundListRecords),
        (status = 400, description = "Text that is too long", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 500, description = "The records could not be read", body = ApiError)
    )
)]
pub async fn find_records(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<FindRecords>, QueryRejection>,
) -> Result<Json<FoundListRecords>, AppError> {
    let (mut tx, access) = access::guard(&state, &headers).await?;
    let search = query
        .ok()
        .and_then(|Query(query)| match query.search.trim() {
            "" => Some(String::new()),
            text => validation::single_line_text(text, TITLE_MAX),
        })
        .ok_or_else(|| invalid_code(ErrorCode::InvalidCustomList))?;
    let mut records: Vec<FoundListRecord> = sqlx::query_as(
        "SELECT 'custom_list_record:' || record.id AS record_id, list.name AS list_name,
                record.record_key, record.name, record.email, record.serial_number,
                record.fields
         FROM custom_list_records record
         JOIN custom_lists list
           ON (list.workspace_id, list.id) = (record.workspace_id, record.list_id)
         WHERE record.workspace_id = $1
           AND (strpos(lower(concat_ws(E'\\n', record.record_key, record.name, record.email,
                                       record.serial_number)), lower($2)) > 0
                OR EXISTS (SELECT 1 FROM jsonb_each_text(record.fields) field
                           WHERE strpos(lower(field.value), lower($2)) > 0))
         ORDER BY lower(list.name), record.id
         LIMIT $3",
    )
    .bind(&access.workspace_id)
    .bind(&search)
    .bind(i64::try_from(PAGE_SIZE + 1).unwrap_or(i64::MAX))
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    let has_more = records.len() > PAGE_SIZE;
    records.truncate(PAGE_SIZE);
    Ok(Json(FoundListRecords {
        access,
        records,
        has_more,
    }))
}

/// One record as a script sends it.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CustomListRecord)]
struct NewRecord {
    /// The record's ID in the system it comes from. Each may appear once.
    #[schema(min_length = 1, max_length = 160)]
    id: String,
    #[serde(default)]
    #[schema(max_length = 160)]
    name: Option<String>,
    #[serde(default)]
    #[schema(max_length = 254)]
    email: Option<String>,
    #[serde(default)]
    #[schema(max_length = 160)]
    serial_number: Option<String>,
    /// The columns a test can read: text of at most 500 characters, numbers, `true` or `false`.
    /// `null` and empty text say that the value is known to be missing; a column left out is
    /// unknown.
    #[serde(default, deserialize_with = "columns_once")]
    #[schema(value_type = HashMap<String, Object>)]
    fields: Map<String, Value>,
}

/// The columns of a record, refused when one is named twice: JSON leaves open which value counts.
fn columns_once<'de, D: Deserializer<'de>>(input: D) -> Result<Map<String, Value>, D::Error> {
    struct Columns;
    impl<'de> de::Visitor<'de> for Columns {
        type Value = Map<String, Value>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("an object with the record's columns")
        }

        fn visit_map<A: de::MapAccess<'de>>(self, mut input: A) -> Result<Self::Value, A::Error> {
            let mut columns = Map::new();
            while let Some((name, value)) = input.next_entry()? {
                if columns.insert(name, value).is_some() {
                    return Err(de::Error::custom("fields names a column twice"));
                }
            }
            Ok(columns)
        }
    }
    input.deserialize_map(Columns)
}

/// The whole content of a list, read at one moment.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SendCustomList {
    /// When the records were read from their system. A time in the future counts as now.
    read_at: DateTime<Utc>,
    /// How many records you meant to send. A send that holds another number is refused.
    expected_count: usize,
    /// Whether the records are everything the list should hold. If not, a test on the list decides
    /// nothing.
    complete: bool,
    #[schema(max_items = 5000)]
    records: Vec<NewRecord>,
}

/// Why the records of a send were refused.
#[derive(Serialize, ToSchema)]
pub struct RecordsRefused {
    #[schema(value_type = ErrorCode)]
    error: &'static str,
    /// What is wrong and where, such as `records[3].email is not an email address`.
    problem: String,
}

fn refused(problem: String) -> AppError {
    let code = ErrorCode::InvalidRecords;
    AppError::with_payload(
        StatusCode::BAD_REQUEST,
        code,
        RecordsRefused {
            error: code.as_str(),
            problem,
        },
    )
}

/// The records of a send as they are stored, column by column of the table.
#[derive(Default)]
struct Rows {
    keys: Vec<String>,
    names: Vec<Option<String>>,
    emails: Vec<Option<String>>,
    serial_numbers: Vec<Option<String>>,
    fields: Vec<String>,
    columns: Vec<Column>,
}

impl Rows {
    /// The records checked, or what is wrong with the first one that can't be stored.
    fn checked(records: Vec<NewRecord>) -> Result<Self, String> {
        if records.len() > RECORDS_MAX {
            return Err(format!("records holds more than {RECORDS_MAX}"));
        }
        let mut rows = Self::default();
        let mut seen = HashSet::new();
        let mut columns: BTreeMap<String, Option<ColumnType>> = BTreeMap::new();
        for (at, record) in records.into_iter().enumerate() {
            let line = |value: &str, member: &str| {
                validation::single_line_text(value, TITLE_MAX).ok_or_else(|| {
                    format!("records[{at}].{member} is not one line of 1 to {TITLE_MAX} characters")
                })
            };
            let optional = |value: Option<String>| value.filter(|value| !value.trim().is_empty());
            let key = line(&record.id, "id")?;
            if !seen.insert(key.clone()) {
                return Err(format!("records[{at}].id appears twice"));
            }
            rows.keys.push(key);
            rows.names.push(
                optional(record.name)
                    .map(|name| line(&name, "name"))
                    .transpose()?,
            );
            rows.serial_numbers.push(
                optional(record.serial_number)
                    .map(|number| line(&number, "serialNumber"))
                    .transpose()?,
            );
            rows.emails.push(
                optional(record.email)
                    .map(|email| {
                        validation::valid_email(&email)
                            .ok_or_else(|| format!("records[{at}].email is not an email address"))
                    })
                    .transpose()?,
            );
            let mut fields = Map::new();
            for (name, value) in record.fields {
                let name = line(&name, "fields has a column name that")?;
                let kind = match &value {
                    Value::Null => None,
                    Value::Bool(_) => Some(ColumnType::YesNo),
                    Value::Number(_) => Some(ColumnType::Number),
                    Value::String(text)
                        if text.chars().count() <= VALUE_MAX && !text.contains('\0') =>
                    {
                        (!text.trim().is_empty()).then_some(ColumnType::Text)
                    }
                    _ => {
                        return Err(format!(
                            "records[{at}].fields holds a value that is not text of at most \
                             {VALUE_MAX} characters, a number, true, false or null"
                        ));
                    }
                };
                let column = columns.entry(name.clone()).or_insert(kind);
                *column = match (*column, kind) {
                    (Some(before), Some(now)) if before != now => Some(ColumnType::Text),
                    (before, now) => before.or(now),
                };
                if fields.insert(name, value).is_some() {
                    return Err(format!("records[{at}].fields names a column twice"));
                }
            }
            if columns.len() > COLUMNS_MAX {
                return Err(format!("the records hold more than {COLUMNS_MAX} columns"));
            }
            rows.fields.push(Value::Object(fields).to_string());
        }
        rows.columns = columns
            .into_iter()
            .map(|(name, kind)| Column { name, kind })
            .collect();
        Ok(rows)
    }

    /// Gives a column that holds no value the type it had in the send before.
    fn keep_types(&mut self, before: &[Column]) {
        for column in &mut self.columns {
            column.kind = column.kind.or_else(|| {
                before
                    .iter()
                    .find(|other| other.name == column.name)
                    .and_then(|other| other.kind)
            });
        }
    }
}

/// What a send stored. It never holds the records.
#[derive(Serialize, FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SentCustomList {
    list_id: String,
    read_at: DateTime<Utc>,
    received_at: DateTime<Utc>,
    complete: bool,
    record_count: i32,
    /// How many records the send before held; null for the first one.
    #[schema(required = true)]
    previous_count: Option<i32>,
}

/// The list as its latest send left it, locked against another one.
#[derive(FromRow)]
struct LockedList {
    name: String,
    read_at: Option<DateTime<Utc>>,
    received_at: Option<DateTime<Utc>>,
    api_token_id: Option<i64>,
    idempotency_key: Option<String>,
    request_digest: Option<Vec<u8>>,
    columns: DbJson<Vec<Column>>,
    now: DateTime<Utc>,
}

#[utoipa::path(
    post, path = "/api/v1/custom-lists/{listId}/records", operation_id = "sendCustomList",
    params(
        ("listId" = String, Path, description = "The list's identifier"),
        ("Idempotency-Key" = String, Header, description = "Lowercase letters, digits, hyphens and underscores, at most 64. The latest send sent again with the same key and the same request is answered as before and stores nothing")
    ),
    request_body = SendCustomList,
    responses(
        (status = 201, description = "The records replaced the list and the send was recorded in Activity under the token's name", body = SentCustomList),
        (status = 200, description = "This was the list's latest send already", body = SentCustomList),
        (status = 400, description = "Missing, repeated or invalid idempotency key; invalid_records, with what is wrong and where; or record_count_mismatch: the records are not as many as expectedCount. The list stays as it was", body = RecordsRefused),
        (status = 403, description = "scope_not_granted, recorded in Activity: the token does not name this list, the list does not exist, or the path names no list", body = ApiError),
        (status = 404, description = "Token routes are unavailable in public demo mode", body = ApiError),
        (status = 409, description = "idempotency_key_reused: the latest send had this key with a different request; records_older_than_stored: the list holds records read at the same time or later", body = ApiError),
        (status = 413, description = "The request is larger than 2 MiB", body = ApiError),
        (status = 429, description = "records_sent_too_soon: the list was sent less than 5 minutes ago. Retry-After says how many seconds to wait", body = ApiError),
        (status = 500, description = "The records could not be stored", body = ApiError)
    )
)]
pub async fn push(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<(StatusCode, Json<SentCustomList>), AppError> {
    let (mut tx, token) = api_tokens::guard(&state, &headers).await?;
    // A path that names no possible list is refused like a list outside the token's scope.
    let list = path
        .ok()
        .and_then(|Path(id)| validation::positive_id(&id).ok());
    let granted: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM api_token_custom_lists
                        WHERE workspace_id = $1 AND token_id = $2 AND list_id = $3)",
    )
    .bind(&token.workspace_id)
    .bind(token.principal_id())
    .bind(list)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let Some(list) = list.filter(|_| granted) else {
        return Err(api_tokens::refuse_out_of_scope(tx, &token).await);
    };
    // Exactly one key: a request that carries several names no single send.
    let mut keys = headers.get_all(IDEMPOTENCY_KEY_HEADER).iter();
    let key = keys
        .next()
        .filter(|_| keys.next().is_none())
        .and_then(|value| value.to_str().ok())
        .filter(|key| valid_id(key))
        .ok_or_else(|| invalid_code(ErrorCode::IdempotencyKeyRequired))?;
    let body = body.map_err(|error| match error.status() {
        StatusCode::PAYLOAD_TOO_LARGE => AppError::payload_too_large(ErrorCode::PayloadTooLarge),
        _ => refused(error.body_text()),
    })?;
    let digest = Sha256::digest(&body).to_vec();
    let input: SendCustomList =
        serde_json::from_slice(&body).map_err(|error| refused(error.to_string()))?;
    if input.records.len() != input.expected_count {
        return Err(invalid_code(ErrorCode::RecordCountMismatch));
    }
    let (read_at, complete) = (input.read_at, input.complete);
    let rows = Rows::checked(input.records).map_err(refused)?;
    let (status, sent) =
        store(&mut tx, &token, list, key, &digest, read_at, complete, rows).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok((status, Json(sent)))
}

#[allow(clippy::too_many_arguments)]
async fn store(
    tx: &mut Transaction<'static, Postgres>,
    token: &ApiToken,
    list: i64,
    key: &str,
    digest: &[u8],
    read_at: DateTime<Utc>,
    complete: bool,
    mut rows: Rows,
) -> Result<(StatusCode, SentCustomList), AppError> {
    let workspace = &token.workspace_id;
    lock_people_records(tx, workspace).await?;
    let locked: LockedList = sqlx::query_as(
        "SELECT name, read_at, received_at, api_token_id, idempotency_key, request_digest, columns,
                clock_timestamp() AS now
         FROM custom_lists WHERE workspace_id = $1 AND id = $2
         FOR NO KEY UPDATE",
    )
    .bind(workspace)
    .bind(list)
    .fetch_optional(&mut **tx)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)?;
    let repeated = locked.idempotency_key.as_deref() == Some(key)
        && locked.api_token_id == Some(token.principal_id());
    if repeated && locked.request_digest.as_deref() != Some(digest) {
        return Err(conflict(ErrorCode::IdempotencyKeyReused));
    }
    if !repeated {
        // The database keeps microseconds: a finer time would read back as another one.
        let read_at = read_at.trunc_subsecs(6).min(locked.now);
        if locked.read_at.is_some_and(|stored| read_at <= stored) {
            return Err(conflict(ErrorCode::RecordsOlderThanStored));
        }
        let wait = locked.received_at.map_or(Duration::zero(), |received| {
            received + Duration::minutes(SEND_EVERY_MINUTES) - locked.now
        });
        if wait > Duration::zero() {
            return Err(
                AppError::too_many_requests(ErrorCode::RecordsSentTooSoon).with_header(
                    header::RETRY_AFTER,
                    HeaderValue::from(wait.num_seconds() + 1),
                ),
            );
        }
        rows.keep_types(&locked.columns.0);
        replace(tx, workspace, list, read_at, &rows).await?;
        sqlx::query(
            "UPDATE custom_lists
             SET read_at = $3, received_at = $4, complete = $5, previous_count = record_count,
                 record_count = $6, columns = $7, api_token_id = $8, idempotency_key = $9,
                 request_digest = $10
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace)
        .bind(list)
        .bind(read_at)
        .bind(locked.now)
        .bind(complete)
        .bind(i32::try_from(rows.keys.len()).unwrap_or(i32::MAX))
        .bind(DbJson(&rows.columns))
        .bind(token.principal_id())
        .bind(key)
        .bind(digest)
        .execute(&mut **tx)
        .await
        .map_err(database_input)?;
        sqlx::query(
            "INSERT INTO access_events (workspace_id, member_id, kind, api_token_id, program_record)
             VALUES ($1, $2, 'custom_list_sent', $3, $4)",
        )
        .bind(workspace)
        .bind(&token.actor_id)
        .bind(token.principal_id())
        .bind(DbJson(ProgramRecord::named(list, &locked.name)))
        .execute(&mut **tx)
        .await
        .map_err(database_unavailable)?;
    }
    let sent = sqlx::query_as(
        "SELECT id::text AS list_id, read_at, received_at, complete, record_count, previous_count
         FROM custom_lists WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(list)
    .fetch_one(&mut **tx)
    .await
    .map_err(database_unavailable)?;
    let status = if repeated {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    Ok((status, sent))
}

/// Stores the records of a send in place of those before. A record the send leaves out is deleted,
/// or kept out of the list while a legal hold covers it.
async fn replace(
    connection: &mut PgConnection,
    workspace: &str,
    list: i64,
    read_at: DateTime<Utc>,
    rows: &Rows,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO custom_list_records (workspace_id, list_id, record_key, name, email,
                                          serial_number, fields, read_at)
         SELECT $1, $2, sent.record_key, sent.name, sent.email, sent.serial_number,
                sent.fields::jsonb, $3
         FROM unnest($4::text[], $5::text[], $6::text[], $7::text[], $8::text[])
              AS sent(record_key, name, email, serial_number, fields)
         ON CONFLICT (workspace_id, list_id, record_key) DO UPDATE
         SET name = EXCLUDED.name, email = EXCLUDED.email,
             serial_number = EXCLUDED.serial_number, fields = EXCLUDED.fields,
             read_at = EXCLUDED.read_at, left_at = NULL",
    )
    .bind(workspace)
    .bind(list)
    .bind(read_at)
    .bind(&rows.keys)
    .bind(&rows.names)
    .bind(&rows.emails)
    .bind(&rows.serial_numbers)
    .bind(&rows.fields)
    .execute(&mut *connection)
    .await
    .map_err(database_input)?;
    for statement in [
        format!(
            "DELETE FROM custom_list_records record
             WHERE record.workspace_id = $1 AND record.list_id = $2 AND record.read_at <> $3
               AND NOT {HELD}"
        ),
        "UPDATE custom_list_records SET left_at = statement_timestamp()
         WHERE workspace_id = $1 AND list_id = $2 AND read_at <> $3 AND left_at IS NULL"
            .to_owned(),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .bind(workspace)
            .bind(list)
            .bind(read_at)
            .execute(&mut *connection)
            .await
            .map_err(database_unavailable)?;
    }
    Ok(())
}
