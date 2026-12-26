//! What people state about their own work computer, for a company without a device manager.
//!
//! A statement is the person's own word. It is kept apart from the devices the device managers report:
//! no test, count or onboarding step reads it. Whoever has a computer in a connected device manager is
//! not asked. It stands until `renew_on`, then the person is asked again; earlier ones are kept. Only the
//! person and the members who manage the program read them, and an erasure of the person's details
//! deletes them.

use std::collections::{BTreeMap, BTreeSet};

use axum::{
    Json,
    extract::{
        Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_connectors::device_roster::Platform;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, PgPool};
use utoipa::{IntoParams, ToSchema};

use super::{DeviceOwner, PAGE_SIZE, people_by_digest, read_devices};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    control_register::policies::audience::ensure_workspace_members_present_in_tx,
    errors,
    route_guard::{ANY_INTERNAL_MEMBER, Admits},
    validation,
};

/// Who works here and can be asked: every internal member and every participant. An auditor or a
/// tester from outside is not.
pub const STAFF: Admits = ANY_INTERNAL_MEMBER.or(&[Role::Participant]);
/// Days a statement stands before the person has to renew it.
const VALID_DAYS: i32 = 90;
/// Days a person has to answer from the day they can be asked.
const FIRST_DUE_DAYS: i32 = 14;
/// Days before the end of a statement from which My work asks for the next one.
const RENEWAL_NOTICE_DAYS: i32 = 14;
/// How many earlier statements of a person are read, newest first.
const EARLIER_SHOWN: i64 = 50;
/// How often [`run_askable_sweep`] looks who can be asked.
const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(600);

/// The title of the request in My work. The web and the emails show it in the reader's language.
pub const WORK_TITLE: &str = "State your computer's settings";

/// A person's answer to one setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum StatedSetting {
    Yes,
    No,
    Unsure,
}

/// The operating system of a computer somebody states the settings of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum StatedPlatform {
    Macos,
    Windows,
    Linux,
    Chromeos,
    Other,
}

/// What a person stated about their own work computer. Nothing has verified it.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ComputerStatement {
    pub platform: StatedPlatform,
    pub disk_encryption: StatedSetting,
    pub screen_lock: StatedSetting,
    /// Whether updates of the operating system are installed automatically.
    pub updates: StatedSetting,
    pub malware_protection: StatedSetting,
    pub stated_at: DateTime<Utc>,
    /// The last day the statement stands.
    pub renew_on: NaiveDate,
    /// Whether it still stands today (UTC): never once it is over or a newer one took its place.
    pub current: bool,
}

/// The signed-in member's own computer: whether they are asked about it, and what they last stated.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OwnComputer {
    /// False once the workspace stopped asking, or a device manager reports a computer of theirs.
    pub asked: bool,
    #[schema(required = true)]
    pub statement: Option<ComputerStatement>,
    /// The up to 50 statements before it, newest first.
    pub earlier: Vec<ComputerStatement>,
}

/// One person with what they stated about their computer, or that they have not yet.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PersonStatement {
    pub person: DeviceOwner,
    /// False for somebody who stated it earlier and is no longer asked.
    pub asked: bool,
    /// The day the first or the next statement is due; null when they are not asked.
    #[schema(required = true)]
    pub due_on: Option<NaiveDate>,
    pub overdue: bool,
    #[schema(required = true)]
    pub statement: Option<ComputerStatement>,
    /// The up to 50 statements before it, newest first; only when `person` asks for one person.
    #[schema(required = true)]
    pub earlier: Option<Vec<ComputerStatement>>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceStatementPage {
    pub access: Member,
    /// Whether the workspace asks its people now.
    pub asking: bool,
    /// Those with something to follow up first.
    pub people: Vec<PersonStatement>,
    /// Active people who cannot be asked, because they have no account here.
    pub without_account: i64,
    pub total: i64,
    pub page: i64,
    pub page_size: i64,
}

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct StatementQuery {
    /// Only this directory person.
    pub person: Option<String>,
    /// 1-based page of up to 50 people.
    pub page: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AskForStatements {
    pub workspace_id: String,
    pub member_id: String,
    /// False stops asking; what people stated stays.
    pub asking: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StateOwnComputer {
    pub workspace_id: String,
    pub member_id: String,
    pub platform: StatedPlatform,
    pub disk_encryption: StatedSetting,
    pub screen_lock: StatedSetting,
    pub updates: StatedSetting,
    pub malware_protection: StatedSetting,
}

/// SQL: the day the next statement of a person is due: the end of the one they made (`statement`), and
/// never before they had their days to answer since they can be asked (`askable`). Somebody the sweep
/// has not seen yet can be asked since today.
fn due_sql() -> String {
    format!(
        "GREATEST(statement.renew_on,
                  (COALESCE(askable.askable_since, statement_timestamp()) AT TIME ZONE 'UTC')::date
                      + {FIRST_DUE_DAYS})"
    )
}

/// SQL joins: since when `person` can be asked (`askable`) and their newest statement (`statement`).
const ASKABLE_AND_STATEMENT: &str = "LEFT JOIN device_statement_askable askable
      ON (askable.workspace_id, askable.person_id) = (person.workspace_id, person.id)
    LEFT JOIN LATERAL (
        SELECT * FROM device_statements newest
        WHERE (newest.workspace_id, newest.person_id) = (person.workspace_id, person.id)
        ORDER BY newest.id DESC LIMIT 1) statement ON TRUE";

/// SQL predicate: `person` works here, has an account and is not excluded from what the program asks.
fn can_be_asked_sql() -> String {
    format!(
        "person.active AND {}
         AND NOT EXISTS (
             SELECT 1 FROM policy_directory_exclusions exclusion
             WHERE (exclusion.workspace_id, exclusion.person_id) = (person.workspace_id, person.id)
               AND exclusion.policy_id IS NULL AND exclusion.ended_at IS NULL)",
        STAFF.holder_sql("person.workspace_id", "person.member_id")
    )
}

/// SQL predicate: a connected device manager reports a computer of `person`, somebody of workspace `$1`,
/// by the digest of their email as `device_roster::owner_digest` makes it.
const HAS_MANAGED_COMPUTER: &str = "COALESCE(
    encode(sha256(convert_to(lower(NULLIF(btrim(person.email), '')), 'UTF8')), 'hex') IN (
        SELECT posture->>'ownerDigest' FROM device_rosters roster
        LEFT JOIN connector_inventory inventory
          ON (inventory.workspace_id, inventory.provider) = (roster.workspace_id, roster.provider)
        CROSS JOIN LATERAL jsonb_array_elements(roster.postures) posture
        JOIN LATERAL jsonb_array_elements(roster.roster->'devices') device
          ON device->>'id' = posture->>'deviceId'
        WHERE roster.workspace_id = $1 AND inventory.disconnected_at IS NULL
          AND posture->>'ownerDigest' IS NOT NULL
          AND device->>'platform' NOT IN ('ios', 'ipados', 'android')), FALSE)";

/// Brings up to date since when each person of a workspace that asks can be asked: a day for whoever
/// can be asked from now on, and none for whoever no longer can.
async fn refresh_askable(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    // Asking does not stop in between.
    sqlx::query("SELECT 1 FROM device_statement_requests WHERE workspace_id = $1 FOR KEY SHARE")
        .bind(workspace)
        .execute(&mut *connection)
        .await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "WITH can AS MATERIALIZED (
             SELECT person.id FROM policy_directory_people person
             JOIN device_statement_requests request ON request.workspace_id = person.workspace_id
             WHERE person.workspace_id = $1 AND {} AND NOT {HAS_MANAGED_COMPUTER}
         ), gone AS (
             DELETE FROM device_statement_askable askable
             WHERE askable.workspace_id = $1 AND askable.person_id NOT IN (SELECT id FROM can)
         )
         INSERT INTO device_statement_askable (workspace_id, person_id)
         SELECT $1, id FROM can ON CONFLICT (workspace_id, person_id) DO NOTHING",
        can_be_asked_sql()
    )))
    .bind(workspace)
    .execute(&mut *connection)
    .await?;
    Ok(())
}

/// Keeps the day each person can be asked since in every workspace that asks, every ten minutes: a
/// new account, a departure or a device manager that is disconnected changes it without a request here.
pub async fn run_askable_sweep(pool: PgPool) {
    let mut tick = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        tick.tick().await;
        let workspaces: Result<Vec<String>, _> =
            sqlx::query_scalar("SELECT workspace_id FROM device_statement_requests ORDER BY 1")
                .fetch_all(&pool)
                .await;
        match workspaces {
            Ok(workspaces) => {
                for workspace in workspaces {
                    if let Err(error) = sweep_workspace(&pool, &workspace).await {
                        tracing::warn!(workspace, %error, "Who can be asked about their computer could not be refreshed");
                    }
                }
            }
            Err(error) => {
                tracing::warn!(%error, "Who can be asked about their computer could not be refreshed");
            }
        }
    }
}

/// One workspace's part of [`run_askable_sweep`].
pub async fn sweep_workspace(pool: &PgPool, workspace: &str) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    refresh_askable(&mut tx, workspace).await?;
    tx.commit().await
}

/// SQL: the request to state their computer's settings that waits for member `$2` of workspace `$1`,
/// as a source of My work returns it.
pub fn open_work_sql() -> String {
    format!(
        "SELECT person.id::text AS id, NULL::text AS parent_id, NULL::integer AS revision,
                NULL::text AS check_id, NULL::text AS evidence_revision_digest,
                '{title}' AS title, NULL::text AS detail,
                {due} AS due_on,
                NULL::timestamptz AS waiting_since, person.member_id AS owner_member_id,
                TRUE AS owner_active, FALSE AS can_move_due_date
         FROM device_statement_requests request
         JOIN policy_directory_people person ON person.workspace_id = request.workspace_id
         {ASKABLE_AND_STATEMENT}
         WHERE request.workspace_id = $1 AND person.member_id = $2
           AND (statement.renew_on
                <= (statement_timestamp() AT TIME ZONE 'UTC')::date + {RENEWAL_NOTICE_DAYS}) IS NOT FALSE
           AND {can_be_asked} AND NOT {HAS_MANAGED_COMPUTER}",
        title = WORK_TITLE.replace('\'', "''"),
        due = due_sql(),
        can_be_asked = can_be_asked_sql(),
    )
}

/// The columns of a [`ComputerStatement`] from `statement`.
const STATEMENT_COLUMNS: &str =
    "statement.platform, statement.disk_encryption, statement.screen_lock,
    statement.updates, statement.malware_protection, statement.stated_at, statement.renew_on,
    statement.renew_on >= (statement_timestamp() AT TIME ZONE 'UTC')::date AS current";

/// What `person` stated, newest first: what counts now, and the ones before it.
async fn statements_of(
    connection: &mut PgConnection,
    workspace: &str,
    person: i64,
) -> Result<(Option<ComputerStatement>, Vec<ComputerStatement>), AppError> {
    let mut stated = sqlx::query_as::<_, ComputerStatement>(sqlx::AssertSqlSafe(format!(
        "SELECT {STATEMENT_COLUMNS} FROM device_statements statement
         WHERE statement.workspace_id = $1 AND statement.person_id = $2
         ORDER BY statement.id DESC LIMIT $3"
    )))
    .bind(workspace)
    .bind(person)
    .bind(EARLIER_SHOWN + 1)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter();
    let newest = stated.next();
    let earlier = stated
        .map(|statement| ComputerStatement {
            current: false,
            ..statement
        })
        .collect();
    Ok((newest, earlier))
}

/// The signed-in member's own computer; `None` when they are not asked and stated nothing.
pub(super) async fn own_computer(
    connection: &mut PgConnection,
    member: &Member,
) -> Result<Option<OwnComputer>, AppError> {
    let person: Option<(i64, bool)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT person.id,
                EXISTS (SELECT 1 FROM device_statement_requests request
                        WHERE request.workspace_id = person.workspace_id)
                AND {} AND NOT {HAS_MANAGED_COMPUTER}
         FROM policy_directory_people person
         WHERE person.workspace_id = $1 AND person.member_id = $2 AND person.active",
        can_be_asked_sql()
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let Some((person, asked)) = person else {
        return Ok(None);
    };
    let (statement, earlier) =
        statements_of(&mut *connection, &member.workspace_id, person).await?;
    Ok((asked || statement.is_some()).then_some(OwnComputer {
        asked,
        statement,
        earlier,
    }))
}

fn bound_to(member: &Member, workspace_id: &str, member_id: &str) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(errors::not_found());
    }
    if member_id != member.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

#[utoipa::path(
    put,
    path = "/api/devices/mine/statement",
    operation_id = "stateOwnComputer",
    description = "States the settings of the signed-in member's own work computer; what they stated before is kept as earlier answers. It is the person's own word: it changes no test result.",
    request_body = StateOwnComputer,
    responses(
        (status = 204, description = "Statement recorded; it stands for 90 days"),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "A member of the staff or matching session required", body = ApiError),
        (status = 404, description = "The workspace does not ask this member about their computer", body = ApiError),
        (status = 500, description = "Statement could not be saved", body = ApiError)
    )
)]
pub async fn state_own(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<StateOwnComputer>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to(&member, &input.workspace_id, &input.member_id)?;
    // The lock makes an erasure of the person's details wait, so nothing is stated after it.
    let person: Option<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT person.id FROM policy_directory_people person
         JOIN device_statement_requests request ON request.workspace_id = person.workspace_id
         WHERE person.workspace_id = $1 AND person.member_id = $2
           AND {} AND NOT {HAS_MANAGED_COMPUTER}
         FOR SHARE OF person",
        can_be_asked_sql()
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let person = person.ok_or_else(errors::not_found)?;
    sqlx::query(
        "INSERT INTO device_statements
             (workspace_id, person_id, platform, disk_encryption, screen_lock, updates,
              malware_protection, renew_on)
         VALUES ($1, $2, $3, $4, $5, $6, $7,
                 (statement_timestamp() AT TIME ZONE 'UTC')::date + $8::integer)",
    )
    .bind(&member.workspace_id)
    .bind(person)
    .bind(input.platform)
    .bind(input.disk_encryption)
    .bind(input.screen_lock)
    .bind(input.updates)
    .bind(input.malware_protection)
    .bind(VALID_DAYS)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    put,
    path = "/api/program/device-statements/asking",
    operation_id = "askForDeviceStatements",
    description = "Starts or stops asking everyone with an account here, and no computer in a connected device manager, to state their own computer's settings.",
    request_body = AskForStatements,
    responses(
        (status = 204, description = "Saved"),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Another workspace", body = ApiError),
        (status = 500, description = "The change could not be saved", body = ApiError)
    )
)]
pub async fn ask(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<AskForStatements>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to(&member, &input.workspace_id, &input.member_id)?;
    let changed = if input.asking {
        ensure_workspace_members_present_in_tx(&mut tx, &member.workspace_id).await?;
        sqlx::query(
            "INSERT INTO device_statement_requests (workspace_id, requested_by_member_id)
             VALUES ($1, $2) ON CONFLICT (workspace_id) DO NOTHING",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
    } else {
        sqlx::query("DELETE FROM device_statement_requests WHERE workspace_id = $1")
            .bind(&member.workspace_id)
            .execute(&mut *tx)
            .await
    }
    .map_err(errors::database_unavailable)?
    .rows_affected()
        > 0;
    if changed {
        if input.asking {
            refresh_askable(&mut tx, &member.workspace_id)
                .await
                .map_err(errors::database_unavailable)?;
        }
        access::event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            if input.asking {
                "device_statements_requested"
            } else {
                "device_statements_stopped"
            },
            None,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(FromRow)]
struct PersonRow {
    id: i64,
    display_name: String,
    email: Option<String>,
    digest: Option<String>,
    has_account: bool,
    can_be_asked: bool,
    due_on: Option<NaiveDate>,
    overdue: Option<bool>,
}

#[derive(FromRow)]
struct StatementRow {
    person_id: i64,
    #[sqlx(flatten)]
    statement: ComputerStatement,
}

/// Where a person stands in the list: a late one first, then a setting that is off, then one still to
/// come, then an unsure answer, then the rest.
fn urgency(entry: &PersonStatement) -> u8 {
    let answers = entry.statement.as_ref().map(|statement| {
        [
            statement.disk_encryption,
            statement.screen_lock,
            statement.updates,
            statement.malware_protection,
        ]
    });
    match answers {
        _ if entry.overdue => 0,
        Some(answers) if answers.contains(&StatedSetting::No) => 1,
        None => 2,
        Some(answers) if answers.contains(&StatedSetting::Unsure) => 3,
        Some(_) => 4,
    }
}

#[utoipa::path(
    get,
    path = "/api/program/device-statements",
    operation_id = "listDeviceStatements",
    params(StatementQuery),
    responses(
        (status = 200, description = "Up to 50 people with what they stated about their own computer. Nothing has verified it", body = DeviceStatementPage),
        (status = 400, description = "Invalid person or page", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 500, description = "Statements could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<StatementQuery>, QueryRejection>,
) -> Result<Json<DeviceStatementPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let person = query
        .person
        .as_deref()
        .map(validation::positive_id)
        .transpose()?;
    let page = query
        .page
        .as_deref()
        .map_or(Ok(1), validation::positive_id)?;
    let workspace = &member.workspace_id;
    let asking: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM device_statement_requests WHERE workspace_id = $1)",
    )
    .bind(workspace)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let mut statements: BTreeMap<i64, ComputerStatement> =
        sqlx::query_as::<_, StatementRow>(sqlx::AssertSqlSafe(format!(
            "SELECT DISTINCT ON (statement.person_id) statement.person_id, {STATEMENT_COLUMNS}
             FROM device_statements statement
             WHERE statement.workspace_id = $1 AND ($2::bigint IS NULL OR statement.person_id = $2)
             ORDER BY statement.person_id, statement.id DESC"
        )))
        .bind(workspace)
        .bind(person)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .into_iter()
        .map(|row| (row.person_id, row.statement))
        .collect();
    if !asking && statements.is_empty() {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(DeviceStatementPage {
            access: member,
            asking,
            people: Vec::new(),
            without_account: 0,
            total: 0,
            page,
            page_size: PAGE_SIZE as i64,
        }));
    }
    let rows = sqlx::query_as::<_, PersonRow>(sqlx::AssertSqlSafe(format!(
        "SELECT person.id, person.display_name, person.email,
                encode(sha256(convert_to(lower(NULLIF(btrim(person.email), '')), 'UTF8')), 'hex') AS digest,
                person.member_id IS NOT NULL AS has_account,
                {can_be_asked} AS can_be_asked,
                {due} AS due_on,
                {due} < (statement_timestamp() AT TIME ZONE 'UTC')::date AS overdue
         FROM policy_directory_people person
         {ASKABLE_AND_STATEMENT}
         WHERE person.workspace_id = $1 AND ($2::bigint IS NULL OR person.id = $2)
           -- Somebody who left shows only on their own page.
           AND (person.active OR $2 IS NOT NULL)
         ORDER BY lower(person.display_name), person.id",
        can_be_asked = can_be_asked_sql(),
        due = due_sql(),
    )))
    .bind(workspace)
    .bind(person)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let mut earlier = match person {
        Some(person) => Some(statements_of(&mut tx, workspace, person).await?.1),
        None => None,
    };
    let owners = people_by_digest(&mut tx, workspace).await?;
    let (devices, _) = read_devices(&mut tx, workspace, &owners).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let managed: BTreeSet<String> = devices
        .into_iter()
        .filter(|(device, _)| {
            !matches!(
                device.platform,
                Platform::Ios | Platform::Ipados | Platform::Android
            )
        })
        .filter_map(|(_, digest)| digest)
        .collect();
    let mut without_account = 0;
    let mut people = Vec::new();
    for row in rows {
        let is_managed = row
            .digest
            .as_ref()
            .is_some_and(|digest| managed.contains(digest));
        if asking && !row.has_account && !is_managed {
            without_account += 1;
        }
        let asked = asking && row.can_be_asked && !is_managed;
        let statement = statements.remove(&row.id);
        if !asked && statement.is_none() {
            continue;
        }
        people.push(PersonStatement {
            person: DeviceOwner {
                id: row.id.to_string(),
                display_name: row.display_name,
                email: row.email,
            },
            asked,
            due_on: row.due_on.filter(|_| asked),
            overdue: asked && row.overdue == Some(true),
            statement,
            earlier: earlier.take(),
        });
    }
    people.sort_by_key(urgency);
    let total = i64::try_from(people.len()).unwrap_or(i64::MAX);
    let offset = usize::try_from(page - 1)
        .unwrap_or(usize::MAX)
        .saturating_mul(PAGE_SIZE);
    Ok(Json(DeviceStatementPage {
        access: member,
        asking,
        people: people.into_iter().skip(offset).take(PAGE_SIZE).collect(),
        without_account,
        total,
        page,
        page_size: PAGE_SIZE as i64,
    }))
}
