//! Google Workspace, Okta or Microsoft Entra ID as the workspace's one source of people (#2007):
//! an operator chooses it, confirms who left behind a suspended or deleted account, and corrects
//! which accounts are people. What a directory holds and how it is judged is
//! `open_compliance_connectors::people_source`; this module reads it, brings the people directory
//! in line and answers the People, Source screen.

use std::{collections::BTreeSet, time::Duration};

use axum::{
    Json,
    extract::{
        Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::HeaderMap,
};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_connectors::{
    hr_roster, people_list,
    people_source::{self as store, AccountState, Decision, LeftOutReason, ReadFailure, Standing},
};
use serde::{Deserialize, Serialize};
use sqlx::{Connection, PgConnection};
use utoipa::{IntoParams, ToSchema};

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::Provider,
    control_register::policies::{
        MAX_BATCH_IDS,
        audience::{
            ROSTER_REF_PATTERN, apply_roster_people_in_tx, close_open_departure_in_tx,
            end_exclusion_in_tx, ensure_workspace_members_present_in_tx, exclude_person_in_tx,
        },
        distribution,
    },
    errors,
    limits::{TEXT_MAX, TITLE_MAX},
    new_hires,
    people::PersonRef,
    people_register::{PAGE_SIZE, hr_active},
    validation,
};

mod live;
pub mod schedule;

pub use live::Directories;

/// How long a request waits for the directory, under the 35 seconds the app gives it. A larger
/// directory is read by the schedule instead.
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// The last page an account list answers for.
const PAGE_MAX: i64 = 100_000;

/// Why a person an operator left out of the people list no longer counts, where their recorded
/// policies or trainings keep them in the directory.
const LEFT_OUT_REASON: &str = "Left out of the people list: this account is not a person";

/// Where the workspace's people come from.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PeopleSource {
    pub access: Member,
    /// The chosen identity provider; null while the connected HR systems are the source.
    #[schema(required = true)]
    pub source: Option<PeopleSourceState>,
    /// The connected HR systems. They are not read while an identity provider is the source.
    pub hr_systems: Vec<Provider>,
    pub options: Vec<PeopleSourceOption>,
    /// Leavers whom the HR system lists as active. A read never opens their departure again.
    pub hr_active_leavers: i64,
    /// When the HR list was read, when that is too long ago to compare it with the leavers.
    #[schema(required = true)]
    pub hr_list_outdated_as_of: Option<DateTime<Utc>>,
    pub by_hand: PeopleListByHand,
}

/// The people list kept by hand, which the people tests judge by while a member's confirmation of
/// it is in force and the workspace has no source of people.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PeopleListByHand {
    /// People recorded as working here.
    pub people: i64,
    /// People recorded as having left.
    pub left: i64,
    /// How many days a confirmation holds.
    pub confirmed_days: i32,
    /// The confirmation in force; null when there is none.
    #[schema(required = true)]
    pub confirmation: Option<people_list::Confirmation>,
    /// Every other confirmation, newest first.
    pub earlier: Vec<people_list::Confirmation>,
}

async fn by_hand(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<PeopleListByHand, sqlx::Error> {
    let (people, left): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE active), count(*) FILTER (WHERE NOT active)
         FROM policy_directory_people WHERE workspace_id = $1 AND details_erased_at IS NULL",
    )
    .bind(workspace)
    .fetch_one(&mut *connection)
    .await?;
    let now = Utc::now();
    let (in_force, earlier): (Vec<_>, Vec<_>) = people_list::confirmations(connection, workspace)
        .await?
        .into_iter()
        .partition(|confirmation| confirmation.in_force_at(now));
    Ok(PeopleListByHand {
        people,
        left,
        confirmed_days: people_list::CONFIRMED_DAYS,
        confirmation: in_force.into_iter().next(),
        earlier,
    })
}

/// The chosen identity provider and what its last read gave.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PeopleSourceState {
    pub provider: Provider,
    pub chosen_at: DateTime<Utc>,
    /// The last complete read; null before the first one.
    #[schema(required = true)]
    pub read_at: Option<DateTime<Utc>>,
    /// Why the latest attempt read nothing.
    #[schema(required = true)]
    pub failure: Option<ReadFailure>,
    pub next_read_at: DateTime<Utc>,
    /// The accounts below are the directory's present ones. While false, tests that need a people
    /// list have none.
    pub current: bool,
    pub people: i64,
    pub to_confirm: i64,
    pub left: i64,
    pub left_out: i64,
}

/// An identity provider that can be the source.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PeopleSourceOption {
    pub provider: Provider,
    pub connected: bool,
    /// The read permission the list needs, as the provider names it. The connector already holds
    /// it for its own tests, so choosing the provider asks for nothing more.
    pub permission: String,
}

fn permission(provider: Provider) -> &'static str {
    match provider {
        Provider::GoogleWorkspace => "admin.directory.user.readonly",
        Provider::Okta => "okta.users.read",
        _ => "User.Read.All",
    }
}

async fn describe(
    connection: &mut PgConnection,
    state: &AppState,
    directories: &Directories,
    access: Member,
) -> Result<PeopleSource, AppError> {
    let workspace = access.workspace_id.clone();
    let source = match store::chosen(&mut *connection, &workspace)
        .await
        .map_err(errors::database_unavailable)?
    {
        None => None,
        Some(source) => {
            let mut counts = [0_i64; 4];
            for account in store::accounts(&mut *connection, &workspace, source.provider())
                .await
                .map_err(errors::database_unavailable)?
            {
                counts[match account.standing().0 {
                    Standing::Person => 0,
                    Standing::ToConfirm => 1,
                    Standing::Left => 2,
                    Standing::LeftOut => 3,
                }] += 1;
            }
            let [people, to_confirm, left, left_out] = counts;
            Some(PeopleSourceState {
                provider: source.provider(),
                chosen_at: source.chosen_at,
                read_at: source.read_at,
                failure: if directories
                    .connected(&mut *connection, state, &workspace, source.provider())
                    .await
                    .map_err(errors::database_unavailable)?
                {
                    // Connected again since the last read: the list waits for its next one.
                    source
                        .failure
                        .filter(|failure| source.connected || *failure != ReadFailure::NotConnected)
                } else {
                    Some(ReadFailure::NotConnected)
                },
                next_read_at: source.next_read_at,
                current: source.current(),
                people,
                to_confirm,
                left,
                left_out,
            })
        }
    };
    let mut options = Vec::with_capacity(store::PROVIDERS.len());
    for provider in store::PROVIDERS {
        options.push(PeopleSourceOption {
            provider,
            connected: directories
                .connected(&mut *connection, state, &workspace, provider)
                .await
                .map_err(errors::database_unavailable)?,
            permission: permission(provider).to_owned(),
        });
    }
    let hr_active = hr_active::listed_active(&mut *connection, &workspace, None).await?;
    Ok(PeopleSource {
        source,
        hr_active_leavers: hr_active.active.len() as i64,
        hr_list_outdated_as_of: hr_active.outdated_as_of,
        by_hand: by_hand(&mut *connection, &workspace)
            .await
            .map_err(errors::database_unavailable)?,
        hr_systems: hr_roster::connected_hr_systems(connection, &workspace)
            .await
            .map_err(errors::database_unavailable)?,
        options,
        access,
    })
}

#[utoipa::path(
    get,
    path = "/api/program/people-source",
    operation_id = "readPeopleSource",
    responses(
        (status = 200, description = "Where the workspace's people come from, how the last read went and which identity providers can be chosen", body = PeopleSource),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 500, description = "The source of people could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    directories: Directories,
    headers: HeaderMap,
) -> Result<Json<PeopleSource>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let answer = describe(&mut tx, &state, &directories, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(answer))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChoosePeopleSource {
    workspace_id: String,
    member_id: String,
    /// `google_workspace`, `okta` or `entra`; null for the connected HR systems.
    #[schema(required = true)]
    provider: Option<Provider>,
}

fn bind(member: &Member, workspace: &str, actor: &str) -> Result<(), AppError> {
    if member.workspace_id != workspace {
        return Err(errors::not_found());
    }
    if member.member_id != actor {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

#[utoipa::path(
    put,
    path = "/api/program/people-source",
    operation_id = "choosePeopleSource",
    request_body = ChoosePeopleSource,
    responses(
        (status = 200, description = "The source was chosen and, for an identity provider, read", body = PeopleSource),
        (status = 400, description = "Not a source of people", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required, or the session changed", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 409, description = "The identity provider is not connected", body = ApiError),
        (status = 500, description = "The source of people could not be saved", body = ApiError)
    )
)]
pub async fn choose(
    State(state): State<AppState>,
    directories: Directories,
    headers: HeaderMap,
    payload: Result<Json<ChoosePeopleSource>, JsonRejection>,
) -> Result<Json<PeopleSource>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bind(&member, &input.workspace_id, &input.member_id)?;
    if input
        .provider
        .is_some_and(|provider| !store::is_provider(provider))
    {
        return Err(errors::invalid());
    }
    // Two operators choosing at once run one after the other, also before the first row exists.
    access::lock_workspace(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let current = store::chosen(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .map(|source| source.provider());
    if current == input.provider {
        let answer = describe(&mut tx, &state, &directories, member).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(answer));
    }
    if let Some(provider) = input.provider
        && !directories
            .connected(&mut tx, &state, &member.workspace_id, provider)
            .await
            .map_err(errors::database_unavailable)?
    {
        return Err(errors::conflict(ErrorCode::PeopleSourceNotConnected));
    }
    // The accounts of the earlier source go with its row. The people it brought in stay in the
    // directory, and so does what was decided about them.
    sqlx::query("DELETE FROM people_sources WHERE workspace_id = $1")
        .bind(&member.workspace_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    if let Some(provider) = input.provider {
        sqlx::query(
            "INSERT INTO people_sources (workspace_id, provider, chosen_by_member_id)
             VALUES ($1, $2, $3)",
        )
        .bind(&member.workspace_id)
        .bind(provider.as_str())
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
    }
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "people_source_changed",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    read_and_describe(&state, &directories, &headers, member).await
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfirmPeopleList {
    workspace_id: String,
    member_id: String,
    /// Why the list can be relied on, such as how it is kept.
    #[schema(min_length = 1, max_length = 2000)]
    reason: String,
}

#[utoipa::path(
    put,
    path = "/api/program/people-source/by-hand",
    operation_id = "confirmPeopleList",
    request_body = ConfirmPeopleList,
    responses(
        (status = 200, description = "The people list kept by hand is confirmed for 90 days, and the people tests judge by it from their next run", body = PeopleSource),
        (status = 400, description = "The reason is missing or too long", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required, or the session changed", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 409, description = "The workspace has a source of people, or its list names nobody", body = ApiError),
        (status = 500, description = "The confirmation could not be saved", body = ApiError)
    )
)]
pub async fn confirm_by_hand(
    State(state): State<AppState>,
    directories: Directories,
    headers: HeaderMap,
    payload: Result<Json<ConfirmPeopleList>, JsonRejection>,
) -> Result<Json<PeopleSource>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bind(&member, &input.workspace_id, &input.member_id)?;
    let reason = validation::text(&input.reason, TEXT_MAX)?;
    let workspace = member.workspace_id.clone();
    // Not while someone else chooses a source.
    access::lock_workspace(&mut tx, &workspace)
        .await
        .map_err(errors::database_unavailable)?;
    let has_source = store::chosen(&mut tx, &workspace)
        .await
        .map_err(errors::database_unavailable)?
        .is_some()
        || !hr_roster::connected_hr_systems(&mut tx, &workspace)
            .await
            .map_err(errors::database_unavailable)?
            .is_empty();
    if has_source {
        return Err(errors::conflict(ErrorCode::PeopleSourceInUse));
    }
    if by_hand(&mut tx, &workspace)
        .await
        .map_err(errors::database_unavailable)?
        .people
        == 0
    {
        return Err(errors::conflict(ErrorCode::PeopleListEmpty));
    }
    people_list::confirm(&mut tx, &workspace, &member.member_id, &reason)
        .await
        .map_err(errors::database_input)?;
    access::event(
        &mut tx,
        &workspace,
        &member.member_id,
        "people_list_confirmed",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let answer = describe(&mut tx, &state, &directories, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(answer))
}

#[utoipa::path(
    post,
    path = "/api/program/people-source/by-hand/withdraw",
    operation_id = "withdrawPeopleListConfirmation",
    request_body = ReadPeopleSource,
    responses(
        (status = 200, description = "No confirmation is in force, so the people tests have no people list from their next run. The confirmation stays in the history", body = PeopleSource),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required, or the session changed", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 500, description = "The confirmation could not be withdrawn", body = ApiError)
    )
)]
pub async fn withdraw_by_hand(
    State(state): State<AppState>,
    directories: Directories,
    headers: HeaderMap,
    payload: Result<Json<ReadPeopleSource>, JsonRejection>,
) -> Result<Json<PeopleSource>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bind(&member, &input.workspace_id, &input.member_id)?;
    if people_list::withdraw(&mut tx, &member.workspace_id, &member.member_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        access::event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "people_list_confirmation_withdrawn",
            None,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    let answer = describe(&mut tx, &state, &directories, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(answer))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReadPeopleSource {
    workspace_id: String,
    member_id: String,
}

#[utoipa::path(
    post,
    path = "/api/program/people-source/read",
    operation_id = "readPeopleSourceNow",
    request_body = ReadPeopleSource,
    responses(
        (status = 200, description = "The identity provider was read and the people directory brought in line, or the answer says why it could not be read", body = PeopleSource),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required, or the session changed", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 500, description = "The people read could not be saved", body = ApiError)
    )
)]
pub async fn read_now(
    State(state): State<AppState>,
    directories: Directories,
    headers: HeaderMap,
    payload: Result<Json<ReadPeopleSource>, JsonRejection>,
) -> Result<Json<PeopleSource>, AppError> {
    let member = access::current_member(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bind(&member, &input.workspace_id, &input.member_id)?;
    read_and_describe(&state, &directories, &headers, member).await
}

/// Reads the source with no transaction open, keeps the answer in one that checks the member
/// again, and describes the result. A directory too large to read while a request waits is left
/// to the schedule, which has more time.
async fn read_and_describe(
    state: &AppState,
    directories: &Directories,
    headers: &HeaderMap,
    member: Member,
) -> Result<Json<PeopleSource>, AppError> {
    let begun = {
        let mut connection = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        store::begin(&mut connection, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?
    };
    let result = match &begun {
        None => None,
        Some(read) => tokio::time::timeout(
            REQUEST_READ_TIMEOUT,
            directories.read(state, &read.workspace, read.provider),
        )
        .await
        .ok(),
    };
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, state, headers, &member).await?;
    match (&begun, &result) {
        (Some(read), Some(result)) => {
            keep(&mut tx, read, result, Some(&member.member_id)).await?;
        }
        (Some(read), None) => {
            sqlx::query(
                "UPDATE people_sources SET next_read_at = statement_timestamp()
                 WHERE workspace_id = $1 AND provider = $2",
            )
            .bind(&read.workspace)
            .bind(read.provider.as_str())
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        }
        (None, _) => {}
    }
    let answer = describe(&mut tx, state, directories, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(answer))
}

/// Stores a read and brings the people directory in line with it.
async fn keep(
    connection: &mut PgConnection,
    read: &store::Read,
    result: &Result<Vec<store::DirectoryAccount>, ReadFailure>,
    actor_member_id: Option<&str>,
) -> Result<(), AppError> {
    if !store::store(&mut *connection, read, result)
        .await
        .map_err(errors::database_input)?
    {
        return Ok(());
    }
    store::remove_erased(&mut *connection, &read.workspace, read.provider)
        .await
        .map_err(errors::database_unavailable)?;
    // Members first, so an account of someone who signs in here is matched to them.
    ensure_workspace_members_present_in_tx(&mut *connection, &read.workspace).await?;
    apply(connection, &read.workspace, actor_member_id, None).await
}

async fn apply(
    connection: &mut PgConnection,
    workspace: &str,
    actor_member_id: Option<&str>,
    only: Option<&BTreeSet<String>>,
) -> Result<(), AppError> {
    let hr_roster::Latest::One(recorded) = hr_roster::latest(&mut *connection, workspace)
        .await
        .map_err(errors::database_unavailable)?
    else {
        return Ok(());
    };
    if recorded.roster.complete {
        let today = today(&mut *connection).await?;
        apply_roster_people_in_tx(
            connection,
            workspace,
            actor_member_id,
            &recorded,
            only,
            today,
        )
        .await?;
    }
    Ok(())
}

async fn today(connection: &mut PgConnection) -> Result<NaiveDate, AppError> {
    sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)
}

/// Which accounts a list shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PeopleSourceView {
    ToConfirm,
    LeftOut,
    People,
    Left,
}

impl PeopleSourceView {
    fn holds(self, standing: Standing) -> bool {
        standing
            == match self {
                Self::ToConfirm => Standing::ToConfirm,
                Self::LeftOut => Standing::LeftOut,
                Self::People => Standing::Person,
                Self::Left => Standing::Left,
            }
    }
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct PeopleSourceAccountsQuery {
    #[param(inline)]
    pub view: PeopleSourceView,
    /// Name, email or department contains this text (case-insensitive).
    pub q: Option<String>,
    /// 1-based page number.
    pub page: Option<String>,
}

/// One account of the chosen directory.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PeopleSourceAccount {
    pub id: String,
    #[schema(required = true)]
    pub display_name: Option<String>,
    #[schema(required = true)]
    pub email: Option<String>,
    #[schema(required = true)]
    pub department: Option<String>,
    #[schema(required = true)]
    pub title: Option<String>,
    pub state: AccountState,
    /// The day the account took this state, when it is known.
    #[schema(required = true)]
    pub state_since: Option<NaiveDate>,
    /// Why the account is left out; null when it is not.
    #[schema(required = true)]
    pub left_out_reason: Option<LeftOutReason>,
    /// The day the person left, when an operator or the people directory recorded it.
    #[schema(required = true)]
    pub left_on: Option<NaiveDate>,
    /// The account is suspended or deleted, and another account that is in use has its address.
    pub address_in_use: bool,
    /// Someone recorded as having left who had this address and is not recorded under this
    /// account. Whether the account is theirs or someone new's has to be said with `here`.
    #[schema(required = true)]
    pub address_leaver: Option<PeopleSourceAddressLeaver>,
    #[schema(required = true)]
    pub decided_by: Option<PersonRef>,
    #[schema(required = true)]
    pub decided_at: Option<DateTime<Utc>>,
}

/// A person who left and had the address an account has now.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PeopleSourceAddressLeaver {
    pub name: String,
    pub left_on: NaiveDate,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PeopleSourceAccounts {
    pub access: Member,
    pub accounts: Vec<PeopleSourceAccount>,
    /// Accounts matching the view and the search.
    pub total: i64,
    pub page: i64,
    pub page_size: i64,
}

#[utoipa::path(
    get,
    path = "/api/program/people-source/accounts",
    operation_id = "listPeopleSourceAccounts",
    params(PeopleSourceAccountsQuery),
    responses(
        (status = 200, description = "Up to 50 accounts of the chosen identity provider, by name; empty while the HR systems are the source", body = PeopleSourceAccounts),
        (status = 400, description = "Invalid filter or page", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 500, description = "Accounts could not be read", body = ApiError)
    )
)]
pub async fn accounts(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<PeopleSourceAccountsQuery>, QueryRejection>,
) -> Result<Json<PeopleSourceAccounts>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let search = match query.q.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(text) => Some(
            validation::single_line_text(text, TITLE_MAX)
                .ok_or_else(errors::invalid)?
                .to_lowercase(),
        ),
    };
    let page = match query.page.as_deref() {
        None => 1,
        Some(raw) => validation::positive_id(raw)?,
    };
    if page > PAGE_MAX {
        return Err(errors::invalid());
    }
    let stored = match store::chosen(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        None => Vec::new(),
        Some(source) => store::accounts(&mut tx, &member.workspace_id, source.provider())
            .await
            .map_err(errors::database_unavailable)?,
    };
    tx.commit().await.map_err(errors::database_unavailable)?;

    let mut listed: Vec<(String, PeopleSourceAccount)> = stored
        .iter()
        .filter_map(|account| {
            let (standing, left_out_reason) = account.standing();
            let found = search.as_deref().is_none_or(|term| {
                [&account.display_name, &account.email, &account.department]
                    .into_iter()
                    .flatten()
                    .any(|value| value.to_lowercase().contains(term))
            });
            (query.view.holds(standing) && found).then(|| {
                let name = account
                    .display_name
                    .as_deref()
                    .or(account.email.as_deref())
                    .unwrap_or(&account.account_id)
                    .to_lowercase();
                (
                    name,
                    PeopleSourceAccount {
                        id: account.account_id.clone(),
                        display_name: account.display_name.clone(),
                        email: account.email.clone(),
                        department: account.department.clone(),
                        title: account.title.clone(),
                        state: account.state,
                        state_since: account.state_since,
                        left_out_reason,
                        left_on: account.person_left_on(),
                        address_in_use: store::successor(&stored, account).is_some(),
                        address_leaver: account.address_leaver().map(|leaver| {
                            PeopleSourceAddressLeaver {
                                name: leaver.name.clone(),
                                left_on: leaver.left_on,
                            }
                        }),
                        decided_by: account.decided_by.clone(),
                        decided_at: account.decided_at,
                    },
                )
            })
        })
        .collect();
    listed.sort_by(|(a, first), (b, second)| a.cmp(b).then_with(|| first.id.cmp(&second.id)));
    let total = i64::try_from(listed.len()).unwrap_or(i64::MAX);
    let skip = usize::try_from((page - 1) * PAGE_SIZE).unwrap_or(usize::MAX);
    let take = usize::try_from(PAGE_SIZE).unwrap_or(usize::MAX);
    Ok(Json(PeopleSourceAccounts {
        access: member,
        accounts: listed
            .into_iter()
            .skip(skip)
            .take(take)
            .map(|(_, account)| account)
            .collect(),
        total,
        page,
        page_size: PAGE_SIZE,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DecidePeopleSourceAccounts {
    workspace_id: String,
    member_id: String,
    /// The provider the accounts were listed from.
    provider: Provider,
    decision: Decision,
    #[schema(min_items = 1, max_items = 500)]
    accounts: Vec<DecidedAccount>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DecidedAccount {
    id: String,
    /// The state the operator saw, so nothing is decided about an account that changed since.
    state: AccountState,
    /// The day the person left, for `left` only; null when it is not known.
    #[serde(default)]
    left_on: Option<NaiveDate>,
    /// For `here` only, and needed when the account has an `addressLeaver`: true when that person
    /// is back, false when the account is someone new's, whose record is then their own.
    #[serde(default)]
    same_person: Option<bool>,
}

#[utoipa::path(
    post,
    path = "/api/program/people-source/decisions",
    operation_id = "decidePeopleSourceAccounts",
    request_body = DecidePeopleSourceAccounts,
    responses(
        (status = 200, description = "Decided, and the people directory brought in line", body = PeopleSource),
        (status = 400, description = "Invalid decision, or a leaving date in the future", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required, or the session changed", body = ApiError),
        (status = 404, description = "An account is unavailable in this scope", body = ApiError),
        (status = 409, description = "The source or an account changed since it was listed", body = ApiError),
        (status = 500, description = "The decision could not be saved", body = ApiError)
    )
)]
pub async fn decide(
    State(state): State<AppState>,
    directories: Directories,
    headers: HeaderMap,
    payload: Result<Json<DecidePeopleSourceAccounts>, JsonRejection>,
) -> Result<Json<PeopleSource>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bind(&member, &input.workspace_id, &input.member_id)?;
    let mut ids: BTreeSet<String> = input
        .accounts
        .iter()
        .map(|account| account.id.clone())
        .collect();
    let today = today(&mut tx).await?;
    if ids.is_empty()
        || ids.len() != input.accounts.len()
        || ids.len() > MAX_BATCH_IDS
        || input
            .accounts
            .iter()
            .filter_map(|account| account.left_on)
            .any(|day| input.decision != Decision::Left || day > today)
        || (input.decision != Decision::Here
            && input
                .accounts
                .iter()
                .any(|account| account.same_person.is_some()))
    {
        return Err(errors::invalid());
    }
    // Held until the end, so a read cannot change an account between the check and the decision.
    sqlx::query("SELECT 1 FROM people_sources WHERE workspace_id = $1 FOR UPDATE")
        .bind(&member.workspace_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    let changed = || errors::conflict(ErrorCode::PeopleSourceChanged);
    let source = store::chosen(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .filter(|source| source.provider() == input.provider && source.current())
        .ok_or_else(changed)?;
    let stored = store::accounts(&mut tx, &member.workspace_id, source.provider())
        .await
        .map_err(errors::database_unavailable)?;
    for decided in &input.accounts {
        let account = stored
            .iter()
            .find(|account| account.account_id == decided.id)
            .ok_or_else(errors::not_found)?;
        // "Works here" without saying who would give a newcomer the record of someone who left.
        if account.state != decided.state
            || (input.decision == Decision::Here
                && account.address_leaver().is_some() != decided.same_person.is_some())
        {
            return Err(changed());
        }
        let returned = account
            .address_leaver()
            .filter(|_| decided.same_person == Some(true));
        let successor = store::successor(&stored, account);
        // The directory follows both accounts: the person moves to the newer one, or the newer one
        // is someone else's and gets a person of its own.
        ids.extend(successor.map(|newer| newer.account_id.clone()));
        store::decide(
            &mut tx,
            &member.workspace_id,
            source.provider(),
            account,
            match (input.decision, successor) {
                // The person is counted through the account they use now.
                (Decision::Here, Some(_)) => Decision::LeftOut,
                (decision, _) => decision,
            },
            (input.decision == Decision::Left)
                .then(|| decided.left_on.or_else(|| account.recorded_left_on()))
                .flatten(),
            &member.member_id,
        )
        .await
        .map_err(errors::database_input)?;
        let reference = |account: &store::Account| {
            format!("{}:{}", source.provider().as_str(), account.account_id)
        };
        let person = reference(account);
        // Whatever the old account turns out to be, unless its person left, the newer account keeps
        // the person.
        if let Some(newer) = successor
            && input.decision != Decision::Left
        {
            follow(&mut tx, &member.workspace_id, &person, &reference(newer)).await?;
        }
        match input.decision {
            Decision::Here => {
                // The closed account they left with no longer stands for them.
                if let Some(former) = returned
                    .and_then(|leaver| leaver.account_id.as_deref())
                    .and_then(|id| {
                        stored
                            .iter()
                            .find(|other| other.account_id == id && other.state.gone())
                    })
                {
                    store::decide(
                        &mut tx,
                        &member.workspace_id,
                        source.provider(),
                        former,
                        Decision::LeftOut,
                        None,
                        &member.member_id,
                    )
                    .await
                    .map_err(errors::database_input)?;
                }
                restore(
                    &mut tx,
                    &member.workspace_id,
                    &member.member_id,
                    &reference(successor.unwrap_or(account)),
                    &person,
                    returned.and(account.email.as_deref()),
                )
                .await?;
            }
            Decision::LeftOut => {
                leave_out(&mut tx, &member.workspace_id, &member.member_id, &person).await?;
            }
            Decision::Left => {}
        }
    }
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "people_source_decided",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    apply(
        &mut tx,
        &member.workspace_id,
        Some(&member.member_id),
        Some(&ids),
    )
    .await?;
    let answer = describe(&mut tx, &state, &directories, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(answer))
}

/// Moves a person who works here from an account that is gone to the one they use now, unless that
/// one already has a person.
async fn follow(
    connection: &mut PgConnection,
    workspace: &str,
    from: &str,
    to: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE policy_directory_people person
         SET external_ref = $3, updated_at = statement_timestamp()
         WHERE person.workspace_id = $1 AND person.external_ref = $2 AND person.active
           AND NOT EXISTS (SELECT 1 FROM policy_directory_people other
                           WHERE other.workspace_id = $1 AND other.external_ref = $3)",
    )
    .bind(workspace)
    .bind(from)
    .bind(to)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// A person who left and whom an operator says works here is active again, and what was closed
/// because their account was left out is asked for again. They are found by the account answered
/// for or the one they use now and, when the operator said that they are the person who had the
/// address before, by `email`; they are linked to the account they use now.
/// The row of a present workspace member follows their membership; a former member's row is no
/// longer tied to it.
async fn restore(
    connection: &mut PgConnection,
    workspace: &str,
    actor_member_id: &str,
    external_ref: &str,
    answered_ref: &str,
    email: Option<&str>,
) -> Result<(), AppError> {
    let returned: Option<(i64, DateTime<Utc>)> = sqlx::query_as(
        "UPDATE policy_directory_people
         SET active = true, left_on = NULL, left_at = NULL, member_id = NULL,
             external_ref = CASE WHEN external_ref IS NULL OR external_ref ~ $4
                                 THEN $2 ELSE external_ref END,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = (
             SELECT person.id FROM policy_directory_people person
             WHERE person.workspace_id = $1 AND NOT person.active
               AND (person.external_ref IN ($2, $5) OR lower(person.email) = lower($3))
               AND NOT EXISTS (
                   SELECT 1 FROM workspace_members member
                   WHERE (member.workspace_id, member.member_id)
                         = (person.workspace_id, person.member_id))
               AND NOT EXISTS (
                   SELECT 1 FROM policy_directory_people present
                   WHERE present.workspace_id = $1 AND present.active
                     AND (present.external_ref IN ($2, $5)
                          OR (lower(present.email) = lower(person.email)
                              -- As in `people_source::accounts`: another account's person is
                              -- not the one recorded under this account.
                              AND NOT (COALESCE(person.external_ref IN ($2, $5), false)
                                       AND COALESCE(split_part(present.external_ref, ':', 1)
                                                    = split_part($2, ':', 1), false)))))
             ORDER BY COALESCE(person.external_ref IN ($2, $5), false) DESC, person.left_on DESC,
                      person.id DESC
             LIMIT 1
             FOR UPDATE)
         RETURNING id, updated_at",
    )
    .bind(workspace)
    .bind(external_ref)
    .bind(email)
    .bind(ROSTER_REF_PATTERN)
    .bind(answered_ref)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((person, at)) = returned {
        close_open_departure_in_tx(&mut *connection, workspace, person, at).await?;
        distribution::reopen_active_rejoiners_in_open_rounds_in_tx(
            &mut *connection,
            workspace,
            actor_member_id,
        )
        .await?;
    }
    let excluded: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT exclusion.id, exclusion.person_id
         FROM policy_directory_exclusions exclusion
         JOIN policy_directory_people person
           ON (person.workspace_id, person.id) = (exclusion.workspace_id, exclusion.person_id)
         WHERE person.workspace_id = $1 AND person.external_ref = $2
           AND exclusion.policy_id IS NULL AND exclusion.ended_at IS NULL
           AND exclusion.reason = $3
         FOR UPDATE OF exclusion",
    )
    .bind(workspace)
    .bind(external_ref)
    .bind(LEFT_OUT_REASON)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    for (exclusion, person) in excluded {
        end_exclusion_in_tx(
            &mut *connection,
            workspace,
            actor_member_id,
            exclusion,
            person,
            None,
        )
        .await?;
        new_hires::restore_person(&mut *connection, workspace, person).await?;
    }
    Ok(())
}

/// Takes an account that is no person out of the people directory. Where something was already
/// asked of it or recorded about it, the record stays and the person is excluded instead.
async fn leave_out(
    connection: &mut PgConnection,
    workspace: &str,
    actor_member_id: &str,
    external_ref: &str,
) -> Result<(), AppError> {
    let person: Option<(i64, bool)> = sqlx::query_as(
        "SELECT person.id, EXISTS (
                    SELECT 1 FROM policy_directory_exclusions exclusion
                    WHERE (exclusion.workspace_id, exclusion.person_id)
                          = (person.workspace_id, person.id)
                      AND exclusion.policy_id IS NULL AND exclusion.ended_at IS NULL)
         FROM policy_directory_people person
         WHERE person.workspace_id = $1 AND person.external_ref = $2
           AND person.active AND person.member_id IS NULL
         FOR UPDATE OF person",
    )
    .bind(workspace)
    .bind(external_ref)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let Some((person, excluded)) = person else {
        return Ok(());
    };
    // A checklist the sweep gave the account would keep it in the directory.
    new_hires::forget_person(&mut *connection, workspace, person, actor_member_id).await?;
    let mut attempt = connection
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    let removed =
        sqlx::query("DELETE FROM policy_directory_people WHERE workspace_id = $1 AND id = $2")
            .bind(workspace)
            .bind(person)
            .execute(&mut *attempt)
            .await;
    match removed {
        Ok(_) => attempt.commit().await.map_err(errors::database_unavailable),
        Err(sqlx::Error::Database(error)) if error.is_foreign_key_violation() => {
            attempt
                .rollback()
                .await
                .map_err(errors::database_unavailable)?;
            if !excluded {
                exclude_person_in_tx(
                    connection,
                    workspace,
                    actor_member_id,
                    person,
                    None,
                    LEFT_OUT_REASON,
                )
                .await?;
            }
            Ok(())
        }
        Err(error) => Err(errors::database_unavailable(error)),
    }
}

/// The account a person has in the chosen source of people, if they come from it.
async fn person_account(
    connection: &mut PgConnection,
    workspace: &str,
    person_id: i64,
) -> Result<Option<(Provider, store::Account)>, AppError> {
    let external_ref: Option<String> = sqlx::query_scalar(
        "SELECT external_ref FROM policy_directory_people WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(person_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let Some(source) = store::chosen(&mut *connection, workspace)
        .await
        .map_err(errors::database_unavailable)?
    else {
        return Ok(None);
    };
    let provider = source.provider();
    let Some(id) = external_ref
        .as_deref()
        .and_then(|reference| reference.strip_prefix(provider.as_str())?.strip_prefix(':'))
    else {
        return Ok(None);
    };
    let accounts = store::accounts(&mut *connection, workspace, provider)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(accounts
        .into_iter()
        .find(|account| account.account_id == id)
        .map(|account| (provider, account)))
}

/// Marking a person as left on the People page answers for their account in the source too.
pub(crate) async fn record_person_left(
    connection: &mut PgConnection,
    workspace: &str,
    person_id: i64,
    left_on: NaiveDate,
    member_id: &str,
) -> Result<(), AppError> {
    if let Some((provider, account)) = person_account(connection, workspace, person_id).await?
        && account.standing().0 != Standing::Left
    {
        store::decide(
            connection,
            workspace,
            provider,
            &account,
            Decision::Left,
            Some(left_on),
            member_id,
        )
        .await
        .map_err(errors::database_input)?;
    }
    Ok(())
}

/// Undoing a departure on the People page answers that the person of the account works here.
pub(crate) async fn record_person_stayed(
    connection: &mut PgConnection,
    workspace: &str,
    person_id: i64,
    member_id: &str,
) -> Result<(), AppError> {
    if let Some((provider, account)) = person_account(connection, workspace, person_id).await?
        && account.standing().0 != Standing::Person
    {
        store::decide(
            connection,
            workspace,
            provider,
            &account,
            Decision::Here,
            None,
            member_id,
        )
        .await
        .map_err(errors::database_input)?;
    }
    Ok(())
}
