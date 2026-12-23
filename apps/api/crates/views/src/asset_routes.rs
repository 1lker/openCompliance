//! The asset inventory screen's routes: every repository, account and device the connectors
//! list and every system a member records by hand, with its owner, scope entry, classification
//! and history. Program managers and administrators read and decide; no other role sees assets.
//!
//! Connectors reconcile provider assets in `open_compliance_connectors::asset_inventory`; these
//! routes never create or remove one. A member records manual systems, assigns an owner, a
//! scope entry and classification tags, and retires an asset the program no longer covers.

use axum::{
    Json,
    extract::{Path, Query, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{FromRow, PgConnection, types::Json as SqlJson};
use utoipa::{IntoParams, ToSchema};

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors,
    people::PersonRef,
    route_guard::ANY_INTERNAL_MEMBER,
    valid_id,
};

pub mod import;

/// The OpenAPI tag the published contract groups these routes under.
const OPENAPI_TAG: &str = "asset_inventory::routes";
/// The most assets one page lists.
const PAGE_SIZE: i64 = 200;
/// The most history entries an asset's detail returns, newest first.
const HISTORY_LIMIT: i64 = 200;
const MAX_TAGS: usize = 8;
const MAX_TAG_LENGTH: usize = 40;
/// The longest asset name, in characters.
const NAME_MAX: usize = 300;
/// The longest description, in characters.
const DESCRIPTION_MAX: usize = 1000;

/// What an asset is.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AssetKind)]
pub enum Kind {
    Repository,
    Account,
    Device,
    System,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Repository => "repository",
            Self::Account => "account",
            Self::Device => "device",
            Self::System => "system",
        }
    }
}

/// Where an asset stands: listed by its source, missing from the last complete listing, missing
/// for 30 days or more, or retired by a member.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AssetState)]
pub enum AssetState {
    Active,
    NotSeen,
    Removed,
    Retired,
}

impl AssetState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::NotSeen => "not_seen",
            Self::Removed => "removed",
            Self::Retired => "retired",
        }
    }
}

/// A list of assets that need a decision.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AssetAttention)]
pub enum Attention {
    /// Active assets with no owner who is still an internal member.
    Unowned,
    /// Active assets in no scope entry.
    Unscoped,
    /// Manual assets past their review date.
    ReviewDue,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AssetSource {
    Aws,
    Manual,
    Other,
}

#[derive(Debug, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct ListQuery {
    /// Filter by AWS, manual entry or other connectors.
    #[param(inline)]
    source: Option<AssetSource>,
    kind: Option<Kind>,
    state: Option<AssetState>,
    #[param(inline)]
    attention: Option<Attention>,
    /// Part of the name, any case.
    q: Option<String>,
    /// Where the page starts, from the previous page's `nextOffset`.
    offset: Option<u32>,
}

/// A scope entry an asset sits in.
#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AssetScopeEntry)]
pub struct ScopeEntry {
    id: String,
    name: String,
}

/// What the GitHub repositories screen decided for a repository.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AssetConnectorDecision)]
pub enum ConnectorDecision {
    Selected,
    OutOfScope,
}

/// A GitHub repository's scope decision on the GitHub repositories screen. The inventory shows it
/// and never makes a second one.
#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AssetConnectorScope)]
pub struct ConnectorScope {
    decision: ConnectorDecision,
    /// Why the repository is out of scope.
    reason: Option<String>,
}

/// One asset.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = Asset)]
pub struct Asset {
    id: String,
    #[schema(value_type = Kind)]
    kind: String,
    /// The connector that lists it; absent for a manual asset.
    provider: Option<String>,
    /// The provider's immutable ID for it; absent for a manual asset.
    provider_id: Option<String>,
    name: String,
    #[schema(value_type = AssetState)]
    state: String,
    #[sqlx(json(nullable))]
    owner: Option<PersonRef>,
    /// The scope entry it sits in. A GitHub repository's comes from its decision on the GitHub
    /// repositories screen.
    #[sqlx(json(nullable))]
    scope_entry: Option<ScopeEntry>,
    /// A GitHub repository's decision on the GitHub repositories screen, where its scope is
    /// decided; absent until that screen decides it, and for every other asset.
    #[sqlx(json(nullable))]
    connector_scope: Option<ConnectorScope>,
    classification: Vec<String>,
    /// What the provider reports about it, such as an account's two-step verification state.
    #[schema(value_type = Object)]
    details: SqlJson<Value>,
    description: Option<String>,
    /// When a member reviews a manual asset next.
    review_due_on: Option<NaiveDate>,
    /// Whether the review day of an active asset has passed, by the server's clock.
    review_overdue: bool,
    first_seen_at: DateTime<Utc>,
    last_seen_at: DateTime<Utc>,
    changed_at: DateTime<Utc>,
}

/// The last sync of one source.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AssetSync)]
pub struct Sync {
    provider: String,
    /// The installation, customer or account inside the provider; empty when it has none.
    source: String,
    kind: String,
    attempted_at: DateTime<Utc>,
    /// Whether the last attempt read the whole listing. Optional AWS tag reads do not affect coverage.
    complete: bool,
    completed_at: Option<DateTime<Utc>>,
}

/// How many assets need each decision, across the inventory.
#[derive(Debug, Default, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AssetCounts)]
pub struct Counts {
    total: i64,
    repositories: i64,
    accounts: i64,
    devices: i64,
    systems: i64,
    not_seen: i64,
    unowned: i64,
    unscoped: i64,
    review_due: i64,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AssetList)]
pub struct List {
    access: Member,
    assets: Vec<Asset>,
    /// How many assets match the filters.
    matching: i64,
    /// The offset of the next page, when there is one.
    next_offset: Option<i64>,
    counts: Counts,
    syncs: Vec<Sync>,
}

/// One entry of an asset's history.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AssetEvent)]
pub struct Event {
    id: String,
    at: DateTime<Utc>,
    /// appeared, renamed, changed, not_seen, removed, returned, recorded, owner_assigned,
    /// scope_assigned, classified, described, review_scheduled or retired.
    event: String,
    #[schema(value_type = Option<Object>)]
    before: Option<SqlJson<Value>>,
    #[schema(value_type = Option<Object>)]
    after: Option<SqlJson<Value>>,
    /// The member who decided it; absent for what a sync observed.
    #[sqlx(json(nullable))]
    member: Option<PersonRef>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AssetDetail)]
pub struct Detail {
    access: Member,
    asset: Asset,
    history: Vec<Event>,
}

/// A system with no connector, recorded by a member.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = AssetRecordRequest)]
pub struct RecordRequest {
    /// Makes a retry record the asset once.
    request_id: String,
    name: String,
    description: Option<String>,
    owner_member_id: Option<String>,
    scope_entry_id: Option<String>,
    #[serde(default)]
    classification: Vec<String>,
    review_due_on: NaiveDate,
}

/// The decisions on an asset, each as it should stand after the change.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = AssetUpdateRequest)]
pub struct UpdateRequest {
    owner_member_id: Option<String>,
    /// A GitHub repository keeps the scope entry its decision on the GitHub repositories screen
    /// gives it: send that one, or none when it has none.
    scope_entry_id: Option<String>,
    classification: Vec<String>,
    /// Manual assets only.
    description: Option<String>,
    /// Manual assets only, and required for them.
    review_due_on: Option<NaiveDate>,
    /// The asset's `changedAt` as it was read; an asset that changed since is refused.
    #[schema(required = true, value_type = DateTime<Utc>)]
    #[serde(default)]
    expected_changed_at: Option<DateTime<Utc>>,
}

/// Whether the asset is a GitHub repository, whose scope the GitHub repositories screen decides:
/// selected into a scope entry, or out of scope with a reason. The inventory only reads it.
macro_rules! scoped_on_github {
    () => {
        "(asset.provider = 'github' AND asset.kind = 'repository')"
    };
}

/// A subquery over `asset` that returns `$columns` of the GitHub repositories screen's decision
/// on it as `repo`: no row for any other asset, or before that screen decided.
macro_rules! github_decision {
    ($columns:literal) => {
        concat!(
            "SELECT ",
            $columns,
            " FROM github_repositories repo
             WHERE ",
            scoped_on_github!(),
            " AND repo.workspace_id = asset.workspace_id
               AND repo.installation_id = CASE WHEN ",
            scoped_on_github!(),
            " THEN asset.source::numeric END
               AND repo.repository_id = CASE WHEN ",
            scoped_on_github!(),
            " THEN asset.provider_id::numeric END
               AND repo.decision IS NOT NULL"
        )
    };
}

/// Whether an asset needs a scope decision: a GitHub repository until the GitHub repositories
/// screen decides it, any other asset while it is in no scope entry.
macro_rules! unscoped {
    () => {
        concat!(
            "CASE WHEN ",
            scoped_on_github!(),
            " THEN NOT EXISTS (",
            github_decision!("1"),
            ") ELSE asset.scope_entry_id IS NULL END"
        )
    };
}

/// Whether an asset has nobody who answers for it: no owner, or one who is no longer an internal member.
macro_rules! unowned {
    () => {
        "NOT EXISTS (
            SELECT 1 FROM workspace_members owner
            WHERE (owner.workspace_id, owner.member_id) = (asset.workspace_id, asset.owner_member_id)
              AND owner.role = 'operator')"
    };
}

const ASSET_COLUMNS: &str = concat!(
    "asset.id::text AS id, asset.kind, asset.provider, asset.provider_id,
    asset.name, asset.state, asset.classification,
    asset.description,
    asset.review_due_on, asset.first_seen_at, asset.last_seen_at, asset.changed_at,
    COALESCE(asset.state = 'active' AND asset.review_due_on < current_date, false) AS review_overdue,
    CASE WHEN asset.owner_member_id IS NULL THEN NULL ELSE jsonb_build_object(
        'id', asset.owner_member_id,
        'displayName', COALESCE((SELECT NULLIF(btrim(profile.display_name), '')
                                 FROM workspace_member_profiles profile
                                 WHERE (profile.workspace_id, profile.member_id)
                                     = (asset.workspace_id, asset.owner_member_id)), ''),
        'active', EXISTS (SELECT 1 FROM workspace_members belongs
                          WHERE (belongs.workspace_id, belongs.member_id)
                              = (asset.workspace_id, asset.owner_member_id))) END AS owner,
    (SELECT jsonb_build_object('id', entry.id::text, 'name', entry.name)
     FROM program_scope_entries entry
     WHERE (entry.workspace_id, entry.id) = (asset.workspace_id, CASE WHEN ",
    scoped_on_github!(),
    " THEN (",
    github_decision!("repo.scope_entry_id"),
    ") ELSE asset.scope_entry_id END)) AS scope_entry,
    (",
    github_decision!("jsonb_build_object('decision', repo.decision, 'reason', repo.reason)"),
    ") AS connector_scope"
);

/// The filters of the list as SQL over `asset`, from `$2` on.
const FILTERS: &str = concat!(
    "asset.workspace_id = $1
    AND ($2::text IS NULL OR asset.kind = $2)
    AND ($3::text IS NULL OR asset.state = $3)
    AND ($4::text IS NULL OR asset.name ILIKE '%' || $4 || '%')
    AND CASE $6::text
        WHEN 'manual' THEN asset.provider IS NULL
        WHEN 'aws' THEN asset.provider = 'aws'
        WHEN 'other' THEN asset.provider <> 'aws'
        ELSE true END
    AND CASE $5::text
        WHEN 'unowned' THEN asset.state = 'active' AND ",
    unowned!(),
    "
        WHEN 'unscoped' THEN asset.state = 'active' AND ",
    unscoped!(),
    "
        WHEN 'review_due' THEN asset.state = 'active' AND asset.review_due_on <= current_date
        ELSE true END"
);

fn like_escaped(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

#[utoipa::path(
    get,
    path = "/api/assets",
    operation_id = "listAssets",
    tag = OPENAPI_TAG,
    params(ListQuery),
    responses(
        (status = 200, description = "One page of the asset inventory, how many assets need each decision, and the last sync of every source", body = List),
        (status = 400, description = "A filter is not one the list knows", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Program management or administrator access is required", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    query: Result<Query<ListQuery>, axum::extract::rejection::QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<List>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let search = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(like_escaped);
    if search
        .as_ref()
        .is_some_and(|value| value.chars().count() > 200)
    {
        return Err(errors::invalid());
    }
    let attention = query.attention.map(|attention| match attention {
        Attention::Unowned => "unowned",
        Attention::Unscoped => "unscoped",
        Attention::ReviewDue => "review_due",
    });
    let source = query.source.map(|source| match source {
        AssetSource::Aws => "aws",
        AssetSource::Manual => "manual",
        AssetSource::Other => "other",
    });
    let offset = i64::from(query.offset.unwrap_or(0));
    let kind = query.kind.map(Kind::as_str);
    let state_filter = query.state.map(AssetState::as_str);
    let sql = format!(
        "SELECT {ASSET_COLUMNS},
                CASE WHEN asset.provider = 'aws' THEN (asset.details - 'tags') ||
                     jsonb_build_object('account', split_part(asset.source, '/', 1))
                     ELSE asset.details END AS details
         FROM assets asset WHERE {FILTERS}
         ORDER BY lower(asset.name), asset.id LIMIT $7 OFFSET $8"
    );
    let assets = sqlx::query_as::<_, Asset>(sqlx::AssertSqlSafe(sql))
        .bind(&member.workspace_id)
        .bind(kind)
        .bind(state_filter)
        .bind(&search)
        .bind(attention)
        .bind(source)
        .bind(PAGE_SIZE)
        .bind(offset)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    let matching = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM assets asset WHERE {FILTERS}"
    )))
    .bind(&member.workspace_id)
    .bind(kind)
    .bind(state_filter)
    .bind(&search)
    .bind(attention)
    .bind(source)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let counts = sqlx::query_as::<_, Counts>(concat!(
        "SELECT count(*) FILTER (WHERE asset.state <> 'retired') AS total,
                count(*) FILTER (WHERE asset.state <> 'retired' AND asset.kind = 'repository')
                    AS repositories,
                count(*) FILTER (WHERE asset.state <> 'retired' AND asset.kind = 'account')
                    AS accounts,
                count(*) FILTER (WHERE asset.state <> 'retired' AND asset.kind = 'device')
                    AS devices,
                count(*) FILTER (WHERE asset.state <> 'retired' AND asset.kind = 'system')
                    AS systems,
                count(*) FILTER (WHERE asset.state = 'not_seen') AS not_seen,
                count(*) FILTER (WHERE asset.state = 'active' AND ",
        unowned!(),
        ")
                    AS unowned,
                count(*) FILTER (WHERE asset.state = 'active' AND ",
        unscoped!(),
        ") AS unscoped,
                count(*) FILTER (WHERE asset.state = 'active'
                                   AND asset.review_due_on <= current_date) AS review_due
         FROM assets asset WHERE asset.workspace_id = $1"
    ))
    .bind(&member.workspace_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let syncs = sqlx::query_as::<_, Sync>(
        "SELECT provider, source, kind, attempted_at, complete, completed_at FROM asset_syncs
         WHERE workspace_id = $1 ORDER BY provider, kind, source",
    )
    .bind(&member.workspace_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let next_offset = (offset + PAGE_SIZE < matching).then_some(offset + PAGE_SIZE);
    Ok(Json(List {
        access: member,
        assets,
        matching,
        next_offset,
        counts,
        syncs,
    }))
}

fn asset_id(raw: &str) -> Result<i64, AppError> {
    raw.parse::<i64>()
        .ok()
        .filter(|id| *id > 0)
        .ok_or_else(errors::not_found)
}

async fn asset(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
    lock: bool,
) -> Result<Asset, AppError> {
    let sql = format!(
        "SELECT {ASSET_COLUMNS},
                CASE WHEN asset.provider = 'aws' THEN asset.details ||
                     jsonb_build_object('account', split_part(asset.source, '/', 1))
                     ELSE asset.details END AS details
         FROM assets asset WHERE asset.workspace_id = $1 AND asset.id = $2{}",
        if lock { " FOR UPDATE OF asset" } else { "" }
    );
    sqlx::query_as::<_, Asset>(sqlx::AssertSqlSafe(sql))
        .bind(workspace)
        .bind(id)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)
}

async fn detail(
    connection: &mut PgConnection,
    member: Member,
    id: i64,
) -> Result<Detail, AppError> {
    let asset = asset(connection, &member.workspace_id, id, false).await?;
    let history = sqlx::query_as::<_, Event>(
        "SELECT event.id::text AS id, event.at, event.event, event.before, event.after,
                CASE WHEN event.member_id IS NULL THEN NULL ELSE jsonb_build_object(
                    'id', event.member_id,
                    'displayName', COALESCE((SELECT NULLIF(btrim(profile.display_name), '')
                                             FROM workspace_member_profiles profile
                                             WHERE (profile.workspace_id, profile.member_id)
                                                 = (event.workspace_id, event.member_id)), ''),
                    'active', EXISTS (SELECT 1 FROM workspace_members belongs
                                      WHERE (belongs.workspace_id, belongs.member_id)
                                          = (event.workspace_id, event.member_id))) END AS member
         FROM asset_events event
         WHERE event.workspace_id = $1 AND event.asset_id = $2
         ORDER BY event.at DESC, event.id DESC LIMIT $3",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(HISTORY_LIMIT)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(Detail {
        access: member,
        asset,
        history,
    })
}

#[utoipa::path(
    get,
    path = "/api/assets/{id}",
    operation_id = "readAsset",
    tag = OPENAPI_TAG,
    params(("id" = String, Path, description = "The asset")),
    responses(
        (status = 200, description = "The asset and its history, newest first", body = Detail),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Program management or administrator access is required", body = ApiError),
        (status = 404, description = "No such asset in this workspace", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Detail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = asset_id(&id)?;
    let detail = detail(&mut tx, member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

/// Trims, lowercases and de-duplicates tags, refusing an empty, long or extra one.
fn tags(raw: Vec<String>) -> Result<Vec<String>, AppError> {
    let mut tags: Vec<String> = Vec::new();
    for tag in raw {
        let tag = tag.trim().to_lowercase();
        if tag.is_empty()
            || tag.chars().count() > MAX_TAG_LENGTH
            || tag.chars().any(char::is_control)
        {
            return Err(errors::invalid());
        }
        if !tags.contains(&tag) {
            tags.push(tag);
        }
    }
    if tags.len() > MAX_TAGS {
        return Err(errors::invalid());
    }
    tags.sort();
    Ok(tags)
}

fn text(raw: Option<String>, limit: usize) -> Result<Option<String>, AppError> {
    let Some(raw) = raw else { return Ok(None) };
    let value = raw.trim().to_owned();
    if value.is_empty() {
        return Ok(None);
    }
    if value.chars().count() > limit {
        return Err(errors::invalid());
    }
    Ok(Some(value))
}

/// The owner, who must be an internal member of the workspace, and the scope entry, which must
/// be an active entry of the workspace; both are held until the transaction ends.
async fn decisions(
    connection: &mut PgConnection,
    workspace: &str,
    owner: Option<&str>,
    scope_entry: Option<&str>,
) -> Result<Option<i64>, AppError> {
    if let Some(owner) = owner {
        if !valid_id(owner) {
            return Err(errors::invalid());
        }
        access::require_admitted_member(connection, workspace, owner, &ANY_INTERNAL_MEMBER).await?;
    }
    let Some(scope_entry) = scope_entry else {
        return Ok(None);
    };
    let id = scope_entry
        .parse::<i64>()
        .ok()
        .filter(|id| *id > 0)
        .ok_or_else(errors::invalid)?;
    let active = sqlx::query_scalar::<_, i64>(
        "SELECT id FROM program_scope_entries
         WHERE workspace_id = $1 AND id = $2 AND program_scope_entry_active(workspace_id, id)
         FOR SHARE",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    active.map(Some).ok_or_else(errors::not_found)
}

async fn member_event(
    connection: &mut PgConnection,
    workspace: &str,
    asset: i64,
    member: &str,
    event: &str,
    before: Value,
    after: Value,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO asset_events (workspace_id, asset_id, at, event, before, after, member_id)
         VALUES ($1, $2, statement_timestamp(), $3, $4, $5, $6)",
    )
    .bind(workspace)
    .bind(asset)
    .bind(event)
    .bind(before)
    .bind(after)
    .bind(member)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// A system no connector lists, checked and ready to record.
struct NewSystem {
    name: String,
    description: Option<String>,
    owner_member_id: Option<String>,
    scope_entry: Option<i64>,
    classification: Vec<String>,
    review_due_on: NaiveDate,
}

/// Records a manual system with the first entry of its history, and gives its ID.
async fn insert(
    connection: &mut PgConnection,
    member: &Member,
    system: &NewSystem,
    request_id: &str,
) -> Result<i64, AppError> {
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO assets
             (workspace_id, kind, name, state, owner_member_id, scope_entry_id, classification,
              description, review_due_on, first_seen_at, last_seen_at, changed_at,
              created_by_member_id, request_id)
         VALUES ($1, 'system', $2, 'active', $3, $4, $5, $6, $7, statement_timestamp(),
                 statement_timestamp(), statement_timestamp(), $8, $9)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&system.name)
    .bind(&system.owner_member_id)
    .bind(system.scope_entry)
    .bind(&system.classification)
    .bind(&system.description)
    .bind(system.review_due_on)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    member_event(
        &mut *connection,
        &member.workspace_id,
        id,
        &member.member_id,
        "recorded",
        Value::Null,
        json!({ "name": system.name, "reviewDueOn": system.review_due_on }),
    )
    .await?;
    access::event(
        &mut *connection,
        &member.workspace_id,
        &member.member_id,
        "asset_recorded",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    Ok(id)
}

#[utoipa::path(
    post,
    path = "/api/assets",
    operation_id = "recordAsset",
    tag = OPENAPI_TAG,
    request_body = RecordRequest,
    responses(
        (status = 200, description = "The manual asset this member already recorded for an identical request", body = Detail),
        (status = 201, description = "The manual asset, recorded once for its request ID", body = Detail),
        (status = 400, description = "A field is empty, too long or malformed, or a tag is not allowed", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Program management or administrator access or request origin was refused", body = ApiError),
        (status = 404, description = "The owner is not an internal member, or the scope entry is not an active entry of this workspace", body = ApiError),
        (status = 409, description = "The request ID was used for a different asset", body = ApiError)
    )
)]
pub async fn record(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<RecordRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Detail>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    if !valid_id(&payload.request_id) {
        return Err(errors::invalid());
    }
    let name = text(Some(payload.name), NAME_MAX)?.ok_or_else(errors::invalid)?;
    let description = text(payload.description, DESCRIPTION_MAX)?;
    let classification = tags(payload.classification)?;
    let existing = sqlx::query_as::<_, (i64, String)>(
        "SELECT id, name FROM assets
         WHERE workspace_id = $1 AND provider IS NULL AND created_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&payload.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((id, existing_name)) = existing {
        if existing_name != name {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        let detail = detail(&mut tx, member, id).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, Json(detail)));
    }
    let scope_entry = decisions(
        &mut tx,
        &member.workspace_id,
        payload.owner_member_id.as_deref(),
        payload.scope_entry_id.as_deref(),
    )
    .await?;
    let system = NewSystem {
        name,
        description,
        owner_member_id: payload.owner_member_id,
        scope_entry,
        classification,
        review_due_on: payload.review_due_on,
    };
    let id = insert(&mut tx, &member, &system, &payload.request_id).await?;
    let detail = detail(&mut tx, member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, Json(detail)))
}

#[utoipa::path(
    put,
    path = "/api/assets/{id}",
    operation_id = "updateAsset",
    tag = OPENAPI_TAG,
    params(("id" = String, Path, description = "The asset")),
    request_body = UpdateRequest,
    responses(
        (status = 200, description = "The asset with its owner, scope entry and classification as sent; each change is in its history", body = Detail),
        (status = 400, description = "A field is too long or malformed, a tag is not allowed, a provider asset was given a description or review date, a manual one none, or no version was named (`expected_changed_at_required`)", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Program management or administrator access or request origin was refused", body = ApiError),
        (status = 404, description = "No such asset, or an owner or scope entry the request changes to is not an internal member or not an active entry of this workspace; an owner who left or a scope entry that ended stays until the request changes it", body = ApiError),
        (status = 409, description = "The asset is retired, changed since it was read (`revision_changed`), or a GitHub repository was sent a scope entry other than the one its decision on the GitHub repositories screen gives it (`connector_scope_set_by_repository_selection`)", body = ApiError)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateRequest>, JsonRejection>,
) -> Result<Json<Detail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = asset_id(&id)?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    let current = asset(&mut tx, &member.workspace_id, id, true).await?;
    if current.state == "retired" {
        return Err(errors::conflict(ErrorCode::InvalidStateTransition));
    }
    let expected_changed_at = payload
        .expected_changed_at
        .ok_or_else(|| errors::invalid_code(ErrorCode::ExpectedChangedAtRequired))?;
    if expected_changed_at != current.changed_at {
        return Err(errors::conflict(ErrorCode::RevisionChanged));
    }
    let manual = current.provider.is_none();
    if manual != payload.review_due_on.is_some() || (!manual && payload.description.is_some()) {
        return Err(errors::invalid());
    }
    let classification = tags(payload.classification)?;
    let description = text(payload.description, DESCRIPTION_MAX)?;
    // A GitHub repository's scope is decided on the GitHub repositories screen, never here.
    let scoped_on_github =
        current.provider.as_deref() == Some("github") && current.kind == Kind::Repository.as_str();
    if scoped_on_github
        && payload.scope_entry_id.as_deref()
            != current.scope_entry.as_ref().map(|entry| entry.id.as_str())
    {
        return Err(errors::conflict(
            ErrorCode::ConnectorScopeSetByRepositorySelection,
        ));
    }
    let owner_before = current.owner.as_ref().map(|person| person.id.clone());
    let scope_before = current
        .scope_entry
        .as_ref()
        .and_then(|entry| entry.id.parse::<i64>().ok());
    // Only an owner or a scope entry the request changes must be admitted or active now: an owner
    // who left, or a scope entry that ended, stays on the asset until someone changes it.
    let scope_changed = !scoped_on_github
        && payload.scope_entry_id.as_deref()
            != current.scope_entry.as_ref().map(|entry| entry.id.as_str());
    let chosen_scope = decisions(
        &mut tx,
        &member.workspace_id,
        payload
            .owner_member_id
            .as_deref()
            .filter(|owner| owner_before.as_deref() != Some(*owner)),
        payload.scope_entry_id.as_deref().filter(|_| scope_changed),
    )
    .await?;
    // A GitHub repository's own scope entry stays empty: its decision is read from the GitHub
    // repositories screen.
    let scope_entry = if scoped_on_github {
        None
    } else if scope_changed {
        chosen_scope
    } else {
        scope_before
    };
    let workspace = member.workspace_id.clone();
    let actor = member.member_id.clone();
    let mut changed = false;
    if owner_before != payload.owner_member_id {
        member_event(
            &mut tx,
            &workspace,
            id,
            &actor,
            "owner_assigned",
            json!({ "ownerMemberId": owner_before }),
            json!({ "ownerMemberId": payload.owner_member_id }),
        )
        .await?;
        changed = true;
    }
    if !scoped_on_github && scope_before != scope_entry {
        member_event(
            &mut tx,
            &workspace,
            id,
            &actor,
            "scope_assigned",
            json!({ "scopeEntryId": scope_before.map(|id| id.to_string()) }),
            json!({ "scopeEntryId": scope_entry.map(|id| id.to_string()) }),
        )
        .await?;
        changed = true;
    }
    if current.classification != classification {
        member_event(
            &mut tx,
            &workspace,
            id,
            &actor,
            "classified",
            json!({ "classification": current.classification }),
            json!({ "classification": classification }),
        )
        .await?;
        changed = true;
    }
    if manual && current.description != description {
        member_event(
            &mut tx,
            &workspace,
            id,
            &actor,
            "described",
            json!({ "description": current.description }),
            json!({ "description": description }),
        )
        .await?;
        changed = true;
    }
    if manual && current.review_due_on != payload.review_due_on {
        member_event(
            &mut tx,
            &workspace,
            id,
            &actor,
            "review_scheduled",
            json!({ "reviewDueOn": current.review_due_on }),
            json!({ "reviewDueOn": payload.review_due_on }),
        )
        .await?;
        changed = true;
    }
    if changed {
        sqlx::query(
            "UPDATE assets
             SET owner_member_id = $3, scope_entry_id = $4, classification = $5,
                 description = CASE WHEN provider IS NULL THEN $6 ELSE description END,
                 review_due_on = CASE WHEN provider IS NULL THEN $7 ELSE review_due_on END,
                 changed_at = statement_timestamp()
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&workspace)
        .bind(id)
        .bind(&payload.owner_member_id)
        .bind(scope_entry)
        .bind(&classification)
        .bind(&description)
        .bind(payload.review_due_on)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        access::event(&mut tx, &workspace, &actor, "asset_updated", None)
            .await
            .map_err(errors::database_unavailable)?;
    }
    let detail = detail(&mut tx, member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

#[utoipa::path(
    post,
    path = "/api/assets/{id}/retire",
    operation_id = "retireAsset",
    tag = OPENAPI_TAG,
    params(("id" = String, Path, description = "The asset")),
    responses(
        (status = 200, description = "The asset, retired: the program no longer covers it and no sync brings it back; retiring a retired asset changes nothing", body = Detail),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Program management or administrator access or request origin was refused", body = ApiError),
        (status = 404, description = "No such asset in this workspace", body = ApiError)
    )
)]
pub async fn retire(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Detail>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = asset_id(&id)?;
    let current = asset(&mut tx, &member.workspace_id, id, true).await?;
    if current.state != "retired" {
        member_event(
            &mut tx,
            &member.workspace_id,
            id,
            &member.member_id,
            "retired",
            json!({ "state": current.state }),
            json!({ "state": "retired" }),
        )
        .await?;
        sqlx::query(
            "UPDATE assets SET state = 'retired', changed_at = statement_timestamp()
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        access::event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "asset_retired",
            None,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    let detail = detail(&mut tx, member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}
