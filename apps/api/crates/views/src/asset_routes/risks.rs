//! The links between risks and the assets they are about, read and changed from either side.
//!
//! Only program management reaches them: it alone reads both the whole asset inventory and every
//! risk. A risk's owner, an approver or an auditor who opens the risk is never told that it has
//! assets, and an administrator without program management never learns the title of a risk from an
//! asset. A link says what an asset is and where it stands, never what else its provider reports about it.

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use open_compliance_core::people::person_sql;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{FromRow, PgConnection};
use utoipa::{IntoParams, ToSchema};

use super::{AssetState, Kind, OPENAPI_TAG, activity, asset_id as record_id, member_event};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors,
    limits::PAGE_SIZE,
    people::PersonRef,
};

/// The current title of the risk `$risk` of the link's workspace.
macro_rules! risk_title {
    ($workspace:literal, $risk:literal) => {
        concat!(
            "(SELECT snapshot.title FROM program_risk_snapshots snapshot
              WHERE (snapshot.workspace_id, snapshot.risk_id) = (",
            $workspace,
            ", ",
            $risk,
            ") ORDER BY snapshot.revision DESC LIMIT 1)"
        )
    };
}
pub(super) use risk_title;

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LinkQuery {
    /// Use nextBefore from the preceding page.
    before: Option<String>,
}

/// An asset linked to a risk.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskAsset {
    id: String,
    asset_id: String,
    name: String,
    #[schema(value_type = Kind)]
    kind: String,
    /// The connector that lists it; absent for an asset recorded by hand.
    provider: Option<String>,
    /// The region, account and account name a cloud connector reports for a system: they tell two
    /// systems of one name apart. Absent for every other asset, whose details stay in the inventory.
    region: Option<String>,
    account: Option<String>,
    account_name: Option<String>,
    #[schema(value_type = AssetState)]
    state: String,
    linked_at: DateTime<Utc>,
    #[sqlx(json)]
    linked_by: PersonRef,
}

/// A risk linked to an asset.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssetRisk {
    id: String,
    risk_id: String,
    title: String,
    closed: bool,
    linked_at: DateTime<Utc>,
    #[sqlx(json)]
    linked_by: PersonRef,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskAssetPage {
    access: Member,
    links: Vec<RiskAsset>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssetRiskPage {
    access: Member,
    links: Vec<AssetRisk>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinkRiskAssets {
    #[schema(min_items = 1, max_items = 30)]
    asset_ids: Vec<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinkAssetRisks {
    #[schema(min_items = 1, max_items = 30)]
    risk_ids: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RiskAssetChange {
    access: Member,
    /// How many links the request made or ended; what already stood that way is not counted.
    changed: usize,
}

/// Cuts a page read one row too long, and gives the cursor of the next one.
fn next_before<T>(links: &mut Vec<T>, id: impl Fn(&T) -> &String) -> Option<String> {
    if links.len() <= PAGE_SIZE {
        return None;
    }
    links.truncate(PAGE_SIZE);
    links.last().map(|link| id(link).clone())
}

/// Refuses a risk of another workspace as a missing one, for a read that takes no lock.
async fn require_readable_risk(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<(), AppError> {
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM program_risks WHERE workspace_id = $1 AND id = $2)",
    )
    .bind(workspace)
    .bind(id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    exists.then_some(()).ok_or_else(errors::not_found)
}

/// Refuses an asset of another workspace as a missing one, for a read that takes no lock: a sync may
/// hold the asset's row for as long as it runs.
async fn require_readable_asset(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<(), AppError> {
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM assets WHERE workspace_id = $1 AND id = $2)",
    )
    .bind(workspace)
    .bind(id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    exists.then_some(()).ok_or_else(errors::not_found)
}

/// Refuses a risk of another workspace as a missing one, and a closed one.
/// The risks stay as they are until the transaction ends.
async fn require_risks(
    connection: &mut PgConnection,
    workspace: &str,
    ids: &[i64],
) -> Result<(), AppError> {
    let closed = sqlx::query_scalar::<_, bool>(
        "SELECT closed_at IS NOT NULL FROM program_risks
         WHERE workspace_id = $1 AND id = ANY($2) ORDER BY id FOR SHARE",
    )
    .bind(workspace)
    .bind(ids)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if closed.len() != ids.len() {
        return Err(errors::not_found());
    }
    if closed.contains(&true) {
        return Err(errors::conflict(ErrorCode::RiskClosed));
    }
    Ok(())
}

/// Refuses an asset of another workspace as a missing one, and a retired one when `covered` is asked for.
async fn require_assets(
    connection: &mut PgConnection,
    workspace: &str,
    ids: &[i64],
    covered: bool,
) -> Result<(), AppError> {
    let retired = sqlx::query_scalar::<_, bool>(
        "SELECT state = 'retired' FROM assets
         WHERE workspace_id = $1 AND id = ANY($2) ORDER BY id FOR SHARE",
    )
    .bind(workspace)
    .bind(ids)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if retired.len() != ids.len() {
        return Err(errors::not_found());
    }
    if covered && retired.contains(&true) {
        return Err(errors::conflict(ErrorCode::InvalidStateTransition));
    }
    Ok(())
}

/// 1 to one page of record IDs, each once.
fn record_ids(raw: &[String]) -> Result<Vec<i64>, AppError> {
    if raw.is_empty() || raw.len() > PAGE_SIZE {
        return Err(errors::invalid());
    }
    let mut ids = raw
        .iter()
        .map(|id| record_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

/// Links every one of `risks` to every one of `assets`, and gives how many links are new.
async fn link(
    connection: &mut PgConnection,
    member: &Member,
    risks: &[i64],
    assets: &[i64],
) -> Result<usize, AppError> {
    // Every writer takes the assets first, then the risks.
    require_assets(&mut *connection, &member.workspace_id, assets, true).await?;
    require_risks(&mut *connection, &member.workspace_id, risks).await?;
    let added = sqlx::query_as::<_, (i64, i64)>(
        "INSERT INTO risk_assets (workspace_id, risk_id, asset_id, linked_by_member_id)
         SELECT $1, risk, asset, $4 FROM unnest($2::bigint[]) risk, unnest($3::bigint[]) asset
         ORDER BY risk, asset
         ON CONFLICT (workspace_id, risk_id, asset_id) DO NOTHING
         RETURNING risk_id, asset_id",
    )
    .bind(&member.workspace_id)
    .bind(risks)
    .bind(assets)
    .bind(&member.member_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    let mut changed = Vec::with_capacity(added.len());
    for (risk, asset) in &added {
        member_event(
            &mut *connection,
            &member.workspace_id,
            *asset,
            &member.member_id,
            "risk_linked",
            Value::Null,
            json!({ "riskId": risk.to_string() }),
        )
        .await?;
        changed.push(*asset);
    }
    changed.sort_unstable();
    changed.dedup();
    if !changed.is_empty() {
        activity(connection, member, "asset_updated", &changed).await?;
    }
    Ok(added.len())
}

#[utoipa::path(
    get,
    path = "/api/program/risks/{id}/assets",
    operation_id = "listRiskAssets",
    tag = OPENAPI_TAG,
    params(("id" = String, Path, description = "Risk ID"), LinkQuery),
    responses(
        (status = 200, description = "Up to 30 assets linked to the risk, newest links first", body = RiskAssetPage),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Program management is required", body = ApiError),
        (status = 404, description = "No such risk in this workspace", body = ApiError)
    )
)]
pub async fn of_risk(
    State(state): State<AppState>,
    Path(id): Path<String>,
    query: Result<Query<LinkQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<RiskAssetPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let risk = record_id(&id)?;
    let before = cursor(query)?;
    require_readable_risk(&mut tx, &member.workspace_id, risk).await?;
    let mut links = sqlx::query_as::<_, RiskAsset>(concat!(
        "SELECT link.id::text AS id, asset.id::text AS asset_id, asset.name, asset.kind,
                asset.provider, asset.state, cloud.region, cloud.account, cloud.account_name,
                link.linked_at, ",
        person_sql!("link.workspace_id", "link.linked_by_member_id"),
        " AS linked_by
         FROM risk_assets link
         JOIN assets asset ON (asset.workspace_id, asset.id) = (link.workspace_id, link.asset_id)
         LEFT JOIN LATERAL (
             SELECT asset.details->>'region' AS region, asset.details->>'accountName' AS account_name,
                    NULLIF(split_part(asset.source, '/', 1), '') AS account
             WHERE asset.kind = 'system' AND asset.provider IS NOT NULL) cloud ON true
         WHERE link.workspace_id = $1 AND link.risk_id = $2 AND ($3::bigint IS NULL OR link.id < $3)
         ORDER BY link.id DESC LIMIT $4"
    ))
    .bind(&member.workspace_id)
    .bind(risk)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let next_before = next_before(&mut links, |link| &link.id);
    Ok(Json(RiskAssetPage {
        access: member,
        links,
        next_before,
    }))
}

#[utoipa::path(
    get,
    path = "/api/assets/{id}/risks",
    operation_id = "listAssetRisks",
    tag = OPENAPI_TAG,
    params(("id" = String, Path, description = "The asset"), LinkQuery),
    responses(
        (status = 200, description = "Up to 30 risks linked to the asset, closed ones included, newest links first", body = AssetRiskPage),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Program management is required", body = ApiError),
        (status = 404, description = "No such asset in this workspace", body = ApiError)
    )
)]
pub async fn of_asset(
    State(state): State<AppState>,
    Path(id): Path<String>,
    query: Result<Query<LinkQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<AssetRiskPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let asset = record_id(&id)?;
    let before = cursor(query)?;
    require_readable_asset(&mut tx, &member.workspace_id, asset).await?;
    let mut links = sqlx::query_as::<_, AssetRisk>(concat!(
        "SELECT link.id::text AS id, risk.id::text AS risk_id, ",
        risk_title!("risk.workspace_id", "risk.id"),
        " AS title, risk.closed_at IS NOT NULL AS closed, link.linked_at, ",
        person_sql!("link.workspace_id", "link.linked_by_member_id"),
        " AS linked_by
         FROM risk_assets link
         JOIN program_risks risk ON (risk.workspace_id, risk.id) = (link.workspace_id, link.risk_id)
         WHERE link.workspace_id = $1 AND link.asset_id = $2 AND ($3::bigint IS NULL OR link.id < $3)
         ORDER BY link.id DESC LIMIT $4"
    ))
    .bind(&member.workspace_id)
    .bind(asset)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let next_before = next_before(&mut links, |link| &link.id);
    Ok(Json(AssetRiskPage {
        access: member,
        links,
        next_before,
    }))
}

fn cursor(query: Result<Query<LinkQuery>, QueryRejection>) -> Result<Option<i64>, AppError> {
    let Query(query) = query.map_err(|_| errors::invalid())?;
    query
        .before
        .map(|before| {
            before
                .parse::<i64>()
                .ok()
                .filter(|id| *id > 0)
                .ok_or_else(errors::invalid)
        })
        .transpose()
}

#[utoipa::path(
    post,
    path = "/api/program/risks/{id}/assets",
    operation_id = "linkRiskAssets",
    tag = OPENAPI_TAG,
    params(("id" = String, Path, description = "Risk ID")),
    request_body = LinkRiskAssets,
    responses(
        (status = 200, description = "Every asset is linked to the risk; repeating the request changes nothing", body = RiskAssetChange),
        (status = 400, description = "No asset, or more than 30", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Program management or request origin was refused", body = ApiError),
        (status = 404, description = "The risk or one of the assets is not in this workspace; nothing was linked", body = ApiError),
        (status = 409, description = "The risk is closed (`risk_closed`) or an asset is retired (`invalid_state_transition`); nothing was linked", body = ApiError)
    )
)]
pub async fn link_assets(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<LinkRiskAssets>, JsonRejection>,
) -> Result<Json<RiskAssetChange>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let risk = record_id(&id)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let assets = record_ids(&input.asset_ids)?;
    let changed = link(&mut tx, &member, &[risk], &assets).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RiskAssetChange {
        access: member,
        changed,
    }))
}

#[utoipa::path(
    post,
    path = "/api/assets/{id}/risks",
    operation_id = "linkAssetRisks",
    tag = OPENAPI_TAG,
    params(("id" = String, Path, description = "The asset")),
    request_body = LinkAssetRisks,
    responses(
        (status = 200, description = "Every risk is linked to the asset; repeating the request changes nothing", body = RiskAssetChange),
        (status = 400, description = "No risk, or more than 30", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Program management or request origin was refused", body = ApiError),
        (status = 404, description = "The asset or one of the risks is not in this workspace; nothing was linked", body = ApiError),
        (status = 409, description = "A risk is closed (`risk_closed`) or the asset is retired (`invalid_state_transition`); nothing was linked", body = ApiError)
    )
)]
pub async fn link_risks(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<LinkAssetRisks>, JsonRejection>,
) -> Result<Json<RiskAssetChange>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let asset = record_id(&id)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let risks = record_ids(&input.risk_ids)?;
    let changed = link(&mut tx, &member, &risks, &[asset]).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RiskAssetChange {
        access: member,
        changed,
    }))
}

#[utoipa::path(
    delete,
    path = "/api/program/risks/{id}/assets/{asset_id}",
    operation_id = "unlinkRiskAsset",
    tag = OPENAPI_TAG,
    params(
        ("id" = String, Path, description = "Risk ID"),
        ("asset_id" = String, Path, description = "The asset")
    ),
    responses(
        (status = 200, description = "The asset is not linked to the risk; repeating the request changes nothing", body = RiskAssetChange),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Program management or request origin was refused", body = ApiError),
        (status = 404, description = "No such risk or asset in this workspace", body = ApiError),
        (status = 409, description = "The risk is closed (`risk_closed`)", body = ApiError)
    )
)]
pub async fn unlink(
    State(state): State<AppState>,
    Path((id, asset_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<RiskAssetChange>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let risk = record_id(&id)?;
    let asset = record_id(&asset_id)?;
    require_assets(&mut tx, &member.workspace_id, &[asset], false).await?;
    require_risks(&mut tx, &member.workspace_id, &[risk]).await?;
    let ended = sqlx::query(
        "DELETE FROM risk_assets WHERE workspace_id = $1 AND risk_id = $2 AND asset_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(risk)
    .bind(asset)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .rows_affected()
        > 0;
    if ended {
        member_event(
            &mut tx,
            &member.workspace_id,
            asset,
            &member.member_id,
            "risk_unlinked",
            json!({ "riskId": risk.to_string() }),
            Value::Null,
        )
        .await?;
        activity(&mut tx, &member, "asset_updated", &[asset]).await?;
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RiskAssetChange {
        access: member,
        changed: usize::from(ended),
    }))
}
