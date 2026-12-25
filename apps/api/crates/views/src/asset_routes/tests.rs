//! Leaving one resource out of the tests, with a reason, and taking that back. The decision is an
//! entry of the asset's history. The connector's tests follow it from their next run
//! (`aws_connector::left_out`), and it ends by itself when the source lists the asset again after
//! it was gone, gives it another resource ID, or a member retires it (`asset_left_out_of_tests` in the database).

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use open_compliance_connectors::asset_inventory::LEAVES_TESTS;
use open_compliance_core::people::person_sql;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{Asset, Detail, OPENAPI_TAG, asset, asset_id, detail, member_event};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access, connector_contract::Provider, errors,
    limits::TEXT_MAX, people::PersonRef, validation,
};

/// Why a resource is left out of the tests, and who decided it.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AssetLeftOutOfTests)]
pub struct LeftOut {
    reason: String,
    #[sqlx(json)]
    decided_by: PersonRef,
    decided_at: DateTime<Utc>,
}

/// Whether the tests of the asset's source judge it.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AssetTests)]
pub struct Tests {
    /// The decision that leaves it out; null while it is tested.
    #[schema(required = true)]
    left_out: Option<LeftOut>,
}

/// The decision about an asset; `None` when it is of a kind that can't be left out.
pub(super) async fn of_asset(
    connection: &mut PgConnection,
    workspace: &str,
    asset: &Asset,
) -> Result<Option<Tests>, AppError> {
    let service = asset.details.0.get("service").and_then(Value::as_str);
    if asset.kind != "system"
        || asset.provider.as_deref() != Some(Provider::Aws.as_str())
        || !service.is_some_and(|service| LEAVES_TESTS.contains(&service))
    {
        return Ok(None);
    }
    let left_out = sqlx::query_as(concat!(
        "SELECT decision.after->>'reason' AS reason, decision.at AS decided_at, ",
        person_sql!("$1", "decision.member_id"),
        " AS decided_by
         FROM asset_events decision
         WHERE decision.workspace_id = $1 AND decision.asset_id = $2::bigint
           AND decision.id = asset_left_out_of_tests($1, $2::bigint)"
    ))
    .bind(workspace)
    .bind(&asset.id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(Some(Tests { left_out }))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DecideAssetTests)]
pub struct Decide {
    /// False leaves the asset out of the tests, true has it tested again.
    tested: bool,
    /// Why it is left out. Needed unless `tested` is true.
    #[schema(min_length = 1, max_length = 2000)]
    reason: Option<String>,
}

#[utoipa::path(
    put,
    path = "/api/assets/{id}/tests",
    operation_id = "decideAssetTests",
    tag = OPENAPI_TAG,
    params(("id" = String, Path, description = "The asset")),
    request_body = Decide,
    responses(
        (status = 200, description = "The asset. The tests follow the decision from their next run; what they leave out never counts as passed and is listed on each result with the reason and who decided. Repeating the decision in force changes nothing", body = Detail),
        (status = 400, description = "The reason is missing or too long", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Program management, approval or request origin was refused", body = ApiError),
        (status = 404, description = "No such asset in this workspace", body = ApiError),
        (status = 409, description = "The asset can't be left out (`asset_always_tested`): its tests do not judge it on its own, or its source no longer lists it", body = ApiError)
    )
)]
pub async fn decide(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<Decide>, JsonRejection>,
) -> Result<Json<Detail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = asset_id(&id)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let reason = validation::optional_text(input.reason.as_deref(), TEXT_MAX)?;
    if !input.tested && reason.is_none() {
        return Err(errors::invalid());
    }
    let workspace = member.workspace_id.clone();
    let current = asset(&mut tx, &workspace, id, true).await?;
    let Some(Tests { left_out }) = of_asset(&mut tx, &workspace, &current).await? else {
        return Err(errors::conflict(ErrorCode::AssetAlwaysTested));
    };
    if input.tested != left_out.is_none() {
        if !input.tested && current.state != "active" {
            return Err(errors::conflict(ErrorCode::AssetAlwaysTested));
        }
        let (event, activity) = if input.tested {
            ("tested_again", "asset_tested_again")
        } else {
            ("left_out_of_tests", "asset_left_out_of_tests")
        };
        member_event(
            &mut tx,
            &workspace,
            id,
            &member.member_id,
            event,
            left_out.map_or(Value::Null, |found| json!({ "reason": found.reason })),
            if input.tested {
                Value::Null
            } else {
                json!({ "reason": reason, "resourceId": current.details.0.get("resourceId") })
            },
        )
        .await?;
        access::event(&mut tx, &workspace, &member.member_id, activity, None)
            .await
            .map_err(errors::database_unavailable)?;
    }
    let detail = detail(&mut tx, member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}
