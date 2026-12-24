//! One owner or one scope entry for many assets at once, as the asset list sends them.
//!
//! Each route takes 1 to one page of asset IDs in one transaction, with the rules of the single
//! change (`PUT /api/assets/{id}`):
//! - an ID that is missing or belongs to another workspace, or an owner or scope entry that may
//!   not be chosen, answers 404 for the whole batch and changes nothing;
//! - a retired asset and one that already has the value are left as they are and listed as skipped,
//!   and so is a GitHub repository's scope, which the GitHub repositories screen decides;
//! - every changed asset records the decision in its own history.
//!
//! A retried batch replays the first answer from `program_owner_batches`.

use std::collections::BTreeSet;

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use open_compliance_connectors::asset_inventory::lock_assets;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{OPENAPI_TAG, PAGE_SIZE, asset_id, decisions};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::revisions::{
        OwnerBatchResult, owner_batch_digest, record_owner_batch, replay_owner_batch,
    },
    errors::{self, forbidden, invalid, not_found},
    valid_id,
};

/// Request body for `POST /api/assets/reassign-owner`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = BulkReassignAssetOwner)]
pub struct OwnerRequest {
    workspace_id: String,
    member_id: String,
    /// Makes a retry replay the first answer.
    request_id: String,
    /// 1 to 200 distinct asset IDs.
    #[schema(min_items = 1, max_items = 200)]
    asset_ids: Vec<String>,
    /// An internal member of the workspace.
    owner_member_id: String,
}

/// Request body for `POST /api/assets/assign-scope`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = BulkAssignAssetScope)]
pub struct ScopeRequest {
    workspace_id: String,
    member_id: String,
    /// Makes a retry replay the first answer.
    request_id: String,
    /// 1 to 200 distinct asset IDs.
    #[schema(min_items = 1, max_items = 200)]
    asset_ids: Vec<String>,
    /// A scope entry that is in scope today.
    scope_entry_id: String,
}

/// Why a selected asset was left as it was.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AssetBatchSkipReason)]
pub enum SkipReason {
    /// It already has the chosen owner or scope entry.
    Unchanged,
    /// It is retired; a retired asset no longer changes.
    Retired,
    /// It is a GitHub repository, whose scope the GitHub repositories screen decides.
    DecidedOnGithub,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[schema(as = SkippedAsset)]
pub struct Skipped {
    id: String,
    reason: SkipReason,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[schema(as = ChangedAsset)]
pub struct Changed {
    id: String,
}

type Batch = OwnerBatchResult<Changed, Skipped>;

/// The answer of a bulk change.
#[derive(Serialize, ToSchema)]
#[schema(as = AssetBatchOutcome)]
pub struct Outcome {
    access: Member,
    /// The assets that changed, in the order they were sent.
    updated: Vec<Changed>,
    /// The assets left as they were, in the order they were sent.
    skipped: Vec<Skipped>,
}

impl Outcome {
    fn new(access: Member, batch: Batch) -> Json<Self> {
        Json(Self {
            access,
            updated: batch.updated,
            skipped: batch.skipped,
        })
    }
}

/// What a batch gives its assets.
enum Change {
    Owner(String),
    Scope(String),
}

impl Change {
    /// The register `program_owner_batches` keeps the batch under.
    fn register(&self) -> &'static str {
        match self {
            Self::Owner(_) => "asset",
            Self::Scope(_) => "asset_scope",
        }
    }

    fn value(&self) -> &str {
        match self {
            Self::Owner(value) | Self::Scope(value) => value,
        }
    }
}

/// An asset of the batch, held until the transaction ends.
type Locked = (i64, bool, bool, Option<String>, Option<i64>);

async fn change(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
    raw_ids: &[String],
    change: Change,
) -> Result<(StatusCode, Batch), AppError> {
    if !valid_id(request_id) || raw_ids.is_empty() || raw_ids.len() as i64 > PAGE_SIZE {
        return Err(invalid());
    }
    let ids = raw_ids
        .iter()
        .map(|id| asset_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    let sorted: Vec<i64> = ids
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if sorted.len() != ids.len() {
        return Err(invalid());
    }
    let digest = owner_batch_digest(change.value(), &ids)?;
    if let Some(batch) =
        replay_owner_batch(connection, member, change.register(), request_id, &digest).await?
    {
        return Ok((StatusCode::OK, batch));
    }
    lock_assets(&mut *connection, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let locked: Vec<Locked> = sqlx::query_as(concat!(
        "SELECT asset.id, asset.state = 'retired', ",
        scoped_on_github!(),
        " IS TRUE, asset.owner_member_id, asset.scope_entry_id
         FROM assets asset WHERE asset.workspace_id = $1 AND asset.id = ANY($2)
         ORDER BY asset.id FOR UPDATE"
    ))
    .bind(&member.workspace_id)
    .bind(&sorted)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if locked.len() != sorted.len() {
        return Err(not_found());
    }
    let (owner, scope) = match &change {
        Change::Owner(owner) => (Some(owner.as_str()), None),
        Change::Scope(scope) => (None, Some(scope.as_str())),
    };
    let scope = decisions(connection, &member.workspace_id, owner, scope).await?;

    let mut batch = Batch::default();
    let mut changed = Vec::new();
    for id in ids {
        let (_, retired, on_github, current_owner, current_scope) = locked
            .iter()
            .find(|(locked_id, ..)| *locked_id == id)
            .ok_or_else(not_found)?;
        let unchanged = match &change {
            Change::Owner(owner) => current_owner.as_ref() == Some(owner),
            Change::Scope(_) => *current_scope == scope,
        };
        let reason = if *retired {
            Some(SkipReason::Retired)
        } else if *on_github && matches!(change, Change::Scope(_)) {
            Some(SkipReason::DecidedOnGithub)
        } else if unchanged {
            Some(SkipReason::Unchanged)
        } else {
            None
        };
        let id_text = id.to_string();
        if let Some(reason) = reason {
            batch.skipped.push(Skipped {
                id: id_text,
                reason,
            });
        } else {
            batch.updated.push(Changed { id: id_text });
            changed.push(id);
        }
    }
    if !changed.is_empty() {
        let (event, before, after) = match &change {
            Change::Owner(owner) => (
                "owner_assigned",
                "jsonb_build_object('ownerMemberId', owner_member_id)",
                json!({ "ownerMemberId": owner }),
            ),
            Change::Scope(_) => (
                "scope_assigned",
                "jsonb_build_object('scopeEntryId', scope_entry_id::text)",
                json!({ "scopeEntryId": scope.map(|id| id.to_string()) }),
            ),
        };
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO asset_events (workspace_id, asset_id, at, event, before, after, member_id)
             SELECT workspace_id, id, statement_timestamp(), $3, {before}, $4, $5
             FROM assets WHERE workspace_id = $1 AND id = ANY($2) ORDER BY id"
        )))
        .bind(&member.workspace_id)
        .bind(&changed)
        .bind(event)
        .bind(after)
        .bind(&member.member_id)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
        sqlx::query(
            "UPDATE assets SET owner_member_id = COALESCE($3, owner_member_id),
                    scope_entry_id = COALESCE($4, scope_entry_id),
                    changed_at = statement_timestamp()
             WHERE workspace_id = $1 AND id = ANY($2)",
        )
        .bind(&member.workspace_id)
        .bind(&changed)
        .bind(owner)
        .bind(scope)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
        access::event(
            connection,
            &member.workspace_id,
            &member.member_id,
            "asset_updated",
            None,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    record_owner_batch(
        connection,
        member,
        change.register(),
        request_id,
        &digest,
        &batch,
    )
    .await?;
    Ok((StatusCode::CREATED, batch))
}

/// The page that sent the batch must belong to the member who is signed in now.
fn same_session(member: &Member, workspace_id: &str, member_id: &str) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

#[utoipa::path(
    post,
    path = "/api/assets/reassign-owner",
    operation_id = "reassignAssetOwners",
    tag = OPENAPI_TAG,
    request_body = OwnerRequest,
    responses(
        (status = 200, description = "Original answer for an exact retry", body = Outcome),
        (status = 201, description = "Each asset with another owner has the new one, recorded in its history; retired assets and ones that already had this owner are listed as skipped", body = Outcome),
        (status = 400, description = "Invalid owner, request ID or asset list", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Program management or administrator access or request origin was refused", body = ApiError),
        (status = 404, description = "An asset or the owner is unavailable in this workspace; nothing changed", body = ApiError),
        (status = 409, description = "Request ID reused for a different batch", body = ApiError)
    )
)]
pub async fn reassign_owner(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<OwnerRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Outcome>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    same_session(&member, &input.workspace_id, &input.member_id)?;
    let (status, batch) = change(
        &mut tx,
        &member,
        &input.request_id,
        &input.asset_ids,
        Change::Owner(input.owner_member_id),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((status, Outcome::new(member, batch)))
}

#[utoipa::path(
    post,
    path = "/api/assets/assign-scope",
    operation_id = "assignAssetScope",
    tag = OPENAPI_TAG,
    request_body = ScopeRequest,
    responses(
        (status = 200, description = "Original answer for an exact retry", body = Outcome),
        (status = 201, description = "Each asset sits in the scope entry, recorded in its history; retired assets, GitHub repositories and assets already in this entry are listed as skipped", body = Outcome),
        (status = 400, description = "Invalid scope entry, request ID or asset list", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Program management or administrator access or request origin was refused", body = ApiError),
        (status = 404, description = "An asset or the scope entry is unavailable in this workspace; nothing changed", body = ApiError),
        (status = 409, description = "Request ID reused for a different batch", body = ApiError)
    )
)]
pub async fn assign_scope(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ScopeRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Outcome>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    same_session(&member, &input.workspace_id, &input.member_id)?;
    let (status, batch) = change(
        &mut tx,
        &member,
        &input.request_id,
        &input.asset_ids,
        Change::Scope(input.scope_entry_id),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((status, Outcome::new(member, batch)))
}
