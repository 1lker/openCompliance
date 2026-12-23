//! Bulk owner change on the Vendors register.
//!
//! The route takes 1 to one page of vendor IDs and gives each the chosen owner in one
//! transaction, with the rules of the single change (`POST /api/vendors/{id}/owner`):
//! - an ID that is missing or belongs to another workspace, or an owner who is not an active
//!   operator, answers 404 for the whole batch and changes nothing;
//! - an ended vendor is left as it is and listed as skipped, as is one that already has the owner;
//! - every changed vendor records its own revision, carrying the batch's request ID.
//!
//! A retried batch replays the first answer from `program_owner_batches`.

use std::collections::BTreeSet;

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    DRAFT_COLUMNS, Draft, VendorChange, VendorStatus, insert_revision,
    requests::VendorWriteBinding, today, writer,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::revisions::{
        OwnerBatchResult, batch_ids, owner_batch_digest, record_owner_batch, replay_owner_batch,
    },
    errors::{self, conflict, invalid},
    route_guard::VENDOR_OWNERS,
    valid_id,
};

const OWNER_REGISTER: &str = "vendor";

/// Request body for `POST /api/vendors/reassign-owner`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BulkReassignVendorOwner {
    #[serde(flatten)]
    binding: VendorWriteBinding,
    /// 1 to 30 distinct vendor IDs.
    #[schema(min_items = 1, max_items = 30)]
    vendor_ids: Vec<String>,
    /// An active operator in the same workspace.
    owner_member_id: String,
}

/// Why a selected vendor was left as it was.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VendorOwnerSkipReason {
    /// It already has the chosen owner.
    Unchanged,
    /// It is ended; an ended vendor keeps its owner until it is reopened.
    Ended,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SkippedVendorOwner {
    id: String,
    reason: VendorOwnerSkipReason,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReassignedVendor {
    id: String,
}

type Batch = OwnerBatchResult<ReassignedVendor, SkippedVendorOwner>;

/// The answer of a bulk owner change.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BulkVendorOwnerOutcome {
    access: Member,
    /// The vendors that moved to the new owner, in the order they were sent.
    updated: Vec<ReassignedVendor>,
    /// The vendors left as they were, in the order they were sent.
    skipped: Vec<SkippedVendorOwner>,
}

fn outcome(access: Member, batch: Batch) -> Json<BulkVendorOwnerOutcome> {
    Json(BulkVendorOwnerOutcome {
        access,
        updated: batch.updated,
        skipped: batch.skipped,
    })
}

#[utoipa::path(
    post, path = "/api/vendors/reassign-owner", operation_id = "reassignVendorOwners",
    request_body = BulkReassignVendorOwner,
    responses(
        (status = 200, description = "Original answer for an exact retry", body = BulkVendorOwnerOutcome),
        (status = 201, description = "Each vendor in use or proposed with a different owner moved to the new owner in a new revision; vendors that are ended or already owned by that member are listed as skipped", body = BulkVendorOwnerOutcome),
        (status = 400, description = "Invalid owner, request ID or vendor list", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "A vendor or the requested owner is unavailable in this workspace, or the owner cannot open vendors", body = ApiError),
        (status = 409, description = "Request ID reused for a different batch, or a vendor reached its revision limit", body = ApiError),
        (status = 500, description = "The reassignment could not be recorded", body = ApiError)
    )
)]
pub async fn reassign_owner(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<BulkReassignVendorOwner>, JsonRejection>,
) -> Result<(StatusCode, Json<BulkVendorOwnerOutcome>), AppError> {
    let (mut tx, member) = writer(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.binding.bind(&member)?;
    if !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    let request_id = &input.binding.request_id;
    let ids = batch_ids(&input.vendor_ids)?;
    let digest = owner_batch_digest(&input.owner_member_id, &ids)?;
    if let Some(batch) =
        replay_owner_batch(&mut tx, &member, OWNER_REGISTER, request_id, &digest).await?
    {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, outcome(member, batch)));
    }
    let revision_digest: [u8; 32] = digest.as_slice().try_into().map_err(|_| invalid())?;

    // Lock in ID order so two batches over the same vendors cannot deadlock.
    let sorted: Vec<i64> = ids
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let locked: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM vendors WHERE workspace_id = $1 AND id = ANY($2) ORDER BY id FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(&sorted)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if locked.len() != sorted.len() {
        return Err(errors::not_found());
    }
    access::require_admitted_member(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        &VENDOR_OWNERS,
    )
    .await?;

    let today = today(&mut tx).await?;
    let mut batch = Batch::default();
    for id in ids {
        let current = sqlx::query_scalar::<_, i32>(
            "SELECT revision FROM vendor_current WHERE (workspace_id,vendor_id)=($1,$2)",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        let before = sqlx::query_as::<_, Draft>(sqlx::AssertSqlSafe(format!(
            "SELECT {DRAFT_COLUMNS} FROM vendor_revisions WHERE (workspace_id,vendor_id,revision)=($1,$2,$3)"
        )))
        .bind(&member.workspace_id)
        .bind(id)
        .bind(current)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        let skipped = if before.status == VendorStatus::Ended {
            Some(VendorOwnerSkipReason::Ended)
        } else if before.owner_member_id == input.owner_member_id {
            Some(VendorOwnerSkipReason::Unchanged)
        } else {
            None
        };
        if let Some(reason) = skipped {
            batch.skipped.push(SkippedVendorOwner {
                id: id.to_string(),
                reason,
            });
            continue;
        }
        let mut next = before.clone();
        next.owner_member_id.clone_from(&input.owner_member_id);
        let next = next.settle(Some(&before), today)?;
        let revision = current
            .checked_add(1)
            .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
        insert_revision(
            &mut tx,
            &member,
            id,
            revision,
            VendorChange::Edited,
            &next,
            None,
            request_id,
            &revision_digest,
        )
        .await?;
        batch.updated.push(ReassignedVendor { id: id.to_string() });
    }
    record_owner_batch(
        &mut tx,
        &member,
        OWNER_REGISTER,
        request_id,
        &digest,
        &batch,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, outcome(member, batch)))
}
