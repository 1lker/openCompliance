//! Bulk owner change on the Incidents register.
//!
//! The route takes 1 to one page of incident IDs and gives each the chosen owner in one
//! transaction, with the rules of the single change (`POST /api/incidents/{id}/owner`):
//! - an ID that is missing or belongs to another workspace, or an owner who may not own an
//!   incident, answers 404 for the whole batch and changes nothing;
//! - a closed incident is left as it is and listed as skipped, as is one that already has the
//!   owner;
//! - every changed incident records its own `incident_updated` event.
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
    store::{db_now, owner_changed, record_incident_event},
    types::IncidentState,
    validation::bind_request,
};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    control_register::revisions::{
        OwnerBatchResult, batch_ids, owner_batch_digest, record_owner_batch, replay_owner_batch,
    },
    errors::{self, invalid},
    route_guard::ANY_INTERNAL_MEMBER,
    valid_id,
};

const OWNER_REGISTER: &str = "incident";

/// Request body for `POST /api/incidents/reassign-owner`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BulkReassignIncidentOwner {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    /// 1 to 30 distinct incident IDs.
    #[schema(min_items = 1, max_items = 30)]
    incident_ids: Vec<String>,
    /// A workspace member who may own an incident.
    owner_member_id: String,
}

/// Why a selected incident was left as it was.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IncidentOwnerSkipReason {
    /// It already has the chosen owner.
    Unchanged,
    /// It is closed; a closed incident keeps its owner.
    Closed,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SkippedIncidentOwner {
    id: String,
    reason: IncidentOwnerSkipReason,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReassignedIncident {
    id: String,
}

type Batch = OwnerBatchResult<ReassignedIncident, SkippedIncidentOwner>;

/// The answer of a bulk owner change.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BulkIncidentOwnerOutcome {
    access: Member,
    /// The incidents that moved to the new owner, in the order they were sent.
    updated: Vec<ReassignedIncident>,
    /// The incidents left as they were, in the order they were sent.
    skipped: Vec<SkippedIncidentOwner>,
}

fn outcome(access: Member, batch: Batch) -> Json<BulkIncidentOwnerOutcome> {
    Json(BulkIncidentOwnerOutcome {
        access,
        updated: batch.updated,
        skipped: batch.skipped,
    })
}

#[utoipa::path(
    post, path = "/api/incidents/reassign-owner", operation_id = "reassignIncidentOwners",
    request_body = BulkReassignIncidentOwner,
    responses(
        (status = 200, description = "Original answer for an exact retry", body = BulkIncidentOwnerOutcome),
        (status = 201, description = "Each open incident with a different owner moved to the new owner and recorded in Activity; incidents that are closed or already owned by that member are listed as skipped", body = BulkIncidentOwnerOutcome),
        (status = 400, description = "Invalid owner, request ID or incident list", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or capability refused", body = ApiError),
        (status = 404, description = "An incident or the requested owner is unavailable in this workspace", body = ApiError),
        (status = 409, description = "Request ID reused for a different batch", body = ApiError),
        (status = 500, description = "The reassignment could not be recorded", body = ApiError)
    )
)]
pub async fn reassign_owner(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<BulkReassignIncidentOwner>, JsonRejection>,
) -> Result<(StatusCode, Json<BulkIncidentOwnerOutcome>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    let ids = batch_ids(&input.incident_ids)?;
    let digest = owner_batch_digest(&input.owner_member_id, &ids)?;
    if let Some(batch) =
        replay_owner_batch(&mut tx, &member, OWNER_REGISTER, &input.request_id, &digest).await?
    {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, outcome(member, batch)));
    }

    // Lock in ID order so two batches over the same incidents cannot deadlock.
    let sorted: Vec<i64> = ids
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let locked: Vec<(i64, IncidentState, String)> = sqlx::query_as(
        "SELECT id, state, owner_member_id FROM incidents
         WHERE workspace_id = $1 AND id = ANY($2) ORDER BY id FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(&sorted)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if locked.len() != sorted.len() {
        return Err(errors::not_found());
    }
    access::require_owner(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        &ANY_INTERNAL_MEMBER,
    )
    .await?;

    let now = db_now(&mut tx).await?;
    let mut batch = Batch::default();
    for id in ids {
        let Some((_, state, owner)) = locked.iter().find(|(locked_id, ..)| *locked_id == id) else {
            return Err(errors::not_found());
        };
        let skipped = if *state == IncidentState::Closed {
            Some(IncidentOwnerSkipReason::Closed)
        } else if *owner == input.owner_member_id {
            Some(IncidentOwnerSkipReason::Unchanged)
        } else {
            None
        };
        if let Some(reason) = skipped {
            batch.skipped.push(SkippedIncidentOwner {
                id: id.to_string(),
                reason,
            });
            continue;
        }
        sqlx::query(
            "UPDATE incidents SET owner_member_id = $3, updated_by_member_id = $4, updated_at = $5
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(&input.owner_member_id)
        .bind(&member.member_id)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        owner_changed(&mut tx, &member, id, owner, now, &input.request_id, &digest).await?;
        record_incident_event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "incident_updated",
            id,
            None,
        )
        .await?;
        batch
            .updated
            .push(ReassignedIncident { id: id.to_string() });
    }
    record_owner_batch(
        &mut tx,
        &member,
        OWNER_REGISTER,
        &input.request_id,
        &digest,
        &batch,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, outcome(member, batch)))
}
