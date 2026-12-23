//! Bulk owner and work-status changes on the Vulnerabilities list (IAN-706).
//!
//! Both routes take 1 to one page of vulnerability IDs and apply one change to each in one
//! transaction, with the rules of the single change (`POST /api/vulnerabilities/{id}/owner` and the
//! `open` / `in_progress` status of `POST /api/vulnerabilities/{id}`):
//! - an ID that is missing or belongs to another workspace, or an owner who is not an active
//!   operator, answers 404 for the whole batch and changes nothing; a status change names no owner and
//!   never looks at the current one, so a vulnerability whose owner has left still moves, as it does
//!   through the single edit with the owner it already has;
//! - a vulnerability that is closed (fixed, accepted, false positive) is left as it is and listed as
//!   skipped, as is one that already has the owner or status;
//! - every changed vulnerability records its own history entry and `vulnerability_updated` event.
//!
//! Closing a vulnerability needs closure evidence, a reason or a second person, so it stays a single
//! change. A retried batch replays the first answer from `program_owner_batches`.

use std::collections::BTreeMap;

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use utoipa::ToSchema;

use super::{
    EditableVulnerabilityStatus, Vulnerability,
    store::{
        LockedVulnerability, bind_session, due_soon_days, load_vulnerabilities, lock_vulnerability,
        materialize_expired_acceptance_if_needed, record_event, record_history, today_utc,
    },
};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    config::DueSoonWindow,
    control_register::revisions::{
        OwnerBatchResult, batch_ids, owner_batch_digest, record_owner_batch, replay_owner_batch,
    },
    errors::{self, invalid},
    route_guard::VULNERABILITY_OWNERS,
    valid_id,
};

const OWNER_REGISTER: &str = "vulnerability";
const STATUS_REGISTER: &str = "vulnerability_status";

/// Request body for `POST /api/vulnerabilities/reassign-owner`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BulkReassignVulnerabilityOwner {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    /// 1 to 30 distinct vulnerability IDs.
    #[schema(min_items = 1, max_items = 30)]
    vulnerability_ids: Vec<String>,
    /// An active operator in the same workspace.
    owner_member_id: String,
}

/// Request body for `POST /api/vulnerabilities/change-status`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BulkChangeVulnerabilityStatus {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    /// 1 to 30 distinct vulnerability IDs.
    #[schema(min_items = 1, max_items = 30)]
    vulnerability_ids: Vec<String>,
    status: EditableVulnerabilityStatus,
}

/// Why a selected vulnerability was left as it was.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VulnerabilityBatchSkipReason {
    /// It already has the chosen owner or status.
    Unchanged,
    /// It is fixed, accepted or a false positive; only an open or in-progress one changes here.
    Closed,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SkippedVulnerability {
    id: String,
    reason: VulnerabilityBatchSkipReason,
}

/// What the batch log keeps of a changed vulnerability: its ID. The answer reads the record again.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct ChangedVulnerability {
    id: String,
}

type Batch = OwnerBatchResult<ChangedVulnerability, SkippedVulnerability>;

/// The answer of a bulk change.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BulkVulnerabilityOutcome {
    access: Member,
    /// The vulnerabilities that changed, as they are now, in the order they were sent.
    updated: Vec<Vulnerability>,
    /// The vulnerabilities left as they were, in the order they were sent.
    skipped: Vec<SkippedVulnerability>,
}

#[derive(Clone, Copy)]
enum Change<'a> {
    Owner(&'a str),
    Status(EditableVulnerabilityStatus),
}

impl Change<'_> {
    fn register(&self) -> &'static str {
        match self {
            Self::Owner(_) => OWNER_REGISTER,
            Self::Status(_) => STATUS_REGISTER,
        }
    }

    /// The value the batch digest binds to the IDs.
    fn value(&self) -> &str {
        match self {
            Self::Owner(owner) => owner,
            Self::Status(status) => status.as_str(),
        }
    }

    fn summary(&self) -> String {
        match self {
            Self::Owner(_) => "Changed owner.".to_owned(),
            Self::Status(status) => format!("Updated details (status: {}).", status.as_str()),
        }
    }

    fn already_applied(&self, row: &LockedVulnerability) -> bool {
        match self {
            Self::Owner(owner) => row.owner_member_id == *owner,
            Self::Status(status) => row.status == status.as_str(),
        }
    }
}

#[utoipa::path(
    post, path = "/api/vulnerabilities/reassign-owner", operation_id = "reassignVulnerabilityOwners",
    request_body = BulkReassignVulnerabilityOwner,
    responses(
        (status = 200, description = "Original answer for an exact retry", body = BulkVulnerabilityOutcome),
        (status = 201, description = "Each open or in-progress vulnerability with a different owner moved to the new owner and recorded in its history and Activity; vulnerabilities that are closed or already owned by that member are listed as skipped", body = BulkVulnerabilityOutcome),
        (status = 400, description = "Invalid owner, request ID or vulnerability list", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "A vulnerability or the requested owner is unavailable in this scope, or the owner cannot open vulnerabilities", body = ApiError),
        (status = 409, description = "Request ID reused for a different batch", body = ApiError),
        (status = 500, description = "The reassignment could not be recorded", body = ApiError)
    )
)]
pub async fn reassign_owner(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<BulkReassignVulnerabilityOwner>, JsonRejection>,
) -> Result<(StatusCode, Json<BulkVulnerabilityOutcome>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(
        &member,
        &input.workspace_id,
        &input.member_id,
        Some(&input.request_id),
    )?;
    if !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    let ids = batch_ids(&input.vulnerability_ids)?;
    let (status, outcome) = run(
        &mut tx,
        member,
        window,
        &input.request_id,
        &ids,
        Change::Owner(&input.owner_member_id),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((status, Json(outcome)))
}

#[utoipa::path(
    post, path = "/api/vulnerabilities/change-status", operation_id = "changeVulnerabilityStatuses",
    request_body = BulkChangeVulnerabilityStatus,
    responses(
        (status = 200, description = "Original answer for an exact retry", body = BulkVulnerabilityOutcome),
        (status = 201, description = "Each vulnerability with a different work status moved to open or in progress and recorded in its history and Activity; vulnerabilities that are closed or already have that status are listed as skipped", body = BulkVulnerabilityOutcome),
        (status = 400, description = "Invalid status, request ID or vulnerability list", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "A vulnerability is unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID reused for a different batch", body = ApiError),
        (status = 500, description = "The status change could not be recorded", body = ApiError)
    )
)]
pub async fn change_status(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<BulkChangeVulnerabilityStatus>, JsonRejection>,
) -> Result<(StatusCode, Json<BulkVulnerabilityOutcome>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(
        &member,
        &input.workspace_id,
        &input.member_id,
        Some(&input.request_id),
    )?;
    let ids = batch_ids(&input.vulnerability_ids)?;
    let (status, outcome) = run(
        &mut tx,
        member,
        window,
        &input.request_id,
        &ids,
        Change::Status(input.status),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((status, Json(outcome)))
}

/// Applies `change` to `ids` in the guard's transaction, or replays the answer of the same batch.
async fn run(
    tx: &mut Transaction<'static, Postgres>,
    member: Member,
    window: Option<Extension<DueSoonWindow>>,
    request_id: &str,
    ids: &[i64],
    change: Change<'_>,
) -> Result<(StatusCode, BulkVulnerabilityOutcome), AppError> {
    let register = change.register();
    let digest = owner_batch_digest(change.value(), ids)?;
    let due_soon = due_soon_days(window);
    if let Some(batch) = replay_owner_batch::<ChangedVulnerability, SkippedVulnerability>(
        tx, &member, register, request_id, &digest,
    )
    .await?
    {
        let outcome = outcome(tx, member, batch, due_soon).await?;
        return Ok((StatusCode::OK, outcome));
    }
    if let Change::Owner(owner) = change {
        access::require_admitted_member(tx, &member.workspace_id, owner, &VULNERABILITY_OWNERS)
            .await?;
    }

    // Lock every row in ID order, so two batches over the same vulnerabilities cannot wait on each
    // other, and refuse the whole batch when one is missing or another workspace's.
    let mut sorted = ids.to_vec();
    sorted.sort_unstable();
    let mut locked = BTreeMap::new();
    for id in sorted {
        locked.insert(id, lock_vulnerability(tx, &member.workspace_id, id).await?);
    }
    let today = today_utc(tx).await?;

    let mut batch = Batch::default();
    for &id in ids {
        let mut row = locked
            .remove(&id)
            .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
        materialize_expired_acceptance_if_needed(tx, &member, &mut row, today).await?;
        let skip = if row.status != "open" && row.status != "in_progress" {
            Some(VulnerabilityBatchSkipReason::Closed)
        } else if change.already_applied(&row) {
            Some(VulnerabilityBatchSkipReason::Unchanged)
        } else {
            None
        };
        if let Some(reason) = skip {
            batch.skipped.push(SkippedVulnerability {
                id: id.to_string(),
                reason,
            });
            continue;
        }
        match change {
            Change::Owner(owner) => {
                sqlx::query(
                    "UPDATE vulnerabilities
                     SET owner_member_id = $3,
                         updated_at = statement_timestamp(),
                         updated_by_member_id = $4
                     WHERE workspace_id = $1 AND id = $2",
                )
                .bind(&member.workspace_id)
                .bind(id)
                .bind(owner)
                .bind(&member.member_id)
                .execute(&mut **tx)
                .await
                .map_err(errors::database_input)?;
                super::tell_owner(tx, &member, id).await?;
            }
            Change::Status(status) => {
                sqlx::query(
                    "UPDATE vulnerabilities
                     SET status = $3,
                         updated_at = statement_timestamp(),
                         updated_by_member_id = $4
                     WHERE workspace_id = $1 AND id = $2",
                )
                .bind(&member.workspace_id)
                .bind(id)
                .bind(status.as_str())
                .bind(&member.member_id)
                .execute(&mut **tx)
                .await
                .map_err(errors::database_input)?;
            }
        }
        record_history(tx, &member, id, "updated", &change.summary(), None, None).await?;
        record_event(tx, &member, "vulnerability_updated", Some(id)).await?;
        batch
            .updated
            .push(ChangedVulnerability { id: id.to_string() });
    }
    record_owner_batch(tx, &member, register, request_id, &digest, &batch).await?;
    let outcome = outcome(tx, member, batch, due_soon).await?;
    Ok((StatusCode::CREATED, outcome))
}

/// The answer for `batch`: the changed vulnerabilities as they are now, and the skipped ones.
async fn outcome(
    tx: &mut Transaction<'static, Postgres>,
    member: Member,
    batch: Batch,
    due_soon: Option<i32>,
) -> Result<BulkVulnerabilityOutcome, AppError> {
    let ids = batch
        .updated
        .iter()
        .map(|changed| changed.id.parse::<i64>().map_err(|_| invalid()))
        .collect::<Result<Vec<_>, _>>()?;
    let updated = load_vulnerabilities(tx, &member, &ids, due_soon).await?;
    Ok(BulkVulnerabilityOutcome {
        access: member,
        updated,
        skipped: batch.skipped,
    })
}
