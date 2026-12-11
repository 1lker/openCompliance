use std::collections::{BTreeSet, HashMap};

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    PolicyPage, PolicySummary, bind_actor, bind_session, links::head_revision, record_event,
    require_policy, summaries, summary, validate_calendar_date,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    control_register::{
        ControlQuery, invalid, not_found, positive_id,
        revisions::{
            OwnerBatchResult, batch_ids, owner_batch_digest, record_owner_batch, replay_owner_batch,
        },
        text,
    },
    errors, limits, valid_id,
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdatePolicyGovernance {
    workspace_id: String,
    member_id: String,
    /// An operator in the same workspace.
    owner_member_id: String,
    /// Months between reviews; used for the next review date when an approval does not give one.
    #[serde(default)]
    review_interval_months: Option<i32>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetirePolicy {
    workspace_id: String,
    member_id: String,
    request_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordPolicyReview {
    workspace_id: String,
    member_id: String,
    request_id: String,
    /// The revision in force that was reviewed without change.
    expected_revision: i32,
    /// A future UTC date.
    next_review_on: NaiveDate,
    note: String,
}

#[derive(Serialize, ToSchema)]
pub struct PolicySummaryResponse {
    access: Member,
    policy: PolicySummary,
}

#[utoipa::path(
    post, path="/api/program/policies/{id}/governance", operation_id="updateProgramPolicyGovernance",
    params(("id"=String,Path,description="Policy ID")),request_body=UpdatePolicyGovernance,
    responses(
        (status=200,description="Policy owner and review interval saved",body=PolicySummaryResponse),
        (status=400,description="Invalid owner or interval",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Origin or actor binding refused",body=ApiError),
        (status=404,description="Policy unavailable in this scope",body=ApiError),
        (status=409,description="Retired policy",body=ApiError),
        (status=500,description="Policy governance could not be saved",body=ApiError)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdatePolicyGovernance>, JsonRejection>,
) -> Result<Json<PolicySummaryResponse>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.owner_member_id) || input.review_interval_months.is_some_and(|m| m < 1) {
        return Err(invalid());
    }
    require_policy(&mut tx, &member, id, true).await?;
    match access::require_workspace_role(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        Role::Operator,
    )
    .await
    {
        Err(error) if error.is_not_found() => return Err(invalid()),
        result => result?,
    }
    sqlx::query(
        "UPDATE program_policies SET owner_member_id=$3,review_interval_months=$4 WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&input.owner_member_id)
    .bind(input.review_interval_months)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let policy = summary(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicySummaryResponse {
        access: member,
        policy,
    }))
}

#[utoipa::path(
    post, path="/api/program/policies/{id}/retire", operation_id="retireProgramPolicy",
    params(("id"=String,Path,description="Policy ID")),request_body=RetirePolicy,
    responses(
        (status=200,description="Original retirement for an exact retry",body=PolicySummaryResponse),
        (status=201,description="Policy retired; no revision stays in force",body=PolicySummaryResponse),
        (status=400,description="Invalid retirement",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Origin or actor binding refused",body=ApiError),
        (status=404,description="Policy unavailable in this scope",body=ApiError),
        (status=409,description="Policy already retired",body=ApiError),
        (status=500,description="Retirement could not be saved",body=ApiError)
    )
)]
pub async fn retire(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RetirePolicy>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicySummaryResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let retired: (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT retired_by_member_id,retirement_request_id FROM program_policies
         WHERE workspace_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let status = match retired {
        (Some(by), Some(request)) if by == member.member_id && request == input.request_id => {
            StatusCode::OK
        }
        (Some(_), _) => return Err(errors::conflict(ErrorCode::PolicyRetired)),
        _ => {
            sqlx::query(
                "UPDATE program_policies SET retired_at=statement_timestamp(),retired_by_member_id=$3,retirement_request_id=$4
                 WHERE workspace_id=$1 AND id=$2",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(&member.member_id)
            .bind(&input.request_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            super::distribution::close_open_rounds_for_policy_in_tx(
                &mut tx,
                &member.workspace_id,
                id,
            )
            .await?;
            StatusCode::CREATED
        }
    };
    let policy = summary(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(PolicySummaryResponse {
            access: member,
            policy,
        }),
    ))
}

#[utoipa::path(
    post, path="/api/program/policies/{id}/periodic-reviews", operation_id="recordProgramPolicyReview",
    params(("id"=String,Path,description="Policy ID")),request_body=RecordPolicyReview,
    responses(
        (status=200,description="Original review for an exact retry",body=PolicySummaryResponse),
        (status=201,description="Review without change recorded; no new revision",body=PolicySummaryResponse),
        (status=400,description="Invalid review",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Origin or actor binding refused",body=ApiError),
        (status=404,description="Policy unavailable in this scope",body=ApiError),
        (status=409,description="Revision no longer in force, retired policy or conflicting retry",body=ApiError),
        (status=500,description="Review could not be saved",body=ApiError)
    )
)]
pub async fn record_review(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordPolicyReview>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicySummaryResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let note = text(&input.note, limits::TEXT_MAX)?;
    let next_review_on = validate_calendar_date(input.next_review_on)?;
    require_policy(&mut tx, &member, id, true).await?;
    let saved: Option<(i32, NaiveDate, String)> = sqlx::query_as(
        "SELECT revision,next_review_on,note FROM program_policy_periodic_reviews
         WHERE workspace_id=$1 AND policy_id=$2 AND reviewed_by_member_id=$3 AND request_id=$4",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let status = if let Some(saved) = saved {
        if saved != (input.expected_revision, next_review_on, note) {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        StatusCode::OK
    } else {
        let current = summary(&mut tx, &member, id).await?;
        if current.in_force_revision != Some(input.expected_revision) {
            return Err(errors::conflict(ErrorCode::RevisionChanged));
        }
        let future: bool =
            sqlx::query_scalar("SELECT $1::date>(statement_timestamp() AT TIME ZONE 'UTC')::date")
                .bind(next_review_on)
                .fetch_one(&mut *tx)
                .await
                .map_err(errors::database_unavailable)?;
        if !future {
            return Err(invalid());
        }
        sqlx::query(
            "INSERT INTO program_policy_periodic_reviews
                 (workspace_id,policy_id,revision,next_review_on,note,reviewed_by_member_id,request_id)
             VALUES ($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(input.expected_revision)
        .bind(next_review_on)
        .bind(note)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        StatusCode::CREATED
    };
    let policy = summary(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(PolicySummaryResponse {
            access: member,
            policy,
        }),
    ))
}

#[utoipa::path(
    get, path="/api/program/policies/review-due", operation_id="listProgramPoliciesDueForReview",
    params(("before"=Option<String>,Query,description="Use nextBefore from the preceding page")),
    responses(
        (status=200,description="Up to 30 in-force policies past their next review date (UTC)",body=PolicyPage),
        (status=400,description="Invalid cursor",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=404,description="Policies unavailable in this scope",body=ApiError),
        (status=500,description="Policies could not be read",body=ApiError)
    )
)]
pub async fn review_due(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<PolicyPage>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let page = summaries(&mut tx, &member, before, true, None).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(page.into_page(member)))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BulkReassignPolicyOwner {
    workspace_id: String,
    member_id: String,
    request_id: String,
    /// 1 to 30 distinct policy IDs.
    #[schema(min_items = 1, max_items = 30)]
    policy_ids: Vec<String>,
    /// An active operator in the same workspace.
    owner_member_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReassignedPolicy {
    id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PolicyOwnerSkipReason {
    Unchanged,
    Retired,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SkippedPolicyOwner {
    id: String,
    reason: PolicyOwnerSkipReason,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BulkPolicyOwnerOutcome {
    access: Member,
    updated: Vec<ReassignedPolicy>,
    skipped: Vec<SkippedPolicyOwner>,
}

type PolicyOwnerBatch = OwnerBatchResult<ReassignedPolicy, SkippedPolicyOwner>;

fn policy_owner_outcome(access: Member, result: PolicyOwnerBatch) -> Json<BulkPolicyOwnerOutcome> {
    Json(BulkPolicyOwnerOutcome {
        access,
        updated: result.updated,
        skipped: result.skipped,
    })
}

#[utoipa::path(
    post, path = "/api/program/policies/reassign-owner", operation_id = "reassignPolicyOwners",
    request_body = BulkReassignPolicyOwner,
    responses(
        (status = 200, description = "Original answer for an exact retry", body = BulkPolicyOwnerOutcome),
        (status = 201, description = "Active policies with a different owner moved to the new owner, each recorded in Activity; policies already owned by that member or retired are listed as skipped", body = BulkPolicyOwnerOutcome),
        (status = 400, description = "Invalid owner, request ID or policy list", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "A policy or the requested owner is unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID reused for a different batch", body = ApiError),
        (status = 500, description = "The reassignment could not be saved", body = ApiError)
    )
)]
pub async fn bulk_reassign_owner(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<BulkReassignPolicyOwner>, JsonRejection>,
) -> Result<(StatusCode, Json<BulkPolicyOwnerOutcome>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    let policy_ids = batch_ids(&input.policy_ids)?;
    let digest = owner_batch_digest(&input.owner_member_id, &policy_ids)?;
    if let Some(result) =
        replay_owner_batch(&mut tx, &member, "policy", &input.request_id, &digest).await?
    {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, policy_owner_outcome(member, result)));
    }
    access::require_workspace_role(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        Role::Operator,
    )
    .await?;
    let sorted_ids: BTreeSet<i64> = policy_ids.iter().copied().collect();
    let mut locked: HashMap<i64, (String, bool)> = HashMap::with_capacity(sorted_ids.len());
    for policy_id in sorted_ids {
        let row: (String, bool) = sqlx::query_as(
            "SELECT owner_member_id, retired_at IS NOT NULL
             FROM program_policies
             WHERE workspace_id = $1 AND id = $2
             FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(policy_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
        locked.insert(policy_id, row);
    }
    let mut result = PolicyOwnerBatch::default();
    for policy_id in policy_ids {
        let (current_owner, retired) = &locked[&policy_id];
        let skipped = if *retired {
            Some(PolicyOwnerSkipReason::Retired)
        } else if current_owner == &input.owner_member_id {
            Some(PolicyOwnerSkipReason::Unchanged)
        } else {
            None
        };
        if let Some(reason) = skipped {
            result.skipped.push(SkippedPolicyOwner {
                id: policy_id.to_string(),
                reason,
            });
            continue;
        }
        sqlx::query(
            "UPDATE program_policies SET owner_member_id = $3
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(policy_id)
        .bind(&input.owner_member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        let revision = head_revision(&mut tx, &member, policy_id).await?;
        record_event(
            &mut tx,
            &member,
            policy_id,
            revision,
            "policy_owner_changed",
        )
        .await?;
        result.updated.push(ReassignedPolicy {
            id: policy_id.to_string(),
        });
    }
    record_owner_batch(
        &mut tx,
        &member,
        "policy",
        &input.request_id,
        &digest,
        &result,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, policy_owner_outcome(member, result)))
}
