use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use utoipa::ToSchema;

use super::{
    PolicyReviewDecision, PolicyRevisionResponse, bind_actor, conflict, record_event,
    require_current, require_policy, revision, revision_number,
};
use crate::{
    ApiError, ApiFailure, AppState, access,
    control_register::{invalid, operator, positive_id, text},
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ReviewPolicy {
    workspace_id: String,
    member_id: String,
    request_id: String,
    decision: PolicyReviewDecision,
    reason: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PublishPolicy {
    workspace_id: String,
    member_id: String,
    request_id: String,
}

#[utoipa::path(
    post, path="/api/program/policies/{id}/revisions/{revision}/review", operation_id="reviewProgramPolicyRevision",
    params(("id"=String,Path,description="Policy ID"),("revision"=String,Path,description="Exact current policy revision")),
    request_body=ReviewPolicy,
    responses(
        (status=200,description="Original review for an exact retry",body=PolicyRevisionResponse),
        (status=201,description="Workspace review recorded on the exact revision",body=PolicyRevisionResponse),
        (status=400,description="Invalid policy review",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Origin or actor binding refused",body=ApiError),
        (status=404,description="Policy unavailable in this scope",body=ApiError),
        (status=409,description="Stale revision, conflicting retry or prior review",body=ApiError),
        (status=500,description="Policy review could not be saved",body=ApiError)
    )
)]
pub(crate) async fn review(
    State(state): State<AppState>,
    Path((id, number)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<ReviewPolicy>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicyRevisionResponse>), ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, true).await?;
    let id = positive_id(&id)?;
    let number = revision_number(&number)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let reason = text(&input.reason, 2000)?;
    require_policy(&mut tx, &member, id, true).await?;
    let saved: Option<(i32, PolicyReviewDecision, String)> = sqlx::query_as(
        "SELECT revision,decision,reason FROM program_policy_reviews
         WHERE workspace_id=$1 AND policy_id=$2 AND reviewed_by_member_id=$3 AND request_id=$4",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    let status = if let Some((saved_number, saved_decision, saved_reason)) = saved {
        if saved_number != number || saved_decision != input.decision || saved_reason != reason {
            return Err(conflict("request_id_reused"));
        }
        StatusCode::OK
    } else {
        require_current(&mut tx, &member, id, number).await?;
        if revision(&mut tx, &member, id, number)
            .await?
            .review
            .is_some()
        {
            return Err(conflict("revision_already_reviewed"));
        }
        sqlx::query(
            "INSERT INTO program_policy_reviews (workspace_id,policy_id,revision,decision,reason,reviewed_by_member_id,request_id)
             VALUES ($1,$2,$3,$4,$5,$6,$7)",
        ).bind(&member.workspace_id).bind(id).bind(number).bind(input.decision).bind(reason)
          .bind(&member.member_id).bind(&input.request_id).execute(&mut *tx).await.map_err(access::unavailable)?;
        record_event(&mut tx, &member, id, number, "policy_revision_reviewed").await?;
        StatusCode::CREATED
    };
    let revision = revision(&mut tx, &member, id, number).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok((
        status,
        Json(PolicyRevisionResponse {
            access: member,
            revision,
        }),
    ))
}

#[utoipa::path(
    post, path="/api/program/policies/{id}/revisions/{revision}/publish", operation_id="publishProgramPolicyRevision",
    params(("id"=String,Path,description="Policy ID"),("revision"=String,Path,description="Exact approved current revision")),
    request_body=PublishPolicy,
    responses(
        (status=200,description="Original publication for an exact retry",body=PolicyRevisionResponse),
        (status=201,description="Approved current policy revision published",body=PolicyRevisionResponse),
        (status=400,description="Invalid policy publication",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Origin or actor binding refused",body=ApiError),
        (status=404,description="Policy unavailable in this scope",body=ApiError),
        (status=409,description="Stale, unapproved or already published revision, or conflicting retry",body=ApiError),
        (status=500,description="Policy publication could not be saved",body=ApiError)
    )
)]
pub(crate) async fn publish(
    State(state): State<AppState>,
    Path((id, number)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<PublishPolicy>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicyRevisionResponse>), ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, true).await?;
    let id = positive_id(&id)?;
    let number = revision_number(&number)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    require_policy(&mut tx, &member, id, true).await?;
    let saved = sqlx::query_scalar::<_, i32>(
        "SELECT revision FROM program_policy_publications
         WHERE workspace_id=$1 AND policy_id=$2 AND published_by_member_id=$3 AND request_id=$4",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    let status = if let Some(saved_number) = saved {
        if saved_number != number {
            return Err(conflict("request_id_reused"));
        }
        StatusCode::OK
    } else {
        require_current(&mut tx, &member, id, number).await?;
        let current = revision(&mut tx, &member, id, number).await?;
        if current.publication.is_some() {
            return Err(conflict("revision_already_published"));
        }
        if !current
            .review
            .is_some_and(|review| review.decision == PolicyReviewDecision::Approved)
        {
            return Err(conflict("revision_not_approved"));
        }
        sqlx::query(
            "INSERT INTO program_policy_publications (workspace_id,policy_id,revision,published_by_member_id,request_id)
             VALUES ($1,$2,$3,$4,$5)",
        ).bind(&member.workspace_id).bind(id).bind(number).bind(&member.member_id).bind(&input.request_id)
          .execute(&mut *tx).await.map_err(access::unavailable)?;
        record_event(&mut tx, &member, id, number, "policy_revision_published").await?;
        StatusCode::CREATED
    };
    let revision = revision(&mut tx, &member, id, number).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok((
        status,
        Json(PolicyRevisionResponse {
            access: member,
            revision,
        }),
    ))
}
