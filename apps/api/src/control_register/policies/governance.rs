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
    PolicyPage, PolicySummary, bind_actor, bind_session, conflict, require_policy, summaries,
    summary,
};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member, Role},
    control_register::{ControlQuery, invalid, not_found, positive_id, text},
    valid_id,
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct UpdatePolicyGovernance {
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
pub(crate) struct RetirePolicy {
    workspace_id: String,
    member_id: String,
    request_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RecordPolicyReview {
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
pub(crate) struct PolicySummaryResponse {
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
pub(crate) async fn update(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdatePolicyGovernance>, JsonRejection>,
) -> Result<Json<PolicySummaryResponse>, ApiFailure> {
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
        Err(error) if error.0 == StatusCode::NOT_FOUND => return Err(invalid()),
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
    .map_err(access::unavailable)?;
    let policy = summary(&mut tx, &member, id).await?;
    tx.commit().await.map_err(access::unavailable)?;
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
pub(crate) async fn retire(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RetirePolicy>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicySummaryResponse>), ApiFailure> {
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
    .map_err(access::unavailable)?
    .ok_or_else(not_found)?;
    let status = match retired {
        (Some(by), Some(request)) if by == member.member_id && request == input.request_id => {
            StatusCode::OK
        }
        (Some(_), _) => return Err(conflict("policy_retired")),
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
            .map_err(access::unavailable)?;
            StatusCode::CREATED
        }
    };
    let policy = summary(&mut tx, &member, id).await?;
    tx.commit().await.map_err(access::unavailable)?;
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
pub(crate) async fn record_review(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordPolicyReview>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicySummaryResponse>), ApiFailure> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let note = text(&input.note, 2000)?;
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
    .map_err(access::unavailable)?;
    let status = if let Some(saved) = saved {
        if saved != (input.expected_revision, input.next_review_on, note) {
            return Err(conflict("request_id_reused"));
        }
        StatusCode::OK
    } else {
        let current = summary(&mut tx, &member, id).await?;
        if current.in_force_revision != Some(input.expected_revision) {
            return Err(conflict("revision_changed"));
        }
        let future: bool =
            sqlx::query_scalar("SELECT $1::date>(statement_timestamp() AT TIME ZONE 'UTC')::date")
                .bind(input.next_review_on)
                .fetch_one(&mut *tx)
                .await
                .map_err(access::unavailable)?;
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
        .bind(input.next_review_on)
        .bind(note)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .execute(&mut *tx)
        .await
        .map_err(access::unavailable)?;
        StatusCode::CREATED
    };
    let policy = summary(&mut tx, &member, id).await?;
    tx.commit().await.map_err(access::unavailable)?;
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
pub(crate) async fn review_due(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<PolicyPage>, ApiFailure> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let page = summaries(&mut tx, &member, before, true).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(page.into_page(member)))
}
