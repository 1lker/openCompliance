use std::collections::{BTreeSet, HashMap};

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    PolicyListFilters, PolicyPage, PolicySummary, bind_actor, bind_session, links::head_revision,
    record_event, require_policy, revision_number, summaries, summary, validate_calendar_date,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    control_register::{
        ControlQuery, PAGE_SIZE,
        handover::{self, HandedOver, HandoverNote},
        invalid, not_found, positive_id,
        revisions::{
            OwnerBatchResult, batch_ids, owner_batch_digest, record_owner_batch, replay_owner_batch,
        },
        text,
    },
    errors, limits,
    people::{self, NamesPeople, PersonRef, person_sql},
    valid_id,
};

/// Maximum supported review interval in months (100 years), keeping computed review dates within
/// PostgreSQL and 4-digit calendar year bounds.
const MAX_REVIEW_INTERVAL_MONTHS: i32 = 1200;

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdatePolicyGovernance {
    workspace_id: String,
    member_id: String,
    /// An operator in the same workspace. Omit to keep the current owner unchanged.
    #[serde(default)]
    owner_member_id: Option<String>,
    /// Months between reviews; null clears the interval. Used by the server to compute the next
    /// review date for an in-force revision.
    #[serde(default)]
    review_interval_months: Option<i32>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangePolicyOwner {
    workspace_id: String,
    member_id: String,
    request_id: String,
    /// An active operator in the same workspace.
    owner_member_id: String,
}

const GOVERNANCE_REVISION_SELECT: &str = concat!(
    "SELECT rev.policy_id::text AS policy_id, rev.revision,
            rev.previous_owner_member_id, ",
    person_sql!("rev.workspace_id", "rev.previous_owner_member_id"),
    " AS previous_owner,
            rev.owner_member_id, ",
    person_sql!("rev.workspace_id", "rev.owner_member_id"),
    " AS owner,
            rev.previous_review_interval_months, rev.review_interval_months,
            rev.changed_by_member_id, ",
    person_sql!("rev.workspace_id", "rev.changed_by_member_id"),
    " AS changed_by,
            rev.changed_at
     FROM program_policy_governance_revisions rev
     WHERE rev.workspace_id = $1 AND rev.policy_id = $2"
);

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyGovernanceRevision {
    policy_id: String,
    revision: i32,
    previous_owner_member_id: String,
    #[sqlx(json)]
    previous_owner: PersonRef,
    owner_member_id: String,
    #[sqlx(json)]
    owner: PersonRef,
    #[schema(required = true)]
    previous_review_interval_months: Option<i32>,
    #[schema(required = true)]
    review_interval_months: Option<i32>,
    changed_by_member_id: String,
    #[sqlx(json)]
    changed_by: PersonRef,
    changed_at: DateTime<Utc>,
    /// Why the policy was handed to its new owner, on the revision a member handover wrote.
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    handover: Option<HandoverNote>,
}

impl NamesPeople for PolicyGovernanceRevision {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![
            &mut self.previous_owner,
            &mut self.owner,
            &mut self.changed_by,
        ]
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyGovernanceRevisionPage {
    access: Member,
    revisions: Vec<PolicyGovernanceRevision>,
    #[schema(required = true)]
    next_before: Option<String>,
}

fn owner_change_digest(policy_id: i64, owner_member_id: &str) -> Result<[u8; 32], AppError> {
    let bytes = serde_json::to_vec(&serde_json::json!({
        "policyId": policy_id,
        "ownerMemberId": owner_member_id,
    }))
    .map_err(|_| invalid())?;
    let mut hasher = Sha256::new();
    hasher.update(b"change_policy_owner");
    hasher.update([0]);
    hasher.update(bytes);
    Ok(hasher.finalize().into())
}

async fn lock_policy_governance(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<(String, Option<i32>, bool), AppError> {
    sqlx::query_as(
        "SELECT owner_member_id, review_interval_months, retired_at IS NOT NULL
         FROM program_policies
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

#[allow(clippy::too_many_arguments)]
async fn record_governance_revision(
    connection: &mut PgConnection,
    member: &Member,
    policy_id: i64,
    previous_owner_member_id: &str,
    owner_member_id: &str,
    previous_review_interval_months: Option<i32>,
    review_interval_months: Option<i32>,
    request: Option<(&str, &[u8; 32])>,
) -> Result<i32, AppError> {
    let current: i32 = sqlx::query_scalar(
        "SELECT COALESCE(max(revision), 0)
         FROM program_policy_governance_revisions
         WHERE workspace_id = $1 AND policy_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(policy_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let next = current
        .checked_add(1)
        .ok_or_else(|| errors::conflict(ErrorCode::RevisionLimitReached))?;
    sqlx::query(
        "INSERT INTO program_policy_governance_revisions (
             workspace_id, policy_id, revision,
             previous_owner_member_id, owner_member_id,
             previous_review_interval_months, review_interval_months,
             changed_by_member_id, request_id, request_digest
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(&member.workspace_id)
    .bind(policy_id)
    .bind(next)
    .bind(previous_owner_member_id)
    .bind(owner_member_id)
    .bind(previous_review_interval_months)
    .bind(review_interval_months)
    .bind(&member.member_id)
    .bind(request.map(|(request_id, _)| request_id))
    .bind(request.map(|(_, digest)| digest.as_slice()))
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    Ok(next)
}

/// Hands policy `id` to `owner_member_id` for a member handover, with the owner change's own
/// records: the governance revision, carrying `request_id` so the policy's history names the
/// handover, and the `policy_owner_changed` event. `false` when the policy is retired or already
/// owned by them. The caller decided that the new owner may own a policy.
pub async fn hand_over_policy(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    owner_member_id: &str,
    request_id: &str,
) -> Result<bool, AppError> {
    let (current_owner, current_interval, retired) =
        lock_policy_governance(connection, member, id).await?;
    if retired || current_owner == owner_member_id {
        return Ok(false);
    }
    sqlx::query(
        "UPDATE program_policies SET owner_member_id = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(owner_member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    let digest = owner_change_digest(id, owner_member_id)?;
    record_governance_revision(
        connection,
        member,
        id,
        &current_owner,
        owner_member_id,
        current_interval,
        current_interval,
        Some((request_id, &digest)),
    )
    .await?;
    let revision = head_revision(connection, member, id).await?;
    record_event(connection, member, id, revision, "policy_owner_changed").await?;
    Ok(true)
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
    /// A future UTC date. Omit when the policy has a review interval so the server computes the
    /// next review date from today (UTC) plus that interval.
    #[serde(default)]
    next_review_on: Option<NaiveDate>,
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
    if input
        .owner_member_id
        .as_deref()
        .is_some_and(|owner| !valid_id(owner))
        || input
            .review_interval_months
            .is_some_and(|m| !(1..=MAX_REVIEW_INTERVAL_MONTHS).contains(&m))
    {
        return Err(invalid());
    }
    let (current_owner, current_interval, retired) =
        lock_policy_governance(&mut tx, &member, id).await?;
    if retired {
        return Err(errors::conflict(ErrorCode::PolicyRetired));
    }
    let next_owner = match input.owner_member_id.as_deref() {
        Some(owner) => {
            match access::require_workspace_role(
                &mut tx,
                &member.workspace_id,
                owner,
                Role::Operator,
            )
            .await
            {
                Err(error) if error.is_not_found() => return Err(invalid()),
                result => result?,
            }
            owner.to_owned()
        }
        None => current_owner.clone(),
    };
    if let Some(months) = input.review_interval_months {
        let base_days: Vec<NaiveDate> = sqlx::query_scalar(
            "SELECT base_day FROM (
                 SELECT COALESCE(
                     (SELECT (periodic.reviewed_at AT TIME ZONE 'UTC')::date
                      FROM program_policy_periodic_reviews periodic
                      JOIN program_policy_revision_lifecycle lifecycle
                        ON (lifecycle.workspace_id, lifecycle.policy_id, lifecycle.revision)
                         = (periodic.workspace_id, periodic.policy_id, periodic.revision)
                      WHERE periodic.workspace_id = $1 AND periodic.policy_id = $2
                        AND lifecycle.state = 'in_force'
                      ORDER BY periodic.id DESC LIMIT 1),
                     (SELECT publication.effective_from
                      FROM program_policy_publications publication
                      JOIN program_policy_revision_lifecycle lifecycle
                        ON (lifecycle.workspace_id, lifecycle.policy_id, lifecycle.revision)
                         = (publication.workspace_id, publication.policy_id, publication.revision)
                      WHERE publication.workspace_id = $1 AND publication.policy_id = $2
                        AND lifecycle.state = 'in_force'
                      LIMIT 1),
                     (statement_timestamp() AT TIME ZONE 'UTC')::date
                 ) AS base_day
                 UNION
                 SELECT publication.effective_from AS base_day
                 FROM program_policy_publications publication
                 JOIN program_policy_revision_lifecycle lifecycle
                   ON (lifecycle.workspace_id, lifecycle.policy_id, lifecycle.revision)
                    = (publication.workspace_id, publication.policy_id, publication.revision)
                 WHERE publication.workspace_id = $1 AND publication.policy_id = $2
                   AND lifecycle.state = 'approved'
                   AND NOT publication.explicit_next_review
             ) days",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        for base_day in base_days {
            let projected: NaiveDate =
                sqlx::query_scalar("SELECT ($1::date + make_interval(months => $2))::date")
                    .bind(base_day)
                    .bind(months)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|_| invalid())?;
            validate_calendar_date(projected)?;
        }
    }
    sqlx::query(
        "UPDATE program_policies SET owner_member_id=$3,review_interval_months=$4 WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&next_owner)
    .bind(input.review_interval_months)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    if current_owner != next_owner || current_interval != input.review_interval_months {
        record_governance_revision(
            &mut tx,
            &member,
            id,
            &current_owner,
            &next_owner,
            current_interval,
            input.review_interval_months,
            None,
        )
        .await?;
    }
    if current_owner != next_owner {
        let revision = head_revision(&mut tx, &member, id).await?;
        record_event(&mut tx, &member, id, revision, "policy_owner_changed").await?;
    }
    let policy = summary(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicySummaryResponse {
        access: member,
        policy,
    }))
}

#[utoipa::path(
    post, path = "/api/program/policies/{id}/owner", operation_id = "changeProgramPolicyOwner",
    params(("id" = String, Path, description = "Policy ID")),
    request_body = ChangePolicyOwner,
    responses(
        (status = 200, description = "Original answer for an exact retry, or owner already set", body = PolicySummaryResponse),
        (status = 201, description = "Policy owner updated without touching the review interval; governance revision and Activity entry recorded", body = PolicySummaryResponse),
        (status = 400, description = "Invalid owner, policy ID or request ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Policy or owner unavailable in this scope", body = ApiError),
        (status = 409, description = "Retired policy, revision limit reached or request ID reused", body = ApiError),
        (status = 500, description = "Policy owner could not be saved", body = ApiError)
    )
)]
pub async fn change_owner(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ChangePolicyOwner>, JsonRejection>,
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
    if !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    let digest = owner_change_digest(id, &input.owner_member_id)?;
    let (current_owner, current_interval, retired) =
        lock_policy_governance(&mut tx, &member, id).await?;
    if let Some(saved_digest) = sqlx::query_scalar::<_, Option<Vec<u8>>>(
        "SELECT request_digest FROM program_policy_governance_revisions
         WHERE workspace_id = $1 AND policy_id = $2
           AND changed_by_member_id = $3 AND request_id = $4",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    {
        if saved_digest.as_deref() != Some(digest.as_slice()) {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        let policy = summary(&mut tx, &member, id).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(PolicySummaryResponse {
                access: member,
                policy,
            }),
        ));
    }
    if retired {
        return Err(errors::conflict(ErrorCode::PolicyRetired));
    }
    access::require_workspace_role(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        Role::Operator,
    )
    .await?;
    let status = if current_owner == input.owner_member_id {
        StatusCode::OK
    } else {
        sqlx::query(
            "UPDATE program_policies SET owner_member_id = $3
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(&input.owner_member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        record_governance_revision(
            &mut tx,
            &member,
            id,
            &current_owner,
            &input.owner_member_id,
            current_interval,
            current_interval,
            Some((&input.request_id, &digest)),
        )
        .await?;
        let revision = head_revision(&mut tx, &member, id).await?;
        record_event(&mut tx, &member, id, revision, "policy_owner_changed").await?;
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
    get, path = "/api/program/policies/{id}/governance/revisions",
    operation_id = "listProgramPolicyGovernanceRevisions",
    params(
        ("id" = String, Path, description = "Policy ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 policy governance revisions, newest first", body = PolicyGovernanceRevisionPage),
        (status = 400, description = "Invalid policy ID or revision cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Policy unavailable in this scope", body = ApiError),
        (status = 500, description = "Policy governance revisions could not be read", body = ApiError)
    )
)]
pub async fn list_revisions(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<PolicyGovernanceRevisionPage>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(revision_number).transpose()?;
    require_policy(&mut tx, &member, id, false).await?;
    let mut revisions =
        sqlx::query_as::<_, PolicyGovernanceRevision>(sqlx::AssertSqlSafe(format!(
            "{GOVERNANCE_REVISION_SELECT}
         AND ($3::integer IS NULL OR rev.revision < $3)
         ORDER BY rev.revision DESC LIMIT $4"
        )))
        .bind(&member.workspace_id)
        .bind(id)
        .bind(before)
        .bind((PAGE_SIZE + 1) as i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    let next_before = if revisions.len() > PAGE_SIZE {
        revisions.truncate(PAGE_SIZE);
        revisions.last().map(|item| item.revision.to_string())
    } else {
        None
    };
    let numbers: Vec<i32> = revisions.iter().map(|item| item.revision).collect();
    let mut notes = handover::revision_notes(
        &mut tx,
        &member.workspace_id,
        HandedOver::Policy,
        id,
        &numbers,
    )
    .await?;
    for item in &mut revisions {
        item.handover = notes.remove(&item.revision);
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut revisions);
    Ok(Json(PolicyGovernanceRevisionPage {
        access: member,
        revisions,
        next_before,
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
    let requested_next_review = input
        .next_review_on
        .map(validate_calendar_date)
        .transpose()?;
    require_policy(&mut tx, &member, id, true).await?;
    let saved: Option<(i32, NaiveDate, String, bool)> = sqlx::query_as(
        "SELECT revision,next_review_on,note,explicit_next_review FROM program_policy_periodic_reviews
         WHERE workspace_id=$1 AND policy_id=$2 AND reviewed_by_member_id=$3 AND request_id=$4",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let status = if let Some((saved_revision, saved_next, saved_note, saved_explicit)) = saved {
        let matches = saved_revision == input.expected_revision
            && saved_note == note
            && match requested_next_review {
                Some(day) => saved_explicit && saved_next == day,
                None => !saved_explicit,
            };
        if !matches {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        StatusCode::OK
    } else {
        let current = summary(&mut tx, &member, id).await?;
        if current.in_force_revision != Some(input.expected_revision) {
            return Err(errors::conflict(ErrorCode::RevisionChanged));
        }
        let (next_review_on, explicit_next_review) = match requested_next_review {
            Some(day) => {
                let future: bool = sqlx::query_scalar(
                    "SELECT $1::date>(statement_timestamp() AT TIME ZONE 'UTC')::date",
                )
                .bind(day)
                .fetch_one(&mut *tx)
                .await
                .map_err(errors::database_unavailable)?;
                if !future {
                    return Err(invalid());
                }
                (day, true)
            }
            None => {
                let Some(months) = current.review_interval_months else {
                    return Err(invalid());
                };
                let computed: NaiveDate = sqlx::query_scalar(
                    "SELECT ((statement_timestamp() AT TIME ZONE 'UTC')::date
                             + make_interval(months => $1))::date",
                )
                .bind(months)
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| invalid())?;
                (validate_calendar_date(computed)?, false)
            }
        };
        sqlx::query(
            "INSERT INTO program_policy_periodic_reviews
                 (workspace_id,policy_id,revision,next_review_on,note,reviewed_by_member_id,request_id,explicit_next_review)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(input.expected_revision)
        .bind(next_review_on)
        .bind(note)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .bind(explicit_next_review)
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
    let page = summaries(
        &mut tx,
        &member,
        before,
        true,
        None,
        &PolicyListFilters::default(),
    )
    .await?;
    let acknowledgements = page.acknowledgements(&mut tx, &member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(page.into_page(member, acknowledgements)))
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
    let mut locked: HashMap<i64, (String, Option<i32>, bool)> =
        HashMap::with_capacity(sorted_ids.len());
    for policy_id in sorted_ids {
        let row = lock_policy_governance(&mut tx, &member, policy_id).await?;
        locked.insert(policy_id, row);
    }
    let mut result = PolicyOwnerBatch::default();
    for policy_id in policy_ids {
        let (current_owner, current_interval, retired) = &locked[&policy_id];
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
        record_governance_revision(
            &mut tx,
            &member,
            policy_id,
            current_owner,
            &input.owner_member_id,
            *current_interval,
            *current_interval,
            None,
        )
        .await?;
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
