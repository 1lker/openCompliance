use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    PolicyLifecycleState, PolicyReviewDecision, PolicyRevision, PolicyRevisionResponse, bind_actor,
    record_event, require_current, require_policy, revision, revision_number,
    validate_calendar_date,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    control_register::{invalid, policy_templates, positive_id, text},
    errors, limits,
};

/// The text still carries a placeholder of a starter policy template.
#[derive(Serialize, ToSchema)]
pub(crate) struct PlaceholdersNotFilled {
    error: ErrorCode,
    /// The placeholders still in the text, as the template wrote them, in the order they first
    /// appear.
    placeholders: Vec<String>,
}

/// A draft with a placeholder left can be saved, but it is neither submitted nor approved: the
/// answer names the placeholders so the author can fill them.
fn refuse_placeholders(title: &str, content: &str) -> Result<(), AppError> {
    let placeholders = policy_templates::unfilled_placeholders(&[title, content])?;
    if !placeholders.is_empty() {
        return Err(AppError::with_payload(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::PolicyHasPlaceholders,
            PlaceholdersNotFilled {
                error: ErrorCode::PolicyHasPlaceholders,
                placeholders,
            },
        ));
    }
    Ok(())
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewPolicy {
    workspace_id: String,
    member_id: String,
    request_id: String,
    decision: PolicyReviewDecision,
    reason: String,
    /// Approve your own revision without an independent approver. The revision keeps this mark.
    #[serde(default)]
    single_operator: bool,
    /// UTC date from which an approved revision is in force; today or later.
    #[serde(default)]
    effective_from: Option<NaiveDate>,
    /// Defaults to the effective date plus the policy review interval, when one is set.
    #[serde(default)]
    next_review_on: Option<NaiveDate>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublishPolicy {
    workspace_id: String,
    member_id: String,
    request_id: String,
    /// UTC date from which the revision is in force; defaults to today.
    #[serde(default)]
    effective_from: Option<NaiveDate>,
    /// Defaults to the effective date plus the policy review interval, when one is set.
    #[serde(default)]
    next_review_on: Option<NaiveDate>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubmitPolicy {
    workspace_id: String,
    member_id: String,
    request_id: String,
}

#[derive(Clone, Copy)]
struct Schedule {
    effective_from: Option<NaiveDate>,
    next_review_on: Option<NaiveDate>,
}

impl Schedule {
    fn matches(self, saved: &PolicyRevision) -> bool {
        saved.publication.as_ref().is_some_and(|publication| {
            self.effective_from
                .is_none_or(|day| publication.effective_from == day)
                && self
                    .next_review_on
                    .is_none_or(|day| publication.next_review_on == Some(day))
        })
    }
}

#[utoipa::path(
    post, path="/api/program/policies/{id}/revisions/{revision}/submit", operation_id="submitProgramPolicyRevision",
    params(("id"=String,Path,description="Policy ID"),("revision"=String,Path,description="Exact current draft revision")),
    request_body=SubmitPolicy,
    responses(
        (status=200,description="Original submission for an exact retry",body=PolicyRevisionResponse),
        (status=201,description="Draft revision submitted for review",body=PolicyRevisionResponse),
        (status=400,description="Invalid submission",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Origin or actor binding refused",body=ApiError),
        (status=404,description="Policy unavailable in this scope",body=ApiError),
        (status=409,description="Stale revision, revision past draft, retired policy or conflicting retry",body=ApiError),
        (status=422,description="The draft still carries a placeholder of a starter policy template; nothing was submitted",body=PlaceholdersNotFilled),
        (status=500,description="Submission could not be saved",body=ApiError)
    )
)]
pub async fn submit(
    State(state): State<AppState>,
    Path((id, number)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<SubmitPolicy>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicyRevisionResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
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
        "SELECT revision FROM program_policy_submissions
         WHERE workspace_id=$1 AND policy_id=$2 AND submitted_by_member_id=$3 AND request_id=$4",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let status = if let Some(saved_number) = saved {
        if saved_number != number {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        StatusCode::OK
    } else {
        require_current(&mut tx, &member, id, number).await?;
        let draft = revision(&mut tx, &member, id, number).await?;
        if draft.state != PolicyLifecycleState::Draft {
            return Err(errors::conflict(ErrorCode::RevisionNotDraft));
        }
        refuse_placeholders(&draft.title, &draft.content)?;
        sqlx::query(
            "INSERT INTO program_policy_submissions (workspace_id,policy_id,revision,submitted_by_member_id,request_id)
             VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(number)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        StatusCode::CREATED
    };
    let revision = revision(&mut tx, &member, id, number).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(PolicyRevisionResponse {
            access: member,
            revision,
        }),
    ))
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
        (status=422,description="An approval of a draft that still carries a placeholder of a starter policy template; nothing was recorded",body=PlaceholdersNotFilled),
        (status=500,description="Policy review could not be saved",body=ApiError)
    )
)]
pub async fn review(
    State(state): State<AppState>,
    Path((id, number)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<ReviewPolicy>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicyRevisionResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let number = revision_number(&number)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let reason = text(&input.reason, limits::TEXT_MAX)?;
    let schedule = Schedule {
        effective_from: input
            .effective_from
            .map(validate_calendar_date)
            .transpose()?,
        next_review_on: input
            .next_review_on
            .map(validate_calendar_date)
            .transpose()?,
    };
    if input.decision != PolicyReviewDecision::Approved
        && (input.single_operator || schedule.effective_from.is_some())
        || schedule.effective_from.is_none() && schedule.next_review_on.is_some()
    {
        return Err(invalid());
    }
    require_policy(&mut tx, &member, id, true).await?;
    let saved: Option<(i32, PolicyReviewDecision, String, bool)> = sqlx::query_as(
        "SELECT revision,decision,reason,single_operator FROM program_policy_reviews
         WHERE workspace_id=$1 AND policy_id=$2 AND reviewed_by_member_id=$3 AND request_id=$4",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let status = if let Some((saved_number, saved_decision, saved_reason, saved_single)) = saved {
        if saved_number != number
            || saved_decision != input.decision
            || saved_reason != reason
            || saved_single != input.single_operator
            || schedule.effective_from.is_some()
                && !schedule.matches(&revision(&mut tx, &member, id, number).await?)
        {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        StatusCode::OK
    } else {
        require_current(&mut tx, &member, id, number).await?;
        let current = revision(&mut tx, &member, id, number).await?;
        if current.review.is_some() {
            return Err(errors::conflict(ErrorCode::RevisionAlreadyReviewed));
        }
        if input.decision == PolicyReviewDecision::Approved {
            refuse_placeholders(&current.title, &current.content)?;
            let own = current.created_by_member_id == member.member_id;
            if own && !input.single_operator {
                return Err(errors::forbidden(ErrorCode::IndependentApproverRequired));
            }
            if !own && input.single_operator {
                return Err(invalid());
            }
        }
        sqlx::query(
            "INSERT INTO program_policy_reviews (workspace_id,policy_id,revision,decision,reason,reviewed_by_member_id,request_id,single_operator)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(number)
        .bind(input.decision)
        .bind(reason)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .bind(input.single_operator)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        record_event(&mut tx, &member, id, number, "policy_revision_reviewed").await?;
        if schedule.effective_from.is_some() {
            put_in_force(&mut tx, &member, id, number, &input.request_id, schedule).await?;
        }
        StatusCode::CREATED
    };
    let revision = revision(&mut tx, &member, id, number).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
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
pub async fn publish(
    State(state): State<AppState>,
    Path((id, number)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<PublishPolicy>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicyRevisionResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let number = revision_number(&number)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let schedule = Schedule {
        effective_from: input
            .effective_from
            .map(validate_calendar_date)
            .transpose()?,
        next_review_on: input
            .next_review_on
            .map(validate_calendar_date)
            .transpose()?,
    };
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
    .map_err(errors::database_unavailable)?;
    let status = if let Some(saved_number) = saved {
        if saved_number != number
            || (schedule.effective_from.is_some() || schedule.next_review_on.is_some())
                && !schedule.matches(&revision(&mut tx, &member, id, number).await?)
        {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        StatusCode::OK
    } else {
        require_current(&mut tx, &member, id, number).await?;
        let current = revision(&mut tx, &member, id, number).await?;
        if !current
            .review
            .as_ref()
            .is_some_and(|review| review.decision == PolicyReviewDecision::Approved)
        {
            return Err(errors::conflict(ErrorCode::RevisionNotApproved));
        }
        if let Some(existing) = &current.publication {
            // Only future-scheduled revisions (still in `approved` state, not yet in force)
            // may have their effective date changed.
            if current.state != PolicyLifecycleState::Approved {
                return Err(errors::conflict(ErrorCode::RevisionAlreadyPublished));
            }
            reschedule_publication(
                &mut tx,
                &member,
                id,
                number,
                &input.request_id,
                schedule,
                existing.next_review_on,
            )
            .await?;
            StatusCode::OK
        } else {
            put_in_force(&mut tx, &member, id, number, &input.request_id, schedule).await?;
            StatusCode::CREATED
        }
    };
    let revision = revision(&mut tx, &member, id, number).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(PolicyRevisionResponse {
            access: member,
            revision,
        }),
    ))
}

/// Records when an approved revision takes effect. The caller holds the policy row lock.
async fn put_in_force(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    number: i32,
    request_id: &str,
    schedule: Schedule,
) -> Result<(), AppError> {
    let (not_past, after_latest, review_after): (bool, bool, bool) = sqlx::query_as(
        "SELECT effective.day>=clock.today,
                effective.day>=COALESCE((SELECT max(effective_from) FROM program_policy_publications
                                         WHERE workspace_id=$1 AND policy_id=$2),'-infinity'::date),
                $4::date IS NULL OR $4::date>effective.day
         FROM (SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date AS today) clock
         CROSS JOIN LATERAL (SELECT COALESCE($3::date,clock.today) AS day) effective",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(schedule.effective_from)
    .bind(schedule.next_review_on)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if !not_past || !review_after {
        return Err(invalid());
    }
    if !after_latest {
        return Err(errors::conflict(
            ErrorCode::EffectiveDateBeforeScheduledRevision,
        ));
    }
    sqlx::query(
        "INSERT INTO program_policy_publications
             (workspace_id,policy_id,revision,published_by_member_id,request_id,effective_from,next_review_on,supersedes_revision)
         SELECT $1,$2,$3,$4,$5,effective.day,
                COALESCE($7::date,(effective.day+make_interval(months=>policy.review_interval_months))::date),
                (SELECT max(revision) FROM program_policy_publications WHERE workspace_id=$1 AND policy_id=$2)
         FROM program_policies policy
         CROSS JOIN (SELECT COALESCE($6::date,(statement_timestamp() AT TIME ZONE 'UTC')::date) AS day) effective
         WHERE policy.workspace_id=$1 AND policy.id=$2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(number)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(schedule.effective_from)
    .bind(schedule.next_review_on)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    record_event(connection, member, id, number, "policy_revision_published").await?;
    maybe_distribute_material_revision(connection, member, id, number).await
}

/// Moves the scheduled effective date of an approved future revision that is not yet in force.
/// The caller holds the policy row lock.
async fn reschedule_publication(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    number: i32,
    request_id: &str,
    schedule: Schedule,
    existing_next_review: Option<NaiveDate>,
) -> Result<(), AppError> {
    let (not_past, after_latest, review_after): (bool, bool, bool) = sqlx::query_as(
        "SELECT effective.day>=clock.today,
                effective.day>=COALESCE((SELECT max(effective_from) FROM program_policy_publications
                                         WHERE workspace_id=$1 AND policy_id=$2 AND revision<>$3),'-infinity'::date),
                $5::date IS NULL OR $5::date>effective.day
         FROM (SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date AS today) clock
         CROSS JOIN LATERAL (SELECT COALESCE($4::date,clock.today) AS day) effective",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(number)
    .bind(schedule.effective_from)
    .bind(schedule.next_review_on)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if !not_past || !review_after {
        return Err(invalid());
    }
    if !after_latest {
        return Err(errors::conflict(
            ErrorCode::EffectiveDateBeforeScheduledRevision,
        ));
    }
    sqlx::query(
        "UPDATE program_policy_publications publication
         SET published_at = statement_timestamp(),
             published_by_member_id = $4,
             request_id = $5,
             effective_from = effective.day,
             next_review_on = COALESCE(
                 $7::date,
                 (effective.day + make_interval(months => policy.review_interval_months))::date,
                 CASE WHEN $8::date IS NOT NULL AND $8::date > effective.day THEN $8::date ELSE NULL END
             )
         FROM program_policies policy
         CROSS JOIN (SELECT COALESCE($6::date, (statement_timestamp() AT TIME ZONE 'UTC')::date) AS day) effective
         WHERE publication.workspace_id = $1
           AND publication.policy_id = $2
           AND publication.revision = $3
           AND policy.workspace_id = $1
           AND policy.id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(number)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(schedule.effective_from)
    .bind(schedule.next_review_on)
    .bind(existing_next_review)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    record_event(connection, member, id, number, "policy_revision_published").await?;
    maybe_distribute_material_revision(connection, member, id, number).await
}

async fn maybe_distribute_material_revision(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    number: i32,
) -> Result<(), AppError> {
    let (effective_from, today): (NaiveDate, NaiveDate) = sqlx::query_as(
        "SELECT effective_from,
                (statement_timestamp() AT TIME ZONE 'UTC')::date AS today
         FROM program_policy_publications
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = $3",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(number)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if effective_from <= today
        && super::distribution::has_undistributed_material_revision_on_day_in_tx(
            connection,
            &member.workspace_id,
            id,
            number,
            today,
        )
        .await?
    {
        let opened = super::distribution::auto_reissue_material_revision_in_tx(
            connection,
            &member.workspace_id,
            &member.member_id,
            id,
            number,
            effective_from,
        )
        .await?;
        if !opened {
            super::distribution::close_superseded_open_rounds_for_policy_in_tx(
                connection,
                &member.workspace_id,
                id,
                number,
            )
            .await?;
        }
    }
    Ok(())
}
