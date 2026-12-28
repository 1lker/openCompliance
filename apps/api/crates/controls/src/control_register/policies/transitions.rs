use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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
    control_register::{
        evidence_items::records::{MatchScope, match_templates},
        invalid, policy_templates, positive_id, text,
    },
    errors, limits,
    notices::{self, Approvers, Change},
    notification_events::NotificationEventKind,
    route_guard::{APPROVE, MANAGE_PROGRAM},
};

fn policy_link(revision: &PolicyRevision) -> String {
    format!("/policies?policy={}", revision.policy_id)
}

fn policy_change<'a>(
    member: &'a Member,
    revision: &'a PolicyRevision,
    link: &'a str,
) -> Change<'a> {
    Change {
        workspace: &member.workspace_id,
        actor: Some(&member.member_id),
        kind: "policy",
        id: &revision.policy_id,
        title: &revision.title,
        link,
    }
}

/// The member who changes a policy that was sent back: the one who submitted it, or its owner once that
/// one has left or may no longer change policies. Nobody when the owner cannot either.
async fn who_revises(
    connection: &mut PgConnection,
    workspace: &str,
    policy: i64,
    submitter: &str,
) -> Result<Option<String>, AppError> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT member.member_id FROM workspace_members member
         JOIN program_policies policy ON (policy.workspace_id,policy.id)=(member.workspace_id,$2)
         WHERE member.workspace_id=$1 AND member.member_id IN ($3,policy.owner_member_id) AND {}
         ORDER BY member.member_id=$3 DESC LIMIT 1",
        MANAGE_PROGRAM.member_sql("member")
    )))
    .bind(workspace)
    .bind(policy)
    .bind(submitter)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Asks the revision's named approvers for their decision, or without names every member who approves
/// and did not write it.
async fn ask_approvers(
    connection: &mut PgConnection,
    member: &Member,
    revision: &PolicyRevision,
) -> Result<(), AppError> {
    let named: Vec<String> = revision
        .participants
        .iter()
        .filter(|participant| participant.duty == "approver" && participant.decision.is_none())
        .map(|participant| participant.person.id.clone())
        .collect();
    let mut authors = vec![revision.created_by_member_id.as_str()];
    authors.extend(revision.edited_by_member_ids.iter().map(String::as_str));
    notices::approval_asked(
        connection,
        policy_change(member, revision, &policy_link(revision)),
        NotificationEventKind::PolicyApprovalRequested,
        &revision.revision.to_string(),
        if named.is_empty() {
            Approvers::All(APPROVE)
        } else {
            Approvers::Named(named)
        },
        &authors,
    )
    .await
    .map_err(errors::database_unavailable)
}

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
fn refuse_placeholders(draft: &PolicyRevision) -> Result<(), AppError> {
    let mut texts = vec![draft.title.as_str(), draft.content.as_str()];
    if let Some(second) = &draft.second_text {
        texts.extend([second.title.as_str(), second.content.as_str()]);
    }
    let placeholders = policy_templates::unfilled_placeholders(&texts)?;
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
    /// The revision's `draftEdits` as the reviewer read it. Required once the text was saved in place, because
    /// the revision number alone no longer names the text that was read.
    #[serde(default)]
    expected_draft_edits: Option<i32>,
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
    /// The revision's `draftEdits` as the member read it. If someone saved the draft since, the submission is refused
    /// with `revision_changed`. Required once the draft was saved in place.
    #[serde(default)]
    expected_draft_edits: Option<i32>,
}

#[derive(Clone, Copy)]
struct Schedule {
    effective_from: Option<NaiveDate>,
    next_review_on: Option<NaiveDate>,
}

impl Schedule {
    fn matches_dates(self, saved: Option<(NaiveDate, Option<NaiveDate>)>) -> bool {
        saved.is_some_and(|(effective_from, next_review_on)| {
            self.effective_from.is_none_or(|day| effective_from == day)
                && self
                    .next_review_on
                    .is_none_or(|day| next_review_on == Some(day))
        })
    }
}

/// Refuses a step on a revision whose text was saved in place since it was read, or that does not say what was read.
fn require_read_text(read: Option<i32>, current: &PolicyRevision) -> Result<(), AppError> {
    match read {
        Some(edits) if edits != current.draft_edits => {
            Err(errors::conflict(ErrorCode::RevisionChanged))
        }
        None if current.draft_edits > 0 => {
            Err(errors::invalid_code(ErrorCode::ExpectedDraftEditsRequired))
        }
        _ => Ok(()),
    }
}

fn reschedule_digest(
    policy_id: i64,
    revision: i32,
    schedule: Schedule,
) -> Result<[u8; 32], AppError> {
    let bytes = serde_json::to_vec(&serde_json::json!({
        "policyId": policy_id,
        "revision": revision,
        "effectiveFrom": schedule.effective_from,
        "nextReviewOn": schedule.next_review_on,
    }))
    .map_err(|_| invalid())?;
    let mut hasher = Sha256::new();
    hasher.update(b"reschedule_policy_publication");
    hasher.update([0]);
    hasher.update(bytes);
    Ok(hasher.finalize().into())
}

async fn original_publication_dates(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: i64,
    revision: i32,
) -> Result<Option<(NaiveDate, Option<NaiveDate>)>, AppError> {
    let first_reschedule: Option<(NaiveDate, Option<NaiveDate>)> = sqlx::query_as(
        "SELECT previous_effective_from, previous_next_review_on
         FROM program_policy_publication_reschedules
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = $3
         ORDER BY id ASC LIMIT 1",
    )
    .bind(workspace_id)
    .bind(policy_id)
    .bind(revision)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if first_reschedule.is_some() {
        return Ok(first_reschedule);
    }
    sqlx::query_as(
        "SELECT effective_from, next_review_on
         FROM program_policy_publications
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = $3",
    )
    .bind(workspace_id)
    .bind(policy_id)
    .bind(revision)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn add_review_interval(
    connection: &mut PgConnection,
    base_day: NaiveDate,
    months: i32,
) -> Result<NaiveDate, AppError> {
    let computed: NaiveDate =
        sqlx::query_scalar("SELECT ($1::date + make_interval(months => $2))::date")
            .bind(base_day)
            .bind(months)
            .fetch_one(&mut *connection)
            .await
            .map_err(|_| invalid())?;
    validate_calendar_date(computed)
}

#[utoipa::path(
    post, path="/api/program/policies/{id}/revisions/{revision}/submit", operation_id="submitProgramPolicyRevision",
    params(("id"=String,Path,description="Policy ID"),("revision"=String,Path,description="Exact current draft revision")),
    request_body=SubmitPolicy,
    responses(
        (status=200,description="Original submission for an exact retry",body=PolicyRevisionResponse),
        (status=201,description="Draft revision submitted for review",body=PolicyRevisionResponse),
        (status=400,description="Invalid submission, or expected_draft_edits_required once the draft was saved in place",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Origin or actor binding refused",body=ApiError),
        (status=404,description="Policy unavailable in this scope",body=ApiError),
        (status=409,description="Stale revision, draft saved since it was read, revision past draft, retired policy or conflicting retry",body=ApiError),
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
        require_read_text(input.expected_draft_edits, &draft)?;
        refuse_placeholders(&draft)?;
        super::signatures::validate(&mut tx, &member, id, number).await?;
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
    if status == StatusCode::CREATED {
        ask_approvers(&mut tx, &member, &revision).await?;
    }
    open_compliance_core::route_guard::record_writes::finish(
        &mut tx,
        &revision.policy_id,
        revision.revision,
    )
    .await?;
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
    axum::Extension(phases): axum::Extension<super::PolicyAuditPhases>,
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
         WHERE workspace_id=$1 AND policy_id=$2 AND reviewed_by_member_id=$3 AND request_id=$4
         UNION ALL SELECT revision,decision,reason,single_operator FROM policy_votes
         WHERE workspace_id=$1 AND policy_id=$2 AND member_id=$3 AND request_id=$4 LIMIT 1",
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
                && !schedule.matches_dates(
                    original_publication_dates(&mut tx, &member.workspace_id, id, number).await?,
                )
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
        require_read_text(input.expected_draft_edits, &current)?;
        if input.decision == PolicyReviewDecision::Approved {
            refuse_placeholders(&current)?;
            let own = current.created_by_member_id == member.member_id
                || current.edited_by_member_ids.contains(&member.member_id);
            if own && !input.single_operator {
                return Err(errors::forbidden(ErrorCode::IndependentApproverRequired));
            }
            if !own && input.single_operator {
                return Err(invalid());
            }
        }
        if !current.participants.is_empty() && current.submission.is_none() {
            return Err(errors::conflict(ErrorCode::RevisionChanged));
        }
        if current.participants.iter().any(|p| p.duty == "approver") {
            let mut remaining = 0;
            let mut assigned = false;
            for p in &current.participants {
                if p.duty != "approver" {
                    continue;
                }
                if p.person.id == member.member_id {
                    assigned = true;
                    if p.decision.is_some() {
                        return Err(errors::conflict(ErrorCode::RevisionAlreadyReviewed));
                    }
                } else if p.decision.is_none() {
                    remaining += 1;
                }
            }
            if !assigned {
                return Err(super::not_found());
            }
            sqlx::query("INSERT INTO policy_votes (workspace_id,policy_id,revision,member_id,request_id,decision,reason,single_operator)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8)")
                .bind(&member.workspace_id).bind(id).bind(number).bind(&member.member_id)
                .bind(&input.request_id).bind(input.decision).bind(&reason).bind(input.single_operator)
                .execute(&mut *tx).await.map_err(errors::database_input)?;
            if remaining > 0 && input.decision == PolicyReviewDecision::Approved {
                if schedule.effective_from.is_some() {
                    return Err(errors::conflict(ErrorCode::RevisionNotApproved));
                }
                record_event(&mut tx, &member, id, number, "policy_approval_recorded").await?;
                let revision = revision(&mut tx, &member, id, number).await?;
                tx.commit().await.map_err(errors::database_unavailable)?;
                return Ok((
                    StatusCode::CREATED,
                    Json(PolicyRevisionResponse {
                        access: member,
                        revision,
                    }),
                ));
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
        if let Some(submission) = &current.submission {
            let link = policy_link(&current);
            let change = policy_change(&member, &current, &link);
            let occurrence = number.to_string();
            let submitter = &submission.submitted_by_member_id;
            match input.decision {
                PolicyReviewDecision::Approved => {
                    notices::decided(&mut tx, change, &occurrence, submitter).await
                }
                PolicyReviewDecision::ChangesRequested => {
                    match who_revises(&mut tx, &member.workspace_id, id, submitter).await? {
                        Some(told) => notices::returned(&mut tx, change, &occurrence, &told).await,
                        None => notices::returned_to_managers(&mut tx, change, &occurrence).await,
                    }
                }
            }
            .map_err(errors::database_unavailable)?;
        }
        if input.decision == PolicyReviewDecision::Approved {
            super::signatures::request(&mut tx, &member, id, number).await?;
        }
        if schedule.effective_from.is_some() {
            (phases.0)(&mut tx, &member.workspace_id, id).await?;
            put_in_force(&mut tx, &member, id, number, &input.request_id, schedule).await?;
            (phases.0)(&mut tx, &member.workspace_id, id).await?;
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
    axum::Extension(phases): axum::Extension<super::PolicyAuditPhases>,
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
    let saved_reschedule: Option<(i32, Vec<u8>)> = sqlx::query_as(
        "SELECT revision, request_digest FROM program_policy_publication_reschedules
         WHERE workspace_id=$1 AND policy_id=$2 AND rescheduled_by_member_id=$3 AND request_id=$4",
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
                && !schedule.matches_dates(
                    original_publication_dates(&mut tx, &member.workspace_id, id, number).await?,
                )
        {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        StatusCode::OK
    } else if let Some((saved_number, saved_digest)) = saved_reschedule {
        let digest = reschedule_digest(id, number, schedule)?;
        if saved_number != number || saved_digest.as_slice() != digest.as_slice() {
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
        if current.publication.is_some() {
            // Only future-scheduled revisions (still in `approved` state, not yet in force)
            // may have their effective date changed.
            if current.state != PolicyLifecycleState::Approved {
                return Err(errors::conflict(ErrorCode::RevisionAlreadyPublished));
            }
            (phases.0)(&mut tx, &member.workspace_id, id).await?;
            reschedule_publication(&mut tx, &member, id, number, &input.request_id, schedule)
                .await?;
            (phases.0)(&mut tx, &member.workspace_id, id).await?;
            StatusCode::OK
        } else {
            (phases.0)(&mut tx, &member.workspace_id, id).await?;
            put_in_force(&mut tx, &member, id, number, &input.request_id, schedule).await?;
            (phases.0)(&mut tx, &member.workspace_id, id).await?;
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
    let saved = revision(connection, member, id, number).await?;
    if saved
        .participants
        .iter()
        .any(|p| p.duty == "signatory" && p.signed_at.is_none())
    {
        return Err(errors::conflict(ErrorCode::RevisionNotApproved));
    }
    let (effective_day, not_past, after_latest, review_after, review_interval_months): (
        NaiveDate,
        bool,
        bool,
        bool,
        Option<i32>,
    ) = sqlx::query_as(
        "SELECT effective.day,
                effective.day>=clock.today,
                effective.day>=COALESCE((SELECT max(effective_from) FROM program_policy_publications
                                         WHERE workspace_id=$1 AND policy_id=$2),'-infinity'::date),
                $4::date IS NULL OR $4::date>effective.day,
                policy.review_interval_months
         FROM program_policies policy
         CROSS JOIN (SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date AS today) clock
         CROSS JOIN LATERAL (SELECT COALESCE($3::date,clock.today) AS day) effective
         WHERE policy.workspace_id=$1 AND policy.id=$2",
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
    let (next_review_on, explicit_next_review) = match schedule.next_review_on {
        Some(day) => (Some(day), true),
        None => match review_interval_months {
            Some(months) => (
                Some(add_review_interval(connection, effective_day, months).await?),
                false,
            ),
            None => (None, false),
        },
    };
    sqlx::query(
        "INSERT INTO program_policy_publications
             (workspace_id,policy_id,revision,published_by_member_id,request_id,effective_from,next_review_on,explicit_next_review,supersedes_revision)
         VALUES (
             $1,$2,$3,$4,$5,$6,$7,$8,
             (SELECT max(revision) FROM program_policy_publications WHERE workspace_id=$1 AND policy_id=$2)
         )",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(number)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(effective_day)
    .bind(next_review_on)
    .bind(explicit_next_review)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    record_event(connection, member, id, number, "policy_revision_published").await?;
    match_templates(connection, member, MatchScope::Policy(id)).await?;
    maybe_distribute_material_revision(connection, member, id, number).await
}

/// Moves the scheduled effective date of an approved future revision that is not yet in force.
/// Keeps the original publisher, published_at, and request_id on program_policy_publications,
/// and appends a durable reschedule row. The caller holds the policy row lock.
async fn reschedule_publication(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    number: i32,
    request_id: &str,
    schedule: Schedule,
) -> Result<(), AppError> {
    let (
        effective_day,
        not_past,
        after_latest,
        review_after,
        review_interval_months,
        previous_effective_from,
        previous_next_review_on,
        previous_explicit_next_review,
    ): (
        NaiveDate,
        bool,
        bool,
        bool,
        Option<i32>,
        NaiveDate,
        Option<NaiveDate>,
        bool,
    ) = sqlx::query_as(
        "SELECT effective.day,
                effective.day>=clock.today,
                effective.day>=COALESCE((SELECT max(effective_from) FROM program_policy_publications
                                         WHERE workspace_id=$1 AND policy_id=$2 AND revision<>$3),'-infinity'::date),
                $5::date IS NULL OR $5::date>effective.day,
                policy.review_interval_months,
                publication.effective_from,
                publication.next_review_on,
                publication.explicit_next_review
         FROM program_policies policy
         JOIN program_policy_publications publication
           ON (publication.workspace_id,publication.policy_id,publication.revision)=($1,$2,$3)
         CROSS JOIN (SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date AS today) clock
         CROSS JOIN LATERAL (SELECT COALESCE($4::date,clock.today) AS day) effective
         WHERE policy.workspace_id=$1 AND policy.id=$2",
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
    let (next_review_on, explicit_next_review) = match schedule.next_review_on {
        Some(day) => (Some(day), true),
        None if previous_explicit_next_review
            && previous_next_review_on.is_some_and(|day| day > effective_day) =>
        {
            (previous_next_review_on, true)
        }
        None => match review_interval_months {
            Some(months) => (
                Some(add_review_interval(connection, effective_day, months).await?),
                false,
            ),
            None => (None, false),
        },
    };
    let digest = reschedule_digest(id, number, schedule)?;
    sqlx::query(
        "INSERT INTO program_policy_publication_reschedules (
             workspace_id, policy_id, revision,
             previous_effective_from, effective_from,
             previous_next_review_on, next_review_on,
             rescheduled_by_member_id, request_id, request_digest
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(number)
    .bind(previous_effective_from)
    .bind(effective_day)
    .bind(previous_next_review_on)
    .bind(next_review_on)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(digest.as_slice())
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $4,
             next_review_on = $5,
             explicit_next_review = $6
         WHERE workspace_id = $1
           AND policy_id = $2
           AND revision = $3",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(number)
    .bind(effective_day)
    .bind(next_review_on)
    .bind(explicit_next_review)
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
