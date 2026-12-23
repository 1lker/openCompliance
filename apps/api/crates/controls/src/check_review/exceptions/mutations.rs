use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use sqlx::PgConnection;

use super::{
    queries::{
        awaits_decision, by_revision, current_eligible, newest_of_subject, not_independent,
        owns_control, require_current, require_renewable, respond, risk_available,
    },
    types::{
        CheckException, DecideException, EXCEPTION_SELECT, ExceptionDecisionKind,
        ExceptionResponse, ExceptionState, ExpiryBounds, ProposeException, WithdrawException,
    },
};
use crate::{
    AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    check_review::{
        CheckLock, ReviewErrorBody, authorize_member, database_error, database_write_error,
        require_check, store_error, valid_revision,
    },
    check_review_store as reviews,
    connector_contract::exception_coverage,
    control_register::retirement::require_not_retired,
    errors::{conflict, forbidden, invalid, invalid_code, not_found},
    limits,
    notices::{self, Approvers, Change},
    notification_events::NotificationEventKind,
    route_guard::APPROVE,
    valid_id,
    validation::{multiline_text, positive_id},
};

/// What a notice about the check's exception calls the check, and where it opens.
async fn check_notice(
    connection: &mut PgConnection,
    member: &Member,
    check: &str,
    digest: &str,
) -> Result<(String, String), AppError> {
    let title: Option<String> = sqlx::query_scalar(
        "SELECT evidence->>'title' FROM review_evidence_receipts
         WHERE workspace_id=$1 AND check_id=$2 AND evidence_revision_digest=$3",
    )
    .bind(&member.workspace_id)
    .bind(check)
    .bind(digest)
    .fetch_optional(connection)
    .await
    .map_err(database_error)?
    .flatten();
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("check", check)
        .finish();
    Ok((
        title.unwrap_or_else(|| check.to_owned()),
        format!("/evidence?{query}"),
    ))
}

/// The exception is named by its own ID: a check ID can be longer than an event key may be.
fn exception_change<'a>(
    member: &'a Member,
    exception: &'a str,
    title: &'a str,
    link: &'a str,
) -> Change<'a> {
    Change {
        workspace: &member.workspace_id,
        actor: Some(&member.member_id),
        kind: "check_exception",
        id: exception,
        title,
        link,
    }
}

/// The resource IDs a proposal accepts, sorted and without repeats: `None` accepts the whole rule
/// and target. An empty list, more than 100 IDs or an ID that is blank or longer than 256
/// characters is refused.
fn accepted_input(input: Option<&[String]>) -> Result<Option<Vec<String>>, AppError> {
    let Some(input) = input else {
        return Ok(None);
    };
    let mut ids = input.to_vec();
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty()
        || ids.len() > crate::connector_contract::FAILING_RESOURCES_MAX
        || ids
            .iter()
            .any(|id| id.trim().is_empty() || id.chars().count() > 256)
    {
        return Err(invalid());
    }
    Ok(Some(ids))
}

#[utoipa::path(
    post, path = "/api/checks/{id}/exceptions", operation_id = "proposeCheckException",
    params(("id" = String, Path, description = "Workspace check ID")), request_body = ProposeException,
    responses(
        (status = 200, description = "Original proposal for an exact request", body = ExceptionResponse),
        (status = 201, description = "Proposal pinned to a failed GitHub check revision", body = ExceptionResponse),
        (status = 400, description = "Invalid proposal, an expiry in the past, or an expiry beyond the maximum exception length (expiry_beyond_maximum)", body = ReviewErrorBody),
        (status = 401, description = "Sign-in required", body = ReviewErrorBody),
        (status = 403, description = "Origin, actor or operator role refused", body = ReviewErrorBody),
        (status = 404, description = "Check, owner or selected control revision unavailable in scope", body = ReviewErrorBody),
        (status = 409, description = "Stale revision, ineligible check, retired compensating control (control_retired) or conflicting proposal", body = ReviewErrorBody),
        (status = 500, description = "Exception could not be recorded", body = ReviewErrorBody)
    )
)]
pub async fn propose(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ProposeException>, JsonRejection>,
) -> Result<(StatusCode, Json<ExceptionResponse>), AppError> {
    let (mut tx, member) = authorize_member(&state, &headers).await?;
    require_check(&mut tx, &member, &id, CheckLock::None).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
        &input.evidence_revision_digest,
    )?;
    if !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    let digest = input.evidence_revision_digest;
    let reason = multiline_text(&input.reason, limits::TEXT_MAX, ErrorCode::InvalidReason)?;
    let expires_at = DateTime::<Utc>::from_timestamp_micros(input.expires_at.timestamp_micros())
        .ok_or_else(|| invalid_code(ErrorCode::InvalidExpiry))?;
    let risk = input.risk_id.as_deref().map(positive_id).transpose()?;
    let renews = input
        .renews_exception_id
        .as_deref()
        .map(positive_id)
        .transpose()?;
    let accepted = accepted_input(input.accepted_resources.as_deref())?;
    let mut control_pin = None;
    let mut control_available = true;
    if let Some(control) = &input.compensating_control {
        if control.control_revision < 1 {
            return Err(invalid());
        }
        let control_id = positive_id(&control.control_id)?;
        control_pin = Some((control_id, control.control_revision));
        // Acquire the referenced control key before the check row, as control evidence links can take both.
        control_available =
            lock_control_revision(&mut tx, &member, control_id, control.control_revision).await?;
    }
    // One proposal of a subject waits for a decision at a time; take the subject before the check
    // row, as a decision does.
    exception_coverage::lock_subject(&mut tx, &member.workspace_id, &id)
        .await
        .map_err(database_error)?;
    require_check(&mut tx, &member, &id, CheckLock::Write).await?;
    let previous = sqlx::query_as::<_, CheckException>(sqlx::AssertSqlSafe(format!(
        "{EXCEPTION_SELECT} AND p.proposed_by_member_id=$3 AND p.request_id=$4"
    )))
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_error)?;
    if let Some(saved) = previous {
        if saved.evidence_revision_digest != digest
            || saved.owner_member_id != input.owner_member_id
            || saved.reason_code != Some(input.reason_code)
            || saved.reason != reason
            || saved.expires_at != expires_at
            || saved
                .compensating_control
                .as_ref()
                .map(|control| (control.control_id.as_str(), control.control_revision))
                != input
                    .compensating_control
                    .as_ref()
                    .map(|control| (control.control_id.as_str(), control.control_revision))
            || saved.risk_id != input.risk_id
            || saved.renews_exception_id != input.renews_exception_id
            || saved.accepted_resources.as_ref().map(|resources| {
                let mut ids: Vec<&str> = resources
                    .iter()
                    .map(|resource| resource.id.as_str())
                    .collect();
                ids.sort_unstable();
                ids
            }) != accepted
                .as_ref()
                .map(|ids| ids.iter().map(String::as_str).collect())
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        reviews::receipt(&mut tx, &member, &id, &digest)
            .await
            .map_err(store_error)?;
        let current = current_eligible(&state, &mut tx, &member.workspace_id, &id, &digest).await;
        let out = respond(tx, member, id, digest, current, Some(saved)).await?;
        return Ok((StatusCode::OK, Json(out)));
    }
    if !control_available {
        return Err(not_found());
    }
    if let Some((control_id, _)) = control_pin {
        require_not_retired(&mut tx, &member, control_id).await?;
    }
    let revision = require_current(&state, &mut tx, &member.workspace_id, &id, &digest).await?;
    if let Some(accepted) = &accepted {
        let failing =
            super::coverage::failing_resources(&mut tx, &member.workspace_id, &id).await?;
        if !accepted
            .iter()
            .all(|id| failing.iter().any(|resource| &resource.id == id))
        {
            return Err(invalid());
        }
    }
    let renews_check = match renews {
        None if by_revision(&mut tx, &member, &id, &digest)
            .await?
            .is_some_and(|existing| !matches!(existing.state, ExceptionState::Withdrawn)) =>
        {
            return Err(conflict(ErrorCode::ExceptionAlreadyExists));
        }
        // A proposal pending on another run of the subject is decided first.
        None => match newest_of_subject(&mut tx, &member, &id).await? {
            Some(newest)
                if awaits_decision(&state, &mut tx, &member.workspace_id, &newest).await? =>
            {
                return Err(conflict(ErrorCode::ExceptionPending));
            }
            _ => None,
        },
        Some(renewed) => Some(require_renewable(&state, &mut tx, &member, &id, renewed).await?),
    };
    if let Some(risk) = risk
        && !risk_available(&mut tx, &member, risk).await?
    {
        return Err(not_found());
    }
    access::require_workspace_role(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        Role::Operator,
    )
    .await?;
    reviews::save_receipt(
        &mut tx,
        &member,
        &id,
        &digest,
        &revision.evidence,
        revision.capture_digest(),
    )
    .await
    .map_err(store_error)?;
    // The expiry is judged against the same reading of the clock the proposal is dated by.
    let bounds = ExpiryBounds::read(&mut tx).await?;
    if let Some(code) = bounds.refusal(expires_at) {
        return Err(invalid_code(code));
    }
    sqlx::query(
        "INSERT INTO check_exception_proposals (workspace_id,check_id,evidence_revision_digest,owner_member_id,
             reason_code,reason,expires_at,proposed_by_member_id,request_id,compensating_control_id,compensating_control_revision,
             risk_id,renews_exception_id,renews_check_id,proposed_at,accepted_resources)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)"
    ).bind(&member.workspace_id).bind(&id).bind(&digest).bind(&input.owner_member_id)
      .bind(input.reason_code.as_str()).bind(&reason).bind(expires_at).bind(&member.member_id).bind(&input.request_id)
      .bind(control_pin.map(|(control_id,_)|control_id)).bind(control_pin.map(|(_,revision)|revision))
      .bind(risk).bind(renews).bind(renews_check).bind(bounds.now).bind(&accepted)
      .execute(&mut *tx).await.map_err(database_write_error)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "check_exception_proposed",
        Some(&id),
    )
    .await
    .map_err(database_error)?;
    let saved = by_revision(&mut tx, &member, &id, &digest)
        .await?
        .ok_or_else(not_found)?;
    let (title, link) = check_notice(&mut tx, &member, &id, &digest).await?;
    // An owner of a control behind the check is not independent, so `decide` refuses them.
    let mut involved: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT member.member_id FROM workspace_members member
         WHERE member.workspace_id=$1 AND {}",
        owns_control("member.member_id", "$2", "$3::bigint")
    )))
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(control_pin.map(|(control_id, _)| control_id))
    .fetch_all(&mut *tx)
    .await
    .map_err(database_error)?;
    involved.extend([member.member_id.clone(), saved.owner_member_id.clone()]);
    let involved: Vec<&str> = involved.iter().map(String::as_str).collect();
    notices::approval_asked(
        &mut tx,
        exception_change(&member, &saved.id, &title, &link),
        NotificationEventKind::ApprovalRequested,
        &saved.id,
        Approvers::All(APPROVE),
        &involved,
    )
    .await
    .map_err(database_error)?;
    let out = respond(tx, member, id, digest, true, Some(saved)).await?;
    Ok((StatusCode::CREATED, Json(out)))
}

#[utoipa::path(
    post, path = "/api/checks/{id}/exceptions/{exception_id}/decision", operation_id = "decideCheckException",
    params(("id" = String, Path, description = "Workspace check ID"), ("exception_id" = String, Path, description = "Exception ID")),
    request_body = DecideException,
    responses(
        (status = 200, description = "Recorded decision for the exact proposal, by an internal approver", body = ExceptionResponse),
        (status = 400, description = "Invalid decision, or a single-operator mark on a rejection or from an independent approver", body = ReviewErrorBody),
        (status = 401, description = "Sign-in required", body = ReviewErrorBody),
        (status = 403, description = "Origin or actor refused, a member without approval, or an approver who is not independent and did not mark the approval as single-operator: approver_is_proposer, approver_is_exception_owner or approver_owns_control", body = ReviewErrorBody),
        (status = 404, description = "Check or exception unavailable in scope", body = ReviewErrorBody),
        (status = 409, description = "Stale, expired, already decided or conflicting request", body = ReviewErrorBody),
        (status = 500, description = "Decision could not be recorded", body = ReviewErrorBody)
    )
)]
pub async fn decide(
    State(state): State<AppState>,
    Path((id, exception_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<DecideException>, JsonRejection>,
) -> Result<Json<ExceptionResponse>, AppError> {
    let (mut tx, member) = authorize_member(&state, &headers).await?;
    // An approval records the runs that arrived while it was written; take the subject before the
    // check row, as a proposal does.
    exception_coverage::lock_subject(&mut tx, &member.workspace_id, &id)
        .await
        .map_err(database_error)?;
    require_check(&mut tx, &member, &id, CheckLock::Write).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
        &input.evidence_revision_digest,
    )?;
    let number = positive_id(&exception_id)?;
    let target = sqlx::query_as::<_, CheckException>(sqlx::AssertSqlSafe(format!(
        "{EXCEPTION_SELECT} AND p.id=$3"
    )))
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(number)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_error)?
    .ok_or_else(not_found)?;
    if input.single_operator && input.decision != ExceptionDecisionKind::Approved {
        return Err(invalid());
    }
    let digest = input.evidence_revision_digest;
    let reason = multiline_text(&input.reason, limits::TEXT_MAX, ErrorCode::InvalidReason)?;
    let previous = sqlx::query_as::<_, CheckException>(sqlx::AssertSqlSafe(format!(
        "{EXCEPTION_SELECT} AND d.decided_by_member_id=$3 AND d.request_id=$4"
    )))
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_error)?;
    if let Some(saved) = previous {
        let matches = saved.id == exception_id
            && saved.evidence_revision_digest == digest
            && saved.decision.as_ref().is_some_and(|decision| {
                decision.decision == input.decision
                    && decision.reason == reason
                    && decision.single_operator == input.single_operator
            });
        if !matches {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        reviews::receipt(&mut tx, &member, &id, &digest)
            .await
            .map_err(store_error)?;
        let current = current_eligible(&state, &mut tx, &member.workspace_id, &id, &digest).await;
        return Ok(Json(
            respond(tx, member, id, digest, current, Some(saved)).await?,
        ));
    }
    if target.evidence_revision_digest != digest {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    if target.withdrawal.is_some() {
        return Err(conflict(ErrorCode::ExceptionWithdrawn));
    }
    if target.decision.is_some() {
        return Err(conflict(ErrorCode::ExceptionAlreadyDecided));
    }
    if matches!(
        target.state,
        ExceptionState::Expired | ExceptionState::Lapsed
    ) {
        return Err(conflict(ErrorCode::ExceptionExpired));
    }
    require_current(&state, &mut tx, &member.workspace_id, &id, &digest).await?;
    // Who may decide is asked only of a decision that can still be made: an exact retry, a
    // settled exception and evidence that has moved answer first, whatever has changed about the
    // approver since.
    match (
        not_independent(&mut tx, &member, &id, &target).await?,
        input.single_operator,
    ) {
        (Some(refusal), false) => return Err(forbidden(refusal)),
        (None, true) => return Err(invalid()),
        _ => {}
    }
    reviews::receipt(&mut tx, &member, &id, &digest)
        .await
        .map_err(store_error)?;
    if input.decision == ExceptionDecisionKind::Approved {
        access::require_workspace_role(
            &mut tx,
            &member.workspace_id,
            &target.owner_member_id,
            Role::Operator,
        )
        .await?;
    }
    let result=sqlx::query(
        "INSERT INTO check_exception_decisions (workspace_id,check_id,exception_id,decision,reason,decided_by_member_id,request_id,
             decided_as,single_operator)
         SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9 FROM check_exception_proposals
         WHERE workspace_id=$1 AND check_id=$2 AND id=$3
           AND withdrawn_at IS NULL AND expires_at>statement_timestamp()"
    ).bind(&member.workspace_id).bind(&id).bind(number).bind(input.decision).bind(reason)
      .bind(&member.member_id).bind(&input.request_id).bind(member.role).bind(input.single_operator)
      .execute(&mut *tx).await.map_err(database_write_error)?;
    if result.rows_affected() == 0 {
        return Err(conflict(ErrorCode::ExceptionExpired));
    }
    if input.decision == ExceptionDecisionKind::Approved {
        exception_coverage::record_after_approval(&mut tx, &member.workspace_id, &id)
            .await
            .map_err(database_error)?;
    }
    let kind = match input.decision {
        ExceptionDecisionKind::Approved => "check_exception_approved",
        ExceptionDecisionKind::Rejected => "check_exception_rejected",
    };
    // The event names the exception, so the activity log reads its proposer and the rule that
    // allowed the decision from the decision it records.
    sqlx::query(
        "INSERT INTO access_events (workspace_id,member_id,kind,check_id,audit_item_id)
         VALUES ($1,$2,$3,$4,$5)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(&id)
    .bind(number.to_string())
    .execute(&mut *tx)
    .await
    .map_err(database_error)?;
    let saved = by_revision(&mut tx, &member, &id, &digest)
        .await?
        .ok_or_else(not_found)?;
    let (title, link) = check_notice(&mut tx, &member, &id, &digest).await?;
    notices::decided(
        &mut tx,
        exception_change(&member, &saved.id, &title, &link),
        &saved.id,
        &target.proposed_by_member_id,
    )
    .await
    .map_err(database_error)?;
    Ok(Json(
        respond(tx, member, id, digest, true, Some(saved)).await?,
    ))
}

#[utoipa::path(
    post, path = "/api/checks/{id}/exceptions/{exception_id}/withdraw", operation_id = "withdrawCheckException",
    params(("id" = String, Path, description = "Workspace check ID"), ("exception_id" = String, Path, description = "Exception ID")),
    request_body = WithdrawException,
    responses(
        (status = 200, description = "Pending proposal withdrawn by its proposer (or exact replay)", body = ExceptionResponse),
        (status = 400, description = "Invalid withdrawal request", body = ReviewErrorBody),
        (status = 401, description = "Sign-in required", body = ReviewErrorBody),
        (status = 403, description = "Origin, actor, operator capability, or proposer check refused (not_exception_proposer)", body = ReviewErrorBody),
        (status = 404, description = "Check or exception unavailable in scope", body = ReviewErrorBody),
        (status = 409, description = "Stale, expired, already decided, already withdrawn, or conflicting request", body = ReviewErrorBody),
        (status = 500, description = "Withdrawal could not be recorded", body = ReviewErrorBody)
    )
)]
pub async fn withdraw(
    State(state): State<AppState>,
    Path((id, exception_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<WithdrawException>, JsonRejection>,
) -> Result<Json<ExceptionResponse>, AppError> {
    let (mut tx, member) = authorize_member(&state, &headers).await?;
    exception_coverage::lock_subject(&mut tx, &member.workspace_id, &id)
        .await
        .map_err(database_error)?;
    require_check(&mut tx, &member, &id, CheckLock::Write).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
        &input.evidence_revision_digest,
    )?;
    let number = positive_id(&exception_id)?;
    let digest = input.evidence_revision_digest;
    let previous = sqlx::query_as::<_, CheckException>(sqlx::AssertSqlSafe(format!(
        "{EXCEPTION_SELECT} AND p.withdrawn_by_member_id=$3 AND p.withdraw_request_id=$4"
    )))
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_error)?;
    if let Some(saved) = previous {
        if saved.id != exception_id || saved.evidence_revision_digest != digest {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        reviews::receipt(&mut tx, &member, &id, &digest)
            .await
            .map_err(store_error)?;
        let current = current_eligible(&state, &mut tx, &member.workspace_id, &id, &digest).await;
        return Ok(Json(
            respond(tx, member, id, digest, current, Some(saved)).await?,
        ));
    }
    let target = sqlx::query_as::<_, CheckException>(sqlx::AssertSqlSafe(format!(
        "{EXCEPTION_SELECT} AND p.id=$3"
    )))
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(number)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_error)?
    .ok_or_else(not_found)?;
    if target.proposed_by_member_id != member.member_id {
        return Err(forbidden(ErrorCode::NotExceptionProposer));
    }
    if target.evidence_revision_digest != digest {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    if target.withdrawal.is_some() {
        return Err(conflict(ErrorCode::ExceptionWithdrawn));
    }
    if target.decision.is_some() {
        return Err(conflict(ErrorCode::ExceptionAlreadyDecided));
    }
    if matches!(
        target.state,
        ExceptionState::Expired | ExceptionState::Lapsed
    ) {
        return Err(conflict(ErrorCode::ExceptionExpired));
    }
    require_current(&state, &mut tx, &member.workspace_id, &id, &digest).await?;
    reviews::receipt(&mut tx, &member, &id, &digest)
        .await
        .map_err(store_error)?;
    let updated = sqlx::query(
        "UPDATE check_exception_proposals
         SET withdrawn_at = statement_timestamp(),
             withdrawn_by_member_id = $4,
             withdraw_request_id = $5
         WHERE workspace_id = $1 AND check_id = $2 AND id = $3
           AND withdrawn_at IS NULL
           AND expires_at > statement_timestamp()
           AND NOT EXISTS (
               SELECT 1 FROM check_exception_decisions d
               WHERE (d.workspace_id, d.check_id, d.exception_id) = ($1, $2, $3)
           )",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(number)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .execute(&mut *tx)
    .await
    .map_err(database_write_error)?;
    if updated.rows_affected() == 0 {
        return Err(conflict(ErrorCode::ExceptionExpired));
    }
    sqlx::query(
        "INSERT INTO access_events (workspace_id,member_id,kind,check_id,audit_item_id)
         VALUES ($1,$2,'check_exception_withdrawn',$3,$4)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&id)
    .bind(number.to_string())
    .execute(&mut *tx)
    .await
    .map_err(database_error)?;
    let saved = sqlx::query_as::<_, CheckException>(sqlx::AssertSqlSafe(format!(
        "{EXCEPTION_SELECT} AND p.id=$3"
    )))
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(number)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_error)?
    .ok_or_else(not_found)?;
    Ok(Json(
        respond(tx, member, id, digest, true, Some(saved)).await?,
    ))
}

pub(super) fn validate(
    member: &Member,
    workspace: &str,
    actor: &str,
    request_id: &str,
    digest: &str,
) -> Result<(), AppError> {
    if member.workspace_id != workspace {
        return Err(not_found());
    }
    if member.member_id != actor {
        return Err(forbidden(ErrorCode::SessionChanged));
    }
    if !valid_id(request_id) || !valid_revision(digest) {
        return Err(invalid());
    }
    Ok(())
}

async fn lock_control_revision(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    revision: i32,
) -> Result<bool, AppError> {
    let available=sqlx::query_scalar::<_,bool>(
        "SELECT true FROM program_controls control
         WHERE control.workspace_id=$1 AND control.id=$2 AND ($3::integer=1 OR EXISTS (
             SELECT 1 FROM program_control_revisions revision
             WHERE (revision.workspace_id,revision.control_id,revision.revision)=(control.workspace_id,control.id,$3)
         )) FOR KEY SHARE",
    ).bind(&member.workspace_id).bind(id).bind(revision).fetch_optional(connection).await.map_err(database_error)?;
    Ok(available.is_some())
}
