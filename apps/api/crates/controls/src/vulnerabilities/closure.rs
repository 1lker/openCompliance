//! Closure, reopen, dual-control acceptance, second-person false-positive, and reviewer selection routes.

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_connectors::vulnerability_primitives::{closure_timeliness, format_human_date};
use sqlx::{FromRow, PgConnection};

use super::{
    constants::{EVIDENCE_NOTE_MAX, EVIDENCE_REFERENCE_MAX},
    store::{
        LockedVulnerability, Reader, bind_session, check_history_replay, due_soon_days,
        load_detail, load_vulnerability, lock_vulnerability,
        materialize_expired_acceptance_if_needed, record_event, record_history, request_digest,
        require_evidence_document, today_utc,
    },
    types::{
        AcceptanceDecisionKind, DecideFalsePositive, DecideVulnerabilityAcceptance,
        FalsePositiveDecisionKind, FixVulnerability, ProposeFalsePositive,
        ProposeVulnerabilityAcceptance, ReopenVulnerability, SelectVulnerabilityForEngagement,
        VulnerabilityDetail, VulnerabilityResponse, normalize_optional_text, normalize_reason,
        valid_day,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    config::DueSoonWindow,
    errors::{self, conflict, forbidden, invalid, invalid_code, not_found},
    notices::{self, Approvers, Change},
    notification_events::NotificationEventKind,
    route_guard::{self, APPROVE, Admits, MANAGE_PROGRAM},
    valid_id,
    validation::positive_id,
};

/// Refuses a write that names no version of the vulnerability, or one that a scan or a colleague has changed since.
pub(super) fn require_version_read(
    locked: &LockedVulnerability,
    expected_updated_at: Option<DateTime<Utc>>,
) -> Result<(), AppError> {
    let read =
        expected_updated_at.ok_or_else(|| invalid_code(ErrorCode::ExpectedUpdatedAtRequired))?;
    if read != locked.updated_at {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    Ok(())
}

async fn title(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<String, AppError> {
    sqlx::query_scalar("SELECT title FROM vulnerabilities WHERE workspace_id = $1 AND id = $2")
        .bind(&member.workspace_id)
        .bind(id)
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)
}

fn change<'a>(member: &'a Member, id: &'a str, title: &'a str, link: &'a str) -> Change<'a> {
    Change {
        workspace: &member.workspace_id,
        actor: Some(&member.member_id),
        kind: "vulnerability",
        id,
        title,
        link,
    }
}

/// Asks everyone `admits` lets decide, except the proposer, about the member's `proposal`.
async fn ask(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    proposal: &str,
    admits: Admits,
) -> Result<(), AppError> {
    let title = title(connection, member, id).await?;
    notices::approval_asked(
        connection,
        change(
            member,
            &id.to_string(),
            &title,
            &format!("/vulnerabilities/{id}?tab=closure"),
        ),
        NotificationEventKind::ApprovalRequested,
        proposal,
        Approvers::All(admits),
        &[&member.member_id],
    )
    .await
    .map_err(errors::database_unavailable)
}

async fn tell_proposer(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    proposal: &str,
    proposer: &str,
) -> Result<(), AppError> {
    let title = title(connection, member, id).await?;
    notices::decided(
        connection,
        change(
            member,
            &id.to_string(),
            &title,
            &format!("/vulnerabilities/{id}?tab=closure"),
        ),
        proposal,
        proposer,
    )
    .await
    .map_err(errors::database_unavailable)
}

#[utoipa::path(
    post, path = "/api/vulnerabilities/{id}/fix", operation_id = "fixVulnerability",
    params(("id" = String, Path, description = "Vulnerability ID")),
    request_body = FixVulnerability,
    responses(
        (status = 200, description = "Vulnerability marked fixed with closure evidence and permanent timeliness", body = VulnerabilityResponse),
        (status = 400, description = "Invalid input or missing closure evidence (closure_evidence_required)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vulnerability or evidence document unavailable in this scope", body = ApiError),
        (status = 409, description = "vulnerability_not_open or request_id_reused", body = ApiError),
        (status = 500, description = "Vulnerability could not be closed", body = ApiError)
    )
)]
pub async fn fix(
    State(state): State<AppState>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<FixVulnerability>, JsonRejection>,
) -> Result<Json<VulnerabilityResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(
        &member,
        &input.workspace_id,
        &input.member_id,
        Some(&input.request_id),
    )?;
    let note = normalize_optional_text(input.evidence_note.as_deref(), EVIDENCE_NOTE_MAX)?;
    let reference =
        normalize_optional_text(input.evidence_reference.as_deref(), EVIDENCE_REFERENCE_MAX)?;
    let document_id = input
        .evidence_document_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(positive_id)
        .transpose()?;
    if note.is_none() && reference.is_none() && document_id.is_none() {
        return Err(invalid_code(ErrorCode::ClosureEvidenceRequired));
    }
    let canonical = serde_json::json!({
        "id": id,
        "evidenceNote": &note,
        "evidenceReference": &reference,
        "evidenceDocumentId": document_id,
    });
    let digest = request_digest("fix_vulnerability", &canonical)?;

    let mut locked = lock_vulnerability(&mut tx, &member.workspace_id, id).await?;
    if check_history_replay(&mut tx, &member, id, "fixed", &input.request_id, &digest).await? {
        let vulnerability = load_vulnerability(
            &mut tx,
            &member,
            Reader::Operator,
            id,
            due_soon_days(window),
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(VulnerabilityResponse {
            access: member,
            vulnerability,
        }));
    }

    let today = today_utc(&mut tx).await?;
    materialize_expired_acceptance_if_needed(&mut tx, &member, &mut locked, today).await?;
    if locked.status != "open" && locked.status != "in_progress" {
        return Err(conflict(ErrorCode::VulnerabilityNotOpen));
    }
    if let Some(doc_id) = document_id {
        require_evidence_document(&mut tx, &member.workspace_id, doc_id).await?;
    }

    // Permanent timeliness: late stays late forever.
    let (timeliness, ever_closed_late) =
        closure_timeliness(locked.ever_closed_late, today, locked.due_date);
    let closed_timeliness = timeliness.as_str();

    sqlx::query(
        "UPDATE vulnerabilities
         SET status = 'fixed',
             closed_timeliness = $3,
             ever_closed_late = $4,
             closed_at = statement_timestamp(),
             closed_by_member_id = $5,
             closure_evidence_note = $6,
             closure_evidence_reference = $7,
             closure_evidence_document_id = $8,
             closure_scan_batch_id = NULL,
             accepted_expires_on = NULL,
             updated_at = statement_timestamp(),
             updated_by_member_id = $5
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(closed_timeliness)
    .bind(ever_closed_late)
    .bind(&member.member_id)
    .bind(&note)
    .bind(&reference)
    .bind(document_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    let summary = if closed_timeliness == "late" {
        format!(
            "Marked fixed (late; due date was {}).",
            format_human_date(locked.due_date)
        )
    } else {
        format!(
            "Marked fixed on time (due date {}).",
            format_human_date(locked.due_date)
        )
    };
    record_history(
        &mut tx,
        &member,
        id,
        "fixed",
        &summary,
        Some(&input.request_id),
        Some(&digest),
    )
    .await?;
    record_event(&mut tx, &member, "vulnerability_fixed", Some(id)).await?;

    let vulnerability = load_vulnerability(
        &mut tx,
        &member,
        Reader::Operator,
        id,
        due_soon_days(window),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(VulnerabilityResponse {
        access: member,
        vulnerability,
    }))
}

#[utoipa::path(
    post, path = "/api/vulnerabilities/{id}/reopen", operation_id = "reopenVulnerability",
    params(("id" = String, Path, description = "Vulnerability ID")),
    request_body = ReopenVulnerability,
    responses(
        (status = 200, description = "Vulnerability reopened; due date and prior late closure record stay immutable", body = VulnerabilityResponse),
        (status = 400, description = "Invalid input or missing reason (reason_required)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vulnerability unavailable in this scope", body = ApiError),
        (status = 409, description = "vulnerability_already_open or request_id_reused", body = ApiError),
        (status = 500, description = "Vulnerability could not be reopened", body = ApiError)
    )
)]
pub async fn reopen(
    State(state): State<AppState>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<ReopenVulnerability>, JsonRejection>,
) -> Result<Json<VulnerabilityResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(
        &member,
        &input.workspace_id,
        &input.member_id,
        Some(&input.request_id),
    )?;
    let reason = normalize_reason(&input.reason)?;
    let canonical = serde_json::json!({ "id": id, "reason": &reason });
    let digest = request_digest("reopen_vulnerability", &canonical)?;

    let mut locked = lock_vulnerability(&mut tx, &member.workspace_id, id).await?;
    if check_history_replay(&mut tx, &member, id, "reopened", &input.request_id, &digest).await? {
        let vulnerability = load_vulnerability(
            &mut tx,
            &member,
            Reader::Operator,
            id,
            due_soon_days(window),
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(VulnerabilityResponse {
            access: member,
            vulnerability,
        }));
    }

    let today = today_utc(&mut tx).await?;
    materialize_expired_acceptance_if_needed(&mut tx, &member, &mut locked, today).await?;
    if locked.status == "open" || locked.status == "in_progress" {
        return Err(conflict(ErrorCode::VulnerabilityAlreadyOpen));
    }

    sqlx::query(
        "UPDATE vulnerabilities
         SET status = 'open',
             closed_timeliness = NULL,
             closed_at = NULL,
             closed_by_member_id = NULL,
             closure_evidence_note = NULL,
             closure_evidence_reference = NULL,
             closure_evidence_document_id = NULL,
             closure_scan_batch_id = NULL,
             accepted_expires_on = NULL,
             updated_at = statement_timestamp(),
             updated_by_member_id = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    let summary = format!("Reopened: {reason}");
    let summary_truncated: String = summary.chars().take(EVIDENCE_NOTE_MAX).collect();
    record_history(
        &mut tx,
        &member,
        id,
        "reopened",
        &summary_truncated,
        Some(&input.request_id),
        Some(&digest),
    )
    .await?;
    record_event(&mut tx, &member, "vulnerability_reopened", Some(id)).await?;

    let vulnerability = load_vulnerability(
        &mut tx,
        &member,
        Reader::Operator,
        id,
        due_soon_days(window),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(VulnerabilityResponse {
        access: member,
        vulnerability,
    }))
}

#[derive(FromRow)]
struct AcceptanceProposalRow {
    id: i64,
    vulnerability_id: i64,
    reason: String,
    expires_on: NaiveDate,
    proposed_by_member_id: String,
    decision: Option<String>,
}

#[utoipa::path(
    post, path = "/api/vulnerabilities/{id}/acceptances", operation_id = "proposeVulnerabilityAcceptance",
    params(("id" = String, Path, description = "Vulnerability ID")),
    request_body = ProposeVulnerabilityAcceptance,
    responses(
        (status = 200, description = "Original proposal returned for an identical retry", body = VulnerabilityDetail),
        (status = 201, description = "Acceptance proposed; another member holding approval must decide it", body = VulnerabilityDetail),
        (status = 400, description = "Invalid input, reason_required, or invalid_expiry_date", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vulnerability unavailable in this scope", body = ApiError),
        (status = 409, description = "vulnerability_not_open, acceptance_pending, or request_id_reused", body = ApiError),
        (status = 500, description = "Acceptance proposal could not be recorded", body = ApiError)
    )
)]
pub async fn propose_acceptance(
    State(state): State<AppState>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<ProposeVulnerabilityAcceptance>, JsonRejection>,
) -> Result<(StatusCode, Json<VulnerabilityDetail>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(
        &member,
        &input.workspace_id,
        &input.member_id,
        Some(&input.request_id),
    )?;
    let reason = normalize_reason(&input.reason)?;
    let expires_on = valid_day(input.expires_on)?;

    let mut locked = lock_vulnerability(&mut tx, &member.workspace_id, id).await?;
    let replay = sqlx::query_as::<_, AcceptanceProposalRow>(
        "SELECT id, vulnerability_id, reason, expires_on, proposed_by_member_id, decision
         FROM vulnerability_acceptances
         WHERE workspace_id = $1 AND proposed_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let status = if let Some(saved) = replay {
        if saved.vulnerability_id != id || saved.reason != reason || saved.expires_on != expires_on
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        StatusCode::OK
    } else {
        let today = today_utc(&mut tx).await?;
        if expires_on <= today {
            return Err(invalid_code(ErrorCode::InvalidExpiryDate));
        }
        materialize_expired_acceptance_if_needed(&mut tx, &member, &mut locked, today).await?;
        if locked.status != "open" && locked.status != "in_progress" {
            return Err(conflict(ErrorCode::VulnerabilityNotOpen));
        }
        let pending = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (
                SELECT 1 FROM vulnerability_acceptances
                WHERE workspace_id = $1 AND vulnerability_id = $2
                  AND decision IS NULL AND expires_on >= $3
             )",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(today)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if pending {
            return Err(conflict(ErrorCode::AcceptancePending));
        }

        let inserted = sqlx::query_scalar::<_, i64>(
            "INSERT INTO vulnerability_acceptances
                 (workspace_id, vulnerability_id, reason, expires_on, proposed_by_member_id, request_id)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (workspace_id, proposed_by_member_id, request_id) DO NOTHING
             RETURNING id",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(&reason)
        .bind(expires_on)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        let Some(proposal) = inserted else {
            return Err(conflict(ErrorCode::RequestIdReused));
        };

        let summary = format!(
            "Proposed acceptance through {}.",
            format_human_date(expires_on)
        );
        record_history(
            &mut tx,
            &member,
            id,
            "acceptance_proposed",
            &summary,
            None,
            None,
        )
        .await?;
        record_event(
            &mut tx,
            &member,
            "vulnerability_acceptance_proposed",
            Some(id),
        )
        .await?;
        ask(
            &mut tx,
            &member,
            id,
            &format!("acceptance:{proposal}"),
            APPROVE,
        )
        .await?;
        StatusCode::CREATED
    };

    let detail = load_detail(
        &mut tx,
        &member,
        Reader::Operator,
        id,
        due_soon_days(window),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((status, Json(detail)))
}

#[utoipa::path(
    post, path = "/api/vulnerabilities/{id}/acceptances/{acceptance_id}/decision", operation_id = "decideVulnerabilityAcceptance",
    params(
        ("id" = String, Path, description = "Vulnerability ID"),
        ("acceptance_id" = String, Path, description = "Acceptance proposal ID")
    ),
    request_body = DecideVulnerabilityAcceptance,
    responses(
        (status = 200, description = "Acceptance decision recorded by an independent approver", body = VulnerabilityDetail),
        (status = 400, description = "Invalid input or reason_required", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, missing approval capability, or approver_is_proposer", body = ApiError),
        (status = 404, description = "Vulnerability or acceptance proposal unavailable in this scope", body = ApiError),
        (status = 409, description = "acceptance_already_decided, acceptance_lapsed, vulnerability_not_open, or request_id_reused", body = ApiError),
        (status = 500, description = "Decision could not be recorded", body = ApiError)
    )
)]
pub async fn decide_acceptance(
    State(state): State<AppState>,
    Path((id, acceptance_id)): Path<(String, String)>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<DecideVulnerabilityAcceptance>, JsonRejection>,
) -> Result<Json<VulnerabilityDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let acceptance_id = positive_id(&acceptance_id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let reader = Reader::of(&member).ok_or_else(route_guard::wrong_role_error)?;
    bind_session(
        &member,
        &input.workspace_id,
        &input.member_id,
        Some(&input.request_id),
    )?;
    let reason = normalize_reason(&input.reason)?;

    let mut locked = lock_vulnerability(&mut tx, &member.workspace_id, id).await?;
    let target = sqlx::query_as::<_, AcceptanceProposalRow>(
        "SELECT id, vulnerability_id, reason, expires_on, proposed_by_member_id, decision
         FROM vulnerability_acceptances
         WHERE workspace_id = $1 AND vulnerability_id = $2 AND id = $3",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(acceptance_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let replay = sqlx::query_as::<_, (i64, i64, Option<String>, Option<String>)>(
        "SELECT vulnerability_id, id, decision, decision_reason
         FROM vulnerability_acceptances
         WHERE workspace_id = $1 AND decided_by_member_id = $2 AND decision_request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    if let Some((vuln_id, prop_id, saved_decision, saved_reason)) = replay {
        if vuln_id != id
            || prop_id != target.id
            || saved_decision.as_deref() != Some(input.decision.as_str())
            || saved_reason.as_deref() != Some(reason.as_str())
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let detail = load_detail(&mut tx, &member, reader, id, due_soon_days(window)).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(detail));
    }

    if target.decision.is_some() {
        return Err(conflict(ErrorCode::AcceptanceAlreadyDecided));
    }
    let today = today_utc(&mut tx).await?;
    if target.expires_on < today {
        return Err(conflict(ErrorCode::AcceptanceLapsed));
    }
    require_version_read(&locked, input.expected_updated_at)?;
    materialize_expired_acceptance_if_needed(&mut tx, &member, &mut locked, today).await?;
    if locked.status != "open" && locked.status != "in_progress" {
        return Err(conflict(ErrorCode::VulnerabilityNotOpen));
    }
    if target.proposed_by_member_id == member.member_id {
        return Err(forbidden(ErrorCode::ApproverIsProposer));
    }

    let updated = sqlx::query(
        "UPDATE vulnerability_acceptances
         SET decision = $4,
             decision_reason = $5,
             decided_at = statement_timestamp(),
             decided_by_member_id = $6,
             decision_request_id = $7
         WHERE workspace_id = $1 AND vulnerability_id = $2 AND id = $3 AND decision IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(target.id)
    .bind(input.decision.as_str())
    .bind(&reason)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    if updated.rows_affected() != 1 {
        return Err(conflict(ErrorCode::AcceptanceAlreadyDecided));
    }

    let (history_kind, event_kind, summary) = match input.decision {
        AcceptanceDecisionKind::Approved => {
            sqlx::query(
                "UPDATE vulnerabilities
                 SET status = 'accepted',
                     accepted_expires_on = $3,
                     updated_at = statement_timestamp(),
                     updated_by_member_id = $4
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(target.expires_on)
            .bind(&member.member_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            (
                "acceptance_approved",
                "vulnerability_acceptance_approved",
                format!(
                    "Approved acceptance through {}.",
                    format_human_date(target.expires_on)
                ),
            )
        }
        AcceptanceDecisionKind::Rejected => (
            "acceptance_rejected",
            "vulnerability_acceptance_rejected",
            "Rejected acceptance proposal.".to_owned(),
        ),
    };

    record_history(&mut tx, &member, id, history_kind, &summary, None, None).await?;
    record_event(&mut tx, &member, event_kind, Some(id)).await?;
    tell_proposer(
        &mut tx,
        &member,
        id,
        &format!("acceptance:{}", target.id),
        &target.proposed_by_member_id,
    )
    .await?;

    let detail = load_detail(&mut tx, &member, reader, id, due_soon_days(window)).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

#[derive(FromRow)]
struct FalsePositiveProposalRow {
    id: i64,
    vulnerability_id: i64,
    reason: String,
    proposed_by_member_id: String,
    decision: Option<String>,
}

#[utoipa::path(
    post, path = "/api/vulnerabilities/{id}/false-positive", operation_id = "proposeVulnerabilityFalsePositive",
    params(("id" = String, Path, description = "Vulnerability ID")),
    request_body = ProposeFalsePositive,
    responses(
        (status = 200, description = "Original proposal returned for an identical retry", body = VulnerabilityDetail),
        (status = 201, description = "False positive proposed; a second operator must confirm it", body = VulnerabilityDetail),
        (status = 400, description = "Invalid input or reason_required", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vulnerability unavailable in this scope", body = ApiError),
        (status = 409, description = "vulnerability_not_open, false_positive_pending, or request_id_reused", body = ApiError),
        (status = 500, description = "False positive proposal could not be recorded", body = ApiError)
    )
)]
pub async fn propose_false_positive(
    State(state): State<AppState>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<ProposeFalsePositive>, JsonRejection>,
) -> Result<(StatusCode, Json<VulnerabilityDetail>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(
        &member,
        &input.workspace_id,
        &input.member_id,
        Some(&input.request_id),
    )?;
    let reason = normalize_reason(&input.reason)?;

    let mut locked = lock_vulnerability(&mut tx, &member.workspace_id, id).await?;
    let replay = sqlx::query_as::<_, FalsePositiveProposalRow>(
        "SELECT id, vulnerability_id, reason, proposed_by_member_id, decision
         FROM vulnerability_false_positive_proposals
         WHERE workspace_id = $1 AND proposed_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let status = if let Some(saved) = replay {
        if saved.vulnerability_id != id || saved.reason != reason {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        StatusCode::OK
    } else {
        let today = today_utc(&mut tx).await?;
        materialize_expired_acceptance_if_needed(&mut tx, &member, &mut locked, today).await?;
        if locked.status != "open" && locked.status != "in_progress" {
            return Err(conflict(ErrorCode::VulnerabilityNotOpen));
        }
        let pending = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (
                SELECT 1 FROM vulnerability_false_positive_proposals
                WHERE workspace_id = $1 AND vulnerability_id = $2 AND decision IS NULL
             )",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if pending {
            return Err(conflict(ErrorCode::FalsePositivePending));
        }

        let inserted = sqlx::query_scalar::<_, i64>(
            "INSERT INTO vulnerability_false_positive_proposals
                 (workspace_id, vulnerability_id, reason, proposed_by_member_id, request_id)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (workspace_id, proposed_by_member_id, request_id) DO NOTHING
             RETURNING id",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(&reason)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        let Some(proposal) = inserted else {
            return Err(conflict(ErrorCode::RequestIdReused));
        };

        record_history(
            &mut tx,
            &member,
            id,
            "false_positive_proposed",
            "Proposed marking vulnerability as false positive (awaiting second person confirmation).",
            None,
            None,
        )
        .await?;
        record_event(
            &mut tx,
            &member,
            "vulnerability_false_positive_proposed",
            Some(id),
        )
        .await?;
        ask(
            &mut tx,
            &member,
            id,
            &format!("false-positive:{proposal}"),
            MANAGE_PROGRAM,
        )
        .await?;
        StatusCode::CREATED
    };

    let detail = load_detail(
        &mut tx,
        &member,
        Reader::Operator,
        id,
        due_soon_days(window),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((status, Json(detail)))
}

#[utoipa::path(
    post, path = "/api/vulnerabilities/{id}/false-positive/{proposal_id}/decision", operation_id = "decideVulnerabilityFalsePositive",
    params(
        ("id" = String, Path, description = "Vulnerability ID"),
        ("proposal_id" = String, Path, description = "False-positive proposal ID")
    ),
    request_body = DecideFalsePositive,
    responses(
        (status = 200, description = "Second person decision recorded on false-positive proposal", body = VulnerabilityDetail),
        (status = 400, description = "Invalid input or reason_required", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, role refused, or second_person_required", body = ApiError),
        (status = 404, description = "Vulnerability or proposal unavailable in this scope", body = ApiError),
        (status = 409, description = "false_positive_already_decided, vulnerability_not_open, or request_id_reused", body = ApiError),
        (status = 500, description = "Decision could not be recorded", body = ApiError)
    )
)]
pub async fn decide_false_positive(
    State(state): State<AppState>,
    Path((id, proposal_id)): Path<(String, String)>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<DecideFalsePositive>, JsonRejection>,
) -> Result<Json<VulnerabilityDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let proposal_id = positive_id(&proposal_id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(
        &member,
        &input.workspace_id,
        &input.member_id,
        Some(&input.request_id),
    )?;
    let reason = normalize_reason(&input.reason)?;

    let mut locked = lock_vulnerability(&mut tx, &member.workspace_id, id).await?;
    let target = sqlx::query_as::<_, FalsePositiveProposalRow>(
        "SELECT id, vulnerability_id, reason, proposed_by_member_id, decision
         FROM vulnerability_false_positive_proposals
         WHERE workspace_id = $1 AND vulnerability_id = $2 AND id = $3",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(proposal_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let replay = sqlx::query_as::<_, (i64, i64, Option<String>, Option<String>)>(
        "SELECT vulnerability_id, id, decision, decision_reason
         FROM vulnerability_false_positive_proposals
         WHERE workspace_id = $1 AND decided_by_member_id = $2 AND decision_request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    if let Some((vuln_id, prop_id, saved_decision, saved_reason)) = replay {
        if vuln_id != id
            || prop_id != target.id
            || saved_decision.as_deref() != Some(input.decision.as_str())
            || saved_reason.as_deref() != Some(reason.as_str())
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let detail = load_detail(
            &mut tx,
            &member,
            Reader::Operator,
            id,
            due_soon_days(window),
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(detail));
    }

    if target.decision.is_some() {
        return Err(conflict(ErrorCode::FalsePositiveAlreadyDecided));
    }
    let today = today_utc(&mut tx).await?;
    require_version_read(&locked, input.expected_updated_at)?;
    materialize_expired_acceptance_if_needed(&mut tx, &member, &mut locked, today).await?;
    if locked.status != "open" && locked.status != "in_progress" {
        return Err(conflict(ErrorCode::VulnerabilityNotOpen));
    }
    if target.proposed_by_member_id == member.member_id {
        return Err(forbidden(ErrorCode::SecondPersonRequired));
    }

    let updated = sqlx::query(
        "UPDATE vulnerability_false_positive_proposals
         SET decision = $4,
             decision_reason = $5,
             decided_at = statement_timestamp(),
             decided_by_member_id = $6,
             decision_request_id = $7
         WHERE workspace_id = $1 AND vulnerability_id = $2 AND id = $3 AND decision IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(target.id)
    .bind(input.decision.as_str())
    .bind(&reason)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    if updated.rows_affected() != 1 {
        return Err(conflict(ErrorCode::FalsePositiveAlreadyDecided));
    }

    let (history_kind, event_kind, summary) = match input.decision {
        FalsePositiveDecisionKind::Confirmed => {
            sqlx::query(
                "UPDATE vulnerabilities
                 SET status = 'false_positive',
                     closed_timeliness = NULL,
                     closed_at = statement_timestamp(),
                     closed_by_member_id = $3,
                     accepted_expires_on = NULL,
                     updated_at = statement_timestamp(),
                     updated_by_member_id = $3
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(&member.member_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            (
                "false_positive_confirmed",
                "vulnerability_false_positive_confirmed",
                "Confirmed false positive by second operator.",
            )
        }
        FalsePositiveDecisionKind::Rejected => (
            "false_positive_rejected",
            "vulnerability_false_positive_rejected",
            "Rejected false-positive proposal.",
        ),
    };

    record_history(&mut tx, &member, id, history_kind, summary, None, None).await?;
    record_event(&mut tx, &member, event_kind, Some(id)).await?;
    tell_proposer(
        &mut tx,
        &member,
        id,
        &format!("false-positive:{}", target.id),
        &target.proposed_by_member_id,
    )
    .await?;

    let detail = load_detail(
        &mut tx,
        &member,
        Reader::Operator,
        id,
        due_soon_days(window),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

#[utoipa::path(
    post, path = "/api/vulnerabilities/{id}/reviewer-selections", operation_id = "selectVulnerabilityForReviewer",
    params(("id" = String, Path, description = "Vulnerability ID")),
    request_body = SelectVulnerabilityForEngagement,
    responses(
        (status = 200, description = "Vulnerability already selected for this engagement or identical retry", body = VulnerabilityDetail),
        (status = 201, description = "Vulnerability selected for the audit engagement's reviewers", body = VulnerabilityDetail),
        (status = 400, description = "Invalid vulnerability or engagement ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vulnerability or engagement unavailable in this scope", body = ApiError),
        (status = 409, description = "request_id_reused", body = ApiError),
        (status = 500, description = "Selection could not be recorded", body = ApiError)
    )
)]
pub async fn select_for_reviewer(
    State(state): State<AppState>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<SelectVulnerabilityForEngagement>, JsonRejection>,
) -> Result<(StatusCode, Json<VulnerabilityDetail>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(
        &member,
        &input.workspace_id,
        &input.member_id,
        Some(&input.request_id),
    )?;
    let engagement_id = input.engagement_id.trim();
    if !valid_id(engagement_id) {
        return Err(invalid());
    }
    let canonical = serde_json::json!({ "id": id, "engagementId": engagement_id });
    let digest = request_digest("select_vulnerability_reviewer", &canonical)?;

    lock_vulnerability(&mut tx, &member.workspace_id, id).await?;
    if check_history_replay(
        &mut tx,
        &member,
        id,
        "reviewer_selected",
        &input.request_id,
        &digest,
    )
    .await?
    {
        let detail = load_detail(
            &mut tx,
            &member,
            Reader::Operator,
            id,
            due_soon_days(window),
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, Json(detail)));
    }

    let engagement_title = sqlx::query_scalar::<_, String>(
        "SELECT title FROM audit_engagements
         WHERE workspace_id = $1 AND id = $2
         FOR SHARE",
    )
    .bind(&member.workspace_id)
    .bind(engagement_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let inserted = sqlx::query(
        "INSERT INTO vulnerability_reviewer_selections
             (workspace_id, vulnerability_id, engagement_id, selected_by_member_id)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (workspace_id, engagement_id, vulnerability_id) DO NOTHING",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(engagement_id)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?
    .rows_affected();

    let status = if inserted == 1 {
        let summary =
            format!("Selected for reviewer access under engagement '{engagement_title}'.");
        let summary_truncated: String = summary.chars().take(EVIDENCE_NOTE_MAX).collect();
        record_history(
            &mut tx,
            &member,
            id,
            "reviewer_selected",
            &summary_truncated,
            Some(&input.request_id),
            Some(&digest),
        )
        .await?;
        record_event(
            &mut tx,
            &member,
            "vulnerability_reviewer_selected",
            Some(id),
        )
        .await?;
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };

    let detail = load_detail(
        &mut tx,
        &member,
        Reader::Operator,
        id,
        due_soon_days(window),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((status, Json(detail)))
}

#[utoipa::path(
    delete, path = "/api/vulnerabilities/{id}/reviewer-selections/{engagement_id}", operation_id = "unselectVulnerabilityForReviewer",
    params(
        ("id" = String, Path, description = "Vulnerability ID"),
        ("engagement_id" = String, Path, description = "Audit engagement ID")
    ),
    responses(
        (status = 200, description = "Vulnerability removed from the audit engagement's reviewer selection", body = VulnerabilityDetail),
        (status = 400, description = "Invalid vulnerability or engagement ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Vulnerability or selection unavailable in this scope", body = ApiError),
        (status = 500, description = "Selection could not be removed", body = ApiError)
    )
)]
pub async fn unselect_for_reviewer(
    State(state): State<AppState>,
    Path((id, engagement_id)): Path<(String, String)>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
) -> Result<Json<VulnerabilityDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    if !valid_id(&engagement_id) {
        return Err(invalid());
    }
    lock_vulnerability(&mut tx, &member.workspace_id, id).await?;

    let removed = sqlx::query_scalar::<_, String>(
        "DELETE FROM vulnerability_reviewer_selections
         WHERE workspace_id = $1 AND vulnerability_id = $2 AND engagement_id = $3
         RETURNING engagement_id",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&engagement_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    if removed.is_none() {
        return Err(not_found());
    }

    let engagement_title = sqlx::query_scalar::<_, String>(
        "SELECT title FROM audit_engagements WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&engagement_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let summary = match engagement_title {
        Some(title) => format!("Removed reviewer selection for engagement '{title}'."),
        None => "Removed reviewer selection for audit engagement.".to_owned(),
    };
    let summary_truncated: String = summary.chars().take(EVIDENCE_NOTE_MAX).collect();
    record_history(
        &mut tx,
        &member,
        id,
        "reviewer_unselected",
        &summary_truncated,
        None,
        None,
    )
    .await?;
    record_event(
        &mut tx,
        &member,
        "vulnerability_reviewer_unselected",
        Some(id),
    )
    .await?;

    let detail = load_detail(
        &mut tx,
        &member,
        Reader::Operator,
        id,
        due_soon_days(window),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}
