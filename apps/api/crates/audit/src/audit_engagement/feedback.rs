use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;

use super::{AuditTarget, engagement_in_scope, event, team};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    errors::{self, conflict, invalid, not_found},
    people, valid_id,
    validation::positive_id,
};
use store::{
    EVENT_FIELDS, HANDOFF_EVENT_FIELDS, is_resolved, load_event, load_follow_up, open_follow_up,
    page, parse_cursor, verify_selection,
};
use types::{AuditFeedbackAction, AuditFeedbackKind, FeedbackSelection};

mod store;
mod types;

pub use types::{
    AuditFeedbackCursor, AuditFeedbackEvent, AuditFeedbackPage, AuditFeedbackThread,
    WriteAuditFeedback,
};

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/feedback", operation_id = "listAuditEngagementFeedback",
    params(("id" = String, Path, description = "Audit engagement ID"), ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")),
    responses(
        (status = 200, description = "Up to 50 feedback events, newest first", body = AuditFeedbackPage),
        (status = 400, description = "Invalid cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    cursor: Result<Query<AuditFeedbackCursor>, QueryRejection>,
) -> Result<Json<AuditFeedbackPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    engagement_in_scope(&mut tx, &member, &id, false).await?;
    let before = parse_cursor(cursor)?;
    let (mut entries, next_before) = page(&mut tx, &member, &id, before, None).await?;
    event(
        &mut tx,
        &member,
        "audit_feedback_read",
        AuditTarget::Engagement(&id),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut entries);
    Ok(Json(AuditFeedbackPage {
        access: member,
        entries,
        next_before,
    }))
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/feedback/{follow_up_id}", operation_id = "getAuditEngagementFollowUp",
    params(("id" = String, Path, description = "Audit engagement ID"), ("follow_up_id" = String, Path, description = "Follow-up event ID"), ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")),
    responses(
        (status = 200, description = "Follow-up, current resolution state, and up to 50 replies or resolution entries", body = AuditFeedbackThread),
        (status = 400, description = "Invalid cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Follow-up unavailable in this scope", body = ApiError)
    )
)]
pub async fn thread(
    State(state): State<AppState>,
    Path((id, follow_up_id)): Path<(String, String)>,
    headers: HeaderMap,
    cursor: Result<Query<AuditFeedbackCursor>, QueryRejection>,
) -> Result<Json<AuditFeedbackThread>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    engagement_in_scope(&mut tx, &member, &id, false).await?;
    let parent = positive_id(&follow_up_id).map_err(|_| not_found())?;
    let mut follow_up = load_follow_up(&mut tx, &member, &id, parent).await?;
    let resolved = is_resolved(&mut tx, &member, &id, parent).await?;
    let (mut entries, next_before) =
        page(&mut tx, &member, &id, parse_cursor(cursor)?, Some(parent)).await?;
    event(
        &mut tx,
        &member,
        "audit_feedback_read",
        AuditTarget::Feedback(&id, &follow_up_id),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut entries);
    people::as_seen_by(member.role, [&mut follow_up]);
    Ok(Json(AuditFeedbackThread {
        page: AuditFeedbackPage {
            access: member,
            entries,
            next_before,
        },
        follow_up,
        resolved,
    }))
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/feedback", operation_id = "recordAuditEngagementFeedback",
    params(("id" = String, Path, description = "Audit engagement ID")),
    request_body = WriteAuditFeedback,
    responses(
        (status = 201, description = "Feedback event recorded", body = AuditFeedbackEvent),
        (status = 200, description = "The original event for an identical retry", body = AuditFeedbackEvent),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, actor binding, or withdrawn evidence record refused", body = ApiError),
        (status = 404, description = "Engagement, selection, or follow-up unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID conflict, follow-up already resolved, or the engagement is completed", body = ApiError)
    )
)]
pub async fn record(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<WriteAuditFeedback>, JsonRejection>,
) -> Result<(StatusCode, Json<AuditFeedbackEvent>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.binding.validate(&member)?;
    member.require_role(input.action.required_role())?;
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    input.action.normalize()?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    if engagement.revoked_at.is_some() {
        return Err(not_found());
    }
    team::require_not_completed(&engagement)?;
    let encoded = serde_json::to_vec(&input.action).map_err(|_| invalid())?;
    let digest: [u8; 32] = Sha256::digest(encoded).into();
    let prior = sqlx::query_as::<_, (i64, Vec<u8>)>(
        "SELECT id, request_digest FROM audit_engagement_feedback
         WHERE workspace_id = $1 AND engagement_id = $2 AND author_member_id = $3 AND request_id = $4",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((prior_id, prior_digest)) = prior {
        if prior_digest.as_slice() != digest {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let mut previous = load_event(&mut tx, &member, &id, prior_id).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        people::as_seen_by(member.role, [&mut previous]);
        return Ok((StatusCode::OK, Json(previous)));
    }
    let (selection, follow_up_id, kind, disposition, message) = match input.action {
        AuditFeedbackAction::Disposition {
            selection,
            disposition,
            rationale,
        } => (
            FeedbackSelection::from(selection),
            None,
            AuditFeedbackKind::Disposition,
            Some(disposition),
            Some(rationale),
        ),
        AuditFeedbackAction::FollowUp { selection, prompt } => (
            selection,
            None,
            AuditFeedbackKind::FollowUp,
            None,
            Some(prompt),
        ),
        AuditFeedbackAction::Response { follow_up_id, note } => {
            let (parent, selection) = open_follow_up(&mut tx, &member, &id, &follow_up_id).await?;
            (
                selection,
                Some(parent),
                AuditFeedbackKind::Response,
                None,
                Some(note),
            )
        }
        AuditFeedbackAction::Resolution { follow_up_id, note } => {
            let (parent, selection) = open_follow_up(&mut tx, &member, &id, &follow_up_id).await?;
            (
                selection,
                Some(parent),
                AuditFeedbackKind::Resolution,
                None,
                note,
            )
        }
    };
    tx = verify_selection(tx, &member, &engagement, &selection).await?;
    let query = format!(
        r#"INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, check_id, evidence_revision_digest, finding_id, report_id,
             control_id, manual_evidence_id, manual_control_revision, manual_document_digest,
             policy_id, policy_revision, policy_roster_id,
             iso27001_soa_version_id, risk_snapshot_id,
             follow_up_id, kind, disposition, message, author_member_id, author_role, request_id, request_digest)
           SELECT $1, $2, "checkId", "evidenceRevisionDigest", "findingId", "reportId",
                  "controlId", "manualEvidenceId", "controlRevision", "documentDigest",
                  "policyId", "revision", "policyRosterId",
                  "soaVersionId", "snapshotId",
                  $4, $5, $6, $7, $8, $9, $10, $11
           FROM jsonb_to_record($3) AS target("checkId" text, "evidenceRevisionDigest" text, "findingId" text, "reportId" text,
                  "controlId" bigint, "manualEvidenceId" bigint, "controlRevision" integer, "documentDigest" text,
                  "policyId" bigint, "revision" integer, "policyRosterId" bigint,
                  "soaVersionId" bigint, "snapshotId" bigint)
           RETURNING {EVENT_FIELDS}"#
    );
    let mut stored: AuditFeedbackEvent = sqlx::query_as(&query)
        .bind(&member.workspace_id)
        .bind(&id)
        .bind(sqlx::types::Json(&selection))
        .bind(follow_up_id)
        .bind(kind)
        .bind(disposition)
        .bind(message)
        .bind(&member.member_id)
        .bind(member.role)
        .bind(&input.request_id)
        .bind(digest.as_slice())
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_input)?;
    event(
        &mut tx,
        &member,
        "audit_feedback_recorded",
        AuditTarget::Feedback(&id, &stored.id),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut stored]);
    Ok((StatusCode::CREATED, Json(stored)))
}

pub(super) async fn handoff_history(
    connection: &mut PgConnection,
    workspace: &str,
    engagement: &str,
    limit: i64,
) -> Result<Vec<AuditFeedbackEvent>, AppError> {
    let query = format!(
        "SELECT {HANDOFF_EVENT_FIELDS} FROM audit_engagement_feedback
         WHERE workspace_id = $1 AND engagement_id = $2
         ORDER BY audit_engagement_feedback.id LIMIT $3"
    );
    sqlx::query_as(&query)
        .bind(workspace)
        .bind(engagement)
        .bind(limit)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)
}
