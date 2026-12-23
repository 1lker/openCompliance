use std::collections::BTreeMap;

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::Response,
};
use chrono::{DateTime, Utc};
use serde_json::{Map, json};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection, Postgres, Transaction};

use super::{
    AuditEngagement, AuditSelection, AuditTarget,
    document_versions::{self, DownloadVariant, DownloadVariantQuery, DownloadableDocument},
    engagement_in_scope, event, team,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    capabilities::Capability,
    checks::reviewer_guard::deny_audit_record_access,
    errors::{self, conflict, invalid, not_found},
    notification_events::{
        self, NewNotificationEvent, NotificationEventKind, NotificationTarget, RecipientScope,
    },
    people, valid_id,
    validation::positive_id,
};
use store::{
    EVENT_FIELDS, HANDOFF_EVENT_FIELDS, follow_up_states_for, has_response, is_resolved,
    load_event, load_follow_up, open_follow_up, page, parse_cursor, resolve_attachments,
    verify_attachment_document, verify_selection,
};
use types::{
    AuditFeedbackAction, AuditFeedbackKind, EvidenceKindFeedbackTarget, FeedbackSelection,
    FollowUpTurnState, Iso27001FeedbackTarget, ManualFeedbackTarget, PolicyFeedbackTarget,
};

mod store;
mod types;

pub(super) use store::parent_selection_withdrawn;
pub use types::{
    AuditFeedbackCursor, AuditFeedbackEvent, AuditFeedbackPage, AuditFeedbackThread,
    FeedbackDocumentAttachment, FollowUpTurnState as AuditFollowUpTurnState, RecordFeedback,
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
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let before = parse_cursor(cursor)?;
    let (mut entries, next_before) = page(&mut tx, &member, &id, before, None).await?;
    resolve_attachments(&mut tx, &member, &engagement, &mut entries).await?;
    let follow_up_states = follow_up_states_for(&mut tx, &member, &id, &entries).await?;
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
        follow_up_states,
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
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let parent = positive_id(&follow_up_id).map_err(|_| not_found())?;
    let mut follow_up = load_follow_up(&mut tx, &member, &id, parent).await?;
    let resolved = is_resolved(&mut tx, &member, &id, parent).await?;
    let answered = has_response(&mut tx, &member, &id, parent).await?;
    let turn_state = if resolved {
        FollowUpTurnState::Resolved
    } else if answered {
        FollowUpTurnState::WaitingOnReviewer
    } else {
        FollowUpTurnState::WaitingOnOperator
    };
    let (mut entries, next_before) =
        page(&mut tx, &member, &id, parse_cursor(cursor)?, Some(parent)).await?;
    resolve_attachments(&mut tx, &member, &engagement, &mut entries).await?;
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
            follow_up_states: BTreeMap::new(),
        },
        follow_up,
        resolved,
        answered,
        turn_state,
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
        resolve_attachments(
            &mut tx,
            &member,
            &engagement,
            std::slice::from_mut(&mut previous),
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        people::as_seen_by(member.role, [&mut previous]);
        return Ok((StatusCode::OK, Json(previous)));
    }
    let (
        selection,
        follow_up_id,
        kind,
        disposition,
        message,
        source_reference,
        attachment_document_id,
        attachment_document_version,
    ) = match input.action {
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
            None,
            None,
            None,
        ),
        AuditFeedbackAction::FollowUp { selection, prompt } => (
            selection,
            None,
            AuditFeedbackKind::FollowUp,
            None,
            Some(prompt),
            None,
            None,
            None,
        ),
        AuditFeedbackAction::Response {
            follow_up_id,
            note,
            source_reference,
            attachment,
        } => {
            let (parent, selection) = open_follow_up(&mut tx, &member, &id, &follow_up_id).await?;
            let (att_doc_id, att_doc_ver) = if let Some(att) = attachment {
                let doc_id = positive_id(&att.document_id)?;
                verify_attachment_document(&mut tx, &member, doc_id, att.version).await?;
                (Some(doc_id), Some(att.version))
            } else {
                (None, None)
            };
            (
                selection,
                Some(parent),
                AuditFeedbackKind::Response,
                None,
                Some(note),
                source_reference,
                att_doc_id,
                att_doc_ver,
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
                None,
                None,
                None,
            )
        }
    };
    tx = verify_selection(tx, &member, &engagement, &selection).await?;
    let target = TargetColumns::from_selection(&selection)?;
    let query = format!(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, check_id, evidence_revision_digest, finding_id, report_id,
             control_id, manual_evidence_id, manual_control_revision, manual_document_digest,
             policy_id, policy_revision, policy_roster_id,
             iso27001_soa_version_id, risk_snapshot_id,
             document_id, document_version, pinned_control_id, pinned_control_revision,
             risk_id, risk_revision, applicability_statement_id,
             prowler_control_id, prowler_evidence_id, prowler_control_revision,
             follow_up_id, kind, disposition, message, source_reference,
             attachment_document_id, attachment_document_version,
             author_member_id, author_role, request_id, request_digest)
         VALUES ($1, $2, $3, $4, $5, $6,
                 $7, $8, $9, $10,
                 $11, $12, $13,
                 $14, $15,
                 $16, $17, $18, $19,
                 $20, $21, $22,
                 $23, $24, $25,
                 $26, $27, $28, $29, $30,
                 $31, $32,
                 $33, $34, $35, $36)
         RETURNING {EVENT_FIELDS}"
    );
    let mut stored: AuditFeedbackEvent = sqlx::query_as(sqlx::AssertSqlSafe(&query[..]))
        .bind(&member.workspace_id)
        .bind(&id)
        .bind(target.check_id)
        .bind(target.evidence_revision_digest)
        .bind(target.finding_id)
        .bind(target.report_id)
        .bind(target.control_id)
        .bind(target.manual_evidence_id)
        .bind(target.manual_control_revision)
        .bind(target.manual_document_digest)
        .bind(target.policy_id)
        .bind(target.policy_revision)
        .bind(target.policy_roster_id)
        .bind(target.iso27001_soa_version_id)
        .bind(target.risk_snapshot_id)
        .bind(target.document_id)
        .bind(target.document_version)
        .bind(target.pinned_control_id)
        .bind(target.pinned_control_revision)
        .bind(target.risk_id)
        .bind(target.risk_revision)
        .bind(target.applicability_statement_id)
        .bind(target.prowler_control_id)
        .bind(target.prowler_evidence_id)
        .bind(target.prowler_control_revision)
        .bind(follow_up_id)
        .bind(kind)
        .bind(disposition)
        .bind(message)
        .bind(source_reference)
        .bind(attachment_document_id)
        .bind(attachment_document_version)
        .bind(&member.member_id)
        .bind(member.role)
        .bind(&input.request_id)
        .bind(digest.as_slice())
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_input)?;
    resolve_attachments(
        &mut tx,
        &member,
        &engagement,
        std::slice::from_mut(&mut stored),
    )
    .await?;
    event(
        &mut tx,
        &member,
        "audit_feedback_recorded",
        AuditTarget::Feedback(&id, &stored.id),
    )
    .await?;
    if member.workspace_id != access::DEMO_WORKSPACE {
        emit_feedback_notification(&mut tx, &member, &engagement, kind, follow_up_id, &stored)
            .await?;
    }
    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut stored]);
    Ok((StatusCode::CREATED, Json(stored)))
}

fn follow_up_link(engagement_id: &str, follow_up_id: &str) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("engagement", engagement_id)
        .append_pair("followUp", follow_up_id)
        .finish();
    format!("/audits/engagements?{query}")
}

async fn emit_feedback_notification(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    engagement: &AuditEngagement,
    kind: AuditFeedbackKind,
    follow_up_id: Option<i64>,
    stored: &AuditFeedbackEvent,
) -> Result<(), AppError> {
    let mut payload = Map::new();
    payload.insert("engagementId".to_owned(), json!(engagement.id));
    payload.insert("engagementTitle".to_owned(), json!(engagement.title));

    let (event_kind, dedupe_key, target_id, recipient_scope, turn_state) = match kind {
        AuditFeedbackKind::Disposition => return Ok(()),
        AuditFeedbackKind::FollowUp => (
            NotificationEventKind::AuditorFollowUp,
            format!("engagement_follow_up:{}:opened", stored.id),
            stored.id.clone(),
            RecipientScope::capability(Capability::ProgramManagement),
            FollowUpTurnState::WaitingOnOperator,
        ),
        AuditFeedbackKind::Response => {
            if !matches!(
                engagement.state,
                team::EngagementState::Released | team::EngagementState::InReview
            ) || engagement.active_reviewers <= 0
            {
                return Ok(());
            }
            let parent = follow_up_id
                .map(|value| value.to_string())
                .unwrap_or_else(|| stored.id.clone());
            payload.insert("eventId".to_owned(), json!(stored.id));
            (
                NotificationEventKind::AuditorReply,
                format!("engagement_follow_up:{parent}:response:{}", stored.id),
                parent,
                RecipientScope::engagement_reviewers(&engagement.id),
                FollowUpTurnState::WaitingOnReviewer,
            )
        }
        AuditFeedbackKind::Resolution => {
            let parent = follow_up_id
                .map(|value| value.to_string())
                .unwrap_or_else(|| stored.id.clone());
            payload.insert("eventId".to_owned(), json!(stored.id));
            (
                NotificationEventKind::AuditorResolved,
                format!("engagement_follow_up:{parent}:resolved"),
                parent,
                RecipientScope::capability(Capability::ProgramManagement),
                FollowUpTurnState::Resolved,
            )
        }
    };

    payload.insert("followUpId".to_owned(), json!(target_id));
    payload.insert("turnState".to_owned(), json!(turn_state));

    let target = NotificationTarget::new(
        "engagement_follow_up",
        &target_id,
        &engagement.title,
        follow_up_link(&engagement.id, &target_id),
    );
    let event = NewNotificationEvent::new(
        &member.workspace_id,
        event_kind,
        dedupe_key,
        target,
        recipient_scope,
    )
    .with_actor(&member.member_id)
    .with_payload(payload);
    notification_events::emit(tx, event)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(())
}

#[derive(FromRow)]
struct FeedbackAttachmentRow {
    document_id: i64,
    version: i32,
    content_digest: String,
    content_type: String,
    file_name: String,
    tombstoned_at: Option<DateTime<Utc>>,
    pin_withdrawn_at: Option<DateTime<Utc>>,
    pin_redaction_id: Option<i64>,
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/feedback/{feedback_id}/attachment",
    operation_id = "downloadAuditFeedbackAttachment",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        ("feedback_id" = String, Path, description = "Feedback response event ID"),
        ("variant" = Option<DownloadVariant>, Query, description = "Optional variant (`original` or `redacted`); reviewers are refused unredacted originals on restricted engagements")
    ),
    responses(
        (status = 200, description = "The attached evidence document version's bytes (or its immutable redacted derivative when restricted)", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 400, description = "Invalid feedback ID or variant", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Attached document or parent selection was withdrawn, or unredacted export is restricted for this engagement", body = ApiError),
        (status = 404, description = "Engagement, response, or attachment unavailable in this scope", body = ApiError),
        (status = 409, description = "Original bytes were tombstoned under retention, or a redacted derivative is required and not yet prepared", body = ApiError),
        (status = 500, description = "Stored bytes are missing or no longer match the frozen digest", body = ApiError),
        (status = 503, description = "Private document storage is not configured", body = ApiError)
    )
)]
pub async fn download_attachment(
    State(state): State<AppState>,
    Path((id, feedback_id)): Path<(String, String)>,
    headers: HeaderMap,
    query: Result<Query<DownloadVariantQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let event_id = positive_id(&feedback_id).map_err(|_| not_found())?;
    let Query(query) = query.map_err(|_| invalid())?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let feedback_entry = load_event(&mut tx, &member, &engagement.id, event_id).await?;
    if feedback_entry.kind != AuditFeedbackKind::Response {
        return Err(not_found());
    }
    let attached = sqlx::query_as::<_, FeedbackAttachmentRow>(
        "SELECT f.attachment_document_id AS document_id,
                f.attachment_document_version AS version,
                v.content_digest, v.content_type, v.file_name, v.tombstoned_at,
                s.withdrawn_at AS pin_withdrawn_at, s.redaction_id AS pin_redaction_id
         FROM audit_engagement_feedback f
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version)
            = (f.workspace_id, f.attachment_document_id, f.attachment_document_version)
         LEFT JOIN audit_engagement_document_versions s
           ON (s.workspace_id, s.engagement_id, s.document_id, s.document_version)
            = (f.workspace_id, f.engagement_id, f.attachment_document_id, f.attachment_document_version)
         WHERE f.workspace_id = $1 AND f.engagement_id = $2
           AND f.id = $3 AND f.kind = 'response'
           AND f.attachment_document_id IS NOT NULL",
    )
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(event_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    if attached.pin_withdrawn_at.is_some() {
        let target_ref = format!("{}:v{}", attached.document_id, attached.version);
        return Err(deny_audit_record_access(
            tx,
            &member,
            Some(&engagement.id),
            "document_version",
            &target_ref,
            "withdrawn",
            ErrorCode::AuditRecordWithdrawn,
        )
        .await);
    }
    if let Some((target_kind, target_ref)) =
        parent_selection_withdrawn(&mut tx, &engagement, &feedback_entry.selection).await?
    {
        return Err(deny_audit_record_access(
            tx,
            &member,
            Some(&engagement.id),
            target_kind,
            &target_ref,
            "withdrawn",
            ErrorCode::AuditRecordWithdrawn,
        )
        .await);
    }

    document_versions::serve_engagement_document(
        &state,
        tx,
        member,
        &engagement,
        DownloadableDocument {
            document_id: attached.document_id,
            version: attached.version,
            content_digest: attached.content_digest,
            content_type: attached.content_type,
            file_name: attached.file_name,
            tombstoned_at: attached.tombstoned_at,
            redaction_id: attached.pin_redaction_id,
        },
        query.variant,
    )
    .await
}

/// Where every record of the engagement stands, for the engagement's own page.
pub(super) async fn record_feedback(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    engagement: &AuditEngagement,
) -> Result<RecordFeedback, AppError> {
    let mut entries = store::of_records(tx, member, &engagement.id).await?;
    resolve_attachments(tx, member, engagement, &mut entries).await?;
    let follow_up_states = follow_up_states_for(tx, member, &engagement.id, &entries).await?;
    people::as_seen_by(member.role, &mut entries);
    Ok(RecordFeedback {
        entries,
        follow_up_states,
    })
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
    sqlx::query_as(sqlx::AssertSqlSafe(&query[..]))
        .bind(workspace)
        .bind(engagement)
        .bind(limit)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)
}

#[derive(Default)]
struct TargetColumns<'a> {
    check_id: Option<&'a str>,
    evidence_revision_digest: Option<&'a str>,
    finding_id: Option<&'a str>,
    report_id: Option<&'a str>,
    control_id: Option<i64>,
    manual_evidence_id: Option<i64>,
    manual_control_revision: Option<i32>,
    manual_document_digest: Option<&'a str>,
    policy_id: Option<i64>,
    policy_revision: Option<i32>,
    policy_roster_id: Option<i64>,
    iso27001_soa_version_id: Option<i64>,
    risk_snapshot_id: Option<i64>,
    document_id: Option<i64>,
    document_version: Option<i32>,
    pinned_control_id: Option<i64>,
    pinned_control_revision: Option<i32>,
    risk_id: Option<i64>,
    risk_revision: Option<i32>,
    applicability_statement_id: Option<i64>,
    prowler_control_id: Option<i64>,
    prowler_evidence_id: Option<i64>,
    prowler_control_revision: Option<i32>,
}

impl<'a> TargetColumns<'a> {
    fn from_selection(selection: &'a FeedbackSelection) -> Result<Self, AppError> {
        let mut columns = Self::default();
        match selection {
            FeedbackSelection::Existing(AuditSelection::Check {
                check_id,
                evidence_revision_digest,
            }) => {
                columns.check_id = Some(check_id);
                columns.evidence_revision_digest = Some(evidence_revision_digest);
            }
            FeedbackSelection::Existing(AuditSelection::Report {
                finding_id,
                report_id,
            }) => {
                columns.finding_id = Some(finding_id);
                columns.report_id = Some(report_id);
            }
            FeedbackSelection::Manual(ManualFeedbackTarget::ManualEvidence {
                control_id,
                manual_evidence_id,
                control_revision,
                document_digest,
            }) => {
                columns.control_id = Some(positive_id(control_id)?);
                columns.manual_evidence_id = Some(positive_id(manual_evidence_id)?);
                columns.manual_control_revision = Some(*control_revision);
                columns.manual_document_digest = document_digest.as_deref();
            }
            FeedbackSelection::Policy(PolicyFeedbackTarget::PolicyVersion {
                policy_id,
                revision,
            }) => {
                columns.policy_id = Some(positive_id(policy_id)?);
                columns.policy_revision = Some(*revision);
            }
            FeedbackSelection::Policy(PolicyFeedbackTarget::PolicyRoster { policy_roster_id }) => {
                columns.policy_roster_id = Some(positive_id(policy_roster_id)?);
            }
            FeedbackSelection::Iso27001(Iso27001FeedbackTarget::Iso27001Soa { soa_version_id }) => {
                columns.iso27001_soa_version_id = Some(positive_id(soa_version_id)?);
            }
            FeedbackSelection::Iso27001(Iso27001FeedbackTarget::RiskSnapshot { snapshot_id }) => {
                columns.risk_snapshot_id = Some(positive_id(snapshot_id)?);
            }
            FeedbackSelection::Evidence(EvidenceKindFeedbackTarget::DocumentVersion {
                document_id,
                version,
            }) => {
                columns.document_id = Some(positive_id(document_id)?);
                columns.document_version = Some(*version);
            }
            FeedbackSelection::Evidence(EvidenceKindFeedbackTarget::Control {
                control_id,
                revision,
            }) => {
                columns.pinned_control_id = Some(positive_id(control_id)?);
                columns.pinned_control_revision = Some(*revision);
            }
            FeedbackSelection::Evidence(EvidenceKindFeedbackTarget::Risk { risk_id, revision }) => {
                columns.risk_id = Some(positive_id(risk_id)?);
                columns.risk_revision = Some(*revision);
            }
            FeedbackSelection::Evidence(EvidenceKindFeedbackTarget::ApplicabilityStatement {
                statement_id,
            }) => {
                columns.applicability_statement_id = Some(positive_id(statement_id)?);
            }
            FeedbackSelection::Evidence(EvidenceKindFeedbackTarget::ProwlerEvidence {
                control_id,
                prowler_evidence_id,
                control_revision,
            }) => {
                columns.prowler_control_id = Some(positive_id(control_id)?);
                columns.prowler_evidence_id = Some(positive_id(prowler_evidence_id)?);
                columns.prowler_control_revision = Some(*control_revision);
            }
        }
        Ok(columns)
    }
}
