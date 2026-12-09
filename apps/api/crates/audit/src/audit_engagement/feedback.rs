use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use super::{
    AuditEngagement, AuditSelection, AuditTarget, EngagementActor, PAGE_SIZE, engagement_in_scope,
    event, selected_check, selected_check_meta, selected_report, selected_report_withdrawal, team,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    check_review_store::Disposition,
    checks::reviewer_guard::deny_audit_record_access,
    errors::{self, conflict, invalid, not_found},
    limits,
    people::{self, NamesPeople, PersonRef, person_sql},
    valid_id,
    validation::{multiline_text, positive_id},
};

/// The columns of a feedback event, without its author by name.
macro_rules! event_columns {
    () => {
        "
    id::text AS id, follow_up_id::text AS follow_up_id, kind, disposition, message,
    author_member_id, author_role, recorded_at,
    (SELECT p.display_name FROM workspace_member_profiles p
     WHERE p.workspace_id = audit_engagement_feedback.workspace_id
       AND p.member_id = audit_engagement_feedback.author_member_id) AS author_display_name,
    CASE WHEN check_id IS NOT NULL THEN
        jsonb_build_object('kind', 'check', 'checkId', check_id, 'evidenceRevisionDigest', evidence_revision_digest)
    WHEN finding_id IS NOT NULL THEN
        jsonb_build_object('kind', 'report', 'findingId', finding_id, 'reportId', report_id)
    WHEN manual_evidence_id IS NOT NULL THEN
        jsonb_build_object('kind','manual_evidence','controlId',control_id::text,'manualEvidenceId',manual_evidence_id::text,
            'controlRevision',manual_control_revision,'documentDigest',manual_document_digest)
    WHEN policy_id IS NOT NULL THEN
        jsonb_build_object('kind', 'policy_version', 'policyId', policy_id::text, 'revision', policy_revision)
    WHEN policy_roster_id IS NOT NULL THEN
        jsonb_build_object('kind', 'policy_roster', 'policyRosterId', policy_roster_id::text)
    WHEN iso27001_soa_version_id IS NOT NULL THEN
        jsonb_build_object('kind', 'iso27001_soa', 'soaVersionId', iso27001_soa_version_id::text)
    ELSE
        jsonb_build_object('kind', 'risk_snapshot', 'snapshotId', risk_snapshot_id::text)
    END AS selection"
    };
}
const EVENT_FIELDS: &str = concat!(
    event_columns!(),
    ", ",
    person_sql!(
        "audit_engagement_feedback.workspace_id",
        "audit_engagement_feedback.author_member_id"
    ),
    " AS author"
);
/// The handoff keeps its format and names authors by member ID only.
const HANDOFF_EVENT_FIELDS: &str = concat!(event_columns!(), ", NULL::jsonb AS author");

#[derive(Clone, Copy, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "audit_feedback_kind", rename_all = "snake_case")]
enum AuditFeedbackKind {
    Disposition,
    FollowUp,
    Response,
    Resolution,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ManualFeedbackTarget {
    #[serde(rename_all = "camelCase")]
    ManualEvidence {
        control_id: String,
        manual_evidence_id: String,
        control_revision: i32,
        document_digest: String,
    },
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Iso27001FeedbackTarget {
    #[serde(rename_all = "camelCase")]
    Iso27001Soa { soa_version_id: String },
    #[serde(rename_all = "camelCase")]
    RiskSnapshot { snapshot_id: String },
}

impl Iso27001FeedbackTarget {
    fn valid(&self) -> bool {
        match self {
            Self::Iso27001Soa { soa_version_id } => positive_id(soa_version_id).is_ok(),
            Self::RiskSnapshot { snapshot_id } => positive_id(snapshot_id).is_ok(),
        }
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum PolicyFeedbackTarget {
    #[serde(rename_all = "camelCase")]
    PolicyVersion { policy_id: String, revision: i32 },
    #[serde(rename_all = "camelCase")]
    PolicyRoster { policy_roster_id: String },
}

impl PolicyFeedbackTarget {
    fn valid(&self) -> bool {
        match self {
            Self::PolicyVersion {
                policy_id,
                revision,
            } => positive_id(policy_id).is_ok() && *revision > 0,
            Self::PolicyRoster { policy_roster_id } => positive_id(policy_roster_id).is_ok(),
        }
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(untagged)]
enum DispositionSelection {
    Existing(AuditSelection),
    Iso27001(Iso27001FeedbackTarget),
    Policy(PolicyFeedbackTarget),
}

impl DispositionSelection {
    fn valid(&self) -> bool {
        match self {
            Self::Existing(selection) => selection.valid(),
            Self::Iso27001(target) => target.valid(),
            Self::Policy(target) => target.valid(),
        }
    }
}

impl From<DispositionSelection> for FeedbackSelection {
    fn from(selection: DispositionSelection) -> Self {
        match selection {
            DispositionSelection::Existing(existing) => Self::Existing(existing),
            DispositionSelection::Iso27001(target) => Self::Iso27001(target),
            DispositionSelection::Policy(target) => Self::Policy(target),
        }
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(untagged)]
enum FeedbackSelection {
    Existing(AuditSelection),
    Manual(ManualFeedbackTarget),
    Iso27001(Iso27001FeedbackTarget),
    Policy(PolicyFeedbackTarget),
}

impl FeedbackSelection {
    fn valid(&self) -> bool {
        match self {
            Self::Existing(selection) => selection.valid(),
            Self::Manual(ManualFeedbackTarget::ManualEvidence {
                control_id,
                manual_evidence_id,
                control_revision,
                document_digest,
            }) => {
                positive_id(control_id).is_ok()
                    && positive_id(manual_evidence_id).is_ok()
                    && *control_revision > 0
                    && crate::check_review::valid_revision(document_digest)
            }
            Self::Iso27001(target) => target.valid(),
            Self::Policy(target) => target.valid(),
        }
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(tag = "action", rename_all = "snake_case")]
enum AuditFeedbackAction {
    Disposition {
        selection: DispositionSelection,
        disposition: Disposition,
        rationale: String,
    },
    FollowUp {
        selection: FeedbackSelection,
        prompt: String,
    },
    Response {
        #[serde(rename = "followUpId")]
        follow_up_id: String,
        note: String,
    },
    Resolution {
        #[serde(rename = "followUpId")]
        follow_up_id: String,
        note: Option<String>,
    },
}

impl AuditFeedbackAction {
    fn required_role(&self) -> Role {
        if matches!(self, Self::Response { .. }) {
            Role::Operator
        } else {
            Role::Reviewer
        }
    }

    fn normalize(&mut self) -> Result<(), AppError> {
        match self {
            Self::Disposition {
                selection,
                rationale,
                ..
            } => {
                if !selection.valid() {
                    return Err(invalid());
                }
                normalize_message(rationale)
            }
            Self::FollowUp {
                selection,
                prompt: rationale,
            } => {
                if !selection.valid() {
                    return Err(invalid());
                }
                normalize_message(rationale)
            }
            Self::Response { follow_up_id, note } => {
                positive_id(follow_up_id)?;
                normalize_message(note)
            }
            Self::Resolution { follow_up_id, note } => {
                positive_id(follow_up_id)?;
                note.as_mut().map_or(Ok(()), normalize_message)
            }
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WriteAuditFeedback {
    #[serde(flatten)]
    binding: EngagementActor,
    /// Reuse this ID when retrying this exact submission.
    request_id: String,
    #[serde(flatten)]
    action: AuditFeedbackAction,
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditFeedbackEvent {
    id: String,
    kind: AuditFeedbackKind,
    #[sqlx(json)]
    selection: FeedbackSelection,
    follow_up_id: Option<String>,
    disposition: Option<Disposition>,
    message: Option<String>,
    author_member_id: String,
    /// Display name of the member who recorded the entry, when their profile has one.
    #[schema(required = true)]
    author_display_name: Option<String>,
    author_role: Role,
    recorded_at: DateTime<Utc>,
    /// The author by display name; left out of the handoff export, which keeps its format.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    author: Option<PersonRef>,
}

impl NamesPeople for AuditFeedbackEvent {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.author.iter_mut().collect()
    }
}

#[derive(Deserialize)]
pub struct AuditFeedbackCursor {
    before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditFeedbackPage {
    access: Member,
    entries: Vec<AuditFeedbackEvent>,
    next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditFeedbackThread {
    #[serde(flatten)]
    page: AuditFeedbackPage,
    follow_up: AuditFeedbackEvent,
    resolved: bool,
}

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

async fn page(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &str,
    before: Option<i64>,
    parent: Option<i64>,
) -> Result<(Vec<AuditFeedbackEvent>, Option<String>), AppError> {
    let query = format!(
        "SELECT {EVENT_FIELDS} FROM audit_engagement_feedback
         WHERE workspace_id = $1 AND engagement_id = $2
           AND ($3::bigint IS NULL OR id < $3) AND ($4::bigint IS NULL OR follow_up_id = $4)
         ORDER BY audit_engagement_feedback.id DESC LIMIT $5"
    );
    let mut entries = sqlx::query_as::<_, AuditFeedbackEvent>(&query)
        .bind(&member.workspace_id)
        .bind(engagement)
        .bind(before)
        .bind(parent)
        .bind(PAGE_SIZE as i64 + 1)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)?;
    let next_before = if entries.len() > PAGE_SIZE {
        entries.truncate(PAGE_SIZE);
        entries.last().map(|entry| entry.id.clone())
    } else {
        None
    };
    Ok((entries, next_before))
}

async fn load_event(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &str,
    id: i64,
) -> Result<AuditFeedbackEvent, AppError> {
    let query = format!(
        "SELECT {EVENT_FIELDS} FROM audit_engagement_feedback
         WHERE workspace_id = $1 AND engagement_id = $2 AND id = $3"
    );
    sqlx::query_as(&query)
        .bind(&member.workspace_id)
        .bind(engagement)
        .bind(id)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)
}

async fn load_follow_up(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &str,
    id: i64,
) -> Result<AuditFeedbackEvent, AppError> {
    let entry = load_event(connection, member, engagement, id).await?;
    if entry.kind != AuditFeedbackKind::FollowUp {
        return Err(not_found());
    }
    Ok(entry)
}

async fn is_resolved(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &str,
    parent: i64,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM audit_engagement_feedback
         WHERE workspace_id = $1 AND engagement_id = $2 AND follow_up_id = $3 AND kind = 'resolution')",
    )
    .bind(&member.workspace_id)
    .bind(engagement)
    .bind(parent)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn open_follow_up(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &str,
    id: &str,
) -> Result<(i64, FeedbackSelection), AppError> {
    let parent = positive_id(id)?;
    let entry = load_follow_up(connection, member, engagement, parent).await?;
    if is_resolved(connection, member, engagement, parent).await? {
        return Err(conflict(ErrorCode::FollowUpResolved));
    }
    Ok((parent, entry.selection))
}

async fn verify_selection(
    mut tx: Transaction<'static, Postgres>,
    member: &Member,
    engagement: &AuditEngagement,
    selection: &FeedbackSelection,
) -> Result<Transaction<'static, Postgres>, AppError> {
    match selection {
        FeedbackSelection::Existing(AuditSelection::Check {
            check_id,
            evidence_revision_digest,
        }) => {
            let meta = selected_check_meta(
                &mut tx,
                member,
                engagement,
                check_id,
                evidence_revision_digest,
            )
            .await?;
            if meta.withdrawn_at.is_some() {
                return Err(deny_audit_record_access(
                    tx,
                    member,
                    Some(&engagement.id),
                    "check_receipt",
                    check_id,
                    "withdrawn",
                    ErrorCode::AuditRecordWithdrawn,
                )
                .await);
            }
            if member.is_reviewer()
                && (engagement.restricts_checks() || meta.redaction_id.is_some())
            {
                let resolved = crate::evidence_retention::redactions::resolve_check_redaction(
                    &mut tx,
                    &member.workspace_id,
                    check_id,
                    evidence_revision_digest,
                    meta.redaction_id,
                )
                .await?;
                if resolved.is_none() {
                    return Err(deny_audit_record_access(
                        tx,
                        member,
                        Some(&engagement.id),
                        "check_receipt",
                        check_id,
                        "unredacted_export_restricted",
                        ErrorCode::UnredactedExportRestricted,
                    )
                    .await);
                }
            }
            selected_check(
                &mut tx,
                member,
                engagement,
                check_id,
                evidence_revision_digest,
            )
            .await?;
        }
        FeedbackSelection::Existing(AuditSelection::Report {
            finding_id,
            report_id,
        }) => {
            let withdrawn =
                selected_report_withdrawal(&mut tx, member, engagement, finding_id, report_id)
                    .await?;
            if withdrawn.withdrawn_at.is_some() {
                let target_ref = format!("{finding_id}:{report_id}");
                return Err(deny_audit_record_access(
                    tx,
                    member,
                    Some(&engagement.id),
                    "external_report",
                    &target_ref,
                    "withdrawn",
                    ErrorCode::AuditRecordWithdrawn,
                )
                .await);
            }
            selected_report(&mut tx, member, engagement, finding_id, report_id).await?;
        }
        FeedbackSelection::Manual(ManualFeedbackTarget::ManualEvidence {
            control_id,
            manual_evidence_id,
            control_revision,
            document_digest,
        }) => {
            let item = super::manual_evidence::ManualEvidenceSelection {
                control_id: control_id.clone(),
                manual_evidence_id: manual_evidence_id.clone(),
            };
            let evidence = super::manual_evidence::selected(&mut tx, engagement, &item).await?;
            if evidence.control_revision != *control_revision
                || evidence.document_digest != *document_digest
            {
                return Err(not_found());
            }
        }
        FeedbackSelection::Iso27001(Iso27001FeedbackTarget::Iso27001Soa { soa_version_id }) => {
            let soa_id = positive_id(soa_version_id)?;
            super::iso27001_soa::verify_selected(&mut tx, engagement, soa_id).await?;
        }
        FeedbackSelection::Iso27001(Iso27001FeedbackTarget::RiskSnapshot { snapshot_id }) => {
            let snap_id = positive_id(snapshot_id)?;
            super::risk_snapshots::verify_selected(&mut tx, engagement, snap_id).await?;
        }
        FeedbackSelection::Policy(PolicyFeedbackTarget::PolicyVersion {
            policy_id,
            revision,
        }) => {
            let policy_id = positive_id(policy_id)?;
            if super::policies::find_selected(&mut tx, engagement, policy_id, *revision)
                .await?
                .is_none()
            {
                return Err(not_found());
            }
        }
        FeedbackSelection::Policy(PolicyFeedbackTarget::PolicyRoster { policy_roster_id }) => {
            let roster_id = positive_id(policy_roster_id)?;
            if !super::policy_rosters::exists(&mut tx, engagement, roster_id).await? {
                return Err(not_found());
            }
        }
    }
    Ok(tx)
}

fn parse_cursor(
    cursor: Result<Query<AuditFeedbackCursor>, QueryRejection>,
) -> Result<Option<i64>, AppError> {
    let Query(cursor) = cursor.map_err(|_| invalid())?;
    cursor.before.as_deref().map(positive_id).transpose()
}

fn normalize_message(message: &mut String) -> Result<(), AppError> {
    *message = multiline_text(message, limits::TEXT_MAX, ErrorCode::InvalidRequest)?;
    Ok(())
}
