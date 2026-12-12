use axum::extract::{Query, rejection::QueryRejection};
use sqlx::{PgConnection, Postgres, Transaction};

use super::super::{
    AuditEngagement, AuditSelection, PAGE_SIZE, applicability_statement, controls,
    document_versions, iso27001_soa, manual_evidence, policies, policy_rosters, prowler,
    risk_snapshots, risks, selected_check, selected_check_meta, selected_report,
    selected_report_withdrawal,
};
use super::types::{
    AuditFeedbackCursor, AuditFeedbackEvent, AuditFeedbackKind, EvidenceKindFeedbackTarget,
    FeedbackSelection, Iso27001FeedbackTarget, ManualFeedbackTarget, PolicyFeedbackTarget,
};
use crate::{
    AppError, ErrorCode,
    access::Member,
    checks::reviewer_guard::deny_audit_record_access,
    errors::{self, conflict, invalid, not_found},
    people::{person_sql, profile_display_name_sql},
    validation::positive_id,
};

/// The columns of a feedback event, without its author by name.
macro_rules! event_columns {
    () => {
        concat!(
            "
    id::text AS id, follow_up_id::text AS follow_up_id, kind, disposition, message,
    author_member_id, author_role, recorded_at,
    (SELECT ",
            profile_display_name_sql!("p"),
            " FROM workspace_member_profiles p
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
    WHEN risk_snapshot_id IS NOT NULL THEN
        jsonb_build_object('kind', 'risk_snapshot', 'snapshotId', risk_snapshot_id::text)
    WHEN document_id IS NOT NULL THEN
        jsonb_build_object('kind', 'document_version', 'documentId', document_id::text, 'version', document_version)
    WHEN pinned_control_id IS NOT NULL THEN
        jsonb_build_object('kind', 'control', 'controlId', pinned_control_id::text, 'revision', pinned_control_revision)
    WHEN risk_id IS NOT NULL THEN
        jsonb_build_object('kind', 'risk', 'riskId', risk_id::text, 'revision', risk_revision)
    WHEN applicability_statement_id IS NOT NULL THEN
        jsonb_build_object('kind', 'applicability_statement', 'statementId', applicability_statement_id::text)
    ELSE
        jsonb_build_object(
            'kind', 'prowler_evidence',
            'controlId', prowler_control_id::text,
            'prowlerEvidenceId', prowler_evidence_id::text,
            'controlRevision', prowler_control_revision
        )
    END AS selection"
        )
    };
}
pub(super) const EVENT_FIELDS: &str = concat!(
    event_columns!(),
    ", ",
    person_sql!(
        "audit_engagement_feedback.workspace_id",
        "audit_engagement_feedback.author_member_id"
    ),
    " AS author"
);
/// The handoff keeps its format and names authors by member ID only.
pub(super) const HANDOFF_EVENT_FIELDS: &str = concat!(event_columns!(), ", NULL::jsonb AS author");

pub(super) async fn page(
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

pub(super) async fn load_event(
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

pub(super) async fn load_follow_up(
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

pub(super) async fn is_resolved(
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

pub(super) async fn open_follow_up(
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

pub(super) async fn verify_selection(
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
            let item = manual_evidence::ManualEvidenceSelection {
                control_id: control_id.clone(),
                manual_evidence_id: manual_evidence_id.clone(),
            };
            let evidence = manual_evidence::selected(&mut tx, engagement, &item).await?;
            if evidence.control_revision != *control_revision
                || evidence.document_digest != *document_digest
            {
                return Err(not_found());
            }
        }
        FeedbackSelection::Iso27001(Iso27001FeedbackTarget::Iso27001Soa { soa_version_id }) => {
            let soa_id = positive_id(soa_version_id)?;
            iso27001_soa::verify_selected(&mut tx, engagement, soa_id).await?;
        }
        FeedbackSelection::Iso27001(Iso27001FeedbackTarget::RiskSnapshot { snapshot_id }) => {
            let snap_id = positive_id(snapshot_id)?;
            risk_snapshots::verify_selected(&mut tx, engagement, snap_id).await?;
        }
        FeedbackSelection::Policy(PolicyFeedbackTarget::PolicyVersion {
            policy_id,
            revision,
        }) => {
            let policy_id = positive_id(policy_id)?;
            if policies::find_selected(&mut tx, engagement, policy_id, *revision)
                .await?
                .is_none()
            {
                return Err(not_found());
            }
        }
        FeedbackSelection::Policy(PolicyFeedbackTarget::PolicyRoster { policy_roster_id }) => {
            let roster_id = positive_id(policy_roster_id)?;
            if !policy_rosters::exists(&mut tx, engagement, roster_id).await? {
                return Err(not_found());
            }
        }
        FeedbackSelection::Evidence(EvidenceKindFeedbackTarget::DocumentVersion {
            document_id,
            version,
        }) => {
            let doc_id = positive_id(document_id)?;
            tx = document_versions::verify_selected_for_feedback(
                tx, member, engagement, doc_id, *version,
            )
            .await?;
        }
        FeedbackSelection::Evidence(EvidenceKindFeedbackTarget::Control {
            control_id,
            revision,
        }) => {
            let control_id = positive_id(control_id)?;
            controls::verify_selected(&mut tx, engagement, control_id, *revision).await?;
        }
        FeedbackSelection::Evidence(EvidenceKindFeedbackTarget::Risk { risk_id, revision }) => {
            let risk_id = positive_id(risk_id)?;
            risks::verify_selected(&mut tx, engagement, risk_id, *revision).await?;
        }
        FeedbackSelection::Evidence(EvidenceKindFeedbackTarget::ApplicabilityStatement {
            statement_id,
        }) => {
            let statement_id = positive_id(statement_id)?;
            applicability_statement::verify_selected(&mut tx, engagement, statement_id).await?;
        }
        FeedbackSelection::Evidence(EvidenceKindFeedbackTarget::ProwlerEvidence {
            control_id,
            prowler_evidence_id,
            control_revision,
        }) => {
            let control_id = positive_id(control_id)?;
            let prowler_id = positive_id(prowler_evidence_id)?;
            prowler::verify_selected(
                &mut tx,
                engagement,
                control_id,
                prowler_id,
                *control_revision,
            )
            .await?;
        }
    }
    Ok(tx)
}

pub(super) fn parse_cursor(
    cursor: Result<Query<AuditFeedbackCursor>, QueryRejection>,
) -> Result<Option<i64>, AppError> {
    let Query(cursor) = cursor.map_err(|_| invalid())?;
    cursor.before.as_deref().map(positive_id).transpose()
}
