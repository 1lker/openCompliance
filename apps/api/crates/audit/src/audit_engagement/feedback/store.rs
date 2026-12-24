use std::collections::BTreeMap;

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
    FeedbackSelection, FollowUpTurnState, Iso27001FeedbackTarget, ManualFeedbackTarget,
    PolicyFeedbackTarget,
};
use crate::{
    AppError, ErrorCode,
    access::Member,
    checks::reviewer_guard::deny_audit_record_access,
    errors::{self, conflict, invalid, not_found},
    evidence_documents::require_nameable,
    people::{person_sql, profile_display_name_sql},
    validation::positive_id,
};

/// The columns of a feedback event, without its author by name.
macro_rules! event_columns {
    () => {
        concat!(
            "
    id::text AS id, follow_up_id::text AS follow_up_id, kind, disposition, message,
    source_reference,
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
macro_rules! attachment_column_sql {
    () => {
        "CASE WHEN audit_engagement_feedback.attachment_document_id IS NOT NULL THEN
        (SELECT jsonb_build_object(
            'documentId', d.id::text,
            'version', v.version,
            'title', d.title,
            'fileName', v.file_name,
            'contentType', v.content_type,
            'sizeBytes', v.size_bytes,
            'digest', 'sha256:' || v.content_digest,
            'tombstonedAt', v.tombstoned_at
        )
         FROM evidence_documents d
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id) = (d.workspace_id, d.id)
         WHERE d.workspace_id = audit_engagement_feedback.workspace_id
           AND d.id = audit_engagement_feedback.attachment_document_id
           AND v.version = audit_engagement_feedback.attachment_document_version)
    ELSE NULL::jsonb END AS attachment"
    };
}

/// The columns that name the record an event is about, as `latest_available_dispositions_sql` lists them.
const TARGET_COLUMNS: &str = "check_id, evidence_revision_digest, finding_id, report_id,
    control_id, manual_evidence_id, policy_id, policy_revision, policy_roster_id,
    iso27001_soa_version_id, risk_snapshot_id, document_id, document_version, pinned_control_id,
    pinned_control_revision, risk_id, risk_revision, applicability_statement_id,
    prowler_control_id, prowler_evidence_id, prowler_control_revision";

pub(super) const EVENT_FIELDS: &str = concat!(
    event_columns!(),
    ", ",
    person_sql!(
        "audit_engagement_feedback.workspace_id",
        "audit_engagement_feedback.author_member_id"
    ),
    " AS author, ",
    attachment_column_sql!()
);
/// The handoff keeps its format and names authors by member ID only, while carrying response
/// attachment metadata resolved during packaging.
pub(super) const HANDOFF_EVENT_FIELDS: &str = concat!(
    event_columns!(),
    ", NULL::jsonb AS author, ",
    attachment_column_sql!()
);

/// What every record of the engagement stands at, however long the ledger is: the reviewer's newest
/// disposition on each record and each follow-up nobody resolved, newest first.
pub(super) async fn of_records(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &str,
) -> Result<Vec<AuditFeedbackEvent>, AppError> {
    let query = format!(
        "SELECT {EVENT_FIELDS} FROM audit_engagement_feedback
         WHERE workspace_id = $1 AND engagement_id = $2 AND id IN (
             SELECT latest.id FROM (
                 SELECT DISTINCT ON ({TARGET_COLUMNS}) id
                 FROM audit_engagement_feedback
                 WHERE workspace_id = $1 AND engagement_id = $2 AND kind = 'disposition'
                 ORDER BY {TARGET_COLUMNS}, id DESC
             ) latest
             UNION ALL
             SELECT asked.id FROM audit_engagement_feedback asked
             WHERE asked.workspace_id = $1 AND asked.engagement_id = $2
               AND asked.kind = 'follow_up' AND NOT EXISTS (
                   SELECT 1 FROM audit_engagement_feedback r
                   WHERE (r.workspace_id, r.engagement_id, r.follow_up_id)
                       = (asked.workspace_id, asked.engagement_id, asked.id)
                     AND r.kind = 'resolution'
               )
         )
         ORDER BY audit_engagement_feedback.id DESC"
    );
    sqlx::query_as::<_, AuditFeedbackEvent>(sqlx::AssertSqlSafe(&query[..]))
        .bind(&member.workspace_id)
        .bind(engagement)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)
}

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
    let mut entries = sqlx::query_as::<_, AuditFeedbackEvent>(sqlx::AssertSqlSafe(&query[..]))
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
    sqlx::query_as(sqlx::AssertSqlSafe(&query[..]))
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

pub(super) async fn follow_up_states_for(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &str,
    entries: &[AuditFeedbackEvent],
) -> Result<BTreeMap<String, FollowUpTurnState>, AppError> {
    let mut ids: Vec<i64> = entries
        .iter()
        .filter_map(|entry| {
            if entry.kind == AuditFeedbackKind::FollowUp {
                entry.id.parse::<i64>().ok()
            } else {
                entry
                    .follow_up_id
                    .as_deref()
                    .and_then(|id| id.parse::<i64>().ok())
            }
        })
        .collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT f.id::text,
                CASE
                    WHEN EXISTS (
                        SELECT 1 FROM audit_engagement_feedback r
                        WHERE (r.workspace_id, r.engagement_id, r.follow_up_id)
                            = (f.workspace_id, f.engagement_id, f.id)
                          AND r.kind = 'resolution'
                    ) THEN 'resolved'
                    WHEN EXISTS (
                        SELECT 1 FROM audit_engagement_feedback r
                        WHERE (r.workspace_id, r.engagement_id, r.follow_up_id)
                            = (f.workspace_id, f.engagement_id, f.id)
                          AND r.kind = 'response'
                    ) THEN 'waiting_on_reviewer'
                    ELSE 'waiting_on_operator'
                END AS state
         FROM audit_engagement_feedback f
         WHERE f.workspace_id = $1 AND f.engagement_id = $2
           AND f.kind = 'follow_up' AND f.id = ANY($3::bigint[])",
    )
    .bind(&member.workspace_id)
    .bind(engagement)
    .bind(&ids)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut out = BTreeMap::new();
    for (id, state) in rows {
        let parsed = match state.as_str() {
            "resolved" => FollowUpTurnState::Resolved,
            "waiting_on_reviewer" => FollowUpTurnState::WaitingOnReviewer,
            _ => FollowUpTurnState::WaitingOnOperator,
        };
        out.insert(id, parsed);
    }
    Ok(out)
}

pub(super) async fn has_response(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &str,
    parent: i64,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM audit_engagement_feedback
         WHERE workspace_id = $1 AND engagement_id = $2 AND follow_up_id = $3 AND kind = 'response')",
    )
    .bind(&member.workspace_id)
    .bind(engagement)
    .bind(parent)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Returns `(target_kind, target_ref)` if `selection` is a check receipt, external report, or
/// document version that was withdrawn from `engagement`.
pub(crate) async fn parent_selection_withdrawn(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    selection: &FeedbackSelection,
) -> Result<Option<(&'static str, String)>, AppError> {
    match selection {
        FeedbackSelection::Existing(AuditSelection::Check {
            check_id,
            evidence_revision_digest,
        }) => {
            let withdrawn: Option<bool> = sqlx::query_scalar(
                "SELECT withdrawn_at IS NOT NULL
                 FROM audit_engagement_checks
                 WHERE (workspace_id, engagement_id, check_id, evidence_revision_digest)
                     = ($1, $2, $3, $4)",
            )
            .bind(&engagement.workspace_id)
            .bind(&engagement.id)
            .bind(check_id)
            .bind(evidence_revision_digest)
            .fetch_optional(connection)
            .await
            .map_err(errors::database_unavailable)?;
            Ok(withdrawn
                .unwrap_or(false)
                .then(|| ("check_receipt", check_id.clone())))
        }
        FeedbackSelection::Existing(AuditSelection::Report {
            finding_id,
            report_id,
        }) => {
            let withdrawn: Option<bool> = sqlx::query_scalar(
                "SELECT withdrawn_at IS NOT NULL
                 FROM audit_engagement_reports
                 WHERE (workspace_id, engagement_id, finding_id, report_id) = ($1, $2, $3, $4)",
            )
            .bind(&engagement.workspace_id)
            .bind(&engagement.id)
            .bind(finding_id)
            .bind(report_id)
            .fetch_optional(connection)
            .await
            .map_err(errors::database_unavailable)?;
            Ok(withdrawn
                .unwrap_or(false)
                .then(|| ("external_report", format!("{finding_id}:{report_id}"))))
        }
        FeedbackSelection::Evidence(EvidenceKindFeedbackTarget::DocumentVersion {
            document_id,
            version,
        }) => {
            let Ok(doc_id) = positive_id(document_id) else {
                return Ok(None);
            };
            let policy = document_versions::pinned_policy(
                connection,
                &engagement.workspace_id,
                &engagement.id,
                doc_id,
                *version,
            )
            .await?;
            Ok(policy
                .is_some_and(|p| p.withdrawn_at.is_some())
                .then(|| ("document_version", format!("{document_id}:v{version}"))))
        }
        _ => Ok(None),
    }
}

pub(super) async fn resolve_attachments(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
    entries: &mut [AuditFeedbackEvent],
) -> Result<(), AppError> {
    for entry in entries {
        let Some(att) = entry.attachment.as_mut() else {
            continue;
        };
        let Ok(doc_id) = positive_id(&att.document_id) else {
            continue;
        };
        let policy = document_versions::pinned_policy(
            connection,
            &engagement.workspace_id,
            &engagement.id,
            doc_id,
            att.version,
        )
        .await?;
        let parent_withdrawn = parent_selection_withdrawn(connection, engagement, &entry.selection)
            .await?
            .is_some();
        let withdrawn =
            parent_withdrawn || policy.as_ref().is_some_and(|p| p.withdrawn_at.is_some());
        let redaction_id = policy.and_then(|p| p.redaction_id);
        let resolved = document_versions::resolve_document_metadata(
            connection,
            engagement,
            document_versions::RawDocumentMetadata {
                document_id: doc_id,
                version: att.version,
                title: att.title.clone(),
                file_name: att.file_name.clone(),
                content_type: att.content_type.clone(),
                size_bytes: att.size_bytes,
                digest: att.digest.clone().unwrap_or_default(),
                tombstoned_at: att.tombstoned_at,
            },
            redaction_id,
            withdrawn,
            member.is_reviewer(),
            false,
        )
        .await?;
        att.title = resolved.title;
        att.file_name = resolved.file_name;
        att.content_type = resolved.content_type;
        att.size_bytes = resolved.size_bytes;
        att.digest = resolved.digest;
        att.original_digest = resolved.original_digest;
        att.redacted = resolved.redacted;
        att.redaction_missing = resolved.redaction_missing;
        att.withdrawn = withdrawn;
        if resolved.redacted {
            att.tombstoned_at = None;
        }
    }
    Ok(())
}

pub(super) async fn verify_attachment_document(
    connection: &mut PgConnection,
    member: &Member,
    document_id: i64,
    version: i32,
) -> Result<(), AppError> {
    require_nameable(&mut *connection, member, document_id).await?;
    let tombstoned: Option<Option<chrono::DateTime<chrono::Utc>>> = sqlx::query_scalar(
        "SELECT tombstoned_at FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = $3",
    )
    .bind(&member.workspace_id)
    .bind(document_id)
    .bind(version)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let Some(tombstoned_at) = tombstoned else {
        return Err(not_found());
    };
    if tombstoned_at.is_some() {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }
    Ok(())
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
