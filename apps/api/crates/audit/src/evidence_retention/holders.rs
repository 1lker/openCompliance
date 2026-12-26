//! Unified transactional blocker evaluation and per-record retention status endpoint.
//!
//! Evaluates all 7 holder categories for any record (whether expired or not):
//! 1. Control pins, evidence links, and evidence request submissions (`ControlPin`)
//! 2. Open audit engagements (`completed_at IS NULL AND revoked_at IS NULL`) (`OpenEngagement`)
//! 3. Active Trust Center publications (`withdrawn_at IS NULL`) (`TrustCenterPublication`)
//! 4. Active legal holds (`released_at IS NULL`) (`LegalHold`)
//! 5. Active workspace memberships / expected administrator roster entries and
//!    people who work here now (`ActiveMember`)
//! 6. Open remediation tasks referencing a failing connector check (`OpenRemediation`)
//! 7. SOC 2 documents a stored version is the signed copy of (`Soc2SignedCopy`)

use std::collections::HashMap;

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use sqlx::PgConnection;

use super::types::{
    BlockerKind, CanonicalLockKey, ConnectorReceiptRecordRef, EvidenceRetentionClass,
    MAX_RECORD_ID_LEN, PeopleRecordRef, RecordRetentionStatusResponse, RetentionBlocker,
    TextKeyRef, parse_connector_receipt_record_id, parse_document_version_record_id,
    parse_people_record_id,
};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    errors::{database_unavailable, invalid, not_found},
    evidence_documents::readable_sql,
    validation::parse_positive_id,
};

/// Metadata about an existing record in one of the 4 evidence classes.
#[derive(Clone, Debug)]
pub struct RecordMeta {
    pub record_id: String,
    pub label: String,
    pub recorded_at: DateTime<Utc>,
    pub retention_due_at: Option<DateTime<Utc>>,
    pub tombstoned_at: Option<DateTime<Utc>>,
    pub lock_key: CanonicalLockKey,
}

#[derive(sqlx::FromRow)]
struct IdLabelRow {
    id: String,
    label: String,
}

#[derive(sqlx::FromRow)]
struct LegalHoldBlockerRow {
    id: String,
    title: String,
    reason: String,
}

/// The current titles of the documents behind `uploaded_documents` record IDs, by record ID, read
/// from the register at the time of asking. Leaves out a document the member may not open
/// (the rule of `document_access::is_nameable`) and a deleted version: its title could hold a person's name.
pub async fn document_titles(
    connection: &mut PgConnection,
    member: &Member,
    record_ids: impl IntoIterator<Item = &str>,
) -> Result<HashMap<String, String>, sqlx::Error> {
    if !member.reads_uploaded_documents() {
        return Ok(HashMap::new());
    }
    let (documents, versions): (Vec<i64>, Vec<i32>) = record_ids
        .into_iter()
        .filter_map(parse_document_version_record_id)
        .unzip();
    if documents.is_empty() {
        return Ok(HashMap::new());
    }
    let rows: Vec<(String, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT v.document_id::text || ':v' || v.version::text, d.title
         FROM unnest($2::bigint[], $3::integer[]) AS wanted(document_id, version)
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version)
            = ($1, wanted.document_id, wanted.version)
         JOIN evidence_documents d ON (d.workspace_id, d.id) = (v.workspace_id, v.document_id)
         WHERE v.tombstoned_at IS NULL AND {}",
        readable_sql(member, "d.workspace_id", "d.id")
    )))
    .bind(&member.workspace_id)
    .bind(documents)
    .bind(versions)
    .fetch_all(connection)
    .await?;
    Ok(rows.into_iter().collect())
}

/// Evaluates every active holder currently preventing deletion of `(evidence_class, record_id)`
/// within `workspace_id`.
pub async fn evaluate_blockers(
    connection: &mut PgConnection,
    workspace_id: &str,
    evidence_class: EvidenceRetentionClass,
    record_id: &str,
) -> Result<Vec<RetentionBlocker>, sqlx::Error> {
    let mut blockers = Vec::new();

    match evidence_class {
        EvidenceRetentionClass::UploadedDocuments => {
            if let Some((document_id, version)) = parse_document_version_record_id(record_id) {
                let controls: Vec<IdLabelRow> = sqlx::query_as(
                    "SELECT c.id::text AS id,
                            COALESCE(latest.definition->>'title', c.title) AS label
                     FROM program_controls c
                     LEFT JOIN LATERAL (
                         SELECT r.revision, r.definition FROM program_control_revisions r
                         WHERE (r.workspace_id, r.control_id) = (c.workspace_id, c.id)
                         ORDER BY r.revision DESC LIMIT 1
                     ) latest ON TRUE
                     WHERE c.workspace_id = $1 AND (
                         EXISTS (
                             SELECT 1 FROM control_document_pins p
                             WHERE (p.workspace_id, p.control_id, p.document_id, p.document_version)
                                 = (c.workspace_id, c.id, $2, $3)
                               AND p.control_revision = COALESCE(latest.revision, 1) AND p.removed_at IS NULL
                         ) OR EXISTS (
                             SELECT 1 FROM control_evidence_request_submissions s
                             LEFT JOIN control_evidence_request_reviews rev
                               ON (rev.workspace_id, rev.control_id, rev.evidence_request_id, rev.attempt)
                                = (s.workspace_id, s.control_id, s.evidence_request_id, s.attempt)
                             WHERE (s.workspace_id, s.control_id, s.document_id, s.document_version)
                                 = (c.workspace_id, c.id, $2, $3)
                               AND s.control_revision = COALESCE(latest.revision, 1)
                               AND (rev.decision IS NULL OR rev.decision NOT IN ('returned', 'rejected'))
                         )
                     )
                     ORDER BY c.id",
                )
                .bind(workspace_id)
                .bind(document_id)
                .bind(version)
                .fetch_all(&mut *connection)
                .await?;
                for row in controls {
                    blockers.push(RetentionBlocker {
                        kind: BlockerKind::ControlPin,
                        id: row.id,
                        label: row.label,
                        reason: Some("Pinned to a control's current evidence".to_owned()),
                    });
                }

                let engagements: Vec<IdLabelRow> = sqlx::query_as(
                    "SELECT e.id, e.title AS label
                     FROM audit_engagements e
                     WHERE e.workspace_id = $1
                       AND e.completed_at IS NULL
                       AND e.revoked_at IS NULL
                       AND (
                           EXISTS (
                               SELECT 1 FROM audit_engagement_document_versions s
                               WHERE (s.workspace_id, s.engagement_id, s.document_id, s.document_version)
                                   = (e.workspace_id, e.id, $2, $3)
                           ) OR EXISTS (
                               SELECT 1 FROM audit_engagement_changes aec
                               JOIN change_record_evidence_documents ced
                                 ON (ced.workspace_id, ced.change_id) = (aec.workspace_id, aec.change_id)
                               WHERE (aec.workspace_id, aec.engagement_id) = (e.workspace_id, e.id)
                                 AND (ced.document_id, ced.document_version) = ($2, $3)
                           ) OR EXISTS (
                               SELECT 1 FROM audit_engagement_vendors aev
                               JOIN vendor_reviews vr
                                 ON (vr.workspace_id, vr.vendor_id) = (aev.workspace_id, aev.vendor_id)
                               WHERE (aev.workspace_id, aev.engagement_id) = (e.workspace_id, e.id)
                                 AND (
                                     (vr.report_document_id, vr.report_version) = ($2, $3)
                                     OR (vr.questionnaire_document_id, vr.questionnaire_version) = ($2, $3)
                                     OR (vr.certificate_document_id, vr.certificate_version) = ($2, $3)
                                 )
                           ) OR EXISTS (
                               SELECT 1 FROM audit_engagement_incidents aei
                               JOIN incident_documents idoc
                                 ON (idoc.workspace_id, idoc.incident_id) = (aei.workspace_id, aei.incident_id)
                               WHERE (aei.workspace_id, aei.engagement_id) = (e.workspace_id, e.id)
                                 AND idoc.document_id = $2
                           ) OR EXISTS (
                               SELECT 1 FROM audit_engagement_nonconformities aen
                               JOIN nonconformity_effectiveness_reviews ner
                                 ON (ner.workspace_id, ner.nonconformity_id)
                                  = (aen.workspace_id, aen.nonconformity_id)
                               WHERE (aen.workspace_id, aen.engagement_id) = (e.workspace_id, e.id)
                                 AND ner.nonconformity_revision <= aen.nonconformity_revision
                                 AND (ner.evidence_document_id, ner.evidence_document_version) = ($2, $3)
                           ) OR EXISTS (
                               SELECT 1 FROM audit_engagement_feedback f
                               WHERE (f.workspace_id, f.engagement_id, f.attachment_document_id, f.attachment_document_version)
                                   = (e.workspace_id, e.id, $2, $3)
                           ) OR EXISTS (
                               SELECT 1 FROM audit_engagement_request_answers a
                               JOIN audit_engagement_requests q
                                 ON (q.workspace_id, q.id) = (a.workspace_id, a.request_id)
                               WHERE (q.workspace_id, q.engagement_id, a.attachment_document_id, a.attachment_document_version)
                                   = (e.workspace_id, e.id, $2, $3)
                                 AND a.discarded_at IS NULL
                           )
                       )
                     ORDER BY e.id",
                )
                .bind(workspace_id)
                .bind(document_id)
                .bind(version)
                .fetch_all(&mut *connection)
                .await?;
                for row in engagements {
                    blockers.push(RetentionBlocker {
                        kind: BlockerKind::OpenEngagement,
                        id: row.id,
                        label: row.label,
                        reason: Some("Selected in an open audit engagement".to_owned()),
                    });
                }

                let publications: Vec<IdLabelRow> = sqlx::query_as(
                    "SELECT t.id, t.public_title AS label
                     FROM trust_center_documents t
                     WHERE t.workspace_id = $1
                       AND t.document_id = $2
                       AND t.document_version = $3
                       AND t.withdrawn_at IS NULL
                     ORDER BY t.id",
                )
                .bind(workspace_id)
                .bind(document_id)
                .bind(version)
                .fetch_all(&mut *connection)
                .await?;
                for row in publications {
                    blockers.push(RetentionBlocker {
                        kind: BlockerKind::TrustCenterPublication,
                        id: row.id,
                        label: row.label,
                        reason: Some("Published on the active Trust Center".to_owned()),
                    });
                }

                // A private link keeps opening the version it was approved with after a newer
                // one is published.
                let shared: Vec<IdLabelRow> = sqlx::query_as(
                    "SELECT t.id, t.public_title AS label
                     FROM trust_center_documents t
                     WHERE t.workspace_id = $1
                       AND t.withdrawn_at IS NULL
                       AND (t.document_id, t.document_version) IS DISTINCT FROM ($2, $3)
                       AND EXISTS (
                           SELECT 1 FROM trust_center_access_request_documents rd
                           JOIN trust_center_access_requests r
                             ON (r.workspace_id, r.id) = (rd.workspace_id, rd.request_id)
                           WHERE (rd.workspace_id, rd.trust_center_document_id)
                               = (t.workspace_id, t.id)
                             AND (rd.document_id, rd.document_version) = ($2, $3)
                             AND r.status = 'approved'
                             AND r.expires_at > statement_timestamp()
                       )
                     ORDER BY t.id",
                )
                .bind(workspace_id)
                .bind(document_id)
                .bind(version)
                .fetch_all(&mut *connection)
                .await?;
                for row in shared {
                    blockers.push(RetentionBlocker {
                        kind: BlockerKind::TrustCenterPublication,
                        id: row.id,
                        label: row.label,
                        reason: Some("Opened by a private Trust Center link".to_owned()),
                    });
                }

                let signed: Vec<IdLabelRow> = sqlx::query_as(
                    "SELECT DISTINCT ON (signed.document_id) signed.document_id::text AS id,
                            written.title AS label
                     FROM soc2_document_signed_copies signed
                     JOIN soc2_document_revisions written
                       ON (written.workspace_id, written.document_id)
                        = (signed.workspace_id, signed.document_id)
                     WHERE signed.workspace_id = $1
                       AND (signed.evidence_document_id, signed.evidence_document_version) = ($2, $3)
                       AND signed.withdrawn_at IS NULL
                     ORDER BY signed.document_id, written.revision DESC",
                )
                .bind(workspace_id)
                .bind(document_id)
                .bind(version)
                .fetch_all(&mut *connection)
                .await?;
                for row in signed {
                    blockers.push(RetentionBlocker {
                        kind: BlockerKind::Soc2SignedCopy,
                        id: row.id,
                        label: row.label,
                        reason: Some("Signed copy of a SOC 2 document".to_owned()),
                    });
                }
            }
        }
        EvidenceRetentionClass::ConnectorReceipts => {
            if let Some(ConnectorReceiptRecordRef::Check(check_id)) =
                parse_connector_receipt_record_id(record_id)
            {
                let controls: Vec<IdLabelRow> = sqlx::query_as(
                    "SELECT c.id::text AS id,
                            COALESCE(latest.definition->>'title', c.title) AS label
                     FROM program_controls c
                     LEFT JOIN LATERAL (
                         SELECT r.revision, r.definition FROM program_control_revisions r
                         WHERE (r.workspace_id, r.control_id) = (c.workspace_id, c.id)
                         ORDER BY r.revision DESC LIMIT 1
                     ) latest ON TRUE
                     WHERE c.workspace_id = $1 AND EXISTS (
                         SELECT 1 FROM control_evidence_links l
                         WHERE (l.workspace_id, l.control_id, l.check_id)
                             = (c.workspace_id, c.id, $2)
                           AND l.control_revision = COALESCE(latest.revision, 1) AND l.removed_at IS NULL
                     )
                     ORDER BY c.id",
                )
                .bind(workspace_id)
                .bind(check_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in controls {
                    blockers.push(RetentionBlocker {
                        kind: BlockerKind::ControlPin,
                        id: row.id,
                        label: row.label,
                        reason: Some("Linked to a control's current evidence".to_owned()),
                    });
                }

                let engagements: Vec<IdLabelRow> = sqlx::query_as(
                    "SELECT e.id, e.title AS label
                     FROM audit_engagements e
                     WHERE e.workspace_id = $1
                       AND e.completed_at IS NULL
                       AND e.revoked_at IS NULL
                       AND (
                           EXISTS (
                               SELECT 1 FROM audit_engagement_checks c
                               WHERE (c.workspace_id, c.engagement_id, c.check_id)
                                   = (e.workspace_id, e.id, $2)
                           ) OR EXISTS (
                               SELECT 1 FROM audit_engagement_github_samples s
                               WHERE (s.workspace_id, s.engagement_id, s.check_id)
                                   = (e.workspace_id, e.id, $2)
                           ) OR EXISTS (
                               SELECT 1 FROM audit_engagement_github_population p
                               WHERE (p.workspace_id, p.engagement_id, p.check_id)
                                   = (e.workspace_id, e.id, $2)
                           ) OR EXISTS (
                               SELECT 1 FROM audit_engagement_nonconformities aen
                               JOIN nonconformities nc
                                 ON (nc.workspace_id, nc.id) = (aen.workspace_id, aen.nonconformity_id)
                               WHERE (aen.workspace_id, aen.engagement_id) = (e.workspace_id, e.id)
                                 AND nc.check_id = $2
                           ) OR EXISTS (
                               SELECT 1 FROM audit_engagement_applicability_statements aeas
                               JOIN applicability_statement_receipt_links asrl
                                 ON (asrl.workspace_id, asrl.statement_id)
                                  = (aeas.workspace_id, aeas.statement_id)
                               WHERE (aeas.workspace_id, aeas.engagement_id) = (e.workspace_id, e.id)
                                 AND asrl.check_id = $2
                           )
                       )
                     ORDER BY e.id",
                )
                .bind(workspace_id)
                .bind(check_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in engagements {
                    blockers.push(RetentionBlocker {
                        kind: BlockerKind::OpenEngagement,
                        id: row.id,
                        label: row.label,
                        reason: Some("Selected in an open audit engagement".to_owned()),
                    });
                }

                let open_tasks: Vec<IdLabelRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    "SELECT task.id::text AS id,
                            COALESCE(
                                'Remediation: ' || NULLIF(btrim(c.title), ''),
                                'Remediation task #' || task.id::text
                            ) AS label
                     FROM remediation_tasks task
                     LEFT JOIN checks c
                       ON (c.workspace_id, c.id) = (
                           task.workspace_id,
                           COALESCE(task.failure_check_id, task.first_failure_check_id, $2)
                       )
                     WHERE task.workspace_id = $1
                       AND {task_open}
                       AND (
                           task.failure_check_id = $2
                           OR task.first_failure_check_id = $2
                           OR (task.source_kind = 'review_disposition' AND task.source_id = $2)
                       )
                     ORDER BY task.id ASC",
                    task_open = crate::checks::TASK_OPEN,
                )))
                .bind(workspace_id)
                .bind(check_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in open_tasks {
                    blockers.push(RetentionBlocker {
                        kind: BlockerKind::OpenRemediation,
                        id: row.id,
                        label: row.label,
                        reason: Some("Referenced by an open remediation task".to_owned()),
                    });
                }
            }
        }
        EvidenceRetentionClass::PeopleRecords => match parse_people_record_id(record_id) {
            Some(PeopleRecordRef::Member(member_id)) => {
                let active: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                         SELECT 1 FROM workspace_members
                         WHERE workspace_id = $1 AND member_id = $2
                     )",
                )
                .bind(workspace_id)
                .bind(member_id)
                .fetch_one(&mut *connection)
                .await?;
                if active {
                    blockers.push(RetentionBlocker {
                        kind: BlockerKind::ActiveMember,
                        id: member_id.to_owned(),
                        label: "Active workspace member".to_owned(),
                        reason: Some("Member currently belongs to the workspace".to_owned()),
                    });
                }

                let engagements: Vec<IdLabelRow> = sqlx::query_as(
                    "SELECT e.id, e.title AS label
                     FROM audit_engagements e
                     JOIN audit_engagement_reviewers r
                       ON (r.workspace_id, r.engagement_id) = (e.workspace_id, e.id)
                     WHERE e.workspace_id = $1
                       AND e.completed_at IS NULL
                       AND e.revoked_at IS NULL
                       AND r.member_id = $2
                       AND r.removed_at IS NULL
                     ORDER BY e.id",
                )
                .bind(workspace_id)
                .bind(member_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in engagements {
                    blockers.push(RetentionBlocker {
                        kind: BlockerKind::OpenEngagement,
                        id: row.id,
                        label: row.label,
                        reason: Some("Assigned reviewer on an open audit engagement".to_owned()),
                    });
                }
            }
            Some(PeopleRecordRef::GoogleAdmin(user_id)) => {
                let expected: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                         SELECT 1 FROM google_admin_roster
                         WHERE workspace_id = $1 AND user_id = $2 AND decision = 'expected'
                     )",
                )
                .bind(workspace_id)
                .bind(user_id)
                .fetch_one(&mut *connection)
                .await?;
                if expected {
                    blockers.push(expected_administrator(
                        user_id,
                        "Expected Google Workspace administrator",
                    ));
                }
            }
            Some(PeopleRecordRef::OktaAdmin(user_id)) => {
                let expected: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                         SELECT 1 FROM okta_admin_roster
                         WHERE workspace_id = $1 AND user_id = $2 AND decision = 'expected'
                     )",
                )
                .bind(workspace_id)
                .bind(user_id)
                .fetch_one(&mut *connection)
                .await?;
                if expected {
                    blockers.push(expected_administrator(
                        user_id,
                        "Expected Okta administrator",
                    ));
                }
            }
            Some(PeopleRecordRef::EntraAdmin(object_id)) => {
                let expected: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                         SELECT 1 FROM entra_admin_roster
                         WHERE workspace_id = $1 AND object_id = $2 AND decision = 'expected'
                     )",
                )
                .bind(workspace_id)
                .bind(object_id)
                .fetch_one(&mut *connection)
                .await?;
                if expected {
                    blockers.push(expected_administrator(
                        object_id,
                        "Expected Microsoft Entra ID administrator",
                    ));
                }
            }
            Some(PeopleRecordRef::Person(person_id)) => {
                let active: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                         SELECT 1 FROM policy_directory_people
                         WHERE workspace_id = $1 AND id = $2 AND active
                     )",
                )
                .bind(workspace_id)
                .bind(person_id)
                .fetch_one(&mut *connection)
                .await?;
                if active {
                    blockers.push(RetentionBlocker {
                        kind: BlockerKind::ActiveMember,
                        id: person_id.to_string(),
                        label: "Person who works here".to_owned(),
                        reason: Some("Person is recorded in People as working here".to_owned()),
                    });
                }
            }
            Some(
                PeopleRecordRef::HrRoster(_)
                | PeopleRecordRef::AzureDevOpsIdentity(_)
                | PeopleRecordRef::AzureDevOpsPrAuthor { .. }
                | PeopleRecordRef::BitbucketIdentity(_)
                | PeopleRecordRef::GitLabIdentity { .. }
                | PeopleRecordRef::GitLabMrAuthor { .. }
                | PeopleRecordRef::GitLabRetrospectiveApproval { .. }
                | PeopleRecordRef::TrainingSnapshot(_)
                | PeopleRecordRef::PeopleJoinsScreeningImport(_)
                | PeopleRecordRef::PeopleJoinsTrainingImport(_)
                | PeopleRecordRef::VendorContact(_)
                | PeopleRecordRef::AccountAsset(_)
                | PeopleRecordRef::CustomListRecord(_),
            )
            | None => {}
        },
        EvidenceRetentionClass::ActivityLog => {}
    }

    let same_person: Vec<String> = match evidence_class {
        EvidenceRetentionClass::PeopleRecords => {
            sqlx::query_scalar(
                "-- A hold on a member's record also covers their entry in People, also after the
                 -- entry stopped naming the member.
                 SELECT 'member:' || held.member_id
                 FROM policy_directory_people person
                 LEFT JOIN policy_directory_person_departures departure
                   ON (departure.workspace_id, departure.person_id) = (person.workspace_id, person.id)
                 CROSS JOIN LATERAL (VALUES (person.member_id), (departure.closed_member_id),
                                            (departure.account_member_id)) AS held(member_id)
                 WHERE person.workspace_id = $1 AND 'person:' || person.id = $2
                   AND held.member_id IS NOT NULL
                 UNION
                 -- Erasing a member clears their entry, so a hold on the entry covers the member.
                 SELECT 'person:' || person.id
                 FROM policy_directory_people person
                 WHERE person.workspace_id = $1 AND 'member:' || person.member_id = $2
                 UNION
                 -- It also clears their email on the GitLab approvals they recorded.
                 SELECT 'gitlab_retrospective_approval:' || approval.project_id || ':'
                        || approval.merge_request_iid
                 FROM gitlab_retrospective_approvals approval
                 WHERE approval.workspace_id = $1 AND approval.approver_email IS NOT NULL
                   AND 'member:' || approval.approver_member_id = $2",
            )
            .bind(workspace_id)
            .bind(record_id)
            .fetch_all(&mut *connection)
            .await?
        }
        EvidenceRetentionClass::ConnectorReceipts
        | EvidenceRetentionClass::UploadedDocuments
        | EvidenceRetentionClass::ActivityLog => Vec::new(),
    };
    let holds: Vec<LegalHoldBlockerRow> = sqlx::query_as(
        "SELECT id::text AS id, title, reason
         FROM evidence_legal_holds
         WHERE workspace_id = $1
           AND released_at IS NULL
           AND evidence_class = $2
           AND (record_id IS NULL OR record_id = $3 OR record_id = ANY($4))
         ORDER BY evidence_legal_holds.id ASC",
    )
    .bind(workspace_id)
    .bind(evidence_class)
    .bind(record_id)
    .bind(same_person)
    .fetch_all(&mut *connection)
    .await?;
    for row in holds {
        blockers.push(RetentionBlocker {
            kind: BlockerKind::LegalHold,
            id: row.id,
            label: row.title,
            reason: Some(row.reason),
        });
    }

    Ok(blockers)
}

#[derive(sqlx::FromRow)]
struct LookupRow {
    label: String,
    recorded_at: DateTime<Utc>,
    retention_due_at: Option<DateTime<Utc>>,
    tombstoned_at: Option<DateTime<Utc>>,
}

#[derive(sqlx::FromRow)]
struct LookupTextPkRow {
    pk_text: String,
    label: String,
    recorded_at: DateTime<Utc>,
    retention_due_at: Option<DateTime<Utc>>,
    tombstoned_at: Option<DateTime<Utc>>,
}

/// Blocks an administrator account that the roster of its provider still expects.
fn expected_administrator(account_id: &str, label: &str) -> RetentionBlocker {
    RetentionBlocker {
        kind: BlockerKind::ActiveMember,
        id: account_id.to_owned(),
        label: label.to_owned(),
        reason: Some("Account is listed as expected in the administrator roster".to_owned()),
    }
}

#[derive(sqlx::FromRow)]
struct MemberShareRow {
    member_id: String,
    now_ts: DateTime<Utc>,
}

#[derive(sqlx::FromRow)]
struct MemberProfileShareRow {
    display_name: Option<String>,
    contact_email: Option<String>,
    created_at: Option<DateTime<Utc>>,
    deactivated_at: Option<DateTime<Utc>>,
    retention_due_at: Option<DateTime<Utc>>,
    tombstoned_at: Option<DateTime<Utc>>,
    now_ts: DateTime<Utc>,
}

/// Looks up one record in `workspace_id` across the 4 evidence classes. Returns `Ok(None)` when
/// the record does not exist in this workspace (including cross-workspace IDs).
pub async fn lookup_record(
    connection: &mut PgConnection,
    workspace_id: &str,
    evidence_class: EvidenceRetentionClass,
    record_id: &str,
) -> Result<Option<RecordMeta>, sqlx::Error> {
    lookup_record_inner(connection, workspace_id, evidence_class, record_id, false).await
}

/// Looks up one record in `workspace_id` while acquiring `FOR SHARE` row locks on the target
/// table(s) so concurrent retention or DSR tombstoning cannot commit while this transaction
/// attaches a blocker (e.g., record-specific legal hold).
pub async fn lookup_record_for_share(
    connection: &mut PgConnection,
    workspace_id: &str,
    evidence_class: EvidenceRetentionClass,
    record_id: &str,
) -> Result<Option<RecordMeta>, sqlx::Error> {
    lookup_record_inner(connection, workspace_id, evidence_class, record_id, true).await
}

async fn lookup_record_inner(
    connection: &mut PgConnection,
    workspace_id: &str,
    evidence_class: EvidenceRetentionClass,
    record_id: &str,
    for_share: bool,
) -> Result<Option<RecordMeta>, sqlx::Error> {
    if record_id.is_empty()
        || record_id.contains('\0')
        || record_id.chars().count() > MAX_RECORD_ID_LEN
    {
        return Ok(None);
    }

    let found: Option<(LookupRow, CanonicalLockKey)> = match evidence_class {
        EvidenceRetentionClass::ConnectorReceipts => match parse_connector_receipt_record_id(record_id)
        {
            Some(ConnectorReceiptRecordRef::Check(check_id)) => {
                let sql = if for_share {
                    "SELECT title AS label, checked_at AS recorded_at, retention_due_at, tombstoned_at
                     FROM checks
                     WHERE workspace_id = $1 AND id = $2
                     FOR SHARE"
                } else {
                    "SELECT title AS label, checked_at AS recorded_at, retention_due_at, tombstoned_at
                     FROM checks
                     WHERE workspace_id = $1 AND id = $2"
                };
                sqlx::query_as::<_, LookupRow>(sql)
                    .bind(workspace_id)
                    .bind(check_id)
                    .fetch_optional(connection)
                    .await?
                    .map(|row| (row, CanonicalLockKey::Check(check_id.to_owned())))
            }
            None => return Ok(None),
        },
        EvidenceRetentionClass::UploadedDocuments => {
            let Some((document_id, version)) = parse_document_version_record_id(record_id) else {
                return Ok(None);
            };
            let sql = if for_share {
                "SELECT (d.title || ' v' || v.version::text) AS label,
                        v.uploaded_at AS recorded_at,
                        v.retention_due_at,
                        v.tombstoned_at
                 FROM evidence_document_versions v
                 JOIN evidence_documents d
                   ON (d.workspace_id, d.id) = (v.workspace_id, v.document_id)
                 WHERE v.workspace_id = $1 AND v.document_id = $2 AND v.version = $3
                 FOR SHARE OF v"
            } else {
                "SELECT (d.title || ' v' || v.version::text) AS label,
                        v.uploaded_at AS recorded_at,
                        v.retention_due_at,
                        v.tombstoned_at
                 FROM evidence_document_versions v
                 JOIN evidence_documents d
                   ON (d.workspace_id, d.id) = (v.workspace_id, v.document_id)
                 WHERE v.workspace_id = $1 AND v.document_id = $2 AND v.version = $3"
            };
            sqlx::query_as::<_, LookupRow>(sql)
                .bind(workspace_id)
                .bind(document_id)
                .bind(version)
                .fetch_optional(connection)
                .await?
                .map(|row| (row, CanonicalLockKey::DocumentVersion(document_id, version)))
        }
        EvidenceRetentionClass::PeopleRecords => match parse_people_record_id(record_id) {
            Some(PeopleRecordRef::Member(member_id)) if for_share => {
                // PostgreSQL forbids FOR SHARE on the nullable side of FULL JOIN; lock each table
                // independently in deterministic order (PR.0 workspace_members -> PR.1 profiles).
                let active: Option<MemberShareRow> = sqlx::query_as(
                    "SELECT member_id, statement_timestamp() AS now_ts
                     FROM workspace_members
                     WHERE workspace_id = $1 AND member_id = $2
                     FOR SHARE",
                )
                .bind(workspace_id)
                .bind(member_id)
                .fetch_optional(&mut *connection)
                .await?;

                let profile: Option<MemberProfileShareRow> = sqlx::query_as(
                    "SELECT display_name, contact_email, created_at, deactivated_at,
                            retention_due_at, tombstoned_at,
                            statement_timestamp() AS now_ts
                     FROM workspace_member_profiles
                     WHERE workspace_id = $1 AND member_id = $2
                     FOR SHARE",
                )
                .bind(workspace_id)
                .bind(member_id)
                .fetch_optional(&mut *connection)
                .await?;

                match (active, profile) {
                    (None, None) => None,
                    (active, profile) => {
                        let active_id = active.as_ref().map(|row| row.member_id.clone());
                        let fallback_now = profile
                            .as_ref()
                            .map(|row| row.now_ts)
                            .or_else(|| active.as_ref().map(|row| row.now_ts))
                            .unwrap_or_else(Utc::now);
                        let label = profile
                            .as_ref()
                            .and_then(|row| row.display_name.clone())
                            .or_else(|| profile.as_ref().and_then(|row| row.contact_email.clone()))
                            .or(active_id.clone())
                            .unwrap_or_else(|| member_id.to_owned());
                        let recorded_at = profile
                            .as_ref()
                            .and_then(|row| row.deactivated_at.or(row.created_at))
                            .unwrap_or(fallback_now);
                        let retention_due_at = if active_id.is_none() {
                            profile.as_ref().and_then(|row| row.retention_due_at)
                        } else {
                            None
                        };
                        let tombstoned_at = if active_id.is_none() {
                            profile.as_ref().and_then(|row| row.tombstoned_at)
                        } else {
                            None
                        };
                        Some((
                            LookupRow {
                                label,
                                recorded_at,
                                retention_due_at,
                                tombstoned_at,
                            },
                            CanonicalLockKey::MemberProfile(member_id.to_owned()),
                        ))
                    }
                }
            }
            Some(PeopleRecordRef::Member(member_id)) => {
                sqlx::query_as::<_, LookupRow>(
                    "SELECT COALESCE(p.display_name, p.contact_email, m.member_id, p.member_id) AS label,
                            COALESCE(p.deactivated_at, p.created_at, statement_timestamp()) AS recorded_at,
                            CASE WHEN m.member_id IS NULL THEN p.retention_due_at END AS retention_due_at,
                            CASE WHEN m.member_id IS NULL THEN p.tombstoned_at END AS tombstoned_at
                     FROM (SELECT * FROM workspace_members WHERE workspace_id = $1 AND member_id = $2) m
                     FULL JOIN (SELECT * FROM workspace_member_profiles WHERE workspace_id = $1 AND member_id = $2) p
                         USING (member_id)",
                )
                .bind(workspace_id)
                .bind(member_id)
                .fetch_optional(connection)
                .await?
                .map(|row| (row, CanonicalLockKey::MemberProfile(member_id.to_owned())))
            }
            Some(PeopleRecordRef::GoogleAdmin(user_id)) => {
                let sql = if for_share {
                    "SELECT COALESCE(full_name, primary_email, user_id) AS label,
                            read_at AS recorded_at,
                            retention_due_at,
                            NULL::timestamptz AS tombstoned_at
                     FROM google_admin_accounts
                     WHERE workspace_id = $1 AND user_id = $2
                     FOR SHARE"
                } else {
                    "SELECT COALESCE(full_name, primary_email, user_id) AS label,
                            read_at AS recorded_at,
                            retention_due_at,
                            NULL::timestamptz AS tombstoned_at
                     FROM google_admin_accounts
                     WHERE workspace_id = $1 AND user_id = $2"
                };
                sqlx::query_as::<_, LookupRow>(sql)
                    .bind(workspace_id)
                    .bind(user_id)
                    .fetch_optional(connection)
                    .await?
                    .map(|row| (row, CanonicalLockKey::GoogleAdmin(user_id.to_owned())))
            }
            Some(PeopleRecordRef::HrRoster(provider)) => {
                let sql = if for_share {
                    "SELECT ('HR roster (' || provider || ')') AS label,
                            as_of AS recorded_at,
                            retention_due_at,
                            NULL::timestamptz AS tombstoned_at
                     FROM hr_rosters
                     WHERE workspace_id = $1 AND provider = $2
                     FOR SHARE"
                } else {
                    "SELECT ('HR roster (' || provider || ')') AS label,
                            as_of AS recorded_at,
                            retention_due_at,
                            NULL::timestamptz AS tombstoned_at
                     FROM hr_rosters
                     WHERE workspace_id = $1 AND provider = $2"
                };
                sqlx::query_as::<_, LookupRow>(sql)
                    .bind(workspace_id)
                    .bind(provider)
                    .fetch_optional(connection)
                    .await?
                    .map(|row| (row, CanonicalLockKey::HrRoster(provider.to_owned())))
            }
            Some(PeopleRecordRef::AzureDevOpsIdentity(key)) => {
                let lock = if for_share { " FOR SHARE" } else { "" };
                let row: Option<LookupTextPkRow> = match key {
                    TextKeyRef::Exact(identity_key) => {
                        let sql = format!(
                            "SELECT identity_key AS pk_text,
                                    COALESCE(principal_name, mail_address, identity_key) AS label,
                                    last_seen_at AS recorded_at,
                                    retention_due_at,
                                    NULL::timestamptz AS tombstoned_at
                             FROM azure_devops_identities
                             WHERE workspace_id = $1 AND identity_key = $2{lock}"
                        );
                        sqlx::query_as(sqlx::AssertSqlSafe(&sql[..]))
                            .bind(workspace_id)
                            .bind(identity_key)
                            .fetch_optional(connection)
                            .await?
                    }
                    TextKeyRef::Sha256(hex) => {
                        let sql = format!(
                            "SELECT identity_key AS pk_text,
                                    COALESCE(principal_name, mail_address, identity_key) AS label,
                                    last_seen_at AS recorded_at,
                                    retention_due_at,
                                    NULL::timestamptz AS tombstoned_at
                             FROM azure_devops_identities
                             WHERE workspace_id = $1
                               AND encode(sha256(convert_to(identity_key, 'UTF8')), 'hex') = $2
                               AND (char_length('azure_devops_identity:' || identity_key) > 256
                                    OR identity_key LIKE 'sha256:%')
                             ORDER BY identity_key COLLATE \"C\" ASC{lock}"
                        );
                        sqlx::query_as(sqlx::AssertSqlSafe(&sql[..]))
                            .bind(workspace_id)
                            .bind(hex)
                            .fetch_optional(connection)
                            .await?
                    }
                };
                row.map(|row| {
                    (
                        LookupRow {
                            label: row.label,
                            recorded_at: row.recorded_at,
                            retention_due_at: row.retention_due_at,
                            tombstoned_at: row.tombstoned_at,
                        },
                        CanonicalLockKey::AzureDevOpsIdentity(row.pk_text),
                    )
                })
            }
            Some(PeopleRecordRef::AzureDevOpsPrAuthor {
                repository_id,
                pull_request_id,
            }) => {
                let lock = if for_share { " FOR SHARE" } else { "" };
                let row: Option<LookupTextPkRow> = match repository_id {
                    TextKeyRef::Exact(repo_id) => {
                        let sql = format!(
                            "SELECT repository_id AS pk_text,
                                    COALESCE(created_by_unique_name, created_by_id, repository_id || ' #' || pull_request_id::text) AS label,
                                    updated_at AS recorded_at,
                                    retention_due_at,
                                    NULL::timestamptz AS tombstoned_at
                             FROM azure_devops_pr_authors
                             WHERE workspace_id = $1 AND repository_id = $2 AND pull_request_id = $3{lock}"
                        );
                        sqlx::query_as(sqlx::AssertSqlSafe(&sql[..]))
                            .bind(workspace_id)
                            .bind(repo_id)
                            .bind(pull_request_id)
                            .fetch_optional(connection)
                            .await?
                    }
                    TextKeyRef::Sha256(hex) => {
                        let sql = format!(
                            "SELECT repository_id AS pk_text,
                                    COALESCE(created_by_unique_name, created_by_id, repository_id || ' #' || pull_request_id::text) AS label,
                                    updated_at AS recorded_at,
                                    retention_due_at,
                                    NULL::timestamptz AS tombstoned_at
                             FROM azure_devops_pr_authors
                             WHERE workspace_id = $1
                               AND pull_request_id = $3
                               AND encode(sha256(convert_to(repository_id, 'UTF8')), 'hex') = $2
                               AND (char_length('azure_devops_pr_author:' || repository_id || ':' || pull_request_id::text) > 256
                                    OR repository_id LIKE 'sha256:%')
                             ORDER BY repository_id COLLATE \"C\" ASC, pull_request_id ASC{lock}"
                        );
                        sqlx::query_as(sqlx::AssertSqlSafe(&sql[..]))
                            .bind(workspace_id)
                            .bind(hex)
                            .bind(pull_request_id)
                            .fetch_optional(connection)
                            .await?
                    }
                };
                row.map(|row| {
                    (
                        LookupRow {
                            label: row.label,
                            recorded_at: row.recorded_at,
                            retention_due_at: row.retention_due_at,
                            tombstoned_at: row.tombstoned_at,
                        },
                        CanonicalLockKey::AzureDevOpsPrAuthor(row.pk_text, pull_request_id),
                    )
                })
            }
            Some(PeopleRecordRef::BitbucketIdentity(key)) => {
                let lock = if for_share { " FOR SHARE" } else { "" };
                let row: Option<LookupTextPkRow> = match key {
                    TextKeyRef::Exact(user_uuid) => {
                        let sql = format!(
                            "SELECT user_uuid AS pk_text,
                                    COALESCE(display_name, account_id, user_uuid) AS label,
                                    last_seen_at AS recorded_at,
                                    retention_due_at,
                                    NULL::timestamptz AS tombstoned_at
                             FROM bitbucket_workspace_identities
                             WHERE workspace_id = $1 AND user_uuid = $2{lock}"
                        );
                        sqlx::query_as(sqlx::AssertSqlSafe(&sql[..]))
                            .bind(workspace_id)
                            .bind(user_uuid)
                            .fetch_optional(connection)
                            .await?
                    }
                    TextKeyRef::Sha256(hex) => {
                        let sql = format!(
                            "SELECT user_uuid AS pk_text,
                                    COALESCE(display_name, account_id, user_uuid) AS label,
                                    last_seen_at AS recorded_at,
                                    retention_due_at,
                                    NULL::timestamptz AS tombstoned_at
                             FROM bitbucket_workspace_identities
                             WHERE workspace_id = $1
                               AND encode(sha256(convert_to(user_uuid, 'UTF8')), 'hex') = $2
                               AND (char_length('bitbucket_identity:' || user_uuid) > 256
                                    OR user_uuid LIKE 'sha256:%')
                             ORDER BY user_uuid COLLATE \"C\" ASC{lock}"
                        );
                        sqlx::query_as(sqlx::AssertSqlSafe(&sql[..]))
                            .bind(workspace_id)
                            .bind(hex)
                            .fetch_optional(connection)
                            .await?
                    }
                };
                row.map(|row| {
                    (
                        LookupRow {
                            label: row.label,
                            recorded_at: row.recorded_at,
                            retention_due_at: row.retention_due_at,
                            tombstoned_at: row.tombstoned_at,
                        },
                        CanonicalLockKey::BitbucketIdentity(row.pk_text),
                    )
                })
            }
            Some(PeopleRecordRef::GitLabIdentity {
                project_id,
                username_lower,
            }) => {
                let lock = if for_share { " FOR SHARE" } else { "" };
                let row: Option<LookupTextPkRow> = match username_lower {
                    TextKeyRef::Exact(username) => {
                        let sql = format!(
                            "SELECT username_lower AS pk_text,
                                    username AS label,
                                    last_seen_at AS recorded_at,
                                    retention_due_at,
                                    NULL::timestamptz AS tombstoned_at
                             FROM gitlab_project_identities
                             WHERE workspace_id = $1 AND project_id = $2 AND username_lower = $3{lock}"
                        );
                        sqlx::query_as(sqlx::AssertSqlSafe(&sql[..]))
                            .bind(workspace_id)
                            .bind(project_id)
                            .bind(username)
                            .fetch_optional(connection)
                            .await?
                    }
                    TextKeyRef::Sha256(hex) => {
                        let sql = format!(
                            "SELECT username_lower AS pk_text,
                                    username AS label,
                                    last_seen_at AS recorded_at,
                                    retention_due_at,
                                    NULL::timestamptz AS tombstoned_at
                             FROM gitlab_project_identities
                             WHERE workspace_id = $1
                               AND project_id = $2
                               AND encode(sha256(convert_to(username_lower, 'UTF8')), 'hex') = $3
                               AND (char_length('gitlab_identity:' || project_id::text || ':' || username_lower) > 256
                                    OR username_lower LIKE 'sha256:%')
                             ORDER BY project_id ASC, username_lower COLLATE \"C\" ASC{lock}"
                        );
                        sqlx::query_as(sqlx::AssertSqlSafe(&sql[..]))
                            .bind(workspace_id)
                            .bind(project_id)
                            .bind(hex)
                            .fetch_optional(connection)
                            .await?
                    }
                };
                row.map(|row| {
                    (
                        LookupRow {
                            label: row.label,
                            recorded_at: row.recorded_at,
                            retention_due_at: row.retention_due_at,
                            tombstoned_at: row.tombstoned_at,
                        },
                        CanonicalLockKey::GitLabIdentity(project_id, row.pk_text),
                    )
                })
            }
            Some(PeopleRecordRef::GitLabMrAuthor {
                project_id,
                merge_request_iid,
            }) => {
                let lock = if for_share { " FOR SHARE" } else { "" };
                let sql = format!(
                    "SELECT (author_username || ' !' || merge_request_iid::text) AS label,
                            updated_at AS recorded_at,
                            retention_due_at,
                            NULL::timestamptz AS tombstoned_at
                     FROM gitlab_observed_mrs
                     WHERE workspace_id = $1 AND project_id = $2 AND merge_request_iid = $3{lock}"
                );
                sqlx::query_as::<_, LookupRow>(sqlx::AssertSqlSafe(&sql[..]))
                    .bind(workspace_id)
                    .bind(project_id)
                    .bind(merge_request_iid)
                    .fetch_optional(connection)
                    .await?
                    .map(|row| {
                        (
                            row,
                            CanonicalLockKey::GitLabMrAuthor(project_id, merge_request_iid),
                        )
                    })
            }
            Some(PeopleRecordRef::GitLabRetrospectiveApproval {
                project_id,
                merge_request_iid,
            }) => {
                let lock = if for_share { " FOR SHARE" } else { "" };
                let sql = format!(
                    "SELECT (approver_gitlab_username || ' !' || merge_request_iid::text) AS label,
                            approved_at AS recorded_at,
                            retention_due_at,
                            NULL::timestamptz AS tombstoned_at
                     FROM gitlab_retrospective_approvals
                     WHERE workspace_id = $1 AND project_id = $2 AND merge_request_iid = $3{lock}"
                );
                sqlx::query_as::<_, LookupRow>(sqlx::AssertSqlSafe(&sql[..]))
                    .bind(workspace_id)
                    .bind(project_id)
                    .bind(merge_request_iid)
                    .fetch_optional(connection)
                    .await?
                    .map(|row| {
                        (
                            row,
                            CanonicalLockKey::GitLabRetrospectiveApproval(
                                project_id,
                                merge_request_iid,
                            ),
                        )
                    })
            }
            Some(PeopleRecordRef::TrainingSnapshot(provider)) => {
                let lock = if for_share { " FOR SHARE" } else { "" };
                let sql = format!(
                    "SELECT ('Training snapshot (' || provider || ')') AS label,
                            as_of AS recorded_at,
                            retention_due_at,
                            NULL::timestamptz AS tombstoned_at
                     FROM training_completion_snapshots
                     WHERE workspace_id = $1 AND provider = $2{lock}"
                );
                sqlx::query_as::<_, LookupRow>(sqlx::AssertSqlSafe(&sql[..]))
                    .bind(workspace_id)
                    .bind(provider)
                    .fetch_optional(connection)
                    .await?
                    .map(|row| (row, CanonicalLockKey::TrainingSnapshot(provider.to_owned())))
            }
            Some(PeopleRecordRef::PeopleJoinsScreeningImport(import_id)) => {
                let lock = if for_share { " FOR SHARE" } else { "" };
                let sql = format!(
                    "SELECT (source_name || ' #' || id::text) AS label,
                            imported_at AS recorded_at,
                            retention_due_at,
                            NULL::timestamptz AS tombstoned_at
                     FROM people_joins_screening_imports
                     WHERE workspace_id = $1 AND id = $2{lock}"
                );
                sqlx::query_as::<_, LookupRow>(sqlx::AssertSqlSafe(&sql[..]))
                    .bind(workspace_id)
                    .bind(import_id)
                    .fetch_optional(connection)
                    .await?
                    .map(|row| (row, CanonicalLockKey::PeopleJoinsScreeningImport(import_id)))
            }
            Some(PeopleRecordRef::PeopleJoinsTrainingImport(import_id)) => {
                let lock = if for_share { " FOR SHARE" } else { "" };
                let sql = format!(
                    "SELECT (source_name || ' #' || id::text) AS label,
                            imported_at AS recorded_at,
                            retention_due_at,
                            NULL::timestamptz AS tombstoned_at
                     FROM people_joins_training_imports
                     WHERE workspace_id = $1 AND id = $2{lock}"
                );
                sqlx::query_as::<_, LookupRow>(sqlx::AssertSqlSafe(&sql[..]))
                    .bind(workspace_id)
                    .bind(import_id)
                    .fetch_optional(connection)
                    .await?
                    .map(|row| (row, CanonicalLockKey::PeopleJoinsTrainingImport(import_id)))
            }
            Some(PeopleRecordRef::VendorContact(contact_id)) => {
                let lock = if for_share { " FOR SHARE" } else { "" };
                let sql = format!(
                    "SELECT ('Vendor contact #' || id::text) AS label,
                            recorded_at AS recorded_at,
                            retention_due_at,
                            NULL::timestamptz AS tombstoned_at
                     FROM vendor_contacts
                     WHERE workspace_id = $1 AND id = $2{lock}"
                );
                sqlx::query_as::<_, LookupRow>(sqlx::AssertSqlSafe(&sql[..]))
                    .bind(workspace_id)
                    .bind(contact_id)
                    .fetch_optional(connection)
                    .await?
                    .map(|row| (row, CanonicalLockKey::VendorContact(contact_id)))
            }
            Some(PeopleRecordRef::AccountAsset(asset_id)) => {
                let lock = if for_share { " FOR SHARE" } else { "" };
                let sql = format!(
                    "SELECT name AS label,
                            last_seen_at AS recorded_at,
                            retention_due_at,
                            NULL::timestamptz AS tombstoned_at
                     FROM assets
                     WHERE workspace_id = $1 AND id = $2 AND kind = 'account'{lock}"
                );
                sqlx::query_as::<_, LookupRow>(sqlx::AssertSqlSafe(&sql[..]))
                    .bind(workspace_id)
                    .bind(asset_id)
                    .fetch_optional(connection)
                    .await?
                    .map(|row| (row, CanonicalLockKey::AccountAsset(asset_id)))
            }
            Some(PeopleRecordRef::CustomListRecord(id)) => {
                let lock = if for_share { " FOR SHARE" } else { "" };
                let sql = format!(
                    "SELECT COALESCE(name, email, record_key) AS label,
                            read_at AS recorded_at,
                            retention_due_at,
                            NULL::timestamptz AS tombstoned_at
                     FROM custom_list_records
                     WHERE workspace_id = $1 AND id = $2{lock}"
                );
                sqlx::query_as::<_, LookupRow>(sqlx::AssertSqlSafe(&sql[..]))
                    .bind(workspace_id)
                    .bind(id)
                    .fetch_optional(connection)
                    .await?
                    .map(|row| (row, CanonicalLockKey::CustomListRecord(id)))
            }
            Some(PeopleRecordRef::OktaAdmin(user_id)) => {
                let lock = if for_share { " FOR SHARE" } else { "" };
                let sql = format!(
                    "SELECT COALESCE(login, user_id) AS label,
                            read_at AS recorded_at,
                            NULL::timestamptz AS retention_due_at,
                            NULL::timestamptz AS tombstoned_at
                     FROM okta_admin_accounts
                     WHERE workspace_id = $1 AND user_id = $2{lock}"
                );
                sqlx::query_as::<_, LookupRow>(sqlx::AssertSqlSafe(&sql[..]))
                    .bind(workspace_id)
                    .bind(user_id)
                    .fetch_optional(connection)
                    .await?
                    .map(|row| (row, CanonicalLockKey::OktaAdmin(user_id.to_owned())))
            }
            Some(PeopleRecordRef::EntraAdmin(object_id)) => {
                let lock = if for_share { " FOR SHARE" } else { "" };
                let sql = format!(
                    "SELECT COALESCE(display_name, user_principal_name, object_id) AS label,
                            read_at AS recorded_at,
                            NULL::timestamptz AS retention_due_at,
                            NULL::timestamptz AS tombstoned_at
                     FROM entra_admin_accounts
                     WHERE workspace_id = $1 AND object_id = $2{lock}"
                );
                sqlx::query_as::<_, LookupRow>(sqlx::AssertSqlSafe(&sql[..]))
                    .bind(workspace_id)
                    .bind(object_id)
                    .fetch_optional(connection)
                    .await?
                    .map(|row| (row, CanonicalLockKey::EntraAdmin(object_id.to_owned())))
            }
            // A member's own record is `member:<id>`, which erases this entry with the profile.
            Some(PeopleRecordRef::Person(person_id)) => {
                let lock = if for_share { " FOR SHARE OF person" } else { "" };
                let sql = format!(
                    "SELECT person.display_name AS label,
                            COALESCE(person.left_at, person.created_at) AS recorded_at,
                            NULL::timestamptz AS retention_due_at,
                            CASE WHEN NOT person.active AND NOT person.erasure_unfinished
                                  AND person.details_erased_at >= person.left_at
                                 THEN person.details_erased_at END AS tombstoned_at
                     FROM policy_directory_people person
                     WHERE person.workspace_id = $1 AND person.id = $2
                       AND (person.member_id IS NULL OR EXISTS (
                           SELECT 1 FROM workspace_member_profiles profile
                           WHERE (profile.workspace_id, profile.member_id)
                                 = (person.workspace_id, person.member_id)
                             AND profile.tombstoned_at IS NOT NULL
                       )){lock}"
                );
                sqlx::query_as::<_, LookupRow>(sqlx::AssertSqlSafe(&sql[..]))
                    .bind(workspace_id)
                    .bind(person_id)
                    .fetch_optional(connection)
                    .await?
                    .map(|row| (row, CanonicalLockKey::Person(person_id)))
            }
            None => return Ok(None),
        },
        EvidenceRetentionClass::ActivityLog => {
            let Some(event_id) = parse_positive_id(record_id) else {
                return Ok(None);
            };
            let sql = if for_share {
                "SELECT (kind || ' #' || id::text) AS label,
                        occurred_at AS recorded_at,
                        retention_due_at,
                        NULL::timestamptz AS tombstoned_at
                 FROM access_events
                 WHERE workspace_id = $1 AND id = $2
                 FOR SHARE"
            } else {
                "SELECT (kind || ' #' || id::text) AS label,
                        occurred_at AS recorded_at,
                        retention_due_at,
                        NULL::timestamptz AS tombstoned_at
                 FROM access_events
                 WHERE workspace_id = $1 AND id = $2"
            };
            sqlx::query_as::<_, LookupRow>(sql)
                .bind(workspace_id)
                .bind(event_id)
                .fetch_optional(connection)
                .await?
                .map(|row| (row, CanonicalLockKey::ActivityLog(event_id)))
        }
    };

    Ok(found.map(|(row, lock_key)| RecordMeta {
        record_id: record_id.to_owned(),
        label: row.label,
        recorded_at: row.recorded_at,
        retention_due_at: row.retention_due_at,
        tombstoned_at: row.tombstoned_at,
        lock_key,
    }))
}

#[utoipa::path(
    get,
    path = "/api/retention/records/{evidence_class}/{record_id}/status",
    operation_id = "getRecordRetentionStatus",
    params(
        ("evidence_class" = EvidenceRetentionClass, Path, description = "Evidence retention class"),
        ("record_id" = String, Path, description = "Record identifier within the evidence class (`<check_id>` for connector_receipts; `<document_id>:v<version>` for uploaded_documents; `member:<id>`, `google_admin:<uid>`, `hr_roster:<provider>`, `azure_devops_identity:<key>`, `azure_devops_pr_author:<repo>:<pr_id>`, `bitbucket_identity:<uuid>`, `gitlab_identity:<project_id>:<user>`, `gitlab_mr_author:<project_id>:<mr_iid>`, `gitlab_retrospective_approval:<project_id>:<mr_iid>`, `vendor_contact:<id>`, `training_snapshot:<provider>`, `people_joins_screening_import:<id>`, `people_joins_training_import:<id>`, `account_asset:<asset_id>`, `custom_list_record:<record_id>`, `okta_admin:<user_id>`, `entra_admin:<object_id>`, or `person:<person_id>` for people_records — using `:sha256:<64-hex>` for long code-host keys; `<event_id>` for activity_log)")
    ),
    responses(
        (status = 200, description = "Scheduled retention date, tombstone timestamp, and active holders for the record", body = RecordRetentionStatusResponse),
        (status = 400, description = "Invalid evidence class or record identifier", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role cannot read retention status", body = ApiError),
        (status = 404, description = "Record not found in this workspace", body = ApiError),
        (status = 500, description = "Retention status could not be read", body = ApiError)
    )
)]
pub async fn record_status(
    State(state): State<AppState>,
    Path((evidence_class, record_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<RecordRetentionStatusResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let evidence_class = EvidenceRetentionClass::parse(&evidence_class).ok_or_else(invalid)?;
    let trimmed = record_id.trim();
    if trimmed.is_empty()
        || trimmed != record_id
        || trimmed.contains('\0')
        || trimmed.chars().count() > MAX_RECORD_ID_LEN
    {
        return Err(invalid());
    }

    let meta = lookup_record(&mut tx, &member.workspace_id, evidence_class, trimmed)
        .await
        .map_err(database_unavailable)?
        .ok_or_else(not_found)?;
    let blockers = evaluate_blockers(&mut tx, &member.workspace_id, evidence_class, trimmed)
        .await
        .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;

    Ok(Json(RecordRetentionStatusResponse {
        access: member,
        evidence_class,
        record_id: meta.record_id,
        retention_due_at: meta.retention_due_at,
        tombstoned_at: meta.tombstoned_at,
        blockers,
    }))
}
