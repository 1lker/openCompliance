//! Retention preview, transactional deletion-to-tombstone engine (shared by scheduled/manual
//! retention runs and DSR erasure), post-commit safe `EvidenceStore` blob unlinking, and
//! cursor-paginated tombstone listing.

use std::collections::{BTreeMap, BTreeSet};

use axum::{
    Json,
    extract::{
        Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::{FromRow, PgConnection, PgPool};

use super::{
    activity::{
        EVENT_RETENTION_RUN_COMPLETED, LifecycleEvent, TARGET_RETENTION_RUN, record_lifecycle_event,
    },
    holders::evaluate_blockers,
    rules::RunRow,
    types::{
        DEFAULT_PREVIEW_LIMIT, DeletionTrigger, EvidenceRetentionClass, MAX_PREVIEW_LIMIT,
        PAGE_SIZE, PeopleRecordRef, RetentionHeldItem, RetentionPreviewItem, RetentionPreviewQuery,
        RetentionPreviewResponse, RetentionRunResponse, RetentionRunSummary, RetentionTombstone,
        RetentionTombstonePage, RunRetentionRequest, TombstoneQuery, bind_actor,
        canonical_sha256_prefixed, parse_document_version_record_id, parse_people_record_id,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    canonical_json::canonical_sha256_prefixed as core_canonical_sha256_prefixed,
    errors::{conflict, database_unavailable, invalid, not_found},
    evidence_store::EvidenceStore,
    limits::TEXT_MAX,
    people::{PersonRef, person_sql},
    validation::{optional_text, parse_positive_id, positive_id},
};

#[derive(Clone, Debug)]
struct DueCandidate {
    evidence_class: EvidenceRetentionClass,
    record_id: String,
    label: String,
    recorded_at: DateTime<Utc>,
    retention_due_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct CandidateSqlRow {
    record_id: String,
    label: String,
    recorded_at: DateTime<Utc>,
    retention_due_at: DateTime<Utc>,
}

#[derive(FromRow)]
pub(crate) struct TombstoneRow {
    pub id: String,
    pub evidence_class: EvidenceRetentionClass,
    pub record_id: String,
    pub original_digest: String,
    pub recorded_at: DateTime<Utc>,
    pub retention_due_at: Option<DateTime<Utc>>,
    pub deleted_at: DateTime<Utc>,
    #[sqlx(json)]
    pub deleted_by: PersonRef,
    #[sqlx(try_from = "String")]
    pub deletion_trigger: DeletionTrigger,
    pub deletion_reason: String,
    pub dsr_request_id: Option<String>,
}

impl From<TombstoneRow> for RetentionTombstone {
    fn from(row: TombstoneRow) -> Self {
        Self {
            id: row.id,
            evidence_class: row.evidence_class,
            record_id: row.record_id,
            original_digest: row.original_digest,
            recorded_at: row.recorded_at,
            retention_due_at: row.retention_due_at,
            deleted_at: row.deleted_at,
            deleted_by: row.deleted_by,
            deletion_trigger: row.deletion_trigger,
            deletion_reason: row.deletion_reason,
            dsr_request_id: row.dsr_request_id,
        }
    }
}

use super::types::RetentionBlocker;

fn class_order_rank(class: EvidenceRetentionClass) -> u8 {
    match class {
        EvidenceRetentionClass::ConnectorReceipts => 0,
        EvidenceRetentionClass::UploadedDocuments => 1,
        EvidenceRetentionClass::PeopleRecords => 2,
        EvidenceRetentionClass::ActivityLog => 3,
    }
}

pub(crate) fn ordered_classes(classes: &[EvidenceRetentionClass]) -> Vec<EvidenceRetentionClass> {
    let mut ordered: Vec<EvidenceRetentionClass> = classes.to_vec();
    ordered.sort_by_key(|class| class_order_rank(*class));
    ordered.dedup();
    ordered
}

/// Level 2 shared lock (`L2(S)`): serializes legal hold placement against retention/DSR deletions
/// without blocking concurrent `place_hold` calls or triggering false `retention_run_in_progress`.
pub(crate) async fn lock_lifecycle_shared(
    connection: &mut PgConnection,
    workspace_id: &str,
    class: EvidenceRetentionClass,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock_shared(
             hashtextextended('evidence-retention-lifecycle:' || $1 || ':' || $2, 0)
         )",
    )
    .bind(workspace_id)
    .bind(class.as_str())
    .execute(connection)
    .await?;
    Ok(())
}

/// Level 2 exclusive lock (`L2(X)`): acquired in deterministic `EvidenceRetentionClass::ALL` order
/// before retention or DSR erasure begins scanning/deleting records.
pub(crate) async fn lock_lifecycle_exclusive(
    connection: &mut PgConnection,
    workspace_id: &str,
    classes: &[EvidenceRetentionClass],
) -> Result<(), sqlx::Error> {
    for class in ordered_classes(classes) {
        sqlx::query(
            "SELECT pg_advisory_xact_lock(
                 hashtextextended('evidence-retention-lifecycle:' || $1 || ':' || $2, 0)
             )",
        )
        .bind(workspace_id)
        .bind(class.as_str())
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

/// Level 3 shared rule lock (`L3(S, c)`): serializes candidate selection and deletion against
/// `PUT /api/retention/rules/{class}` in phased `EvidenceRetentionClass::ALL` order.
pub(crate) async fn lock_rule_shared(
    connection: &mut PgConnection,
    workspace_id: &str,
    classes: &[EvidenceRetentionClass],
) -> Result<(), sqlx::Error> {
    for class in ordered_classes(classes) {
        sqlx::query(
            "SELECT pg_advisory_xact_lock_shared(
                 hashtextextended('evidence-retention-rule:' || $1 || ':' || $2, 0)
             )",
        )
        .bind(workspace_id)
        .bind(class.as_str())
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

/// Parameters for deleting one record to a digest tombstone inside an active transaction.
pub struct DeleteRecordParams<'a> {
    pub workspace_id: &'a str,
    pub evidence_class: EvidenceRetentionClass,
    pub record_id: &'a str,
    pub actor_member_id: &'a str,
    pub trigger: DeletionTrigger,
    pub reason: &'a str,
    pub dsr_request_id: Option<i64>,
    /// When `true`, re-verify `retention_due_at IS NOT NULL AND retention_due_at <= statement_timestamp()`
    /// under the `FOR UPDATE` row lock (used by scheduled and manual retention runs).
    pub verify_due: bool,
    /// When `true`, re-evaluate active blockers under the `FOR UPDATE` row lock before deleting.
    pub check_blockers: bool,
}

/// Result of deleting one record inside a transaction, carrying candidate `EvidenceStore` digests
/// to safely unlink after the transaction commits.
#[derive(Debug)]
pub struct DeletedRecordOutcome {
    pub tombstone: RetentionTombstone,
    pub candidate_digests: Vec<String>,
}

/// Outcome of attempting to tombstone one record under a `FOR UPDATE` row lock.
#[derive(Debug)]
pub enum DeleteRecordOutcome {
    Deleted(Box<DeletedRecordOutcome>),
    AlreadyTombstoned,
    NoLongerDue,
    Held(Vec<RetentionBlocker>),
}

/// Parameters for executing a workspace retention run inside a transaction.
pub struct ExecuteRunParams<'a> {
    pub workspace_id: &'a str,
    pub actor_member_id: &'a str,
    pub trigger: DeletionTrigger,
    pub evidence_class: Option<EvidenceRetentionClass>,
    pub reason: Option<&'a str>,
}

/// Result of a retention run inside a transaction before post-commit blob cleanup.
pub struct RunTxOutcome {
    /// Recorded run summary, or `None` for scheduled no-op runs (`deleted == 0 && held == 0`).
    pub run: Option<RetentionRunSummary>,
    pub deleted_count: i32,
    pub held_count: i32,
    pub tombstones: Vec<RetentionTombstone>,
    pub candidate_digests: Vec<String>,
}

async fn due_candidates(
    connection: &mut PgConnection,
    workspace_id: &str,
    filter_class: Option<EvidenceRetentionClass>,
) -> Result<Vec<DueCandidate>, sqlx::Error> {
    let classes: &[EvidenceRetentionClass] = match filter_class.as_ref() {
        Some(class) => std::slice::from_ref(class),
        None => &EvidenceRetentionClass::ALL,
    };
    let mut out = Vec::new();
    for &class in classes {
        match class {
            EvidenceRetentionClass::ConnectorReceipts => {
                let rows: Vec<CandidateSqlRow> = sqlx::query_as(
                    "SELECT id AS record_id, title AS label, checked_at AS recorded_at, retention_due_at
                     FROM checks
                     WHERE workspace_id = $1
                       AND tombstoned_at IS NULL
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     ORDER BY retention_due_at ASC, id ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in rows {
                    out.push(DueCandidate {
                        evidence_class: class,
                        record_id: row.record_id,
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                    });
                }
            }
            EvidenceRetentionClass::UploadedDocuments => {
                let rows: Vec<CandidateSqlRow> = sqlx::query_as(
                    "SELECT (v.document_id::text || ':v' || v.version::text) AS record_id,
                            (d.title || ' v' || v.version::text) AS label,
                            v.uploaded_at AS recorded_at,
                            v.retention_due_at
                     FROM evidence_document_versions v
                     JOIN evidence_documents d
                       ON (d.workspace_id, d.id) = (v.workspace_id, v.document_id)
                     WHERE v.workspace_id = $1
                       AND v.tombstoned_at IS NULL
                       AND v.retention_due_at IS NOT NULL
                       AND v.retention_due_at <= statement_timestamp()
                     ORDER BY v.retention_due_at ASC, v.document_id ASC, v.version ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in rows {
                    out.push(DueCandidate {
                        evidence_class: class,
                        record_id: row.record_id,
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                    });
                }
            }
            EvidenceRetentionClass::PeopleRecords => {
                let profiles: Vec<CandidateSqlRow> = sqlx::query_as(
                    "SELECT ('member:' || member_id) AS record_id,
                            COALESCE(display_name, member_id) AS label,
                            deactivated_at AS recorded_at,
                            retention_due_at
                     FROM workspace_member_profiles
                     WHERE workspace_id = $1
                       AND deactivated_at IS NOT NULL
                       AND tombstoned_at IS NULL
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     ORDER BY retention_due_at ASC, member_id ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                let google_admins: Vec<CandidateSqlRow> = sqlx::query_as(
                    "SELECT ('google_admin:' || user_id) AS record_id,
                            COALESCE(full_name, primary_email, user_id) AS label,
                            read_at AS recorded_at,
                            retention_due_at
                     FROM google_admin_accounts
                     WHERE workspace_id = $1
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     ORDER BY retention_due_at ASC, user_id ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                let rosters: Vec<CandidateSqlRow> = sqlx::query_as(
                    "SELECT ('hr_roster:' || provider) AS record_id,
                            ('HR roster (' || provider || ')') AS label,
                            as_of AS recorded_at,
                            retention_due_at
                     FROM hr_rosters
                     WHERE workspace_id = $1
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     ORDER BY retention_due_at ASC, provider ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in profiles.into_iter().chain(google_admins).chain(rosters) {
                    out.push(DueCandidate {
                        evidence_class: class,
                        record_id: row.record_id,
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                    });
                }
            }
            EvidenceRetentionClass::ActivityLog => {
                let rows: Vec<CandidateSqlRow> = sqlx::query_as(
                    "SELECT id::text AS record_id,
                            (kind || ' #' || id::text) AS label,
                            occurred_at AS recorded_at,
                            retention_due_at
                     FROM access_events
                     WHERE workspace_id = $1
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     ORDER BY retention_due_at ASC, id ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in rows {
                    out.push(DueCandidate {
                        evidence_class: class,
                        record_id: row.record_id,
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                    });
                }
            }
        }
    }
    out.sort_by(|a, b| {
        a.retention_due_at
            .cmp(&b.retention_due_at)
            .then_with(|| a.evidence_class.cmp(&b.evidence_class))
            .then_with(|| a.record_id.cmp(&b.record_id))
    });
    Ok(out)
}

#[derive(FromRow)]
struct CheckHashRow {
    id: String,
    title: String,
    description: String,
    repository: String,
    checked_at: DateTime<Utc>,
    status: String,
    rule: String,
    retention_due_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct DocVersionHashRow {
    content_digest: String,
    uploaded_at: DateTime<Utc>,
    retention_due_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct MemberProfileHashRow {
    display_name: Option<String>,
    contact_email: Option<String>,
    created_at: Option<DateTime<Utc>>,
    deactivated_at: Option<DateTime<Utc>>,
    retention_due_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct GoogleAdminHashRow {
    primary_email: Option<String>,
    full_name: Option<String>,
    read_at: DateTime<Utc>,
    retention_due_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct HrRosterHashRow {
    as_of: DateTime<Utc>,
    complete: bool,
    roster: Value,
    retention_due_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct ActivityHashRow {
    occurred_at: DateTime<Utc>,
    kind: String,
    member_id: String,
    retention_due_at: Option<DateTime<Utc>>,
}

/// Computes the deterministic `'sha256:<64-hex>'` original digest, `recorded_at`, and
/// `retention_due_at` for an existing non-tombstoned record. Reusable by retention preview,
/// retention deletion, and DSR erasure (for both tombstones and retained-item records).
pub async fn compute_original_digest(
    connection: &mut PgConnection,
    workspace_id: &str,
    evidence_class: EvidenceRetentionClass,
    record_id: &str,
) -> Result<Option<(String, DateTime<Utc>, Option<DateTime<Utc>>)>, sqlx::Error> {
    match evidence_class {
        EvidenceRetentionClass::ConnectorReceipts => {
            let Some(check) = sqlx::query_as::<_, CheckHashRow>(
                "SELECT id, title, description, repository, checked_at,
                        status::text AS status, rule, retention_due_at
                 FROM checks
                 WHERE workspace_id = $1 AND id = $2 AND tombstoned_at IS NULL",
            )
            .bind(workspace_id)
            .bind(record_id)
            .fetch_optional(&mut *connection)
            .await?
            else {
                return Ok(None);
            };

            let receipt_digest: Option<String> = sqlx::query_scalar(
                "SELECT COALESCE(
                     (SELECT evidence_revision_digest FROM review_dispositions
                      WHERE workspace_id = $1 AND check_id = $2
                      ORDER BY revision_number DESC LIMIT 1),
                     (SELECT evidence_revision_digest FROM review_evidence_receipts
                      WHERE workspace_id = $1 AND check_id = $2
                      ORDER BY evidence_revision_digest DESC LIMIT 1)
                 )",
            )
            .bind(workspace_id)
            .bind(record_id)
            .fetch_one(&mut *connection)
            .await?;

            if let Some(digest) = receipt_digest {
                return Ok(Some((digest, check.checked_at, check.retention_due_at)));
            }

            let capture_digest: Option<String> = sqlx::query_scalar(
                "SELECT artifact_digest FROM github_change_captures
                 WHERE workspace_id = $1 AND check_id = $2
                   AND artifact_digest IS NOT NULL AND tombstoned_at IS NULL",
            )
            .bind(workspace_id)
            .bind(record_id)
            .fetch_optional(&mut *connection)
            .await?
            .flatten();

            if let Some(hex) = capture_digest {
                return Ok(Some((
                    format!("sha256:{hex}"),
                    check.checked_at,
                    check.retention_due_at,
                )));
            }

            let observations: Value = sqlx::query_scalar(
                "SELECT COALESCE(
                     jsonb_agg(
                         jsonb_build_object(
                             'id', id,
                             'label', label,
                             'detail', detail,
                             'recordedAt', recorded_at,
                             'source', source
                         )
                         ORDER BY recorded_at, id
                     ),
                     '[]'::jsonb
                 )
                 FROM observations
                 WHERE workspace_id = $1 AND check_id = $2",
            )
            .bind(workspace_id)
            .bind(record_id)
            .fetch_one(&mut *connection)
            .await?;

            let digest = canonical_sha256_prefixed(&json!({
                "workspaceId": workspace_id,
                "id": check.id,
                "title": check.title,
                "description": check.description,
                "repository": check.repository,
                "checkedAt": check.checked_at,
                "status": check.status,
                "rule": check.rule,
                "observations": observations,
            }));
            Ok(Some((digest, check.checked_at, check.retention_due_at)))
        }
        EvidenceRetentionClass::UploadedDocuments => {
            let Some((document_id, version)) = parse_document_version_record_id(record_id) else {
                return Ok(None);
            };
            let Some(row) = sqlx::query_as::<_, DocVersionHashRow>(
                "SELECT content_digest, uploaded_at, retention_due_at
                 FROM evidence_document_versions
                 WHERE workspace_id = $1 AND document_id = $2 AND version = $3
                   AND tombstoned_at IS NULL",
            )
            .bind(workspace_id)
            .bind(document_id)
            .bind(version)
            .fetch_optional(connection)
            .await?
            else {
                return Ok(None);
            };
            Ok(Some((
                format!("sha256:{}", row.content_digest),
                row.uploaded_at,
                row.retention_due_at,
            )))
        }
        EvidenceRetentionClass::PeopleRecords => match parse_people_record_id(record_id) {
            Some(PeopleRecordRef::Member(member_id)) => {
                let Some(row) = sqlx::query_as::<_, MemberProfileHashRow>(
                    "SELECT p.display_name,
                            p.contact_email,
                            p.created_at,
                            CASE WHEN m.member_id IS NULL THEN p.deactivated_at END
                                AS deactivated_at,
                            CASE WHEN m.member_id IS NULL THEN p.retention_due_at END
                                AS retention_due_at
                     FROM (
                         SELECT * FROM workspace_members
                         WHERE workspace_id = $1 AND member_id = $2
                     ) m
                     FULL JOIN (
                         SELECT * FROM workspace_member_profiles
                         WHERE workspace_id = $1 AND member_id = $2
                     ) p USING (member_id)
                     WHERE m.member_id IS NOT NULL
                        OR (p.member_id IS NOT NULL AND p.tombstoned_at IS NULL)",
                )
                .bind(workspace_id)
                .bind(member_id)
                .fetch_optional(&mut *connection)
                .await?
                else {
                    return Ok(None);
                };
                let recorded_at = match row.deactivated_at.or(row.created_at) {
                    Some(ts) => ts,
                    None => {
                        sqlx::query_scalar::<_, DateTime<Utc>>("SELECT statement_timestamp()")
                            .fetch_one(connection)
                            .await?
                    }
                };
                let digest = canonical_sha256_prefixed(&json!({
                    "workspaceId": workspace_id,
                    "memberId": member_id,
                    "displayName": row.display_name,
                    "contactEmail": row.contact_email,
                    "createdAt": row.created_at,
                    "deactivatedAt": row.deactivated_at,
                }));
                Ok(Some((digest, recorded_at, row.retention_due_at)))
            }
            Some(PeopleRecordRef::GoogleAdmin(user_id)) => {
                let Some(row) = sqlx::query_as::<_, GoogleAdminHashRow>(
                    "SELECT primary_email, full_name, read_at, retention_due_at
                     FROM google_admin_accounts
                     WHERE workspace_id = $1 AND user_id = $2",
                )
                .bind(workspace_id)
                .bind(user_id)
                .fetch_optional(connection)
                .await?
                else {
                    return Ok(None);
                };
                let digest = canonical_sha256_prefixed(&json!({
                    "workspaceId": workspace_id,
                    "userId": user_id,
                    "primaryEmail": row.primary_email,
                    "fullName": row.full_name,
                    "readAt": row.read_at,
                }));
                Ok(Some((digest, row.read_at, row.retention_due_at)))
            }
            Some(PeopleRecordRef::HrRoster(provider)) => {
                let Some(row) = sqlx::query_as::<_, HrRosterHashRow>(
                    "SELECT as_of, complete, roster, retention_due_at
                     FROM hr_rosters
                     WHERE workspace_id = $1 AND provider = $2",
                )
                .bind(workspace_id)
                .bind(provider)
                .fetch_optional(connection)
                .await?
                else {
                    return Ok(None);
                };
                let digest = canonical_sha256_prefixed(&json!({
                    "workspaceId": workspace_id,
                    "provider": provider,
                    "asOf": row.as_of,
                    "complete": row.complete,
                    "roster": row.roster,
                }));
                Ok(Some((digest, row.as_of, row.retention_due_at)))
            }
            None => Ok(None),
        },
        EvidenceRetentionClass::ActivityLog => {
            let Some(event_id) = parse_positive_id(record_id) else {
                return Ok(None);
            };
            let Some(row) = sqlx::query_as::<_, ActivityHashRow>(
                "SELECT occurred_at, kind, member_id, retention_due_at
                 FROM access_events
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace_id)
            .bind(event_id)
            .fetch_optional(connection)
            .await?
            else {
                return Ok(None);
            };
            let digest = canonical_sha256_prefixed(&json!({
                "workspaceId": workspace_id,
                "id": event_id,
                "occurredAt": row.occurred_at,
                "kind": row.kind,
                "memberId": row.member_id,
            }));
            Ok(Some((digest, row.occurred_at, row.retention_due_at)))
        }
    }
}

async fn insert_tombstone(
    connection: &mut PgConnection,
    params: &DeleteRecordParams<'_>,
    original_digest: &str,
    recorded_at: DateTime<Utc>,
    retention_due_at: Option<DateTime<Utc>>,
) -> Result<RetentionTombstone, sqlx::Error> {
    let row: TombstoneRow = sqlx::query_as(concat!(
        "INSERT INTO evidence_retention_tombstones (
             workspace_id, evidence_class, record_id, original_digest,
             recorded_at, retention_due_at, deleted_by_member_id,
             deletion_trigger, deletion_reason, dsr_request_id
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING id::text AS id, evidence_class, record_id, original_digest,
                   recorded_at, retention_due_at, deleted_at, ",
        person_sql!(
            "evidence_retention_tombstones.workspace_id",
            "evidence_retention_tombstones.deleted_by_member_id"
        ),
        " AS deleted_by, deletion_trigger, deletion_reason,
                   dsr_request_id::text AS dsr_request_id"
    ))
    .bind(params.workspace_id)
    .bind(params.evidence_class)
    .bind(params.record_id)
    .bind(original_digest)
    .bind(recorded_at)
    .bind(retention_due_at)
    .bind(params.actor_member_id)
    .bind(params.trigger.as_str())
    .bind(params.reason)
    .bind(params.dsr_request_id)
    .fetch_one(connection)
    .await?;
    Ok(row.into())
}

#[derive(FromRow)]
struct LockStateRow {
    tombstoned_at: Option<DateTime<Utc>>,
    retention_due_at: Option<DateTime<Utc>>,
    now_ts: DateTime<Utc>,
}

#[derive(FromRow)]
struct DueOnlyLockRow {
    retention_due_at: Option<DateTime<Utc>>,
    now_ts: DateTime<Utc>,
}

#[derive(FromRow)]
struct DocVersionLockRow {
    content_digest: String,
    uploaded_at: DateTime<Utc>,
    retention_due_at: Option<DateTime<Utc>>,
    tombstoned_at: Option<DateTime<Utc>>,
    now_ts: DateTime<Utc>,
}

#[derive(FromRow)]
struct MemberRequestRow {
    actor_member_id: String,
    request_id: String,
    request: Value,
}

/// Shared transactional deletion path used by BOTH retention runs and DSR erasure.
///
/// Locks the target row `FOR UPDATE`, re-verifies tombstone state, due date (when `verify_due` is
/// set), and active blockers (when `check_blockers` is set) **under the row lock**, then writes an
/// immutable digest tombstone, removes/scrubs stored payloads and personal fields, and returns any
/// `EvidenceStore` object digests that should be safely unlinked post-commit via
/// [`cleanup_unreferenced_blobs`].
pub async fn delete_record_to_tombstone(
    tx: &mut PgConnection,
    params: DeleteRecordParams<'_>,
) -> Result<DeleteRecordOutcome, AppError> {
    let mut candidate_digests = Vec::new();

    match params.evidence_class {
        EvidenceRetentionClass::ConnectorReceipts => {
            let Some(row) = sqlx::query_as::<_, LockStateRow>(
                "SELECT tombstoned_at, retention_due_at, statement_timestamp() AS now_ts
                 FROM checks
                 WHERE workspace_id = $1 AND id = $2
                 FOR UPDATE",
            )
            .bind(params.workspace_id)
            .bind(params.record_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(database_unavailable)?
            else {
                return Err(not_found());
            };
            if row.tombstoned_at.is_some() {
                return Ok(DeleteRecordOutcome::AlreadyTombstoned);
            }
            if params.verify_due
                && row
                    .retention_due_at
                    .is_none_or(|due| due > row.now_ts)
            {
                return Ok(DeleteRecordOutcome::NoLongerDue);
            }
            if params.check_blockers {
                let blockers = evaluate_blockers(
                    tx,
                    params.workspace_id,
                    params.evidence_class,
                    params.record_id,
                )
                .await
                .map_err(database_unavailable)?;
                if !blockers.is_empty() {
                    return Ok(DeleteRecordOutcome::Held(blockers));
                }
            }

            let Some((original_digest, recorded_at, retention_due_at)) = compute_original_digest(
                tx,
                params.workspace_id,
                params.evidence_class,
                params.record_id,
            )
            .await
            .map_err(database_unavailable)?
            else {
                return Err(not_found());
            };

            let tombstone =
                insert_tombstone(tx, &params, &original_digest, recorded_at, retention_due_at)
                    .await
                    .map_err(database_unavailable)?;

            sqlx::query("DELETE FROM observations WHERE workspace_id = $1 AND check_id = $2")
                .bind(params.workspace_id)
                .bind(params.record_id)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;

            sqlx::query(
                "DELETE FROM connector_check_records WHERE workspace_id = $1 AND check_id = $2",
            )
            .bind(params.workspace_id)
            .bind(params.record_id)
            .execute(&mut *tx)
            .await
            .map_err(database_unavailable)?;

            sqlx::query(
                "DELETE FROM custom_rule_results WHERE workspace_id = $1 AND check_id = $2",
            )
            .bind(params.workspace_id)
            .bind(params.record_id)
            .execute(&mut *tx)
            .await
            .map_err(database_unavailable)?;

            sqlx::query("DELETE FROM check_draft_events WHERE workspace_id = $1 AND check_id = $2")
                .bind(params.workspace_id)
                .bind(params.record_id)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;

            sqlx::query("DELETE FROM check_drafts WHERE workspace_id = $1 AND check_id = $2")
                .bind(params.workspace_id)
                .bind(params.record_id)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;

            let capture_digest: Option<Option<String>> = sqlx::query_scalar(
                "SELECT artifact_digest FROM github_change_captures
                 WHERE workspace_id = $1 AND check_id = $2
                 FOR UPDATE",
            )
            .bind(params.workspace_id)
            .bind(params.record_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(database_unavailable)?;

            if let Some(maybe_digest) = capture_digest {
                if let Some(digest) = maybe_digest {
                    candidate_digests.push(digest);
                }
                let in_population: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                         SELECT 1 FROM audit_engagement_github_population
                         WHERE workspace_id = $1 AND check_id = $2
                     )",
                )
                .bind(params.workspace_id)
                .bind(params.record_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(database_unavailable)?;

                if in_population {
                    sqlx::query(
                        "UPDATE github_change_captures
                         SET record = '{}'::jsonb,
                             artifact_digest = NULL,
                             tombstoned_at = statement_timestamp()
                         WHERE workspace_id = $1 AND check_id = $2",
                    )
                    .bind(params.workspace_id)
                    .bind(params.record_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(database_unavailable)?;
                } else {
                    sqlx::query(
                        "DELETE FROM github_change_captures
                         WHERE workspace_id = $1 AND check_id = $2",
                    )
                    .bind(params.workspace_id)
                    .bind(params.record_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(database_unavailable)?;
                }
            }

            sqlx::query(
                "UPDATE review_evidence_receipts
                 SET evidence = jsonb_build_object(
                         'tombstoned', true,
                         'originalDigest', evidence_revision_digest
                     ),
                     capture_digest = NULL,
                     tombstoned_at = statement_timestamp()
                 WHERE workspace_id = $1 AND check_id = $2 AND tombstoned_at IS NULL",
            )
            .bind(params.workspace_id)
            .bind(params.record_id)
            .execute(&mut *tx)
            .await
            .map_err(database_unavailable)?;

            sqlx::query(
                "UPDATE evidence_redactions r
                 SET redacted_payload = jsonb_build_object(
                         'tombstoned', true,
                         'originalDigest', r.original_digest,
                         'redactedDigest', r.redacted_digest
                     ),
                     tombstoned_at = statement_timestamp()
                 WHERE r.workspace_id = $1
                   AND r.target_kind = 'check_receipt'
                   AND r.check_id = $2
                   AND r.tombstoned_at IS NULL
                   AND NOT EXISTS (
                       SELECT 1 FROM audit_engagement_checks c
                       JOIN audit_engagements e
                         ON (e.workspace_id, e.id) = (c.workspace_id, c.engagement_id)
                       WHERE c.workspace_id = r.workspace_id
                         AND c.redaction_id = r.id
                         AND e.completed_at IS NULL
                         AND e.revoked_at IS NULL
                   )",
            )
            .bind(params.workspace_id)
            .bind(params.record_id)
            .execute(&mut *tx)
            .await
            .map_err(database_unavailable)?;

            sqlx::query(
                "UPDATE checks
                 SET tombstoned_at = statement_timestamp(),
                     description = '[Deleted under retention]',
                     repository = '[deleted]'
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(params.workspace_id)
            .bind(params.record_id)
            .execute(&mut *tx)
            .await
            .map_err(database_unavailable)?;

            Ok(DeleteRecordOutcome::Deleted(Box::new(DeletedRecordOutcome {
                tombstone,
                candidate_digests,
            })))
        }
        EvidenceRetentionClass::UploadedDocuments => {
            let Some((document_id, version)) = parse_document_version_record_id(params.record_id)
            else {
                return Err(not_found());
            };
            let Some(row) = sqlx::query_as::<_, DocVersionLockRow>(
                "SELECT content_digest, uploaded_at, retention_due_at, tombstoned_at,
                        statement_timestamp() AS now_ts
                 FROM evidence_document_versions
                 WHERE workspace_id = $1 AND document_id = $2 AND version = $3
                 FOR UPDATE",
            )
            .bind(params.workspace_id)
            .bind(document_id)
            .bind(version)
            .fetch_optional(&mut *tx)
            .await
            .map_err(database_unavailable)?
            else {
                return Err(not_found());
            };
            if row.tombstoned_at.is_some() {
                return Ok(DeleteRecordOutcome::AlreadyTombstoned);
            }
            if params.verify_due
                && row
                    .retention_due_at
                    .is_none_or(|due| due > row.now_ts)
            {
                return Ok(DeleteRecordOutcome::NoLongerDue);
            }
            if params.check_blockers {
                let blockers = evaluate_blockers(
                    tx,
                    params.workspace_id,
                    params.evidence_class,
                    params.record_id,
                )
                .await
                .map_err(database_unavailable)?;
                if !blockers.is_empty() {
                    return Ok(DeleteRecordOutcome::Held(blockers));
                }
            }

            let original_digest = format!("sha256:{}", row.content_digest);
            candidate_digests.push(row.content_digest);

            let tombstone = insert_tombstone(
                tx,
                &params,
                &original_digest,
                row.uploaded_at,
                row.retention_due_at,
            )
            .await
            .map_err(database_unavailable)?;

            sqlx::query(
                "UPDATE evidence_document_versions
                 SET tombstoned_at = statement_timestamp(),
                     file_name = '[deleted]'
                 WHERE workspace_id = $1 AND document_id = $2 AND version = $3",
            )
            .bind(params.workspace_id)
            .bind(document_id)
            .bind(version)
            .execute(&mut *tx)
            .await
            .map_err(database_unavailable)?;

            let redacted_digests: Vec<Option<String>> = sqlx::query_scalar(
                "UPDATE evidence_redactions r
                 SET tombstoned_at = statement_timestamp(),
                     redacted_file_name = '[deleted]'
                 WHERE r.workspace_id = $1
                   AND r.target_kind = 'document_version'
                   AND r.document_id = $2
                   AND r.document_version = $3
                   AND r.tombstoned_at IS NULL
                   AND NOT EXISTS (
                       SELECT 1 FROM audit_engagement_document_versions s
                       JOIN audit_engagements e
                         ON (e.workspace_id, e.id) = (s.workspace_id, s.engagement_id)
                       WHERE s.workspace_id = r.workspace_id
                         AND s.redaction_id = r.id
                         AND e.completed_at IS NULL
                         AND e.revoked_at IS NULL
                   )
                 RETURNING r.redacted_content_digest",
            )
            .bind(params.workspace_id)
            .bind(document_id)
            .bind(version)
            .fetch_all(&mut *tx)
            .await
            .map_err(database_unavailable)?;

            for digest in redacted_digests.into_iter().flatten() {
                candidate_digests.push(digest);
            }

            Ok(DeleteRecordOutcome::Deleted(Box::new(DeletedRecordOutcome {
                tombstone,
                candidate_digests,
            })))
        }
        EvidenceRetentionClass::PeopleRecords => match parse_people_record_id(params.record_id) {
            Some(PeopleRecordRef::Member(member_id)) => {
                let Some(row) = sqlx::query_as::<_, LockStateRow>(
                    "SELECT tombstoned_at, retention_due_at, statement_timestamp() AS now_ts
                     FROM workspace_member_profiles
                     WHERE workspace_id = $1 AND member_id = $2
                     FOR UPDATE",
                )
                .bind(params.workspace_id)
                .bind(member_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(database_unavailable)?
                else {
                    return Err(not_found());
                };
                if row.tombstoned_at.is_some() {
                    return Ok(DeleteRecordOutcome::AlreadyTombstoned);
                }
                if params.verify_due
                    && row
                        .retention_due_at
                        .is_none_or(|due| due > row.now_ts)
                {
                    return Ok(DeleteRecordOutcome::NoLongerDue);
                }
                if params.check_blockers {
                    let blockers = evaluate_blockers(
                        tx,
                        params.workspace_id,
                        params.evidence_class,
                        params.record_id,
                    )
                    .await
                    .map_err(database_unavailable)?;
                    if !blockers.is_empty() {
                        return Ok(DeleteRecordOutcome::Held(blockers));
                    }
                }

                let Some((original_digest, recorded_at, retention_due_at)) =
                    compute_original_digest(
                        tx,
                        params.workspace_id,
                        params.evidence_class,
                        params.record_id,
                    )
                    .await
                    .map_err(database_unavailable)?
                else {
                    return Err(not_found());
                };

                let tombstone =
                    insert_tombstone(tx, &params, &original_digest, recorded_at, retention_due_at)
                        .await
                        .map_err(database_unavailable)?;

                sqlx::query(
                    "UPDATE workspace_member_profiles
                     SET display_name = NULL,
                         contact_email = NULL,
                         tombstoned_at = statement_timestamp()
                     WHERE workspace_id = $1 AND member_id = $2",
                )
                .bind(params.workspace_id)
                .bind(member_id)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;

                let member_requests: Vec<MemberRequestRow> = sqlx::query_as(
                    "SELECT actor_member_id, request_id, request
                     FROM workspace_member_requests
                     WHERE workspace_id = $1 AND request->>'member_id' = $2
                     FOR UPDATE",
                )
                .bind(params.workspace_id)
                .bind(member_id)
                .fetch_all(&mut *tx)
                .await
                .map_err(database_unavailable)?;

                for req_row in member_requests {
                    if req_row.request.get("redacted").and_then(Value::as_bool) == Some(true) {
                        continue;
                    }
                    let request_digest = core_canonical_sha256_prefixed(&req_row.request);
                    sqlx::query(
                        "UPDATE workspace_member_requests
                         SET request = jsonb_build_object(
                             'action', request->>'action',
                             'member_id', request->>'member_id',
                             'redacted', true,
                             'request_digest', $4::text
                         )
                         WHERE workspace_id = $1
                           AND actor_member_id = $2
                           AND request_id = $3",
                    )
                    .bind(params.workspace_id)
                    .bind(&req_row.actor_member_id)
                    .bind(&req_row.request_id)
                    .bind(&request_digest)
                    .execute(&mut *tx)
                    .await
                    .map_err(database_unavailable)?;
                }

                Ok(DeleteRecordOutcome::Deleted(Box::new(DeletedRecordOutcome {
                    tombstone,
                    candidate_digests,
                })))
            }
            Some(PeopleRecordRef::GoogleAdmin(user_id)) => {
                let Some(row) = sqlx::query_as::<_, DueOnlyLockRow>(
                    "SELECT retention_due_at, statement_timestamp() AS now_ts
                     FROM google_admin_accounts
                     WHERE workspace_id = $1 AND user_id = $2
                     FOR UPDATE",
                )
                .bind(params.workspace_id)
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(database_unavailable)?
                else {
                    return Err(not_found());
                };
                if params.verify_due
                    && row
                        .retention_due_at
                        .is_none_or(|due| due > row.now_ts)
                {
                    return Ok(DeleteRecordOutcome::NoLongerDue);
                }
                if params.check_blockers {
                    let blockers = evaluate_blockers(
                        tx,
                        params.workspace_id,
                        params.evidence_class,
                        params.record_id,
                    )
                    .await
                    .map_err(database_unavailable)?;
                    if !blockers.is_empty() {
                        return Ok(DeleteRecordOutcome::Held(blockers));
                    }
                }

                let Some((original_digest, recorded_at, retention_due_at)) =
                    compute_original_digest(
                        tx,
                        params.workspace_id,
                        params.evidence_class,
                        params.record_id,
                    )
                    .await
                    .map_err(database_unavailable)?
                else {
                    return Err(not_found());
                };

                let tombstone =
                    insert_tombstone(tx, &params, &original_digest, recorded_at, retention_due_at)
                        .await
                        .map_err(database_unavailable)?;

                sqlx::query(
                    "DELETE FROM google_admin_accounts WHERE workspace_id = $1 AND user_id = $2",
                )
                .bind(params.workspace_id)
                .bind(user_id)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;

                Ok(DeleteRecordOutcome::Deleted(Box::new(DeletedRecordOutcome {
                    tombstone,
                    candidate_digests,
                })))
            }
            Some(PeopleRecordRef::HrRoster(provider)) => {
                let Some(row) = sqlx::query_as::<_, DueOnlyLockRow>(
                    "SELECT retention_due_at, statement_timestamp() AS now_ts
                     FROM hr_rosters
                     WHERE workspace_id = $1 AND provider = $2
                     FOR UPDATE",
                )
                .bind(params.workspace_id)
                .bind(provider)
                .fetch_optional(&mut *tx)
                .await
                .map_err(database_unavailable)?
                else {
                    return Err(not_found());
                };
                if params.verify_due
                    && row
                        .retention_due_at
                        .is_none_or(|due| due > row.now_ts)
                {
                    return Ok(DeleteRecordOutcome::NoLongerDue);
                }
                if params.check_blockers {
                    let blockers = evaluate_blockers(
                        tx,
                        params.workspace_id,
                        params.evidence_class,
                        params.record_id,
                    )
                    .await
                    .map_err(database_unavailable)?;
                    if !blockers.is_empty() {
                        return Ok(DeleteRecordOutcome::Held(blockers));
                    }
                }

                let Some((original_digest, recorded_at, retention_due_at)) =
                    compute_original_digest(
                        tx,
                        params.workspace_id,
                        params.evidence_class,
                        params.record_id,
                    )
                    .await
                    .map_err(database_unavailable)?
                else {
                    return Err(not_found());
                };

                let tombstone =
                    insert_tombstone(tx, &params, &original_digest, recorded_at, retention_due_at)
                        .await
                        .map_err(database_unavailable)?;

                sqlx::query("DELETE FROM hr_rosters WHERE workspace_id = $1 AND provider = $2")
                    .bind(params.workspace_id)
                    .bind(provider)
                    .execute(&mut *tx)
                    .await
                    .map_err(database_unavailable)?;

                Ok(DeleteRecordOutcome::Deleted(Box::new(DeletedRecordOutcome {
                    tombstone,
                    candidate_digests,
                })))
            }
            None => Err(not_found()),
        },
        EvidenceRetentionClass::ActivityLog => {
            let Some(event_id) = parse_positive_id(params.record_id) else {
                return Err(not_found());
            };
            let Some(row) = sqlx::query_as::<_, DueOnlyLockRow>(
                "SELECT retention_due_at, statement_timestamp() AS now_ts
                 FROM access_events
                 WHERE workspace_id = $1 AND id = $2
                 FOR UPDATE",
            )
            .bind(params.workspace_id)
            .bind(event_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(database_unavailable)?
            else {
                return Err(not_found());
            };
            if params.verify_due
                && row
                    .retention_due_at
                    .is_none_or(|due| due > row.now_ts)
            {
                return Ok(DeleteRecordOutcome::NoLongerDue);
            }
            if params.check_blockers {
                let blockers = evaluate_blockers(
                    tx,
                    params.workspace_id,
                    params.evidence_class,
                    params.record_id,
                )
                .await
                .map_err(database_unavailable)?;
                if !blockers.is_empty() {
                    return Ok(DeleteRecordOutcome::Held(blockers));
                }
            }

            let Some((original_digest, recorded_at, retention_due_at)) = compute_original_digest(
                tx,
                params.workspace_id,
                params.evidence_class,
                params.record_id,
            )
            .await
            .map_err(database_unavailable)?
            else {
                return Err(not_found());
            };

            let tombstone =
                insert_tombstone(tx, &params, &original_digest, recorded_at, retention_due_at)
                    .await
                    .map_err(database_unavailable)?;

            let lifecycle_event_id: Option<i64> = sqlx::query_scalar(
                "DELETE FROM access_events
                 WHERE workspace_id = $1 AND id = $2
                 RETURNING lifecycle_event_id",
            )
            .bind(params.workspace_id)
            .bind(event_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(database_unavailable)?
            .flatten();

            if let Some(detail_id) = lifecycle_event_id {
                sqlx::query(
                    "DELETE FROM evidence_lifecycle_event_details
                     WHERE workspace_id = $1 AND id = $2",
                )
                .bind(params.workspace_id)
                .bind(detail_id)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;
            }

            Ok(DeleteRecordOutcome::Deleted(Box::new(DeletedRecordOutcome {
                tombstone,
                candidate_digests,
            })))
        }
    }
}

/// Post-commit, advisory-locked `EvidenceStore` blob unlinking across all 5 active reference
/// tables (`evidence_document_versions`, `evidence_redactions`, `external_finding_report_files`,
/// `github_change_captures`, `prowler_scan_imports`).
///
/// Must ONLY be called AFTER the SQL transaction marking rows tombstoned has committed.
pub async fn cleanup_unreferenced_blobs(
    pool: &PgPool,
    store: Option<&EvidenceStore>,
    candidate_digests: &[String],
) {
    let Some(store) = store else {
        return;
    };
    let unique: BTreeSet<&str> = candidate_digests.iter().map(String::as_str).collect();
    for digest in unique {
        let Ok(mut tx) = pool.begin().await else {
            tracing::error!("Evidence object references could not be checked after retention");
            continue;
        };
        if sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended('evidence-object:' || $1, 0))",
        )
        .bind(digest)
        .execute(&mut *tx)
        .await
        .is_err()
        {
            tracing::error!("Evidence object advisory lock could not be acquired after retention");
            continue;
        }
        let referenced = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (
                 SELECT 1 FROM evidence_document_versions
                 WHERE content_digest = $1 AND tombstoned_at IS NULL
             )
             OR EXISTS (
                 SELECT 1 FROM evidence_redactions
                 WHERE redacted_content_digest = $1 AND tombstoned_at IS NULL
             )
             OR EXISTS (
                 SELECT 1 FROM external_finding_report_files
                 WHERE content_digest = $1
             )
             OR EXISTS (
                 SELECT 1 FROM github_change_captures
                 WHERE artifact_digest = $1 AND tombstoned_at IS NULL
             )
             OR EXISTS (
                 SELECT 1 FROM prowler_scan_imports
                 WHERE source_sha256 = $1
             )",
        )
        .bind(digest)
        .fetch_one(&mut *tx)
        .await;

        match referenced {
            Ok(false) => {
                if let Err(error) = store.remove(digest).await {
                    tracing::error!(
                        %error,
                        "An unreferenced evidence object could not be removed after retention"
                    );
                }
            }
            Ok(true) => {}
            Err(error) => {
                tracing::error!(
                    %error,
                    "Evidence object references could not be verified after retention"
                );
            }
        }
        let _ = tx.commit().await;
    }
}

/// Executes a retention run inside the caller's transaction, guarded by a per-workspace advisory
/// transaction lock so scheduled ticks and manual runs never double-delete or race.
pub async fn execute_retention_run_in_tx(
    tx: &mut PgConnection,
    params: ExecuteRunParams<'_>,
) -> Result<RunTxOutcome, AppError> {
    let locked: bool = sqlx::query_scalar(
        "SELECT pg_try_advisory_xact_lock(hashtextextended('evidence-retention:' || $1, 0))",
    )
    .bind(params.workspace_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;

    if !locked {
        return Err(conflict(ErrorCode::RetentionRunInProgress));
    }

    let classes: Vec<EvidenceRetentionClass> = match params.evidence_class {
        Some(class) => vec![class],
        None => EvidenceRetentionClass::ALL.to_vec(),
    };
    let ordered = ordered_classes(&classes);

    // L2(X): serialize against concurrent legal hold placement in deterministic ALL class order.
    lock_lifecycle_exclusive(tx, params.workspace_id, &ordered)
        .await
        .map_err(database_unavailable)?;

    let started_at: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .map_err(database_unavailable)?;

    let mut tombstones = Vec::new();
    let mut candidate_digests = Vec::new();
    let mut held_count: i32 = 0;
    let mut deleted_by_class: BTreeMap<&'static str, i32> = BTreeMap::new();
    let mut held_by_class: BTreeMap<&'static str, i32> = BTreeMap::new();

    let default_reason = match params.trigger {
        DeletionTrigger::Schedule => "Scheduled retention expiration",
        DeletionTrigger::Manual => "Manual retention run",
        DeletionTrigger::DsrErasure => "DSR erasure",
    };
    let deletion_reason = params.reason.unwrap_or(default_reason);

    // Phased execution in ALL class order (CR -> UD -> PR -> AL): acquire L3(S, class) right
    // before scanning and locking class rows so L3(S, ActivityLog) is never held while waiting on
    // non-ActivityLog row locks.
    for class in ordered {
        lock_rule_shared(tx, params.workspace_id, &[class])
            .await
            .map_err(database_unavailable)?;

        let candidates = due_candidates(tx, params.workspace_id, Some(class))
            .await
            .map_err(database_unavailable)?;

        for candidate in candidates {
            match delete_record_to_tombstone(
                tx,
                DeleteRecordParams {
                    workspace_id: params.workspace_id,
                    evidence_class: candidate.evidence_class,
                    record_id: &candidate.record_id,
                    actor_member_id: params.actor_member_id,
                    trigger: params.trigger,
                    reason: deletion_reason,
                    dsr_request_id: None,
                    verify_due: true,
                    check_blockers: true,
                },
            )
            .await
            {
                Ok(DeleteRecordOutcome::Deleted(outcome)) => {
                    let entry = deleted_by_class
                        .entry(candidate.evidence_class.as_str())
                        .or_insert(0);
                    *entry = entry.saturating_add(1);
                    tombstones.push(outcome.tombstone);
                    candidate_digests.extend(outcome.candidate_digests);
                }
                Ok(DeleteRecordOutcome::Held(_)) => {
                    held_count = held_count.saturating_add(1);
                    let entry = held_by_class
                        .entry(candidate.evidence_class.as_str())
                        .or_insert(0);
                    *entry = entry.saturating_add(1);
                }
                Ok(DeleteRecordOutcome::AlreadyTombstoned | DeleteRecordOutcome::NoLongerDue) => {
                    // Record was already tombstoned or its retention rule changed concurrently.
                }
                Err(err) if err.is_not_found() => {
                    // Record was already deleted earlier in the same pass or concurrently; skip cleanly.
                }
                Err(err) => return Err(err),
            }
        }
    }

    let deleted_count = i32::try_from(tombstones.len()).unwrap_or(i32::MAX);

    // Skip inserting scheduled no-op rows so hourly empty ticks never overwrite overview.lastRun
    // or accumulate unbounded rows in evidence_retention_runs.
    if params.trigger == DeletionTrigger::Schedule && deleted_count == 0 && held_count == 0 {
        return Ok(RunTxOutcome {
            run: None,
            deleted_count: 0,
            held_count: 0,
            tombstones,
            candidate_digests,
        });
    }

    let summary = json!({
        "evidenceClass": params.evidence_class.map(EvidenceRetentionClass::as_str),
        "deletedByClass": deleted_by_class,
        "heldByClass": held_by_class,
    });

    let run_row: RunRow = sqlx::query_as(concat!(
        "INSERT INTO evidence_retention_runs (
             workspace_id, trigger, actor_member_id, reason,
             started_at, completed_at, deleted_count, held_count, summary
         )
         VALUES ($1, $2, $3, $4, $5, statement_timestamp(), $6, $7, $8)
         RETURNING id::text AS id, trigger, ",
        person_sql!(
            "evidence_retention_runs.workspace_id",
            "evidence_retention_runs.actor_member_id"
        ),
        " AS actor, reason, started_at, completed_at, deleted_count, held_count, summary"
    ))
    .bind(params.workspace_id)
    .bind(params.trigger.as_str())
    .bind(params.actor_member_id)
    .bind(params.reason)
    .bind(started_at)
    .bind(deleted_count)
    .bind(held_count)
    .bind(&summary)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;

    let run: RetentionRunSummary = run_row.into();

    // Always log Activity on manual runs; log on scheduled runs whenever at least 1 record was deleted.
    if params.trigger == DeletionTrigger::Manual || deleted_count > 0 {
        record_lifecycle_event(
            tx,
            LifecycleEvent {
                workspace_id: params.workspace_id,
                actor_member_id: params.actor_member_id,
                kind: EVENT_RETENTION_RUN_COMPLETED,
                evidence_class: params.evidence_class,
                target_kind: Some(TARGET_RETENTION_RUN),
                target_ref: Some(&run.id),
                reason: params.reason,
                audit_engagement_id: None,
                metadata: json!({
                    "trigger": params.trigger.as_str(),
                    "deletedCount": deleted_count,
                    "heldCount": held_count,
                    "deletedByClass": deleted_by_class,
                    "heldByClass": held_by_class,
                }),
            },
        )
        .await
        .map_err(database_unavailable)?;
    }

    Ok(RunTxOutcome {
        run: Some(run),
        deleted_count,
        held_count,
        tombstones,
        candidate_digests,
    })
}

/// Convenience wrapper for non-HTTP callers (scheduled job / tests) that owns its transaction and
/// executes post-commit `EvidenceStore` blob cleanup.
pub async fn execute_retention_run(
    pool: &PgPool,
    store: Option<&EvidenceStore>,
    params: ExecuteRunParams<'_>,
) -> Result<RunTxOutcome, AppError> {
    let mut tx = pool.begin().await.map_err(database_unavailable)?;
    let outcome = execute_retention_run_in_tx(&mut tx, params).await?;
    tx.commit().await.map_err(database_unavailable)?;
    cleanup_unreferenced_blobs(pool, store, &outcome.candidate_digests).await;
    Ok(outcome)
}

#[utoipa::path(
    get,
    path = "/api/retention/preview",
    operation_id = "previewEvidenceRetention",
    params(
        ("evidenceClass" = Option<EvidenceRetentionClass>, Query, description = "Optional filter to one evidence class"),
        ("limit" = Option<u16>, Query, description = "Maximum items returned per bucket (1..=100, default 30)")
    ),
    responses(
        (status = 200, description = "Read-only preview of records eligible for deletion vs skipped due to active holders", body = RetentionPreviewResponse),
        (status = 400, description = "Invalid filter or limit", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role cannot read retention previews", body = ApiError),
        (status = 500, description = "Retention preview could not be evaluated", body = ApiError)
    )
)]
pub async fn preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<RetentionPreviewQuery>, QueryRejection>,
) -> Result<Json<RetentionPreviewResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let limit = match query.limit {
        None => DEFAULT_PREVIEW_LIMIT,
        Some(value) if (1..=MAX_PREVIEW_LIMIT).contains(&usize::from(value)) => usize::from(value),
        Some(_) => return Err(invalid()),
    };

    let evaluated_at: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .map_err(database_unavailable)?;

    let candidates = due_candidates(&mut tx, &member.workspace_id, query.evidence_class)
        .await
        .map_err(database_unavailable)?;

    let mut eligible_count: i64 = 0;
    let mut held_count: i64 = 0;
    let mut eligible = Vec::new();
    let mut held = Vec::new();

    for candidate in candidates {
        let blockers = evaluate_blockers(
            &mut tx,
            &member.workspace_id,
            candidate.evidence_class,
            &candidate.record_id,
        )
        .await
        .map_err(database_unavailable)?;

        if blockers.is_empty() {
            eligible_count += 1;
            if eligible.len() < limit
                && let Some((original_digest, recorded_at, _)) = compute_original_digest(
                    &mut tx,
                    &member.workspace_id,
                    candidate.evidence_class,
                    &candidate.record_id,
                )
                .await
                .map_err(database_unavailable)?
            {
                eligible.push(RetentionPreviewItem {
                    evidence_class: candidate.evidence_class,
                    record_id: candidate.record_id,
                    label: candidate.label,
                    original_digest,
                    recorded_at,
                    retention_due_at: candidate.retention_due_at,
                });
            }
        } else {
            held_count += 1;
            if held.len() < limit {
                held.push(RetentionHeldItem {
                    evidence_class: candidate.evidence_class,
                    record_id: candidate.record_id,
                    label: candidate.label,
                    recorded_at: candidate.recorded_at,
                    retention_due_at: candidate.retention_due_at,
                    blockers,
                });
            }
        }
    }

    tx.commit().await.map_err(database_unavailable)?;

    Ok(Json(RetentionPreviewResponse {
        access: member,
        evaluated_at,
        eligible_count,
        held_count,
        eligible,
        held,
    }))
}

#[utoipa::path(
    post,
    path = "/api/retention/run",
    operation_id = "runEvidenceRetention",
    request_body = RunRetentionRequest,
    responses(
        (status = 200, description = "Retention run completed, deleting eligible expired records to digest tombstones and skipping held records", body = RetentionRunResponse),
        (status = 400, description = "Invalid request fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Privacy capability required", body = ApiError),
        (status = 404, description = "Workspace does not match session", body = ApiError),
        (status = 409, description = "Another retention run is already in progress for this workspace", body = ApiError),
        (status = 500, description = "Retention run failed", body = ApiError)
    )
)]
pub async fn run_manual(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<RunRetentionRequest>, JsonRejection>,
) -> Result<Json<RetentionRunResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    let reason = optional_text(input.reason.as_deref(), TEXT_MAX)?;

    let outcome = execute_retention_run_in_tx(
        &mut tx,
        ExecuteRunParams {
            workspace_id: &member.workspace_id,
            actor_member_id: &member.member_id,
            trigger: DeletionTrigger::Manual,
            evidence_class: input.evidence_class,
            reason: reason.as_deref(),
        },
    )
    .await?;

    tx.commit().await.map_err(database_unavailable)?;
    cleanup_unreferenced_blobs(
        &state.pool,
        state.evidence_store.as_ref(),
        &outcome.candidate_digests,
    )
    .await;

    let run = outcome
        .run
        .ok_or_else(|| AppError::internal(ErrorCode::StorageUnavailable))?;

    Ok(Json(RetentionRunResponse {
        access: member,
        run,
        deleted_count: outcome.deleted_count,
        held_count: outcome.held_count,
        tombstones: outcome.tombstones,
    }))
}

#[utoipa::path(
    get,
    path = "/api/retention/tombstones",
    operation_id = "listRetentionTombstones",
    params(
        ("evidenceClass" = Option<EvidenceRetentionClass>, Query, description = "Optional filter by evidence class"),
        ("before" = Option<String>, Query, description = "Copy nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 immutable deletion tombstones, newest first", body = RetentionTombstonePage),
        (status = 400, description = "Invalid filter or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role cannot read retention tombstones", body = ApiError),
        (status = 500, description = "Retention tombstones could not be read", body = ApiError)
    )
)]
pub async fn list_tombstones(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<TombstoneQuery>, QueryRejection>,
) -> Result<Json<RetentionTombstonePage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;

    let mut rows: Vec<TombstoneRow> = sqlx::query_as(concat!(
        "SELECT t.id::text AS id, t.evidence_class, t.record_id, t.original_digest,
                t.recorded_at, t.retention_due_at, t.deleted_at, ",
        person_sql!("t.workspace_id", "t.deleted_by_member_id"),
        " AS deleted_by, t.deletion_trigger, t.deletion_reason,
                t.dsr_request_id::text AS dsr_request_id
         FROM evidence_retention_tombstones t
         WHERE t.workspace_id = $1
           AND ($2::evidence_retention_class IS NULL OR t.evidence_class = $2)
           AND ($3::bigint IS NULL OR t.id < $3)
         ORDER BY t.id DESC
         LIMIT $4"
    ))
    .bind(&member.workspace_id)
    .bind(query.evidence_class)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;

    let next_before = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|row| row.id.clone())
    } else {
        None
    };

    tx.commit().await.map_err(database_unavailable)?;

    Ok(Json(RetentionTombstonePage {
        access: member,
        tombstones: rows.into_iter().map(Into::into).collect(),
        next_before,
    }))
}
