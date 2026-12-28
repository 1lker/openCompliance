//! Retention preview, transactional deletion-to-tombstone engine (shared by scheduled/manual
//! retention runs and DSR erasure), post-commit safe `EvidenceStore` blob unlinking, and
//! cursor-paginated tombstone listing.
//!
//! # Canonical Evidence-Retention Lock Order
//!
//! Every transaction touching evidence-retention advisory locks or retention-guarded tables MUST
//! acquire locks strictly in this global order (`L1 < L2 < L3 < L4 < L5`, with `ActivityLog`
//! always last among classes) so the wait-for graph remains acyclic:
//!
//! - **L1** — `pg_try_advisory_xact_lock(hashtextextended('evidence-retention:' || ws, 0))`
//!   (`X`: `execute_retention_run_in_tx`, `execute_erasure`).
//! - **L2(class)** — `pg_advisory_xact_lock[_shared](hashtextextended('evidence-retention-lifecycle:' || ws || ':' || class, 0))`
//!   in class rank order: `0: connector_receipts (CR) < 1: uploaded_documents (UD) < 2: people_records (PR) < 3: activity_log (AL)`.
//!   - `X`: retention runs, DSR erasure, `rules::update_rule(class)`,
//!     `people_joins::store::{insert_screening_import,insert_training_import}(PR)`,
//!     `custom_lists::{push,remove}(PR)`.
//!   - `S`: `vendors::store::revision_contacts(PR)`, `legal_holds::place_hold`, `create_check_redaction(CR)`, `remediation_tasks::store::open(CR)`,
//!     `github_remediation_store::{assign,verify}(CR)`, `check_review::exceptions::retest::link(CR)`,
//!     `github_store`/`github_window_store(CR)`, `audit_engagement::{create,added_evidence,complete,revoke}(CR, UD)`,
//!     `change_records(UD)`, `platform_migration::execute(UD)`.
//! - **L3(class)** — `pg_advisory_xact_lock[_shared](hashtextextended('evidence-retention-rule:' || ws || ':' || class, 0))`
//!   in class rank order `CR < UD < PR < AL`.
//!   - `X`: `rules::update_rule(class)`.
//!   - `S`: `vendors::store::revision_contacts(PR)`, `set_evidence_retention_due_at` triggers, retention/DSR phased class loops,
//!     `place_hold(AL)`, `platform_migration::execute(UD)`, `google_routes`/`google_schedule`(CR, PR).
//!   - Any transaction that writes `access_events` (`L3(S, AL)`) MUST acquire all `CR`/`UD`/`PR`
//!     locks (`L2`/`L3`/`L4`) BEFORE its first `INSERT INTO access_events` (including
//!     `audit_engagement::create` completing `github_window_sample::pin` before
//!     `iso27001_soa::attach` / `risk_snapshots::attach_many`).
//!   - Workspace serialization locks (`workspaces` row locks in transactions that also write
//!     `access_events` or retention-guarded tables, including `access::lock_workspace`,
//!     `starter_controls::lock_workspace`, `platform_migration::execute`,
//!     `iso27001_soa::store::lock_workspace`, and `program_risks::method::update`) MUST use
//!     `FOR NO KEY UPDATE` (never `FOR UPDATE`) so they do not conflict with implicit FK
//!     `FOR KEY SHARE` locks on `workspaces` taken by retention writes under `L2`/`L3`.
//! - **L4(class, table, pk)** — Row locks on retention-guarded tables, strictly by `class_rank` ->
//!   `table_rank` -> ascending primary-key tuple with `COLLATE "C" ASC` on every `text` PK column
//!   (matching Rust `str::cmp` across all PostgreSQL locales):
//!   - `CR.0`: `checks` — `(id COLLATE "C" ASC)`
//!   - `CR.1`: `github_change_captures` — `(check_id COLLATE "C" ASC)`
//!   - `CR.2`: `remediation_tasks` (every row regardless of `source_kind`, including the
//!     `github_remediations` view) — `(id ASC)`, always acquired strictly after `CR.0` (`checks`,
//!     `id COLLATE "C" ASC`) across retention/DSR, `remediation_tasks::store::open`,
//!     `github_remediation_store::{assign,verify}`, and `check_review::exceptions::retest::link`
//!   - `UD.0`: `evidence_document_versions` — `(document_id ASC, version ASC)`
//!   - `PR.0`: `workspace_members` — `(member_id COLLATE "C" ASC)`
//!   - `PR.1`: `workspace_member_profiles` — `(member_id COLLATE "C" ASC)`; erasing one locks
//!     the workspace's `people_sources` row and then its `system_account_sources` rows
//!     (`provider COLLATE "C" ASC`) before it, as `PR.17` does, and then writes its
//!     `system_accounts`, `system_account_history` and `policy_directory_people` rows, before the member's `access_events`
//!   - `PR.2`: `google_admin_accounts` — `(user_id COLLATE "C" ASC)`
//!   - `PR.3`: `hr_rosters` — `(provider COLLATE "C" ASC)`
//!   - `PR.4`: `azure_devops_identities` — `(identity_key COLLATE "C" ASC)`
//!   - `PR.5`: `azure_devops_pr_authors` — `(repository_id COLLATE "C" ASC, pull_request_id ASC)`
//!   - `PR.6`: `bitbucket_workspace_identities` — `(user_uuid COLLATE "C" ASC)`
//!   - `PR.7`: `gitlab_project_identities` — `(project_id ASC, username_lower COLLATE "C" ASC)`
//!   - `PR.8`: `gitlab_observed_mrs` — `(project_id ASC, merge_request_iid ASC)`
//!   - `PR.9`: `gitlab_retrospective_approvals` — `(project_id ASC, merge_request_iid ASC)`
//!   - `PR.10`: `training_completion_snapshots` — `(provider COLLATE "C" ASC)`
//!   - `PR.11`: `people_joins_screening_imports` — `(id ASC)`
//!   - `PR.12`: `people_joins_training_imports` — `(id ASC)`
//!   - `PR.13`: `vendor_contacts` — `(id ASC)`
//!   - `PR.14`: `assets` of kind `account` — `(id ASC)`; `asset_inventory::reconcile` takes
//!     `L3(S, PR)` before it locks account rows, and the Google collections reconcile accounts
//!     after their `google_admin_accounts` (`PR.2`) writes
//!   - `PR.15`: `okta_admin_accounts` — `(user_id COLLATE "C" ASC)`
//!   - `PR.16`: `entra_admin_accounts` — `(object_id COLLATE "C" ASC)`
//!   - `PR.17`: `policy_directory_people` of people without a membership — `(id ASC)`. Erasing the
//!     details of an entry first takes `hibob-erasure:` (below).
//!   - `PR.18`: `custom_list_records` — `(id ASC)`; a send that replaces a list takes `L2(X, PR)`
//!     and `L3(S, PR)`, then the `custom_lists` row, before them. Deleting one locks no list.
//!   - `hibob-erasure:` || ws, an advisory lock: taken before HiBob's `hr_rosters` row (`PR.3`),
//!     by a run after `L3(S, PR)` and by a deletion of that roster, so a run being recorded never
//!     writes erased details back
//!   - `AL.0`: `access_events` — `(id ASC)` (numeric integer order)
//! - **L5(digest)** — `pg_advisory_xact_lock[_shared](hashtextextended('evidence-object:' || digest, 0))`
//!   in ascending `digest COLLATE "C" ASC` order. `L5(X)` runs only in standalone post-commit blob
//!   cleanup holding zero `L1..L4` locks, so `L5` is a sink in the wait-for graph.

use std::collections::{BTreeMap, BTreeSet};

use axum::{
    Extension, Json,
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
        CanonicalLockKey, ConnectorReceiptRecordRef, DEFAULT_PREVIEW_LIMIT, DeletionTrigger,
        EvidenceRetentionClass, MAX_PREVIEW_LIMIT, PAGE_SIZE, PeopleRecordRef, RetentionHeldItem,
        RetentionPreviewItem, RetentionPreviewQuery, RetentionPreviewResponse,
        RetentionRunResponse, RetentionRunSummary, RetentionTombstone, RetentionTombstonePage,
        RunRetentionRequest, SCHEDULED_DELETIONS_PER_RUN, TextKeyRef, TombstoneQuery, bind_actor,
        canonical_request_digest, canonical_sha256_prefixed,
        format_azure_devops_identity_record_id, format_azure_devops_pr_author_record_id,
        format_bitbucket_identity_record_id, format_gitlab_identity_record_id,
        parse_connector_receipt_record_id, parse_document_version_record_id,
        parse_people_record_id,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    config::DueSoonWindow,
    control_register::policies::audience::ROSTER_REF_PATTERN,
    errors::{conflict, database_unavailable, invalid, not_found},
    evidence_store::{EvidenceStore, queue_removals},
    limits::TEXT_MAX,
    people::{PersonRef, person_sql},
    valid_id,
    validation::{optional_text, parse_positive_id, positive_id},
};

#[derive(Clone, Debug)]
struct DueCandidate {
    evidence_class: EvidenceRetentionClass,
    record_id: String,
    label: String,
    recorded_at: DateTime<Utc>,
    retention_due_at: DateTime<Utc>,
    lock_key: CanonicalLockKey,
}

#[derive(FromRow)]
struct TextPkCandidateRow {
    pk_text: String,
    label: String,
    recorded_at: DateTime<Utc>,
    retention_due_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct DocCandidateRow {
    document_id: i64,
    version: i32,
    label: String,
    recorded_at: DateTime<Utc>,
    retention_due_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct TextIntPkCandidateRow {
    pk_text: String,
    pk_int: i64,
    label: String,
    recorded_at: DateTime<Utc>,
    retention_due_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct IntTextPkCandidateRow {
    pk_int: i64,
    pk_text: String,
    label: String,
    recorded_at: DateTime<Utc>,
    retention_due_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct IntIntPkCandidateRow {
    pk_a: i64,
    pk_b: i64,
    label: String,
    recorded_at: DateTime<Utc>,
    retention_due_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct IntPkCandidateRow {
    pk_int: i64,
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

use super::types::{BlockerKind, RetentionBlocker};
use crate::new_hires::{NOT_HELD_OTHER, before_other_came_sql};
use crate::system_accounts::{
    PERSON_ACCOUNT as SYSTEM_ACCOUNT, history as system_account_history, of_other,
};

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

/// [`lock_lifecycle_shared`] without waiting; whether the lock was free.
async fn try_lock_lifecycle_shared(
    connection: &mut PgConnection,
    workspace_id: &str,
    class: EvidenceRetentionClass,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT pg_try_advisory_xact_lock_shared(
             hashtextextended('evidence-retention-lifecycle:' || $1 || ':' || $2, 0)
         )",
    )
    .bind(workspace_id)
    .bind(class.as_str())
    .fetch_one(connection)
    .await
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

/// The classes an audit's framework figure rests on, in lock order.
pub(crate) const AUDIT_FIGURE_CLASSES: [EvidenceRetentionClass; 2] = [
    EvidenceRetentionClass::ConnectorReceipts,
    EvidenceRetentionClass::UploadedDocuments,
];

/// The audit that keeps the records of [`AUDIT_FIGURE_CLASSES`] from being deleted, because its framework
/// figure cannot be stored. While a deletion runs, which stores the figures itself, nothing is tried.
pub(crate) async fn audit_figure_blocker(
    connection: &mut PgConnection,
    workspace_id: &str,
    due_soon: Option<DueSoonWindow>,
) -> Result<Option<RetentionBlocker>, AppError> {
    for class in AUDIT_FIGURE_CLASSES {
        if !try_lock_lifecycle_shared(connection, workspace_id, class)
            .await
            .map_err(database_unavailable)?
        {
            return Ok(None);
        }
    }
    let Some(id) =
        crate::framework_packs::kept_figures::cannot_be_kept(connection, workspace_id, due_soon)
            .await?
    else {
        return Ok(None);
    };
    let label: String = sqlx::query_scalar(
        "SELECT title FROM audit_engagements WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace_id)
    .bind(&id)
    .fetch_one(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(Some(RetentionBlocker {
        kind: BlockerKind::AuditFigure,
        id,
        label,
        reason: Some("The framework figure of this ended audit could not be stored".to_owned()),
    }))
}

/// Holds back every deletion that could change an audit's framework figure (`L2(S)` of the two classes
/// it rests on) while the audit is closed: a deletion before it is over sees no closed audit, and one
/// after it stores the figure first. Taken after the engagement's row, as `added_evidence` does.
pub(crate) async fn lock_before_closing(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<(), sqlx::Error> {
    for class in AUDIT_FIGURE_CLASSES {
        lock_lifecycle_shared(connection, workspace_id, class).await?;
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
    /// Required for manual runs (`DeletionTrigger::Manual`); `None` for scheduled runs.
    pub request_id: Option<&'a str>,
    /// 32-byte canonical digest paired with `request_id` for manual run replay/conflict checks.
    pub request_digest: Option<&'a [u8]>,
    /// The deployment's due-soon window, for the audit figures stored before anything is deleted.
    pub due_soon: Option<DueSoonWindow>,
}

/// Result of a retention run inside a transaction before post-commit blob cleanup.
pub struct RunTxOutcome {
    /// Recorded run summary, or `None` for scheduled no-op runs (`deleted == 0 && held == 0`).
    pub run: Option<RetentionRunSummary>,
    pub deleted_count: i32,
    pub held_count: i32,
    pub tombstones: Vec<RetentionTombstone>,
    pub candidate_digests: Vec<String>,
    /// The run stopped at its deletion limit, before it had looked at every due record.
    pub unfinished: bool,
}

/// Whether a legal hold covers every record of the class.
pub(crate) async fn class_on_hold(
    connection: &mut PgConnection,
    workspace_id: &str,
    class: EvidenceRetentionClass,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM evidence_legal_holds
             WHERE workspace_id = $1 AND evidence_class = $2
               AND record_id IS NULL AND released_at IS NULL)",
    )
    .bind(workspace_id)
    .bind(class)
    .fetch_one(connection)
    .await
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
                // `check_has_evidence!` in two parts, so that the first can use the index of the
                // records not yet deleted instead of reading the whole history.
                let rows: Vec<TextPkCandidateRow> = sqlx::query_as(
                    "SELECT id AS pk_text, title AS label, checked_at AS recorded_at, retention_due_at
                     FROM checks
                     WHERE workspace_id = $1
                       AND tombstoned_at IS NULL
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     UNION ALL
                     SELECT checks.id, checks.title, checks.checked_at, checks.retention_due_at
                     FROM removed_connector_check_records removed
                     JOIN checks ON (checks.workspace_id, checks.id)
                                  = (removed.workspace_id, removed.check_id)
                     WHERE removed.workspace_id = $1
                       AND removed.record IS NOT NULL
                       AND checks.tombstoned_at IS NOT NULL
                       AND checks.retention_due_at <= statement_timestamp()",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in rows {
                    out.push(DueCandidate {
                        evidence_class: class,
                        lock_key: CanonicalLockKey::Check(row.pk_text.clone()),
                        record_id: row.pk_text,
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                    });
                }
            }
            EvidenceRetentionClass::UploadedDocuments => {
                let rows: Vec<DocCandidateRow> = sqlx::query_as(
                    "SELECT v.document_id,
                            v.version,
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
                        record_id: format!("{}:v{}", row.document_id, row.version),
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                        lock_key: CanonicalLockKey::DocumentVersion(row.document_id, row.version),
                    });
                }
            }
            EvidenceRetentionClass::PeopleRecords => {
                let profiles: Vec<TextPkCandidateRow> = sqlx::query_as(
                    "SELECT member_id AS pk_text,
                            COALESCE(display_name, contact_email, member_id) AS label,
                            deactivated_at AS recorded_at,
                            retention_due_at
                     FROM workspace_member_profiles
                     WHERE workspace_id = $1
                       AND deactivated_at IS NOT NULL
                       AND tombstoned_at IS NULL
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     ORDER BY retention_due_at ASC, member_id COLLATE \"C\" ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in profiles {
                    out.push(DueCandidate {
                        evidence_class: class,
                        record_id: format!("member:{}", row.pk_text),
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                        lock_key: CanonicalLockKey::MemberProfile(row.pk_text),
                    });
                }

                let google_admins: Vec<TextPkCandidateRow> = sqlx::query_as(
                    "SELECT user_id AS pk_text,
                            COALESCE(full_name, primary_email, user_id) AS label,
                            read_at AS recorded_at,
                            retention_due_at
                     FROM google_admin_accounts
                     WHERE workspace_id = $1
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     ORDER BY retention_due_at ASC, user_id COLLATE \"C\" ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in google_admins {
                    out.push(DueCandidate {
                        evidence_class: class,
                        record_id: format!("google_admin:{}", row.pk_text),
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                        lock_key: CanonicalLockKey::GoogleAdmin(row.pk_text),
                    });
                }

                let rosters: Vec<TextPkCandidateRow> = sqlx::query_as(
                    "SELECT provider AS pk_text,
                            ('HR roster (' || provider || ')') AS label,
                            as_of AS recorded_at,
                            retention_due_at
                     FROM hr_rosters
                     WHERE workspace_id = $1
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     ORDER BY retention_due_at ASC, provider COLLATE \"C\" ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in rosters {
                    out.push(DueCandidate {
                        evidence_class: class,
                        record_id: format!("hr_roster:{}", row.pk_text),
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                        lock_key: CanonicalLockKey::HrRoster(row.pk_text),
                    });
                }

                let ado_identities: Vec<TextPkCandidateRow> = sqlx::query_as(
                    "SELECT identity_key AS pk_text,
                            COALESCE(principal_name, mail_address, identity_key) AS label,
                            last_seen_at AS recorded_at,
                            retention_due_at
                     FROM azure_devops_identities
                     WHERE workspace_id = $1
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     ORDER BY retention_due_at ASC, identity_key COLLATE \"C\" ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in ado_identities {
                    out.push(DueCandidate {
                        evidence_class: class,
                        record_id: format_azure_devops_identity_record_id(&row.pk_text),
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                        lock_key: CanonicalLockKey::AzureDevOpsIdentity(row.pk_text),
                    });
                }

                let ado_authors: Vec<TextIntPkCandidateRow> = sqlx::query_as(
                    "SELECT repository_id AS pk_text,
                            pull_request_id AS pk_int,
                            COALESCE(created_by_unique_name, created_by_id, repository_id || ' #' || pull_request_id::text) AS label,
                            updated_at AS recorded_at,
                            retention_due_at
                     FROM azure_devops_pr_authors
                     WHERE workspace_id = $1
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     ORDER BY retention_due_at ASC, repository_id COLLATE \"C\" ASC, pull_request_id ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in ado_authors {
                    out.push(DueCandidate {
                        evidence_class: class,
                        record_id: format_azure_devops_pr_author_record_id(
                            &row.pk_text,
                            row.pk_int,
                        ),
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                        lock_key: CanonicalLockKey::AzureDevOpsPrAuthor(row.pk_text, row.pk_int),
                    });
                }

                let bb_identities: Vec<TextPkCandidateRow> = sqlx::query_as(
                    "SELECT user_uuid AS pk_text,
                            COALESCE(display_name, account_id, user_uuid) AS label,
                            last_seen_at AS recorded_at,
                            retention_due_at
                     FROM bitbucket_workspace_identities
                     WHERE workspace_id = $1
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     ORDER BY retention_due_at ASC, user_uuid COLLATE \"C\" ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in bb_identities {
                    out.push(DueCandidate {
                        evidence_class: class,
                        record_id: format_bitbucket_identity_record_id(&row.pk_text),
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                        lock_key: CanonicalLockKey::BitbucketIdentity(row.pk_text),
                    });
                }

                let gl_identities: Vec<IntTextPkCandidateRow> = sqlx::query_as(
                    "SELECT project_id AS pk_int,
                            username_lower AS pk_text,
                            username AS label,
                            last_seen_at AS recorded_at,
                            retention_due_at
                     FROM gitlab_project_identities
                     WHERE workspace_id = $1
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     ORDER BY retention_due_at ASC, project_id ASC, username_lower COLLATE \"C\" ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in gl_identities {
                    out.push(DueCandidate {
                        evidence_class: class,
                        record_id: format_gitlab_identity_record_id(row.pk_int, &row.pk_text),
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                        lock_key: CanonicalLockKey::GitLabIdentity(row.pk_int, row.pk_text),
                    });
                }

                let gl_mrs: Vec<IntIntPkCandidateRow> = sqlx::query_as(
                    "SELECT project_id AS pk_a,
                            merge_request_iid AS pk_b,
                            (author_username || ' !' || merge_request_iid::text) AS label,
                            updated_at AS recorded_at,
                            retention_due_at
                     FROM gitlab_observed_mrs
                     WHERE workspace_id = $1
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     ORDER BY retention_due_at ASC, project_id ASC, merge_request_iid ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in gl_mrs {
                    out.push(DueCandidate {
                        evidence_class: class,
                        record_id: format!("gitlab_mr_author:{}:{}", row.pk_a, row.pk_b),
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                        lock_key: CanonicalLockKey::GitLabMrAuthor(row.pk_a, row.pk_b),
                    });
                }

                let gl_approvals: Vec<IntIntPkCandidateRow> = sqlx::query_as(
                    "SELECT project_id AS pk_a,
                            merge_request_iid AS pk_b,
                            (approver_gitlab_username || ' !' || merge_request_iid::text) AS label,
                            approved_at AS recorded_at,
                            retention_due_at
                     FROM gitlab_retrospective_approvals
                     WHERE workspace_id = $1
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     ORDER BY retention_due_at ASC, project_id ASC, merge_request_iid ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in gl_approvals {
                    out.push(DueCandidate {
                        evidence_class: class,
                        record_id: format!(
                            "gitlab_retrospective_approval:{}:{}",
                            row.pk_a, row.pk_b
                        ),
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                        lock_key: CanonicalLockKey::GitLabRetrospectiveApproval(row.pk_a, row.pk_b),
                    });
                }

                let training_snapshots: Vec<TextPkCandidateRow> = sqlx::query_as(
                    "SELECT provider AS pk_text,
                            ('Training snapshot (' || provider || ')') AS label,
                            as_of AS recorded_at,
                            retention_due_at
                     FROM training_completion_snapshots
                     WHERE workspace_id = $1
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     ORDER BY retention_due_at ASC, provider COLLATE \"C\" ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in training_snapshots {
                    out.push(DueCandidate {
                        evidence_class: class,
                        record_id: format!("training_snapshot:{}", row.pk_text),
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                        lock_key: CanonicalLockKey::TrainingSnapshot(row.pk_text),
                    });
                }

                let pj_screening: Vec<IntPkCandidateRow> = sqlx::query_as(
                    "SELECT id AS pk_int,
                            (source_name || ' #' || id::text) AS label,
                            imported_at AS recorded_at,
                            retention_due_at
                     FROM people_joins_screening_imports
                     WHERE workspace_id = $1
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     ORDER BY retention_due_at ASC, id ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in pj_screening {
                    out.push(DueCandidate {
                        evidence_class: class,
                        record_id: format!("people_joins_screening_import:{}", row.pk_int),
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                        lock_key: CanonicalLockKey::PeopleJoinsScreeningImport(row.pk_int),
                    });
                }

                let pj_training: Vec<IntPkCandidateRow> = sqlx::query_as(
                    "SELECT id AS pk_int,
                            (source_name || ' #' || id::text) AS label,
                            imported_at AS recorded_at,
                            retention_due_at
                     FROM people_joins_training_imports
                     WHERE workspace_id = $1
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     ORDER BY retention_due_at ASC, id ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in pj_training {
                    out.push(DueCandidate {
                        evidence_class: class,
                        record_id: format!("people_joins_training_import:{}", row.pk_int),
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                        lock_key: CanonicalLockKey::PeopleJoinsTrainingImport(row.pk_int),
                    });
                }
                let contacts: Vec<IntPkCandidateRow> = sqlx::query_as(
                    "SELECT id AS pk_int,
                            ('Vendor contact #' || id::text) AS label,
                            recorded_at AS recorded_at,
                            retention_due_at
                     FROM vendor_contacts
                     WHERE workspace_id = $1
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     ORDER BY retention_due_at ASC, id ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in contacts {
                    out.push(DueCandidate {
                        evidence_class: class,
                        record_id: format!("vendor_contact:{}", row.pk_int),
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                        lock_key: CanonicalLockKey::VendorContact(row.pk_int),
                    });
                }

                let account_assets: Vec<IntPkCandidateRow> = sqlx::query_as(
                    "SELECT id AS pk_int,
                            name AS label,
                            last_seen_at AS recorded_at,
                            retention_due_at
                     FROM assets
                     WHERE workspace_id = $1
                       AND kind = 'account'
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     ORDER BY retention_due_at ASC, id ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in account_assets {
                    out.push(DueCandidate {
                        evidence_class: class,
                        record_id: format!("account_asset:{}", row.pk_int),
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                        lock_key: CanonicalLockKey::AccountAsset(row.pk_int),
                    });
                }

                let own_records: Vec<IntPkCandidateRow> = sqlx::query_as(
                    "SELECT id AS pk_int,
                            COALESCE(name, email, record_key) AS label,
                            read_at AS recorded_at,
                            retention_due_at
                     FROM custom_list_records
                     WHERE workspace_id = $1
                       AND retention_due_at IS NOT NULL
                       AND retention_due_at <= statement_timestamp()
                     ORDER BY retention_due_at ASC, id ASC",
                )
                .bind(workspace_id)
                .fetch_all(&mut *connection)
                .await?;
                for row in own_records {
                    out.push(DueCandidate {
                        evidence_class: class,
                        record_id: format!("custom_list_record:{}", row.pk_int),
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                        lock_key: CanonicalLockKey::CustomListRecord(row.pk_int),
                    });
                }
            }
            EvidenceRetentionClass::ActivityLog => {
                let rows: Vec<IntPkCandidateRow> = sqlx::query_as(
                    "SELECT id AS pk_int,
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
                        record_id: row.pk_int.to_string(),
                        label: row.label,
                        recorded_at: row.recorded_at,
                        retention_due_at: row.retention_due_at,
                        lock_key: CanonicalLockKey::ActivityLog(row.pk_int),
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
struct AdoIdentityHashRow {
    identity_key: String,
    identity_id: Option<String>,
    principal_name: Option<String>,
    mail_address: Option<String>,
    last_seen_at: DateTime<Utc>,
    retention_due_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct AdoPrAuthorHashRow {
    repository_id: String,
    created_by_id: Option<String>,
    created_by_unique_name: Option<String>,
    updated_at: DateTime<Utc>,
    retention_due_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct BitbucketIdentityHashRow {
    user_uuid: String,
    account_id: Option<String>,
    display_name: Option<String>,
    last_seen_at: DateTime<Utc>,
    retention_due_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct GitLabIdentityHashRow {
    username_lower: String,
    gitlab_user_id: Option<i64>,
    username: String,
    last_seen_at: DateTime<Utc>,
    retention_due_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct GitLabMrAuthorHashRow {
    author_user_id: Option<i64>,
    author_username: String,
    updated_at: DateTime<Utc>,
    retention_due_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct GitLabApprovalHashRow {
    approver_member_id: String,
    approver_gitlab_username: String,
    approver_email: Option<String>,
    approved_at: DateTime<Utc>,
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
struct OktaAdminHashRow {
    login: Option<String>,
    read_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct EntraAdminHashRow {
    display_name: Option<String>,
    user_principal_name: Option<String>,
    read_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct PersonHashRow {
    display_name: String,
    email: Option<String>,
    department: Option<String>,
    recorded_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct HrRosterHashRow {
    as_of: DateTime<Utc>,
    complete: bool,
    roster: Value,
    retention_due_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct TrainingSnapshotHashRow {
    as_of: DateTime<Utc>,
    complete: bool,
    snapshot: Value,
    retention_due_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct PeopleJoinsImportHashRow {
    source_kind: String,
    source_name: String,
    file_name: Option<String>,
    source_sha256: String,
    complete: bool,
    record_count: i32,
    records: Value,
    imported_by_member_id: String,
    imported_at: DateTime<Utc>,
    retention_due_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct AccountAssetHashRow {
    provider: Option<String>,
    source: Option<String>,
    provider_id: Option<String>,
    name: String,
    state: String,
    owner_member_id: Option<String>,
    classification: Vec<String>,
    details: Value,
    first_seen_at: DateTime<Utc>,
    last_seen_at: DateTime<Utc>,
    history: Value,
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
            match parse_connector_receipt_record_id(record_id) {
                Some(ConnectorReceiptRecordRef::Check(check_id)) => {
                    let Some(check) = sqlx::query_as::<_, CheckHashRow>(concat!(
                        "SELECT id, title, description, repository, checked_at,
                            status::text AS status, rule, retention_due_at
                     FROM checks
                     WHERE workspace_id = $1 AND id = $2 AND ",
                        check_has_evidence!()
                    ))
                    .bind(workspace_id)
                    .bind(check_id)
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
                    .bind(check_id)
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
                    .bind(check_id)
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
                    .bind(check_id)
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
                None => Ok(None),
            }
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
            Some(PeopleRecordRef::OktaAdmin(user_id)) => {
                let Some(row) = sqlx::query_as::<_, OktaAdminHashRow>(
                    "SELECT login, read_at
                     FROM okta_admin_accounts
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
                    "login": row.login,
                    "readAt": row.read_at,
                }));
                Ok(Some((digest, row.read_at, None)))
            }
            Some(PeopleRecordRef::EntraAdmin(object_id)) => {
                let Some(row) = sqlx::query_as::<_, EntraAdminHashRow>(
                    "SELECT display_name, user_principal_name, read_at
                     FROM entra_admin_accounts
                     WHERE workspace_id = $1 AND object_id = $2",
                )
                .bind(workspace_id)
                .bind(object_id)
                .fetch_optional(connection)
                .await?
                else {
                    return Ok(None);
                };
                let digest = canonical_sha256_prefixed(&json!({
                    "workspaceId": workspace_id,
                    "objectId": object_id,
                    "displayName": row.display_name,
                    "userPrincipalName": row.user_principal_name,
                    "readAt": row.read_at,
                }));
                Ok(Some((digest, row.read_at, None)))
            }
            Some(PeopleRecordRef::Person(person_id)) => {
                let Some(row) = sqlx::query_as::<_, PersonHashRow>(
                    "SELECT display_name, email, department,
                            COALESCE(left_at, created_at) AS recorded_at
                     FROM policy_directory_people
                     WHERE workspace_id = $1 AND id = $2",
                )
                .bind(workspace_id)
                .bind(person_id)
                .fetch_optional(connection)
                .await?
                else {
                    return Ok(None);
                };
                let digest = canonical_sha256_prefixed(&json!({
                    "workspaceId": workspace_id,
                    "personId": person_id,
                    "displayName": row.display_name,
                    "email": row.email,
                    "department": row.department,
                    "recordedAt": row.recorded_at,
                }));
                Ok(Some((digest, row.recorded_at, None)))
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
            Some(PeopleRecordRef::AzureDevOpsIdentity(key)) => {
                let Some(row) = (match key {
                    TextKeyRef::Exact(identity_key) => {
                        sqlx::query_as::<_, AdoIdentityHashRow>(
                            "SELECT identity_key, identity_id, principal_name, mail_address,
                                    last_seen_at, retention_due_at
                             FROM azure_devops_identities
                             WHERE workspace_id = $1 AND identity_key = $2",
                        )
                        .bind(workspace_id)
                        .bind(identity_key)
                        .fetch_optional(connection)
                        .await?
                    }
                    TextKeyRef::Sha256(hex) => {
                        sqlx::query_as::<_, AdoIdentityHashRow>(
                            "SELECT identity_key, identity_id, principal_name, mail_address,
                                    last_seen_at, retention_due_at
                             FROM azure_devops_identities
                             WHERE workspace_id = $1
                               AND encode(sha256(convert_to(identity_key, 'UTF8')), 'hex') = $2
                               AND (char_length('azure_devops_identity:' || identity_key) > 256
                                    OR identity_key LIKE 'sha256:%')
                             ORDER BY identity_key COLLATE \"C\" ASC",
                        )
                        .bind(workspace_id)
                        .bind(hex)
                        .fetch_optional(connection)
                        .await?
                    }
                }) else {
                    return Ok(None);
                };
                let digest = canonical_sha256_prefixed(&json!({
                    "workspaceId": workspace_id,
                    "table": "azure_devops_identities",
                    "identityKey": row.identity_key,
                    "identityId": row.identity_id,
                    "principalName": row.principal_name,
                    "mailAddress": row.mail_address,
                    "lastSeenAt": row.last_seen_at,
                }));
                Ok(Some((digest, row.last_seen_at, row.retention_due_at)))
            }
            Some(PeopleRecordRef::AzureDevOpsPrAuthor {
                repository_id,
                pull_request_id,
            }) => {
                let Some(row) = (match repository_id {
                    TextKeyRef::Exact(repo_id) => {
                        sqlx::query_as::<_, AdoPrAuthorHashRow>(
                            "SELECT repository_id, created_by_id, created_by_unique_name,
                                    updated_at, retention_due_at
                             FROM azure_devops_pr_authors
                             WHERE workspace_id = $1 AND repository_id = $2 AND pull_request_id = $3",
                        )
                        .bind(workspace_id)
                        .bind(repo_id)
                        .bind(pull_request_id)
                        .fetch_optional(connection)
                        .await?
                    }
                    TextKeyRef::Sha256(hex) => {
                        sqlx::query_as::<_, AdoPrAuthorHashRow>(
                            "SELECT repository_id, created_by_id, created_by_unique_name,
                                    updated_at, retention_due_at
                             FROM azure_devops_pr_authors
                             WHERE workspace_id = $1
                               AND pull_request_id = $3
                               AND encode(sha256(convert_to(repository_id, 'UTF8')), 'hex') = $2
                               AND (char_length('azure_devops_pr_author:' || repository_id || ':' || pull_request_id::text) > 256
                                    OR repository_id LIKE 'sha256:%')
                             ORDER BY repository_id COLLATE \"C\" ASC, pull_request_id ASC",
                        )
                        .bind(workspace_id)
                        .bind(hex)
                        .bind(pull_request_id)
                        .fetch_optional(connection)
                        .await?
                    }
                }) else {
                    return Ok(None);
                };
                let digest = canonical_sha256_prefixed(&json!({
                    "workspaceId": workspace_id,
                    "table": "azure_devops_pr_authors",
                    "repositoryId": row.repository_id,
                    "pullRequestId": pull_request_id,
                    "createdById": row.created_by_id,
                    "createdByUniqueName": row.created_by_unique_name,
                    "updatedAt": row.updated_at,
                }));
                Ok(Some((digest, row.updated_at, row.retention_due_at)))
            }
            Some(PeopleRecordRef::BitbucketIdentity(key)) => {
                let Some(row) = (match key {
                    TextKeyRef::Exact(user_uuid) => sqlx::query_as::<_, BitbucketIdentityHashRow>(
                        "SELECT user_uuid, account_id, display_name, last_seen_at, retention_due_at
                             FROM bitbucket_workspace_identities
                             WHERE workspace_id = $1 AND user_uuid = $2",
                    )
                    .bind(workspace_id)
                    .bind(user_uuid)
                    .fetch_optional(connection)
                    .await?,
                    TextKeyRef::Sha256(hex) => sqlx::query_as::<_, BitbucketIdentityHashRow>(
                        "SELECT user_uuid, account_id, display_name, last_seen_at, retention_due_at
                             FROM bitbucket_workspace_identities
                             WHERE workspace_id = $1
                               AND encode(sha256(convert_to(user_uuid, 'UTF8')), 'hex') = $2
                               AND (char_length('bitbucket_identity:' || user_uuid) > 256
                                    OR user_uuid LIKE 'sha256:%')
                             ORDER BY user_uuid COLLATE \"C\" ASC",
                    )
                    .bind(workspace_id)
                    .bind(hex)
                    .fetch_optional(connection)
                    .await?,
                }) else {
                    return Ok(None);
                };
                let digest = canonical_sha256_prefixed(&json!({
                    "workspaceId": workspace_id,
                    "table": "bitbucket_workspace_identities",
                    "userUuid": row.user_uuid,
                    "accountId": row.account_id,
                    "displayName": row.display_name,
                    "lastSeenAt": row.last_seen_at,
                }));
                Ok(Some((digest, row.last_seen_at, row.retention_due_at)))
            }
            Some(PeopleRecordRef::GitLabIdentity {
                project_id,
                username_lower,
            }) => {
                let Some(row) = (match username_lower {
                    TextKeyRef::Exact(username) => {
                        sqlx::query_as::<_, GitLabIdentityHashRow>(
                            "SELECT username_lower, gitlab_user_id, username, last_seen_at, retention_due_at
                             FROM gitlab_project_identities
                             WHERE workspace_id = $1 AND project_id = $2 AND username_lower = $3",
                        )
                        .bind(workspace_id)
                        .bind(project_id)
                        .bind(username)
                        .fetch_optional(connection)
                        .await?
                    }
                    TextKeyRef::Sha256(hex) => {
                        sqlx::query_as::<_, GitLabIdentityHashRow>(
                            "SELECT username_lower, gitlab_user_id, username, last_seen_at, retention_due_at
                             FROM gitlab_project_identities
                             WHERE workspace_id = $1
                               AND project_id = $2
                               AND encode(sha256(convert_to(username_lower, 'UTF8')), 'hex') = $3
                               AND (char_length('gitlab_identity:' || project_id::text || ':' || username_lower) > 256
                                    OR username_lower LIKE 'sha256:%')
                             ORDER BY project_id ASC, username_lower COLLATE \"C\" ASC",
                        )
                        .bind(workspace_id)
                        .bind(project_id)
                        .bind(hex)
                        .fetch_optional(connection)
                        .await?
                    }
                }) else {
                    return Ok(None);
                };
                let digest = canonical_sha256_prefixed(&json!({
                    "workspaceId": workspace_id,
                    "table": "gitlab_project_identities",
                    "projectId": project_id,
                    "usernameLower": row.username_lower,
                    "gitlabUserId": row.gitlab_user_id,
                    "username": row.username,
                    "lastSeenAt": row.last_seen_at,
                }));
                Ok(Some((digest, row.last_seen_at, row.retention_due_at)))
            }
            Some(PeopleRecordRef::GitLabMrAuthor {
                project_id,
                merge_request_iid,
            }) => {
                let Some(row) = sqlx::query_as::<_, GitLabMrAuthorHashRow>(
                    "SELECT author_user_id, author_username, updated_at, retention_due_at
                     FROM gitlab_observed_mrs
                     WHERE workspace_id = $1 AND project_id = $2 AND merge_request_iid = $3",
                )
                .bind(workspace_id)
                .bind(project_id)
                .bind(merge_request_iid)
                .fetch_optional(connection)
                .await?
                else {
                    return Ok(None);
                };
                let digest = canonical_sha256_prefixed(&json!({
                    "workspaceId": workspace_id,
                    "table": "gitlab_observed_mrs",
                    "projectId": project_id,
                    "mergeRequestIid": merge_request_iid,
                    "authorUserId": row.author_user_id,
                    "authorUsername": row.author_username,
                    "updatedAt": row.updated_at,
                }));
                Ok(Some((digest, row.updated_at, row.retention_due_at)))
            }
            Some(PeopleRecordRef::GitLabRetrospectiveApproval {
                project_id,
                merge_request_iid,
            }) => {
                let Some(row) = sqlx::query_as::<_, GitLabApprovalHashRow>(
                    "SELECT approver_member_id, approver_gitlab_username, approver_email,
                            approved_at, retention_due_at
                     FROM gitlab_retrospective_approvals
                     WHERE workspace_id = $1 AND project_id = $2 AND merge_request_iid = $3",
                )
                .bind(workspace_id)
                .bind(project_id)
                .bind(merge_request_iid)
                .fetch_optional(connection)
                .await?
                else {
                    return Ok(None);
                };
                let digest = canonical_sha256_prefixed(&json!({
                    "workspaceId": workspace_id,
                    "table": "gitlab_retrospective_approvals",
                    "projectId": project_id,
                    "mergeRequestIid": merge_request_iid,
                    "approverMemberId": row.approver_member_id,
                    "approverGitlabUsername": row.approver_gitlab_username,
                    "approverEmail": row.approver_email,
                    "approvedAt": row.approved_at,
                }));
                Ok(Some((digest, row.approved_at, row.retention_due_at)))
            }
            Some(PeopleRecordRef::TrainingSnapshot(provider)) => {
                let Some(row) = sqlx::query_as::<_, TrainingSnapshotHashRow>(
                    "SELECT as_of, complete, snapshot, retention_due_at
                     FROM training_completion_snapshots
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
                    "table": "training_completion_snapshots",
                    "provider": provider,
                    "asOf": row.as_of,
                    "complete": row.complete,
                    "snapshot": row.snapshot,
                }));
                Ok(Some((digest, row.as_of, row.retention_due_at)))
            }
            Some(PeopleRecordRef::PeopleJoinsScreeningImport(import_id)) => {
                let Some(row) = sqlx::query_as::<_, PeopleJoinsImportHashRow>(
                    "SELECT source_kind, source_name, file_name, source_sha256, complete,
                            record_count, records, imported_by_member_id, imported_at,
                            retention_due_at
                     FROM people_joins_screening_imports
                     WHERE workspace_id = $1 AND id = $2",
                )
                .bind(workspace_id)
                .bind(import_id)
                .fetch_optional(connection)
                .await?
                else {
                    return Ok(None);
                };
                let digest = canonical_sha256_prefixed(&json!({
                    "workspaceId": workspace_id,
                    "table": "people_joins_screening_imports",
                    "id": import_id,
                    "sourceKind": row.source_kind,
                    "sourceName": row.source_name,
                    "fileName": row.file_name,
                    "sourceSha256": row.source_sha256,
                    "complete": row.complete,
                    "recordCount": row.record_count,
                    "records": row.records,
                    "importedByMemberId": row.imported_by_member_id,
                    "importedAt": row.imported_at,
                }));
                Ok(Some((digest, row.imported_at, row.retention_due_at)))
            }
            Some(PeopleRecordRef::PeopleJoinsTrainingImport(import_id)) => {
                let Some(row) = sqlx::query_as::<_, PeopleJoinsImportHashRow>(
                    "SELECT source_kind, source_name, file_name, source_sha256, complete,
                            record_count, records, imported_by_member_id, imported_at,
                            retention_due_at
                     FROM people_joins_training_imports
                     WHERE workspace_id = $1 AND id = $2",
                )
                .bind(workspace_id)
                .bind(import_id)
                .fetch_optional(connection)
                .await?
                else {
                    return Ok(None);
                };
                let digest = canonical_sha256_prefixed(&json!({
                    "workspaceId": workspace_id,
                    "table": "people_joins_training_imports",
                    "id": import_id,
                    "sourceKind": row.source_kind,
                    "sourceName": row.source_name,
                    "fileName": row.file_name,
                    "sourceSha256": row.source_sha256,
                    "complete": row.complete,
                    "recordCount": row.record_count,
                    "records": row.records,
                    "importedByMemberId": row.imported_by_member_id,
                    "importedAt": row.imported_at,
                }));
                Ok(Some((digest, row.imported_at, row.retention_due_at)))
            }
            Some(PeopleRecordRef::VendorContact(id)) => {
                let row = sqlx::query_as::<_, (Value, DateTime<Utc>, Option<DateTime<Utc>>)>(
                    "SELECT to_jsonb(c) - 'retention_due_at', recorded_at, retention_due_at
                     FROM vendor_contacts c WHERE workspace_id = $1 AND id = $2",
                )
                .bind(workspace_id)
                .bind(id)
                .fetch_optional(connection)
                .await?;
                Ok(row.map(|(contact, recorded, due)| {
                    (
                        canonical_sha256_prefixed(
                            &json!({"table":"vendor_contacts","contact":contact}),
                        ),
                        recorded,
                        due,
                    )
                }))
            }
            Some(PeopleRecordRef::AccountAsset(asset_id)) => {
                let Some(row) = sqlx::query_as::<_, AccountAssetHashRow>(
                    "SELECT asset.provider, asset.source, asset.provider_id, asset.name,
                            asset.state, asset.owner_member_id, asset.classification,
                            asset.details, asset.first_seen_at, asset.last_seen_at,
                            asset.retention_due_at,
                            COALESCE((SELECT jsonb_agg(jsonb_build_object(
                                                 'at', event.at, 'event', event.event,
                                                 'before', event.before, 'after', event.after,
                                                 'memberId', event.member_id)
                                             ORDER BY event.id)
                                      FROM asset_events event
                                      WHERE (event.workspace_id, event.asset_id)
                                          = (asset.workspace_id, asset.id)),
                                     '[]'::jsonb) AS history
                     FROM assets asset
                     WHERE asset.workspace_id = $1 AND asset.id = $2 AND asset.kind = 'account'",
                )
                .bind(workspace_id)
                .bind(asset_id)
                .fetch_optional(connection)
                .await?
                else {
                    return Ok(None);
                };
                let digest = canonical_sha256_prefixed(&json!({
                    "workspaceId": workspace_id,
                    "table": "assets",
                    "id": asset_id,
                    "provider": row.provider,
                    "source": row.source,
                    "providerId": row.provider_id,
                    "name": row.name,
                    "state": row.state,
                    "ownerMemberId": row.owner_member_id,
                    "classification": row.classification,
                    "details": row.details,
                    "firstSeenAt": row.first_seen_at,
                    "lastSeenAt": row.last_seen_at,
                    "history": row.history,
                }));
                Ok(Some((digest, row.last_seen_at, row.retention_due_at)))
            }
            Some(PeopleRecordRef::CustomListRecord(id)) => {
                let Some((record, recorded_at, due)) =
                    sqlx::query_as::<_, (Value, DateTime<Utc>, Option<DateTime<Utc>>)>(
                        "SELECT to_jsonb(record) - 'retention_due_at', record.read_at,
                                record.retention_due_at
                         FROM custom_list_records record
                         WHERE record.workspace_id = $1 AND record.id = $2",
                    )
                    .bind(workspace_id)
                    .bind(id)
                    .fetch_optional(connection)
                    .await?
                else {
                    return Ok(None);
                };
                let digest = canonical_sha256_prefixed(
                    &json!({"table": "custom_list_records", "record": record}),
                );
                Ok(Some((digest, recorded_at, due)))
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
struct TextPkDueLockRow {
    pk_text: String,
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

/// SQL: whether `account`, a row of `people_source_accounts`, is an account of `person`, a row of
/// `policy_directory_people`: the entry names it, or has its email while neither the entry names another
/// account of the provider nor anybody else in People has the account or may have used it under the email.
fn person_account() -> String {
    // An account made after an earlier holder of the address left was never theirs.
    let before_other_came = before_other_came_sql("account.created_on", "account.state_since");
    format!(
        "account.workspace_id = person.workspace_id
    AND (person.external_ref = account.provider || ':' || account.account_id
         OR (split_part(COALESCE(person.external_ref, ''), ':', 1) <> account.provider
             AND lower(btrim(person.email)) = lower(btrim(account.email))
             AND NOT EXISTS (
                 SELECT 1 FROM policy_directory_people other
                 WHERE other.workspace_id = person.workspace_id AND other.id <> person.id
                   AND (other.external_ref = account.provider || ':' || account.account_id
                        OR (lower(btrim(other.email)) = lower(btrim(account.email))
                            AND NOT (account.state IN ('deleted', 'suspended') AND {before_other_came})
                            AND NOT COALESCE(NOT other.active AND other.left_on < account.created_on
                                             AND {NOT_HELD_OTHER}, false))))))"
    )
}

/// The accounts that share the address of a person about to be erased with somebody else and are not
/// known to be only one of theirs, by number in `system_accounts` and in its history, and by provider
/// and ID in the people source. An account they once had under another name counts as well, unless that
/// name is somebody else's in People or the account came back as somebody else's. A system says when it first listed an account to us, not when the
/// account was made, so that rules nothing out. Those the erasure takes are still in it; what is left of
/// them afterwards was kept.
pub(crate) async fn shared_accounts(
    connection: &mut PgConnection,
    workspace_id: &str,
    record_id: &str,
) -> Result<Value, sqlx::Error> {
    let others = SYSTEM_ACCOUNT.replace("person.", "other.");
    // The accounts that are or once were the person's come first, so that only those are compared with
    // everybody else in People.
    let left_on = "(SELECT left_on FROM person)";
    let came_back = system_account_history::came_back("account", left_on);
    let row_came_back = format!(
        "EXISTS (
             SELECT 1 FROM system_account_history said
             WHERE (said.workspace_id, said.provider, said.account_key, said.last_read_at)
                   = (account.workspace_id, account.provider, account.account_key, account.last_listed_at)
               AND {})",
        system_account_history::came_back("said", left_on)
    );
    let shared = |table: &str, came_back: &str| {
        format!(
            "WITH account AS MATERIALIZED (
                 SELECT account.*, person.id AS person_id, {SYSTEM_ACCOUNT} AS has_address
                 FROM person JOIN {table} account ON account.workspace_id = $1
                 WHERE {SYSTEM_ACCOUNT}
                    OR (account.provider, account.account_key) IN (SELECT provider, account_key FROM own))
             SELECT jsonb_agg(account.id) FROM account
             CROSS JOIN LATERAL (
                 SELECT count(*) AS found,
                        count(*) FILTER (WHERE (other.member_id = ANY(account.linked_members)) IS NOT TRUE) AS unlinked
                 FROM policy_directory_people other
                 WHERE other.workspace_id = $1 AND other.id <> account.person_id AND {others}) AS other
             WHERE account.has_address AND other.unlinked > 0
                OR other.found = 0
                   AND (account.provider, account.account_key) IN (SELECT provider, account_key FROM own)
                   AND (account.has_address OR NOT {came_back})"
        )
    };
    let listed = shared("system_accounts", &row_came_back);
    let past = shared("system_account_history", &came_back);
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "WITH person AS (
             SELECT * FROM policy_directory_people
             WHERE workspace_id = $1 AND $2 IN ('person:' || id, 'member:' || member_id)),
         own AS MATERIALIZED (
             SELECT DISTINCT account.provider, account.account_key
             FROM person JOIN system_account_history account ON account.workspace_id = $1 AND {SYSTEM_ACCOUNT})
         SELECT jsonb_build_object(
             'person', (SELECT id FROM person),
             'listed', COALESCE(({listed}), '[]'),
             'past', COALESCE(({past}), '[]'),
             'source', COALESCE((
                 SELECT jsonb_agg(DISTINCT jsonb_build_array(account.provider, account.account_id))
                 FROM person
                 JOIN people_source_accounts account
                   ON account.workspace_id = person.workspace_id
                  AND lower(btrim(account.email)) = lower(btrim(person.email))
                 JOIN policy_directory_people other
                   ON other.workspace_id = person.workspace_id AND other.id <> person.id
                  AND lower(btrim(other.email)) = lower(btrim(account.email))
                 WHERE NOT EXISTS (
                     SELECT 1 FROM policy_directory_people named
                     WHERE named.workspace_id = person.workspace_id
                       AND named.external_ref = account.provider || ':' || account.account_id)
                   AND (account.created_on > person.left_on) IS NOT TRUE), '[]'))"
    )))
    .bind(workspace_id)
    .bind(record_id)
    .fetch_one(connection)
    .await
}

/// Locks the people source and the systems whose accounts are listed before a person, as a read of
/// them does, so that an erasure and a read wait for each other in one order.
pub(crate) async fn lock_people_sources(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<(), AppError> {
    for statement in [
        "SELECT 1 FROM people_sources WHERE workspace_id = $1 FOR UPDATE",
        "SELECT 1 FROM system_account_sources WHERE workspace_id = $1
         ORDER BY provider COLLATE \"C\" FOR UPDATE",
    ] {
        sqlx::query(statement)
            .bind(workspace_id)
            .execute(&mut *connection)
            .await
            .map_err(database_unavailable)?;
    }
    Ok(())
}

/// Replaces every leaver and new hire in the stored copies of summary emails with the general line a
/// shared channel gets. Such a line holds a name without an ID, so the person's own line cannot be told
/// from another's. A line stored before it said whether it names somebody is replaced too.
const ERASE_NAMES_IN_SUMMARIES: &str = "UPDATE notification_deliveries delivery
    SET message = jsonb_set(delivery.message, '{lines}', (
        SELECT jsonb_agg(CASE
            WHEN line->'newHire' = 'true' THEN line || jsonb_build_object('title',
                CASE WHEN line->'overdue' = 'true' THEN 'A new hire step is overdue' ELSE 'A new hire step is due soon' END)
            WHEN line->'leaver' = 'true' THEN line || jsonb_build_object('title', 'Offboarding is overdue')
            WHEN line->'leaver' = 'false' THEN line
            ELSE line || jsonb_build_object('title',
                CASE WHEN line->'overdue' = 'true' THEN 'Overdue item' ELSE 'Item due soon' END)
            END ORDER BY place)
        FROM jsonb_array_elements(delivery.message->'lines') WITH ORDINALITY AS listed(line, place)))
    WHERE delivery.workspace_id = $1 AND delivery.channel = 'email' AND delivery.event = 'work_digest'
      AND EXISTS (SELECT 1 FROM jsonb_array_elements(delivery.message->'lines') line
                  WHERE line->'newHire' = 'true' OR line->'leaver' IS DISTINCT FROM 'false')";

/// Clears what a person's entry in People says about them. The entry stays, because policy rounds,
/// trainings and departures refer to it: under the member ID of a former member, otherwise under its
/// number. An entry of somebody who works here now keeps its details. The accounts of the person that
/// the people source no longer lists go, and one it still lists goes once it does not. A reference
/// somebody typed goes too. Activity keeps which details were once corrected without their values, and
/// so do the technical copies of replies kept for repeated calls. Notices about their departures and
/// first weeks stay without the name, and the stored summary emails without any leaver's or new hire's.
/// What they stated about their own computer goes.
async fn erase_person_details(
    connection: &mut PgConnection,
    workspace_id: &str,
    person_id: i64,
) -> Result<(), AppError> {
    open_compliance_hibob::hibob::erase_person(&mut *connection, workspace_id, person_id)
        .await
        .map_err(database_unavailable)?;
    let person_account = person_account();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DELETE FROM people_source_accounts account
         USING policy_directory_people person
         WHERE person.workspace_id = $1 AND person.id = $2 AND NOT person.active
           AND account.state = 'deleted' AND {person_account}"
    )))
    .bind(workspace_id)
    .bind(person_id)
    .execute(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    // An address can belong to somebody new, so by email only the account of a leaver is theirs.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE people_source_accounts account SET erased_person_id = person.id
         FROM policy_directory_people person
         WHERE person.workspace_id = $1 AND person.id = $2 AND NOT person.active
           AND {person_account}
           AND (person.external_ref = account.provider || ':' || account.account_id
                OR account.state = 'suspended')"
    )))
    .bind(workspace_id)
    .bind(person_id)
    .execute(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    // What the connected systems list of a leaver goes too: at once where the access ended, and an
    // account a system still lists goes once it does not.
    let accounts = |of_other: &str| {
        format!(
            "account.workspace_id = person.workspace_id
         AND person.workspace_id = $1 AND person.id = $2 AND NOT person.active
         AND {SYSTEM_ACCOUNT}
         AND NOT EXISTS (
             SELECT 1 FROM policy_directory_people other
             WHERE other.workspace_id = person.workspace_id AND other.id <> person.id
               AND {of_other})"
        )
    };
    system_account_history::mark_erased(
        &mut *connection,
        workspace_id,
        person_id,
        &accounts(&system_account_history::of_other()),
    )
    .await?;
    let accounts = accounts(&of_other(
        "account.first_listed_at",
        "COALESCE(account.closed_at, account.superseded_at)",
    ));
    for statement in [
        format!(
            "DELETE FROM system_accounts account USING policy_directory_people person
             WHERE account.workspace_id = $1 AND {accounts}
               AND COALESCE(account.closed_at, account.superseded_at) IS NOT NULL"
        ),
        format!(
            "UPDATE system_accounts account SET erased_person_id = person.id
             FROM policy_directory_people person
             WHERE account.workspace_id = $1 AND {accounts}"
        ),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .bind(workspace_id)
            .bind(person_id)
            .execute(&mut *connection)
            .await
            .map_err(database_unavailable)?;
    }
    system_account_history::clear_erased(&mut *connection, workspace_id, None).await?;
    let name: Option<String> = sqlx::query_scalar(
        "UPDATE policy_directory_people person
         SET display_name = COALESCE(left(person.member_id, 160), 'Person ' || person.id),
             email = NULL, department = NULL,
             external_ref = CASE WHEN person.external_ref ~ $3 THEN person.external_ref END,
             details_erased_at = statement_timestamp(), erasure_unfinished = false, updated_at = statement_timestamp()
         WHERE person.workspace_id = $1 AND person.id = $2 AND NOT person.active
         RETURNING person.display_name",
    )
    .bind(workspace_id)
    .bind(person_id)
    .bind(ROSTER_REF_PATTERN)
    .fetch_optional(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    sqlx::query(
        "UPDATE access_events SET person_change = person_change - 'previous' - 'new'
         WHERE workspace_id = $1 AND kind = 'people_person_corrected'
           AND person_change->>'personId' = $2::bigint::text",
    )
    .bind(workspace_id)
    .bind(person_id)
    .execute(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    let Some(name) = name else {
        return Ok(());
    };
    sqlx::query(
        "WITH askable AS (
             DELETE FROM device_statement_askable WHERE workspace_id = $1 AND person_id = $2)
         DELETE FROM device_statements WHERE workspace_id = $1 AND person_id = $2",
    )
    .bind(workspace_id)
    .bind(person_id)
    .execute(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    sqlx::query(
        "UPDATE policy_directory_person_departures SET roster_ref = NULL
         WHERE workspace_id = $1 AND person_id = $2 AND roster_ref !~ $3",
    )
    .bind(workspace_id)
    .bind(person_id)
    .bind(ROSTER_REF_PATTERN)
    .execute(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    sqlx::query(
        "UPDATE policy_distribution_requests
         SET response_json = erase_person_in_reply(response_json, $2::bigint::text, $3)
         WHERE workspace_id = $1
           -- A quick look for the ID; the function then finds the person exactly.
           AND strpos(response_json::text, '\"' || $2::bigint || '\"') > 0
           AND response_json IS DISTINCT FROM erase_person_in_reply(response_json, $2::bigint::text, $3)",
    )
    .bind(workspace_id)
    .bind(person_id)
    .bind(&name)
    .execute(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    sqlx::query("SELECT erase_person_in_notices($1, $2, $3)")
        .bind(workspace_id)
        .bind(person_id)
        .bind(&name)
        .execute(&mut *connection)
        .await
        .map_err(database_unavailable)?;
    sqlx::query(ERASE_NAMES_IN_SUMMARIES)
        .bind(workspace_id)
        .execute(&mut *connection)
        .await
        .map_err(database_unavailable)?;
    Ok(())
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
            match parse_connector_receipt_record_id(params.record_id) {
                Some(ConnectorReceiptRecordRef::Check(check_id)) => {
                    let Some(row) = sqlx::query_as::<_, LockStateRow>(concat!(
                        "SELECT CASE WHEN ",
                        check_has_evidence!(),
                        " THEN NULL ELSE tombstoned_at END AS tombstoned_at,
                             retention_due_at, statement_timestamp() AS now_ts
                     FROM checks
                     WHERE workspace_id = $1 AND id = $2
                     FOR UPDATE"
                    ))
                    .bind(params.workspace_id)
                    .bind(check_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(database_unavailable)?
                    else {
                        return Err(not_found());
                    };
                    if row.tombstoned_at.is_some() {
                        return Ok(DeleteRecordOutcome::AlreadyTombstoned);
                    }
                    if params.verify_due && row.retention_due_at.is_none_or(|due| due > row.now_ts)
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

                    crate::audit_engagement::phases::evidence_changed(
                        tx,
                        params.workspace_id,
                        Some(check_id),
                        None,
                    )
                    .await?;
                    let tombstone = insert_tombstone(
                        tx,
                        &params,
                        &original_digest,
                        recorded_at,
                        retention_due_at,
                    )
                    .await
                    .map_err(database_unavailable)?;

                    sqlx::query(
                        "DELETE FROM observations WHERE workspace_id = $1 AND check_id = $2",
                    )
                    .bind(params.workspace_id)
                    .bind(check_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(database_unavailable)?;

                    // Persist run-proof closure onto any auto-closed `connector_check` remediation
                    // task whose failing check OR proving passing check is about to lose its
                    // `connector_check_records` row, so the task remains closed without the deleted
                    // rows. Only tasks that already have a real proving check matching `$2` are
                    // locked (strictly in `ORDER BY t.id ASC FOR UPDATE`, `CR.2`).
                    sqlx::query(
                        "WITH rec AS (
                             SELECT provider, rule_id, target_id
                             FROM connector_check_records
                             WHERE workspace_id = $1 AND check_id = $2
                         ),
                         resolved AS MATERIALIZED (
                             SELECT t.id,
                                    proof.id AS proof_check_id,
                                    proof.checked_at AS proof_checked_at
                             FROM remediation_tasks t
                             CROSS JOIN LATERAL (
                                 SELECT connector_check_fixed_by($1, t.failure_check_id) AS proof_id
                             ) f
                             JOIN checks proof
                               ON (proof.workspace_id, proof.id) = ($1, f.proof_id)
                             WHERE t.workspace_id = $1
                               AND t.source_kind = 'connector_check'
                               AND t.verified_at IS NULL
                               AND t.proof_check_id IS NULL
                               AND t.closure_note IS NULL
                               AND (
                                   t.failure_check_id = $2
                                   OR t.source_id IN (
                                       SELECT jsonb_build_array(rec.provider, rec.rule_id, rec.target_id)::text
                                       FROM rec
                                   )
                               )
                               AND f.proof_id IS NOT NULL
                               AND (t.failure_check_id = $2 OR f.proof_id = $2)
                         ),
                         locked AS MATERIALIZED (
                             SELECT t.id, r.proof_check_id, r.proof_checked_at
                             FROM remediation_tasks t
                             JOIN resolved r ON r.id = t.id
                             WHERE t.workspace_id = $1
                               AND t.verified_at IS NULL
                               AND t.proof_check_id IS NULL
                               AND t.closure_note IS NULL
                             ORDER BY t.id ASC
                             FOR UPDATE OF t
                         )
                         UPDATE remediation_tasks t
                         SET proof_check_id = l.proof_check_id,
                             verified_at = l.proof_checked_at,
                             fix_document_id = NULL,
                             fix_document_version = NULL,
                             fixed_by = NULL,
                             fixed_at = NULL
                         FROM locked l
                         WHERE t.workspace_id = $1 AND t.id = l.id",
                    )
                    .bind(params.workspace_id)
                    .bind(check_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(database_unavailable)?;

                    // Keep the test and when a later run on the same target replaced the result:
                    // nothing can tell once the record is gone. An imported Prowler finding is no
                    // test's result.
                    sqlx::query(
                        "INSERT INTO deleted_connector_results
                             (workspace_id, check_id, provider, rule_id, replaced_at)
                         SELECT record.workspace_id, record.check_id, record.provider, record.rule_id,
                                (SELECT min(later.checked_at)
                                 FROM connector_check_records newer
                                 JOIN checks later
                                   ON (later.workspace_id, later.id) = (newer.workspace_id, newer.check_id)
                                 WHERE (newer.workspace_id, newer.provider, newer.rule_id, newer.target_id)
                                     = (record.workspace_id, record.provider, record.rule_id, record.target_id)
                                   AND later.checked_at > deleted.checked_at)
                         FROM connector_check_records record
                         JOIN checks deleted
                           ON (deleted.workspace_id, deleted.id) = (record.workspace_id, record.check_id)
                         WHERE record.workspace_id = $1 AND record.check_id = $2
                           AND record.target_id NOT LIKE 'prowler:%'
                         UNION ALL
                         SELECT reported.workspace_id, reported.check_id, NULL, reported.rule_id,
                                (SELECT min(later.checked_at)
                                 FROM custom_rule_results newer
                                 JOIN checks later
                                   ON (later.workspace_id, later.id) = (newer.workspace_id, newer.check_id)
                                 WHERE (newer.workspace_id, newer.rule_id, newer.subject)
                                     = (reported.workspace_id, reported.rule_id, reported.subject)
                                   AND later.checked_at > deleted.checked_at)
                         FROM custom_rule_results reported
                         JOIN checks deleted
                           ON (deleted.workspace_id, deleted.id) = (reported.workspace_id, reported.check_id)
                         WHERE reported.workspace_id = $1 AND reported.check_id = $2
                           AND NOT EXISTS (
                               SELECT 1 FROM connector_check_records record
                               WHERE (record.workspace_id, record.check_id)
                                   = (reported.workspace_id, reported.check_id))
                         ON CONFLICT (workspace_id, check_id) DO NOTHING",
                    )
                    .bind(params.workspace_id)
                    .bind(check_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(database_unavailable)?;

                    sqlx::query(
                    "DELETE FROM connector_check_records WHERE workspace_id = $1 AND check_id = $2",
                )
                .bind(params.workspace_id)
                .bind(check_id)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;

                    // Keep the removal marker used to close disconnected tasks.
                    sqlx::query(
                        "UPDATE removed_connector_check_records SET record = NULL
                         WHERE workspace_id = $1 AND check_id = $2 AND record IS NOT NULL",
                    )
                    .bind(params.workspace_id)
                    .bind(check_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(database_unavailable)?;

                    sqlx::query(
                        "DELETE FROM custom_rule_results WHERE workspace_id = $1 AND check_id = $2",
                    )
                    .bind(params.workspace_id)
                    .bind(check_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(database_unavailable)?;

                    sqlx::query(
                        "DELETE FROM check_draft_events WHERE workspace_id = $1 AND check_id = $2",
                    )
                    .bind(params.workspace_id)
                    .bind(check_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(database_unavailable)?;

                    sqlx::query(
                        "DELETE FROM check_drafts WHERE workspace_id = $1 AND check_id = $2",
                    )
                    .bind(params.workspace_id)
                    .bind(check_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(database_unavailable)?;

                    // Remove Prowler scan findings for this check, then lock the parent scan import
                    // FOR UPDATE and tombstone its raw OCSF blob ONLY once zero active sibling
                    // findings remain for that scan.
                    let prowler_scan_ids: Vec<i64> = sqlx::query_scalar(
                        "DELETE FROM prowler_scan_findings
                     WHERE workspace_id = $1 AND check_id = $2
                     RETURNING scan_id",
                    )
                    .bind(params.workspace_id)
                    .bind(check_id)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(database_unavailable)?;

                    let unique_scan_ids: BTreeSet<i64> = prowler_scan_ids.into_iter().collect();
                    for scan_id in unique_scan_ids {
                        let _locked: Option<(Option<DateTime<Utc>>, String)> = sqlx::query_as(
                            "SELECT tombstoned_at, source_sha256
                         FROM prowler_scan_imports
                         WHERE workspace_id = $1 AND id = $2
                         FOR UPDATE",
                        )
                        .bind(params.workspace_id)
                        .bind(scan_id)
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(database_unavailable)?;

                        let tombstoned_sha: Option<String> = sqlx::query_scalar(
                            "UPDATE prowler_scan_imports
                         SET tombstoned_at = statement_timestamp()
                         WHERE workspace_id = $1
                           AND id = $2
                           AND tombstoned_at IS NULL
                           AND NOT EXISTS (
                               SELECT 1 FROM prowler_scan_findings
                               WHERE workspace_id = $1 AND scan_id = $2
                           )
                         RETURNING source_sha256",
                        )
                        .bind(params.workspace_id)
                        .bind(scan_id)
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(database_unavailable)?;

                        if let Some(sha) = tombstoned_sha {
                            candidate_digests.push(sha);
                        }
                    }

                    let capture_digest: Option<Option<String>> = sqlx::query_scalar(
                        "SELECT artifact_digest FROM github_change_captures
                     WHERE workspace_id = $1 AND check_id = $2
                     FOR UPDATE",
                    )
                    .bind(params.workspace_id)
                    .bind(check_id)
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
                        .bind(check_id)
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
                            .bind(check_id)
                            .execute(&mut *tx)
                            .await
                            .map_err(database_unavailable)?;
                        } else {
                            sqlx::query(
                                "DELETE FROM github_change_captures
                             WHERE workspace_id = $1 AND check_id = $2",
                            )
                            .bind(params.workspace_id)
                            .bind(check_id)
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
                    .bind(check_id)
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
                    .bind(check_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(database_unavailable)?;

                    sqlx::query(
                        "UPDATE checks
                     SET tombstoned_at = COALESCE(tombstoned_at, statement_timestamp()),
                         description = '[Deleted under retention]',
                         repository = '[deleted]'
                     WHERE workspace_id = $1 AND id = $2",
                    )
                    .bind(params.workspace_id)
                    .bind(check_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(database_unavailable)?;

                    crate::audit_engagement::phases::evidence_changed(
                        tx,
                        params.workspace_id,
                        Some(check_id),
                        None,
                    )
                    .await?;
                    Ok(DeleteRecordOutcome::Deleted(Box::new(
                        DeletedRecordOutcome {
                            tombstone,
                            candidate_digests,
                        },
                    )))
                }
                None => Err(not_found()),
            }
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
            if params.verify_due && row.retention_due_at.is_none_or(|due| due > row.now_ts) {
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

            crate::audit_engagement::phases::evidence_changed(
                tx,
                params.workspace_id,
                None,
                Some((document_id, version)),
            )
            .await?;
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
                   AND NOT EXISTS (
                       SELECT 1 FROM audit_engagement_feedback f
                       JOIN audit_engagements e
                         ON (e.workspace_id, e.id) = (f.workspace_id, f.engagement_id)
                       WHERE (f.workspace_id, f.attachment_document_id, f.attachment_document_version)
                           = (r.workspace_id, r.document_id, r.document_version)
                         AND e.completed_at IS NULL
                         AND e.revoked_at IS NULL
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM audit_engagement_request_answers a
                       JOIN audit_engagement_requests q
                         ON (q.workspace_id, q.id) = (a.workspace_id, a.request_id)
                       JOIN audit_engagements e
                         ON (e.workspace_id, e.id) = (q.workspace_id, q.engagement_id)
                       WHERE (a.workspace_id, a.attachment_document_id, a.attachment_document_version)
                           = (r.workspace_id, r.document_id, r.document_version)
                         AND a.discarded_at IS NULL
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

            crate::audit_engagement::phases::evidence_changed(
                tx,
                params.workspace_id,
                None,
                Some((document_id, version)),
            )
            .await?;
            Ok(DeleteRecordOutcome::Deleted(Box::new(
                DeletedRecordOutcome {
                    tombstone,
                    candidate_digests,
                },
            )))
        }
        EvidenceRetentionClass::PeopleRecords => match parse_people_record_id(params.record_id) {
            Some(PeopleRecordRef::Member(member_id)) => {
                lock_people_sources(tx, params.workspace_id).await?;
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
                if params.verify_due && row.retention_due_at.is_none_or(|due| due > row.now_ts) {
                    return Ok(DeleteRecordOutcome::NoLongerDue);
                }
                // Locked before the holds are read, so that nobody puts one on an approval in between.
                sqlx::query(
                    "SELECT 1 FROM gitlab_retrospective_approvals
                     WHERE workspace_id = $1 AND approver_member_id = $2
                       AND approver_email IS NOT NULL
                     ORDER BY project_id, merge_request_iid
                     FOR UPDATE",
                )
                .bind(params.workspace_id)
                .bind(member_id)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;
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

                // Their entry in People keeps its place in policy rounds and trainings under the member
                // ID, without their details. Somebody who works here again without an account keeps the
                // entry they have now, and only the old corrections go.
                let entry: Option<i64> = sqlx::query_scalar(
                    "SELECT id FROM policy_directory_people
                     WHERE workspace_id = $1 AND member_id = $2",
                )
                .bind(params.workspace_id)
                .bind(member_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(database_unavailable)?;
                if let Some(person_id) = entry {
                    erase_person_details(tx, params.workspace_id, person_id).await?;
                }

                // An approval of a GitLab emergency change from before the email was left out holds it.
                sqlx::query(
                    "UPDATE gitlab_retrospective_approvals SET approver_email = NULL
                     WHERE workspace_id = $1 AND approver_member_id = $2
                       AND approver_email IS NOT NULL",
                )
                .bind(params.workspace_id)
                .bind(member_id)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;

                // Their name-change events keep the names they had: the event stays, the names go.
                sqlx::query(
                    "UPDATE access_events SET member_name_change = NULL
                     WHERE workspace_id = $1 AND member_id = $2
                       AND member_name_change IS NOT NULL",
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
                    let request_digest = canonical_sha256_prefixed(&req_row.request);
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

                Ok(DeleteRecordOutcome::Deleted(Box::new(
                    DeletedRecordOutcome {
                        tombstone,
                        candidate_digests,
                    },
                )))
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
                if params.verify_due && row.retention_due_at.is_none_or(|due| due > row.now_ts) {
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

                Ok(DeleteRecordOutcome::Deleted(Box::new(
                    DeletedRecordOutcome {
                        tombstone,
                        candidate_digests,
                    },
                )))
            }
            Some(PeopleRecordRef::HrRoster(provider)) => {
                let is_hibob = provider
                    == open_compliance_connectors::connector_contract::Provider::Hibob.as_str();
                if is_hibob {
                    open_compliance_hibob::hibob::lock_erasures(&mut *tx, params.workspace_id)
                        .await
                        .map_err(database_unavailable)?;
                }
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
                if params.verify_due && row.retention_due_at.is_none_or(|due| due > row.now_ts) {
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
                // Deleting an old roster by age settles nobody; only an erasure is such a decision.
                if is_hibob && params.trigger == DeletionTrigger::DsrErasure {
                    open_compliance_hibob::hibob::erase_roster(&mut *tx, params.workspace_id)
                        .await
                        .map_err(database_unavailable)?;
                }

                Ok(DeleteRecordOutcome::Deleted(Box::new(
                    DeletedRecordOutcome {
                        tombstone,
                        candidate_digests,
                    },
                )))
            }
            Some(PeopleRecordRef::AzureDevOpsIdentity(key)) => {
                let Some(row) = (match key {
                    TextKeyRef::Exact(identity_key) => sqlx::query_as::<_, TextPkDueLockRow>(
                        "SELECT identity_key AS pk_text, retention_due_at,
                                    statement_timestamp() AS now_ts
                             FROM azure_devops_identities
                             WHERE workspace_id = $1 AND identity_key = $2
                             FOR UPDATE",
                    )
                    .bind(params.workspace_id)
                    .bind(identity_key)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(database_unavailable)?,
                    TextKeyRef::Sha256(hex) => sqlx::query_as::<_, TextPkDueLockRow>(
                        "SELECT identity_key AS pk_text, retention_due_at,
                                    statement_timestamp() AS now_ts
                             FROM azure_devops_identities
                             WHERE workspace_id = $1
                               AND encode(sha256(convert_to(identity_key, 'UTF8')), 'hex') = $2
                               AND (char_length('azure_devops_identity:' || identity_key) > 256
                                    OR identity_key LIKE 'sha256:%')
                             ORDER BY identity_key COLLATE \"C\" ASC
                             FOR UPDATE",
                    )
                    .bind(params.workspace_id)
                    .bind(hex)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(database_unavailable)?,
                }) else {
                    return Err(not_found());
                };
                if params.verify_due && row.retention_due_at.is_none_or(|due| due > row.now_ts) {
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
                    "DELETE FROM azure_devops_identities
                     WHERE workspace_id = $1 AND identity_key = $2",
                )
                .bind(params.workspace_id)
                .bind(&row.pk_text)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;
                Ok(DeleteRecordOutcome::Deleted(Box::new(
                    DeletedRecordOutcome {
                        tombstone,
                        candidate_digests,
                    },
                )))
            }
            Some(PeopleRecordRef::AzureDevOpsPrAuthor {
                repository_id,
                pull_request_id,
            }) => {
                let Some(row) = (match repository_id {
                    TextKeyRef::Exact(repo_id) => {
                        sqlx::query_as::<_, TextPkDueLockRow>(
                            "SELECT repository_id AS pk_text, retention_due_at,
                                    statement_timestamp() AS now_ts
                             FROM azure_devops_pr_authors
                             WHERE workspace_id = $1 AND repository_id = $2 AND pull_request_id = $3
                             FOR UPDATE",
                        )
                        .bind(params.workspace_id)
                        .bind(repo_id)
                        .bind(pull_request_id)
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(database_unavailable)?
                    }
                    TextKeyRef::Sha256(hex) => {
                        sqlx::query_as::<_, TextPkDueLockRow>(
                            "SELECT repository_id AS pk_text, retention_due_at,
                                    statement_timestamp() AS now_ts
                             FROM azure_devops_pr_authors
                             WHERE workspace_id = $1
                               AND pull_request_id = $3
                               AND encode(sha256(convert_to(repository_id, 'UTF8')), 'hex') = $2
                               AND (char_length('azure_devops_pr_author:' || repository_id || ':' || pull_request_id::text) > 256
                                    OR repository_id LIKE 'sha256:%')
                             ORDER BY repository_id COLLATE \"C\" ASC, pull_request_id ASC
                             FOR UPDATE",
                        )
                        .bind(params.workspace_id)
                        .bind(hex)
                        .bind(pull_request_id)
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(database_unavailable)?
                    }
                }) else {
                    return Err(not_found());
                };
                if params.verify_due && row.retention_due_at.is_none_or(|due| due > row.now_ts) {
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
                    "DELETE FROM azure_devops_pr_authors
                     WHERE workspace_id = $1 AND repository_id = $2 AND pull_request_id = $3",
                )
                .bind(params.workspace_id)
                .bind(&row.pk_text)
                .bind(pull_request_id)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;
                Ok(DeleteRecordOutcome::Deleted(Box::new(
                    DeletedRecordOutcome {
                        tombstone,
                        candidate_digests,
                    },
                )))
            }
            Some(PeopleRecordRef::BitbucketIdentity(key)) => {
                let Some(row) = (match key {
                    TextKeyRef::Exact(user_uuid) => sqlx::query_as::<_, TextPkDueLockRow>(
                        "SELECT user_uuid AS pk_text, retention_due_at,
                                    statement_timestamp() AS now_ts
                             FROM bitbucket_workspace_identities
                             WHERE workspace_id = $1 AND user_uuid = $2
                             FOR UPDATE",
                    )
                    .bind(params.workspace_id)
                    .bind(user_uuid)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(database_unavailable)?,
                    TextKeyRef::Sha256(hex) => sqlx::query_as::<_, TextPkDueLockRow>(
                        "SELECT user_uuid AS pk_text, retention_due_at,
                                    statement_timestamp() AS now_ts
                             FROM bitbucket_workspace_identities
                             WHERE workspace_id = $1
                               AND encode(sha256(convert_to(user_uuid, 'UTF8')), 'hex') = $2
                               AND (char_length('bitbucket_identity:' || user_uuid) > 256
                                    OR user_uuid LIKE 'sha256:%')
                             ORDER BY user_uuid COLLATE \"C\" ASC
                             FOR UPDATE",
                    )
                    .bind(params.workspace_id)
                    .bind(hex)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(database_unavailable)?,
                }) else {
                    return Err(not_found());
                };
                if params.verify_due && row.retention_due_at.is_none_or(|due| due > row.now_ts) {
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
                    "DELETE FROM bitbucket_workspace_identities
                     WHERE workspace_id = $1 AND user_uuid = $2",
                )
                .bind(params.workspace_id)
                .bind(&row.pk_text)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;
                Ok(DeleteRecordOutcome::Deleted(Box::new(
                    DeletedRecordOutcome {
                        tombstone,
                        candidate_digests,
                    },
                )))
            }
            Some(PeopleRecordRef::GitLabIdentity {
                project_id,
                username_lower,
            }) => {
                let Some(row) = (match username_lower {
                    TextKeyRef::Exact(username) => {
                        sqlx::query_as::<_, TextPkDueLockRow>(
                            "SELECT username_lower AS pk_text, retention_due_at,
                                    statement_timestamp() AS now_ts
                             FROM gitlab_project_identities
                             WHERE workspace_id = $1 AND project_id = $2 AND username_lower = $3
                             FOR UPDATE",
                        )
                        .bind(params.workspace_id)
                        .bind(project_id)
                        .bind(username)
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(database_unavailable)?
                    }
                    TextKeyRef::Sha256(hex) => {
                        sqlx::query_as::<_, TextPkDueLockRow>(
                            "SELECT username_lower AS pk_text, retention_due_at,
                                    statement_timestamp() AS now_ts
                             FROM gitlab_project_identities
                             WHERE workspace_id = $1
                               AND project_id = $2
                               AND encode(sha256(convert_to(username_lower, 'UTF8')), 'hex') = $3
                               AND (char_length('gitlab_identity:' || project_id::text || ':' || username_lower) > 256
                                    OR username_lower LIKE 'sha256:%')
                             ORDER BY project_id ASC, username_lower COLLATE \"C\" ASC
                             FOR UPDATE",
                        )
                        .bind(params.workspace_id)
                        .bind(project_id)
                        .bind(hex)
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(database_unavailable)?
                    }
                }) else {
                    return Err(not_found());
                };
                if params.verify_due && row.retention_due_at.is_none_or(|due| due > row.now_ts) {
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
                    "DELETE FROM gitlab_project_identities
                     WHERE workspace_id = $1 AND project_id = $2 AND username_lower = $3",
                )
                .bind(params.workspace_id)
                .bind(project_id)
                .bind(&row.pk_text)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;
                Ok(DeleteRecordOutcome::Deleted(Box::new(
                    DeletedRecordOutcome {
                        tombstone,
                        candidate_digests,
                    },
                )))
            }
            Some(PeopleRecordRef::GitLabMrAuthor {
                project_id,
                merge_request_iid,
            }) => {
                let Some(row) = sqlx::query_as::<_, DueOnlyLockRow>(
                    "SELECT retention_due_at, statement_timestamp() AS now_ts
                     FROM gitlab_observed_mrs
                     WHERE workspace_id = $1 AND project_id = $2 AND merge_request_iid = $3
                     FOR UPDATE",
                )
                .bind(params.workspace_id)
                .bind(project_id)
                .bind(merge_request_iid)
                .fetch_optional(&mut *tx)
                .await
                .map_err(database_unavailable)?
                else {
                    return Err(not_found());
                };
                if params.verify_due && row.retention_due_at.is_none_or(|due| due > row.now_ts) {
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
                    "DELETE FROM gitlab_observed_mrs
                     WHERE workspace_id = $1 AND project_id = $2 AND merge_request_iid = $3",
                )
                .bind(params.workspace_id)
                .bind(project_id)
                .bind(merge_request_iid)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;
                Ok(DeleteRecordOutcome::Deleted(Box::new(
                    DeletedRecordOutcome {
                        tombstone,
                        candidate_digests,
                    },
                )))
            }
            Some(PeopleRecordRef::GitLabRetrospectiveApproval {
                project_id,
                merge_request_iid,
            }) => {
                let Some(row) = sqlx::query_as::<_, DueOnlyLockRow>(
                    "SELECT retention_due_at, statement_timestamp() AS now_ts
                     FROM gitlab_retrospective_approvals
                     WHERE workspace_id = $1 AND project_id = $2 AND merge_request_iid = $3
                     FOR UPDATE",
                )
                .bind(params.workspace_id)
                .bind(project_id)
                .bind(merge_request_iid)
                .fetch_optional(&mut *tx)
                .await
                .map_err(database_unavailable)?
                else {
                    return Err(not_found());
                };
                if params.verify_due && row.retention_due_at.is_none_or(|due| due > row.now_ts) {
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
                    "DELETE FROM gitlab_retrospective_approvals
                     WHERE workspace_id = $1 AND project_id = $2 AND merge_request_iid = $3",
                )
                .bind(params.workspace_id)
                .bind(project_id)
                .bind(merge_request_iid)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;
                Ok(DeleteRecordOutcome::Deleted(Box::new(
                    DeletedRecordOutcome {
                        tombstone,
                        candidate_digests,
                    },
                )))
            }
            Some(PeopleRecordRef::TrainingSnapshot(provider)) => {
                let Some(row) = sqlx::query_as::<_, DueOnlyLockRow>(
                    "SELECT retention_due_at, statement_timestamp() AS now_ts
                     FROM training_completion_snapshots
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
                if params.verify_due && row.retention_due_at.is_none_or(|due| due > row.now_ts) {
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
                    "DELETE FROM training_completion_snapshots
                     WHERE workspace_id = $1 AND provider = $2",
                )
                .bind(params.workspace_id)
                .bind(provider)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;
                Ok(DeleteRecordOutcome::Deleted(Box::new(
                    DeletedRecordOutcome {
                        tombstone,
                        candidate_digests,
                    },
                )))
            }
            Some(PeopleRecordRef::PeopleJoinsScreeningImport(import_id)) => {
                let Some(row) = sqlx::query_as::<_, DueOnlyLockRow>(
                    "SELECT retention_due_at, statement_timestamp() AS now_ts
                     FROM people_joins_screening_imports
                     WHERE workspace_id = $1 AND id = $2
                     FOR UPDATE",
                )
                .bind(params.workspace_id)
                .bind(import_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(database_unavailable)?
                else {
                    return Err(not_found());
                };
                if params.verify_due && row.retention_due_at.is_none_or(|due| due > row.now_ts) {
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
                    "DELETE FROM people_joins_screening_imports
                     WHERE workspace_id = $1 AND id = $2",
                )
                .bind(params.workspace_id)
                .bind(import_id)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;
                Ok(DeleteRecordOutcome::Deleted(Box::new(
                    DeletedRecordOutcome {
                        tombstone,
                        candidate_digests,
                    },
                )))
            }
            Some(
                record @ (PeopleRecordRef::PeopleJoinsTrainingImport(_)
                | PeopleRecordRef::VendorContact(_)),
            ) => {
                let (table, id) = match record {
                    PeopleRecordRef::VendorContact(id) => ("vendor_contacts", id),
                    PeopleRecordRef::PeopleJoinsTrainingImport(id) => {
                        ("people_joins_training_imports", id)
                    }
                    _ => unreachable!(),
                };
                let Some(row) = sqlx::query_as::<_, DueOnlyLockRow>(sqlx::AssertSqlSafe(format!(
                    "SELECT retention_due_at, statement_timestamp() AS now_ts
                     FROM {table}
                     WHERE workspace_id = $1 AND id = $2
                     FOR UPDATE"
                )))
                .bind(params.workspace_id)
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(database_unavailable)?
                else {
                    return Err(not_found());
                };
                if params.verify_due && row.retention_due_at.is_none_or(|due| due > row.now_ts) {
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
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "DELETE FROM {table}
                     WHERE workspace_id = $1 AND id = $2"
                )))
                .bind(params.workspace_id)
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;
                Ok(DeleteRecordOutcome::Deleted(Box::new(
                    DeletedRecordOutcome {
                        tombstone,
                        candidate_digests,
                    },
                )))
            }
            Some(PeopleRecordRef::AccountAsset(asset_id)) => {
                let Some(row) = sqlx::query_as::<_, DueOnlyLockRow>(
                    "SELECT retention_due_at, statement_timestamp() AS now_ts
                     FROM assets
                     WHERE workspace_id = $1 AND id = $2 AND kind = 'account'
                     FOR UPDATE",
                )
                .bind(params.workspace_id)
                .bind(asset_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(database_unavailable)?
                else {
                    return Err(not_found());
                };
                if params.verify_due && row.retention_due_at.is_none_or(|due| due > row.now_ts) {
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
                // The account's history repeats its name and details, so it goes with it.
                sqlx::query("DELETE FROM asset_events WHERE workspace_id = $1 AND asset_id = $2")
                    .bind(params.workspace_id)
                    .bind(asset_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(database_unavailable)?;
                sqlx::query("DELETE FROM assets WHERE workspace_id = $1 AND id = $2")
                    .bind(params.workspace_id)
                    .bind(asset_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(database_unavailable)?;
                Ok(DeleteRecordOutcome::Deleted(Box::new(
                    DeletedRecordOutcome {
                        tombstone,
                        candidate_digests,
                    },
                )))
            }
            Some(PeopleRecordRef::CustomListRecord(id)) => {
                let Some(row) = sqlx::query_as::<_, DueOnlyLockRow>(
                    "SELECT retention_due_at, statement_timestamp() AS now_ts
                     FROM custom_list_records
                     WHERE workspace_id = $1 AND id = $2
                     FOR UPDATE",
                )
                .bind(params.workspace_id)
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(database_unavailable)?
                else {
                    return Err(not_found());
                };
                if params.verify_due && row.retention_due_at.is_none_or(|due| due > row.now_ts) {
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
                // The list then holds fewer records than were sent, so no test counts it as whole.
                sqlx::query("DELETE FROM custom_list_records WHERE workspace_id = $1 AND id = $2")
                    .bind(params.workspace_id)
                    .bind(id)
                    .execute(&mut *tx)
                    .await
                    .map_err(database_unavailable)?;
                Ok(DeleteRecordOutcome::Deleted(Box::new(
                    DeletedRecordOutcome {
                        tombstone,
                        candidate_digests,
                    },
                )))
            }
            Some(PeopleRecordRef::OktaAdmin(user_id)) => {
                let Some(row) = sqlx::query_as::<_, DueOnlyLockRow>(
                    "SELECT NULL::timestamptz AS retention_due_at, statement_timestamp() AS now_ts
                     FROM okta_admin_accounts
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
                if params.verify_due && row.retention_due_at.is_none_or(|due| due > row.now_ts) {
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
                    "DELETE FROM okta_admin_accounts WHERE workspace_id = $1 AND user_id = $2",
                )
                .bind(params.workspace_id)
                .bind(user_id)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;
                Ok(DeleteRecordOutcome::Deleted(Box::new(
                    DeletedRecordOutcome {
                        tombstone,
                        candidate_digests,
                    },
                )))
            }
            Some(PeopleRecordRef::EntraAdmin(object_id)) => {
                let Some(row) = sqlx::query_as::<_, DueOnlyLockRow>(
                    "SELECT NULL::timestamptz AS retention_due_at, statement_timestamp() AS now_ts
                     FROM entra_admin_accounts
                     WHERE workspace_id = $1 AND object_id = $2
                     FOR UPDATE",
                )
                .bind(params.workspace_id)
                .bind(object_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(database_unavailable)?
                else {
                    return Err(not_found());
                };
                if params.verify_due && row.retention_due_at.is_none_or(|due| due > row.now_ts) {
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
                    "DELETE FROM entra_admin_accounts WHERE workspace_id = $1 AND object_id = $2",
                )
                .bind(params.workspace_id)
                .bind(object_id)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;
                Ok(DeleteRecordOutcome::Deleted(Box::new(
                    DeletedRecordOutcome {
                        tombstone,
                        candidate_digests,
                    },
                )))
            }
            Some(PeopleRecordRef::Person(person_id)) => {
                lock_people_sources(tx, params.workspace_id).await?;
                let Some(row) = sqlx::query_as::<_, LockStateRow>(
                    "SELECT CASE WHEN NOT person.active AND NOT person.erasure_unfinished
                                  AND person.details_erased_at >= person.left_at
                                 THEN person.details_erased_at END AS tombstoned_at,
                            NULL::timestamptz AS retention_due_at,
                            statement_timestamp() AS now_ts
                     FROM policy_directory_people person
                     WHERE person.workspace_id = $1 AND person.id = $2
                       AND (person.member_id IS NULL OR EXISTS (
                           SELECT 1 FROM workspace_member_profiles profile
                           WHERE (profile.workspace_id, profile.member_id)
                                 = (person.workspace_id, person.member_id)
                             AND profile.tombstoned_at IS NOT NULL
                       ))
                     FOR UPDATE OF person",
                )
                .bind(params.workspace_id)
                .bind(person_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(database_unavailable)?
                else {
                    return Err(not_found());
                };
                if row.tombstoned_at.is_some() {
                    return Ok(DeleteRecordOutcome::AlreadyTombstoned);
                }
                if params.verify_due && row.retention_due_at.is_none_or(|due| due > row.now_ts) {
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
                erase_person_details(tx, params.workspace_id, person_id).await?;
                Ok(DeleteRecordOutcome::Deleted(Box::new(
                    DeletedRecordOutcome {
                        tombstone,
                        candidate_digests,
                    },
                )))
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
            if params.verify_due && row.retention_due_at.is_none_or(|due| due > row.now_ts) {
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

            Ok(DeleteRecordOutcome::Deleted(Box::new(
                DeletedRecordOutcome {
                    tombstone,
                    candidate_digests,
                },
            )))
        }
    }
}

pub use open_compliance_core::evidence_store::cleanup_unreferenced_blobs;

#[derive(FromRow)]
struct RunReplayRow {
    id: String,
    #[sqlx(try_from = "String")]
    trigger: DeletionTrigger,
    #[sqlx(json)]
    actor: PersonRef,
    reason: Option<String>,
    started_at: DateTime<Utc>,
    completed_at: DateTime<Utc>,
    deleted_count: i32,
    held_count: i32,
    summary: serde_json::Value,
    request_digest: Option<Vec<u8>>,
    tombstone_ids: Vec<i64>,
}

impl From<RunReplayRow> for RetentionRunSummary {
    fn from(row: RunReplayRow) -> Self {
        Self {
            id: row.id,
            trigger: row.trigger,
            actor: row.actor,
            reason: row.reason,
            started_at: row.started_at,
            completed_at: row.completed_at,
            deleted_count: row.deleted_count,
            held_count: row.held_count,
            summary: row.summary,
        }
    }
}

async fn find_run_by_request_id(
    connection: &mut PgConnection,
    workspace_id: &str,
    actor_member_id: &str,
    request_id: &str,
) -> Result<Option<RunReplayRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT r.id::text AS id, r.trigger, ",
        person_sql!("r.workspace_id", "r.actor_member_id"),
        " AS actor, r.reason, r.started_at, r.completed_at,
                r.deleted_count, r.held_count, r.summary,
                r.request_digest, r.tombstone_ids
         FROM evidence_retention_runs r
         WHERE r.workspace_id = $1
           AND r.actor_member_id = $2
           AND r.request_id = $3"
    ))
    .bind(workspace_id)
    .bind(actor_member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
}

async fn load_tombstones_by_ids(
    connection: &mut PgConnection,
    workspace_id: &str,
    ids: &[i64],
) -> Result<Vec<RetentionTombstone>, sqlx::Error> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<TombstoneRow> = sqlx::query_as(concat!(
        "SELECT t.id::text AS id, t.evidence_class, t.record_id, t.original_digest,
                t.recorded_at, t.retention_due_at, t.deleted_at, ",
        person_sql!("t.workspace_id", "t.deleted_by_member_id"),
        " AS deleted_by, t.deletion_trigger, t.deletion_reason,
                t.dsr_request_id::text AS dsr_request_id
         FROM evidence_retention_tombstones t
         WHERE t.workspace_id = $1 AND t.id = ANY($2)
         ORDER BY t.id ASC"
    ))
    .bind(workspace_id)
    .bind(ids)
    .fetch_all(connection)
    .await?;
    Ok(rows.into_iter().map(Into::into).collect())
}

/// Executes a retention run inside the caller's transaction, guarded by a per-workspace advisory
/// transaction lock so scheduled ticks and manual runs never double-delete or race.
pub async fn execute_retention_run_in_tx(
    tx: &mut PgConnection,
    params: ExecuteRunParams<'_>,
) -> Result<RunTxOutcome, AppError> {
    execute_step_in_tx(tx, params, None).await
}

/// One transaction of a run. `earlier` is the run as its previous steps left it: this step then adds
/// to that run instead of recording another, so the last run shows what all its steps deleted.
async fn execute_step_in_tx(
    tx: &mut PgConnection,
    params: ExecuteRunParams<'_>,
    earlier: Option<&RetentionRunSummary>,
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

    if let (Some(req_id), Some(req_digest)) = (params.request_id, params.request_digest)
        && let Some(existing) =
            find_run_by_request_id(tx, params.workspace_id, params.actor_member_id, req_id)
                .await
                .map_err(database_unavailable)?
    {
        if existing.request_digest.as_deref() != Some(req_digest) {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let tombstones = load_tombstones_by_ids(tx, params.workspace_id, &existing.tombstone_ids)
            .await
            .map_err(database_unavailable)?;
        let deleted_count = existing.deleted_count;
        let held_count = existing.held_count;
        return Ok(RunTxOutcome {
            run: Some(existing.into()),
            deleted_count,
            held_count,
            tombstones,
            candidate_digests: Vec::new(),
            unfinished: false,
        });
    }

    let classes: Vec<EvidenceRetentionClass> = match params.evidence_class {
        Some(class) => vec![class],
        None => EvidenceRetentionClass::ALL.to_vec(),
    };
    let mut ordered = ordered_classes(&classes);

    // L2(X): serialize against concurrent legal hold placement in deterministic ALL class order.
    lock_lifecycle_exclusive(tx, params.workspace_id, &ordered)
        .await
        .map_err(database_unavailable)?;
    // What an audit's figure rests on stays until that figure is stored.
    let mut put_off = Vec::new();
    if !crate::framework_packs::kept_figures::keep_before_deletion(
        tx,
        params.workspace_id,
        params.due_soon,
    )
    .await?
    {
        put_off = ordered
            .extract_if(.., |class| AUDIT_FIGURE_CLASSES.contains(class))
            .collect();
        if ordered.is_empty() {
            return Err(conflict(ErrorCode::AuditFigureNotStored));
        }
    }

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
    let deletion_limit = match params.trigger {
        DeletionTrigger::Schedule => SCHEDULED_DELETIONS_PER_RUN,
        DeletionTrigger::Manual | DeletionTrigger::DsrErasure => usize::MAX,
    };
    let mut unfinished = false;
    'classes: for class in ordered {
        lock_rule_shared(tx, params.workspace_id, &[class])
            .await
            .map_err(database_unavailable)?;

        let mut candidates = due_candidates(tx, params.workspace_id, Some(class))
            .await
            .map_err(database_unavailable)?;
        if candidates.is_empty() {
            continue;
        }
        // A hold on the whole class holds every record of it. The lifecycle lock taken above keeps
        // new holds waiting; records of a hold released meanwhile go in the next pass.
        if class_on_hold(tx, params.workspace_id, class)
            .await
            .map_err(database_unavailable)?
        {
            let held = i32::try_from(candidates.len()).unwrap_or(i32::MAX);
            held_count = held_count.saturating_add(held);
            held_by_class.insert(class.as_str(), held);
            continue;
        }
        candidates.sort_by(|a, b| a.lock_key.cmp(&b.lock_key));

        for candidate in candidates {
            if tombstones.len() >= deletion_limit {
                unfinished = true;
                break 'classes;
            }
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

    // Skip inserting scheduled rows when nothing was deleted so scheduled passes never overwrite
    // overview.lastRun or accumulate unbounded rows in evidence_retention_runs while expired
    // records remain held.
    if params.trigger == DeletionTrigger::Schedule && deleted_count == 0 && earlier.is_none() {
        return Ok(RunTxOutcome {
            run: None,
            deleted_count: 0,
            held_count,
            tombstones,
            candidate_digests,
            unfinished,
        });
    }

    let mut run_deleted_by_class: BTreeMap<String, i32> = earlier
        .and_then(|run| serde_json::from_value(run.summary["deletedByClass"].clone()).ok())
        .unwrap_or_default();
    for (class, deleted) in &deleted_by_class {
        let entry = run_deleted_by_class.entry((*class).to_owned()).or_insert(0);
        *entry = entry.saturating_add(*deleted);
    }
    let summary = json!({
        "evidenceClass": params.evidence_class.map(EvidenceRetentionClass::as_str),
        "deletedByClass": run_deleted_by_class,
        "heldByClass": held_by_class,
        "putOffClasses": put_off.iter().map(|class| class.as_str()).collect::<Vec<_>>(),
    });

    let tombstone_ids: Vec<i64> = tombstones
        .iter()
        .filter_map(|t| t.id.parse::<i64>().ok())
        .collect();

    let recorded = if let Some(run) = earlier {
        // What is held comes from this step alone: it looked again at all that the earlier ones left.
        sqlx::query_as::<_, RunRow>(concat!(
            "UPDATE evidence_retention_runs
             SET completed_at = statement_timestamp(), deleted_count = deleted_count + $3,
                 held_count = $4, summary = $5, tombstone_ids = tombstone_ids || $6
             WHERE workspace_id = $1 AND id = $2::bigint
             RETURNING id::text AS id, trigger, ",
            person_sql!(
                "evidence_retention_runs.workspace_id",
                "evidence_retention_runs.actor_member_id"
            ),
            " AS actor, reason, started_at, completed_at, deleted_count, held_count, summary"
        ))
        .bind(params.workspace_id)
        .bind(&run.id)
        .bind(deleted_count)
        .bind(held_count)
        .bind(&summary)
        .bind(&tombstone_ids)
        .fetch_one(&mut *tx)
        .await
    } else {
        sqlx::query_as::<_, RunRow>(concat!(
            "INSERT INTO evidence_retention_runs (
             workspace_id, trigger, actor_member_id, reason,
             started_at, completed_at, deleted_count, held_count, summary,
             request_id, request_digest, tombstone_ids
         )
         VALUES ($1, $2, $3, $4, $5, statement_timestamp(), $6, $7, $8, $9, $10, $11)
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
        .bind(params.request_id)
        .bind(params.request_digest)
        .bind(&tombstone_ids)
        .fetch_one(&mut *tx)
        .await
    };
    let run_row = recorded.map_err(|error| {
        if matches!(
            &error,
            sqlx::Error::Database(db) if db.code().as_deref() == Some("23505")
        ) {
            conflict(ErrorCode::RequestIdReused)
        } else {
            database_unavailable(error)
        }
    })?;

    // The caller's transaction rolls back, and the next run stores that audit's figure first.
    if AUDIT_FIGURE_CLASSES
        .iter()
        .any(|class| deleted_by_class.contains_key(class.as_str()))
        && crate::framework_packs::kept_figures::ended_during_deletion(tx, params.workspace_id)
            .await?
    {
        return Err(conflict(ErrorCode::AuditEndedDuringRun));
    }

    let run: RetentionRunSummary = run_row.into();
    queue_removals(tx, &candidate_digests)
        .await
        .map_err(database_unavailable)?;

    // Always log Activity on manual runs; log on scheduled runs whenever at least 1 record was deleted.
    if params.trigger == DeletionTrigger::Manual || deleted_count > 0 {
        let mut metadata = json!({
            "trigger": params.trigger.as_str(),
            "deletedCount": deleted_count,
            "deletedByClass": deleted_by_class,
        });
        // A step that stopped early does not know how many records are held.
        if !unfinished {
            metadata["heldCount"] = json!(held_count);
            metadata["heldByClass"] = json!(held_by_class);
        }
        record_lifecycle_event(
            tx,
            LifecycleEvent {
                workspace_id: params.workspace_id,
                actor_member_id: params.actor_member_id,
                kind: EVENT_RETENTION_RUN_COMPLETED,
                evidence_class: params.evidence_class,
                target_kind: Some(TARGET_RETENTION_RUN),
                target_ref: Some(&run.id),
                reason: Some(deletion_reason),
                audit_engagement_id: None,
                metadata,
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
        unfinished,
    })
}

/// Convenience wrapper for non-HTTP callers (scheduled job / tests) that owns its transaction and
/// executes post-commit `EvidenceStore` blob cleanup.
pub async fn execute_retention_run(
    pool: &PgPool,
    store: Option<&EvidenceStore>,
    params: ExecuteRunParams<'_>,
) -> Result<RunTxOutcome, AppError> {
    execute_retention_step(pool, store, params, None).await
}

/// Runs one step of a run, see [`execute_step_in_tx`].
pub(super) async fn execute_retention_step(
    pool: &PgPool,
    store: Option<&EvidenceStore>,
    params: ExecuteRunParams<'_>,
    earlier: Option<&RetentionRunSummary>,
) -> Result<RunTxOutcome, AppError> {
    let mut tx = pool.begin().await.map_err(database_unavailable)?;
    let outcome = execute_step_in_tx(&mut tx, params, earlier).await?;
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
    window: Option<Extension<DueSoonWindow>>,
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

    let audit_figure = if candidates
        .iter()
        .any(|candidate| AUDIT_FIGURE_CLASSES.contains(&candidate.evidence_class))
    {
        audit_figure_blocker(
            &mut tx,
            &member.workspace_id,
            window.map(|Extension(window)| window),
        )
        .await?
    } else {
        None
    };

    let mut eligible_count: i64 = 0;
    let mut held_count: i64 = 0;
    let mut eligible = Vec::new();
    let mut held = Vec::new();

    let mut classes_on_hold = Vec::new();
    for class in EvidenceRetentionClass::ALL {
        if class_on_hold(&mut tx, &member.workspace_id, class)
            .await
            .map_err(database_unavailable)?
        {
            classes_on_hold.push(class);
        }
    }

    let listed: Vec<_> = EvidenceRetentionClass::ALL
        .into_iter()
        .filter(|class| super::sees_due_records(&member, *class))
        .collect();

    for candidate in candidates {
        let lists = listed.contains(&candidate.evidence_class);
        // Nothing more to say about a record that its class's hold keeps than that it is held.
        if (!lists || held.len() >= limit) && classes_on_hold.contains(&candidate.evidence_class) {
            held_count += 1;
            continue;
        }
        let mut blockers = evaluate_blockers(
            &mut tx,
            &member.workspace_id,
            candidate.evidence_class,
            &candidate.record_id,
        )
        .await
        .map_err(database_unavailable)?;
        if AUDIT_FIGURE_CLASSES.contains(&candidate.evidence_class) {
            blockers.extend(audit_figure.clone());
        }

        if blockers.is_empty() {
            eligible_count += 1;
            if lists
                && eligible.len() < limit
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
            if lists && held.len() < limit {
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
        (status = 200, description = "Retention run completed, or idempotent replay for the same requestId", body = RetentionRunResponse),
        (status = 400, description = "Invalid request fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "role_not_allowed: the privacy capability is required, and the member must also read every record of the class the run names, or of every class when it names none (connector receipts need an operator, uploaded documents need program management and contribution reaching own controls or the workspace, and people records and the Activity log need workspace administration)", body = ApiError),
        (status = 404, description = "Workspace does not match session", body = ApiError),
        (status = 409, description = "Another retention run is already in progress for this workspace, requestId was already used for a different retention run, the figure of an ended audit could not be stored first (audit_figure_not_stored), or an audit ended during the run (audit_ended_during_run)", body = ApiError),
        (status = 500, description = "Retention run failed", body = ApiError)
    )
)]
pub async fn run_manual(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    payload: Result<Json<RunRetentionRequest>, JsonRejection>,
) -> Result<Json<RetentionRunResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    let scoped_classes: &[EvidenceRetentionClass] = match input.evidence_class.as_ref() {
        Some(class) => std::slice::from_ref(class),
        None => &EvidenceRetentionClass::ALL,
    };
    for &class in scoped_classes {
        super::require_class_read_access(&member, class)?;
    }
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let reason = optional_text(input.reason.as_deref(), TEXT_MAX)?;
    let request_digest = canonical_request_digest(
        "run_retention",
        &json!({
            "evidenceClass": input.evidence_class,
            "reason": &reason,
        }),
    );

    // Check idempotent replay BEFORE acquiring L1 so replaying an already-completed manual run
    // during a concurrent scheduled tick returns 200 OK instead of spurious 409 retention_run_in_progress.
    if let Some(existing) = find_run_by_request_id(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        &input.request_id,
    )
    .await
    .map_err(database_unavailable)?
    {
        if existing.request_digest.as_deref() != Some(request_digest.as_slice()) {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let tombstones =
            load_tombstones_by_ids(&mut tx, &member.workspace_id, &existing.tombstone_ids)
                .await
                .map_err(database_unavailable)?;
        let deleted_count = existing.deleted_count;
        let held_count = existing.held_count;
        tx.commit().await.map_err(database_unavailable)?;
        return Ok(Json(RetentionRunResponse {
            access: member,
            run: existing.into(),
            deleted_count,
            held_count,
            tombstones,
        }));
    }

    let outcome = execute_retention_run_in_tx(
        &mut tx,
        ExecuteRunParams {
            workspace_id: &member.workspace_id,
            actor_member_id: &member.member_id,
            trigger: DeletionTrigger::Manual,
            evidence_class: input.evidence_class,
            reason: reason.as_deref(),
            request_id: Some(&input.request_id),
            request_digest: Some(request_digest.as_slice()),
            due_soon: window.map(|Extension(window)| window),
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
