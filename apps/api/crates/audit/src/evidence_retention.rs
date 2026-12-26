//! Evidence retention rules, hold evaluation, deletion-to-tombstone engine, capability-gated
//! legal holds, scheduled retention job, and Activity lifecycle logging (IAN-75).

// Migration 0573 hides a removed check immediately. Its protected payload remains
// subject to retention until the deletion transaction clears the archive record.
macro_rules! check_has_evidence {
    () => {
        "(checks.tombstoned_at IS NULL OR EXISTS (
            SELECT 1 FROM removed_connector_check_records removed
            WHERE (removed.workspace_id, removed.check_id) = (checks.workspace_id, checks.id)
              AND removed.record IS NOT NULL
        ))"
    };
}

pub mod activity;
pub mod engine;
pub mod holders;
pub mod job;
pub mod kept_records;
pub mod legal_holds;
pub mod redactions;
pub mod rules;
pub mod types;

pub use engine::{
    DeleteRecordOutcome, DeleteRecordParams, DeletedRecordOutcome, ExecuteRunParams, RunTxOutcome,
    cleanup_unreferenced_blobs, compute_original_digest, delete_record_to_tombstone,
    execute_retention_run, execute_retention_run_in_tx, list_tombstones, preview, run_manual,
};
pub(crate) use engine::{lock_people_sources, shared_accounts};
pub use holders::{
    RecordMeta, document_titles, evaluate_blockers, lookup_record, lookup_record_for_share,
    record_status,
};
pub use legal_holds::{list_holds, place_hold, release_hold};
pub use rules::{overview, update_rule};
pub use types::{
    BlockerKind, CanonicalLockKey, ConnectorReceiptRecordRef, CookieConsentRetentionResponse,
    DEFAULT_PREVIEW_LIMIT, DeletionTrigger, EVIDENCE_RETENTION_LIMITS_EXTENSION,
    EvidenceRetentionClass, EvidenceRetentionLimits, KeptRecords, LegalHold, LegalHoldPage,
    LegalHoldQuery, LegalHoldResponse, LegalHoldStatusFilter, MAX_PREVIEW_LIMIT, MAX_RECORD_ID_LEN,
    MIN_RETENTION_DAYS, NoticeRetentionResponse, PAGE_SIZE, PeopleRecordRef, PlaceLegalHoldRequest,
    RecordRetentionStatusResponse, ReleaseLegalHoldRequest, RestrictedExportClass,
    RetentionBlocker, RetentionHeldItem, RetentionOverviewResponse, RetentionPreviewItem,
    RetentionPreviewQuery, RetentionPreviewResponse, RetentionRuleResponse, RetentionRuleSummary,
    RetentionRunResponse, RetentionRunSummary, RetentionTombstone, RetentionTombstonePage,
    RunRetentionRequest, SYSTEM_RETENTION_ACTOR, TextKeyRef, TombstoneQuery,
    UpdateKeptRecordsRequest, UpdateRetentionRuleRequest, bind_actor, canonical_request_digest,
    canonical_sha256_prefixed, document_limits, format_azure_devops_identity_record_id,
    format_azure_devops_pr_author_record_id, format_bitbucket_identity_record_id,
    format_gitlab_identity_record_id, parse_connector_receipt_record_id,
    parse_document_version_record_id, parse_people_record_id, parse_text_key, sha256_hex,
    sha256_prefixed,
};

/// Whether `member` may read every record in `evidence_class`.
pub(crate) fn reads_class(
    member: &crate::access::Member,
    evidence_class: EvidenceRetentionClass,
) -> bool {
    match evidence_class {
        EvidenceRetentionClass::ConnectorReceipts => member.reads_workspace_checks(),
        EvidenceRetentionClass::UploadedDocuments => {
            member.reads_uploaded_documents() && member.reads_access_reviews()
        }
        EvidenceRetentionClass::PeopleRecords => member.reads_people_records(),
        EvidenceRetentionClass::ActivityLog => member.reads_activity_log(),
    }
}

/// Whether the preview names the due records of `evidence_class` to `member`, not only their
/// number. A workspace administrator decides on every class, and program management plans the
/// retention of people records and the Activity log without reading those registers.
pub(crate) fn sees_due_records(
    member: &crate::access::Member,
    evidence_class: EvidenceRetentionClass,
) -> bool {
    reads_class(member, evidence_class)
        || member.has_workspace_administration()
        || (member.reads_access_reviews()
            && matches!(
                evidence_class,
                EvidenceRetentionClass::PeopleRecords | EvidenceRetentionClass::ActivityLog
            ))
}

/// Enforces that `member` may read every record in `evidence_class` before changing its retention
/// rule, running a manual retention pass over it, or executing DSR erasure on a record in it.
pub(crate) fn require_class_read_access(
    member: &crate::access::Member,
    evidence_class: EvidenceRetentionClass,
) -> Result<(), crate::AppError> {
    if reads_class(member, evidence_class) {
        Ok(())
    } else {
        Err(crate::route_guard::wrong_role_error())
    }
}
