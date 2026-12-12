//! Evidence retention rules, hold evaluation, deletion-to-tombstone engine, capability-gated
//! legal holds, scheduled retention job, and Activity lifecycle logging (IAN-75).

pub mod activity;
pub mod engine;
pub mod holders;
pub mod job;
pub mod legal_holds;
pub mod redactions;
pub mod rules;
pub mod types;

pub use engine::{
    DeleteRecordOutcome, DeleteRecordParams, DeletedRecordOutcome, ExecuteRunParams, RunTxOutcome,
    cleanup_unreferenced_blobs, compute_original_digest, delete_record_to_tombstone,
    execute_retention_run, execute_retention_run_in_tx, list_tombstones, preview, run_manual,
};
pub use holders::{
    RecordMeta, evaluate_blockers, lookup_record, lookup_record_for_share, record_status,
};
pub use legal_holds::{list_holds, place_hold, release_hold};
pub use rules::{overview, update_rule};
pub use types::{
    BlockerKind, CanonicalLockKey, ConnectorReceiptRecordRef, DEFAULT_PREVIEW_LIMIT,
    DeletionTrigger, EVIDENCE_RETENTION_LIMITS_EXTENSION, EvidenceRetentionClass,
    EvidenceRetentionLimits, LegalHold, LegalHoldPage, LegalHoldQuery, LegalHoldResponse,
    LegalHoldStatusFilter, MAX_PREVIEW_LIMIT, MAX_RECORD_ID_LEN, MIN_RETENTION_DAYS, PAGE_SIZE,
    PeopleRecordRef, PlaceLegalHoldRequest, RecordRetentionStatusResponse, ReleaseLegalHoldRequest,
    RestrictedExportClass, RetentionBlocker, RetentionHeldItem, RetentionOverviewResponse,
    RetentionPreviewItem, RetentionPreviewQuery, RetentionPreviewResponse, RetentionRuleResponse,
    RetentionRuleSummary, RetentionRunResponse, RetentionRunSummary, RetentionTombstone,
    RetentionTombstonePage, RunRetentionRequest, SYSTEM_RETENTION_ACTOR, TextKeyRef,
    TombstoneQuery, UpdateRetentionRuleRequest, bind_actor, canonical_request_digest,
    canonical_sha256_prefixed, document_limits, format_azure_devops_identity_record_id,
    format_azure_devops_pr_author_record_id, format_bitbucket_identity_record_id,
    format_gitlab_identity_record_id, parse_connector_receipt_record_id,
    parse_document_version_record_id, parse_people_record_id, parse_text_key, sha256_hex,
    sha256_prefixed,
};

/// Enforces that `member` may read every record in `evidence_class` before changing its retention
/// rule or running a manual retention pass over it.
pub(crate) fn require_class_read_access(
    member: &crate::access::Member,
    evidence_class: EvidenceRetentionClass,
) -> Result<(), crate::AppError> {
    let allowed = match evidence_class {
        EvidenceRetentionClass::ConnectorReceipts => member.reads_workspace_checks(),
        EvidenceRetentionClass::UploadedDocuments => member.reads_uploaded_documents(),
        EvidenceRetentionClass::PeopleRecords => member.reads_people_records(),
        EvidenceRetentionClass::ActivityLog => member.reads_activity_log(),
    };
    if allowed {
        Ok(())
    } else {
        Err(crate::route_guard::wrong_role_error())
    }
}

/// Enforces that `member` may read `(evidence_class, record_id)` before DSR erasure inspects or
/// deletes it.
pub(crate) async fn require_record_read_access(
    connection: &mut sqlx::PgConnection,
    member: &crate::access::Member,
    evidence_class: EvidenceRetentionClass,
    record_id: &str,
) -> Result<(), crate::AppError> {
    if evidence_class == EvidenceRetentionClass::ConnectorReceipts
        && !member.reads_workspace_checks()
    {
        let readable = (member.task_scope().is_some() || member.exception_approval_scope())
            && crate::checks::in_scope(&mut *connection, member, record_id)
                .await
                .map_err(crate::errors::database_unavailable)?;
        return if readable {
            Ok(())
        } else {
            Err(crate::route_guard::wrong_role_error())
        };
    }
    require_class_read_access(member, evidence_class)
}
