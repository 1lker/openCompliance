//! Atomic Activity logging for all 9 evidence retention, legal hold, redaction, restricted export,
//! withdrawal, and DSR erasure lifecycle events.
//!
//! Stores structured non-sensitive metadata (actor, timestamp, target reference, reason, counts,
//! digests, field names) in `evidence_lifecycle_event_details` referenced from `access_events` —
//! never storing deleted file bytes, observation payloads, or personal fields.

use serde_json::Value;
use sqlx::PgConnection;

use super::types::EvidenceRetentionClass;

pub(crate) const EVENT_RETENTION_RULE_UPDATED: &str = "retention_rule_updated";
pub(crate) const EVENT_RETENTION_RUN_COMPLETED: &str = "retention_run_completed";
pub(crate) const EVENT_LEGAL_HOLD_PLACED: &str = "legal_hold_placed";
pub(crate) const EVENT_LEGAL_HOLD_RELEASED: &str = "legal_hold_released";
pub(crate) const EVENT_EVIDENCE_REDACTED: &str = "evidence_redacted";
pub(crate) const EVENT_AUDIT_EXPORT_RESTRICTION_UPDATED: &str = "audit_export_restriction_updated";
pub(crate) const EVENT_AUDIT_RECORD_WITHDRAWN: &str = "audit_record_withdrawn";
pub(crate) const EVENT_AUDIT_RECORD_ACCESS_DENIED: &str = "audit_record_access_denied";
pub(crate) const EVENT_DSR_ERASURE_EXECUTED: &str = "dsr_erasure_executed";

pub(crate) const TARGET_DOCUMENT_VERSION: &str = "document_version";
pub(crate) const TARGET_CHECK_RECEIPT: &str = "check_receipt";
pub(crate) const TARGET_EXTERNAL_REPORT: &str = "external_report";
pub(crate) const TARGET_RETENTION_RULE: &str = "retention_rule";
pub(crate) const TARGET_RETENTION_RUN: &str = "retention_run";
pub(crate) const TARGET_LEGAL_HOLD: &str = "legal_hold";
pub(crate) const TARGET_ENGAGEMENT: &str = "engagement";
pub(crate) const TARGET_DSR_ERASURE: &str = "dsr_erasure";

/// Input for recording one lifecycle Activity event atomically inside a mutating DB transaction.
pub struct LifecycleEvent<'a> {
    pub workspace_id: &'a str,
    pub actor_member_id: &'a str,
    pub kind: &'a str,
    pub evidence_class: Option<EvidenceRetentionClass>,
    pub target_kind: Option<&'a str>,
    pub target_ref: Option<&'a str>,
    pub reason: Option<&'a str>,
    pub audit_engagement_id: Option<&'a str>,
    pub metadata: Value,
}

/// Inserts a companion `evidence_lifecycle_event_details` row and its `access_events` row in the
/// caller's transaction. Returns the inserted `access_events.id`.
pub async fn record_lifecycle_event(
    connection: &mut PgConnection,
    event: LifecycleEvent<'_>,
) -> Result<i64, sqlx::Error> {
    let detail_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_lifecycle_event_details
             (workspace_id, evidence_class, target_kind, target_ref, reason, metadata)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id",
    )
    .bind(event.workspace_id)
    .bind(event.evidence_class)
    .bind(event.target_kind)
    .bind(event.target_ref)
    .bind(event.reason)
    .bind(&event.metadata)
    .fetch_one(&mut *connection)
    .await?;

    sqlx::query_scalar(
        "INSERT INTO access_events
             (workspace_id, member_id, kind, audit_engagement_id, lifecycle_event_id)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id",
    )
    .bind(event.workspace_id)
    .bind(event.actor_member_id)
    .bind(event.kind)
    .bind(event.audit_engagement_id)
    .bind(detail_id)
    .fetch_one(connection)
    .await
}
