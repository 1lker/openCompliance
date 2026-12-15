//! Reviewer access guards for restricted exports and per-record auditor withdrawals.
//!
//! Lives in `open-compliance-connectors` so `connectors`, `controls`, `audit`, and the API router
//! can all enforce the same fail-closed check and commit `audit_record_access_denied` Activity
//! events without circular crate dependencies.

use serde_json::json;
use sqlx::{PgConnection, Postgres, Transaction};

use crate::{AppError, ErrorCode, access::Member, errors};

/// Records an `audit_record_access_denied` Activity event in `tx`, commits the transaction so the
/// refusal audit record is never rolled back, and returns `403 <error_code>`.
pub async fn deny_audit_record_access(
    mut tx: Transaction<'static, Postgres>,
    member: &Member,
    engagement_id: Option<&str>,
    target_kind: &str,
    target_ref: &str,
    denial_reason: &str,
    error_code: ErrorCode,
) -> AppError {
    let evidence_class = match target_kind {
        "document_version" => Some("uploaded_documents"),
        "check_receipt" => Some("connector_receipts"),
        _ => None,
    };
    let metadata = json!({
        "denialReason": denial_reason,
        "errorCode": error_code.as_str(),
    });

    let detail_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO evidence_lifecycle_event_details
             (workspace_id, evidence_class, target_kind, target_ref, reason, metadata)
         VALUES ($1, $2::evidence_retention_class, $3, $4, $5, $6)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(evidence_class)
    .bind(target_kind)
    .bind(target_ref)
    .bind(denial_reason)
    .bind(&metadata)
    .fetch_one(&mut *tx)
    .await;

    let detail_id = match detail_id {
        Ok(id) => id,
        Err(error) => return errors::database_unavailable(error),
    };

    if let Err(error) = sqlx::query(
        "INSERT INTO access_events
             (workspace_id, member_id, kind, audit_engagement_id, lifecycle_event_id)
         VALUES ($1, $2, 'audit_record_access_denied', $3, $4)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(engagement_id)
    .bind(detail_id)
    .execute(&mut *tx)
    .await
    {
        return errors::database_unavailable(error);
    }

    if let Err(error) = tx.commit().await {
        return errors::database_unavailable(error);
    }

    errors::forbidden(error_code)
}

#[derive(Clone, Debug, sqlx::FromRow)]
pub struct ReviewerCheckSelection {
    pub engagement_id: String,
    pub evidence_revision_digest: String,
    pub is_open_and_active: bool,
    pub is_future_scheduled: bool,
    pub withdrawn: bool,
    pub restricted: bool,
}

#[derive(Debug)]
pub enum ReviewerCheckAccess {
    /// Reviewer holds neither a `review_grants` row nor an open released engagement selecting the
    /// check. Direct check routes pass through so normal scope/404 handling stays byte-identical.
    NoAccess,
    /// Reviewer passes the engagement-level guard (standalone grant with no blocking released
    /// engagement, or at least one open, active, released, non-withdrawn, unrestricted engagement).
    Allowed {
        has_review_grant: bool,
        selections: Vec<ReviewerCheckSelection>,
    },
    /// Access is denied with `403 unredacted_export_restricted`.
    Restricted { engagement_id: String },
    /// Access is denied with `403 audit_record_withdrawn`.
    Withdrawn { engagement_id: String },
    /// Every released engagement selecting the check has ended (or removed the reviewer): `404`.
    Ended,
}

/// Evaluates engagement-level check withdrawal, `check_receipts` restricted export, and ended
/// engagement access for an external reviewer without committing any audit log entries.
pub async fn evaluate_reviewer_check_access(
    connection: &mut PgConnection,
    workspace_id: &str,
    member_id: &str,
    check_id: &str,
) -> Result<ReviewerCheckAccess, sqlx::Error> {
    if check_id.contains('\0') {
        return Ok(ReviewerCheckAccess::NoAccess);
    }

    let (has_review_grant, has_team_open): (bool, bool) = sqlx::query_as(
        "SELECT EXISTS (
                    SELECT 1 FROM review_grants
                    WHERE workspace_id = $1 AND check_id = $2 AND member_id = $3
                ),
                EXISTS (
                    SELECT 1 FROM audit_engagement_checks c
                    JOIN audit_engagements e
                      ON (e.workspace_id, e.id) = (c.workspace_id, c.engagement_id)
                    JOIN audit_engagement_reviewers r
                      ON (r.workspace_id, r.engagement_id) = (e.workspace_id, e.id)
                    WHERE c.workspace_id = $1
                      AND c.check_id = $2
                      AND r.member_id = $3
                      AND r.removed_at IS NULL
                      AND e.completed_at IS NULL
                      AND e.revoked_at IS NULL
                      AND e.released_at IS NOT NULL
                      AND (
                          e.access_starts_on IS NULL
                          OR (now() AT TIME ZONE 'UTC')::date BETWEEN e.access_starts_on AND e.access_ends_on
                      )
                )",
    )
    .bind(workspace_id)
    .bind(check_id)
    .bind(member_id)
    .fetch_one(&mut *connection)
    .await?;

    if !has_review_grant && !has_team_open {
        return Ok(ReviewerCheckAccess::NoAccess);
    }

    let selections: Vec<ReviewerCheckSelection> = sqlx::query_as(
        "SELECT e.id AS engagement_id,
                c.evidence_revision_digest,
                (
                    r.removed_at IS NULL
                    AND e.completed_at IS NULL
                    AND e.revoked_at IS NULL
                    AND (
                        e.access_starts_on IS NULL
                        OR (now() AT TIME ZONE 'UTC')::date BETWEEN e.access_starts_on AND e.access_ends_on
                    )
                ) AS is_open_and_active,
                (
                    r.removed_at IS NULL
                    AND e.completed_at IS NULL
                    AND e.revoked_at IS NULL
                    AND e.access_starts_on IS NOT NULL
                    AND (now() AT TIME ZONE 'UTC')::date < e.access_starts_on
                ) AS is_future_scheduled,
                c.withdrawn_at IS NOT NULL AS withdrawn,
                ('check_receipts' = ANY(e.restricted_export_classes) OR c.redaction_id IS NOT NULL)
                    AS restricted
         FROM audit_engagement_checks c
         JOIN audit_engagements e
           ON (e.workspace_id, e.id) = (c.workspace_id, c.engagement_id)
         JOIN audit_engagement_reviewers r
           ON (r.workspace_id, r.engagement_id) = (e.workspace_id, e.id)
         WHERE c.workspace_id = $1
           AND c.check_id = $2
           AND r.member_id = $3
           AND e.released_at IS NOT NULL
         ORDER BY e.id ASC",
    )
    .bind(workspace_id)
    .bind(check_id)
    .bind(member_id)
    .fetch_all(&mut *connection)
    .await?;

    if selections.is_empty() {
        return Ok(ReviewerCheckAccess::Allowed {
            has_review_grant,
            selections,
        });
    }

    if selections
        .iter()
        .any(|row| row.is_open_and_active && !row.withdrawn && !row.restricted)
    {
        return Ok(ReviewerCheckAccess::Allowed {
            has_review_grant,
            selections,
        });
    }

    if has_review_grant
        && selections
            .iter()
            .all(|row| row.is_future_scheduled && !row.withdrawn && !row.restricted)
    {
        return Ok(ReviewerCheckAccess::Allowed {
            has_review_grant,
            selections,
        });
    }

    if let Some(restricted) = selections
        .iter()
        .find(|row| row.is_open_and_active && !row.withdrawn && row.restricted)
        .or_else(|| {
            selections
                .iter()
                .find(|row| !row.withdrawn && row.restricted)
        })
    {
        return Ok(ReviewerCheckAccess::Restricted {
            engagement_id: restricted.engagement_id.clone(),
        });
    }

    if let Some(withdrawn) = selections
        .iter()
        .find(|row| row.is_open_and_active && row.withdrawn)
        .or_else(|| selections.iter().find(|row| row.withdrawn))
    {
        return Ok(ReviewerCheckAccess::Withdrawn {
            engagement_id: withdrawn.engagement_id.clone(),
        });
    }

    Ok(ReviewerCheckAccess::Ended)
}

/// Enforces engagement-level check withdrawal, `check_receipts` restricted export, and ended
/// engagement access on direct check read/export/review routes when called by an external reviewer.
///
/// - Non-reviewers pass through unchanged without extra queries.
/// - If the reviewer holds neither a `review_grants` row nor an open released engagement selecting
///   `check_id`, passes through unchanged so existing scope/404 handling stays byte-identical and
///   unreleased draft engagements never leak existence via `403`.
/// - If the reviewer has no released engagement history for `check_id` (standalone `review_grants`),
///   passes through unchanged.
/// - If any currently open, active, released engagement of this reviewer grants unrestricted,
///   non-withdrawn access to `check_id`, passes through unchanged.
/// - If the reviewer holds a standalone `review_grants` row and every released engagement selecting
///   `check_id` is simply future-scheduled (not yet started, neither ended nor restricted nor
///   withdrawn), passes through unchanged.
/// - Otherwise fails closed: commits `audit_record_access_denied` and returns `403
///   unredacted_export_restricted` or `403 audit_record_withdrawn` when restricted/withdrawn, or
///   returns `404` when every released engagement selecting `check_id` has ended.
pub async fn enforce_reviewer_check_access(
    mut tx: Transaction<'static, Postgres>,
    member: &Member,
    check_id: &str,
) -> Result<Transaction<'static, Postgres>, AppError> {
    if !member.is_reviewer() || check_id.contains('\0') {
        return Ok(tx);
    }

    match evaluate_reviewer_check_access(&mut tx, &member.workspace_id, &member.member_id, check_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        ReviewerCheckAccess::NoAccess | ReviewerCheckAccess::Allowed { .. } => Ok(tx),
        ReviewerCheckAccess::Restricted { engagement_id } => Err(deny_audit_record_access(
            tx,
            member,
            Some(&engagement_id),
            "check_receipt",
            check_id,
            "unredacted_export_restricted",
            ErrorCode::UnredactedExportRestricted,
        )
        .await),
        ReviewerCheckAccess::Withdrawn { engagement_id } => Err(deny_audit_record_access(
            tx,
            member,
            Some(&engagement_id),
            "check_receipt",
            check_id,
            "withdrawn",
            ErrorCode::AuditRecordWithdrawn,
        )
        .await),
        ReviewerCheckAccess::Ended => Err(errors::not_found()),
    }
}
