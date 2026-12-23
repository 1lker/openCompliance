//! Bulk owner reassignment and due-date updates from the My work queue (`MANAGE_PROGRAM` only).
//! Each batch is idempotent under `(workspace_id, member_id, request_id)` via `my_work_batches`,
//! locks target rows in canonical table and ascending ID order, and appends each kind's own
//! revision, history, and activity records inside one database transaction.

use std::{collections::BTreeSet, num::NonZeroU64};

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{Datelike, NaiveDate};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Postgres, Transaction, types::Json as DbJson};
use utoipa::ToSchema;

use super::WorkKind;
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::{
        CONTROL_OWNERS, PAGE_SIZE, TODAY_UTC, current_control_definitions,
        evidence_requests::{REQUEST_AWAITING_SUBMISSION, roles::ASSIGNEES, tell_assignee},
        program_risks,
        reviews::{review_due_date_movable, review_due_on},
        revisions::{hand_over_owner_revision, move_next_review_revision, reassign_owner_revision},
    },
    errors::{self, conflict, forbidden, invalid, invalid_code, not_found, unprocessable},
    github_inventory,
    limits::TEXT_MAX,
    remediation_tasks::{
        REMEDIATION_OWNERS,
        store::{TASK_OPEN, update_nonconformity_task},
        tell_owner,
    },
    route_guard::{ANY_INTERNAL_MEMBER, VENDOR_OWNERS},
    valid_id,
    validation::{optional_text, positive_id, text},
    vendors,
};

#[derive(Clone, Copy, Eq, PartialEq)]
enum BatchKind {
    AssignOwner,
    DueDate,
}

impl BatchKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::AssignOwner => "assign_owner",
            Self::DueDate => "due_date",
        }
    }
}

/// Identifies one open work item in a bulk request or outcome. `parentId` names the owning control
/// for evidence requests or the vendor for agreement renewals.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkItemKey {
    pub kind: WorkKind,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub parent_id: Option<String>,
}

/// Why one item in a bulk queue update was left unchanged.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BulkSkipReason {
    NotOpen,
    Unchanged,
    NotMovable,
}

/// One item skipped during a bulk queue update, with the reason it was left alone.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SkippedWorkItem {
    pub kind: WorkKind,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub parent_id: Option<String>,
    pub reason: BulkSkipReason,
}

/// Outcome of a bulk owner or due-date update on the My work queue.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BulkWorkOutcome {
    pub access: Member,
    pub updated: Vec<WorkItemKey>,
    pub skipped: Vec<SkippedWorkItem>,
}

#[derive(Default, Deserialize, Serialize)]
struct StoredBatchResult {
    updated: Vec<WorkItemKey>,
    skipped: Vec<SkippedWorkItem>,
}

/// Assigns up to 30 open work items to one eligible owner in a single transaction.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BulkAssignWorkOwner {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    pub items: Vec<WorkItemKey>,
    pub owner_member_id: String,
    /// Required (1..=2000 characters) when `items` includes any `evidence_request`.
    #[serde(default)]
    #[schema(required = false)]
    pub reason: Option<String>,
}

/// Moves the due date of up to 30 open work items in a single transaction.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BulkMoveWorkDueDate {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    pub items: Vec<WorkItemKey>,
    pub due_on: NaiveDate,
    pub reason: String,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct ParsedItem {
    pub(crate) kind: WorkKind,
    pub(crate) id: i64,
    pub(crate) parent_id: Option<i64>,
}

impl ParsedItem {
    fn vendor_id(self) -> Result<i64, AppError> {
        match self.kind {
            WorkKind::VendorReview | WorkKind::VendorCertificate | WorkKind::VendorSignalChange => {
                Ok(self.id)
            }
            WorkKind::VendorAgreementRenewal => self.parent_id.ok_or_else(invalid),
            _ => Err(invalid()),
        }
    }

    fn key(self) -> WorkItemKey {
        WorkItemKey {
            kind: self.kind,
            id: self.id.to_string(),
            parent_id: self.parent_id.map(|parent| parent.to_string()),
        }
    }

    fn skipped(self, reason: BulkSkipReason) -> SkippedWorkItem {
        SkippedWorkItem {
            kind: self.kind,
            id: self.id.to_string(),
            parent_id: self.parent_id.map(|parent| parent.to_string()),
            reason,
        }
    }

    fn digest_tuple(self) -> (&'static str, i64, Option<i64>) {
        (self.kind.as_str(), self.id, self.parent_id)
    }
}

fn bind_actor(
    member: &Member,
    workspace_id: &str,
    member_id: &str,
    request_id: &str,
) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !valid_id(request_id) {
        return Err(invalid());
    }
    Ok(())
}

fn parse_items(items: &[WorkItemKey], kind: BatchKind) -> Result<Vec<ParsedItem>, AppError> {
    if items.is_empty() || items.len() > PAGE_SIZE {
        return Err(invalid());
    }
    let mut parsed = Vec::with_capacity(items.len());
    let mut seen = BTreeSet::new();
    for item in items {
        let supported = match kind {
            BatchKind::AssignOwner => matches!(
                item.kind,
                WorkKind::ControlReview
                    | WorkKind::ControlOwner
                    | WorkKind::EvidenceRequest
                    | WorkKind::RemediationTask
                    | WorkKind::CorrectiveAction
                    | WorkKind::RiskOwner
                    | WorkKind::VendorReview
                    | WorkKind::VendorCertificate
                    | WorkKind::VendorAgreementRenewal
                    | WorkKind::VendorSignalChange
            ),
            BatchKind::DueDate => matches!(
                item.kind,
                WorkKind::EvidenceRequest | WorkKind::CorrectiveAction | WorkKind::ControlReview
            ),
        };
        if !supported {
            return Err(invalid());
        }
        let id = positive_id(&item.id)?;
        let parent_id = match item.kind {
            WorkKind::EvidenceRequest | WorkKind::VendorAgreementRenewal => {
                let raw = item.parent_id.as_deref().ok_or_else(invalid)?;
                Some(positive_id(raw)?)
            }
            _ => {
                if let Some(raw) = item.parent_id.as_deref() {
                    let _ = positive_id(raw)?;
                }
                None
            }
        };
        let entry = ParsedItem {
            kind: item.kind,
            id,
            parent_id,
        };
        if !seen.insert(entry) {
            return Err(invalid());
        }
        parsed.push(entry);
    }
    Ok(parsed)
}

async fn replay_batch(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
    kind: BatchKind,
    digest: &[u8],
) -> Result<Option<StoredBatchResult>, AppError> {
    let lock_key = format!(
        "my-work-batch:{}:{}:{}",
        member.workspace_id, member.member_id, request_id
    );
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(&lock_key)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    let recorded = sqlx::query_as::<_, (String, Vec<u8>, DbJson<StoredBatchResult>)>(
        "SELECT kind, request_digest, result
         FROM my_work_batches
         WHERE (workspace_id, member_id, request_id) = ($1, $2, $3)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    match recorded {
        None => Ok(None),
        Some((saved_kind, saved_digest, DbJson(result)))
            if saved_kind == kind.as_str() && saved_digest == digest =>
        {
            Ok(Some(result))
        }
        Some(_) => Err(conflict(ErrorCode::RequestIdReused)),
    }
}

async fn record_batch(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
    kind: BatchKind,
    digest: &[u8],
    result: &StoredBatchResult,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO my_work_batches
             (workspace_id, member_id, request_id, kind, request_digest, result)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(kind.as_str())
    .bind(digest)
    .bind(DbJson(result))
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

fn batch_outcome(member: Member, result: StoredBatchResult) -> Json<BulkWorkOutcome> {
    Json(BulkWorkOutcome {
        access: member,
        updated: result.updated,
        skipped: result.skipped,
    })
}

async fn require_eligible_owner(
    connection: &mut PgConnection,
    workspace: &str,
    owner_member_id: &str,
    items: &[ParsedItem],
) -> Result<(), AppError> {
    let target = sqlx::query_as::<_, Member>(
        "SELECT * FROM effective_workspace_members
         WHERE workspace_id = $1 AND member_id = $2
         FOR SHARE",
    )
    .bind(workspace)
    .bind(owner_member_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let kinds: BTreeSet<WorkKind> = items.iter().map(|item| item.kind).collect();
    for kind in kinds {
        match kind {
            WorkKind::EvidenceRequest => {
                if !ASSIGNEES.admits(&target) {
                    return Err(unprocessable(
                        ErrorCode::EvidenceRequestAssigneeRoleNotAllowed,
                    ));
                }
            }
            WorkKind::ControlReview | WorkKind::ControlOwner => {
                if !CONTROL_OWNERS.admits(&target) {
                    return Err(unprocessable(ErrorCode::InvalidRemediationOwner));
                }
            }
            WorkKind::RemediationTask | WorkKind::CorrectiveAction => {
                if !REMEDIATION_OWNERS.admits(&target) {
                    return Err(unprocessable(ErrorCode::InvalidRemediationOwner));
                }
            }
            WorkKind::RiskOwner => {
                if !ANY_INTERNAL_MEMBER.admits(&target) {
                    return Err(unprocessable(ErrorCode::InvalidRemediationOwner));
                }
            }
            WorkKind::VendorReview
            | WorkKind::VendorCertificate
            | WorkKind::VendorAgreementRenewal
            | WorkKind::VendorSignalChange => {
                if !VENDOR_OWNERS.admits(&target) {
                    return Err(unprocessable(ErrorCode::InvalidRemediationOwner));
                }
            }
            _ => return Err(invalid()),
        }
    }
    Ok(())
}

/// Locks every parent record referenced by `items` in deterministic canonical table and ascending
/// ID order. Returns `404 not_found` if any record does not exist in `member.workspace_id`.
///
/// Lock order: records first, members' rows after. A record's writer locks the record, then its
/// owner's membership row (`FOR SHARE`), so a caller locks no membership row for update before
/// this. A member handover locks the departing member's row only after these, and without waiting.
pub(crate) async fn lock_targets(
    connection: &mut PgConnection,
    member: &Member,
    items: &[ParsedItem],
    github_installation: Option<NonZeroU64>,
) -> Result<(), AppError> {
    let mut controls = BTreeSet::new();
    let mut nonconformities = BTreeSet::new();
    let mut remediations = BTreeSet::new();
    let mut risks = BTreeSet::new();
    let mut vendors = BTreeSet::new();
    for item in items {
        match item.kind {
            WorkKind::ControlReview | WorkKind::ControlOwner => {
                controls.insert(item.id);
            }
            WorkKind::EvidenceRequest => {
                if let Some(control_id) = item.parent_id {
                    controls.insert(control_id);
                }
            }
            WorkKind::CorrectiveAction => {
                nonconformities.insert(item.id);
            }
            WorkKind::RemediationTask => {
                remediations.insert(item.id);
            }
            WorkKind::RiskOwner => {
                risks.insert(item.id);
            }
            WorkKind::VendorReview
            | WorkKind::VendorCertificate
            | WorkKind::VendorAgreementRenewal
            | WorkKind::VendorSignalChange => {
                vendors.insert(item.vendor_id()?);
            }
            _ => return Err(invalid()),
        }
    }
    for control_id in controls {
        sqlx::query_scalar::<_, bool>(
            "SELECT true FROM program_controls WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(control_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    }
    for nc_id in nonconformities {
        sqlx::query_scalar::<_, bool>(
            "SELECT true FROM nonconformities WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(nc_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    }
    if !remediations.is_empty() {
        let organization_rules = github_inventory::organization_rule_ids();
        let installation = github_installation.map(|id| id.to_string());
        let current_org = github_inventory::current_organization_check(
            "task.workspace_id",
            "task.failure_check_id",
            "$3",
            "$4",
        );
        let lock_task_sql = format!(
            "SELECT true FROM remediation_tasks task
             WHERE task.workspace_id = $1 AND task.id = $2
               AND task.source_kind <> 'nonconformity'
               AND {current_org}
             FOR UPDATE"
        );
        for task_id in remediations {
            // Match remediation store lock order: vendor_findings before remediation_tasks.
            sqlx::query_scalar::<_, i64>(
                "SELECT id FROM vendor_findings
                 WHERE workspace_id = $1 AND remediation_task_id = $2
                 ORDER BY id FOR UPDATE",
            )
            .bind(&member.workspace_id)
            .bind(task_id)
            .fetch_all(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
            sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(&lock_task_sql[..]))
                .bind(&member.workspace_id)
                .bind(task_id)
                .bind(&organization_rules)
                .bind(installation.as_deref())
                .fetch_optional(&mut *connection)
                .await
                .map_err(errors::database_unavailable)?
                .ok_or_else(not_found)?;
        }
    }
    for risk_id in risks {
        sqlx::query_scalar::<_, bool>(
            "SELECT true FROM program_risks WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(risk_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    }
    for vendor_id in vendors {
        sqlx::query_scalar::<_, bool>(
            "SELECT true FROM vendors WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(vendor_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    }
    Ok(())
}

async fn record_control_event(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    control_id: i64,
    control_revision: i32,
    audit_item_id: Option<&str>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events
             (workspace_id, member_id, kind, control_id, control_revision, audit_item_id)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(control_id)
    .bind(control_revision)
    .bind(audit_item_id)
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

async fn record_nonconformity_event(
    connection: &mut PgConnection,
    member: &Member,
    nc_id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_item_id)
         VALUES ($1, $2, 'nonconformity_revised', $3)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(nc_id.to_string())
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

/// Changes a control's owner; a member handover from `handed_over_from` also moves the control's
/// evidence assignee when it is that member.
pub(crate) async fn assign_control_owner(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    owner_member_id: &str,
    per_item_request_id: &str,
    handed_over_from: Option<&str>,
) -> Result<Option<BulkSkipReason>, AppError> {
    let retired: bool = sqlx::query_scalar(
        "SELECT retired_at IS NOT NULL FROM program_controls WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    if retired {
        return Ok(Some(BulkSkipReason::NotOpen));
    }
    let reassigned = match handed_over_from {
        Some(from) => {
            hand_over_owner_revision(
                connection,
                member,
                control_id,
                from,
                owner_member_id,
                per_item_request_id,
            )
            .await?
        }
        None => {
            reassign_owner_revision(
                connection,
                member,
                control_id,
                owner_member_id,
                per_item_request_id,
            )
            .await?
        }
    };
    Ok(reassigned.is_none().then_some(BulkSkipReason::Unchanged))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn assign_evidence_request_owner(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    request_id: i64,
    owner_member_id: &str,
    reason: &str,
    per_item_request_id: &str,
    digest: &[u8],
) -> Result<Option<BulkSkipReason>, AppError> {
    let (control_revision, current_assignee, awaiting, retired) =
        sqlx::query_as::<_, (i32, String, bool, bool)>(sqlx::AssertSqlSafe(format!(
            "SELECT request.control_revision, request.assignee_member_id,
                    ({REQUEST_AWAITING_SUBMISSION}) AS awaiting,
                    (control.retired_at IS NOT NULL) AS retired
             FROM control_evidence_requests request
             JOIN program_controls control
               ON (control.workspace_id, control.id) = (request.workspace_id, request.control_id)
             WHERE (request.workspace_id, request.control_id, request.id) = ($1, $2, $3)"
        )))
        .bind(&member.workspace_id)
        .bind(control_id)
        .bind(request_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    if retired || !awaiting {
        return Ok(Some(BulkSkipReason::NotOpen));
    }
    if current_assignee == owner_member_id {
        return Ok(Some(BulkSkipReason::Unchanged));
    }
    sqlx::query(
        "INSERT INTO control_evidence_request_reassignments
             (workspace_id, control_id, evidence_request_id, from_member_id, to_member_id,
              reason, reassigned_by_member_id, request_id, request_digest)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(request_id)
    .bind(&current_assignee)
    .bind(owner_member_id)
    .bind(reason)
    .bind(&member.member_id)
    .bind(per_item_request_id)
    .bind(digest)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    sqlx::query(
        "UPDATE control_evidence_requests SET assignee_member_id = $4
         WHERE (workspace_id, control_id, id) = ($1, $2, $3)",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(request_id)
    .bind(owner_member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    record_control_event(
        connection,
        member,
        "control_evidence_request_reassigned",
        control_id,
        control_revision,
        None,
    )
    .await?;
    tell_assignee(
        connection,
        &member.workspace_id,
        Some(&member.member_id),
        control_id,
        request_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    Ok(None)
}

pub(crate) async fn assign_remediation_owner(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    task_id: i64,
    owner_member_id: &str,
    github_installation: Option<NonZeroU64>,
) -> Result<Option<BulkSkipReason>, AppError> {
    let organization_rules = github_inventory::organization_rule_ids();
    let current_org = github_inventory::current_organization_check(
        "task.workspace_id",
        "task.failure_check_id",
        "$3",
        "$4",
    );
    let (current_owner, is_open) =
        sqlx::query_as::<_, (Option<String>, bool)>(sqlx::AssertSqlSafe(format!(
            "SELECT task.owner_member_id, (task.fixed_at IS NULL AND {TASK_OPEN}) AS is_open
         FROM remediation_tasks task
         WHERE task.workspace_id = $1 AND task.id = $2
           AND task.source_kind <> 'nonconformity'
           AND {current_org}"
        )))
        .bind(&member.workspace_id)
        .bind(task_id)
        .bind(&organization_rules)
        .bind(github_installation.map(|id| id.to_string()))
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    if !is_open {
        return Ok(Some(BulkSkipReason::NotOpen));
    }
    if current_owner.as_deref() == Some(owner_member_id) {
        return Ok(Some(BulkSkipReason::Unchanged));
    }
    sqlx::query(
        "UPDATE remediation_tasks
         SET owner_member_id = $3, assigned_by = $4, assigned_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(task_id)
    .bind(owner_member_id)
    .bind(&member.member_id)
    .execute(&mut **tx)
    .await
    .map_err(errors::database_input)?;
    sqlx::query(
        "INSERT INTO remediation_task_history
             (workspace_id, task_id, kind, actor_member_id, owner_member_id)
         VALUES ($1, $2, 'assigned', $3, $4)",
    )
    .bind(&member.workspace_id)
    .bind(task_id)
    .bind(&member.member_id)
    .bind(owner_member_id)
    .execute(&mut **tx)
    .await
    .map_err(errors::database_input)?;
    tell_owner(tx, member, task_id, owner_member_id).await?;
    Ok(None)
}

pub(crate) async fn assign_corrective_action_owner(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    nc_id: i64,
    owner_member_id: &str,
    per_item_request_id: &str,
    digest: &[u8],
) -> Result<Option<BulkSkipReason>, AppError> {
    let (task_id, current_rev, status, current_owner, due_on, due_reason) =
        sqlx::query_as::<_, (Option<i64>, i32, String, String, NaiveDate, Option<String>)>(
            "SELECT nc.remediation_task_id, latest.revision, latest.status,
                latest.owner_member_id, latest.due_on, latest.due_reason
         FROM nonconformities nc
         JOIN LATERAL (
             SELECT revision, status, owner_member_id, due_on, due_reason
             FROM nonconformity_revisions rev
             WHERE (rev.workspace_id, rev.nonconformity_id) = (nc.workspace_id, nc.id)
             ORDER BY rev.revision DESC LIMIT 1
         ) latest ON TRUE
         WHERE nc.workspace_id = $1 AND nc.id = $2",
        )
        .bind(&member.workspace_id)
        .bind(nc_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    if status == "closed" {
        return Ok(Some(BulkSkipReason::NotOpen));
    }
    if current_owner == owner_member_id {
        return Ok(Some(BulkSkipReason::Unchanged));
    }
    let next_rev = current_rev
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
    sqlx::query(
        "INSERT INTO nonconformity_revisions (
             workspace_id, nonconformity_id, revision, title, description,
             correction, root_cause, corrective_action, severity, owner_member_id,
             due_on, due_reason, status, control_id,
             revised_by_member_id, request_id, request_digest
         )
         SELECT workspace_id, nonconformity_id, $3, title, description,
                correction, root_cause, corrective_action, severity, $4,
                due_on, due_reason, status, control_id,
                $5, $6, $7
         FROM nonconformity_revisions
         WHERE workspace_id = $1 AND nonconformity_id = $2 AND revision = $8",
    )
    .bind(&member.workspace_id)
    .bind(nc_id)
    .bind(next_rev)
    .bind(owner_member_id)
    .bind(&member.member_id)
    .bind(per_item_request_id)
    .bind(digest)
    .bind(current_rev)
    .execute(&mut **tx)
    .await
    .map_err(errors::database_input)?;
    if let Some(task_id) = task_id {
        update_nonconformity_task(
            tx,
            &member.workspace_id,
            &member.member_id,
            task_id,
            owner_member_id,
            due_on,
            due_reason.as_deref(),
        )
        .await
        .map_err(errors::database_input)?;
    }
    record_nonconformity_event(tx, member, nc_id).await?;
    Ok(None)
}

pub(crate) async fn assign_risk_owner(
    connection: &mut PgConnection,
    member: &Member,
    risk_id: i64,
    owner_member_id: &str,
    per_item_request_id: &str,
) -> Result<Option<BulkSkipReason>, AppError> {
    let (title, current_rev, current_owner, closed) = sqlx::query_as::<_, (String, i32, String, bool)>(
        "SELECT snapshot.title, snapshot.revision, snapshot.owner_member_id, (risk.closed_at IS NOT NULL)
         FROM program_risks risk
         JOIN LATERAL (
             SELECT title, revision, owner_member_id
             FROM program_risk_snapshots
             WHERE (workspace_id, risk_id) = (risk.workspace_id, risk.id)
             ORDER BY revision DESC LIMIT 1
         ) snapshot ON TRUE
         WHERE risk.workspace_id = $1 AND risk.id = $2",
    )
    .bind(&member.workspace_id)
    .bind(risk_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    if closed {
        return Ok(Some(BulkSkipReason::NotOpen));
    }
    if current_owner == owner_member_id {
        return Ok(Some(BulkSkipReason::Unchanged));
    }
    let next_rev = current_rev
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
    sqlx::query(
        "INSERT INTO program_risk_revisions (
             workspace_id, risk_id, revision, title, risk_statement, scenarios,
             owner_member_id, active_owner_member_id, likelihood, impact,
             residual_likelihood, residual_impact, likelihood_score, impact_score,
             residual_likelihood_score, residual_impact_score, treatment_strategy,
             treatment_rationale, annex_a_codes, revised_by_member_id, request_id
         )
         SELECT workspace_id, risk_id, $3, title, risk_statement, scenarios,
                $4, $4, likelihood, impact,
                residual_likelihood, residual_impact, likelihood_score, impact_score,
                residual_likelihood_score, residual_impact_score, treatment_strategy,
                treatment_rationale, annex_a_codes, $5, $6
         FROM program_risk_snapshots
         WHERE workspace_id = $1 AND risk_id = $2 AND revision = $7",
    )
    .bind(&member.workspace_id)
    .bind(risk_id)
    .bind(next_rev)
    .bind(owner_member_id)
    .bind(&member.member_id)
    .bind(per_item_request_id)
    .bind(current_rev)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    if current_rev == 1 {
        sqlx::query(
            "INSERT INTO program_risk_revision_scope_entries
                 (workspace_id, risk_id, revision, scope_entry_id)
             SELECT workspace_id, risk_id, $3, scope_entry_id
             FROM program_risk_scope_entries
             WHERE workspace_id = $1 AND risk_id = $2",
        )
        .bind(&member.workspace_id)
        .bind(risk_id)
        .bind(next_rev)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    } else {
        sqlx::query(
            "INSERT INTO program_risk_revision_scope_entries
                 (workspace_id, risk_id, revision, scope_entry_id)
             SELECT workspace_id, risk_id, $3, scope_entry_id
             FROM program_risk_revision_scope_entries
             WHERE workspace_id = $1 AND risk_id = $2 AND revision = $4",
        )
        .bind(&member.workspace_id)
        .bind(risk_id)
        .bind(next_rev)
        .bind(current_rev)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    }
    program_risks::tell_owner(connection, member, risk_id, &title, owner_member_id).await?;
    Ok(None)
}

// The vendor lock prevents replacement between this check and reassignment.
// A superseded agreement is closed. An unrelated vendor or workspace is unavailable.
async fn renewal_is_open(
    connection: &mut PgConnection,
    workspace: &str,
    vendor_id: i64,
    agreement_id: i64,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT a.renewal_on IS NOT NULL AND a.revision = (
             SELECT max(revision) FROM vendor_section_revisions
             WHERE workspace_id=$1 AND vendor_id=$2 AND section='agreements'
         ) FROM vendor_agreements a
         WHERE a.workspace_id=$1 AND a.vendor_id=$2 AND a.id=$3",
    )
    .bind(workspace)
    .bind(vendor_id)
    .bind(agreement_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

async fn assign_vendor_owner(
    connection: &mut PgConnection,
    member: &Member,
    vendor_id: i64,
    owner_member_id: &str,
    per_item_request_id: &str,
    digest: &[u8],
) -> Result<Option<BulkSkipReason>, AppError> {
    let (name, current_rev, is_ended, current_owner) =
        sqlx::query_as::<_, (String, i32, bool, String)>(
            "SELECT name, revision, status = 'ended', owner_member_id
         FROM vendor_current
         WHERE workspace_id = $1 AND vendor_id = $2",
        )
        .bind(&member.workspace_id)
        .bind(vendor_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    if is_ended {
        return Ok(Some(BulkSkipReason::NotOpen));
    }
    if current_owner == owner_member_id {
        return Ok(Some(BulkSkipReason::Unchanged));
    }
    let next_rev = current_rev
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
    sqlx::query(
        "INSERT INTO vendor_revisions (
             workspace_id, vendor_id, revision, change,
             name, service, owner_member_id, data_shared, processing_role, country,
             contract_reference, contract_signed_on, dpa_reference, dpa_signed_on,
             status, tier, tier_answers, tier_assessed_on, last_reviewed_on, next_review_on,
             approved_by_member_id, approved_on, approval_conditions, dpa_exemption_reason,
             ended_on, data_disposition, disposition_confirmation,
             legal_entity, website, trust_page_url, security_page_url, dpa_url, subprocessors_url,
             revised_by_member_id, request_id, request_digest
         )
         SELECT workspace_id, vendor_id, $3, 'edited'::vendor_change,
                name, service, $4, data_shared, processing_role, country,
                contract_reference, contract_signed_on, dpa_reference, dpa_signed_on,
                status, tier, tier_answers, tier_assessed_on, last_reviewed_on, next_review_on,
                approved_by_member_id, approved_on, approval_conditions, dpa_exemption_reason,
                ended_on, data_disposition, disposition_confirmation,
                legal_entity, website, trust_page_url, security_page_url, dpa_url, subprocessors_url,
                $5, $6, $7
         FROM vendor_current
         WHERE workspace_id = $1 AND vendor_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(vendor_id)
    .bind(next_rev)
    .bind(owner_member_id)
    .bind(&member.member_id)
    .bind(per_item_request_id)
    .bind(digest)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    vendors::tell_owner(connection, member, vendor_id, &name, owner_member_id).await?;
    Ok(None)
}

async fn move_evidence_request_due_date(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    request_id: i64,
    due_on: NaiveDate,
    reason: &str,
) -> Result<Option<BulkSkipReason>, AppError> {
    let (control_revision, current_due_on, awaiting, retired) =
        sqlx::query_as::<_, (i32, NaiveDate, bool, bool)>(sqlx::AssertSqlSafe(format!(
            "SELECT request.control_revision, request.due_on,
                    ({REQUEST_AWAITING_SUBMISSION}) AS awaiting,
                    (control.retired_at IS NOT NULL) AS retired
             FROM control_evidence_requests request
             JOIN program_controls control
               ON (control.workspace_id, control.id) = (request.workspace_id, request.control_id)
             WHERE (request.workspace_id, request.control_id, request.id) = ($1, $2, $3)"
        )))
        .bind(&member.workspace_id)
        .bind(control_id)
        .bind(request_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    if retired || !awaiting {
        return Ok(Some(BulkSkipReason::NotOpen));
    }
    if current_due_on == due_on {
        return Ok(Some(BulkSkipReason::Unchanged));
    }
    let change_id: i64 = sqlx::query_scalar(
        "INSERT INTO control_evidence_request_due_changes
             (workspace_id, control_id, evidence_request_id, from_due_on, to_due_on,
              reason, changed_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(request_id)
    .bind(current_due_on)
    .bind(due_on)
    .bind(reason)
    .bind(&member.member_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    sqlx::query(
        "UPDATE control_evidence_requests SET due_on = $4
         WHERE (workspace_id, control_id, id) = ($1, $2, $3)",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(request_id)
    .bind(due_on)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    record_control_event(
        connection,
        member,
        "control_evidence_request_due_date_changed",
        control_id,
        control_revision,
        Some(&change_id.to_string()),
    )
    .await?;
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
async fn move_corrective_action_due_date(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    nc_id: i64,
    due_on: NaiveDate,
    reason: &str,
    per_item_request_id: &str,
    digest: &[u8],
) -> Result<Option<BulkSkipReason>, AppError> {
    let (task_id, current_rev, status, owner_member_id, current_due_on) =
        sqlx::query_as::<_, (Option<i64>, i32, String, String, NaiveDate)>(
            "SELECT nc.remediation_task_id, latest.revision, latest.status,
                    latest.owner_member_id, latest.due_on
             FROM nonconformities nc
             JOIN LATERAL (
                 SELECT revision, status, owner_member_id, due_on
                 FROM nonconformity_revisions rev
                 WHERE (rev.workspace_id, rev.nonconformity_id) = (nc.workspace_id, nc.id)
                 ORDER BY rev.revision DESC LIMIT 1
             ) latest ON TRUE
             WHERE nc.workspace_id = $1 AND nc.id = $2",
        )
        .bind(&member.workspace_id)
        .bind(nc_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    if status == "closed" {
        return Ok(Some(BulkSkipReason::NotOpen));
    }
    if current_due_on == due_on {
        return Ok(Some(BulkSkipReason::Unchanged));
    }
    let next_rev = current_rev
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
    sqlx::query(
        "INSERT INTO nonconformity_revisions (
             workspace_id, nonconformity_id, revision, title, description,
             correction, root_cause, corrective_action, severity, owner_member_id,
             due_on, due_reason, status, control_id,
             revised_by_member_id, request_id, request_digest
         )
         SELECT workspace_id, nonconformity_id, $3, title, description,
                correction, root_cause, corrective_action, severity, owner_member_id,
                $4, $5, status, control_id,
                $6, $7, $8
         FROM nonconformity_revisions
         WHERE workspace_id = $1 AND nonconformity_id = $2 AND revision = $9",
    )
    .bind(&member.workspace_id)
    .bind(nc_id)
    .bind(next_rev)
    .bind(due_on)
    .bind(reason)
    .bind(&member.member_id)
    .bind(per_item_request_id)
    .bind(digest)
    .bind(current_rev)
    .execute(&mut **tx)
    .await
    .map_err(errors::database_input)?;
    if let Some(task_id) = task_id {
        update_nonconformity_task(
            tx,
            &member.workspace_id,
            &member.member_id,
            task_id,
            &owner_member_id,
            due_on,
            Some(reason),
        )
        .await
        .map_err(errors::database_input)?;
    }
    record_nonconformity_event(tx, member, nc_id).await?;
    Ok(None)
}

async fn move_control_review_due_date(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    due_on: NaiveDate,
    per_item_request_id: &str,
) -> Result<Option<BulkSkipReason>, AppError> {
    let Some((current_due_on, movable)) =
        sqlx::query_as::<_, (Option<NaiveDate>, bool)>(sqlx::AssertSqlSafe(format!(
            "SELECT {due_expr} AS due_on,
                {movable_expr} AS movable
         FROM ({definitions}) current
         WHERE current.id = $2",
            due_expr = review_due_on("$1", "current.id", "current.definition"),
            movable_expr = review_due_date_movable("$1", "current.id", "current.definition"),
            definitions = current_control_definitions(),
        )))
        .bind(&member.workspace_id)
        .bind(control_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
    else {
        return Ok(Some(BulkSkipReason::NotOpen));
    };
    let Some(current_due_on) = current_due_on else {
        return Ok(Some(BulkSkipReason::NotOpen));
    };
    if !movable {
        return Ok(Some(BulkSkipReason::NotMovable));
    }
    if current_due_on == due_on {
        return Ok(Some(BulkSkipReason::Unchanged));
    }
    move_next_review_revision(connection, member, control_id, due_on, per_item_request_id).await?;
    Ok(None)
}

#[utoipa::path(
    post, path = "/api/my-work/bulk/assign-owner", operation_id = "bulkAssignMyWorkOwner",
    request_body = BulkAssignWorkOwner,
    responses(
        (status = 200, description = "Original answer for an exact retry", body = BulkWorkOutcome),
        (status = 201, description = "Each eligible open item moved to the new owner; closed or unchanged items are listed as skipped", body = BulkWorkOutcome),
        (status = 400, description = "Invalid owner, reason, request ID, or item list", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or role refused", body = ApiError),
        (status = 404, description = "An item or the target owner is unavailable in this workspace", body = ApiError),
        (status = 409, description = "Request ID reused or a record reached the revision limit", body = ApiError),
        (status = 422, description = "The target owner's role or presets cannot hold one of the selected item kinds", body = ApiError),
        (status = 500, description = "The reassignment could not be recorded", body = ApiError)
    )
)]
pub async fn bulk_assign_owner(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<BulkAssignWorkOwner>, JsonRejection>,
) -> Result<(StatusCode, Json<BulkWorkOutcome>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    let items = parse_items(&input.items, BatchKind::AssignOwner)?;
    let needs_reason = items
        .iter()
        .any(|item| item.kind == WorkKind::EvidenceRequest);
    let reason = if needs_reason {
        Some(text(input.reason.as_deref().unwrap_or(""), TEXT_MAX)?)
    } else {
        optional_text(input.reason.as_deref(), TEXT_MAX)?
    };
    let digest_items: Vec<_> = items.iter().map(|item| item.digest_tuple()).collect();
    let digest: [u8; 32] = Sha256::digest(
        serde_json::to_vec(&(&digest_items, &input.owner_member_id, &reason))
            .map_err(|_| invalid())?,
    )
    .into();
    let kind = BatchKind::AssignOwner;
    if let Some(result) = replay_batch(&mut tx, &member, &input.request_id, kind, &digest).await? {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, batch_outcome(member, result)));
    }
    require_eligible_owner(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        &items,
    )
    .await?;
    let github_installation = github_inventory::current_installation(&state, &member.workspace_id);
    lock_targets(&mut tx, &member, &items, github_installation).await?;
    let mut result = StoredBatchResult::default();
    let mut reassigned_controls = BTreeSet::new();
    let mut reassigned_vendors = BTreeSet::new();
    for (index, item) in items.iter().copied().enumerate() {
        let per_item_req = format!("{}:mywork:{index}", input.request_id);
        let skip = match item.kind {
            WorkKind::ControlReview | WorkKind::ControlOwner => {
                if reassigned_controls.contains(&item.id) {
                    None
                } else {
                    let skip = assign_control_owner(
                        &mut tx,
                        &member,
                        item.id,
                        &input.owner_member_id,
                        &per_item_req,
                        None,
                    )
                    .await?;
                    if skip.is_none() {
                        reassigned_controls.insert(item.id);
                    }
                    skip
                }
            }
            WorkKind::EvidenceRequest => {
                let control_id = item.parent_id.ok_or_else(invalid)?;
                let er_reason = reason.as_deref().ok_or_else(invalid)?;
                assign_evidence_request_owner(
                    &mut tx,
                    &member,
                    control_id,
                    item.id,
                    &input.owner_member_id,
                    er_reason,
                    &per_item_req,
                    &digest,
                )
                .await?
            }
            WorkKind::RemediationTask => {
                assign_remediation_owner(
                    &mut tx,
                    &member,
                    item.id,
                    &input.owner_member_id,
                    github_installation,
                )
                .await?
            }
            WorkKind::CorrectiveAction => {
                assign_corrective_action_owner(
                    &mut tx,
                    &member,
                    item.id,
                    &input.owner_member_id,
                    &per_item_req,
                    &digest,
                )
                .await?
            }
            WorkKind::RiskOwner => {
                assign_risk_owner(
                    &mut tx,
                    &member,
                    item.id,
                    &input.owner_member_id,
                    &per_item_req,
                )
                .await?
            }
            WorkKind::VendorReview
            | WorkKind::VendorCertificate
            | WorkKind::VendorAgreementRenewal
            | WorkKind::VendorSignalChange => {
                let vendor_id = item.vendor_id()?;
                if item.kind == WorkKind::VendorAgreementRenewal
                    && !renewal_is_open(&mut tx, &member.workspace_id, vendor_id, item.id).await?
                {
                    Some(BulkSkipReason::NotOpen)
                } else if reassigned_vendors.contains(&vendor_id) {
                    None
                } else {
                    let skip = assign_vendor_owner(
                        &mut tx,
                        &member,
                        vendor_id,
                        &input.owner_member_id,
                        &per_item_req,
                        &digest,
                    )
                    .await?;
                    if skip.is_none() {
                        reassigned_vendors.insert(vendor_id);
                    }
                    skip
                }
            }
            _ => return Err(invalid()),
        };
        match skip {
            Some(skip_reason) => result.skipped.push(item.skipped(skip_reason)),
            None => result.updated.push(item.key()),
        }
    }
    record_batch(&mut tx, &member, &input.request_id, kind, &digest, &result).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, batch_outcome(member, result)))
}

#[utoipa::path(
    post, path = "/api/my-work/bulk/due-date", operation_id = "bulkMoveMyWorkDueDate",
    request_body = BulkMoveWorkDueDate,
    responses(
        (status = 200, description = "Original answer for an exact retry", body = BulkWorkOutcome),
        (status = 201, description = "Each movable open item moved to the new due date; closed, unchanged, or fixed-schedule items are listed as skipped", body = BulkWorkOutcome),
        (status = 400, description = "Invalid reason, due date, request ID, or item list, or a due date before today in UTC (invalid_due_date)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or role refused", body = ApiError),
        (status = 404, description = "An item is unavailable in this workspace", body = ApiError),
        (status = 409, description = "Request ID reused or a record reached the revision limit", body = ApiError),
        (status = 500, description = "The new due dates could not be recorded", body = ApiError)
    )
)]
pub async fn bulk_move_due_date(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<BulkMoveWorkDueDate>, JsonRejection>,
) -> Result<(StatusCode, Json<BulkWorkOutcome>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if !(1..=9999).contains(&input.due_on.year()) {
        return Err(invalid());
    }
    let reason = text(&input.reason, TEXT_MAX)?;
    let items = parse_items(&input.items, BatchKind::DueDate)?;
    let digest_items: Vec<_> = items.iter().map(|item| item.digest_tuple()).collect();
    let digest: [u8; 32] = Sha256::digest(
        serde_json::to_vec(&(&digest_items, input.due_on, &reason)).map_err(|_| invalid())?,
    )
    .into();
    let kind = BatchKind::DueDate;
    if let Some(result) = replay_batch(&mut tx, &member, &input.request_id, kind, &digest).await? {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, batch_outcome(member, result)));
    }
    let upcoming: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT $1::date >= {TODAY_UTC}"
    )))
    .bind(input.due_on)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if !upcoming {
        return Err(invalid_code(ErrorCode::InvalidDueDate));
    }
    let github_installation = github_inventory::current_installation(&state, &member.workspace_id);
    lock_targets(&mut tx, &member, &items, github_installation).await?;
    let mut result = StoredBatchResult::default();
    for (index, item) in items.iter().copied().enumerate() {
        let per_item_req = format!("{}:mywork:{index}", input.request_id);
        let skip = match item.kind {
            WorkKind::EvidenceRequest => {
                let control_id = item.parent_id.ok_or_else(invalid)?;
                move_evidence_request_due_date(
                    &mut tx,
                    &member,
                    control_id,
                    item.id,
                    input.due_on,
                    &reason,
                )
                .await?
            }
            WorkKind::CorrectiveAction => {
                move_corrective_action_due_date(
                    &mut tx,
                    &member,
                    item.id,
                    input.due_on,
                    &reason,
                    &per_item_req,
                    &digest,
                )
                .await?
            }
            WorkKind::ControlReview => {
                move_control_review_due_date(&mut tx, &member, item.id, input.due_on, &per_item_req)
                    .await?
            }
            _ => return Err(invalid()),
        };
        match skip {
            Some(skip_reason) => result.skipped.push(item.skipped(skip_reason)),
            None => result.updated.push(item.key()),
        }
    }
    record_batch(&mut tx, &member, &input.request_id, kind, &digest, &result).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, batch_outcome(member, result)))
}
