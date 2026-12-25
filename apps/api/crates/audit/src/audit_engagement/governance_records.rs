//! Internal audits, management reviews and nonconformities selected for an audit engagement, each
//! pinned at the revision current when it was added. Also holds the route that turns an auditor's
//! "exception noted" disposition on an engagement item into a linked nonconformity.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use sqlx::PgConnection;

use super::AuditEngagement;
use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    errors::{self, conflict, invalid},
    governance::{
        internal_audits, management_reviews,
        nonconformities::{self, CreateFromEngagementFeedback, NonconformityResponse},
    },
    validation::positive_id,
};

pub(super) use crate::governance::{
    internal_audits::SelectedInternalAudit, management_reviews::SelectedManagementReview,
    nonconformities::SelectedNonconformity,
};

/// Parses, sorts, and checks canonical positive IDs with no duplicates.
pub(super) fn normalize_ids(raw: &mut Vec<String>) -> Result<Vec<i64>, AppError> {
    let mut ids = raw
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    ids.sort_unstable();
    if ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(invalid());
    }
    *raw = ids.iter().map(i64::to_string).collect();
    Ok(ids)
}

pub(super) async fn held_internal_audits(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<i64>, AppError> {
    sqlx::query_scalar(
        "SELECT audit_id FROM audit_engagement_internal_audits
         WHERE workspace_id = $1 AND engagement_id = $2",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub(super) async fn held_management_reviews(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<i64>, AppError> {
    sqlx::query_scalar(
        "SELECT review_id FROM audit_engagement_management_reviews
         WHERE workspace_id = $1 AND engagement_id = $2",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub(super) async fn held_nonconformities(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<i64>, AppError> {
    sqlx::query_scalar(
        "SELECT nonconformity_id FROM audit_engagement_nonconformities
         WHERE workspace_id = $1 AND engagement_id = $2",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Pins internal audits at their current revisions. Returns false when any ID is absent from the
/// workspace.
pub(super) async fn attach_internal_audits(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    audit_ids: &[i64],
) -> Result<bool, AppError> {
    if audit_ids.is_empty() {
        return Ok(true);
    }
    let inserted = sqlx::query(
        "INSERT INTO audit_engagement_internal_audits (workspace_id, engagement_id, audit_id, audit_revision)
         SELECT audit.workspace_id, $2, audit.id,
                (SELECT max(rev.revision) FROM internal_audit_revisions rev
                 WHERE (rev.workspace_id, rev.audit_id) = (audit.workspace_id, audit.id))
         FROM internal_audits audit
         WHERE audit.workspace_id = $1 AND audit.id = ANY($3)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(audit_ids)
    .execute(connection)
    .await
    .map_err(errors::database_input)?
    .rows_affected();
    Ok(inserted == audit_ids.len() as u64)
}

/// Pins management reviews at their current revisions. Returns false when any ID is absent from
/// the workspace.
pub(super) async fn attach_management_reviews(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    review_ids: &[i64],
) -> Result<bool, AppError> {
    if review_ids.is_empty() {
        return Ok(true);
    }
    let inserted = sqlx::query(
        "INSERT INTO audit_engagement_management_reviews (workspace_id, engagement_id, review_id, review_revision)
         SELECT review.workspace_id, $2, review.id,
                (SELECT max(rev.revision) FROM management_review_revisions rev
                 WHERE (rev.workspace_id, rev.review_id) = (review.workspace_id, review.id))
         FROM management_reviews review
         WHERE review.workspace_id = $1 AND review.id = ANY($3)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(review_ids)
    .execute(connection)
    .await
    .map_err(errors::database_input)?
    .rows_affected();
    Ok(inserted == review_ids.len() as u64)
}

/// Pins nonconformities at their current revisions. Returns false when any ID is absent from the
/// workspace.
pub(super) async fn attach_nonconformities(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    nonconformity_ids: &[i64],
) -> Result<bool, AppError> {
    if nonconformity_ids.is_empty() {
        return Ok(true);
    }
    // Lock indirect checks (CR) before document versions (UD) in ascending PK order so concurrent
    // retention/erasure cannot tombstone linked evidence while this engagement attaches them.
    let tombstoned_checks: Vec<bool> = sqlx::query_scalar(
        "SELECT c.tombstoned_at IS NOT NULL
         FROM checks c
         WHERE c.workspace_id = $1
           AND c.id IN (
               SELECT nc.check_id FROM nonconformities nc
               WHERE nc.workspace_id = $1 AND nc.id = ANY($2) AND nc.check_id IS NOT NULL
           )
         ORDER BY c.id COLLATE \"C\" ASC
         FOR SHARE OF c",
    )
    .bind(&engagement.workspace_id)
    .bind(nonconformity_ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if tombstoned_checks.into_iter().any(|tombstoned| tombstoned) {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }

    let tombstoned_docs: Vec<bool> = sqlx::query_scalar(
        "SELECT v.tombstoned_at IS NOT NULL
         FROM evidence_document_versions v
         WHERE v.workspace_id = $1
           AND (v.document_id, v.version) IN (
               SELECT ner.evidence_document_id, ner.evidence_document_version
               FROM nonconformity_effectiveness_reviews ner
               WHERE ner.workspace_id = $1
                 AND ner.nonconformity_id = ANY($2)
                 AND ner.evidence_document_id IS NOT NULL
                 AND ner.evidence_document_version IS NOT NULL
           )
         ORDER BY v.document_id ASC, v.version ASC
         FOR SHARE OF v",
    )
    .bind(&engagement.workspace_id)
    .bind(nonconformity_ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if tombstoned_docs.into_iter().any(|tombstoned| tombstoned) {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }

    let inserted = sqlx::query(
        "INSERT INTO audit_engagement_nonconformities
             (workspace_id, engagement_id, nonconformity_id, nonconformity_revision)
         SELECT nc.workspace_id, $2, nc.id,
                (SELECT max(rev.revision) FROM nonconformity_revisions rev
                 WHERE (rev.workspace_id, rev.nonconformity_id) = (nc.workspace_id, nc.id))
         FROM nonconformities nc
         WHERE nc.workspace_id = $1 AND nc.id = ANY($3)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(nonconformity_ids)
    .execute(connection)
    .await
    .map_err(errors::database_input)?
    .rows_affected();
    Ok(inserted == nonconformity_ids.len() as u64)
}

pub(super) async fn selected_internal_audits(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<SelectedInternalAudit>, AppError> {
    internal_audits::selected_for_engagement(connection, &engagement.workspace_id, &engagement.id)
        .await
}

pub(super) async fn selected_management_reviews(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<SelectedManagementReview>, AppError> {
    management_reviews::selected_for_engagement(
        connection,
        &engagement.workspace_id,
        &engagement.id,
    )
    .await
}

pub(super) async fn selected_nonconformities(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<SelectedNonconformity>, AppError> {
    nonconformities::selected_for_engagement(connection, &engagement.workspace_id, &engagement.id)
        .await
}

#[utoipa::path(
    post,
    path = "/api/audit-engagements/{id}/feedback/{feedback_id}/nonconformity",
    operation_id = "raiseNonconformityFromEngagementFeedback",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        ("feedback_id" = String, Path, description = "Feedback event ID whose disposition is exception_noted")
    ),
    request_body = CreateFromEngagementFeedback,
    responses(
        (status = 201, description = "Nonconformity raised and linked back to the engagement disposition", body = NonconformityResponse),
        (status = 200, description = "Existing nonconformity for an identical retry", body = NonconformityResponse),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or actor binding refused", body = ApiError),
        (status = 404, description = "Engagement, feedback item or linked control unavailable in this scope", body = ApiError),
        (status = 409, description = "Feedback is not an exception_noted disposition, a nonconformity already exists for it, or request ID conflicts", body = ApiError),
        (status = 500, description = "Nonconformity could not be recorded", body = ApiError)
    )
)]
pub async fn raise_nonconformity(
    State(state): State<AppState>,
    Path((id, feedback_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<CreateFromEngagementFeedback>, JsonRejection>,
) -> Result<(StatusCode, Json<NonconformityResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let feedback_id = positive_id(&feedback_id)?;
    let (status, nonconformity) =
        nonconformities::create_from_engagement_feedback(&mut tx, &member, &id, feedback_id, input)
            .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(NonconformityResponse {
            access: member,
            nonconformity,
            reported_done_by: None,
        }),
    ))
}

pub(super) use open_compliance_controls::governance_registers::{
    GovernanceRevision, selected_for_engagement,
};

/// The exact revision shown to the operator, even if a concurrent edit lands before submission.
#[derive(serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GovernancePin {
    pub(super) id: String,
    pub(super) revision: i32,
}

pub(super) fn normalize_pins(pins: &mut [GovernancePin]) -> Result<(), AppError> {
    pins.sort_by(|a, b| a.id.cmp(&b.id));
    if pins.windows(2).any(|pair| pair[0].id == pair[1].id) {
        return Err(invalid());
    }
    for pin in pins {
        positive_id(&pin.id)?;
        if pin.revision <= 0 {
            return Err(invalid());
        }
    }
    Ok(())
}

pub(super) async fn attach_registers(
    db: &mut PgConnection,
    engagement: &AuditEngagement,
    pins: &[GovernancePin],
) -> Result<(), AppError> {
    for pin in pins {
        let inserted = sqlx::query(
            "INSERT INTO audit_engagement_governance(workspace_id,engagement_id,record_id,revision)
            SELECT workspace_id,$2,record_id,revision FROM governance_revisions
            WHERE workspace_id=$1 AND record_id=$3 AND revision=$4",
        )
        .bind(&engagement.workspace_id)
        .bind(&engagement.id)
        .bind(positive_id(&pin.id)?)
        .bind(pin.revision)
        .execute(&mut *db)
        .await
        .map_err(errors::database_input)?;
        if inserted.rows_affected() != 1 {
            return Err(super::selection_unavailable());
        }
    }
    Ok(())
}
