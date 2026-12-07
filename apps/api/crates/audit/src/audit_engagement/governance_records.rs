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
    ApiError, AppError, AppState, access,
    errors::{self, invalid},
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
        }),
    ))
}
