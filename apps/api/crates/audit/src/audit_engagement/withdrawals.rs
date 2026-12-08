//! Per-record auditor access withdrawal for selected checks and external reports.
//!
//! Withdrawal is idempotent (re-withdrawing returns `200` with the original actor, timestamp, and
//! reason without overwriting or emitting duplicate Activity events) and leaves earlier handoff
//! export history untouched.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::FromRow;
use utoipa::ToSchema;

use super::{engagement_in_scope, team};
use crate::{
    ApiError, AppError, AppState, access, check_review,
    errors::{database_input, database_unavailable, invalid, not_found},
    evidence_retention::{
        activity::{
            EVENT_AUDIT_RECORD_WITHDRAWN, LifecycleEvent, TARGET_CHECK_RECEIPT,
            TARGET_EXTERNAL_REPORT, record_lifecycle_event,
        },
        types::{EvidenceRetentionClass, bind_actor},
    },
    limits::TEXT_MAX,
    validation::text,
};

/// Request body for withdrawing a shared check revision or external report from an engagement.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WithdrawSharedRecordRequest {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 2000)]
    pub reason: String,
}

/// Response for `POST /api/audit-engagements/{id}/checks/{check_id}/revisions/{digest}/withdraw`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WithdrawnCheckResponse {
    pub access: crate::access::Member,
    pub check_id: String,
    pub digest: String,
    pub withdrawn_by_member_id: String,
    #[schema(required = true)]
    pub withdrawn_by_name: Option<String>,
    pub withdrawn_at: DateTime<Utc>,
    #[schema(required = true)]
    pub withdrawn_reason: Option<String>,
}

/// Response for `POST /api/audit-engagements/{id}/findings/{finding_id}/reports/{report_id}/withdraw`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WithdrawnReportResponse {
    pub access: crate::access::Member,
    pub finding_id: String,
    pub report_id: String,
    pub withdrawn_by_member_id: String,
    #[schema(required = true)]
    pub withdrawn_by_name: Option<String>,
    pub withdrawn_at: DateTime<Utc>,
    #[schema(required = true)]
    pub withdrawn_reason: Option<String>,
}

#[derive(FromRow)]
struct WithdrawalMetaRow {
    withdrawn_by_member_id: String,
    withdrawn_by_name: Option<String>,
    withdrawn_at: DateTime<Utc>,
    withdrawn_reason: Option<String>,
}

#[utoipa::path(
    post,
    path = "/api/audit-engagements/{id}/checks/{check_id}/revisions/{digest}/withdraw",
    operation_id = "withdrawAuditCheckRevision",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        ("check_id" = String, Path, description = "Selected check ID"),
        ("digest" = String, Path, description = "Selected evidence revision digest")
    ),
    request_body = WithdrawSharedRecordRequest,
    responses(
        (status = 200, description = "Auditor access to the selected check revision withdrawn, or already withdrawn; earlier handoffs stay immutable", body = WithdrawnCheckResponse),
        (status = 400, description = "Invalid input or missing reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management capability or session binding required", body = ApiError),
        (status = 404, description = "Engagement or selected check revision unavailable in this scope", body = ApiError),
        (status = 409, description = "Engagement is completed", body = ApiError),
        (status = 500, description = "Withdrawal could not be recorded", body = ApiError)
    )
)]
pub async fn withdraw_check(
    State(state): State<AppState>,
    Path((id, check_id, digest)): Path<(String, String, String)>,
    headers: HeaderMap,
    payload: Result<Json<WithdrawSharedRecordRequest>, JsonRejection>,
) -> Result<Json<WithdrawnCheckResponse>, AppError> {
    if check_id.is_empty()
        || check_id.len() > 256
        || check_id.contains('\0')
        || !check_review::valid_revision(&digest)
    {
        return Err(invalid());
    }
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    let reason = text(&input.reason, TEXT_MAX)?;

    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_not_completed(&engagement)?;

    let updated = sqlx::query(
        "UPDATE audit_engagement_checks
         SET withdrawn_at = statement_timestamp(),
             withdrawn_by_member_id = $5,
             withdrawn_reason = $6
         WHERE workspace_id = $1
           AND engagement_id = $2
           AND check_id = $3
           AND evidence_revision_digest = $4
           AND withdrawn_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(&check_id)
    .bind(&digest)
    .bind(&member.member_id)
    .bind(&reason)
    .execute(&mut *tx)
    .await
    .map_err(database_input)?;

    let row: WithdrawalMetaRow = sqlx::query_as(
        "SELECT c.withdrawn_by_member_id, p.display_name AS withdrawn_by_name,
                c.withdrawn_at, c.withdrawn_reason
         FROM audit_engagement_checks c
         LEFT JOIN workspace_member_profiles p
           ON (p.workspace_id, p.member_id) = (c.workspace_id, c.withdrawn_by_member_id)
         WHERE c.workspace_id = $1
           AND c.engagement_id = $2
           AND c.check_id = $3
           AND c.evidence_revision_digest = $4
           AND c.withdrawn_at IS NOT NULL",
    )
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(&check_id)
    .bind(&digest)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)?;

    if updated.rows_affected() == 1 {
        record_lifecycle_event(
            &mut tx,
            LifecycleEvent {
                workspace_id: &member.workspace_id,
                actor_member_id: &member.member_id,
                kind: EVENT_AUDIT_RECORD_WITHDRAWN,
                evidence_class: Some(EvidenceRetentionClass::ConnectorReceipts),
                target_kind: Some(TARGET_CHECK_RECEIPT),
                target_ref: Some(&check_id),
                reason: Some(&reason),
                audit_engagement_id: Some(&engagement.id),
                metadata: json!({
                    "engagementId": engagement.id,
                    "checkId": check_id,
                    "evidenceRevisionDigest": digest,
                }),
            },
        )
        .await
        .map_err(database_unavailable)?;
    }

    tx.commit().await.map_err(database_unavailable)?;

    Ok(Json(WithdrawnCheckResponse {
        access: member,
        check_id,
        digest,
        withdrawn_by_member_id: row.withdrawn_by_member_id,
        withdrawn_by_name: row.withdrawn_by_name,
        withdrawn_at: row.withdrawn_at,
        withdrawn_reason: row.withdrawn_reason,
    }))
}

#[utoipa::path(
    post,
    path = "/api/audit-engagements/{id}/findings/{finding_id}/reports/{report_id}/withdraw",
    operation_id = "withdrawAuditExternalReport",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        ("finding_id" = String, Path, description = "External finding ID"),
        ("report_id" = String, Path, description = "Selected external report ID")
    ),
    request_body = WithdrawSharedRecordRequest,
    responses(
        (status = 200, description = "Auditor access to the selected external report withdrawn, or already withdrawn; earlier handoffs stay immutable", body = WithdrawnReportResponse),
        (status = 400, description = "Invalid input or missing reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management capability or session binding required", body = ApiError),
        (status = 404, description = "Engagement or selected report unavailable in this scope", body = ApiError),
        (status = 409, description = "Engagement is completed", body = ApiError),
        (status = 500, description = "Withdrawal could not be recorded", body = ApiError)
    )
)]
pub async fn withdraw_report(
    State(state): State<AppState>,
    Path((id, finding_id, report_id)): Path<(String, String, String)>,
    headers: HeaderMap,
    payload: Result<Json<WithdrawSharedRecordRequest>, JsonRejection>,
) -> Result<Json<WithdrawnReportResponse>, AppError> {
    let valid_key = |value: &str| !value.is_empty() && value.len() <= 256 && !value.contains('\0');
    if !valid_key(&finding_id) || !valid_key(&report_id) {
        return Err(invalid());
    }
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    let reason = text(&input.reason, TEXT_MAX)?;

    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_not_completed(&engagement)?;

    let updated = sqlx::query(
        "UPDATE audit_engagement_reports
         SET withdrawn_at = statement_timestamp(),
             withdrawn_by_member_id = $5,
             withdrawn_reason = $6
         WHERE workspace_id = $1
           AND engagement_id = $2
           AND finding_id = $3
           AND report_id = $4
           AND withdrawn_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(&finding_id)
    .bind(&report_id)
    .bind(&member.member_id)
    .bind(&reason)
    .execute(&mut *tx)
    .await
    .map_err(database_input)?;

    let row: WithdrawalMetaRow = sqlx::query_as(
        "SELECT r.withdrawn_by_member_id, p.display_name AS withdrawn_by_name,
                r.withdrawn_at, r.withdrawn_reason
         FROM audit_engagement_reports r
         LEFT JOIN workspace_member_profiles p
           ON (p.workspace_id, p.member_id) = (r.workspace_id, r.withdrawn_by_member_id)
         WHERE r.workspace_id = $1
           AND r.engagement_id = $2
           AND r.finding_id = $3
           AND r.report_id = $4
           AND r.withdrawn_at IS NOT NULL",
    )
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(&finding_id)
    .bind(&report_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)?;

    if updated.rows_affected() == 1 {
        let target_ref = format!("{finding_id}:{report_id}");
        record_lifecycle_event(
            &mut tx,
            LifecycleEvent {
                workspace_id: &member.workspace_id,
                actor_member_id: &member.member_id,
                kind: EVENT_AUDIT_RECORD_WITHDRAWN,
                evidence_class: None,
                target_kind: Some(TARGET_EXTERNAL_REPORT),
                target_ref: Some(&target_ref),
                reason: Some(&reason),
                audit_engagement_id: Some(&engagement.id),
                metadata: json!({
                    "engagementId": engagement.id,
                    "findingId": finding_id,
                    "reportId": report_id,
                }),
            },
        )
        .await
        .map_err(database_unavailable)?;
    }

    tx.commit().await.map_err(database_unavailable)?;

    Ok(Json(WithdrawnReportResponse {
        access: member,
        finding_id,
        report_id,
        withdrawn_by_member_id: row.withdrawn_by_member_id,
        withdrawn_by_name: row.withdrawn_by_name,
        withdrawn_at: row.withdrawn_at,
        withdrawn_reason: row.withdrawn_reason,
    }))
}
