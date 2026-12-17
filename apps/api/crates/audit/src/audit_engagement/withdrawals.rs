//! Per-record auditor access withdrawal for selected checks and external reports.
//!
//! Withdrawal supports `requestId` replay (`200`) and `409 request_id_reused` conflict checks, is
//! state-idempotent if already withdrawn (returning `200` with the original actor, timestamp, and
//! reason without overwriting or emitting duplicate Activity events), and leaves earlier handoff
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
    ApiError, AppError, AppState, ErrorCode, access, check_review,
    errors::{conflict, database_input, database_unavailable, invalid, not_found},
    evidence_retention::{
        activity::{
            EVENT_AUDIT_RECORD_WITHDRAWN, LifecycleEvent, TARGET_CHECK_RECEIPT,
            TARGET_EXTERNAL_REPORT, record_lifecycle_event,
        },
        types::{EvidenceRetentionClass, bind_actor, canonical_request_digest},
    },
    limits::TEXT_MAX,
    people::{self, NamesPeople, PersonRef, person_sql, profile_display_name_sql},
    valid_id,
    validation::text,
};

/// Request body for withdrawing a shared check revision or external report from an engagement.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WithdrawSharedRecordRequest {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub withdrawn_by: Option<PersonRef>,
    pub withdrawn_at: DateTime<Utc>,
    #[schema(required = true)]
    pub withdrawn_reason: Option<String>,
}

impl NamesPeople for WithdrawnCheckResponse {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.withdrawn_by.as_mut().into_iter().collect()
    }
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub withdrawn_by: Option<PersonRef>,
    pub withdrawn_at: DateTime<Utc>,
    #[schema(required = true)]
    pub withdrawn_reason: Option<String>,
}

impl NamesPeople for WithdrawnReportResponse {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.withdrawn_by.as_mut().into_iter().collect()
    }
}

#[derive(FromRow)]
struct WithdrawalMetaRow {
    withdrawn_by_member_id: String,
    withdrawn_by_name: Option<String>,
    #[sqlx(json(nullable))]
    withdrawn_by: Option<PersonRef>,
    withdrawn_at: DateTime<Utc>,
    withdrawn_reason: Option<String>,
}

#[derive(FromRow)]
struct CheckWithdrawalReplayRow {
    check_id: String,
    evidence_revision_digest: String,
    withdrawn_by_member_id: String,
    withdrawn_by_name: Option<String>,
    #[sqlx(json(nullable))]
    withdrawn_by: Option<PersonRef>,
    withdrawn_at: DateTime<Utc>,
    withdrawn_reason: Option<String>,
    withdrawn_request_digest: Option<Vec<u8>>,
}

#[derive(FromRow)]
struct ReportWithdrawalReplayRow {
    finding_id: String,
    report_id: String,
    withdrawn_by_member_id: String,
    withdrawn_by_name: Option<String>,
    #[sqlx(json(nullable))]
    withdrawn_by: Option<PersonRef>,
    withdrawn_at: DateTime<Utc>,
    withdrawn_reason: Option<String>,
    withdrawn_request_digest: Option<Vec<u8>>,
}

#[derive(FromRow)]
struct LockedWithdrawalRow {
    withdrawn_at: Option<DateTime<Utc>>,
    withdrawn_by_member_id: Option<String>,
    withdrawn_request_id: Option<String>,
    withdrawn_request_digest: Option<Vec<u8>>,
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
        (status = 200, description = "Auditor access to the selected check revision withdrawn, or idempotent replay for the same requestId; earlier handoffs stay immutable", body = WithdrawnCheckResponse),
        (status = 400, description = "Invalid input, requestId, or missing reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management capability or session binding required", body = ApiError),
        (status = 404, description = "Engagement or selected check revision unavailable in this scope", body = ApiError),
        (status = 409, description = "Engagement is completed or requestId was already used for a different withdrawal", body = ApiError),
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
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let reason = text(&input.reason, TEXT_MAX)?;
    let request_digest = canonical_request_digest(
        "withdraw_audit_check",
        &json!({
            "engagementId": &id,
            "checkId": &check_id,
            "digest": &digest,
            "reason": &reason,
        }),
    );

    let replayed: Option<CheckWithdrawalReplayRow> = sqlx::query_as(concat!(
        "SELECT c.check_id, c.evidence_revision_digest,
                c.withdrawn_by_member_id, ",
        profile_display_name_sql!("p"),
        " AS withdrawn_by_name, ",
        person_sql!("c.workspace_id", "c.withdrawn_by_member_id"),
        " AS withdrawn_by,
                c.withdrawn_at, c.withdrawn_reason, c.withdrawn_request_digest
         FROM audit_engagement_checks c
         LEFT JOIN workspace_member_profiles p
           ON (p.workspace_id, p.member_id) = (c.workspace_id, c.withdrawn_by_member_id)
         WHERE c.workspace_id = $1
           AND c.withdrawn_by_member_id = $2
           AND c.withdrawn_request_id = $3"
    ))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;

    if let Some(existing) = replayed {
        if existing.withdrawn_request_digest.as_deref() != Some(request_digest.as_slice()) {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(database_unavailable)?;
        let role = member.role;
        let mut resp = WithdrawnCheckResponse {
            access: member,
            check_id: existing.check_id,
            digest: existing.evidence_revision_digest,
            withdrawn_by_member_id: existing.withdrawn_by_member_id,
            withdrawn_by_name: existing.withdrawn_by_name,
            withdrawn_by: existing.withdrawn_by,
            withdrawn_at: existing.withdrawn_at,
            withdrawn_reason: existing.withdrawn_reason,
        };
        people::as_seen_by(role, [&mut resp]);
        return Ok(Json(resp));
    }

    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_not_completed(&engagement)?;

    let locked: LockedWithdrawalRow = sqlx::query_as(
        "SELECT withdrawn_at, withdrawn_by_member_id, withdrawn_request_id, withdrawn_request_digest
         FROM audit_engagement_checks
         WHERE workspace_id = $1
           AND engagement_id = $2
           AND check_id = $3
           AND evidence_revision_digest = $4
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(&check_id)
    .bind(&digest)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)?;

    let newly_withdrawn = if locked.withdrawn_at.is_some() {
        if locked.withdrawn_by_member_id.as_deref() == Some(member.member_id.as_str())
            && locked.withdrawn_request_id.as_deref() == Some(input.request_id.as_str())
            && locked.withdrawn_request_digest.as_deref() != Some(request_digest.as_slice())
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        false
    } else {
        sqlx::query(
            "UPDATE audit_engagement_checks
             SET withdrawn_at = statement_timestamp(),
                 withdrawn_by_member_id = $5,
                 withdrawn_reason = $6,
                 withdrawn_request_id = $7,
                 withdrawn_request_digest = $8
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
        .bind(&input.request_id)
        .bind(request_digest.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(|error| {
            if matches!(
                &error,
                sqlx::Error::Database(db) if db.code().as_deref() == Some("23505")
            ) {
                conflict(ErrorCode::RequestIdReused)
            } else {
                database_input(error)
            }
        })?
        .rows_affected()
            == 1
    };

    let row: WithdrawalMetaRow = sqlx::query_as(concat!(
        "SELECT c.withdrawn_by_member_id, ",
        profile_display_name_sql!("p"),
        " AS withdrawn_by_name, ",
        person_sql!("c.workspace_id", "c.withdrawn_by_member_id"),
        " AS withdrawn_by,
                c.withdrawn_at, c.withdrawn_reason
         FROM audit_engagement_checks c
         LEFT JOIN workspace_member_profiles p
           ON (p.workspace_id, p.member_id) = (c.workspace_id, c.withdrawn_by_member_id)
         WHERE c.workspace_id = $1
           AND c.engagement_id = $2
           AND c.check_id = $3
           AND c.evidence_revision_digest = $4
           AND c.withdrawn_at IS NOT NULL"
    ))
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(&check_id)
    .bind(&digest)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)?;

    if newly_withdrawn {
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

    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(database_unavailable)?;
    let role = member.role;
    let mut resp = WithdrawnCheckResponse {
        access: member,
        check_id,
        digest,
        withdrawn_by_member_id: row.withdrawn_by_member_id,
        withdrawn_by_name: row.withdrawn_by_name,
        withdrawn_by: row.withdrawn_by,
        withdrawn_at: row.withdrawn_at,
        withdrawn_reason: row.withdrawn_reason,
    };
    people::as_seen_by(role, [&mut resp]);

    Ok(Json(resp))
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
        (status = 200, description = "Auditor access to the selected external report withdrawn, or idempotent replay for the same requestId; earlier handoffs stay immutable", body = WithdrawnReportResponse),
        (status = 400, description = "Invalid input, requestId, or missing reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management capability or session binding required", body = ApiError),
        (status = 404, description = "Engagement or selected report unavailable in this scope", body = ApiError),
        (status = 409, description = "Engagement is completed or requestId was already used for a different withdrawal", body = ApiError),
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
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let reason = text(&input.reason, TEXT_MAX)?;
    let request_digest = canonical_request_digest(
        "withdraw_audit_report",
        &json!({
            "engagementId": &id,
            "findingId": &finding_id,
            "reportId": &report_id,
            "reason": &reason,
        }),
    );

    let replayed: Option<ReportWithdrawalReplayRow> = sqlx::query_as(concat!(
        "SELECT r.finding_id, r.report_id,
                r.withdrawn_by_member_id, ",
        profile_display_name_sql!("p"),
        " AS withdrawn_by_name, ",
        person_sql!("r.workspace_id", "r.withdrawn_by_member_id"),
        " AS withdrawn_by,
                r.withdrawn_at, r.withdrawn_reason, r.withdrawn_request_digest
         FROM audit_engagement_reports r
         LEFT JOIN workspace_member_profiles p
           ON (p.workspace_id, p.member_id) = (r.workspace_id, r.withdrawn_by_member_id)
         WHERE r.workspace_id = $1
           AND r.withdrawn_by_member_id = $2
           AND r.withdrawn_request_id = $3"
    ))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;

    if let Some(existing) = replayed {
        if existing.withdrawn_request_digest.as_deref() != Some(request_digest.as_slice()) {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(database_unavailable)?;
        let role = member.role;
        let mut resp = WithdrawnReportResponse {
            access: member,
            finding_id: existing.finding_id,
            report_id: existing.report_id,
            withdrawn_by_member_id: existing.withdrawn_by_member_id,
            withdrawn_by_name: existing.withdrawn_by_name,
            withdrawn_by: existing.withdrawn_by,
            withdrawn_at: existing.withdrawn_at,
            withdrawn_reason: existing.withdrawn_reason,
        };
        people::as_seen_by(role, [&mut resp]);
        return Ok(Json(resp));
    }

    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_not_completed(&engagement)?;

    let locked: LockedWithdrawalRow = sqlx::query_as(
        "SELECT withdrawn_at, withdrawn_by_member_id, withdrawn_request_id, withdrawn_request_digest
         FROM audit_engagement_reports
         WHERE workspace_id = $1
           AND engagement_id = $2
           AND finding_id = $3
           AND report_id = $4
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(&finding_id)
    .bind(&report_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)?;

    let newly_withdrawn = if locked.withdrawn_at.is_some() {
        if locked.withdrawn_by_member_id.as_deref() == Some(member.member_id.as_str())
            && locked.withdrawn_request_id.as_deref() == Some(input.request_id.as_str())
            && locked.withdrawn_request_digest.as_deref() != Some(request_digest.as_slice())
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        false
    } else {
        sqlx::query(
            "UPDATE audit_engagement_reports
             SET withdrawn_at = statement_timestamp(),
                 withdrawn_by_member_id = $5,
                 withdrawn_reason = $6,
                 withdrawn_request_id = $7,
                 withdrawn_request_digest = $8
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
        .bind(&input.request_id)
        .bind(request_digest.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(|error| {
            if matches!(
                &error,
                sqlx::Error::Database(db) if db.code().as_deref() == Some("23505")
            ) {
                conflict(ErrorCode::RequestIdReused)
            } else {
                database_input(error)
            }
        })?
        .rows_affected()
            == 1
    };

    let row: WithdrawalMetaRow = sqlx::query_as(concat!(
        "SELECT r.withdrawn_by_member_id, ",
        profile_display_name_sql!("p"),
        " AS withdrawn_by_name, ",
        person_sql!("r.workspace_id", "r.withdrawn_by_member_id"),
        " AS withdrawn_by,
                r.withdrawn_at, r.withdrawn_reason
         FROM audit_engagement_reports r
         LEFT JOIN workspace_member_profiles p
           ON (p.workspace_id, p.member_id) = (r.workspace_id, r.withdrawn_by_member_id)
         WHERE r.workspace_id = $1
           AND r.engagement_id = $2
           AND r.finding_id = $3
           AND r.report_id = $4
           AND r.withdrawn_at IS NOT NULL"
    ))
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(&finding_id)
    .bind(&report_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)?;

    if newly_withdrawn {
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

    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(database_unavailable)?;
    let role = member.role;
    let mut resp = WithdrawnReportResponse {
        access: member,
        finding_id,
        report_id,
        withdrawn_by_member_id: row.withdrawn_by_member_id,
        withdrawn_by_name: row.withdrawn_by_name,
        withdrawn_by: row.withdrawn_by,
        withdrawn_at: row.withdrawn_at,
        withdrawn_reason: row.withdrawn_reason,
    };
    people::as_seen_by(role, [&mut resp]);

    Ok(Json(resp))
}
