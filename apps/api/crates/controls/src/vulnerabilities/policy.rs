//! Workspace vulnerability remediation deadline policy (`GET` / `POST /api/vulnerabilities/policy`).

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgConnection};

use super::{
    constants::{
        DEFAULT_CRITICAL_DAYS, DEFAULT_HIGH_DAYS, DEFAULT_LOW_DAYS, DEFAULT_MEDIUM_DAYS,
        DEFAULT_SEVERITY_SCALE, DEFAULT_SOURCE_CITATION, MIN_DEADLINE_DAYS,
    },
    store::{bind_session, record_event, request_digest},
    types::{
        SeverityScale, UpdateVulnerabilityPolicy, VulnerabilityPolicy, VulnerabilityPolicyResponse,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    errors::{self, conflict, invalid, invalid_code},
    people::{PersonRef, person_sql},
};

#[derive(FromRow)]
struct StoredPolicyRow {
    critical_days: i32,
    high_days: i32,
    medium_days: i32,
    low_days: i32,
    default_severity_scale: String,
    close_missing_on_complete_scan: bool,
    updated_at: DateTime<Utc>,
    updated_by_member_id: String,
    #[sqlx(json)]
    updated_by: PersonRef,
}

/// Returns the workspace's active vulnerability policy, falling back to documented FedRAMP POA&M defaults.
pub(crate) async fn effective_policy(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<VulnerabilityPolicy, AppError> {
    let row = sqlx::query_as::<_, StoredPolicyRow>(concat!(
        "SELECT p.critical_days, p.high_days, p.medium_days, p.low_days,
                p.default_severity_scale, p.close_missing_on_complete_scan,
                p.updated_at, p.updated_by_member_id, ",
        person_sql!("p.workspace_id", "p.updated_by_member_id"),
        " AS updated_by
         FROM vulnerability_policies p
         WHERE p.workspace_id = $1"
    ))
    .bind(workspace_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;

    match row {
        Some(stored) => {
            let default_severity_scale = match stored.default_severity_scale.as_str() {
                "cvss_v3" => SeverityScale::CvssV3,
                "cvss_v4" => SeverityScale::CvssV4,
                "qualitative" => SeverityScale::Qualitative,
                _ => return Err(errors::database_unavailable(sqlx::Error::RowNotFound)),
            };
            Ok(VulnerabilityPolicy {
                critical_days: stored.critical_days,
                high_days: stored.high_days,
                medium_days: stored.medium_days,
                low_days: stored.low_days,
                default_severity_scale,
                close_missing_on_complete_scan: stored.close_missing_on_complete_scan,
                is_default: false,
                default_source_citation: DEFAULT_SOURCE_CITATION.to_owned(),
                updated_at: Some(stored.updated_at),
                updated_by_member_id: Some(stored.updated_by_member_id),
                updated_by: Some(stored.updated_by),
            })
        }
        None => Ok(VulnerabilityPolicy {
            critical_days: DEFAULT_CRITICAL_DAYS,
            high_days: DEFAULT_HIGH_DAYS,
            medium_days: DEFAULT_MEDIUM_DAYS,
            low_days: DEFAULT_LOW_DAYS,
            default_severity_scale: DEFAULT_SEVERITY_SCALE,
            close_missing_on_complete_scan: false,
            is_default: true,
            default_source_citation: DEFAULT_SOURCE_CITATION.to_owned(),
            updated_at: None,
            updated_by_member_id: None,
            updated_by: None,
        }),
    }
}

fn validate_days(days: i32) -> Result<i32, AppError> {
    if days >= MIN_DEADLINE_DAYS {
        Ok(days)
    } else {
        Err(invalid_code(ErrorCode::InvalidDeadlineDays))
    }
}

#[utoipa::path(
    get, path = "/api/vulnerabilities/policy", operation_id = "getVulnerabilityPolicy",
    responses(
        (status = 200, description = "Workspace vulnerability remediation deadline policy", body = VulnerabilityPolicyResponse),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management capability required", body = ApiError),
        (status = 500, description = "Policy could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<VulnerabilityPolicyResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let policy = effective_policy(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(VulnerabilityPolicyResponse {
        access: member,
        policy,
    }))
}

#[utoipa::path(
    post, path = "/api/vulnerabilities/policy", operation_id = "updateVulnerabilityPolicy",
    request_body = UpdateVulnerabilityPolicy,
    responses(
        (status = 200, description = "Workspace vulnerability policy saved; existing vulnerability due dates remain unchanged", body = VulnerabilityPolicyResponse),
        (status = 400, description = "Invalid deadline days or request fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 409, description = "Request ID already used for a different policy update", body = ApiError),
        (status = 500, description = "Policy could not be updated", body = ApiError)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<UpdateVulnerabilityPolicy>, JsonRejection>,
) -> Result<Json<VulnerabilityPolicyResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(
        &member,
        &input.workspace_id,
        &input.member_id,
        Some(&input.request_id),
    )?;
    let critical_days = validate_days(input.critical_days)?;
    let high_days = validate_days(input.high_days)?;
    let medium_days = validate_days(input.medium_days)?;
    let low_days = validate_days(input.low_days)?;
    let digest = request_digest("update_vulnerability_policy", &input)?;

    let replay = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT request_digest FROM vulnerability_policy_updates
         WHERE workspace_id = $1 AND updated_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    if let Some(saved_digest) = replay {
        if saved_digest.as_slice() != digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let policy = effective_policy(&mut tx, &member.workspace_id).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(VulnerabilityPolicyResponse {
            access: member,
            policy,
        }));
    }

    let inserted = sqlx::query_scalar::<_, i64>(
        "INSERT INTO vulnerability_policy_updates
             (workspace_id, critical_days, high_days, medium_days, low_days,
              default_severity_scale, close_missing_on_complete_scan,
              updated_by_member_id, request_id, request_digest)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT (workspace_id, updated_by_member_id, request_id) DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(critical_days)
    .bind(high_days)
    .bind(medium_days)
    .bind(low_days)
    .bind(input.default_severity_scale.as_str())
    .bind(input.close_missing_on_complete_scan)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(digest.as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    if inserted.is_none() {
        return Err(conflict(ErrorCode::RequestIdReused));
    }

    // Existing vulnerabilities keep their recorded due_date and policy_days_at_recording.
    sqlx::query(
        "INSERT INTO vulnerability_policies
             (workspace_id, critical_days, high_days, medium_days, low_days,
              default_severity_scale, close_missing_on_complete_scan,
              updated_at, updated_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, statement_timestamp(), $8)
         ON CONFLICT (workspace_id) DO UPDATE
         SET critical_days = EXCLUDED.critical_days,
             high_days = EXCLUDED.high_days,
             medium_days = EXCLUDED.medium_days,
             low_days = EXCLUDED.low_days,
             default_severity_scale = EXCLUDED.default_severity_scale,
             close_missing_on_complete_scan = EXCLUDED.close_missing_on_complete_scan,
             updated_at = statement_timestamp(),
             updated_by_member_id = EXCLUDED.updated_by_member_id",
    )
    .bind(&member.workspace_id)
    .bind(critical_days)
    .bind(high_days)
    .bind(medium_days)
    .bind(low_days)
    .bind(input.default_severity_scale.as_str())
    .bind(input.close_missing_on_complete_scan)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    record_event(&mut tx, &member, "vulnerability_policy_updated", None).await?;
    let policy = effective_policy(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(VulnerabilityPolicyResponse {
        access: member,
        policy,
    }))
}
