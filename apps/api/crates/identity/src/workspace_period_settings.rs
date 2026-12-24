//! Reads and changes the periods a workspace chooses for itself
//! ([`open_compliance_core::workspace_periods`]). Every change is recorded in Activity. It applies to
//! what is created from then on: a task keeps its due date, an audit its access and a token its expiry.

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use open_compliance_core::workspace_periods::{self, WorkspacePeriods};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, access,
    errors::{self, database_unavailable},
};

/// The kind of the Activity event a change records.
pub const CHANGED: &str = "workspace_periods_changed";

/// The longest period the database accepts (ten years).
const LONGEST_DAYS: i32 = 3650;
/// The earliest notice before a proof ends the database accepts (one year).
const LONGEST_NOTICE_DAYS: i32 = 365;

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspacePeriodSettings {
    /// Days after discovery by which a critical failed check, finding or nonconformity is due (1 to 3,650).
    critical_days: i32,
    /// The same for high severity (1 to 3,650).
    high_days: i32,
    /// The same for medium severity (1 to 3,650).
    medium_days: i32,
    /// The same for low severity (1 to 3,650).
    low_days: i32,
    /// Days before its last valid day a Trust Center proof is announced (1 to 365).
    proof_notice_days: i32,
    /// The longest access an audit gives its auditors, in days counting the first and the last
    /// (1 to 3,650), or `null` for no limit of the workspace's own. The server's own limit still applies.
    #[schema(required = true)]
    auditor_access_max_days: Option<i32>,
    /// The longest life of a new API token in days (1 to 3,650), or `null` for no limit of the
    /// workspace's own. The server's own limit still applies.
    #[schema(required = true)]
    api_access_max_days: Option<i32>,
}

impl WorkspacePeriodSettings {
    fn valid(&self) -> bool {
        let period = 1..=LONGEST_DAYS;
        [
            self.critical_days,
            self.high_days,
            self.medium_days,
            self.low_days,
        ]
        .iter()
        .chain(&self.auditor_access_max_days)
        .chain(&self.api_access_max_days)
        .all(|days| period.contains(days))
            && (1..=LONGEST_NOTICE_DAYS).contains(&self.proof_notice_days)
    }
}

impl From<WorkspacePeriods> for WorkspacePeriodSettings {
    fn from(periods: WorkspacePeriods) -> Self {
        Self {
            critical_days: periods.critical_days,
            high_days: periods.high_days,
            medium_days: periods.medium_days,
            low_days: periods.low_days,
            proof_notice_days: periods.proof_notice_days,
            auditor_access_max_days: periods.auditor_access_max_days,
            api_access_max_days: periods.api_access_max_days,
        }
    }
}

#[utoipa::path(
    get,
    path = "/api/workspace/periods",
    operation_id = "readWorkspacePeriods",
    responses(
        (status = 200, description = "The periods the workspace chose, or the defaults", body = WorkspacePeriodSettings),
        (status = 500, description = "The periods could not be read", body = ApiError)
    )
)]
pub async fn show(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<WorkspacePeriodSettings>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let periods = workspace_periods::read(&mut tx, &member.workspace_id)
        .await
        .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(periods.into()))
}

#[utoipa::path(
    put,
    path = "/api/workspace/periods",
    operation_id = "changeWorkspacePeriods",
    request_body = WorkspacePeriodSettings,
    responses(
        (status = 200, description = "The saved periods; what exists already keeps its dates", body = WorkspacePeriodSettings),
        (status = 400, description = "A period is out of range", body = ApiError),
        (status = 500, description = "The periods could not be saved", body = ApiError)
    )
)]
pub async fn change(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<WorkspacePeriodSettings>, JsonRejection>,
) -> Result<Json<WorkspacePeriodSettings>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    if !input.valid() {
        return Err(errors::invalid());
    }
    let saved = workspace_periods::read(&mut tx, &member.workspace_id)
        .await
        .map_err(database_unavailable)?;
    if WorkspacePeriodSettings::from(saved) != input {
        sqlx::query(
            "INSERT INTO workspace_periods
                 (workspace_id, critical_days, high_days, medium_days, low_days, proof_notice_days,
                  auditor_access_max_days, api_access_max_days, changed_by_member_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT (workspace_id) DO UPDATE SET
                 critical_days = EXCLUDED.critical_days, high_days = EXCLUDED.high_days,
                 medium_days = EXCLUDED.medium_days, low_days = EXCLUDED.low_days,
                 proof_notice_days = EXCLUDED.proof_notice_days,
                 auditor_access_max_days = EXCLUDED.auditor_access_max_days,
                 api_access_max_days = EXCLUDED.api_access_max_days,
                 changed_by_member_id = EXCLUDED.changed_by_member_id,
                 changed_at = statement_timestamp()",
        )
        .bind(&member.workspace_id)
        .bind(input.critical_days)
        .bind(input.high_days)
        .bind(input.medium_days)
        .bind(input.low_days)
        .bind(input.proof_notice_days)
        .bind(input.auditor_access_max_days)
        .bind(input.api_access_max_days)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(database_unavailable)?;
        access::event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            CHANGED,
            None,
        )
        .await
        .map_err(database_unavailable)?;
    }
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(input))
}
