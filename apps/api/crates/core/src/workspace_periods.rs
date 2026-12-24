//! The periods a company chooses for itself on Settings > Workspace: how long a failed check, a
//! finding or a nonconformity may stay open, how early the end of a published proof is announced,
//! and how long an auditor's access and an API token may last. Without a choice the defaults here
//! apply. A limit of the server stays the upper bound of what a workspace chooses.

use sqlx::PgConnection;

use crate::limits;

/// Days before its last valid day a Trust Center proof is announced when the workspace has not
/// chosen, so a renewal can still be published in time.
pub const DEFAULT_PROOF_NOTICE_DAYS: i32 = 30;

/// What a workspace chose, or the defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq, sqlx::FromRow)]
pub struct WorkspacePeriods {
    pub critical_days: i32,
    pub high_days: i32,
    pub medium_days: i32,
    pub low_days: i32,
    pub proof_notice_days: i32,
    /// `None` when the workspace sets no limit of its own.
    pub auditor_access_max_days: Option<i32>,
    /// `None` when the workspace sets no limit of its own.
    pub api_access_max_days: Option<i32>,
}

impl Default for WorkspacePeriods {
    fn default() -> Self {
        Self {
            critical_days: limits::REMEDIATION_DUE_DAYS_CRITICAL as i32,
            high_days: limits::REMEDIATION_DUE_DAYS_HIGH as i32,
            medium_days: limits::REMEDIATION_DUE_DAYS_MEDIUM as i32,
            low_days: limits::REMEDIATION_DUE_DAYS_LOW as i32,
            proof_notice_days: DEFAULT_PROOF_NOTICE_DAYS,
            auditor_access_max_days: None,
            api_access_max_days: None,
        }
    }
}

/// The periods of `workspace`.
pub async fn read(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<WorkspacePeriods, sqlx::Error> {
    Ok(sqlx::query_as(
        "SELECT critical_days, high_days, medium_days, low_days, proof_notice_days,
                auditor_access_max_days, api_access_max_days
         FROM workspace_periods WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?
    .unwrap_or_default())
}
