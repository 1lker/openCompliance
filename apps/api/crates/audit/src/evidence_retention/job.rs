//! Background Tokio scheduler for automatic evidence retention execution.
//!
//! Polls on `OPEN_COMPLIANCE_RETENTION_POLL_SECS` (default `3600`s, minimum `5`s), skips execution
//! whenever `open_compliance_core::installation_identity::is_paused(&pool)` returns `true`
//! (restored/drill installations never auto-delete evidence), and invokes the shared
//! `execute_retention_run` engine per workspace with at least one configured retention rule.

use std::time::Duration;

use sqlx::PgPool;

use super::{
    engine::{ExecuteRunParams, execute_retention_run},
    types::{DeletionTrigger, SYSTEM_RETENTION_ACTOR},
};
use crate::{ErrorCode, evidence_store::EvidenceStore};

/// Default polling interval between scheduled retention passes (1 hour).
pub const DEFAULT_POLL_SECS: u64 = 3600;
/// Minimum allowed polling interval when overridden via `OPEN_COMPLIANCE_RETENTION_POLL_SECS`.
pub const MIN_POLL_SECS: u64 = 5;

/// Parses `OPEN_COMPLIANCE_RETENTION_POLL_SECS`, clamping values below [`MIN_POLL_SECS`].
pub fn poll_interval() -> Duration {
    poll_interval_from(
        std::env::var("OPEN_COMPLIANCE_RETENTION_POLL_SECS")
            .ok()
            .as_deref(),
    )
}

fn poll_interval_from(raw: Option<&str>) -> Duration {
    let secs = raw
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(|value| value.max(MIN_POLL_SECS))
        .unwrap_or(DEFAULT_POLL_SECS);
    Duration::from_secs(secs)
}

/// Runs the periodic evidence retention scheduler until the runtime shuts down.
pub async fn run(pool: PgPool, store: Option<EvidenceStore>) {
    let mut tick = tokio::time::interval(poll_interval());
    loop {
        tick.tick().await;
        if let Err(error) = run_once(&pool, store.as_ref()).await {
            tracing::warn!(%error, "Scheduled evidence retention pass failed");
        }
    }
}

/// Executes one scheduled retention pass across all workspaces that have at least one configured
/// non-null retention rule. Returns the total number of records deleted to tombstones.
pub async fn run_once(pool: &PgPool, store: Option<&EvidenceStore>) -> Result<u64, sqlx::Error> {
    if open_compliance_core::installation_identity::is_paused(pool).await? {
        return Ok(0);
    }

    let workspaces: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT workspace_id
         FROM evidence_retention_rules
         WHERE retention_days IS NOT NULL
         ORDER BY workspace_id",
    )
    .fetch_all(pool)
    .await?;

    let mut total_deleted: u64 = 0;
    for workspace_id in workspaces {
        match execute_retention_run(
            pool,
            store,
            ExecuteRunParams {
                workspace_id: &workspace_id,
                actor_member_id: SYSTEM_RETENTION_ACTOR,
                trigger: DeletionTrigger::Schedule,
                evidence_class: None,
                reason: None,
            },
        )
        .await
        {
            Ok(outcome) => {
                total_deleted += u64::try_from(outcome.deleted_count).unwrap_or(0);
            }
            Err(error) if error.code() == ErrorCode::RetentionRunInProgress => {
                tracing::debug!(
                    workspace = %workspace_id,
                    "Skipping scheduled retention pass because a run is already in progress"
                );
            }
            Err(error) => {
                tracing::warn!(
                    workspace = %workspace_id,
                    code = error.code().as_str(),
                    "Scheduled evidence retention failed for workspace"
                );
            }
        }
    }

    Ok(total_deleted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_interval_uses_default_and_clamps_minimum() {
        assert_eq!(
            poll_interval_from(None),
            Duration::from_secs(DEFAULT_POLL_SECS)
        );
        assert_eq!(
            poll_interval_from(Some("not-a-number")),
            Duration::from_secs(DEFAULT_POLL_SECS)
        );
        assert_eq!(
            poll_interval_from(Some("0")),
            Duration::from_secs(MIN_POLL_SECS)
        );
        assert_eq!(
            poll_interval_from(Some("2")),
            Duration::from_secs(MIN_POLL_SECS)
        );
        assert_eq!(poll_interval_from(Some("120")), Duration::from_secs(120));
    }
}
