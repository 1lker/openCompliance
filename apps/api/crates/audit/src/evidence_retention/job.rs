//! Background Tokio scheduler for automatic evidence retention execution.
//!
//! Polls every [`RETENTION_INTERVAL`] with [`tokio::time::MissedTickBehavior::Delay`], skips
//! execution whenever `open_compliance_core::installation_identity::is_paused(&pool)` returns
//! `true` (restored/drill installations never auto-delete evidence), and invokes the shared
//! `execute_retention_step` engine per workspace with at least one configured retention rule.

use sqlx::PgPool;

use super::{
    engine::{ExecuteRunParams, execute_retention_step},
    types::{DeletionTrigger, RETENTION_INTERVAL, SYSTEM_RETENTION_ACTOR},
};
use crate::{
    ErrorCode,
    config::DueSoonWindow,
    evidence_store::{EvidenceStore, remove_queued_blobs},
};

/// Runs the periodic evidence retention scheduler until the runtime shuts down.
pub async fn run(pool: PgPool, store: Option<EvidenceStore>, due_soon: Option<DueSoonWindow>) {
    let mut tick = tokio::time::interval(RETENTION_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if let Err(error) = run_once(&pool, store.as_ref(), due_soon).await {
            tracing::warn!(%error, "Scheduled evidence retention pass failed");
        }
    }
}

/// Executes one scheduled retention pass across all workspaces that have at least one configured
/// non-null retention rule. First it stores the framework figure of every audit that is over in any
/// workspace, removes the cookie choices a workspace no longer keeps, and first finishes
/// the file removals an earlier pass, erasure or deletion left behind. Returns the
/// total number of records deleted to tombstones.
pub async fn run_once(
    pool: &PgPool,
    store: Option<&EvidenceStore>,
    due_soon: Option<DueSoonWindow>,
) -> Result<u64, sqlx::Error> {
    if open_compliance_core::installation_identity::is_paused(pool).await? {
        return Ok(0);
    }

    if let Err(error) = crate::framework_packs::kept_figures::keep_due(pool, None, due_soon).await {
        tracing::warn!(%error, "The figures of audits that are over could not be stored");
    }

    if let Err(error) = super::kept_records::prune_cookie_consents(pool).await {
        tracing::warn!(%error, "Scheduled clean-up of cookie choices failed");
    }

    if let Some(store) = store
        && let Err(error) = remove_queued_blobs(pool, store).await
    {
        tracing::warn!(%error, "The list of evidence files to remove could not be read");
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
        let mut earlier = None;
        loop {
            match execute_retention_step(
                pool,
                store,
                ExecuteRunParams {
                    workspace_id: &workspace_id,
                    actor_member_id: SYSTEM_RETENTION_ACTOR,
                    trigger: DeletionTrigger::Schedule,
                    evidence_class: None,
                    reason: None,
                    request_id: None,
                    request_digest: None,
                    due_soon,
                },
                earlier.as_ref(),
            )
            .await
            {
                Ok(outcome) => {
                    total_deleted += u64::try_from(outcome.deleted_count).unwrap_or(0);
                    if outcome.unfinished {
                        earlier = outcome.run;
                        continue;
                    }
                }
                Err(error)
                    if matches!(
                        error.code(),
                        ErrorCode::RetentionRunInProgress | ErrorCode::AuditEndedDuringRun
                    ) =>
                {
                    tracing::debug!(
                        workspace = %workspace_id,
                        "Skipping scheduled retention pass because a run is already in progress or an audit just ended"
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
            break;
        }
    }

    Ok(total_deleted)
}
