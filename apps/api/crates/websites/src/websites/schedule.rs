//! Scheduled runs: every poll takes the workspace whose runs are due and reads its websites.

use std::{sync::Arc, time::Duration};

use sqlx::PgPool;

use super::{
    reader::WebsiteReader,
    run::{RecordFailed, execute},
    store::{self, Trigger},
};

/// How often the schedules are looked at: the GitHub schedule's poll.
const POLL_INTERVAL: Duration = crate::connector_contract::schedule::POLL_INTERVAL;

pub async fn run(pool: PgPool, reader: Arc<dyn WebsiteReader>) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if run_once(&pool, reader.as_ref()).await.is_err() {
            tracing::warn!("Could not complete a scheduled website run");
        }
    }
}

/// Runs the first due workspace, if any. Returns whether a run was made.
pub async fn run_once(pool: &PgPool, reader: &dyn WebsiteReader) -> Result<bool, RecordFailed> {
    let claimed = {
        let mut tx = pool.begin().await?;
        if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
            return Ok(false);
        }
        let claim = store::claim_due(&mut tx).await?;
        tx.commit().await?;
        claim
    };
    let Some(claim) = claimed else {
        return Ok(false);
    };
    execute(pool, reader, &claim, Trigger::Scheduled).await?;
    Ok(true)
}
