//! Reads each workspace's source of people when it is due.

use std::time::Duration;

use super::{Directories, keep, store};
use crate::{AppState, connector_contract::schedule::POLL_INTERVAL, installation_identity};
use open_compliance_connectors::people_source::{RETRY_HOURS, ReadFailure};

/// How long the schedule waits for one directory.
const READ_TIMEOUT: Duration = Duration::from_secs(10 * 60);

pub async fn run(state: AppState, directories: Directories) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    loop {
        tick.tick().await;
        if let Err(error) = run_due(&state, &directories).await {
            tracing::warn!(?error, "The source of people could not be read on schedule");
        }
    }
}

async fn run_due(state: &AppState, directories: &Directories) -> Result<(), sqlx::Error> {
    while let Some(read) = claim(state).await? {
        let result = tokio::time::timeout(
            READ_TIMEOUT,
            directories.read(state, &read.workspace, read.provider),
        )
        .await
        .unwrap_or(Err(ReadFailure::Unavailable));
        let mut tx = state.pool.begin().await?;
        match keep(&mut tx, &read, &result, None).await {
            Ok(()) => tx.commit().await?,
            Err(error) => tracing::warn!(?error, "The people read on schedule could not be saved"),
        }
    }
    Ok(())
}

/// Takes the workspace whose read is most overdue. Its next read moves on at once, so another
/// server does not take it too, and one that stops halfway is retried. A source connected again
/// since its last read is due at once, as its earlier list no longer counts.
async fn claim(state: &AppState) -> Result<Option<store::Read>, sqlx::Error> {
    let mut tx = state.pool.begin().await?;
    if installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let workspace = sqlx::query_scalar::<_, String>(
        "UPDATE people_sources
         SET next_read_at = statement_timestamp() + make_interval(hours => $1),
             attempted_at = statement_timestamp()
         WHERE workspace_id = (
             SELECT source.workspace_id
             FROM people_sources source
             LEFT JOIN connector_inventory inventory
               ON (inventory.workspace_id, inventory.provider)
                  = (source.workspace_id, source.provider)
             WHERE source.next_read_at <= statement_timestamp()
                OR (inventory.disconnected_at IS NULL
                    AND inventory.updated_at > source.attempted_at
                    AND inventory.connection_generation <> source.connection_generation)
             ORDER BY source.next_read_at LIMIT 1
             FOR UPDATE OF source SKIP LOCKED)
         RETURNING workspace_id",
    )
    .bind(RETRY_HOURS)
    .fetch_optional(&mut *tx)
    .await?;
    let read = match workspace {
        Some(workspace) => store::begin(&mut tx, &workspace).await?,
        None => None,
    };
    tx.commit().await?;
    Ok(read)
}
