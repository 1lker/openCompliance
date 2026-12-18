use std::{num::NonZeroU64, ops::Range};

use chrono::{DateTime, Utc};
use serde::Deserialize;
use sqlx::{Acquire, PgPool, Postgres, Transaction, types::Json};

use crate::{
    access::DEMO_WORKSPACE,
    evidence_store::EvidenceStore,
    github_store,
    github_transport::{Repository, SourceError, WindowCaptures},
};

pub struct CollectionWindow {
    pub(crate) range: Range<DateTime<Utc>>,
    pub(crate) first_start: Option<DateTime<Utc>>,
}

impl From<Range<DateTime<Utc>>> for CollectionWindow {
    fn from(range: Range<DateTime<Utc>>) -> Self {
        Self {
            range,
            first_start: None,
        }
    }
}

#[derive(Debug)]
pub struct WindowOutcome {
    pub complete: bool,
    pub(crate) checkpoint: Option<DateTime<Utc>>,
    pub(crate) captured: usize,
    pub check_ids: Vec<String>,
    pub(crate) failure: Option<SourceError>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WindowStoreError {
    NonContiguous(DateTime<Utc>),
    Storage,
}

impl From<sqlx::Error> for WindowStoreError {
    fn from(_: sqlx::Error) -> Self {
        Self::Storage
    }
}

fn validate_window(
    workspace: &str,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Result<(), WindowStoreError> {
    if workspace == DEMO_WORKSPACE
        || from >= until
        || !from.timestamp_subsec_nanos().is_multiple_of(1_000)
        || !until.timestamp_subsec_nanos().is_multiple_of(1_000)
    {
        return Err(WindowStoreError::Storage);
    }
    Ok(())
}

async fn inspect_window(
    transaction: &mut Transaction<'_, Postgres>,
    workspace: &str,
    installation_id: &str,
    repository_id: &str,
    window: &CollectionWindow,
) -> Result<(Option<DateTime<Utc>>, Option<WindowOutcome>), WindowStoreError> {
    let (checkpoint, check_ids): (Option<DateTime<Utc>>, Option<Vec<String>>) = sqlx::query_as(
        "SELECT scope.checkpoint, completed.check_ids
         FROM github_collection_checkpoints scope
         LEFT JOIN github_collection_runs completed
           ON completed.workspace_id = scope.workspace_id
           AND completed.installation_id = scope.installation_id
           AND completed.repository_id = scope.repository_id
           AND completed.window_from = $4 AND completed.window_until = $5 AND completed.failure IS NULL
         WHERE scope.workspace_id = $1 AND scope.installation_id = $2::text::numeric
           AND scope.repository_id = $3::text::numeric",
    )
    .bind(workspace)
    .bind(installation_id)
    .bind(repository_id)
    .bind(window.range.start)
    .bind(window.range.end)
    .fetch_optional(&mut **transaction)
    .await?
    .unwrap_or_default();
    if let Some(check_ids) = check_ids {
        return Ok((
            checkpoint,
            Some(WindowOutcome {
                complete: true,
                checkpoint,
                captured: check_ids.len(),
                check_ids,
                failure: None,
            }),
        ));
    }
    if let Some(required_start) = checkpoint.or(window.first_start)
        && window.range.start != required_start
    {
        return Err(WindowStoreError::NonContiguous(required_start));
    }
    Ok((checkpoint, None))
}

/// Whether the window has ended. The database clock decides every time rule, so a
/// window that ends in the future there is never collected, whatever the application
/// host's clock says.
pub(crate) async fn has_ended(
    executor: impl sqlx::PgExecutor<'_>,
    until: DateTime<Utc>,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT $1::timestamptz <= statement_timestamp()")
        .bind(until)
        .fetch_one(executor)
        .await
}

pub async fn checkpoint(
    pool: &PgPool,
    workspace: &str,
    installation_id: NonZeroU64,
    repository_id: NonZeroU64,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
        "SELECT checkpoint FROM github_collection_checkpoints
         WHERE workspace_id = $1 AND installation_id = $2::text::numeric
           AND repository_id = $3::text::numeric",
    )
    .bind(workspace)
    .bind(installation_id.to_string())
    .bind(repository_id.to_string())
    .fetch_optional(pool)
    .await
    .map(Option::flatten)
}

#[derive(Deserialize)]
pub(crate) struct RecordedWindow {
    pub(crate) from: DateTime<Utc>,
    pub(crate) until: DateTime<Utc>,
    pub(crate) recorded_at: DateTime<Utc>,
    pub(crate) failure: Option<String>,
    pub(crate) captured: i64,
}

pub(crate) const RECORDED_COVERAGE_FIELDS: &str = "scope.checkpoint, (
             SELECT jsonb_build_object(
                 'from', run.window_from, 'until', run.window_until,
                 'recorded_at', run.recorded_at, 'failure', run.failure, 'captured', run.captured
             )
             FROM github_collection_runs run
             WHERE (run.workspace_id, run.installation_id, run.repository_id) =
                   (scope.workspace_id, scope.installation_id, scope.repository_id)
             ORDER BY run.id DESC LIMIT 1
         ) AS last_window";

pub(crate) async fn preflight(
    transaction: &mut Transaction<'_, Postgres>,
    workspace: &str,
    installation_id: NonZeroU64,
    repository_id: NonZeroU64,
    window: &CollectionWindow,
) -> Result<Option<WindowOutcome>, WindowStoreError> {
    validate_window(workspace, window.range.start, window.range.end)?;
    let (_, replay) = inspect_window(
        transaction,
        workspace,
        &installation_id.to_string(),
        &repository_id.to_string(),
        window,
    )
    .await?;
    Ok(replay)
}

pub async fn record(
    transaction: &mut Transaction<'_, Postgres>,
    evidence_store: Option<&EvidenceStore>,
    workspace: &str,
    installation_id: NonZeroU64,
    repository: &Repository<'_>,
    window: impl Into<CollectionWindow>,
    result: WindowCaptures,
) -> Result<WindowOutcome, WindowStoreError> {
    record_with_batch_key(
        transaction,
        evidence_store,
        workspace,
        installation_id,
        repository,
        window,
        result,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn record_with_batch_key(
    transaction: &mut Transaction<'_, Postgres>,
    evidence_store: Option<&EvidenceStore>,
    workspace: &str,
    installation_id: NonZeroU64,
    repository: &Repository<'_>,
    window: impl Into<CollectionWindow>,
    result: WindowCaptures,
    alert_batch_key: Option<&str>,
) -> Result<WindowOutcome, WindowStoreError> {
    let window = window.into();
    let from = window.range.start;
    let until = window.range.end;
    validate_window(workspace, from, until)?;
    let installation_id = installation_id.to_string();
    let repository_id = result.repository_id.to_string();
    let mut write = transaction.begin().await?;

    // Collection finishes before this transaction. Serialize only the writes
    // for this installation and immutable repository identity.
    sqlx::query(
        "INSERT INTO github_collection_checkpoints (workspace_id, installation_id, repository_id)
         VALUES ($1, $2::text::numeric, $3::text::numeric)
         ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .bind(&installation_id)
    .bind(&repository_id)
    .execute(&mut *write)
    .await?;
    sqlx::query_scalar::<_, i32>(
        "SELECT 1 FROM github_collection_checkpoints
         WHERE workspace_id = $1 AND installation_id = $2::text::numeric AND repository_id = $3::text::numeric
         FOR UPDATE",
    )
    .bind(workspace)
    .bind(&installation_id)
    .bind(&repository_id)
    .fetch_one(&mut *write)
    .await?;

    // Read after acquiring the lock so we can see a concurrent writer's completed run.
    let (checkpoint, replay) = inspect_window(
        &mut write,
        workspace,
        &installation_id,
        &repository_id,
        &window,
    )
    .await?;
    if let Some(replay) = replay {
        write.commit().await?;
        return Ok(replay);
    }

    let captured = result.captures.len();
    let count = i64::try_from(captured).map_err(|_| WindowStoreError::Storage)?;
    let mut failure = result.failure;
    let mut prepared_captures = Vec::with_capacity(captured);
    for (orig_idx, (number, capture)) in result.captures.into_iter().enumerate() {
        if capture.repository_id != Some(result.repository_id) {
            return Err(WindowStoreError::Storage);
        }
        failure = failure
            .or(capture.review_failure)
            .or(capture.dismissal_failure);
        let prepared = github_store::prepare_capture(workspace, repository, number, capture, None)
            .map_err(|_| WindowStoreError::Storage)?;
        prepared_captures.push((orig_idx, prepared));
    }

    let mut check_ids = vec![String::new(); captured];
    if !prepared_captures.is_empty() {
        // Follow canonical evidence-retention lock order (`open_compliance_audit::evidence_retention::engine`):
        // acquire L2(S, CR), pre-lock any existing target `checks` in `id COLLATE "C" ASC` order,
        // and write captures in ascending `check_id` order while preserving original PR-number
        // order in `github_collection_runs.check_ids`.
        sqlx::query(
            "SELECT pg_advisory_xact_lock_shared(
                 hashtextextended('evidence-retention-lifecycle:' || $1 || ':connector_receipts', 0)
             )",
        )
        .bind(workspace)
        .execute(&mut *write)
        .await?;

        prepared_captures.sort_by(|(idx_a, a), (idx_b, b)| {
            a.check_id()
                .cmp(b.check_id())
                .then_with(|| idx_a.cmp(idx_b))
        });
        let mut target_ids: Vec<String> = prepared_captures
            .iter()
            .map(|(_, prepared)| prepared.check_id().to_owned())
            .collect();
        target_ids.dedup();
        sqlx::query(
            "SELECT id FROM checks
             WHERE workspace_id = $1 AND id = ANY($2::text[])
             ORDER BY id COLLATE \"C\" ASC
             FOR SHARE",
        )
        .bind(workspace)
        .bind(&target_ids)
        .execute(&mut *write)
        .await?;

        for (orig_idx, prepared) in prepared_captures {
            let stored = github_store::store_prepared(
                &mut write,
                evidence_store,
                workspace,
                prepared,
                alert_batch_key,
            )
            .await
            .map_err(|_| WindowStoreError::Storage)?;
            check_ids[orig_idx] = stored.check_id;
        }
    }
    let complete = failure.is_none();
    sqlx::query(
        "INSERT INTO github_collection_runs
             (workspace_id, installation_id, repository_id, window_from, window_until, captured, check_ids, failure)
         VALUES ($1, $2::text::numeric, $3::text::numeric, $4, $5, $6, $7, $8)",
    )
    .bind(workspace)
    .bind(&installation_id)
    .bind(&repository_id)
    .bind(from)
    .bind(until)
    .bind(count)
    .bind(&check_ids)
    .bind(failure.map(Json))
    .execute(&mut *write)
    .await?;

    if complete {
        sqlx::query(
            "UPDATE github_collection_checkpoints SET checkpoint = $4
             WHERE workspace_id = $1 AND installation_id = $2::text::numeric AND repository_id = $3::text::numeric",
        )
        .bind(workspace)
        .bind(&installation_id)
        .bind(&repository_id)
        .bind(until)
        .execute(&mut *write)
        .await?;
    }
    write.commit().await?;
    Ok(WindowOutcome {
        complete,
        checkpoint: if complete { Some(until) } else { checkpoint },
        captured,
        check_ids,
        failure,
    })
}
