//! Run now over a date window: a window GitHub refuses as too large is split where GitHub says
//! it fits, the way scheduled collection splits it, and each complete part is recorded in its
//! own transaction, so the checkpoint advances part by part and windows stay contiguous.

use std::{ops::Range, time::Duration};

use axum::http::HeaderMap;
use chrono::{DateTime, Utc};
use sqlx::{Postgres, Transaction};
use tokio::time::Instant;

use super::{
    Connection, Target, WindowReply, finish_window, require_collecting, source_error,
    source_status, window_error,
};
use crate::{
    AppError, AppState, ErrorCode,
    access::{self, Member},
    collection_catch_up::{
        CatchUp, RUN_BUDGET_REACHED, RunBudget, Step, WindowCollector, catch_up,
    },
    errors, github_inventory,
    github_schedule::{self, CAPTURE_TIMEOUT},
    github_transport::{Repository, SourceError, WindowCaptures, WindowSource},
    github_window_store::{self, CollectionWindow, WindowOutcome},
};

/// Time Run now spends on the parts of a split window before it answers with what it recorded,
/// so the answer arrives inside the bundled proxy's 60 second read timeout. Until a part is
/// recorded, reading the window may take [`CAPTURE_TIMEOUT`], as one window always could.
const WINDOW_RUN_BUDGET: Duration = Duration::from_secs(45);
/// Least time left in [`WINDOW_RUN_BUDGET`] for which Run now starts reading one more part.
const PART_RESERVE: Duration = Duration::from_secs(10);

/// What a manual collection reached over every part it recorded.
pub(super) struct WindowSummary {
    pub(super) complete: bool,
    pub(super) checkpoint: Option<DateTime<Utc>>,
    pub(super) captured: usize,
    pub(super) reason: Option<&'static str>,
}

impl From<WindowOutcome> for WindowSummary {
    fn from(outcome: WindowOutcome) -> Self {
        Self {
            complete: outcome.complete,
            checkpoint: outcome.checkpoint,
            captured: outcome.captured,
            reason: outcome.failure.map(|error| source_status(error).1),
        }
    }
}

/// The route's answer when collection stops before the summary.
type Answer = Result<WindowReply, AppError>;

/// The window's parts, read with one prepared source and each recorded under the member's
/// current session.
pub(super) struct WindowParts<'a> {
    pub(super) state: &'a AppState,
    pub(super) headers: &'a HeaderMap,
    pub(super) member: &'a Member,
    pub(super) connection: &'a Connection,
    pub(super) target: &'a Target,
    pub(super) source: &'a WindowSource,
    pub(super) repository: Repository<'a>,
    /// Start a backfill requires while the repository has no checkpoint.
    pub(super) first_start: Option<DateTime<Utc>>,
}

/// Progress of the collection across its attempts.
struct Collecting<'a> {
    parts: WindowParts<'a>,
    started: Instant,
    /// The last part recorded, complete or not.
    recorded: Option<WindowOutcome>,
    captured: usize,
    /// GitHub's refusal of the last window tried, while no part after it is recorded.
    refused: Option<(Range<DateTime<Utc>>, WindowCaptures)>,
    /// The route's answer when collection had to stop at once.
    answer: Option<Answer>,
}

/// Collects `[from, until)` part by part and answers with the captured count and the checkpoint
/// reached; an incomplete answer at the checkpoint lets the next run continue from there.
pub(super) async fn collect(
    parts: WindowParts<'_>,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Answer {
    let settings = github_schedule::settings()
        .map_err(|_| AppError::internal(ErrorCode::CollectionUnavailable))?;
    let started = Instant::now();
    let budget = RunBudget {
        started,
        total: WINDOW_RUN_BUDGET,
        attempt: PART_RESERVE,
    };
    let mut collecting = Collecting {
        parts,
        started,
        recorded: None,
        captured: 0,
        refused: None,
        answer: None,
    };
    let progress = catch_up(&mut collecting, from, until, &settings, &budget)
        .await
        .map_err(errors::database_unavailable)?;
    match progress {
        Some(progress) => collecting.finish(progress).await,
        None => collecting
            .answer
            .unwrap_or_else(|| Err(AppError::internal(ErrorCode::CollectionUnavailable))),
    }
}

impl WindowCollector for Collecting<'_> {
    async fn collect(
        &mut self,
        from: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<Step, sqlx::Error> {
        match self.attempt(from, until).await {
            Ok(step) => Ok(step),
            Err(answer) => {
                // Stops the catch-up at once without another attempt; the route gives this answer.
                self.answer = Some(answer);
                Ok(Step::ClaimLost)
            }
        }
    }
}

impl Collecting<'_> {
    async fn attempt(&mut self, from: DateTime<Utc>, until: DateTime<Utc>) -> Result<Step, Answer> {
        let deadline = if self.recorded.is_some() {
            WINDOW_RUN_BUDGET
        } else {
            CAPTURE_TIMEOUT
        };
        let left = deadline.saturating_sub(self.started.elapsed());
        let read = tokio::time::timeout(
            left,
            self.parts
                .connection
                .capture_window(self.parts.source, from, until),
        )
        .await;
        // Once a part is recorded, a failure ends the run with what it recorded; before that, the
        // route answers with the failure as it always did.
        let captured = match (read, self.recorded.is_some()) {
            (Ok(Ok(captured)), _) => captured,
            (Err(_), true) => return Ok(Step::Incomplete(RUN_BUDGET_REACHED)),
            (Ok(Err(error)), true) => return Ok(Step::Incomplete(source_status(error).1)),
            (Err(_), false) => return Err(Err(self.refuse(None).await)),
            (Ok(Err(error)), false) => return Err(Err(self.refuse(Some(error)).await)),
        };
        if captured.failure == Some(SourceError::WindowLimit) && captured.captures.is_empty() {
            let fits_before = captured.fits_before;
            self.refused = Some((from..until, captured));
            return Ok(Step::TooLarge {
                reason: source_status(SourceError::WindowLimit).1,
                fits_before,
            });
        }
        let outcome = self.record(from..until, captured).await?;
        self.refused = None;
        self.captured += outcome.captured;
        let step = Step::Recorded {
            complete: outcome.complete,
            reason: outcome.failure.map(|error| source_status(error).1),
        };
        self.recorded = Some(outcome);
        Ok(step)
    }

    /// Opens a write transaction under the member's current session and sign-in policy, while
    /// the repository may still be collected.
    async fn begin(&self) -> Result<Transaction<'static, Postgres>, AppError> {
        let parts = &self.parts;
        let mut tx = parts
            .state
            .pool
            .begin()
            .await
            .map_err(errors::database_unavailable)?;
        access::require_same_member(&mut tx, parts.state, parts.headers, parts.member).await?;
        require_collecting(&mut tx, parts.connection, parts.target).await?;
        Ok(tx)
    }

    /// Records one part in its own transaction, so a complete part advances the checkpoint even
    /// when a later part fails.
    async fn record(
        &self,
        range: Range<DateTime<Utc>>,
        captured: WindowCaptures,
    ) -> Result<WindowOutcome, Answer> {
        let parts = &self.parts;
        let mut tx = self.begin().await.map_err(Err)?;
        let outcome = github_window_store::record(
            &mut tx,
            parts.state.evidence_store.as_ref(),
            &parts.member.workspace_id,
            parts.connection.installation_id(),
            &parts.repository,
            CollectionWindow {
                range,
                first_start: parts.first_start,
            },
            captured,
        )
        .await
        .map_err(window_error)?;
        tx.commit()
            .await
            .map_err(|error| Err(errors::database_unavailable(error)))?;
        Ok(outcome)
    }

    /// Records the source's failure, or a timeout, in the connector's health and returns the
    /// error the route answers with.
    async fn refuse(&self, error: Option<SourceError>) -> AppError {
        let (change, failure) = match error {
            Some(error) => (github_inventory::source_health(error), source_error(error)),
            None => (
                github_inventory::timeout_health(),
                AppError::bad_gateway(ErrorCode::SourceTimeout),
            ),
        };
        let recorded = async {
            let mut tx = self.begin().await?;
            github_inventory::record_health(&mut tx, &self.parts.member.workspace_id, change)
                .await
                .map_err(errors::database_unavailable)?;
            tx.commit().await.map_err(errors::database_unavailable)
        };
        match recorded.await {
            Ok(()) => failure,
            Err(error) => error,
        }
    }

    async fn finish(mut self, progress: CatchUp) -> Answer {
        let window_limit = source_status(SourceError::WindowLimit).1;
        // A window that cannot be split further is recorded as refused, as before splitting.
        if !progress.complete
            && progress.reason == Some(window_limit)
            && let Some((range, captured)) = self.refused.take()
        {
            let outcome = match self.record(range, captured).await {
                Ok(outcome) => outcome,
                Err(answer) => return answer,
            };
            self.recorded = Some(outcome);
        }
        let parts = &self.parts;
        let checkpoint = match &self.recorded {
            Some(outcome) => outcome.checkpoint,
            None => github_window_store::checkpoint(
                &parts.state.pool,
                &parts.member.workspace_id,
                parts.connection.installation_id(),
                parts.source.repository_id,
            )
            .await
            .map_err(errors::database_unavailable)?,
        };
        let summary = WindowSummary {
            complete: progress.complete,
            checkpoint,
            captured: self.captured,
            reason: if progress.complete {
                None
            } else {
                progress.reason
            },
        };
        let tx = self.begin().await?;
        finish_window(tx, parts.member, summary).await
    }
}
