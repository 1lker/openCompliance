//! Catch-up for scheduled source collection, shared by every provider.
//!
//! A run collects from the durable checkpoint up to its due time. When the source
//! refuses a window as too large, the run splits it where the source says it fits, or in
//! half when the source cannot tell, and records each complete part, so the checkpoint
//! advances window by window. A rate limit is waited out inside
//! the run when the wait fits the run budget; otherwise the run ends and the schedule
//! resumes once the wait has passed instead of a whole interval later.

use std::{io, time::Duration};

use chrono::{DateTime, TimeDelta, Utc};
use serde::Serialize;
use tokio::time::Instant;
use utoipa::ToSchema;

use crate::config::{invalid_setting, setting};

/// Shortest part a refused window is cut down to, in whole seconds. The rest of the window after
/// a cut may be shorter.
pub(crate) const SMALLEST_WINDOW_SETTING: &str =
    "OPEN_COMPLIANCE_COLLECTION_SMALLEST_WINDOW_SECONDS";
/// Wait after a rate-limited response that names none.
pub(crate) const BACKOFF_MIN_SETTING: &str = "OPEN_COMPLIANCE_COLLECTION_BACKOFF_MIN_SECONDS";
/// Longest rate-limit wait slept inside one run; a longer wait ends the run.
pub(crate) const BACKOFF_MAX_SETTING: &str = "OPEN_COMPLIANCE_COLLECTION_BACKOFF_MAX_SECONDS";
/// Consecutive incomplete runs that raise a collection alert.
pub(crate) const INCOMPLETE_RUNS_SETTING: &str = "OPEN_COMPLIANCE_COLLECTION_INCOMPLETE_RUNS_ALERT";

/// The first incomplete run of a streak raises the alert unless a threshold is set.
const DEFAULT_INCOMPLETE_RUNS_ALERT: u32 = 1;

/// Recorded when a run stops to stay inside its budget.
pub const RUN_BUDGET_REACHED: &str = "run_budget_reached";

/// Limits a provider derives from its source and from its scheduler.
pub struct SourceLimits {
    /// Below this length a split cannot separate the source's records.
    pub time_resolution: Duration,
    /// Wait the source asks for when a rate-limited response names none.
    pub fallback_wait: Duration,
    /// Time a claimed run may hold its lease.
    pub run_budget: Duration,
    /// Upper bound of one attempt, from preparing the source to reading the window.
    pub attempt_bound: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatchUpSettings {
    pub smallest_window: Duration,
    pub backoff_min: Duration,
    pub backoff_max: Duration,
    pub incomplete_runs_alert: u32,
}

impl CatchUpSettings {
    /// Each default comes from the source or the run budget: the source's time
    /// resolution, its documented fallback wait, and the longest wait after which one
    /// more attempt still fits in the run budget.
    pub(crate) fn defaults(limits: &SourceLimits) -> Self {
        Self {
            smallest_window: limits.time_resolution,
            backoff_min: limits.fallback_wait,
            backoff_max: limits.run_budget.saturating_sub(limits.attempt_bound),
            incomplete_runs_alert: DEFAULT_INCOMPLETE_RUNS_ALERT,
        }
    }

    pub fn load(limits: &SourceLimits) -> io::Result<Self> {
        Self::read(limits, setting)
    }

    fn read(limits: &SourceLimits, value: impl Fn(&str) -> Option<String>) -> io::Result<Self> {
        let defaults = Self::defaults(limits);
        let seconds = |key: &str, default: Duration, minimum: u64| -> io::Result<Duration> {
            match value(key) {
                None => Ok(default),
                Some(text) => text
                    .parse::<u64>()
                    .ok()
                    .filter(|seconds| *seconds >= minimum)
                    .map(Duration::from_secs)
                    .ok_or_else(|| invalid(key)),
            }
        };
        let incomplete_runs_alert = match value(INCOMPLETE_RUNS_SETTING) {
            None => defaults.incomplete_runs_alert,
            Some(text) => text
                .parse::<u32>()
                .ok()
                .filter(|runs| *runs >= 1)
                .ok_or_else(|| invalid(INCOMPLETE_RUNS_SETTING))?,
        };
        Ok(Self {
            smallest_window: seconds(SMALLEST_WINDOW_SETTING, defaults.smallest_window, 1)?,
            backoff_min: seconds(BACKOFF_MIN_SETTING, defaults.backoff_min, 0)?,
            backoff_max: seconds(BACKOFF_MAX_SETTING, defaults.backoff_max, 0)?,
            incomplete_runs_alert,
        })
    }
}

fn invalid(key: &str) -> io::Error {
    invalid_setting(key, "must be a whole number within its documented range")
}

/// What one attempt at a window produced.
pub enum Step {
    /// The attempt was recorded; a complete window advanced the checkpoint to its end.
    Recorded {
        complete: bool,
        reason: Option<&'static str>,
    },
    /// The source refused the window as too large; nothing was recorded. When the source
    /// knows where the window fits, `fits_before` is the end of the largest part it accepts.
    TooLarge {
        reason: &'static str,
        fits_before: Option<DateTime<Utc>>,
    },
    /// The source rate limited the attempt, naming a wait when it gave one.
    RateLimited {
        wait: Option<Duration>,
        reason: &'static str,
    },
    /// The attempt could not be completed for this reason.
    Incomplete(&'static str),
    /// Another worker holds the run now; this worker must stop without writing.
    ClaimLost,
}

/// A provider's collection of one window, durably recorded under the run's claim.
#[allow(async_fn_in_trait)]
pub trait WindowCollector {
    async fn collect(
        &mut self,
        from: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<Step, sqlx::Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resume {
    /// The schedule waits its regular interval.
    Interval,
    /// The schedule resumes once this wait has passed, never sooner.
    After(Duration),
}

#[derive(Debug, PartialEq, Eq)]
pub struct CatchUp {
    /// The checkpoint the run reached.
    pub reached: DateTime<Utc>,
    pub complete: bool,
    pub reason: Option<&'static str>,
    pub resume: Resume,
}

pub struct RunBudget {
    pub started: Instant,
    pub total: Duration,
    pub attempt: Duration,
}

impl RunBudget {
    fn fits(&self, wait: Duration) -> bool {
        self.started.elapsed() + wait + self.attempt <= self.total
    }
}

/// Collects `[from, until)` window by window. Returns `None` when the claim was lost.
pub async fn catch_up<C: WindowCollector>(
    collector: &mut C,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
    settings: &CatchUpSettings,
    budget: &RunBudget,
) -> Result<Option<CatchUp>, sqlx::Error> {
    let stop = |reached, reason, resume| {
        Ok(Some(CatchUp {
            reached,
            complete: false,
            reason: Some(reason),
            resume,
        }))
    };
    let mut start = from;
    let mut end = until;
    let mut attempted = false;
    loop {
        if attempted && !budget.fits(Duration::ZERO) {
            // Progress continues in the next poll; a run that made none waits its interval.
            let resume = if start > from {
                Resume::After(Duration::ZERO)
            } else {
                Resume::Interval
            };
            return stop(start, RUN_BUDGET_REACHED, resume);
        }
        attempted = true;
        match collector.collect(start, end).await? {
            Step::Recorded {
                complete: true,
                reason,
            } => {
                start = end;
                if start >= until {
                    return Ok(Some(CatchUp {
                        reached: start,
                        complete: true,
                        reason,
                        resume: Resume::Interval,
                    }));
                }
                end = until;
            }
            Step::Recorded {
                complete: false,
                reason,
            } => {
                return Ok(Some(CatchUp {
                    reached: start,
                    complete: false,
                    reason,
                    resume: Resume::Interval,
                }));
            }
            Step::TooLarge {
                reason,
                fits_before,
            } => match split(start, end, fits_before, settings.smallest_window) {
                Some(part_end) => end = part_end,
                None => return stop(start, reason, Resume::Interval),
            },
            Step::RateLimited { wait, reason } => {
                let wait = wait.unwrap_or(settings.backoff_min);
                if wait > settings.backoff_max || !budget.fits(wait) {
                    return stop(start, reason, Resume::After(wait));
                }
                tokio::time::sleep(wait).await;
            }
            Step::Incomplete(reason) => return stop(start, reason, Resume::Interval),
            Step::ClaimLost => return Ok(None),
        }
    }
}

/// Where a refused window splits: at the end the source says fits, or at its midpoint
/// when the source cannot tell. The part that ends at the split is never shorter than the
/// smallest window; the rest of the window after it may be.
fn split(
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    fits_before: Option<DateTime<Utc>>,
    smallest: Duration,
) -> Option<DateTime<Utc>> {
    let Some(part_end) = fits_before else {
        return half(start, end, smallest);
    };
    let long_enough = (part_end - start)
        .to_std()
        .is_ok_and(|length| length >= smallest);
    (part_end < end && long_enough).then_some(part_end)
}

/// The midpoint of a window on whole microseconds, when both halves are at least the
/// smallest window.
fn half(start: DateTime<Utc>, end: DateTime<Utc>, smallest: Duration) -> Option<DateTime<Utc>> {
    let length = (end - start).num_microseconds()?;
    let smallest = i64::try_from(smallest.as_micros()).ok()?;
    let first = length / 2;
    (first >= smallest && length - first >= smallest)
        .then(|| start + TimeDelta::microseconds(first))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CoverageState {
    /// No complete window yet, and collection is not yet a full interval old.
    NotStarted,
    /// Complete coverage reaches within one interval of now.
    Current,
    /// Complete coverage ends more than one interval before now.
    Behind,
}

/// How far complete collection trails the database clock.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CoverageLag {
    pub state: CoverageState,
    /// Exclusive end of the last complete window; null before the first one.
    #[schema(required = true)]
    pub covered_through: Option<DateTime<Utc>>,
    /// Start of uncovered time: the checkpoint, or the schedule start before one.
    pub behind_since: DateTime<Utc>,
    /// Database time the state was computed at.
    pub as_of: DateTime<Utc>,
    /// Consecutive incomplete runs since the last complete run.
    pub incomplete_runs: i64,
    /// Reason recorded by the latest of those incomplete runs.
    #[schema(required = true)]
    pub last_incomplete_reason: Option<String>,
}

/// Whether coverage that starts missing at `uncovered_since` trails `as_of` by more
/// than one schedule interval.
pub fn is_behind(
    uncovered_since: DateTime<Utc>,
    as_of: DateTime<Utc>,
    interval: TimeDelta,
) -> bool {
    uncovered_since < as_of - interval
}

pub fn coverage_state(
    covered_through: Option<DateTime<Utc>>,
    collecting_since: DateTime<Utc>,
    as_of: DateTime<Utc>,
    interval: TimeDelta,
) -> CoverageState {
    if is_behind(covered_through.unwrap_or(collecting_since), as_of, interval) {
        CoverageState::Behind
    } else if covered_through.is_none() {
        CoverageState::NotStarted
    } else {
        CoverageState::Current
    }
}
