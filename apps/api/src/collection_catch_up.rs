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

use crate::oidc_routes::setting;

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
pub(crate) const RUN_BUDGET_REACHED: &str = "run_budget_reached";

/// Limits a provider derives from its source and from its scheduler.
pub(crate) struct SourceLimits {
    /// Below this length a split cannot separate the source's records.
    pub(crate) time_resolution: Duration,
    /// Wait the source asks for when a rate-limited response names none.
    pub(crate) fallback_wait: Duration,
    /// Time a claimed run may hold its lease.
    pub(crate) run_budget: Duration,
    /// Upper bound of one attempt, from preparing the source to reading the window.
    pub(crate) attempt_bound: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CatchUpSettings {
    pub(crate) smallest_window: Duration,
    pub(crate) backoff_min: Duration,
    pub(crate) backoff_max: Duration,
    pub(crate) incomplete_runs_alert: u32,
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

    pub(crate) fn load(limits: &SourceLimits) -> io::Result<Self> {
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
    io::Error::other(format!(
        "{key} must be a whole number within its documented range"
    ))
}

/// What one attempt at a window produced.
pub(crate) enum Step {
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
pub(crate) trait WindowCollector {
    async fn collect(
        &mut self,
        from: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<Step, sqlx::Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Resume {
    /// The schedule waits its regular interval.
    Interval,
    /// The schedule resumes once this wait has passed, never sooner.
    After(Duration),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CatchUp {
    /// The checkpoint the run reached.
    pub(crate) reached: DateTime<Utc>,
    pub(crate) complete: bool,
    pub(crate) reason: Option<&'static str>,
    pub(crate) resume: Resume,
}

pub(crate) struct RunBudget {
    pub(crate) started: Instant,
    pub(crate) total: Duration,
    pub(crate) attempt: Duration,
}

impl RunBudget {
    fn fits(&self, wait: Duration) -> bool {
        self.started.elapsed() + wait + self.attempt <= self.total
    }
}

/// Collects `[from, until)` window by window. Returns `None` when the claim was lost.
pub(crate) async fn catch_up<C: WindowCollector>(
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
pub(crate) enum CoverageState {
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
pub(crate) struct CoverageLag {
    pub(crate) state: CoverageState,
    /// Exclusive end of the last complete window; null before the first one.
    #[schema(required = true)]
    pub(crate) covered_through: Option<DateTime<Utc>>,
    /// Start of uncovered time: the checkpoint, or the schedule start before one.
    pub(crate) behind_since: DateTime<Utc>,
    /// Database time the state was computed at.
    pub(crate) as_of: DateTime<Utc>,
    /// Consecutive incomplete runs since the last complete run.
    pub(crate) incomplete_runs: i64,
    /// Reason recorded by the latest of those incomplete runs.
    #[schema(required = true)]
    pub(crate) last_incomplete_reason: Option<String>,
}

/// Whether coverage that starts missing at `uncovered_since` trails `as_of` by more
/// than one schedule interval.
pub(crate) fn is_behind(
    uncovered_since: DateTime<Utc>,
    as_of: DateTime<Utc>,
    interval: TimeDelta,
) -> bool {
    uncovered_since < as_of - interval
}

pub(crate) fn coverage_state(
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

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    const LIMITS: SourceLimits = SourceLimits {
        time_resolution: Duration::from_secs(1),
        fallback_wait: Duration::from_secs(60),
        run_budget: Duration::from_secs(180),
        attempt_bound: Duration::from_secs(120),
    };

    fn at(hour: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_767_225_600 + hour * 3_600, 0).unwrap()
    }

    /// Accepts a window only when it holds at most `limit` of the hourly records.
    struct Source {
        records: Vec<DateTime<Utc>>,
        limit: usize,
        script: VecDeque<Step>,
        attempted: Vec<(DateTime<Utc>, DateTime<Utc>)>,
        recorded: Vec<(DateTime<Utc>, DateTime<Utc>)>,
        delay: Duration,
        /// Whether a refusal names where the window fits.
        names_fit: bool,
    }

    impl WindowCollector for Source {
        async fn collect(
            &mut self,
            from: DateTime<Utc>,
            until: DateTime<Utc>,
        ) -> Result<Step, sqlx::Error> {
            tokio::time::sleep(self.delay).await;
            self.attempted.push((from, until));
            if let Some(step) = self.script.pop_front() {
                return Ok(step);
            }
            let mut within = self
                .records
                .iter()
                .filter(|record| from <= **record && **record < until)
                .copied()
                .collect::<Vec<_>>();
            if within.len() > self.limit {
                within.sort_unstable();
                return Ok(Step::TooLarge {
                    reason: "too_large",
                    fits_before: within.get(self.limit).copied().filter(|_| self.names_fit),
                });
            }
            self.recorded.push((from, until));
            Ok(Step::Recorded {
                complete: true,
                reason: None,
            })
        }
    }

    fn budget() -> RunBudget {
        RunBudget {
            started: Instant::now(),
            total: LIMITS.run_budget,
            attempt: LIMITS.attempt_bound,
        }
    }

    fn source(records: usize, limit: usize, script: Vec<Step>) -> Source {
        Source {
            records: (0..records)
                .map(|index| at(0) + TimeDelta::seconds(i64::try_from(index).unwrap() * 400))
                .collect(),
            limit,
            script: script.into(),
            attempted: Vec::new(),
            recorded: Vec::new(),
            delay: Duration::ZERO,
            names_fit: false,
        }
    }

    #[tokio::test]
    async fn splits_a_busy_window_into_contiguous_complete_windows() {
        let mut busy = source(180, 50, vec![]);
        let settings = CatchUpSettings::defaults(&LIMITS);
        let result = catch_up(&mut busy, at(0), at(24), &settings, &budget())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            result,
            CatchUp {
                reached: at(24),
                complete: true,
                reason: None,
                resume: Resume::Interval
            }
        );
        assert!(busy.recorded.len() > 1);
        assert_eq!(busy.recorded.first().unwrap().0, at(0));
        assert_eq!(busy.recorded.last().unwrap().1, at(24));
        assert!(busy.recorded.windows(2).all(|pair| pair[0].1 == pair[1].0));
    }

    #[tokio::test]
    async fn a_window_still_too_large_at_the_smallest_size_stays_incomplete_with_its_reason() {
        // Splitting without the bound would record windows ever closer to the crowded record.
        let mut crowded = source(0, 0, vec![]);
        crowded.records = vec![at(1) + TimeDelta::minutes(30); 3];
        let settings = CatchUpSettings {
            smallest_window: Duration::from_secs(3_600),
            ..CatchUpSettings::defaults(&LIMITS)
        };
        let result = catch_up(&mut crowded, at(0), at(4), &settings, &budget())
            .await
            .unwrap()
            .unwrap();
        assert!(!result.complete);
        assert_eq!(result.reason, Some("too_large"));
        assert_eq!(result.reached, at(1));
        assert_eq!(result.resume, Resume::Interval);
        assert_eq!(crowded.recorded, vec![(at(0), at(1))]);
        let smallest = TimeDelta::from_std(settings.smallest_window).unwrap();
        assert!(
            crowded
                .attempted
                .iter()
                .all(|(from, until)| *until - *from >= smallest)
        );
    }

    #[tokio::test]
    async fn splits_where_the_source_says_the_window_fits_instead_of_halving_the_full_range() {
        // Each part costs one refused attempt and its own; halving refuses the full range
        // again for every part.
        let settings = CatchUpSettings::defaults(&LIMITS);
        let mut busy = source(180, 50, vec![]);
        busy.names_fit = true;
        let result = catch_up(&mut busy, at(0), at(24), &settings, &budget())
            .await
            .unwrap()
            .unwrap();
        assert!(result.complete);
        assert_eq!(result.reached, at(24));
        assert_eq!(busy.recorded.len(), 4);
        assert_eq!(busy.attempted.len(), 2 * busy.recorded.len() - 1);
        assert_eq!(busy.recorded.first().unwrap().0, at(0));
        assert!(busy.recorded.windows(2).all(|pair| pair[0].1 == pair[1].0));
        let mut halving = source(180, 50, vec![]);
        catch_up(&mut halving, at(0), at(24), &settings, &budget())
            .await
            .unwrap()
            .unwrap();
        assert!(halving.attempted.len() > busy.attempted.len());

        // The first record past the limit sits at the window's start: no part fits.
        let mut crowded = source(0, 2, vec![]);
        crowded.records = vec![at(1); 3];
        crowded.names_fit = true;
        let result = catch_up(&mut crowded, at(1), at(4), &settings, &budget())
            .await
            .unwrap()
            .unwrap();
        assert!(!result.complete);
        assert_eq!(result.reason, Some("too_large"));
        assert_eq!(result.reached, at(1));
        assert_eq!(crowded.attempted, vec![(at(1), at(4))]);
        assert!(crowded.recorded.is_empty());
    }

    #[tokio::test]
    async fn waits_out_a_rate_limit_inside_the_budget_and_resumes_early_beyond_it() {
        // At the defaults a short wait GitHub names is waited out; the fallback applies
        // only when it names none.
        let settings = CatchUpSettings::defaults(&LIMITS);
        let limited = || Step::RateLimited {
            wait: Some(Duration::from_millis(50)),
            reason: "limited",
        };
        let mut brief = source(1, 50, vec![limited()]);
        let result = catch_up(&mut brief, at(0), at(24), &settings, &budget())
            .await
            .unwrap()
            .unwrap();
        assert!(result.complete);
        assert_eq!(brief.recorded, vec![(at(0), at(24))]);

        let mut long = source(
            1,
            50,
            vec![Step::RateLimited {
                wait: Some(Duration::from_secs(61)),
                reason: "limited",
            }],
        );
        let result = catch_up(&mut long, at(0), at(24), &settings, &budget())
            .await
            .unwrap()
            .unwrap();
        assert!(!result.complete);
        assert_eq!(result.reason, Some("limited"));
        assert_eq!(result.resume, Resume::After(Duration::from_secs(61)));
        assert!(long.recorded.is_empty());

        let mut unnamed = source(
            1,
            50,
            vec![Step::RateLimited {
                wait: None,
                reason: "limited",
            }],
        );
        let floor = CatchUpSettings {
            backoff_max: Duration::ZERO,
            ..CatchUpSettings::defaults(&LIMITS)
        };
        let result = catch_up(&mut unnamed, at(0), at(24), &floor, &budget())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.resume, Resume::After(LIMITS.fallback_wait));
    }

    #[tokio::test]
    async fn stops_at_the_budget_and_resumes_in_the_next_poll_only_after_progress() {
        let spent = RunBudget {
            started: Instant::now(),
            total: Duration::ZERO,
            attempt: LIMITS.attempt_bound,
        };
        let settings = CatchUpSettings::defaults(&LIMITS);
        let mut busy = source(180, 50, vec![]);
        let result = catch_up(&mut busy, at(0), at(24), &settings, &spent)
            .await
            .unwrap()
            .unwrap();
        assert!(!result.complete);
        assert_eq!(result.reason, Some(RUN_BUDGET_REACHED));
        assert_eq!(result.resume, Resume::Interval);
        assert!(busy.recorded.is_empty());

        // Each attempt takes 200 ms of a 760 ms budget bounded at 400 ms per attempt:
        // a third attempt would overrun it.
        let mut progressing = source(180, 120, vec![]);
        progressing.delay = Duration::from_millis(200);
        let short = RunBudget {
            started: Instant::now(),
            total: Duration::from_millis(760),
            attempt: Duration::from_millis(400),
        };
        let result = catch_up(&mut progressing, at(0), at(24), &settings, &short)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.reached, at(12));
        assert_eq!(result.reason, Some(RUN_BUDGET_REACHED));
        assert_eq!(result.resume, Resume::After(Duration::ZERO));
        assert_eq!(progressing.recorded, vec![(at(0), at(12))]);

        let mut lost = source(1, 50, vec![Step::ClaimLost]);
        assert!(
            catch_up(&mut lost, at(0), at(24), &settings, &budget())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn settings_default_from_the_source_and_reject_values_outside_their_range() {
        let defaults = CatchUpSettings::defaults(&LIMITS);
        assert_eq!(
            defaults,
            CatchUpSettings {
                smallest_window: Duration::from_secs(1),
                backoff_min: Duration::from_secs(60),
                backoff_max: Duration::from_secs(60),
                incomplete_runs_alert: 1,
            }
        );
        let configured = CatchUpSettings::read(&LIMITS, |key| {
            Some(
                match key {
                    SMALLEST_WINDOW_SETTING => "900",
                    BACKOFF_MIN_SETTING => "5",
                    BACKOFF_MAX_SETTING => "30",
                    _ => "3",
                }
                .to_owned(),
            )
        })
        .unwrap();
        assert_eq!(configured.smallest_window, Duration::from_secs(900));
        assert_eq!(configured.incomplete_runs_alert, 3);
        for key in [SMALLEST_WINDOW_SETTING, INCOMPLETE_RUNS_SETTING] {
            assert!(
                CatchUpSettings::read(&LIMITS, |name| (name == key).then(|| "0".to_owned()))
                    .is_err()
            );
        }
        assert!(
            CatchUpSettings::read(&LIMITS, |name| {
                (name == BACKOFF_MAX_SETTING).then(|| "-1".to_owned())
            })
            .is_err()
        );
    }

    #[test]
    fn coverage_is_behind_once_it_trails_now_by_more_than_one_interval() {
        let day = TimeDelta::hours(24);
        assert_eq!(
            coverage_state(Some(at(0)), at(0), at(24), day),
            CoverageState::Current
        );
        assert_eq!(
            coverage_state(Some(at(0)), at(0), at(25), day),
            CoverageState::Behind
        );
        assert_eq!(
            coverage_state(None, at(0), at(2), day),
            CoverageState::NotStarted
        );
        assert_eq!(
            coverage_state(None, at(0), at(25), day),
            CoverageState::Behind
        );
    }
}
