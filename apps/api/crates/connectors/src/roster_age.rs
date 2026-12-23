//! How old the people and device lists may be before a test stops relying on them.

use chrono::{DateTime, TimeDelta, Utc};

/// The oldest list a test may judge by. It is also the longest interval between two scheduled
/// runs of a source.
pub const MAX_AGE_DAYS: i64 = 7;

/// How late a weekly run may finish before its previous list counts as too old: without it, every
/// test between the end of the seven days and the end of the run would lose its result.
const LATE_RUN_HOURS: i64 = 6;

/// Whether a list read at `as_of` is too old for a test that runs at `now`.
pub fn outdated(as_of: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    now.signed_duration_since(as_of)
        > TimeDelta::days(MAX_AGE_DAYS) + TimeDelta::hours(LATE_RUN_HOURS)
}
