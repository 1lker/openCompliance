//! The timing every connector's schedule shares.

use std::time::Duration;

pub(crate) const POLL_INTERVAL: Duration = Duration::from_secs(30);
/// A claimed run must record its result within this lease; it is the run budget.
pub(crate) const LEASE_SECONDS: i32 = 180;
/// The hours a schedule may wait between runs.
pub(crate) const INTERVAL_HOURS: std::ops::RangeInclusive<i32> = 1..=168;
