//! Helpers every CrowdStrike Falcon rule module shares.

use crate::connector_contract::{CheckResult, portable};

/// The check result that lists as many of its `listed` items as still fit a portable bundle:
/// all of them when they fit, otherwise the longest prefix that does, found by binary search.
/// `keeping(kept)` builds the result with the first `kept` items listed.
pub(super) fn fitting_result(
    workspace: &str,
    listed: usize,
    keeping: impl Fn(usize) -> CheckResult,
) -> CheckResult {
    let whole = keeping(listed);
    if listed == 0 || portable::fits(workspace, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0, listed);
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(workspace, &keeping(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    keeping(fitting)
}

/// Adds one to `counter`, or leaves it and returns `false` when it would overflow.
pub(super) fn checked_inc(counter: &mut u32) -> bool {
    match counter.checked_add(1) {
        Some(next) => {
            *counter = next;
            true
        }
        None => false,
    }
}
