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

/// Says beside a failure what could not be read, since more may fail there.
pub(super) fn incomplete_reading(
    detail: String,
    observed_at: chrono::DateTime<chrono::Utc>,
) -> crate::connector_contract::Observation {
    crate::connector_contract::Observation {
        key: "incomplete-reading".to_owned(),
        label: "Not read in full".to_owned(),
        detail: format!("{detail} The counts cover only what was read."),
        source: super::rules::SOURCE.to_owned(),
        observed_at,
    }
}

/// Each failure is matched by its kind and ID and named as the evidence names it.
/// Attach only a complete set, without displacing any of the existing portable evidence.
pub(super) fn name_failures<'a>(
    workspace: &str,
    result: CheckResult,
    decided: bool,
    failures: impl Iterator<Item = ((&'a str, &'a str), Option<&'a str>)>,
) -> CheckResult {
    use crate::connector_contract::{CoverageState, FailingResource, Outcome};
    if !decided
        || result.outcome() != Outcome::Failed
        || result.collection().coverage.state() != CoverageState::Complete
    {
        return result;
    }
    let resources = failures
        .map(|((kind, id), name)| {
            (!id.is_empty()
                && id.len() <= 256
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b)))
            .then(|| FailingResource::named_or_id(format!("{kind}/{id}"), name, id))
        })
        .collect();
    portable::without_unfit_resources(workspace, result.with_failing_resources(resources))
}

/// A merged roster already prefixes each device ID with its provider.
pub(super) fn roster_device<'a>(
    inputs: &super::rules::Inputs,
    id: &'a str,
) -> (&'static str, &'a str) {
    match &inputs.roster {
        Some(roster) if roster.providers.is_empty() => (roster.provider.as_str(), id),
        Some(roster) => roster
            .providers
            .iter()
            .find_map(|provider| {
                let kind = provider.as_str();
                id.strip_prefix(kind)?
                    .strip_prefix(':')
                    .map(|raw| (kind, raw))
            })
            .unwrap_or(("roster-device", "")),
        None => ("roster-device", ""),
    }
}
