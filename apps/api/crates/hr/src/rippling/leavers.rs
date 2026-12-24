//! Rippling's own leaver check: every worker Rippling records as terminated has an end date, the
//! date the offboarding tests of every connector count from. It reads only the workers listing of
//! the run.

use chrono::{DateTime, NaiveDate, Utc};

use super::rules::{
    COLLECTOR_VERSION, Inputs, SOURCE, SourceError, TARGET, WORKERS_SCOPE, Worker, coverage_reason,
    latest_by_id,
};
use crate::connector_contract::{
    CheckResult, Collection, CollectionRun, Coverage, Observation, Outcome, Provider, RuleIdentity,
    Target,
    catalog::{CatalogRule, RuleVersion},
    portable,
};

/// The worker status Rippling gives a person whose employment ended.
const TERMINATED: &str = "TERMINATED";

pub const END_DATE_RULE: RuleIdentity = RuleIdentity {
    id: "rippling.leavers-have-end-date",
    version: "rippling.leavers-have-end-date@1",
    provider: Provider::Rippling,
    permissions: &[WORKERS_SCOPE],
    check_prefix: "rippling-leavers-end-date",
    record_addressed: true,
    title: "People who left have an end date recorded",
    statement: "Every worker Rippling records as terminated has an end date recorded, the date the offboarding tests count from.",
};

pub const END_DATE_CATALOG: CatalogRule = CatalogRule {
    rule: END_DATE_RULE,
    resource_scope: "The workers of one Rippling company that Rippling records as terminated.",
    how_to_fix: "Record the termination with its last working day in Rippling for each listed worker. When evidence is insufficient, give the API token the workers.read scope, with a permission profile that can see each worker's status and end date, and run the check again.",
    versions: &[RuleVersion {
        version: END_DATE_RULE.version,
        checks: "Lists every worker of the company and, for each worker whose status is TERMINATED, reads whether an end date is recorded. When no worker is terminated, the result is not applicable.",
        passes_when: "The workers listing was read in full and every terminated worker has an end date.",
        fails_when: "A terminated worker has no end date recorded.",
        insufficient_when: "The token lacks the workers.read scope, its owner cannot see a worker's status or end date, or the workers listing could not be read in full.",
        ..RuleVersion::BASE
    }],
};

fn day(date: NaiveDate) -> String {
    date.format("%-d %b %Y").to_string()
}

fn worker_observation(worker: &Worker, observed_at: DateTime<Utc>) -> Observation {
    let name = worker
        .work_email
        .as_deref()
        .map(str::trim)
        .filter(|email| !email.is_empty())
        .unwrap_or("A worker with no work email");
    let (label, detail) = match worker.end_date {
        Some(end) => (
            "End date recorded",
            format!("{name} is terminated, with the end date {}.", day(end)),
        ),
        None => (
            "No end date",
            format!("{name} is terminated, with no end date recorded."),
        ),
    };
    Observation {
        key: format!("worker-{}", worker.id),
        label: label.to_owned(),
        detail,
        source: format!("{SOURCE}, worker {}", worker.id),
        observed_at,
    }
}

/// The end date check of one run, from the workers listing it read. Each terminated worker is
/// one observation, those with no end date first, for as many as the exported record holds; one
/// more observation counts the rest, and the summary counts every one.
pub fn end_date_result(workspace: &str, inputs: &Inputs, started_at: DateTime<Utc>) -> CheckResult {
    let finished_at = inputs.observed_at;
    let collection = |coverage: Coverage| Collection {
        rule: END_DATE_RULE,
        target: Target {
            id: TARGET.to_owned(),
            name: "Rippling".to_owned(),
        },
        run: CollectionRun {
            requested_scope: vec!["workers".to_owned()],
            window_from: None,
            as_of: finished_at,
            collector_version: COLLECTOR_VERSION,
            started_at,
            finished_at,
        },
        coverage,
    };
    if let Some(error) = inputs.workers_error {
        let mut facts = vec![Observation {
            key: "evidence-gap-workers".to_owned(),
            label: "Evidence gap".to_owned(),
            detail:
                "The workers listing could not be read in full, so no terminated worker is judged."
                    .to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        }];
        if inputs
            .missing_scopes
            .iter()
            .any(|scope| scope == WORKERS_SCOPE)
        {
            facts.push(Observation {
                key: format!("scope-{WORKERS_SCOPE}"),
                label: "Scope not granted".to_owned(),
                detail: format!("Rippling refused the listing that needs {WORKERS_SCOPE}."),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        if error == SourceError::ResponseTooLarge {
            facts.push(Observation {
                key: "response-too-large".to_owned(),
                label: "Response exceeded size limit".to_owned(),
                detail: open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
                    .to_owned(),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        return CheckResult::new(
            collection(Coverage::interrupted(
                !inputs.workers.is_empty(),
                coverage_reason(error),
            )),
            Outcome::InsufficientEvidence,
            facts,
            "The end dates of the workers Rippling records as terminated could not be judged: the workers listing was not read in full.".to_owned(),
        );
    }
    let mut leavers: Vec<&Worker> = latest_by_id(&inputs.workers, |worker| &worker.id)
        .into_iter()
        .filter(|worker| worker.status == TERMINATED)
        .collect();
    leavers.sort_by_key(|worker| worker.end_date.is_some());
    let missing = leavers
        .iter()
        .filter(|worker| worker.end_date.is_none())
        .count();
    let outcome = match (leavers.is_empty(), missing) {
        (true, _) => Outcome::NotApplicable,
        (false, 0) => Outcome::Passed,
        (false, _) => Outcome::Failed,
    };
    let summary = Observation {
        key: "summary".to_owned(),
        label: "Terminated workers".to_owned(),
        detail: format!(
            "{} of {} workers Rippling records as terminated have an end date recorded. With no end date: {missing}.",
            leavers.len() - missing,
            leavers.len(),
        ),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    };
    let keeping = |kept: usize| {
        let mut observations = vec![summary.clone()];
        observations.extend(
            leavers[..kept]
                .iter()
                .map(|worker| worker_observation(worker, finished_at)),
        );
        if kept < leavers.len() {
            observations.push(Observation {
                key: "workers-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more terminated workers are counted above and not listed here; the run's receipt holds each of them.",
                    leavers.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            collection(Coverage::complete()),
            outcome,
            observations,
            format!(
                "End dates of the {} workers Rippling records as terminated.",
                leavers.len()
            ),
        )
    };
    let finish = |result| {
        let failures = leavers[..missing]
            .iter()
            .map(|worker| (worker.id.as_str(), worker.work_email.as_deref()));
        crate::with_failures(workspace, result, "worker", failures)
    };
    let whole = keeping(leavers.len());
    if leavers.is_empty() || portable::fits(workspace, &whole) {
        return finish(whole);
    }
    let (mut fitting, mut over) = (0, leavers.len());
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(workspace, &keeping(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    finish(keeping(fitting))
}

#[cfg(test)]
mod tests;
