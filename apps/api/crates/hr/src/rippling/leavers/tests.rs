use chrono::{Duration, NaiveDate, Utc};

use super::{END_DATE_RULE, end_date_result};
use crate::{
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome,
        portable::{self, Bundle, FORMAT},
    },
    rippling::rules::{Inputs, Parameters, SourceError, WORKERS_SCOPE, Worker},
};

const WORKSPACE: &str = "northwind";

fn worker(id: &str, status: &str, end: Option<NaiveDate>) -> Worker {
    Worker {
        id: id.to_owned(),
        status: status.to_owned(),
        start_date: None,
        end_date: end,
        work_email: Some(format!("{id}@northwind.example")),
        manager_id: None,
        department_id: None,
        title: None,
    }
}

fn left(days: i64) -> Option<NaiveDate> {
    Some((Utc::now() - Duration::days(days)).date_naive())
}

fn read(workers: Vec<Worker>) -> Inputs {
    Inputs {
        observed_at: Utc::now(),
        parameters: Parameters::default(),
        missing_scopes: Vec::new(),
        workers,
        workers_error: None,
        departments: Vec::new(),
        departments_error: None,
        devices: Vec::new(),
        devices_error: None,
    }
}

fn check(inputs: &Inputs) -> CheckResult {
    end_date_result(WORKSPACE, inputs, inputs.observed_at)
}

fn label<'a>(result: &'a CheckResult, key: &str) -> Option<&'a str> {
    result
        .observations()
        .iter()
        .find(|fact| fact.key == key)
        .map(|fact| fact.label.as_str())
}

/// The exported record of `result`, replayed offline as a reader of the file would.
fn replayed(result: &CheckResult) -> Outcome {
    Bundle {
        format: FORMAT.to_owned(),
        workspace_id: WORKSPACE.to_owned(),
        check_id: result.check_id().unwrap(),
        record: result.document().unwrap(),
    }
    .replay([END_DATE_RULE])
    .unwrap()
    .outcome
}

#[test]
fn a_terminated_worker_with_no_end_date_fails_and_every_one_with_an_end_date_passes() {
    let mut workers = vec![
        worker("cleo", "TERMINATED", left(30)),
        worker("ana", "ACTIVE", None),
        worker("dev", "HIRED", None),
    ];
    let passed = check(&read(workers.clone()));
    assert_eq!(passed.outcome(), Outcome::Passed);
    assert_eq!(
        passed.collection().coverage.state(),
        CoverageState::Complete
    );
    assert_eq!(label(&passed, "worker-cleo"), Some("End date recorded"));
    assert_eq!(
        label(&passed, "worker-ana"),
        None,
        "a worker still employed is not judged"
    );
    assert_eq!(replayed(&passed), Outcome::Passed);

    // A second terminated worker has no end date; the last record of a worker listed twice counts.
    workers.push(worker("eve", "TERMINATED", left(3)));
    workers.push(worker("eve", "TERMINATED", None));
    let failed = check(&read(workers));
    assert_eq!(failed.outcome(), Outcome::Failed);
    assert_eq!(label(&failed, "worker-eve"), Some("No end date"));
    assert_eq!(label(&failed, "worker-cleo"), Some("End date recorded"));
    assert_eq!(replayed(&failed), Outcome::Failed);
}

#[test]
fn a_company_with_nobody_terminated_is_not_applicable() {
    let result = check(&read(vec![worker("ana", "ACTIVE", None)]));
    assert_eq!(result.outcome(), Outcome::NotApplicable);
    assert_eq!(replayed(&result), Outcome::NotApplicable);
}

#[test]
fn a_workers_listing_not_read_in_full_is_insufficient_evidence_never_a_pass() {
    for (error, seen, reason) in [
        (
            SourceError::FieldsRedacted,
            false,
            CoverageReason::MissingPermission,
        ),
        (
            SourceError::ScopeDenied,
            false,
            CoverageReason::MissingPermission,
        ),
        (
            SourceError::PaginationGap,
            true,
            CoverageReason::PaginationGap,
        ),
        (SourceError::RateLimited, true, CoverageReason::RateLimit),
    ] {
        let mut inputs = read(if seen {
            vec![worker("cleo", "TERMINATED", left(30))]
        } else {
            Vec::new()
        });
        inputs.workers_error = Some(error);
        if error == SourceError::ScopeDenied {
            inputs.missing_scopes = vec![WORKERS_SCOPE.to_owned()];
        }
        let result = check(&inputs);
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence, "{error:?}");
        assert_eq!(
            result.collection().coverage.reasons(),
            [reason],
            "{error:?}"
        );
        assert_eq!(
            result.collection().coverage.state(),
            if seen {
                CoverageState::Partial
            } else {
                CoverageState::Unknown
            },
            "{error:?}"
        );
        assert_eq!(label(&result, "worker-cleo"), None, "{error:?}");
        assert_eq!(
            label(&result, &format!("scope-{WORKERS_SCOPE}")).is_some(),
            error == SourceError::ScopeDenied,
            "{error:?}"
        );
        assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
    }
}

#[test]
fn a_company_with_many_leavers_records_a_result_that_still_exports() {
    let mut workers: Vec<Worker> = (0..1500)
        .map(|n| worker(&format!("w-{n:04}"), "TERMINATED", left(30)))
        .collect();
    workers[1400].end_date = None;
    let result = check(&read(workers));
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(portable::fits(WORKSPACE, &result));
    assert_eq!(label(&result, "worker-w-1400"), Some("No end date"));
    assert_eq!(label(&result, "workers-not-listed"), Some("Not listed"));
    assert_eq!(replayed(&result), Outcome::Failed);
}
