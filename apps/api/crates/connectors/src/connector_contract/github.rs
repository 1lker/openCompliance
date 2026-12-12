//! GitHub change approval rule on the connector contract.

use std::num::NonZeroU64;

use chrono::{DateTime, Utc};

use super::{
    CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Observation, Outcome,
    Provider, RuleIdentity, Target, settle,
};
use crate::{
    github_approval::{self, ApprovalSnapshot},
    github_transport::SourceError,
};

pub const RULE: RuleIdentity = RuleIdentity {
    id: "github.change-approval",
    version: github_approval::RULE_VERSION,
    provider: Provider::Github,
    permissions: &["pull_requests:read", "metadata:read"],
    check_prefix: "github-approval",
    record_addressed: false,
    title: "Change approval",
    statement: "The latest effective decision by an independent reviewer must approve the final pull request head before merge.",
};

const COLLECTOR_VERSION: &str = "github-pull-request-collector@1";
/// Separates the repository from the pull request number in a requested scope.
const PULL_REQUEST_MARK: char = '#';

/// The pull request a capture's requested scope names, as written by [`collection`].
pub fn pull_request(requested_scope: &[String]) -> Option<NonZeroU64> {
    let [scope] = requested_scope else {
        return None;
    };
    scope.rsplit_once(PULL_REQUEST_MARK)?.1.parse().ok()
}

/// SQL expression extracting the pull request number carried in a `github.change-approval`
/// connector record's `run.requestedScope` (`["<owner>/<repo>#<number>"]`), or `NULL` when
/// the record does not name a single pull request.
pub fn pull_request_number_sql(alias: &str) -> String {
    format!(
        "(CASE WHEN jsonb_typeof({alias}.record->'run'->'requestedScope') = 'array' THEN \
         CASE WHEN jsonb_array_length({alias}.record->'run'->'requestedScope') = 1 \
         AND jsonb_typeof({alias}.record->'run'->'requestedScope'->0) = 'string' \
         THEN substring({alias}.record->'run'->'requestedScope'->>0 FROM '#([1-9][0-9]*)$') \
         END END)"
    )
}

pub fn reason(error: Option<SourceError>) -> CoverageReason {
    match error {
        Some(SourceError::Authentication | SourceError::ScopeDenied) => {
            CoverageReason::MissingPermission
        }
        Some(SourceError::RateLimited) => CoverageReason::RateLimit,
        Some(SourceError::PageLimit | SourceError::WindowLimit) => CoverageReason::PaginationGap,
        Some(
            SourceError::Configuration
            | SourceError::Unavailable
            | SourceError::InvalidResponse
            | SourceError::ResponseTooLarge,
        )
        | None => CoverageReason::SourceUnavailable,
    }
}

/// Review and dismissal coverage of one pull request capture.
pub fn coverage(
    snapshot: &ApprovalSnapshot,
    review_failure: Option<SourceError>,
    dismissal_failure: Option<SourceError>,
) -> Coverage {
    let observed_any = snapshot.merged_at.is_some();
    let mut coverage = Coverage::complete();
    if !snapshot.reviews_complete {
        coverage = coverage.and(observed_any, reason(review_failure));
    }
    if !snapshot.dismissal_history_complete {
        coverage = coverage.and(observed_any, reason(dismissal_failure));
    }
    coverage
}

fn evaluated(outcome: github_approval::Outcome) -> Outcome {
    match outcome {
        github_approval::Outcome::Passed => Outcome::Passed,
        github_approval::Outcome::Failed => Outcome::Failed,
        github_approval::Outcome::InsufficientEvidence => Outcome::InsufficientEvidence,
    }
}

pub fn outcome(coverage: &Coverage, outcome: github_approval::Outcome) -> Outcome {
    settle(coverage, evaluated(outcome))
}

/// The contract document of a stored capture: its collection, outcome and observations.
pub fn result(
    collection: Collection,
    outcome: github_approval::Outcome,
    observations: Vec<Observation>,
) -> CheckResult {
    CheckResult::new(collection, evaluated(outcome), observations, String::new())
}

pub fn collection(
    repository_id: Option<NonZeroU64>,
    repository: &str,
    number: NonZeroU64,
    coverage: Coverage,
    recorded_at: DateTime<Utc>,
) -> Collection {
    let repo_key = repository_id.map_or_else(|| repository.to_owned(), |id| id.to_string());
    Collection {
        rule: RULE,
        target: Target {
            id: format!("{repo_key}{PULL_REQUEST_MARK}{number}"),
            name: repository.to_owned(),
        },
        run: CollectionRun {
            requested_scope: vec![format!("{repository}{PULL_REQUEST_MARK}{number}")],
            window_from: None,
            as_of: recorded_at,
            collector_version: COLLECTOR_VERSION,
            started_at: recorded_at,
            finished_at: recorded_at,
        },
        coverage,
    }
}
