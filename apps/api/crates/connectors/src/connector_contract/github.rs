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
    test_settings::{self, Kind, Parameter, RuleParameters},
};

pub const RULE: RuleIdentity = RuleIdentity {
    id: "github.change-approval",
    version: github_approval::RULE_VERSION,
    provider: Provider::Github,
    permissions: &["pull_requests:read", "metadata:read"],
    check_prefix: "github-approval",
    record_addressed: false,
    title: "Change approval",
    statement: "The latest effective decision by an independent reviewer must approve the final pull request head before merge, or an emergency change must be approved independently within the days set after it.",
};

/// The pull request label that marks an emergency change. Each organisation names its own, so it
/// starts unset.
pub const EMERGENCY_LABEL: Parameter = Parameter {
    key: "emergency_label",
    label: "Emergency change label",
    description: "GitHub pull request label that marks an emergency change, which may be approved after the merge.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "emergency",
    ignore_case: false,
};

/// Whole days after the merge in which an emergency change needs an independent approval. No
/// published source states one value for everyone, so it starts unset.
pub const RETROSPECTIVE_APPROVAL_DAYS: Parameter = Parameter {
    key: "retrospective_approval_days",
    label: "Retrospective approval window",
    description: "Whole days after the merge in which an emergency change must receive an independent approval recorded in Open Compliance.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const EMERGENCY_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[EMERGENCY_LABEL, RETROSPECTIVE_APPROVAL_DAYS],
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

/// The target of a pull request's results.
pub fn target_id(
    repository_id: Option<NonZeroU64>,
    repository: &str,
    number: NonZeroU64,
) -> String {
    let repo_key = repository_id.map_or_else(|| repository.to_owned(), |id| id.to_string());
    format!("{repo_key}{PULL_REQUEST_MARK}{number}")
}

pub fn collection(
    repository_id: Option<NonZeroU64>,
    repository: &str,
    number: NonZeroU64,
    coverage: Coverage,
    recorded_at: DateTime<Utc>,
    rule_version: &'static str,
) -> Collection {
    Collection {
        rule: RuleIdentity {
            version: rule_version,
            ..RULE
        },
        target: Target {
            id: target_id(repository_id, repository, number),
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
