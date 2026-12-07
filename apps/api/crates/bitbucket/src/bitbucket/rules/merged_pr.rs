//! `bitbucket-merged-pr-approved`: every pull request merged into a selected repository's
//! production branch was approved by someone other than its author after its last source commit
//! change, or is an emergency change with independent retrospective approval recorded in Open
//! Compliance within the operator's retrospective approval window.
//!
//! Bitbucket Cloud pull requests have no labels (Atlassian BCLOUD-11976 unresolved, read
//! 2026-12-04), so emergency changes are matched by an operator-configured title marker and the
//! title as read at run time is stored in the receipt.

use std::collections::BTreeMap;

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    bitbucket::{
        client::{
            AccountRef, ApprovalEvent, CallFailure, ParticipantRecord, SourceError, UpdateEvent,
        },
        constants::{SCOPE_PULLREQUEST_READ, SCOPE_REPOSITORY_READ, normalize_id},
    },
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{Judge, Judged},
    },
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
};

pub const COLLECTOR_VERSION: &str = "bitbucket-collector@1";
const SOURCE_PULLREQUESTS: &str = "Bitbucket Cloud REST 2.0 pullrequests";
const SOURCE_ACTIVITY: &str = "Bitbucket Cloud REST 2.0 pullrequests/activity";
const SOURCE_RETROSPECTIVE: &str = "Open Compliance Bitbucket retrospective approvals";
const SOURCE_SETTINGS: &str = "Open Compliance test settings";

pub const RULE: RuleIdentity = RuleIdentity {
    id: "bitbucket-merged-pr-approved",
    version: "bitbucket-merged-pr-approved@1",
    provider: Provider::Bitbucket,
    permissions: &[SCOPE_PULLREQUEST_READ, SCOPE_REPOSITORY_READ],
    check_prefix: "bb-pr-approved",
    record_addressed: true,
    title: "Bitbucket merged pull requests approved",
    statement: "Every pull request merged into a production branch was approved by someone other than its author after its last change, or is an emergency change with independent retrospective approval recorded in Open Compliance within the allowed window.",
};

pub const EMERGENCY_TITLE_MARKER: Parameter = Parameter {
    key: "emergency_title_marker",
    label: "Emergency change title marker",
    description: "Case-insensitive marker in a pull request title that identifies an emergency change (Bitbucket pull requests do not support labels; BCLOUD-11976).",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Title marker such as [EMERGENCY]",
    ignore_case: false,
};

pub const RETROSPECTIVE_WINDOW_DAYS: Parameter = Parameter {
    key: "retrospective_approval_window_days",
    label: "Retrospective approval window",
    description: "Whole number of days after merge within which an emergency change must receive independent retrospective approval in Open Compliance.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Whole number of days",
    ignore_case: false,
};

const PARAMS: [Parameter; 2] = [EMERGENCY_TITLE_MARKER, RETROSPECTIVE_WINDOW_DAYS];

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &PARAMS,
};

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge,
};

const VERSIONS: [RuleVersion; 1] = [RuleVersion {
    version: RULE.version,
    checks: "Checks every pull request merged into each selected repository's confirmed production branch: participants, activity updates, source commit hashes, approval events, and any recorded emergency retrospective approval.",
    passes_when: "An independent reviewer holds an active approval recorded strictly after the last source commit change and before merge with no changes requested, or the PR carries the emergency title marker and has an independent retrospective approval recorded in Open Compliance on or before its deadline.",
    fails_when: "The pull request was merged with changes requested, only author approval, an approval made before the last source commit change, a withdrawn approval, no approval without the emergency title marker, or an emergency change past its retrospective approval deadline without timely independent approval.",
    insufficient_when: "Participants or the activity log could not be read in full, update events are missing source commit hashes or timestamps, the production branch is unconfirmed, the emergency title marker or retrospective approval window is unset, or an emergency change is still inside its retrospective approval window.",
}];

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Every pull request merged into the confirmed production branch of each selected Bitbucket Cloud repository.",
    how_to_fix: "Require independent reviewer approval after the last commit before merging to the production branch, resolve all change requests before merge, confirm the repository production branch, set the emergency title marker and retrospective approval window, and record retrospective approvals in Open Compliance within the deadline.",
    versions: &VERSIONS,
};

/// A retrospective approval recorded in Open Compliance for an emergency pull request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = BitbucketRetrospectiveApprovalRecord)]
pub struct RetrospectiveApprovalRecord {
    pub repository_uuid: String,
    pub pull_request_id: u64,
    pub approver_member_id: String,
    #[schema(required = true)]
    pub approver_bitbucket_uuid: Option<String>,
    pub approved_at: DateTime<Utc>,
    pub reason: String,
}

/// Complete observed inputs for a single merged pull request into a production branch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PullRequestObserved {
    pub repository_uuid: String,
    pub repository_full_name: String,
    pub production_branch: String,
    pub pull_request_id: u64,
    pub title_as_read: String,
    pub author: Option<AccountRef>,
    pub destination_branch: Option<String>,
    pub destination_commit: Option<String>,
    pub merge_commit: Option<String>,
    pub closed_by: Option<AccountRef>,
    pub created_on: Option<DateTime<Utc>>,
    pub updated_on: Option<DateTime<Utc>>,
    pub detail_failure: Option<CallFailure>,
    pub participants_complete: bool,
    pub participants: Vec<ParticipantRecord>,
    pub activity_complete: bool,
    pub activity_failure: Option<CallFailure>,
    pub approvals: Vec<ApprovalEvent>,
    pub updates: Vec<UpdateEvent>,
    pub retrospective_approval: Option<RetrospectiveApprovalRecord>,
}

/// Receipt recorded per merged pull request for audit evidence and offline replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = BitbucketPullRequestReceipt)]
pub struct PullRequestReceipt {
    pub repository_uuid: String,
    pub repository_full_name: String,
    pub production_branch: String,
    pub pull_request_id: u64,
    pub title_as_read: String,
    #[schema(required = true)]
    pub author: Option<AccountRef>,
    #[schema(required = true)]
    pub destination_branch: Option<String>,
    #[schema(required = true)]
    pub destination_commit: Option<String>,
    #[schema(required = true)]
    pub merge_commit: Option<String>,
    #[schema(required = true)]
    pub merge_time: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub last_source_change_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub final_source_commit: Option<String>,
    pub participants_complete: bool,
    pub participants: Vec<ParticipantRecord>,
    pub activity_complete: bool,
    pub approvals: Vec<ApprovalEvent>,
    pub updates: Vec<UpdateEvent>,
    #[schema(required = true)]
    pub emergency_marker_found: Option<String>,
    #[schema(required = true)]
    pub retrospective_deadline: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub retrospective_approval: Option<RetrospectiveApprovalRecord>,
    #[schema(value_type = String)]
    pub outcome: Outcome,
    pub reason: String,
}

/// Repository-level inputs for `bitbucket-merged-pr-approved`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RepositoryMergedPrInputs {
    pub repository_uuid: String,
    pub repository_full_name: String,
    pub production_branch: Option<String>,
    pub listing_failure: Option<CallFailure>,
    pub pull_requests: Vec<PullRequestObserved>,
}

/// Replayable judged payload stored inside each `bitbucket-merged-pr-approved` check record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum MergedPrJudged {
    PullRequest {
        observed: Box<PullRequestObserved>,
    },
    RepositoryNoMergedPrs {
        repository_uuid: String,
        repository_full_name: String,
        production_branch: String,
    },
    RepositoryBranchUnconfirmed {
        repository_uuid: String,
        repository_full_name: String,
    },
    RepositoryListingFailed {
        repository_uuid: String,
        repository_full_name: String,
        failure: CallFailure,
    },
}

struct EvaluatedPr {
    coverage: Coverage,
    outcome: Outcome,
    reason: String,
    unset_settings: Vec<&'static str>,
    receipt: PullRequestReceipt,
}

pub fn describe_failure(failure: &CallFailure) -> String {
    match failure.error {
        SourceError::Authentication => {
            "Bitbucket Cloud refused the API token (HTTP 401: expired, revoked, or invalid)."
                .to_owned()
        }
        SourceError::ScopeDenied => match failure.missing_scope.as_deref() {
            Some(scope) => format!("API token is missing required Bitbucket scope `{scope}`."),
            None => "API token lacks a required read-only Bitbucket scope.".to_owned(),
        },
        SourceError::WorkspaceAdminRequired => {
            "Bitbucket Cloud returned HTTP 403 because the service account is not a workspace administrator."
                .to_owned()
        }
        SourceError::NotFound => "Bitbucket Cloud reported the resource was not found (HTTP 404).".to_owned(),
        SourceError::RateLimited => match failure.rate_limit.as_ref() {
            Some(info) => {
                let mut parts = Vec::new();
                if let Some(limit) = &info.limit {
                    parts.push(format!("X-RateLimit-Limit={limit}"));
                }
                if let Some(resource) = &info.resource {
                    parts.push(format!("X-RateLimit-Resource={resource}"));
                }
                if let Some(near) = info.near_limit {
                    parts.push(format!("X-RateLimit-NearLimit={near}"));
                }
                if let Some(secs) = info.retry_after_seconds {
                    parts.push(format!("Retry-After={secs}s"));
                }
                if parts.is_empty() {
                    "Bitbucket Cloud rate limit exceeded (HTTP 429; one-hour rolling window)."
                        .to_owned()
                } else {
                    format!(
                        "Bitbucket Cloud rate limit exceeded (HTTP 429; one-hour rolling window; {}).",
                        parts.join(", ")
                    )
                }
            }
            None => {
                "Bitbucket Cloud rate limit exceeded (HTTP 429; one-hour rolling window).".to_owned()
            }
        },
        SourceError::PaginationGap => {
            "Bitbucket Cloud listing stopped before all pages were read.".to_owned()
        }
        SourceError::Unavailable => {
            "Bitbucket Cloud was unavailable or timed out before finishing the read.".to_owned()
        }
        SourceError::InvalidResponse => {
            "Bitbucket Cloud returned an unexpected or invalid response.".to_owned()
        }
    }
}

struct MergeTimeline {
    merge_time: Option<DateTime<Utc>>,
    last_source_change_at: Option<DateTime<Utc>>,
    final_source_commit: Option<String>,
    updates_valid: bool,
}

impl MergeTimeline {
    fn incomplete(merge_time: Option<DateTime<Utc>>) -> Self {
        Self {
            merge_time,
            last_source_change_at: None,
            final_source_commit: None,
            updates_valid: false,
        }
    }
}

fn find_merge_and_last_change(updates: &[UpdateEvent]) -> MergeTimeline {
    let mut merge_time: Option<DateTime<Utc>> = None;
    for update in updates {
        if update
            .state
            .as_deref()
            .is_some_and(|state| state.eq_ignore_ascii_case("MERGED"))
            && let Some(date) = update.date
        {
            merge_time = Some(match merge_time {
                Some(current) => current.max(date),
                None => date,
            });
        }
    }
    let Some(merged_at) = merge_time else {
        return MergeTimeline::incomplete(None);
    };
    if updates.is_empty() {
        return MergeTimeline::incomplete(Some(merged_at));
    }
    let mut pre_or_merge: Vec<(DateTime<Utc>, String)> = Vec::new();
    for update in updates {
        let Some(date) = update.date else {
            return MergeTimeline::incomplete(Some(merged_at));
        };
        if date <= merged_at {
            let Some(commit) = update
                .source_commit
                .as_deref()
                .map(normalize_id)
                .filter(|hash| !hash.is_empty())
            else {
                return MergeTimeline::incomplete(Some(merged_at));
            };
            pre_or_merge.push((date, commit));
        }
    }
    if pre_or_merge.is_empty() {
        return MergeTimeline::incomplete(Some(merged_at));
    }
    pre_or_merge.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut last_change = pre_or_merge[0].0;
    let mut current_commit = pre_or_merge[0].1.clone();
    for (date, commit) in pre_or_merge.into_iter().skip(1) {
        if commit != current_commit {
            current_commit = commit;
            last_change = date;
        }
    }
    MergeTimeline {
        merge_time: Some(merged_at),
        last_source_change_at: Some(last_change),
        final_source_commit: Some(current_commit),
        updates_valid: true,
    }
}

fn evaluate_pull_request(
    pr: &PullRequestObserved,
    settings: &Settings,
    evaluated_at: DateTime<Utc>,
) -> EvaluatedPr {
    let mut coverage = Coverage::complete();
    if let Some(failure) = &pr.detail_failure {
        coverage = coverage.and(false, failure.error.coverage_reason());
    }
    if !pr.participants_complete {
        let reason = pr
            .detail_failure
            .as_ref()
            .map_or(CoverageReason::SourceUnavailable, |f| {
                f.error.coverage_reason()
            });
        coverage = coverage.and(pr.detail_failure.is_none(), reason);
    }
    if !pr.activity_complete {
        let observed_any =
            pr.detail_failure.is_none() || !pr.approvals.is_empty() || !pr.updates.is_empty();
        let reason = pr
            .activity_failure
            .as_ref()
            .map_or(CoverageReason::PaginationGap, |f| f.error.coverage_reason());
        coverage = coverage.and(observed_any, reason);
    }

    let MergeTimeline {
        merge_time,
        last_source_change_at,
        final_source_commit,
        updates_valid,
    } = find_merge_and_last_change(&pr.updates);

    let emergency_marker = settings
        .label(EMERGENCY_TITLE_MARKER.key)
        .map(|label| label.trim().to_owned())
        .filter(|label| !label.is_empty());
    let retro_days = settings.days(RETROSPECTIVE_WINDOW_DAYS.key);

    let emergency_marker_found = emergency_marker.as_ref().and_then(|marker| {
        pr.title_as_read
            .to_ascii_lowercase()
            .contains(&marker.to_ascii_lowercase())
            .then(|| marker.clone())
    });

    let retrospective_deadline = match (emergency_marker_found.as_ref(), merge_time, retro_days) {
        (Some(_), Some(merged_at), Some(days)) => TimeDelta::try_days(i64::from(days))
            .and_then(|delta| merged_at.checked_add_signed(delta)),
        _ => None,
    };

    let mut unset_settings = Vec::new();
    if emergency_marker.is_none() {
        unset_settings.push(EMERGENCY_TITLE_MARKER.label);
    }
    if retro_days.is_none() {
        unset_settings.push(RETROSPECTIVE_WINDOW_DAYS.label);
    }

    let (outcome, reason) = if coverage.state() != CoverageState::Complete {
        let detail = if let Some(failure) = &pr.detail_failure {
            format!(
                "Pull request #{} details could not be read: {}",
                pr.pull_request_id,
                describe_failure(failure)
            )
        } else if !pr.participants_complete {
            format!(
                "Pull request #{} participants list was missing or unreadable.",
                pr.pull_request_id
            )
        } else if let Some(failure) = &pr.activity_failure {
            format!(
                "Pull request #{} activity log could not be read in full: {}",
                pr.pull_request_id,
                describe_failure(failure)
            )
        } else {
            format!(
                "Pull request #{} activity log was not read in full.",
                pr.pull_request_id
            )
        };
        (Outcome::InsufficientEvidence, detail)
    } else if !unset_settings.is_empty() {
        (
            Outcome::InsufficientEvidence,
            format!(
                "Operator setting(s) not set: {}. Configure them on this test's page before evaluating pull request #{}.",
                unset_settings.join(", "),
                pr.pull_request_id
            ),
        )
    } else {
        evaluate_complete_pull_request(
            pr,
            merge_time,
            last_source_change_at,
            updates_valid,
            emergency_marker_found.as_deref(),
            retrospective_deadline,
            evaluated_at,
        )
    };

    let settled = crate::connector_contract::settle(&coverage, outcome);
    let receipt = PullRequestReceipt {
        repository_uuid: pr.repository_uuid.clone(),
        repository_full_name: pr.repository_full_name.clone(),
        production_branch: pr.production_branch.clone(),
        pull_request_id: pr.pull_request_id,
        title_as_read: pr.title_as_read.clone(),
        author: pr.author.clone(),
        destination_branch: pr.destination_branch.clone(),
        destination_commit: pr.destination_commit.clone(),
        merge_commit: pr.merge_commit.clone(),
        merge_time,
        last_source_change_at,
        final_source_commit,
        participants_complete: pr.participants_complete,
        participants: pr.participants.clone(),
        activity_complete: pr.activity_complete,
        approvals: pr.approvals.clone(),
        updates: pr.updates.clone(),
        emergency_marker_found,
        retrospective_deadline,
        retrospective_approval: pr.retrospective_approval.clone(),
        outcome: settled,
        reason: reason.clone(),
    };

    EvaluatedPr {
        coverage,
        outcome: settled,
        reason,
        unset_settings,
        receipt,
    }
}

fn evaluate_complete_pull_request(
    pr: &PullRequestObserved,
    merge_time: Option<DateTime<Utc>>,
    last_source_change_at: Option<DateTime<Utc>>,
    updates_valid: bool,
    emergency_marker_found: Option<&str>,
    retrospective_deadline: Option<DateTime<Utc>>,
    evaluated_at: DateTime<Utc>,
) -> (Outcome, String) {
    let Some(author_uuid) = pr
        .author
        .as_ref()
        .and_then(|author| author.uuid.as_deref())
        .map(normalize_id)
        .filter(|uuid| !uuid.is_empty())
    else {
        return (
            Outcome::InsufficientEvidence,
            format!(
                "Pull request #{} has no author UUID; independence cannot be verified.",
                pr.pull_request_id
            ),
        );
    };

    let Some(merged_at) = merge_time else {
        return (
            Outcome::InsufficientEvidence,
            format!(
                "Pull request #{} activity log contains no MERGED update event with a timestamp.",
                pr.pull_request_id
            ),
        );
    };

    let Some(last_change_at) = last_source_change_at.filter(|_| updates_valid) else {
        return (
            Outcome::InsufficientEvidence,
            format!(
                "Pull request #{} update events are missing source commit hashes or timestamps.",
                pr.pull_request_id
            ),
        );
    };

    let mut participants_by_uuid: BTreeMap<String, &ParticipantRecord> = BTreeMap::new();
    let mut has_changes_requested = false;
    for participant in &pr.participants {
        let changes_requested = participant
            .state
            .as_deref()
            .is_some_and(|state| state.eq_ignore_ascii_case("changes_requested"));
        if changes_requested {
            has_changes_requested = true;
        }
        if participant.approved || participant.state.is_some() {
            let Some(uuid) = participant
                .user_uuid
                .as_deref()
                .map(normalize_id)
                .filter(|uuid| !uuid.is_empty())
            else {
                return (
                    Outcome::InsufficientEvidence,
                    format!(
                        "Pull request #{} has a participant without a user UUID.",
                        pr.pull_request_id
                    ),
                );
            };
            participants_by_uuid.insert(uuid, participant);
        }
    }

    let mut has_valid_independent_approval = false;
    let mut has_ambiguous_boundary_approval = false;
    let mut saw_independent_before_last_change = false;
    let mut saw_independent_withdrawn = false;
    let mut saw_author_approval = false;

    for approval in &pr.approvals {
        let (Some(reviewer_uuid), Some(approved_at)) = (
            approval
                .user_uuid
                .as_deref()
                .map(normalize_id)
                .filter(|uuid| !uuid.is_empty()),
            approval.date,
        ) else {
            return (
                Outcome::InsufficientEvidence,
                format!(
                    "Pull request #{} has an approval event without a reviewer UUID or timestamp.",
                    pr.pull_request_id
                ),
            );
        };
        if approved_at > merged_at {
            continue;
        }
        if reviewer_uuid == author_uuid {
            saw_author_approval = true;
            continue;
        }
        let active_in_participants =
            participants_by_uuid
                .get(&reviewer_uuid)
                .is_some_and(|participant| {
                    participant.approved
                        && !participant
                            .state
                            .as_deref()
                            .is_some_and(|state| state.eq_ignore_ascii_case("changes_requested"))
                });
        if approved_at > last_change_at && approved_at < merged_at {
            if active_in_participants {
                has_valid_independent_approval = true;
            } else {
                saw_independent_withdrawn = true;
            }
        } else if (approved_at == last_change_at || approved_at == merged_at)
            && active_in_participants
        {
            has_ambiguous_boundary_approval = true;
        } else if approved_at < last_change_at {
            saw_independent_before_last_change = true;
        }
    }

    if !has_changes_requested && has_valid_independent_approval {
        return (
            Outcome::Passed,
            format!(
                "Pull request #{} was approved by an independent reviewer after its last source commit change before merge.",
                pr.pull_request_id
            ),
        );
    }

    if !has_changes_requested && has_ambiguous_boundary_approval {
        return (
            Outcome::InsufficientEvidence,
            format!(
                "Pull request #{} has an independent approval at the exact timestamp of the last source change or merge, so review order cannot be proven.",
                pr.pull_request_id
            ),
        );
    }

    if let Some(marker) = emergency_marker_found {
        let Some(deadline) = retrospective_deadline else {
            return (
                Outcome::InsufficientEvidence,
                format!(
                    "Emergency pull request #{} retrospective approval deadline could not be computed.",
                    pr.pull_request_id
                ),
            );
        };
        if let Some(retro) = &pr.retrospective_approval {
            let is_author_self = retro
                .approver_bitbucket_uuid
                .as_deref()
                .map(normalize_id)
                .is_some_and(|uuid| uuid == author_uuid);
            if !is_author_self && retro.approved_at >= merged_at && retro.approved_at <= deadline {
                return (
                    Outcome::Passed,
                    format!(
                        "Emergency pull request #{} (title marker `{marker}`) received independent retrospective approval in Open Compliance by {} before deadline {}.",
                        pr.pull_request_id,
                        retro.approver_member_id,
                        deadline.to_rfc3339()
                    ),
                );
            }
            if !is_author_self && retro.approved_at > deadline {
                return (
                    Outcome::Failed,
                    format!(
                        "Emergency pull request #{} (title marker `{marker}`) received retrospective approval after deadline {}.",
                        pr.pull_request_id,
                        deadline.to_rfc3339()
                    ),
                );
            }
        }
        return if evaluated_at <= deadline {
            (
                Outcome::InsufficientEvidence,
                format!(
                    "Emergency pull request #{} (title marker `{marker}`) is inside its retrospective approval window until {}; an emergency change is never a pass before independent retrospective approval is recorded.",
                    pr.pull_request_id,
                    deadline.to_rfc3339()
                ),
            )
        } else {
            (
                Outcome::Failed,
                format!(
                    "Emergency pull request #{} (title marker `{marker}`) passed its retrospective approval deadline {} without timely independent retrospective approval in Open Compliance.",
                    pr.pull_request_id,
                    deadline.to_rfc3339()
                ),
            )
        };
    }

    let failure_reason = if has_changes_requested {
        format!(
            "Pull request #{} was merged while changes were requested.",
            pr.pull_request_id
        )
    } else if saw_independent_withdrawn {
        format!(
            "Pull request #{} had an earlier independent approval that was no longer active in participants at merge.",
            pr.pull_request_id
        )
    } else if saw_independent_before_last_change {
        format!(
            "Pull request #{} was only approved before its last source commit change.",
            pr.pull_request_id
        )
    } else if saw_author_approval {
        format!(
            "Pull request #{} was approved only by its own author.",
            pr.pull_request_id
        )
    } else {
        format!(
            "Pull request #{} was merged without an independent approval after its last change.",
            pr.pull_request_id
        )
    };
    (Outcome::Failed, failure_reason)
}

fn judge(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let payload: MergedPrJudged = serde_json::from_value(judged.judged.clone()).ok()?;
    match payload {
        MergedPrJudged::PullRequest { observed } => {
            Some(evaluate_pull_request(&observed, &judged.settings, judged.finished_at).outcome)
        }
        MergedPrJudged::RepositoryNoMergedPrs { .. } => Some(Outcome::Passed),
        MergedPrJudged::RepositoryBranchUnconfirmed { .. }
        | MergedPrJudged::RepositoryListingFailed { .. } => Some(Outcome::InsufficientEvidence),
    }
}

/// Evaluates all merged pull requests for one selected repository, returning contract
/// [`CheckResult`]s (one per merged PR into the production branch, or one repository result when
/// none merged, the branch is unconfirmed, or listing failed) plus the per-PR receipts.
pub fn evaluate_repository(
    repo: &RepositoryMergedPrInputs,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> (Vec<CheckResult>, Vec<PullRequestReceipt>) {
    let target = Target {
        id: repo.repository_uuid.clone(),
        name: repo.repository_full_name.clone(),
    };
    let Some(production_branch) = repo
        .production_branch
        .as_deref()
        .map(str::trim)
        .filter(|branch| !branch.is_empty())
    else {
        let description = format!(
            "Production branch is not confirmed for repository {}; confirm it before checking merged pull requests.",
            repo.repository_full_name
        );
        let result = CheckResult::new(
            Collection {
                rule: RULE,
                target,
                run: CollectionRun {
                    requested_scope: vec![repo.repository_full_name.clone()],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: Coverage::complete(),
            },
            Outcome::InsufficientEvidence,
            vec![Observation {
                key: "production-branch".to_owned(),
                label: "Production branch".to_owned(),
                detail: description.clone(),
                source: SOURCE_SETTINGS.to_owned(),
                observed_at: finished_at,
            }],
            description,
        )
        .with_judged(
            serde_json::to_value(MergedPrJudged::RepositoryBranchUnconfirmed {
                repository_uuid: repo.repository_uuid.clone(),
                repository_full_name: repo.repository_full_name.clone(),
            })
            .unwrap_or_default(),
        )
        .with_settings(settings.clone());
        return (vec![result], Vec::new());
    };

    if let Some(failure) = &repo.listing_failure {
        let detail = describe_failure(failure);
        let coverage = Coverage::interrupted(
            !repo.pull_requests.is_empty(),
            failure.error.coverage_reason(),
        );
        let mut results = Vec::new();
        let mut receipts = Vec::new();
        // Still evaluate any pull requests read before the listing failed so failures observed in
        // partial data are never hidden.
        for pr in &repo.pull_requests {
            let (result, receipt) =
                build_pr_check(pr, settings, started_at, finished_at, Some(failure));
            results.push(result);
            receipts.push(receipt);
        }
        let description = format!(
            "Merged pull requests for {} could not be read in full: {detail}",
            repo.repository_full_name
        );
        let listing_result = CheckResult::new(
            Collection {
                rule: RULE,
                target,
                run: CollectionRun {
                    requested_scope: vec![format!(
                        "{}@{production_branch}",
                        repo.repository_full_name
                    )],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage,
            },
            Outcome::InsufficientEvidence,
            vec![Observation {
                key: "listing-error".to_owned(),
                label: "Pull request listing".to_owned(),
                detail,
                source: SOURCE_PULLREQUESTS.to_owned(),
                observed_at: finished_at,
            }],
            description,
        )
        .with_judged(
            serde_json::to_value(MergedPrJudged::RepositoryListingFailed {
                repository_uuid: repo.repository_uuid.clone(),
                repository_full_name: repo.repository_full_name.clone(),
                failure: failure.clone(),
            })
            .unwrap_or_default(),
        )
        .with_settings(settings.clone());
        results.push(listing_result);
        return (results, receipts);
    }

    if repo.pull_requests.is_empty() {
        let description = format!(
            "No pull requests were merged into production branch `{production_branch}` of {}.",
            repo.repository_full_name
        );
        let result = CheckResult::new(
            Collection {
                rule: RULE,
                target,
                run: CollectionRun {
                    requested_scope: vec![format!(
                        "{}@{production_branch}",
                        repo.repository_full_name
                    )],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: Coverage::complete(),
            },
            Outcome::Passed,
            vec![Observation {
                key: "merged-prs".to_owned(),
                label: "Merged pull requests".to_owned(),
                detail: description.clone(),
                source: SOURCE_PULLREQUESTS.to_owned(),
                observed_at: finished_at,
            }],
            description,
        )
        .with_judged(
            serde_json::to_value(MergedPrJudged::RepositoryNoMergedPrs {
                repository_uuid: repo.repository_uuid.clone(),
                repository_full_name: repo.repository_full_name.clone(),
                production_branch: production_branch.to_owned(),
            })
            .unwrap_or_default(),
        )
        .with_settings(settings.clone());
        return (vec![result], Vec::new());
    }

    let mut results = Vec::with_capacity(repo.pull_requests.len());
    let mut receipts = Vec::with_capacity(repo.pull_requests.len());
    for pr in &repo.pull_requests {
        let (result, receipt) = build_pr_check(pr, settings, started_at, finished_at, None);
        results.push(result);
        receipts.push(receipt);
    }
    (results, receipts)
}

fn build_pr_check(
    pr: &PullRequestObserved,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    listing_failure: Option<&CallFailure>,
) -> (CheckResult, PullRequestReceipt) {
    let evaluated = evaluate_pull_request(pr, settings, finished_at);
    let mut coverage = evaluated.coverage;
    if let Some(failure) = listing_failure {
        coverage = coverage.and(true, failure.error.coverage_reason());
    }
    let mut observations = vec![
        Observation {
            key: "pull-request".to_owned(),
            label: "Pull request".to_owned(),
            detail: format!(
                "#{} \"{}\" -> branch `{}` (merge commit: {}, merge time: {})",
                pr.pull_request_id,
                pr.title_as_read,
                pr.production_branch,
                pr.merge_commit.as_deref().unwrap_or("unknown"),
                evaluated
                    .receipt
                    .merge_time
                    .map_or_else(|| "unknown".to_owned(), |at| at.to_rfc3339())
            ),
            source: SOURCE_PULLREQUESTS.to_owned(),
            observed_at: finished_at,
        },
        Observation {
            key: "author".to_owned(),
            label: "Author".to_owned(),
            detail: pr
                .author
                .as_ref()
                .and_then(|author| author.display_name.as_deref().or(author.uuid.as_deref()))
                .unwrap_or("unknown")
                .to_owned(),
            source: SOURCE_PULLREQUESTS.to_owned(),
            observed_at: finished_at,
        },
        Observation {
            key: "review-activity".to_owned(),
            label: "Participants and activity".to_owned(),
            detail: format!(
                "{} participant(s) (complete: {}), {} approval event(s), {} update event(s) (activity complete: {}), last source change: {}.",
                pr.participants.len(),
                pr.participants_complete,
                pr.approvals.len(),
                pr.updates.len(),
                pr.activity_complete,
                evaluated
                    .receipt
                    .last_source_change_at
                    .map_or_else(|| "unknown".to_owned(), |at| at.to_rfc3339())
            ),
            source: SOURCE_ACTIVITY.to_owned(),
            observed_at: finished_at,
        },
        Observation {
            key: "verdict".to_owned(),
            label: "Change approval verdict".to_owned(),
            detail: evaluated.reason.clone(),
            source: SOURCE_ACTIVITY.to_owned(),
            observed_at: finished_at,
        },
    ];
    if let Some(marker) = &evaluated.receipt.emergency_marker_found {
        observations.push(Observation {
            key: "emergency-change".to_owned(),
            label: "Emergency change".to_owned(),
            detail: format!(
                "Title marker `{marker}` found; retrospective approval deadline: {}, recorded approver: {}.",
                evaluated
                    .receipt
                    .retrospective_deadline
                    .map_or_else(|| "unknown".to_owned(), |at| at.to_rfc3339()),
                evaluated
                    .receipt
                    .retrospective_approval
                    .as_ref()
                    .map_or_else(|| "none".to_owned(), |retro| retro.approver_member_id.clone())
            ),
            source: SOURCE_RETROSPECTIVE.to_owned(),
            observed_at: finished_at,
        });
    }
    let mut result = CheckResult::new(
        Collection {
            rule: RULE,
            target: Target {
                id: pr.repository_uuid.clone(),
                name: pr.repository_full_name.clone(),
            },
            run: CollectionRun {
                requested_scope: vec![format!(
                    "{}#{}",
                    pr.repository_full_name, pr.pull_request_id
                )],
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage,
        },
        evaluated.outcome,
        observations,
        evaluated.reason.clone(),
    );
    if !evaluated.unset_settings.is_empty() {
        result = result.undecided(vec![Observation {
            key: "setting-missing".to_owned(),
            label: "Setting not set".to_owned(),
            detail: format!(
                "{} must be set on this test's page before Bitbucket pull request approvals can be decided.",
                evaluated.unset_settings.join(" and ")
            ),
            source: SOURCE_SETTINGS.to_owned(),
            observed_at: finished_at,
        }]);
    }
    let result = result
        .with_judged(
            serde_json::to_value(MergedPrJudged::PullRequest {
                observed: Box::new(pr.clone()),
            })
            .unwrap_or_default(),
        )
        .with_settings(settings.clone());
    let mut receipt = evaluated.receipt;
    receipt.outcome = result.outcome();
    (result, receipt)
}
