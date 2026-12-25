//! `ado-merged-pr-approved`: every completed pull request into the repository's production branch
//! was approved by someone other than its creator, or is an emergency change with a retrospective
//! approval recorded in Open Compliance within the operator's retrospective-approval time.
//!
//! All evaluation is pure and replays deterministically offline from compact, bounded `judged`
//! JSON inputs guaranteed to fit within `portable::MAX_BYTES` (64 KiB) using checked arithmetic.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{COLLECTOR_VERSION, SOURCE_NAME, fitting, normalize_ref_name, valid_short_text};
use crate::{
    azure_devops::{
        auth::{valid_email, valid_guid},
        client::{IdentityRef, PullRequest, ReviewerVote},
        constants::{
            SCOPE_CODE, VALID_VOTES, VOTE_APPROVED, VOTE_APPROVED_WITH_SUGGESTIONS, VOTE_REJECTED,
        },
    },
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Observation, Outcome,
        Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
        settle,
    },
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
};

pub const RULE: RuleIdentity = RuleIdentity {
    id: "ado-merged-pr-approved",
    version: "ado-merged-pr-approved@1",
    provider: Provider::AzureDevops,
    permissions: &[SCOPE_CODE],
    check_prefix: "azure-devops",
    record_addressed: true,
    title: "Completed pull requests approved",
    statement: "Every completed pull request into the production branch was approved by someone other than its creator, or is an emergency change with a retrospective approval recorded in Open Compliance within the operator's time.",
};

pub const PARAM_EMERGENCY_LABEL: Parameter = Parameter {
    key: "emergency_label",
    label: "Emergency change label",
    description: "Pull request label that marks an emergency change requiring retrospective approval in Open Compliance.",
    kind: Kind::Label,
    default: None,
    valid_name: valid_short_text,
    name_hint: "Azure DevOps pull request label name",
    ignore_case: true,
};

pub const PARAM_RETRO_DAYS: Parameter = Parameter {
    key: "retrospective_approval_days",
    label: "Days for retrospective approval",
    description: "How many days after a labelled emergency pull request is completed a retrospective approval by someone other than its author may be recorded in Open Compliance.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[PARAM_EMERGENCY_LABEL, PARAM_RETRO_DAYS],
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Completed pull requests into the operator's production branch for every selected Azure DevOps repository.",
    how_to_fix: "Add a blocking 'Minimum approval count' branch policy with creator votes excluded on the production branch. For a labelled emergency change, record a retrospective approval by someone other than the pull request author (supplying their Azure DevOps identity GUID or email) in Open Compliance within the configured window.",
    versions: &[RuleVersion {
        version: RULE.version,
        checks: "Completed pull requests targeting the repository's production branch in the collection window (plus carried-forward open emergency pull requests): status, targetRefName, creator, every reviewer entry (vote, isRequired, isContainer, hasDeclined, votedFor), bypassPolicy/bypassReason where returned, pull request labels for unapproved pull requests, and server-timestamped retrospective approvals recorded in Open Compliance.",
        passes_when: "Every completed pull request has an individual (non-container) approval (vote 10 or 5) from someone other than createdBy and no rejection (-10), or is a labelled emergency change with an independent retrospective approval recorded in Open Compliance on or after closedDate and within the configured days.",
        fails_when: "A completed pull request has no qualifying approval and no matching emergency label (including creator-only or group-only approval), was completed despite a rejection vote (-10), or is a labelled emergency change whose retrospective-approval deadline passed without a valid independent retrospective approval.",
        insufficient_when: "The production branch is not configured or does not exist, pull requests, reviewers or labels could not be read or the listing was truncated, required pull request fields are missing or status/targetRefName do not match completed/production branch, an unapproved pull request requires the unset emergency_label or retrospective_approval_days setting, a retrospective approver's independence from the author cannot be verified from provider IDs, or a labelled emergency change is still inside its retrospective-approval window with no retrospective approval yet.",
        ..RuleVersion::BASE
    }],
};

/// Retrospective approval recorded in Open Compliance for one emergency pull request.
/// `approved_at` is stamped server-side from PostgreSQL UTC time when recorded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureDevopsRetrospectiveApproval)]
pub struct RetrospectiveApproval {
    pub approver_member_id: String,
    pub approver_ado_id: Option<String>,
    /// Canonical Azure DevOps identity GUID resolved from `azure_devops_identities` when the
    /// operator supplied a known org email/UPN, so offline replay proves independence even when
    /// the pull request creator lacks `uniqueName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_resolved_id: Option<String>,
    pub approved_at: DateTime<Utc>,
    pub reason: String,
    /// The display name of the member who recorded the approval, only on the connector's page.
    /// Evidence keeps the member ID alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_by_name: Option<String>,
}

/// Complete observed input for one pull request, ready for pure evaluation and offline replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ObservedPullRequest {
    pub(crate) pull_request: PullRequest,
    /// `Some(labels)` when labels were read completely (or not needed because PR had an approval);
    /// `None` when labels could not be read.
    pub(crate) labels: Option<Vec<String>>,
    /// Retrospective approval recorded in Open Compliance for this `(repository_id, pr_id)`.
    pub(crate) retrospective_approval: Option<RetrospectiveApproval>,
}

/// Exact verdict for one completed pull request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AzureDevopsPrVerdict)]
pub enum PrVerdict {
    Approved,
    EmergencyRetroApproved,
    CreatorOnlyApproval,
    GroupOnlyApproval,
    Unapproved,
    RejectedByReviewer,
    EmergencyPastDeadline,
    EmergencyInsideWindow,
    RetroApproverUnverifiable,
    MissingEmergencyLabelSetting,
    MissingRetroApprovalTimeSetting,
    LabelsUnreadable,
    InvalidStatusOrTargetBranch,
    MissingRequiredFields,
}

impl PrVerdict {
    pub const fn outcome(self) -> Outcome {
        match self {
            Self::Approved | Self::EmergencyRetroApproved => Outcome::Passed,
            Self::CreatorOnlyApproval
            | Self::GroupOnlyApproval
            | Self::Unapproved
            | Self::RejectedByReviewer
            | Self::EmergencyPastDeadline => Outcome::Failed,
            Self::EmergencyInsideWindow
            | Self::RetroApproverUnverifiable
            | Self::MissingEmergencyLabelSetting
            | Self::MissingRetroApprovalTimeSetting
            | Self::LabelsUnreadable
            | Self::InvalidStatusOrTargetBranch
            | Self::MissingRequiredFields => Outcome::InsufficientEvidence,
        }
    }

    pub const fn summary(self) -> &'static str {
        match self {
            Self::Approved => "approved by an independent individual reviewer",
            Self::EmergencyRetroApproved => "emergency change approved after the merge, in time",
            Self::CreatorOnlyApproval => "approved only by its creator",
            Self::GroupOnlyApproval => {
                "only a group container reviewer voted approve; no individual approval"
            }
            Self::Unapproved => "completed without an independent individual approval",
            Self::RejectedByReviewer => "completed despite a reviewer rejection vote (-10)",
            Self::EmergencyPastDeadline => {
                "emergency change passed retrospective-approval deadline without independent approval"
            }
            Self::EmergencyInsideWindow => {
                "emergency change awaiting retrospective approval within deadline (never a pass)"
            }
            Self::RetroApproverUnverifiable => {
                "retrospective approver independence from pull request author cannot be verified from provider IDs"
            }
            Self::MissingEmergencyLabelSetting => "emergency_label setting is not configured",
            Self::MissingRetroApprovalTimeSetting => {
                "retrospective_approval_days setting is not configured"
            }
            Self::LabelsUnreadable => "pull request labels could not be read",
            Self::InvalidStatusOrTargetBranch => {
                "pull request status was not completed or targetRefName did not match the production branch"
            }
            Self::MissingRequiredFields => "required pull request or reviewer fields were missing",
        }
    }

    /// Whether an unapproved emergency PR must be carried forward across incremental collection
    /// runs so it never disappears before being retrospectively approved or failing past deadline.
    pub const fn should_retain_open_emergency(self) -> bool {
        matches!(
            self,
            Self::EmergencyInsideWindow | Self::RetroApproverUnverifiable
        )
    }
}

fn default_true() -> bool {
    true
}

/// Receipt recorded per completed pull request inside `azure_devops_runs.receipt`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureDevopsPrReceipt)]
pub struct PrReceipt {
    pub pull_request_id: i64,
    pub repository_id: String,
    pub repository_name: String,
    #[serde(default)]
    pub status: Option<String>,
    pub target_ref_name: Option<String>,
    pub closed_date: Option<DateTime<Utc>>,
    pub created_by_id: Option<String>,
    pub created_by_unique_name: Option<String>,
    pub closed_by_id: Option<String>,
    pub last_merge_source_commit: Option<String>,
    pub last_merge_commit: Option<String>,
    pub bypass_policy: Option<bool>,
    pub bypass_reason: Option<String>,
    #[serde(default = "default_true")]
    pub reviewers_present: bool,
    pub reviewers: Vec<PrReviewerReceipt>,
    pub labels_read: bool,
    pub labels: Vec<String>,
    pub emergency_label_matched: Option<String>,
    pub retrospective_approval_days: Option<u16>,
    pub retrospective_deadline: Option<DateTime<Utc>>,
    pub retrospective_approval: Option<RetrospectiveApproval>,
    pub verdict: PrVerdict,
    pub outcome: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureDevopsPrReviewerReceipt)]
pub struct PrReviewerReceipt {
    pub id: Option<String>,
    pub unique_name: Option<String>,
    pub vote: Option<i32>,
    pub is_required: Option<bool>,
    pub is_container: Option<bool>,
    pub has_declined: Option<bool>,
    pub voted_for: Vec<String>,
}

/// Compact retrospective approval fields required for deterministic offline replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompactRetroApproval {
    pub approver_member_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_ado_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_resolved_id: Option<String>,
    pub approved_at: DateTime<Utc>,
}

/// Compact representation of an unapproved pull request whose verdict depends on operator
/// `emergency_label`, `retrospective_approval_days`, and `finished_at`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompactUnapprovedPr {
    pub pull_request_id: i64,
    pub closed_date: DateTime<Utc>,
    #[serde(default)]
    pub labels: Vec<String>,
    pub creator_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_unique_name: Option<String>,
    pub has_creator_approval: bool,
    pub has_container_approval: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retrospective_approval: Option<CompactRetroApproval>,
}

/// Compact, bounded judged input persisted inside `CheckResult` so `portable::Bundle::replay_judged`
/// deterministically re-evaluates the repository within `portable::MAX_BYTES` (64 KiB).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedRepoPrs {
    pub repository_id: String,
    pub repository_name: String,
    pub production_branch: Option<String>,
    pub listing_complete: bool,
    pub approved_count: usize,
    pub rejected_count: usize,
    pub invalid_pr_count: usize,
    pub labels_unreadable_count: usize,
    #[serde(default)]
    pub unapproved_prs: Vec<CompactUnapprovedPr>,
    #[serde(default)]
    pub omitted_passed_emergency: usize,
    #[serde(default)]
    pub omitted_failed: usize,
    #[serde(default)]
    pub omitted_insufficient: usize,
}

/// Evaluated repository-level PR approval result plus per-PR receipts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoPrEvaluation {
    pub outcome: Outcome,
    pub passed_count: usize,
    pub failed_count: usize,
    pub insufficient_count: usize,
    pub receipts: Vec<PrReceipt>,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RetroApproverCheck {
    Independent,
    SameAsCreator,
    Unverifiable,
}

/// Verifies retrospective approver independence from the pull request creator using provider IDs.
/// Fails closed to [`RetroApproverCheck::Unverifiable`] whenever independence cannot be proven
/// (missing/malformed provider ID, or incomparable identifier domains such as email when the
/// creator has no `uniqueName` and no resolved GUID is present).
fn classify_retro_approver(
    creator_id: &str,
    creator_unique_name: Option<&str>,
    approver_member_id: &str,
    approver_ado_id: Option<&str>,
    approver_resolved_id: Option<&str>,
) -> RetroApproverCheck {
    let creator_id = creator_id.trim();
    let creator_unique = creator_unique_name.map(str::trim).filter(|s| !s.is_empty());
    let member_id = approver_member_id.trim();
    if (!member_id.is_empty() && member_id.eq_ignore_ascii_case(creator_id))
        || creator_unique.is_some_and(|u| member_id.eq_ignore_ascii_case(u))
    {
        return RetroApproverCheck::SameAsCreator;
    }
    let ado_id = approver_ado_id.map(str::trim).filter(|s| !s.is_empty());
    let resolved_id = approver_resolved_id
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if ado_id.is_none() && resolved_id.is_none() {
        return RetroApproverCheck::Unverifiable;
    }
    for candidate in [ado_id, resolved_id].into_iter().flatten() {
        if candidate.eq_ignore_ascii_case(creator_id)
            || creator_unique.is_some_and(|u| candidate.eq_ignore_ascii_case(u))
        {
            return RetroApproverCheck::SameAsCreator;
        }
    }
    if valid_guid(creator_id) && [ado_id, resolved_id].into_iter().flatten().any(valid_guid) {
        return RetroApproverCheck::Independent;
    }
    if creator_unique.is_some_and(valid_email)
        && [ado_id, resolved_id].into_iter().flatten().any(valid_email)
    {
        return RetroApproverCheck::Independent;
    }
    RetroApproverCheck::Unverifiable
}

fn same_identity(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b.trim())
}

fn reviewer_receipts(reviewers: Option<&[ReviewerVote]>) -> Vec<PrReviewerReceipt> {
    let Some(list) = reviewers else {
        return Vec::new();
    };
    list.iter()
        .map(|r| PrReviewerReceipt {
            id: r.id.clone(),
            unique_name: r.unique_name.clone(),
            vote: r.vote,
            is_required: r.is_required,
            is_container: r.is_container,
            has_declined: r.has_declined,
            voted_for: r.voted_for.clone(),
        })
        .collect()
}

/// Evaluates the emergency/retrospective path for an unapproved PR whose labels were read.
/// Shared by live [`evaluate_pr`] and compact offline replay so they can never diverge.
#[allow(clippy::too_many_arguments)]
fn evaluate_unapproved_path(
    creator_id: &str,
    creator_unique_name: Option<&str>,
    closed_date: DateTime<Utc>,
    labels: &[String],
    has_creator_approval: bool,
    has_container_approval: bool,
    retro: Option<&CompactRetroApproval>,
    emergency_label: Option<&str>,
    retro_days: Option<u16>,
    observed_at: DateTime<Utc>,
) -> (PrVerdict, Option<String>, Option<DateTime<Utc>>) {
    let Some(expected_label) = emergency_label else {
        return (PrVerdict::MissingEmergencyLabelSetting, None, None);
    };
    let matched = labels
        .iter()
        .find(|label| label.eq_ignore_ascii_case(expected_label))
        .cloned();
    let Some(matched_label) = matched else {
        let verdict = if has_container_approval {
            PrVerdict::GroupOnlyApproval
        } else if has_creator_approval {
            PrVerdict::CreatorOnlyApproval
        } else {
            PrVerdict::Unapproved
        };
        return (verdict, None, None);
    };
    let Some(days) = retro_days else {
        return (
            PrVerdict::MissingRetroApprovalTimeSetting,
            Some(matched_label),
            None,
        );
    };
    let Some(deadline) = closed_date.checked_add_signed(Duration::days(i64::from(days))) else {
        return (PrVerdict::MissingRequiredFields, Some(matched_label), None);
    };
    if let Some(retro) = retro {
        // Retrospective approvals must occur on or after merge (`closed_date`) and by `deadline`.
        let timely = retro.approved_at >= closed_date && retro.approved_at <= deadline;
        if timely {
            match classify_retro_approver(
                creator_id,
                creator_unique_name,
                &retro.approver_member_id,
                retro.approver_ado_id.as_deref(),
                retro.approver_resolved_id.as_deref(),
            ) {
                RetroApproverCheck::Independent => {
                    return (
                        PrVerdict::EmergencyRetroApproved,
                        Some(matched_label),
                        Some(deadline),
                    );
                }
                RetroApproverCheck::Unverifiable => {
                    if observed_at <= deadline {
                        return (
                            PrVerdict::RetroApproverUnverifiable,
                            Some(matched_label),
                            Some(deadline),
                        );
                    }
                    // Past deadline with no verified independent approval: fall through to Failed.
                }
                RetroApproverCheck::SameAsCreator => {}
            }
        }
    }
    let verdict = if observed_at <= deadline {
        // Emergency change inside its retrospective-approval window is NEVER a pass.
        PrVerdict::EmergencyInsideWindow
    } else {
        PrVerdict::EmergencyPastDeadline
    };
    (verdict, Some(matched_label), Some(deadline))
}

/// Evaluates one compact unapproved PR during offline replay and receipt cross-checking.
pub(crate) fn evaluate_compact_unapproved(
    pr: &CompactUnapprovedPr,
    settings: &Settings,
    observed_at: DateTime<Utc>,
) -> PrVerdict {
    let emergency_label = settings
        .label(PARAM_EMERGENCY_LABEL.key)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let retro_days = settings.days(PARAM_RETRO_DAYS.key);
    evaluate_unapproved_path(
        &pr.creator_id,
        pr.creator_unique_name.as_deref(),
        pr.closed_date,
        &pr.labels,
        pr.has_creator_approval,
        pr.has_container_approval,
        pr.retrospective_approval.as_ref(),
        emergency_label.as_deref(),
        retro_days,
        observed_at,
    )
    .0
}

/// Evaluates one completed pull request deterministically against `production_branch` and recorded
/// operator `settings` as of `observed_at`.
///
/// Requires `status == "completed"` and normalized `targetRefName == production_branch` per
/// Microsoft Learn `PullRequestStatus`.
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-requests/get-pull-requests?view=azure-devops-rest-7.1
pub(crate) fn evaluate_pr(
    repository_id: &str,
    repository_name: &str,
    production_branch: &str,
    observed: &ObservedPullRequest,
    settings: &Settings,
    observed_at: DateTime<Utc>,
) -> PrReceipt {
    let (receipt, _) = evaluate_pr_with_compact(
        repository_id,
        repository_name,
        production_branch,
        observed,
        settings,
        observed_at,
    );
    receipt
}

fn evaluate_pr_with_compact(
    repository_id: &str,
    repository_name: &str,
    production_branch: &str,
    observed: &ObservedPullRequest,
    settings: &Settings,
    observed_at: DateTime<Utc>,
) -> (PrReceipt, Option<CompactUnapprovedPr>) {
    let pr = &observed.pull_request;
    let emergency_label = settings
        .label(PARAM_EMERGENCY_LABEL.key)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let retro_days = settings.days(PARAM_RETRO_DAYS.key);

    let (labels_read, labels) = match &observed.labels {
        Some(list) => {
            let mut clean: Vec<String> = list
                .iter()
                .map(|l| l.trim().to_owned())
                .filter(|l| !l.is_empty())
                .collect();
            clean.sort();
            clean.dedup();
            (true, clean)
        }
        None => (false, Vec::new()),
    };

    let mut receipt = PrReceipt {
        pull_request_id: pr.pull_request_id,
        repository_id: repository_id.to_owned(),
        repository_name: repository_name.to_owned(),
        status: pr.status.clone(),
        target_ref_name: pr.target_ref_name.clone(),
        closed_date: pr.closed_date,
        created_by_id: pr.created_by.as_ref().map(|c| c.id.clone()),
        created_by_unique_name: pr.created_by.as_ref().and_then(|c| c.unique_name.clone()),
        closed_by_id: pr.closed_by.as_ref().map(|c| c.id.clone()),
        last_merge_source_commit: pr.last_merge_source_commit.clone(),
        last_merge_commit: pr.last_merge_commit.clone(),
        bypass_policy: pr.completion_options.as_ref().and_then(|o| o.bypass_policy),
        bypass_reason: pr
            .completion_options
            .as_ref()
            .and_then(|o| o.bypass_reason.clone()),
        reviewers_present: pr.reviewers.is_some(),
        reviewers: reviewer_receipts(pr.reviewers.as_deref()),
        labels_read,
        labels: labels.clone(),
        emergency_label_matched: None,
        retrospective_approval_days: retro_days,
        retrospective_deadline: None,
        retrospective_approval: observed.retrospective_approval.clone(),
        verdict: PrVerdict::MissingRequiredFields,
        outcome: Outcome::InsufficientEvidence.as_str().to_owned(),
    };

    // Fail closed unless status is explicitly "completed" and targetRefName matches the
    // repository's normalized production branch.
    let status_ok = pr
        .status
        .as_deref()
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("completed"));
    let target_ok = pr
        .target_ref_name
        .as_deref()
        .and_then(normalize_ref_name)
        .as_deref()
        == Some(production_branch);
    if !status_ok || !target_ok {
        receipt.verdict = PrVerdict::InvalidStatusOrTargetBranch;
        receipt.outcome = receipt.verdict.outcome().as_str().to_owned();
        return (receipt, None);
    }

    let (Some(creator), Some(closed_date), Some(reviewers)) =
        (&pr.created_by, pr.closed_date, pr.reviewers.as_deref())
    else {
        return (receipt, None);
    };

    // Validate every reviewer entry: missing id/vote or unknown vote => insufficient evidence.
    let mut has_rejection = false;
    let mut has_independent_individual_approval = false;
    let mut has_creator_approval = false;
    let mut has_container_approval = false;

    for reviewer in reviewers {
        let (Some(reviewer_id), Some(vote)) = (reviewer.id.as_deref(), reviewer.vote) else {
            return (receipt, None);
        };
        if !VALID_VOTES.contains(&vote) {
            return (receipt, None);
        }
        let is_container = reviewer.is_container.unwrap_or(false);
        let has_declined = reviewer.has_declined.unwrap_or(false);
        if vote == VOTE_REJECTED {
            has_rejection = true;
            continue;
        }
        if !has_declined && (vote == VOTE_APPROVED || vote == VOTE_APPROVED_WITH_SUGGESTIONS) {
            let same_unique = match (
                reviewer
                    .unique_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
                creator
                    .unique_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
            ) {
                (Some(rev_u), Some(cr_u)) => rev_u.eq_ignore_ascii_case(cr_u),
                _ => false,
            };
            if is_container {
                has_container_approval = true;
            } else if same_identity(reviewer_id, &creator.id) || same_unique {
                has_creator_approval = true;
            } else {
                has_independent_individual_approval = true;
            }
        }
    }

    // Explicit rejection (-10) on a completed PR is always a failure.
    if has_rejection {
        receipt.verdict = PrVerdict::RejectedByReviewer;
        receipt.outcome = receipt.verdict.outcome().as_str().to_owned();
        return (receipt, None);
    }

    if has_independent_individual_approval {
        receipt.verdict = PrVerdict::Approved;
        receipt.outcome = receipt.verdict.outcome().as_str().to_owned();
        return (receipt, None);
    }

    // No independent individual approval: evaluate the emergency path.
    if !labels_read {
        receipt.verdict = PrVerdict::LabelsUnreadable;
        receipt.outcome = receipt.verdict.outcome().as_str().to_owned();
        return (receipt, None);
    }

    let mut compact_retro =
        observed
            .retrospective_approval
            .as_ref()
            .map(|retro| CompactRetroApproval {
                approver_member_id: retro.approver_member_id.clone(),
                approver_ado_id: retro.approver_ado_id.clone(),
                approver_resolved_id: retro.approver_resolved_id.clone(),
                approved_at: retro.approved_at,
            });

    let judge = |retro: Option<&CompactRetroApproval>| {
        evaluate_unapproved_path(
            &creator.id,
            creator.unique_name.as_deref(),
            closed_date,
            &labels,
            has_creator_approval,
            has_container_approval,
            retro,
            emergency_label.as_deref(),
            retro_days,
            observed_at,
        )
    };
    let (verdict, matched_label, deadline) = judge(compact_retro.as_ref());

    // The resolved ID names an approver recorded by address, so evidence keeps the address only
    // where the verdict rests on it.
    if let Some(retro) = &mut compact_retro
        && retro.approver_resolved_id.is_some()
        && let Some(address) = retro.approver_ado_id.take_if(|id| id.contains('@'))
    {
        if judge(Some(retro)).0 == verdict {
            if let Some(recorded) = &mut receipt.retrospective_approval {
                recorded.approver_ado_id = None;
            }
        } else {
            retro.approver_ado_id = Some(address);
        }
    }

    receipt.emergency_label_matched = matched_label;
    receipt.retrospective_deadline = deadline;
    receipt.verdict = verdict;
    receipt.outcome = receipt.verdict.outcome().as_str().to_owned();

    let compact = CompactUnapprovedPr {
        pull_request_id: pr.pull_request_id,
        closed_date,
        labels,
        creator_id: creator.id.clone(),
        creator_unique_name: creator.unique_name.clone(),
        has_creator_approval,
        has_container_approval,
        retrospective_approval: compact_retro,
    };
    (receipt, Some(compact))
}

/// Evaluates compact [`JudgedRepoPrs`] deterministically using checked count arithmetic.
pub fn evaluate_repo(
    judged: &JudgedRepoPrs,
    settings: &Settings,
    observed_at: DateTime<Utc>,
) -> Option<(Outcome, usize, usize, usize, String)> {
    if judged
        .production_branch
        .as_deref()
        .and_then(normalize_ref_name)
        .is_none()
    {
        return Some((
            Outcome::InsufficientEvidence,
            0,
            0,
            0,
            "production branch is not configured for this repository".to_owned(),
        ));
    }

    let mut passed_count = judged
        .approved_count
        .checked_add(judged.omitted_passed_emergency)?;
    let mut failed_count = judged.rejected_count.checked_add(judged.omitted_failed)?;
    let mut insufficient_count = judged
        .invalid_pr_count
        .checked_add(judged.labels_unreadable_count)?
        .checked_add(judged.omitted_insufficient)?;

    for compact in &judged.unapproved_prs {
        match evaluate_compact_unapproved(compact, settings, observed_at).outcome() {
            Outcome::Passed => passed_count = passed_count.checked_add(1)?,
            Outcome::Failed => failed_count = failed_count.checked_add(1)?,
            Outcome::InsufficientEvidence | Outcome::NotApplicable => {
                insufficient_count = insufficient_count.checked_add(1)?;
            }
        }
    }

    let outcome = if failed_count > 0 {
        Outcome::Failed
    } else if !judged.listing_complete || insufficient_count > 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    let total = passed_count
        .checked_add(failed_count)?
        .checked_add(insufficient_count)?;

    let detail = if !judged.listing_complete && failed_count == 0 {
        format!("pull request listing was incomplete or truncated ({total} pull requests observed)")
    } else {
        format!(
            "{total} completed pull requests checked: {passed_count} passed, {failed_count} failed, {insufficient_count} insufficient evidence"
        )
    };

    Some((
        outcome,
        passed_count,
        failed_count,
        insufficient_count,
        detail,
    ))
}

/// Evaluates observed pull requests into both full [`PrReceipt`]s and compact [`JudgedRepoPrs`].
pub(crate) fn evaluate_observed_repo(
    repository_id: &str,
    repository_name: &str,
    production_branch: Option<String>,
    listing_complete: bool,
    observed_prs: &[ObservedPullRequest],
    settings: &Settings,
    observed_at: DateTime<Utc>,
) -> Option<(JudgedRepoPrs, RepoPrEvaluation)> {
    let normalized_branch = production_branch.as_deref().and_then(normalize_ref_name);
    let Some(branch) = normalized_branch else {
        let judged = JudgedRepoPrs {
            repository_id: repository_id.to_owned(),
            repository_name: repository_name.to_owned(),
            production_branch: None,
            listing_complete,
            approved_count: 0,
            rejected_count: 0,
            invalid_pr_count: 0,
            labels_unreadable_count: 0,
            unapproved_prs: Vec::new(),
            omitted_passed_emergency: 0,
            omitted_failed: 0,
            omitted_insufficient: 0,
        };
        return Some((
            judged,
            RepoPrEvaluation {
                outcome: Outcome::InsufficientEvidence,
                passed_count: 0,
                failed_count: 0,
                insufficient_count: 0,
                receipts: Vec::new(),
                detail: "production branch is not configured for this repository".to_owned(),
            },
        ));
    };

    let mut receipts = Vec::with_capacity(observed_prs.len());
    let mut approved_count: usize = 0;
    let mut rejected_count: usize = 0;
    let mut invalid_pr_count: usize = 0;
    let mut labels_unreadable_count: usize = 0;
    let mut unapproved_prs = Vec::new();

    for observed in observed_prs {
        let (receipt, compact) = evaluate_pr_with_compact(
            repository_id,
            repository_name,
            &branch,
            observed,
            settings,
            observed_at,
        );
        match (receipt.verdict, compact) {
            (PrVerdict::Approved, None) => {
                approved_count = approved_count.checked_add(1)?;
            }
            (PrVerdict::RejectedByReviewer, None) => {
                rejected_count = rejected_count.checked_add(1)?;
            }
            (PrVerdict::InvalidStatusOrTargetBranch | PrVerdict::MissingRequiredFields, None) => {
                invalid_pr_count = invalid_pr_count.checked_add(1)?;
            }
            (PrVerdict::LabelsUnreadable, None) => {
                labels_unreadable_count = labels_unreadable_count.checked_add(1)?;
            }
            (_, Some(compact)) => {
                unapproved_prs.push(compact);
            }
            (_, None) => {
                invalid_pr_count = invalid_pr_count.checked_add(1)?;
            }
        }
        receipts.push(receipt);
    }

    let judged = JudgedRepoPrs {
        repository_id: repository_id.to_owned(),
        repository_name: repository_name.to_owned(),
        production_branch: Some(branch),
        listing_complete,
        approved_count,
        rejected_count,
        invalid_pr_count,
        labels_unreadable_count,
        unapproved_prs,
        omitted_passed_emergency: 0,
        omitted_failed: 0,
        omitted_insufficient: 0,
    };

    let (outcome, passed_count, failed_count, insufficient_count, detail) =
        evaluate_repo(&judged, settings, observed_at)?;

    Some((
        judged,
        RepoPrEvaluation {
            outcome,
            passed_count,
            failed_count,
            insufficient_count,
            receipts,
            detail,
        },
    ))
}

/// Builds a contract [`CheckResult`] for `ado-merged-pr-approved` with recorded settings,
/// compact replayable judged inputs, and observations trimmed to guarantee `portable::fits`
/// (`<= 64 KiB`). Returns the fitted `(CheckResult, RepoPrEvaluation, JudgedRepoPrs)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_result(
    workspace: &str,
    repository_id: &str,
    repository_name: &str,
    production_branch: Option<String>,
    listing_complete: bool,
    observed_prs: &[ObservedPullRequest],
    settings: &Settings,
    coverage: Coverage,
    window_from: Option<DateTime<Utc>>,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> (CheckResult, RepoPrEvaluation, JudgedRepoPrs) {
    let (base_judged, evaluation) = evaluate_observed_repo(
        repository_id,
        repository_name,
        production_branch.clone(),
        listing_complete,
        observed_prs,
        settings,
        finished_at,
    )
    .unwrap_or_else(|| {
        (
            JudgedRepoPrs {
                repository_id: repository_id.to_owned(),
                repository_name: repository_name.to_owned(),
                production_branch,
                listing_complete,
                approved_count: 0,
                rejected_count: 0,
                invalid_pr_count: 0,
                labels_unreadable_count: 0,
                unapproved_prs: Vec::new(),
                omitted_passed_emergency: 0,
                omitted_failed: 0,
                omitted_insufficient: 0,
            },
            RepoPrEvaluation {
                outcome: Outcome::InsufficientEvidence,
                passed_count: 0,
                failed_count: 0,
                insufficient_count: 0,
                receipts: Vec::new(),
                detail: "pull request count overflowed".to_owned(),
            },
        )
    });

    let target = Target {
        id: repository_id.to_owned(),
        name: repository_name.to_owned(),
    };
    let summary_obs = Observation {
        key: "pr-approval-summary".to_owned(),
        label: "Completed pull requests".to_owned(),
        detail: evaluation.detail.clone(),
        source: format!("{SOURCE_NAME}, {repository_name}"),
        observed_at: finished_at,
    };

    let mut blocking_settings: Vec<&'static str> = Vec::new();
    if evaluation.outcome == Outcome::InsufficientEvidence {
        if evaluation
            .receipts
            .iter()
            .any(|r| r.verdict == PrVerdict::MissingEmergencyLabelSetting)
        {
            blocking_settings.push(PARAM_EMERGENCY_LABEL.key);
        }
        if evaluation
            .receipts
            .iter()
            .any(|r| r.verdict == PrVerdict::MissingRetroApprovalTimeSetting)
        {
            blocking_settings.push(PARAM_RETRO_DAYS.key);
        }
    }
    let coverage = if !blocking_settings.is_empty() {
        coverage.and(true, CoverageReason::SettingNotSet)
    } else {
        coverage
    };

    // Prioritize failed and insufficient PRs first so truncation never hides violations.
    let mut ordered: Vec<&PrReceipt> = evaluation.receipts.iter().collect();
    ordered.sort_by_key(|r| {
        let rank = match r.verdict.outcome() {
            Outcome::Failed => 0u8,
            Outcome::InsufficientEvidence => 1u8,
            Outcome::Passed | Outcome::NotApplicable => 2u8,
        };
        (rank, r.pull_request_id)
    });

    let total_named = ordered.len();
    let build_with = |kept_obs: usize, judged: &JudgedRepoPrs| {
        let mut observations = Vec::with_capacity(kept_obs.saturating_add(2));
        observations.push(summary_obs.clone());
        for receipt in ordered.iter().take(kept_obs) {
            let mut detail = format!(
                "PR #{}: {}",
                receipt.pull_request_id,
                receipt.verdict.summary()
            );
            if receipt.verdict == PrVerdict::EmergencyRetroApproved
                && let Some(retro) = &receipt.retrospective_approval
            {
                // An approver recorded by address is named by their Azure DevOps ID: the address
                // stays out of the evidence text.
                let approver = retro
                    .approver_resolved_id
                    .as_deref()
                    .or(retro.approver_ado_id.as_deref())
                    .filter(|id| !id.contains('@'))
                    .unwrap_or("an approver without a resolved ID");
                detail.push_str(&format!(
                    ": approval by {approver}, recorded by member {}",
                    retro.approver_member_id
                ));
            }
            if let Some(ref label) = receipt.emergency_label_matched {
                detail.push_str(&format!(" (emergency label: {label})"));
            }
            if let Some(deadline) = receipt.retrospective_deadline {
                detail.push_str(&format!(" (deadline: {})", deadline.to_rfc3339()));
            }
            if let Some(true) = receipt.bypass_policy {
                detail.push_str(" (policy bypassed)");
            }
            observations.push(Observation {
                key: format!("pr-{}", receipt.pull_request_id),
                label: format!("Pull request #{}", receipt.pull_request_id),
                detail,
                source: format!("{SOURCE_NAME}, {repository_name}"),
                observed_at: finished_at,
            });
        }
        if kept_obs < total_named {
            let omitted = total_named.saturating_sub(kept_obs);
            observations.push(Observation {
                key: "pr-omitted".to_owned(),
                label: "Additional pull requests".to_owned(),
                detail: format!("{omitted} additional pull request(s) omitted to fit export size"),
                source: format!("{SOURCE_NAME}, {repository_name}"),
                observed_at: finished_at,
            });
        }
        let collection = Collection {
            rule: RULE,
            target: target.clone(),
            run: CollectionRun {
                requested_scope: vec![repository_id.to_owned()],
                window_from,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage: coverage.clone(),
        };
        let judged_value = serde_json::to_value(judged).expect("JudgedRepoPrs serializes");
        CheckResult::new(
            collection,
            evaluation.outcome,
            observations,
            format!("{} on {repository_name}.", RULE.title),
        )
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
        .with_judged(judged_value)
    };

    // Phase 1: keep all `unapproved_prs` in `judged` and trim named observations to fit 64 KiB.
    let first_pass = fitting(workspace, total_named, |kept| {
        build_with(kept, &base_judged)
    });
    let (result, final_judged) = if portable::fits(workspace, &first_pass) {
        (first_pass, base_judged)
    } else {
        // Phase 2: trim `unapproved_prs` in `judged` (folding omitted outcomes into exact
        // `omitted_*` counters so replay produces the identical verdict within 64 KiB).
        let unapproved_outcomes: Vec<Outcome> = base_judged
            .unapproved_prs
            .iter()
            .map(|pr| evaluate_compact_unapproved(pr, settings, finished_at).outcome())
            .collect();
        let trim_judged = |kept_unapproved: usize| -> JudgedRepoPrs {
            let mut omitted_passed_emergency = base_judged.omitted_passed_emergency;
            let mut omitted_failed = base_judged.omitted_failed;
            let mut omitted_insufficient = base_judged.omitted_insufficient;
            for outcome in &unapproved_outcomes[kept_unapproved..] {
                match outcome {
                    Outcome::Passed => {
                        omitted_passed_emergency = omitted_passed_emergency.saturating_add(1);
                    }
                    Outcome::Failed => {
                        omitted_failed = omitted_failed.saturating_add(1);
                    }
                    Outcome::InsufficientEvidence | Outcome::NotApplicable => {
                        omitted_insufficient = omitted_insufficient.saturating_add(1);
                    }
                }
            }
            JudgedRepoPrs {
                unapproved_prs: base_judged.unapproved_prs[..kept_unapproved].to_vec(),
                omitted_passed_emergency,
                omitted_failed,
                omitted_insufficient,
                ..base_judged.clone()
            }
        };
        let mut low = 0usize;
        let mut high = base_judged.unapproved_prs.len();
        while high > low {
            let mid = low + (high - low).div_ceil(2);
            let candidate_judged = trim_judged(mid);
            if portable::fits(workspace, &build_with(0, &candidate_judged)) {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        let fitted_judged = trim_judged(low);
        let fitted_result = fitting(workspace, total_named, |kept| {
            build_with(kept, &fitted_judged)
        });
        (fitted_result, fitted_judged)
    };

    let resources = if listing_complete && evaluation.insufficient_count == 0 {
        evaluation
            .receipts
            .iter()
            .filter(|pr| pr.verdict.outcome() == Outcome::Failed)
            .map(|pr| {
                let id = pr.pull_request_id;
                (id > 0).then(|| {
                    super::FailingResource::new(format!("pull-request/{id}"), format!("PR #{id}"))
                })
            })
            .collect()
    } else {
        None
    };
    let result = super::named_failures(workspace, result, resources);
    let settled = settle(&coverage, evaluation.outcome);
    let mut settled_eval = evaluation;
    settled_eval.outcome = settled;
    (result, settled_eval, final_judged)
}

/// Re-evaluates raw evidence carried inside a [`PrReceipt`] (`status`, `target_ref_name`,
/// `created_by`, `closed_date`, `reviewers`, `labels`, `retrospective_approval`) against
/// `production_branch`, `settings`, and `observed_at` to detect any receipt tampering during
/// offline `Receipt::replay()`.
pub(crate) fn verify_pr_receipt(
    receipt: &PrReceipt,
    production_branch: &str,
    settings: &Settings,
    observed_at: DateTime<Utc>,
) -> Result<(), String> {
    if !receipt.labels_read && !receipt.labels.is_empty() {
        return Err(format!(
            "PR #{} receipt carries labels despite labels_read = false",
            receipt.pull_request_id
        ));
    }
    if !receipt.reviewers_present && !receipt.reviewers.is_empty() {
        return Err(format!(
            "PR #{} receipt carries reviewers despite reviewers_present = false",
            receipt.pull_request_id
        ));
    }
    let observed = ObservedPullRequest {
        pull_request: PullRequest {
            pull_request_id: receipt.pull_request_id,
            title: None,
            status: receipt.status.clone(),
            created_by: receipt
                .created_by_id
                .as_ref()
                .map(|id| id.trim().to_owned())
                .filter(|id| !id.is_empty())
                .map(|id| IdentityRef {
                    id,
                    unique_name: receipt.created_by_unique_name.clone(),
                    display_name: None,
                }),
            closed_by: receipt
                .closed_by_id
                .as_ref()
                .map(|id| id.trim().to_owned())
                .filter(|id| !id.is_empty())
                .map(|id| IdentityRef {
                    id,
                    unique_name: None,
                    display_name: None,
                }),
            closed_date: receipt.closed_date,
            target_ref_name: receipt.target_ref_name.clone(),
            last_merge_source_commit: receipt.last_merge_source_commit.clone(),
            last_merge_commit: receipt.last_merge_commit.clone(),
            reviewers: if receipt.reviewers_present {
                Some(
                    receipt
                        .reviewers
                        .iter()
                        .map(|r| ReviewerVote {
                            id: r.id.clone(),
                            unique_name: r.unique_name.clone(),
                            display_name: None,
                            vote: r.vote,
                            is_required: r.is_required,
                            is_container: r.is_container,
                            has_declined: r.has_declined,
                            voted_for: r.voted_for.clone(),
                        })
                        .collect(),
                )
            } else {
                None
            },
            completion_options: None,
        },
        labels: if receipt.labels_read {
            Some(receipt.labels.clone())
        } else {
            None
        },
        retrospective_approval: receipt.retrospective_approval.clone(),
    };
    let replayed = evaluate_pr(
        &receipt.repository_id,
        &receipt.repository_name,
        production_branch,
        &observed,
        settings,
        observed_at,
    );
    if replayed.verdict != receipt.verdict {
        return Err(format!(
            "PR #{} raw evidence re-evaluated to {:?}, disagreeing with recorded verdict {:?}",
            receipt.pull_request_id, replayed.verdict, receipt.verdict
        ));
    }
    if replayed.outcome != receipt.outcome {
        return Err(format!(
            "PR #{} raw evidence outcome '{}' disagrees with recorded '{}'",
            receipt.pull_request_id, replayed.outcome, receipt.outcome
        ));
    }
    if replayed.emergency_label_matched != receipt.emergency_label_matched
        || replayed.retrospective_approval_days != receipt.retrospective_approval_days
        || replayed.retrospective_deadline != receipt.retrospective_deadline
    {
        return Err(format!(
            "PR #{} emergency metadata disagrees with re-evaluated raw evidence",
            receipt.pull_request_id
        ));
    }
    Ok(())
}

/// Offline replay judge registered in `rules::JUDGES` for `portable::Bundle::replay_judged`.
pub fn replay_judge(input: &Judged<'_>) -> Option<Outcome> {
    if !input.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let judged: JudgedRepoPrs = serde_json::from_value(input.judged.clone()).ok()?;
    evaluate_repo(&judged, &input.settings, input.finished_at).map(|(outcome, ..)| outcome)
}

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: replay_judge,
};
