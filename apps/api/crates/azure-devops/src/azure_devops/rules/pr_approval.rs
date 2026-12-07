//! `ado-merged-pr-approved`: every completed pull request into the repository's production branch
//! was approved by someone other than its creator, or is an emergency change with a retrospective
//! approval recorded in Open Compliance within the operator's retrospective-approval time.
//!
//! All evaluation is pure and replays deterministically offline from recorded receipt / judged
//! JSON inputs using checked arithmetic.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{COLLECTOR_VERSION, SOURCE_NAME, fitting, normalize_ref_name, valid_short_text};
use crate::{
    azure_devops::{
        client::{IdentityRef, PullRequest, ReviewerVote},
        constants::{
            SCOPE_CODE, VALID_VOTES, VOTE_APPROVED, VOTE_APPROVED_WITH_SUGGESTIONS, VOTE_REJECTED,
        },
    },
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, Observation, Outcome, Provider,
        RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{Judge, Judged},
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
    how_to_fix: "Add a blocking 'Minimum approval count' branch policy with creator votes excluded on the production branch. For a labelled emergency change, record a retrospective approval by someone other than the pull request author in Open Compliance within the configured window.",
    versions: &[RuleVersion {
        version: RULE.version,
        checks: "Completed pull requests targeting the repository's production branch in the collection window: creator, every reviewer entry (vote, isRequired, isContainer, hasDeclined, votedFor), bypassPolicy/bypassReason where returned, pull request labels for unapproved pull requests, and retrospective approvals recorded in Open Compliance.",
        passes_when: "Every completed pull request has an individual (non-container) approval (vote 10 or 5) from someone other than createdBy and no rejection (-10), or is a labelled emergency change with a retrospective approval by someone other than its author recorded in Open Compliance within the configured days.",
        fails_when: "A completed pull request has no qualifying approval and no matching emergency label (including creator-only or group-only approval), was completed despite a rejection vote (-10), or is a labelled emergency change whose retrospective-approval deadline passed without a valid independent retrospective approval.",
        insufficient_when: "The production branch is not configured, pull requests, reviewers or labels could not be read or the listing was truncated, required pull request fields are missing, an unapproved pull request requires the unset emergency label or retrospective-approval days setting, or a labelled emergency change is still inside its retrospective-approval window with no retrospective approval yet.",
    }],
};

/// Retrospective approval recorded in Open Compliance for one emergency pull request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureDevopsRetrospectiveApproval)]
pub struct RetrospectiveApproval {
    pub approver_member_id: String,
    pub approver_ado_id: Option<String>,
    pub approved_at: DateTime<Utc>,
    pub reason: String,
}

/// Complete observed input for one pull request, ready for pure evaluation and offline replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservedPullRequest {
    pub pull_request: PullRequest,
    /// `Some(labels)` when labels were read completely (or not needed because PR had an approval);
    /// `None` when labels could not be read.
    pub labels: Option<Vec<String>>,
    /// Retrospective approval recorded in Open Compliance for this `(repository_id, pr_id)`.
    pub retrospective_approval: Option<RetrospectiveApproval>,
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
    MissingEmergencyLabelSetting,
    MissingRetroApprovalTimeSetting,
    LabelsUnreadable,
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
            | Self::MissingEmergencyLabelSetting
            | Self::MissingRetroApprovalTimeSetting
            | Self::LabelsUnreadable
            | Self::MissingRequiredFields => Outcome::InsufficientEvidence,
        }
    }

    pub const fn summary(self) -> &'static str {
        match self {
            Self::Approved => "approved by an independent individual reviewer",
            Self::EmergencyRetroApproved => {
                "emergency change with valid retrospective approval in time"
            }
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
            Self::MissingEmergencyLabelSetting => {
                "emergency change label setting is not configured"
            }
            Self::MissingRetroApprovalTimeSetting => {
                "retrospective approval days setting is not configured"
            }
            Self::LabelsUnreadable => "pull request labels could not be read",
            Self::MissingRequiredFields => "required pull request or reviewer fields were missing",
        }
    }
}

/// Receipt recorded per completed pull request. Replays offline deterministically.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureDevopsPrReceipt)]
pub struct PrReceipt {
    pub pull_request_id: i64,
    pub repository_id: String,
    pub repository_name: String,
    pub target_ref_name: Option<String>,
    pub closed_date: Option<DateTime<Utc>>,
    pub created_by_id: Option<String>,
    pub created_by_unique_name: Option<String>,
    pub closed_by_id: Option<String>,
    pub last_merge_source_commit: Option<String>,
    pub last_merge_commit: Option<String>,
    pub bypass_policy: Option<bool>,
    pub bypass_reason: Option<String>,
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

/// Complete judged input persisted inside `CheckResult` so `portable::Bundle::replay_judged`
/// deterministically re-evaluates every pull request with the recorded settings and run time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedRepoPrs {
    pub repository_id: String,
    pub repository_name: String,
    pub production_branch: Option<String>,
    pub listing_complete: bool,
    pub prs: Vec<ObservedPullRequest>,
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

/// Checks whether a retrospective approval's recorded identity matches the PR creator.
fn retro_approver_is_creator(creator: &IdentityRef, retro: &RetrospectiveApproval) -> bool {
    let creator_id = creator.id.trim().to_ascii_lowercase();
    let creator_unique = creator
        .unique_name
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    if let Some(ado_id) = retro
        .approver_ado_id
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        if ado_id == creator_id {
            return true;
        }
        if creator_unique.as_deref() == Some(ado_id.as_str()) {
            return true;
        }
    }

    let member_id = retro.approver_member_id.trim().to_ascii_lowercase();
    if member_id == creator_id || creator_unique.as_deref() == Some(member_id.as_str()) {
        return true;
    }

    false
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

/// Evaluates one completed pull request deterministically against recorded operator `settings`
/// as of `observed_at`.
pub fn evaluate_pr(
    repository_id: &str,
    repository_name: &str,
    observed: &ObservedPullRequest,
    settings: &Settings,
    observed_at: DateTime<Utc>,
) -> PrReceipt {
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

    let (Some(creator), Some(closed_date), Some(reviewers)) =
        (&pr.created_by, pr.closed_date, pr.reviewers.as_deref())
    else {
        return receipt;
    };

    // Validate every reviewer entry: missing id/vote or unknown vote => insufficient evidence.
    let mut has_rejection = false;
    let mut has_independent_individual_approval = false;
    let mut has_creator_approval = false;
    let mut has_container_approval = false;

    for reviewer in reviewers {
        let (Some(reviewer_id), Some(vote)) = (reviewer.id.as_deref(), reviewer.vote) else {
            return receipt;
        };
        if !VALID_VOTES.contains(&vote) {
            return receipt;
        }
        let is_container = reviewer.is_container.unwrap_or(false);
        let has_declined = reviewer.has_declined.unwrap_or(false);
        if vote == VOTE_REJECTED {
            has_rejection = true;
            continue;
        }
        if !has_declined && (vote == VOTE_APPROVED || vote == VOTE_APPROVED_WITH_SUGGESTIONS) {
            if is_container {
                has_container_approval = true;
            } else if same_identity(reviewer_id, &creator.id) {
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
        return receipt;
    }

    if has_independent_individual_approval {
        receipt.verdict = PrVerdict::Approved;
        receipt.outcome = receipt.verdict.outcome().as_str().to_owned();
        return receipt;
    }

    // No independent individual approval: evaluate the emergency path.
    if !labels_read {
        receipt.verdict = PrVerdict::LabelsUnreadable;
        receipt.outcome = receipt.verdict.outcome().as_str().to_owned();
        return receipt;
    }

    let Some(expected_label) = emergency_label else {
        receipt.verdict = PrVerdict::MissingEmergencyLabelSetting;
        receipt.outcome = receipt.verdict.outcome().as_str().to_owned();
        return receipt;
    };

    let matched = labels
        .iter()
        .find(|label| label.eq_ignore_ascii_case(&expected_label))
        .cloned();

    let Some(matched_label) = matched else {
        receipt.verdict = if has_container_approval {
            PrVerdict::GroupOnlyApproval
        } else if has_creator_approval {
            PrVerdict::CreatorOnlyApproval
        } else {
            PrVerdict::Unapproved
        };
        receipt.outcome = receipt.verdict.outcome().as_str().to_owned();
        return receipt;
    };

    receipt.emergency_label_matched = Some(matched_label);

    let Some(days) = retro_days else {
        receipt.verdict = PrVerdict::MissingRetroApprovalTimeSetting;
        receipt.outcome = receipt.verdict.outcome().as_str().to_owned();
        return receipt;
    };

    let Some(deadline) = closed_date.checked_add_signed(Duration::days(i64::from(days))) else {
        receipt.verdict = PrVerdict::MissingRequiredFields;
        receipt.outcome = receipt.verdict.outcome().as_str().to_owned();
        return receipt;
    };
    receipt.retrospective_deadline = Some(deadline);

    let valid_retro = observed
        .retrospective_approval
        .as_ref()
        .is_some_and(|retro| {
            !retro_approver_is_creator(creator, retro) && retro.approved_at <= deadline
        });

    receipt.verdict = if valid_retro {
        PrVerdict::EmergencyRetroApproved
    } else if observed_at <= deadline {
        // Emergency change inside its retrospective-approval window is NEVER a pass.
        PrVerdict::EmergencyInsideWindow
    } else {
        PrVerdict::EmergencyPastDeadline
    };
    receipt.outcome = receipt.verdict.outcome().as_str().to_owned();
    receipt
}

/// Evaluates every completed pull request for a repository, using checked count arithmetic.
pub fn evaluate_repo(
    judged: &JudgedRepoPrs,
    settings: &Settings,
    observed_at: DateTime<Utc>,
) -> Option<RepoPrEvaluation> {
    if judged
        .production_branch
        .as_deref()
        .map(normalize_ref_name)
        .is_none()
    {
        return Some(RepoPrEvaluation {
            outcome: Outcome::InsufficientEvidence,
            passed_count: 0,
            failed_count: 0,
            insufficient_count: 0,
            receipts: Vec::new(),
            detail: "production branch is not configured for this repository".to_owned(),
        });
    }

    let mut receipts = Vec::with_capacity(judged.prs.len());
    let mut passed_count: usize = 0;
    let mut failed_count: usize = 0;
    let mut insufficient_count: usize = 0;

    for observed in &judged.prs {
        let pr_receipt = evaluate_pr(
            &judged.repository_id,
            &judged.repository_name,
            observed,
            settings,
            observed_at,
        );
        match pr_receipt.verdict.outcome() {
            Outcome::Passed => passed_count = passed_count.checked_add(1)?,
            Outcome::Failed => failed_count = failed_count.checked_add(1)?,
            Outcome::InsufficientEvidence | Outcome::NotApplicable => {
                insufficient_count = insufficient_count.checked_add(1)?;
            }
        }
        receipts.push(pr_receipt);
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

    Some(RepoPrEvaluation {
        outcome,
        passed_count,
        failed_count,
        insufficient_count,
        receipts,
        detail,
    })
}

/// Builds a contract [`CheckResult`] for `ado-merged-pr-approved` with recorded settings,
/// replayable judged inputs, and bounded observations fitting within `portable::verify`.
#[allow(clippy::too_many_arguments)]
pub fn check_result(
    workspace: &str,
    judged: &JudgedRepoPrs,
    settings: &Settings,
    coverage: Coverage,
    window_from: Option<DateTime<Utc>>,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> (CheckResult, RepoPrEvaluation) {
    let evaluation = evaluate_repo(judged, settings, finished_at).unwrap_or(RepoPrEvaluation {
        outcome: Outcome::InsufficientEvidence,
        passed_count: 0,
        failed_count: 0,
        insufficient_count: 0,
        receipts: Vec::new(),
        detail: "pull request count overflowed".to_owned(),
    });
    let judged_value = serde_json::to_value(judged).expect("JudgedRepoPrs serializes");
    let target = Target {
        id: judged.repository_id.clone(),
        name: judged.repository_name.clone(),
    };
    let summary_obs = Observation {
        key: "pr-approval-summary".to_owned(),
        label: "Completed pull requests".to_owned(),
        detail: evaluation.detail.clone(),
        source: format!("{SOURCE_NAME}, {}", judged.repository_name),
        observed_at: finished_at,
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
    let result = fitting(workspace, total_named, |kept| {
        let mut observations = Vec::with_capacity(kept.saturating_add(2));
        observations.push(summary_obs.clone());
        for receipt in ordered.iter().take(kept) {
            let mut detail = format!(
                "PR #{}: {}",
                receipt.pull_request_id,
                receipt.verdict.summary()
            );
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
                source: format!("{SOURCE_NAME}, {}", judged.repository_name),
                observed_at: finished_at,
            });
        }
        if kept < total_named {
            let omitted = total_named.saturating_sub(kept);
            observations.push(Observation {
                key: "pr-omitted".to_owned(),
                label: "Additional pull requests".to_owned(),
                detail: format!("{omitted} additional pull request(s) omitted to fit export size"),
                source: format!("{SOURCE_NAME}, {}", judged.repository_name),
                observed_at: finished_at,
            });
        }
        let collection = Collection {
            rule: RULE,
            target: target.clone(),
            run: CollectionRun {
                requested_scope: vec![judged.repository_id.clone()],
                window_from,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage: coverage.clone(),
        };
        CheckResult::new(
            collection,
            evaluation.outcome,
            observations,
            format!("{} on {}.", RULE.title, judged.repository_name),
        )
        .with_settings(settings.clone())
        .with_judged(judged_value.clone())
    });

    let settled = settle(&coverage, evaluation.outcome);
    let mut settled_eval = evaluation;
    settled_eval.outcome = settled;
    (result, settled_eval)
}

/// Offline replay judge registered in `rules::JUDGES` for `portable::Bundle::replay_judged`.
pub fn replay_judge(input: &Judged<'_>) -> Option<Outcome> {
    if !input.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let judged: JudgedRepoPrs = serde_json::from_value(input.judged.clone()).ok()?;
    evaluate_repo(&judged, &input.settings, input.finished_at).map(|eval| eval.outcome)
}

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: replay_judge,
};
