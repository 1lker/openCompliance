//! The four GitLab connector rules (IAN-68), their catalog entries, operator parameters,
//! deterministic offline replay judges, and token expiry health warning calculation.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::client::{
    GitLabActor, GitLabApprovalRule, GitLabProjectApprovals, GitLabProtectedBranch, Listing,
    REQUIRED_SCOPE, SourceError,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Observation, Outcome,
        Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        health::{HealthChange, HealthState},
        portable::{Judge, Judged},
    },
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
};

const COLLECTOR_VERSION: &str = "gitlab-connector@1";
const MR_SOURCE: &str = "GitLab REST API v4 merge_requests, approvals and commits";
const APPROVAL_RULES_SOURCE: &str = "GitLab REST API v4 approval_rules and protected_branches";
const PROJECT_APPROVALS_SOURCE: &str = "GitLab REST API v4 project approvals";

/// Exact message required on GitLab Free / CE when approval rules or project approval settings
/// are unavailable on the instance plan.
pub const PLAN_UNAVAILABLE_DETAIL: &str = "approval rules not available on this plan";

pub const MERGED_MR_APPROVED: RuleIdentity = RuleIdentity {
    id: "gitlab-merged-mr-approved",
    version: "gitlab-merged-mr-approved@1",
    provider: Provider::Gitlab,
    permissions: &[REQUIRED_SCOPE],
    check_prefix: "gitlab-merged-mr-approved",
    record_addressed: true,
    title: "GitLab merged merge requests approved",
    statement: "Every merge request merged to the production branch in the collection window must be approved by someone other than its author on the merged head commit, or follow the recorded emergency retrospective-approval path.",
};

pub const APPROVAL_RULE_ON_PRODUCTION_BRANCH: RuleIdentity = RuleIdentity {
    id: "gitlab-approval-rule-on-production-branch",
    version: "gitlab-approval-rule-on-production-branch@1",
    provider: Provider::Gitlab,
    permissions: &[REQUIRED_SCOPE],
    check_prefix: "gitlab-approval-rule",
    record_addressed: true,
    title: "GitLab approval rule on production branch",
    statement: "The production branch must have at least one GitLab approval rule requiring independent approval before merging.",
};

pub const AUTHOR_AND_COMMITTERS_CANNOT_APPROVE: RuleIdentity = RuleIdentity {
    id: "gitlab-author-and-committers-cannot-approve",
    version: "gitlab-author-and-committers-cannot-approve@1",
    provider: Provider::Gitlab,
    permissions: &[REQUIRED_SCOPE],
    check_prefix: "gitlab-author-committer",
    record_addressed: true,
    title: "GitLab authors and committers cannot approve",
    statement: "Project merge request approval settings must prevent both merge request authors and committers from approving their own changes.",
};

pub const APPROVALS_RESET_ON_PUSH: RuleIdentity = RuleIdentity {
    id: "gitlab-approvals-reset-on-push",
    version: "gitlab-approvals-reset-on-push@1",
    provider: Provider::Gitlab,
    permissions: &[REQUIRED_SCOPE],
    check_prefix: "gitlab-reset-on-push",
    record_addressed: true,
    title: "GitLab approvals reset on new push",
    statement: "Project merge request approval settings must reset all approvals whenever new commits are pushed to the source branch.",
};

pub const RULES: [RuleIdentity; 4] = [
    MERGED_MR_APPROVED,
    APPROVAL_RULE_ON_PRODUCTION_BRANCH,
    AUTHOR_AND_COMMITTERS_CANNOT_APPROVE,
    APPROVALS_RESET_ON_PUSH,
];

pub const CATALOG: [CatalogRule; 4] = [
    CatalogRule {
        rule: MERGED_MR_APPROVED,
        resource_scope: "Every selected GitLab project's production branch in each scheduled collection window.",
        how_to_fix: "Require at least one independent approval on the final head commit before merging to the production branch, enable resetting approvals on push, and record independent retrospective approval in Open Compliance within the configured window for emergency changes.",
        versions: &[RuleVersion {
            version: MERGED_MR_APPROVED.version,
            checks: "Every merge request merged to the production branch during the window: author, approvers and approval times, commits and commit dates, merged head SHA, merge user, labels, and recorded retrospective approvals for emergency changes.",
            passes_when: "Every merged merge request has at least one active independent approval on the merged head commit with no bypassed required approvals, or is an emergency change with independent retrospective approval recorded within the configured window.",
            fails_when: "A merged merge request has only self-approval, stale approval from before a later push or older commit, dismissed or reset approvals, bypassed required approvals, or an emergency change past its retrospective-approval deadline without independent retrospective approval.",
            insufficient_when: "The project is unreachable, the merge request, approvals or commits listing is incomplete or failed, an emergency change is still inside its retrospective-approval window without retrospective approval, or a needed emergency setting is unset.",
        }],
    },
    CatalogRule {
        rule: APPROVAL_RULE_ON_PRODUCTION_BRANCH,
        resource_scope: "Every selected GitLab project's production branch.",
        how_to_fix: "Create an approval rule of type any_approver or regular applying to the protected production branch with approvals_required of at least 1 (or the operator minimum). On GitLab Free, upgrade to Premium or Ultimate for project approval rules.",
        versions: &[RuleVersion {
            version: APPROVAL_RULE_ON_PRODUCTION_BRANCH.version,
            checks: "Project approval rules and protected branches for the production branch, checking whether an any_approver or regular rule applies with required approvals meeting the minimum.",
            passes_when: "At least one any_approver or regular approval rule applies to the production branch and requires at least 1 approval (and matches the operator minimum if set).",
            fails_when: "No qualifying approval rule applies to the production branch, or its approvals_required is 0 or outside the operator setting.",
            insufficient_when: "The project is on GitLab Free (approval rules not available on this plan), the project is unreachable, or approval rules or protected branches could not be read in full.",
        }],
    },
    CatalogRule {
        rule: AUTHOR_AND_COMMITTERS_CANNOT_APPROVE,
        resource_scope: "Every selected GitLab project.",
        how_to_fix: "Turn off 'Allow authors to approve' (merge_requests_author_approval = false) and turn on 'Prevent approvals by users who add commits' (merge_requests_disable_committers_approval = true) in project merge request approval settings.",
        versions: &[RuleVersion {
            version: AUTHOR_AND_COMMITTERS_CANNOT_APPROVE.version,
            checks: "Project merge request approval settings merge_requests_author_approval and merge_requests_disable_committers_approval.",
            passes_when: "merge_requests_author_approval is false and merge_requests_disable_committers_approval is true.",
            fails_when: "Authors are allowed to approve their own merge requests or committers are allowed to approve merge requests they added commits to.",
            insufficient_when: "The project is on GitLab Free (approval rules not available on this plan), the project is unreachable, or project approval settings could not be read.",
        }],
    },
    CatalogRule {
        rule: APPROVALS_RESET_ON_PUSH,
        resource_scope: "Every selected GitLab project.",
        how_to_fix: "Turn on 'Remove all approvals when commits are added to the source branch' (reset_approvals_on_push = true) in project merge request approval settings.",
        versions: &[RuleVersion {
            version: APPROVALS_RESET_ON_PUSH.version,
            checks: "Project merge request approval setting reset_approvals_on_push (and selective_code_owner_removals for context).",
            passes_when: "reset_approvals_on_push is true.",
            fails_when: "reset_approvals_on_push is false (including when only selective_code_owner_removals is enabled).",
            insufficient_when: "The project is on GitLab Free (approval rules not available on this plan), the project is unreachable, or project approval settings could not be read.",
        }],
    },
];

/// GitLab merge request label marking an emergency change eligible for retrospective approval.
/// Organisation-specific, so it starts unset (no invented default).
pub const EMERGENCY_LABEL: Parameter = Parameter {
    key: "emergency_label",
    label: "Emergency change label",
    description: "GitLab merge request label marking an emergency change eligible for retrospective approval.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "emergency",
    ignore_case: false,
};

/// Whole days after merge in which an emergency merge request must receive independent
/// retrospective approval. No published source states a universal value, so it starts unset.
pub const RETROSPECTIVE_APPROVAL_DAYS: Parameter = Parameter {
    key: "retrospective_approval_days",
    label: "Retrospective approval window",
    description: "Whole days after merge in which an emergency merge request must receive independent retrospective approval.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Optional operator range for required approvals on the production branch; unset defaults to at
/// least 1 independent approval.
pub const REQUIRED_APPROVALS_RANGE: Parameter = Parameter {
    key: "required_approvals",
    label: "Required approvals",
    description: "Minimum and maximum required approvals on the production branch; leave unset to require at least 1 approval.",
    kind: Kind::Range,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const MERGED_MR_PARAMETERS: [Parameter; 2] = [EMERGENCY_LABEL, RETROSPECTIVE_APPROVAL_DAYS];
pub const APPROVAL_RULE_PARAMETERS: [Parameter; 1] = [REQUIRED_APPROVALS_RANGE];

pub const PARAMETERS: [RuleParameters; 2] = [
    RuleParameters {
        rule_id: MERGED_MR_APPROVED.id,
        parameters: &MERGED_MR_PARAMETERS,
    },
    RuleParameters {
        rule_id: APPROVAL_RULE_ON_PRODUCTION_BRANCH.id,
        parameters: &APPROVAL_RULE_PARAMETERS,
    },
];

pub const JUDGES: [Judge; 4] = [
    Judge {
        rule_id: MERGED_MR_APPROVED.id,
        rule_version: MERGED_MR_APPROVED.version,
        judge: judge_merged_mr_approved,
    },
    Judge {
        rule_id: APPROVAL_RULE_ON_PRODUCTION_BRANCH.id,
        rule_version: APPROVAL_RULE_ON_PRODUCTION_BRANCH.version,
        judge: judge_approval_rule_on_production_branch,
    },
    Judge {
        rule_id: AUTHOR_AND_COMMITTERS_CANNOT_APPROVE.id,
        rule_version: AUTHOR_AND_COMMITTERS_CANNOT_APPROVE.version,
        judge: judge_author_and_committers_cannot_approve,
    },
    Judge {
        rule_id: APPROVALS_RESET_ON_PUSH.id,
        rule_version: APPROVALS_RESET_ON_PUSH.version,
        judge: judge_approvals_reset_on_push,
    },
];

pub fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::Authentication
        | SourceError::ScopeDenied
        | SourceError::ProjectUnreachable => CoverageReason::MissingPermission,
        SourceError::PlanUnavailable => CoverageReason::OutOfLicence,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Unavailable | SourceError::InvalidResponse => {
            CoverageReason::SourceUnavailable
        }
    }
}

/// Connection health derived from a GitLab collection error. Separate from every check outcome.
pub fn health_change(error: Option<SourceError>, observed_any: bool) -> HealthChange {
    match error {
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
        Some(SourceError::Authentication) if !observed_any => HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        },
        Some(err) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(coverage_reason(err)),
        },
    }
}

/// Health warning surfaced when the GitLab access token approaches or passes expiry.
/// Never alters any check result or outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitlabTokenExpiryWarning)]
pub struct TokenExpiryWarning {
    pub expires_at: DateTime<Utc>,
    pub days_remaining: i64,
    pub warning_threshold_days: i32,
    pub message: String,
}

/// Computes the token expiry health warning without touching any check outcome.
/// Returns `None` when `expires_at` or `warning_threshold_days` is unset, or when expiry lies
/// strictly beyond the configured warning window.
pub fn token_expiry_warning(
    expires_at: Option<DateTime<Utc>>,
    warning_threshold_days: Option<i32>,
    now: DateTime<Utc>,
) -> Option<TokenExpiryWarning> {
    let expires_at = expires_at?;
    let threshold = warning_threshold_days.filter(|days| *days >= 0)?;
    let threshold_duration = Duration::try_days(i64::from(threshold))?;
    let remaining = expires_at.signed_duration_since(now);
    if remaining > threshold_duration {
        return None;
    }
    let days_remaining = remaining.num_days();
    let message = if remaining <= Duration::zero() {
        format!(
            "GitLab access token expired on {}",
            expires_at.format("%Y-%m-%d")
        )
    } else if days_remaining == 0 {
        format!(
            "GitLab access token expires in less than 1 day ({}) — rotate before expiry",
            expires_at.format("%Y-%m-%d")
        )
    } else {
        format!(
            "GitLab access token expires in {days_remaining} day(s) on {} (warning threshold: {threshold} day(s))",
            expires_at.format("%Y-%m-%d")
        )
    };
    Some(TokenExpiryWarning {
        expires_at,
        days_remaining,
        warning_threshold_days: threshold,
        message,
    })
}

/// Matches a GitLab protected branch pattern (supporting `*` wildcards) against `branch`.
pub fn branch_pattern_matches(pattern: &str, branch: &str) -> bool {
    let pat = pattern.as_bytes();
    let text = branch.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;

    while ti < text.len() {
        if pi < pat.len() && pat[pi] == text[ti] {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(star) = star_idx {
            pi = star + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

/// One approver recorded on a GitLab merge request receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GitlabMrApprovalReceipt)]
pub struct MrApprovalReceipt {
    pub user: GitLabActor,
    #[schema(required = true)]
    pub approved_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub approved_commit_sha: Option<String>,
    pub dismissed_or_reset: bool,
}

/// Retrospective approval recorded in Open Compliance for an emergency-labeled merge request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GitlabRetrospectiveApprovalReceipt)]
pub struct RetrospectiveApprovalReceipt {
    pub approver_member_id: String,
    #[schema(required = true)]
    pub approver_gitlab_username: Option<String>,
    #[schema(required = true)]
    pub approver_email: Option<String>,
    pub approved_at: DateTime<Utc>,
    pub reason: String,
}

/// Complete offline-replayable receipt for one merged GitLab merge request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GitlabMrReceipt)]
pub struct MrReceipt {
    pub project_id: i64,
    pub mr_iid: i64,
    pub target_branch: String,
    pub author: GitLabActor,
    #[schema(required = true)]
    pub merge_user: Option<GitLabActor>,
    pub head_sha: String,
    #[schema(required = true)]
    pub merge_commit_sha: Option<String>,
    pub merged_at: DateTime<Utc>,
    #[schema(required = true)]
    pub newest_commit_sha: Option<String>,
    #[schema(required = true)]
    pub newest_commit_at: Option<DateTime<Utc>>,
    pub labels: Vec<String>,
    #[schema(required = true)]
    pub approvals_required: Option<u32>,
    #[schema(required = true)]
    pub approvals_left: Option<u32>,
    pub approvers: Vec<MrApprovalReceipt>,
    #[schema(required = true)]
    pub approval_rules_overwritten: Option<bool>,
    #[schema(required = true)]
    pub approvals_error: Option<SourceError>,
    #[schema(required = true)]
    pub commits_error: Option<SourceError>,
    pub observed_at: DateTime<Utc>,
    #[schema(required = true)]
    pub retrospective_approval: Option<RetrospectiveApprovalReceipt>,
}

/// Input reading for `gitlab-merged-mr-approved` over one project window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergedMrWindowReading {
    pub project_id: i64,
    pub project_path: String,
    pub production_branch: String,
    pub window_from: DateTime<Utc>,
    pub window_until: DateTime<Utc>,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub project_error: Option<SourceError>,
    pub listing_error: Option<SourceError>,
    pub project_reset_approvals_on_push: Option<bool>,
    pub project_disable_committers_approval: Option<bool>,
    pub merge_requests: Vec<MrReceipt>,
}

/// Recorded inputs stored inside `CheckResult::judged` for offline deterministic replay of
/// `gitlab-merged-mr-approved`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MergedMrJudged {
    pub project_id: i64,
    pub production_branch: String,
    pub window_from: DateTime<Utc>,
    pub window_until: DateTime<Utc>,
    pub project_error: Option<SourceError>,
    pub listing_error: Option<SourceError>,
    pub project_reset_approvals_on_push: Option<bool>,
    pub project_disable_committers_approval: Option<bool>,
    pub total_merge_requests: u32,
    pub merge_requests: Vec<MrReceipt>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EmergencyParams {
    emergency_label: Option<String>,
    retrospective_approval_days: Option<u16>,
}

impl EmergencyParams {
    fn from_settings(settings: &Settings) -> Self {
        let emergency_label = settings
            .label(EMERGENCY_LABEL.key)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        let retrospective_approval_days = settings.days(RETROSPECTIVE_APPROVAL_DAYS.key);
        Self {
            emergency_label,
            retrospective_approval_days,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MrVerdict {
    Passed(String),
    Failed(String),
    Insufficient(String),
}

fn is_self_approver(author: &GitLabActor, approver: &GitLabActor) -> bool {
    approver.id == author.id || approver.username.eq_ignore_ascii_case(&author.username)
}

fn is_self_retro_approver(author: &GitLabActor, retro: &RetrospectiveApprovalReceipt) -> bool {
    retro
        .approver_gitlab_username
        .as_deref()
        .is_some_and(|name| name.trim().eq_ignore_ascii_case(&author.username))
        || retro
            .approver_member_id
            .trim()
            .eq_ignore_ascii_case(&author.username)
        || retro
            .approver_email
            .as_deref()
            .is_some_and(|email| email.trim().eq_ignore_ascii_case(&author.username))
}

fn evaluate_single_mr(
    mr: &MrReceipt,
    project_reset_approvals_on_push: Option<bool>,
    params: &EmergencyParams,
    observed_at: DateTime<Utc>,
) -> Option<MrVerdict> {
    if let Some(error) = mr.approvals_error {
        return Some(MrVerdict::Insufficient(format!(
            "MR !{}: approvals could not be read ({error})",
            mr.mr_iid
        )));
    }
    if let Some(error) = mr.commits_error {
        return Some(MrVerdict::Insufficient(format!(
            "MR !{}: commits could not be read ({error})",
            mr.mr_iid
        )));
    }

    let mut valid_independent: u32 = 0;
    let mut saw_self = false;
    let mut saw_stale = false;
    let mut saw_dismissed = false;
    let mut saw_unverifiable_head = false;
    let mut valid_names: Vec<&str> = Vec::new();

    for entry in &mr.approvers {
        if entry.dismissed_or_reset {
            saw_dismissed = true;
            continue;
        }
        if is_self_approver(&mr.author, &entry.user) {
            saw_self = true;
            continue;
        }
        let head_status = match (
            entry.approved_commit_sha.as_deref(),
            entry.approved_at,
            mr.newest_commit_at,
            project_reset_approvals_on_push,
        ) {
            (Some(approved_sha), approved_at, newest_at, _) => {
                if approved_sha != mr.head_sha {
                    HeadCheck::Stale
                } else if let (Some(app), Some(commit)) = (approved_at, newest_at)
                    && app < commit
                {
                    HeadCheck::Stale
                } else {
                    HeadCheck::Valid
                }
            }
            (None, Some(approved_at), Some(newest_at), _) => {
                if approved_at < newest_at {
                    HeadCheck::Stale
                } else {
                    HeadCheck::Valid
                }
            }
            (None, _, _, Some(true)) => HeadCheck::Valid,
            (None, _, _, _) => HeadCheck::Unverifiable,
        };
        match head_status {
            HeadCheck::Valid => {
                valid_independent = valid_independent.checked_add(1)?;
                valid_names.push(&entry.user.username);
            }
            HeadCheck::Stale => saw_stale = true,
            HeadCheck::Unverifiable => saw_unverifiable_head = true,
        }
    }

    let required = mr.approvals_required.unwrap_or(1).max(1);
    let bypassed_left = mr.approvals_left.is_some_and(|left| left > 0);

    if valid_independent >= required && !bypassed_left {
        valid_names.sort_unstable();
        valid_names.dedup();
        return Some(MrVerdict::Passed(format!(
            "MR !{} (head {}, merged {} by {}, author {}) approved on merged head by {}",
            mr.mr_iid,
            mr.head_sha,
            mr.merged_at.to_rfc3339(),
            mr.merge_user
                .as_ref()
                .map_or("unknown", |user| user.username.as_str()),
            mr.author.username,
            valid_names.join(", "),
        )));
    }

    if valid_independent == 0 && saw_unverifiable_head && !saw_stale && !bypassed_left {
        return Some(MrVerdict::Insufficient(format!(
            "MR !{}: independent approval present but head commit timing could not be verified",
            mr.mr_iid
        )));
    }

    // Emergency-label retrospective-approval path.
    if let Some(emergency_label) = params.emergency_label.as_deref()
        && mr
            .labels
            .iter()
            .any(|label| label.trim().eq_ignore_ascii_case(emergency_label))
    {
        let Some(days) = params.retrospective_approval_days else {
            return Some(MrVerdict::Insufficient(format!(
                "MR !{} carries emergency label '{emergency_label}', but retrospective_approval_days is not set",
                mr.mr_iid
            )));
        };
        let window = Duration::try_days(i64::from(days))?;
        let deadline = mr.merged_at.checked_add_signed(window)?;
        if let Some(retro) = &mr.retrospective_approval
            && !is_self_retro_approver(&mr.author, retro)
            && retro.approved_at >= mr.merged_at
            && retro.approved_at <= deadline
        {
            return Some(MrVerdict::Passed(format!(
                "MR !{} (emergency label '{emergency_label}', merged {}) retrospectively approved by {} at {} (deadline {})",
                mr.mr_iid,
                mr.merged_at.to_rfc3339(),
                retro.approver_member_id,
                retro.approved_at.to_rfc3339(),
                deadline.to_rfc3339(),
            )));
        }
        return if observed_at <= deadline {
            Some(MrVerdict::Insufficient(format!(
                "MR !{} (emergency label '{emergency_label}', merged {}) awaits independent retrospective approval until {}",
                mr.mr_iid,
                mr.merged_at.to_rfc3339(),
                deadline.to_rfc3339(),
            )))
        } else {
            Some(MrVerdict::Failed(format!(
                "MR !{} (emergency label '{emergency_label}', merged {}) passed retrospective approval deadline {} without independent retrospective approval",
                mr.mr_iid,
                mr.merged_at.to_rfc3339(),
                deadline.to_rfc3339(),
            )))
        };
    }

    // If operator configured retro days or recorded a retrospective approval without setting the
    // emergency label, refuse to guess whether the MR qualifies as an emergency change.
    if params.emergency_label.is_none()
        && (mr.retrospective_approval.is_some() || params.retrospective_approval_days.is_some())
    {
        return Some(MrVerdict::Insufficient(format!(
            "MR !{} lacks pre-merge approval and emergency_label setting is not set",
            mr.mr_iid
        )));
    }

    let failure_reason = if bypassed_left || mr.approval_rules_overwritten == Some(true) {
        format!(
            "MR !{} (head {}, author {}, merged by {}) bypassed required approvals",
            mr.mr_iid,
            mr.head_sha,
            mr.author.username,
            mr.merge_user
                .as_ref()
                .map_or("unknown", |user| user.username.as_str()),
        )
    } else if saw_stale {
        format!(
            "MR !{} (head {}, author {}) only has approval given before a later push or to an older commit",
            mr.mr_iid, mr.head_sha, mr.author.username,
        )
    } else if saw_dismissed {
        format!(
            "MR !{} (head {}, author {}) had its approval dismissed or reset before merge",
            mr.mr_iid, mr.head_sha, mr.author.username,
        )
    } else if saw_self {
        format!(
            "MR !{} (head {}, author {}) only has self-approval by its author",
            mr.mr_iid, mr.head_sha, mr.author.username,
        )
    } else {
        format!(
            "MR !{} (head {}, author {}, merged by {}) was merged without independent approval (approvals bypassed)",
            mr.mr_iid,
            mr.head_sha,
            mr.author.username,
            mr.merge_user
                .as_ref()
                .map_or("unknown", |user| user.username.as_str()),
        )
    };
    Some(MrVerdict::Failed(failure_reason))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeadCheck {
    Valid,
    Stale,
    Unverifiable,
}

impl MergedMrJudged {
    fn consistent(&self) -> bool {
        if self.project_id <= 0
            || self.production_branch.trim().is_empty()
            || self.window_from >= self.window_until
        {
            return false;
        }
        let Ok(len) = u32::try_from(self.merge_requests.len()) else {
            return false;
        };
        if self.total_merge_requests != len {
            return false;
        }
        self.merge_requests.iter().all(|mr| {
            mr.project_id == self.project_id
                && mr.mr_iid > 0
                && !mr.head_sha.trim().is_empty()
                && !mr.author.username.trim().is_empty()
                && mr.merged_at >= self.window_from
                && mr.merged_at < self.window_until
        })
    }

    fn outcome(&self, params: &EmergencyParams, observed_at: DateTime<Utc>) -> Option<Outcome> {
        let mut passed: u32 = 0;
        let mut failed: u32 = 0;
        let mut insufficient: u32 = 0;
        for mr in &self.merge_requests {
            match evaluate_single_mr(
                mr,
                self.project_reset_approvals_on_push,
                params,
                observed_at,
            )? {
                MrVerdict::Passed(_) => passed = passed.checked_add(1)?,
                MrVerdict::Failed(_) => failed = failed.checked_add(1)?,
                MrVerdict::Insufficient(_) => insufficient = insufficient.checked_add(1)?,
            }
        }
        let total = passed.checked_add(failed)?.checked_add(insufficient)?;
        if total != self.total_merge_requests {
            return None;
        }
        if failed > 0 {
            Some(Outcome::Failed)
        } else if self.project_error.is_some() || self.listing_error.is_some() || insufficient > 0 {
            Some(Outcome::InsufficientEvidence)
        } else {
            Some(Outcome::Passed)
        }
    }
}

/// Evaluates `gitlab-merged-mr-approved` for one project window and returns a replayable
/// [`CheckResult`] carrying its normalized settings and full receipt inputs.
pub fn evaluate_merged_mr_approved(
    reading: &MergedMrWindowReading,
    settings: Settings,
) -> CheckResult {
    let mut mrs = reading.merge_requests.clone();
    mrs.sort_by_key(|mr| mr.mr_iid);
    mrs.dedup_by_key(|mr| mr.mr_iid);
    for mr in &mut mrs {
        mr.labels = normalize_labels(&mr.labels);
    }

    let mut coverage = Coverage::complete();
    let observed_any = !mrs.is_empty();
    if let Some(error) = reading.project_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
    }
    if let Some(error) = reading.listing_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
    }
    for mr in &mrs {
        if let Some(error) = mr.approvals_error {
            coverage = coverage.and(true, coverage_reason(error));
        }
        if let Some(error) = mr.commits_error {
            coverage = coverage.and(true, coverage_reason(error));
        }
    }

    let params = EmergencyParams::from_settings(&settings);
    let total_merge_requests = u32::try_from(mrs.len()).unwrap_or(u32::MAX);
    let judged = MergedMrJudged {
        project_id: reading.project_id,
        production_branch: reading.production_branch.clone(),
        window_from: reading.window_from,
        window_until: reading.window_until,
        project_error: reading.project_error,
        listing_error: reading.listing_error,
        project_reset_approvals_on_push: reading.project_reset_approvals_on_push,
        project_disable_committers_approval: reading.project_disable_committers_approval,
        total_merge_requests,
        merge_requests: mrs.clone(),
    };

    let evaluated = judged
        .outcome(&params, reading.finished_at)
        .unwrap_or(Outcome::InsufficientEvidence);

    let mut observations = Vec::new();
    if let Some(error) = reading.project_error {
        observations.push(Observation {
            key: "project-error".to_owned(),
            label: "Project unreadable".to_owned(),
            detail: format!(
                "Project {} (ID {}): {error}",
                reading.project_path, reading.project_id
            ),
            source: MR_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        });
    }
    if let Some(error) = reading.listing_error {
        observations.push(Observation {
            key: "listing-error".to_owned(),
            label: "Merge request listing incomplete".to_owned(),
            detail: format!(
                "Project {} (ID {}): {error}",
                reading.project_path, reading.project_id
            ),
            source: MR_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        });
    }
    for mr in &mrs {
        let detail = match evaluate_single_mr(
            mr,
            reading.project_reset_approvals_on_push,
            &params,
            reading.finished_at,
        ) {
            Some(MrVerdict::Passed(text))
            | Some(MrVerdict::Failed(text))
            | Some(MrVerdict::Insufficient(text)) => text,
            None => format!("MR !{}: arithmetic or timestamp overflow", mr.mr_iid),
        };
        observations.push(Observation {
            key: format!("mr-{}", mr.mr_iid),
            label: format!("Merge request !{}", mr.mr_iid),
            detail,
            source: format!(
                "{MR_SOURCE}, project {} MR !{}",
                reading.project_id, mr.mr_iid
            ),
            observed_at: mr.observed_at.min(reading.finished_at),
        });
    }
    if observations.is_empty() {
        observations.push(Observation {
            key: "window-summary".to_owned(),
            label: "Merged merge requests in window".to_owned(),
            detail: format!(
                "No merge requests merged to '{}' between {} and {}.",
                reading.production_branch,
                reading.window_from.to_rfc3339(),
                reading.window_until.to_rfc3339(),
            ),
            source: MR_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        });
    }

    let description = format!(
        "GitLab merged merge request approval check for {} (project {}, branch {}, {} MR(s) in window).",
        reading.project_path,
        reading.project_id,
        reading.production_branch,
        mrs.len(),
    );

    let collection = Collection {
        rule: MERGED_MR_APPROVED,
        target: Target {
            id: reading.project_id.to_string(),
            name: reading.project_path.clone(),
        },
        run: CollectionRun {
            requested_scope: vec![format!("project:{}", reading.project_id)],
            window_from: Some(reading.window_from),
            as_of: reading.window_until,
            collector_version: COLLECTOR_VERSION,
            started_at: reading.started_at,
            finished_at: reading.finished_at,
        },
        coverage,
    };

    CheckResult::new(collection, evaluated, observations, description)
        .with_settings(settings)
        .with_judged(serde_json::to_value(&judged).expect("MergedMrJudged serializes"))
}

fn judge_merged_mr_approved(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(&MERGED_MR_PARAMETERS) {
        return None;
    }
    let inputs: MergedMrJudged = serde_json::from_value(judged.judged.clone()).ok()?;
    if !inputs.consistent() {
        return None;
    }
    let params = EmergencyParams::from_settings(&judged.settings);
    inputs.outcome(&params, judged.finished_at)
}

fn normalize_labels(labels: &[String]) -> Vec<String> {
    let mut normalized: Vec<String> = labels
        .iter()
        .map(|label| label.trim().to_owned())
        .filter(|label| !label.is_empty())
        .collect();
    normalized.sort();
    normalized.dedup();
    normalized
}

/// Input reading for `gitlab-approval-rule-on-production-branch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalRuleReading {
    pub project_id: i64,
    pub project_path: String,
    pub production_branch: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub project_error: Option<SourceError>,
    pub protected_branches: Listing<GitLabProtectedBranch>,
    pub approval_rules: Listing<GitLabApprovalRule>,
    /// Optional corroborating error from `GET /projects/:id/approvals`: if `PlanUnavailable`,
    /// confirms the project is on GitLab Free and approval rules are not available on this plan.
    pub project_approvals_error: Option<SourceError>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApprovalRuleJudged {
    project_id: i64,
    production_branch: String,
    plan_unavailable: bool,
    source_incomplete: bool,
    production_is_protected: bool,
    qualifying_rule_count: u32,
    qualifying_rules: Vec<QualifyingRuleSummary>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct QualifyingRuleSummary {
    id: i64,
    name: String,
    rule_type: String,
    approvals_required: u32,
    applies_to_all_protected_branches: bool,
    protected_branches: Vec<String>,
    eligible_approver_ids: Vec<u64>,
}

impl ApprovalRuleJudged {
    fn consistent(&self) -> bool {
        if self.project_id <= 0 || self.production_branch.trim().is_empty() {
            return false;
        }
        u32::try_from(self.qualifying_rules.len())
            .is_ok_and(|len| len == self.qualifying_rule_count)
    }

    fn outcome(&self, settings: &Settings) -> Outcome {
        if self.plan_unavailable || self.source_incomplete {
            return Outcome::InsufficientEvidence;
        }
        let range = settings.range(REQUIRED_APPROVALS_RANGE.key);
        let satisfies = self.qualifying_rules.iter().any(|rule| match range {
            None => rule.approvals_required >= 1,
            Some((min, max)) => {
                let min_required = u32::from(min).max(1);
                let max_allowed = u32::from(max);
                rule.approvals_required >= min_required && rule.approvals_required <= max_allowed
            }
        });
        if satisfies {
            Outcome::Passed
        } else {
            Outcome::Failed
        }
    }
}

fn rule_applies_to_branch(
    rule: &GitLabApprovalRule,
    production_branch: &str,
    production_is_protected: bool,
) -> bool {
    let valid_type = rule.rule_type == "any_approver" || rule.rule_type == "regular";
    if !valid_type {
        return false;
    }
    if rule.applies_to_all_protected_branches {
        production_is_protected
    } else if rule.protected_branches.is_empty() {
        true
    } else {
        rule.protected_branches
            .iter()
            .any(|pb| branch_pattern_matches(&pb.name, production_branch))
    }
}

/// Evaluates `gitlab-approval-rule-on-production-branch` for one selected project.
/// On GitLab Free, always records `InsufficientEvidence` with `CoverageReason::OutOfLicence` and
/// `"approval rules not available on this plan"` — never passes based on approval rules.
pub fn evaluate_approval_rule_on_production_branch(
    reading: &ApprovalRuleReading,
    settings: Settings,
) -> CheckResult {
    let plan_unavailable = reading.approval_rules.error == Some(SourceError::PlanUnavailable)
        || reading.project_approvals_error == Some(SourceError::PlanUnavailable);
    let mut coverage = Coverage::complete();
    let observed_any =
        !reading.protected_branches.items.is_empty() || !reading.approval_rules.items.is_empty();

    if plan_unavailable {
        coverage = coverage.and(observed_any, CoverageReason::OutOfLicence);
    } else {
        if let Some(error) = reading.project_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
        }
        if let Some(error) = reading.protected_branches.error {
            coverage = coverage.and(observed_any, coverage_reason(error));
        }
        if let Some(error) = reading.approval_rules.error {
            coverage = coverage.and(observed_any, coverage_reason(error));
        }
    }

    let source_incomplete = reading.project_error.is_some()
        || reading.protected_branches.error.is_some()
        || reading.approval_rules.error.is_some();

    let production_is_protected = reading
        .protected_branches
        .items
        .iter()
        .any(|pb| branch_pattern_matches(&pb.name, &reading.production_branch));

    let qualifying_rules: Vec<QualifyingRuleSummary> = if plan_unavailable || source_incomplete {
        Vec::new()
    } else {
        let mut matched: Vec<QualifyingRuleSummary> = reading
            .approval_rules
            .items
            .iter()
            .filter(|rule| {
                rule_applies_to_branch(rule, &reading.production_branch, production_is_protected)
            })
            .map(|rule| QualifyingRuleSummary {
                id: rule.id,
                name: rule.name.clone(),
                rule_type: rule.rule_type.clone(),
                approvals_required: rule.approvals_required,
                applies_to_all_protected_branches: rule.applies_to_all_protected_branches,
                protected_branches: rule
                    .protected_branches
                    .iter()
                    .map(|pb| pb.name.clone())
                    .collect(),
                eligible_approver_ids: rule.eligible_approver_ids.clone(),
            })
            .collect();
        matched.sort_by_key(|rule| rule.id);
        matched.dedup_by_key(|rule| rule.id);
        matched
    };

    let judged = ApprovalRuleJudged {
        project_id: reading.project_id,
        production_branch: reading.production_branch.clone(),
        plan_unavailable,
        source_incomplete,
        production_is_protected,
        qualifying_rule_count: u32::try_from(qualifying_rules.len()).unwrap_or(u32::MAX),
        qualifying_rules: qualifying_rules.clone(),
    };
    let evaluated = judged.outcome(&settings);

    let mut observations = Vec::new();
    if plan_unavailable {
        observations.push(Observation {
            key: "plan-limit".to_owned(),
            label: "GitLab plan limit".to_owned(),
            detail: format!(
                "{PLAN_UNAVAILABLE_DETAIL} (project {} ID {} requires GitLab Premium or Ultimate for approval rules)",
                reading.project_path, reading.project_id
            ),
            source: APPROVAL_RULES_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        });
    } else if let Some(error) = reading
        .project_error
        .or(reading.protected_branches.error)
        .or(reading.approval_rules.error)
    {
        observations.push(Observation {
            key: "source-error".to_owned(),
            label: "Approval rules unreadable".to_owned(),
            detail: format!(
                "Project {} (ID {}): {error}",
                reading.project_path, reading.project_id
            ),
            source: APPROVAL_RULES_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        });
    } else if qualifying_rules.is_empty() {
        observations.push(Observation {
            key: "no-matching-rule".to_owned(),
            label: "Production branch approval rules".to_owned(),
            detail: format!(
                "No any_approver or regular approval rule applies to production branch '{}' (protected: {}).",
                reading.production_branch, production_is_protected
            ),
            source: APPROVAL_RULES_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        });
    } else {
        for rule in &qualifying_rules {
            let approvers = if rule.eligible_approver_ids.is_empty() {
                "any eligible user".to_owned()
            } else {
                rule.eligible_approver_ids
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            observations.push(Observation {
                key: format!("approval-rule-{}", rule.id),
                label: format!("Approval rule '{}'", rule.name),
                detail: format!(
                    "type={}, approvals_required={}, all_protected_branches={}, branches=[{}], eligible_approver_ids=[{}]",
                    rule.rule_type,
                    rule.approvals_required,
                    rule.applies_to_all_protected_branches,
                    rule.protected_branches.join(", "),
                    approvers,
                ),
                source: APPROVAL_RULES_SOURCE.to_owned(),
                observed_at: reading.finished_at,
            });
        }
    }

    let description = format!(
        "GitLab production branch approval rule check for {} (project {}, branch {}).",
        reading.project_path, reading.project_id, reading.production_branch,
    );
    let collection = Collection {
        rule: APPROVAL_RULE_ON_PRODUCTION_BRANCH,
        target: Target {
            id: reading.project_id.to_string(),
            name: reading.project_path.clone(),
        },
        run: CollectionRun {
            requested_scope: vec![format!("project:{}", reading.project_id)],
            window_from: None,
            as_of: reading.finished_at,
            collector_version: COLLECTOR_VERSION,
            started_at: reading.started_at,
            finished_at: reading.finished_at,
        },
        coverage,
    };

    CheckResult::new(collection, evaluated, observations, description)
        .with_settings(settings)
        .with_judged(serde_json::to_value(&judged).expect("ApprovalRuleJudged serializes"))
}

fn judge_approval_rule_on_production_branch(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(&APPROVAL_RULE_PARAMETERS) {
        return None;
    }
    let inputs: ApprovalRuleJudged = serde_json::from_value(judged.judged.clone()).ok()?;
    if !inputs.consistent() {
        return None;
    }
    Some(inputs.outcome(&judged.settings))
}

/// Input reading for `gitlab-author-and-committers-cannot-approve` and
/// `gitlab-approvals-reset-on-push`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectApprovalsReading {
    pub project_id: i64,
    pub project_path: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub project_error: Option<SourceError>,
    pub approvals: Result<GitLabProjectApprovals, SourceError>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuthorCommitterJudged {
    project_id: i64,
    plan_unavailable: bool,
    source_incomplete: bool,
    merge_requests_author_approval: Option<bool>,
    merge_requests_disable_committers_approval: Option<bool>,
}

impl AuthorCommitterJudged {
    fn consistent(&self) -> bool {
        if self.project_id <= 0 {
            return false;
        }
        let has_values = self.merge_requests_author_approval.is_some()
            && self.merge_requests_disable_committers_approval.is_some();
        let neither = self.merge_requests_author_approval.is_none()
            && self.merge_requests_disable_committers_approval.is_none();
        if self.plan_unavailable || self.source_incomplete {
            neither
        } else {
            has_values
        }
    }

    fn outcome(&self) -> Outcome {
        if self.plan_unavailable || self.source_incomplete {
            return Outcome::InsufficientEvidence;
        }
        match (
            self.merge_requests_author_approval,
            self.merge_requests_disable_committers_approval,
        ) {
            (Some(false), Some(true)) => Outcome::Passed,
            (Some(_), Some(_)) => Outcome::Failed,
            _ => Outcome::InsufficientEvidence,
        }
    }
}

/// Evaluates `gitlab-author-and-committers-cannot-approve` for one selected project.
pub fn evaluate_author_and_committers_cannot_approve(
    reading: &ProjectApprovalsReading,
) -> CheckResult {
    let (plan_unavailable, source_error, config) = classify_project_approvals(reading);
    let coverage = match (plan_unavailable, source_error) {
        (true, _) => Coverage::interrupted(false, CoverageReason::OutOfLicence),
        (false, Some(err)) => Coverage::interrupted(false, coverage_reason(err)),
        (false, None) => Coverage::complete(),
    };
    let judged = AuthorCommitterJudged {
        project_id: reading.project_id,
        plan_unavailable,
        source_incomplete: source_error.is_some(),
        merge_requests_author_approval: config.map(|c| c.merge_requests_author_approval),
        merge_requests_disable_committers_approval: config
            .map(|c| c.merge_requests_disable_committers_approval),
    };
    let evaluated = judged.outcome();
    let observation = match (plan_unavailable, source_error, config) {
        (true, _, _) => Observation {
            key: "plan-limit".to_owned(),
            label: "GitLab plan limit".to_owned(),
            detail: format!(
                "{PLAN_UNAVAILABLE_DETAIL} (project {} ID {} requires GitLab Premium or Ultimate for project approval settings)",
                reading.project_path, reading.project_id
            ),
            source: PROJECT_APPROVALS_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        },
        (false, Some(err), _) => Observation {
            key: "source-error".to_owned(),
            label: "Project approval settings unreadable".to_owned(),
            detail: format!(
                "Project {} (ID {}): {err}",
                reading.project_path, reading.project_id
            ),
            source: PROJECT_APPROVALS_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        },
        (false, None, Some(cfg)) => Observation {
            key: "approval-settings".to_owned(),
            label: "Author and committer approval settings".to_owned(),
            detail: format!(
                "merge_requests_author_approval={}, merge_requests_disable_committers_approval={}",
                cfg.merge_requests_author_approval, cfg.merge_requests_disable_committers_approval
            ),
            source: PROJECT_APPROVALS_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        },
        (false, None, None) => Observation {
            key: "source-error".to_owned(),
            label: "Project approval settings missing".to_owned(),
            detail: "Project approval settings were not returned".to_owned(),
            source: PROJECT_APPROVALS_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        },
    };
    let description = format!(
        "GitLab author and committer approval separation check for {} (project {}).",
        reading.project_path, reading.project_id,
    );
    let collection = Collection {
        rule: AUTHOR_AND_COMMITTERS_CANNOT_APPROVE,
        target: Target {
            id: reading.project_id.to_string(),
            name: reading.project_path.clone(),
        },
        run: CollectionRun {
            requested_scope: vec![format!("project:{}", reading.project_id)],
            window_from: None,
            as_of: reading.finished_at,
            collector_version: COLLECTOR_VERSION,
            started_at: reading.started_at,
            finished_at: reading.finished_at,
        },
        coverage,
    };

    CheckResult::new(collection, evaluated, vec![observation], description)
        .with_judged(serde_json::to_value(&judged).expect("AuthorCommitterJudged serializes"))
}

fn judge_author_and_committers_cannot_approve(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.all().is_empty() {
        return None;
    }
    let inputs: AuthorCommitterJudged = serde_json::from_value(judged.judged.clone()).ok()?;
    if !inputs.consistent() {
        return None;
    }
    Some(inputs.outcome())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ResetOnPushJudged {
    project_id: i64,
    plan_unavailable: bool,
    source_incomplete: bool,
    reset_approvals_on_push: Option<bool>,
    selective_code_owner_removals: Option<bool>,
}

impl ResetOnPushJudged {
    fn consistent(&self) -> bool {
        if self.project_id <= 0 {
            return false;
        }
        let has_values =
            self.reset_approvals_on_push.is_some() && self.selective_code_owner_removals.is_some();
        let neither =
            self.reset_approvals_on_push.is_none() && self.selective_code_owner_removals.is_none();
        if self.plan_unavailable || self.source_incomplete {
            neither
        } else {
            has_values
        }
    }

    fn outcome(&self) -> Outcome {
        if self.plan_unavailable || self.source_incomplete {
            return Outcome::InsufficientEvidence;
        }
        match self.reset_approvals_on_push {
            Some(true) => Outcome::Passed,
            Some(false) => Outcome::Failed,
            None => Outcome::InsufficientEvidence,
        }
    }
}

/// Evaluates `gitlab-approvals-reset-on-push` for one selected project.
pub fn evaluate_approvals_reset_on_push(reading: &ProjectApprovalsReading) -> CheckResult {
    let (plan_unavailable, source_error, config) = classify_project_approvals(reading);
    let coverage = match (plan_unavailable, source_error) {
        (true, _) => Coverage::interrupted(false, CoverageReason::OutOfLicence),
        (false, Some(err)) => Coverage::interrupted(false, coverage_reason(err)),
        (false, None) => Coverage::complete(),
    };
    let judged = ResetOnPushJudged {
        project_id: reading.project_id,
        plan_unavailable,
        source_incomplete: source_error.is_some(),
        reset_approvals_on_push: config.map(|c| c.reset_approvals_on_push),
        selective_code_owner_removals: config.map(|c| c.selective_code_owner_removals),
    };
    let evaluated = judged.outcome();
    let observation = match (plan_unavailable, source_error, config) {
        (true, _, _) => Observation {
            key: "plan-limit".to_owned(),
            label: "GitLab plan limit".to_owned(),
            detail: format!(
                "{PLAN_UNAVAILABLE_DETAIL} (project {} ID {} requires GitLab Premium or Ultimate for project approval settings)",
                reading.project_path, reading.project_id
            ),
            source: PROJECT_APPROVALS_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        },
        (false, Some(err), _) => Observation {
            key: "source-error".to_owned(),
            label: "Project approval settings unreadable".to_owned(),
            detail: format!(
                "Project {} (ID {}): {err}",
                reading.project_path, reading.project_id
            ),
            source: PROJECT_APPROVALS_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        },
        (false, None, Some(cfg)) => {
            let note = if !cfg.reset_approvals_on_push && cfg.selective_code_owner_removals {
                " (selective_code_owner_removals alone resets only Code Owner approvals and does not satisfy resetting all approvals on push)"
            } else {
                ""
            };
            Observation {
                key: "reset-on-push".to_owned(),
                label: "Approvals reset on push setting".to_owned(),
                detail: format!(
                    "reset_approvals_on_push={}, selective_code_owner_removals={}{note}",
                    cfg.reset_approvals_on_push, cfg.selective_code_owner_removals
                ),
                source: PROJECT_APPROVALS_SOURCE.to_owned(),
                observed_at: reading.finished_at,
            }
        }
        (false, None, None) => Observation {
            key: "source-error".to_owned(),
            label: "Project approval settings missing".to_owned(),
            detail: "Project approval settings were not returned".to_owned(),
            source: PROJECT_APPROVALS_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        },
    };
    let description = format!(
        "GitLab approvals reset on push check for {} (project {}).",
        reading.project_path, reading.project_id,
    );
    let collection = Collection {
        rule: APPROVALS_RESET_ON_PUSH,
        target: Target {
            id: reading.project_id.to_string(),
            name: reading.project_path.clone(),
        },
        run: CollectionRun {
            requested_scope: vec![format!("project:{}", reading.project_id)],
            window_from: None,
            as_of: reading.finished_at,
            collector_version: COLLECTOR_VERSION,
            started_at: reading.started_at,
            finished_at: reading.finished_at,
        },
        coverage,
    };

    CheckResult::new(collection, evaluated, vec![observation], description)
        .with_judged(serde_json::to_value(&judged).expect("ResetOnPushJudged serializes"))
}

fn judge_approvals_reset_on_push(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.all().is_empty() {
        return None;
    }
    let inputs: ResetOnPushJudged = serde_json::from_value(judged.judged.clone()).ok()?;
    if !inputs.consistent() {
        return None;
    }
    Some(inputs.outcome())
}

fn classify_project_approvals(
    reading: &ProjectApprovalsReading,
) -> (bool, Option<SourceError>, Option<&GitLabProjectApprovals>) {
    if let Some(err) = reading.project_error {
        return (false, Some(err), None);
    }
    match &reading.approvals {
        Ok(cfg) => (false, None, Some(cfg)),
        Err(SourceError::PlanUnavailable) => (true, None, None),
        Err(err) => (false, Some(*err), None),
    }
}
