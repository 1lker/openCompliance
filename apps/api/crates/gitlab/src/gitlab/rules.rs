//! The four GitLab connector rules (IAN-68), their catalog entries, operator parameters,
//! server-side MR timing correlation (`/versions` + `/notes`), deterministic offline replay judges
//! bounded to the 64 KiB portable export limit, and token expiry health warning calculation.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::client::{
    GitLabActor, GitLabApprovalRule, GitLabMrApprovals, GitLabMrNote, GitLabMrVersion,
    GitLabProjectApprovals, GitLabProtectedBranch, Listing, MAX_APPROVALS_REQUIRED,
    MAX_TOKEN_EXPIRY_WARNING_DAYS, REQUIRED_SCOPE, SourceError,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, FAILING_RESOURCES_MAX,
        FailingResource, Observation, Outcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        health::{HealthChange, HealthState},
        portable::{self, Judge, Judged},
    },
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
};

const COLLECTOR_VERSION: &str = "gitlab-connector@1";
const MR_SOURCE: &str = "GitLab REST API v4 merge_requests, approvals, versions and notes";
const APPROVAL_RULES_SOURCE: &str = "GitLab REST API v4 approval_rules and protected_branches";
const PROJECT_APPROVALS_SOURCE: &str = "GitLab REST API v4 project approvals";

/// Maximum-length valid workspace ID (64 ASCII bytes, per `open_compliance_core::valid_id`).
/// Guaranteeing `portable::fits(WORST_CASE_WORKSPACE_ID, &result)` guarantees the record fits
/// within `portable::MAX_BYTES` (64 KiB) for every valid workspace ID.
const WORST_CASE_WORKSPACE_ID: &str =
    "wwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwww";

/// Exact message required on GitLab Free / CE when approval rules or project approval settings
/// are unavailable on the instance plan.
pub(crate) const PLAN_UNAVAILABLE_DETAIL: &str = "approval rules not available on this plan";

pub(crate) const MERGED_MR_APPROVED: RuleIdentity = RuleIdentity {
    id: "gitlab-merged-mr-approved",
    version: "gitlab-merged-mr-approved@1",
    provider: Provider::Gitlab,
    permissions: &[REQUIRED_SCOPE],
    check_prefix: "gitlab-merged-mr-approved",
    record_addressed: true,
    title: "GitLab merged merge requests approved",
    statement: "Every merge request merged to the production branch in the collection window must be approved by someone other than its author on the merged head commit, or follow the recorded emergency retrospective-approval path.",
};

pub(crate) const APPROVAL_RULE_ON_PRODUCTION_BRANCH: RuleIdentity = RuleIdentity {
    id: "gitlab-approval-rule-on-production-branch",
    version: "gitlab-approval-rule-on-production-branch@2",
    provider: Provider::Gitlab,
    permissions: &[REQUIRED_SCOPE],
    check_prefix: "gitlab-approval-rule",
    record_addressed: true,
    title: "GitLab approval rule on production branch",
    statement: "The production branch must have at least one GitLab approval rule requiring independent approval within the configured required_approvals range before merging, and per-merge-request approval rule overrides must be disabled.",
};

pub(crate) const APPROVAL_RULE_ON_PRODUCTION_BRANCH_V1: RuleIdentity = RuleIdentity {
    id: "gitlab-approval-rule-on-production-branch",
    version: "gitlab-approval-rule-on-production-branch@1",
    provider: Provider::Gitlab,
    permissions: &[REQUIRED_SCOPE],
    check_prefix: "gitlab-approval-rule",
    record_addressed: true,
    title: "GitLab approval rule on production branch",
    statement: "The production branch must have at least one GitLab approval rule requiring independent approval within the configured required_approvals range before merging.",
};

pub(crate) const AUTHOR_AND_COMMITTERS_CANNOT_APPROVE: RuleIdentity = RuleIdentity {
    id: "gitlab-author-and-committers-cannot-approve",
    version: "gitlab-author-and-committers-cannot-approve@1",
    provider: Provider::Gitlab,
    permissions: &[REQUIRED_SCOPE],
    check_prefix: "gitlab-author-committer",
    record_addressed: true,
    title: "GitLab authors and committers cannot approve",
    statement: "Project merge request approval settings must prevent both merge request authors and committers from approving their own changes.",
};

pub(crate) const APPROVALS_RESET_ON_PUSH: RuleIdentity = RuleIdentity {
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

/// Historical `@1` rule identities retained for offline replay of previously exported bundles.
pub const V1_RULES: [RuleIdentity; 1] = [APPROVAL_RULE_ON_PRODUCTION_BRANCH_V1];

pub const CATALOG: [CatalogRule; 4] = [
    CatalogRule {
        rule: MERGED_MR_APPROVED,
        resource_scope: "Every selected GitLab project's production branch in each scheduled collection window.",
        how_to_fix: "Require at least one independent approval on the final head commit before merging to the production branch, enable resetting approvals on push, and record independent retrospective approval in Open Compliance within the configured window for emergency changes.",
        versions: &[RuleVersion {
            version: MERGED_MR_APPROVED.version,
            checks: "Every merge request merged to the production branch during the window: author, approvers, server-side diff version push times and head commit SHAs, system activity notes, merged head SHA, merge user, labels, approval rule overrides, and recorded retrospective approvals for emergency changes.",
            passes_when: "Every merged merge request has at least one active independent pre-merge approval on the merged head commit with no bypassed or overwritten required approvals, or is an emergency change with an independent retrospective approval recorded within the configured window. A workspace member records that approval and names the approver, whose GitLab account must have access to the project and must not be the author.",
            fails_when: "A merged merge request has only self-approval, stale approval from before a later push or older commit, post-merge approval, dismissed or reset approvals, bypassed or overwritten required approvals, or an emergency change past its retrospective-approval deadline without a recorded independent retrospective approval.",
            insufficient_when: "The project is unreachable, the production or default branch is unset, the production branch does not exist, any merge request listing or sub-endpoint read failed, head commit timing or retrospective approver independence cannot be verified, an emergency change is still inside its retrospective-approval window without independent retrospective approval, or a needed emergency setting is unset.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: APPROVAL_RULE_ON_PRODUCTION_BRANCH,
        resource_scope: "Every selected GitLab project's production branch.",
        how_to_fix: "Create an approval rule of type any_approver or regular applying to the protected production branch with approvals_required within your configured required_approvals range (1 to 100), turn on 'Prevent editing approval rules in merge requests' (disable_overriding_approvers_per_merge_request = true) in project merge request approval settings, and set required_approvals on this test's page. On GitLab Free, upgrade to Premium or Ultimate for project approval rules.",
        versions: &[
            RuleVersion {
                version: APPROVAL_RULE_ON_PRODUCTION_BRANCH.version,
                checks: "Project approval rules, protected branches for the production branch, and project approval setting disable_overriding_approvers_per_merge_request, checking whether an any_approver or regular rule applies with approvals_required within the operator's required_approvals range and per-merge-request approval rule overrides are disabled.",
                passes_when: "required_approvals is set, at least one any_approver or regular approval rule applies to the production branch with approvals_required within that range, and disable_overriding_approvers_per_merge_request is true.",
                fails_when: "required_approvals is set, approval rules, protected branches, and project approval settings were read in full, and either no qualifying approval rule applies to the production branch with approvals_required within that range or disable_overriding_approvers_per_merge_request is false.",
                insufficient_when: "required_approvals is not set, the production or default branch is unset, the project is on GitLab Free (approval rules not available on this plan), the project is unreachable, approval rules, protected branches, or project approval settings could not be read in full, or disable_overriding_approvers_per_merge_request was omitted.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: APPROVAL_RULE_ON_PRODUCTION_BRANCH_V1.version,
                checks: "Project approval rules and protected branches for the production branch, checking whether an any_approver or regular rule applies with approvals_required within the operator's required_approvals range.",
                passes_when: "required_approvals is set and at least one any_approver or regular approval rule applies to the production branch with approvals_required within that range.",
                fails_when: "required_approvals is set, approval rules and protected branches were read in full, and no qualifying approval rule applies to the production branch with approvals_required within that range.",
                insufficient_when: "required_approvals is not set, the production or default branch is unset, the project is on GitLab Free (approval rules not available on this plan), the project is unreachable, or approval rules or protected branches could not be read in full.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: AUTHOR_AND_COMMITTERS_CANNOT_APPROVE,
        resource_scope: "Every selected GitLab project.",
        how_to_fix: "Turn on 'Prevent approval by merge request creator' (merge_requests_author_approval = false) and 'Prevent approvals by users who add commits' (merge_requests_disable_committers_approval = true) in project merge request approval settings.",
        versions: &[RuleVersion {
            version: AUTHOR_AND_COMMITTERS_CANNOT_APPROVE.version,
            checks: "Project merge request approval settings merge_requests_author_approval and merge_requests_disable_committers_approval.",
            passes_when: "merge_requests_author_approval is false and merge_requests_disable_committers_approval is true.",
            fails_when: "Authors are allowed to approve their own merge requests or committers are allowed to approve merge requests they added commits to.",
            insufficient_when: "The project is on GitLab Free (approval rules not available on this plan), the project is unreachable, or project approval settings could not be read.",
            ..RuleVersion::BASE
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
            ..RuleVersion::BASE
        }],
    },
];

/// GitLab merge request label marking an emergency change eligible for retrospective approval.
/// Organisation-specific, so it starts unset (no invented default).
pub(crate) const EMERGENCY_LABEL: Parameter = Parameter {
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
pub(crate) const RETROSPECTIVE_APPROVAL_DAYS: Parameter = Parameter {
    key: "retrospective_approval_days",
    label: "Retrospective approval window",
    description: "Whole days after merge in which an emergency merge request must receive independent retrospective approval.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Operator range for required approvals on the production branch (1 to 100 per GitLab's
/// documented `approvals_required` bound at
/// `https://docs.gitlab.com/api/merge_request_approvals/#create-project-level-rule`).
/// Starts unset with no default.
pub(crate) const REQUIRED_APPROVALS_RANGE: Parameter = Parameter {
    key: "required_approvals",
    label: "Required approvals",
    description: "Minimum and maximum required approvals on the production branch (1 to 100 per GitLab's approval rule limit); must be set before this check can pass.",
    kind: Kind::Range,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub(crate) const MERGED_MR_PARAMETERS: [Parameter; 2] =
    [EMERGENCY_LABEL, RETROSPECTIVE_APPROVAL_DAYS];
pub(crate) const APPROVAL_RULE_PARAMETERS: [Parameter; 1] = [REQUIRED_APPROVALS_RANGE];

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

pub const JUDGES: [Judge; 5] = [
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
    Judge {
        rule_id: APPROVAL_RULE_ON_PRODUCTION_BRANCH_V1.id,
        rule_version: APPROVAL_RULE_ON_PRODUCTION_BRANCH_V1.version,
        judge: judge_approval_rule_v1,
    },
];

pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::Authentication
        | SourceError::ScopeDenied
        | SourceError::ProjectUnreachable => CoverageReason::MissingPermission,
        SourceError::BranchNotFound => CoverageReason::NotStated,
        SourceError::PlanUnavailable => CoverageReason::OutOfLicence,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Unavailable | SourceError::InvalidResponse | SourceError::ResponseTooLarge => {
            CoverageReason::SourceUnavailable
        }
    }
}

/// Connection health derived from a GitLab collection error and token expiry warning.
/// Separate from every check outcome.
/// - Refused or unreadable credentials record `HealthState::Revoked` with `reason: None` per
///   `connector_inventory.rs:243-244`.
/// - Free-tier `PlanUnavailable` and a production branch that does not exist do not degrade
///   connection health.
/// - An active token expiry warning records `HealthState::Degraded` with `reason: None` so
///   Connector Inventory and My work surface it without changing check outcomes.
pub(crate) fn health_change(error: Option<SourceError>, has_expiry_warning: bool) -> HealthChange {
    match error {
        Some(SourceError::Authentication) => HealthChange {
            state: HealthState::Revoked,
            reason: None,
        },
        Some(SourceError::PlanUnavailable | SourceError::BranchNotFound) | None => {
            if has_expiry_warning {
                HealthChange {
                    state: HealthState::Degraded,
                    reason: None,
                }
            } else {
                HealthChange {
                    state: HealthState::Verified,
                    reason: None,
                }
            }
        }
        Some(err) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(coverage_reason(err)),
        },
    }
}

/// Health warning surfaced when the GitLab access token approaches or passes expiry, or will
/// expire before the next scheduled run. Never alters any check result or outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitlabTokenExpiryWarning)]
pub struct TokenExpiryWarning {
    pub expires_at: DateTime<Utc>,
    pub days_remaining: i64,
    #[schema(required = true)]
    pub warning_threshold_days: Option<i32>,
    pub expires_before_next_run: bool,
    pub message: String,
}

/// Computes the token expiry health warning without touching any check outcome.
/// Triggers when `expires_at` is present and:
/// - the token is already expired (`expires_at <= now`),
/// - `warning_threshold_days` is set (within `0..=400`) and `expires_at - now <= threshold`, OR
/// - `next_due_at` is set and `expires_at <= next_due_at` (token expires before the next scheduled
///   run, even when `warning_threshold_days` is unset).
pub(crate) fn token_expiry_warning(
    expires_at: Option<DateTime<Utc>>,
    warning_threshold_days: Option<i32>,
    next_due_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Option<TokenExpiryWarning> {
    let expires_at = expires_at?;
    let threshold =
        warning_threshold_days.filter(|days| (0..=MAX_TOKEN_EXPIRY_WARNING_DAYS).contains(days));
    let remaining = expires_at.signed_duration_since(now);
    let already_expired = remaining <= Duration::zero();
    let within_threshold = threshold.is_some_and(|days| {
        Duration::try_days(i64::from(days)).is_some_and(|limit| remaining <= limit)
    });
    let expires_before_next_run = next_due_at.is_some_and(|due| expires_at <= due);

    if !already_expired && !within_threshold && !expires_before_next_run {
        return None;
    }

    let days_remaining = remaining.num_days();
    let message = if already_expired {
        format!(
            "GitLab access token expired on {}",
            expires_at.format("%Y-%m-%d")
        )
    } else if expires_before_next_run && !within_threshold {
        format!(
            "GitLab access token expires on {} before the next scheduled run ({}) — rotate before expiry",
            expires_at.format("%Y-%m-%d"),
            next_due_at
                .expect("checked expires_before_next_run")
                .format("%Y-%m-%dT%H:%M:%SZ"),
        )
    } else if days_remaining == 0 {
        format!(
            "GitLab access token expires in less than 1 day ({}) — rotate before expiry",
            expires_at.format("%Y-%m-%d")
        )
    } else if let Some(days) = threshold {
        format!(
            "GitLab access token expires in {days_remaining} day(s) on {} (warning threshold: {days} day(s))",
            expires_at.format("%Y-%m-%d")
        )
    } else {
        format!(
            "GitLab access token expires in {days_remaining} day(s) on {} — rotate before expiry",
            expires_at.format("%Y-%m-%d")
        )
    };
    Some(TokenExpiryWarning {
        expires_at,
        days_remaining,
        warning_threshold_days: threshold,
        expires_before_next_run,
        message,
    })
}

/// Matches a GitLab protected branch pattern (supporting `*` wildcards) against `branch`
/// (`https://docs.gitlab.com/user/project/repository/branches/protected/#configure-multiple-protected-branches-by-using-wildcard-rules`).
pub(crate) fn branch_pattern_matches(pattern: &str, branch: &str) -> bool {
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

/// One active approver recorded on a GitLab merge request receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct MrApprovalReceipt {
    pub(crate) user: GitLabActor,
    pub(crate) approved_at: Option<DateTime<Utc>>,
    /// Diff version head commit SHA active at `approved_at`, correlated from server-side
    /// `GET /projects/:id/merge_requests/:iid/versions`.
    pub(crate) approved_commit_sha: Option<String>,
}

/// Retrospective approval recorded in Open Compliance for an emergency-labeled merge request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GitlabRetrospectiveApprovalReceipt)]
pub struct RetrospectiveApprovalReceipt {
    pub approver_member_id: String,
    #[schema(required = true)]
    pub approver_gitlab_username: Option<String>,
    /// The recorder's email address, only in evidence from before it was left out.
    #[schema(required = true)]
    pub approver_email: Option<String>,
    pub approved_at: DateTime<Utc>,
    pub reason: String,
    /// The display name of the member who recorded the approval, only in the answer to them.
    /// Evidence keeps the member ID alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_by_name: Option<String>,
    /// Where the approver gave the approval, as the recorder stated it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_url: Option<String>,
}

impl RetrospectiveApprovalReceipt {
    /// Why the approval does not count when it is the author's own: they gave it, or they only
    /// recorded it.
    fn own_approval(&self, author: &GitLabActor) -> String {
        if self
            .approver_gitlab_username
            .as_deref()
            .is_some_and(|name| !name.trim().eq_ignore_ascii_case(&author.username))
        {
            format!(
                "a retrospective approval that its author '{}' recorded",
                author.username
            )
        } else {
            format!(
                "a self retrospective approval by its author '{}'",
                author.username
            )
        }
    }
}

/// Complete receipt for one merged GitLab merge request assembled from GitLab REST v4
/// `/merge_requests`, `/approvals`, `/versions`, `/notes`, and `/approval_state`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct MrReceipt {
    pub(crate) project_id: i64,
    pub(crate) mr_iid: i64,
    pub(crate) target_branch: String,
    pub(crate) author: GitLabActor,
    pub(crate) merge_user: Option<GitLabActor>,
    /// Merged head commit SHA reported by GitLab (`mr.sha`); nullable on GitLab.
    pub(crate) head_sha: Option<String>,
    pub(crate) merge_commit_sha: Option<String>,
    pub(crate) merged_at: DateTime<Utc>,
    /// Server-side head commit SHA of the latest diff version (`/versions`).
    pub(crate) latest_version_head_sha: Option<String>,
    /// Server-side creation/push timestamp of the latest diff version (`/versions`).
    pub(crate) latest_version_created_at: Option<DateTime<Utc>>,
    pub(crate) labels: Vec<String>,
    pub(crate) approvals_required: Option<u32>,
    pub(crate) approvals_left: Option<u32>,
    pub(crate) approvers: Vec<MrApprovalReceipt>,
    pub(crate) saw_dismissed_or_reset_note: bool,
    pub(crate) approval_rules_overwritten: Option<bool>,
    pub(crate) approvals_error: Option<SourceError>,
    pub(crate) versions_error: Option<SourceError>,
    pub(crate) notes_error: Option<SourceError>,
    pub(crate) approval_state_error: Option<SourceError>,
    pub(crate) observed_at: DateTime<Utc>,
    pub(crate) retrospective_approval: Option<RetrospectiveApprovalReceipt>,
}

/// Correlated server-side approval and push timing derived from GitLab REST v4 `/approvals`,
/// `/versions`, and `/notes`.
pub(crate) struct CorrelatedMrTiming {
    pub(crate) latest_version_head_sha: Option<String>,
    pub(crate) latest_version_created_at: Option<DateTime<Utc>>,
    pub(crate) approvers: Vec<MrApprovalReceipt>,
    pub(crate) saw_dismissed_or_reset_note: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ApprovalSystemNote {
    Approved,
    Unapproved,
    ResetAll,
    ResetUsers(Vec<String>),
}

/// Parses GitLab's exact approval system-note formats (`SystemNotes::MergeRequestsService` in
/// `https://docs.gitlab.com/api/notes/#list-all-merge-request-notes`):
/// - `"approved this merge request"`
/// - `"unapproved this merge request"`
/// - `"reset approvals from @user[, @user2, and @user3] by pushing to the branch"` (clears ONLY
///   the named `@username`s on selective Code Owner resets, or all approvers when no `@username`
///   is named, e.g. `"reset approvals from this merge request by pushing to the branch"`)
/// - `"reset approvals"` / `"reset all approvals"` / `"reset [all] approvals by pushing to the branch"`
///
/// Rejects multi-line notes and never uses substring `.contains(...)` so user-controlled text in
/// `system: true` commit push or MR title-change notes cannot spoof approval/unapproval/reset events.
fn parse_approval_system_note(body: &str) -> Option<ApprovalSystemNote> {
    let trimmed = body.trim();
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
        return None;
    }
    if trimmed.eq_ignore_ascii_case("approved this merge request") {
        return Some(ApprovalSystemNote::Approved);
    }
    if trimmed.eq_ignore_ascii_case("unapproved this merge request") {
        return Some(ApprovalSystemNote::Unapproved);
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("reset approvals from ") {
        let users_segment = rest
            .strip_suffix(" by pushing to the branch")
            .unwrap_or(rest)
            .trim();
        let targeted: Vec<String> = users_segment
            .split_whitespace()
            .filter_map(|token| {
                let raw = token
                    .trim_matches(|ch: char| matches!(ch, ',' | ';' | ':' | '(' | ')'))
                    .strip_prefix('@')?
                    .trim_end_matches('.');
                (!raw.is_empty()
                    && raw.len() <= 255
                    && raw
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')))
                .then(|| raw.to_owned())
            })
            .collect();
        return if targeted.is_empty() {
            Some(ApprovalSystemNote::ResetAll)
        } else {
            Some(ApprovalSystemNote::ResetUsers(targeted))
        };
    }
    if matches!(
        lower.as_str(),
        "reset approvals"
            | "reset all approvals"
            | "reset approvals by pushing to the branch"
            | "reset all approvals by pushing to the branch"
    ) {
        return Some(ApprovalSystemNote::ResetAll);
    }
    None
}

/// Correlates active `/approvals` entries with server-side `/versions` push records
/// (`https://docs.gitlab.com/api/merge_requests/#get-mr-diff-versions`) and `/notes` system
/// activity notes (`https://docs.gitlab.com/api/notes/#list-all-merge-request-notes`):
/// - Picks the latest diff version by `(created_at, id)` for `latest_version_head_sha` and
///   server-side push timestamp `latest_version_created_at` (never client-forged `committed_date`).
/// - Uses `entry.approved_at` from `/approvals`, falling back to exact server-side
///   `"approved this merge request"` system notes when GitLab omits `approved_at` (e.g. CE/Free),
///   preserving post-merge approval timestamps so post-merge approvals fail as
///   `FailedPostMergeApproval`, and respecting exact `"unapproved this merge request"` and
///   full/selective `"reset approvals ..."` system notes.
/// - Records `approved_commit_sha` as the `head_commit_sha` of the latest diff version created at
///   or before `approved_at`.
pub(crate) fn correlate_mr_evidence(
    approvals: Option<&GitLabMrApprovals>,
    versions: &[GitLabMrVersion],
    notes: &[GitLabMrNote],
) -> CorrelatedMrTiming {
    let mut sorted_versions: Vec<&GitLabMrVersion> = versions.iter().collect();
    sorted_versions.sort_by_key(|v| (v.created_at, v.id));

    let latest_version = sorted_versions.last().copied();
    let latest_version_head_sha = latest_version.and_then(|v| v.head_commit_sha.clone());
    let latest_version_created_at = latest_version.map(|v| v.created_at);

    let mut sorted_notes: Vec<&GitLabMrNote> = notes.iter().filter(|n| n.system).collect();
    sorted_notes.sort_by_key(|n| (n.created_at, n.id));

    let mut saw_dismissed_or_reset_note = false;
    // Keyed by GitLab user ID -> `(lowercased_username, approval_note_created_at)`.
    let mut note_approved_at: BTreeMap<u64, (String, DateTime<Utc>)> = BTreeMap::new();
    for note in sorted_notes {
        match parse_approval_system_note(&note.body) {
            Some(ApprovalSystemNote::Unapproved) => {
                saw_dismissed_or_reset_note = true;
                if let Some(author) = &note.author {
                    note_approved_at.remove(&author.id);
                }
            }
            Some(ApprovalSystemNote::ResetAll) => {
                saw_dismissed_or_reset_note = true;
                note_approved_at.clear();
            }
            Some(ApprovalSystemNote::ResetUsers(targets)) => {
                saw_dismissed_or_reset_note = true;
                note_approved_at
                    .retain(|_, (username_lower, _)| !targets.iter().any(|t| t == username_lower));
            }
            Some(ApprovalSystemNote::Approved) => {
                if let Some(author) = &note.author {
                    note_approved_at.insert(
                        author.id,
                        (author.username.trim().to_ascii_lowercase(), note.created_at),
                    );
                }
            }
            None => {}
        }
    }

    let approvers = match approvals {
        Some(data) => data
            .approved_by
            .iter()
            .map(|entry| {
                let approved_at = entry
                    .approved_at
                    .or_else(|| note_approved_at.get(&entry.user.id).map(|(_, ts)| *ts));
                let approved_commit_sha = approved_at.and_then(|app_at| {
                    sorted_versions
                        .iter()
                        .rev()
                        .find(|v| v.created_at <= app_at)
                        .and_then(|v| v.head_commit_sha.clone())
                });
                MrApprovalReceipt {
                    user: entry.user.clone(),
                    approved_at,
                    approved_commit_sha,
                }
            })
            .collect(),
        None => Vec::new(),
    };

    CorrelatedMrTiming {
        latest_version_head_sha,
        latest_version_created_at,
        approvers,
        saw_dismissed_or_reset_note,
    }
}

/// Input reading for `gitlab-merged-mr-approved` over one project window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MergedMrWindowReading {
    pub(crate) project_id: i64,
    pub(crate) project_path: String,
    /// `None` when no production branch override is set and GitLab returned `default_branch: null`.
    pub(crate) production_branch: Option<String>,
    pub(crate) window_from: DateTime<Utc>,
    pub(crate) window_until: DateTime<Utc>,
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) finished_at: DateTime<Utc>,
    pub(crate) project_error: Option<SourceError>,
    pub(crate) listing_error: Option<SourceError>,
    pub(crate) merge_requests: Vec<MrReceipt>,
}

/// Verdict bucket of one merged merge request, persisted in compact aggregate counts inside
/// [`MergedMrJudged`] so offline replay stays O(1) bounded under `portable::MAX_BYTES` (64 KiB)
/// even for windows with hundreds of merge requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum MrBucket {
    PassedPreMerge,
    PassedEmergencyRetro,
    FailedSelfApproval,
    FailedStaleApproval,
    FailedPostMergeApproval,
    FailedDismissedOrReset,
    FailedBypassed,
    FailedEmergencyPastDeadline,
    InsufficientSubError,
    InsufficientUnverifiableHead,
    InsufficientEmergencyPending,
    InsufficientEmergencyUnverifiedApprover,
    InsufficientEmergencySettingUnset,
}

impl MrBucket {
    fn outcome(self) -> Outcome {
        match self {
            Self::PassedPreMerge | Self::PassedEmergencyRetro => Outcome::Passed,
            Self::FailedSelfApproval
            | Self::FailedStaleApproval
            | Self::FailedPostMergeApproval
            | Self::FailedDismissedOrReset
            | Self::FailedBypassed
            | Self::FailedEmergencyPastDeadline => Outcome::Failed,
            Self::InsufficientSubError
            | Self::InsufficientUnverifiableHead
            | Self::InsufficientEmergencyPending
            | Self::InsufficientEmergencyUnverifiedApprover
            | Self::InsufficientEmergencySettingUnset => Outcome::InsufficientEvidence,
        }
    }

    /// Keep-first priority when trimming large windows to fit 64 KiB: failing MRs stay first,
    /// then insufficient-evidence MRs, then passing MRs.
    fn priority(self) -> u8 {
        match self.outcome() {
            Outcome::Failed => 0,
            Outcome::InsufficientEvidence => 1,
            Outcome::Passed | Outcome::NotApplicable => 2,
        }
    }
}

/// Compact per-MR summary kept inside [`MergedMrJudged::merge_requests`] up to the 64 KiB portable
/// export budget (preserving audit receipt fields: MR IID, author, approvers, approved commit,
/// merged commit, merge time, observation time, and verdict bucket).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CompactMrReceipt {
    mr_iid: i64,
    author: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    approvers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    approved_commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    head_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    merge_commit_sha: Option<String>,
    merged_at: DateTime<Utc>,
    observed_at: DateTime<Utc>,
    bucket: MrBucket,
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

/// Recorded inputs stored inside `CheckResult::judged` for deterministic offline replay of
/// `gitlab-merged-mr-approved`, guaranteed to fit within `portable::MAX_BYTES` (64 KiB).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MergedMrJudged {
    project_id: i64,
    #[serde(default)]
    production_branch_unset: bool,
    #[serde(default)]
    production_branch: Option<String>,
    window_from: DateTime<Utc>,
    window_until: DateTime<Utc>,
    project_error: Option<SourceError>,
    listing_error: Option<SourceError>,
    total_merge_requests: u32,
    passed_pre_merge: u32,
    passed_emergency_retro: u32,
    failed_self_approval: u32,
    failed_stale_approval: u32,
    failed_post_merge_approval: u32,
    failed_dismissed_or_reset: u32,
    failed_bypassed: u32,
    failed_emergency_past_deadline: u32,
    insufficient_sub_error: u32,
    insufficient_unverifiable_head: u32,
    insufficient_emergency_pending: u32,
    insufficient_emergency_unverified_approver: u32,
    insufficient_emergency_setting_unset: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    merge_requests: Vec<CompactMrReceipt>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    omitted_merge_requests: u32,
}

impl MergedMrJudged {
    fn count_for(&self, bucket: MrBucket) -> u32 {
        match bucket {
            MrBucket::PassedPreMerge => self.passed_pre_merge,
            MrBucket::PassedEmergencyRetro => self.passed_emergency_retro,
            MrBucket::FailedSelfApproval => self.failed_self_approval,
            MrBucket::FailedStaleApproval => self.failed_stale_approval,
            MrBucket::FailedPostMergeApproval => self.failed_post_merge_approval,
            MrBucket::FailedDismissedOrReset => self.failed_dismissed_or_reset,
            MrBucket::FailedBypassed => self.failed_bypassed,
            MrBucket::FailedEmergencyPastDeadline => self.failed_emergency_past_deadline,
            MrBucket::InsufficientSubError => self.insufficient_sub_error,
            MrBucket::InsufficientUnverifiableHead => self.insufficient_unverifiable_head,
            MrBucket::InsufficientEmergencyPending => self.insufficient_emergency_pending,
            MrBucket::InsufficientEmergencyUnverifiedApprover => {
                self.insufficient_emergency_unverified_approver
            }
            MrBucket::InsufficientEmergencySettingUnset => {
                self.insufficient_emergency_setting_unset
            }
        }
    }

    fn increment(&mut self, bucket: MrBucket) -> Option<()> {
        let slot = match bucket {
            MrBucket::PassedPreMerge => &mut self.passed_pre_merge,
            MrBucket::PassedEmergencyRetro => &mut self.passed_emergency_retro,
            MrBucket::FailedSelfApproval => &mut self.failed_self_approval,
            MrBucket::FailedStaleApproval => &mut self.failed_stale_approval,
            MrBucket::FailedPostMergeApproval => &mut self.failed_post_merge_approval,
            MrBucket::FailedDismissedOrReset => &mut self.failed_dismissed_or_reset,
            MrBucket::FailedBypassed => &mut self.failed_bypassed,
            MrBucket::FailedEmergencyPastDeadline => &mut self.failed_emergency_past_deadline,
            MrBucket::InsufficientSubError => &mut self.insufficient_sub_error,
            MrBucket::InsufficientUnverifiableHead => &mut self.insufficient_unverifiable_head,
            MrBucket::InsufficientEmergencyPending => &mut self.insufficient_emergency_pending,
            MrBucket::InsufficientEmergencyUnverifiedApprover => {
                &mut self.insufficient_emergency_unverified_approver
            }
            MrBucket::InsufficientEmergencySettingUnset => {
                &mut self.insufficient_emergency_setting_unset
            }
        };
        *slot = slot.checked_add(1)?;
        Some(())
    }

    fn total_passed(&self) -> Option<u32> {
        self.passed_pre_merge
            .checked_add(self.passed_emergency_retro)
    }

    fn total_failed(&self) -> Option<u32> {
        self.failed_self_approval
            .checked_add(self.failed_stale_approval)?
            .checked_add(self.failed_post_merge_approval)?
            .checked_add(self.failed_dismissed_or_reset)?
            .checked_add(self.failed_bypassed)?
            .checked_add(self.failed_emergency_past_deadline)
    }

    fn total_insufficient(&self) -> Option<u32> {
        self.insufficient_sub_error
            .checked_add(self.insufficient_unverifiable_head)?
            .checked_add(self.insufficient_emergency_pending)?
            .checked_add(self.insufficient_emergency_unverified_approver)?
            .checked_add(self.insufficient_emergency_setting_unset)
    }

    fn consistent(&self, params: &EmergencyParams) -> bool {
        if self.project_id <= 0 || self.window_from >= self.window_until {
            return false;
        }
        if self.production_branch_unset {
            if self.production_branch.is_some() || self.total_merge_requests != 0 {
                return false;
            }
        } else if self
            .production_branch
            .as_deref()
            .is_none_or(|b| b.trim().is_empty())
        {
            return false;
        }

        let Some(passed) = self.total_passed() else {
            return false;
        };
        let Some(failed) = self.total_failed() else {
            return false;
        };
        let Some(insufficient) = self.total_insufficient() else {
            return false;
        };
        let Some(sum) = passed
            .checked_add(failed)
            .and_then(|v| v.checked_add(insufficient))
        else {
            return false;
        };
        if sum != self.total_merge_requests {
            return false;
        }

        let Ok(listed_len) = u32::try_from(self.merge_requests.len()) else {
            return false;
        };
        if listed_len
            .checked_add(self.omitted_merge_requests)
            .is_none_or(|total| total != self.total_merge_requests)
        {
            return false;
        }

        // Cross-check emergency counts against the recorded settings so settings tampering fails replay.
        let emergency_path_enabled =
            params.emergency_label.is_some() && params.retrospective_approval_days.is_some();
        if !emergency_path_enabled
            && (self.passed_emergency_retro > 0
                || self.failed_emergency_past_deadline > 0
                || self.insufficient_emergency_pending > 0
                || self.insufficient_emergency_unverified_approver > 0)
        {
            return false;
        }
        if emergency_path_enabled && self.insufficient_emergency_setting_unset > 0 {
            return false;
        }

        let mut seen_iids = BTreeSet::new();
        let mut bucket_listed: BTreeMap<u8, u32> = BTreeMap::new();
        for mr in &self.merge_requests {
            // Permit carried-forward open emergency MRs (`merged_at < window_from`, 325-47) while
            // still rejecting future MRs (`merged_at >= window_until`).
            if mr.mr_iid <= 0
                || !seen_iids.insert(mr.mr_iid)
                || mr.author.trim().is_empty()
                || mr.merged_at >= self.window_until
            {
                return false;
            }
            let key = mr.bucket as u8;
            let count = bucket_listed.entry(key).or_insert(0);
            *count = match count.checked_add(1) {
                Some(next) => next,
                None => return false,
            };
            if *count > self.count_for(mr.bucket) {
                return false;
            }
        }
        true
    }

    fn outcome(&self) -> Option<Outcome> {
        let failed = self.total_failed()?;
        let insufficient = self.total_insufficient()?;
        if failed > 0 {
            Some(Outcome::Failed)
        } else if self.production_branch_unset
            || self.project_error.is_some()
            || self.listing_error.is_some()
            || insufficient > 0
        {
            Some(Outcome::InsufficientEvidence)
        } else {
            Some(Outcome::Passed)
        }
    }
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
struct EvaluatedMr {
    bucket: MrBucket,
    detail: String,
    approvers: Vec<String>,
    approved_commit_sha: Option<String>,
}

fn is_self_approver(author: &GitLabActor, approver: &GitLabActor) -> bool {
    approver.id == author.id || approver.username.eq_ignore_ascii_case(&author.username)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RetroIndependence {
    Independent,
    SelfApproved,
    Unverifiable,
}

/// Verifies whether a recorded retrospective approver is provably independent of the GitLab MR
/// author. Fails closed to [`RetroIndependence::Unverifiable`] whenever no well-formed GitLab
/// provider username was recorded for the retrospective approver (325-48).
fn verify_retro_independence(
    author: &GitLabActor,
    retro: &RetrospectiveApprovalReceipt,
) -> RetroIndependence {
    let provider_username = retro
        .approver_gitlab_username
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let matches_author = provider_username
        .is_some_and(|name| name.eq_ignore_ascii_case(&author.username))
        || retro
            .approver_member_id
            .trim()
            .eq_ignore_ascii_case(&author.username)
        || retro
            .approver_email
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .is_some_and(|email| email.eq_ignore_ascii_case(&author.username));
    if matches_author {
        return RetroIndependence::SelfApproved;
    }
    if provider_username.is_none_or(|value| !super::routes::valid_gitlab_username(value)) {
        return RetroIndependence::Unverifiable;
    }
    RetroIndependence::Independent
}

/// How an evaluated MR affects `gitlab_open_emergency_mrs` persistence, checkpoint advancement,
/// and multi-chunk catch-up carry-forward (325-47, 325-64).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MrEmergencyPersistence {
    /// Inside its retrospective deadline without a verified independent approval: persist in
    /// `gitlab_open_emergency_mrs` for carry-forward across subsequent runs while allowing the
    /// branch checkpoint to advance (325-47, 325-64).
    PendingEmergency,
    /// `emergency_label` or `retrospective_approval_days` is unset: do NOT bloat
    /// `gitlab_open_emergency_mrs`, yet hold checkpoint advancement until settings are configured.
    UnsetEmergencySettings,
    /// Terminal failure (including expired retrospective deadline): evict from
    /// `gitlab_open_emergency_mrs` on commit, while keeping carried-forward MRs attached through
    /// the final catch-up chunk so the latest check in the run records `Outcome::Failed`.
    ResolvedFailed,
    /// Passed or non-emergency insufficient evidence: evict from `gitlab_open_emergency_mrs` and
    /// drop from catch-up carry-forward.
    ResolvedOther,
}

/// Classifies an MR's emergency persistence state at `observed_at`.
pub(crate) fn classify_mr_emergency(
    mr: &MrReceipt,
    settings: &Settings,
    observed_at: DateTime<Utc>,
) -> MrEmergencyPersistence {
    let params = EmergencyParams::from_settings(settings);
    match evaluate_single_mr(mr, &params, observed_at).map(|eval| eval.bucket) {
        Some(
            MrBucket::InsufficientEmergencyPending
            | MrBucket::InsufficientEmergencyUnverifiedApprover,
        ) => MrEmergencyPersistence::PendingEmergency,
        Some(MrBucket::InsufficientEmergencySettingUnset) => {
            MrEmergencyPersistence::UnsetEmergencySettings
        }
        Some(bucket) if bucket.outcome() == Outcome::Failed => {
            MrEmergencyPersistence::ResolvedFailed
        }
        _ => MrEmergencyPersistence::ResolvedOther,
    }
}

fn evaluate_single_mr(
    mr: &MrReceipt,
    params: &EmergencyParams,
    observed_at: DateTime<Utc>,
) -> Option<EvaluatedMr> {
    if let Some(error) = mr.approvals_error {
        return Some(EvaluatedMr {
            bucket: MrBucket::InsufficientSubError,
            detail: format!("MR !{}: approvals could not be read ({error})", mr.mr_iid),
            approvers: Vec::new(),
            approved_commit_sha: None,
        });
    }
    if let Some(error) = mr.versions_error {
        return Some(EvaluatedMr {
            bucket: MrBucket::InsufficientSubError,
            detail: format!(
                "MR !{}: diff versions could not be read ({error})",
                mr.mr_iid
            ),
            approvers: Vec::new(),
            approved_commit_sha: None,
        });
    }
    if let Some(error) = mr.notes_error {
        return Some(EvaluatedMr {
            bucket: MrBucket::InsufficientSubError,
            detail: format!(
                "MR !{}: system notes could not be read ({error})",
                mr.mr_iid
            ),
            approvers: Vec::new(),
            approved_commit_sha: None,
        });
    }
    if let Some(error) = mr.approval_state_error {
        return Some(EvaluatedMr {
            bucket: MrBucket::InsufficientSubError,
            detail: format!(
                "MR !{}: approval state could not be read ({error})",
                mr.mr_iid
            ),
            approvers: Vec::new(),
            approved_commit_sha: None,
        });
    }
    if mr.author.username.trim().is_empty() {
        return Some(EvaluatedMr {
            bucket: MrBucket::InsufficientSubError,
            detail: format!(
                "MR !{}: GitLab did not return an author username",
                mr.mr_iid
            ),
            approvers: Vec::new(),
            approved_commit_sha: None,
        });
    }
    let Some(head_sha) = mr
        .head_sha
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Some(EvaluatedMr {
            bucket: MrBucket::InsufficientSubError,
            detail: format!(
                "MR !{}: GitLab did not return a head commit SHA (sha was null/empty)",
                mr.mr_iid
            ),
            approvers: Vec::new(),
            approved_commit_sha: None,
        });
    };

    // Deduplicate active approvers by GitLab user ID, keeping the latest approval timestamp per user.
    let mut unique_approvers: BTreeMap<u64, &MrApprovalReceipt> = BTreeMap::new();
    for entry in &mr.approvers {
        unique_approvers
            .entry(entry.user.id)
            .and_modify(|existing| {
                if entry.approved_at > existing.approved_at {
                    *existing = entry;
                }
            })
            .or_insert(entry);
    }

    let mut valid_independent: u32 = 0;
    let mut unverifiable_independent: u32 = 0;
    let mut saw_self = false;
    let mut saw_stale = false;
    let mut saw_post_merge = false;
    let mut valid_names: Vec<String> = Vec::new();
    let mut all_approver_names: Vec<String> = Vec::new();
    let mut latest_approved_sha: Option<String> = None;

    for entry in unique_approvers.values() {
        all_approver_names.push(entry.user.username.clone());
        if is_self_approver(&mr.author, &entry.user) {
            saw_self = true;
            continue;
        }
        // Require pre-merge approval timestamp (`approved_at <= merged_at`) and compare against
        // server-recorded push/diff version timing (`/versions`), never client-forged Git
        // `committed_date` and never retroactive current-time `reset_approvals_on_push`.
        let head_status = match (
            entry.approved_at,
            mr.latest_version_created_at,
            mr.latest_version_head_sha.as_deref(),
        ) {
            (Some(approved_at), _, _) if approved_at > mr.merged_at => HeadCheck::PostMerge,
            (Some(approved_at), Some(version_created_at), Some(version_head_sha)) => {
                if version_head_sha != head_sha {
                    HeadCheck::Unverifiable
                } else if approved_at < version_created_at
                    || entry
                        .approved_commit_sha
                        .as_deref()
                        .is_some_and(|sha| sha != head_sha)
                {
                    HeadCheck::Stale
                } else {
                    HeadCheck::Valid
                }
            }
            _ => HeadCheck::Unverifiable,
        };
        match head_status {
            HeadCheck::Valid => {
                valid_independent = valid_independent.checked_add(1)?;
                valid_names.push(entry.user.username.clone());
                latest_approved_sha = Some(head_sha.to_owned());
            }
            HeadCheck::Stale => {
                saw_stale = true;
                if latest_approved_sha.is_none() {
                    latest_approved_sha = entry.approved_commit_sha.clone();
                }
            }
            HeadCheck::PostMerge => saw_post_merge = true,
            HeadCheck::Unverifiable => {
                unverifiable_independent = unverifiable_independent.checked_add(1)?;
            }
        }
    }

    all_approver_names.sort();
    all_approver_names.dedup();
    valid_names.sort();
    valid_names.dedup();

    let required = mr.approvals_required.unwrap_or(1).max(1);
    let bypassed_left = mr.approvals_left.is_some_and(|left| left > 0);
    let rules_overwritten = mr.approval_rules_overwritten == Some(true);

    // Evaluate `approval_rules_overwritten` BEFORE passing so an overwritten rule never passes.
    if !rules_overwritten && !bypassed_left && valid_independent >= required {
        let merge_commit_note = mr
            .merge_commit_sha
            .as_deref()
            .map_or_else(String::new, |sha| format!(", merge commit {sha}"));
        return Some(EvaluatedMr {
            bucket: MrBucket::PassedPreMerge,
            detail: format!(
                "MR !{} (project {}, head {head_sha}{merge_commit_note}, merged {} by {}, author {}, observed {}) approved on merged head by {}",
                mr.mr_iid,
                mr.project_id,
                mr.merged_at.to_rfc3339(),
                mr.merge_user
                    .as_ref()
                    .map_or("unknown", |user| user.username.as_str()),
                mr.author.username,
                mr.observed_at.to_rfc3339(),
                valid_names.join(", "),
            ),
            approvers: valid_names,
            approved_commit_sha: Some(head_sha.to_owned()),
        });
    }

    // Return InsufficientEvidence whenever verifiable + unverifiable independent approvals could
    // satisfy `required` (325-37).
    let potential_independent = valid_independent.checked_add(unverifiable_independent)?;
    if !rules_overwritten
        && !bypassed_left
        && unverifiable_independent > 0
        && potential_independent >= required
    {
        return Some(EvaluatedMr {
            bucket: MrBucket::InsufficientUnverifiableHead,
            detail: format!(
                "MR !{} (head {head_sha}): {valid_independent} verifiable and {unverifiable_independent} unverifiable independent approval(s) could satisfy required {required}, but server-side head commit timing could not be verified",
                mr.mr_iid
            ),
            approvers: all_approver_names,
            approved_commit_sha: latest_approved_sha,
        });
    }

    // Emergency-label retrospective-approval path.
    if let Some(emergency_label) = params.emergency_label.as_deref()
        && mr
            .labels
            .iter()
            .any(|label| label.trim().eq_ignore_ascii_case(emergency_label))
    {
        let Some(days) = params.retrospective_approval_days else {
            return Some(EvaluatedMr {
                bucket: MrBucket::InsufficientEmergencySettingUnset,
                detail: format!(
                    "MR !{} carries emergency label '{emergency_label}', but retrospective_approval_days is not set",
                    mr.mr_iid
                ),
                approvers: all_approver_names,
                approved_commit_sha: latest_approved_sha,
            });
        };
        let window = Duration::try_days(i64::from(days))?;
        let deadline = mr.merged_at.checked_add_signed(window)?;
        if let Some(retro) = &mr.retrospective_approval
            && retro.approved_at >= mr.merged_at
            && retro.approved_at <= deadline
        {
            match verify_retro_independence(&mr.author, retro) {
                RetroIndependence::Independent => {
                    let approver = retro
                        .approver_gitlab_username
                        .as_deref()
                        .unwrap_or(retro.approver_member_id.as_str());
                    return Some(EvaluatedMr {
                        bucket: MrBucket::PassedEmergencyRetro,
                        detail: format!(
                            "MR !{} (project {}, emergency label '{emergency_label}', head {head_sha}, merged {}, observed {}) approved after the merge: approval by {}, recorded by member {} at {} (deadline {}){}",
                            mr.mr_iid,
                            mr.project_id,
                            mr.merged_at.to_rfc3339(),
                            mr.observed_at.to_rfc3339(),
                            approver,
                            retro.approver_member_id,
                            retro.approved_at.to_rfc3339(),
                            deadline.to_rfc3339(),
                            retro
                                .approval_url
                                .as_deref()
                                .map(|url| format!(", given at {url}"))
                                .unwrap_or_default(),
                        ),
                        approvers: vec![approver.to_owned()],
                        approved_commit_sha: Some(head_sha.to_owned()),
                    });
                }
                RetroIndependence::Unverifiable => {
                    return if observed_at <= deadline {
                        Some(EvaluatedMr {
                            bucket: MrBucket::InsufficientEmergencyUnverifiedApprover,
                            detail: format!(
                                "MR !{} (emergency label '{emergency_label}', merged {}) has a retrospective approval recorded by member {} without a valid GitLab username of the approver, so approver independence from author '{}' cannot be verified; awaits valid independent retrospective approval until {}",
                                mr.mr_iid,
                                mr.merged_at.to_rfc3339(),
                                retro.approver_member_id,
                                mr.author.username,
                                deadline.to_rfc3339(),
                            ),
                            approvers: all_approver_names,
                            approved_commit_sha: latest_approved_sha,
                        })
                    } else {
                        Some(EvaluatedMr {
                            bucket: MrBucket::FailedEmergencyPastDeadline,
                            detail: format!(
                                "MR !{} (emergency label '{emergency_label}', merged {}) passed retrospective approval deadline {} without an independent retrospective approval (the one recorded by member {} names no valid GitLab username)",
                                mr.mr_iid,
                                mr.merged_at.to_rfc3339(),
                                deadline.to_rfc3339(),
                                retro.approver_member_id,
                            ),
                            approvers: all_approver_names,
                            approved_commit_sha: latest_approved_sha,
                        })
                    };
                }
                RetroIndependence::SelfApproved => {
                    return if observed_at <= deadline {
                        Some(EvaluatedMr {
                            bucket: MrBucket::InsufficientEmergencyPending,
                            detail: format!(
                                "MR !{} (emergency label '{emergency_label}', merged {}) only has {} and awaits independent retrospective approval until {}",
                                mr.mr_iid,
                                mr.merged_at.to_rfc3339(),
                                retro.own_approval(&mr.author),
                                deadline.to_rfc3339(),
                            ),
                            approvers: all_approver_names,
                            approved_commit_sha: latest_approved_sha,
                        })
                    } else {
                        Some(EvaluatedMr {
                            bucket: MrBucket::FailedEmergencyPastDeadline,
                            detail: format!(
                                "MR !{} (emergency label '{emergency_label}', merged {}) passed retrospective approval deadline {} with only {}",
                                mr.mr_iid,
                                mr.merged_at.to_rfc3339(),
                                deadline.to_rfc3339(),
                                retro.own_approval(&mr.author),
                            ),
                            approvers: all_approver_names,
                            approved_commit_sha: latest_approved_sha,
                        })
                    };
                }
            }
        }
        return if observed_at <= deadline {
            Some(EvaluatedMr {
                bucket: MrBucket::InsufficientEmergencyPending,
                detail: format!(
                    "MR !{} (emergency label '{emergency_label}', merged {}) awaits independent retrospective approval until {}",
                    mr.mr_iid,
                    mr.merged_at.to_rfc3339(),
                    deadline.to_rfc3339(),
                ),
                approvers: all_approver_names,
                approved_commit_sha: latest_approved_sha,
            })
        } else {
            Some(EvaluatedMr {
                bucket: MrBucket::FailedEmergencyPastDeadline,
                detail: format!(
                    "MR !{} (emergency label '{emergency_label}', merged {}) passed retrospective approval deadline {} without independent retrospective approval",
                    mr.mr_iid,
                    mr.merged_at.to_rfc3339(),
                    deadline.to_rfc3339(),
                ),
                approvers: all_approver_names,
                approved_commit_sha: latest_approved_sha,
            })
        };
    }

    // If operator configured retro days or recorded a retrospective approval without setting the
    // emergency label, refuse to guess whether the MR qualifies as an emergency change.
    if params.emergency_label.is_none()
        && (mr.retrospective_approval.is_some() || params.retrospective_approval_days.is_some())
    {
        return Some(EvaluatedMr {
            bucket: MrBucket::InsufficientEmergencySettingUnset,
            detail: format!(
                "MR !{} lacks pre-merge approval and emergency_label setting is not set",
                mr.mr_iid
            ),
            approvers: all_approver_names,
            approved_commit_sha: latest_approved_sha,
        });
    }

    let (bucket, failure_reason) = if rules_overwritten {
        (
            MrBucket::FailedBypassed,
            format!(
                "MR !{} (head {head_sha}, author {}, merged by {}) overwrote project approval rules (approval_rules_overwritten=true)",
                mr.mr_iid,
                mr.author.username,
                mr.merge_user
                    .as_ref()
                    .map_or("unknown", |user| user.username.as_str()),
            ),
        )
    } else if bypassed_left {
        (
            MrBucket::FailedBypassed,
            format!(
                "MR !{} (head {head_sha}, author {}, merged by {}) bypassed required approvals",
                mr.mr_iid,
                mr.author.username,
                mr.merge_user
                    .as_ref()
                    .map_or("unknown", |user| user.username.as_str()),
            ),
        )
    } else if saw_stale {
        (
            MrBucket::FailedStaleApproval,
            format!(
                "MR !{} (head {head_sha}, author {}) only has approval given before a later push or to an older commit",
                mr.mr_iid, mr.author.username,
            ),
        )
    } else if saw_post_merge {
        (
            MrBucket::FailedPostMergeApproval,
            format!(
                "MR !{} (head {head_sha}, author {}) only has approval recorded after merge (approved_at > merged_at)",
                mr.mr_iid, mr.author.username,
            ),
        )
    } else if mr.saw_dismissed_or_reset_note {
        (
            MrBucket::FailedDismissedOrReset,
            format!(
                "MR !{} (head {head_sha}, author {}) had its approval dismissed or reset before merge",
                mr.mr_iid, mr.author.username,
            ),
        )
    } else if saw_self {
        (
            MrBucket::FailedSelfApproval,
            format!(
                "MR !{} (head {head_sha}, author {}) only has self-approval by its author",
                mr.mr_iid, mr.author.username,
            ),
        )
    } else {
        (
            MrBucket::FailedBypassed,
            format!(
                "MR !{} (head {head_sha}, author {}, merged by {}) was merged without independent approval (approvals bypassed)",
                mr.mr_iid,
                mr.author.username,
                mr.merge_user
                    .as_ref()
                    .map_or("unknown", |user| user.username.as_str()),
            ),
        )
    };
    Some(EvaluatedMr {
        bucket,
        detail: failure_reason,
        approvers: all_approver_names,
        approved_commit_sha: latest_approved_sha,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeadCheck {
    Valid,
    Stale,
    PostMerge,
    Unverifiable,
}

/// Evaluates `gitlab-merged-mr-approved` for one project window and returns a replayable
/// [`CheckResult`] guaranteed to fit within `portable::MAX_BYTES` (64 KiB).
pub(crate) fn evaluate_merged_mr_approved(
    reading: &MergedMrWindowReading,
    settings: Settings,
) -> CheckResult {
    let mut mrs = reading.merge_requests.clone();
    mrs.sort_by_key(|mr| mr.mr_iid);
    mrs.dedup_by_key(|mr| mr.mr_iid);
    for mr in &mut mrs {
        mr.labels = normalize_labels(&mr.labels);
    }

    let production_branch = reading
        .production_branch
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let production_branch_unset = production_branch.is_none();

    let mut coverage = Coverage::complete();
    let observed_any = !mrs.is_empty();
    if let Some(error) = reading.project_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
    }
    if let Some(error) = reading.listing_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
    }
    for mr in &mrs {
        for err in [
            mr.approvals_error,
            mr.versions_error,
            mr.notes_error,
            mr.approval_state_error,
        ]
        .into_iter()
        .flatten()
        {
            coverage = coverage.and(true, coverage_reason(err));
        }
    }

    let params = EmergencyParams::from_settings(&settings);
    let total_merge_requests = u32::try_from(mrs.len()).unwrap_or(u32::MAX);
    let mut judged = MergedMrJudged {
        project_id: reading.project_id,
        production_branch_unset,
        production_branch: production_branch.clone(),
        window_from: reading.window_from,
        window_until: reading.window_until,
        project_error: reading.project_error,
        listing_error: reading.listing_error,
        total_merge_requests,
        passed_pre_merge: 0,
        passed_emergency_retro: 0,
        failed_self_approval: 0,
        failed_stale_approval: 0,
        failed_post_merge_approval: 0,
        failed_dismissed_or_reset: 0,
        failed_bypassed: 0,
        failed_emergency_past_deadline: 0,
        insufficient_sub_error: 0,
        insufficient_unverifiable_head: 0,
        insufficient_emergency_pending: 0,
        insufficient_emergency_unverified_approver: 0,
        insufficient_emergency_setting_unset: 0,
        merge_requests: Vec::new(),
        omitted_merge_requests: 0,
    };

    let mut fixed_observations = Vec::new();
    if let Some(error) = reading.project_error {
        fixed_observations.push(Observation {
            key: "project-error".to_owned(),
            label: "Project unreadable".to_owned(),
            detail: format!(
                "Project {} (ID {}): {error}",
                reading.project_path, reading.project_id
            ),
            source: MR_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        });
    } else if production_branch_unset {
        fixed_observations.push(Observation {
            key: "production-branch-unset".to_owned(),
            label: "Production branch unset".to_owned(),
            detail: format!(
                "Project {} (ID {}) has no production_branch override and GitLab default_branch is null; configure production_branch or initialize the repository.",
                reading.project_path, reading.project_id
            ),
            source: MR_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        });
    }
    if let Some(error) = reading.listing_error {
        fixed_observations.push(Observation {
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

    // Evaluate each MR and order keep-first: failed -> insufficient -> passed, then by mr_iid.
    let mut mr_entries: Vec<(u8, i64, CompactMrReceipt, Observation)> =
        Vec::with_capacity(mrs.len());
    for mr in &mrs {
        let evaluated_mr =
            evaluate_single_mr(mr, &params, reading.finished_at).unwrap_or_else(|| EvaluatedMr {
                bucket: MrBucket::InsufficientSubError,
                detail: format!("MR !{}: arithmetic or timestamp overflow", mr.mr_iid),
                approvers: Vec::new(),
                approved_commit_sha: None,
            });
        let _ = judged.increment(evaluated_mr.bucket);
        let compact_author = if mr.author.username.trim().is_empty() {
            format!("user-{}", mr.author.id)
        } else {
            mr.author.username.trim().to_owned()
        };
        let compact = CompactMrReceipt {
            mr_iid: mr.mr_iid,
            author: compact_author,
            approvers: evaluated_mr.approvers,
            approved_commit_sha: evaluated_mr.approved_commit_sha,
            head_sha: mr.head_sha.clone(),
            merge_commit_sha: mr.merge_commit_sha.clone(),
            merged_at: mr.merged_at,
            observed_at: mr.observed_at.min(reading.finished_at),
            bucket: evaluated_mr.bucket,
        };
        let observation = Observation {
            key: format!("mr-{}", mr.mr_iid),
            label: format!("Merge request !{}", mr.mr_iid),
            detail: evaluated_mr.detail,
            source: format!(
                "{MR_SOURCE}, project {} MR !{}",
                reading.project_id, mr.mr_iid
            ),
            observed_at: mr.observed_at.min(reading.finished_at),
        };
        mr_entries.push((
            evaluated_mr.bucket.priority(),
            mr.mr_iid,
            compact,
            observation,
        ));
    }
    mr_entries.sort_by_key(|(priority, iid, _, _)| (*priority, *iid));

    let evaluated = judged.outcome().unwrap_or(Outcome::InsufficientEvidence);
    let mut blocking_settings: Vec<&'static str> = Vec::new();
    if evaluated == Outcome::InsufficientEvidence && judged.insufficient_emergency_setting_unset > 0
    {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
        if params.emergency_label.is_none() {
            blocking_settings.push(EMERGENCY_LABEL.key);
        }
        if params.retrospective_approval_days.is_none() {
            blocking_settings.push(RETROSPECTIVE_APPROVAL_DAYS.key);
        }
    }
    let branch_display = production_branch.as_deref().unwrap_or("(unset)");
    let description = format!(
        "GitLab merged merge request approval check for {} (project {}, branch {}, {} MR(s) in window).",
        reading.project_path,
        reading.project_id,
        branch_display,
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

    let build_with_kept = |kept: usize| -> CheckResult {
        let mut candidate_judged = judged.clone();
        let omitted = mr_entries.len().saturating_sub(kept);
        candidate_judged.merge_requests = mr_entries
            .iter()
            .take(kept)
            .map(|(_, _, compact, _)| compact.clone())
            .collect();
        candidate_judged.omitted_merge_requests = u32::try_from(omitted).unwrap_or(u32::MAX);

        let mut observations = fixed_observations.clone();
        observations.extend(
            mr_entries
                .iter()
                .take(kept)
                .map(|(_, _, _, obs)| obs.clone()),
        );
        if omitted > 0 {
            observations.push(Observation {
                key: "mrs-not-listed".to_owned(),
                label: "Additional merge requests omitted".to_owned(),
                detail: format!(
                    "{omitted} additional merge request(s) omitted from this record so the export fits within 64 KiB; all {} MR(s) remain accounted for in the judged summary counts.",
                    mr_entries.len()
                ),
                source: MR_SOURCE.to_owned(),
                observed_at: reading.finished_at,
            });
        }
        if observations.is_empty() {
            observations.push(Observation {
                key: "window-summary".to_owned(),
                label: "Merged merge requests in window".to_owned(),
                detail: format!(
                    "No merge requests merged to '{branch_display}' between {} and {}.",
                    reading.window_from.to_rfc3339(),
                    reading.window_until.to_rfc3339(),
                ),
                source: MR_SOURCE.to_owned(),
                observed_at: reading.finished_at,
            });
        }
        CheckResult::new(
            collection.clone(),
            evaluated,
            observations,
            description.clone(),
        )
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
        .with_judged(serde_json::to_value(&candidate_judged).expect("MergedMrJudged serializes"))
    };

    let result = fit_by_binary_search(mr_entries.len(), build_with_kept);
    // Failures take precedence over unknowns in the outcome. Only a fully judged
    // window can name resources, and the trimmed receipt may omit failing MRs.
    if evaluated != Outcome::Failed
        || result.collection().coverage != Coverage::complete()
        || production_branch_unset
        || judged.total_insufficient() != Some(0)
        || judged
            .total_failed()
            .is_none_or(|n| n as usize > FAILING_RESOURCES_MAX)
        || reading.project_id <= 0
        || mrs
            .iter()
            .any(|mr| mr.project_id != reading.project_id || mr.mr_iid <= 0)
    {
        return result;
    }
    // GitLab IIDs are unique only within their project.
    let resources = mr_entries
        .iter()
        .filter(|(_, _, mr, _)| mr.bucket.outcome() == Outcome::Failed)
        .map(|(_, iid, _, _)| {
            FailingResource::new(
                format!("merge-request/{}/{iid}", reading.project_id),
                format!("!{iid}"),
            )
        })
        .collect();
    portable::without_unfit_resources(
        WORST_CASE_WORKSPACE_ID,
        result.with_failing_resources(Some(resources)),
    )
}

/// Binary-searches the largest `kept` count in `0..=total` whose exported portable bundle stays
/// within `portable::MAX_BYTES` (64 KiB) for any valid workspace ID.
fn fit_by_binary_search(total: usize, build: impl Fn(usize) -> CheckResult) -> CheckResult {
    let full = build(total);
    if portable::fits(WORST_CASE_WORKSPACE_ID, &full) {
        return full;
    }
    let mut low = 0usize;
    let mut high = total;
    while low < high {
        let mid = low + (high - low).div_ceil(2);
        let candidate = build(mid);
        if portable::fits(WORST_CASE_WORKSPACE_ID, &candidate) {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    build(low)
}

fn judge_merged_mr_approved(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(&MERGED_MR_PARAMETERS) {
        return None;
    }
    let inputs: MergedMrJudged = serde_json::from_value(judged.judged.clone()).ok()?;
    let params = EmergencyParams::from_settings(&judged.settings);
    if !inputs.consistent(&params) {
        return None;
    }
    inputs.outcome()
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
pub(crate) struct ApprovalRuleReading {
    pub(crate) project_id: i64,
    pub(crate) project_path: String,
    /// `None` when no production branch override is set and GitLab returned `default_branch: null`.
    pub(crate) production_branch: Option<String>,
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) finished_at: DateTime<Utc>,
    pub(crate) project_error: Option<SourceError>,
    pub(crate) protected_branches: Listing<GitLabProtectedBranch>,
    pub(crate) approval_rules: Listing<GitLabApprovalRule>,
    /// Error from `GET /projects/:id/approvals` (required for `disable_overriding_approvers_per_merge_request`
    /// and for confirming `PlanUnavailable` on GitLab Free).
    pub(crate) project_approvals_error: Option<SourceError>,
    /// `disable_overriding_approvers_per_merge_request` from `GET /projects/:id/approvals`.
    pub(crate) disable_overriding_approvers_per_merge_request: Option<bool>,
}

/// Compact O(1) judged inputs for historical `gitlab-approval-rule-on-production-branch@1` replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApprovalRuleJudged {
    project_id: i64,
    #[serde(default)]
    production_branch_unset: bool,
    #[serde(default)]
    production_branch: Option<String>,
    plan_unavailable: bool,
    source_incomplete: bool,
    #[allow(dead_code)]
    production_is_protected: bool,
    qualifying_rule_count: u32,
    qualifying_approvals_required: Vec<u32>,
}

impl ApprovalRuleJudged {
    fn consistent(&self) -> bool {
        if self.project_id <= 0 {
            return false;
        }
        if self.production_branch_unset {
            if self.production_branch.is_some()
                || self.qualifying_rule_count != 0
                || !self.qualifying_approvals_required.is_empty()
            {
                return false;
            }
        } else if self
            .production_branch
            .as_deref()
            .is_none_or(|b| b.trim().is_empty())
        {
            return false;
        }
        let strictly_sorted = self
            .qualifying_approvals_required
            .windows(2)
            .all(|pair| pair[0] < pair[1]);
        if !strictly_sorted {
            return false;
        }
        let Ok(distinct_len) = u32::try_from(self.qualifying_approvals_required.len()) else {
            return false;
        };
        (self.qualifying_rule_count == 0) == (distinct_len == 0)
            && distinct_len <= self.qualifying_rule_count
    }

    fn outcome(&self, settings: &Settings) -> Outcome {
        if self.plan_unavailable || self.source_incomplete || self.production_branch_unset {
            return Outcome::InsufficientEvidence;
        }
        // Unset `required_approvals` MUST return InsufficientEvidence naming the parameter (no
        // invented >= 1 fallback default, per 325-22). Reject max == 0 or out-of-vendor-bound
        // ranges (1..=100, per 325-22 & 325-44).
        let Some((min, max)) = settings.range(REQUIRED_APPROVALS_RANGE.key) else {
            return Outcome::InsufficientEvidence;
        };
        if min == 0 || max == 0 || min > max || max > MAX_APPROVALS_REQUIRED {
            return Outcome::InsufficientEvidence;
        }
        let min_required = u32::from(min);
        let max_allowed = u32::from(max);
        let satisfies = self
            .qualifying_approvals_required
            .iter()
            .any(|&required| required >= min_required && required <= max_allowed);
        if satisfies {
            Outcome::Passed
        } else {
            Outcome::Failed
        }
    }
}

/// Compact O(1) judged inputs for `gitlab-approval-rule-on-production-branch@2`.
/// Storing the sorted, deduplicated `approvals_required` values across qualifying rules (bounded
/// by GitLab's 0..=100 limit) plus `disable_overriding_approvers_per_merge_request` keeps `judged`
/// under ~450 bytes regardless of project rule count.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApprovalRuleJudgedV2 {
    project_id: i64,
    #[serde(default)]
    production_branch_unset: bool,
    #[serde(default)]
    production_branch: Option<String>,
    plan_unavailable: bool,
    source_incomplete: bool,
    production_is_protected: bool,
    qualifying_rule_count: u32,
    qualifying_approvals_required: Vec<u32>,
    disable_overriding_approvers_per_merge_request: Option<bool>,
}

impl ApprovalRuleJudgedV2 {
    fn consistent(&self) -> bool {
        if self.project_id <= 0 {
            return false;
        }
        if self.production_branch_unset {
            if self.production_branch.is_some()
                || self.qualifying_rule_count != 0
                || !self.qualifying_approvals_required.is_empty()
            {
                return false;
            }
        } else if self
            .production_branch
            .as_deref()
            .is_none_or(|b| b.trim().is_empty())
        {
            return false;
        }
        if (self.plan_unavailable || self.source_incomplete || self.production_branch_unset)
            && self
                .disable_overriding_approvers_per_merge_request
                .is_some()
        {
            return false;
        }
        let strictly_sorted = self
            .qualifying_approvals_required
            .windows(2)
            .all(|pair| pair[0] < pair[1]);
        if !strictly_sorted {
            return false;
        }
        let Ok(distinct_len) = u32::try_from(self.qualifying_approvals_required.len()) else {
            return false;
        };
        (self.qualifying_rule_count == 0) == (distinct_len == 0)
            && distinct_len <= self.qualifying_rule_count
    }

    fn outcome(&self, settings: &Settings) -> Outcome {
        if self.plan_unavailable || self.source_incomplete || self.production_branch_unset {
            return Outcome::InsufficientEvidence;
        }
        let Some((min, max)) = settings.range(REQUIRED_APPROVALS_RANGE.key) else {
            return Outcome::InsufficientEvidence;
        };
        if min == 0 || max == 0 || min > max || max > MAX_APPROVALS_REQUIRED {
            return Outcome::InsufficientEvidence;
        }
        let min_required = u32::from(min);
        let max_allowed = u32::from(max);
        let satisfies = self
            .qualifying_approvals_required
            .iter()
            .any(|&required| required >= min_required && required <= max_allowed);
        if !satisfies || self.disable_overriding_approvers_per_merge_request == Some(false) {
            Outcome::Failed
        } else if self.disable_overriding_approvers_per_merge_request == Some(true) {
            Outcome::Passed
        } else {
            Outcome::InsufficientEvidence
        }
    }
}

/// Whether a rule can hold a merge request back. GitLab approves a `regular` rule by itself when
/// it has fewer eligible approvers than it needs approvals; an `any_approver` rule has no list.
/// Source: <https://docs.gitlab.com/user/project/merge_requests/approvals/>
#[derive(Clone, Copy, PartialEq, Eq)]
enum Approvable {
    Yes,
    No,
    /// GitLab did not say who can approve, or named only some of them.
    Unknown,
}

fn approvable(rule: &GitLabApprovalRule) -> Approvable {
    let eligible = u32::try_from(rule.eligible_approver_ids.len()).unwrap_or(u32::MAX);
    if rule.rule_type != "regular" || eligible >= rule.approvals_required {
        Approvable::Yes
    } else if rule.eligible_approvers_known {
        Approvable::No
    } else {
        Approvable::Unknown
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
/// - On GitLab Free, records `InsufficientEvidence` with `CoverageReason::OutOfLicence` and
///   `"approval rules not available on this plan"`.
/// - When `required_approvals` is unset, records `InsufficientEvidence` naming `required_approvals`.
/// - When `production_branch` is unset and `default_branch` is `null`, records
///   `InsufficientEvidence` naming the unset production/default branch.
/// - Bounded to `portable::MAX_BYTES` (64 KiB) via binary-search observation trimming.
pub(crate) fn evaluate_approval_rule_on_production_branch(
    reading: &ApprovalRuleReading,
    settings: Settings,
) -> CheckResult {
    let production_branch = reading
        .production_branch
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let production_branch_unset = production_branch.is_none();

    let plan_unavailable = reading.approval_rules.error == Some(SourceError::PlanUnavailable)
        || reading.project_approvals_error == Some(SourceError::PlanUnavailable);
    let mut coverage = Coverage::complete();
    let observed_any = !reading.protected_branches.items.is_empty()
        || !reading.approval_rules.items.is_empty()
        || reading
            .disable_overriding_approvers_per_merge_request
            .is_some();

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
        if let Some(error) = reading.project_approvals_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
        }
    }

    let source_unread = reading.project_error.is_some()
        || reading.protected_branches.error.is_some()
        || reading.approval_rules.error.is_some()
        || reading.project_approvals_error.is_some();

    let production_is_protected = production_branch.as_deref().is_some_and(|branch| {
        reading
            .protected_branches
            .items
            .iter()
            .any(|pb| branch_pattern_matches(&pb.name, branch))
    });

    let matched_rules: Vec<&GitLabApprovalRule> =
        if plan_unavailable || source_unread || production_branch_unset {
            Vec::new()
        } else {
            let branch = production_branch.as_deref().unwrap_or_default();
            let mut matched: Vec<&GitLabApprovalRule> = reading
                .approval_rules
                .items
                .iter()
                .filter(|rule| rule_applies_to_branch(rule, branch, production_is_protected))
                .collect();
            matched.sort_by_key(|rule| rule.id);
            matched.dedup_by_key(|rule| rule.id);
            matched
        };

    let range = settings.range(REQUIRED_APPROVALS_RANGE.key);
    let in_range = |rule: &GitLabApprovalRule| {
        range.is_some_and(|(min, max)| {
            (u32::from(min)..=u32::from(max)).contains(&rule.approvals_required)
        })
    };
    // Only a rule whose approvers are unknown can still meet the setting: the answer depends on it.
    let approvers_unknown = !matched_rules
        .iter()
        .any(|rule| in_range(rule) && approvable(rule) == Approvable::Yes)
        && matched_rules
            .iter()
            .any(|rule| in_range(rule) && approvable(rule) == Approvable::Unknown)
        && reading.disable_overriding_approvers_per_merge_request != Some(false);
    if approvers_unknown {
        coverage = coverage.and(observed_any, CoverageReason::NotStated);
    }
    let source_incomplete = source_unread || approvers_unknown;
    let qualifying_rules: Vec<&GitLabApprovalRule> = if approvers_unknown {
        Vec::new()
    } else {
        matched_rules
            .iter()
            .copied()
            .filter(|rule| approvable(rule) == Approvable::Yes)
            .collect()
    };
    let qualifying_approvals_required: Vec<u32> = qualifying_rules
        .iter()
        .map(|rule| rule.approvals_required)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let judged = ApprovalRuleJudgedV2 {
        project_id: reading.project_id,
        production_branch_unset,
        production_branch: production_branch.clone(),
        plan_unavailable,
        source_incomplete,
        production_is_protected,
        qualifying_rule_count: u32::try_from(qualifying_rules.len()).unwrap_or(u32::MAX),
        qualifying_approvals_required,
        disable_overriding_approvers_per_merge_request: if plan_unavailable
            || source_incomplete
            || production_branch_unset
        {
            None
        } else {
            reading.disable_overriding_approvers_per_merge_request
        },
    };
    let evaluated = judged.outcome(&settings);

    let mut fixed_observations = Vec::new();
    if plan_unavailable {
        fixed_observations.push(Observation {
            key: "plan-limit".to_owned(),
            label: "GitLab plan limit".to_owned(),
            detail: format!(
                "{PLAN_UNAVAILABLE_DETAIL} (project {} ID {} requires GitLab Premium or Ultimate for approval rules)",
                reading.project_path, reading.project_id
            ),
            source: APPROVAL_RULES_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        });
    } else if let Some(error) = reading.project_error {
        fixed_observations.push(Observation {
            key: "source-error".to_owned(),
            label: "Project unreadable".to_owned(),
            detail: format!(
                "Project {} (ID {}): {error}",
                reading.project_path, reading.project_id
            ),
            source: APPROVAL_RULES_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        });
    } else if production_branch_unset {
        fixed_observations.push(Observation {
            key: "production-branch-unset".to_owned(),
            label: "Production branch unset".to_owned(),
            detail: format!(
                "Project {} (ID {}) has no production_branch override and GitLab default_branch is null; configure production_branch or initialize the repository.",
                reading.project_path, reading.project_id
            ),
            source: APPROVAL_RULES_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        });
    } else if let Some(error) = reading.protected_branches.error {
        let extra = if error == SourceError::ScopeDenied {
            " (GET /projects/:id/protected_branches requires at least the Maintainer role on GitLab)"
        } else {
            ""
        };
        fixed_observations.push(Observation {
            key: "source-error".to_owned(),
            label: "Protected branches unreadable".to_owned(),
            detail: format!(
                "Project {} (ID {}): {error}{extra}",
                reading.project_path, reading.project_id
            ),
            source: APPROVAL_RULES_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        });
    } else if let Some(error) = reading.approval_rules.error {
        fixed_observations.push(Observation {
            key: "source-error".to_owned(),
            label: "Approval rules unreadable".to_owned(),
            detail: format!(
                "Project {} (ID {}): {error}",
                reading.project_path, reading.project_id
            ),
            source: APPROVAL_RULES_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        });
    } else if let Some(error) = reading.project_approvals_error {
        fixed_observations.push(Observation {
            key: "source-error".to_owned(),
            label: "Project approval settings unreadable".to_owned(),
            detail: format!(
                "Project {} (ID {}): {error}",
                reading.project_path, reading.project_id
            ),
            source: PROJECT_APPROVALS_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        });
    } else if range.is_none() {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
        fixed_observations.push(Observation {
            key: "setting-missing".to_owned(),
            label: "Setting not set".to_owned(),
            detail: "required_approvals is not set; set a range (1 to 100) on this test's page before this check can pass.".to_owned(),
            source: "Open Compliance test settings".to_owned(),
            observed_at: reading.finished_at,
        });
    } else if matched_rules.is_empty() {
        fixed_observations.push(Observation {
            key: "no-matching-rule".to_owned(),
            label: "Production branch approval rules".to_owned(),
            detail: format!(
                "No any_approver or regular approval rule applies to production branch '{}' (protected: {}).",
                production_branch.as_deref().unwrap_or("(unset)"),
                production_is_protected
            ),
            source: APPROVAL_RULES_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        });
    }

    let short_circuited = !fixed_observations.is_empty();

    // Build trimmable per-rule observations only when not already short-circuited by error/plan/unset.
    let rule_observations: Vec<Observation> = if !short_circuited {
        matched_rules
            .iter()
            .map(|rule| {
                let branches: Vec<&str> = rule
                    .protected_branches
                    .iter()
                    .map(|pb| pb.name.as_str())
                    .collect();
                Observation {
                    key: format!("approval-rule-{}", rule.id),
                    label: format!("Approval rule '{}'", rule.name),
                    detail: format!(
                        "type={}, approvals_required={}, all_protected_branches={}, branches=[{}], eligible_approver_count={}{}",
                        rule.rule_type,
                        rule.approvals_required,
                        rule.applies_to_all_protected_branches,
                        branches.join(", "),
                        rule.eligible_approver_ids.len(),
                        match approvable(rule) {
                            Approvable::Yes => "",
                            Approvable::No => " (not counted: GitLab approves a rule by itself when fewer people can approve it than it needs)",
                            Approvable::Unknown => " (undecided: GitLab did not name everyone who can approve it)",
                        },
                    ),
                    source: APPROVAL_RULES_SOURCE.to_owned(),
                    observed_at: reading.finished_at,
                }
            })
            .collect()
    } else {
        Vec::new()
    };

    let has_terminal_condition = plan_unavailable
        || reading.project_error.is_some()
        || production_branch_unset
        || reading.protected_branches.error.is_some()
        || reading.approval_rules.error.is_some()
        || reading.project_approvals_error.is_some()
        || range.is_none();

    if !has_terminal_condition {
        let override_detail = match reading.disable_overriding_approvers_per_merge_request {
            Some(true) => "disable_overriding_approvers_per_merge_request=true (per-merge-request approval rule overrides are prevented by 'Prevent editing approval rules in merge requests').".to_owned(),
            Some(false) => "disable_overriding_approvers_per_merge_request=false (merge request authors can override default approval rules per merge request unless 'Prevent editing approval rules in merge requests' is enabled).".to_owned(),
            None => "disable_overriding_approvers_per_merge_request=missing (GitLab omitted disable_overriding_approvers_per_merge_request from project approval settings; enable 'Prevent editing approval rules in merge requests' and verify the API response).".to_owned(),
        };
        fixed_observations.push(Observation {
            key: "mr-override-setting".to_owned(),
            label: "Merge request approval rule override setting".to_owned(),
            detail: override_detail,
            source: PROJECT_APPROVALS_SOURCE.to_owned(),
            observed_at: reading.finished_at,
        });
    }

    let branch_display = production_branch.as_deref().unwrap_or("(unset)");
    let description = format!(
        "GitLab production branch approval rule check for {} (project {}, branch {}).",
        reading.project_path, reading.project_id, branch_display,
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
    let judged_json = serde_json::to_value(&judged).expect("ApprovalRuleJudgedV2 serializes");

    let result = fit_by_binary_search(rule_observations.len(), |kept| {
        let mut observations = fixed_observations.clone();
        observations.extend(rule_observations.iter().take(kept).cloned());
        let omitted = rule_observations.len().saturating_sub(kept);
        if omitted > 0 {
            observations.push(Observation {
                key: "rules-not-listed".to_owned(),
                label: "Additional approval rules omitted".to_owned(),
                detail: format!(
                    "{omitted} additional qualifying approval rule(s) omitted so the export fits within 64 KiB; all {} qualifying rule(s) remain evaluated.",
                    rule_observations.len()
                ),
                source: APPROVAL_RULES_SOURCE.to_owned(),
                observed_at: reading.finished_at,
            });
        }
        CheckResult::new(
            collection.clone(),
            evaluated,
            observations,
            description.clone(),
        )
        .with_settings(settings.clone())
        .with_blocking_settings([REQUIRED_APPROVALS_RANGE.key])
        .with_judged(judged_json.clone())
    });
    // A missing matching rule can fail even when the override setting was unreadable.
    if judged
        .disable_overriding_approvers_per_merge_request
        .is_none()
    {
        return result;
    }
    with_failing_project(result, reading.project_id, &reading.project_path)
}

fn with_failing_project(result: CheckResult, project_id: i64, path: &str) -> CheckResult {
    if project_id <= 0
        || result.outcome() != Outcome::Failed
        || result.collection().coverage != Coverage::complete()
    {
        return result;
    }
    let project = FailingResource::named_or_id(
        format!("project/{project_id}"),
        Some(path),
        &project_id.to_string(),
    );
    portable::without_unfit_resources(
        WORST_CASE_WORKSPACE_ID,
        result.with_failing_resources(Some(vec![project])),
    )
}

fn judge_approval_rule_on_production_branch(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(&APPROVAL_RULE_PARAMETERS) {
        return None;
    }
    let inputs: ApprovalRuleJudgedV2 = serde_json::from_value(judged.judged.clone()).ok()?;
    if !inputs.consistent() {
        return None;
    }
    Some(inputs.outcome(&judged.settings))
}

fn judge_approval_rule_v1(judged: &Judged<'_>) -> Option<Outcome> {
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
pub(crate) struct ProjectApprovalsReading {
    pub(crate) project_id: i64,
    pub(crate) project_path: String,
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) finished_at: DateTime<Utc>,
    pub(crate) project_error: Option<SourceError>,
    pub(crate) approvals: Result<GitLabProjectApprovals, SourceError>,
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
pub(crate) fn evaluate_author_and_committers_cannot_approve(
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

    let result = CheckResult::new(collection, evaluated, vec![observation], description)
        .with_judged(serde_json::to_value(&judged).expect("AuthorCommitterJudged serializes"));
    with_failing_project(result, reading.project_id, &reading.project_path)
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
pub(crate) fn evaluate_approvals_reset_on_push(reading: &ProjectApprovalsReading) -> CheckResult {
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

    let result = CheckResult::new(collection, evaluated, vec![observation], description)
        .with_judged(serde_json::to_value(&judged).expect("ResetOnPushJudged serializes"));
    with_failing_project(result, reading.project_id, &reading.project_path)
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
