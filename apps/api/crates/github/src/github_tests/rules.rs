//! The GitHub settings rules: their identity, the permissions each needs and their catalog text.

use crate::{
    connector_contract::catalog::{CatalogRule, RuleVersion},
    connector_contract::{Provider, RuleIdentity},
};

/// GitHub App permission keys, as the installation token request and the installation's
/// accepted permissions name them:
/// https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps
pub const METADATA: &str = "metadata";
pub const ADMINISTRATION: &str = "administration";
pub const CONTENTS: &str = "contents";
pub const ORGANIZATION_ADMINISTRATION: &str = "organization_administration";

/// Repository permissions a repository token asks for, when the installation has accepted them.
pub const REPOSITORY_PERMISSIONS: [&str; 3] = [METADATA, ADMINISTRATION, CONTENTS];

const fn rule(
    id: &'static str,
    version: &'static str,
    permissions: &'static [&'static str],
    title: &'static str,
    statement: &'static str,
) -> RuleIdentity {
    RuleIdentity {
        id,
        version,
        provider: Provider::Github,
        permissions,
        check_prefix: "github-settings",
        record_addressed: true,
        title,
        statement,
    }
}

const REPOSITORY_SCOPE: &str =
    "The default branch of every repository selected for the GitHub connection.";
const PROTECTION_INSUFFICIENT: &str = "Branch protection or the rules for the branch could not be read, for example because the GitHub App has not been granted Administration (read), GitHub limited requests or the source was unavailable.";

pub const BRANCH_PROTECTED: RuleIdentity = rule(
    "github.production-branch-protected",
    "github.production-branch-protected@1",
    &["metadata:read", "administration:read"],
    "Default branch protected",
    "The default branch of every selected repository is protected by branch protection or an active ruleset.",
);

pub const APPROVING_REVIEWS: RuleIdentity = rule(
    "github.required-approving-reviews",
    "github.required-approving-reviews@1",
    &["metadata:read", "administration:read"],
    "Approving review required",
    "Merging to the default branch requires at least one approving review.",
);

pub const STALE_APPROVALS: RuleIdentity = rule(
    "github.stale-approvals-dismissed",
    "github.stale-approvals-dismissed@1",
    &["metadata:read", "administration:read"],
    "New commits need new approval",
    "New commits pushed after an approval need a new approval before merge.",
);

pub const FORCE_PUSH_AND_DELETION: RuleIdentity = rule(
    "github.force-push-and-deletion-blocked",
    "github.force-push-and-deletion-blocked@1",
    &["metadata:read", "administration:read"],
    "Force push and deletion blocked",
    "The default branch cannot be force-pushed or deleted.",
);

pub const STATUS_CHECKS: RuleIdentity = rule(
    "github.required-status-checks",
    "github.required-status-checks@1",
    &["metadata:read", "administration:read"],
    "Status checks required",
    "Merging to the default branch requires passing status checks.",
);

pub const CODE_OWNER_REVIEW: RuleIdentity = rule(
    "github.code-owner-review-required",
    "github.code-owner-review-required@1",
    &["metadata:read", "administration:read", "contents:read"],
    "Code owner review required",
    "Changes to owned files need a code owner's approval, and a CODEOWNERS file exists on the default branch.",
);

pub const DEPENDABOT_ALERTS: RuleIdentity = rule(
    "github.dependabot-alerts-enabled",
    "github.dependabot-alerts-enabled@1",
    &["administration:read"],
    "Dependabot alerts on",
    "Dependabot alerts are on for every selected repository.",
);

pub const SECRET_SCANNING: RuleIdentity = rule(
    "github.secret-scanning-enabled",
    "github.secret-scanning-enabled@1",
    &["metadata:read", "administration:read"],
    "Secret scanning and push protection on",
    "Secret scanning and push protection are on for every selected repository.",
);

pub const ORGANIZATION_TWO_FACTOR: RuleIdentity = rule(
    "github.org-2fa-required",
    "github.org-2fa-required@1",
    &["organization_administration:read"],
    "Organization requires two-factor authentication",
    "The organization requires two-factor authentication for everyone with access.",
);

/// Rules that run once per selected repository, in the order the screen lists them.
pub const REPOSITORY_RULES: [RuleIdentity; 8] = [
    BRANCH_PROTECTED,
    APPROVING_REVIEWS,
    STALE_APPROVALS,
    FORCE_PUSH_AND_DELETION,
    STATUS_CHECKS,
    CODE_OWNER_REVIEW,
    DEPENDABOT_ALERTS,
    SECRET_SCANNING,
];

/// Rules that run once per installation organization.
pub const ORGANIZATION_RULES: [RuleIdentity; 1] = [ORGANIZATION_TWO_FACTOR];

pub const CATALOG: [CatalogRule; 9] = [
    CatalogRule {
        rule: BRANCH_PROTECTED,
        resource_scope: REPOSITORY_SCOPE,
        how_to_fix: "Add a branch protection rule or a ruleset that targets the default branch in the repository or organization settings. When evidence is insufficient, accept the Administration (read) permission for the GitHub App and run the tests again.",
        versions: &[RuleVersion {
            version: BRANCH_PROTECTED.version,
            checks: "Classic branch protection and active rulesets, from the repository and the organization, on the repository's default branch. A ruleset in evaluate or disabled enforcement does not count.",
            passes_when: "GitHub returns branch protection for the default branch, or at least one active rule applies to it.",
            fails_when: "GitHub reports the branch as not protected and no active rule applies to it.",
            insufficient_when: PROTECTION_INSUFFICIENT,
        }],
    },
    CatalogRule {
        rule: APPROVING_REVIEWS,
        resource_scope: REPOSITORY_SCOPE,
        how_to_fix: "Require a pull request with at least one approving review before merging, in branch protection or in a ruleset's pull request rule for the default branch.",
        versions: &[RuleVersion {
            version: APPROVING_REVIEWS.version,
            checks: "The required approving review count from classic branch protection and from the pull request rule of every active ruleset on the default branch. GitHub enforces the most restrictive, so the highest count is the effective one.",
            passes_when: "The effective required approving review count is at least 1.",
            fails_when: "No pull request requirement applies, or the effective count is 0.",
            insufficient_when: PROTECTION_INSUFFICIENT,
        }],
    },
    CatalogRule {
        rule: STALE_APPROVALS,
        resource_scope: REPOSITORY_SCOPE,
        how_to_fix: "Turn on dismissing stale approvals when new commits are pushed, or require approval of the most recent push, for the default branch.",
        versions: &[RuleVersion {
            version: STALE_APPROVALS.version,
            checks: "Whether approvals are dismissed when new commits are pushed, or the most recent push must be approved by someone other than its author, on the default branch.",
            passes_when: "Classic protection dismisses stale reviews or requires approval of the last push, or an active pull request rule does.",
            fails_when: "Neither setting is on in any source that applies to the branch.",
            insufficient_when: PROTECTION_INSUFFICIENT,
        }],
    },
    CatalogRule {
        rule: FORCE_PUSH_AND_DELETION,
        resource_scope: REPOSITORY_SCOPE,
        how_to_fix: "Block force pushes and deletion of the default branch in branch protection, or add the matching rules to a ruleset that targets it.",
        versions: &[RuleVersion {
            version: FORCE_PUSH_AND_DELETION.version,
            checks: "Force-push and deletion settings on the default branch: classic protection's allow force pushes and allow deletions, and active non fast-forward and deletion rules. Either source may block each action.",
            passes_when: "Force pushes are blocked and deletion is blocked by at least one source that applies.",
            fails_when: "Force pushes or deletion are allowed by every source that applies.",
            insufficient_when: PROTECTION_INSUFFICIENT,
        }],
    },
    CatalogRule {
        rule: STATUS_CHECKS,
        resource_scope: REPOSITORY_SCOPE,
        how_to_fix: "Require status checks to pass before merging, in branch protection or in a ruleset's required status checks rule for the default branch.",
        versions: &[RuleVersion {
            version: STATUS_CHECKS.version,
            checks: "Required status checks on the default branch from classic protection and from the required status checks rule of every active ruleset.",
            passes_when: "Classic protection lists at least one required check, or an active rule does.",
            fails_when: "No required status check applies.",
            insufficient_when: PROTECTION_INSUFFICIENT,
        }],
    },
    CatalogRule {
        rule: CODE_OWNER_REVIEW,
        resource_scope: REPOSITORY_SCOPE,
        how_to_fix: "Add a CODEOWNERS file in .github/, the repository root or docs/, and require review from code owners for the default branch.",
        versions: &[RuleVersion {
            version: CODE_OWNER_REVIEW.version,
            checks: "Whether code owner review is required on the default branch by classic protection or an active pull request rule, and whether a CODEOWNERS file exists in .github/, the root or docs/ on that branch.",
            passes_when: "Code owner review is required and a CODEOWNERS file exists.",
            fails_when: "Code owner review is not required, or no CODEOWNERS file exists. The test fails when no CODEOWNERS file exists, even if review settings could not be read.",
            insufficient_when: "A CODEOWNERS file exists, or the repository contents could not be read, and branch protection or the rules for the branch could not be read either, for example because the GitHub App has not been granted Administration (read) or Contents (read).",
        }],
    },
    CatalogRule {
        rule: DEPENDABOT_ALERTS,
        resource_scope: "Every repository selected for the GitHub connection.",
        how_to_fix: "Turn on Dependabot alerts in the repository's Code security settings, or in a code security configuration applied to it.",
        versions: &[RuleVersion {
            version: DEPENDABOT_ALERTS.version,
            checks: "Whether Dependabot alerts are on for the repository.",
            passes_when: "GitHub reports Dependabot alerts as enabled.",
            fails_when: "GitHub reports Dependabot alerts as not enabled.",
            insufficient_when: "The setting could not be read, for example because the GitHub App has not been granted Administration (read).",
        }],
    },
    CatalogRule {
        rule: SECRET_SCANNING,
        resource_scope: "Every repository selected for the GitHub connection.",
        how_to_fix: "Turn on secret scanning and push protection in the repository's Code security settings, or in a code security configuration applied to it.",
        versions: &[RuleVersion {
            version: SECRET_SCANNING.version,
            checks: "The secret scanning and push protection statuses of the repository, read from the repository and, where GitHub hides them there, from the code security configuration GitHub has applied to it.",
            passes_when: "Both secret scanning and push protection are enabled.",
            fails_when: "Secret scanning or push protection is disabled.",
            insufficient_when: "Neither source returns the statuses, for example because the GitHub App has not been granted Administration (read) or the feature is not available on the plan.",
        }],
    },
    CatalogRule {
        rule: ORGANIZATION_TWO_FACTOR,
        resource_scope: "The organization the GitHub App is installed on.",
        how_to_fix: "Require two-factor authentication in the organization's Authentication security settings. When evidence is insufficient, accept the Organization administration (read) permission for the GitHub App, or keep a screenshot of the setting as manual evidence.",
        versions: &[RuleVersion {
            version: ORGANIZATION_TWO_FACTOR.version,
            checks: "The organization's two-factor requirement setting, read with Organization administration (read) from the organization and, when that field is empty, confirmed through GraphQL.",
            passes_when: "The organization reports that two-factor authentication is required.",
            fails_when: "The organization reports that two-factor authentication is not required.",
            insufficient_when: "The GitHub App has not been granted Organization administration (read), GitHub does not show the setting, or the organization could not be read.",
        }],
    },
];
