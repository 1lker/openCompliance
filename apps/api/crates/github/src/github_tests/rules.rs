//! The GitHub settings rules: their identity, the permissions each needs and their catalog text.

use super::{
    alerts, code_security, linked_people, merged_checks, owners, security_issues, visibility,
};
use crate::{
    connector_contract::catalog::{CatalogRule, RuleVersion},
    connector_contract::{Provider, RuleIdentity, portable::Judge},
    test_settings::RuleParameters,
};

/// GitHub App permission keys, as the installation token request and the installation's
/// accepted permissions name them:
/// https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps
pub(crate) const METADATA: &str = "metadata";
pub const ADMINISTRATION: &str = "administration";
pub const CONTENTS: &str = "contents";
/// Repository "Pull requests": the merged pull requests.
pub const PULL_REQUESTS: &str = "pull_requests";
pub const ORGANIZATION_ADMINISTRATION: &str = "organization_administration";
/// Organization "Members": the organization's members and outside collaborators.
pub const MEMBERS: &str = "members";
/// Repository "Code scanning alerts": the code scanning analyses and alerts.
pub const SECURITY_EVENTS: &str = "security_events";
/// Repository "Dependabot alerts": the repository's Dependabot alerts.
pub const VULNERABILITY_ALERTS: &str = "vulnerability_alerts";
/// Repository "Secret scanning alerts": the repository's secret scanning alerts.
pub const SECRET_SCANNING_ALERTS: &str = "secret_scanning_alerts";
/// Repository "Issues": the repository's issues.
pub const ISSUES: &str = "issues";

/// Repository permissions a repository token asks for, when the installation has accepted them.
pub(crate) const REPOSITORY_PERMISSIONS: [&str; 7] = [
    METADATA,
    ADMINISTRATION,
    CONTENTS,
    SECURITY_EVENTS,
    VULNERABILITY_ALERTS,
    SECRET_SCANNING_ALERTS,
    ISSUES,
];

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

pub(crate) const APPROVING_REVIEWS: RuleIdentity = rule(
    "github.required-approving-reviews",
    "github.required-approving-reviews@1",
    &["metadata:read", "administration:read"],
    "Approving review required",
    "Merging to the default branch requires at least one approving review.",
);

pub(crate) const STALE_APPROVALS: RuleIdentity = rule(
    "github.stale-approvals-dismissed",
    "github.stale-approvals-dismissed@1",
    &["metadata:read", "administration:read"],
    "New commits need new approval",
    "New commits pushed after an approval need a new approval before merge.",
);

pub(crate) const FORCE_PUSH_AND_DELETION: RuleIdentity = rule(
    "github.force-push-and-deletion-blocked",
    "github.force-push-and-deletion-blocked@1",
    &["metadata:read", "administration:read"],
    "Force push and deletion blocked",
    "The default branch cannot be force-pushed or deleted.",
);

pub(crate) const STATUS_CHECKS: RuleIdentity = rule(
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

pub const CODE_SCANNING: RuleIdentity = rule(
    "github.code-scanning-enabled",
    "github.code-scanning-enabled@2",
    &[
        "metadata:read",
        "administration:read",
        "security_events:read",
    ],
    "Code scanning on",
    "Code scanning runs on the default branch of every selected repository.",
);

/// Historical receipts could fail when neither source showed scanning.
pub const CODE_SCANNING_V1: RuleIdentity = RuleIdentity {
    version: "github.code-scanning-enabled@1",
    ..CODE_SCANNING
};

pub const MEMBERS_TWO_FACTOR: RuleIdentity = rule(
    "github.members-without-2fa",
    "github.members-without-2fa@1",
    &["members:read"],
    "Members use two-factor authentication",
    "No member of the organization is without two-factor authentication or relies only on an insecure method.",
);

pub const COLLABORATORS_TWO_FACTOR: RuleIdentity = rule(
    "github.outside-collaborators-without-2fa",
    "github.outside-collaborators-without-2fa@1",
    &["members:read"],
    "Outside collaborators use two-factor authentication",
    "No outside collaborator of the organization is without two-factor authentication or relies only on an insecure method.",
);

pub const DEPENDABOT_CRITICAL: RuleIdentity = rule(
    "github.dependabot-critical-within-sla",
    "github.dependabot-critical-within-sla@1",
    &[
        "metadata:read",
        "administration:read",
        "vulnerability_alerts:read",
    ],
    "Critical Dependabot alerts fixed in time",
    "No critical Dependabot alert stays open longer than the days the operator set.",
);

pub const DEPENDABOT_HIGH: RuleIdentity = rule(
    "github.dependabot-high-within-sla",
    "github.dependabot-high-within-sla@1",
    &[
        "metadata:read",
        "administration:read",
        "vulnerability_alerts:read",
    ],
    "High Dependabot alerts fixed in time",
    "No high severity Dependabot alert stays open longer than the days the operator set.",
);

pub const DEPENDABOT_MEDIUM_LOW: RuleIdentity = rule(
    "github.dependabot-medium-low-within-sla",
    "github.dependabot-medium-low-within-sla@1",
    &[
        "metadata:read",
        "administration:read",
        "vulnerability_alerts:read",
    ],
    "Medium and low Dependabot alerts fixed in time",
    "No medium or low severity Dependabot alert stays open longer than the days the operator set for its severity.",
);

pub const CODE_SCANNING_CRITICAL_HIGH: RuleIdentity = rule(
    "github.code-scanning-critical-high-within-sla",
    "github.code-scanning-critical-high-within-sla@1",
    &[
        "metadata:read",
        "administration:read",
        "security_events:read",
    ],
    "Critical and high code scanning alerts fixed in time",
    "No code scanning alert of critical or high security severity stays open longer than the days the operator set for its severity.",
);

pub const SECRET_ALERTS_RESOLVED: RuleIdentity = rule(
    "github.secret-alerts-resolved",
    "github.secret-alerts-resolved@2",
    &[
        "metadata:read",
        "administration:read",
        "secret_scanning_alerts:read",
    ],
    "Secret scanning alerts resolved in time",
    "No secret scanning alert stays open longer than the days the operator set.",
);

/// Historical receipts judged only the secret types GitHub lists by default.
pub const SECRET_ALERTS_RESOLVED_V1: RuleIdentity = RuleIdentity {
    version: "github.secret-alerts-resolved@1",
    ..SECRET_ALERTS_RESOLVED
};

pub const REPOSITORY_VISIBILITY: RuleIdentity = rule(
    "github.repository-visibility-approved",
    "github.repository-visibility-approved@1",
    &["metadata:read"],
    "Public repositories approved",
    "Every selected repository that is public is on the operator's list of repositories approved to be public.",
);

pub const ORGANIZATION_OWNERS: RuleIdentity = rule(
    "github.org-owners-approved",
    "github.org-owners-approved@1",
    &["members:read"],
    "Organization owners approved",
    "Only people on the operator's approved owner list hold the organization owner role.",
);

pub const ACCOUNTS_LINKED_TO_PEOPLE: RuleIdentity = rule(
    "github.accounts-linked-to-current-people",
    "github.accounts-linked-to-current-people@1",
    &["members:read"],
    "Organization accounts linked to current people",
    "Every organization member, outside collaborator and pending invitation belongs to a current person on the people roster or an approved service account.",
);

pub const DEFAULT_CODE_SECURITY_CONFIGURATION: RuleIdentity = rule(
    "github.default-code-security-configuration",
    "github.default-code-security-configuration@1",
    &["organization_administration:read"],
    "Default code security configuration applied",
    "The organization applies default code security configurations that enable the operator's required scanning features for new repositories, and every selected repository's applied configuration enables those features.",
);

pub const SECURITY_ISSUES_RESOLVED: RuleIdentity = rule(
    "github.security-issues-resolved-within-time",
    "github.security-issues-resolved-within-time@1",
    &["metadata:read", "issues:read"],
    "Security issues resolved in time",
    "Security issues in every selected repository are resolved within the set time.",
);

pub const MERGED_WITH_PASSING_CHECKS: RuleIdentity = rule(
    "github.merged-with-passing-checks",
    "github.merged-with-passing-checks@1",
    &[
        "metadata:read",
        "pull_requests:read",
        "administration:read",
        "contents:read",
    ],
    "Checks passed before merge",
    "Every pull request merged into the default branch had passed its required checks when it was merged.",
);

/// Rules that judge each selected repository's open alerts against the days the operator set,
/// in the order the screen lists them, after [`REPOSITORY_RULES`].
pub const ALERT_RULES: [RuleIdentity; 5] = [
    DEPENDABOT_CRITICAL,
    DEPENDABOT_HIGH,
    DEPENDABOT_MEDIUM_LOW,
    CODE_SCANNING_CRITICAL_HIGH,
    SECRET_ALERTS_RESOLVED,
];

/// Rules that run once per selected repository and judge with the operator's settings or what
/// happened in a period, in the order the screen lists them, after [`REPOSITORY_RULES`].
pub const JUDGED_RULES: [RuleIdentity; 8] = [
    DEPENDABOT_CRITICAL,
    DEPENDABOT_HIGH,
    DEPENDABOT_MEDIUM_LOW,
    CODE_SCANNING_CRITICAL_HIGH,
    SECRET_ALERTS_RESOLVED,
    REPOSITORY_VISIBILITY,
    SECURITY_ISSUES_RESOLVED,
    MERGED_WITH_PASSING_CHECKS,
];

/// Rules that run once per selected repository, in the order the screen lists them.
pub const REPOSITORY_RULES: [RuleIdentity; 9] = [
    BRANCH_PROTECTED,
    APPROVING_REVIEWS,
    STALE_APPROVALS,
    FORCE_PUSH_AND_DELETION,
    STATUS_CHECKS,
    CODE_OWNER_REVIEW,
    DEPENDABOT_ALERTS,
    SECRET_SCANNING,
    CODE_SCANNING,
];

/// Rules that run once per installation organization, in the order the screen lists them.
pub const ORGANIZATION_RULES: [RuleIdentity; 6] = [
    ORGANIZATION_TWO_FACTOR,
    MEMBERS_TWO_FACTOR,
    COLLABORATORS_TWO_FACTOR,
    ORGANIZATION_OWNERS,
    ACCOUNTS_LINKED_TO_PEOPLE,
    DEFAULT_CODE_SECURITY_CONFIGURATION,
];

const TWO_FACTOR_ACCOUNTS_INSUFFICIENT: &str = "A listing could not be read in full, for example because the GitHub App has not been granted Members (read), GitHub refused a filter it shows only to organization owners, limited requests, or a page did not arrive; or the listings disagree: a filtered listing returned every account the unfiltered listing did, because a filter GitHub ignored cannot be told from a real answer, or a filtered listing named an account the unfiltered listing did not, because the organization changed while it was read.";

const ALERTS_INSUFFICIENT: &str = "The feature is off or not available on the plan, so an empty list proves nothing; whether it is on, or the open alerts, could not be read in full, for example because the GitHub App has not been granted the permission named, GitHub limited requests or a page did not arrive; or alerts of the judged severity are open and the days for them are not set.";

pub const CATALOG: [CatalogRule; 23] = [
    CatalogRule {
        rule: BRANCH_PROTECTED,
        resource_scope: REPOSITORY_SCOPE,
        how_to_fix: "Add a branch protection rule or a ruleset that targets the default branch in the repository or organization settings. When evidence is insufficient, accept the Administration (read) permission for the GitHub App and run the tests again.",
        versions: &[RuleVersion {
            version: BRANCH_PROTECTED.version,
            why_it_matters: Some(
                "An unprotected default branch can accept changes that bypass the team’s safeguards.",
            ),
            checks: "Classic branch protection and active rulesets, from the repository and the organization, on the repository's default branch. A ruleset in evaluate or disabled enforcement does not count.",
            passes_when: "GitHub returns branch protection for the default branch, or at least one active rule applies to it.",
            fails_when: "GitHub reports the branch as not protected (or branch protection and rulesets are not available on this GitHub plan for private repositories) and no active rule applies to it.",
            insufficient_when: PROTECTION_INSUFFICIENT,
        }],
    },
    CatalogRule {
        rule: APPROVING_REVIEWS,
        resource_scope: REPOSITORY_SCOPE,
        how_to_fix: "Require a pull request with at least one approving review before merging, in branch protection or in a ruleset's pull request rule for the default branch.",
        versions: &[RuleVersion {
            version: APPROVING_REVIEWS.version,
            why_it_matters: Some(
                "A required review gives someone else a chance to catch mistakes before a merge.",
            ),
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
            why_it_matters: Some(
                "A late change can slip into an approved request without anyone reviewing it.",
            ),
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
            why_it_matters: Some(
                "Someone could erase shared work by deleting the branch or rewriting its history.",
            ),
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
            why_it_matters: Some(
                "Broken code can reach the default branch even when automated checks fail.",
            ),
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
            why_it_matters: Some(
                "A sensitive change can go unnoticed by the people responsible for the affected files.",
            ),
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
            why_it_matters: Some(
                "The team may never hear about a known security flaw in a package it uses.",
            ),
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
            why_it_matters: Some(
                "A single push can expose a working password or access key in the repository history.",
            ),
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
            why_it_matters: Some(
                "A stolen password alone should not give someone access to the organization.",
            ),
            checks: "The organization's two-factor requirement setting, read with Organization administration (read) from the organization and, when that field is empty, confirmed through GraphQL.",
            passes_when: "The organization reports that two-factor authentication is required.",
            fails_when: "The organization reports that two-factor authentication is not required.",
            insufficient_when: "The GitHub App has not been granted Organization administration (read), GitHub does not show the setting, or the organization could not be read.",
        }],
    },
    CatalogRule {
        rule: CODE_SCANNING,
        resource_scope: "The default branch of every repository selected for the GitHub connection.",
        how_to_fix: "Turn on code scanning default setup in the repository's Code security settings, or run a code scanning workflow on the default branch. When evidence is insufficient, accept the Administration (read) permission for the GitHub App, which reads default setup, and Code scanning alerts (read), which lists the analyses; on private and internal repositories code scanning also needs GitHub Code Security.",
        versions: &[
            RuleVersion {
                version: CODE_SCANNING.version,
                why_it_matters: Some(
                    "Security flaws in new code can go unnoticed without automated scanning.",
                ),
                checks: "Whether code scanning default setup is configured on the repository, read with Administration (read), and whether any code scanning analysis of the default branch exists, as advanced setup uploads them, listed with Code scanning alerts (read).",
                passes_when: "Default setup is configured or a default branch analysis exists, and GitHub does not report scanning disabled or unavailable on the plan.",
                fails_when: "Never. This test requires evidence that code scanning is on.",
                insufficient_when: "Code scanning is off, unavailable on the plan or cannot be confirmed, for example because the GitHub App has not been granted Administration (read) or Code scanning alerts (read) or GitHub limited requests.",
            },
            RuleVersion {
                version: CODE_SCANNING_V1.version,
                why_it_matters: Some(
                    "Security flaws in new code can go unnoticed without automated scanning.",
                ),
                checks: "Whether code scanning default setup is configured on the repository, read with Administration (read), and whether any code scanning analysis of the default branch exists, as advanced setup uploads them, listed with Code scanning alerts (read).",
                passes_when: "Default setup is configured, or at least one code scanning analysis of the default branch exists.",
                fails_when: "Default setup is not configured and GitHub reports no code scanning analysis of the default branch, or GitHub reports that code scanning is not enabled for the repository.",
                insufficient_when: "Neither passes and default setup or the analyses could not be read, for example because the GitHub App has not been granted Administration (read) or Code scanning alerts (read) or GitHub limited requests.",
            },
        ],
    },
    CatalogRule {
        rule: MEMBERS_TWO_FACTOR,
        resource_scope: "The members of the organization the GitHub App is installed on.",
        how_to_fix: "Ask each listed member to turn on two-factor authentication with an authenticator app, a security key or a passkey, or require two-factor authentication in the organization's Authentication security settings. When evidence is insufficient, accept the Members (read) permission for the GitHub App, or keep an export of the People page filtered by two-factor authentication as manual evidence.",
        versions: &[RuleVersion {
            version: MEMBERS_TWO_FACTOR.version,
            why_it_matters: Some(
                "A weak second sign-in step can leave a member’s account vulnerable to takeover.",
            ),
            checks: "Every member of the organization, and the members GitHub lists with the two-factor filters for disabled and for insecure methods, each listing read through every page.",
            passes_when: "Both filtered listings were read in full and are empty.",
            fails_when: "Every listing was read in full, each filtered listing names only members of the unfiltered listing without returning all of them, and at least one filtered listing names a member.",
            insufficient_when: TWO_FACTOR_ACCOUNTS_INSUFFICIENT,
        }],
    },
    CatalogRule {
        rule: COLLABORATORS_TWO_FACTOR,
        resource_scope: "The outside collaborators of the organization the GitHub App is installed on.",
        how_to_fix: "Ask each listed outside collaborator to turn on two-factor authentication with an authenticator app, a security key or a passkey, or remove their access. When evidence is insufficient, accept the Members (read) permission for the GitHub App, or keep an export of the outside collaborators filtered by two-factor authentication as manual evidence.",
        versions: &[RuleVersion {
            version: COLLABORATORS_TWO_FACTOR.version,
            why_it_matters: Some(
                "An attacker can use a collaborator’s poorly protected account to reach private code.",
            ),
            checks: "Every outside collaborator of the organization, and the outside collaborators GitHub lists with the two-factor filters for disabled and for insecure methods, each listing read through every page.",
            passes_when: "Both filtered listings were read in full and are empty.",
            fails_when: "Every listing was read in full, each filtered listing names only outside collaborators of the unfiltered listing without returning all of them, and at least one filtered listing names an outside collaborator.",
            insufficient_when: TWO_FACTOR_ACCOUNTS_INSUFFICIENT,
        }],
    },
    CatalogRule {
        rule: DEPENDABOT_CRITICAL,
        resource_scope: "Every repository selected for the GitHub connection.",
        how_to_fix: "Update or remove the vulnerable dependency, or dismiss the alert with a reason, for each critical Dependabot alert open longer than the days set. Set the days on this test's page. When evidence is insufficient, turn on Dependabot alerts and accept the Administration (read) and Dependabot alerts (read) permissions for the GitHub App.",
        versions: &[RuleVersion {
            version: DEPENDABOT_CRITICAL.version,
            why_it_matters: Some(
                "An unresolved critical flaw in a dependency can put the whole application at risk.",
            ),
            checks: "Whether Dependabot alerts are on, read with Administration (read), and every open Dependabot alert of the repository, listed through every page with Dependabot alerts (read). Each critical alert is aged from when GitHub opened it to the end of the run. The record names each alert open longer than its days, or open while they are not set, with its number, opening time, severity, package, ecosystem and advisory ids.",
            passes_when: "Dependabot alerts are on, every open alert was listed, and no critical alert is open longer than the days set. With no critical alert open the test passes even while the days are not set.",
            fails_when: "Every open alert was listed and a critical alert has been open longer than the days set.",
            insufficient_when: ALERTS_INSUFFICIENT,
        }],
    },
    CatalogRule {
        rule: DEPENDABOT_HIGH,
        resource_scope: "Every repository selected for the GitHub connection.",
        how_to_fix: "Update or remove the vulnerable dependency, or dismiss the alert with a reason, for each high severity Dependabot alert open longer than the days set. Set the days on this test's page. When evidence is insufficient, turn on Dependabot alerts and accept the Administration (read) and Dependabot alerts (read) permissions for the GitHub App.",
        versions: &[RuleVersion {
            version: DEPENDABOT_HIGH.version,
            why_it_matters: Some(
                "Delays give attackers more time to exploit a serious flaw in a package you use.",
            ),
            checks: "Whether Dependabot alerts are on, read with Administration (read), and every open Dependabot alert of the repository, listed through every page with Dependabot alerts (read). Each high severity alert is aged from when GitHub opened it to the end of the run. The record names each alert open longer than its days, or open while they are not set, with its number, opening time, severity, package, ecosystem and advisory ids.",
            passes_when: "Dependabot alerts are on, every open alert was listed, and no high severity alert is open longer than the days set. With no high severity alert open the test passes even while the days are not set.",
            fails_when: "Every open alert was listed and a high severity alert has been open longer than the days set.",
            insufficient_when: ALERTS_INSUFFICIENT,
        }],
    },
    CatalogRule {
        rule: DEPENDABOT_MEDIUM_LOW,
        resource_scope: "Every repository selected for the GitHub connection.",
        how_to_fix: "Update or remove the vulnerable dependency, or dismiss the alert with a reason, for each medium or low severity Dependabot alert open longer than the days set for its severity. Set the days for each severity on this test's page. When evidence is insufficient, turn on Dependabot alerts and accept the Administration (read) and Dependabot alerts (read) permissions for the GitHub App.",
        versions: &[RuleVersion {
            version: DEPENDABOT_MEDIUM_LOW.version,
            why_it_matters: Some(
                "Less severe flaws can build up across packages and become harder to fix together.",
            ),
            checks: "Whether Dependabot alerts are on, read with Administration (read), and every open Dependabot alert of the repository, listed through every page with Dependabot alerts (read). Each medium alert is judged with the days set for medium alerts and each low alert with the days set for low alerts, aged from when GitHub opened it to the end of the run. The record names each alert open longer than its days, or open while they are not set, with its number, opening time, severity, package, ecosystem and advisory ids.",
            passes_when: "Dependabot alerts are on, every open alert was listed, and no medium or low alert is open longer than the days set for its severity. A severity with no open alert passes even while its days are not set.",
            fails_when: "Every open alert was listed and a medium or low alert has been open longer than the days set for its severity.",
            insufficient_when: ALERTS_INSUFFICIENT,
        }],
    },
    CatalogRule {
        rule: CODE_SCANNING_CRITICAL_HIGH,
        resource_scope: "The default branch of every repository selected for the GitHub connection.",
        how_to_fix: "Fix the code, or dismiss the alert with a reason, for each code scanning alert of critical or high security severity open longer than the days set for its severity. Set the days for each severity on this test's page. When evidence is insufficient, set up code scanning and accept the Administration (read) and Code scanning alerts (read) permissions for the GitHub App; on private and internal repositories code scanning also needs GitHub Code Security.",
        versions: &[RuleVersion {
            version: CODE_SCANNING_CRITICAL_HIGH.version,
            why_it_matters: Some(
                "A serious flaw left in the code can expose users long after the team learns about it.",
            ),
            checks: "Whether code scanning runs on the default branch, as the Code scanning on test reads it, and every open code scanning alert of the default branch, listed through every page with Code scanning alerts (read). Each alert whose rule has a critical security severity is judged with the days set for critical alerts and each high alert with the days set for high alerts, aged from when GitHub opened it to the end of the run. The record names each alert open longer than its days, or open while they are not set, with its number, opening time, security severity, rule and tool.",
            passes_when: "Code scanning runs, every open alert was listed, and no critical or high alert is open longer than the days set for its severity. A severity with no open alert passes even while its days are not set.",
            fails_when: "Every open alert was listed and a critical or high alert has been open longer than the days set for its severity.",
            insufficient_when: ALERTS_INSUFFICIENT,
        }],
    },
    CatalogRule {
        rule: SECRET_ALERTS_RESOLVED,
        resource_scope: "Every repository selected for the GitHub connection.",
        how_to_fix: "Revoke and rotate the exposed secret, then close the alert, for each secret scanning alert open longer than the days set. Set the days on this test's page. When evidence is insufficient, turn on secret scanning and accept the Administration (read) and Secret scanning alerts (read) permissions for the GitHub App.",
        versions: &[
            RuleVersion {
                version: SECRET_ALERTS_RESOLVED.version,
                why_it_matters: Some(
                    "An exposed key may still give someone access while the alert goes unresolved.",
                ),
                checks: "Whether secret scanning is on, read as the Secret scanning and push protection on test reads it, and every open secret scanning alert of the repository, including generic patterns and passwords, listed through every page with Secret scanning alerts (read) and with the secrets hidden. Each alert is aged from when GitHub opened it to the end of the run. The record names each alert open longer than the days set, or open while they are not set, with its number, opening time, secret type and validity, never the secret.",
                passes_when: "Secret scanning is on, every open alert was listed, and no alert is open longer than the days set. With no alert open the test passes even while the days are not set.",
                fails_when: "Every open alert was listed and an alert has been open longer than the days set.",
                insufficient_when: ALERTS_INSUFFICIENT,
            },
            RuleVersion {
                version: SECRET_ALERTS_RESOLVED_V1.version,
                why_it_matters: Some(
                    "An exposed key may still give someone access while the alert goes unresolved.",
                ),
                checks: "Whether secret scanning is on, read as the Secret scanning and push protection on test reads it, and every open secret scanning alert of the repository, listed through every page with Secret scanning alerts (read) and with the secrets hidden. Each alert is aged from when GitHub opened it to the end of the run. The record names each alert open longer than the days set, or open while they are not set, with its number, opening time, secret type and validity, never the secret.",
                passes_when: "Secret scanning is on, every open alert was listed, and no alert is open longer than the days set. With no alert open the test passes even while the days are not set.",
                fails_when: "Every open alert was listed and an alert has been open longer than the days set.",
                insufficient_when: ALERTS_INSUFFICIENT,
            },
        ],
    },
    CatalogRule {
        rule: REPOSITORY_VISIBILITY,
        resource_scope: "Every repository selected for the GitHub connection.",
        how_to_fix: "Make the repository private or internal in its settings, or, when it is meant to be public, add its full name to the approved public repositories on this test's page.",
        versions: &[RuleVersion {
            version: REPOSITORY_VISIBILITY.version,
            why_it_matters: Some(
                "A visibility change can publish private code and its entire history by mistake.",
            ),
            checks: "The repository's visibility as GitHub shows it, read with Metadata (read), and, for a public repository, whether its full name is on the approved public repositories set on this test's page. Names are compared without regard to case.",
            passes_when: "The repository is private or internal, or it is public and on the approved list. A repository that is not public passes even while the list is not set.",
            fails_when: "The repository is public and the approved list, set or confirmed empty, does not name it.",
            insufficient_when: "GitHub did not show the repository or its visibility, or the repository is public and the approved list is not set.",
        }],
    },
    owners::CATALOG,
    linked_people::CATALOG,
    code_security::CATALOG,
    security_issues::CATALOG,
    merged_checks::CATALOG,
];

/// The settings the GitHub rules judge with, by rule.
pub const PARAMETERS: [RuleParameters; 10] = [
    alerts::PARAMETERS[0],
    alerts::PARAMETERS[1],
    alerts::PARAMETERS[2],
    alerts::PARAMETERS[3],
    alerts::PARAMETERS[4],
    visibility::PARAMETERS,
    owners::PARAMETERS,
    linked_people::PARAMETERS,
    code_security::PARAMETERS,
    security_issues::PARAMETERS,
];

/// The GitHub rules whose replay judges their recorded inputs again with the recorded settings.
pub const JUDGES: [Judge; 11] = [
    alerts::JUDGES[0],
    alerts::JUDGES[1],
    alerts::JUDGES[2],
    alerts::JUDGES[3],
    alerts::JUDGES[4],
    alerts::JUDGES[5],
    visibility::JUDGE,
    owners::JUDGE,
    linked_people::JUDGE,
    code_security::JUDGE,
    security_issues::JUDGE,
];
