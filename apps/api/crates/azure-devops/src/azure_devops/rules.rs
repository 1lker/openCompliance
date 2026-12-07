//! All 11 critical Azure DevOps Services compliance rules (IAN-216), their catalog entries,
//! operator parameters, deterministic offline replay judges, and run-level receipt replay.

pub mod pr_approval;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    client::{
        AdvSecAlert, AdvSecEnablement, CollectionAdminExpansion, PolicyConfiguration, SourceError,
        UnexpandedGroup, UserEntitlement,
    },
    constants::{
        MIN_APPROVAL_COUNT_POLICY_TYPE_ID, PERM_ADVSEC_VIEW_ALERTS, PERM_VIEW_AUDIT_LOG,
        SCOPE_ADVSEC, SCOPE_AUDIT_LOG, SCOPE_CODE, SCOPE_GRAPH, SCOPE_MEMBER_ENTITLEMENT,
        SCOPE_PROFILE, SCOPE_PROJECT,
    },
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Observation, Outcome,
        Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        health::{HealthChange, HealthState},
        portable::{self, Judge, Judged},
        settle,
    },
    hr_roster::{self, MatchKey, Roster, Status as HrStatus},
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
};

pub const COLLECTOR_VERSION: &str = "azure-devops-collector@1";
pub const SOURCE_NAME: &str = "Azure DevOps Services REST API";

// =============================================================================
// Shared validation & normalization helpers
// =============================================================================

pub(crate) fn valid_short_text(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty() && trimmed.len() <= 256 && !trimmed.chars().any(char::is_control)
}

pub(crate) fn valid_product_name(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "code_security" | "secret_protection" | "push_protection"
    )
}

/// Normalizes a branch name into an Azure DevOps `refs/heads/...` ref name.
pub fn normalize_ref_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    if trimmed.starts_with("refs/") {
        Some(trimmed.to_owned())
    } else {
        Some(format!("refs/heads/{trimmed}"))
    }
}

/// Binary-searches the largest count of named observations whose export fits `portable::fits`.
pub(crate) fn fitting(
    workspace: &str,
    named: usize,
    keeping: impl Fn(usize) -> CheckResult,
) -> CheckResult {
    let whole = keeping(named);
    if named == 0 || portable::fits(workspace, &whole) {
        return whole;
    }
    let (mut low, mut high) = (0, named);
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if portable::fits(workspace, &keeping(mid)) {
            low = mid;
        } else {
            high = mid;
        }
    }
    keeping(low)
}

/// Maps a [`SourceError`] to its connector contract [`CoverageReason`] and human description.
pub fn coverage_from_source_error(err: &SourceError) -> (CoverageReason, String) {
    match err {
        SourceError::Authentication => (
            CoverageReason::MissingPermission,
            "Azure DevOps rejected the credential (HTTP 401/203); credential expired or invalid"
                .to_owned(),
        ),
        SourceError::MissingPermission { scope, detail } => (
            CoverageReason::MissingPermission,
            format!("missing required permission ({scope}): {detail}"),
        ),
        SourceError::RateLimited { retry_after } => (
            CoverageReason::RateLimit,
            match retry_after {
                Some(secs) => format!("Azure DevOps rate limit exceeded (Retry-After: {secs}s)"),
                None => "Azure DevOps rate limit exceeded (HTTP 429)".to_owned(),
            },
        ),
        SourceError::AdvSecNotEnabled => (
            CoverageReason::OutOfLicence,
            "GitHub Advanced Security for Azure DevOps is not enabled or licensed for this repository"
                .to_owned(),
        ),
        SourceError::AuditingUnavailable => (
            CoverageReason::SourceUnavailable,
            "Azure DevOps Auditing API is unavailable (requires a Microsoft Entra ID-backed organisation)"
                .to_owned(),
        ),
        SourceError::PaginationGap { detail } => (CoverageReason::PaginationGap, detail.clone()),
        SourceError::NotFound => (
            CoverageReason::SourceUnavailable,
            "Azure DevOps resource was not found (HTTP 404)".to_owned(),
        ),
        SourceError::InvalidResponse { detail } | SourceError::Unavailable { detail } => {
            (CoverageReason::SourceUnavailable, detail.clone())
        }
    }
}

/// Maps a run-level connection failure or partial/complete collection outcome to [`HealthChange`].
pub fn run_health(
    failure: Option<super::Failure>,
    complete: bool,
    issues: &[CoverageReason],
) -> HealthChange {
    if let Some(failure) = failure {
        return match failure {
            super::Failure::CredentialUnreadable | super::Failure::CredentialRefused => {
                HealthChange {
                    state: HealthState::Revoked,
                    reason: None,
                }
            }
            super::Failure::MissingPermission => HealthChange {
                state: HealthState::Revoked,
                reason: Some(CoverageReason::MissingPermission),
            },
            super::Failure::RateLimited => HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::RateLimit),
            },
            super::Failure::Unavailable => HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::SourceUnavailable),
            },
        };
    }
    if complete {
        return HealthChange {
            state: HealthState::Verified,
            reason: None,
        };
    }
    let priority = [
        CoverageReason::MissingPermission,
        CoverageReason::RateLimit,
        CoverageReason::PaginationGap,
        CoverageReason::SourceUnavailable,
    ];
    let reason = priority
        .into_iter()
        .find(|candidate| issues.contains(candidate));
    if reason == Some(CoverageReason::MissingPermission) {
        HealthChange {
            state: HealthState::Revoked,
            reason,
        }
    } else if reason.is_some() {
        HealthChange {
            state: HealthState::Degraded,
            reason,
        }
    } else {
        // Feature/licence/configuration gaps (such as AdvSec out of licence or unset settings)
        // do not mark the connector's own connection health degraded.
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        }
    }
}

// =============================================================================
// Rule Identities (all 11 critical rules from IAN-216)
// =============================================================================

const fn rule_id(
    id: &'static str,
    version: &'static str,
    permissions: &'static [&'static str],
    title: &'static str,
    statement: &'static str,
) -> RuleIdentity {
    RuleIdentity {
        id,
        version,
        provider: Provider::AzureDevops,
        permissions,
        check_prefix: "azure-devops",
        record_addressed: true,
        title,
        statement,
    }
}

pub const MERGED_PR_APPROVED: RuleIdentity = pr_approval::RULE;

pub const MIN_REVIEWERS_POLICY: RuleIdentity = rule_id(
    "ado-min-reviewers-policy",
    "ado-min-reviewers-policy@1",
    &[SCOPE_CODE],
    "Minimum reviewers policy enforced",
    "A blocking minimum-reviewer branch policy protects the production branch of every in-scope repository.",
);

pub const CREATOR_VOTE_NOT_COUNTED: RuleIdentity = rule_id(
    "ado-creator-vote-not-counted",
    "ado-creator-vote-not-counted@1",
    &[SCOPE_CODE],
    "Pull request creators cannot approve own changes",
    "Every active blocking minimum-reviewer branch policy on the production branch excludes the creator's own vote.",
);

pub const AUDITING_ON: RuleIdentity = rule_id(
    "ado-auditing-on",
    "ado-auditing-on@1",
    &[SCOPE_AUDIT_LOG, PERM_VIEW_AUDIT_LOG],
    "Organisation auditing enabled",
    "Auditing is turned on for the Azure DevOps organisation and records audit log events.",
);

pub const COLLECTION_ADMINS_APPROVED: RuleIdentity = rule_id(
    "ado-collection-admins-approved",
    "ado-collection-admins-approved@1",
    &[SCOPE_GRAPH],
    "Project Collection Administrators approved",
    "Only operator-approved identities hold membership in Project Collection Administrators, directly or through nested groups.",
);

pub const USERS_LINKED_TO_CURRENT_PEOPLE: RuleIdentity = rule_id(
    "ado-users-linked-to-current-people",
    "ado-users-linked-to-current-people@1",
    &[SCOPE_MEMBER_ENTITLEMENT],
    "Users linked to current people",
    "Every active Azure DevOps user belongs to a current person on the HR roster or an operator-approved service identity.",
);

pub const PUBLIC_PROJECTS_APPROVED: RuleIdentity = rule_id(
    "ado-public-projects-approved",
    "ado-public-projects-approved@1",
    &[SCOPE_PROJECT, SCOPE_PROFILE],
    "Public projects approved",
    "No Azure DevOps project has public visibility unless it is on the operator's approved public projects list.",
);

pub const IN_SCOPE_REPOSITORIES_COVERED: RuleIdentity = rule_id(
    "ado-in-scope-repositories-covered",
    "ado-in-scope-repositories-covered@1",
    &[SCOPE_PROJECT, SCOPE_PROFILE, SCOPE_CODE],
    "In-scope repositories covered",
    "Every repository marked in scope is reachable and active, and every listed repository has been classified as in scope or out of scope.",
);

pub const ADVSEC_SCANNING_ENABLED: RuleIdentity = rule_id(
    "ado-advsec-scanning-enabled",
    "ado-advsec-scanning-enabled@1",
    &[SCOPE_ADVSEC],
    "Advanced Security scanning enabled",
    "GitHub Advanced Security for Azure DevOps scanning products required by the operator are turned on for every in-scope repository.",
);

pub const ADVSEC_CRITICAL_HIGH_WITHIN_SLA: RuleIdentity = rule_id(
    "ado-advsec-critical-high-within-sla",
    "ado-advsec-critical-high-within-sla@1",
    &[SCOPE_ADVSEC, PERM_ADVSEC_VIEW_ALERTS],
    "Critical and high Advanced Security alerts within SLA",
    "Code Security is enabled and no active critical or high dependency or code alert on the default branch stays open longer than the operator's remediation days.",
);

pub const ADVSEC_SECRET_ALERTS_RESOLVED: RuleIdentity = rule_id(
    "ado-advsec-secret-alerts-resolved",
    "ado-advsec-secret-alerts-resolved@1",
    &[SCOPE_ADVSEC, PERM_ADVSEC_VIEW_ALERTS],
    "Advanced Security secret alerts resolved in time",
    "Secret Protection is enabled and no active secret alert stays open longer than the operator's remediation days.",
);

pub const RULES: [RuleIdentity; 11] = [
    MERGED_PR_APPROVED,
    MIN_REVIEWERS_POLICY,
    CREATOR_VOTE_NOT_COUNTED,
    AUDITING_ON,
    COLLECTION_ADMINS_APPROVED,
    USERS_LINKED_TO_CURRENT_PEOPLE,
    PUBLIC_PROJECTS_APPROVED,
    IN_SCOPE_REPOSITORIES_COVERED,
    ADVSEC_SCANNING_ENABLED,
    ADVSEC_CRITICAL_HIGH_WITHIN_SLA,
    ADVSEC_SECRET_ALERTS_RESOLVED,
];

// =============================================================================
// Operator Parameters (`test_settings`)
// =============================================================================

const fn days_param(
    key: &'static str,
    label: &'static str,
    description: &'static str,
) -> Parameter {
    Parameter {
        key,
        label,
        description,
        kind: Kind::Days,
        default: None,
        valid_name: test_settings::any_name,
        name_hint: "",
        ignore_case: false,
    }
}

const fn names_param(
    key: &'static str,
    label: &'static str,
    description: &'static str,
    valid_name: fn(&str) -> bool,
    name_hint: &'static str,
) -> Parameter {
    Parameter {
        key,
        label,
        description,
        kind: Kind::Names,
        default: None,
        valid_name,
        name_hint,
        ignore_case: true,
    }
}

pub const PARAM_MIN_REVIEWERS_RANGE: Parameter = Parameter {
    key: "minimum_approver_count",
    label: "Minimum required reviewers",
    description: "Optional operator minimum (and upper bound) for required approving reviewers on the production branch; at least 1 is always required when unset.",
    kind: Kind::Range,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const PARAM_APPROVED_COLLECTION_ADMINS: Parameter = names_param(
    "approved_collection_admins",
    "Approved Project Collection Administrators",
    "Graph descriptors, principal names, emails, or Entra origin IDs approved to hold Project Collection Administrators membership.",
    valid_short_text,
    "User principal name, email, or Graph descriptor",
);

pub const PARAM_APPROVED_SERVICE_IDENTITIES: Parameter = names_param(
    "approved_service_identities",
    "Approved service identities",
    "Azure DevOps user IDs, descriptors, principal names, or emails of non-human service principals or accounts approved without an HR roster match.",
    valid_short_text,
    "User ID, principal name, email, or Graph descriptor",
);

pub const PARAM_APPROVED_PUBLIC_PROJECTS: Parameter = names_param(
    "approved_public_projects",
    "Approved public projects",
    "Azure DevOps project names or IDs approved to have public visibility.",
    valid_short_text,
    "Azure DevOps project name or ID",
);

pub const PARAM_ADVSEC_REQUIRED_PRODUCTS: Parameter = names_param(
    "required_products",
    "Required Advanced Security products",
    "Optional list of Advanced Security products required (code_security, secret_protection, push_protection). When unset, both code_security and secret_protection are required.",
    valid_product_name,
    "code_security, secret_protection, or push_protection",
);

pub const PARAM_ADVSEC_CRITICAL_DAYS: Parameter = days_param(
    "critical_days",
    "Days to fix a critical alert",
    "How many days an active critical dependency or code scanning alert may stay open from firstSeenDate.",
);

pub const PARAM_ADVSEC_HIGH_DAYS: Parameter = days_param(
    "high_days",
    "Days to fix a high alert",
    "How many days an active high severity dependency or code scanning alert may stay open from firstSeenDate.",
);

pub const PARAM_ADVSEC_SECRET_DAYS: Parameter = days_param(
    "secret_resolution_days",
    "Days to resolve a secret alert",
    "How many days an active secret alert may stay open from firstSeenDate.",
);

pub const MIN_REVIEWERS_PARAMS: RuleParameters = RuleParameters {
    rule_id: MIN_REVIEWERS_POLICY.id,
    parameters: &[PARAM_MIN_REVIEWERS_RANGE],
};
pub const COLLECTION_ADMINS_PARAMS: RuleParameters = RuleParameters {
    rule_id: COLLECTION_ADMINS_APPROVED.id,
    parameters: &[PARAM_APPROVED_COLLECTION_ADMINS],
};
pub const USERS_LINKED_PARAMS: RuleParameters = RuleParameters {
    rule_id: USERS_LINKED_TO_CURRENT_PEOPLE.id,
    parameters: &[PARAM_APPROVED_SERVICE_IDENTITIES],
};
pub const PUBLIC_PROJECTS_PARAMS: RuleParameters = RuleParameters {
    rule_id: PUBLIC_PROJECTS_APPROVED.id,
    parameters: &[PARAM_APPROVED_PUBLIC_PROJECTS],
};
pub const ADVSEC_SCANNING_PARAMS: RuleParameters = RuleParameters {
    rule_id: ADVSEC_SCANNING_ENABLED.id,
    parameters: &[PARAM_ADVSEC_REQUIRED_PRODUCTS],
};
pub const ADVSEC_VULNS_PARAMS: RuleParameters = RuleParameters {
    rule_id: ADVSEC_CRITICAL_HIGH_WITHIN_SLA.id,
    parameters: &[PARAM_ADVSEC_CRITICAL_DAYS, PARAM_ADVSEC_HIGH_DAYS],
};
pub const ADVSEC_SECRETS_PARAMS: RuleParameters = RuleParameters {
    rule_id: ADVSEC_SECRET_ALERTS_RESOLVED.id,
    parameters: &[PARAM_ADVSEC_SECRET_DAYS],
};

pub const PARAMETERS: [RuleParameters; 8] = [
    pr_approval::PARAMETERS,
    MIN_REVIEWERS_PARAMS,
    COLLECTION_ADMINS_PARAMS,
    USERS_LINKED_PARAMS,
    PUBLIC_PROJECTS_PARAMS,
    ADVSEC_SCANNING_PARAMS,
    ADVSEC_VULNS_PARAMS,
    ADVSEC_SECRETS_PARAMS,
];

/// Snapshot of every operator setting read once at the start of an Azure DevOps collection run.
#[derive(Clone, Debug)]
pub struct RunSettings {
    pub pr_approval: Settings,
    pub min_reviewers: Settings,
    pub collection_admins: Settings,
    pub users_linked: Settings,
    pub public_projects: Settings,
    pub advsec_scanning: Settings,
    pub advsec_vulns: Settings,
    pub advsec_secrets: Settings,
}

impl RunSettings {
    pub fn defaults() -> Self {
        Self {
            pr_approval: Settings::defaults(pr_approval::PARAMETERS.parameters),
            min_reviewers: Settings::defaults(MIN_REVIEWERS_PARAMS.parameters),
            collection_admins: Settings::defaults(COLLECTION_ADMINS_PARAMS.parameters),
            users_linked: Settings::defaults(USERS_LINKED_PARAMS.parameters),
            public_projects: Settings::defaults(PUBLIC_PROJECTS_PARAMS.parameters),
            advsec_scanning: Settings::defaults(ADVSEC_SCANNING_PARAMS.parameters),
            advsec_vulns: Settings::defaults(ADVSEC_VULNS_PARAMS.parameters),
            advsec_secrets: Settings::defaults(ADVSEC_SECRETS_PARAMS.parameters),
        }
    }

    pub async fn resolve(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            pr_approval: test_settings::resolve(connection, workspace, &pr_approval::PARAMETERS)
                .await?,
            min_reviewers: test_settings::resolve(connection, workspace, &MIN_REVIEWERS_PARAMS)
                .await?,
            collection_admins: test_settings::resolve(
                connection,
                workspace,
                &COLLECTION_ADMINS_PARAMS,
            )
            .await?,
            users_linked: test_settings::resolve(connection, workspace, &USERS_LINKED_PARAMS)
                .await?,
            public_projects: test_settings::resolve(connection, workspace, &PUBLIC_PROJECTS_PARAMS)
                .await?,
            advsec_scanning: test_settings::resolve(connection, workspace, &ADVSEC_SCANNING_PARAMS)
                .await?,
            advsec_vulns: test_settings::resolve(connection, workspace, &ADVSEC_VULNS_PARAMS)
                .await?,
            advsec_secrets: test_settings::resolve(connection, workspace, &ADVSEC_SECRETS_PARAMS)
                .await?,
        })
    }
}

// =============================================================================
// Rule Catalog (all 11 critical rules)
// =============================================================================

pub const CATALOG: [CatalogRule; 11] = [
    pr_approval::CATALOG,
    CatalogRule {
        rule: MIN_REVIEWERS_POLICY,
        resource_scope: "The configured production branch of every selected Azure DevOps repository.",
        how_to_fix: "Add an enabled, blocking 'Minimum approval count' branch policy on the production branch with minimumApproverCount set to at least 1 (or the operator's higher minimum).",
        versions: &[RuleVersion {
            version: MIN_REVIEWERS_POLICY.version,
            checks: "Git branch policy configurations of type 'Minimum approval count' (fa4e907d-c16b-4a4c-9dfa-4906e5d171dd) applying to the repository's production branch.",
            passes_when: "An enabled, blocking, non-deleted 'Minimum approval count' policy applies to the production branch with minimumApproverCount >= 1 and >= the operator's minimum.",
            fails_when: "No enabled blocking policy applies to the production branch, or minimumApproverCount is below the required minimum.",
            insufficient_when: "The production branch is not configured, policies could not be read in full, or the policy omits minimumApproverCount.",
        }],
    },
    CatalogRule {
        rule: CREATOR_VOTE_NOT_COUNTED,
        resource_scope: "The configured production branch of every selected Azure DevOps repository.",
        how_to_fix: "In the production branch's 'Minimum approval count' branch policy, disable 'Allow requestors to approve their own changes' so creatorVoteCounts is false.",
        versions: &[RuleVersion {
            version: CREATOR_VOTE_NOT_COUNTED.version,
            checks: "The creatorVoteCounts setting on every active, enabled, blocking 'Minimum approval count' branch policy applying to the production branch.",
            passes_when: "At least one enabled blocking minimum-reviewer policy applies and every such policy has creatorVoteCounts set to false.",
            fails_when: "Any enabled blocking minimum-reviewer policy on the production branch has creatorVoteCounts set to true.",
            insufficient_when: "The production branch is not configured, policies could not be read in full, no active blocking minimum-reviewer policy applies, or a policy omits creatorVoteCounts.",
        }],
    },
    CatalogRule {
        rule: AUDITING_ON,
        resource_scope: "The connected Azure DevOps Services organisation.",
        how_to_fix: "Turn on Auditing under Organisation Settings > Auditing (requires a Microsoft Entra ID-backed organisation) and grant the connector identity vso.auditlog plus the 'View audit log' permission.",
        versions: &[RuleVersion {
            version: AUDITING_ON.version,
            checks: "A read-only query of the organisation audit log (and optional AuditLog Read permission check) combined with any operator confirmation that auditing is off.",
            passes_when: "The audit log API succeeds and returns at least one audit log entry.",
            fails_when: "The operator confirmed that organisation auditing is turned off (Microsoft's API cannot distinguish disabled auditing from an empty log on its own).",
            insufficient_when: "The audit log returned zero entries, the identity lacks vso.auditlog or 'View audit log', the organisation is not backed by Microsoft Entra ID, or the API could not be reached.",
        }],
    },
    CatalogRule {
        rule: COLLECTION_ADMINS_APPROVED,
        resource_scope: "Project Collection Administrators in the connected Azure DevOps organisation.",
        how_to_fix: "Remove unapproved users or groups from Project Collection Administrators, or add approved identities to the operator's approved list. Expand or replace nested Microsoft Entra groups if visibility is required.",
        versions: &[RuleVersion {
            version: COLLECTION_ADMINS_APPROVED.version,
            checks: "Direct and recursively expanded Azure DevOps Graph group members of Project Collection Administrators.",
            passes_when: "Every direct and nested group expanded completely and every resolved member is on the operator's approved list.",
            fails_when: "Any resolved member of Project Collection Administrators is not on the operator's approved list.",
            insufficient_when: "The approved administrators list is unset, Graph groups or memberships could not be read in full, a member descriptor could not be resolved, or a nested Microsoft Entra group could not be expanded via Graph.",
        }],
    },
    CatalogRule {
        rule: USERS_LINKED_TO_CURRENT_PEOPLE,
        resource_scope: "Every active user entitlement in the connected Azure DevOps organisation.",
        how_to_fix: "Remove Azure DevOps entitlements for leavers and unknown accounts, add legitimate non-human accounts to the approved service identities list, or connect an HR connector to supply the current people roster.",
        versions: &[RuleVersion {
            version: USERS_LINKED_TO_CURRENT_PEOPLE.version,
            checks: "All active Azure DevOps user entitlements matched against the workspace's latest complete HR people roster and the operator's approved service identities list.",
            passes_when: "The entitlements list and HR roster are complete and every active user matches an active/not-started HR person or an approved service identity.",
            fails_when: "An active Azure DevOps user matches a leaver on the HR roster, or matches no HR person and is not on the operator's approved service identities list.",
            insufficient_when: "No HR people roster is connected or the roster is incomplete/empty, user entitlements could not be read in full or stopped short of totalCount, a match is ambiguous, or an unmatched user exists while approved service identities is unset.",
        }],
    },
    CatalogRule {
        rule: PUBLIC_PROJECTS_APPROVED,
        resource_scope: "Every well-formed project in the connected Azure DevOps organisation.",
        how_to_fix: "Change unapproved public projects to private visibility in Project Settings, or add intentionally public projects to the operator's approved public projects list.",
        versions: &[RuleVersion {
            version: PUBLIC_PROJECTS_APPROVED.version,
            checks: "The visibility field of each well-formed project from Projects - List.",
            passes_when: "The project is private, or it is public and listed on the operator's approved public projects list.",
            fails_when: "The project is public and not on the operator's approved public projects list.",
            insufficient_when: "Projects could not be read in full, project visibility is missing or unknown, or a public project was found while the approved public projects list is unset.",
        }],
    },
    CatalogRule {
        rule: IN_SCOPE_REPOSITORIES_COVERED,
        resource_scope: "All repositories across the connected Azure DevOps organisation.",
        how_to_fix: "Classify every undecided repository as selected or out of scope, restore access to missing/disabled/in-maintenance selected repositories or mark them out of scope, and configure a production branch on every selected repository.",
        versions: &[RuleVersion {
            version: IN_SCOPE_REPOSITORIES_COVERED.version,
            checks: "All listed repositories (including hidden ones) compared against operator repository selection and out-of-scope decisions.",
            passes_when: "At least one repository is selected, every selected repository is reachable, enabled, not in maintenance and has a production branch, and every listed repository is classified.",
            fails_when: "Any listed repository is undecided, or any selected repository is no longer reachable, disabled, or in maintenance.",
            insufficient_when: "Projects or repositories could not be read in full, no repositories are marked in scope, or a selected repository has no production branch configured.",
        }],
    },
    CatalogRule {
        rule: ADVSEC_SCANNING_ENABLED,
        resource_scope: "Every selected Azure DevOps Git repository.",
        how_to_fix: "Enable GitHub Advanced Security for Azure DevOps (Code Security and Secret Protection, plus push protection if required) on the repository or project.",
        versions: &[RuleVersion {
            version: ADVSEC_SCANNING_ENABLED.version,
            checks: "Project and repository Advanced Security enablement settings (includeAllProperties=true): codeSecurityEnabled, secretProtectionEnabled, and blockPushes.",
            passes_when: "Every required Advanced Security product flag is explicitly true.",
            fails_when: "Any required Advanced Security product flag is explicitly false.",
            insufficient_when: "Advanced Security is not licensed or unavailable, enablement could not be read, or a required flag is null (never explicitly set).",
        }],
    },
    CatalogRule {
        rule: ADVSEC_CRITICAL_HIGH_WITHIN_SLA,
        resource_scope: "Every selected Azure DevOps Git repository with Code Security enabled.",
        how_to_fix: "Remediate overdue critical and high dependency or code scanning alerts on the default branch, enable Code Security where off, and set critical/high remediation days.",
        versions: &[RuleVersion {
            version: ADVSEC_CRITICAL_HIGH_WITHIN_SLA.version,
            checks: "Code Security enablement plus active dependency and code alerts on the default branch filtered to critical and high severities.",
            passes_when: "Code Security is explicitly enabled, listings are complete, and no active critical or high alert exceeds the operator's remediation days.",
            fails_when: "Code Security is enabled and an active critical or high alert has been open longer than the operator's remediation days.",
            insufficient_when: "Code Security is not enabled, not licensed, null or unreadable; alerts could not be read in full; an alert lacks firstSeenDate; or open critical/high alerts exist while their remediation days are unset.",
        }],
    },
    CatalogRule {
        rule: ADVSEC_SECRET_ALERTS_RESOLVED,
        resource_scope: "Every selected Azure DevOps Git repository with Secret Protection enabled.",
        how_to_fix: "Revoke and rotate exposed secrets, close overdue secret alerts, enable Secret Protection where off, and set the secret resolution days.",
        versions: &[RuleVersion {
            version: ADVSEC_SECRET_ALERTS_RESOLVED.version,
            checks: "Secret Protection enablement plus active secret alerts across all branches requesting both high and other confidence levels (secret values are never read or stored).",
            passes_when: "Secret Protection is explicitly enabled, alerts were read in full, and no active secret alert exceeds the operator's resolution days.",
            fails_when: "Secret Protection is enabled and an active secret alert has been open longer than the operator's resolution days.",
            insufficient_when: "Secret Protection is not enabled, not licensed, null or unreadable; alerts could not be read in full; an alert lacks firstSeenDate; or open secret alerts exist while secret resolution days are unset.",
        }],
    },
];

// =============================================================================
// Rule 2: ado-min-reviewers-policy
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedMinReviewers {
    pub production_branch: Option<String>,
    pub policy_type_verified: Option<bool>,
    pub policies_complete: bool,
    pub policies: Vec<PolicyConfiguration>,
}

fn active_min_reviewer_policies(policies: &[PolicyConfiguration]) -> Vec<&PolicyConfiguration> {
    policies
        .iter()
        .filter(|p| {
            p.is_enabled == Some(true)
                && p.is_blocking == Some(true)
                && p.is_deleted != Some(true)
                && p.policy_type_id
                    .as_deref()
                    .is_none_or(|id| id.eq_ignore_ascii_case(MIN_APPROVAL_COUNT_POLICY_TYPE_ID))
        })
        .collect()
}

pub fn evaluate_min_reviewers(
    judged: &JudgedMinReviewers,
    settings: &Settings,
) -> (Outcome, String) {
    let Some(ref branch) = judged.production_branch else {
        return (
            Outcome::InsufficientEvidence,
            "production branch is not configured for this repository".to_owned(),
        );
    };
    if !judged.policies_complete {
        return (
            Outcome::InsufficientEvidence,
            format!("branch policy configurations for {branch} could not be read in full"),
        );
    }
    let required_min: i64 = match settings.range(PARAM_MIN_REVIEWERS_RANGE.key) {
        Some((min, _)) => i64::from(min).max(1),
        None => 1,
    };
    let active = active_min_reviewer_policies(&judged.policies);
    if active.is_empty() {
        return (
            Outcome::Failed,
            format!("no enabled blocking Minimum approval count policy applies to {branch}"),
        );
    }
    let mut best_count: Option<i64> = None;
    let mut any_missing_count = false;
    for policy in &active {
        match policy.minimum_approver_count {
            Some(count) => best_count = Some(best_count.map_or(count, |prev| prev.max(count))),
            None => any_missing_count = true,
        }
    }
    if let Some(count) = best_count
        && count >= required_min
    {
        return (
            Outcome::Passed,
            format!(
                "enabled blocking Minimum approval count policy requires {count} reviewer(s) on {branch} (minimum required: {required_min})"
            ),
        );
    }
    if any_missing_count {
        return (
            Outcome::InsufficientEvidence,
            format!(
                "blocking Minimum approval count policy on {branch} did not report minimumApproverCount"
            ),
        );
    }
    (
        Outcome::Failed,
        format!(
            "blocking Minimum approval count policy on {branch} requires {} reviewer(s), below minimum {required_min}",
            best_count.unwrap_or(0)
        ),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn min_reviewers_check(
    workspace: &str,
    target: Target,
    judged: &JudgedMinReviewers,
    settings: &Settings,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let (outcome, detail) = evaluate_min_reviewers(judged, settings);
    let judged_value = serde_json::to_value(judged).expect("JudgedMinReviewers serializes");
    let _ = workspace;
    let observations = vec![Observation {
        key: "min-reviewers-policy".to_owned(),
        label: "Minimum approval count policy".to_owned(),
        detail,
        source: format!("{SOURCE_NAME}, {}", target.name),
        observed_at: finished_at,
    }];
    CheckResult::new(
        Collection {
            rule: MIN_REVIEWERS_POLICY,
            target: target.clone(),
            run: CollectionRun {
                requested_scope: vec![target.id],
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage,
        },
        outcome,
        observations,
        format!("{} on {}.", MIN_REVIEWERS_POLICY.title, target.name),
    )
    .with_settings(settings.clone())
    .with_judged(judged_value)
}

fn judge_min_reviewers(input: &Judged<'_>) -> Option<Outcome> {
    if !input.settings.conforms(MIN_REVIEWERS_PARAMS.parameters) {
        return None;
    }
    let judged: JudgedMinReviewers = serde_json::from_value(input.judged.clone()).ok()?;
    Some(evaluate_min_reviewers(&judged, &input.settings).0)
}

// =============================================================================
// Rule 3: ado-creator-vote-not-counted
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedCreatorVote {
    pub production_branch: Option<String>,
    pub policies_complete: bool,
    pub policies: Vec<PolicyConfiguration>,
}

pub fn evaluate_creator_vote(judged: &JudgedCreatorVote) -> (Outcome, String) {
    let Some(ref branch) = judged.production_branch else {
        return (
            Outcome::InsufficientEvidence,
            "production branch is not configured for this repository".to_owned(),
        );
    };
    if !judged.policies_complete {
        return (
            Outcome::InsufficientEvidence,
            format!("branch policy configurations for {branch} could not be read in full"),
        );
    }
    let active = active_min_reviewer_policies(&judged.policies);
    if active.is_empty() {
        return (
            Outcome::InsufficientEvidence,
            format!("no enabled blocking Minimum approval count policy applies to {branch}"),
        );
    }
    if active.iter().any(|p| p.creator_vote_counts == Some(true)) {
        return (
            Outcome::Failed,
            format!(
                "a blocking Minimum approval count policy on {branch} allows creatorVoteCounts=true"
            ),
        );
    }
    if active.iter().any(|p| p.creator_vote_counts.is_none()) {
        return (
            Outcome::InsufficientEvidence,
            format!(
                "a blocking Minimum approval count policy on {branch} omitted creatorVoteCounts"
            ),
        );
    }
    (
        Outcome::Passed,
        format!(
            "all {} active blocking Minimum approval count policies on {branch} set creatorVoteCounts=false",
            active.len()
        ),
    )
}

pub fn creator_vote_check(
    target: Target,
    judged: &JudgedCreatorVote,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let (outcome, detail) = evaluate_creator_vote(judged);
    let judged_value = serde_json::to_value(judged).expect("JudgedCreatorVote serializes");
    let observations = vec![Observation {
        key: "creator-vote-not-counted".to_owned(),
        label: "Creator vote setting".to_owned(),
        detail,
        source: format!("{SOURCE_NAME}, {}", target.name),
        observed_at: finished_at,
    }];
    CheckResult::new(
        Collection {
            rule: CREATOR_VOTE_NOT_COUNTED,
            target: target.clone(),
            run: CollectionRun {
                requested_scope: vec![target.id],
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage,
        },
        outcome,
        observations,
        format!("{} on {}.", CREATOR_VOTE_NOT_COUNTED.title, target.name),
    )
    .with_judged(judged_value)
}

fn judge_creator_vote(input: &Judged<'_>) -> Option<Outcome> {
    if !input.settings.all().is_empty() {
        return None;
    }
    let judged: JudgedCreatorVote = serde_json::from_value(input.judged.clone()).ok()?;
    Some(evaluate_creator_vote(&judged).0)
}

// =============================================================================
// Rule 4: ado-auditing-on
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedAuditing {
    pub audit_log_read: bool,
    pub entry_count: usize,
    pub has_more: bool,
    pub read_permission: Option<bool>,
    pub auditing_policy_confirmed: Option<String>,
    pub api_note: Option<String>,
}

pub fn evaluate_auditing(judged: &JudgedAuditing) -> (Outcome, String) {
    if judged
        .auditing_policy_confirmed
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case("off"))
    {
        return (
            Outcome::Failed,
            "operator confirmed organisation auditing policy is turned off".to_owned(),
        );
    }
    if judged.audit_log_read && (judged.entry_count > 0 || judged.has_more) {
        return (
            Outcome::Passed,
            format!(
                "audit log returned {} recent entry/entries (hasMore={})",
                judged.entry_count, judged.has_more
            ),
        );
    }
    if let Some(ref note) = judged.api_note {
        return (Outcome::InsufficientEvidence, note.clone());
    }
    if judged.read_permission == Some(false) {
        return (
            Outcome::InsufficientEvidence,
            "identity lacks 'View audit log' permission (AuditLog Read)".to_owned(),
        );
    }
    (
        Outcome::InsufficientEvidence,
        "audit log returned no entries; Azure DevOps API cannot distinguish disabled auditing from an empty log"
            .to_owned(),
    )
}

pub fn auditing_check(
    target: Target,
    judged: &JudgedAuditing,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let (outcome, detail) = evaluate_auditing(judged);
    let judged_value = serde_json::to_value(judged).expect("JudgedAuditing serializes");
    let observations = vec![Observation {
        key: "auditing-status".to_owned(),
        label: "Organisation auditing".to_owned(),
        detail,
        source: format!("{SOURCE_NAME}, {}", target.name),
        observed_at: finished_at,
    }];
    CheckResult::new(
        Collection {
            rule: AUDITING_ON,
            target: target.clone(),
            run: CollectionRun {
                requested_scope: vec![target.id],
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage,
        },
        outcome,
        observations,
        format!("{} on {}.", AUDITING_ON.title, target.name),
    )
    .with_judged(judged_value)
}

fn judge_auditing(input: &Judged<'_>) -> Option<Outcome> {
    if !input.settings.all().is_empty() {
        return None;
    }
    let judged: JudgedAuditing = serde_json::from_value(input.judged.clone()).ok()?;
    Some(evaluate_auditing(&judged).0)
}

// =============================================================================
// Rule 5: ado-collection-admins-approved
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedAdminMember {
    pub descriptor: String,
    pub principal_name: Option<String>,
    pub mail_address: Option<String>,
    pub origin_id: Option<String>,
    pub via_group: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedCollectionAdmins {
    pub listing_complete: bool,
    pub pca_found: bool,
    pub members: Vec<JudgedAdminMember>,
    pub unexpanded_groups: Vec<UnexpandedGroup>,
    pub unresolved_members: Vec<String>,
}

impl JudgedCollectionAdmins {
    pub fn from_expansion(expansion: CollectionAdminExpansion) -> Self {
        Self {
            listing_complete: true,
            pca_found: expansion.pca_group_descriptor.is_some(),
            members: expansion
                .members
                .into_iter()
                .map(|m| JudgedAdminMember {
                    descriptor: m.descriptor,
                    principal_name: m.principal_name,
                    mail_address: m.mail_address,
                    origin_id: m.origin_id,
                    via_group: m.via_group,
                })
                .collect(),
            unexpanded_groups: expansion.unexpanded_groups,
            unresolved_members: expansion.unresolved_members,
        }
    }
}

fn normalized_match(candidates: &[Option<&str>], approved: &[String]) -> bool {
    candidates.iter().flatten().any(|candidate| {
        let needle = candidate.trim().to_ascii_lowercase();
        !needle.is_empty()
            && approved
                .iter()
                .any(|entry| entry.trim().to_ascii_lowercase() == needle)
    })
}

pub fn evaluate_collection_admins(
    judged: &JudgedCollectionAdmins,
    settings: &Settings,
) -> (Outcome, Vec<String>, String) {
    if !judged.listing_complete {
        return (
            Outcome::InsufficientEvidence,
            Vec::new(),
            "Graph groups or Project Collection Administrators memberships could not be read in full"
                .to_owned(),
        );
    }
    if !judged.pca_found {
        return (
            Outcome::InsufficientEvidence,
            Vec::new(),
            "Project Collection Administrators group was not found in Graph groups listing"
                .to_owned(),
        );
    }
    let Some(approved) = settings.names(PARAM_APPROVED_COLLECTION_ADMINS.key) else {
        return (
            Outcome::InsufficientEvidence,
            Vec::new(),
            "approved Project Collection Administrators list is not configured".to_owned(),
        );
    };

    let mut unapproved = Vec::new();
    for member in &judged.members {
        let candidates = [
            Some(member.descriptor.as_str()),
            member.principal_name.as_deref(),
            member.mail_address.as_deref(),
            member.origin_id.as_deref(),
        ];
        if !normalized_match(&candidates, &approved) {
            let label = member
                .principal_name
                .clone()
                .or_else(|| member.mail_address.clone())
                .unwrap_or_else(|| member.descriptor.clone());
            unapproved.push(label);
        }
    }
    unapproved.sort();
    unapproved.dedup();

    if !unapproved.is_empty() {
        let detail = format!(
            "{} unapproved Project Collection Administrator(s) found",
            unapproved.len()
        );
        return (Outcome::Failed, unapproved, detail);
    }
    if !judged.unexpanded_groups.is_empty() || !judged.unresolved_members.is_empty() {
        return (
            Outcome::InsufficientEvidence,
            Vec::new(),
            format!(
                "{} nested group(s) could not be expanded (for example Entra groups) and {} member(s) could not be resolved",
                judged.unexpanded_groups.len(),
                judged.unresolved_members.len()
            ),
        );
    }
    (
        Outcome::Passed,
        Vec::new(),
        format!(
            "all {} Project Collection Administrator(s) are on the operator's approved list",
            judged.members.len()
        ),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn collection_admins_check(
    workspace: &str,
    target: Target,
    judged: &JudgedCollectionAdmins,
    settings: &Settings,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let (outcome, unapproved, detail) = evaluate_collection_admins(judged, settings);
    let judged_value = serde_json::to_value(judged).expect("JudgedCollectionAdmins serializes");
    let named_total = unapproved
        .len()
        .saturating_add(judged.unexpanded_groups.len());

    fitting(workspace, named_total, |kept| {
        let mut observations = vec![Observation {
            key: "collection-admins-summary".to_owned(),
            label: "Project Collection Administrators".to_owned(),
            detail: detail.clone(),
            source: format!("{SOURCE_NAME}, {}", target.name),
            observed_at: finished_at,
        }];
        let mut remaining = kept;
        for (idx, who) in unapproved.iter().enumerate() {
            if remaining == 0 {
                break;
            }
            remaining -= 1;
            observations.push(Observation {
                key: format!("unapproved-admin-{idx}"),
                label: "Unapproved administrator".to_owned(),
                detail: who.clone(),
                source: format!("{SOURCE_NAME}, {}", target.name),
                observed_at: finished_at,
            });
        }
        for (idx, group) in judged.unexpanded_groups.iter().enumerate() {
            if remaining == 0 {
                break;
            }
            remaining -= 1;
            observations.push(Observation {
                key: format!("unexpanded-group-{idx}"),
                label: "Unexpanded nested group".to_owned(),
                detail: format!("{} ({})", group.display_name, group.reason),
                source: format!("{SOURCE_NAME}, {}", target.name),
                observed_at: finished_at,
            });
        }
        if kept < named_total {
            observations.push(Observation {
                key: "collection-admins-omitted".to_owned(),
                label: "Additional entries".to_owned(),
                detail: format!(
                    "{} additional item(s) omitted to fit export size",
                    named_total.saturating_sub(kept)
                ),
                source: format!("{SOURCE_NAME}, {}", target.name),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: COLLECTION_ADMINS_APPROVED,
                target: target.clone(),
                run: CollectionRun {
                    requested_scope: vec![target.id.clone()],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: coverage.clone(),
            },
            outcome,
            observations,
            format!("{} on {}.", COLLECTION_ADMINS_APPROVED.title, target.name),
        )
        .with_settings(settings.clone())
        .with_judged(judged_value.clone())
    })
}

fn judge_collection_admins(input: &Judged<'_>) -> Option<Outcome> {
    if !input.settings.conforms(COLLECTION_ADMINS_PARAMS.parameters) {
        return None;
    }
    let judged: JudgedCollectionAdmins = serde_json::from_value(input.judged.clone()).ok()?;
    Some(evaluate_collection_admins(&judged, &input.settings).0)
}

// =============================================================================
// Rule 6: ado-users-linked-to-current-people
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HrUserMatch {
    ActivePerson { person_id: String },
    NotStartedPerson { person_id: String },
    Leaver { person_id: String },
    OtherStatus { person_id: String },
    Ambiguous,
    Unmatched,
    NoIdentifier,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedAdoUser {
    pub id: String,
    pub descriptor: Option<String>,
    pub principal_name: Option<String>,
    pub mail_address: Option<String>,
    pub access_level_status: Option<String>,
    pub is_active: bool,
    pub hr_match: HrUserMatch,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedUsersLinked {
    pub entitlements_complete: bool,
    pub reported_total: Option<usize>,
    pub hr_source: Option<String>,
    pub hr_roster_complete: bool,
    pub hr_roster_empty: bool,
    pub users: Vec<JudgedAdoUser>,
}

fn user_is_active(status: Option<&str>) -> bool {
    !matches!(
        status.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("disabled" | "expired" | "none")
    )
}

fn match_user_to_roster(user: &UserEntitlement, roster: &Roster) -> HrUserMatch {
    let mut keys: Vec<String> = Vec::new();
    for raw in [user.mail_address.as_deref(), user.principal_name.as_deref()] {
        if let Some(val) = raw
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            && !keys.contains(&val)
        {
            keys.push(val);
        }
    }
    if keys.is_empty() {
        return HrUserMatch::NoIdentifier;
    }

    for candidate in &keys {
        let mut matched: Vec<&hr_roster::Person> = roster
            .people
            .iter()
            .filter(|person| person.key(MatchKey::WorkEmail).as_deref() == Some(candidate.as_str()))
            .collect();
        if matched.is_empty() {
            continue;
        }
        matched.sort_by(|a, b| a.id.cmp(&b.id));
        matched.dedup_by(|a, b| a.id == b.id);
        if matched.len() > 1 {
            return HrUserMatch::Ambiguous;
        }
        let person = matched[0];
        return match person.status {
            HrStatus::Active => HrUserMatch::ActivePerson {
                person_id: person.id.clone(),
            },
            HrStatus::NotStarted => HrUserMatch::NotStartedPerson {
                person_id: person.id.clone(),
            },
            HrStatus::Leaver => HrUserMatch::Leaver {
                person_id: person.id.clone(),
            },
            HrStatus::Other => HrUserMatch::OtherStatus {
                person_id: person.id.clone(),
            },
        };
    }
    HrUserMatch::Unmatched
}

/// Joins Azure DevOps user entitlements with the workspace's latest HR people roster (if any).
pub fn build_judged_users_linked(
    entitlements_complete: bool,
    reported_total: Option<usize>,
    users: &[UserEntitlement],
    hr: Option<&hr_roster::Recorded>,
) -> JudgedUsersLinked {
    let (hr_source, hr_roster_complete, hr_roster_empty) = match hr {
        Some(recorded) => (
            Some(recorded.provider.as_str().to_owned()),
            recorded.roster.complete,
            recorded.roster.people.is_empty(),
        ),
        None => (None, false, true),
    };

    let judged_users = users
        .iter()
        .map(|user| {
            let is_active = user_is_active(user.access_level_status.as_deref());
            let hr_match = match hr {
                Some(recorded) if recorded.roster.complete => {
                    match_user_to_roster(user, &recorded.roster)
                }
                _ => HrUserMatch::Unmatched,
            };
            JudgedAdoUser {
                id: user.id.clone(),
                descriptor: user.descriptor.clone(),
                principal_name: user.principal_name.clone(),
                mail_address: user.mail_address.clone(),
                access_level_status: user.access_level_status.clone(),
                is_active,
                hr_match,
            }
        })
        .collect();

    JudgedUsersLinked {
        entitlements_complete,
        reported_total,
        hr_source,
        hr_roster_complete,
        hr_roster_empty,
        users: judged_users,
    }
}

pub type UsersLinkedEvaluation = (Outcome, Vec<(String, String)>, String);

pub fn evaluate_users_linked(
    judged: &JudgedUsersLinked,
    settings: &Settings,
) -> Option<UsersLinkedEvaluation> {
    if !judged.entitlements_complete {
        return Some((
            Outcome::InsufficientEvidence,
            Vec::new(),
            "Azure DevOps user entitlements could not be read in full".to_owned(),
        ));
    }
    if let Some(total) = judged.reported_total
        && judged.users.len() < total
    {
        return Some((
            Outcome::InsufficientEvidence,
            Vec::new(),
            format!(
                "user entitlements listing was truncated ({} of {} reported users received)",
                judged.users.len(),
                total
            ),
        ));
    }
    if judged.hr_source.is_none() {
        return Some((
            Outcome::InsufficientEvidence,
            Vec::new(),
            "no HR people connector is connected; connect an HR roster so Azure DevOps users can be linked to current people"
                .to_owned(),
        ));
    }
    if !judged.hr_roster_complete || judged.hr_roster_empty {
        return Some((
            Outcome::InsufficientEvidence,
            Vec::new(),
            "latest HR people roster is incomplete or empty".to_owned(),
        ));
    }

    let approved_services = settings.names(PARAM_APPROVED_SERVICE_IDENTITIES.key);
    let mut findings: Vec<(String, String)> = Vec::new();
    let mut active_count: usize = 0;
    let mut failed_count: usize = 0;
    let mut insufficient_count: usize = 0;

    for user in &judged.users {
        if !user.is_active {
            continue;
        }
        active_count = active_count.checked_add(1)?;
        let label = user
            .principal_name
            .clone()
            .or_else(|| user.mail_address.clone())
            .unwrap_or_else(|| user.id.clone());
        let service_candidates = [
            Some(user.id.as_str()),
            user.descriptor.as_deref(),
            user.principal_name.as_deref(),
            user.mail_address.as_deref(),
        ];
        let is_approved_service = approved_services
            .as_deref()
            .is_some_and(|list| normalized_match(&service_candidates, list));

        if is_approved_service {
            continue;
        }

        match &user.hr_match {
            HrUserMatch::ActivePerson { .. } | HrUserMatch::NotStartedPerson { .. } => {}
            HrUserMatch::Leaver { person_id } => {
                failed_count = failed_count.checked_add(1)?;
                findings.push((
                    label,
                    format!("active Azure DevOps user matches HR leaver ({person_id})"),
                ));
            }
            HrUserMatch::Ambiguous => {
                insufficient_count = insufficient_count.checked_add(1)?;
                findings.push((
                    label,
                    "matches more than one person on the HR roster".to_owned(),
                ));
            }
            HrUserMatch::OtherStatus { person_id } => {
                insufficient_count = insufficient_count.checked_add(1)?;
                findings.push((
                    label,
                    format!("HR person ({person_id}) has an unmapped employment status"),
                ));
            }
            HrUserMatch::Unmatched | HrUserMatch::NoIdentifier => {
                if approved_services.is_some() {
                    failed_count = failed_count.checked_add(1)?;
                    findings.push((
                        label,
                        "active user is not on the HR roster and not an approved service identity"
                            .to_owned(),
                    ));
                } else {
                    insufficient_count = insufficient_count.checked_add(1)?;
                    findings.push((
                        label,
                        "unmatched active user; approved service identities list is not configured"
                            .to_owned(),
                    ));
                }
            }
        }
    }

    let outcome = if failed_count > 0 {
        Outcome::Failed
    } else if insufficient_count > 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let detail = format!(
        "{active_count} active Azure DevOps user(s) checked against HR roster: {failed_count} failed, {insufficient_count} undecided"
    );
    Some((outcome, findings, detail))
}

#[allow(clippy::too_many_arguments)]
pub fn users_linked_check(
    workspace: &str,
    target: Target,
    judged: &JudgedUsersLinked,
    settings: &Settings,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let (outcome, findings, detail) = evaluate_users_linked(judged, settings).unwrap_or((
        Outcome::InsufficientEvidence,
        Vec::new(),
        "user count arithmetic overflowed".to_owned(),
    ));
    let judged_value = serde_json::to_value(judged).expect("JudgedUsersLinked serializes");
    let total_named = findings.len();

    fitting(workspace, total_named, |kept| {
        let mut observations = vec![Observation {
            key: "users-linked-summary".to_owned(),
            label: "Users linked to current people".to_owned(),
            detail: detail.clone(),
            source: format!("{SOURCE_NAME}, {}", target.name),
            observed_at: finished_at,
        }];
        for (idx, (who, why)) in findings.iter().take(kept).enumerate() {
            observations.push(Observation {
                key: format!("user-finding-{idx}"),
                label: who.clone(),
                detail: why.clone(),
                source: format!("{SOURCE_NAME}, {}", target.name),
                observed_at: finished_at,
            });
        }
        if kept < total_named {
            observations.push(Observation {
                key: "users-omitted".to_owned(),
                label: "Additional users".to_owned(),
                detail: format!(
                    "{} additional user finding(s) omitted to fit export size",
                    total_named.saturating_sub(kept)
                ),
                source: format!("{SOURCE_NAME}, {}", target.name),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: USERS_LINKED_TO_CURRENT_PEOPLE,
                target: target.clone(),
                run: CollectionRun {
                    requested_scope: vec![target.id.clone()],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: coverage.clone(),
            },
            outcome,
            observations,
            format!(
                "{} on {}.",
                USERS_LINKED_TO_CURRENT_PEOPLE.title, target.name
            ),
        )
        .with_settings(settings.clone())
        .with_judged(judged_value.clone())
    })
}

fn judge_users_linked(input: &Judged<'_>) -> Option<Outcome> {
    if !input.settings.conforms(USERS_LINKED_PARAMS.parameters) {
        return None;
    }
    let judged: JudgedUsersLinked = serde_json::from_value(input.judged.clone()).ok()?;
    evaluate_users_linked(&judged, &input.settings).map(|(outcome, _, _)| outcome)
}

// =============================================================================
// Rule 7: ado-public-projects-approved
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedProjectVisibility {
    pub project_id: String,
    pub project_name: String,
    pub visibility: Option<String>,
}

pub fn evaluate_project_visibility(
    judged: &JudgedProjectVisibility,
    settings: &Settings,
) -> (Outcome, String) {
    let visibility = judged
        .visibility
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase());
    match visibility.as_deref() {
        Some("private") => (
            Outcome::Passed,
            format!("project {} has private visibility", judged.project_name),
        ),
        Some("public") => {
            let Some(approved) = settings.names(PARAM_APPROVED_PUBLIC_PROJECTS.key) else {
                return (
                    Outcome::InsufficientEvidence,
                    format!(
                        "project {} is public and approved public projects list is not configured",
                        judged.project_name
                    ),
                );
            };
            let candidates = [
                Some(judged.project_id.as_str()),
                Some(judged.project_name.as_str()),
            ];
            if normalized_match(&candidates, &approved) {
                (
                    Outcome::Passed,
                    format!(
                        "project {} is public and listed on approved public projects",
                        judged.project_name
                    ),
                )
            } else {
                (
                    Outcome::Failed,
                    format!(
                        "project {} is public and not on approved public projects",
                        judged.project_name
                    ),
                )
            }
        }
        _ => (
            Outcome::InsufficientEvidence,
            format!(
                "project {} reported missing or unknown visibility",
                judged.project_name
            ),
        ),
    }
}

pub fn public_project_check(
    target: Target,
    judged: &JudgedProjectVisibility,
    settings: &Settings,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let (outcome, detail) = evaluate_project_visibility(judged, settings);
    let judged_value = serde_json::to_value(judged).expect("JudgedProjectVisibility serializes");
    let observations = vec![Observation {
        key: "project-visibility".to_owned(),
        label: "Project visibility".to_owned(),
        detail,
        source: format!("{SOURCE_NAME}, {}", target.name),
        observed_at: finished_at,
    }];
    CheckResult::new(
        Collection {
            rule: PUBLIC_PROJECTS_APPROVED,
            target: target.clone(),
            run: CollectionRun {
                requested_scope: vec![target.id],
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage,
        },
        outcome,
        observations,
        format!("{} on {}.", PUBLIC_PROJECTS_APPROVED.title, target.name),
    )
    .with_settings(settings.clone())
    .with_judged(judged_value)
}

fn judge_public_project(input: &Judged<'_>) -> Option<Outcome> {
    if !input.settings.conforms(PUBLIC_PROJECTS_PARAMS.parameters) {
        return None;
    }
    let judged: JudgedProjectVisibility = serde_json::from_value(input.judged.clone()).ok()?;
    Some(evaluate_project_visibility(&judged, &input.settings).0)
}

// =============================================================================
// Rule 8: ado-in-scope-repositories-covered
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedRepoCoverage {
    pub listing_complete: bool,
    pub total_listed: usize,
    pub selected_count: usize,
    pub out_of_scope_count: usize,
    pub missing_selected: Vec<String>,
    pub undecided: Vec<String>,
    pub disabled_selected: Vec<String>,
    pub in_maintenance_selected: Vec<String>,
    pub no_production_branch: Vec<String>,
}

pub fn evaluate_repo_coverage(judged: &JudgedRepoCoverage) -> Option<(Outcome, String)> {
    // Checked sum of recorded repository counts to guard against tampered/corrupt receipts.
    let classified = judged
        .selected_count
        .checked_add(judged.out_of_scope_count)?
        .checked_add(judged.undecided.len())?;
    let _ = classified.checked_add(judged.missing_selected.len())?;

    if !judged.listing_complete {
        return Some((
            Outcome::InsufficientEvidence,
            "organisation projects or repositories could not be read in full".to_owned(),
        ));
    }
    if judged.total_listed == 0 && judged.selected_count == 0 {
        return Some((
            Outcome::InsufficientEvidence,
            "no repositories were listed or selected in the organisation".to_owned(),
        ));
    }
    let fail_total = judged
        .missing_selected
        .len()
        .checked_add(judged.undecided.len())?
        .checked_add(judged.disabled_selected.len())?
        .checked_add(judged.in_maintenance_selected.len())?;
    if fail_total > 0 {
        return Some((
            Outcome::Failed,
            format!(
                "{} missing selected, {} undecided, {} disabled, {} in-maintenance repository issue(s)",
                judged.missing_selected.len(),
                judged.undecided.len(),
                judged.disabled_selected.len(),
                judged.in_maintenance_selected.len()
            ),
        ));
    }
    if judged.selected_count == 0 {
        return Some((
            Outcome::InsufficientEvidence,
            "no repositories are marked in scope".to_owned(),
        ));
    }
    if !judged.no_production_branch.is_empty() {
        return Some((
            Outcome::InsufficientEvidence,
            format!(
                "{} selected repository/repositories have no production branch configured",
                judged.no_production_branch.len()
            ),
        ));
    }
    Some((
        Outcome::Passed,
        format!(
            "all {} selected repository/repositories are reachable and covered ({} out of scope)",
            judged.selected_count, judged.out_of_scope_count
        ),
    ))
}

pub fn repos_covered_check(
    workspace: &str,
    target: Target,
    judged: &JudgedRepoCoverage,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let (outcome, detail) = evaluate_repo_coverage(judged).unwrap_or((
        Outcome::InsufficientEvidence,
        "repository count arithmetic overflowed".to_owned(),
    ));
    let judged_value = serde_json::to_value(judged).expect("JudgedRepoCoverage serializes");
    let mut items: Vec<(String, String)> = Vec::new();
    for repo in &judged.missing_selected {
        items.push((
            repo.clone(),
            "selected repository is no longer reachable".to_owned(),
        ));
    }
    for repo in &judged.disabled_selected {
        items.push((repo.clone(), "selected repository is disabled".to_owned()));
    }
    for repo in &judged.in_maintenance_selected {
        items.push((
            repo.clone(),
            "selected repository is in maintenance".to_owned(),
        ));
    }
    for repo in &judged.undecided {
        items.push((
            repo.clone(),
            "listed repository has no scope decision yet".to_owned(),
        ));
    }
    for repo in &judged.no_production_branch {
        items.push((
            repo.clone(),
            "selected repository has no production branch set".to_owned(),
        ));
    }
    let total_named = items.len();

    fitting(workspace, total_named, |kept| {
        let mut observations = vec![Observation {
            key: "repo-coverage-summary".to_owned(),
            label: "Repository scope coverage".to_owned(),
            detail: detail.clone(),
            source: format!("{SOURCE_NAME}, {}", target.name),
            observed_at: finished_at,
        }];
        for (idx, (repo, why)) in items.iter().take(kept).enumerate() {
            observations.push(Observation {
                key: format!("not-covered-{idx}"),
                label: repo.clone(),
                detail: why.clone(),
                source: format!("{SOURCE_NAME}, {}", target.name),
                observed_at: finished_at,
            });
        }
        if kept < total_named {
            observations.push(Observation {
                key: "not-covered-omitted".to_owned(),
                label: "Additional repositories".to_owned(),
                detail: format!(
                    "{} additional not-covered repository item(s) omitted to fit export size",
                    total_named.saturating_sub(kept)
                ),
                source: format!("{SOURCE_NAME}, {}", target.name),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: IN_SCOPE_REPOSITORIES_COVERED,
                target: target.clone(),
                run: CollectionRun {
                    requested_scope: vec![target.id.clone()],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: coverage.clone(),
            },
            outcome,
            observations,
            format!(
                "{} on {}.",
                IN_SCOPE_REPOSITORIES_COVERED.title, target.name
            ),
        )
        .with_judged(judged_value.clone())
    })
}

fn judge_repos_covered(input: &Judged<'_>) -> Option<Outcome> {
    if !input.settings.all().is_empty() {
        return None;
    }
    let judged: JudgedRepoCoverage = serde_json::from_value(input.judged.clone()).ok()?;
    evaluate_repo_coverage(&judged).map(|(outcome, _)| outcome)
}

// =============================================================================
// Rules 9, 10, 11: GitHub Advanced Security for Azure DevOps
// =============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvSecReadStatus {
    Read,
    OutOfLicence,
    Unreadable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedAdvSecEnablement {
    pub read_status: AdvSecReadStatus,
    pub code_security_enabled: Option<bool>,
    pub secret_protection_enabled: Option<bool>,
    pub block_pushes: Option<bool>,
    pub code_security_last_changed: Option<DateTime<Utc>>,
    pub secret_protection_last_changed: Option<DateTime<Utc>>,
}

impl JudgedAdvSecEnablement {
    pub fn from_enablement(e: &AdvSecEnablement) -> Self {
        Self {
            read_status: AdvSecReadStatus::Read,
            code_security_enabled: e.code_security_enabled,
            secret_protection_enabled: e.secret_protection_enabled,
            block_pushes: e.block_pushes,
            code_security_last_changed: e.code_security_last_changed,
            secret_protection_last_changed: e.secret_protection_last_changed,
        }
    }

    pub fn unavailable(status: AdvSecReadStatus) -> Self {
        Self {
            read_status: status,
            code_security_enabled: None,
            secret_protection_enabled: None,
            block_pushes: None,
            code_security_last_changed: None,
            secret_protection_last_changed: None,
        }
    }
}

pub fn evaluate_advsec_scanning(
    judged: &JudgedAdvSecEnablement,
    settings: &Settings,
) -> (Outcome, String) {
    match judged.read_status {
        AdvSecReadStatus::OutOfLicence => {
            return (
                Outcome::InsufficientEvidence,
                "GitHub Advanced Security for Azure DevOps is not enabled or licensed on this repository"
                    .to_owned(),
            );
        }
        AdvSecReadStatus::Unreadable => {
            return (
                Outcome::InsufficientEvidence,
                "Advanced Security enablement settings could not be read".to_owned(),
            );
        }
        AdvSecReadStatus::Read => {}
    }

    let required: Vec<String> = match settings.names(PARAM_ADVSEC_REQUIRED_PRODUCTS.key) {
        None => vec!["code_security".to_owned(), "secret_protection".to_owned()],
        Some(list) if list.is_empty() => {
            return (
                Outcome::InsufficientEvidence,
                "no Advanced Security products are selected in required_products".to_owned(),
            );
        }
        Some(list) => list,
    };

    let mut off = Vec::new();
    let mut null_flags = Vec::new();
    for product in &required {
        let flag = match product.trim().to_ascii_lowercase().as_str() {
            "code_security" => judged.code_security_enabled,
            "secret_protection" => judged.secret_protection_enabled,
            "push_protection" => judged.block_pushes,
            _ => {
                return (
                    Outcome::InsufficientEvidence,
                    format!("unknown required Advanced Security product '{product}'"),
                );
            }
        };
        match flag {
            Some(true) => {}
            Some(false) => off.push(product.as_str()),
            None => null_flags.push(product.as_str()),
        }
    }

    if !off.is_empty() {
        return (
            Outcome::Failed,
            format!(
                "required Advanced Security product(s) explicitly disabled: {}",
                off.join(", ")
            ),
        );
    }
    if !null_flags.is_empty() {
        return (
            Outcome::InsufficientEvidence,
            format!(
                "required Advanced Security flag(s) returned null (never explicitly set): {}",
                null_flags.join(", ")
            ),
        );
    }
    (
        Outcome::Passed,
        format!(
            "all required Advanced Security products are enabled: {}",
            required.join(", ")
        ),
    )
}

pub fn advsec_scanning_check(
    target: Target,
    judged: &JudgedAdvSecEnablement,
    settings: &Settings,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let (outcome, detail) = evaluate_advsec_scanning(judged, settings);
    let judged_value = serde_json::to_value(judged).expect("JudgedAdvSecEnablement serializes");
    let observations = vec![Observation {
        key: "advsec-enablement".to_owned(),
        label: "Advanced Security enablement".to_owned(),
        detail,
        source: format!("{SOURCE_NAME}, {}", target.name),
        observed_at: finished_at,
    }];
    CheckResult::new(
        Collection {
            rule: ADVSEC_SCANNING_ENABLED,
            target: target.clone(),
            run: CollectionRun {
                requested_scope: vec![target.id],
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage,
        },
        outcome,
        observations,
        format!("{} on {}.", ADVSEC_SCANNING_ENABLED.title, target.name),
    )
    .with_settings(settings.clone())
    .with_judged(judged_value)
}

fn judge_advsec_scanning(input: &Judged<'_>) -> Option<Outcome> {
    if !input.settings.conforms(ADVSEC_SCANNING_PARAMS.parameters) {
        return None;
    }
    let judged: JudgedAdvSecEnablement = serde_json::from_value(input.judged.clone()).ok()?;
    Some(evaluate_advsec_scanning(&judged, &input.settings).0)
}

/// Safe metadata recorded per open Advanced Security alert. NEVER stores secrets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedAdvSecAlert {
    pub alert_id: i64,
    pub alert_type: String,
    pub severity: String,
    pub first_seen_date: Option<DateTime<Utc>>,
    pub validity_status: Option<String>,
}

impl From<&AdvSecAlert> for JudgedAdvSecAlert {
    fn from(alert: &AdvSecAlert) -> Self {
        Self {
            alert_id: alert.alert_id,
            alert_type: alert.alert_type.clone(),
            severity: alert.severity.clone(),
            first_seen_date: alert.first_seen_date,
            validity_status: alert.validity_status.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedAdvSecVulns {
    pub read_status: AdvSecReadStatus,
    pub code_security_enabled: Option<bool>,
    pub listing_complete: bool,
    pub critical_alerts: Vec<JudgedAdvSecAlert>,
    pub high_alerts: Vec<JudgedAdvSecAlert>,
}

fn check_alert_group_sla(
    alerts: &[JudgedAdvSecAlert],
    days: Option<u16>,
    as_of: DateTime<Utc>,
    label: &str,
) -> Option<(Vec<String>, Option<String>)> {
    if alerts.is_empty() {
        return Some((Vec::new(), None));
    }
    let mut missing_date = false;
    let mut overdue = Vec::new();
    let Some(sla_days) = days else {
        return Some((
            Vec::new(),
            Some(format!(
                "{} open {label} alert(s) found while remediation days setting is unset",
                alerts.len()
            )),
        ));
    };
    let delta = Duration::days(i64::from(sla_days));
    for alert in alerts {
        let Some(first_seen) = alert.first_seen_date else {
            missing_date = true;
            continue;
        };
        let deadline = first_seen.checked_add_signed(delta)?;
        if as_of > deadline {
            overdue.push(format!(
                "alert #{} ({}, {}, first seen {}, due {})",
                alert.alert_id,
                alert.alert_type,
                alert.severity,
                first_seen.to_rfc3339(),
                deadline.to_rfc3339()
            ));
        }
    }
    let missing_msg =
        missing_date.then(|| format!("one or more {label} alerts omitted firstSeenDate"));
    Some((overdue, missing_msg))
}

pub fn evaluate_advsec_vulns(
    judged: &JudgedAdvSecVulns,
    settings: &Settings,
    as_of: DateTime<Utc>,
) -> Option<(Outcome, Vec<String>, String)> {
    if judged.read_status == AdvSecReadStatus::OutOfLicence {
        return Some((
            Outcome::InsufficientEvidence,
            Vec::new(),
            "GitHub Advanced Security for Azure DevOps is not enabled or licensed on this repository"
                .to_owned(),
        ));
    }
    if judged.read_status != AdvSecReadStatus::Read || judged.code_security_enabled != Some(true) {
        return Some((
            Outcome::InsufficientEvidence,
            Vec::new(),
            "Code Security is not explicitly enabled; an empty alert list never counts as a pass"
                .to_owned(),
        ));
    }
    let (crit_overdue, crit_gap) = check_alert_group_sla(
        &judged.critical_alerts,
        settings.days(PARAM_ADVSEC_CRITICAL_DAYS.key),
        as_of,
        "critical",
    )?;
    let (high_overdue, high_gap) = check_alert_group_sla(
        &judged.high_alerts,
        settings.days(PARAM_ADVSEC_HIGH_DAYS.key),
        as_of,
        "high",
    )?;
    let mut overdue = crit_overdue;
    overdue.extend(high_overdue);

    if !overdue.is_empty() {
        let count = overdue.len();
        return Some((
            Outcome::Failed,
            overdue,
            format!("{count} critical/high Advanced Security alert(s) exceed remediation SLA"),
        ));
    }
    if !judged.listing_complete {
        return Some((
            Outcome::InsufficientEvidence,
            Vec::new(),
            "Advanced Security dependency or code alert listing could not be read in full"
                .to_owned(),
        ));
    }
    if let Some(gap) = crit_gap.or(high_gap) {
        return Some((Outcome::InsufficientEvidence, Vec::new(), gap));
    }
    let checked = judged
        .critical_alerts
        .len()
        .checked_add(judged.high_alerts.len())?;
    Some((
        Outcome::Passed,
        Vec::new(),
        format!(
            "Code Security is enabled; all {checked} active critical/high alert(s) on the default branch are within SLA"
        ),
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn advsec_vulns_check(
    workspace: &str,
    target: Target,
    judged: &JudgedAdvSecVulns,
    settings: &Settings,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let (outcome, overdue, detail) = evaluate_advsec_vulns(judged, settings, finished_at)
        .unwrap_or((
            Outcome::InsufficientEvidence,
            Vec::new(),
            "alert SLA arithmetic overflowed".to_owned(),
        ));
    let judged_value = serde_json::to_value(judged).expect("JudgedAdvSecVulns serializes");
    let total_named = overdue.len();

    fitting(workspace, total_named, |kept| {
        let mut observations = vec![Observation {
            key: "advsec-vulns-summary".to_owned(),
            label: "Critical and high Advanced Security alerts".to_owned(),
            detail: detail.clone(),
            source: format!("{SOURCE_NAME}, {}", target.name),
            observed_at: finished_at,
        }];
        for (idx, item) in overdue.iter().take(kept).enumerate() {
            observations.push(Observation {
                key: format!("overdue-vuln-{idx}"),
                label: "Overdue alert".to_owned(),
                detail: item.clone(),
                source: format!("{SOURCE_NAME}, {}", target.name),
                observed_at: finished_at,
            });
        }
        if kept < total_named {
            observations.push(Observation {
                key: "overdue-vuln-omitted".to_owned(),
                label: "Additional overdue alerts".to_owned(),
                detail: format!(
                    "{} additional overdue alert(s) omitted to fit export size",
                    total_named.saturating_sub(kept)
                ),
                source: format!("{SOURCE_NAME}, {}", target.name),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: ADVSEC_CRITICAL_HIGH_WITHIN_SLA,
                target: target.clone(),
                run: CollectionRun {
                    requested_scope: vec![target.id.clone()],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: coverage.clone(),
            },
            outcome,
            observations,
            format!(
                "{} on {}.",
                ADVSEC_CRITICAL_HIGH_WITHIN_SLA.title, target.name
            ),
        )
        .with_settings(settings.clone())
        .with_judged(judged_value.clone())
    })
}

fn judge_advsec_vulns(input: &Judged<'_>) -> Option<Outcome> {
    if !input.settings.conforms(ADVSEC_VULNS_PARAMS.parameters) {
        return None;
    }
    let judged: JudgedAdvSecVulns = serde_json::from_value(input.judged.clone()).ok()?;
    evaluate_advsec_vulns(&judged, &input.settings, input.finished_at)
        .map(|(outcome, _, _)| outcome)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedAdvSecSecrets {
    pub read_status: AdvSecReadStatus,
    pub secret_protection_enabled: Option<bool>,
    pub listing_complete: bool,
    pub secret_alerts: Vec<JudgedAdvSecAlert>,
}

pub fn evaluate_advsec_secrets(
    judged: &JudgedAdvSecSecrets,
    settings: &Settings,
    as_of: DateTime<Utc>,
) -> Option<(Outcome, Vec<String>, String)> {
    if judged.read_status == AdvSecReadStatus::OutOfLicence {
        return Some((
            Outcome::InsufficientEvidence,
            Vec::new(),
            "GitHub Advanced Security for Azure DevOps is not enabled or licensed on this repository"
                .to_owned(),
        ));
    }
    if judged.read_status != AdvSecReadStatus::Read
        || judged.secret_protection_enabled != Some(true)
    {
        return Some((
            Outcome::InsufficientEvidence,
            Vec::new(),
            "Secret Protection is not explicitly enabled; an empty alert list never counts as a pass"
                .to_owned(),
        ));
    }
    let (overdue, gap) = check_alert_group_sla(
        &judged.secret_alerts,
        settings.days(PARAM_ADVSEC_SECRET_DAYS.key),
        as_of,
        "secret",
    )?;
    if !overdue.is_empty() {
        let count = overdue.len();
        return Some((
            Outcome::Failed,
            overdue,
            format!("{count} active secret alert(s) exceed remediation SLA"),
        ));
    }
    if !judged.listing_complete {
        return Some((
            Outcome::InsufficientEvidence,
            Vec::new(),
            "Advanced Security secret alerts could not be read in full".to_owned(),
        ));
    }
    if let Some(gap) = gap {
        return Some((Outcome::InsufficientEvidence, Vec::new(), gap));
    }
    Some((
        Outcome::Passed,
        Vec::new(),
        format!(
            "Secret Protection is enabled; all {} active secret alert(s) are within SLA",
            judged.secret_alerts.len()
        ),
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn advsec_secrets_check(
    workspace: &str,
    target: Target,
    judged: &JudgedAdvSecSecrets,
    settings: &Settings,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let (outcome, overdue, detail) = evaluate_advsec_secrets(judged, settings, finished_at)
        .unwrap_or((
            Outcome::InsufficientEvidence,
            Vec::new(),
            "secret alert SLA arithmetic overflowed".to_owned(),
        ));
    let judged_value = serde_json::to_value(judged).expect("JudgedAdvSecSecrets serializes");
    let total_named = overdue.len();

    fitting(workspace, total_named, |kept| {
        let mut observations = vec![Observation {
            key: "advsec-secrets-summary".to_owned(),
            label: "Advanced Security secret alerts".to_owned(),
            detail: detail.clone(),
            source: format!("{SOURCE_NAME}, {}", target.name),
            observed_at: finished_at,
        }];
        for (idx, item) in overdue.iter().take(kept).enumerate() {
            observations.push(Observation {
                key: format!("overdue-secret-{idx}"),
                label: "Overdue secret alert".to_owned(),
                detail: item.clone(),
                source: format!("{SOURCE_NAME}, {}", target.name),
                observed_at: finished_at,
            });
        }
        if kept < total_named {
            observations.push(Observation {
                key: "overdue-secret-omitted".to_owned(),
                label: "Additional overdue secret alerts".to_owned(),
                detail: format!(
                    "{} additional overdue secret alert(s) omitted to fit export size",
                    total_named.saturating_sub(kept)
                ),
                source: format!("{SOURCE_NAME}, {}", target.name),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: ADVSEC_SECRET_ALERTS_RESOLVED,
                target: target.clone(),
                run: CollectionRun {
                    requested_scope: vec![target.id.clone()],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: coverage.clone(),
            },
            outcome,
            observations,
            format!(
                "{} on {}.",
                ADVSEC_SECRET_ALERTS_RESOLVED.title, target.name
            ),
        )
        .with_settings(settings.clone())
        .with_judged(judged_value.clone())
    })
}

fn judge_advsec_secrets(input: &Judged<'_>) -> Option<Outcome> {
    if !input.settings.conforms(ADVSEC_SECRETS_PARAMS.parameters) {
        return None;
    }
    let judged: JudgedAdvSecSecrets = serde_json::from_value(input.judged.clone()).ok()?;
    evaluate_advsec_secrets(&judged, &input.settings, input.finished_at)
        .map(|(outcome, _, _)| outcome)
}

// =============================================================================
// Offline Replay Judges (all 11 rules)
// =============================================================================

pub const JUDGES: [Judge; 11] = [
    pr_approval::JUDGE,
    Judge {
        rule_id: MIN_REVIEWERS_POLICY.id,
        rule_version: MIN_REVIEWERS_POLICY.version,
        judge: judge_min_reviewers,
    },
    Judge {
        rule_id: CREATOR_VOTE_NOT_COUNTED.id,
        rule_version: CREATOR_VOTE_NOT_COUNTED.version,
        judge: judge_creator_vote,
    },
    Judge {
        rule_id: AUDITING_ON.id,
        rule_version: AUDITING_ON.version,
        judge: judge_auditing,
    },
    Judge {
        rule_id: COLLECTION_ADMINS_APPROVED.id,
        rule_version: COLLECTION_ADMINS_APPROVED.version,
        judge: judge_collection_admins,
    },
    Judge {
        rule_id: USERS_LINKED_TO_CURRENT_PEOPLE.id,
        rule_version: USERS_LINKED_TO_CURRENT_PEOPLE.version,
        judge: judge_users_linked,
    },
    Judge {
        rule_id: PUBLIC_PROJECTS_APPROVED.id,
        rule_version: PUBLIC_PROJECTS_APPROVED.version,
        judge: judge_public_project,
    },
    Judge {
        rule_id: IN_SCOPE_REPOSITORIES_COVERED.id,
        rule_version: IN_SCOPE_REPOSITORIES_COVERED.version,
        judge: judge_repos_covered,
    },
    Judge {
        rule_id: ADVSEC_SCANNING_ENABLED.id,
        rule_version: ADVSEC_SCANNING_ENABLED.version,
        judge: judge_advsec_scanning,
    },
    Judge {
        rule_id: ADVSEC_CRITICAL_HIGH_WITHIN_SLA.id,
        rule_version: ADVSEC_CRITICAL_HIGH_WITHIN_SLA.version,
        judge: judge_advsec_vulns,
    },
    Judge {
        rule_id: ADVSEC_SECRET_ALERTS_RESOLVED.id,
        rule_version: ADVSEC_SECRET_ALERTS_RESOLVED.version,
        judge: judge_advsec_secrets,
    },
];

// =============================================================================
// Run-level Receipt & Deterministic Offline Replay
// =============================================================================

/// Summary of one check stored in `azure_devops_runs.checks`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureDevopsRunCheck)]
pub struct RunCheckSummary {
    pub check_id: String,
    pub rule_id: String,
    pub target_id: String,
    pub target_name: String,
    pub outcome: String,
    pub coverage: String,
}

/// Complete replayable snapshot of one check inside [`Receipt`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptCheckEntry {
    pub rule_id: String,
    pub rule_version: String,
    pub target_id: String,
    pub target_name: String,
    pub coverage_state: String,
    pub coverage_reasons: Vec<CoverageReason>,
    pub outcome: Outcome,
    pub settings: Vec<test_settings::Setting>,
    pub judged: serde_json::Value,
}

/// Offline-replayable receipt stored in `azure_devops_runs.receipt`. Never holds secrets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureDevopsRunReceipt)]
pub struct Receipt {
    pub organization: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub pr_receipts: Vec<pr_approval::PrReceipt>,
    #[schema(value_type = Vec<Object>)]
    pub entries: Vec<ReceiptCheckEntry>,
}

/// Result of replaying one entry of a [`Receipt`] offline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayedEntry {
    pub rule_id: String,
    pub target_id: String,
    pub outcome: Outcome,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayError {
    UnknownRule(String),
    InvalidCoverage,
    InvalidJudgedPayload(String),
    OutcomeMismatch {
        rule_id: String,
        recorded: Outcome,
        replayed: Outcome,
    },
}

impl Receipt {
    /// Replays every entry in this receipt offline against [`JUDGES`], asserting that every
    /// recorded outcome matches its deterministic re-evaluation.
    pub fn replay(&self) -> Result<Vec<ReplayedEntry>, ReplayError> {
        let mut out = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            let judge = JUDGES
                .iter()
                .find(|j| j.rule_id == entry.rule_id && j.rule_version == entry.rule_version)
                .ok_or_else(|| ReplayError::UnknownRule(entry.rule_id.clone()))?;
            let coverage = reconstruct_coverage(&entry.coverage_state, &entry.coverage_reasons)
                .ok_or(ReplayError::InvalidCoverage)?;
            let evaluated = (judge.judge)(&Judged {
                settings: Settings::new(entry.settings.clone()),
                judged: &entry.judged,
                finished_at: self.finished_at,
            })
            .ok_or_else(|| ReplayError::InvalidJudgedPayload(entry.rule_id.clone()))?;
            let replayed = settle(&coverage, evaluated);
            if replayed != entry.outcome {
                return Err(ReplayError::OutcomeMismatch {
                    rule_id: entry.rule_id.clone(),
                    recorded: entry.outcome,
                    replayed,
                });
            }
            out.push(ReplayedEntry {
                rule_id: entry.rule_id.clone(),
                target_id: entry.target_id.clone(),
                outcome: replayed,
            });
        }
        Ok(out)
    }
}

fn reconstruct_coverage(state: &str, reasons: &[CoverageReason]) -> Option<Coverage> {
    match state {
        "complete" if reasons.is_empty() => Some(Coverage::complete()),
        "partial" if !reasons.is_empty() => Some(
            reasons
                .iter()
                .fold(Coverage::complete(), |cov, r| cov.and(true, *r)),
        ),
        "unknown" if !reasons.is_empty() => Some(
            reasons
                .iter()
                .fold(Coverage::complete(), |cov, r| cov.and(false, *r)),
        ),
        _ => None,
    }
}
