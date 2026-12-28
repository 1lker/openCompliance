//! All 12 Azure DevOps Services compliance rules (IAN-216, IAN-503), their catalog entries,
//! operator parameters, deterministic offline replay judges, 64 KiB portable export trimming, and
//! run-level receipt replay.

pub mod auditing_streams;
pub mod pr_approval;

use std::collections::{BTreeMap, BTreeSet};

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
        AUDIT_ACTIVITY_DAYS, MAX_REF_NAME_LEN, MIN_APPROVAL_COUNT_POLICY_TYPE_ID,
        PERM_ADVSEC_VIEW_ALERTS, PERM_VIEW_AUDIT_LOG, SCOPE_ADVSEC, SCOPE_AUDIT_LOG, SCOPE_CODE,
        SCOPE_GRAPH, SCOPE_MEMBER_ENTITLEMENT, SCOPE_PROJECT,
    },
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Outcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        health::{HealthChange, HealthState},
        leavers,
        portable::{self, Judge, Judged},
        settle,
    },
    hr_roster::{self, MatchKey, Recorded, Status as HrStatus},
    test_settings::{self, Kind, Parameter, RuleParameterInput, RuleParameters, Settings},
};

pub const COLLECTOR_VERSION: &str = "azure-devops-collector@1";
pub(crate) const SOURCE_NAME: &str = "Azure DevOps Services REST API";

// =============================================================================
// Shared validation & normalization helpers
// =============================================================================

// Never turn a missing source ID into a shared key such as "repository/".
fn resource(kind: &str, id: &str, name: &str) -> Option<FailingResource> {
    if id.trim().is_empty()
        || id.trim() != id
        || id.chars().any(char::is_control)
        || name.chars().any(char::is_control)
    {
        return None;
    }
    Some(FailingResource::new(format!("{kind}/{id}"), name))
}

fn named_target(result: CheckResult, kind: &str, complete: bool) -> CheckResult {
    let collection = result.collection();
    let target = &collection.target;
    let resources = if complete && collection.coverage.state() == CoverageState::Complete {
        resource(kind, &target.id, &target.name).map(|item| vec![item])
    } else {
        None
    };
    result.with_failing_resources(resources)
}

// Attach the full set after fitting observations. Never accept a trimmed prefix.
fn named_failures(
    workspace: &str,
    result: CheckResult,
    resources: Option<Vec<FailingResource>>,
) -> CheckResult {
    if result.collection().coverage.state() != CoverageState::Complete {
        return result;
    }
    portable::without_unfit_resources(workspace, result.with_failing_resources(resources))
}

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

pub(crate) fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

/// Normalizes a branch name into a bounded Azure DevOps `refs/heads/...` ref name.
/// Rejects empty values, bare `refs/` or `refs/heads/`, trailing `/`, `//`, `..`, whitespace,
/// control characters, and refs exceeding [`MAX_REF_NAME_LEN`] bytes.
pub(crate) fn normalize_ref_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
        || trimmed.contains("..")
        || trimmed.contains("//")
        || trimmed.ends_with('/')
    {
        return None;
    }
    let normalized = if let Some(rest) = trimmed.strip_prefix("refs/") {
        let suffix = rest.strip_prefix("heads/").unwrap_or(rest);
        if rest.is_empty() || suffix.is_empty() || rest == "heads" {
            return None;
        }
        trimmed.to_owned()
    } else {
        if trimmed.starts_with('/') {
            return None;
        }
        format!("refs/heads/{trimmed}")
    };
    if normalized.len() > MAX_REF_NAME_LEN {
        return None;
    }
    Some(normalized)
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
pub(crate) fn coverage_from_source_error(err: &SourceError) -> (CoverageReason, String) {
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
        SourceError::BranchNotFound => (
            CoverageReason::NotStated,
            "The branch set as the production branch does not exist in the repository".to_owned(),
        ),
        SourceError::InvalidResponse { detail } | SourceError::Unavailable { detail } => {
            (CoverageReason::SourceUnavailable, detail.clone())
        }
        SourceError::ResponseTooLarge => (
            CoverageReason::SourceUnavailable,
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON.to_owned(),
        ),
    }
}

/// Maps a run-level connection failure or partial/complete collection outcome to [`HealthChange`].
///
/// Refused or unreadable credentials record `HealthState::Revoked` with `reason: None`, matching
/// `connector_inventory.rs` ("for a credential the provider refused, which records no category").
/// Scope/permission denials, rate limits, pagination gaps, and upstream outages degrade health
/// with their specific [`CoverageReason`].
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
                state: HealthState::Degraded,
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
    if reason.is_some() {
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
// Rule Identities (all 12 Azure DevOps Services rules)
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
    "Every active Azure DevOps user entitlement (/_apis/userentitlements; excluding Microsoft Entra service principal entitlements under /_apis/serviceprincipalentitlements) belongs to a current person on the HR roster or an operator-approved non-human user account.",
);

pub const PUBLIC_PROJECTS_APPROVED: RuleIdentity = rule_id(
    "ado-public-projects-approved",
    "ado-public-projects-approved@1",
    &[SCOPE_PROJECT],
    "Public projects approved",
    "No Azure DevOps project has public visibility unless it is on the operator's approved public projects list.",
);

pub const IN_SCOPE_REPOSITORIES_COVERED: RuleIdentity = rule_id(
    "ado-in-scope-repositories-covered",
    "ado-in-scope-repositories-covered@1",
    &[SCOPE_PROJECT, SCOPE_CODE],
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
    "Code Security is enabled (codeSecurityEnabled verifies feature enablement, not that CodeQL or dependency-scanning pipelines ran on the default branch) and no active critical or high dependency or code alert returned under criteria.onlyDefaultBranch=true (which falls back to the last run on any branch when no default-branch run exists) stays open longer than the operator's remediation days.",
);

pub const ADVSEC_SECRET_ALERTS_RESOLVED: RuleIdentity = rule_id(
    "ado-advsec-secret-alerts-resolved",
    "ado-advsec-secret-alerts-resolved@1",
    &[SCOPE_ADVSEC, PERM_ADVSEC_VIEW_ALERTS],
    "Advanced Security secret alerts resolved in time",
    "Secret Protection is enabled and no active secret alert stays open longer than the operator's remediation days.",
);

pub const AUDITING_AND_STREAM_PROTECTION: RuleIdentity = auditing_streams::RULE;

pub const RULES: [RuleIdentity; 12] = [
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
    AUDITING_AND_STREAM_PROTECTION,
];

/// Retained solely for replaying pre-fix `@1` portable bundles whose recorded rule permissions
/// still included `vso.profile` before it was dropped in favour of `vso.project` alone.
const LEGACY_SCOPE_PROFILE: &str = "vso.profile";

/// Legacy `@1` rule identities whose `permissions` slice included `vso.profile`. Registered in
/// `test_catalog::replayable_rules()` for offline verification of historical portable exports
/// without requesting or emitting `vso.profile` on new checks.
pub const LEGACY_PERMISSION_RULES: [RuleIdentity; 2] = [
    RuleIdentity {
        permissions: &[SCOPE_PROJECT, LEGACY_SCOPE_PROFILE],
        ..PUBLIC_PROJECTS_APPROVED
    },
    RuleIdentity {
        permissions: &[SCOPE_PROJECT, LEGACY_SCOPE_PROFILE, SCOPE_CODE],
        ..IN_SCOPE_REPOSITORIES_COVERED
    },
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
    description: "Required inclusive range (minimum at least 1, and maximum) for the blocking Minimum approval count branch policy on the production branch.",
    kind: Kind::Range,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const PARAM_APPROVED_COLLECTION_ADMINS: Parameter = names_param(
    "approved_collection_admins",
    "Approved Project Collection Administrators",
    "Graph descriptors, principal names, emails, service principal application IDs, or Entra origin IDs approved to hold Project Collection Administrators membership.",
    valid_short_text,
    "User principal name, email, application ID, or Graph descriptor",
);

pub const PARAM_APPROVED_SERVICE_IDENTITIES: Parameter = names_param(
    "approved_service_identities",
    "Approved service identities",
    "Azure DevOps user entitlement IDs, descriptors, principal names, or emails of approved non-human user accounts returned by /_apis/userentitlements without an HR roster match (does not cover Microsoft Entra service principal entitlements under /_apis/serviceprincipalentitlements; PCA service principals are checked by ado-collection-admins-approved).",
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
    "Required list of Advanced Security products that must be enabled (code_security, secret_protection, push_protection).",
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

pub const PARAMETERS: [RuleParameters; 9] = [
    pr_approval::PARAMETERS,
    MIN_REVIEWERS_PARAMS,
    COLLECTION_ADMINS_PARAMS,
    USERS_LINKED_PARAMS,
    PUBLIC_PROJECTS_PARAMS,
    ADVSEC_SCANNING_PARAMS,
    ADVSEC_VULNS_PARAMS,
    ADVSEC_SECRETS_PARAMS,
    auditing_streams::PARAMETERS,
];

pub const PARAMETER_INPUTS: &[RuleParameterInput] = auditing_streams::PARAMETER_INPUTS;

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
    pub auditing_streams: Settings,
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
            auditing_streams: Settings::defaults(auditing_streams::PARAMETERS.parameters),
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
            auditing_streams: test_settings::resolve(
                connection,
                workspace,
                &auditing_streams::PARAMETERS,
            )
            .await?,
        })
    }
}

// =============================================================================
// Rule Catalog (all 12 Azure DevOps Services rules)
// =============================================================================

pub const CATALOG: [CatalogRule; 12] = [
    pr_approval::CATALOG,
    CatalogRule {
        rule: MIN_REVIEWERS_POLICY,
        resource_scope: "The configured production branch of every selected Azure DevOps repository.",
        how_to_fix: "Set minimum_approver_count on this test and add an enabled, blocking 'Minimum approval count' branch policy on the production branch whose minimumApproverCount falls within your configured range.",
        versions: &[RuleVersion {
            version: MIN_REVIEWERS_POLICY.version,
            checks: "Git branch policy configurations of type 'Minimum approval count' (fa4e907d-c16b-4a4c-9dfa-4906e5d171dd) applying to the repository's production branch.",
            passes_when: "The operator configured minimum_approver_count and an enabled, blocking, non-deleted 'Minimum approval count' policy applies to the production branch with minimumApproverCount within the configured inclusive range.",
            fails_when: "No enabled blocking policy applies to the production branch, or the effective minimumApproverCount is outside the operator's configured minimum_approver_count range.",
            insufficient_when: "The production branch is not configured, minimum_approver_count is unset or invalid, policies could not be read in full, or a blocking policy omits minimumApproverCount.",
            ..RuleVersion::BASE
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
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: AUDITING_ON,
        resource_scope: "The connected Azure DevOps Services organisation.",
        how_to_fix: "Turn on Log Audit Events under Organization settings > Security > Policies (requires a Microsoft Entra ID-backed organisation; refresh the page for Auditing to appear) and grant the connector identity vso.auditlog plus the View audit log permission under Organization settings > Permissions.",
        versions: &[RuleVersion {
            version: AUDITING_ON.version,
            checks: "A read-only query of the organisation audit log (and optional AuditLog Read permission check) combined with any operator confirmation that auditing is off.",
            passes_when: "The audit log API succeeds and returns at least one audit log entry from the last 8 days.",
            fails_when: "The operator confirmed that organisation auditing is turned off (Microsoft's API cannot distinguish disabled auditing from an empty log on its own).",
            insufficient_when: "The audit log returned no entry from the last 8 days (older entries stay for 90 days and don't show that auditing is still on), the identity lacks vso.auditlog or 'View audit log', the organisation is not backed by Microsoft Entra ID, or the API could not be reached.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: COLLECTION_ADMINS_APPROVED,
        resource_scope: "Project Collection Administrators in the connected Azure DevOps organisation.",
        how_to_fix: "Remove unapproved users, service principals, or groups from Project Collection Administrators, or add approved identities to approved_collection_admins. Expand or replace nested Microsoft Entra groups if visibility is required.",
        versions: &[RuleVersion {
            version: COLLECTION_ADMINS_APPROVED.version,
            checks: "Direct and recursively expanded Azure DevOps Graph group members (users and aadsp. service principals) of the organisation's vsts Project Collection Administrators group.",
            passes_when: "The canonical organisation PCA group expanded completely and every resolved member is on approved_collection_admins.",
            fails_when: "Any resolved member of Project Collection Administrators is not on approved_collection_admins.",
            insufficient_when: "approved_collection_admins is unset, Graph groups or memberships could not be read in full, the PCA group was missing or ambiguous, a member descriptor could not be resolved, or a nested Microsoft Entra group could not be expanded via Graph.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: USERS_LINKED_TO_CURRENT_PEOPLE,
        resource_scope: "Every active user entitlement returned by /_apis/userentitlements in the connected Azure DevOps organisation (does not enumerate Microsoft Entra service principal entitlements under /_apis/serviceprincipalentitlements; PCA service principals are checked by ado-collection-admins-approved).",
        how_to_fix: "Remove Azure DevOps user entitlements for leavers and unknown accounts, add legitimate non-human user accounts to approved_service_identities, or choose a source of people (People, Source) to supply the current people roster.",
        versions: &[RuleVersion {
            version: USERS_LINKED_TO_CURRENT_PEOPLE.version,
            checks: "All active Azure DevOps user entitlements from /_apis/userentitlements (active, pending, expired, or unknown status; excluding disabled, deleted, pendingDisabled, and none) matched against the workspace's latest complete HR people roster and approved_service_identities. Does not check Microsoft Entra service principal entitlements (/_apis/serviceprincipalentitlements); PCA service principals are checked separately by ado-collection-admins-approved.",
            passes_when: "The entitlements list and HR roster are complete and every active user matches an active/not-started HR person or (when unmatched on HR) an approved service identity.",
            fails_when: "An active Azure DevOps user matches a leaver on the HR roster, or matches no HR person and is not on approved_service_identities.",
            insufficient_when: "No HR people roster is connected or the roster is incomplete/empty, user entitlements could not be read in full or stopped short of totalCount, a match is ambiguous, or an unmatched user exists while approved_service_identities is unset.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: PUBLIC_PROJECTS_APPROVED,
        resource_scope: "Every well-formed project in the connected Azure DevOps organisation.",
        how_to_fix: "Change unapproved public projects to private visibility in Project Settings, or add intentionally public projects to approved_public_projects.",
        versions: &[RuleVersion {
            version: PUBLIC_PROJECTS_APPROVED.version,
            checks: "The visibility field of each well-formed project from Projects - List.",
            passes_when: "The project is private, or it is public and listed on approved_public_projects.",
            fails_when: "The project is public and not on approved_public_projects.",
            insufficient_when: "Projects could not be read in full, project visibility is missing or unknown, or a public project was found while approved_public_projects is unset.",
            ..RuleVersion::BASE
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
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: ADVSEC_SCANNING_ENABLED,
        resource_scope: "Every selected Azure DevOps Git repository.",
        how_to_fix: "Configure required_products on this test and enable those GitHub Advanced Security for Azure DevOps products on the repository or project.",
        versions: &[RuleVersion {
            version: ADVSEC_SCANNING_ENABLED.version,
            checks: "Project and repository Advanced Security enablement settings (includeAllProperties=true): codeSecurityEnabled, secretProtectionEnabled, and blockPushes.",
            passes_when: "required_products is configured and every required Advanced Security product flag is explicitly true.",
            fails_when: "required_products is configured and any required Advanced Security product flag is explicitly false.",
            insufficient_when: "required_products is unset or empty, Advanced Security is not licensed or unavailable, enablement could not be read, or a required flag is null (never explicitly set).",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: ADVSEC_CRITICAL_HIGH_WITHIN_SLA,
        resource_scope: "Every selected Azure DevOps Git repository with Code Security enabled.",
        how_to_fix: "Remediate overdue critical and high dependency or code scanning alerts on the default branch, enable Code Security where off, and set critical_days and high_days.",
        versions: &[RuleVersion {
            version: ADVSEC_CRITICAL_HIGH_WITHIN_SLA.version,
            checks: "Code Security feature enablement (codeSecurityEnabled, which verifies feature activation rather than proving CodeQL or dependency-scanning pipelines ran on the default branch) plus active critical and high dependency and code alerts queried with criteria.onlyDefaultBranch=true (Azure DevOps falls back to the last run on any branch when no default-branch run exists).",
            passes_when: "Code Security is explicitly enabled (codeSecurityEnabled is true), alert listings are complete, and no active critical or high alert returned under criteria.onlyDefaultBranch=true exceeds the operator's remediation days.",
            fails_when: "Code Security is enabled and an active critical or high alert has been open longer than the operator's remediation days.",
            insufficient_when: "Code Security is not enabled, not licensed, null or unreadable; alerts could not be read in full; an alert lacks firstSeenDate or a severity; or open critical/high alerts exist while critical_days or high_days is unset.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: ADVSEC_SECRET_ALERTS_RESOLVED,
        resource_scope: "Every selected Azure DevOps Git repository with Secret Protection enabled.",
        how_to_fix: "Revoke and rotate exposed secrets, close overdue secret alerts, enable Secret Protection where off, and set secret_resolution_days.",
        versions: &[RuleVersion {
            version: ADVSEC_SECRET_ALERTS_RESOLVED.version,
            checks: "Secret Protection enablement plus active secret alerts across all branches requesting both high and other confidence levels (secret values are never read or stored).",
            passes_when: "Secret Protection is explicitly enabled, alerts were read in full, and no active secret alert exceeds secret_resolution_days.",
            fails_when: "Secret Protection is enabled and an active secret alert has been open longer than secret_resolution_days.",
            insufficient_when: "Secret Protection is not enabled, not licensed, null or unreadable; alerts could not be read in full; an alert lacks firstSeenDate; or open secret alerts exist while secret_resolution_days is unset.",
            ..RuleVersion::BASE
        }],
    },
    auditing_streams::CATALOG,
];

// =============================================================================
// Rule 2: ado-min-reviewers-policy
// =============================================================================

/// Compact, constant-size judged input for `ado-min-reviewers-policy`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedMinReviewers {
    pub production_branch: Option<String>,
    pub policies_complete: bool,
    pub active_policy_count: usize,
    pub best_approver_count: Option<i64>,
    pub any_missing_count: bool,
}

/// Filters to active, enabled, blocking, non-deleted policies whose `type.id` explicitly matches
/// the Microsoft "Minimum approval count" GUID (`fa4e907d-c16b-4a4c-9dfa-4906e5d171dd`).
/// Policies with a missing or mismatched `type.id` never qualify.
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/policy/configurations/create?view=azure-devops-rest-7.1
fn active_min_reviewer_policies(policies: &[PolicyConfiguration]) -> Vec<&PolicyConfiguration> {
    policies
        .iter()
        .filter(|p| {
            p.is_enabled == Some(true)
                && p.is_blocking == Some(true)
                && p.is_deleted != Some(true)
                && p.policy_type_id
                    .as_deref()
                    .is_some_and(|id| id.eq_ignore_ascii_case(MIN_APPROVAL_COUNT_POLICY_TYPE_ID))
        })
        .collect()
}

impl JudgedMinReviewers {
    pub(crate) fn from_policies(
        production_branch: Option<String>,
        policies_complete: bool,
        policies: &[PolicyConfiguration],
    ) -> Self {
        let active = active_min_reviewer_policies(policies);
        let mut best_approver_count: Option<i64> = None;
        let mut any_missing_count = false;
        for policy in &active {
            match policy.minimum_approver_count {
                Some(count) => {
                    best_approver_count =
                        Some(best_approver_count.map_or(count, |prev| prev.max(count)));
                }
                None => any_missing_count = true,
            }
        }
        Self {
            production_branch,
            policies_complete,
            active_policy_count: active.len(),
            best_approver_count,
            any_missing_count,
        }
    }
}

/// Evaluates `ado-min-reviewers-policy` against `minimum_approver_count` (both `min` and `max`).
/// Microsoft documents a minimum of 1 reviewer on the Minimum approval count branch policy.
/// https://learn.microsoft.com/en-us/azure/devops/repos/git/branch-policies?view=azure-devops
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
    let Some((min, max)) = settings.range(PARAM_MIN_REVIEWERS_RANGE.key) else {
        return (
            Outcome::InsufficientEvidence,
            "minimum_approver_count setting is not configured".to_owned(),
        );
    };
    if min < 1 || min > max {
        return (
            Outcome::InsufficientEvidence,
            format!(
                "minimum_approver_count setting ({min}..={max}) is invalid; minimum must be at least 1 and no greater than maximum"
            ),
        );
    }
    let required_min = i64::from(min);
    let required_max = i64::from(max);

    if judged.active_policy_count == 0 {
        return (
            Outcome::Failed,
            format!("no enabled blocking Minimum approval count policy applies to {branch}"),
        );
    }
    // Even if another blocking policy omitted `minimumApproverCount`, an observed count strictly
    // above `required_max` already violates the configured upper bound.
    if let Some(count) = judged.best_approver_count
        && count > required_max
    {
        return (
            Outcome::Failed,
            format!(
                "blocking Minimum approval count policy on {branch} requires {count} reviewer(s), above maximum {required_max}"
            ),
        );
    }
    if judged.any_missing_count {
        return (
            Outcome::InsufficientEvidence,
            format!(
                "blocking Minimum approval count policy on {branch} did not report minimumApproverCount"
            ),
        );
    }
    let Some(count) = judged.best_approver_count else {
        return (
            Outcome::InsufficientEvidence,
            format!(
                "blocking Minimum approval count policy on {branch} did not report minimumApproverCount"
            ),
        );
    };
    if count < required_min {
        return (
            Outcome::Failed,
            format!(
                "blocking Minimum approval count policy on {branch} requires {count} reviewer(s), below minimum {required_min}"
            ),
        );
    }
    (
        Outcome::Passed,
        format!(
            "enabled blocking Minimum approval count policy requires {count} reviewer(s) on {branch} (within configured range {required_min}..={required_max})"
        ),
    )
}

pub(crate) fn min_reviewers_check(
    target: Target,
    judged: &JudgedMinReviewers,
    settings: &Settings,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let (outcome, detail) = evaluate_min_reviewers(judged, settings);
    let coverage = if outcome == Outcome::InsufficientEvidence
        && judged.production_branch.is_some()
        && judged.policies_complete
        && settings.range(PARAM_MIN_REVIEWERS_RANGE.key).is_none()
    {
        coverage.and(true, CoverageReason::SettingNotSet)
    } else {
        coverage
    };
    let judged_value = serde_json::to_value(judged).expect("JudgedMinReviewers serializes");
    let observations = vec![Observation {
        key: "min-reviewers-policy".to_owned(),
        label: "Minimum approval count policy".to_owned(),
        detail,
        source: format!("{SOURCE_NAME}, {}", target.name),
        observed_at: finished_at,
    }];
    let result = CheckResult::new(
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
    .with_blocking_settings([PARAM_MIN_REVIEWERS_RANGE.key])
    .with_judged(judged_value);
    named_target(result, "repository", !judged.any_missing_count)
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

/// Compact, constant-size judged input for `ado-creator-vote-not-counted`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedCreatorVote {
    pub production_branch: Option<String>,
    pub policies_complete: bool,
    pub active_policy_count: usize,
    pub any_creator_vote_counts_true: bool,
    pub any_missing_creator_vote_counts: bool,
}

impl JudgedCreatorVote {
    pub(crate) fn from_policies(
        production_branch: Option<String>,
        policies_complete: bool,
        policies: &[PolicyConfiguration],
    ) -> Self {
        let active = active_min_reviewer_policies(policies);
        Self {
            production_branch,
            policies_complete,
            active_policy_count: active.len(),
            any_creator_vote_counts_true: active
                .iter()
                .any(|p| p.creator_vote_counts == Some(true)),
            any_missing_creator_vote_counts: active.iter().any(|p| p.creator_vote_counts.is_none()),
        }
    }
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
    if judged.active_policy_count == 0 {
        return (
            Outcome::InsufficientEvidence,
            format!("no enabled blocking Minimum approval count policy applies to {branch}"),
        );
    }
    if judged.any_creator_vote_counts_true {
        return (
            Outcome::Failed,
            format!(
                "a blocking Minimum approval count policy on {branch} allows creatorVoteCounts=true"
            ),
        );
    }
    if judged.any_missing_creator_vote_counts {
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
            judged.active_policy_count
        ),
    )
}

pub(crate) fn creator_vote_check(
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
    let result = CheckResult::new(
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
    .with_judged(judged_value);
    named_target(
        result,
        "repository",
        !judged.any_missing_creator_vote_counts,
    )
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

/// What a person can do when the audit log holds no recent entry. Opening the log is an audited
/// action, so it leaves an entry when auditing is on.
pub(super) const CONFIRM_AUDITING_STEP: &str = "check that Log Audit Events is on under Organization settings > Security > Policies, open Organization settings > Auditing once and run this check again";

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
    if let Some(note) = non_empty(judged.api_note.as_deref()) {
        return (Outcome::InsufficientEvidence, note.to_owned());
    }
    if judged.read_permission == Some(false) {
        return (
            Outcome::InsufficientEvidence,
            "identity lacks 'View audit log' permission (AuditLog Read)".to_owned(),
        );
    }
    (
        Outcome::InsufficientEvidence,
        format!(
            "the audit log holds no entry from the last {AUDIT_ACTIVITY_DAYS} days, so auditing may be off; {CONFIRM_AUDITING_STEP}"
        ),
    )
}

pub(crate) fn auditing_check(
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_id: Option<String>,
}

/// Compact, bounded judged input for `ado-collection-admins-approved`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedCollectionAdmins {
    pub listing_complete: bool,
    pub pca_found: bool,
    #[serde(default)]
    pub pca_ambiguous: bool,
    pub total_members: usize,
    pub unexpanded_group_count: usize,
    pub unresolved_member_count: usize,
    #[serde(default)]
    pub members: Vec<JudgedAdminMember>,
    #[serde(default)]
    pub omitted_approved_count: usize,
    #[serde(default)]
    pub omitted_unapproved_count: usize,
}

impl JudgedCollectionAdmins {
    pub(crate) fn from_expansion(expansion: &CollectionAdminExpansion) -> Self {
        let members: Vec<JudgedAdminMember> = expansion
            .members
            .iter()
            .map(|m| JudgedAdminMember {
                descriptor: m.descriptor.clone(),
                application_id: m.application_id.clone(),
                principal_name: m.principal_name.clone(),
                mail_address: m.mail_address.clone(),
                origin_id: m.origin_id.clone(),
            })
            .collect();
        let total_members = members.len();
        Self {
            listing_complete: true,
            pca_found: expansion.pca_group_descriptor.is_some(),
            pca_ambiguous: expansion.pca_ambiguous,
            total_members,
            unexpanded_group_count: expansion.unexpanded_groups.len(),
            unresolved_member_count: expansion.unresolved_members.len(),
            members,
            omitted_approved_count: 0,
            omitted_unapproved_count: 0,
        }
    }

    pub fn incomplete() -> Self {
        Self {
            listing_complete: false,
            pca_found: false,
            pca_ambiguous: false,
            total_members: 0,
            unexpanded_group_count: 0,
            unresolved_member_count: 0,
            members: Vec::new(),
            omitted_approved_count: 0,
            omitted_unapproved_count: 0,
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

fn admin_member_is_approved(member: &JudgedAdminMember, approved: &[String]) -> bool {
    let candidates = [
        Some(member.descriptor.as_str()),
        member.application_id.as_deref(),
        member.principal_name.as_deref(),
        member.mail_address.as_deref(),
        member.origin_id.as_deref(),
    ];
    normalized_match(&candidates, approved)
}

fn admin_member_label(member: &JudgedAdminMember) -> String {
    non_empty(member.principal_name.as_deref())
        .or_else(|| non_empty(member.mail_address.as_deref()))
        .or_else(|| non_empty(member.application_id.as_deref()))
        .or_else(|| non_empty(Some(member.descriptor.as_str())))
        .unwrap_or("unknown-member")
        .to_owned()
}

pub fn evaluate_collection_admins(
    judged: &JudgedCollectionAdmins,
    settings: &Settings,
) -> Option<(Outcome, Vec<String>, String)> {
    let accounted = judged
        .members
        .len()
        .checked_add(judged.omitted_approved_count)?
        .checked_add(judged.omitted_unapproved_count)?;
    if accounted != judged.total_members {
        return None;
    }
    if !judged.listing_complete {
        return Some((
            Outcome::InsufficientEvidence,
            Vec::new(),
            "Graph groups or Project Collection Administrators memberships could not be read in full"
                .to_owned(),
        ));
    }
    if judged.pca_ambiguous {
        return Some((
            Outcome::InsufficientEvidence,
            Vec::new(),
            "multiple Project Collection Administrators groups matched; cannot determine canonical group unambiguously"
                .to_owned(),
        ));
    }
    if !judged.pca_found {
        return Some((
            Outcome::InsufficientEvidence,
            Vec::new(),
            "Project Collection Administrators group was not found in Graph groups listing"
                .to_owned(),
        ));
    }
    let Some(approved) = settings.names(PARAM_APPROVED_COLLECTION_ADMINS.key) else {
        return Some((
            Outcome::InsufficientEvidence,
            Vec::new(),
            "approved_collection_admins list is not configured".to_owned(),
        ));
    };

    let mut unapproved = Vec::new();
    let mut unapproved_member_count: usize = 0;
    for member in &judged.members {
        if !admin_member_is_approved(member, &approved) {
            unapproved_member_count = unapproved_member_count.checked_add(1)?;
            unapproved.push(admin_member_label(member));
        }
    }
    unapproved.sort();
    unapproved.dedup();

    let total_unapproved = unapproved_member_count.checked_add(judged.omitted_unapproved_count)?;
    if total_unapproved > 0 {
        let detail =
            format!("{total_unapproved} unapproved Project Collection Administrator(s) found");
        return Some((Outcome::Failed, unapproved, detail));
    }
    if judged.unexpanded_group_count > 0 || judged.unresolved_member_count > 0 {
        return Some((
            Outcome::InsufficientEvidence,
            Vec::new(),
            format!(
                "{} nested group(s) could not be expanded (for example Entra groups) and {} member(s) could not be resolved",
                judged.unexpanded_group_count, judged.unresolved_member_count
            ),
        ));
    }
    Some((
        Outcome::Passed,
        Vec::new(),
        format!(
            "all {} Project Collection Administrator(s) are on the operator's approved list",
            judged.total_members
        ),
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn collection_admins_check(
    workspace: &str,
    target: Target,
    judged: &JudgedCollectionAdmins,
    unexpanded_groups: &[UnexpandedGroup],
    settings: &Settings,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> (CheckResult, JudgedCollectionAdmins) {
    let (outcome, unapproved, detail) = evaluate_collection_admins(judged, settings).unwrap_or((
        Outcome::InsufficientEvidence,
        Vec::new(),
        "administrator count arithmetic overflowed".to_owned(),
    ));
    let coverage = if outcome == Outcome::InsufficientEvidence
        && judged.listing_complete
        && !judged.pca_ambiguous
        && judged.pca_found
        && settings
            .names(PARAM_APPROVED_COLLECTION_ADMINS.key)
            .is_none()
    {
        coverage.and(true, CoverageReason::SettingNotSet)
    } else {
        coverage
    };
    let named_total = unapproved.len().saturating_add(unexpanded_groups.len());

    let build_with = |kept_obs: usize, current_judged: &JudgedCollectionAdmins| {
        let mut observations = vec![Observation {
            key: "collection-admins-summary".to_owned(),
            label: "Project Collection Administrators".to_owned(),
            detail: detail.clone(),
            source: format!("{SOURCE_NAME}, {}", target.name),
            observed_at: finished_at,
        }];
        let mut remaining = kept_obs;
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
        for (idx, group) in unexpanded_groups.iter().enumerate() {
            if remaining == 0 {
                break;
            }
            remaining -= 1;
            let group_label = non_empty(Some(&group.display_name))
                .or_else(|| non_empty(Some(&group.descriptor)))
                .unwrap_or("unknown-group");
            let reason = non_empty(Some(&group.reason)).unwrap_or("unexpanded nested group");
            observations.push(Observation {
                key: format!("unexpanded-group-{idx}"),
                label: "Unexpanded nested group".to_owned(),
                detail: format!("{group_label} ({reason})"),
                source: format!("{SOURCE_NAME}, {}", target.name),
                observed_at: finished_at,
            });
        }
        if kept_obs < named_total {
            observations.push(Observation {
                key: "collection-admins-omitted".to_owned(),
                label: "Additional entries".to_owned(),
                detail: format!(
                    "{} additional item(s) omitted to fit export size",
                    named_total.saturating_sub(kept_obs)
                ),
                source: format!("{SOURCE_NAME}, {}", target.name),
                observed_at: finished_at,
            });
        }
        let judged_value =
            serde_json::to_value(current_judged).expect("JudgedCollectionAdmins serializes");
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
        .with_blocking_settings([PARAM_APPROVED_COLLECTION_ADMINS.key])
        .with_judged(judged_value)
    };

    let failures = || {
        if judged.unexpanded_group_count != 0
            || !unexpanded_groups.is_empty()
            || judged.unresolved_member_count != 0
            || judged.omitted_unapproved_count != 0
        {
            return None;
        }
        let approved = settings.names(PARAM_APPROVED_COLLECTION_ADMINS.key)?;
        judged
            .members
            .iter()
            .filter(|m| !admin_member_is_approved(m, &approved))
            .map(|m| resource("administrator", &m.descriptor, &admin_member_label(m)))
            .collect()
    };

    // Phase 1: keep all `members` in `judged` and binary-search observations to fit 64 KiB.
    let first_pass = fitting(workspace, named_total, |kept| build_with(kept, judged));
    if portable::fits(workspace, &first_pass) {
        return (
            named_failures(workspace, first_pass, failures()),
            judged.clone(),
        );
    }

    // Phase 2: trim `members` (dropping approved members first, then unapproved) into exact
    // `omitted_*` counters so replay produces the identical outcome within 64 KiB.
    let approved = settings.names(PARAM_APPROVED_COLLECTION_ADMINS.key);
    let mut ordered_members: Vec<(JudgedAdminMember, bool)> = judged
        .members
        .iter()
        .map(|m| {
            let is_approved = approved
                .as_deref()
                .is_some_and(|list| admin_member_is_approved(m, list));
            (m.clone(), is_approved)
        })
        .collect();
    // Keep unapproved members first so approved members drop into `omitted_approved_count` first.
    ordered_members.sort_by_key(|(_, is_approved)| *is_approved);

    let trim_judged = |kept_members: usize| -> JudgedCollectionAdmins {
        let mut omitted_approved = judged.omitted_approved_count;
        let mut omitted_unapproved = judged.omitted_unapproved_count;
        for (_, is_approved) in &ordered_members[kept_members..] {
            if *is_approved {
                omitted_approved = omitted_approved.saturating_add(1);
            } else {
                omitted_unapproved = omitted_unapproved.saturating_add(1);
            }
        }
        JudgedCollectionAdmins {
            members: ordered_members[..kept_members]
                .iter()
                .map(|(m, _)| m.clone())
                .collect(),
            omitted_approved_count: omitted_approved,
            omitted_unapproved_count: omitted_unapproved,
            ..judged.clone()
        }
    };

    let mut low = 0usize;
    let mut high = ordered_members.len();
    while high > low {
        let mid = low + (high - low).div_ceil(2);
        let candidate = trim_judged(mid);
        if portable::fits(workspace, &build_with(0, &candidate)) {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    let fitted_judged = trim_judged(low);
    let fitted_result = fitting(workspace, named_total, |kept| {
        build_with(kept, &fitted_judged)
    });
    (
        named_failures(workspace, fitted_result, failures()),
        fitted_judged,
    )
}

fn judge_collection_admins(input: &Judged<'_>) -> Option<Outcome> {
    if !input.settings.conforms(COLLECTION_ADMINS_PARAMS.parameters) {
        return None;
    }
    let judged: JudgedCollectionAdmins = serde_json::from_value(input.judged.clone()).ok()?;
    evaluate_collection_admins(&judged, &input.settings).map(|(outcome, _, _)| outcome)
}

// =============================================================================
// Rule 6: ado-users-linked-to-current-people
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HrUserMatch {
    ActivePerson { person_id: String, source: String },
    NotStartedPerson { person_id: String, source: String },
    Leaver { person_id: String, source: String },
    OtherStatus { person_id: String, source: String },
    ConflictingHr { work_email: String },
    Ambiguous,
    Unmatched,
    NoIdentifier,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// Non-serialized HR roster context passed alongside [`JudgedUsersLinked`] to emit per-person
/// source provenance, incomplete-roster details, and multi-HR conflict observations.
#[derive(Clone, Debug, Default)]
pub(crate) struct HrUsersLinkedContext {
    roster_gap: Option<CoverageReason>,
    leavers: Vec<(String, String)>,
    pub findings: Vec<(String, String, Option<String>)>,
    pub matched_people: Vec<(String, String, String)>,
    pub conflicts: Vec<hr_roster::PersonConflict>,
    pub source_label: Option<String>,
    pub incomplete_detail: Option<String>,
}

/// Compact representation of an unmatched active Azure DevOps user whose verdict depends on
/// `approved_service_identities`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompactUnmatchedUser {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail_address: Option<String>,
}

/// Compact, bounded judged input for `ado-users-linked-to-current-people`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedUsersLinked {
    pub entitlements_complete: bool,
    pub reported_total: Option<usize>,
    pub listed_count: usize,
    pub active_count: usize,
    pub matched_current_count: usize,
    pub hr_source: Option<String>,
    pub hr_roster_complete: bool,
    pub hr_roster_empty: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hr_conflicting_providers: Vec<Provider>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hr_roster_conflict_count: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hr_conflict_user_count: usize,
    pub leaver_count: usize,
    pub ambiguous_count: usize,
    pub other_status_count: usize,
    #[serde(default)]
    pub unmatched_users: Vec<CompactUnmatchedUser>,
    #[serde(default)]
    pub omitted_approved_service_count: usize,
    #[serde(default)]
    pub omitted_unmatched_failed_count: usize,
    #[serde(default)]
    pub omitted_unmatched_insufficient_count: usize,
}

/// Classifies Azure DevOps `AccountUserStatus` (case-insensitive) per Microsoft Learn:
/// `active`, `pending`, `expired`, and missing/unknown values are treated as active (fail-closed);
/// only `disabled`, `deleted`, `pendingDisabled`, and `none` are excluded.
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/memberentitlementmanagement/user-entitlements/search-user-entitlements?view=azure-devops-rest-7.1
pub(crate) fn user_is_active(status: Option<&str>) -> bool {
    !matches!(
        status.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("disabled" | "deleted" | "pendingdisabled" | "none")
    )
}

fn match_user_to_roster(user: &UserEntitlement, recorded: &Recorded) -> HrUserMatch {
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

    // Check whether any identifier hits `roster.conflicts` before returning a Leaver (Failed) so
    // an aliased user whose mail_address conflicts and whose principal_name hits a Leaver yields
    // ConflictingHr (InsufficientEvidence) rather than false Failed.
    for candidate in &keys {
        if recorded
            .roster
            .conflicts
            .iter()
            .any(|conflict| conflict.work_email.trim().to_ascii_lowercase() == *candidate)
        {
            return HrUserMatch::ConflictingHr {
                work_email: candidate.clone(),
            };
        }
    }

    for candidate in &keys {
        let mut matched: Vec<&hr_roster::Person> = recorded
            .roster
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
        let source = person.source_label(recorded.provider);
        return match person.status {
            HrStatus::Active => HrUserMatch::ActivePerson {
                person_id: person.id.clone(),
                source,
            },
            HrStatus::NotStarted => HrUserMatch::NotStartedPerson {
                person_id: person.id.clone(),
                source,
            },
            HrStatus::Leaver => HrUserMatch::Leaver {
                person_id: person.id.clone(),
                source,
            },
            HrStatus::Other => HrUserMatch::OtherStatus {
                person_id: person.id.clone(),
                source,
            },
        };
    }

    HrUserMatch::Unmatched
}

fn user_label(principal_name: Option<&str>, mail_address: Option<&str>, id: &str) -> String {
    non_empty(principal_name)
        .or_else(|| non_empty(mail_address))
        .or_else(|| non_empty(Some(id)))
        .unwrap_or("unknown-user")
        .to_owned()
}

/// Joins Azure DevOps user entitlements with the workspace's latest HR people roster (if any),
/// returning compact [`JudgedUsersLinked`] plus per-user observation context (leavers, conflicts,
/// ambiguous, unmapped status, and per-person source provenance).
pub(crate) fn build_judged_users_linked<'a>(
    entitlements_complete: bool,
    reported_total: Option<usize>,
    users: &[UserEntitlement],
    hr: impl Into<hr_roster::LatestRef<'a>>,
) -> (JudgedUsersLinked, HrUsersLinkedContext) {
    let hr = hr.into();
    let single_hr = hr.single();
    let is_multi_hr = single_hr.is_some_and(|recorded| !recorded.roster.sources.is_empty());
    let (
        hr_source,
        hr_roster_complete,
        hr_roster_empty,
        hr_conflicting_providers,
        hr_roster_conflict_count,
        conflicts,
        source_label,
        incomplete_detail,
    ) = match hr {
        hr_roster::LatestRef::One(recorded) => {
            let roster_complete = recorded.roster.complete;
            let roster_conflicts = if roster_complete {
                recorded.roster.conflicts.clone()
            } else {
                Vec::new()
            };
            (
                Some(recorded.source_slugs()),
                roster_complete,
                recorded.roster.people.is_empty() && recorded.roster.conflicts.is_empty(),
                Vec::new(),
                roster_conflicts.len(),
                roster_conflicts,
                is_multi_hr.then(|| recorded.source_label()),
                (!roster_complete && is_multi_hr)
                    .then(|| hr_roster::incomplete_roster_detail(recorded)),
            )
        }
        hr_roster::LatestRef::None => (None, false, true, Vec::new(), 0, Vec::new(), None, None),
        hr_roster::LatestRef::Multiple(providers) => (
            None,
            false,
            true,
            providers.to_vec(),
            0,
            Vec::new(),
            None,
            None,
        ),
    };

    let mut active_count: usize = 0;
    let mut matched_current_count: usize = 0;
    let mut leaver_count: usize = 0;
    let mut ambiguous_count: usize = 0;
    let mut other_status_count: usize = 0;
    let mut hr_conflict_user_count: usize = 0;
    let mut unmatched_users = Vec::new();
    let mut leavers = Vec::new();
    let mut hr_findings = Vec::new();
    let mut matched_people = Vec::new();

    for user in users {
        if !user_is_active(user.access_level_status.as_deref()) {
            continue;
        }
        active_count = active_count.saturating_add(1);
        let hr_match = match single_hr {
            Some(recorded) if recorded.roster.complete => match_user_to_roster(user, recorded),
            _ => HrUserMatch::Unmatched,
        };
        let label = user_label(
            user.principal_name.as_deref(),
            user.mail_address.as_deref(),
            &user.id,
        );
        match hr_match {
            HrUserMatch::ActivePerson { person_id, source } => {
                matched_current_count = matched_current_count.saturating_add(1);
                if is_multi_hr {
                    matched_people.push((
                        label,
                        format!(
                            "active Azure DevOps user matches current HR person ({person_id}, from {source})"
                        ),
                        source,
                    ));
                }
            }
            HrUserMatch::NotStartedPerson { person_id, source } => {
                matched_current_count = matched_current_count.saturating_add(1);
                if is_multi_hr {
                    matched_people.push((
                        label,
                        format!(
                            "active Azure DevOps user matches not-started HR person ({person_id}, from {source})"
                        ),
                        source,
                    ));
                }
            }
            HrUserMatch::Leaver { person_id, source } => {
                leavers.push((user.id.clone(), label.clone()));
                leaver_count = leaver_count.saturating_add(1);
                if is_multi_hr {
                    hr_findings.push((
                        label,
                        format!(
                            "active Azure DevOps user matches HR leaver ({person_id}, from {source})"
                        ),
                        Some(source),
                    ));
                } else {
                    hr_findings.push((
                        label,
                        format!("active Azure DevOps user matches HR leaver ({person_id})"),
                        None,
                    ));
                }
            }
            HrUserMatch::ConflictingHr { work_email } => {
                hr_conflict_user_count = hr_conflict_user_count.saturating_add(1);
                hr_findings.push((
                    label,
                    format!(
                        "matches conflicting HR records for {work_email} across connected HR sources"
                    ),
                    source_label.clone(),
                ));
            }
            HrUserMatch::Ambiguous => {
                ambiguous_count = ambiguous_count.saturating_add(1);
                hr_findings.push((
                    label,
                    "matches more than one person on the HR roster".to_owned(),
                    source_label.clone(),
                ));
            }
            HrUserMatch::OtherStatus { person_id, source } => {
                other_status_count = other_status_count.saturating_add(1);
                if is_multi_hr {
                    hr_findings.push((
                        label,
                        format!(
                            "HR person ({person_id}, from {source}) has an unmapped employment status"
                        ),
                        Some(source),
                    ));
                } else {
                    hr_findings.push((
                        label,
                        format!("HR person ({person_id}) has an unmapped employment status"),
                        None,
                    ));
                }
            }
            HrUserMatch::Unmatched | HrUserMatch::NoIdentifier => {
                unmatched_users.push(CompactUnmatchedUser {
                    id: user.id.clone(),
                    descriptor: user.descriptor.clone(),
                    principal_name: user.principal_name.clone(),
                    mail_address: user.mail_address.clone(),
                });
            }
        }
    }

    (
        JudgedUsersLinked {
            entitlements_complete,
            reported_total,
            listed_count: users.len(),
            active_count,
            matched_current_count,
            hr_source,
            hr_roster_complete,
            hr_roster_empty,
            hr_conflicting_providers,
            hr_roster_conflict_count,
            hr_conflict_user_count,
            leaver_count,
            ambiguous_count,
            other_status_count,
            unmatched_users,
            omitted_approved_service_count: 0,
            omitted_unmatched_failed_count: 0,
            omitted_unmatched_insufficient_count: 0,
        },
        HrUsersLinkedContext {
            roster_gap: (!hr_roster_complete).then(|| leavers::missing_roster_reason(hr)),
            leavers,
            findings: hr_findings,
            matched_people,
            conflicts,
            source_label,
            incomplete_detail,
        },
    )
}

fn unmatched_is_approved_service(user: &CompactUnmatchedUser, approved: &[String]) -> bool {
    let candidates = [
        Some(user.id.as_str()),
        user.descriptor.as_deref(),
        user.principal_name.as_deref(),
        user.mail_address.as_deref(),
    ];
    normalized_match(&candidates, approved)
}

pub type UsersLinkedEvaluation = (Outcome, Vec<(String, String)>, String);

pub fn evaluate_users_linked(
    judged: &JudgedUsersLinked,
    settings: &Settings,
) -> Option<UsersLinkedEvaluation> {
    if judged.active_count > judged.listed_count {
        return None;
    }
    let accounted_active = judged
        .matched_current_count
        .checked_add(judged.leaver_count)?
        .checked_add(judged.ambiguous_count)?
        .checked_add(judged.other_status_count)?
        .checked_add(judged.hr_conflict_user_count)?
        .checked_add(judged.unmatched_users.len())?
        .checked_add(judged.omitted_approved_service_count)?
        .checked_add(judged.omitted_unmatched_failed_count)?
        .checked_add(judged.omitted_unmatched_insufficient_count)?;
    if accounted_active != judged.active_count {
        return None;
    }
    if judged.hr_conflict_user_count > 0 && judged.hr_roster_conflict_count == 0 {
        return None;
    }

    if !judged.entitlements_complete {
        return Some((
            Outcome::InsufficientEvidence,
            Vec::new(),
            "Azure DevOps user entitlements could not be read in full".to_owned(),
        ));
    }
    if let Some(total) = judged.reported_total
        && judged.listed_count < total
    {
        return Some((
            Outcome::InsufficientEvidence,
            Vec::new(),
            format!(
                "user entitlements listing was truncated ({} of {} reported users received)",
                judged.listed_count, total
            ),
        ));
    }
    if !judged.hr_conflicting_providers.is_empty() {
        return Some((
            Outcome::InsufficientEvidence,
            Vec::new(),
            hr_roster::multiple_sources_detail(&judged.hr_conflicting_providers),
        ));
    }
    if judged.hr_source.is_none() {
        return Some((
            Outcome::InsufficientEvidence,
            Vec::new(),
            "this workspace has no people list; choose a source of people (People, Source) so Azure DevOps users can be linked to current people"
                .to_owned(),
        ));
    }
    if !judged.hr_roster_complete
        || (judged.hr_roster_empty && judged.hr_roster_conflict_count == 0)
    {
        return Some((
            Outcome::InsufficientEvidence,
            Vec::new(),
            "latest HR people roster is incomplete or empty".to_owned(),
        ));
    }

    let approved_services = settings.names(PARAM_APPROVED_SERVICE_IDENTITIES.key);
    let mut unmatched_findings: Vec<(String, String)> = Vec::new();
    let mut failed_count = judged
        .leaver_count
        .checked_add(judged.omitted_unmatched_failed_count)?;
    let mut undecided_users = judged
        .ambiguous_count
        .checked_add(judged.other_status_count)?
        .checked_add(judged.hr_conflict_user_count)?
        .checked_add(judged.omitted_unmatched_insufficient_count)?;

    for user in &judged.unmatched_users {
        if approved_services
            .as_deref()
            .is_some_and(|list| unmatched_is_approved_service(user, list))
        {
            continue;
        }
        let label = user_label(
            user.principal_name.as_deref(),
            user.mail_address.as_deref(),
            &user.id,
        );
        if approved_services.is_some() {
            failed_count = failed_count.checked_add(1)?;
            unmatched_findings.push((
                label,
                "active user is not on the HR roster and not an approved service identity"
                    .to_owned(),
            ));
        } else {
            undecided_users = undecided_users.checked_add(1)?;
            unmatched_findings.push((
                label,
                "unmatched active user; approved_service_identities list is not configured"
                    .to_owned(),
            ));
        }
    }

    let outcome = if failed_count > 0 {
        Outcome::Failed
    } else if undecided_users > 0 || judged.hr_roster_conflict_count > 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let detail = if judged.hr_roster_conflict_count > 0 {
        format!(
            "{} active Azure DevOps user(s) checked against HR roster: {failed_count} failed, {undecided_users} undecided ({} conflicting HR record(s))",
            judged.active_count, judged.hr_roster_conflict_count
        )
    } else {
        format!(
            "{} active Azure DevOps user(s) checked against HR roster: {failed_count} failed, {undecided_users} undecided",
            judged.active_count
        )
    };
    Some((outcome, unmatched_findings, detail))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn users_linked_check(
    workspace: &str,
    target: Target,
    judged: &JudgedUsersLinked,
    hr_context: &HrUsersLinkedContext,
    settings: &Settings,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> (CheckResult, JudgedUsersLinked) {
    let (outcome, unmatched_findings, evaluated_detail) = evaluate_users_linked(judged, settings)
        .unwrap_or((
            Outcome::InsufficientEvidence,
            Vec::new(),
            "user count arithmetic overflowed".to_owned(),
        ));
    let entitlements_untruncated = judged
        .reported_total
        .is_none_or(|total| judged.listed_count >= total);
    let summary_detail = if !judged.hr_roster_complete
        && judged.entitlements_complete
        && entitlements_untruncated
        && judged.hr_conflicting_providers.is_empty()
        && let Some(incomplete) = &hr_context.incomplete_detail
    {
        incomplete.clone()
    } else if let Some(source_label) = &hr_context.source_label
        && judged.entitlements_complete
        && entitlements_untruncated
        && judged.hr_roster_complete
        && (!judged.hr_roster_empty || judged.hr_roster_conflict_count > 0)
    {
        evaluated_detail.replacen("HR roster", &format!("{source_label} HR roster"), 1)
    } else {
        evaluated_detail
    };
    let coverage = if let Some(reason) = hr_context.roster_gap {
        coverage.and(false, reason)
    } else if outcome == Outcome::InsufficientEvidence
        && settings
            .names(PARAM_APPROVED_SERVICE_IDENTITIES.key)
            .is_none()
        && (!unmatched_findings.is_empty() || judged.omitted_unmatched_insufficient_count > 0)
    {
        coverage.and(true, CoverageReason::SettingNotSet)
    } else {
        coverage
    };
    let mut findings: Vec<(String, String, Option<String>)> = Vec::with_capacity(
        hr_context
            .findings
            .len()
            .saturating_add(unmatched_findings.len()),
    );
    findings.extend(hr_context.findings.iter().cloned());
    findings.extend(
        unmatched_findings
            .into_iter()
            .map(|(who, why)| (who, why, None)),
    );
    let conflict_obs = hr_roster::conflict_observations(&hr_context.conflicts, finished_at);
    let total_findings = findings.len();
    let total_conflicts = conflict_obs.len();
    let total_matched = hr_context.matched_people.len();
    let total_listable = total_findings
        .saturating_add(total_conflicts)
        .saturating_add(total_matched);

    let summary_source = match &hr_context.source_label {
        Some(label) => format!("{SOURCE_NAME}, {}; {label} people roster", target.name),
        None => format!("{SOURCE_NAME}, {}", target.name),
    };

    let build_with = |kept_obs: usize, current_judged: &JudgedUsersLinked| {
        let kept_findings = kept_obs.min(total_findings);
        let kept_conflicts = kept_obs.saturating_sub(kept_findings).min(total_conflicts);
        let kept_matched = kept_obs
            .saturating_sub(kept_findings)
            .saturating_sub(kept_conflicts)
            .min(total_matched);

        let mut observations = vec![Observation {
            key: "users-linked-summary".to_owned(),
            label: "Users linked to current people".to_owned(),
            detail: summary_detail.clone(),
            source: summary_source.clone(),
            observed_at: finished_at,
        }];
        for (idx, (who, why, hr_src)) in findings.iter().take(kept_findings).enumerate() {
            let label = non_empty(Some(who.as_str())).unwrap_or("unknown-user");
            let reason = non_empty(Some(why.as_str())).unwrap_or("user finding");
            let source = match hr_src {
                Some(hr_label) => {
                    format!("{SOURCE_NAME}, {}; {hr_label} people roster", target.name)
                }
                None => format!("{SOURCE_NAME}, {}", target.name),
            };
            observations.push(Observation {
                key: format!("user-finding-{idx}"),
                label: label.to_owned(),
                detail: reason.to_owned(),
                source,
                observed_at: finished_at,
            });
        }
        observations.extend(conflict_obs.iter().take(kept_conflicts).cloned());
        if kept_conflicts < total_conflicts {
            observations.push(Observation {
                key: "unlisted-conflicts".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} additional conflicting HR record(s) omitted to fit export size",
                    total_conflicts.saturating_sub(kept_conflicts)
                ),
                source: "Open Compliance people roster".to_owned(),
                observed_at: finished_at,
            });
        }
        for (idx, (who, why, hr_label)) in hr_context
            .matched_people
            .iter()
            .take(kept_matched)
            .enumerate()
        {
            let label = non_empty(Some(who.as_str())).unwrap_or("unknown-user");
            observations.push(Observation {
                key: format!("user-matched-{idx}"),
                label: label.to_owned(),
                detail: why.clone(),
                source: format!("{SOURCE_NAME}, {}; {hr_label} people roster", target.name),
                observed_at: finished_at,
            });
        }
        let omitted_findings = total_findings.saturating_sub(kept_findings);
        if omitted_findings > 0 {
            observations.push(Observation {
                key: "users-omitted".to_owned(),
                label: "Additional users".to_owned(),
                detail: format!(
                    "{omitted_findings} additional user finding(s) omitted to fit export size"
                ),
                source: format!("{SOURCE_NAME}, {}", target.name),
                observed_at: finished_at,
            });
        }
        let omitted_matched = total_matched.saturating_sub(kept_matched);
        if omitted_matched > 0 {
            observations.push(Observation {
                key: "matched-users-omitted".to_owned(),
                label: "Additional matched users".to_owned(),
                detail: format!(
                    "{omitted_matched} additional matched user(s) omitted to fit export size"
                ),
                source: format!("{SOURCE_NAME}, {}", target.name),
                observed_at: finished_at,
            });
        }
        let judged_value =
            serde_json::to_value(current_judged).expect("JudgedUsersLinked serializes");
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
        .with_blocking_settings([PARAM_APPROVED_SERVICE_IDENTITIES.key])
        .with_judged(judged_value)
    };

    let failures = || {
        if judged.ambiguous_count != 0
            || judged.other_status_count != 0
            || judged.hr_roster_conflict_count != 0
            || judged.hr_conflict_user_count != 0
            || judged.omitted_unmatched_failed_count != 0
            || judged.omitted_unmatched_insufficient_count != 0
            || hr_context.leavers.len() != judged.leaver_count
        {
            return None;
        }
        let mut resources = hr_context
            .leavers
            .iter()
            .map(|(id, label)| resource("user", id, label))
            .collect::<Option<Vec<_>>>()?;
        if !judged.unmatched_users.is_empty() {
            let approved = settings.names(PARAM_APPROVED_SERVICE_IDENTITIES.key)?;
            for user in &judged.unmatched_users {
                if !unmatched_is_approved_service(user, &approved) {
                    let label = user_label(
                        user.principal_name.as_deref(),
                        user.mail_address.as_deref(),
                        &user.id,
                    );
                    resources.push(resource("user", &user.id, &label)?);
                }
            }
        }
        Some(resources)
    };

    // Phase 1: keep all `unmatched_users` in `judged` and trim observations to fit 64 KiB.
    let first_pass = fitting(workspace, total_listable, |kept| build_with(kept, judged));
    if portable::fits(workspace, &first_pass) {
        return (
            named_failures(workspace, first_pass, failures()),
            judged.clone(),
        );
    }

    // Phase 2: trim `unmatched_users` into exact `omitted_*` counters so replay produces the
    // identical outcome within 64 KiB.
    let approved_services = settings.names(PARAM_APPROVED_SERVICE_IDENTITIES.key);
    let classified: Vec<(CompactUnmatchedUser, u8)> = judged
        .unmatched_users
        .iter()
        .map(|user| {
            // 0 = failed (keep first), 1 = insufficient, 2 = approved service (drop first)
            let bucket = if approved_services
                .as_deref()
                .is_some_and(|list| unmatched_is_approved_service(user, list))
            {
                2u8
            } else if approved_services.is_some() {
                0u8
            } else {
                1u8
            };
            (user.clone(), bucket)
        })
        .collect();
    let mut ordered = classified;
    ordered.sort_by_key(|(_, bucket)| *bucket);

    let trim_judged = |kept_users: usize| -> JudgedUsersLinked {
        let mut omitted_approved = judged.omitted_approved_service_count;
        let mut omitted_failed = judged.omitted_unmatched_failed_count;
        let mut omitted_insufficient = judged.omitted_unmatched_insufficient_count;
        for (_, bucket) in &ordered[kept_users..] {
            match bucket {
                2 => omitted_approved = omitted_approved.saturating_add(1),
                0 => omitted_failed = omitted_failed.saturating_add(1),
                _ => omitted_insufficient = omitted_insufficient.saturating_add(1),
            }
        }
        JudgedUsersLinked {
            unmatched_users: ordered[..kept_users]
                .iter()
                .map(|(u, _)| u.clone())
                .collect(),
            omitted_approved_service_count: omitted_approved,
            omitted_unmatched_failed_count: omitted_failed,
            omitted_unmatched_insufficient_count: omitted_insufficient,
            ..judged.clone()
        }
    };

    let mut low = 0usize;
    let mut high = ordered.len();
    while high > low {
        let mid = low + (high - low).div_ceil(2);
        let candidate = trim_judged(mid);
        if portable::fits(workspace, &build_with(0, &candidate)) {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    let fitted_judged = trim_judged(low);
    let fitted_result = fitting(workspace, total_listable, |kept| {
        build_with(kept, &fitted_judged)
    });
    (
        named_failures(workspace, fitted_result, failures()),
        fitted_judged,
    )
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
    let project_label = non_empty(Some(&judged.project_name))
        .or_else(|| non_empty(Some(&judged.project_id)))
        .unwrap_or("unknown-project");
    let visibility = judged
        .visibility
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase());
    match visibility.as_deref() {
        Some("private") => (
            Outcome::Passed,
            format!("project {project_label} has private visibility"),
        ),
        Some("public") => {
            let Some(approved) = settings.names(PARAM_APPROVED_PUBLIC_PROJECTS.key) else {
                return (
                    Outcome::InsufficientEvidence,
                    format!(
                        "project {project_label} is public and approved_public_projects list is not configured"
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
                        "project {project_label} is public and listed on approved_public_projects"
                    ),
                )
            } else {
                (
                    Outcome::Failed,
                    format!(
                        "project {project_label} is public and not on approved_public_projects"
                    ),
                )
            }
        }
        _ => (
            Outcome::InsufficientEvidence,
            format!("project {project_label} reported missing or unknown visibility"),
        ),
    }
}

/// What an unread project list of `organization` is recorded on. The other tests of the organization
/// are recorded on its name, so this one ends alone once the list is read again. No name of an
/// organization holds a slash. The migrations 0623 and later write the same.
pub fn project_list_target(organization: &str) -> String {
    format!("{organization}/projects")
}

pub(crate) fn public_project_check(
    target: Target,
    judged: &JudgedProjectVisibility,
    settings: &Settings,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let (outcome, detail) = evaluate_project_visibility(judged, settings);
    let coverage = if outcome == Outcome::InsufficientEvidence
        && judged
            .visibility
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
            == Some("public")
        && settings.names(PARAM_APPROVED_PUBLIC_PROJECTS.key).is_none()
    {
        coverage.and(true, CoverageReason::SettingNotSet)
    } else {
        coverage
    };
    let judged_value = serde_json::to_value(judged).expect("JudgedProjectVisibility serializes");
    let observations = vec![Observation {
        key: "project-visibility".to_owned(),
        label: "Project visibility".to_owned(),
        detail,
        source: format!("{SOURCE_NAME}, {}", target.name),
        observed_at: finished_at,
    }];
    let result = CheckResult::new(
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
    .with_blocking_settings([PARAM_APPROVED_PUBLIC_PROJECTS.key])
    .with_judged(judged_value);
    named_target(result, "project", true)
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

/// Compact, constant-size judged input for `ado-in-scope-repositories-covered`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedRepoCoverage {
    pub listing_complete: bool,
    pub total_listed: usize,
    pub selected_count: usize,
    pub out_of_scope_count: usize,
    pub missing_selected_count: usize,
    pub undecided_count: usize,
    pub disabled_selected_count: usize,
    pub in_maintenance_selected_count: usize,
    pub no_production_branch_count: usize,
}

/// Named repository issues attached as observations (trimmed via `fitting` to <= 64 KiB).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RepoCoverageDetails {
    pub(crate) failures: Vec<(String, String)>,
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
        .checked_add(judged.undecided_count)?;
    let _ = classified.checked_add(judged.missing_selected_count)?;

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
        .missing_selected_count
        .checked_add(judged.undecided_count)?
        .checked_add(judged.disabled_selected_count)?
        .checked_add(judged.in_maintenance_selected_count)?;
    if fail_total > 0 {
        return Some((
            Outcome::Failed,
            format!(
                "{} missing selected, {} undecided, {} disabled, {} in-maintenance repository issue(s)",
                judged.missing_selected_count,
                judged.undecided_count,
                judged.disabled_selected_count,
                judged.in_maintenance_selected_count
            ),
        ));
    }
    if judged.selected_count == 0 {
        return Some((
            Outcome::InsufficientEvidence,
            "no repositories are marked in scope".to_owned(),
        ));
    }
    if judged.no_production_branch_count > 0 {
        return Some((
            Outcome::InsufficientEvidence,
            format!(
                "{} selected repository/repositories have no production branch configured",
                judged.no_production_branch_count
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

#[allow(clippy::too_many_arguments)]
pub(crate) fn repos_covered_check(
    workspace: &str,
    target: Target,
    judged: &JudgedRepoCoverage,
    details: &RepoCoverageDetails,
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
    for repo in &details.missing_selected {
        items.push((
            non_empty(Some(repo.as_str()))
                .unwrap_or("unknown-repository")
                .to_owned(),
            "selected repository is no longer reachable".to_owned(),
        ));
    }
    for repo in &details.disabled_selected {
        items.push((
            non_empty(Some(repo.as_str()))
                .unwrap_or("unknown-repository")
                .to_owned(),
            "selected repository is disabled".to_owned(),
        ));
    }
    for repo in &details.in_maintenance_selected {
        items.push((
            non_empty(Some(repo.as_str()))
                .unwrap_or("unknown-repository")
                .to_owned(),
            "selected repository is in maintenance".to_owned(),
        ));
    }
    for repo in &details.undecided {
        items.push((
            non_empty(Some(repo.as_str()))
                .unwrap_or("unknown-repository")
                .to_owned(),
            "listed repository has no scope decision yet".to_owned(),
        ));
    }
    for repo in &details.no_production_branch {
        items.push((
            non_empty(Some(repo.as_str()))
                .unwrap_or("unknown-repository")
                .to_owned(),
            "selected repository has no production branch set".to_owned(),
        ));
    }
    let total_named = items.len();

    let result = fitting(workspace, total_named, |kept| {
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
    });
    let resources =
        if judged.no_production_branch_count == 0 && details.failures.len() == total_named {
            details
                .failures
                .iter()
                .map(|(id, name)| resource("repository", id, name))
                .collect()
        } else {
            None
        };
    named_failures(workspace, result, resources)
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
    pub(crate) fn from_enablement(e: &AdvSecEnablement) -> Self {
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

fn product_flag(judged: &JudgedAdvSecEnablement, product: &str) -> Option<Option<bool>> {
    Some(match product.trim().to_ascii_lowercase().as_str() {
        "code_security" => judged.code_security_enabled,
        "secret_protection" => judged.secret_protection_enabled,
        "push_protection" => judged.block_pushes,
        _ => return None,
    })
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

    let Some(required) = settings.names(PARAM_ADVSEC_REQUIRED_PRODUCTS.key) else {
        return (
            Outcome::InsufficientEvidence,
            "required_products setting is not configured".to_owned(),
        );
    };
    if required.is_empty() {
        return (
            Outcome::InsufficientEvidence,
            "no Advanced Security products are selected in required_products".to_owned(),
        );
    }

    let mut off = Vec::new();
    let mut null_flags = Vec::new();
    for product in &required {
        let Some(flag) = product_flag(judged, product) else {
            return (
                Outcome::InsufficientEvidence,
                format!("unknown required Advanced Security product '{product}'"),
            );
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

pub(crate) fn advsec_scanning_check(
    target: Target,
    judged: &JudgedAdvSecEnablement,
    settings: &Settings,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let (outcome, detail) = evaluate_advsec_scanning(judged, settings);
    let coverage = if outcome == Outcome::InsufficientEvidence
        && judged.read_status == AdvSecReadStatus::Read
        && settings
            .names(PARAM_ADVSEC_REQUIRED_PRODUCTS.key)
            .is_none_or(|required| required.is_empty())
    {
        coverage.and(true, CoverageReason::SettingNotSet)
    } else {
        coverage
    };
    let judged_value = serde_json::to_value(judged).expect("JudgedAdvSecEnablement serializes");
    let observations = vec![Observation {
        key: "advsec-enablement".to_owned(),
        label: "Advanced Security enablement".to_owned(),
        detail,
        source: format!("{SOURCE_NAME}, {}", target.name),
        observed_at: finished_at,
    }];
    let result = CheckResult::new(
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
    .with_blocking_settings([PARAM_ADVSEC_REQUIRED_PRODUCTS.key])
    .with_judged(judged_value);
    let complete = settings
        .names(PARAM_ADVSEC_REQUIRED_PRODUCTS.key)
        .is_some_and(|products| {
            products
                .iter()
                .all(|p| product_flag(judged, p).flatten().is_some())
        });
    named_target(result, "repository", complete)
}

fn judge_advsec_scanning(input: &Judged<'_>) -> Option<Outcome> {
    if !input.settings.conforms(ADVSEC_SCANNING_PARAMS.parameters) {
        return None;
    }
    let judged: JudgedAdvSecEnablement = serde_json::from_value(input.judged.clone()).ok()?;
    Some(evaluate_advsec_scanning(&judged, &input.settings).0)
}

/// Constant-size aggregate for one AdvSec alert group that is mathematically sufficient to replay
/// any SLA day threshold against `finished_at` without storing unbounded alert arrays in `judged`.
/// NEVER stores secret values or snippets.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertGroupSummary {
    pub alert_count: usize,
    pub missing_date_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_first_seen: Option<DateTime<Utc>>,
}

impl AlertGroupSummary {
    pub(crate) fn from_alerts(alerts: &[AdvSecAlert]) -> Self {
        let mut missing_date_count = 0usize;
        let mut oldest_first_seen: Option<DateTime<Utc>> = None;
        for alert in alerts {
            match alert.first_seen_date {
                Some(ts) => {
                    oldest_first_seen = Some(oldest_first_seen.map_or(ts, |prev| prev.min(ts)));
                }
                None => missing_date_count = missing_date_count.saturating_add(1),
            }
        }
        Self {
            alert_count: alerts.len(),
            missing_date_count,
            oldest_first_seen,
        }
    }

    fn consistent(&self) -> bool {
        self.missing_date_count <= self.alert_count
            && (self.alert_count > self.missing_date_count) == self.oldest_first_seen.is_some()
    }
}

/// Compact, constant-size judged input for `ado-advsec-critical-high-within-sla`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedAdvSecVulns {
    pub read_status: AdvSecReadStatus,
    pub code_security_enabled: Option<bool>,
    pub listing_complete: bool,
    pub critical: AlertGroupSummary,
    pub high: AlertGroupSummary,
    /// Active alerts Azure DevOps returned without a severity it defines, so any of them may be
    /// critical or high. Absent from records made before it was counted.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unstated_severity_count: usize,
}

impl JudgedAdvSecVulns {
    /// Sorts the active `alerts` into the critical and the high ones, and counts those whose
    /// severity is missing or not one Azure DevOps defines.
    pub(crate) fn sort_alerts(
        alerts: Vec<AdvSecAlert>,
    ) -> (Vec<AdvSecAlert>, Vec<AdvSecAlert>, usize) {
        let mut critical = Vec::new();
        let mut high = Vec::new();
        let mut unstated = 0usize;
        for alert in alerts {
            match alert.severity.as_str() {
                "critical" => critical.push(alert),
                "high" => high.push(alert),
                "medium" | "low" | "note" | "warning" | "error" => {}
                _ => unstated = unstated.saturating_add(1),
            }
        }
        (critical, high, unstated)
    }
}

fn check_alert_summary_sla(
    summary: &AlertGroupSummary,
    days: Option<u16>,
    as_of: DateTime<Utc>,
    label: &str,
    param_key: &str,
) -> Option<(bool, Option<String>)> {
    if !summary.consistent() {
        return None;
    }
    if summary.alert_count == 0 {
        return Some((false, None));
    }
    let Some(sla_days) = days else {
        return Some((
            false,
            Some(format!(
                "{} open {label} alert(s) found while {param_key} setting is unset",
                summary.alert_count
            )),
        ));
    };
    let delta = Duration::days(i64::from(sla_days));
    if let Some(oldest) = summary.oldest_first_seen {
        let deadline = oldest.checked_add_signed(delta)?;
        if as_of > deadline {
            return Some((true, None));
        }
    }
    let missing_msg = (summary.missing_date_count > 0)
        .then(|| format!("one or more {label} alerts omitted firstSeenDate"));
    Some((false, missing_msg))
}

fn alert_resources(overdue: &[(i64, String)], complete: bool) -> Option<Vec<FailingResource>> {
    if !complete {
        return None;
    }
    overdue
        .iter()
        .map(|(id, _)| {
            (*id > 0).then(|| FailingResource::new(format!("alert/{id}"), format!("Alert #{id}")))
        })
        .collect()
}

fn overdue_alerts(
    alerts: &[AdvSecAlert],
    days: Option<u16>,
    as_of: DateTime<Utc>,
) -> Vec<(i64, String)> {
    let Some(sla_days) = days else {
        return Vec::new();
    };
    let delta = Duration::days(i64::from(sla_days));
    let mut overdue = Vec::new();
    for alert in alerts {
        let Some(first_seen) = alert.first_seen_date else {
            continue;
        };
        let Some(deadline) = first_seen.checked_add_signed(delta) else {
            continue;
        };
        if as_of > deadline {
            overdue.push((
                alert.alert_id,
                format!(
                    "alert #{} ({}, {}, first seen {}, due {})",
                    alert.alert_id,
                    alert.alert_type,
                    alert.severity,
                    first_seen.to_rfc3339(),
                    deadline.to_rfc3339()
                ),
            ));
        }
    }
    overdue
}

pub fn evaluate_advsec_vulns(
    judged: &JudgedAdvSecVulns,
    settings: &Settings,
    as_of: DateTime<Utc>,
) -> Option<(Outcome, String)> {
    if !judged.critical.consistent() || !judged.high.consistent() {
        return None;
    }
    if judged.read_status == AdvSecReadStatus::OutOfLicence {
        return Some((
            Outcome::InsufficientEvidence,
            "GitHub Advanced Security for Azure DevOps is not enabled or licensed on this repository"
                .to_owned(),
        ));
    }
    if judged.read_status != AdvSecReadStatus::Read || judged.code_security_enabled != Some(true) {
        return Some((
            Outcome::InsufficientEvidence,
            "Code Security is not explicitly enabled; an empty alert list never counts as a pass"
                .to_owned(),
        ));
    }
    let (crit_overdue, crit_gap) = check_alert_summary_sla(
        &judged.critical,
        settings.days(PARAM_ADVSEC_CRITICAL_DAYS.key),
        as_of,
        "critical",
        PARAM_ADVSEC_CRITICAL_DAYS.key,
    )?;
    let (high_overdue, high_gap) = check_alert_summary_sla(
        &judged.high,
        settings.days(PARAM_ADVSEC_HIGH_DAYS.key),
        as_of,
        "high",
        PARAM_ADVSEC_HIGH_DAYS.key,
    )?;

    if crit_overdue || high_overdue {
        return Some((
            Outcome::Failed,
            "one or more critical/high Advanced Security alert(s) exceed remediation SLA"
                .to_owned(),
        ));
    }
    if !judged.listing_complete {
        return Some((
            Outcome::InsufficientEvidence,
            "Advanced Security dependency or code alert listing could not be read in full"
                .to_owned(),
        ));
    }
    if let Some(gap) = crit_gap.or(high_gap) {
        return Some((Outcome::InsufficientEvidence, gap));
    }
    if judged.unstated_severity_count > 0 {
        return Some((
            Outcome::InsufficientEvidence,
            format!(
                "Azure DevOps returned {} active alert(s) without a severity, so they may be critical or high",
                judged.unstated_severity_count
            ),
        ));
    }
    let checked = judged
        .critical
        .alert_count
        .checked_add(judged.high.alert_count)?;
    Some((
        Outcome::Passed,
        format!(
            "Code Security feature enablement is on (codeSecurityEnabled=true; does not prove CodeQL or dependency-scanning pipelines ran on the default branch); all {checked} active critical/high alert(s) returned under criteria.onlyDefaultBranch=true (falling back to the last run on any branch if no default-branch run exists) are within SLA"
        ),
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn advsec_vulns_check(
    workspace: &str,
    target: Target,
    judged: &JudgedAdvSecVulns,
    critical_alerts: &[AdvSecAlert],
    high_alerts: &[AdvSecAlert],
    settings: &Settings,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let (outcome, base_detail) = evaluate_advsec_vulns(judged, settings, finished_at).unwrap_or((
        Outcome::InsufficientEvidence,
        "alert SLA arithmetic overflowed".to_owned(),
    ));
    let mut blocking_settings: Vec<&'static str> = Vec::new();
    if outcome == Outcome::InsufficientEvidence
        && judged.read_status == AdvSecReadStatus::Read
        && judged.code_security_enabled == Some(true)
        && judged.listing_complete
    {
        if judged.critical.alert_count > 0
            && settings.days(PARAM_ADVSEC_CRITICAL_DAYS.key).is_none()
        {
            blocking_settings.push(PARAM_ADVSEC_CRITICAL_DAYS.key);
        }
        if judged.high.alert_count > 0 && settings.days(PARAM_ADVSEC_HIGH_DAYS.key).is_none() {
            blocking_settings.push(PARAM_ADVSEC_HIGH_DAYS.key);
        }
    }
    let coverage = if !blocking_settings.is_empty() {
        coverage.and(true, CoverageReason::SettingNotSet)
    } else {
        coverage
    };
    let coverage = if judged.unstated_severity_count > 0 {
        coverage.and(true, CoverageReason::NotStated)
    } else {
        coverage
    };
    let mut overdue = overdue_alerts(
        critical_alerts,
        settings.days(PARAM_ADVSEC_CRITICAL_DAYS.key),
        finished_at,
    );
    overdue.extend(overdue_alerts(
        high_alerts,
        settings.days(PARAM_ADVSEC_HIGH_DAYS.key),
        finished_at,
    ));
    let detail = if outcome == Outcome::Failed && !overdue.is_empty() {
        format!(
            "{} critical/high Advanced Security alert(s) exceed remediation SLA",
            overdue.len()
        )
    } else {
        base_detail
    };
    let judged_value = serde_json::to_value(judged).expect("JudgedAdvSecVulns serializes");
    let total_named = overdue.len();

    let result = fitting(workspace, total_named, |kept| {
        let mut observations = vec![Observation {
            key: "advsec-vulns-summary".to_owned(),
            label: "Critical and high Advanced Security alerts".to_owned(),
            detail: detail.clone(),
            source: format!("{SOURCE_NAME}, {}", target.name),
            observed_at: finished_at,
        }];
        for (idx, (_, item)) in overdue.iter().take(kept).enumerate() {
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
        .with_blocking_settings(blocking_settings.iter().copied())
        .with_judged(judged_value.clone())
    });
    let resources = alert_resources(
        &overdue,
        judged.listing_complete
            && judged.critical.missing_date_count == 0
            && judged.high.missing_date_count == 0
            && (judged.critical.alert_count == 0
                || settings.days(PARAM_ADVSEC_CRITICAL_DAYS.key).is_some())
            && (judged.high.alert_count == 0
                || settings.days(PARAM_ADVSEC_HIGH_DAYS.key).is_some()),
    );
    named_failures(workspace, result, resources)
}

fn judge_advsec_vulns(input: &Judged<'_>) -> Option<Outcome> {
    if !input.settings.conforms(ADVSEC_VULNS_PARAMS.parameters) {
        return None;
    }
    let judged: JudgedAdvSecVulns = serde_json::from_value(input.judged.clone()).ok()?;
    evaluate_advsec_vulns(&judged, &input.settings, input.finished_at).map(|(outcome, _)| outcome)
}

/// Compact, constant-size judged input for `ado-advsec-secret-alerts-resolved`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedAdvSecSecrets {
    pub read_status: AdvSecReadStatus,
    pub secret_protection_enabled: Option<bool>,
    pub listing_complete: bool,
    pub secrets: AlertGroupSummary,
}

pub fn evaluate_advsec_secrets(
    judged: &JudgedAdvSecSecrets,
    settings: &Settings,
    as_of: DateTime<Utc>,
) -> Option<(Outcome, String)> {
    if !judged.secrets.consistent() {
        return None;
    }
    if judged.read_status == AdvSecReadStatus::OutOfLicence {
        return Some((
            Outcome::InsufficientEvidence,
            "GitHub Advanced Security for Azure DevOps is not enabled or licensed on this repository"
                .to_owned(),
        ));
    }
    if judged.read_status != AdvSecReadStatus::Read
        || judged.secret_protection_enabled != Some(true)
    {
        return Some((
            Outcome::InsufficientEvidence,
            "Secret Protection is not explicitly enabled; an empty alert list never counts as a pass"
                .to_owned(),
        ));
    }
    let (overdue, gap) = check_alert_summary_sla(
        &judged.secrets,
        settings.days(PARAM_ADVSEC_SECRET_DAYS.key),
        as_of,
        "secret",
        PARAM_ADVSEC_SECRET_DAYS.key,
    )?;
    if overdue {
        return Some((
            Outcome::Failed,
            "one or more active secret alert(s) exceed remediation SLA".to_owned(),
        ));
    }
    if !judged.listing_complete {
        return Some((
            Outcome::InsufficientEvidence,
            "Advanced Security secret alerts could not be read in full".to_owned(),
        ));
    }
    if let Some(gap) = gap {
        return Some((Outcome::InsufficientEvidence, gap));
    }
    Some((
        Outcome::Passed,
        format!(
            "Secret Protection is enabled; all {} active secret alert(s) are within SLA",
            judged.secrets.alert_count
        ),
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn advsec_secrets_check(
    workspace: &str,
    target: Target,
    judged: &JudgedAdvSecSecrets,
    secret_alerts: &[AdvSecAlert],
    settings: &Settings,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let (outcome, base_detail) =
        evaluate_advsec_secrets(judged, settings, finished_at).unwrap_or((
            Outcome::InsufficientEvidence,
            "secret alert SLA arithmetic overflowed".to_owned(),
        ));
    let coverage = if outcome == Outcome::InsufficientEvidence
        && judged.read_status == AdvSecReadStatus::Read
        && judged.secret_protection_enabled == Some(true)
        && judged.listing_complete
        && judged.secrets.alert_count > 0
        && settings.days(PARAM_ADVSEC_SECRET_DAYS.key).is_none()
    {
        coverage.and(true, CoverageReason::SettingNotSet)
    } else {
        coverage
    };
    let overdue = overdue_alerts(
        secret_alerts,
        settings.days(PARAM_ADVSEC_SECRET_DAYS.key),
        finished_at,
    );
    let detail = if outcome == Outcome::Failed && !overdue.is_empty() {
        format!(
            "{} active secret alert(s) exceed remediation SLA",
            overdue.len()
        )
    } else {
        base_detail
    };
    let judged_value = serde_json::to_value(judged).expect("JudgedAdvSecSecrets serializes");
    let total_named = overdue.len();

    let result = fitting(workspace, total_named, |kept| {
        let mut observations = vec![Observation {
            key: "advsec-secrets-summary".to_owned(),
            label: "Advanced Security secret alerts".to_owned(),
            detail: detail.clone(),
            source: format!("{SOURCE_NAME}, {}", target.name),
            observed_at: finished_at,
        }];
        for (idx, (_, item)) in overdue.iter().take(kept).enumerate() {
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
        .with_blocking_settings([PARAM_ADVSEC_SECRET_DAYS.key])
        .with_judged(judged_value.clone())
    });
    let resources = alert_resources(
        &overdue,
        judged.listing_complete && judged.secrets.missing_date_count == 0,
    );
    named_failures(workspace, result, resources)
}

fn judge_advsec_secrets(input: &Judged<'_>) -> Option<Outcome> {
    if !input.settings.conforms(ADVSEC_SECRETS_PARAMS.parameters) {
        return None;
    }
    let judged: JudgedAdvSecSecrets = serde_json::from_value(input.judged.clone()).ok()?;
    evaluate_advsec_secrets(&judged, &input.settings, input.finished_at).map(|(outcome, _)| outcome)
}

// =============================================================================
// Offline Replay Judges (all 12 rules)
// =============================================================================

pub const JUDGES: [Judge; 12] = [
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
    auditing_streams::JUDGE,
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
    PrReceiptMismatch(String),
}

impl Receipt {
    /// Replays every entry in this receipt offline against [`JUDGES`], asserting that every
    /// recorded outcome matches its deterministic re-evaluation and that `pr_receipts` are
    /// consistent with every `ado-merged-pr-approved` check entry.
    pub fn replay(&self) -> Result<Vec<ReplayedEntry>, ReplayError> {
        let mut out = Vec::with_capacity(self.entries.len());
        let mut pr_entries: BTreeMap<&str, (&ReceiptCheckEntry, pr_approval::JudgedRepoPrs)> =
            BTreeMap::new();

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
            if entry.rule_id == MERGED_PR_APPROVED.id {
                let judged: pr_approval::JudgedRepoPrs =
                    serde_json::from_value(entry.judged.clone())
                        .map_err(|_| ReplayError::InvalidJudgedPayload(entry.rule_id.clone()))?;
                if pr_entries
                    .insert(entry.target_id.as_str(), (entry, judged))
                    .is_some()
                {
                    return Err(ReplayError::PrReceiptMismatch(format!(
                        "duplicate ado-merged-pr-approved entry for repository {}",
                        entry.target_id
                    )));
                }
            }
            out.push(ReplayedEntry {
                rule_id: entry.rule_id.clone(),
                target_id: entry.target_id.clone(),
                outcome: replayed,
            });
        }

        // Verify every `pr_receipt` is well-formed, deduplicated, linked to a recorded
        // `ado-merged-pr-approved` entry, and matches its repository's `JudgedRepoPrs`.
        let mut seen_prs: BTreeSet<(&str, i64)> = BTreeSet::new();
        let mut by_repo: BTreeMap<&str, Vec<&pr_approval::PrReceipt>> = BTreeMap::new();
        for pr in &self.pr_receipts {
            if pr.outcome != pr.verdict.outcome().as_str() {
                return Err(ReplayError::PrReceiptMismatch(format!(
                    "PR #{} outcome '{}' does not match verdict {:?}",
                    pr.pull_request_id, pr.outcome, pr.verdict
                )));
            }
            if !seen_prs.insert((pr.repository_id.as_str(), pr.pull_request_id)) {
                return Err(ReplayError::PrReceiptMismatch(format!(
                    "duplicate PR receipt for repository {} PR #{}",
                    pr.repository_id, pr.pull_request_id
                )));
            }
            let Some((entry, _)) = pr_entries.get(pr.repository_id.as_str()) else {
                return Err(ReplayError::PrReceiptMismatch(format!(
                    "PR #{} references repository {} without a recorded ado-merged-pr-approved entry",
                    pr.pull_request_id, pr.repository_id
                )));
            };
            if pr.repository_name != entry.target_name {
                return Err(ReplayError::PrReceiptMismatch(format!(
                    "PR #{} repository name '{}' does not match entry '{}'",
                    pr.pull_request_id, pr.repository_name, entry.target_name
                )));
            }
            by_repo
                .entry(pr.repository_id.as_str())
                .or_default()
                .push(pr);
        }

        for (repo_id, (entry, judged)) in &pr_entries {
            let repo_prs = by_repo.get(repo_id).map(Vec::as_slice).unwrap_or(&[]);
            let mut approved = 0usize;
            let mut rejected = 0usize;
            let mut invalid = 0usize;
            let mut labels_unreadable = 0usize;
            let mut unapproved_total = 0usize;
            let mut passed = 0usize;
            let mut failed = 0usize;
            let mut insufficient = 0usize;
            let mut receipt_by_id: BTreeMap<i64, &pr_approval::PrReceipt> = BTreeMap::new();

            for pr in repo_prs {
                receipt_by_id.insert(pr.pull_request_id, *pr);
                match pr.verdict {
                    pr_approval::PrVerdict::Approved => approved += 1,
                    pr_approval::PrVerdict::RejectedByReviewer => rejected += 1,
                    pr_approval::PrVerdict::InvalidStatusOrTargetBranch
                    | pr_approval::PrVerdict::MissingRequiredFields => invalid += 1,
                    pr_approval::PrVerdict::LabelsUnreadable => labels_unreadable += 1,
                    _ => unapproved_total += 1,
                }
                match pr.verdict.outcome() {
                    Outcome::Passed => passed += 1,
                    Outcome::Failed => failed += 1,
                    Outcome::InsufficientEvidence | Outcome::NotApplicable => insufficient += 1,
                }
            }

            let expected_unapproved = judged
                .unapproved_prs
                .len()
                .saturating_add(judged.omitted_passed_emergency)
                .saturating_add(judged.omitted_failed)
                .saturating_add(judged.omitted_insufficient);

            if approved != judged.approved_count
                || rejected != judged.rejected_count
                || invalid != judged.invalid_pr_count
                || labels_unreadable != judged.labels_unreadable_count
                || unapproved_total != expected_unapproved
            {
                return Err(ReplayError::PrReceiptMismatch(format!(
                    "PR receipt counts do not match judged payload for repository {repo_id}"
                )));
            }

            let settings = Settings::new(entry.settings.clone());
            match judged.production_branch.as_deref() {
                Some(branch) => {
                    for pr in repo_prs {
                        if let Err(reason) =
                            pr_approval::verify_pr_receipt(pr, branch, &settings, self.finished_at)
                        {
                            return Err(ReplayError::PrReceiptMismatch(reason));
                        }
                    }
                }
                None => {
                    if !repo_prs.is_empty() {
                        return Err(ReplayError::PrReceiptMismatch(format!(
                            "repository {repo_id} recorded PR receipts without a production branch"
                        )));
                    }
                }
            }
            let Some((_, expected_passed, expected_failed, expected_insufficient, _)) =
                pr_approval::evaluate_repo(judged, &settings, self.finished_at)
            else {
                return Err(ReplayError::InvalidJudgedPayload(entry.rule_id.clone()));
            };
            if passed != expected_passed
                || failed != expected_failed
                || insufficient != expected_insufficient
            {
                return Err(ReplayError::PrReceiptMismatch(format!(
                    "PR receipt outcomes do not match judged evaluation for repository {repo_id}"
                )));
            }

            for compact in &judged.unapproved_prs {
                let Some(pr_receipt) = receipt_by_id.get(&compact.pull_request_id) else {
                    return Err(ReplayError::PrReceiptMismatch(format!(
                        "missing PR receipt for unapproved PR #{} in repository {repo_id}",
                        compact.pull_request_id
                    )));
                };
                let expected_verdict =
                    pr_approval::evaluate_compact_unapproved(compact, &settings, self.finished_at);
                if pr_receipt.verdict != expected_verdict {
                    return Err(ReplayError::PrReceiptMismatch(format!(
                        "PR #{} receipt verdict {:?} disagrees with replayed verdict {:?}",
                        compact.pull_request_id, pr_receipt.verdict, expected_verdict
                    )));
                }
            }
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
