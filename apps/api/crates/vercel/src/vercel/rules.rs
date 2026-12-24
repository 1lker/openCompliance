//! The ten API-backed Vercel security rules, as pure functions of what one run read. A stored
//! receipt carries every input, the HR roster snapshot and the resolved operator settings the run
//! used, and every recorded check replays offline through both [`Receipt::replay`] and portable
//! check verification.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Days, Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::connector_contract::leavers::leaver_key;
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FAILING_RESOURCES_MAX, FailingResource, Observation, Outcome as ContractOutcome, Provider,
        RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
    },
    hr_roster::{MatchKey, Person, Recorded, Roster, Status},
    test_settings::{self, Kind, Parameter, RuleParameters, Setting, Settings},
};

/// Reads team plan, SAML state, default deployment protection and production secret policy.
pub(crate) const TEAM_READ: &str = "team:read";
/// Lists confirmed team members and pending invitations.
pub(crate) const TEAM_MEMBERS_LIST: &str = "teamFellowMembership:list";
/// Reads SAML SSO configuration and enforcement state on the team object.
pub(crate) const SAML_CONFIG_READ: &str = "samlConfig:read";
/// Lists Enterprise Audit Log Drains and their delivery health.
pub(crate) const DRAIN_READ: &str = "drain:list,read";
/// Lists projects, Git Fork Protection and Deployment Protection settings.
pub(crate) const PROJECT_READ: &str = "project:list,read";
/// Reads each project's active Vercel WAF firewall configuration.
pub const IP_BLOCKING_READ: &str = "ipBlocking:list,read";
/// Reads team default Deployment Protection settings.
pub(crate) const DEFAULT_PROTECTION_READ: &str = "defaultDeploymentProtection:read";
/// Lists TLS certificates issued for or uploaded to the team.
pub(crate) const DOMAIN_CERT_READ: &str = "domainCertificate:list,read";
/// Lists custom domains verified on each project.
pub(crate) const PROJECT_DOMAIN_READ: &str = "projectDomain:list,read";
/// Lists project environment variable metadata (metadata-only decoding, never values).
pub const PROJECT_ENV_READ: &str = "projectEnvVars:list,read";
/// Lists team shared environment variable metadata (never values).
pub const SHARED_ENV_READ: &str = "sharedEnvVars:list,read";

pub const SOURCE: &str = "Vercel REST API";
pub const COLLECTOR_VERSION: &str = "vercel-collector@2";
pub(crate) const COLLECTOR_VERSION_V1: &str = "vercel-collector@1";

const OWNER_COUNT_PERMISSIONS: [&str; 2] = [TEAM_READ, TEAM_MEMBERS_LIST];
const LEAVERS_PERMISSIONS: [&str; 2] = [TEAM_READ, TEAM_MEMBERS_LIST];
const SAML_PERMISSIONS: [&str; 2] = [TEAM_READ, SAML_CONFIG_READ];
const AUDIT_DRAIN_PERMISSIONS: [&str; 2] = [TEAM_READ, DRAIN_READ];
const WAF_PERMISSIONS: [&str; 2] = [PROJECT_READ, IP_BLOCKING_READ];
const WAF_V2_PERMISSIONS: [&str; 3] = [TEAM_READ, PROJECT_READ, IP_BLOCKING_READ];
const PREVIEW_PERMISSIONS: [&str; 2] = [PROJECT_READ, DEFAULT_PROTECTION_READ];
const GIT_FORK_PERMISSIONS: [&str; 1] = [PROJECT_READ];
const TLS_CERT_PERMISSIONS: [&str; 3] = [DOMAIN_CERT_READ, PROJECT_READ, PROJECT_DOMAIN_READ];
const ENV_READABLE_PERMISSIONS: [&str; 3] = [PROJECT_READ, PROJECT_ENV_READ, SHARED_ENV_READ];
const PROD_SECRETS_PERMISSIONS: [&str; 4] =
    [TEAM_READ, PROJECT_READ, PROJECT_ENV_READ, SHARED_ENV_READ];

const fn identity(
    id: &'static str,
    version: &'static str,
    check_prefix: &'static str,
    permissions: &'static [&'static str],
    title: &'static str,
    statement: &'static str,
) -> RuleIdentity {
    RuleIdentity {
        id,
        version,
        provider: Provider::Vercel,
        permissions,
        check_prefix,
        record_addressed: true,
        title,
        statement,
    }
}

pub const TEAM_OWNER_COUNT: RuleIdentity = identity(
    "vercel-team-owner-count",
    "vercel-team-owner-count@1",
    "vercel-team-owner-count",
    &OWNER_COUNT_PERMISSIONS,
    "Vercel team Owner count within allowed range",
    "The number of confirmed Vercel team members holding the OWNER role must stay within the minimum and maximum range set by the operator.",
);

pub const LEAVERS_REMOVED: RuleIdentity = identity(
    "vercel-leavers-removed",
    "vercel-leavers-removed@1",
    "vercel-leavers-removed",
    &LEAVERS_PERMISSIONS,
    "People who left are removed from the Vercel team",
    "Every person the HR people roster records as having left must have no active Vercel team membership or unexpired invitation once the operator's grace days after their end date have passed.",
);

pub const SAML_SSO_ENFORCED: RuleIdentity = identity(
    "vercel-saml-sso-enforced",
    "vercel-saml-sso-enforced@1",
    "vercel-saml-sso",
    &SAML_PERMISSIONS,
    "SAML Single Sign-On enforced on the Vercel team",
    "The Vercel team must have an active SAML SSO connection with enforcement enabled so team sign-in and tokens require SAML authentication.",
);

pub const AUDIT_LOG_DRAIN: RuleIdentity = identity(
    "vercel-audit-log-drain-enabled-and-healthy",
    "vercel-audit-log-drain-enabled-and-healthy@1",
    "vercel-audit-log-drain",
    &AUDIT_DRAIN_PERMISSIONS,
    "Enterprise Audit Log Drain enabled and healthy",
    "An Enterprise Vercel team must have at least one enabled Audit Log Drain covering the audit_log schema without failing delivery.",
);

pub const WAF_ENABLED: RuleIdentity = identity(
    "vercel-waf-enabled",
    "vercel-waf-enabled@2",
    "vercel-waf-enabled",
    &WAF_V2_PERMISSIONS,
    "Vercel Web Application Firewall enabled on every project",
    "Every project in the Vercel team must have Vercel Web Application Firewall enabled with at least one active enforcing rule, IP block, managed ruleset, or OWASP Core Ruleset group.",
);

pub const WAF_ENABLED_V1: RuleIdentity = RuleIdentity {
    version: "vercel-waf-enabled@1",
    permissions: &WAF_PERMISSIONS,
    statement: "Every project in the Vercel team must have Vercel Web Application Firewall active in its published firewall configuration.",
    ..WAF_ENABLED
};

pub const PREVIEW_DEPLOYMENT_PROTECTION: RuleIdentity = identity(
    "vercel-preview-deployment-protection",
    "vercel-preview-deployment-protection@1",
    "vercel-preview-protection",
    &PREVIEW_PERMISSIONS,
    "Preview deployments protected on every non-exempt project",
    "Every project outside the operator's approved public preview list must protect preview deployments with Vercel Authentication, Password Protection, Passport or Trusted IPs.",
);

pub const GIT_FORK_PROTECTION: RuleIdentity = identity(
    "vercel-git-fork-protection",
    "vercel-git-fork-protection@1",
    "vercel-git-fork",
    &GIT_FORK_PERMISSIONS,
    "Git Fork Protection enabled on every Git-connected project",
    "Every Git-connected Vercel project must require team approval before deploying pull requests from external forks.",
);

pub const TLS_CERTIFICATES_VALID: RuleIdentity = identity(
    "vercel-tls-certificates-valid",
    "vercel-tls-certificates-valid@1",
    "vercel-tls-certs",
    &TLS_CERT_PERMISSIONS,
    "Active TLS certificates valid for custom domains",
    "Every verified custom domain must be covered by an unexpired TLS certificate that meets any operator minimum remaining validity window.",
);

pub const ENV_NO_READABLE_SECRETS: RuleIdentity = identity(
    "vercel-env-no-readable-secrets",
    "vercel-env-no-readable-secrets@2",
    "vercel-env-secrets",
    &ENV_READABLE_PERMISSIONS,
    "No secret environment variable stored readable or plaintext",
    "No non-system project or shared environment variable may carry Vercel's readable-secret issue, store a credential-named secret outside write-only sensitive storage, or use plaintext type 'plain' without Config visibility or a browser-public prefix.",
);

pub const ENV_NO_READABLE_SECRETS_V1: RuleIdentity = RuleIdentity {
    version: "vercel-env-no-readable-secrets@1",
    statement: "No non-system project or shared environment variable may be stored as plaintext or leave a credential-named secret readable instead of write-only sensitive.",
    ..ENV_NO_READABLE_SECRETS
};

pub const PRODUCTION_SECRETS_SEPARATED: RuleIdentity = identity(
    "vercel-production-secrets-separated",
    "vercel-production-secrets-separated@1",
    "vercel-prod-secrets",
    &PROD_SECRETS_PERMISSIONS,
    "Production secrets separated from preview and development",
    "No sensitive or secret project or shared environment variable may span the production target together with preview or development targets.",
);

pub const ALL: [RuleIdentity; 10] = [
    TEAM_OWNER_COUNT,
    LEAVERS_REMOVED,
    SAML_SSO_ENFORCED,
    AUDIT_LOG_DRAIN,
    WAF_ENABLED,
    PREVIEW_DEPLOYMENT_PROTECTION,
    GIT_FORK_PROTECTION,
    TLS_CERTIFICATES_VALID,
    ENV_NO_READABLE_SECRETS,
    PRODUCTION_SECRETS_SEPARATED,
];

/// Historical `@1` rule identities kept replayable for exported bundles recorded before `@2`.
pub const V1_RULES: [RuleIdentity; 2] = [WAF_ENABLED_V1, ENV_NO_READABLE_SECRETS_V1];

pub const CATALOG: [CatalogRule; 10] = [
    CatalogRule {
        rule: TEAM_OWNER_COUNT,
        resource_scope: "All confirmed members of the configured Vercel team.",
        how_to_fix: "Review accounts holding the OWNER role under Team Settings > Members, demote accounts that do not require full administrative authority to DEVELOPER, CONTRIBUTOR or VIEWER, and maintain at least two Owners for continuity. Set Allowed team Owners in this test's Settings section and run the check again.",
        versions: &[RuleVersion {
            version: TEAM_OWNER_COUNT.version,
            checks: "Reads team metadata and every page of team members, counts confirmed members with the OWNER role, and compares the count against the operator's allowed range.",
            passes_when: "The team is on Pro or Enterprise, the full member list was read, Allowed team Owners is set, and the confirmed OWNER count is within the configured minimum and maximum inclusive.",
            fails_when: "The confirmed OWNER count is below the configured minimum or above the configured maximum.",
            insufficient_when: "The team is on the Hobby plan, Allowed team Owners is not set, team metadata or member pagination could not be read in full, Vercel did not state whether an Owner's membership is confirmed, or a permission was denied.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: LEAVERS_REMOVED,
        resource_scope: "Every person recorded as having left on the workspace's latest HR people roster, matched against the Vercel team member list and unexpired email invitations.",
        how_to_fix: "Remove departed personnel under Team Settings > Members and cancel any pending invitations, or configure Enterprise Directory Sync (SCIM). Choose a source of people (People, Source), set Leaver grace days in this test's Settings section, and run the check again.",
        versions: &[RuleVersion {
            version: LEAVERS_REMOVED.version,
            checks: "Joins the complete Vercel team member list and unexpired email invitations against the latest complete HR people roster by work email without regard to case. A leaver still present after their end date plus Leaver grace days fails.",
            passes_when: "The team is on Pro or Enterprise, the Vercel member list and HR roster were read in full, at least one leaver was judged, and every due leaver has been removed from the team and pending invitations.",
            fails_when: "A person who left still appears in team members or holds an unexpired invitation after their end date plus the configured grace days.",
            insufficient_when: "The team is on Hobby, the Vercel member list is empty or incomplete, no complete HR roster is recorded, or a leaver is undecided because Leaver grace days, work email or end date is missing or the match is ambiguous.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: SAML_SSO_ENFORCED,
        resource_scope: "The SAML SSO configuration of the configured Vercel team.",
        how_to_fix: "Configure SAML SSO with your identity provider under Team Settings > Security & Privacy and enable Require Team Members to login with SAML. When Viewer RBAC hides the saml object on Enterprise, note that samlConfig:read is restricted to OWNER and SECURITY.",
        versions: &[RuleVersion {
            version: SAML_SSO_ENFORCED.version,
            checks: "Reads GET /v2/teams/{teamId} and verifies that SAML SSO is actively connected and enforced.",
            passes_when: "The team reports an active SAML connection with saml.enforced set to true.",
            fails_when: "SAML configuration is visible on Enterprise or SAML-enabled Pro and either saml.enforced is false or the SAML connection is absent or not active.",
            insufficient_when: "The team is on Hobby, the team is on Pro without the SAML add-on, or the saml object is omitted or hidden by the token's role permissions.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: AUDIT_LOG_DRAIN,
        resource_scope: "The Audit Log Drains configured for the Enterprise Vercel team.",
        how_to_fix: "On Enterprise, open Team Settings > Drains, configure an Audit Log Drain covering the audit_log schema to Amazon S3, Splunk HEC, Datadog, Panther or a signed HTTPS endpoint, and verify delivery health.",
        versions: &[RuleVersion {
            version: AUDIT_LOG_DRAIN.version,
            checks: "Checks the team plan and, on Enterprise, reads GET /v1/drains?includeDeliveryStats=true for an enabled drain covering the audit_log schema without failing delivery.",
            passes_when: "On Enterprise, at least one enabled drain covers schemas.audit_log and does not report failing delivery.",
            fails_when: "On Enterprise, no drain covers schemas.audit_log, or every audit_log drain is disabled, errored or reporting failing delivery.",
            insufficient_when: "The team is on Hobby or Pro (Audit Log Drains are Enterprise-only), or the token lacks drain:list,read permission or could not read drains.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: WAF_ENABLED,
        resource_scope: "The active Vercel WAF configuration of every project in the Vercel team, along with team plan and project tier for OWASP Core Ruleset entitlement.",
        how_to_fix: "Enable Vercel WAF on each listed project under Project > Firewall, turn on active enforcing OWASP Core Ruleset groups (Enterprise or Pro Priority projects), enforcing Managed Rulesets, or enforcing custom WAF rules/IP blocks (not log-only), and publish the active configuration. When evidence is insufficient under Pro Viewer (VIEWER_FOR_PLUS), note that ipBlocking:list,read is omitted from Pro Viewer.",
        versions: &[
            RuleVersion {
                version: WAF_ENABLED.version,
                checks: "Lists every project in the team, reads each project's active firewall configuration, and verifies both firewallEnabled: true and at least one active enforcing WAF rule, IP block, managed ruleset, or OWASP Core Ruleset group (not log-only), using team plan and project tier to determine OWASP Core Ruleset entitlement.",
                passes_when: "Every project in the team was listed and reports firewallEnabled: true with at least one active enforcing OWASP Core Ruleset group (action deny), enforcing Managed Ruleset (action deny or challenge), active enforcing custom rule (deny, challenge, enforcing rate_limit — excluding rateLimit.action log — or redirect), or enforcing IP block (deny or challenge).",
                fails_when: "Any project reports firewallEnabled: false, or an Enterprise project or Pro Priority/Critical project reports firewallEnabled: true with zero active enforcing rules, IP blocks, managed rulesets, or OWASP Core Ruleset groups (including log-only configurations).",
                insufficient_when: "The project list is empty or incomplete, any project's active firewall configuration could not be read (for example HTTP 403 missing ipBlocking:list,read) or omitted firewallEnabled, a Hobby or standard Pro project has firewallEnabled: true with no active enforcing rules (OWASP Core Ruleset is out of licence on Hobby and standard Pro), or team plan could not be verified when a project has no active enforcing rules.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: WAF_ENABLED_V1.version,
                checks: "Lists every project in the team and reads each project's active firewall configuration to confirm firewallEnabled is true.",
                passes_when: "Every project in the team was listed and reports firewallEnabled: true in its active firewall configuration.",
                fails_when: "Any project reports firewallEnabled: false in its active firewall configuration.",
                insufficient_when: "The project list is empty or incomplete, or any project's active firewall configuration could not be read (for example HTTP 403 missing ipBlocking:list,read) or omitted firewallEnabled.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: PREVIEW_DEPLOYMENT_PROTECTION,
        resource_scope: "The Deployment Protection settings of every project in the Vercel team.",
        how_to_fix: "Enable Vercel Authentication (Standard Protection), Password Protection, Passport or Trusted IPs covering preview deployments under Project > Settings > Deployment Protection, or list intentionally public preview projects in this test's Settings section.",
        versions: &[RuleVersion {
            version: PREVIEW_DEPLOYMENT_PROTECTION.version,
            checks: "Lists every project and checks whether ssoProtection, passwordProtection, passport or trustedIps covers preview deployments, respecting the operator's Public preview projects setting.",
            passes_when: "Every project outside Public preview projects protects preview deployments.",
            fails_when: "Public preview projects is set (or confirmed none) and at least one non-exempt project leaves preview deployments unprotected.",
            insufficient_when: "The project list is empty or incomplete, or at least one project leaves preview deployments unprotected while Public preview projects is not set.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: GIT_FORK_PROTECTION,
        resource_scope: "Every Git-connected project in the Vercel team.",
        how_to_fix: "Enable Git Fork Protection under Project > Settings > Security for every Git-connected project so forked pull requests require team approval before deploying.",
        versions: &[RuleVersion {
            version: GIT_FORK_PROTECTION.version,
            checks: "Lists every project and checks that each Git-connected project has gitForkProtection enabled; projects without a Git link are skipped.",
            passes_when: "Every Git-connected project reports gitForkProtection: true.",
            fails_when: "Any Git-connected project reports gitForkProtection: false.",
            insufficient_when: "The project list could not be read in full, or a Git-connected project omitted gitForkProtection.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: TLS_CERTIFICATES_VALID,
        resource_scope: "Active TLS certificates and verified custom project domains of the Vercel team.",
        how_to_fix: "Check Project > Settings > Domains for DNS or CAA issues blocking automatic Let's Encrypt renewal, or upload a renewed certificate for Enterprise custom SSL certificates before expiry.",
        versions: &[RuleVersion {
            version: TLS_CERTIFICATES_VALID.version,
            checks: "Lists team TLS certificates and verified custom domains on every project, checks that every verified custom domain has a covering certificate, and verifies active certificates are unexpired and above any operator minimum days remaining.",
            passes_when: "Every verified custom domain has a covering certificate and every active certificate expires after the run time (and beyond Minimum certificate days remaining when configured).",
            fails_when: "A verified custom domain has no covering certificate, or an active certificate is expired or within the configured Minimum certificate days remaining.",
            insufficient_when: "Certificates, projects or project domains could not be read in full, or the team has no verified custom domains and no certificates.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: ENV_NO_READABLE_SECRETS,
        resource_scope: "Metadata of project environment variables and team shared environment variables (values are never decoded or stored).",
        how_to_fix: "Recreate each flagged credential as a write-only Secret (type sensitive, visibility secret) and rotate the underlying credential. For non-sensitive configuration stored with type plain, set visibility to Config (or use a browser-public prefix such as NEXT_PUBLIC_, VITE_ or PUBLIC_). Under Viewer roles that lack projectEnvVars:list,read or sharedEnvVars:list,read, the check stays insufficient evidence.",
        versions: &[
            RuleVersion {
                version: ENV_NO_READABLE_SECRETS.version,
                checks: "Reads project and team shared environment variable metadata without ever decoding or storing values. Flags Vercel readable-secret security issues, credential-named variables not stored as write-only secrets, and type plain variables that lack Config visibility and a browser-public prefix (NEXT_PUBLIC_, VITE_, PUBLIC_).",
                passes_when: "All project and shared environment variable metadata was read in full with zero hidden production variables and no flagged readable or plaintext secret.",
                fails_when: "Any non-system non-exempt variable carries readable-secret in securityIssues, has a non-public-prefix credential-like key stored with type plain or readable instead of write-only sensitive/secret, or uses type plain without Config visibility or a browser-public prefix.",
                insufficient_when: "Projects, project environment variables or shared environment variables could not be read in full (for example HTTP 403 missing projectEnvVars:list,read or sharedEnvVars:list,read), or hiddenProductionEnvCount is greater than zero.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: ENV_NO_READABLE_SECRETS_V1.version,
                checks: "Reads project and team shared environment variable metadata without ever decoding or storing values. Flags readable-secret security issues, all plaintext variables and credential-named variables not stored as write-only secrets.",
                passes_when: "All project and shared environment variable metadata was read in full with zero hidden production variables and no flagged readable or plaintext secret.",
                fails_when: "Any non-system non-exempt variable carries readable-secret in securityIssues, uses type plain, or has a non-public-prefix credential-like key stored readable instead of sensitive/secret.",
                insufficient_when: "Projects, project environment variables or shared environment variables could not be read in full (for example HTTP 403 missing projectEnvVars:list,read or sharedEnvVars:list,read), or hiddenProductionEnvCount is greater than zero.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: PRODUCTION_SECRETS_SEPARATED,
        resource_scope: "Team production secret policy and metadata of project and shared environment variables.",
        how_to_fix: "Enable Separate Production Secret Values under Team Settings > Security & Privacy, split any Secret targeting both production and preview or development into separate entries, and rotate the shared secret.",
        versions: &[RuleVersion {
            version: PRODUCTION_SECRETS_SEPARATED.version,
            checks: "Reads team disjunctiveProductionSecretPolicy and project and shared environment variable metadata (metadata-only decoding, never storing values) to verify that Separate Production Secret Values is enabled on team plans and no non-exempt secret variable spans production together with preview or development targets.",
            passes_when: "Team disjunctiveProductionSecretPolicy is 'on', all project and shared environment variable metadata was read in full with zero hidden production variables, and no non-exempt secret variable is shared across production and non-production targets.",
            fails_when: "Team disjunctiveProductionSecretPolicy is not 'on' on a team plan, or any non-exempt secret or sensitive variable carries flags-secret-needs-split or targets production together with preview or development.",
            insufficient_when: "Team metadata, projects, project environment variables or shared environment variables could not be read in full (for example HTTP 403 missing projectEnvVars:list,read or sharedEnvVars:list,read), hiddenProductionEnvCount is greater than zero, or disjunctiveProductionSecretPolicy is absent (including on Hobby personal accounts).",
            ..RuleVersion::BASE
        }],
    },
];

/// Validates a Vercel project ID or name listed in test settings.
fn valid_project_ref(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 128
        && trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Validates an environment variable key name in `exempt_env_keys`.
fn valid_env_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 128
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Validates one entry of `exempt_env_keys`: `project:KEY` (project ID or name), `shared:KEY`,
/// or a bare `KEY`.
fn valid_exempt_env_key(entry: &str) -> bool {
    let trimmed = entry.trim();
    if let Some((scope, key)) = trimmed.split_once(':') {
        valid_project_ref(scope) && valid_env_key(key)
    } else {
        valid_env_key(trimmed)
    }
}

/// Allowed minimum and maximum confirmed team Owners. No maximum is stated in Vercel's docs, so
/// the range starts unset.
pub const OWNER_COUNT_RANGE: Parameter = Parameter {
    key: "owner_count_range",
    label: "Allowed team Owners",
    description: "Minimum and maximum number of confirmed team members permitted to hold the OWNER role.",
    kind: Kind::Range,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Whole days after a person's HR end date before their Vercel membership or pending invite fails.
pub const LEAVER_GRACE_DAYS: Parameter = Parameter {
    key: "leaver_grace_days",
    label: "Leaver grace days",
    description: "The whole days after a person's end date that a Vercel team membership or pending invitation may remain. 0 means the day after the end date.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Projects whose preview deployments are intentionally public. Specific to the organisation, so
/// it has no default.
pub const PUBLIC_PREVIEW_PROJECTS: Parameter = Parameter {
    key: "public_preview_projects",
    label: "Public preview projects",
    description: "Project IDs or names whose preview deployment URLs are intentionally public and exempt from Deployment Protection.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_project_ref,
    name_hint: "Vercel project ID or name",
    ignore_case: true,
};

/// Optional minimum remaining days of validity for active TLS certificates. Unset checks only that
/// certificates are not expired.
pub const MIN_CERT_DAYS_REMAINING: Parameter = Parameter {
    key: "min_cert_days_remaining",
    label: "Minimum certificate days remaining",
    description: "Optional minimum whole days of remaining validity required for active TLS certificates before failing. When unset, only expired or missing certificates fail.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Operator-approved environment variable keys exempt from secret-marking or
/// production-separation findings (`project:KEY`, `shared:KEY`, or bare `KEY`). Starts empty
/// (no invented defaults) per the IAN-393 contract.
pub const EXEMPT_ENV_KEYS: Parameter = Parameter {
    key: "exempt_env_keys",
    label: "Exempt environment variable keys",
    description: "Optional project:KEY (project ID or name), shared:KEY, or bare KEY entries accepted as non-secret Config variables or permitted to span environments.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_exempt_env_key,
    name_hint: "project:KEY, shared:KEY, or KEY",
    ignore_case: true,
};

const OWNER_COUNT_PARAMS: [Parameter; 1] = [OWNER_COUNT_RANGE];
const LEAVER_PARAMS: [Parameter; 1] = [LEAVER_GRACE_DAYS];
const PREVIEW_PARAMS: [Parameter; 1] = [PUBLIC_PREVIEW_PROJECTS];
const TLS_CERT_PARAMS: [Parameter; 1] = [MIN_CERT_DAYS_REMAINING];
const ENV_READABLE_PARAMS: [Parameter; 1] = [EXEMPT_ENV_KEYS];
const PROD_SECRETS_PARAMS: [Parameter; 1] = [EXEMPT_ENV_KEYS];

/// The test settings registered for the six parameterized Vercel rules.
pub const PARAMETERS: [RuleParameters; 6] = [
    RuleParameters {
        rule_id: TEAM_OWNER_COUNT.id,
        parameters: &OWNER_COUNT_PARAMS,
    },
    RuleParameters {
        rule_id: LEAVERS_REMOVED.id,
        parameters: &LEAVER_PARAMS,
    },
    RuleParameters {
        rule_id: PREVIEW_DEPLOYMENT_PROTECTION.id,
        parameters: &PREVIEW_PARAMS,
    },
    RuleParameters {
        rule_id: TLS_CERTIFICATES_VALID.id,
        parameters: &TLS_CERT_PARAMS,
    },
    RuleParameters {
        rule_id: ENV_NO_READABLE_SECRETS.id,
        parameters: &ENV_READABLE_PARAMS,
    },
    RuleParameters {
        rule_id: PRODUCTION_SECRETS_SEPARATED.id,
        parameters: &PROD_SECRETS_PARAMS,
    },
];

/// The replay judges matching [`PARAMETERS`], including historical `@1` rule versions whose
/// judged input shape remains replayable offline.
pub const JUDGES: [Judge; 7] = [
    Judge {
        rule_id: TEAM_OWNER_COUNT.id,
        rule_version: TEAM_OWNER_COUNT.version,
        judge: judge_owner_count,
    },
    Judge {
        rule_id: LEAVERS_REMOVED.id,
        rule_version: LEAVERS_REMOVED.version,
        judge: judge_leavers,
    },
    Judge {
        rule_id: PREVIEW_DEPLOYMENT_PROTECTION.id,
        rule_version: PREVIEW_DEPLOYMENT_PROTECTION.version,
        judge: judge_preview_protection,
    },
    Judge {
        rule_id: TLS_CERTIFICATES_VALID.id,
        rule_version: TLS_CERTIFICATES_VALID.version,
        judge: judge_tls_certs,
    },
    Judge {
        rule_id: ENV_NO_READABLE_SECRETS.id,
        rule_version: ENV_NO_READABLE_SECRETS.version,
        judge: judge_env_readable,
    },
    Judge {
        rule_id: ENV_NO_READABLE_SECRETS_V1.id,
        rule_version: ENV_NO_READABLE_SECRETS_V1.version,
        judge: judge_env_readable,
    },
    Judge {
        rule_id: PRODUCTION_SECRETS_SEPARATED.id,
        rule_version: PRODUCTION_SECRETS_SEPARATED.version,
        judge: judge_production_secrets,
    },
];

/// Why a Vercel REST API call did not finish.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = VercelSourceError)]
pub enum SourceError {
    /// HTTP 401 or HTTP 403 (`invalidToken` / `missingToken`): invalid, revoked or expired token.
    Authentication,
    /// HTTP 403: the token's role lacks the permission for this endpoint.
    PermissionDenied,
    /// The feature or endpoint is unavailable on the workspace's plan.
    PlanGated,
    /// HTTP 429: rate limit exceeded and could not be waited out inside the run budget.
    RateLimited,
    /// A later pagination page failed after earlier pages were read.
    PaginationGap,
    /// HTTP 404 on a non-plan-gated resource.
    NotFound,
    /// 5xx, transport failure or timeout.
    Unavailable,
    /// Response JSON did not match the expected shape or repeated a pagination cursor.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

pub fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::Authentication | SourceError::PermissionDenied => {
            CoverageReason::MissingPermission
        }
        SourceError::PlanGated => CoverageReason::OutOfLicence,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::NotFound
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

/// Outcome of one Vercel rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = VercelOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}

impl Outcome {
    pub fn contract(self) -> ContractOutcome {
        match self {
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
            Self::NotApplicable => ContractOutcome::NotApplicable,
        }
    }

    pub fn from_contract(outcome: ContractOutcome) -> Self {
        match outcome {
            ContractOutcome::Passed => Self::Passed,
            ContractOutcome::Failed => Self::Failed,
            ContractOutcome::InsufficientEvidence => Self::InsufficientEvidence,
            ContractOutcome::NotApplicable => Self::NotApplicable,
        }
    }

    pub fn as_str(self) -> &'static str {
        self.contract().as_str()
    }
}

/// One check summary stored in `vercel_runs.checks` and returned on the connection view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = VercelCheckSummary)]
pub struct CheckSummary {
    pub rule_id: String,
    pub title: String,
    pub check_id: String,
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
}

/// Resolved settings for all six parameterized Vercel rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSettings {
    pub owner_count: Settings,
    pub leavers: Settings,
    pub preview_protection: Settings,
    pub tls_certs: Settings,
    pub env_readable: Settings,
    pub prod_secrets: Settings,
}

impl RuleSettings {
    pub fn defaults() -> Self {
        Self {
            owner_count: Settings::defaults(&OWNER_COUNT_PARAMS),
            leavers: Settings::defaults(&LEAVER_PARAMS),
            preview_protection: Settings::defaults(&PREVIEW_PARAMS),
            tls_certs: Settings::defaults(&TLS_CERT_PARAMS),
            env_readable: Settings::defaults(&ENV_READABLE_PARAMS),
            prod_secrets: Settings::defaults(&PROD_SECRETS_PARAMS),
        }
    }

    pub async fn resolve(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        let owner_count = test_settings::resolve(connection, workspace, &PARAMETERS[0]).await?;
        let leavers = test_settings::resolve(connection, workspace, &PARAMETERS[1]).await?;
        let preview_protection =
            test_settings::resolve(connection, workspace, &PARAMETERS[2]).await?;
        let tls_certs = test_settings::resolve(connection, workspace, &PARAMETERS[3]).await?;
        let env_readable = test_settings::resolve(connection, workspace, &PARAMETERS[4]).await?;
        let prod_secrets = test_settings::resolve(connection, workspace, &PARAMETERS[5]).await?;
        Ok(Self {
            owner_count,
            leavers,
            preview_protection,
            tls_certs,
            env_readable,
            prod_secrets,
        })
    }

    pub fn recorded(&self) -> RecordedSettings {
        RecordedSettings {
            owner_count: self.owner_count.all().to_vec(),
            leavers: self.leavers.all().to_vec(),
            preview_protection: self.preview_protection.all().to_vec(),
            tls_certs: self.tls_certs.all().to_vec(),
            env_readable: self.env_readable.all().to_vec(),
            prod_secrets: self.prod_secrets.all().to_vec(),
        }
    }
}

/// Serializable snapshot of the resolved test settings carried inside a receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordedSettings {
    pub owner_count: Vec<Setting>,
    pub leavers: Vec<Setting>,
    pub preview_protection: Vec<Setting>,
    pub tls_certs: Vec<Setting>,
    #[serde(default)]
    pub env_readable: Vec<Setting>,
    #[serde(default)]
    pub prod_secrets: Vec<Setting>,
}

impl RecordedSettings {
    pub fn to_rule_settings(&self) -> RuleSettings {
        RuleSettings {
            owner_count: Settings::new(self.owner_count.clone()),
            leavers: Settings::new(self.leavers.clone()),
            preview_protection: Settings::new(self.preview_protection.clone()),
            tls_certs: Settings::new(self.tls_certs.clone()),
            env_readable: if self.env_readable.is_empty() {
                Settings::defaults(&ENV_READABLE_PARAMS)
            } else {
                Settings::new(self.env_readable.clone())
            },
            prod_secrets: if self.prod_secrets.is_empty() {
                Settings::defaults(&PROD_SECRETS_PARAMS)
            } else {
                Settings::new(self.prod_secrets.clone())
            },
        }
    }
}

/// Snapshot of the shared HR people roster captured at run time so receipts replay offline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RosterSnapshot {
    pub provider: Provider,
    pub roster: Roster,
}

impl From<&Recorded> for RosterSnapshot {
    fn from(recorded: &Recorded) -> Self {
        Self {
            provider: recorded.provider,
            roster: recorded.roster.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SamlConnection {
    pub connection_type: Option<String>,
    pub state: Option<String>,
    pub status: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SamlInfo {
    pub enforced: Option<bool>,
    pub connection: Option<SamlConnection>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TeamInfo {
    pub id: String,
    pub slug: Option<String>,
    pub name: Option<String>,
    pub plan: Option<String>,
    pub limited: Option<bool>,
    pub saml: Option<SamlInfo>,
    pub has_default_deployment_protection: bool,
    pub disjunctive_production_secret_policy: Option<String>,
    pub sensitive_environment_variable_policy: Option<String>,
}

impl TeamInfo {
    fn plan_name(&self) -> Option<String> {
        self.plan
            .as_deref()
            .map(|plan| plan.trim().to_ascii_lowercase())
            .filter(|plan| !plan.is_empty())
    }

    fn display_name(&self) -> String {
        self.name
            .as_deref()
            .or(self.slug.as_deref())
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map_or_else(
                || format!("Vercel team {}", self.id),
                |name| format!("Vercel {name}"),
            )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TeamMember {
    pub uid: String,
    pub email: Option<String>,
    pub username: Option<String>,
    pub name: Option<String>,
    pub role: String,
    /// `None` when Vercel left the field out, so the membership may or may not be in force.
    pub confirmed: Option<bool>,
    pub membership_source: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EmailInvite {
    pub id: String,
    pub email: Option<String>,
    pub role: Option<String>,
    pub expired: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DrainDeliveryStats {
    pub state: Option<String>,
    pub attempts: Option<u64>,
    pub failures: Option<u64>,
}

/// Drain metadata only — never carries delivery secrets, tokens or endpoint URLs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Drain {
    pub id: String,
    pub name: Option<String>,
    pub status: Option<String>,
    pub disabled_reason: Option<String>,
    pub has_audit_log: bool,
    pub delivery_type: Option<String>,
    pub delivery_stats: Option<DrainDeliveryStats>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Project {
    pub id: String,
    pub name: String,
    pub tier: Option<String>,
    pub git_repo: Option<String>,
    pub git_fork_protection: Option<bool>,
    pub sso_protection_type: Option<String>,
    pub password_protection_type: Option<String>,
    pub passport_protection_type: Option<String>,
    pub trusted_ips_protection_type: Option<String>,
    pub security_firewall_enabled: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FirewallConfig {
    pub id: Option<String>,
    pub version: Option<u64>,
    pub firewall_enabled: Option<bool>,
    pub bot_id_enabled: Option<bool>,
    pub rule_count: usize,
    pub ip_count: usize,
    #[serde(default)]
    pub enforcing_managed_rules: Vec<String>,
    #[serde(default)]
    pub enforcing_crs_groups: Vec<String>,
    #[serde(default)]
    pub enforcing_rule_count: usize,
    #[serde(default)]
    pub enforcing_ip_count: usize,
    #[serde(default)]
    pub log_only_count: usize,
}

impl FirewallConfig {
    fn has_enforcing(&self) -> bool {
        !self.enforcing_managed_rules.is_empty()
            || !self.enforcing_crs_groups.is_empty()
            || self.enforcing_rule_count > 0
            || self.enforcing_ip_count > 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectFirewallRead {
    pub project_id: String,
    pub project_name: String,
    pub config: Option<FirewallConfig>,
    pub error: Option<SourceError>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectDomain {
    pub name: String,
    pub verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectDomainsRead {
    pub project_id: String,
    pub project_name: String,
    pub domains: Vec<ProjectDomain>,
    pub error: Option<SourceError>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Certificate {
    pub id: String,
    pub cns: Vec<String>,
    pub created_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub auto_renew: Option<bool>,
}

/// Metadata only for one project or shared environment variable. Values are never deserialized,
/// kept or recorded. `id` is optional per https://openapi.vercel.sh/ (`GET /v10/projects/{idOrName}/env`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvVarMetadata {
    #[serde(default)]
    pub id: Option<String>,
    pub key: String,
    pub env_type: Option<String>,
    pub visibility: Option<String>,
    pub targets: Vec<String>,
    pub system: bool,
    pub security_issues: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectEnvRead {
    pub project_id: String,
    pub project_name: String,
    pub envs: Vec<EnvVarMetadata>,
    pub hidden_production_env_count: u64,
    pub error: Option<SourceError>,
}

/// Everything one Vercel run read, and the resolved operator settings and HR roster snapshot it
/// judged with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Inputs {
    pub team_id: String,
    pub observed_at: DateTime<Utc>,
    pub settings: RecordedSettings,
    pub hr_roster: Option<RosterSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hr_roster_conflicts: Vec<Provider>,
    pub team: Option<TeamInfo>,
    pub team_error: Option<SourceError>,
    pub members: Vec<TeamMember>,
    pub email_invites: Vec<EmailInvite>,
    pub members_error: Option<SourceError>,
    pub drains: Vec<Drain>,
    pub drains_error: Option<SourceError>,
    pub projects: Vec<Project>,
    pub projects_error: Option<SourceError>,
    pub firewalls: Vec<ProjectFirewallRead>,
    pub project_domains: Vec<ProjectDomainsRead>,
    pub certs: Vec<Certificate>,
    pub certs_error: Option<SourceError>,
    pub project_envs: Vec<ProjectEnvRead>,
    pub shared_envs: Vec<EnvVarMetadata>,
    pub shared_envs_error: Option<SourceError>,
}

/// The stored record of one Vercel run. Replays offline from its inputs alone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub collector_version: String,
    pub inputs: Inputs,
    pub outcomes: BTreeMap<String, Outcome>,
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        let settings = inputs.settings.to_rule_settings();
        let results = evaluate_all("receipt", &inputs, &settings, inputs.observed_at);
        let outcomes = results
            .into_iter()
            .map(|result| {
                (
                    result.collection().rule.id.to_owned(),
                    Outcome::from_contract(result.outcome()),
                )
            })
            .collect();
        Self {
            collector_version: COLLECTOR_VERSION.to_owned(),
            inputs,
            outcomes,
        }
    }

    /// Replays every rule offline from the recorded inputs and recorded settings, ignoring the
    /// stored outcomes map. Replays both `"vercel-collector@2"` (`@2` rule semantics) and
    /// historical `"vercel-collector@1"` (`@1` semantics for `vercel-waf-enabled@1` and
    /// `vercel-env-no-readable-secrets@1`). Returns `None` for a collector version this release
    /// does not know.
    pub fn replay(&self) -> Option<BTreeMap<String, Outcome>> {
        let settings = self.inputs.settings.to_rule_settings();
        let results = match self.collector_version.as_str() {
            COLLECTOR_VERSION => {
                evaluate_all("receipt", &self.inputs, &settings, self.inputs.observed_at)
            }
            COLLECTOR_VERSION_V1 => {
                evaluate_all_v1("receipt", &self.inputs, &settings, self.inputs.observed_at)
            }
            _ => return None,
        };
        Some(
            results
                .into_iter()
                .map(|result| {
                    (
                        result.collection().rule.id.to_owned(),
                        Outcome::from_contract(result.outcome()),
                    )
                })
                .collect(),
        )
    }
}

/// Evaluates all ten Vercel rules for one run. Parameterized rules carry their recorded settings
/// and judged inputs; unparameterized rules carry neither.
pub fn evaluate_all(
    workspace: &str,
    inputs: &Inputs,
    settings: &RuleSettings,
    started_at: DateTime<Utc>,
) -> Vec<CheckResult> {
    let finished_at = inputs.observed_at.max(started_at);
    let ctx = EvalContext {
        workspace,
        target: Target {
            id: inputs.team_id.clone(),
            name: inputs.team.as_ref().map_or_else(
                || format!("Vercel team {}", inputs.team_id),
                TeamInfo::display_name,
            ),
        },
        collector_version: COLLECTOR_VERSION,
        started_at,
        finished_at,
    };
    vec![
        eval_team_owner_count(&ctx, inputs, &settings.owner_count),
        eval_leavers_removed(&ctx, inputs, &settings.leavers),
        eval_saml_sso_enforced(&ctx, inputs),
        eval_audit_log_drain(&ctx, inputs),
        eval_waf_enabled(&ctx, inputs),
        eval_preview_deployment_protection(&ctx, inputs, &settings.preview_protection),
        eval_git_fork_protection(&ctx, inputs),
        eval_tls_certificates_valid(&ctx, inputs, &settings.tls_certs),
        eval_env_no_readable_secrets(&ctx, inputs, &settings.env_readable),
        eval_production_secrets_separated(&ctx, inputs, &settings.prod_secrets),
    ]
}

/// Evaluates all ten Vercel rules with historical `vercel-collector@1` semantics so stored `@1`
/// receipts replay without changing outcomes.
pub(crate) fn evaluate_all_v1(
    workspace: &str,
    inputs: &Inputs,
    settings: &RuleSettings,
    started_at: DateTime<Utc>,
) -> Vec<CheckResult> {
    let finished_at = inputs.observed_at.max(started_at);
    let ctx = EvalContext {
        workspace,
        target: Target {
            id: inputs.team_id.clone(),
            name: inputs.team.as_ref().map_or_else(
                || format!("Vercel team {}", inputs.team_id),
                TeamInfo::display_name,
            ),
        },
        collector_version: COLLECTOR_VERSION_V1,
        started_at,
        finished_at,
    };
    vec![
        eval_team_owner_count(&ctx, inputs, &settings.owner_count),
        eval_leavers_removed(&ctx, inputs, &settings.leavers),
        eval_saml_sso_enforced(&ctx, inputs),
        eval_audit_log_drain(&ctx, inputs),
        eval_waf_enabled_v1(&ctx, inputs),
        eval_preview_deployment_protection(&ctx, inputs, &settings.preview_protection),
        eval_git_fork_protection(&ctx, inputs),
        eval_tls_certificates_valid(&ctx, inputs, &settings.tls_certs),
        eval_env_no_readable_secrets_v1(&ctx, inputs, &settings.env_readable),
        eval_production_secrets_separated(&ctx, inputs, &settings.prod_secrets),
    ]
}

/// Whether each permission the Vercel connector reads with was granted on the latest run.
pub(crate) fn permission_states(inputs: &Inputs) -> Vec<(&'static str, Option<bool>)> {
    let team_granted = match inputs.team_error {
        None if inputs.team.is_some() => Some(true),
        Some(SourceError::PermissionDenied) => Some(false),
        _ => None,
    };
    let members_granted = match inputs.members_error {
        None if inputs
            .team
            .as_ref()
            .and_then(TeamInfo::plan_name)
            .as_deref()
            != Some("hobby")
            && inputs.team.is_some() =>
        {
            Some(true)
        }
        Some(SourceError::PermissionDenied) => Some(false),
        Some(_) if !inputs.members.is_empty() => Some(true),
        _ => None,
    };
    let saml_granted = inputs.team.as_ref().and_then(|team| {
        if team.saml.is_some() {
            Some(true)
        } else if team.limited == Some(true) {
            Some(false)
        } else {
            None
        }
    });
    let drain_granted = match inputs.drains_error {
        None if inputs
            .team
            .as_ref()
            .and_then(TeamInfo::plan_name)
            .as_deref()
            == Some("enterprise") =>
        {
            Some(true)
        }
        Some(SourceError::PermissionDenied) => Some(false),
        _ => None,
    };
    let project_granted = match inputs.projects_error {
        None if inputs.team.is_some() || !inputs.projects.is_empty() => Some(true),
        Some(SourceError::PermissionDenied) => Some(false),
        Some(_) if !inputs.projects.is_empty() => Some(true),
        _ => None,
    };
    let ip_blocking_granted = if inputs
        .firewalls
        .iter()
        .any(|entry| entry.error == Some(SourceError::PermissionDenied))
    {
        Some(false)
    } else if inputs
        .firewalls
        .iter()
        .any(|entry| entry.error.is_none() && entry.config.is_some())
    {
        Some(true)
    } else {
        None
    };
    let default_protection_granted = match inputs.team_error {
        None if inputs.team.as_ref().is_some_and(|team| {
            team.has_default_deployment_protection || team.limited != Some(true)
        }) =>
        {
            Some(true)
        }
        Some(SourceError::PermissionDenied) => Some(false),
        _ => None,
    };
    let cert_granted = match inputs.certs_error {
        None if inputs.team.is_some() || !inputs.certs.is_empty() => Some(true),
        Some(SourceError::PermissionDenied) => Some(false),
        Some(_) if !inputs.certs.is_empty() => Some(true),
        _ => None,
    };
    let project_domain_granted = if inputs
        .project_domains
        .iter()
        .any(|entry| entry.error == Some(SourceError::PermissionDenied))
    {
        Some(false)
    } else if inputs
        .project_domains
        .iter()
        .any(|entry| entry.error.is_none())
    {
        Some(true)
    } else {
        None
    };
    let project_env_granted = if inputs.project_envs.iter().any(|entry| {
        entry.error == Some(SourceError::PermissionDenied) || entry.hidden_production_env_count > 0
    }) {
        Some(false)
    } else if inputs
        .project_envs
        .iter()
        .any(|entry| entry.error.is_none())
    {
        Some(true)
    } else {
        None
    };
    let shared_env_granted = match inputs.shared_envs_error {
        None if inputs.team.is_some() || !inputs.shared_envs.is_empty() => Some(true),
        Some(SourceError::PermissionDenied) => Some(false),
        Some(_) if !inputs.shared_envs.is_empty() => Some(true),
        _ => None,
    };
    vec![
        (TEAM_READ, team_granted),
        (TEAM_MEMBERS_LIST, members_granted),
        (SAML_CONFIG_READ, saml_granted),
        (DRAIN_READ, drain_granted),
        (PROJECT_READ, project_granted),
        (IP_BLOCKING_READ, ip_blocking_granted),
        (DEFAULT_PROTECTION_READ, default_protection_granted),
        (DOMAIN_CERT_READ, cert_granted),
        (PROJECT_DOMAIN_READ, project_domain_granted),
        (PROJECT_ENV_READ, project_env_granted),
        (SHARED_ENV_READ, shared_env_granted),
    ]
}

struct EvalContext<'a> {
    workspace: &'a str,
    target: Target,
    collector_version: &'static str,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
}

impl EvalContext<'_> {
    fn collection(&self, rule: RuleIdentity, scope: Vec<String>, coverage: Coverage) -> Collection {
        Collection {
            rule,
            target: self.target.clone(),
            run: CollectionRun {
                requested_scope: scope,
                window_from: None,
                as_of: self.finished_at,
                collector_version: self.collector_version,
                started_at: self.started_at,
                finished_at: self.finished_at,
            },
            coverage,
        }
    }

    fn observation(
        &self,
        key: impl Into<String>,
        label: impl Into<String>,
        detail: impl Into<String>,
        source: impl Into<String>,
    ) -> Observation {
        Observation {
            key: key.into(),
            label: label.into(),
            detail: detail.into(),
            source: source.into(),
            observed_at: self.finished_at,
        }
    }

    fn error_observation(
        &self,
        key: impl Into<String>,
        permission: &str,
        resource: &str,
        error: SourceError,
    ) -> Observation {
        let detail = match error {
            SourceError::Authentication => format!(
                "Vercel refused the token (HTTP 401 or HTTP 403 invalidToken: invalid, revoked, or expired token) while reading {resource}."
            ),
            SourceError::PermissionDenied => format!(
                "Vercel refused access to {resource} (HTTP 403): missing permission {permission}."
            ),
            SourceError::PlanGated => {
                format!("{resource} is not included on the workspace's Vercel plan.")
            }
            SourceError::RateLimited => {
                format!("Vercel rate-limited reads of {resource} (HTTP 429) before completion.")
            }
            SourceError::PaginationGap => {
                format!("Pagination stopped before the last page while listing {resource}.")
            }
            SourceError::NotFound => {
                format!("Vercel returned HTTP 404 while reading {resource}.")
            }
            SourceError::Unavailable => {
                format!("Vercel could not be reached while reading {resource}.")
            }
            SourceError::InvalidResponse => {
                format!("Vercel returned an unexpected response while reading {resource}.")
            }
            SourceError::ResponseTooLarge => {
                format!(
                    "Vercel returned a response while reading {resource}, but {}.",
                    open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
                )
            }
        };
        self.observation(key, "Evidence gap", detail, SOURCE)
    }
}

/// Collect before trimming observations. One unnamed failure invalidates the entire list.
#[derive(Default)]
struct Failures {
    /// By ID, so a certificate that covers several domains is one resource with one name.
    resources: BTreeMap<String, FailingResource>,
    unnamed: bool,
}

impl Failures {
    fn add(&mut self, kind: &str, id: &str, name: Option<&str>) {
        if self.unnamed {
            return;
        }
        if !valid_resource_id(id) {
            self.unnamed = true;
            return;
        }
        let key = format!("{kind}/{id}");
        self.resources
            .entry(key.clone())
            .or_insert_with(|| FailingResource::named_or_id(key, name, id));
        self.unnamed = self.resources.len() > FAILING_RESOURCES_MAX;
    }

    fn project_env(&mut self, project: &str, project_name: &str, env: &EnvVarMetadata) {
        if !valid_resource_id(project) {
            self.unnamed = true;
            return;
        }
        self.add(
            &format!("project-env/{project}"),
            env.id.as_deref().unwrap_or_default(),
            Some(&format!("{project_name}:{}", env.key)),
        );
    }

    fn attach(self, ctx: &EvalContext<'_>, result: CheckResult) -> CheckResult {
        if self.unnamed || result.collection().coverage.state() != CoverageState::Complete {
            return result;
        }
        let result = result.with_failing_resources(Some(self.resources.into_values().collect()));
        portable::without_unfit_resources(ctx.workspace, result)
    }
}

fn valid_resource_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Builds a `CheckResult` trimmed via binary search so it always fits inside the portable export
/// byte limit.
fn build_bounded<F>(
    ctx: &EvalContext<'_>,
    base: Vec<Observation>,
    items: Vec<Observation>,
    overflow_label: &str,
    build: F,
) -> CheckResult
where
    F: Fn(Vec<Observation>) -> CheckResult,
{
    let total = items.len();
    let assemble = |kept: usize| {
        let mut observations = base.clone();
        observations.extend(items[..kept].iter().cloned());
        if kept < total {
            observations.push(ctx.observation(
                "items-not-listed",
                "Not listed",
                format!(
                    "{} more {overflow_label} are counted in the summary and omitted so the exported record stays within its size limit.",
                    total - kept
                ),
                SOURCE,
            ));
        }
        build(observations)
    };
    let whole = assemble(total);
    if total == 0 || portable::fits(ctx.workspace, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0, total);
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(ctx.workspace, &assemble(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    assemble(fitting)
}

fn dedup_members(members: &[TeamMember]) -> Vec<&TeamMember> {
    let mut by_uid: BTreeMap<&str, &TeamMember> = BTreeMap::new();
    for member in members {
        by_uid.insert(member.uid.as_str(), member);
    }
    by_uid.into_values().collect()
}

fn dedup_projects(projects: &[Project]) -> Vec<&Project> {
    let mut by_id: BTreeMap<&str, &Project> = BTreeMap::new();
    for project in projects {
        by_id.insert(project.id.as_str(), project);
    }
    let mut sorted: Vec<&Project> = by_id.into_values().collect();
    sorted.sort_by(|a, b| (&a.name, &a.id).cmp(&(&b.name, &b.id)));
    sorted
}

fn dedup_certs(certs: &[Certificate]) -> Vec<&Certificate> {
    let mut by_id: BTreeMap<&str, &Certificate> = BTreeMap::new();
    for cert in certs {
        by_id.insert(cert.id.as_str(), cert);
    }
    by_id.into_values().collect()
}

fn plan_label(team: Option<&TeamInfo>) -> String {
    team.and_then(TeamInfo::plan_name)
        .unwrap_or_else(|| "unknown".to_owned())
}

// ---------------------------------------------------------------------------
// 1. vercel-team-owner-count (parameterized + judged)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OwnerCountInputs {
    readable: bool,
    plan_supported: bool,
    owner_count: u32,
    /// Owners whose membership Vercel stated neither as confirmed nor as pending.
    #[serde(default, skip_serializing_if = "is_zero")]
    undecided_owners: u32,
}

fn is_zero(count: &u32) -> bool {
    *count == 0
}

impl OwnerCountInputs {
    fn consistent(&self) -> bool {
        if !self.readable || !self.plan_supported {
            self.owner_count == 0 && self.undecided_owners == 0
        } else {
            true
        }
    }

    fn outcome(&self, settings: &Settings) -> ContractOutcome {
        if !self.readable || !self.plan_supported {
            return ContractOutcome::InsufficientEvidence;
        }
        let Some((min, max)) = settings.range(OWNER_COUNT_RANGE.key) else {
            return ContractOutcome::InsufficientEvidence;
        };
        if self.owner_count <= u32::from(max) && self.undecided_owners > 0 {
            ContractOutcome::InsufficientEvidence
        } else if (u32::from(min)..=u32::from(max)).contains(&self.owner_count) {
            ContractOutcome::Passed
        } else {
            ContractOutcome::Failed
        }
    }
}

fn judge_owner_count(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(&OWNER_COUNT_PARAMS) {
        return None;
    }
    let inputs = serde_json::from_value::<OwnerCountInputs>(judged.judged.clone())
        .ok()
        .filter(OwnerCountInputs::consistent)?;
    Some(inputs.outcome(&judged.settings))
}

fn eval_team_owner_count(
    ctx: &EvalContext<'_>,
    inputs: &Inputs,
    settings: &Settings,
) -> CheckResult {
    let scope = vec![
        format!("team:{}", inputs.team_id),
        "team-members".to_owned(),
    ];
    let description = format!("Confirmed OWNER count for Vercel team {}.", inputs.team_id);
    if let Some(error) = inputs.team_error {
        let judged = OwnerCountInputs::default();
        return CheckResult::new(
            ctx.collection(
                TEAM_OWNER_COUNT,
                scope,
                Coverage::interrupted(false, coverage_reason(error)),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.error_observation("evidence-gap-team", TEAM_READ, "team metadata", error)],
            description,
        )
        .with_judged(serde_json::to_value(judged).unwrap_or_default())
        .with_settings(settings.clone());
    }
    let Some(team) = &inputs.team else {
        let judged = OwnerCountInputs::default();
        return CheckResult::new(
            ctx.collection(
                TEAM_OWNER_COUNT,
                scope,
                Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.observation(
                "evidence-gap-team",
                "Evidence gap",
                "Vercel team metadata was not returned.",
                SOURCE,
            )],
            description,
        )
        .with_judged(serde_json::to_value(judged).unwrap_or_default())
        .with_settings(settings.clone());
    };
    let plan = team.plan_name();
    if plan.as_deref() == Some("hobby") {
        let judged = OwnerCountInputs {
            readable: true,
            plan_supported: false,
            owner_count: 0,
            undecided_owners: 0,
        };
        return CheckResult::new(
            ctx.collection(
                TEAM_OWNER_COUNT,
                scope,
                Coverage::interrupted(false, CoverageReason::OutOfLicence),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.observation(
                "plan-hobby",
                "Out of licence",
                "Vercel team RBAC and multi-member Owner governance are unavailable on the Hobby plan.",
                SOURCE,
            )],
            description,
        )
        .with_judged(serde_json::to_value(judged).unwrap_or_default())
        .with_settings(settings.clone());
    }
    if let Some(error) = inputs.members_error {
        let judged = OwnerCountInputs::default();
        return CheckResult::new(
            ctx.collection(
                TEAM_OWNER_COUNT,
                scope,
                Coverage::interrupted(!inputs.members.is_empty(), coverage_reason(error)),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.error_observation(
                "evidence-gap-members",
                TEAM_MEMBERS_LIST,
                "team members",
                error,
            )],
            description,
        )
        .with_judged(serde_json::to_value(judged).unwrap_or_default())
        .with_settings(settings.clone());
    }
    let members = dedup_members(&inputs.members);
    // A Pro or Enterprise team always has at least one member
    // (https://vercel.com/docs/rbac/access-roles); an empty list is incomplete evidence.
    if members.is_empty() {
        let judged = OwnerCountInputs::default();
        return CheckResult::new(
            ctx.collection(
                TEAM_OWNER_COUNT,
                scope,
                Coverage::interrupted(false, CoverageReason::NotStated),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.observation(
                "evidence-gap-empty-members",
                "Evidence gap",
                "Vercel returned no team members, so the team Owner count cannot be established.",
                SOURCE,
            )],
            description,
        )
        .with_judged(serde_json::to_value(judged).unwrap_or_default())
        .with_settings(settings.clone());
    }
    let undecided: Vec<&TeamMember> = members
        .iter()
        .copied()
        .filter(|member| member.confirmed.is_none() && member.role.eq_ignore_ascii_case("OWNER"))
        .collect();
    let confirmed: Vec<&TeamMember> = members
        .into_iter()
        .filter(|member| member.confirmed == Some(true))
        .collect();
    let owners: Vec<&TeamMember> = confirmed
        .iter()
        .copied()
        .filter(|member| member.role.eq_ignore_ascii_case("OWNER"))
        .collect();
    let owner_count = u32::try_from(owners.len()).unwrap_or(u32::MAX);
    let judged = OwnerCountInputs {
        readable: true,
        plan_supported: true,
        owner_count,
        undecided_owners: u32::try_from(undecided.len()).unwrap_or(u32::MAX),
    };
    let outcome = judged.outcome(settings);
    let mut base = vec![ctx.observation(
        "summary",
        "Team Owners",
        format!(
            "Plan: {}. Confirmed members: {}. Confirmed OWNER accounts: {owner_count}.",
            plan_label(Some(team)),
            confirmed.len(),
        ),
        SOURCE,
    )];
    let mut coverage = Coverage::complete();
    if !undecided.is_empty() {
        coverage = coverage.and(true, CoverageReason::NotStated);
        base.push(ctx.observation(
            "evidence-gap-owner-confirmation",
            "Evidence gap",
            format!(
                "Vercel did not state whether {} OWNER member(s) have a confirmed membership, so they could not be counted.",
                undecided.len()
            ),
            SOURCE,
        ));
    }
    if settings.range(OWNER_COUNT_RANGE.key).is_none() {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
        base.push(ctx.observation(
            "parameter-unset",
            "Setting not set",
            format!(
                "{} is not set on this test's Settings page, so the Owner count cannot be decided.",
                OWNER_COUNT_RANGE.label
            ),
            "Open Compliance test settings",
        ));
    }
    let owner_facts: Vec<Observation> = owners
        .iter()
        .map(|owner| {
            let identity = owner
                .email
                .as_deref()
                .or(owner.username.as_deref())
                .unwrap_or(&owner.uid);
            ctx.observation(
                format!("owner-{}", owner.uid),
                "Confirmed Owner",
                format!(
                    "{identity} (uid {}, membership source {}).",
                    owner.uid,
                    owner.membership_source.as_deref().unwrap_or("unknown"),
                ),
                format!("{SOURCE}, member {}", owner.uid),
            )
        })
        .collect();
    let judged_json = serde_json::to_value(&judged).unwrap_or_default();
    build_bounded(ctx, base, owner_facts, "Owners", |observations| {
        CheckResult::new(
            ctx.collection(TEAM_OWNER_COUNT, scope.clone(), coverage.clone()),
            outcome,
            observations,
            description.clone(),
        )
        .with_blocking_settings([OWNER_COUNT_RANGE.key])
        .with_judged(judged_json.clone())
        .with_settings(settings.clone())
    })
}

// ---------------------------------------------------------------------------
// 2. vercel-leavers-removed (parameterized + judged)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LeaverStanding {
    Removed,
    ActiveAfterGrace,
    NotDue,
    GraceNotSet,
    NoEndDate,
    NoWorkEmail,
    Ambiguous,
    ProviderEmailMissing,
}

impl LeaverStanding {
    fn passes(self) -> bool {
        self == Self::Removed
    }

    fn undecided(self) -> bool {
        matches!(
            self,
            Self::GraceNotSet
                | Self::NoEndDate
                | Self::NoWorkEmail
                | Self::Ambiguous
                | Self::ProviderEmailMissing
        )
    }

    fn order(self) -> u8 {
        if self == Self::ActiveAfterGrace {
            0
        } else if self.undecided() {
            1
        } else if self == Self::NotDue {
            2
        } else {
            3
        }
    }
}

#[derive(Clone, Debug)]
struct MatchedIdentity {
    resource_kind: &'static str,
    id: String,
    kind: &'static str,
    role: String,
}

struct EvaluatedLeaver<'a> {
    person: &'a Person,
    matched: Vec<MatchedIdentity>,
    standing: LeaverStanding,
}

fn normalize_email(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

fn due_for_removal(end: NaiveDate, grace: u32, today: NaiveDate) -> bool {
    end.checked_add_days(Days::new(u64::from(grace)))
        .is_some_and(|last| last < today)
}

fn still_present_standing(
    end: Option<NaiveDate>,
    grace: Option<u32>,
    today: NaiveDate,
) -> LeaverStanding {
    match (end, grace) {
        (None, _) => LeaverStanding::NoEndDate,
        (Some(end), Some(days)) if due_for_removal(end, days, today) => {
            LeaverStanding::ActiveAfterGrace
        }
        (Some(_), Some(_)) => LeaverStanding::NotDue,
        (Some(end), None) if !due_for_removal(end, 0, today) => LeaverStanding::NotDue,
        (Some(_), None) => LeaverStanding::GraceNotSet,
    }
}

fn leaver_verdict(standings: impl IntoIterator<Item = LeaverStanding>) -> ContractOutcome {
    let (mut failed, mut undecided, mut passed) = (false, false, false);
    for standing in standings {
        failed |= standing == LeaverStanding::ActiveAfterGrace;
        undecided |= standing.undecided();
        passed |= standing.passes();
    }
    if failed {
        ContractOutcome::Failed
    } else if undecided {
        ContractOutcome::InsufficientEvidence
    } else if passed {
        ContractOutcome::Passed
    } else {
        ContractOutcome::NotApplicable
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LeaverInputs {
    readable: bool,
    passed: usize,
    undecided: usize,
    still_active: BTreeMap<NaiveDate, usize>,
}

impl LeaverInputs {
    fn consistent(&self) -> bool {
        if !self.readable {
            return self.passed == 0 && self.undecided == 0 && self.still_active.is_empty();
        }
        self.still_active.values().all(|&count| count > 0)
            && self
                .still_active
                .values()
                .try_fold(self.passed, |total, &count| total.checked_add(count))
                .and_then(|total| total.checked_add(self.undecided))
                .is_some()
    }

    fn outcome(&self, grace: Option<u32>, today: NaiveDate) -> ContractOutcome {
        if !self.readable {
            return ContractOutcome::InsufficientEvidence;
        }
        let passed = (self.passed > 0).then_some(LeaverStanding::Removed);
        let undecided = (self.undecided > 0).then_some(LeaverStanding::NoEndDate);
        leaver_verdict(
            passed.into_iter().chain(undecided).chain(
                self.still_active
                    .keys()
                    .map(|&end| still_present_standing(Some(end), grace, today)),
            ),
        )
    }
}

fn judge_leavers(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(&LEAVER_PARAMS) {
        return None;
    }
    let inputs = serde_json::from_value::<LeaverInputs>(judged.judged.clone())
        .ok()
        .filter(LeaverInputs::consistent)?;
    let grace = judged.settings.days(LEAVER_GRACE_DAYS.key).map(u32::from);
    Some(inputs.outcome(grace, judged.finished_at.date_naive()))
}

fn eval_leavers_removed(
    ctx: &EvalContext<'_>,
    inputs: &Inputs,
    settings: &Settings,
) -> CheckResult {
    let scope = vec![
        format!("team:{}", inputs.team_id),
        "team-members".to_owned(),
        "hr-roster".to_owned(),
    ];
    let description = format!(
        "Removal of people who left from Vercel team {}.",
        inputs.team_id
    );
    let not_judged = |coverage: Coverage, facts: Vec<Observation>| {
        CheckResult::new(
            ctx.collection(LEAVERS_REMOVED, scope.clone(), coverage),
            ContractOutcome::InsufficientEvidence,
            facts,
            description.clone(),
        )
        .with_judged(serde_json::to_value(LeaverInputs::default()).unwrap_or_default())
        .with_settings(settings.clone())
    };
    if let Some(error) = inputs.team_error {
        return not_judged(
            Coverage::interrupted(false, coverage_reason(error)),
            vec![ctx.error_observation("evidence-gap-team", TEAM_READ, "team metadata", error)],
        );
    }
    let Some(team) = &inputs.team else {
        return not_judged(
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            vec![ctx.observation(
                "evidence-gap-team",
                "Evidence gap",
                "Vercel team metadata was not returned.",
                SOURCE,
            )],
        );
    };
    if team.plan_name().as_deref() == Some("hobby") {
        return not_judged(
            Coverage::interrupted(false, CoverageReason::OutOfLicence),
            vec![ctx.observation(
                "plan-hobby",
                "Out of licence",
                "Vercel team membership management is unavailable on the Hobby plan.",
                SOURCE,
            )],
        );
    }
    if let Some(error) = inputs.members_error {
        return not_judged(
            Coverage::interrupted(!inputs.members.is_empty(), coverage_reason(error)),
            vec![ctx.error_observation(
                "evidence-gap-members",
                TEAM_MEMBERS_LIST,
                "team members",
                error,
            )],
        );
    }
    if !inputs.hr_roster_conflicts.is_empty() {
        return not_judged(
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            vec![ctx.observation(
                "evidence-gap-roster",
                "Evidence gap",
                crate::hr_roster::multiple_sources_detail(&inputs.hr_roster_conflicts),
                "Open Compliance people roster",
            )],
        );
    }
    let Some(snapshot) = inputs
        .hr_roster
        .as_ref()
        .filter(|snapshot| snapshot.roster.complete)
    else {
        let detail = match &inputs.hr_roster {
            None => {
                "This workspace has no people list. Choose a source of people under People, Source, and run this check again."
                    .to_owned()
            }
            Some(snapshot) if !snapshot.roster.sources.is_empty() => {
                crate::hr_roster::incomplete_roster_detail(&Recorded {
                    provider: snapshot.provider,
                    roster: snapshot.roster.clone(),
                })
            }
            Some(snapshot) => format!(
                "The latest people roster from {} on {} was not read in full. Run the HR connector again and rerun Vercel checks.",
                crate::hr_roster::source_name(snapshot.provider),
                snapshot.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
            ),
        };
        return not_judged(
            Coverage::interrupted(
                false,
                crate::connector_contract::leavers::roster_gap_reason(inputs.hr_roster.is_some()),
            ),
            vec![ctx.observation(
                "evidence-gap-roster",
                "Evidence gap",
                detail,
                "Open Compliance people roster",
            )],
        );
    };
    let members = dedup_members(&inputs.members);
    if members.is_empty() {
        return not_judged(
            Coverage::interrupted(false, CoverageReason::NotStated),
            vec![ctx.observation(
                "evidence-gap-empty-members",
                "Evidence gap",
                "Vercel returned no team members, so leaver removal cannot be established.",
                SOURCE,
            )],
        );
    }
    // Per https://openapi.vercel.sh/ (`GET /v3/teams/{teamId}/members`), Vercel has no
    // suspended-member state: every active/pending team member and every unexpired
    // `emailInviteCodes` entry represents live or pending access, so multiple Vercel records
    // matching one HR leaver's email confirm unremoved access rather than ambiguity.
    // `emailInviteCodes[].email` is optional in the OpenAPI schema; records lacking a non-empty
    // email prevent confirming that an unmatched leaver was removed.
    let mut by_email: BTreeMap<String, Vec<MatchedIdentity>> = BTreeMap::new();
    let mut missing_email_ids: Vec<String> = Vec::new();
    for member in &members {
        if let Some(email) = member
            .email
            .as_deref()
            .map(normalize_email)
            .filter(|email| !email.is_empty())
        {
            by_email.entry(email).or_default().push(MatchedIdentity {
                resource_kind: "member",
                id: member.uid.clone(),
                kind: "member",
                role: member.role.clone(),
            });
        } else {
            missing_email_ids.push(format!("member:{}", member.uid));
        }
    }
    let mut invites_by_id: BTreeMap<&str, &EmailInvite> = BTreeMap::new();
    for invite in &inputs.email_invites {
        invites_by_id.insert(invite.id.as_str(), invite);
    }
    for invite in invites_by_id.into_values() {
        if invite.expired {
            continue;
        }
        if let Some(email) = invite
            .email
            .as_deref()
            .map(normalize_email)
            .filter(|email| !email.is_empty())
        {
            by_email.entry(email).or_default().push(MatchedIdentity {
                resource_kind: "invite",
                id: invite.id.clone(),
                kind: "pending invitation",
                role: invite.role.clone().unwrap_or_else(|| "unknown".to_owned()),
            });
        } else {
            missing_email_ids.push(format!("invite:{}", invite.id));
        }
    }
    missing_email_ids.sort();
    let has_missing_email = !missing_email_ids.is_empty();

    // Reserve `Ambiguous` for HR-side collisions (multiple HR roster people sharing one work
    // email), matching `supabase/rules.rs`.
    let mut hr_email_counts: BTreeMap<String, usize> = BTreeMap::new();
    for person in &snapshot.roster.people {
        if let Some(key) = person.key(MatchKey::WorkEmail) {
            let count = hr_email_counts.entry(key).or_default();
            *count = count.saturating_add(1);
        }
    }
    let grace = settings.days(LEAVER_GRACE_DAYS.key).map(u32::from);
    let today = ctx.finished_at.date_naive();
    let mut evaluated: Vec<EvaluatedLeaver<'_>> = snapshot
        .roster
        .people
        .iter()
        .filter(|person| person.status == Status::Leaver)
        .map(|person| {
            let Some(key) = person.key(MatchKey::WorkEmail) else {
                return EvaluatedLeaver {
                    person,
                    matched: Vec::new(),
                    standing: LeaverStanding::NoWorkEmail,
                };
            };
            if hr_email_counts.get(&key).copied().unwrap_or_default() > 1 {
                return EvaluatedLeaver {
                    person,
                    matched: Vec::new(),
                    standing: LeaverStanding::Ambiguous,
                };
            }
            let matched = by_email.get(&key).cloned().unwrap_or_default();
            let standing = if matched.is_empty() {
                if has_missing_email {
                    LeaverStanding::ProviderEmailMissing
                } else {
                    LeaverStanding::Removed
                }
            } else {
                still_present_standing(person.end_date, grace, today)
            };
            EvaluatedLeaver {
                person,
                matched,
                standing,
            }
        })
        .collect();
    evaluated.sort_by(|a, b| {
        (
            a.standing.order(),
            a.person.end_date,
            &a.person.work_email,
            &a.person.id,
        )
            .cmp(&(
                b.standing.order(),
                b.person.end_date,
                &b.person.work_email,
                &b.person.id,
            ))
    });
    let conflicts = snapshot.roster.conflicts.len();
    let mut judged = LeaverInputs {
        readable: true,
        passed: 0,
        undecided: conflicts,
        still_active: BTreeMap::new(),
    };
    for leaver in &evaluated {
        match leaver.standing {
            LeaverStanding::Removed => judged.passed = judged.passed.saturating_add(1),
            LeaverStanding::NoWorkEmail
            | LeaverStanding::Ambiguous
            | LeaverStanding::NoEndDate
            | LeaverStanding::ProviderEmailMissing => {
                judged.undecided = judged.undecided.saturating_add(1)
            }
            LeaverStanding::ActiveAfterGrace
            | LeaverStanding::NotDue
            | LeaverStanding::GraceNotSet => {
                if let Some(end) = leaver.person.end_date {
                    let entry = judged.still_active.entry(end).or_default();
                    *entry = entry.saturating_add(1);
                }
            }
        }
    }
    let waiting = evaluated
        .iter()
        .filter(|leaver| leaver.standing == LeaverStanding::GraceNotSet)
        .count();
    let mut coverage = Coverage::complete();
    if waiting > 0 {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
    }
    if !evaluated.is_empty() && has_missing_email {
        coverage = coverage.and(!by_email.is_empty(), CoverageReason::NotStated);
    }
    let outcome = judged.outcome(grace, today);
    let source_hr = snapshot.roster.source_label(snapshot.provider);
    let count = |target: LeaverStanding| {
        evaluated
            .iter()
            .filter(|leaver| leaver.standing == target)
            .count()
    };
    let undecided_count = evaluated
        .iter()
        .filter(|leaver| leaver.standing.undecided())
        .count();
    let roster_detail = if conflicts == 0 {
        format!(
            "Read from {source_hr} on {}: {} people, {} recorded as having left.",
            snapshot.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
            snapshot.roster.people.len(),
            evaluated.len(),
        )
    } else {
        format!(
            "Read from {source_hr} on {}: {} people, {} recorded as having left, and {conflicts} conflicting HR {}.",
            snapshot.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
            snapshot.roster.people.len(),
            evaluated.len(),
            if conflicts == 1 { "record" } else { "records" },
        )
    };
    let summary_detail = if conflicts == 0 {
        format!(
            "Removed: {}. Still present after grace: {}. Not due yet: {}. Undecided: {undecided_count}.",
            count(LeaverStanding::Removed),
            count(LeaverStanding::ActiveAfterGrace),
            count(LeaverStanding::NotDue),
        )
    } else {
        format!(
            "Removed: {}. Still present after grace: {}. Not due yet: {}. Undecided: {undecided_count}. Conflicting HR records: {conflicts}.",
            count(LeaverStanding::Removed),
            count(LeaverStanding::ActiveAfterGrace),
            count(LeaverStanding::NotDue),
        )
    };
    let mut base = vec![
        ctx.observation(
            "roster",
            "People roster",
            roster_detail,
            format!("{source_hr} people roster"),
        ),
        ctx.observation(
            "summary",
            "People who left",
            summary_detail,
            format!("{SOURCE} and {source_hr} people roster"),
        ),
    ];
    if waiting > 0 {
        base.push(ctx.observation(
            "evidence-gap-grace-days",
            "Evidence gap",
            format!(
                "{} is not set, so {waiting} leaver(s) still present after their end date cannot be decided.",
                LEAVER_GRACE_DAYS.label,
            ),
            "Open Compliance test settings",
        ));
    }
    if has_missing_email {
        let listed = missing_email_ids
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let more = missing_email_ids.len().saturating_sub(5);
        let suffix = if more > 0 {
            format!(" (+{more} more)")
        } else {
            String::new()
        };
        base.push(ctx.observation(
            "evidence-gap-missing-email",
            "Evidence gap",
            format!(
                "{} active/pending Vercel team member(s) or unexpired invitation(s) lacked a non-empty email ({listed}{suffix}), so unmatched leavers cannot be confirmed removed.",
                missing_email_ids.len(),
            ),
            SOURCE,
        ));
    }
    let build_leaver_obs = |leaver: &EvaluatedLeaver<'_>| {
        let person_source = leaver.person.source_label(snapshot.provider);
        let email = leaver
            .person
            .work_email
            .as_deref()
            .unwrap_or("no work email");
        let end_text = leaver.person.end_date.map_or_else(
            || "with no end date recorded".to_owned(),
            |end| format!("on {}", end.format("%-d %b %Y")),
        );
        let matched_text = if leaver.matched.is_empty() {
            "No Vercel membership or active invite".to_owned()
        } else {
            leaver
                .matched
                .iter()
                .map(|identity| {
                    format!(
                        "Vercel {} {}:{} (role {})",
                        identity.kind, identity.resource_kind, identity.id, identity.role
                    )
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let (label, detail) = match leaver.standing {
            LeaverStanding::ActiveAfterGrace => (
                "Still has Vercel access",
                format!(
                    "{email} left {end_text}. {matched_text} remains active past the {} grace days.",
                    grace.unwrap_or_default()
                ),
            ),
            LeaverStanding::Removed => (
                "Removed",
                format!(
                    "{email} left {end_text}. No Vercel team membership or unexpired invite found."
                ),
            ),
            LeaverStanding::NotDue => (
                "Not due yet",
                format!("{email} left {end_text}. {matched_text} is within the grace window."),
            ),
            LeaverStanding::GraceNotSet => (
                "Undecided",
                format!(
                    "{email} left {end_text}. {matched_text} remains active and Leaver grace days is not set."
                ),
            ),
            LeaverStanding::NoEndDate => (
                "Undecided",
                format!(
                    "{email} is recorded as having left {end_text}. {matched_text} remains active."
                ),
            ),
            LeaverStanding::NoWorkEmail => (
                "Undecided",
                format!(
                    "Person {} left {end_text} with no work email in {person_source}.",
                    leaver.person.id
                ),
            ),
            LeaverStanding::Ambiguous => (
                "Undecided",
                format!(
                    "{email} left {end_text}, but multiple people on the {source_hr} roster share this work email."
                ),
            ),
            LeaverStanding::ProviderEmailMissing => (
                "Undecided",
                format!(
                    "{email} left {end_text}. No Vercel record matched this email, but {} Vercel member(s)/unexpired invite(s) lacked an email address.",
                    missing_email_ids.len(),
                ),
            ),
        };
        ctx.observation(
            leaver_key(leaver.standing.order(), &leaver.person.id),
            label,
            detail,
            format!("{person_source} person {}", leaver.person.id),
        )
    };
    let failing_count = evaluated
        .iter()
        .take_while(|leaver| leaver.standing.order() == 0)
        .count();
    let mut failures = Failures::default();
    if judged.undecided > 0 || waiting > 0 {
        failures.unnamed = true;
    }
    for leaver in &evaluated[..failing_count] {
        for identity in &leaver.matched {
            failures.add(
                identity.resource_kind,
                &identity.id,
                leaver.person.work_email.as_deref(),
            );
        }
    }
    let leaver_facts: Vec<Observation> = evaluated.iter().map(build_leaver_obs).collect();
    let conflict_facts =
        crate::hr_roster::conflict_observations(&snapshot.roster.conflicts, ctx.finished_at);
    let total_leavers = leaver_facts.len();
    let total_conflicts = conflict_facts.len();
    let listable_total = total_leavers.saturating_add(total_conflicts);
    let judged_json = serde_json::to_value(&judged).unwrap_or_default();
    use crate::connector_contract::leavers::fit_within_export;
    let result = fit_within_export(ctx.workspace, listable_total, |kept| {
        let kept_failing = kept.min(failing_count);
        let kept_conflicts = kept.saturating_sub(kept_failing).min(total_conflicts);
        let kept_rest = kept
            .saturating_sub(kept_failing)
            .saturating_sub(kept_conflicts);
        let kept_leavers = kept_failing.saturating_add(kept_rest).min(total_leavers);

        let mut observations = base.clone();
        observations.extend(leaver_facts[..kept_failing].iter().cloned());
        observations.extend(conflict_facts[..kept_conflicts].iter().cloned());
        if kept_conflicts < total_conflicts {
            observations.push(crate::connector_contract::leavers::unlisted_conflicts_fact(
                total_conflicts - kept_conflicts,
                ctx.finished_at,
            ));
        }
        observations.extend(leaver_facts[kept_failing..kept_leavers].iter().cloned());
        if kept_leavers < total_leavers {
            observations.push(ctx.observation(
                "items-not-listed",
                "Not listed",
                format!(
                    "{} more leavers are counted in the summary and omitted so the exported record stays within its size limit.",
                    total_leavers - kept_leavers
                ),
                SOURCE,
            ));
        }
        CheckResult::new(
            ctx.collection(LEAVERS_REMOVED, scope.clone(), coverage.clone()),
            outcome,
            observations,
            description.clone(),
        )
        .with_blocking_settings((waiting > 0).then_some(LEAVER_GRACE_DAYS.key))
        .with_judged(judged_json.clone())
        .with_settings(settings.clone())
    });
    failures.attach(ctx, result)
}

// ---------------------------------------------------------------------------
// 3. vercel-saml-sso-enforced (unparameterized)
// ---------------------------------------------------------------------------

fn eval_saml_sso_enforced(ctx: &EvalContext<'_>, inputs: &Inputs) -> CheckResult {
    let scope = vec![format!("team:{}", inputs.team_id), "saml".to_owned()];
    let description = format!(
        "SAML SSO configuration and enforcement for Vercel team {}.",
        inputs.team_id
    );
    if let Some(error) = inputs.team_error {
        return CheckResult::new(
            ctx.collection(
                SAML_SSO_ENFORCED,
                scope,
                Coverage::interrupted(false, coverage_reason(error)),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.error_observation("evidence-gap-team", TEAM_READ, "team metadata", error)],
            description,
        );
    }
    let Some(team) = &inputs.team else {
        return CheckResult::new(
            ctx.collection(
                SAML_SSO_ENFORCED,
                scope,
                Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.observation(
                "evidence-gap-team",
                "Evidence gap",
                "Vercel team metadata was not returned.",
                SOURCE,
            )],
            description,
        );
    };
    let plan = team.plan_name();
    if plan.as_deref() == Some("hobby") {
        return CheckResult::new(
            ctx.collection(
                SAML_SSO_ENFORCED,
                scope,
                Coverage::interrupted(false, CoverageReason::OutOfLicence),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.observation(
                "plan-hobby",
                "Out of licence",
                "SAML Single Sign-On is not available on the Vercel Hobby plan.",
                SOURCE,
            )],
            description,
        );
    }
    let Some(saml) = &team.saml else {
        // Per https://openapi.vercel.sh/ (`GET /v2/teams/{teamId}`), `billing` is nullable and
        // `billing.plan` enumerates `"hobby"`, `"pro"`, and `"enterprise"`. Only an explicit
        // `"pro"` plan justifies `OutOfLicence` when `saml` is absent; absent or unknown plans
        // classify as `SourceUnavailable`, matching `eval_audit_log_drain`.
        let (reason, label, detail) = if team.limited == Some(true) {
            (
                CoverageReason::MissingPermission,
                "Permission missing",
                format!(
                    "Vercel omitted the saml object on GET /v2/teams/{} (plan: {}). Reading SAML configuration requires {SAML_CONFIG_READ}, which Viewer roles omit.",
                    inputs.team_id,
                    plan_label(Some(team)),
                ),
            )
        } else if plan.as_deref() == Some("pro") {
            (
                CoverageReason::OutOfLicence,
                "Out of licence",
                format!(
                    "The saml object is absent on plan pro. On Pro, SAML SSO is a paid add-on and Viewer roles may also omit {SAML_CONFIG_READ}."
                ),
            )
        } else {
            (
                CoverageReason::NotStated,
                "Evidence gap",
                format!(
                    "Vercel did not return SAML configuration for this team (plan: {}), so enforcement cannot be confirmed.",
                    plan_label(Some(team)),
                ),
            )
        };
        return CheckResult::new(
            ctx.collection(
                SAML_SSO_ENFORCED,
                scope,
                Coverage::interrupted(false, reason),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.observation("saml-unavailable", label, detail, SOURCE)],
            description,
        );
    };
    let conn_active = saml.connection.as_ref().is_some_and(|conn| {
        conn.state
            .as_deref()
            .is_some_and(|state| state.eq_ignore_ascii_case("active"))
    });
    let enforced = saml.enforced == Some(true);
    let (outcome, detail) = if enforced && conn_active {
        (
            ContractOutcome::Passed,
            format!(
                "SAML SSO is enforced (saml.enforced=true) with an active {} connection (plan {}).",
                saml.connection
                    .as_ref()
                    .and_then(|c| c.connection_type.as_deref())
                    .unwrap_or("SAML"),
                plan_label(Some(team)),
            ),
        )
    } else if saml.enforced == Some(false)
        || saml.connection.is_some()
        || plan.as_deref() == Some("enterprise")
    {
        (
            ContractOutcome::Failed,
            format!(
                "SAML SSO is not enforced on plan {}: saml.enforced={:?}, connection state={}.",
                plan_label(Some(team)),
                saml.enforced,
                saml.connection
                    .as_ref()
                    .and_then(|c| c.state.as_deref())
                    .unwrap_or("none"),
            ),
        )
    } else if plan.as_deref() == Some("pro") {
        return CheckResult::new(
            ctx.collection(
                SAML_SSO_ENFORCED,
                scope,
                Coverage::interrupted(false, CoverageReason::OutOfLicence),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.observation(
                "saml-addon-unconfirmed",
                "Out of licence",
                "SAML SSO add-on state could not be confirmed on plan pro.",
                SOURCE,
            )],
            description,
        );
    } else {
        return CheckResult::new(
            ctx.collection(
                SAML_SSO_ENFORCED,
                scope,
                Coverage::interrupted(false, CoverageReason::NotStated),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.observation(
                "saml-plan-unknown",
                "Evidence gap",
                format!(
                    "Vercel team plan is {} and SAML SSO state was incomplete, so SAML SSO eligibility cannot be confirmed.",
                    plan_label(Some(team)),
                ),
                SOURCE,
            )],
            description,
        );
    };
    CheckResult::new(
        ctx.collection(SAML_SSO_ENFORCED, scope, Coverage::complete()),
        outcome,
        vec![ctx.observation("saml-state", "SAML SSO", detail, SOURCE)],
        description,
    )
}

// ---------------------------------------------------------------------------
// 4. vercel-audit-log-drain-enabled-and-healthy (unparameterized)
// ---------------------------------------------------------------------------

fn drain_is_healthy_audit_log(drain: &Drain) -> bool {
    if !drain.has_audit_log {
        return false;
    }
    let enabled = drain
        .status
        .as_deref()
        .is_some_and(|status| status.eq_ignore_ascii_case("enabled"));
    if !enabled {
        return false;
    }
    let failing = drain
        .delivery_stats
        .as_ref()
        .and_then(|stats| stats.state.as_deref())
        .is_some_and(|state| state.eq_ignore_ascii_case("failing"));
    !failing
}

fn eval_audit_log_drain(ctx: &EvalContext<'_>, inputs: &Inputs) -> CheckResult {
    let scope = vec![format!("team:{}", inputs.team_id), "drains".to_owned()];
    let description = format!(
        "Enterprise Audit Log Drain health for Vercel team {}.",
        inputs.team_id
    );
    if let Some(error) = inputs.team_error {
        return CheckResult::new(
            ctx.collection(
                AUDIT_LOG_DRAIN,
                scope,
                Coverage::interrupted(false, coverage_reason(error)),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.error_observation("evidence-gap-team", TEAM_READ, "team metadata", error)],
            description,
        );
    }
    let Some(team) = &inputs.team else {
        return CheckResult::new(
            ctx.collection(
                AUDIT_LOG_DRAIN,
                scope,
                Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.observation(
                "evidence-gap-team",
                "Evidence gap",
                "Vercel team metadata was not returned.",
                SOURCE,
            )],
            description,
        );
    };
    let plan = team.plan_name();
    match plan.as_deref() {
        Some("hobby" | "pro") => {
            return CheckResult::new(
                ctx.collection(
                    AUDIT_LOG_DRAIN,
                    scope,
                    Coverage::interrupted(false, CoverageReason::OutOfLicence),
                ),
                ContractOutcome::InsufficientEvidence,
                vec![ctx.observation(
                    "plan-not-enterprise",
                    "Out of licence",
                    format!(
                        "Audit Log Drains require the Vercel Enterprise plan (team plan is {}).",
                        plan_label(Some(team)),
                    ),
                    SOURCE,
                )],
                description,
            );
        }
        Some("enterprise") => {}
        _ => {
            return CheckResult::new(
                ctx.collection(
                    AUDIT_LOG_DRAIN,
                    scope,
                    Coverage::interrupted(false, CoverageReason::NotStated),
                ),
                ContractOutcome::InsufficientEvidence,
                vec![ctx.observation(
                    "plan-unknown",
                    "Evidence gap",
                    "Vercel team plan was not reported, so Audit Log Drain eligibility cannot be confirmed.",
                    SOURCE,
                )],
                description,
            );
        }
    }
    if let Some(error) = inputs.drains_error {
        return CheckResult::new(
            ctx.collection(
                AUDIT_LOG_DRAIN,
                scope,
                Coverage::interrupted(false, coverage_reason(error)),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.error_observation(
                "evidence-gap-drains",
                DRAIN_READ,
                "Audit Log Drains",
                error,
            )],
            description,
        );
    }
    let mut drains_by_id: BTreeMap<&str, &Drain> = BTreeMap::new();
    for drain in &inputs.drains {
        drains_by_id.insert(drain.id.as_str(), drain);
    }
    let total_drains = drains_by_id.len();
    let audit_drains: Vec<&Drain> = drains_by_id
        .into_values()
        .filter(|drain| drain.has_audit_log)
        .collect();
    let healthy_count = audit_drains
        .iter()
        .filter(|drain| drain_is_healthy_audit_log(drain))
        .count();
    let outcome = if healthy_count > 0 {
        ContractOutcome::Passed
    } else {
        ContractOutcome::Failed
    };
    let base = vec![ctx.observation(
        "summary",
        "Audit Log Drains",
        format!(
            "{healthy_count} of {} audit_log drain(s) enabled and not failing (out of {total_drains} total team drains).",
            audit_drains.len(),
        ),
        SOURCE,
    )];
    let mut failures = Failures::default();
    if healthy_count == 0 {
        for drain in &audit_drains {
            failures.add("drain", &drain.id, drain.name.as_deref());
        }
    }
    let items: Vec<Observation> = audit_drains
        .iter()
        .map(|drain| {
            let stats = drain
                .delivery_stats
                .as_ref()
                .and_then(|stats| stats.state.as_deref())
                .unwrap_or("unknown");
            let label = drain
                .name
                .as_deref()
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .unwrap_or("Audit Log Drain");
            ctx.observation(
                format!("drain-{}", drain.id),
                label,
                format!(
                    "Drain {} (delivery type {}): status {}, delivery health {stats}.",
                    drain.id,
                    drain.delivery_type.as_deref().unwrap_or("unknown"),
                    drain.status.as_deref().unwrap_or("unknown"),
                ),
                format!("{SOURCE}, drain {}", drain.id),
            )
        })
        .collect();
    let result = build_bounded(ctx, base, items, "drains", |observations| {
        CheckResult::new(
            ctx.collection(AUDIT_LOG_DRAIN, scope.clone(), Coverage::complete()),
            outcome,
            observations,
            description.clone(),
        )
    });
    failures.attach(ctx, result)
}

// ---------------------------------------------------------------------------
// 5. vercel-waf-enabled (unparameterized)
// ---------------------------------------------------------------------------

fn is_priority_project(project: &Project) -> bool {
    project.tier.as_deref().is_some_and(|tier| {
        let lower = tier.trim().to_ascii_lowercase();
        matches!(lower.as_str(), "priority" | "critical")
    })
}

fn format_enforcing_waf_summary(config: &FirewallConfig) -> String {
    let mut parts = Vec::new();
    if !config.enforcing_crs_groups.is_empty() {
        parts.push(format!(
            "OWASP CRS groups: {}",
            config.enforcing_crs_groups.join(", ")
        ));
    }
    if !config.enforcing_managed_rules.is_empty() {
        parts.push(format!(
            "managed rulesets: {}",
            config.enforcing_managed_rules.join(", ")
        ));
    }
    if config.enforcing_rule_count > 0 {
        parts.push(format!(
            "enforcing custom rules: {}",
            config.enforcing_rule_count
        ));
    }
    if config.enforcing_ip_count > 0 {
        parts.push(format!(
            "enforcing IP blocks: {}",
            config.enforcing_ip_count
        ));
    }
    if config.log_only_count > 0 {
        parts.push(format!("log-only: {}", config.log_only_count));
    }
    format!("WAF enabled and enforcing ({}).", parts.join("; "))
}

fn eval_waf_enabled(ctx: &EvalContext<'_>, inputs: &Inputs) -> CheckResult {
    let scope = vec![
        format!("team:{}", inputs.team_id),
        "projects".to_owned(),
        "firewall".to_owned(),
    ];
    let description = format!(
        "Active Vercel WAF enforcement across projects in Vercel team {}.",
        inputs.team_id
    );
    if let Some(error) = inputs.projects_error {
        return CheckResult::new(
            ctx.collection(
                WAF_ENABLED,
                scope,
                Coverage::interrupted(!inputs.projects.is_empty(), coverage_reason(error)),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.error_observation("evidence-gap-projects", PROJECT_READ, "projects", error)],
            description,
        );
    }
    let projects = dedup_projects(&inputs.projects);
    if projects.is_empty() {
        return CheckResult::new(
            ctx.collection(
                WAF_ENABLED,
                scope,
                Coverage::interrupted(false, CoverageReason::NotStated),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.observation(
                "no-projects",
                "Evidence gap",
                "No projects were returned for the Vercel team.",
                SOURCE,
            )],
            description,
        );
    }
    let by_project: BTreeMap<&str, &ProjectFirewallRead> = inputs
        .firewalls
        .iter()
        .map(|entry| (entry.project_id.as_str(), entry))
        .collect();
    let team_plan = inputs.team.as_ref().and_then(TeamInfo::plan_name);
    let mut gap_reasons: Vec<CoverageReason> = Vec::new();
    let mut enforcing_count: usize = 0;
    let mut failures = Failures::default();
    let mut failing_count: usize = 0;
    let mut gapped_count: usize = 0;
    let mut prioritized_items: Vec<(u8, Observation)> = Vec::new();
    let mut saw_permission_denied = false;
    let mut needed_team_error = false;

    for project in &projects {
        match by_project.get(project.id.as_str()) {
            Some(read) => {
                if let Some(error) = read.error {
                    gapped_count = gapped_count.saturating_add(1);
                    if error == SourceError::PermissionDenied {
                        saw_permission_denied = true;
                    }
                    gap_reasons.push(coverage_reason(error));
                    prioritized_items.push((
                        1,
                        ctx.error_observation(
                            format!("project-{}", project.id),
                            IP_BLOCKING_READ,
                            &format!("active firewall config for project {}", project.name),
                            error,
                        ),
                    ));
                } else if let Some(config) = &read.config {
                    match config.firewall_enabled {
                        Some(true) if config.has_enforcing() => {
                            enforcing_count = enforcing_count.saturating_add(1);
                            prioritized_items.push((
                                2,
                                ctx.observation(
                                    format!("project-{}", project.id),
                                    format!("Project {}", project.name),
                                    format_enforcing_waf_summary(config),
                                    format!("{SOURCE}, project {}", project.id),
                                ),
                            ));
                        }
                        Some(true) => {
                            let log_note = if config.log_only_count > 0 {
                                format!(
                                    " ({} rule(s)/ruleset(s) configured in log-only mode)",
                                    config.log_only_count
                                )
                            } else {
                                String::new()
                            };
                            let owasp_entitled = team_plan.as_deref() == Some("enterprise")
                                || (team_plan.as_deref() == Some("pro")
                                    && is_priority_project(project));
                            let non_owasp_entitled = team_plan.as_deref() == Some("hobby")
                                || (team_plan.as_deref() == Some("pro")
                                    && !is_priority_project(project));
                            if owasp_entitled {
                                failures.add("project", &project.id, Some(&project.name));
                                failing_count = failing_count.saturating_add(1);
                                prioritized_items.push((
                                    0,
                                    ctx.observation(
                                        format!("project-{}", project.id),
                                        format!("WAF not enforcing: {}", project.name),
                                        format!(
                                            "Active firewall configuration reports firewallEnabled=true with zero active enforcing WAF rules, IP blocks, managed rulesets, or OWASP Core Ruleset groups{log_note}."
                                        ),
                                        format!("{SOURCE}, project {}", project.id),
                                    ),
                                ));
                            } else if non_owasp_entitled {
                                gapped_count = gapped_count.saturating_add(1);
                                gap_reasons.push(CoverageReason::OutOfLicence);
                                prioritized_items.push((
                                    1,
                                    ctx.observation(
                                        format!("project-{}", project.id),
                                        format!("WAF out of licence: {}", project.name),
                                        format!(
                                            "Active firewall configuration reports firewallEnabled=true with no active enforcing custom rules, IP blocks, or managed rulesets{log_note} on plan {} (OWASP Core Ruleset requires Enterprise or a Pro Priority project).",
                                            plan_label(inputs.team.as_ref()),
                                        ),
                                        format!("{SOURCE}, project {}", project.id),
                                    ),
                                ));
                            } else {
                                gapped_count = gapped_count.saturating_add(1);
                                let reason = inputs
                                    .team_error
                                    .map_or(CoverageReason::NotStated, coverage_reason);
                                if inputs.team_error.is_some() {
                                    needed_team_error = true;
                                }
                                gap_reasons.push(reason);
                                let detail = if inputs.team_error.is_some() {
                                    format!(
                                        "Active firewall configuration reports firewallEnabled=true with no active enforcing WAF rules or rulesets{log_note}, and team metadata could not be read to confirm OWASP Core Ruleset entitlement."
                                    )
                                } else {
                                    format!(
                                        "Active firewall configuration reports firewallEnabled=true with no active enforcing WAF rules or rulesets{log_note}, and Vercel team plan is {}, so OWASP Core Ruleset entitlement cannot be confirmed.",
                                        plan_label(inputs.team.as_ref()),
                                    )
                                };
                                prioritized_items.push((
                                    1,
                                    ctx.observation(
                                        format!("project-{}", project.id),
                                        format!("WAF plan unknown: {}", project.name),
                                        detail,
                                        format!("{SOURCE}, project {}", project.id),
                                    ),
                                ));
                            }
                        }
                        Some(false) => {
                            failures.add("project", &project.id, Some(&project.name));
                            failing_count = failing_count.saturating_add(1);
                            prioritized_items.push((
                                0,
                                ctx.observation(
                                    format!("project-{}", project.id),
                                    format!("WAF disabled: {}", project.name),
                                    "Active firewall configuration reports firewallEnabled=false.",
                                    format!("{SOURCE}, project {}", project.id),
                                ),
                            ));
                        }
                        None => {
                            gapped_count = gapped_count.saturating_add(1);
                            gap_reasons.push(CoverageReason::NotStated);
                            prioritized_items.push((
                                1,
                                ctx.observation(
                                    format!("project-{}", project.id),
                                    format!("WAF state omitted: {}", project.name),
                                    "Active firewall configuration did not report firewallEnabled.",
                                    format!("{SOURCE}, project {}", project.id),
                                ),
                            ));
                        }
                    }
                } else {
                    gapped_count = gapped_count.saturating_add(1);
                    gap_reasons.push(CoverageReason::NotStated);
                    prioritized_items.push((
                        1,
                        ctx.observation(
                            format!("project-{}", project.id),
                            format!("WAF unread: {}", project.name),
                            "No active firewall configuration was returned for this project.",
                            format!("{SOURCE}, project {}", project.id),
                        ),
                    ));
                }
            }
            None => {
                gapped_count = gapped_count.saturating_add(1);
                gap_reasons.push(CoverageReason::SourceUnavailable);
                prioritized_items.push((
                    1,
                    ctx.observation(
                        format!("project-{}", project.id),
                        format!("WAF unread: {}", project.name),
                        "Active firewall configuration was not read for this project.",
                        format!("{SOURCE}, project {}", project.id),
                    ),
                ));
            }
        }
    }
    prioritized_items.sort_by_key(|(priority, _)| *priority);
    let items: Vec<Observation> = prioritized_items.into_iter().map(|(_, obs)| obs).collect();
    let observed_any = enforcing_count > 0 || failing_count > 0;
    let coverage = gap_reasons
        .into_iter()
        .fold(Coverage::complete(), |cov, reason| {
            cov.and(observed_any, reason)
        });
    let outcome = if failing_count > 0 {
        ContractOutcome::Failed
    } else if gapped_count > 0 || coverage.state() != CoverageState::Complete {
        ContractOutcome::InsufficientEvidence
    } else {
        ContractOutcome::Passed
    };
    let mut base = vec![ctx.observation(
        "summary",
        "Project WAF status",
        format!(
            "{enforcing_count} of {} projects have enforcing WAF rules; {failing_count} disabled or unenforced; {gapped_count} unread or out of licence.",
            projects.len(),
        ),
        SOURCE,
    )];
    if saw_permission_denied {
        base.push(ctx.observation(
            "permission-ip-blocking",
            "Permission missing",
            format!(
                "Vercel refused one or more active firewall reads (HTTP 403): missing permission {IP_BLOCKING_READ}."
            ),
            SOURCE,
        ));
    }
    if needed_team_error && let Some(error) = inputs.team_error {
        base.push(ctx.error_observation("evidence-gap-team", TEAM_READ, "team metadata", error));
    }
    let result = build_bounded(ctx, base, items, "projects", |observations| {
        CheckResult::new(
            ctx.collection(WAF_ENABLED, scope.clone(), coverage.clone()),
            outcome,
            observations,
            description.clone(),
        )
    });
    failures.attach(ctx, result)
}

fn eval_waf_enabled_v1(ctx: &EvalContext<'_>, inputs: &Inputs) -> CheckResult {
    let scope = vec![
        format!("team:{}", inputs.team_id),
        "projects".to_owned(),
        "firewall".to_owned(),
    ];
    let description = format!(
        "Active Vercel WAF state across projects in Vercel team {}.",
        inputs.team_id
    );
    if let Some(error) = inputs.projects_error {
        return CheckResult::new(
            ctx.collection(
                WAF_ENABLED_V1,
                scope,
                Coverage::interrupted(!inputs.projects.is_empty(), coverage_reason(error)),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.error_observation("evidence-gap-projects", PROJECT_READ, "projects", error)],
            description,
        );
    }
    let projects = dedup_projects(&inputs.projects);
    if projects.is_empty() {
        return CheckResult::new(
            ctx.collection(
                WAF_ENABLED_V1,
                scope,
                Coverage::interrupted(false, CoverageReason::NotStated),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.observation(
                "no-projects",
                "Evidence gap",
                "No projects were returned for the Vercel team.",
                SOURCE,
            )],
            description,
        );
    }
    let by_project: BTreeMap<&str, &ProjectFirewallRead> = inputs
        .firewalls
        .iter()
        .map(|entry| (entry.project_id.as_str(), entry))
        .collect();
    let mut gap_reasons: Vec<CoverageReason> = Vec::new();
    let mut enabled_count: usize = 0;
    let mut disabled_count: usize = 0;
    let mut unread_count: usize = 0;
    let mut prioritized_items: Vec<(u8, Observation)> = Vec::new();
    let mut saw_permission_denied = false;

    for project in &projects {
        match by_project.get(project.id.as_str()) {
            Some(read) => {
                if let Some(error) = read.error {
                    unread_count = unread_count.saturating_add(1);
                    if error == SourceError::PermissionDenied {
                        saw_permission_denied = true;
                    }
                    gap_reasons.push(coverage_reason(error));
                    prioritized_items.push((
                        1,
                        ctx.error_observation(
                            format!("project-{}", project.id),
                            IP_BLOCKING_READ,
                            &format!("active firewall config for project {}", project.name),
                            error,
                        ),
                    ));
                } else if let Some(config) = &read.config {
                    match config.firewall_enabled {
                        Some(true) => {
                            enabled_count = enabled_count.saturating_add(1);
                            prioritized_items.push((
                                2,
                                ctx.observation(
                                    format!("project-{}", project.id),
                                    format!("Project {}", project.name),
                                    format!(
                                        "WAF enabled (active rules: {}, IP blocks: {}).",
                                        config.rule_count, config.ip_count
                                    ),
                                    format!("{SOURCE}, project {}", project.id),
                                ),
                            ));
                        }
                        Some(false) => {
                            disabled_count = disabled_count.saturating_add(1);
                            prioritized_items.push((
                                0,
                                ctx.observation(
                                    format!("project-{}", project.id),
                                    format!("WAF disabled: {}", project.name),
                                    "Active firewall configuration reports firewallEnabled=false.",
                                    format!("{SOURCE}, project {}", project.id),
                                ),
                            ));
                        }
                        None => {
                            unread_count = unread_count.saturating_add(1);
                            gap_reasons.push(CoverageReason::NotStated);
                            prioritized_items.push((
                                1,
                                ctx.observation(
                                    format!("project-{}", project.id),
                                    format!("WAF state omitted: {}", project.name),
                                    "Active firewall configuration did not report firewallEnabled.",
                                    format!("{SOURCE}, project {}", project.id),
                                ),
                            ));
                        }
                    }
                } else {
                    unread_count = unread_count.saturating_add(1);
                    gap_reasons.push(CoverageReason::NotStated);
                    prioritized_items.push((
                        1,
                        ctx.observation(
                            format!("project-{}", project.id),
                            format!("WAF unread: {}", project.name),
                            "No active firewall configuration was returned for this project.",
                            format!("{SOURCE}, project {}", project.id),
                        ),
                    ));
                }
            }
            None => {
                unread_count = unread_count.saturating_add(1);
                gap_reasons.push(CoverageReason::SourceUnavailable);
                prioritized_items.push((
                    1,
                    ctx.observation(
                        format!("project-{}", project.id),
                        format!("WAF unread: {}", project.name),
                        "Active firewall configuration was not read for this project.",
                        format!("{SOURCE}, project {}", project.id),
                    ),
                ));
            }
        }
    }
    prioritized_items.sort_by_key(|(priority, _)| *priority);
    let items: Vec<Observation> = prioritized_items.into_iter().map(|(_, obs)| obs).collect();
    let observed_any = enabled_count > 0 || disabled_count > 0;
    let coverage = gap_reasons
        .into_iter()
        .fold(Coverage::complete(), |cov, reason| {
            cov.and(observed_any, reason)
        });
    let outcome = if disabled_count > 0 {
        ContractOutcome::Failed
    } else if unread_count > 0 || coverage.state() != CoverageState::Complete {
        ContractOutcome::InsufficientEvidence
    } else {
        ContractOutcome::Passed
    };
    let mut base = vec![ctx.observation(
        "summary",
        "Project WAF status",
        format!(
            "{enabled_count} of {} projects have WAF enabled; {disabled_count} disabled; {unread_count} unread.",
            projects.len(),
        ),
        SOURCE,
    )];
    if saw_permission_denied {
        base.push(ctx.observation(
            "permission-ip-blocking",
            "Permission missing",
            format!(
                "Vercel refused one or more active firewall reads (HTTP 403): missing permission {IP_BLOCKING_READ}."
            ),
            SOURCE,
        ));
    }
    build_bounded(ctx, base, items, "projects", |observations| {
        CheckResult::new(
            ctx.collection(WAF_ENABLED_V1, scope.clone(), coverage.clone()),
            outcome,
            observations,
            description.clone(),
        )
    })
}

// ---------------------------------------------------------------------------
// 6. vercel-preview-deployment-protection (parameterized + judged)
// ---------------------------------------------------------------------------

const PREVIEW_COVERING_TYPES: [&str; 4] = [
    "all",
    "all_except_custom_domains",
    "prod_deployment_urls_and_all_previews",
    "preview",
];

fn covers_preview(deployment_type: Option<&str>) -> bool {
    deployment_type.is_some_and(|value| {
        let lower = value.trim().to_ascii_lowercase();
        PREVIEW_COVERING_TYPES.contains(&lower.as_str())
    })
}

fn project_protects_previews(project: &Project) -> bool {
    covers_preview(project.sso_protection_type.as_deref())
        || covers_preview(project.password_protection_type.as_deref())
        || covers_preview(project.passport_protection_type.as_deref())
        || covers_preview(project.trusted_ips_protection_type.as_deref())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProjectRef {
    id: String,
    name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PreviewProtectionInputs {
    readable: bool,
    total_projects: usize,
    unprotected: Vec<ProjectRef>,
}

impl PreviewProtectionInputs {
    fn consistent(&self) -> bool {
        if !self.readable {
            self.total_projects == 0 && self.unprotected.is_empty()
        } else {
            self.unprotected.len() <= self.total_projects
                && self
                    .unprotected
                    .iter()
                    .all(|project| !project.id.is_empty() && !project.name.is_empty())
        }
    }

    fn is_exempt(exempt: &[String], project: &ProjectRef) -> bool {
        exempt.iter().any(|name| {
            name.eq_ignore_ascii_case(&project.id) || name.eq_ignore_ascii_case(&project.name)
        })
    }

    fn outcome(&self, settings: &Settings) -> ContractOutcome {
        if !self.readable || self.total_projects == 0 {
            return ContractOutcome::InsufficientEvidence;
        }
        if self.unprotected.is_empty() {
            return ContractOutcome::Passed;
        }
        let Some(exempt) = settings.names(PUBLIC_PREVIEW_PROJECTS.key) else {
            return ContractOutcome::InsufficientEvidence;
        };
        if self
            .unprotected
            .iter()
            .all(|project| Self::is_exempt(&exempt, project))
        {
            ContractOutcome::Passed
        } else {
            ContractOutcome::Failed
        }
    }
}

fn judge_preview_protection(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(&PREVIEW_PARAMS) {
        return None;
    }
    let inputs = serde_json::from_value::<PreviewProtectionInputs>(judged.judged.clone())
        .ok()
        .filter(PreviewProtectionInputs::consistent)?;
    Some(inputs.outcome(&judged.settings))
}

fn eval_preview_deployment_protection(
    ctx: &EvalContext<'_>,
    inputs: &Inputs,
    settings: &Settings,
) -> CheckResult {
    let scope = vec![
        format!("team:{}", inputs.team_id),
        "projects".to_owned(),
        "deployment-protection".to_owned(),
    ];
    let description = format!(
        "Preview Deployment Protection across projects in Vercel team {}.",
        inputs.team_id
    );
    if let Some(error) = inputs.projects_error {
        return CheckResult::new(
            ctx.collection(
                PREVIEW_DEPLOYMENT_PROTECTION,
                scope,
                Coverage::interrupted(!inputs.projects.is_empty(), coverage_reason(error)),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.error_observation("evidence-gap-projects", PROJECT_READ, "projects", error)],
            description,
        )
        .with_judged(serde_json::to_value(PreviewProtectionInputs::default()).unwrap_or_default())
        .with_settings(settings.clone());
    }
    let projects = dedup_projects(&inputs.projects);
    if projects.is_empty() {
        return CheckResult::new(
            ctx.collection(
                PREVIEW_DEPLOYMENT_PROTECTION,
                scope,
                Coverage::interrupted(false, CoverageReason::NotStated),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.observation(
                "no-projects",
                "Evidence gap",
                "No projects were returned for the Vercel team.",
                SOURCE,
            )],
            description,
        )
        .with_judged(serde_json::to_value(PreviewProtectionInputs::default()).unwrap_or_default())
        .with_settings(settings.clone());
    }
    let unprotected_refs: Vec<ProjectRef> = projects
        .iter()
        .filter(|project| !project_protects_previews(project))
        .map(|project| ProjectRef {
            id: project.id.clone(),
            name: project.name.clone(),
        })
        .collect();
    let judged = PreviewProtectionInputs {
        readable: true,
        total_projects: projects.len(),
        unprotected: unprotected_refs,
    };
    let outcome = judged.outcome(settings);
    let exempt = settings.names(PUBLIC_PREVIEW_PROJECTS.key);
    let mut failures = Failures::default();
    let protected_count = projects.len().saturating_sub(judged.unprotected.len());
    let mut base = vec![ctx.observation(
        "summary",
        "Preview Deployment Protection",
        format!(
            "{protected_count} of {} projects protect preview deployments; {} unprotected.",
            projects.len(),
            judged.unprotected.len(),
        ),
        SOURCE,
    )];
    let mut coverage = Coverage::complete();
    if !judged.unprotected.is_empty() && exempt.is_none() {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
        base.push(ctx.observation(
            "parameter-unset",
            "Setting not set",
            format!(
                "{} is not set, and {} project(s) leave preview deployments unprotected. Set it on this test's Settings page, or confirm none.",
                PUBLIC_PREVIEW_PROJECTS.label,
                judged.unprotected.len(),
            ),
            "Open Compliance test settings",
        ));
    }
    let mut prioritized_items: Vec<(u8, Observation)> = projects
        .iter()
        .map(|project| {
            let protected = project_protects_previews(project);
            let pref = ProjectRef {
                id: project.id.clone(),
                name: project.name.clone(),
            };
            let is_exempt = exempt
                .as_deref()
                .is_some_and(|names| PreviewProtectionInputs::is_exempt(names, &pref));
            let (priority, label, detail) = if protected {
                (
                    2,
                    format!("Protected: {}", project.name),
                    format!(
                        "Preview deployments protected (sso={:?}, password={:?}, passport={:?}, trustedIps={:?}).",
                        project.sso_protection_type,
                        project.password_protection_type,
                        project.passport_protection_type,
                        project.trusted_ips_protection_type,
                    ),
                )
            } else if is_exempt {
                (
                    1,
                    format!("Exempt public preview: {}", project.name),
                    "Preview deployments unprotected; project is listed in Public preview projects."
                        .to_owned(),
                )
            } else {
                failures.add("project", &project.id, Some(&project.name));
                (
                    0,
                    format!("Unprotected preview: {}", project.name),
                    "Preview deployments are not protected by Vercel Authentication, Password Protection, Passport or Trusted IPs."
                        .to_owned(),
                )
            };
            (
                priority,
                ctx.observation(
                    format!("project-{}", project.id),
                    label,
                    detail,
                    format!("{SOURCE}, project {}", project.id),
                ),
            )
        })
        .collect();
    prioritized_items.sort_by_key(|(priority, _)| *priority);
    let items: Vec<Observation> = prioritized_items.into_iter().map(|(_, obs)| obs).collect();
    let judged_json = serde_json::to_value(&judged).unwrap_or_default();
    let result = build_bounded(ctx, base, items, "projects", |observations| {
        CheckResult::new(
            ctx.collection(
                PREVIEW_DEPLOYMENT_PROTECTION,
                scope.clone(),
                coverage.clone(),
            ),
            outcome,
            observations,
            description.clone(),
        )
        .with_blocking_settings([PUBLIC_PREVIEW_PROJECTS.key])
        .with_judged(judged_json.clone())
        .with_settings(settings.clone())
    });
    failures.attach(ctx, result)
}

// ---------------------------------------------------------------------------
// 7. vercel-git-fork-protection (unparameterized)
// ---------------------------------------------------------------------------

fn eval_git_fork_protection(ctx: &EvalContext<'_>, inputs: &Inputs) -> CheckResult {
    let scope = vec![
        format!("team:{}", inputs.team_id),
        "projects".to_owned(),
        "git-fork-protection".to_owned(),
    ];
    let description = format!(
        "Git Fork Protection across Git-connected projects in Vercel team {}.",
        inputs.team_id
    );
    if let Some(error) = inputs.projects_error {
        return CheckResult::new(
            ctx.collection(
                GIT_FORK_PROTECTION,
                scope,
                Coverage::interrupted(!inputs.projects.is_empty(), coverage_reason(error)),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![ctx.error_observation("evidence-gap-projects", PROJECT_READ, "projects", error)],
            description,
        );
    }
    let projects = dedup_projects(&inputs.projects);
    let git_projects: Vec<&Project> = projects
        .iter()
        .copied()
        .filter(|project| project.git_repo.is_some())
        .collect();
    if git_projects.is_empty() {
        return CheckResult::new(
            ctx.collection(GIT_FORK_PROTECTION, scope, Coverage::complete()),
            ContractOutcome::NotApplicable,
            vec![ctx.observation(
                "no-git-projects",
                "Nothing to check",
                format!(
                    "None of the {} Vercel projects have a connected Git repository.",
                    projects.len()
                ),
                SOURCE,
            )],
            description,
        );
    }
    let mut protected_count: usize = 0;
    let mut failures = Failures::default();
    let mut disabled_count: usize = 0;
    let mut omitted_count: usize = 0;
    let mut prioritized_items: Vec<(u8, Observation)> = Vec::new();
    for project in &git_projects {
        let repo = project.git_repo.as_deref().unwrap_or("unknown");
        match project.git_fork_protection {
            Some(true) => {
                protected_count = protected_count.saturating_add(1);
                prioritized_items.push((
                    2,
                    ctx.observation(
                        format!("project-{}", project.id),
                        format!("Protected: {}", project.name),
                        format!("Git repository {repo} has gitForkProtection enabled."),
                        format!("{SOURCE}, project {}", project.id),
                    ),
                ));
            }
            Some(false) => {
                failures.add("project", &project.id, Some(&project.name));
                disabled_count = disabled_count.saturating_add(1);
                prioritized_items.push((
                    0,
                    ctx.observation(
                        format!("project-{}", project.id),
                        format!("Unprotected fork deploys: {}", project.name),
                        format!("Git repository {repo} has gitForkProtection disabled."),
                        format!("{SOURCE}, project {}", project.id),
                    ),
                ));
            }
            None => {
                omitted_count = omitted_count.saturating_add(1);
                prioritized_items.push((
                    1,
                    ctx.observation(
                        format!("project-{}", project.id),
                        format!("Omitted: {}", project.name),
                        format!(
                            "Git repository {repo} omitted gitForkProtection in GET /v10/projects."
                        ),
                        format!("{SOURCE}, project {}", project.id),
                    ),
                ));
            }
        }
    }
    prioritized_items.sort_by_key(|(priority, _)| *priority);
    let items: Vec<Observation> = prioritized_items.into_iter().map(|(_, obs)| obs).collect();
    let (coverage, outcome) = if disabled_count > 0 {
        (
            if omitted_count > 0 {
                Coverage::complete().and(true, CoverageReason::NotStated)
            } else {
                Coverage::complete()
            },
            ContractOutcome::Failed,
        )
    } else if omitted_count > 0 {
        (
            Coverage::complete().and(protected_count > 0, CoverageReason::NotStated),
            ContractOutcome::InsufficientEvidence,
        )
    } else {
        (Coverage::complete(), ContractOutcome::Passed)
    };
    let base = vec![ctx.observation(
        "summary",
        "Git Fork Protection",
        format!(
            "{protected_count} of {} Git-connected projects have Git Fork Protection enabled; {disabled_count} disabled; {omitted_count} omitted ({} non-Git projects skipped).",
            git_projects.len(),
            projects.len().saturating_sub(git_projects.len()),
        ),
        SOURCE,
    )];
    let result = build_bounded(ctx, base, items, "projects", |observations| {
        CheckResult::new(
            ctx.collection(GIT_FORK_PROTECTION, scope.clone(), coverage.clone()),
            outcome,
            observations,
            description.clone(),
        )
    });
    failures.attach(ctx, result)
}

// ---------------------------------------------------------------------------
// 8. vercel-tls-certificates-valid (parameterized + judged)
// ---------------------------------------------------------------------------

fn cert_covers_domain(cn: &str, domain: &str) -> bool {
    let cn = cn.trim().trim_end_matches('.').to_ascii_lowercase();
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if cn.is_empty() || domain.is_empty() {
        return false;
    }
    if cn == domain {
        return true;
    }
    if let Some(suffix) = cn.strip_prefix("*.")
        && let Some(prefix) = domain
            .strip_suffix(suffix)
            .and_then(|p| p.strip_suffix('.'))
    {
        return !prefix.is_empty() && !prefix.contains('.');
    }
    false
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TlsCertInputs {
    readable: bool,
    checked_count: usize,
    missing_domains: usize,
    earliest_expiry: Option<DateTime<Utc>>,
}

impl TlsCertInputs {
    fn consistent(&self) -> bool {
        if !self.readable {
            return self.checked_count == 0
                && self.missing_domains == 0
                && self.earliest_expiry.is_none();
        }
        self.missing_domains <= self.checked_count
            && (self.checked_count > self.missing_domains) == self.earliest_expiry.is_some()
    }

    fn outcome(&self, settings: &Settings, now: DateTime<Utc>) -> Option<ContractOutcome> {
        if !self.readable || self.checked_count == 0 {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if self.missing_domains > 0 {
            return Some(ContractOutcome::Failed);
        }
        let min_days = settings.days(MIN_CERT_DAYS_REMAINING.key);
        let threshold = match min_days {
            Some(days) => now + Duration::try_days(i64::from(days))?,
            None => now,
        };
        if self
            .earliest_expiry
            .is_some_and(|expiry| expiry <= threshold)
        {
            Some(ContractOutcome::Failed)
        } else {
            Some(ContractOutcome::Passed)
        }
    }
}

fn judge_tls_certs(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(&TLS_CERT_PARAMS) {
        return None;
    }
    let inputs = serde_json::from_value::<TlsCertInputs>(judged.judged.clone())
        .ok()
        .filter(TlsCertInputs::consistent)?;
    inputs.outcome(&judged.settings, judged.finished_at)
}

fn eval_tls_certificates_valid(
    ctx: &EvalContext<'_>,
    inputs: &Inputs,
    settings: &Settings,
) -> CheckResult {
    let scope = vec![
        format!("team:{}", inputs.team_id),
        "certs".to_owned(),
        "project-domains".to_owned(),
    ];
    let description = format!(
        "TLS certificate validity for Vercel team {}.",
        inputs.team_id
    );
    let mut gap_reasons: Vec<CoverageReason> = Vec::new();
    let mut base_gaps = Vec::new();
    let mut project_gaps = Vec::new();
    let mut saw_domain_denied = false;
    if let Some(error) = inputs.certs_error {
        gap_reasons.push(coverage_reason(error));
        base_gaps.push(ctx.error_observation(
            "evidence-gap-certs",
            DOMAIN_CERT_READ,
            "TLS certificates",
            error,
        ));
    }
    if let Some(error) = inputs.projects_error {
        gap_reasons.push(coverage_reason(error));
        base_gaps.push(ctx.error_observation(
            "evidence-gap-projects",
            PROJECT_READ,
            "projects",
            error,
        ));
    }
    let projects = dedup_projects(&inputs.projects);
    let domains_by_project: BTreeMap<&str, &ProjectDomainsRead> = inputs
        .project_domains
        .iter()
        .map(|entry| (entry.project_id.as_str(), entry))
        .collect();
    for project in &projects {
        match domains_by_project.get(project.id.as_str()) {
            Some(read) => {
                if let Some(error) = read.error {
                    if error == SourceError::PermissionDenied {
                        saw_domain_denied = true;
                    }
                    gap_reasons.push(coverage_reason(error));
                    project_gaps.push(ctx.error_observation(
                        format!("evidence-gap-domains-{}", project.id),
                        PROJECT_DOMAIN_READ,
                        &format!("domains for project {}", project.name),
                        error,
                    ));
                }
            }
            None if inputs.projects_error.is_none() => {
                gap_reasons.push(CoverageReason::SourceUnavailable);
                project_gaps.push(ctx.observation(
                    format!("evidence-gap-domains-{}", project.id),
                    "Evidence gap",
                    format!("Domains were not read for project {}.", project.name),
                    SOURCE,
                ));
            }
            None => {}
        }
    }
    let observed_any = (inputs.certs_error.is_none() && inputs.team.is_some())
        || !inputs.certs.is_empty()
        || !inputs.projects.is_empty()
        || inputs
            .project_domains
            .iter()
            .any(|read| read.error.is_none() || !read.domains.is_empty());
    let coverage = gap_reasons
        .into_iter()
        .fold(Coverage::complete(), |cov, reason| {
            cov.and(observed_any, reason)
        });
    if coverage.state() != CoverageState::Complete {
        if saw_domain_denied {
            base_gaps.push(ctx.observation(
                "permission-project-domains",
                "Permission missing",
                format!(
                    "Vercel refused one or more project domain reads (HTTP 403): missing permission {PROJECT_DOMAIN_READ}."
                ),
                SOURCE,
            ));
        }
        let judged_json = serde_json::to_value(TlsCertInputs::default()).unwrap_or_default();
        return build_bounded(
            ctx,
            base_gaps,
            project_gaps,
            "project domain gaps",
            |observations| {
                CheckResult::new(
                    ctx.collection(TLS_CERTIFICATES_VALID, scope.clone(), coverage.clone()),
                    ContractOutcome::InsufficientEvidence,
                    observations,
                    description.clone(),
                )
                .with_judged(judged_json.clone())
                .with_settings(settings.clone())
            },
        );
    }

    let certs = dedup_certs(&inputs.certs);
    let mut custom_domains: BTreeSet<String> = BTreeSet::new();
    for read in domains_by_project.values() {
        for domain in &read.domains {
            let lower = domain
                .name
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if domain.verified && !lower.is_empty() && !lower.ends_with(".vercel.app") {
                custom_domains.insert(lower);
            }
        }
    }
    // Latest expiration observed per distinct CN across team certs.
    let mut latest_by_cn: BTreeMap<String, &Certificate> = BTreeMap::new();
    for cert in &certs {
        for cn in &cert.cns {
            let normalized = cn.trim().trim_end_matches('.').to_ascii_lowercase();
            if normalized.is_empty() {
                continue;
            }
            match latest_by_cn.get(&normalized) {
                Some(existing) if existing.expires_at >= cert.expires_at => {}
                _ => {
                    latest_by_cn.insert(normalized, cert);
                }
            }
        }
    }

    let now = ctx.finished_at;
    let min_days = settings.days(MIN_CERT_DAYS_REMAINING.key);
    let threshold = min_days
        .and_then(|days| Duration::try_days(i64::from(days)))
        .map_or(now, |window| now + window);

    let mut checked_count: usize = 0;
    let mut missing_domains: usize = 0;
    let mut earliest_expiry: Option<DateTime<Utc>> = None;
    let mut prioritized_items: Vec<(u8, Observation)> = Vec::new();
    let mut failures = Failures::default();
    let mut expiring_or_expired: usize = 0;

    for domain in &custom_domains {
        checked_count = checked_count.saturating_add(1);
        let covering = certs
            .iter()
            .copied()
            .filter(|cert| cert.cns.iter().any(|cn| cert_covers_domain(cn, domain)))
            .max_by_key(|cert| cert.expires_at);
        match covering {
            None => {
                failures.add("domain", domain, None);
                missing_domains = missing_domains.saturating_add(1);
                prioritized_items.push((
                    0,
                    ctx.observation(
                        format!("domain-{domain}"),
                        format!("Missing certificate: {domain}"),
                        format!("Verified custom domain {domain} has no covering TLS certificate."),
                        SOURCE,
                    ),
                ));
            }
            Some(cert) => {
                earliest_expiry =
                    Some(earliest_expiry.map_or(cert.expires_at, |min| min.min(cert.expires_at)));
                let days_left = (cert.expires_at - now).num_days();
                let ok = cert.expires_at > threshold;
                if !ok {
                    failures.add("certificate", &cert.id, Some(domain));
                    expiring_or_expired = expiring_or_expired.saturating_add(1);
                }
                let (priority, label) = if cert.expires_at <= now {
                    (0, format!("Expired certificate: {domain}"))
                } else if !ok {
                    (0, format!("Expiring certificate: {domain}"))
                } else {
                    (2, format!("Valid certificate: {domain}"))
                };
                prioritized_items.push((
                    priority,
                    ctx.observation(
                        format!("domain-{domain}"),
                        label,
                        format!(
                            "Covered by cert {} (expires {}, {days_left} days remaining, autoRenew={:?}).",
                            cert.id,
                            cert.expires_at.format("%-d %b %Y, %H:%M UTC"),
                            cert.auto_renew,
                        ),
                        format!("{SOURCE}, cert {}", cert.id),
                    ),
                ));
            }
        }
    }

    // Also evaluate any active team certificates whose CNs are not already covered by custom domains.
    for (cn, cert) in &latest_by_cn {
        if custom_domains
            .iter()
            .any(|domain| cert_covers_domain(cn, domain))
        {
            continue;
        }
        checked_count = checked_count.saturating_add(1);
        earliest_expiry =
            Some(earliest_expiry.map_or(cert.expires_at, |min| min.min(cert.expires_at)));
        let days_left = (cert.expires_at - now).num_days();
        let ok = cert.expires_at > threshold;
        if !ok {
            failures.add("certificate", &cert.id, Some(cn));
            expiring_or_expired = expiring_or_expired.saturating_add(1);
        }
        let (priority, label) = if cert.expires_at <= now {
            (0, format!("Expired certificate: {cn}"))
        } else if !ok {
            (0, format!("Expiring certificate: {cn}"))
        } else {
            (2, format!("Valid certificate: {cn}"))
        };
        prioritized_items.push((
            priority,
            ctx.observation(
                format!("cert-{cn}"),
                label,
                format!(
                    "Active cert {} for {cn} (expires {}, {days_left} days remaining, autoRenew={:?}).",
                    cert.id,
                    cert.expires_at.format("%-d %b %Y, %H:%M UTC"),
                    cert.auto_renew,
                ),
                format!("{SOURCE}, cert {}", cert.id),
            ),
        ));
    }
    prioritized_items.sort_by_key(|(priority, _)| *priority);
    let items: Vec<Observation> = prioritized_items.into_iter().map(|(_, obs)| obs).collect();

    let judged = TlsCertInputs {
        readable: true,
        checked_count,
        missing_domains,
        earliest_expiry,
    };
    let outcome = judged
        .outcome(settings, now)
        .unwrap_or(ContractOutcome::InsufficientEvidence);
    let base = vec![ctx.observation(
        "summary",
        "TLS certificates",
        if checked_count == 0 {
            "No verified custom domains or active TLS certificates were found on the team."
                .to_owned()
        } else {
            format!(
                "Checked {checked_count} custom domains/certificates: {missing_domains} missing certificates, {expiring_or_expired} expired or within validity threshold."
            )
        },
        SOURCE,
    )];
    let judged_json = serde_json::to_value(&judged).unwrap_or_default();
    let result = build_bounded(
        ctx,
        base,
        items,
        "domains and certificates",
        |observations| {
            CheckResult::new(
                ctx.collection(TLS_CERTIFICATES_VALID, scope.clone(), Coverage::complete()),
                outcome,
                observations,
                description.clone(),
            )
            .with_judged(judged_json.clone())
            .with_settings(settings.clone())
        },
    );
    failures.attach(ctx, result)
}

// ---------------------------------------------------------------------------
// 9. vercel-env-no-readable-secrets (parameterized + judged)
// ---------------------------------------------------------------------------

/// Browser-exposed public framework prefixes that Vercel explicitly instructs teams to store as
/// readable `Config` variables rather than write-only `Secret` variables:
/// - https://vercel.com/docs/environment-variables/sensitive-environment-variables
///   ("Config values remain readable after saving for members with access. Use them for
///   non-sensitive configuration such as public prefixes and other values you may need to review
///   later.")
/// - https://vercel.com/docs/environment-variables/framework-environment-variables
///   (documents `NEXT_PUBLIC_` for Next.js, `VITE_` for Vite, and `PUBLIC_` for Astro/SvelteKit).
const PUBLIC_BROWSER_PREFIXES: [&str; 3] = ["NEXT_PUBLIC_", "VITE_", "PUBLIC_"];

fn has_public_browser_prefix(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    PUBLIC_BROWSER_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
}

const SENSITIVE_KEY_SUBSTRINGS: [&str; 19] = [
    "API_KEY",
    "API_SECRET",
    "AUTH_TOKEN",
    "AUTH_SECRET",
    "DB_PASSWORD",
    "DATABASE_URL",
    "PRIVATE_KEY",
    "CLIENT_SECRET",
    "ACCESS_KEY",
    "SIGNING_KEY",
    "ENCRYPTION_KEY",
    "WEBHOOK_SECRET",
    "JWT_SECRET",
    "SESSION_SECRET",
    "SECRET_KEY",
    "MASTER_KEY",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
];

fn is_sensitive_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    if upper.is_empty() || has_public_browser_prefix(&upper) {
        return false;
    }
    if upper == "SECRET" || upper == "TOKEN" {
        return true;
    }
    if upper.ends_with("_SECRET") || upper.ends_with("_TOKEN") {
        return true;
    }
    SENSITIVE_KEY_SUBSTRINGS
        .iter()
        .any(|needle| upper.contains(needle))
}

fn is_system_env(env: &EnvVarMetadata) -> bool {
    env.system
        || env
            .env_type
            .as_deref()
            .is_some_and(|t| t.trim().eq_ignore_ascii_case("system"))
}

fn is_write_only_secret(env: &EnvVarMetadata, is_shared: bool) -> bool {
    if let Some(visibility) = env.visibility.as_deref() {
        return visibility.trim().eq_ignore_ascii_case("secret");
    }
    match env.env_type.as_deref().map(str::trim) {
        Some(t) if t.eq_ignore_ascii_case("sensitive") || t.eq_ignore_ascii_case("secret") => true,
        None | Some("") if is_shared => true,
        _ => false,
    }
}

fn readable_secret_reason(env: &EnvVarMetadata, is_shared: bool) -> Option<&'static str> {
    if is_system_env(env) {
        return None;
    }
    if env
        .security_issues
        .iter()
        .any(|issue| issue.trim().eq_ignore_ascii_case("readable-secret"))
    {
        return Some("Vercel flagged securityIssues: readable-secret");
    }
    let is_plain = env
        .env_type
        .as_deref()
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("plain"));
    let is_config = env
        .visibility
        .as_deref()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("config"));
    if is_sensitive_key(&env.key) {
        if is_plain {
            return Some("sensitive-named key stored with plaintext type 'plain'");
        }
        if !is_write_only_secret(env, is_shared) {
            return Some("sensitive-named key is readable instead of write-only sensitive/secret");
        }
        return None;
    }
    if is_plain {
        if is_config || has_public_browser_prefix(&env.key) {
            return None;
        }
        return Some("stored with plaintext type 'plain' without Config visibility");
    }
    None
}

fn readable_secret_reason_v1(env: &EnvVarMetadata, is_shared: bool) -> Option<&'static str> {
    if is_system_env(env) {
        return None;
    }
    if env
        .security_issues
        .iter()
        .any(|issue| issue.eq_ignore_ascii_case("readable-secret"))
    {
        return Some("Vercel flagged securityIssues: readable-secret");
    }
    if env
        .env_type
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("plain"))
    {
        return Some("stored with plaintext type 'plain'");
    }
    if is_sensitive_key(&env.key) && !is_write_only_secret(env, is_shared) {
        return Some("sensitive-named key is readable instead of write-only sensitive/secret");
    }
    None
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum EnvDedupKey<'a> {
    ById(&'a str),
    WithoutId(
        &'a str,
        &'a [String],
        Option<&'a str>,
        Option<&'a str>,
        bool,
        &'a [String],
    ),
}

/// Deduplicates environment variable metadata by `id` when present while preserving distinct
/// id-less entries (permitted by https://openapi.vercel.sh/ `GET /v10/projects/{idOrName}/env`).
fn dedup_envs(envs: &[EnvVarMetadata]) -> Vec<&EnvVarMetadata> {
    let mut by_key: BTreeMap<EnvDedupKey<'_>, &EnvVarMetadata> = BTreeMap::new();
    for env in envs {
        let dedup_key = match env.id.as_deref().filter(|id| !id.is_empty()) {
            Some(id) => EnvDedupKey::ById(id),
            None => EnvDedupKey::WithoutId(
                env.key.as_str(),
                env.targets.as_slice(),
                env.env_type.as_deref(),
                env.visibility.as_deref(),
                env.system,
                env.security_issues.as_slice(),
            ),
        };
        by_key.insert(dedup_key, env);
    }
    by_key.into_values().collect()
}

fn sanitize_obs_segment(value: &str) -> String {
    let cleaned: String = value
        .trim()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "unnamed".to_owned()
    } else {
        cleaned
    }
}

fn unique_env_obs_key(prefix: &str, env: &EnvVarMetadata, used: &mut BTreeSet<String>) -> String {
    if let Some(id) = env.id.as_deref().filter(|id| !id.is_empty()) {
        let candidate = format!("{prefix}-{id}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    let key_segment = sanitize_obs_segment(&env.key);
    let mut index = 0usize;
    loop {
        let candidate = format!("{prefix}-no-id-{index}-{key_segment}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        index = index.saturating_add(1);
    }
}

fn env_source_ref(scope: &str, env: &EnvVarMetadata) -> String {
    match env.id.as_deref().filter(|id| !id.is_empty()) {
        Some(id) => format!("{SOURCE}, {scope} env {id}"),
        None => format!("{SOURCE}, {scope} env key {}", env.key),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EnvKeyRef {
    scope_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope_name: Option<String>,
    key: String,
}

impl EnvKeyRef {
    fn for_project(project_read: &ProjectEnvRead, env_key: &str) -> Self {
        let scope_id = {
            let trimmed = project_read.project_id.trim();
            if trimmed.is_empty() {
                "unknown-project".to_owned()
            } else {
                trimmed.to_owned()
            }
        };
        let trimmed_name = project_read.project_name.trim();
        let scope_name = (!trimmed_name.is_empty()).then(|| trimmed_name.to_owned());
        let trimmed_key = env_key.trim();
        let key = if trimmed_key.is_empty() {
            "unnamed".to_owned()
        } else {
            trimmed_key.to_owned()
        };
        Self {
            scope_id,
            scope_name,
            key,
        }
    }

    fn for_shared(env_key: &str) -> Self {
        let trimmed_key = env_key.trim();
        let key = if trimmed_key.is_empty() {
            "unnamed".to_owned()
        } else {
            trimmed_key.to_owned()
        };
        Self {
            scope_id: "shared".to_owned(),
            scope_name: None,
            key,
        }
    }

    fn is_exempt(&self, exempt: &[String]) -> bool {
        exempt.iter().any(|entry| {
            let trimmed = entry.trim();
            if let Some((scope, key)) = trimmed.split_once(':') {
                key.eq_ignore_ascii_case(&self.key)
                    && (scope.eq_ignore_ascii_case(&self.scope_id)
                        || self
                            .scope_name
                            .as_deref()
                            .is_some_and(|name| scope.eq_ignore_ascii_case(name)))
            } else {
                trimmed.eq_ignore_ascii_case(&self.key)
            }
        })
    }
}

fn env_candidates_consistent(candidates: &[EnvKeyRef]) -> bool {
    let mut previous: Option<&EnvKeyRef> = None;
    for candidate in candidates {
        if candidate.scope_id.is_empty()
            || candidate.key.is_empty()
            || candidate.scope_name.as_deref().is_some_and(str::is_empty)
        {
            return false;
        }
        if previous.is_some_and(|prev| prev >= candidate) {
            return false;
        }
        previous = Some(candidate);
    }
    true
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EnvReadableInputs {
    complete: bool,
    candidates: Vec<EnvKeyRef>,
}

impl EnvReadableInputs {
    fn consistent(&self) -> bool {
        env_candidates_consistent(&self.candidates)
    }

    fn outcome(&self, settings: &Settings) -> ContractOutcome {
        let exempt = settings.names(EXEMPT_ENV_KEYS.key).unwrap_or_default();
        let has_unexempt = self
            .candidates
            .iter()
            .any(|candidate| !candidate.is_exempt(&exempt));
        if has_unexempt {
            ContractOutcome::Failed
        } else if !self.complete {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        }
    }
}

fn judge_env_readable(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(&ENV_READABLE_PARAMS) {
        return None;
    }
    let inputs = serde_json::from_value::<EnvReadableInputs>(judged.judged.clone())
        .ok()
        .filter(EnvReadableInputs::consistent)?;
    Some(inputs.outcome(&judged.settings))
}

fn collect_env_gaps(
    ctx: &EvalContext<'_>,
    inputs: &Inputs,
    include_team: bool,
) -> (Coverage, Vec<Observation>, Vec<Observation>) {
    let mut gap_reasons: Vec<CoverageReason> = Vec::new();
    let mut base_gaps = Vec::new();
    let mut item_gaps = Vec::new();
    let mut saw_project_env_denied = false;
    let mut hidden_total: u64 = 0;

    let mut observed_any = !inputs.shared_envs.is_empty()
        || (inputs.shared_envs_error.is_none() && inputs.team.is_some())
        || inputs
            .project_envs
            .iter()
            .any(|p| p.error.is_none() || !p.envs.is_empty());

    if include_team {
        if let Some(error) = inputs.team_error {
            gap_reasons.push(coverage_reason(error));
            base_gaps.push(ctx.error_observation(
                "evidence-gap-team",
                TEAM_READ,
                "team metadata",
                error,
            ));
        } else if inputs.team.is_none() {
            gap_reasons.push(CoverageReason::SourceUnavailable);
            base_gaps.push(ctx.observation(
                "evidence-gap-team",
                "Evidence gap",
                "Vercel team metadata was not returned.",
                SOURCE,
            ));
        } else {
            observed_any = true;
        }
    }

    if let Some(error) = inputs.projects_error {
        gap_reasons.push(coverage_reason(error));
        base_gaps.push(ctx.error_observation(
            "evidence-gap-projects",
            PROJECT_READ,
            "projects",
            error,
        ));
    }

    let projects = dedup_projects(&inputs.projects);
    let env_by_project: BTreeMap<&str, &ProjectEnvRead> = inputs
        .project_envs
        .iter()
        .map(|entry| (entry.project_id.as_str(), entry))
        .collect();
    for project in &projects {
        match env_by_project.get(project.id.as_str()) {
            Some(read) => {
                if let Some(error) = read.error {
                    if error == SourceError::PermissionDenied {
                        saw_project_env_denied = true;
                    }
                    gap_reasons.push(coverage_reason(error));
                    item_gaps.push(ctx.error_observation(
                        format!("evidence-gap-project-env-{}", project.id),
                        PROJECT_ENV_READ,
                        &format!("environment variable metadata for project {}", project.name),
                        error,
                    ));
                }
                if read.hidden_production_env_count > 0 {
                    hidden_total = hidden_total.saturating_add(read.hidden_production_env_count);
                    observed_any = true;
                    gap_reasons.push(CoverageReason::MissingPermission);
                    item_gaps.push(ctx.observation(
                        format!("evidence-gap-hidden-prod-env-{}", project.id),
                        "Permission missing",
                        format!(
                            "Project {} hid {} production environment variable(s) from this token: missing permission {PROJECT_ENV_READ}.",
                            project.name, read.hidden_production_env_count
                        ),
                        SOURCE,
                    ));
                }
            }
            None if inputs.projects_error.is_none() => {
                gap_reasons.push(CoverageReason::SourceUnavailable);
                item_gaps.push(ctx.observation(
                    format!("evidence-gap-project-env-{}", project.id),
                    "Evidence gap",
                    format!(
                        "Environment variable metadata was not read for project {}.",
                        project.name
                    ),
                    SOURCE,
                ));
            }
            None => {}
        }
    }

    if saw_project_env_denied || hidden_total > 0 {
        base_gaps.push(ctx.observation(
            "permission-project-env",
            "Permission missing",
            if hidden_total > 0 {
                format!(
                    "Vercel restricted or hid {hidden_total} production project environment variable(s): missing permission {PROJECT_ENV_READ}."
                )
            } else {
                format!(
                    "Vercel refused one or more project environment variable reads (HTTP 403): missing permission {PROJECT_ENV_READ}."
                )
            },
            SOURCE,
        ));
    }

    if let Some(error) = inputs.shared_envs_error {
        gap_reasons.push(coverage_reason(error));
        base_gaps.push(ctx.error_observation(
            "evidence-gap-shared-env",
            SHARED_ENV_READ,
            "team shared environment variable metadata",
            error,
        ));
    }

    let coverage = gap_reasons
        .into_iter()
        .fold(Coverage::complete(), |cov, reason| {
            cov.and(observed_any, reason)
        });
    (coverage, base_gaps, item_gaps)
}

fn eval_env_no_readable_secrets(
    ctx: &EvalContext<'_>,
    inputs: &Inputs,
    settings: &Settings,
) -> CheckResult {
    eval_env_no_readable_secrets_with(
        ctx,
        inputs,
        settings,
        ENV_NO_READABLE_SECRETS,
        readable_secret_reason,
    )
}

fn eval_env_no_readable_secrets_v1(
    ctx: &EvalContext<'_>,
    inputs: &Inputs,
    settings: &Settings,
) -> CheckResult {
    eval_env_no_readable_secrets_with(
        ctx,
        inputs,
        settings,
        ENV_NO_READABLE_SECRETS_V1,
        readable_secret_reason_v1,
    )
}

fn eval_env_no_readable_secrets_with(
    ctx: &EvalContext<'_>,
    inputs: &Inputs,
    settings: &Settings,
    rule: RuleIdentity,
    classifier: fn(&EnvVarMetadata, bool) -> Option<&'static str>,
) -> CheckResult {
    let scope = vec![
        format!("team:{}", inputs.team_id),
        "project-env-metadata".to_owned(),
        "shared-env-metadata".to_owned(),
    ];
    let description = format!(
        "Environment variable secret protection metadata for Vercel team {}.",
        inputs.team_id
    );
    let (coverage, base_gaps, item_gaps) = collect_env_gaps(ctx, inputs, false);
    let exempt = settings.names(EXEMPT_ENV_KEYS.key).unwrap_or_default();
    let mut failures = Failures::default();
    let mut inspected: usize = 0;
    let mut exempt_count: usize = 0;
    let mut candidates: BTreeSet<EnvKeyRef> = BTreeSet::new();
    let mut flagged_items = Vec::new();
    let mut used_keys: BTreeSet<String> = BTreeSet::new();
    let mut project_reads: BTreeMap<&str, &ProjectEnvRead> = BTreeMap::new();
    for project_read in &inputs.project_envs {
        project_reads.insert(project_read.project_id.as_str(), project_read);
    }

    for project_read in project_reads.into_values() {
        let prefix = format!("env-project-{}", project_read.project_id);
        let source_scope = format!("project {}", project_read.project_id);
        for env in dedup_envs(&project_read.envs) {
            inspected = inspected.saturating_add(1);
            if let Some(reason) = classifier(env, false) {
                let key_ref = EnvKeyRef::for_project(project_read, &env.key);
                let is_exempt = key_ref.is_exempt(&exempt);
                candidates.insert(key_ref);
                if is_exempt {
                    exempt_count = exempt_count.saturating_add(1);
                    continue;
                }
                failures.project_env(&project_read.project_id, &project_read.project_name, env);
                let obs_key = unique_env_obs_key(&prefix, env, &mut used_keys);
                flagged_items.push(ctx.observation(
                    obs_key,
                    format!("Readable secret: {}:{}", project_read.project_name, env.key),
                    format!(
                        "Project {} variable {} ({reason}; type={:?}, visibility={:?}, targets={}).",
                        project_read.project_name,
                        env.key,
                        env.env_type,
                        env.visibility,
                        env.targets.join(", "),
                    ),
                    env_source_ref(&source_scope, env),
                ));
            }
        }
    }
    for env in dedup_envs(&inputs.shared_envs) {
        inspected = inspected.saturating_add(1);
        if let Some(reason) = classifier(env, true) {
            let key_ref = EnvKeyRef::for_shared(&env.key);
            let is_exempt = key_ref.is_exempt(&exempt);
            candidates.insert(key_ref);
            if is_exempt {
                exempt_count = exempt_count.saturating_add(1);
                continue;
            }
            failures.add(
                "shared-env",
                env.id.as_deref().unwrap_or_default(),
                Some(&env.key),
            );
            let obs_key = unique_env_obs_key("env-shared", env, &mut used_keys);
            flagged_items.push(ctx.observation(
                obs_key,
                format!("Readable shared secret: {}", env.key),
                format!(
                    "Shared variable {} ({reason}; type={:?}, targets={}).",
                    env.key,
                    env.env_type,
                    env.targets.join(", "),
                ),
                env_source_ref("shared", env),
            ));
        }
    }
    flagged_items.sort_by(|a, b| a.key.cmp(&b.key));
    let flagged_count = flagged_items.len();
    let judged = EnvReadableInputs {
        complete: coverage.state() == CoverageState::Complete,
        candidates: candidates.into_iter().collect(),
    };
    let outcome = judged.outcome(settings);
    let mut base = vec![ctx.observation(
        "summary",
        "Environment variable metadata",
        format!(
            "Inspected metadata of {inspected} project and shared environment variables (metadata-only decoding, no values stored): {flagged_count} flagged as readable or plaintext secrets ({exempt_count} allowlisted)."
        ),
        SOURCE,
    )];
    base.extend(base_gaps);
    flagged_items.extend(item_gaps);
    let judged_json = serde_json::to_value(&judged).unwrap_or_default();
    let result = build_bounded(
        ctx,
        base,
        flagged_items,
        "environment variable findings and gaps",
        |observations| {
            CheckResult::new(
                ctx.collection(rule, scope.clone(), coverage.clone()),
                outcome,
                observations,
                description.clone(),
            )
            .with_judged(judged_json.clone())
            .with_settings(settings.clone())
        },
    );
    failures.attach(ctx, result)
}

// ---------------------------------------------------------------------------
// 10. vercel-production-secrets-separated (parameterized + judged)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TeamSecretPolicyStatus {
    /// Team `disjunctiveProductionSecretPolicy` is `"on"`.
    On,
    /// Team `disjunctiveProductionSecretPolicy` was read on a team plan and is not `"on"`.
    NotEnforced,
    /// Team `disjunctiveProductionSecretPolicy` is absent or unavailable on the plan.
    #[default]
    Unavailable,
}

impl TeamSecretPolicyStatus {
    fn label(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::NotEnforced => "not enforced",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProdSecretsInputs {
    complete: bool,
    team_policy: TeamSecretPolicyStatus,
    candidates: Vec<EnvKeyRef>,
}

impl ProdSecretsInputs {
    fn consistent(&self) -> bool {
        env_candidates_consistent(&self.candidates)
    }

    fn outcome(&self, settings: &Settings) -> ContractOutcome {
        let exempt = settings.names(EXEMPT_ENV_KEYS.key).unwrap_or_default();
        let has_unexempt = self
            .candidates
            .iter()
            .any(|candidate| !candidate.is_exempt(&exempt));
        if has_unexempt || self.team_policy == TeamSecretPolicyStatus::NotEnforced {
            ContractOutcome::Failed
        } else if !self.complete || self.team_policy == TeamSecretPolicyStatus::Unavailable {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        }
    }
}

fn judge_production_secrets(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(&PROD_SECRETS_PARAMS) {
        return None;
    }
    let inputs = serde_json::from_value::<ProdSecretsInputs>(judged.judged.clone())
        .ok()
        .filter(ProdSecretsInputs::consistent)?;
    Some(inputs.outcome(&judged.settings))
}

fn secret_spans_prod_and_non_prod(env: &EnvVarMetadata, is_shared: bool) -> bool {
    if is_system_env(env) {
        return false;
    }
    if env
        .security_issues
        .iter()
        .any(|issue| issue.eq_ignore_ascii_case("flags-secret-needs-split"))
    {
        return true;
    }
    let is_secret = is_write_only_secret(env, is_shared)
        || is_sensitive_key(&env.key)
        || env
            .security_issues
            .iter()
            .any(|issue| issue.eq_ignore_ascii_case("readable-secret"));
    if !is_secret {
        return false;
    }
    let has_prod = env
        .targets
        .iter()
        .any(|target| target.eq_ignore_ascii_case("production"));
    let has_non_prod = env.targets.iter().any(|target| {
        target.eq_ignore_ascii_case("preview") || target.eq_ignore_ascii_case("development")
    });
    has_prod && has_non_prod
}

fn eval_production_secrets_separated(
    ctx: &EvalContext<'_>,
    inputs: &Inputs,
    settings: &Settings,
) -> CheckResult {
    let scope = vec![
        format!("team:{}", inputs.team_id),
        "project-env-metadata".to_owned(),
        "shared-env-metadata".to_owned(),
    ];
    let description = format!(
        "Separation of production secrets from preview and development in Vercel team {}.",
        inputs.team_id
    );
    let (mut coverage, mut base_gaps, item_gaps) = collect_env_gaps(ctx, inputs, true);
    let exempt = settings.names(EXEMPT_ENV_KEYS.key).unwrap_or_default();

    // Evaluate Vercel's Separate Production Secret Values team policy
    // (`disjunctiveProductionSecretPolicy`: `"on" | "off" | "default" | null`).
    // References:
    // - https://vercel.com/docs/environment-variables/sensitive-environment-variables#environment-variables-policy
    // - https://openapi.vercel.sh/ (`GET /v2/teams/{teamId}`)
    let team_policy = if inputs.team_error.is_some() {
        TeamSecretPolicyStatus::Unavailable
    } else if let Some(team) = &inputs.team {
        let plan = team.plan_name();
        let policy = team
            .disjunctive_production_secret_policy
            .as_deref()
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty());
        match policy.as_deref() {
            Some("on") => TeamSecretPolicyStatus::On,
            Some(other) if plan.as_deref() == Some("hobby") => {
                coverage = coverage.and(true, CoverageReason::OutOfLicence);
                base_gaps.push(ctx.observation(
                    "team-secret-policy-hobby",
                    "Out of licence",
                    format!(
                        "Separate Production Secret Values team policy is not offered on the Hobby plan (reported '{other}')."
                    ),
                    SOURCE,
                ));
                TeamSecretPolicyStatus::Unavailable
            }
            Some(other) => {
                base_gaps.push(ctx.observation(
                    "team-secret-policy-not-enforced",
                    "Production secret policy not enabled",
                    format!(
                        "Team disjunctiveProductionSecretPolicy is '{other}' on plan {} (must be 'on' to require separate production secret values).",
                        plan_label(Some(team)),
                    ),
                    SOURCE,
                ));
                TeamSecretPolicyStatus::NotEnforced
            }
            None if team.limited == Some(true) => {
                coverage = coverage.and(true, CoverageReason::MissingPermission);
                base_gaps.push(ctx.observation(
                    "team-secret-policy-limited",
                    "Permission missing",
                    format!(
                        "Vercel returned limited team metadata (limited=true) omitting disjunctiveProductionSecretPolicy: missing full {TEAM_READ} visibility."
                    ),
                    SOURCE,
                ));
                TeamSecretPolicyStatus::Unavailable
            }
            None if plan.as_deref() == Some("hobby") => {
                coverage = coverage.and(true, CoverageReason::OutOfLicence);
                base_gaps.push(ctx.observation(
                    "team-secret-policy-hobby",
                    "Out of licence",
                    "Team security policy disjunctiveProductionSecretPolicy is absent on the Hobby plan where team policies do not apply.",
                    SOURCE,
                ));
                TeamSecretPolicyStatus::Unavailable
            }
            None => {
                coverage = coverage.and(true, CoverageReason::NotStated);
                base_gaps.push(ctx.observation(
                    "team-secret-policy-absent",
                    "Evidence gap",
                    format!(
                        "Vercel omitted disjunctiveProductionSecretPolicy on GET /v2/teams/{} (plan {}).",
                        inputs.team_id,
                        plan_label(Some(team)),
                    ),
                    SOURCE,
                ));
                TeamSecretPolicyStatus::Unavailable
            }
        }
    } else {
        TeamSecretPolicyStatus::Unavailable
    };

    let mut failures = Failures::default();
    let mut inspected: usize = 0;
    if team_policy != TeamSecretPolicyStatus::On {
        failures.unnamed = true;
    }
    let mut exempt_count: usize = 0;
    let mut candidates: BTreeSet<EnvKeyRef> = BTreeSet::new();
    let mut shared_secret_items = Vec::new();
    let mut used_keys: BTreeSet<String> = BTreeSet::new();
    let mut project_reads: BTreeMap<&str, &ProjectEnvRead> = BTreeMap::new();
    for project_read in &inputs.project_envs {
        project_reads.insert(project_read.project_id.as_str(), project_read);
    }

    for project_read in project_reads.into_values() {
        let prefix = format!("split-project-{}", project_read.project_id);
        let source_scope = format!("project {}", project_read.project_id);
        for env in dedup_envs(&project_read.envs) {
            inspected = inspected.saturating_add(1);
            if secret_spans_prod_and_non_prod(env, false) {
                let key_ref = EnvKeyRef::for_project(project_read, &env.key);
                let is_exempt = key_ref.is_exempt(&exempt);
                candidates.insert(key_ref);
                if is_exempt {
                    exempt_count = exempt_count.saturating_add(1);
                    continue;
                }
                failures.project_env(&project_read.project_id, &project_read.project_name, env);
                let obs_key = unique_env_obs_key(&prefix, env, &mut used_keys);
                shared_secret_items.push(ctx.observation(
                    obs_key,
                    format!(
                        "Shared production secret: {}:{}",
                        project_read.project_name, env.key
                    ),
                    format!(
                        "Project {} secret {} targets [{}] (spans production and non-production).",
                        project_read.project_name,
                        env.key,
                        env.targets.join(", "),
                    ),
                    env_source_ref(&source_scope, env),
                ));
            }
        }
    }
    for env in dedup_envs(&inputs.shared_envs) {
        inspected = inspected.saturating_add(1);
        if secret_spans_prod_and_non_prod(env, true) {
            let key_ref = EnvKeyRef::for_shared(&env.key);
            let is_exempt = key_ref.is_exempt(&exempt);
            candidates.insert(key_ref);
            if is_exempt {
                exempt_count = exempt_count.saturating_add(1);
                continue;
            }
            failures.add(
                "shared-env",
                env.id.as_deref().unwrap_or_default(),
                Some(&env.key),
            );
            let obs_key = unique_env_obs_key("split-shared", env, &mut used_keys);
            shared_secret_items.push(ctx.observation(
                obs_key,
                format!("Shared production secret: {}", env.key),
                format!(
                    "Shared secret {} targets [{}] (spans production and non-production).",
                    env.key,
                    env.targets.join(", "),
                ),
                env_source_ref("shared", env),
            ));
        }
    }
    shared_secret_items.sort_by(|a, b| a.key.cmp(&b.key));
    let shared_count = shared_secret_items.len();

    let judged = ProdSecretsInputs {
        complete: coverage.state() == CoverageState::Complete,
        team_policy,
        candidates: candidates.into_iter().collect(),
    };
    let outcome = judged.outcome(settings);
    let mut base = vec![ctx.observation(
        "summary",
        "Production secret separation",
        format!(
            "Inspected metadata of {inspected} project and shared environment variables (metadata-only decoding, no values stored): {shared_count} secret(s) span production and preview/development ({exempt_count} allowlisted); team policy {}.",
            team_policy.label(),
        ),
        SOURCE,
    )];
    if let Some(team) = &inputs.team {
        base.push(ctx.observation(
            "team-secret-policy",
            "Team production secret policy",
            format!(
                "disjunctiveProductionSecretPolicy={}, legacy sensitiveEnvironmentVariablePolicy={}.",
                team.disjunctive_production_secret_policy
                    .as_deref()
                    .unwrap_or("unset"),
                team.sensitive_environment_variable_policy
                    .as_deref()
                    .unwrap_or("unset"),
            ),
            SOURCE,
        ));
    }
    base.extend(base_gaps);
    shared_secret_items.extend(item_gaps);
    let judged_json = serde_json::to_value(&judged).unwrap_or_default();
    let result = build_bounded(
        ctx,
        base,
        shared_secret_items,
        "shared production secrets and gaps",
        |observations| {
            CheckResult::new(
                ctx.collection(
                    PRODUCTION_SECRETS_SEPARATED,
                    scope.clone(),
                    coverage.clone(),
                ),
                outcome,
                observations,
                description.clone(),
            )
            .with_judged(judged_json.clone())
            .with_settings(settings.clone())
        },
    );
    failures.attach(ctx, result)
}
