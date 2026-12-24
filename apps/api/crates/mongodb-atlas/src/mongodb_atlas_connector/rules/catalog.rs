//! Rule identities, catalog entries, and documented MongoDB Atlas constants for all 25
//! strictly read-only compliance rules.

use crate::connector_contract::{
    Provider, RuleIdentity,
    catalog::{CatalogRule, RuleVersion},
};

pub(crate) const COLLECTOR_VERSION: &str = "mongodb-atlas-collector@1";
pub const TARGET_DEFAULT: &str = "mongodb-atlas";
pub(crate) const SOURCE: &str = "MongoDB Atlas Administration API v2";

/// Organization-wide strictly read-only Atlas role (recommended default).
pub(crate) const ORG_READ_ONLY: &str = "ORG_READ_ONLY";
/// Narrower organization role (cannot list `/orgs/{orgId}/serviceAccounts` or inherit projects).
pub(crate) const ORG_MEMBER: &str = "ORG_MEMBER";
/// Per-project strictly read-only Atlas role (inherited automatically by `ORG_READ_ONLY`).
pub(crate) const GROUP_READ_ONLY: &str = "GROUP_READ_ONLY";
/// Elevated per-project backup role required only by M10+ dedicated `backup/restoreJobs`.
/// The connector NEVER requests this write-capable role; HTTP 403 surfaces it in observations.
pub(crate) const GROUP_BACKUP_MANAGER: &str = "GROUP_BACKUP_MANAGER";
pub(crate) const GROUP_BACKUP_MANAGER_LABEL: &str = "Project Backup Manager";

/// What each strictly read-only Atlas role covers, for the connection screen and setup docs.
pub(crate) const SCOPE_PURPOSES: &[(&str, &str)] = &[
    (
        "ORG_READ_ONLY",
        "Recommended single strictly read-only role across the organization and every project: reads organization settings, users, API keys, service accounts, events, resource policies, projects, clusters, Flex clusters, processArgs, database users, IP access lists, KMS bindings, backups, Flex restore jobs, and alerts with zero write privileges and zero cluster data access.",
    ),
    (
        "ORG_MEMBER + GROUP_READ_ONLY",
        "Narrower single-project alternative: ORG_MEMBER reads organization settings, users, API keys, events, and resource policies; GROUP_READ_ONLY reads each explicitly assigned project. Drops /orgs/{orgId}/serviceAccounts (requires ORG_READ_ONLY).",
    ),
];

/// Documented Atlas default absolute session timeout in seconds (12 hours) when null:
/// <https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2/operation/operation-getorgsettings.md>
pub(crate) const DEFAULT_ABSOLUTE_SESSION_TIMEOUT_SECONDS: u32 = 43_200;

/// Documented minimum allowed IPv4 CIDR prefix length prohibiting `/0` wildcards:
/// <https://www.mongodb.com/docs/atlas/atlas-resource-policies/>
pub(crate) const DEFAULT_MIN_ALLOWED_CIDR_PREFIX_LENGTH: u8 = 1;

/// Documented minimum TLS version floor enforced by Atlas across all tiers:
/// <https://www.mongodb.com/docs/atlas/cluster-additional-settings/>
pub(crate) const DEFAULT_MINIMUM_TLS_PROTOCOL: &str = "TLS1_2";

pub(crate) const ORG_MFA_REQUIRED: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-org-mfa-required",
    version: "mongodb-atlas-org-mfa-required@2",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY],
    check_prefix: "atlas-org-mfa",
    record_addressed: true,
    title: "MongoDB Atlas organization requires multi-factor authentication (MFA) for Atlas-managed users",
    statement: "OrganizationSettings.multiFactorAuthRequired must be enabled and corroborated by no unresolved ORG_USERS_WITHOUT_MFA Activity Feed event; this governs Atlas-managed credentials only, so organizations using Federated Authentication (SSO) must separately evidence MFA in their identity provider.",
};

pub(crate) const ORG_OWNERS_BOUNDED: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-org-owners-bounded",
    version: "mongodb-atlas-org-owners-bounded@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY],
    check_prefix: "atlas-org-owners",
    record_addressed: true,
    title: "Organization Owner privileges are limited to approved principals within bounds",
    statement: "Active human ORG_OWNER accounts must stay within operator-configured bounds and approved lists, and no unapproved API key or Service Account may hold ORG_OWNER; per-project GROUP_OWNER assignments are recorded as informational context.",
};

pub(crate) const LEAVERS_REMOVED: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-leavers-removed",
    version: "mongodb-atlas-leavers-removed@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY],
    check_prefix: "atlas-leavers",
    record_addressed: true,
    title: "Every person recorded as having left has been removed from MongoDB Atlas",
    statement: "Every terminated person in the workspace HR roster whose end date plus grace period has passed must no longer appear as an ACTIVE or PENDING MongoDB Atlas user.",
};

pub(crate) const ORG_API_ACCESS_LIST_REQUIRED: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-org-api-access-list-required",
    version: "mongodb-atlas-org-api-access-list-required@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY],
    check_prefix: "atlas-api-access-list",
    record_addressed: true,
    title: "Organization requires IP access lists for the Atlas Administration API and no credential allows unrestricted CIDRs",
    statement: "OrganizationSettings.apiAccessListRequired must be true and no Service Account or legacy API key access list entry may allow a /0 wildcard CIDR.",
};

pub(crate) const DATABASE_USERS_LEAST_PRIVILEGE: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-database-users-least-privilege",
    version: "mongodb-atlas-database-users-least-privilege@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY, GROUP_READ_ONLY],
    check_prefix: "atlas-db-users-lp",
    record_addressed: true,
    title: "Database users follow least privilege with bounded atlasAdmin/anyDatabase roles and cluster-scoped access",
    statement: "Unapproved database users must not hold atlasAdmin, readWriteAnyDatabase, or dbAdminAnyDatabase directly or through custom role inheritance, and must define explicit cluster scopes when required.",
};

pub(crate) const ORG_USERS_ALLOWED_DOMAINS: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-org-users-allowed-domains",
    version: "mongodb-atlas-org-users-allowed-domains@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY],
    check_prefix: "atlas-org-domains",
    record_addressed: true,
    title: "All MongoDB Atlas organization users belong to approved corporate email domains",
    statement: "Every ACTIVE and PENDING MongoDB Atlas organization user must use an approved corporate email domain or appear in the approved external username list.",
};

pub(crate) const INACTIVE_USERS_AND_STALE_INVITES: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-inactive-users-and-stale-invites",
    version: "mongodb-atlas-inactive-users-and-stale-invites@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY],
    check_prefix: "atlas-inactive-users",
    record_addressed: true,
    title: "No active Atlas user is dormant past the inactivity limit and no pending organization invitation is stale",
    statement: "Non-exempt ACTIVE users must have authenticated within the configured inactivity limit and PENDING invitations must not exceed the configured maximum age.",
};

pub(crate) const SERVICE_ACCOUNT_SECRET_HYGIENE: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-service-account-secret-hygiene",
    version: "mongodb-atlas-service-account-secret-hygiene@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY],
    check_prefix: "atlas-sa-secrets",
    record_addressed: true,
    title: "OAuth2 Service Account secrets have bounded validity and rotation, and legacy HTTP Digest API keys are controlled",
    statement: "Organization maxServiceAccountSecretValidityInHours must be bounded, Service Account secrets must be unexpired and rotated within policy, and legacy HTTP Digest API keys must be removed or explicitly approved.",
};

pub(crate) const DATABASE_USERS_AUTH_METHOD: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-database-users-auth-method",
    version: "mongodb-atlas-database-users-auth-method@2",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY, GROUP_READ_ONLY],
    check_prefix: "atlas-db-auth",
    record_addressed: true,
    title: "Database users avoid unapproved static SCRAM passwords and Atlas-managed X.509 certificates are not near expiry",
    statement: "Across Free (M0), Flex, and M10+ projects, unapproved database users must authenticate via $external (X.509 or AWS IAM on any tier; Workforce/Workload OIDC on M10+ MongoDB 7.0.11+) rather than static SCRAM passwords, and Atlas-managed X.509 certificates must have sufficient validity remaining.",
};

pub(crate) const ORG_SESSION_TIMEOUTS_AND_SUPPORT_ACCESS: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-org-session-timeouts-and-support-access",
    version: "mongodb-atlas-org-session-timeouts-and-support-access@2",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY],
    check_prefix: "atlas-org-sessions",
    record_addressed: true,
    title: "Organization enforces Atlas UI session timeouts (Public Preview), restricts unsolicited MongoDB Support access, and configures a security contact",
    statement: "Organization customSessionTimeouts (Public Preview; applies only to Atlas UI web sessions — not API keys, service accounts, or fixed 12-hour Compass/CLI/Charts/SSO-linked portal sessions) must be configured within policy, securityContact must be populated, and restrictEmployeeAccess must be enabled when required.",
};

pub(crate) const CONTROL_PLANE_EVENTS_NO_UNREMEDIATED_WEAKENING: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-control-plane-events-no-unremediated-weakening",
    version: "mongodb-atlas-control-plane-events-no-unremediated-weakening@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY],
    check_prefix: "atlas-control-events",
    record_addressed: true,
    title: "No recent control-plane security downgrades remain unremediated in Organization Activity Feed events",
    statement: "No tracked security-weakening event in the lookback window may remain unsuperseded by its corresponding restoration event.",
};

pub(crate) const IP_ACCESS_LIST_NO_WILDCARD: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-ip-access-list-no-wildcard",
    version: "mongodb-atlas-ip-access-list-no-wildcard@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY, GROUP_READ_ONLY],
    check_prefix: "atlas-ip-access-list",
    record_addressed: true,
    title: "No MongoDB Atlas project IP access list allows unrestricted internet access",
    statement: "No unapproved project IP access list entry may permit a /0 wildcard CIDR or a CIDR block broader than the configured prefix length floor.",
};

pub(crate) const TLS_MIN_VERSION_AND_CIPHERS: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-tls-min-version-and-ciphers",
    version: "mongodb-atlas-tls-min-version-and-ciphers@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY, GROUP_READ_ONLY],
    check_prefix: "atlas-tls-ciphers",
    record_addressed: true,
    title: "Dedicated MongoDB Atlas clusters enforce minimum TLS 1.2 (or 1.3) and approved cipher suites",
    statement: "Every non-paused M10+ dedicated cluster must enforce at least the required TLS protocol version and use DEFAULT or approved custom cipher suites.",
};

pub(crate) const CLOUD_BACKUPS_ENABLED: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-cloud-backups-enabled",
    version: "mongodb-atlas-cloud-backups-enabled@2",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY, GROUP_READ_ONLY],
    check_prefix: "atlas-cloud-backups",
    record_addressed: true,
    title: "Dedicated and Flex MongoDB Atlas clusters have Cloud Backups enabled with recent completed snapshots",
    statement: "Every non-paused M10+ dedicated cluster (including Atlas Infinite always-on 24-hour continuous backups) and Flex cluster older than 24 hours must have Cloud Backups active with recent completed snapshots where scheduled.",
};

pub(crate) const SUPPORTED_MONGODB_VERSION: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-supported-mongodb-version",
    version: "mongodb-atlas-supported-mongodb-version@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY, GROUP_READ_ONLY],
    check_prefix: "atlas-mongodb-version",
    record_addressed: true,
    title: "Every MongoDB Atlas cluster runs a supported (non-EOL) MongoDB version",
    statement: "Every non-paused cluster must run a MongoDB major version listed as supported by the project's mongoDBVersions endpoint or use continuous auto-upgrades.",
};

pub(crate) const PRIVATE_CONNECTIVITY: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-private-connectivity",
    version: "mongodb-atlas-private-connectivity@2",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY, GROUP_READ_ONLY],
    check_prefix: "atlas-private-net",
    record_addressed: true,
    title: "Projects with dedicated MongoDB Atlas clusters use Private Endpoints or VPC Peering",
    statement: "Every project hosting M10+ dedicated clusters must have an AVAILABLE Private Endpoint Service with attached customer endpoints (interfaceEndpoints, privateEndpoints, or GCP endpointGroupNames) or an AVAILABLE Network Peering connection, and an empty IP access list when private-only access is required.",
};

pub(crate) const CMK_ENCRYPTION_AT_REST: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-cmk-encryption-at-rest",
    version: "mongodb-atlas-cmk-encryption-at-rest@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY, GROUP_READ_ONLY],
    check_prefix: "atlas-cmk-encryption",
    record_addressed: true,
    title: "Dedicated MongoDB Atlas clusters enable Encryption at Rest using Customer Key Management (CMK)",
    statement: "Every non-paused M10+ dedicated cluster must enable AWS KMS, Azure Key Vault, or Google Cloud KMS with a valid enabled project KMS binding.",
};

pub(crate) const BACKUP_PITR_AND_RETENTION: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-backup-pitr-and-retention",
    version: "mongodb-atlas-backup-pitr-and-retention@2",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY, GROUP_READ_ONLY],
    check_prefix: "atlas-backup-pitr",
    record_addressed: true,
    title: "Dedicated MongoDB Atlas clusters enable Continuous Cloud Backups (PITR) and meet retention targets",
    statement: "Every non-paused M10+ dedicated cluster must enable Continuous Cloud Backups (PITR) and meet configured restore window, snapshot retention, and off-primary copySettings (with shouldCopyOplogs enabled) targets.",
};

pub(crate) const RESOURCE_POLICY_COMPLIANCE: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-resource-policy-compliance",
    version: "mongodb-atlas-resource-policy-compliance@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY],
    check_prefix: "atlas-resource-policy",
    record_addressed: true,
    title: "Organization Atlas Resource Policies are active and report zero non-compliant resources",
    statement: "The organization must configure at least one active Cedar Atlas Resource Policy and report zero non-compliant resources.",
};

pub(crate) const SECURITY_ALERTS_CONFIGURED_AND_ADDRESSED: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-security-alerts-configured-and-addressed",
    version: "mongodb-atlas-security-alerts-configured-and-addressed@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY, GROUP_READ_ONLY],
    check_prefix: "atlas-security-alerts",
    record_addressed: true,
    title: "Security-relevant MongoDB Atlas alerts are enabled and open critical alerts are addressed",
    statement: "Each project must enable required alert configurations with active notification channels and have no unacknowledged OPEN security or critical alerts older than the limit.",
};

pub(crate) const CLUSTER_TERMINATION_PROTECTION: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-cluster-termination-protection",
    version: "mongodb-atlas-cluster-termination-protection@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY, GROUP_READ_ONLY],
    check_prefix: "atlas-term-protect",
    record_addressed: true,
    title: "Production MongoDB Atlas clusters enable Termination Protection",
    statement: "Every non-paused cluster matching the operator's production projects or tags must have terminationProtectionEnabled set to true.",
};

pub(crate) const BACKUP_RESTORE_TESTED: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-backup-restore-tested",
    version: "mongodb-atlas-backup-restore-tested@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY, GROUP_READ_ONLY],
    check_prefix: "atlas-backup-restore",
    record_addressed: true,
    title: "Backup restore jobs show a completed restore test within the review period",
    statement: "Readable restore job history for in-scope clusters must show a completed, non-failed, non-cancelled restore job within the configured review period.",
};

pub(crate) const CLUSTER_HARDENING_PROCESS_ARGS: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-cluster-hardening-process-args",
    version: "mongodb-atlas-cluster-hardening-process-args@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY, GROUP_READ_ONLY],
    check_prefix: "atlas-cluster-harden",
    record_addressed: true,
    title: "Dedicated MongoDB Atlas clusters disable server-side JavaScript, redact client log data, and restrict MongoDB employee access",
    statement: "Every non-paused M10+ dedicated cluster must disable server-side JavaScript, have no unapproved active MongoDB employee access grant, and satisfy optional log redaction and noTableScan requirements.",
};

pub(crate) const CMK_PRIVATE_NETWORKING: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-cmk-private-networking",
    version: "mongodb-atlas-cmk-private-networking@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY, GROUP_READ_ONLY],
    check_prefix: "atlas-cmk-priv-net",
    record_addressed: true,
    title: "AWS KMS and Azure Key Vault customer-key connections enforce private networking",
    statement: "Every project with AWS KMS or Azure Key Vault Encryption at Rest enabled must enforce requirePrivateNetworking.",
};

pub(crate) const PROJECT_AI_AND_DATA_EXPLORER_SETTINGS: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-project-ai-and-data-explorer-settings",
    version: "mongodb-atlas-project-ai-and-data-explorer-settings@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY, GROUP_READ_ONLY],
    check_prefix: "atlas-proj-ai-data",
    record_addressed: true,
    title: "Project settings block sending sample database documents to third-party generative AI services",
    statement: "Every project must disable Data Explorer generative AI sample document passing and satisfy optional GenAI and Data Explorer restrictions.",
};

pub(crate) const ORG_MFA_REQUIRED_V1: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-org-mfa-required",
    version: "mongodb-atlas-org-mfa-required@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY],
    check_prefix: "atlas-org-mfa",
    record_addressed: true,
    title: "MongoDB Atlas organization requires multi-factor authentication (MFA) for all users",
    statement: "OrganizationSettings.multiFactorAuthRequired must be enabled and corroborated by no unresolved ORG_USERS_WITHOUT_MFA Activity Feed event.",
};

pub(crate) const DATABASE_USERS_AUTH_METHOD_V1: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-database-users-auth-method",
    version: "mongodb-atlas-database-users-auth-method@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY, GROUP_READ_ONLY],
    check_prefix: "atlas-db-auth",
    record_addressed: true,
    title: "Production database users avoid static SCRAM passwords where supported and Atlas-managed X.509 certificates are not near expiry",
    statement: "On eligible M10+ clusters (MongoDB 7.0.11+), unapproved database users must authenticate via $external rather than static SCRAM passwords, and Atlas-managed X.509 certificates must have sufficient validity remaining.",
};

pub(crate) const ORG_SESSION_TIMEOUTS_AND_SUPPORT_ACCESS_V1: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-org-session-timeouts-and-support-access",
    version: "mongodb-atlas-org-session-timeouts-and-support-access@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY],
    check_prefix: "atlas-org-sessions",
    record_addressed: true,
    title: "Organization enforces session timeouts, restricts unsolicited MongoDB Support access, and configures a security contact",
    statement: "Organization idle and absolute session timeouts must be configured within policy, securityContact must be populated, and restrictEmployeeAccess must be enabled when required.",
};

pub(crate) const CLOUD_BACKUPS_ENABLED_V1: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-cloud-backups-enabled",
    version: "mongodb-atlas-cloud-backups-enabled@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY, GROUP_READ_ONLY],
    check_prefix: "atlas-cloud-backups",
    record_addressed: true,
    title: "Dedicated and Flex MongoDB Atlas clusters have Cloud Backups enabled with recent completed snapshots",
    statement: "Every non-paused M10+ dedicated cluster and Flex cluster older than 24 hours must have Cloud Backups enabled with a recent completed snapshot.",
};

pub(crate) const PRIVATE_CONNECTIVITY_V1: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-private-connectivity",
    version: "mongodb-atlas-private-connectivity@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY, GROUP_READ_ONLY],
    check_prefix: "atlas-private-net",
    record_addressed: true,
    title: "Projects with dedicated MongoDB Atlas clusters use Private Endpoints or VPC Peering",
    statement: "Every project hosting M10+ dedicated clusters must have an AVAILABLE Private Endpoint Service or Network Peering connection, and an empty IP access list when private-only access is required.",
};

pub(crate) const BACKUP_PITR_AND_RETENTION_V1: RuleIdentity = RuleIdentity {
    id: "mongodb-atlas-backup-pitr-and-retention",
    version: "mongodb-atlas-backup-pitr-and-retention@1",
    provider: Provider::MongodbAtlas,
    permissions: &[ORG_READ_ONLY, GROUP_READ_ONLY],
    check_prefix: "atlas-backup-pitr",
    record_addressed: true,
    title: "Dedicated MongoDB Atlas clusters enable Continuous Cloud Backups (PITR) and meet retention targets",
    statement: "Every non-paused M10+ dedicated cluster must enable Continuous Cloud Backups (PITR) and meet configured restore window, snapshot retention, and cross-region copy targets.",
};

/// Historical `@1` identities for the 6 MongoDB Atlas rules bumped to `@2`, retained for
/// offline replay of recorded checks and receipts.
pub const V1_RULES: &[RuleIdentity] = &[
    ORG_MFA_REQUIRED_V1,
    DATABASE_USERS_AUTH_METHOD_V1,
    ORG_SESSION_TIMEOUTS_AND_SUPPORT_ACCESS_V1,
    CLOUD_BACKUPS_ENABLED_V1,
    PRIVATE_CONNECTIVITY_V1,
    BACKUP_PITR_AND_RETENTION_V1,
];

/// All 25 strictly read-only MongoDB Atlas rules.
pub const RULES: &[RuleIdentity] = &[
    ORG_MFA_REQUIRED,
    ORG_OWNERS_BOUNDED,
    LEAVERS_REMOVED,
    ORG_API_ACCESS_LIST_REQUIRED,
    DATABASE_USERS_LEAST_PRIVILEGE,
    ORG_USERS_ALLOWED_DOMAINS,
    INACTIVE_USERS_AND_STALE_INVITES,
    SERVICE_ACCOUNT_SECRET_HYGIENE,
    DATABASE_USERS_AUTH_METHOD,
    ORG_SESSION_TIMEOUTS_AND_SUPPORT_ACCESS,
    CONTROL_PLANE_EVENTS_NO_UNREMEDIATED_WEAKENING,
    IP_ACCESS_LIST_NO_WILDCARD,
    TLS_MIN_VERSION_AND_CIPHERS,
    CLOUD_BACKUPS_ENABLED,
    SUPPORTED_MONGODB_VERSION,
    PRIVATE_CONNECTIVITY,
    CMK_ENCRYPTION_AT_REST,
    BACKUP_PITR_AND_RETENTION,
    RESOURCE_POLICY_COMPLIANCE,
    SECURITY_ALERTS_CONFIGURED_AND_ADDRESSED,
    CLUSTER_TERMINATION_PROTECTION,
    BACKUP_RESTORE_TESTED,
    CLUSTER_HARDENING_PROCESS_ARGS,
    CMK_PRIVATE_NETWORKING,
    PROJECT_AI_AND_DATA_EXPLORER_SETTINGS,
];

/// Full catalog metadata for all 25 MongoDB Atlas rules.
pub const CATALOG: &[CatalogRule] = &[
    CatalogRule {
        rule: ORG_MFA_REQUIRED,
        resource_scope: "Organization-wide MFA setting and organization MFA Activity Feed events for Atlas-managed credentials in one MongoDB Atlas organization (Federated Authentication SSO settings are not collected; IdP MFA must be evidenced separately).",
        how_to_fix: "As an Organization Owner with MFA enrolled, open Organization Settings in MongoDB Atlas and enable 'Require Multi-Factor Authentication (MFA)' (multiFactorAuthRequired: true) for Atlas-managed credentials. Prefer WebAuthn or TOTP factors over email OTP, and enforce MFA in your identity provider for Federated Authentication (SSO) users.",
        versions: &[
            RuleVersion {
                version: ORG_MFA_REQUIRED.version,
                checks: "Reads multiFactorAuthRequired from GET /api/atlas/v2/orgs/{orgId}/settings and corroborates with ORG_USERS_WITHOUT_MFA and ALL_ORG_USERS_HAVE_MFA Activity Feed events (governs Atlas-managed credentials only; federated SSO users enforce MFA in their IdP).",
                passes_when: "multiFactorAuthRequired is true and no ORG_USERS_WITHOUT_MFA event is newer than the latest ALL_ORG_USERS_HAVE_MFA event (does not evidence IdP MFA for federated SSO users).",
                fails_when: "multiFactorAuthRequired is false.",
                insufficient_when: "Organization settings or MFA events could not be read, multiFactorAuthRequired is omitted, or an unresolved ORG_USERS_WITHOUT_MFA event exists while MFA is required.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: ORG_MFA_REQUIRED_V1.version,
                checks: "Reads multiFactorAuthRequired from GET /api/atlas/v2/orgs/{orgId}/settings and corroborates with ORG_USERS_WITHOUT_MFA and ALL_ORG_USERS_HAVE_MFA Activity Feed events.",
                passes_when: "multiFactorAuthRequired is true and no ORG_USERS_WITHOUT_MFA event is newer than the latest ALL_ORG_USERS_HAVE_MFA event.",
                fails_when: "multiFactorAuthRequired is false.",
                insufficient_when: "Organization settings or MFA events could not be read, multiFactorAuthRequired is omitted, or an unresolved ORG_USERS_WITHOUT_MFA event exists while MFA is required.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: ORG_OWNERS_BOUNDED,
        resource_scope: "All ACTIVE/PENDING human users, programmatic API keys, and Service Accounts holding ORG_OWNER (per-project human and programmatic GROUP_OWNER assignments are recorded as informational context only).",
        how_to_fix: "Downgrade unnecessary ORG_OWNER grants to Organization Member with least-privilege project roles (or ORG_READ_ONLY for auditors), and remove ORG_OWNER from API keys and Service Accounts.",
        versions: &[RuleVersion {
            version: ORG_OWNERS_BOUNDED.version,
            checks: "Lists organization users, API keys, and Service Accounts, counts active human ORG_OWNER principals against configured bounds, and flags unapproved human or programmatic ORG_OWNER assignments (also recording per-project human and programmatic GROUP_OWNER assignments as informational context).",
            passes_when: "Active human ORG_OWNER count is within [minOrgOwners, maxOrgOwners], every human ORG_OWNER matches approvedOrgOwnerUsernames if set, and no unapproved API key or Service Account holds ORG_OWNER.",
            fails_when: "Active human ORG_OWNER count is outside bounds, an unapproved human holds ORG_OWNER, or an unapproved API key or Service Account holds ORG_OWNER.",
            insufficient_when: "Users, API keys, or Service Accounts could not be read in full, a user has no membership status or organization roles, or minOrgOwners/maxOrgOwners are unset.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: LEAVERS_REMOVED,
        resource_scope: "Every terminated person in the workspace's latest HR roster matched by work email against MongoDB Atlas organization users (and optionally project database users).",
        how_to_fix: "Remove departed personnel from Identity & Access -> Applications -> Users (or deprovision through Federated SSO) and remove any personal database users.",
        versions: &[RuleVersion {
            version: LEAVERS_REMOVED.version,
            checks: "Joins the latest complete workspace HR roster against ACTIVE and PENDING Atlas organization users (and project databaseUsers when checkDatabaseUsers is enabled) using case-insensitive work email matching.",
            passes_when: "At least one leaver was judged and every leaver past end_date + leaverGraceDays has been removed from Atlas.",
            fails_when: "Any leaver still appears as an ACTIVE or PENDING Atlas organization user (or matched database user when enabled) after end_date + leaverGraceDays.",
            insufficient_when: "No complete HR roster is recorded, leaverGraceDays is unset, Atlas user listings did not complete, a user has no membership status, or any leaver has missing email, missing end_date while still present, or ambiguous email matches.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: ORG_API_ACCESS_LIST_REQUIRED,
        resource_scope: "Organization apiAccessListRequired setting and every IP access list entry across org Service Accounts, project Service Accounts, and legacy API keys.",
        how_to_fix: "Enable 'Require IP Access List for the Atlas Administration API' in Organization Settings and replace any 0.0.0.0/0 or ::/0 entries on Service Accounts and API keys with static egress IPs or narrow CIDR blocks.",
        versions: &[RuleVersion {
            version: ORG_API_ACCESS_LIST_REQUIRED.version,
            checks: "Reads OrganizationSettings.apiAccessListRequired and inspects all Service Account and legacy API key IP access list entries for /0 wildcard CIDRs.",
            passes_when: "apiAccessListRequired is true and no Service Account or legacy API key access list entry permits a /0 wildcard CIDR.",
            fails_when: "apiAccessListRequired is false or any Service Account or legacy API key access list contains a /0 wildcard CIDR.",
            insufficient_when: "Organization settings, Service Accounts, legacy API keys, or their access lists could not be read in full.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: DATABASE_USERS_LEAST_PRIVILEGE,
        resource_scope: "All database users and custom database role definitions across every project in the organization.",
        how_to_fix: "Replace atlasAdmin, readWriteAnyDatabase, and dbAdminAnyDatabase grants with database- or collection-scoped roles, restrict database user scopes to specific clusters, and use temporary users for break-glass access.",
        versions: &[RuleVersion {
            version: DATABASE_USERS_LEAST_PRIVILEGE.version,
            checks: "Inspects every project's databaseUsers and customDBRoles/roles (including transitive inheritance) for high-privilege roles and optional explicit cluster scopes.",
            passes_when: "No unapproved database user holds atlasAdmin, readWriteAnyDatabase, or dbAdminAnyDatabase (directly or via custom role inheritance), and every non-exempt user defines explicit scopes when requireExplicitScopes is true.",
            fails_when: "Any unapproved database user holds a high-privilege role or omits explicit scopes when required.",
            insufficient_when: "Project list, databaseUsers, or customDBRoles/roles could not be read for one or more projects.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: ORG_USERS_ALLOWED_DOMAINS,
        resource_scope: "All ACTIVE and PENDING MongoDB Atlas organization users.",
        how_to_fix: "Remove unapproved external or personal email accounts from Atlas Organization Access and configure domain restrictions in Federated Authentication.",
        versions: &[RuleVersion {
            version: ORG_USERS_ALLOWED_DOMAINS.version,
            checks: "Compares every ACTIVE and PENDING organization user's username email domain against allowedEmailDomains and approvedExternalUsernames.",
            passes_when: "Every ACTIVE and PENDING user belongs to allowedEmailDomains or is listed in approvedExternalUsernames.",
            fails_when: "At least one ACTIVE or PENDING user uses a domain outside allowedEmailDomains and is not listed in approvedExternalUsernames.",
            insufficient_when: "Organization users could not be read in full, a user has no membership status, or allowedEmailDomains is unset.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: INACTIVE_USERS_AND_STALE_INVITES,
        resource_scope: "All non-exempt ACTIVE organization users and PENDING organization invitations.",
        how_to_fix: "Remove dormant users and cancel stale pending invitations in Atlas Organization Access, or revalidate accounts during periodic access review.",
        versions: &[RuleVersion {
            version: INACTIVE_USERS_AND_STALE_INVITES.version,
            checks: "Evaluates lastAuth (and createdAt for newly added users) on ACTIVE users against maxUserInactivityDays and invitationCreatedAt on PENDING users against maxPendingInviteDays.",
            passes_when: "Every non-exempt ACTIVE user authenticated within maxUserInactivityDays and every PENDING invitation is within maxPendingInviteDays.",
            fails_when: "Any non-exempt ACTIVE user is dormant past maxUserInactivityDays or any PENDING invitation exceeds maxPendingInviteDays.",
            insufficient_when: "Organization users could not be read in full, a user has no membership status, thresholds are unset, or lastAuth is absent for an older ACTIVE user.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: SERVICE_ACCOUNT_SECRET_HYGIENE,
        resource_scope: "Organization secret validity cap, all non-system-managed org and project Service Account secrets, and legacy HTTP Digest API keys.",
        how_to_fix: "Set maxServiceAccountSecretValidityInHours in Organization Settings, rotate or revoke aged/unused Service Account secrets, and migrate legacy HTTP Digest API keys to OAuth 2.0 Service Accounts.",
        versions: &[RuleVersion {
            version: SERVICE_ACCOUNT_SECRET_HYGIENE.version,
            checks: "Verifies maxServiceAccountSecretValidityInHours, checks every Service Account secret's expiration, age, and lastUsedAt, and checks legacy API keys against approvedLegacyApiKeyIds.",
            passes_when: "maxServiceAccountSecretValidityInHours is within policy, all Service Account secrets are unexpired and within age/inactivity bounds, and all legacy API keys are removed or approved with active access lists.",
            fails_when: "The validity cap is unset or exceeds policy, any Service Account secret is expired, aged, or unused past policy, or unapproved legacy API keys exist.",
            insufficient_when: "Settings, Service Accounts, or API keys could not be read in full, thresholds are unset, or an approved legacy API key has an empty access list.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: DATABASE_USERS_AUTH_METHOD,
        resource_scope: "Database users and Atlas-managed X.509 certificates across every project (Free M0, Flex, and M10+ dedicated tiers).",
        how_to_fix: "Migrate unapproved static SCRAM database users to passwordless $external authentication (X.509 Certificates and AWS IAM work on Free M0, Flex, and M10+; Workforce/Workload OIDC requires M10+ on MongoDB 7.0.11+; LDAP is password-based directory auth requiring M10+ and deprecated starting in MongoDB 8.0), and rotate expiring Atlas-managed X.509 certificates.",
        versions: &[
            RuleVersion {
                version: DATABASE_USERS_AUTH_METHOD.version,
                checks: "Inspects databaseUsers authentication mechanisms across every project (Free M0, Flex, and M10+) for unapproved static SCRAM password users and checks notAfter on Atlas-managed X.509 certificates.",
                passes_when: "Every unapproved database user across all projects uses $external auth (X.509, AWS IAM, or OIDC) rather than static SCRAM passwords and every Atlas-managed X.509 certificate has at least minCertDaysRemaining left.",
                fails_when: "An unapproved database user uses static SCRAM password auth or a managed X.509 certificate expires within minCertDaysRemaining.",
                insufficient_when: "No projects exist, minCertDaysRemaining is unset when evaluating certs, a cert omits notAfter, or databaseUsers/certs API reads fail.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: DATABASE_USERS_AUTH_METHOD_V1.version,
                checks: "Inspects databaseUsers authentication mechanism on eligible M10+ (7.0.11+) projects and checks notAfter on Atlas-managed X.509 certificates.",
                passes_when: "Every unapproved database user on eligible projects uses $external auth and every Atlas-managed X.509 certificate has at least minCertDaysRemaining left.",
                fails_when: "An unapproved user on an eligible project uses static SCRAM password auth or a managed X.509 certificate expires within minCertDaysRemaining.",
                insufficient_when: "Projects contain only Free (M0), Flex, or pre-7.0.11 clusters (OutOfLicence), minCertDaysRemaining is unset when evaluating certs, or API reads fail.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: ORG_SESSION_TIMEOUTS_AND_SUPPORT_ACCESS,
        resource_scope: "Organization customSessionTimeouts (Public Preview, Atlas UI web sessions only), restrictEmployeeAccess, and securityContact settings.",
        how_to_fix: "Configure customSessionTimeouts (Public Preview; applies only to Atlas UI web sessions and does not affect API keys, service accounts, or fixed 12-hour Compass/CLI/Charts/SSO-linked portal sessions), enable restrictEmployeeAccess if required, and set securityContact in MongoDB Atlas Organization Settings.",
        versions: &[
            RuleVersion {
                version: ORG_SESSION_TIMEOUTS_AND_SUPPORT_ACCESS.version,
                checks: "Reads idle and absolute Atlas UI session timeouts (customSessionTimeouts, Public Preview — web UI only), restrictEmployeeAccess, and securityContact from GET /api/atlas/v2/orgs/{orgId}/settings.",
                passes_when: "Atlas UI idle and absolute session timeouts are within configured bounds, securityContact is populated, and restrictEmployeeAccess is true when required.",
                fails_when: "Idle timeout is unset or exceeds limit, absolute timeout exceeds limit, securityContact is empty, or restrictEmployeeAccess is false when required.",
                insufficient_when: "Organization settings could not be read or timeout thresholds are unset.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: ORG_SESSION_TIMEOUTS_AND_SUPPORT_ACCESS_V1.version,
                checks: "Reads idle and absolute session timeouts, restrictEmployeeAccess, and securityContact from GET /api/atlas/v2/orgs/{orgId}/settings.",
                passes_when: "Idle and absolute session timeouts are within configured bounds, securityContact is populated, and restrictEmployeeAccess is true when required.",
                fails_when: "Idle timeout is unset or exceeds limit, absolute timeout exceeds limit, securityContact is empty, or restrictEmployeeAccess is false when required.",
                insufficient_when: "Organization settings could not be read or timeout thresholds are unset.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: CONTROL_PLANE_EVENTS_NO_UNREMEDIATED_WEAKENING,
        resource_scope: "Organization Activity Feed events within the configured lookback window.",
        how_to_fix: "Investigate the actor and timestamp of any security-weakening Activity Feed event and restore the disabled security setting in Organization Settings.",
        versions: &[RuleVersion {
            version: CONTROL_PLANE_EVENTS_NO_UNREMEDIATED_WEAKENING.version,
            checks: "Scans Organization Activity Feed events (GET /api/atlas/v2/orgs/{orgId}/events filtered to tracked event types) over lookbackDays for security-weakening events without a newer restoration event.",
            passes_when: "All Activity Feed listings succeed and every tracked weakening event in the lookback window has been superseded by its restoration event.",
            fails_when: "At least one tracked security-weakening event within lookbackDays has no newer corresponding restoration event.",
            insufficient_when: "Organization Activity Feed events could not be read in full or lookbackDays is unset.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: IP_ACCESS_LIST_NO_WILDCARD,
        resource_scope: "All IP access list entries across every project in the organization.",
        how_to_fix: "Remove 0.0.0.0/0, ::/0, and overly broad CIDR blocks from project IP access lists, replacing them with static egress IPs, AWS Security Groups, or Private Endpoints.",
        versions: &[RuleVersion {
            version: IP_ACCESS_LIST_NO_WILDCARD.version,
            checks: "Reads GET /api/atlas/v2/groups/{groupId}/accessList for every project and checks CIDR prefix lengths against minAllowedCidrPrefixLength (default 1, blocking /0).",
            passes_when: "No unapproved IP access list entry has a CIDR prefix length smaller than minAllowedCidrPrefixLength.",
            fails_when: "At least one project IP access list contains an unapproved /0 CIDR or a CIDR broader than minAllowedCidrPrefixLength.",
            insufficient_when: "Projects or project IP access lists could not be read in full.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: TLS_MIN_VERSION_AND_CIPHERS,
        resource_scope: "All non-paused M10+ dedicated clusters across every project.",
        how_to_fix: "Under Cluster Configuration -> Additional Settings (or PATCH processArgs), set minimumEnabledTlsProtocol to TLS1_2 or TLS1_3 and use DEFAULT or approved cipher suites.",
        versions: &[RuleVersion {
            version: TLS_MIN_VERSION_AND_CIPHERS.version,
            checks: "Reads minimumEnabledTlsProtocol and tlsCipherConfigMode from GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/processArgs on every non-paused M10+ cluster.",
            passes_when: "Every non-paused M10+ dedicated cluster meets or exceeds minimumTlsProtocol and uses DEFAULT or approved custom cipher suites. Not applicable when no project has a cluster (earlier releases recorded this as insufficient evidence).",
            fails_when: "Any non-paused M10+ dedicated cluster runs a TLS floor below minimumTlsProtocol or uses unapproved custom cipher suites.",
            insufficient_when: "Clusters are Free (M0) or Flex (OutOfLicence: processArgs unavailable), clusters are paused, custom cipher policy is unset, or API reads fail.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: CLOUD_BACKUPS_ENABLED,
        resource_scope: "All non-paused M10+ dedicated clusters (including Atlas Infinite) and Flex clusters older than 24 hours.",
        how_to_fix: "Enable Cloud Backup on every Atlas Core M10+ dedicated cluster and verify scheduled snapshots complete without failure (on Atlas Infinite, 24-hour continuous backups always run and backupEnabled controls Additional Backup Retention only). Upgrade production workloads off Free (M0) clusters.",
        versions: &[
            RuleVersion {
                version: CLOUD_BACKUPS_ENABLED.version,
                checks: "Verifies backupEnabled (or Atlas Infinite always-on 24-hour continuous cloud backups) and recent completed snapshots across dedicated replica-set, sharded, and Flex clusters.",
                passes_when: "Every non-paused Atlas Core M10+ cluster and Flex cluster older than 24 hours has backups enabled with a recent completed snapshot within maxSnapshotAgeHours, and every Atlas Infinite cluster runs always-on continuous backups (with recent completed snapshots when returned). Not applicable when no project has a cluster (earlier releases recorded this as insufficient evidence).",
                fails_when: "Any non-paused Atlas Core M10+ cluster has backupEnabled false, or any eligible dedicated or Flex cluster lacks a recent completed snapshot (or latest snapshot failed).",
                insufficient_when: "Free (M0) cluster lacks paid backup add-on (OutOfLicence), cluster is paused, Flex cluster is younger than 24 hours, a dedicated cluster younger than 24 hours has no snapshot yet, maxSnapshotAgeHours is unset, or API reads fail.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: CLOUD_BACKUPS_ENABLED_V1.version,
                checks: "Verifies backupEnabled and recent completed snapshots across dedicated replica-set, sharded, and Flex clusters.",
                passes_when: "Every non-paused M10+ cluster and Flex cluster older than 24 hours has backups enabled and a recent completed snapshot within maxSnapshotAgeHours.",
                fails_when: "Any non-paused M10+ cluster has backupEnabled false, or any eligible dedicated or Flex cluster lacks a recent completed snapshot (or latest snapshot failed).",
                insufficient_when: "Free (M0) cluster lacks paid backup add-on (OutOfLicence), cluster is paused, Flex cluster is younger than 24 hours, maxSnapshotAgeHours is unset, or API reads fail.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: SUPPORTED_MONGODB_VERSION,
        resource_scope: "All non-paused dedicated, Free (M0), and Flex clusters across every project.",
        how_to_fix: "Upgrade clusters running end-of-life MongoDB versions to a supported LTS major release (or enable Auto Upgrades) during a scheduled maintenance window.",
        versions: &[RuleVersion {
            version: SUPPORTED_MONGODB_VERSION.version,
            checks: "Compares every non-paused cluster's MongoDB major version against the project's live GET /api/atlas/v2/groups/{groupId}/mongoDBVersions list.",
            passes_when: "Every non-paused cluster runs a supported MongoDB major version or uses CONTINUOUS / Atlas Infinite automatic upgrades. Not applicable when no project has a cluster (earlier releases recorded this as insufficient evidence).",
            fails_when: "At least one non-paused cluster runs an unsupported or end-of-life MongoDB major version.",
            insufficient_when: "Clusters, Flex clusters, or mongoDBVersions could not be read in full, or every cluster is paused.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: PRIVATE_CONNECTIVITY,
        resource_scope: "Every project hosting dedicated (M10+) MongoDB Atlas clusters.",
        how_to_fix: "Configure AWS PrivateLink, Azure Private Link, GCP Private Service Connect (with attached customer network endpoint groups and port mapping), or VPC/VNet Peering, and remove unnecessary public IP access list entries.",
        versions: &[
            RuleVersion {
                version: PRIVATE_CONNECTIVITY.version,
                checks: "Checks AVAILABLE Private Endpoint Services with attached customer endpoints (interfaceEndpoints for AWS, privateEndpoints for Azure, endpointGroupNames for GCP) and AVAILABLE Network Peering connections per project hosting M10+ clusters, plus empty IP access list when requirePrivateOnly is true.",
                passes_when: "Every project with M10+ clusters has an AVAILABLE Private Endpoint Service with attached customer endpoints or an AVAILABLE Network Peering connection and satisfies requirePrivateOnly when enabled.",
                fails_when: "A project with M10+ clusters has neither an AVAILABLE Private Endpoint Service with attached customer endpoints nor an AVAILABLE Network Peering connection, or keeps public IP entries when requirePrivateOnly is true.",
                insufficient_when: "Projects host only Free (M0) or Flex clusters (OutOfLicence), no clusters exist, or API reads fail.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: PRIVATE_CONNECTIVITY_V1.version,
                checks: "Checks AVAILABLE Private Endpoint Services and Network Peering connections per project hosting M10+ clusters, plus empty IP access list when requirePrivateOnly is true.",
                passes_when: "Every project with M10+ clusters has an AVAILABLE Private Endpoint Service or Network Peering connection and satisfies requirePrivateOnly when enabled.",
                fails_when: "A project with M10+ clusters has neither an AVAILABLE Private Endpoint Service nor an AVAILABLE Network Peering connection, or keeps public IP entries when requirePrivateOnly is true.",
                insufficient_when: "Projects host only Free (M0) or Flex clusters (OutOfLicence), no clusters exist, or API reads fail.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: CMK_ENCRYPTION_AT_REST,
        resource_scope: "All non-paused M10+ dedicated clusters and project-level Encryption at Rest KMS bindings.",
        how_to_fix: "Configure AWS KMS, Azure Key Vault, or Google Cloud KMS under Security -> Database & Network Access -> Advanced and enable customer-managed encryption on each M10+ cluster.",
        versions: &[RuleVersion {
            version: CMK_ENCRYPTION_AT_REST.version,
            checks: "Checks encryptionAtRestProvider on every non-paused M10+ cluster and verifies enabled and valid KMS status on GET /api/atlas/v2/groups/{groupId}/encryptionAtRest.",
            passes_when: "Every non-paused M10+ cluster uses AWS, AZURE, or GCP CMK with an enabled and valid project KMS binding (and enabledForSearchNodes when required). Not applicable when no project has a cluster (earlier releases recorded this as insufficient evidence).",
            fails_when: "Any non-paused M10+ cluster uses NONE or points to a disabled/invalid KMS configuration.",
            insufficient_when: "Clusters are Free (M0) or Flex (OutOfLicence; default AES-256 volume encryption still applies), clusters are paused, or API reads fail.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: BACKUP_PITR_AND_RETENTION,
        resource_scope: "All non-paused M10+ dedicated clusters (including Atlas Infinite) and their Cloud Backup schedules.",
        how_to_fix: "Enable Continuous Cloud Backups (PITR) on M10+ clusters (or enable Additional Backup Retention on Atlas Infinite if targets exceed its included 24-hour window), configure restoreWindowDays and snapshot retention to meet policy, and add an off-primary copySettings target (such as a secondary cluster region or external region) with shouldCopyOplogs enabled if required.",
        versions: &[
            RuleVersion {
                version: BACKUP_PITR_AND_RETENTION.version,
                checks: "Checks pitEnabled (or Atlas Infinite always-on 24-hour continuous PITR), restoreWindowDays, scheduled snapshot retention policies, and off-primary copySettings (distinct from the cluster's highest-priority electable primary region(s) with shouldCopyOplogs == true) from backup/schedule.",
                passes_when: "Every non-paused M10+ cluster has PITR active, meets minRestoreWindowDays and minSnapshotRetentionDays (evaluating Atlas Infinite's included 24-hour window when backupEnabled is false), and satisfies optional off-primary snapshot and oplog copy requirements. Not applicable when no project has a cluster (earlier releases recorded this as insufficient evidence).",
                fails_when: "Any non-paused M10+ cluster lacks PITR, falls short of restore window or retention targets (including Atlas Infinite with backupEnabled false when targets exceed 1 day), or lacks an off-primary copySettings target with shouldCopyOplogs enabled on Atlas Core.",
                insufficient_when: "Clusters are Free (M0) or Flex (OutOfLicence), requireCrossRegionCopy is enabled on Atlas Infinite public preview (OutOfLicence), primary region metadata or shouldCopyOplogs are omitted/ambiguous (SourceUnavailable), clusters are paused, retention parameters are unset, or API reads fail.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: BACKUP_PITR_AND_RETENTION_V1.version,
                checks: "Checks pitEnabled (or Atlas Infinite), restoreWindowDays, scheduled snapshot retention policies, and cross-region copySettings from backup/schedule.",
                passes_when: "Every non-paused M10+ cluster has PITR enabled and meets minRestoreWindowDays, minSnapshotRetentionDays, and optional cross-region copy requirements.",
                fails_when: "Any non-paused M10+ cluster lacks PITR, falls short of restore window or retention targets, or lacks required cross-region snapshot copies.",
                insufficient_when: "Clusters are Free (M0) or Flex (OutOfLicence), clusters are paused, retention parameters are unset, or API reads fail.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: RESOURCE_POLICY_COMPLIANCE,
        resource_scope: "Organization-level Cedar Atlas Resource Policies and the live non-compliant resource report.",
        how_to_fix: "Create organization-level Atlas Resource Policies for baseline security guardrails and remediate every resource returned by GET /api/atlas/v2/orgs/{orgId}/nonCompliantResources.",
        versions: &[RuleVersion {
            version: RESOURCE_POLICY_COMPLIANCE.version,
            checks: "Reads GET /api/atlas/v2/orgs/{orgId}/resourcePolicies and GET /api/atlas/v2/orgs/{orgId}/nonCompliantResources.",
            passes_when: "At least one active Atlas Resource Policy is configured and nonCompliantResources is empty.",
            fails_when: "One or more resources violate active Atlas Resource Policies.",
            insufficient_when: "No Atlas Resource Policies are configured (allow-by-default) or the endpoints could not be read.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: SECURITY_ALERTS_CONFIGURED_AND_ADDRESSED,
        resource_scope: "Alert configurations and OPEN alerts across every project in the organization.",
        how_to_fix: "Enable Atlas alert configurations with active notification channels for required security/availability events and acknowledge or resolve open critical alerts promptly.",
        versions: &[RuleVersion {
            version: SECURITY_ALERTS_CONFIGURED_AND_ADDRESSED.version,
            checks: "Checks enabled alertConfigs with non-empty notifications for requiredAlertEventTypes and scans OPEN alerts for unacknowledged alerts older than maxOpenAlertAgeDays.",
            passes_when: "All applicable required alert configurations are enabled with notifications and no unacknowledged OPEN security/critical alert exceeds maxOpenAlertAgeDays.",
            fails_when: "A required alert configuration is missing/disabled/silent or an unacknowledged OPEN security/critical alert exceeds maxOpenAlertAgeDays.",
            insufficient_when: "Alert endpoints could not be read, alert parameters are unset, or required M10+-only alert types have no M10+ projects.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: CLUSTER_TERMINATION_PROTECTION,
        resource_scope: "Non-paused dedicated and Flex clusters matching inScopeProjectsOrTags.",
        how_to_fix: "Enable Termination Protection under Cluster Configuration -> Additional Settings for all in-scope production dedicated and Flex clusters.",
        versions: &[RuleVersion {
            version: CLUSTER_TERMINATION_PROTECTION.version,
            checks: "Reads terminationProtectionEnabled on every non-paused cluster matching inScopeProjectsOrTags.",
            passes_when: "At least one cluster matches inScopeProjectsOrTags and every matched non-paused cluster has terminationProtectionEnabled true.",
            fails_when: "At least one matched in-scope cluster has terminationProtectionEnabled false.",
            insufficient_when: "inScopeProjectsOrTags is unset or matches zero clusters, or cluster listings could not be read.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: BACKUP_RESTORE_TESTED,
        resource_scope: "Restore job history for Flex clusters (ORG_READ_ONLY) and M10+ dedicated clusters (requires Project Backup Manager; returns MissingPermission on read-only credentials).",
        how_to_fix: "Run a periodic test restore of a snapshot or PITR backup to a non-production cluster. On strictly read-only ORG_READ_ONLY connections, upload manual DR restore test evidence for M10+ clusters rather than granting elevated Project Backup Manager privileges.",
        versions: &[RuleVersion {
            version: BACKUP_RESTORE_TESTED.version,
            checks: "Reads Flex cluster restoreJobs under ORG_READ_ONLY and probes M10+ restoreJobs (recording MissingPermission naming Project Backup Manager on HTTP 403) to verify a recent completed restore test.",
            passes_when: "Restore job history is readable for every in-scope cluster/project and shows a completed restore job within maxRestoreTestAgeDays.",
            fails_when: "Restore job history is readable for an in-scope cluster/project and contains zero completed restore jobs within maxRestoreTestAgeDays.",
            insufficient_when: "HTTP 403 on M10+ restoreJobs (MissingPermission naming Project Backup Manager), Free (M0) clusters (OutOfLicence), parameters unset, or API reads fail.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: CLUSTER_HARDENING_PROCESS_ARGS,
        resource_scope: "All non-paused M10+ dedicated clusters (processArgs, redactClientLogData, and active mongoDBEmployeeAccessGrant).",
        how_to_fix: "Under Cluster Configuration -> Additional Settings, disable server-side JavaScript, enable redactClientLogData where required, and expire/revoke unapproved MongoDB employee access grants.",
        versions: &[RuleVersion {
            version: CLUSTER_HARDENING_PROCESS_ARGS.version,
            checks: "Reads javascriptEnabled and noTableScan from processArgs plus redactClientLogData and mongoDBEmployeeAccessGrant from cluster metadata on every non-paused M10+ cluster.",
            passes_when: "Every non-paused M10+ cluster disables server-side JavaScript, has no unapproved active employee access grant, and satisfies optional log redaction and noTableScan flags. Not applicable when no project has a cluster (earlier releases recorded this as insufficient evidence).",
            fails_when: "Any non-paused M10+ cluster enables server-side JavaScript, lacks required log redaction/noTableScan, or holds an unapproved active employee access grant.",
            insufficient_when: "Clusters are Free (M0) or Flex (OutOfLicence), requireNoTableScan is enabled on Atlas Infinite preview, clusters are paused, or API reads fail.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: CMK_PRIVATE_NETWORKING,
        resource_scope: "Projects with AWS KMS or Azure Key Vault Customer Key Management enabled.",
        how_to_fix: "Create Encryption at Rest private endpoints for AWS KMS or Azure Key Vault and set requirePrivateNetworking to true on the project's Encryption at Rest configuration.",
        versions: &[RuleVersion {
            version: CMK_PRIVATE_NETWORKING.version,
            checks: "Reads awsKms.requirePrivateNetworking and azureKeyVault.requirePrivateNetworking from GET /api/atlas/v2/groups/{groupId}/encryptionAtRest.",
            passes_when: "At least one project has AWS KMS or Azure Key Vault CMK enabled and every such project enforces requirePrivateNetworking.",
            fails_when: "Any project with AWS KMS or Azure Key Vault CMK enabled has requirePrivateNetworking set to false.",
            insufficient_when: "No project has AWS KMS or Azure Key Vault CMK enabled (OutOfLicence; Google Cloud KMS has no requirePrivateNetworking flag) or API reads fail.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: PROJECT_AI_AND_DATA_EXPLORER_SETTINGS,
        resource_scope: "Project settings for every project in the organization.",
        how_to_fix: "Under Project Settings (or PATCH /api/atlas/v2/groups/{groupId}/settings), disable Data Explorer generative AI sample document passing and any disallowed GenAI or Data Explorer toggles.",
        versions: &[RuleVersion {
            version: PROJECT_AI_AND_DATA_EXPLORER_SETTINGS.version,
            checks: "Reads isDataExplorerGenAISampleDocumentPassingEnabled and optional GenAI / Data Explorer flags from GET /api/atlas/v2/groups/{groupId}/settings.",
            passes_when: "Every project has isDataExplorerGenAISampleDocumentPassingEnabled set to false and satisfies optional requireGenAiDisabled and requireDataExplorerDisabled flags.",
            fails_when: "At least one project enables GenAI sample document passing or enables disallowed GenAI / Data Explorer features.",
            insufficient_when: "Project settings could not be read for one or more projects.",
            ..RuleVersion::BASE
        }],
    },
];
