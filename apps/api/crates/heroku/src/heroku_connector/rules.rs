//! Pure evaluation of all 28 read-only Heroku compliance rules.
//!
//! `heroku-config-vars-no-insecure-runtime-flags` is intentionally excluded because reading
//! runtime config vars requires the privileged `read-protected` OAuth scope. Every rule here runs
//! strictly under `identity` + `read` OAuth scopes. Plan-gated checks record
//! `CoverageReason::OutOfLicence` (`Outcome::InsufficientEvidence`, never `Failed`), and HTTP 403
//! responses record `CoverageReason::MissingPermission` naming the exact Heroku role or permission
//! required (never `Failed`).

mod access;
mod catalog;
mod platform;

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Days, Months, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

pub use self::catalog::CATALOG;
use super::client::{
    Account, Addon, AllowedAddonService, App, AppFeature, AuditArchive, AuditEventsDay,
    Collaborator, Domain, EnterpriseAccount, EnterpriseAccountMember, IdentityProviderDetail,
    InboundRuleset, LogDrain, OAuthAuthorization, SniEndpoint, SourceError, Space, SshKey, Stack,
    Team, TeamApp, TeamInvitation, TeamMember, TeamPreferences, TelemetryDrain,
};
use crate::{
    ErrorCode,
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FAILING_RESOURCES_MAX, FailingResource, Observation, Outcome, Provider, RuleIdentity,
        Target, portable,
    },
    hr_roster,
};

pub(crate) const COLLECTOR_VERSION: &str = "heroku-collector@1";
pub(crate) const TARGET_DEFAULT: &str = "heroku";
pub(crate) const SOURCE: &str = "Heroku Platform API v3";

/// Conservative 64-byte workspace ID (the maximum `valid_id` allows), guaranteeing any result
/// passing `portable::fits(MAX_WORKSPACE_ID, &result)` fits for every valid workspace ID.
const MAX_WORKSPACE_ID: &str = "wwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwww";

/// Strictly read-only OAuth scopes requested by this connector.
/// Reference: https://devcenter.heroku.com/articles/oauth
pub(crate) const SCOPE_IDENTITY: &str = "identity";
pub(crate) const SCOPE_READ: &str = "read";
const IDENTITY_AND_READ: &[&str] = &[SCOPE_IDENTITY, SCOPE_READ];
const READ_ONLY: &[&str] = &[SCOPE_READ];

/// Read-only OAuth scopes and RBAC baseline notes shown on the connection screen and setup docs.
pub(crate) const SCOPE_PURPOSES: &[(&str, &str)] = &[
    (
        SCOPE_IDENTITY,
        "Reads authenticated account identity (GET /account) for connection verification and personal app collaborator baseline.",
    ),
    (
        SCOPE_READ,
        "Read-only access to teams, members, apps, spaces, domains, SNI endpoints, log/telemetry drains, add-ons, stacks, features, and preferences. Excludes write operations and runtime config vars.",
    ),
    (
        "rbac:team-viewer+enterprise-view",
        "Minimal strictly read-only RBAC preset covering member MFA/SSO, leavers, collaborators, invitations, preferences, app locks, stacks, spaces, custom domains, and Cedar TLS features.",
    ),
    (
        "rbac:team-member",
        "Team member role (minimum): reads SAML Identity Provider configuration and signing certificates via GET /teams/{team}/identity-providers.",
    ),
    (
        "rbac:app-manage+deploy-or-operate",
        "Per-app permissions (optional for non-admin accounts): Manage reads SNI endpoints and log/telemetry drains; Deploy or Operate reads per-app add-ons.",
    ),
    (
        "rbac:team-admin",
        "Team admin role (optional): reads Private Space inbound rulesets, team add-ons, and Team Add-on Controls allowlists.",
    ),
    (
        "rbac:enterprise-manage",
        "Optional Enterprise Account role (still constrained to OAuth read scope) needed only for Enterprise Audit Trail events, archives, and all-teams discovery.",
    ),
];

/// Stacks whose underlying OS base image is defined by project.toml or Dockerfile and cannot be
/// verified through `GET /apps` or `GET /stacks`.
/// Source: https://devcenter.heroku.com/articles/stack
pub(crate) const OPAQUE_IMAGE_STACKS: &[&str] = &["cnb", "container"];
/// Deprecated Cedar Private Space TLS cipher features (EOL April 2023).
/// Source: https://devcenter.heroku.com/articles/routing-in-private-spaces
pub(crate) const DEPRECATED_SPACE_TLS_FEATURES: &[&str] =
    &["spaces-tls-legacy", "spaces-strict-tls"];
/// Approved modern Cedar Private Space TLS cipher feature (`spaces-tls-modern` only;
/// `spaces-tls-salesforce` retains static-RSA and CBC-SHA1 cipher suites).
/// Source: https://devcenter.heroku.com/articles/routing-in-private-spaces
pub(crate) const MODERN_SPACE_TLS_FEATURES: &[&str] = &["spaces-tls-modern"];

// ============================================================================
// All 28 RuleIdentity constants
// ============================================================================

pub(crate) const ADMINS_MFA_OR_SSO: RuleIdentity = RuleIdentity {
    id: "heroku-admins-mfa-or-sso",
    version: "heroku-admins-mfa-or-sso@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-admins-mfa",
    record_addressed: true,
    title: "Every Heroku Team admin and Enterprise Account manager uses MFA or SSO",
    statement: "Every Heroku Team admin or owner and every Enterprise Account member holding manage or create permission must use multi-factor authentication or SAML SSO.",
};

pub(crate) const ALL_MEMBERS_MFA_OR_SSO: RuleIdentity = RuleIdentity {
    id: "heroku-all-members-mfa-or-sso",
    version: "heroku-all-members-mfa-or-sso@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-all-members-mfa",
    record_addressed: true,
    title: "Every Heroku Team and Enterprise Account member uses MFA or SSO",
    statement: "Every Heroku Team member and Enterprise Account member must use multi-factor authentication or SAML SSO.",
};

pub(crate) const LEAVERS_REMOVED: RuleIdentity = RuleIdentity {
    id: "heroku-leavers-removed",
    version: "heroku-leavers-removed@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-leavers-removed",
    record_addressed: true,
    title: "People who left are removed from Heroku teams, enterprise accounts, apps, and invitations",
    statement: "Every person recorded as terminated in the workspace HR roster must be removed from all Heroku teams, enterprise accounts, app collaborator lists, and pending invitations within the operator's grace window.",
};

pub(crate) const ADMIN_COUNT_BOUNDED: RuleIdentity = RuleIdentity {
    id: "heroku-admin-count-bounded",
    version: "heroku-admin-count-bounded@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-admin-count",
    record_addressed: true,
    title: "Heroku Team admins and Enterprise Account managers stay within operator bounds",
    statement: "The number of Heroku Team admins/owners and Enterprise Account managers must remain within the operator's configured minimum and maximum bounds.",
};

pub(crate) const TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE: RuleIdentity = RuleIdentity {
    id: "heroku-team-default-role-least-privilege",
    version: "heroku-team-default-role-least-privilege@2",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-team-default-role",
    record_addressed: true,
    title: "Heroku Teams do not assign the admin role by default",
    statement: "Heroku Team preferences must not assign the admin role by default to newly added or SSO-provisioned members; an unset (null) default-permission defaults to member and must be permitted by allowedDefaultRoles when configured.",
};

pub(crate) const APP_COLLABORATORS_AUTHORIZED: RuleIdentity = RuleIdentity {
    id: "heroku-app-collaborators-authorized",
    version: "heroku-app-collaborators-authorized@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-app-collaborators",
    record_addressed: true,
    title: "External app collaborators on Heroku apps are explicitly approved",
    statement: "Every external collaborator on a Heroku app must match the operator's approved collaborator list or allowed collaborator domains.",
};

pub(crate) const SSO_CONFIGURED: RuleIdentity = RuleIdentity {
    id: "heroku-sso-configured",
    version: "heroku-sso-configured@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-sso-configured",
    record_addressed: true,
    title: "SAML 2.0 Single Sign-On is configured for Heroku Teams or the Enterprise Account",
    statement: "Every Heroku Team (or its covering Enterprise Account) must have SAML 2.0 SSO configured with valid, non-expired signing certificates.",
};

pub(crate) const MEMBERS_SSO_FEDERATED: RuleIdentity = RuleIdentity {
    id: "heroku-members-sso-federated",
    version: "heroku-members-sso-federated@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-members-sso",
    record_addressed: true,
    title: "Non-exempt members of SSO-enabled Heroku Teams and Enterprise Accounts use SSO",
    statement: "Every non-exempt member of an SSO-enabled Heroku Team or Enterprise Account must authenticate via SAML federation rather than local password.",
};

pub(crate) const ENTERPRISE_AUDIT_TRAIL_ACTIVE: RuleIdentity = RuleIdentity {
    id: "heroku-enterprise-audit-trail-active",
    version: "heroku-enterprise-audit-trail-active@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-audit-trail-active",
    record_addressed: true,
    title: "Heroku Enterprise Audit Trail is active and recording events and monthly archives",
    statement: "Heroku Enterprise Audit Trail must expose valid monthly archives with checksums and respond with daily change events.",
};

pub(crate) const ENTERPRISE_AUDIT_ARCHIVES_RETAINED: RuleIdentity = RuleIdentity {
    id: "heroku-enterprise-audit-archives-retained",
    version: "heroku-enterprise-audit-archives-retained@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-audit-archives",
    record_addressed: true,
    title: "Heroku Enterprise Audit Trail monthly archives exist across the required retention period",
    statement: "Heroku Enterprise Audit Trail must retain continuous monthly archives with checksums across the operator's required calendar-month window.",
};

pub(crate) const ENTERPRISE_EMAIL_DOMAINS_RESTRICTED: RuleIdentity = RuleIdentity {
    id: "heroku-enterprise-email-domains-restricted",
    version: "heroku-enterprise-email-domains-restricted@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-ent-email-domains",
    record_addressed: true,
    title: "Heroku Enterprise Account restricts member email domains to organisation-owned domains",
    statement: "Heroku Enterprise Account required_email_domains and non-exempt member emails must be restricted to operator-approved organisational domains.",
};

pub(crate) const TEAM_APPS_LOCKED: RuleIdentity = RuleIdentity {
    id: "heroku-team-apps-locked",
    version: "heroku-team-apps-locked@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-team-apps-locked",
    record_addressed: true,
    title: "Production Heroku Team apps are locked to require explicit per-app permissions",
    statement: "Every active in-scope Heroku Team app must be locked so new team members cannot modify the app without explicit permissions.",
};

pub(crate) const STALE_TEAM_INVITATIONS: RuleIdentity = RuleIdentity {
    id: "heroku-stale-team-invitations",
    version: "heroku-stale-team-invitations@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-stale-invitations",
    record_addressed: true,
    title: "No pending Heroku Team invitation remains open past the allowed age",
    statement: "No pending Heroku Team invitation may remain open longer than the operator's maximum allowed invitation age.",
};

pub(crate) const CONNECTOR_OAUTH_TOKENS_SCOPED_AND_ROTATED: RuleIdentity = RuleIdentity {
    id: "heroku-connector-account-oauth-tokens-scoped-and-rotated",
    version: "heroku-connector-account-oauth-tokens-scoped-and-rotated@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-oauth-tokens",
    record_addressed: true,
    title: "Heroku connector account's own OAuth authorizations are least-privilege and rotated",
    statement: "OAuth authorizations on the calling Heroku connector account must hold read-only scopes, stay within the rotation window, and expire when required.",
};

pub(crate) const CONNECTOR_NO_STALE_SSH_KEYS: RuleIdentity = RuleIdentity {
    id: "heroku-connector-account-no-stale-ssh-keys",
    version: "heroku-connector-account-no-stale-ssh-keys@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-ssh-keys",
    record_addressed: true,
    title: "Heroku connector account holds no unapproved or stale SSH keys",
    statement: "The calling Heroku connector account must hold zero SSH keys or only approved fingerprints rotated within the operator's allowed age.",
};

pub(crate) const PRIVATE_SPACE_INBOUND_RULESET_RESTRICTED: RuleIdentity = RuleIdentity {
    id: "heroku-private-space-inbound-ruleset-restricted",
    version: "heroku-private-space-inbound-ruleset-restricted@2",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-space-inbound",
    record_addressed: true,
    title: "Private Spaces do not allow unrestricted inbound traffic from the entire internet",
    statement: "Non-public Heroku Private Spaces and Shield Private Spaces must restrict Trusted IP Ranges (or use an empty deny-all ruleset) and forbid 0.0.0.0/0 or ::/0 allow rules.",
};

pub(crate) const PRODUCTION_APPS_IN_PRIVATE_SPACE: RuleIdentity = RuleIdentity {
    id: "heroku-production-apps-in-private-space",
    version: "heroku-production-apps-in-private-space@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-prod-private-space",
    record_addressed: true,
    title: "Production apps run in isolated Private Spaces rather than the Common Runtime",
    statement: "In-scope production Heroku apps must run inside a Private Space (or Shield Private Space when required) rather than the shared Common Runtime.",
};

pub(crate) const INTERNAL_APPS_USE_INTERNAL_ROUTING: RuleIdentity = RuleIdentity {
    id: "heroku-internal-apps-use-internal-routing",
    version: "heroku-internal-apps-use-internal-routing@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-internal-routing",
    record_addressed: true,
    title: "Designated internal apps in Cedar Private Spaces use Internal Routing",
    statement: "Designated internal-only Heroku apps in Cedar Private Spaces must have Internal Routing enabled with no public router ingress.",
};

pub(crate) const PRIVATE_SPACE_DATA_ADDONS_ISOLATED: RuleIdentity = RuleIdentity {
    id: "heroku-private-space-data-addons-isolated",
    version: "heroku-private-space-data-addons-isolated@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-space-data-addons",
    record_addressed: true,
    title: "Data add-ons on Private Space apps use Private-tier or Shield-tier isolated plans",
    statement: "Heroku Postgres, Key-Value Store, and Kafka add-ons attached to Private Space apps must run on isolated private-* or shield-* plans.",
};

pub(crate) const CUSTOM_DOMAINS_TLS_ACTIVE: RuleIdentity = RuleIdentity {
    id: "heroku-custom-domains-tls-active",
    version: "heroku-custom-domains-tls-active@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-custom-domains-tls",
    record_addressed: true,
    title: "Every custom domain on in-scope Heroku apps has active TLS coverage",
    statement: "Every non-exempt custom domain on active Heroku apps must have an issued ACM certificate or a valid SNI TLS endpoint.",
};

pub(crate) const SNI_CERTIFICATES_VALID_AND_NOT_EXPIRING: RuleIdentity = RuleIdentity {
    id: "heroku-sni-certificates-valid-and-not-expiring",
    version: "heroku-sni-certificates-valid-and-not-expiring@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-sni-certs",
    record_addressed: true,
    title: "All SNI TLS certificates are CA-signed, not self-signed, and not expiring soon",
    statement: "Every Heroku SNI TLS certificate must be CA-signed, not self-signed, currently valid, and remain valid past the operator's expiry threshold.",
};

pub(crate) const PRIVATE_SPACE_TLS_CIPHER_SUITE_MODERN: RuleIdentity = RuleIdentity {
    id: "heroku-private-space-tls-cipher-suite-modern",
    version: "heroku-private-space-tls-cipher-suite-modern@2",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-space-tls-ciphers",
    record_addressed: true,
    title: "Cedar Private Space apps enable the modern TLS cipher suite feature (spaces-tls-modern)",
    statement: "Active Cedar Private Space apps must enable spaces-tls-modern and must not enable deprecated TLS cipher features (spaces-tls-legacy, spaces-strict-tls) or rely on spaces-tls-salesforce.",
};

pub(crate) const POSTGRES_PRODUCTION_TIER_ROLLBACK_CAPABLE: RuleIdentity = RuleIdentity {
    id: "heroku-postgres-production-tier-rollback-capable",
    version: "heroku-postgres-production-tier-rollback-capable@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-pg-rollback",
    record_addressed: true,
    title: "Production Heroku Postgres databases run on Standard tier or higher for Rollback",
    statement: "Every Heroku Postgres add-on attached to a production app must run on a Standard-tier or higher plan supporting Continuous Protection Rollback.",
};

pub(crate) const POSTGRES_HIGH_AVAILABILITY_TIER: RuleIdentity = RuleIdentity {
    id: "heroku-postgres-high-availability-tier",
    version: "heroku-postgres-high-availability-tier@2",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-pg-ha",
    record_addressed: true,
    title: "Production Heroku Postgres databases run on an HA-eligible Classic plan tier",
    statement: "Non-exempt Classic Heroku Postgres add-ons on production apps in HA-enabled workspaces must run on a provisioned HA-eligible Premium, Private, or Shield plan tier (Platform API v3 /addons cannot distinguish read followers or live HA Status; exempt known followers via exemptAddons and verify live HA via heroku pg:info).",
};

pub(crate) const KVS_PERSISTENCE_AND_HA_TIER: RuleIdentity = RuleIdentity {
    id: "heroku-kvs-persistence-and-ha-tier",
    version: "heroku-kvs-persistence-and-ha-tier@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-kvs-ha",
    record_addressed: true,
    title: "Production Heroku Key-Value Store instances use persistent, High Availability plans",
    statement: "Non-ephemeral production Heroku Key-Value Store add-ons in HA-enabled workspaces must run on persistent Premium, Private, or Shield plans rather than mini.",
};

pub(crate) const APPS_SUPPORTED_STACK: RuleIdentity = RuleIdentity {
    id: "heroku-apps-supported-stack",
    version: "heroku-apps-supported-stack@2",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-supported-stack",
    record_addressed: true,
    title: "Active Heroku apps run on a supported, non-deprecated operating system stack",
    statement: "Every active Cedar buildpack app must use a supported stack (both runtime stack and build_stack) listed by GET /stacks; opaque container/CNB runtime or build stacks evaluate as insufficient evidence.",
};

pub(crate) const APPS_LOG_DRAINS_CONFIGURED_AND_ENCRYPTED: RuleIdentity = RuleIdentity {
    id: "heroku-apps-log-drains-configured-and-encrypted",
    version: "heroku-apps-log-drains-configured-and-encrypted@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-log-drains",
    record_addressed: true,
    title: "Production Heroku apps forward logs over encrypted, certificate-verified drains",
    statement: "Every production Heroku app must forward logs via an encrypted https:// or certificate-verified syslog+tls:// drain (or Fir HTTPS telemetry drain).",
};

pub(crate) const TEAM_ADDON_CONTROLS_ENFORCED: RuleIdentity = RuleIdentity {
    id: "heroku-team-addon-controls-enforced",
    version: "heroku-team-addon-controls-enforced@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-addon-controls",
    record_addressed: true,
    title: "Heroku Team Add-on Controls allowlisting is enabled and active add-ons match",
    statement: "Every Heroku Team must enable Add-on Controls allowlisting, and active team add-ons must belong to the approved allowlist when exceptions are disallowed.",
};

/// All 28 shipped read-only Heroku compliance rules.
pub const RULES: &[RuleIdentity] = &[
    ADMINS_MFA_OR_SSO,
    ALL_MEMBERS_MFA_OR_SSO,
    LEAVERS_REMOVED,
    ADMIN_COUNT_BOUNDED,
    TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE,
    APP_COLLABORATORS_AUTHORIZED,
    SSO_CONFIGURED,
    MEMBERS_SSO_FEDERATED,
    ENTERPRISE_AUDIT_TRAIL_ACTIVE,
    ENTERPRISE_AUDIT_ARCHIVES_RETAINED,
    ENTERPRISE_EMAIL_DOMAINS_RESTRICTED,
    TEAM_APPS_LOCKED,
    STALE_TEAM_INVITATIONS,
    CONNECTOR_OAUTH_TOKENS_SCOPED_AND_ROTATED,
    CONNECTOR_NO_STALE_SSH_KEYS,
    PRIVATE_SPACE_INBOUND_RULESET_RESTRICTED,
    PRODUCTION_APPS_IN_PRIVATE_SPACE,
    INTERNAL_APPS_USE_INTERNAL_ROUTING,
    PRIVATE_SPACE_DATA_ADDONS_ISOLATED,
    CUSTOM_DOMAINS_TLS_ACTIVE,
    SNI_CERTIFICATES_VALID_AND_NOT_EXPIRING,
    PRIVATE_SPACE_TLS_CIPHER_SUITE_MODERN,
    POSTGRES_PRODUCTION_TIER_ROLLBACK_CAPABLE,
    POSTGRES_HIGH_AVAILABILITY_TIER,
    KVS_PERSISTENCE_AND_HA_TIER,
    APPS_SUPPORTED_STACK,
    APPS_LOG_DRAINS_CONFIGURED_AND_ENCRYPTED,
    TEAM_ADDON_CONTROLS_ENFORCED,
];

/// Historical `@1` rule identities retained for offline replay and export verification of
/// pre-existing `@1` records for the 5 Heroku rules bumped to `@2`.
pub const V1_RULES: &[RuleIdentity] = &[
    RuleIdentity {
        id: "heroku-team-default-role-least-privilege",
        version: "heroku-team-default-role-least-privilege@1",
        provider: Provider::Heroku,
        permissions: IDENTITY_AND_READ,
        check_prefix: "heroku-team-default-role",
        record_addressed: true,
        title: "Heroku Teams do not assign the admin role by default",
        statement: "Heroku Team preferences must not assign the admin role by default to newly added or SSO-provisioned members.",
    },
    RuleIdentity {
        id: "heroku-private-space-inbound-ruleset-restricted",
        version: "heroku-private-space-inbound-ruleset-restricted@1",
        provider: Provider::Heroku,
        permissions: READ_ONLY,
        check_prefix: "heroku-space-inbound",
        record_addressed: true,
        title: "Private Spaces do not allow unrestricted inbound traffic from the entire internet",
        statement: "Non-public Heroku Private Spaces and Shield Private Spaces must restrict Trusted IP Ranges and forbid 0.0.0.0/0 or ::/0 allow rules.",
    },
    RuleIdentity {
        id: "heroku-private-space-tls-cipher-suite-modern",
        version: "heroku-private-space-tls-cipher-suite-modern@1",
        provider: Provider::Heroku,
        permissions: READ_ONLY,
        check_prefix: "heroku-space-tls-ciphers",
        record_addressed: true,
        title: "Cedar Private Space apps enable an approved modern TLS cipher suite feature",
        statement: "Active Cedar Private Space apps must enable spaces-tls-modern or spaces-tls-salesforce and must not enable deprecated TLS cipher features.",
    },
    RuleIdentity {
        id: "heroku-postgres-high-availability-tier",
        version: "heroku-postgres-high-availability-tier@1",
        provider: Provider::Heroku,
        permissions: READ_ONLY,
        check_prefix: "heroku-pg-ha",
        record_addressed: true,
        title: "Production Heroku Postgres databases run on a High Availability plan tier",
        statement: "Production Heroku Postgres databases in HA-enabled workspaces must run on a High Availability multi-AZ failover plan tier.",
    },
    RuleIdentity {
        id: "heroku-apps-supported-stack",
        version: "heroku-apps-supported-stack@1",
        provider: Provider::Heroku,
        permissions: READ_ONLY,
        check_prefix: "heroku-supported-stack",
        record_addressed: true,
        title: "Active Heroku apps run on a supported, non-deprecated operating system stack",
        statement: "Every active Cedar buildpack app must use a supported stack (both runtime stack and build_stack) listed by GET /stacks.",
    },
];

// ============================================================================
// Parameters, Inputs, Assessments, Receipt
// ============================================================================

/// Operator-supplied parameters stored in `heroku_connections.config_json` and copied verbatim
/// into `Inputs` for deterministic offline replay. Every org-specific parameter is optional (`None`
/// = unset) so no numeric threshold or policy choice is ever invented.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
#[schema(as = HerokuParameters)]
pub struct Parameters {
    pub leaver_grace_days: Option<u32>,
    pub min_team_admins: Option<u32>,
    pub max_team_admins: Option<u32>,
    pub min_enterprise_managers: Option<u32>,
    pub max_enterprise_managers: Option<u32>,
    pub allowed_default_roles: Option<Vec<String>>,
    pub approved_collaborator_emails: Option<Vec<String>>,
    pub allowed_collaborator_domains: Option<Vec<String>>,
    pub approved_non_federated_accounts: Option<Vec<String>>,
    pub min_archive_months: Option<u32>,
    pub allowed_email_domains: Option<Vec<String>>,
    pub approved_external_members: Option<Vec<String>>,
    pub production_apps: Option<Vec<String>>,
    pub max_pending_invitation_days: Option<u32>,
    pub max_token_age_days: Option<u32>,
    pub require_token_expiry: Option<bool>,
    pub approved_key_fingerprints: Option<Vec<String>>,
    pub max_ssh_key_age_days: Option<u32>,
    pub public_facing_spaces: Option<Vec<String>>,
    pub min_ipv4_prefix_length: Option<u8>,
    pub require_shield_space: Option<bool>,
    pub internal_apps: Option<Vec<String>>,
    pub require_shield_data_plans: Option<bool>,
    pub exempt_addons: Option<Vec<String>>,
    pub external_tls_domains: Option<Vec<String>>,
    pub min_cert_days_remaining: Option<u32>,
    pub require_production_ha: Option<bool>,
    pub ephemeral_cache_addons: Option<Vec<String>>,
    pub fail_on_deprecated_stack: Option<bool>,
    pub fail_on_allowlist_exceptions: Option<bool>,
}

fn normalize_ci_list(values: &Option<Vec<String>>) -> Option<Vec<String>> {
    values.as_ref().map(|items| {
        let mut normalized: Vec<String> = items
            .iter()
            .map(|item| item.trim().to_ascii_lowercase())
            .filter(|item| !item.is_empty())
            .collect();
        normalized.sort_unstable();
        normalized.dedup();
        normalized
    })
}

/// Whether `days` can be added to and subtracted from `now` without overflowing `chrono::DateTime`
/// or `chrono::NaiveDate`. Adds no arbitrary cap beyond date-arithmetic computability.
pub(crate) fn valid_day_span(now: DateTime<Utc>, days: u32) -> bool {
    let Some(delta) = TimeDelta::try_days(i64::from(days)) else {
        return false;
    };
    let day_count = Days::new(u64::from(days));
    now.checked_add_signed(delta).is_some()
        && now.checked_sub_signed(delta).is_some()
        && now.date_naive().checked_add_days(day_count).is_some()
        && now.date_naive().checked_sub_days(day_count).is_some()
}

/// Whether `months` can be subtracted from `now`'s calendar date without overflowing `NaiveDate`.
/// Adds no arbitrary cap beyond calendar-arithmetic computability.
pub(crate) fn valid_archive_months(now: DateTime<Utc>, months: u32) -> bool {
    months == 0
        || now
            .date_naive()
            .checked_sub_months(Months::new(months))
            .is_some()
}

impl Parameters {
    /// Validates every numeric parameter against vendor/RFC bounds and checked date/calendar
    /// computability at `now`. Returns a static error code naming the offending parameter.
    pub(crate) fn validate(&self, now: DateTime<Utc>) -> Result<(), ErrorCode> {
        // IPv4 CIDR prefix length is 0..=32 per RFC 4632 section 3.1
        // (https://datatracker.ietf.org/doc/html/rfc4632#section-3.1) and Heroku Trusted IP Ranges
        // (https://devcenter.heroku.com/articles/private-spaces#trusted-ip-ranges).
        if self
            .min_ipv4_prefix_length
            .is_some_and(|prefix| prefix > 32)
        {
            return Err(ErrorCode::InvalidMinIpv4PrefixLength);
        }
        if self
            .min_archive_months
            .is_some_and(|months| !valid_archive_months(now, months))
        {
            return Err(ErrorCode::InvalidMinArchiveMonths);
        }
        if self
            .leaver_grace_days
            .is_some_and(|days| !valid_day_span(now, days))
        {
            return Err(ErrorCode::InvalidLeaverGraceDays);
        }
        if self
            .max_pending_invitation_days
            .is_some_and(|days| !valid_day_span(now, days))
        {
            return Err(ErrorCode::InvalidMaxPendingInvitationDays);
        }
        if self
            .max_token_age_days
            .is_some_and(|days| !valid_day_span(now, days))
        {
            return Err(ErrorCode::InvalidMaxTokenAgeDays);
        }
        if self
            .max_ssh_key_age_days
            .is_some_and(|days| !valid_day_span(now, days))
        {
            return Err(ErrorCode::InvalidMaxSshKeyAgeDays);
        }
        if self
            .min_cert_days_remaining
            .is_some_and(|days| !valid_day_span(now, days))
        {
            return Err(ErrorCode::InvalidMinCertDaysRemaining);
        }
        if let (Some(min), Some(max)) = (self.min_team_admins, self.max_team_admins)
            && min > max
        {
            return Err(ErrorCode::InvalidTeamAdminBounds);
        }
        if let (Some(min), Some(max)) = (self.min_enterprise_managers, self.max_enterprise_managers)
            && min > max
        {
            return Err(ErrorCode::InvalidEnterpriseManagerBounds);
        }
        Ok(())
    }

    /// Returns a normalized copy: every string list trimmed, lowercased, sorted, and deduplicated.
    pub(crate) fn normalized(&self) -> Self {
        Self {
            leaver_grace_days: self.leaver_grace_days,
            min_team_admins: self.min_team_admins,
            max_team_admins: self.max_team_admins,
            min_enterprise_managers: self.min_enterprise_managers,
            max_enterprise_managers: self.max_enterprise_managers,
            allowed_default_roles: normalize_ci_list(&self.allowed_default_roles),
            approved_collaborator_emails: normalize_ci_list(&self.approved_collaborator_emails),
            allowed_collaborator_domains: normalize_ci_list(&self.allowed_collaborator_domains),
            approved_non_federated_accounts: normalize_ci_list(
                &self.approved_non_federated_accounts,
            ),
            min_archive_months: self.min_archive_months,
            allowed_email_domains: normalize_ci_list(&self.allowed_email_domains),
            approved_external_members: normalize_ci_list(&self.approved_external_members),
            production_apps: normalize_ci_list(&self.production_apps),
            max_pending_invitation_days: self.max_pending_invitation_days,
            max_token_age_days: self.max_token_age_days,
            require_token_expiry: self.require_token_expiry,
            approved_key_fingerprints: normalize_ci_list(&self.approved_key_fingerprints),
            max_ssh_key_age_days: self.max_ssh_key_age_days,
            public_facing_spaces: normalize_ci_list(&self.public_facing_spaces),
            min_ipv4_prefix_length: self.min_ipv4_prefix_length,
            require_shield_space: self.require_shield_space,
            internal_apps: normalize_ci_list(&self.internal_apps),
            require_shield_data_plans: self.require_shield_data_plans,
            exempt_addons: normalize_ci_list(&self.exempt_addons),
            external_tls_domains: normalize_ci_list(&self.external_tls_domains),
            min_cert_days_remaining: self.min_cert_days_remaining,
            require_production_ha: self.require_production_ha,
            ephemeral_cache_addons: normalize_ci_list(&self.ephemeral_cache_addons),
            fail_on_deprecated_stack: self.fail_on_deprecated_stack,
            fail_on_allowlist_exceptions: self.fail_on_allowlist_exceptions,
        }
    }
}

/// Complete, secret-free inputs gathered during one Heroku collection run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Inputs {
    pub(crate) target_id: String,
    pub(crate) target_name: String,
    pub(crate) observed_at: DateTime<Utc>,
    pub(crate) parameters: Parameters,
    pub(crate) hr_roster: Option<hr_roster::Roster>,
    pub(crate) hr_roster_provider: Option<Provider>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) hr_roster_conflicts: Vec<Provider>,
    pub(crate) account: Option<Account>,
    pub(crate) account_error: Option<SourceError>,
    pub(crate) enterprise_accounts: Vec<EnterpriseAccount>,
    pub(crate) enterprise_accounts_error: Option<SourceError>,
    #[serde(default)]
    pub(crate) enterprise_teams_errors: BTreeMap<String, SourceError>,
    pub(crate) enterprise_members: BTreeMap<String, Vec<EnterpriseAccountMember>>,
    pub(crate) enterprise_members_errors: BTreeMap<String, SourceError>,
    pub(crate) enterprise_archives: BTreeMap<String, Vec<AuditArchive>>,
    pub(crate) enterprise_archives_errors: BTreeMap<String, SourceError>,
    pub(crate) enterprise_events: BTreeMap<String, AuditEventsDay>,
    pub(crate) enterprise_events_errors: BTreeMap<String, SourceError>,
    pub(crate) teams: Vec<Team>,
    pub(crate) teams_error: Option<SourceError>,
    pub(crate) team_members: BTreeMap<String, Vec<TeamMember>>,
    pub(crate) team_members_errors: BTreeMap<String, SourceError>,
    pub(crate) team_preferences: BTreeMap<String, TeamPreferences>,
    pub(crate) team_preferences_errors: BTreeMap<String, SourceError>,
    pub(crate) team_invitations: BTreeMap<String, Vec<TeamInvitation>>,
    pub(crate) team_invitations_errors: BTreeMap<String, SourceError>,
    pub(crate) team_identity_providers: BTreeMap<String, Vec<IdentityProviderDetail>>,
    pub(crate) team_identity_providers_errors: BTreeMap<String, SourceError>,
    pub(crate) team_apps: BTreeMap<String, Vec<TeamApp>>,
    pub(crate) team_apps_errors: BTreeMap<String, SourceError>,
    pub(crate) team_addons: BTreeMap<String, Vec<Addon>>,
    pub(crate) team_addons_errors: BTreeMap<String, SourceError>,
    pub(crate) team_allowed_addon_services: BTreeMap<String, Vec<AllowedAddonService>>,
    pub(crate) team_allowed_addon_services_errors: BTreeMap<String, SourceError>,
    pub(crate) apps: Vec<App>,
    pub(crate) apps_error: Option<SourceError>,
    pub(crate) app_collaborators: BTreeMap<String, Vec<Collaborator>>,
    pub(crate) app_collaborators_errors: BTreeMap<String, SourceError>,
    pub(crate) app_addons: BTreeMap<String, Vec<Addon>>,
    pub(crate) app_addons_errors: BTreeMap<String, SourceError>,
    pub(crate) app_domains: BTreeMap<String, Vec<Domain>>,
    pub(crate) app_domains_errors: BTreeMap<String, SourceError>,
    pub(crate) app_sni_endpoints: BTreeMap<String, Vec<SniEndpoint>>,
    pub(crate) app_sni_endpoints_errors: BTreeMap<String, SourceError>,
    pub(crate) app_features: BTreeMap<String, Vec<AppFeature>>,
    pub(crate) app_features_errors: BTreeMap<String, SourceError>,
    pub(crate) app_log_drains: BTreeMap<String, Vec<LogDrain>>,
    pub(crate) app_log_drains_errors: BTreeMap<String, SourceError>,
    pub(crate) app_telemetry_drains: BTreeMap<String, Vec<TelemetryDrain>>,
    pub(crate) app_telemetry_drains_errors: BTreeMap<String, SourceError>,
    pub(crate) spaces: Vec<Space>,
    pub(crate) spaces_error: Option<SourceError>,
    pub(crate) space_inbound_rulesets: BTreeMap<String, InboundRuleset>,
    pub(crate) space_inbound_rulesets_errors: BTreeMap<String, SourceError>,
    pub(crate) space_telemetry_drains: BTreeMap<String, Vec<TelemetryDrain>>,
    pub(crate) space_telemetry_drains_errors: BTreeMap<String, SourceError>,
    pub(crate) stacks: Vec<Stack>,
    pub(crate) stacks_error: Option<SourceError>,
    pub(crate) oauth_authorizations: Vec<OAuthAuthorization>,
    pub(crate) oauth_authorizations_error: Option<SourceError>,
    pub(crate) ssh_keys: Vec<SshKey>,
    pub(crate) ssh_keys_error: Option<SourceError>,
}

impl Inputs {
    /// Empty inputs anchored at `observed_at`, useful for initializing collection or test fixtures.
    pub(crate) fn empty(observed_at: DateTime<Utc>) -> Self {
        Self {
            target_id: TARGET_DEFAULT.to_owned(),
            target_name: "Heroku".to_owned(),
            observed_at,
            parameters: Parameters::default(),
            hr_roster: None,
            hr_roster_provider: None,
            hr_roster_conflicts: Vec::new(),
            account: None,
            account_error: None,
            enterprise_accounts: Vec::new(),
            enterprise_accounts_error: None,
            enterprise_teams_errors: BTreeMap::new(),
            enterprise_members: BTreeMap::new(),
            enterprise_members_errors: BTreeMap::new(),
            enterprise_archives: BTreeMap::new(),
            enterprise_archives_errors: BTreeMap::new(),
            enterprise_events: BTreeMap::new(),
            enterprise_events_errors: BTreeMap::new(),
            teams: Vec::new(),
            teams_error: None,
            team_members: BTreeMap::new(),
            team_members_errors: BTreeMap::new(),
            team_preferences: BTreeMap::new(),
            team_preferences_errors: BTreeMap::new(),
            team_invitations: BTreeMap::new(),
            team_invitations_errors: BTreeMap::new(),
            team_identity_providers: BTreeMap::new(),
            team_identity_providers_errors: BTreeMap::new(),
            team_apps: BTreeMap::new(),
            team_apps_errors: BTreeMap::new(),
            team_addons: BTreeMap::new(),
            team_addons_errors: BTreeMap::new(),
            team_allowed_addon_services: BTreeMap::new(),
            team_allowed_addon_services_errors: BTreeMap::new(),
            apps: Vec::new(),
            apps_error: None,
            app_collaborators: BTreeMap::new(),
            app_collaborators_errors: BTreeMap::new(),
            app_addons: BTreeMap::new(),
            app_addons_errors: BTreeMap::new(),
            app_domains: BTreeMap::new(),
            app_domains_errors: BTreeMap::new(),
            app_sni_endpoints: BTreeMap::new(),
            app_sni_endpoints_errors: BTreeMap::new(),
            app_features: BTreeMap::new(),
            app_features_errors: BTreeMap::new(),
            app_log_drains: BTreeMap::new(),
            app_log_drains_errors: BTreeMap::new(),
            app_telemetry_drains: BTreeMap::new(),
            app_telemetry_drains_errors: BTreeMap::new(),
            spaces: Vec::new(),
            spaces_error: None,
            space_inbound_rulesets: BTreeMap::new(),
            space_inbound_rulesets_errors: BTreeMap::new(),
            space_telemetry_drains: BTreeMap::new(),
            space_telemetry_drains_errors: BTreeMap::new(),
            stacks: Vec::new(),
            stacks_error: None,
            oauth_authorizations: Vec::new(),
            oauth_authorizations_error: None,
            ssh_keys: Vec::new(),
            ssh_keys_error: None,
        }
    }
}

/// Serializable rule outcome mirrored into stored receipts and UI responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = HerokuRuleOutcome)]
pub enum RuleOutcome {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}

impl From<Outcome> for RuleOutcome {
    fn from(outcome: Outcome) -> Self {
        match outcome {
            Outcome::Passed => Self::Passed,
            Outcome::Failed => Self::Failed,
            Outcome::InsufficientEvidence => Self::InsufficientEvidence,
            Outcome::NotApplicable => Self::NotApplicable,
        }
    }
}

/// Deterministic summary of one rule inside a run receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RuleAssessment {
    pub(crate) rule_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rule_version: Option<String>,
    pub(crate) outcome: RuleOutcome,
    pub(crate) coverage: CoverageState,
    pub(crate) coverage_reasons: Vec<CoverageReason>,
    pub(crate) description: String,
}

/// Offline-replayable receipt storing normalized inputs and all 28 assessments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Receipt {
    pub(crate) inputs: Inputs,
    pub(crate) assessments: Vec<RuleAssessment>,
}

impl Receipt {
    pub(crate) fn new(inputs: Inputs) -> Self {
        let results = evaluate_all(&inputs, inputs.observed_at, inputs.observed_at);
        let assessments = results
            .iter()
            .map(|result| RuleAssessment {
                rule_id: result.collection().rule.id.to_owned(),
                rule_version: Some(result.collection().rule.version.to_owned()),
                outcome: result.outcome().into(),
                coverage: result.collection().coverage.state(),
                coverage_reasons: result.collection().coverage.reasons().to_vec(),
                description: result.description().to_owned(),
            })
            .collect();
        Self {
            inputs,
            assessments,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    fn is_legacy_unversioned(&self) -> bool {
        !self.assessments.is_empty() && self.assessments.iter().all(|a| a.rule_version.is_none())
    }

    #[cfg(any(test, feature = "test-support"))]
    fn rule_for_replay(&self, active_rule: RuleIdentity, legacy_unversioned: bool) -> RuleIdentity {
        let Some(v1_rule) = V1_RULES.iter().copied().find(|r| r.id == active_rule.id) else {
            return active_rule;
        };
        if legacy_unversioned {
            return v1_rule;
        }
        let recorded_v1 = self.assessments.iter().any(|a| {
            a.rule_id == active_rule.id && a.rule_version.as_deref() == Some(v1_rule.version)
        });
        if recorded_v1 { v1_rule } else { active_rule }
    }

    /// Replays every rule into full contract [`CheckResult`] records (including observations)
    /// using each rule's recorded `rule_version` (or historical `@1` for legacy pre-`@2` receipts
    /// stored without `ruleVersion`).
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn replay_results(
        &self,
        started_at: DateTime<Utc>,
        finished_at: DateTime<Utc>,
    ) -> Vec<CheckResult> {
        let legacy = self.is_legacy_unversioned();
        let ctx = EvalContext::new(&self.inputs, started_at, finished_at);
        vec![
            access::eval_admins_mfa_or_sso(&ctx),
            access::eval_all_members_mfa_or_sso(&ctx),
            access::eval_leavers_removed(&ctx),
            access::eval_admin_count_bounded(&ctx),
            access::eval_team_default_role_least_privilege_for(
                &ctx,
                self.rule_for_replay(TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE, legacy),
            ),
            access::eval_app_collaborators_authorized(&ctx),
            access::eval_sso_configured(&ctx),
            access::eval_members_sso_federated(&ctx),
            access::eval_enterprise_audit_trail_active(&ctx),
            access::eval_enterprise_audit_archives_retained(&ctx),
            access::eval_enterprise_email_domains_restricted(&ctx),
            access::eval_team_apps_locked(&ctx),
            access::eval_stale_team_invitations(&ctx),
            access::eval_connector_oauth_tokens(&ctx),
            access::eval_connector_ssh_keys(&ctx),
            platform::eval_private_space_inbound_ruleset_for(
                &ctx,
                self.rule_for_replay(PRIVATE_SPACE_INBOUND_RULESET_RESTRICTED, legacy),
            ),
            platform::eval_production_apps_in_private_space(&ctx),
            platform::eval_internal_apps_internal_routing(&ctx),
            platform::eval_private_space_data_addons_isolated(&ctx),
            platform::eval_custom_domains_tls_active(&ctx),
            platform::eval_sni_certificates_valid(&ctx),
            platform::eval_private_space_tls_cipher_suite_for(
                &ctx,
                self.rule_for_replay(PRIVATE_SPACE_TLS_CIPHER_SUITE_MODERN, legacy),
            ),
            platform::eval_postgres_rollback_capable(&ctx),
            platform::eval_postgres_high_availability_for(
                &ctx,
                self.rule_for_replay(POSTGRES_HIGH_AVAILABILITY_TIER, legacy),
            ),
            platform::eval_kvs_persistence_and_ha(&ctx),
            platform::eval_apps_supported_stack_for(
                &ctx,
                self.rule_for_replay(APPS_SUPPORTED_STACK, legacy),
            ),
            platform::eval_apps_log_drains(&ctx),
            platform::eval_team_addon_controls(&ctx),
        ]
    }

    /// Recomputes every assessment purely from the stored inputs, without touching the network,
    /// dispatching bumped rules by their recorded `rule_version` (or historical `@1` for legacy
    /// pre-`@2` receipts stored without `ruleVersion`).
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn replay(&self) -> Self {
        let legacy = self.is_legacy_unversioned();
        let results = self.replay_results(self.inputs.observed_at, self.inputs.observed_at);
        let assessments = results
            .iter()
            .map(|result| RuleAssessment {
                rule_id: result.collection().rule.id.to_owned(),
                rule_version: (!legacy).then(|| result.collection().rule.version.to_owned()),
                outcome: result.outcome().into(),
                coverage: result.collection().coverage.state(),
                coverage_reasons: result.collection().coverage.reasons().to_vec(),
                description: result.description().to_owned(),
            })
            .collect();
        Self {
            inputs: self.inputs.clone(),
            assessments,
        }
    }
}

/// Maps a Heroku `SourceError` to its contract `CoverageReason`.
///
/// HTTP 401 (`Authentication`) maps to `SourceUnavailable` (and records revoked health) rather
/// than `MissingPermission`, which is reserved strictly for HTTP 403 (`PermissionDenied`).
pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::PermissionDenied => CoverageReason::MissingPermission,
        SourceError::PlanNotIncluded => CoverageReason::OutOfLicence,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

/// Evaluates all 28 read-only Heroku compliance rules deterministically from `inputs`.
pub(crate) fn evaluate_all(
    inputs: &Inputs,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Vec<CheckResult> {
    let ctx = EvalContext::new(inputs, started_at, finished_at);
    vec![
        access::eval_admins_mfa_or_sso(&ctx),
        access::eval_all_members_mfa_or_sso(&ctx),
        access::eval_leavers_removed(&ctx),
        access::eval_admin_count_bounded(&ctx),
        access::eval_team_default_role_least_privilege(&ctx),
        access::eval_app_collaborators_authorized(&ctx),
        access::eval_sso_configured(&ctx),
        access::eval_members_sso_federated(&ctx),
        access::eval_enterprise_audit_trail_active(&ctx),
        access::eval_enterprise_audit_archives_retained(&ctx),
        access::eval_enterprise_email_domains_restricted(&ctx),
        access::eval_team_apps_locked(&ctx),
        access::eval_stale_team_invitations(&ctx),
        access::eval_connector_oauth_tokens(&ctx),
        access::eval_connector_ssh_keys(&ctx),
        platform::eval_private_space_inbound_ruleset(&ctx),
        platform::eval_production_apps_in_private_space(&ctx),
        platform::eval_internal_apps_internal_routing(&ctx),
        platform::eval_private_space_data_addons_isolated(&ctx),
        platform::eval_custom_domains_tls_active(&ctx),
        platform::eval_sni_certificates_valid(&ctx),
        platform::eval_private_space_tls_cipher_suite(&ctx),
        platform::eval_postgres_rollback_capable(&ctx),
        platform::eval_postgres_high_availability(&ctx),
        platform::eval_kvs_persistence_and_ha(&ctx),
        platform::eval_apps_supported_stack(&ctx),
        platform::eval_apps_log_drains(&ctx),
        platform::eval_team_addon_controls(&ctx),
    ]
}

// ============================================================================
// Shared evaluation context and helpers for access.rs and platform.rs
// ============================================================================

/// Collect at the point of failure, independently of the export's observation limit.
/// An invalid or missing identity invalidates the entire selection, never just one row.
#[derive(Default)]
struct Failures {
    names: BTreeMap<String, String>,
    incomplete: bool,
}

impl Failures {
    fn add(&mut self, kind: &str, id: &str, name: &str) {
        if self.incomplete {
            return;
        }
        if id.is_empty()
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || kind.len() + 1 + id.len() > 256
            || name.trim().is_empty()
            || name.chars().count() > 256
            || name.chars().any(char::is_control)
        {
            self.incomplete = true;
            return;
        }
        let previous = self.names.insert(format!("{kind}/{id}"), name.to_owned());
        self.incomplete =
            self.names.len() > FAILING_RESOURCES_MAX || previous.is_some_and(|old| old != name);
    }

    fn attach(self, result: CheckResult) -> CheckResult {
        if self.incomplete || result.collection().coverage.state() != CoverageState::Complete {
            return result;
        }
        let resources = self
            .names
            .into_iter()
            .map(|(id, name)| FailingResource::new(id, name))
            .collect();
        portable::without_unfit_resources(
            MAX_WORKSPACE_ID,
            result.with_failing_resources(Some(resources)),
        )
    }
}

pub(crate) struct EvalContext<'a> {
    pub(crate) inputs: &'a Inputs,
    pub(crate) params: Parameters,
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) finished_at: DateTime<Utc>,
    pub(crate) target: Target,
}

impl<'a> EvalContext<'a> {
    fn new(inputs: &'a Inputs, started_at: DateTime<Utc>, finished_at: DateTime<Utc>) -> Self {
        let clamped_start = started_at.min(finished_at);
        let target_id = if inputs.target_id.trim().is_empty() {
            TARGET_DEFAULT.to_owned()
        } else {
            inputs.target_id.trim().to_owned()
        };
        let target_name = if inputs.target_name.trim().is_empty() {
            "Heroku".to_owned()
        } else {
            inputs.target_name.trim().to_owned()
        };
        Self {
            inputs,
            params: inputs.parameters.normalized(),
            started_at: clamped_start,
            finished_at,
            target: Target {
                id: target_id,
                name: target_name,
            },
        }
    }

    pub(crate) fn collection(
        &self,
        rule: RuleIdentity,
        scope: Vec<String>,
        coverage: Coverage,
    ) -> Collection {
        let requested_scope = if scope.is_empty() {
            vec![TARGET_DEFAULT.to_owned()]
        } else {
            scope
        };
        Collection {
            rule,
            target: self.target.clone(),
            run: CollectionRun {
                requested_scope,
                window_from: None,
                as_of: self.finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at: self.started_at,
                finished_at: self.finished_at,
            },
            coverage,
        }
    }

    pub(crate) fn obs(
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

    /// Formats a standardized error observation that clearly distinguishes HTTP 401 token refusal
    /// from HTTP 403 missing permissions (naming the exact required Heroku permission) and plan
    /// gates.
    pub(crate) fn error_obs(
        &self,
        key: impl Into<String>,
        endpoint: &str,
        required_permission: &str,
        error: SourceError,
    ) -> Observation {
        let (label, detail) = match error {
            SourceError::Authentication => (
                "Authentication failed",
                format!(
                    "Heroku rejected the OAuth token with HTTP 401 Unauthorized while calling {endpoint}. Verify or rotate the token; this is an authentication failure, not a missing permission."
                ),
            ),
            SourceError::PermissionDenied => (
                "Permission missing",
                format!(
                    "Heroku returned HTTP 403 Forbidden for {endpoint}. Required Heroku permission: {required_permission}."
                ),
            ),
            SourceError::PlanNotIncluded => (
                "Plan does not include feature",
                format!(
                    "Heroku reported that {endpoint} is not included on this account's current plan (HTTP 402 or plan gate)."
                ),
            ),
            SourceError::RateLimited => (
                "Rate limited",
                format!(
                    "Heroku rate-limited {endpoint} (HTTP 429 Too Many Requests) before the listing finished."
                ),
            ),
            SourceError::PaginationGap => (
                "Incomplete listing",
                format!(
                    "Paged listing {endpoint} stopped before the final page (Range/Next-Range gap)."
                ),
            ),
            SourceError::Unavailable => (
                "Source unavailable",
                format!("Heroku could not be reached while calling {endpoint}."),
            ),
            SourceError::InvalidResponse => (
                "Invalid response",
                format!("Heroku returned an unexpected response payload for {endpoint}."),
            ),
            SourceError::ResponseTooLarge => (
                "Response too large",
                format!(
                    "Heroku returned a response for {endpoint}, but {}.",
                    open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
                ),
            ),
        };
        self.obs(key, label, detail, format!("{SOURCE} ({endpoint})"))
    }

    pub(crate) fn finish(
        &self,
        rule: RuleIdentity,
        scope: Vec<String>,
        coverage: Coverage,
        outcome: Outcome,
        observations: Vec<Observation>,
        description: impl Into<String>,
    ) -> CheckResult {
        self.finish_with_blocking_settings(
            rule,
            scope,
            coverage,
            outcome,
            observations,
            description,
            &[],
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finish_with_blocking_settings(
        &self,
        rule: RuleIdentity,
        scope: Vec<String>,
        coverage: Coverage,
        outcome: Outcome,
        observations: Vec<Observation>,
        description: impl Into<String>,
        blocking_settings: &[&str],
    ) -> CheckResult {
        let observations = unique_observations(observations);
        let description = description.into();
        let result = CheckResult::new(
            self.collection(rule, scope, coverage),
            outcome,
            observations,
            description,
        )
        .with_blocking_settings(blocking_settings.iter().copied());
        self.within_export(result)
    }

    /// Trims per-item observations using `portable::fits` binary search for the largest fitting
    /// prefix with failing rows first and one omitted-count row, matching `google_directory.rs`.
    fn within_export(&self, result: CheckResult) -> CheckResult {
        if portable::fits(MAX_WORKSPACE_ID, &result) {
            return result;
        }
        let mut pinned = Vec::new();
        let mut trimmable = Vec::new();
        for obs in result.observations() {
            if obs.key == "summary" {
                pinned.push(obs.clone());
            } else {
                trimmable.push(obs.clone());
            }
        }
        trimmable.sort_by_key(|obs| observation_priority(&obs.key));

        let collection = result.collection().clone();
        let outcome = result.outcome();
        let description = result.description().to_owned();
        let keeping = |kept: usize| {
            let mut obs = Vec::with_capacity(pinned.len() + kept + 1);
            obs.extend(pinned.iter().cloned());
            obs.extend(trimmable.iter().take(kept).cloned());
            let omitted = trimmable.len().saturating_sub(kept);
            if omitted > 0 {
                let noun = if omitted == 1 {
                    "observation"
                } else {
                    "observations"
                };
                let verb = if omitted == 1 { "is" } else { "are" };
                obs.push(self.obs(
                    "observations-not-listed",
                    "Not listed",
                    format!(
                        "{omitted} additional {noun} {verb} not listed here, so that the record fits in one export."
                    ),
                    SOURCE,
                ));
            }
            CheckResult::new(
                collection.clone(),
                outcome,
                unique_observations(obs),
                description.clone(),
            )
            .with_blocking_settings(result.blocking_settings().iter().map(String::as_str))
        };

        if !portable::fits(MAX_WORKSPACE_ID, &keeping(0)) {
            let omitted = pinned.len().saturating_add(trimmable.len());
            let noun = if omitted == 1 {
                "observation"
            } else {
                "observations"
            };
            let verb = if omitted == 1 { "is" } else { "are" };
            return CheckResult::new(
                collection,
                outcome,
                vec![self.obs(
                    "observations-not-listed",
                    "Not listed",
                    format!(
                        "{omitted} {noun} {verb} not listed here, so that the record fits in one export."
                    ),
                    SOURCE,
                )],
                description,
            )
            .with_blocking_settings(result.blocking_settings().iter().map(String::as_str));
        }

        let (mut fitting, mut over) = (0usize, trimmable.len());
        while over - fitting > 1 {
            let middle = fitting + (over - fitting) / 2;
            if portable::fits(MAX_WORKSPACE_ID, &keeping(middle)) {
                fitting = middle;
            } else {
                over = middle;
            }
        }
        keeping(fitting)
    }

    /// Folds non-plan `enterprise_teams_errors` from `GET /enterprise-accounts/{id}/teams` into
    /// team-dependent rule coverage and observations.
    pub(crate) fn fold_enterprise_teams_errors(
        &self,
        coverage: &mut Coverage,
        facts: &mut Vec<Observation>,
        observed_any: bool,
    ) {
        let ent_names: BTreeMap<&str, &str> = self
            .inputs
            .enterprise_accounts
            .iter()
            .map(|ent| (ent.id.as_str(), ent.name.as_str()))
            .collect();
        for (ent_id, &err) in &self.inputs.enterprise_teams_errors {
            if err == SourceError::PlanNotIncluded {
                continue;
            }
            *coverage = coverage.clone().and(observed_any, coverage_reason(err));
            let ent_name = ent_names.get(ent_id.as_str()).copied().unwrap_or(ent_id);
            facts.push(self.error_obs(
                format!("gap-ent-teams-{ent_id}"),
                &format!("GET /enterprise-accounts/{ent_name}/teams"),
                "Enterprise Account manage permission with OAuth scope read",
                err,
            ));
        }
    }

    /// Returns all active (non-archived) apps across `GET /apps` and `GET /teams/{team}/apps`,
    /// enriched with `space.shield` and `generation` from `GET /spaces`.
    pub(crate) fn active_apps(&self) -> Vec<App> {
        active_apps_enriched(self.inputs)
    }

    /// Collects all unique add-ons across `app_addons` and `team_addons`, keyed by add-on ID.
    pub(crate) fn all_addons(&self) -> Vec<Addon> {
        let mut by_id: BTreeMap<String, Addon> = BTreeMap::new();
        for addons in self.inputs.team_addons.values() {
            for addon in addons {
                by_id.insert(addon.id.clone(), addon.clone());
            }
        }
        for (app_id, addons) in &self.inputs.app_addons {
            for addon in addons {
                let mut addon = addon.clone();
                if addon.app_id.is_none() {
                    addon.app_id = Some(app_id.clone());
                }
                by_id.insert(addon.id.clone(), addon);
            }
        }
        by_id.into_values().collect()
    }

    /// Returns true if `app` matches any entry in a normalized list of app names or IDs.
    pub(crate) fn matches_app(app_id: &str, app_name: &str, list: &[String]) -> bool {
        let id_lc = app_id.trim().to_ascii_lowercase();
        let name_lc = app_name.trim().to_ascii_lowercase();
        list.iter()
            .any(|entry| entry == &id_lc || entry == &name_lc)
    }
}

/// Observation trimming priority when bounding exports to `portable::MAX_BYTES`:
/// failing rows first (`0`), coverage gaps/undecided rows next (`1`), passing rows last (`2`).
fn observation_priority(key: &str) -> u8 {
    if key.starts_with("fail-") || key.starts_with("who-left-0-") {
        0
    } else if key.starts_with("ok-")
        || key.starts_with("ent-idp-")
        || key.starts_with("who-left-2-")
        || key.starts_with("who-left-3-")
    {
        2
    } else {
        1
    }
}

/// Deduplicated union of active (non-archived) apps across `GET /apps` and `GET /teams/{team}/apps`,
/// enriched with `space.shield` and `generation` from `GET /spaces`.
pub(crate) fn active_apps_enriched(inputs: &Inputs) -> Vec<App> {
    let space_by_id: BTreeMap<&str, &Space> = inputs
        .spaces
        .iter()
        .map(|space| (space.id.as_str(), space))
        .collect();
    let space_by_name: BTreeMap<String, &Space> = inputs
        .spaces
        .iter()
        .map(|space| (space.name.to_ascii_lowercase(), space))
        .collect();
    let mut by_id: BTreeMap<String, App> = BTreeMap::new();
    for app in &inputs.apps {
        if app.archived_at.is_some() {
            continue;
        }
        let mut app = app.clone();
        if let Some(space_ref) = &mut app.space {
            let matched = space_by_id
                .get(space_ref.id.as_str())
                .or_else(|| space_by_name.get(&space_ref.name.to_ascii_lowercase()))
                .copied();
            if let Some(space) = matched {
                if space_ref.shield.is_none() {
                    space_ref.shield = space.shield;
                }
                if app.generation.is_none() {
                    app.generation = space.generation.clone();
                }
            }
        }
        by_id.insert(app.id.clone(), app);
    }
    // Include active team apps absent from GET /apps so collection and evaluation see one union.
    for team_apps in inputs.team_apps.values() {
        for team_app in team_apps {
            if team_app.archived_at.is_some() || by_id.contains_key(&team_app.id) {
                continue;
            }
            let mut space_ref = team_app.space.clone();
            let mut generation = None;
            if let Some(sref) = &mut space_ref
                && let Some(space) = space_by_id
                    .get(sref.id.as_str())
                    .or_else(|| space_by_name.get(&sref.name.to_ascii_lowercase()))
                    .copied()
            {
                if sref.shield.is_none() {
                    sref.shield = space.shield;
                }
                generation = space.generation.clone();
            }
            by_id.insert(
                team_app.id.clone(),
                App {
                    id: team_app.id.clone(),
                    name: team_app.name.clone(),
                    team_id: Some(team_app.team_id.clone()),
                    team_name: Some(team_app.team_name.clone()),
                    space: space_ref,
                    generation,
                    stack: team_app.stack.clone(),
                    build_stack: team_app.build_stack.clone(),
                    acm: None,
                    internal_routing: team_app.internal_routing,
                    archived_at: team_app.archived_at,
                    released_at: None,
                    region: None,
                },
            );
        }
    }
    by_id.into_values().collect()
}

/// Ensures every observation has a non-empty, unique key (matching `portable::Bundle::replay`).
fn unique_observations(observations: Vec<Observation>) -> Vec<Observation> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(observations.len());
    for mut obs in observations {
        if obs.key.trim().is_empty() {
            obs.key = "fact".to_owned();
        }
        if obs.label.trim().is_empty() {
            obs.label = "Observation".to_owned();
        }
        if obs.detail.trim().is_empty() {
            obs.detail = "No detail reported.".to_owned();
        }
        if obs.source.trim().is_empty() {
            obs.source = SOURCE.to_owned();
        }
        let base = obs.key.clone();
        let mut suffix = 2usize;
        while !seen.insert(obs.key.clone()) {
            obs.key = format!("{base}-{suffix}");
            suffix = suffix.saturating_add(1);
        }
        out.push(obs);
    }
    out
}

pub(crate) fn email_domain(email: &str) -> Option<String> {
    let (_, domain) = email.trim().rsplit_once('@')?;
    let domain = domain.trim().to_ascii_lowercase();
    (!domain.is_empty()).then_some(domain)
}

pub(crate) fn plan_tier(plan_name: &str) -> String {
    let normalized = plan_name.trim().to_ascii_lowercase();
    normalized
        .split_once(':')
        .map_or(normalized.as_str(), |(_, tier)| tier)
        .to_owned()
}
