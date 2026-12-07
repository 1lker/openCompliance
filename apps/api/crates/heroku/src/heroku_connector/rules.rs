//! Pure evaluation of all 28 read-only Heroku compliance rules (IAN-396).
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

use chrono::{DateTime, Utc};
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
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome, Provider, RuleIdentity, Target,
    },
    hr_roster,
};

pub const COLLECTOR_VERSION: &str = "heroku-collector@1";
pub const TARGET_DEFAULT: &str = "heroku";
pub(crate) const SOURCE: &str = "Heroku Platform API v3";

/// Strictly read-only OAuth scopes requested by this connector.
pub const SCOPE_IDENTITY: &str = "identity";
pub const SCOPE_READ: &str = "read";
const IDENTITY_AND_READ: &[&str] = &[SCOPE_IDENTITY, SCOPE_READ];
const READ_ONLY: &[&str] = &[SCOPE_READ];

/// Read-only OAuth scopes and RBAC baseline notes shown on the connection screen and setup docs.
pub const SCOPE_PURPOSES: &[(&str, &str)] = &[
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
        "rbac:team-admin-or-app-manage-deploy-operate",
        "Optional role tier (still constrained to OAuth read scope) needed to read SNI endpoints, log/telemetry drains, app/team add-ons, inbound rulesets, and SAML IdP certificates.",
    ),
    (
        "rbac:enterprise-manage",
        "Optional Enterprise Account role (still constrained to OAuth read scope) needed only for Enterprise Audit Trail events, archives, and all-teams discovery.",
    ),
];

/// Documented Heroku stack lifecycle reference as of 2026-12-02.
/// Source: https://devcenter.heroku.com/articles/stack
pub const DOCUMENTED_SUPPORTED_STACKS: &[&str] = &["heroku-22", "heroku-24", "heroku-26", "cnb"];
/// Stacks whose underlying OS base image is defined by project.toml or Dockerfile and cannot be
/// verified through `GET /apps` or `GET /stacks`.
/// Source: https://devcenter.heroku.com/articles/stack
pub const OPAQUE_IMAGE_STACKS: &[&str] = &["cnb", "container"];
/// Deprecated Cedar Private Space TLS cipher features (EOL April 2023).
/// Source: https://devcenter.heroku.com/articles/routing-in-private-spaces
pub const DEPRECATED_SPACE_TLS_FEATURES: &[&str] = &["spaces-tls-legacy", "spaces-strict-tls"];
/// Approved modern Cedar Private Space TLS cipher features.
/// Source: https://devcenter.heroku.com/articles/routing-in-private-spaces
pub const MODERN_SPACE_TLS_FEATURES: &[&str] = &["spaces-tls-modern", "spaces-tls-salesforce"];

// ============================================================================
// All 28 RuleIdentity constants (matching tests-heroku.json verbatim)
// ============================================================================

pub const ADMINS_MFA_OR_SSO: RuleIdentity = RuleIdentity {
    id: "heroku-admins-mfa-or-sso",
    version: "heroku-admins-mfa-or-sso@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-admins-mfa",
    record_addressed: true,
    title: "Every Heroku Team admin and Enterprise Account manager uses MFA or SSO",
    statement: "Every Heroku Team admin or owner and every Enterprise Account member holding manage or create permission must use multi-factor authentication or SAML SSO.",
};

pub const ALL_MEMBERS_MFA_OR_SSO: RuleIdentity = RuleIdentity {
    id: "heroku-all-members-mfa-or-sso",
    version: "heroku-all-members-mfa-or-sso@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-all-members-mfa",
    record_addressed: true,
    title: "Every Heroku Team and Enterprise Account member uses MFA or SSO",
    statement: "Every Heroku Team member and Enterprise Account member must use multi-factor authentication or SAML SSO.",
};

pub const LEAVERS_REMOVED: RuleIdentity = RuleIdentity {
    id: "heroku-leavers-removed",
    version: "heroku-leavers-removed@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-leavers-removed",
    record_addressed: true,
    title: "People who left are removed from Heroku teams, enterprise accounts, apps, and invitations",
    statement: "Every person recorded as terminated in the workspace HR roster must be removed from all Heroku teams, enterprise accounts, app collaborator lists, and pending invitations within the operator's grace window.",
};

pub const ADMIN_COUNT_BOUNDED: RuleIdentity = RuleIdentity {
    id: "heroku-admin-count-bounded",
    version: "heroku-admin-count-bounded@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-admin-count",
    record_addressed: true,
    title: "Heroku Team admins and Enterprise Account managers stay within operator bounds",
    statement: "The number of Heroku Team admins/owners and Enterprise Account managers must remain within the operator's configured minimum and maximum bounds.",
};

pub const TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE: RuleIdentity = RuleIdentity {
    id: "heroku-team-default-role-least-privilege",
    version: "heroku-team-default-role-least-privilege@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-team-default-role",
    record_addressed: true,
    title: "Heroku Teams do not assign the admin role by default",
    statement: "Heroku Team preferences must not assign the admin role by default to newly added or SSO-provisioned members.",
};

pub const APP_COLLABORATORS_AUTHORIZED: RuleIdentity = RuleIdentity {
    id: "heroku-app-collaborators-authorized",
    version: "heroku-app-collaborators-authorized@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-app-collaborators",
    record_addressed: true,
    title: "External app collaborators on Heroku apps are explicitly approved",
    statement: "Every external collaborator on a Heroku app must match the operator's approved collaborator list or allowed collaborator domains.",
};

pub const SSO_CONFIGURED: RuleIdentity = RuleIdentity {
    id: "heroku-sso-configured",
    version: "heroku-sso-configured@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-sso-configured",
    record_addressed: true,
    title: "SAML 2.0 Single Sign-On is configured for Heroku Teams or the Enterprise Account",
    statement: "Every Heroku Team (or its covering Enterprise Account) must have SAML 2.0 SSO configured with valid, non-expired signing certificates.",
};

pub const MEMBERS_SSO_FEDERATED: RuleIdentity = RuleIdentity {
    id: "heroku-members-sso-federated",
    version: "heroku-members-sso-federated@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-members-sso",
    record_addressed: true,
    title: "Non-exempt members of SSO-enabled Heroku Teams and Enterprise Accounts use SSO",
    statement: "Every non-exempt member of an SSO-enabled Heroku Team or Enterprise Account must authenticate via SAML federation rather than local password.",
};

pub const ENTERPRISE_AUDIT_TRAIL_ACTIVE: RuleIdentity = RuleIdentity {
    id: "heroku-enterprise-audit-trail-active",
    version: "heroku-enterprise-audit-trail-active@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-audit-trail-active",
    record_addressed: true,
    title: "Heroku Enterprise Audit Trail is active and recording events and monthly archives",
    statement: "Heroku Enterprise Audit Trail must expose valid monthly archives with checksums and respond with daily change events.",
};

pub const ENTERPRISE_AUDIT_ARCHIVES_RETAINED: RuleIdentity = RuleIdentity {
    id: "heroku-enterprise-audit-archives-retained",
    version: "heroku-enterprise-audit-archives-retained@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-audit-archives",
    record_addressed: true,
    title: "Heroku Enterprise Audit Trail monthly archives exist across the required retention period",
    statement: "Heroku Enterprise Audit Trail must retain continuous monthly archives with checksums across the operator's required calendar-month window.",
};

pub const ENTERPRISE_EMAIL_DOMAINS_RESTRICTED: RuleIdentity = RuleIdentity {
    id: "heroku-enterprise-email-domains-restricted",
    version: "heroku-enterprise-email-domains-restricted@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-ent-email-domains",
    record_addressed: true,
    title: "Heroku Enterprise Account restricts member email domains to organisation-owned domains",
    statement: "Heroku Enterprise Account required_email_domains and non-exempt member emails must be restricted to operator-approved organisational domains.",
};

pub const TEAM_APPS_LOCKED: RuleIdentity = RuleIdentity {
    id: "heroku-team-apps-locked",
    version: "heroku-team-apps-locked@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-team-apps-locked",
    record_addressed: true,
    title: "Production Heroku Team apps are locked to require explicit per-app permissions",
    statement: "Every active in-scope Heroku Team app must be locked so new team members cannot modify the app without explicit permissions.",
};

pub const STALE_TEAM_INVITATIONS: RuleIdentity = RuleIdentity {
    id: "heroku-stale-team-invitations",
    version: "heroku-stale-team-invitations@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-stale-invitations",
    record_addressed: true,
    title: "No pending Heroku Team invitation remains open past the allowed age",
    statement: "No pending Heroku Team invitation may remain open longer than the operator's maximum allowed invitation age.",
};

pub const CONNECTOR_OAUTH_TOKENS_SCOPED_AND_ROTATED: RuleIdentity = RuleIdentity {
    id: "heroku-connector-account-oauth-tokens-scoped-and-rotated",
    version: "heroku-connector-account-oauth-tokens-scoped-and-rotated@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-oauth-tokens",
    record_addressed: true,
    title: "Heroku connector account's own OAuth authorizations are least-privilege and rotated",
    statement: "OAuth authorizations on the calling Heroku connector account must hold read-only scopes, stay within the rotation window, and expire when required.",
};

pub const CONNECTOR_NO_STALE_SSH_KEYS: RuleIdentity = RuleIdentity {
    id: "heroku-connector-account-no-stale-ssh-keys",
    version: "heroku-connector-account-no-stale-ssh-keys@1",
    provider: Provider::Heroku,
    permissions: IDENTITY_AND_READ,
    check_prefix: "heroku-ssh-keys",
    record_addressed: true,
    title: "Heroku connector account holds no unapproved or stale SSH keys",
    statement: "The calling Heroku connector account must hold zero SSH keys or only approved fingerprints rotated within the operator's allowed age.",
};

pub const PRIVATE_SPACE_INBOUND_RULESET_RESTRICTED: RuleIdentity = RuleIdentity {
    id: "heroku-private-space-inbound-ruleset-restricted",
    version: "heroku-private-space-inbound-ruleset-restricted@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-space-inbound",
    record_addressed: true,
    title: "Private Spaces do not allow unrestricted inbound traffic from the entire internet",
    statement: "Non-public Heroku Private Spaces and Shield Private Spaces must restrict Trusted IP Ranges and forbid 0.0.0.0/0 or ::/0 allow rules.",
};

pub const PRODUCTION_APPS_IN_PRIVATE_SPACE: RuleIdentity = RuleIdentity {
    id: "heroku-production-apps-in-private-space",
    version: "heroku-production-apps-in-private-space@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-prod-private-space",
    record_addressed: true,
    title: "Production apps run in isolated Private Spaces rather than the Common Runtime",
    statement: "In-scope production Heroku apps must run inside a Private Space (or Shield Private Space when required) rather than the shared Common Runtime.",
};

pub const INTERNAL_APPS_USE_INTERNAL_ROUTING: RuleIdentity = RuleIdentity {
    id: "heroku-internal-apps-use-internal-routing",
    version: "heroku-internal-apps-use-internal-routing@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-internal-routing",
    record_addressed: true,
    title: "Designated internal apps in Cedar Private Spaces use Internal Routing",
    statement: "Designated internal-only Heroku apps in Cedar Private Spaces must have Internal Routing enabled with no public router ingress.",
};

pub const PRIVATE_SPACE_DATA_ADDONS_ISOLATED: RuleIdentity = RuleIdentity {
    id: "heroku-private-space-data-addons-isolated",
    version: "heroku-private-space-data-addons-isolated@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-space-data-addons",
    record_addressed: true,
    title: "Data add-ons on Private Space apps use Private-tier or Shield-tier isolated plans",
    statement: "Heroku Postgres, Key-Value Store, and Kafka add-ons attached to Private Space apps must run on isolated private-* or shield-* plans.",
};

pub const CUSTOM_DOMAINS_TLS_ACTIVE: RuleIdentity = RuleIdentity {
    id: "heroku-custom-domains-tls-active",
    version: "heroku-custom-domains-tls-active@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-custom-domains-tls",
    record_addressed: true,
    title: "Every custom domain on in-scope Heroku apps has active TLS coverage",
    statement: "Every non-exempt custom domain on active Heroku apps must have an issued ACM certificate or a valid SNI TLS endpoint.",
};

pub const SNI_CERTIFICATES_VALID_AND_NOT_EXPIRING: RuleIdentity = RuleIdentity {
    id: "heroku-sni-certificates-valid-and-not-expiring",
    version: "heroku-sni-certificates-valid-and-not-expiring@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-sni-certs",
    record_addressed: true,
    title: "All SNI TLS certificates are CA-signed, not self-signed, and not expiring soon",
    statement: "Every Heroku SNI TLS certificate must be CA-signed, not self-signed, currently valid, and remain valid past the operator's expiry threshold.",
};

pub const PRIVATE_SPACE_TLS_CIPHER_SUITE_MODERN: RuleIdentity = RuleIdentity {
    id: "heroku-private-space-tls-cipher-suite-modern",
    version: "heroku-private-space-tls-cipher-suite-modern@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-space-tls-ciphers",
    record_addressed: true,
    title: "Cedar Private Space apps enable an approved modern TLS cipher suite feature",
    statement: "Active Cedar Private Space apps must enable spaces-tls-modern or spaces-tls-salesforce and must not enable deprecated TLS cipher features.",
};

pub const POSTGRES_PRODUCTION_TIER_ROLLBACK_CAPABLE: RuleIdentity = RuleIdentity {
    id: "heroku-postgres-production-tier-rollback-capable",
    version: "heroku-postgres-production-tier-rollback-capable@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-pg-rollback",
    record_addressed: true,
    title: "Production Heroku Postgres databases run on Standard tier or higher for Rollback",
    statement: "Every Heroku Postgres add-on attached to a production app must run on a Standard-tier or higher plan supporting Continuous Protection Rollback.",
};

pub const POSTGRES_HIGH_AVAILABILITY_TIER: RuleIdentity = RuleIdentity {
    id: "heroku-postgres-high-availability-tier",
    version: "heroku-postgres-high-availability-tier@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-pg-ha",
    record_addressed: true,
    title: "Production Heroku Postgres databases run on a High Availability plan tier",
    statement: "Production Heroku Postgres databases in HA-enabled workspaces must run on a High Availability multi-AZ failover plan tier.",
};

pub const KVS_PERSISTENCE_AND_HA_TIER: RuleIdentity = RuleIdentity {
    id: "heroku-kvs-persistence-and-ha-tier",
    version: "heroku-kvs-persistence-and-ha-tier@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-kvs-ha",
    record_addressed: true,
    title: "Production Heroku Key-Value Store instances use persistent, High Availability plans",
    statement: "Non-ephemeral production Heroku Key-Value Store add-ons in HA-enabled workspaces must run on persistent Premium, Private, or Shield plans rather than mini.",
};

pub const APPS_SUPPORTED_STACK: RuleIdentity = RuleIdentity {
    id: "heroku-apps-supported-stack",
    version: "heroku-apps-supported-stack@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-supported-stack",
    record_addressed: true,
    title: "Active Heroku apps run on a supported, non-deprecated operating system stack",
    statement: "Every active Cedar buildpack app must use a supported stack (both runtime stack and build_stack) listed by GET /stacks.",
};

pub const APPS_LOG_DRAINS_CONFIGURED_AND_ENCRYPTED: RuleIdentity = RuleIdentity {
    id: "heroku-apps-log-drains-configured-and-encrypted",
    version: "heroku-apps-log-drains-configured-and-encrypted@1",
    provider: Provider::Heroku,
    permissions: READ_ONLY,
    check_prefix: "heroku-log-drains",
    record_addressed: true,
    title: "Production Heroku apps forward logs over encrypted, certificate-verified drains",
    statement: "Every production Heroku app must forward logs via an encrypted https:// or certificate-verified syslog+tls:// drain (or Fir HTTPS telemetry drain).",
};

pub const TEAM_ADDON_CONTROLS_ENFORCED: RuleIdentity = RuleIdentity {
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

impl Parameters {
    /// Returns a normalized copy: every string list trimmed, lowercased, sorted, and deduplicated.
    pub fn normalized(&self) -> Self {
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = HerokuInputs)]
pub struct Inputs {
    pub target_id: String,
    pub target_name: String,
    pub observed_at: DateTime<Utc>,
    pub parameters: Parameters,
    #[schema(required = true)]
    pub hr_roster: Option<hr_roster::Roster>,
    #[schema(required = true)]
    pub hr_roster_provider: Option<Provider>,
    #[schema(required = true)]
    pub account: Option<Account>,
    #[schema(required = true)]
    pub account_error: Option<SourceError>,
    pub enterprise_accounts: Vec<EnterpriseAccount>,
    #[schema(required = true)]
    pub enterprise_accounts_error: Option<SourceError>,
    pub enterprise_members: BTreeMap<String, Vec<EnterpriseAccountMember>>,
    pub enterprise_members_errors: BTreeMap<String, SourceError>,
    pub enterprise_archives: BTreeMap<String, Vec<AuditArchive>>,
    pub enterprise_archives_errors: BTreeMap<String, SourceError>,
    pub enterprise_events: BTreeMap<String, AuditEventsDay>,
    pub enterprise_events_errors: BTreeMap<String, SourceError>,
    pub teams: Vec<Team>,
    #[schema(required = true)]
    pub teams_error: Option<SourceError>,
    pub team_members: BTreeMap<String, Vec<TeamMember>>,
    pub team_members_errors: BTreeMap<String, SourceError>,
    pub team_preferences: BTreeMap<String, TeamPreferences>,
    pub team_preferences_errors: BTreeMap<String, SourceError>,
    pub team_invitations: BTreeMap<String, Vec<TeamInvitation>>,
    pub team_invitations_errors: BTreeMap<String, SourceError>,
    pub team_identity_providers: BTreeMap<String, Vec<IdentityProviderDetail>>,
    pub team_identity_providers_errors: BTreeMap<String, SourceError>,
    pub team_apps: BTreeMap<String, Vec<TeamApp>>,
    pub team_apps_errors: BTreeMap<String, SourceError>,
    pub team_addons: BTreeMap<String, Vec<Addon>>,
    pub team_addons_errors: BTreeMap<String, SourceError>,
    pub team_allowed_addon_services: BTreeMap<String, Vec<AllowedAddonService>>,
    pub team_allowed_addon_services_errors: BTreeMap<String, SourceError>,
    pub apps: Vec<App>,
    #[schema(required = true)]
    pub apps_error: Option<SourceError>,
    pub app_collaborators: BTreeMap<String, Vec<Collaborator>>,
    pub app_collaborators_errors: BTreeMap<String, SourceError>,
    pub app_addons: BTreeMap<String, Vec<Addon>>,
    pub app_addons_errors: BTreeMap<String, SourceError>,
    pub app_domains: BTreeMap<String, Vec<Domain>>,
    pub app_domains_errors: BTreeMap<String, SourceError>,
    pub app_sni_endpoints: BTreeMap<String, Vec<SniEndpoint>>,
    pub app_sni_endpoints_errors: BTreeMap<String, SourceError>,
    pub app_features: BTreeMap<String, Vec<AppFeature>>,
    pub app_features_errors: BTreeMap<String, SourceError>,
    pub app_log_drains: BTreeMap<String, Vec<LogDrain>>,
    pub app_log_drains_errors: BTreeMap<String, SourceError>,
    pub app_telemetry_drains: BTreeMap<String, Vec<TelemetryDrain>>,
    pub app_telemetry_drains_errors: BTreeMap<String, SourceError>,
    pub spaces: Vec<Space>,
    #[schema(required = true)]
    pub spaces_error: Option<SourceError>,
    pub space_inbound_rulesets: BTreeMap<String, InboundRuleset>,
    pub space_inbound_rulesets_errors: BTreeMap<String, SourceError>,
    pub space_telemetry_drains: BTreeMap<String, Vec<TelemetryDrain>>,
    pub space_telemetry_drains_errors: BTreeMap<String, SourceError>,
    pub stacks: Vec<Stack>,
    #[schema(required = true)]
    pub stacks_error: Option<SourceError>,
    pub oauth_authorizations: Vec<OAuthAuthorization>,
    #[schema(required = true)]
    pub oauth_authorizations_error: Option<SourceError>,
    pub ssh_keys: Vec<SshKey>,
    #[schema(required = true)]
    pub ssh_keys_error: Option<SourceError>,
}

impl Inputs {
    /// Empty inputs anchored at `observed_at`, useful for initializing collection or test fixtures.
    pub fn empty(observed_at: DateTime<Utc>) -> Self {
        Self {
            target_id: TARGET_DEFAULT.to_owned(),
            target_name: "Heroku".to_owned(),
            observed_at,
            parameters: Parameters::default(),
            hr_roster: None,
            hr_roster_provider: None,
            account: None,
            account_error: None,
            enterprise_accounts: Vec::new(),
            enterprise_accounts_error: None,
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = HerokuRuleAssessment)]
pub struct RuleAssessment {
    pub rule_id: String,
    pub outcome: RuleOutcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub description: String,
}

/// Offline-replayable receipt storing normalized inputs and all 28 assessments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = HerokuReceipt)]
pub struct Receipt {
    pub inputs: Inputs,
    pub assessments: Vec<RuleAssessment>,
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        let results = evaluate_all(&inputs, inputs.observed_at, inputs.observed_at);
        let assessments = results
            .iter()
            .map(|result| RuleAssessment {
                rule_id: result.collection().rule.id.to_owned(),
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

    /// Recomputes every assessment purely from the stored inputs, without touching the network.
    pub fn replay(&self) -> Self {
        Self::new(self.inputs.clone())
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
        SourceError::Authentication | SourceError::Unavailable | SourceError::InvalidResponse => {
            CoverageReason::SourceUnavailable
        }
    }
}

/// Evaluates all 28 read-only Heroku compliance rules deterministically from `inputs`.
pub fn evaluate_all(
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
        let observations = unique_observations(observations);
        CheckResult::new(
            self.collection(rule, scope, coverage),
            outcome,
            observations,
            description.into(),
        )
    }

    /// Returns all active (non-archived) apps from `GET /apps`, enriched with `space.shield` and
    /// `generation` from `GET /spaces` when omitted on the app payload.
    pub(crate) fn active_apps(&self) -> Vec<App> {
        let space_by_id: BTreeMap<&str, &Space> = self
            .inputs
            .spaces
            .iter()
            .map(|space| (space.id.as_str(), space))
            .collect();
        let space_by_name: BTreeMap<String, &Space> = self
            .inputs
            .spaces
            .iter()
            .map(|space| (space.name.to_ascii_lowercase(), space))
            .collect();
        let mut by_id: BTreeMap<String, App> = BTreeMap::new();
        for app in &self.inputs.apps {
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
                        space_ref.shield = Some(space.shield);
                    }
                    if app.generation.is_none() {
                        app.generation = space.generation.clone();
                    }
                }
            }
            by_id.insert(app.id.clone(), app);
        }
        // Include active team apps absent from GET /apps so per-team listings still enrich coverage.
        for team_apps in self.inputs.team_apps.values() {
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
                        sref.shield = Some(space.shield);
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
