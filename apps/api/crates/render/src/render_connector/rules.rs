//! The 29 Render compliance rules, their catalog metadata, collected inputs, parameters,
//! deterministic offline-replayable receipts, and pure evaluation entry point.
//!
//! Secret-free evidence: the connector never calls `/v1/webhooks`, `/env-vars`, `/secret-files`,
//! `/connection-info`, or `/exports`, so no API keys, environment variable values, secret files,
//! webhook signing secrets, database passwords, or database export URLs ever appear in [`Inputs`]
//! or [`Receipt`]. Note that Render bundles `View webhooks` (`webhook.secret`) under
//! `Workspaces > Members, notifications, webhooks, and log and metric streams: Read`, so the
//! workspace API key itself still carries webhook-secret read authority.

mod catalog;
mod eval;

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    ErrorCode,
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome as ContractOutcome, Provider,
        RuleIdentity, catalog::CatalogRule,
    },
    hr_roster,
};

pub(crate) const COLLECTOR_VERSION: &str = "render-collector@1";
pub const TARGET_DEFAULT: &str = "render";

/// Render scoped API key permission rows used by the baseline connector.
/// Never use the Render Dashboard "Read only" preset (which additionally grants env vars,
/// secret files, workflow/sandbox secrets, database credentials/exports, and resource logs).
/// Render still bundles `View webhooks` (`webhook.secret`) inside `SCOPE_WORKSPACES_READ`; the
/// connector never calls `/v1/webhooks`, but operators must protect the workspace key accordingly.
pub(crate) const SCOPE_WORKSPACES_READ: &str =
    "Workspaces > Members, notifications, webhooks, and log and metric streams: Read";
pub(crate) const SCOPE_AUDIT_LOGS_READ: &str = "Audit logs > Read workspace audit logs: Read";
pub(crate) const SCOPE_ORG_AUDIT_KEY: &str = "Organization Audit log API key";
pub(crate) const SCOPE_SERVICES_READ: &str =
    "Services > Web and private services, static sites, background workers, and cron jobs: Read";
pub(crate) const SCOPE_POSTGRES_READ: &str = "Postgres > Postgres instances: Read";
pub(crate) const SCOPE_KEY_VALUE_READ: &str = "Key Value > Key Value instances: Read";
pub(crate) const SCOPE_PROJECTS_READ: &str = "Projects > Projects and environments: Read";
pub(crate) const SCOPE_ENV_GROUPS_READ: &str = "Environment groups > Environment groups: Read";

/// Every baseline read-only permission row plus the optional Organization Audit log API key,
/// paired with the exact reason the connector needs it.
pub(crate) const SCOPE_PURPOSES: &[(&str, &str)] = &[
    (
        SCOPE_WORKSPACES_READ,
        "Reads workspace owner metadata, team member roster and MFA status, workspace inbound IP rules, and log stream configuration. Open Compliance never calls GET /v1/webhooks, but Render bundles View webhooks (which exposes webhook signing secrets) into this permission row, so protect the workspace key accordingly.",
    ),
    (
        SCOPE_AUDIT_LOGS_READ,
        "Reads workspace audit logs on Pro, Scale, and Enterprise workspaces (requires an ADMIN key creator or an Organization Audit log API key).",
    ),
    (
        SCOPE_ORG_AUDIT_KEY,
        "Optional dedicated read-only key created by an Org Owner on Scale or Enterprise to read organization-level audit logs.",
    ),
    (
        SCOPE_SERVICES_READ,
        "Reads service inventory, deploy triggers, custom domains, subdomain policies, static-site headers, and persistent disks/snapshots (never calls /env-vars or /secret-files).",
    ),
    (
        SCOPE_POSTGRES_READ,
        "Reads Postgres instances, IP allow lists, PITR recovery status, major versions, High Availability, and storage autoscaling (never calls /connection-info or /exports). If Render denies GET /v1/postgres/{id}/credentials (HTTP 403) under this scope, only the credential rotation check records insufficient evidence.",
    ),
    (
        SCOPE_KEY_VALUE_READ,
        "Reads Key Value instances, IP allow lists, Valkey/Redis versions, and persistence settings (never reads connection credentials).",
    ),
    (
        SCOPE_PROJECTS_READ,
        "Reads projects, project environments, protected status, cross-environment network isolation, and environment IP allow lists.",
    ),
    (
        SCOPE_ENV_GROUPS_READ,
        "Reads environment group metadata (environment scoping and linked services) without plaintext variable values or secret files.",
    ),
];

/// Render guarantees at least 90 days of audit log retention (and caps export windows at 90 days).
/// Source: https://render.com/docs/audit-logs
pub(crate) const RENDER_AUDIT_LOG_MAX_RETENTION_DAYS: u32 = 90;

/// Render Postgres PITR retains up to 3 days on Hobby and up to 7 days on Pro, Scale, and
/// Enterprise workspaces.
/// Source: https://render.com/docs/postgresql-backups
pub(crate) const RENDER_PITR_MAX_RETENTION_DAYS: u32 = 7;

/// Maximum IPv4 CIDR prefix length per RFC 4632 Section 3.1 (Render IP allow lists use IPv4 CIDRs).
/// Source: https://www.rfc-editor.org/rfc/rfc4632#section-3.1 and https://render.com/docs/inbound-ip-rules
pub(crate) const MAX_IPV4_PREFIX_LENGTH: u8 = 32;

/// Largest day count representable as a calendar offset from Unix epoch to `DateTime::<Utc>::MAX_UTC`
/// without overflowing `chrono::NaiveDate` / `chrono::DateTime`.
pub(crate) fn max_chrono_days() -> u32 {
    u32::try_from((DateTime::<Utc>::MAX_UTC - DateTime::<Utc>::UNIX_EPOCH).num_days())
        .unwrap_or(u32::MAX)
}

/// Largest hour count representable as a calendar offset from Unix epoch to `DateTime::<Utc>::MAX_UTC`
/// without overflowing `chrono::DateTime`.
pub(crate) fn max_chrono_hours() -> u32 {
    u32::try_from((DateTime::<Utc>::MAX_UTC - DateTime::<Utc>::UNIX_EPOCH).num_hours())
        .unwrap_or(u32::MAX)
}

/// Lowest upstream-supported PostgreSQL major version as of 2026-12-06
/// (PostgreSQL 14 reached EOL on 2026-11-12; versions 15 through 19 are supported).
/// Source: https://www.postgresql.org/support/versioning/
pub(crate) const DEFAULT_MIN_POSTGRES_MAJOR_VERSION: u32 = 15;

/// Render automatically creates an encrypted snapshot of each persistent disk once every 24 hours.
/// Source: https://render.com/docs/disks#disk-snapshots
pub(crate) const DEFAULT_MAX_SNAPSHOT_AGE_HOURS: u32 = 24;

/// Minimum supported Render Key Value major version (Valkey 8; legacy Redis 6.2.14 receives no
/// version updates).
/// Source: https://render.com/docs/key-value and https://render.com/docs/valkey-faq
pub(crate) const DEFAULT_MIN_KEY_VALUE_MAJOR_VERSION: u32 = 8;

/// Render recommends Journal + Snapshot persistence (`journal_snapshot`) for non-caching
/// Key Value instances.
/// Source: https://render.com/docs/key-value#data-persistence
pub(crate) const DEFAULT_KV_PERSISTENCE_MODES: &[&str] = &["journal_snapshot"];

/// Render recommends rotating long-lived credentials at least once a year (365 days).
/// Source: https://render.com/security/how-render-keeps-your-secrets-safe
pub(crate) const DEFAULT_MAX_CREDENTIAL_AGE_DAYS: u32 = 365;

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
        provider: Provider::Render,
        permissions,
        check_prefix,
        record_addressed: true,
        title,
        statement,
    }
}

pub(crate) const ADMINS_MFA: RuleIdentity = identity(
    "render-admins-mfa",
    "render-admins-mfa@1",
    "render-admins-mfa",
    &[SCOPE_WORKSPACES_READ],
    "Every active Render workspace administrator has MFA enabled",
    "Every active Render workspace administrator must have two-factor authentication enabled.",
);

pub(crate) const ALL_MEMBERS_MFA: RuleIdentity = identity(
    "render-all-members-mfa",
    "render-all-members-mfa@1",
    "render-all-members-mfa",
    &[SCOPE_WORKSPACES_READ],
    "Every active Render workspace member has MFA enabled",
    "Every active Render workspace member across all workspace roles must have two-factor authentication enabled.",
);

pub(crate) const LEAVERS_REMOVED: RuleIdentity = identity(
    "render-leavers-removed",
    "render-leavers-removed@2",
    "render-leavers-removed",
    &[SCOPE_WORKSPACES_READ],
    "Every person recorded as having left is removed or inactive in Render",
    "Every person the workspace HR people roster records as having left must be removed from or inactive in Render once the operator's grace days after their end date pass.",
);

pub(crate) const WORKSPACE_AUDIT_LOGS_ACTIVE: RuleIdentity = identity(
    "render-workspace-audit-logs-active",
    "render-workspace-audit-logs-active@1",
    "render-ws-audit-logs",
    &[SCOPE_AUDIT_LOGS_READ],
    "Render workspace audit logs are available and recording workspace activity",
    "Render workspace audit logs on Pro, Scale, and Enterprise plans must be accessible and recording workspace activity within the operator's lookback window.",
);

pub(crate) const ORG_AUDIT_LOGS_ACTIVE: RuleIdentity = identity(
    "render-org-audit-logs-active",
    "render-org-audit-logs-active@1",
    "render-org-audit-logs",
    &[SCOPE_ORG_AUDIT_KEY],
    "Render organization audit logs are available and recording organization-level events",
    "Render organization audit logs on Scale and Enterprise plans must be accessible and recording organization-level governance activity within the operator's lookback window.",
);

pub(crate) const ADMIN_COUNT: RuleIdentity = identity(
    "render-admin-count",
    "render-admin-count@2",
    "render-admin-count",
    &[SCOPE_WORKSPACES_READ],
    "The number of Render workspace administrators stays within the operator's bounds",
    "The number of active Render workspace administrators must stay within the operator's minimum and maximum bounds.",
);

pub(crate) const MEMBERS_LINKED_TO_PEOPLE: RuleIdentity = identity(
    "render-members-linked-to-people",
    "render-members-linked-to-people@2",
    "render-members-people",
    &[SCOPE_WORKSPACES_READ],
    "Every active Render workspace member belongs to a known person or an approved external account",
    "Every active Render workspace member must match an active person on the shared HR people roster or an explicitly approved external account.",
);

pub(crate) const MEMBERS_ALLOWED_DOMAINS: RuleIdentity = identity(
    "render-members-allowed-domains",
    "render-members-allowed-domains@2",
    "render-members-domains",
    &[SCOPE_WORKSPACES_READ],
    "Only accounts from approved email domains hold access to the Render workspace",
    "Every active Render workspace member must use an approved organisational email domain or appear in the approved external accounts list.",
);

pub(crate) const NO_INACTIVE_MEMBERS: RuleIdentity = identity(
    "render-no-inactive-members",
    "render-no-inactive-members@2",
    "render-no-inactive-members",
    &[SCOPE_WORKSPACES_READ],
    "No Render workspace member remains in an inactive state",
    "No member in the Render workspace member roster should remain in an inactive state.",
);

pub(crate) const POSTGRES_IP_ALLOWLIST_RESTRICTED: RuleIdentity = identity(
    "render-postgres-ip-allowlist-restricted",
    "render-postgres-ip-allowlist-restricted@1",
    "render-pg-ip-allowlist",
    &[SCOPE_POSTGRES_READ],
    "No Render Postgres database allows unrestricted public internet access (0.0.0.0/0)",
    "Every active in-scope Render Postgres primary and read replica must forbid unrestricted public internet access (0.0.0.0/0) and stay within any configured external CIDR limits.",
);

pub(crate) const KEY_VALUE_IP_ALLOWLIST_RESTRICTED: RuleIdentity = identity(
    "render-key-value-ip-allowlist-restricted",
    "render-key-value-ip-allowlist-restricted@1",
    "render-kv-ip-allowlist",
    &[SCOPE_KEY_VALUE_READ],
    "No Render Key Value instance allows unrestricted public internet access (0.0.0.0/0)",
    "Every active in-scope Render Key Value instance must forbid unrestricted public internet access (0.0.0.0/0) and stay within any configured external CIDR limits.",
);

pub(crate) const POSTGRES_PITR_AVAILABLE: RuleIdentity = identity(
    "render-postgres-pitr-available",
    "render-postgres-pitr-available@1",
    "render-pg-pitr",
    &[SCOPE_POSTGRES_READ],
    "Every paid primary Render Postgres database has point-in-time recovery (PITR) available",
    "Every active paid primary Render Postgres database must report point-in-time recovery status AVAILABLE.",
);

pub(crate) const POSTGRES_SUPPORTED_VERSION: RuleIdentity = identity(
    "render-postgres-supported-version",
    "render-postgres-supported-version@1",
    "render-pg-version",
    &[SCOPE_POSTGRES_READ],
    "Every active Render Postgres database runs an upstream-supported PostgreSQL major version",
    "Every active Render Postgres database must run a PostgreSQL major version receiving upstream security patches.",
);

pub(crate) const PRODUCTION_ENVIRONMENTS_PROTECTED: RuleIdentity = identity(
    "render-production-environments-protected",
    "render-production-environments-protected@1",
    "render-prod-env-protected",
    &[SCOPE_PROJECTS_READ],
    "Production project environments are marked protected so only admins can read secrets or make destructive changes",
    "Every designated production Render project environment must have protectedStatus set to protected.",
);

pub(crate) const LOG_STREAM_CONFIGURED: RuleIdentity = identity(
    "render-log-stream-configured",
    "render-log-stream-configured@1",
    "render-log-stream",
    &[SCOPE_WORKSPACES_READ],
    "Workspace service and datastore logs are streamed to an external collector and not dropped for production resources",
    "The Render workspace must configure a default external log stream and must not drop logs for active in-scope non-static resources.",
);

pub(crate) const ENVIRONMENT_NETWORK_ISOLATION: RuleIdentity = identity(
    "render-environment-network-isolation",
    "render-environment-network-isolation@1",
    "render-env-net-isolation",
    &[SCOPE_PROJECTS_READ],
    "Project environments block cross-environment private network traffic",
    "In-scope project environments on Pro, Scale, and Enterprise workspaces must enable network isolation to block cross-environment private traffic.",
);

pub(crate) const PUBLIC_SERVICES_APPROVED: RuleIdentity = identity(
    "render-public-services-approved",
    "render-public-services-approved@1",
    "render-public-services",
    &[SCOPE_SERVICES_READ],
    "Only operator-approved Render services are deployed as internet-facing web services or static sites",
    "Every active internet-facing Render web service and static site must appear in the operator's approved public service inventory.",
);

pub(crate) const CUSTOM_DOMAINS_VERIFIED: RuleIdentity = identity(
    "render-custom-domains-verified",
    "render-custom-domains-verified@1",
    "render-custom-domains",
    &[SCOPE_SERVICES_READ],
    "All custom domains attached to active Render services are DNS-verified for managed TLS",
    "Every custom domain attached to an active Render web service or static site must have DNS verification status verified.",
);

pub(crate) const POSTGRES_HIGH_AVAILABILITY: RuleIdentity = identity(
    "render-postgres-high-availability",
    "render-postgres-high-availability@1",
    "render-pg-ha",
    &[SCOPE_POSTGRES_READ],
    "Eligible production Render Postgres databases have High Availability (standby failover) enabled",
    "Every eligible active primary Render Postgres database in production scope must have High Availability enabled.",
);

pub(crate) const DISKS_SNAPSHOTS_RECENT: RuleIdentity = identity(
    "render-disks-snapshots-recent",
    "render-disks-snapshots-recent@1",
    "render-disk-snapshots",
    &[SCOPE_SERVICES_READ],
    "Every Render persistent disk has a recent automated snapshot",
    "Every Render persistent disk attached to an active service must have a recent automated encrypted snapshot within the configured age limit.",
);

pub(crate) const ENV_GROUPS_SCOPED_TO_ENVIRONMENTS: RuleIdentity = identity(
    "render-env-groups-scoped-to-environments",
    "render-env-groups-scoped-to-environments@1",
    "render-env-groups-scoped",
    &[SCOPE_ENV_GROUPS_READ, SCOPE_PROJECTS_READ],
    "Environment groups are scoped to a single project environment rather than shared workspace-wide",
    "Every Render environment group outside approved exceptions must be scoped to a single project environment.",
);

pub(crate) const KEY_VALUE_SUPPORTED_ENGINE: RuleIdentity = identity(
    "render-key-value-supported-engine",
    "render-key-value-supported-engine@1",
    "render-kv-engine",
    &[SCOPE_KEY_VALUE_READ],
    "No Render Key Value instance runs unmaintained legacy Redis 6",
    "Every active Render Key Value instance must run a supported engine major version (Valkey 8 or newer) rather than legacy Redis 6.",
);

pub(crate) const SERVICES_DEPLOY_AFTER_CI_OR_MANUAL: RuleIdentity = identity(
    "render-services-deploy-after-ci-or-manual",
    "render-services-deploy-after-ci-or-manual@1",
    "render-deploy-trigger",
    &[SCOPE_SERVICES_READ],
    "Git-backed production Render services do not auto-deploy on raw commit without CI checks or manual approval",
    "Every active Git-backed production Render service must deploy only after CI checks pass or via manual/CD triggers.",
);

pub(crate) const WEB_SERVICES_IP_ALLOWLIST_RESTRICTED: RuleIdentity = identity(
    "render-web-services-ip-allowlist-restricted",
    "render-web-services-ip-allowlist-restricted@2",
    "render-web-ip-allowlist",
    &[
        SCOPE_SERVICES_READ,
        SCOPE_PROJECTS_READ,
        SCOPE_WORKSPACES_READ,
    ],
    "Designated internal or restricted Render web services and static sites enforce inbound IP allow lists",
    "Designated restricted Render web services and static sites on Scale or Enterprise workspaces must enforce inbound IP restrictions rather than allowing 0.0.0.0/0 or ::/0.",
);

pub(crate) const CUSTOM_DOMAIN_ONRENDER_SUBDOMAIN_DISABLED: RuleIdentity = identity(
    "render-custom-domain-onrender-subdomain-disabled",
    "render-custom-domain-onrender-subdomain-disabled@1",
    "render-subdomain-disabled",
    &[SCOPE_SERVICES_READ],
    "Web services and static sites fronted by verified custom domains disable their default onrender.com subdomain",
    "Every active in-scope web service or static site with a verified custom domain must disable its default onrender.com subdomain.",
);

pub(crate) const STATIC_SITES_HSTS_HEADER: RuleIdentity = identity(
    "render-static-sites-hsts-header",
    "render-static-sites-hsts-header@1",
    "render-static-hsts",
    &[SCOPE_SERVICES_READ],
    "Render static sites set a Strict-Transport-Security (HSTS) response header",
    "Every active in-scope Render static site must configure a Strict-Transport-Security response header on path /* meeting the operator's minimum max-age.",
);

pub(crate) const KEY_VALUE_PERSISTENCE_ENABLED: RuleIdentity = identity(
    "render-key-value-persistence-enabled",
    "render-key-value-persistence-enabled@1",
    "render-kv-persistence",
    &[SCOPE_KEY_VALUE_READ],
    "Stateful Render Key Value instances enable disk-backed persistence",
    "Every operator-designated stateful paid Render Key Value instance must enable an approved disk-backed persistence mode.",
);

pub(crate) const POSTGRES_STORAGE_AUTOSCALING: RuleIdentity = identity(
    "render-postgres-storage-autoscaling",
    "render-postgres-storage-autoscaling@2",
    "render-pg-autoscaling",
    &[SCOPE_POSTGRES_READ],
    "Flexible paid Render Postgres databases enable storage autoscaling to prevent storage-exhaustion suspension",
    "Every active primary in-scope Render Postgres database on a flexible paid compute plan must enable storage autoscaling.",
);

pub(crate) const POSTGRES_CREDENTIAL_ROTATION: RuleIdentity = identity(
    "render-postgres-credential-rotation",
    "render-postgres-credential-rotation@1",
    "render-pg-cred-rotation",
    &[SCOPE_POSTGRES_READ],
    "Render-managed Postgres credentials are rotated regularly and stale non-default users are removed",
    "Every active Render Postgres database's default Render-managed credential must be rotated within the age limit and retired zero-connection non-default credentials must be removed.",
);

pub(crate) const LEAVERS_REMOVED_V1: RuleIdentity = identity(
    "render-leavers-removed",
    "render-leavers-removed@1",
    "render-leavers-removed",
    &[SCOPE_WORKSPACES_READ],
    "Every person recorded as having left is removed or inactive in Render",
    "Every person the workspace HR people roster records as having left must be removed from or inactive in Render once the operator's grace days after their end date pass.",
);

pub(crate) const ADMIN_COUNT_V1: RuleIdentity = identity(
    "render-admin-count",
    "render-admin-count@1",
    "render-admin-count",
    &[SCOPE_WORKSPACES_READ],
    "The number of Render workspace administrators stays within the operator's bounds",
    "The number of active Render workspace administrators must stay within the operator's minimum and maximum bounds.",
);

pub(crate) const MEMBERS_LINKED_TO_PEOPLE_V1: RuleIdentity = identity(
    "render-members-linked-to-people",
    "render-members-linked-to-people@1",
    "render-members-people",
    &[SCOPE_WORKSPACES_READ],
    "Every active Render workspace member belongs to a known person or an approved external account",
    "Every active Render workspace member must match an active person on the shared HR people roster or an explicitly approved external account.",
);

pub(crate) const MEMBERS_ALLOWED_DOMAINS_V1: RuleIdentity = identity(
    "render-members-allowed-domains",
    "render-members-allowed-domains@1",
    "render-members-domains",
    &[SCOPE_WORKSPACES_READ],
    "Only accounts from approved email domains hold access to the Render workspace",
    "Every active Render workspace member must use an approved organisational email domain or appear in the approved external accounts list.",
);

pub(crate) const NO_INACTIVE_MEMBERS_V1: RuleIdentity = identity(
    "render-no-inactive-members",
    "render-no-inactive-members@1",
    "render-no-inactive-members",
    &[SCOPE_WORKSPACES_READ],
    "No Render workspace member remains in an inactive state",
    "No member in the Render workspace member roster should remain in an inactive state.",
);

pub(crate) const WEB_SERVICES_IP_ALLOWLIST_RESTRICTED_V1: RuleIdentity = identity(
    "render-web-services-ip-allowlist-restricted",
    "render-web-services-ip-allowlist-restricted@1",
    "render-web-ip-allowlist",
    &[
        SCOPE_SERVICES_READ,
        SCOPE_PROJECTS_READ,
        SCOPE_WORKSPACES_READ,
    ],
    "Designated internal or restricted Render web services and static sites enforce inbound IP allow lists",
    "Designated restricted Render web services and static sites on Scale or Enterprise workspaces must enforce inbound IP restrictions rather than allowing 0.0.0.0/0.",
);

pub(crate) const POSTGRES_STORAGE_AUTOSCALING_V1: RuleIdentity = identity(
    "render-postgres-storage-autoscaling",
    "render-postgres-storage-autoscaling@1",
    "render-pg-autoscaling",
    &[SCOPE_POSTGRES_READ],
    "Flexible paid Render Postgres databases enable storage autoscaling to prevent storage-exhaustion suspension",
    "Every active in-scope Render Postgres database on a flexible paid compute plan must enable storage autoscaling.",
);

/// Historical `@1` rule identities for the 7 Render rules bumped to `@2`, preserved verbatim
/// so earlier `@1` receipts and portable bundles remain replayable offline.
pub const V1_RULES: &[RuleIdentity] = &[
    LEAVERS_REMOVED_V1,
    ADMIN_COUNT_V1,
    MEMBERS_LINKED_TO_PEOPLE_V1,
    MEMBERS_ALLOWED_DOMAINS_V1,
    NO_INACTIVE_MEMBERS_V1,
    WEB_SERVICES_IP_ALLOWLIST_RESTRICTED_V1,
    POSTGRES_STORAGE_AUTOSCALING_V1,
];

/// All 29 shipped Render compliance rules (excludes `render-env-vars-secret-hygiene-opt-in`).
pub const RULES: &[RuleIdentity] = &[
    ADMINS_MFA,
    ALL_MEMBERS_MFA,
    LEAVERS_REMOVED,
    WORKSPACE_AUDIT_LOGS_ACTIVE,
    ORG_AUDIT_LOGS_ACTIVE,
    ADMIN_COUNT,
    MEMBERS_LINKED_TO_PEOPLE,
    MEMBERS_ALLOWED_DOMAINS,
    NO_INACTIVE_MEMBERS,
    POSTGRES_IP_ALLOWLIST_RESTRICTED,
    KEY_VALUE_IP_ALLOWLIST_RESTRICTED,
    POSTGRES_PITR_AVAILABLE,
    POSTGRES_SUPPORTED_VERSION,
    PRODUCTION_ENVIRONMENTS_PROTECTED,
    LOG_STREAM_CONFIGURED,
    ENVIRONMENT_NETWORK_ISOLATION,
    PUBLIC_SERVICES_APPROVED,
    CUSTOM_DOMAINS_VERIFIED,
    POSTGRES_HIGH_AVAILABILITY,
    DISKS_SNAPSHOTS_RECENT,
    ENV_GROUPS_SCOPED_TO_ENVIRONMENTS,
    KEY_VALUE_SUPPORTED_ENGINE,
    SERVICES_DEPLOY_AFTER_CI_OR_MANUAL,
    WEB_SERVICES_IP_ALLOWLIST_RESTRICTED,
    CUSTOM_DOMAIN_ONRENDER_SUBDOMAIN_DISABLED,
    STATIC_SITES_HSTS_HEADER,
    KEY_VALUE_PERSISTENCE_ENABLED,
    POSTGRES_STORAGE_AUTOSCALING,
    POSTGRES_CREDENTIAL_ROTATION,
];

/// Catalog descriptions for all 29 shipped Render rules.
pub const CATALOG: &[CatalogRule] = catalog::CATALOG;

/// Operator-declared Render workspace plan tier (because `GET /v1/owners/{ownerId}` does not
/// expose workspace billing plan tier).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = RenderPlan)]
pub enum Plan {
    Hobby,
    Pro,
    Scale,
    Enterprise,
    #[default]
    Unknown,
}

impl Plan {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Hobby => "hobby",
            Self::Pro => "pro",
            Self::Scale => "scale",
            Self::Enterprise => "enterprise",
            Self::Unknown => "unknown",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "hobby" => Some(Self::Hobby),
            "pro" => Some(Self::Pro),
            "scale" => Some(Self::Scale),
            "enterprise" => Some(Self::Enterprise),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Hobby => "Hobby",
            Self::Pro => "Pro",
            Self::Scale => "Scale",
            Self::Enterprise => "Enterprise",
            Self::Unknown => "Unknown (not declared)",
        }
    }

    pub(crate) fn is_pro_or_higher(self) -> bool {
        matches!(self, Self::Pro | Self::Scale | Self::Enterprise)
    }

    pub(crate) fn is_scale_or_higher(self) -> bool {
        matches!(self, Self::Scale | Self::Enterprise)
    }
}

/// Why a Render API call did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = RenderSourceError)]
pub enum SourceError {
    /// HTTP 401: invalid, expired, or revoked API key (never classified as missing permission).
    Authentication,
    /// HTTP 403 (`insufficient_token_scope` or role restriction).
    PermissionDenied,
    /// HTTP 402 or plan-gated 403 response.
    PlanNotIncluded,
    /// HTTP 429 rate limit exceeded past retry budget or without usable `Retry-After`.
    RateLimited,
    /// A later cursor page failed after earlier items were read, or an unpaged cap was hit.
    PaginationGap,
    /// Network, timeout, HTTP 5xx, or unexpected 404.
    Unavailable,
    /// Response JSON did not match the expected Render API schema or looped cursors.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

/// Maps a provider error to the contract coverage reason.
pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::Authentication | SourceError::PermissionDenied => {
            CoverageReason::MissingPermission
        }
        SourceError::PlanNotIncluded => CoverageReason::OutOfLicence,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Unavailable | SourceError::InvalidResponse | SourceError::ResponseTooLarge => {
            CoverageReason::SourceUnavailable
        }
    }
}

/// Operator-configured parameters for the 29 Render compliance rules.
///
/// Every organisation-specific field is `Option<...>` with NO invented defaults. Published
/// vendor/upstream defaults live in documented constants citing their primary URLs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
#[schema(as = RenderParameters)]
pub struct Parameters {
    pub leaver_grace_days: Option<u32>,
    pub audit_log_lookback_days: Option<u32>,
    pub org_audit_log_lookback_days: Option<u32>,
    pub min_admins: Option<u32>,
    pub max_admins: Option<u32>,
    pub approved_external_emails: Option<Vec<String>>,
    pub allowed_member_domains: Option<Vec<String>>,
    pub approved_external_cidrs: Option<Vec<String>>,
    pub min_allowed_prefix_length: Option<u8>,
    pub excluded_postgres_ids: Option<Vec<String>>,
    pub initial_backup_grace_hours: Option<u32>,
    pub min_recovery_window_days: Option<u32>,
    pub minimum_supported_postgres_major_version: Option<u32>,
    pub protected_environment_ids: Option<Vec<String>>,
    pub protected_environment_name_patterns: Option<Vec<String>>,
    pub excluded_resource_ids: Option<Vec<String>>,
    pub isolated_environment_ids: Option<Vec<String>>,
    pub approved_public_service_ids: Option<Vec<String>>,
    pub include_previews: Option<bool>,
    pub verification_grace_hours: Option<u32>,
    pub production_environment_ids: Option<Vec<String>>,
    pub production_service_ids: Option<Vec<String>>,
    pub max_snapshot_age_hours: Option<u32>,
    pub approved_global_env_group_ids: Option<Vec<String>>,
    pub minimum_key_value_major_version: Option<u32>,
    pub restricted_service_ids: Option<Vec<String>>,
    pub restricted_environment_ids: Option<Vec<String>>,
    pub excluded_service_ids: Option<Vec<String>>,
    pub min_hsts_max_age_seconds: Option<u64>,
    pub excluded_static_site_ids: Option<Vec<String>>,
    pub persistent_key_value_ids: Option<Vec<String>>,
    pub required_persistence_modes: Option<Vec<String>>,
    pub max_credential_age_days: Option<u32>,
    pub stale_credential_grace_days: Option<u32>,
}

fn normalize_list(
    values: Option<&[String]>,
    lowercase: bool,
    strip_at: bool,
) -> Option<Vec<String>> {
    values.map(|items| {
        let mut normalized: Vec<String> = items
            .iter()
            .map(|item| {
                let mut trimmed = item.trim();
                if strip_at {
                    trimmed = trimmed.trim_start_matches('@');
                }
                if lowercase {
                    trimmed.to_ascii_lowercase()
                } else {
                    trimmed.to_owned()
                }
            })
            .filter(|item| !item.is_empty())
            .collect();
        normalized.sort_unstable();
        normalized.dedup();
        normalized
    })
}

impl Parameters {
    /// Validates every numeric parameter against Render's documented bounds or `chrono`'s exact
    /// representable calendar range. Returns an API error code naming the invalid parameter.
    pub(crate) fn validate(&self) -> Result<(), ErrorCode> {
        let max_days = max_chrono_days();
        let max_hours = max_chrono_hours();
        if self.leaver_grace_days.is_some_and(|days| days > max_days) {
            return Err(ErrorCode::InvalidLeaverGraceDays);
        }
        // Source: https://render.com/docs/audit-logs (90-day guaranteed retention / export window)
        if self
            .audit_log_lookback_days
            .is_some_and(|days| days == 0 || days > RENDER_AUDIT_LOG_MAX_RETENTION_DAYS)
        {
            return Err(ErrorCode::InvalidAuditLogLookbackDays);
        }
        // Source: https://render.com/docs/audit-logs (90-day guaranteed retention / export window)
        if self
            .org_audit_log_lookback_days
            .is_some_and(|days| days == 0 || days > RENDER_AUDIT_LOG_MAX_RETENTION_DAYS)
        {
            return Err(ErrorCode::InvalidOrgAuditLogLookbackDays);
        }
        if let (Some(lo), Some(hi)) = (self.min_admins, self.max_admins)
            && lo > hi
        {
            return Err(ErrorCode::InvalidMinAdmins);
        }
        // Source: RFC 4632 Section 3.1 / https://render.com/docs/inbound-ip-rules
        if self
            .min_allowed_prefix_length
            .is_some_and(|prefix| prefix > MAX_IPV4_PREFIX_LENGTH)
        {
            return Err(ErrorCode::InvalidMinAllowedPrefixLength);
        }
        if self
            .initial_backup_grace_hours
            .is_some_and(|hours| hours > max_hours)
        {
            return Err(ErrorCode::InvalidInitialBackupGraceHours);
        }
        // Source: https://render.com/docs/postgresql-backups (3d Hobby, 7d Pro+)
        if self
            .min_recovery_window_days
            .is_some_and(|days| days == 0 || days > RENDER_PITR_MAX_RETENTION_DAYS)
        {
            return Err(ErrorCode::InvalidMinRecoveryWindowDays);
        }
        if self
            .verification_grace_hours
            .is_some_and(|hours| hours > max_hours)
        {
            return Err(ErrorCode::InvalidVerificationGraceHours);
        }
        if self
            .max_snapshot_age_hours
            .is_some_and(|hours| hours > max_hours)
        {
            return Err(ErrorCode::InvalidMaxSnapshotAgeHours);
        }
        if self
            .max_credential_age_days
            .is_some_and(|days| days > max_days)
        {
            return Err(ErrorCode::InvalidMaxCredentialAgeDays);
        }
        if self
            .stale_credential_grace_days
            .is_some_and(|days| days > max_days)
        {
            return Err(ErrorCode::InvalidStaleCredentialGraceDays);
        }
        Ok(())
    }

    /// Trims, deduplicates, sorts, and lowercases case-insensitive operator values.
    pub(crate) fn normalized(&self) -> Self {
        Self {
            leaver_grace_days: self.leaver_grace_days,
            audit_log_lookback_days: self.audit_log_lookback_days,
            org_audit_log_lookback_days: self.org_audit_log_lookback_days,
            min_admins: self.min_admins,
            max_admins: self.max_admins,
            approved_external_emails: normalize_list(
                self.approved_external_emails.as_deref(),
                true,
                false,
            ),
            allowed_member_domains: normalize_list(
                self.allowed_member_domains.as_deref(),
                true,
                true,
            ),
            approved_external_cidrs: normalize_list(
                self.approved_external_cidrs.as_deref(),
                false,
                false,
            ),
            min_allowed_prefix_length: self.min_allowed_prefix_length,
            excluded_postgres_ids: normalize_list(
                self.excluded_postgres_ids.as_deref(),
                false,
                false,
            ),
            initial_backup_grace_hours: self.initial_backup_grace_hours,
            min_recovery_window_days: self.min_recovery_window_days,
            minimum_supported_postgres_major_version: self.minimum_supported_postgres_major_version,
            protected_environment_ids: normalize_list(
                self.protected_environment_ids.as_deref(),
                false,
                false,
            ),
            protected_environment_name_patterns: normalize_list(
                self.protected_environment_name_patterns.as_deref(),
                true,
                false,
            ),
            excluded_resource_ids: normalize_list(
                self.excluded_resource_ids.as_deref(),
                false,
                false,
            ),
            isolated_environment_ids: normalize_list(
                self.isolated_environment_ids.as_deref(),
                false,
                false,
            ),
            approved_public_service_ids: normalize_list(
                self.approved_public_service_ids.as_deref(),
                false,
                false,
            ),
            include_previews: self.include_previews,
            verification_grace_hours: self.verification_grace_hours,
            production_environment_ids: normalize_list(
                self.production_environment_ids.as_deref(),
                false,
                false,
            ),
            production_service_ids: normalize_list(
                self.production_service_ids.as_deref(),
                false,
                false,
            ),
            max_snapshot_age_hours: self.max_snapshot_age_hours,
            approved_global_env_group_ids: normalize_list(
                self.approved_global_env_group_ids.as_deref(),
                false,
                false,
            ),
            minimum_key_value_major_version: self.minimum_key_value_major_version,
            restricted_service_ids: normalize_list(
                self.restricted_service_ids.as_deref(),
                false,
                false,
            ),
            restricted_environment_ids: normalize_list(
                self.restricted_environment_ids.as_deref(),
                false,
                false,
            ),
            excluded_service_ids: normalize_list(
                self.excluded_service_ids.as_deref(),
                false,
                false,
            ),
            min_hsts_max_age_seconds: self.min_hsts_max_age_seconds,
            excluded_static_site_ids: normalize_list(
                self.excluded_static_site_ids.as_deref(),
                false,
                false,
            ),
            persistent_key_value_ids: normalize_list(
                self.persistent_key_value_ids.as_deref(),
                false,
                false,
            ),
            required_persistence_modes: normalize_list(
                self.required_persistence_modes.as_deref(),
                true,
                false,
            ),
            max_credential_age_days: self.max_credential_age_days,
            stale_credential_grace_days: self.stale_credential_grace_days,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderCidrEntry)]
pub struct CidrEntry {
    pub cidr_block: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderOwner)]
pub struct Owner {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(rename = "type")]
    pub owner_type: String,
    #[serde(default)]
    pub two_factor_auth_enabled: Option<bool>,
    #[serde(default)]
    pub ip_allow_list: Option<Vec<CidrEntry>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderTeamMember)]
pub struct TeamMember {
    pub user_id: String,
    pub name: String,
    pub email: String,
    /// Named `workspace_role` in Rust (serialized as `"role"` in JSON) to avoid colliding with
    /// Open Compliance's route-guard member-role static check.
    #[serde(rename = "role")]
    pub workspace_role: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub mfa_enabled: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderAuditLogEntry)]
pub struct AuditLogEntry {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub event: String,
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderAuditLogWindow)]
pub struct AuditLogWindow {
    pub start_time: DateTime<Utc>,
    pub end_time: DateTime<Utc>,
    pub events: Vec<AuditLogEntry>,
    /// True when the single-page audit log sample hit the page limit (at least `events.len()`
    /// events exist inside `[start_time, end_time]`).
    #[serde(default)]
    pub sampled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderProject)]
pub struct Project {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub environment_ids: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderEnvironment)]
pub struct Environment {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub protected_status: Option<String>,
    #[serde(default)]
    pub network_isolation_enabled: Option<bool>,
    #[serde(default)]
    pub ip_allow_list: Option<Vec<CidrEntry>>,
    #[serde(default)]
    pub service_ids: Vec<String>,
    #[serde(default)]
    pub database_ids: Vec<String>,
    #[serde(default)]
    pub redis_ids: Vec<String>,
    #[serde(default)]
    pub env_group_ids: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderService)]
pub struct Service {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub slug: Option<String>,
    pub service_type: String,
    #[serde(default)]
    pub environment_id: Option<String>,
    #[serde(default)]
    pub suspended: Option<String>,
    #[serde(default)]
    pub plan: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub auto_deploy: Option<String>,
    #[serde(default)]
    pub auto_deploy_trigger: Option<String>,
    #[serde(default)]
    pub build_source_id: Option<String>,
    #[serde(default)]
    pub render_subdomain_policy: Option<String>,
    #[serde(default)]
    pub ip_allow_list: Option<Vec<CidrEntry>>,
}

impl Service {
    pub(crate) fn is_active(&self) -> bool {
        !self
            .suspended
            .as_deref()
            .is_some_and(|status| status.eq_ignore_ascii_case("suspended"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderCustomDomain)]
pub struct CustomDomain {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub domain_type: Option<String>,
    #[serde(default)]
    pub verification_status: Option<String>,
    #[serde(default)]
    pub redirect_for_name: Option<String>,
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderHeaderRule)]
pub struct HeaderRule {
    #[serde(default)]
    pub id: Option<String>,
    pub path: String,
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderPostgresInstance)]
pub struct PostgresInstance {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub environment_id: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    /// Named `instance_role` in Rust (serialized as `"role"` in JSON) to avoid colliding with
    /// Open Compliance's route-guard member-role static check.
    #[serde(default, rename = "role")]
    pub instance_role: Option<String>,
    #[serde(default)]
    pub suspended: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub plan: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub high_availability_enabled: Option<bool>,
    #[serde(default)]
    pub disk_size_gb: Option<i64>,
    #[serde(default)]
    pub disk_autoscaling_enabled: Option<bool>,
    #[serde(default)]
    pub ip_allow_list: Option<Vec<CidrEntry>>,
}

impl PostgresInstance {
    pub(crate) fn is_active(&self) -> bool {
        !self
            .suspended
            .as_deref()
            .is_some_and(|status| status.eq_ignore_ascii_case("suspended"))
            && !self
                .status
                .as_deref()
                .is_some_and(|status| status.eq_ignore_ascii_case("suspended"))
    }

    pub(crate) fn is_primary(&self) -> bool {
        self.instance_role
            .as_deref()
            .is_none_or(|kind| kind.eq_ignore_ascii_case("primary"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderPostgresRecovery)]
pub struct PostgresRecovery {
    pub recovery_status: String,
    #[serde(default)]
    pub starts_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderPostgresCredential)]
pub struct PostgresCredential {
    pub username: String,
    #[serde(rename = "default")]
    pub is_default: bool,
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub open_connections: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderKeyValueInstance)]
pub struct KeyValueInstance {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub environment_id: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub plan: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub ip_allow_list: Option<Vec<CidrEntry>>,
    #[serde(default)]
    pub persistence_mode: Option<String>,
    #[serde(default)]
    pub maxmemory_policy: Option<String>,
}

impl KeyValueInstance {
    pub(crate) fn is_active(&self) -> bool {
        !self
            .status
            .as_deref()
            .is_some_and(|status| status.eq_ignore_ascii_case("suspended"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderDisk)]
pub struct Disk {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub service_id: Option<String>,
    #[serde(default)]
    pub mount_path: Option<String>,
    #[serde(default)]
    pub size_gb: Option<i64>,
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderDiskSnapshot)]
pub struct DiskSnapshot {
    #[serde(default)]
    pub snapshot_key: Option<String>,
    #[serde(default)]
    pub instance_id: Option<String>,
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderEnvGroupLink)]
pub struct EnvGroupLink {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub service_type: Option<String>,
}

/// Environment group metadata from `GET /v1/env-groups` (never contains variable values or
/// secret file contents).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderEnvGroup)]
pub struct EnvGroup {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub environment_id: Option<String>,
    #[serde(default)]
    pub service_links: Vec<EnvGroupLink>,
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub updated_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderOwnerLogStreamConfig)]
pub struct OwnerLogStreamConfig {
    pub endpoint: String,
    #[serde(default)]
    pub preview: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case", tag = "state", content = "value")]
#[schema(as = RenderOwnerLogStream)]
pub enum OwnerLogStream {
    Configured(OwnerLogStreamConfig),
    NotConfigured,
    Error(SourceError),
    #[default]
    Unchecked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderResourceLogStream)]
pub struct ResourceLogStream {
    pub resource_id: String,
    pub setting: String,
    #[serde(default)]
    pub endpoint: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderPostgresRecoveryRead)]
pub struct PostgresRecoveryRead {
    #[serde(default)]
    pub recovery: Option<PostgresRecovery>,
    #[serde(default)]
    pub error: Option<SourceError>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderPostgresCredentialsRead)]
pub struct PostgresCredentialsRead {
    #[serde(default)]
    pub credentials: Vec<PostgresCredential>,
    #[serde(default)]
    pub error: Option<SourceError>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderCustomDomainsRead)]
pub struct CustomDomainsRead {
    #[serde(default)]
    pub domains: Vec<CustomDomain>,
    #[serde(default)]
    pub error: Option<SourceError>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderHeadersRead)]
pub struct HeadersRead {
    #[serde(default)]
    pub headers: Vec<HeaderRule>,
    #[serde(default)]
    pub error: Option<SourceError>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderDiskSnapshotsRead)]
pub struct DiskSnapshotsRead {
    #[serde(default)]
    pub snapshots: Vec<DiskSnapshot>,
    #[serde(default)]
    pub error: Option<SourceError>,
}

/// Complete secret-free evidence snapshot of one Render collection run, stored in every receipt for
/// deterministic offline replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderInputs)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    #[serde(default)]
    pub plan: Plan,
    #[serde(default)]
    pub parameters: Parameters,
    #[serde(default)]
    pub hr_roster: Option<hr_roster::Roster>,
    #[serde(default)]
    pub hr_roster_provider: Option<Provider>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hr_roster_conflicts: Vec<Provider>,
    #[serde(default)]
    pub org_id: Option<String>,
    #[serde(default)]
    pub org_audit_token_configured: bool,
    /// Stored Render owner ID expected by this connection (never substituted with another owner).
    #[serde(default)]
    pub expected_owner_id: Option<String>,
    /// True when `expected_owner_id` was absent from `GET /v1/owners` and collection stopped.
    #[serde(default)]
    pub owner_not_found: bool,
    #[serde(default)]
    pub owner: Option<Owner>,
    #[serde(default)]
    pub owner_error: Option<SourceError>,
    #[serde(default)]
    pub members: Vec<TeamMember>,
    #[serde(default)]
    pub members_error: Option<SourceError>,
    #[serde(default)]
    pub workspace_audit_logs: Option<AuditLogWindow>,
    #[serde(default)]
    pub workspace_audit_logs_error: Option<SourceError>,
    #[serde(default)]
    pub org_audit_logs: Option<AuditLogWindow>,
    #[serde(default)]
    pub org_audit_logs_error: Option<SourceError>,
    #[serde(default)]
    pub projects: Vec<Project>,
    #[serde(default)]
    pub projects_error: Option<SourceError>,
    #[serde(default)]
    pub environments: Vec<Environment>,
    #[serde(default)]
    pub environments_error: Option<SourceError>,
    #[serde(default)]
    pub services: Vec<Service>,
    #[serde(default)]
    pub services_error: Option<SourceError>,
    #[serde(default)]
    pub service_custom_domains: BTreeMap<String, CustomDomainsRead>,
    #[serde(default)]
    pub service_headers: BTreeMap<String, HeadersRead>,
    #[serde(default)]
    pub postgres: Vec<PostgresInstance>,
    #[serde(default)]
    pub postgres_error: Option<SourceError>,
    #[serde(default)]
    pub postgres_recovery: BTreeMap<String, PostgresRecoveryRead>,
    #[serde(default)]
    pub postgres_credentials: BTreeMap<String, PostgresCredentialsRead>,
    #[serde(default)]
    pub key_value: Vec<KeyValueInstance>,
    #[serde(default)]
    pub key_value_error: Option<SourceError>,
    #[serde(default)]
    pub disks: Vec<Disk>,
    #[serde(default)]
    pub disks_error: Option<SourceError>,
    #[serde(default)]
    pub disk_snapshots: BTreeMap<String, DiskSnapshotsRead>,
    #[serde(default)]
    pub env_groups: Vec<EnvGroup>,
    #[serde(default)]
    pub env_groups_error: Option<SourceError>,
    #[serde(default)]
    pub owner_log_stream: OwnerLogStream,
    #[serde(default)]
    pub resource_log_streams: Vec<ResourceLogStream>,
    #[serde(default)]
    pub resource_log_streams_error: Option<SourceError>,
}

impl Inputs {
    pub(crate) fn empty(observed_at: DateTime<Utc>, plan: Plan, parameters: Parameters) -> Self {
        Self {
            observed_at,
            plan,
            parameters: parameters.normalized(),
            hr_roster: None,
            hr_roster_provider: None,
            hr_roster_conflicts: Vec::new(),
            org_id: None,
            org_audit_token_configured: false,
            expected_owner_id: None,
            owner_not_found: false,
            owner: None,
            owner_error: None,
            members: Vec::new(),
            members_error: None,
            workspace_audit_logs: None,
            workspace_audit_logs_error: None,
            org_audit_logs: None,
            org_audit_logs_error: None,
            projects: Vec::new(),
            projects_error: None,
            environments: Vec::new(),
            environments_error: None,
            services: Vec::new(),
            services_error: None,
            service_custom_domains: BTreeMap::new(),
            service_headers: BTreeMap::new(),
            postgres: Vec::new(),
            postgres_error: None,
            postgres_recovery: BTreeMap::new(),
            postgres_credentials: BTreeMap::new(),
            key_value: Vec::new(),
            key_value_error: None,
            disks: Vec::new(),
            disks_error: None,
            disk_snapshots: BTreeMap::new(),
            env_groups: Vec::new(),
            env_groups_error: None,
            owner_log_stream: OwnerLogStream::Unchecked,
            resource_log_streams: Vec::new(),
            resource_log_streams_error: None,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn empty_for_test(observed_at: DateTime<Utc>, plan: Plan, parameters: Parameters) -> Self {
        Self::empty(observed_at, plan, parameters)
    }

    /// First non-plan-gated API error across primary and per-resource sub-endpoints, prioritizing
    /// `SourceError::Authentication` so revoked keys always surface as `Revoked`.
    pub(crate) fn collection_error(&self) -> Option<SourceError> {
        let primary = [
            self.owner_error,
            self.members_error,
            self.projects_error,
            self.environments_error,
            self.services_error,
            self.postgres_error,
            self.key_value_error,
            self.disks_error,
            self.env_groups_error,
            match self.owner_log_stream {
                OwnerLogStream::Error(error) => Some(error),
                _ => None,
            },
            self.resource_log_streams_error,
            self.workspace_audit_logs_error,
            self.org_audit_logs_error,
        ];
        let mut first: Option<SourceError> = None;
        let all = primary
            .into_iter()
            .chain(self.service_custom_domains.values().map(|r| r.error))
            .chain(self.service_headers.values().map(|r| r.error))
            .chain(self.postgres_recovery.values().map(|r| r.error))
            .chain(self.postgres_credentials.values().map(|r| {
                r.error
                    .filter(|error| *error != SourceError::PermissionDenied)
            }))
            .chain(self.disk_snapshots.values().map(|r| r.error));
        for error in all.flatten() {
            if error == SourceError::PlanNotIncluded {
                continue;
            }
            if error == SourceError::Authentication {
                return Some(SourceError::Authentication);
            }
            if first.is_none() {
                first = Some(error);
            }
        }
        first
    }

    /// Which baseline Render scoped API key rows were observed as granted vs denied in this run.
    /// Returns `Some(true)` only when an endpoint for that scope actually succeeded, `Some(false)`
    /// when a scope returned `PermissionDenied`, and `None` on inconclusive errors.
    pub(crate) fn scope_status(&self) -> Vec<(&'static str, Option<bool>)> {
        let state = |succeeded: bool, errors: &[Option<SourceError>]| -> Option<bool> {
            if errors.contains(&Some(SourceError::PermissionDenied)) {
                return Some(false);
            }
            if errors.contains(&Some(SourceError::Authentication)) {
                return None;
            }
            succeeded.then_some(true)
        };
        let workspaces_errors = [
            self.owner_error,
            self.members_error,
            match self.owner_log_stream {
                OwnerLogStream::Error(err) => Some(err),
                _ => None,
            },
            self.resource_log_streams_error,
        ];
        let workspaces_succeeded = (self.owner.is_some() && self.owner_error.is_none())
            || matches!(
                self.owner_log_stream,
                OwnerLogStream::Configured(_) | OwnerLogStream::NotConfigured
            );
        let services_errors: Vec<Option<SourceError>> = std::iter::once(self.services_error)
            .chain(std::iter::once(self.disks_error))
            .chain(self.service_custom_domains.values().map(|r| r.error))
            .chain(self.service_headers.values().map(|r| r.error))
            .chain(self.disk_snapshots.values().map(|r| r.error))
            .collect();
        let services_succeeded =
            self.owner.is_some() && (self.services_error.is_none() || self.disks_error.is_none());
        // Render separates `Postgres > Postgres instances: Read` from
        // `Postgres > Postgres credentials and connection details: Read`; a 403 on
        // `/v1/postgres/{id}/credentials` must not flip `SCOPE_POSTGRES_READ` to `granted: false`
        // when `GET /v1/postgres` succeeded.
        let postgres_errors: Vec<Option<SourceError>> = std::iter::once(self.postgres_error)
            .chain(self.postgres_recovery.values().map(|r| r.error))
            .collect();
        let audit_succeeded =
            self.workspace_audit_logs.is_some() && self.workspace_audit_logs_error.is_none();
        let org_audit_succeeded = self.org_audit_token_configured
            && self.org_audit_logs.is_some()
            && self.org_audit_logs_error.is_none();
        vec![
            (
                SCOPE_WORKSPACES_READ,
                state(workspaces_succeeded, &workspaces_errors),
            ),
            (
                SCOPE_AUDIT_LOGS_READ,
                state(audit_succeeded, &[self.workspace_audit_logs_error]),
            ),
            (
                SCOPE_ORG_AUDIT_KEY,
                state(org_audit_succeeded, &[self.org_audit_logs_error]),
            ),
            (
                SCOPE_SERVICES_READ,
                state(services_succeeded, &services_errors),
            ),
            (
                SCOPE_POSTGRES_READ,
                state(
                    self.owner.is_some() && self.postgres_error.is_none(),
                    &postgres_errors,
                ),
            ),
            (
                SCOPE_KEY_VALUE_READ,
                state(
                    self.owner.is_some() && self.key_value_error.is_none(),
                    &[self.key_value_error],
                ),
            ),
            (
                SCOPE_PROJECTS_READ,
                state(
                    self.owner.is_some()
                        && self.projects_error.is_none()
                        && self.environments_error.is_none(),
                    &[self.projects_error, self.environments_error],
                ),
            ),
            (
                SCOPE_ENV_GROUPS_READ,
                state(
                    self.owner.is_some() && self.env_groups_error.is_none(),
                    &[self.env_groups_error],
                ),
            ),
        ]
    }
}

/// Rule outcome serialized inside receipts and API responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = RenderRuleOutcome)]
pub enum RuleOutcome {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}

impl RuleOutcome {
    pub(crate) fn from_contract(outcome: ContractOutcome) -> Self {
        match outcome {
            ContractOutcome::Passed => Self::Passed,
            ContractOutcome::Failed => Self::Failed,
            ContractOutcome::InsufficientEvidence => Self::InsufficientEvidence,
            ContractOutcome::NotApplicable => Self::NotApplicable,
        }
    }
}

/// Summary of one evaluated rule stored inside a [`Receipt`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderRuleAssessment)]
pub struct RuleAssessment {
    pub rule_id: String,
    pub rule_version: String,
    pub outcome: RuleOutcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub summary: String,
}

/// Offline-replayable receipt of one Render collection run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderReceipt)]
pub struct Receipt {
    pub collector_version: String,
    pub inputs: Inputs,
    pub assessments: Vec<RuleAssessment>,
}

impl Receipt {
    /// Builds a receipt by evaluating all 29 Render rules deterministically from `inputs`.
    pub(crate) fn new(inputs: Inputs) -> Self {
        Self::build_with_versions(inputs, eval::EvalVersions::current())
    }

    fn build_with_versions(inputs: Inputs, versions: eval::EvalVersions) -> Self {
        let observed_at = inputs.observed_at;
        let checks = eval::evaluate_all_with_versions(&inputs, observed_at, observed_at, versions);
        let assessments = checks
            .iter()
            .map(|check| RuleAssessment {
                rule_id: check.collection().rule.id.to_owned(),
                rule_version: check.collection().rule.version.to_owned(),
                outcome: RuleOutcome::from_contract(check.outcome()),
                coverage: check.collection().coverage.state(),
                coverage_reasons: check.collection().coverage.reasons().to_vec(),
                summary: check.description().to_owned(),
            })
            .collect();
        Self {
            collector_version: COLLECTOR_VERSION.to_owned(),
            inputs,
            assessments,
        }
    }

    /// Re-evaluates every rule purely from the recorded inputs using the rule version (`@1` vs
    /// `@2`) recorded in each stored assessment, ignoring stored verdicts and summaries.
    pub fn replay(&self) -> Self {
        let versions = eval::EvalVersions::from_assessments(&self.assessments);
        Self::build_with_versions(self.inputs.clone(), versions)
    }
}

/// Evaluates all 29 Render compliance rules deterministically over `inputs`.
pub(crate) fn evaluate_all(
    inputs: &Inputs,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Vec<CheckResult> {
    eval::evaluate_all(inputs, started_at, finished_at)
}

#[cfg(any(test, feature = "test-support"))]
pub fn evaluate_all_for_test(
    inputs: &Inputs,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Vec<CheckResult> {
    evaluate_all(inputs, started_at, finished_at)
}

#[cfg(test)]
pub(crate) fn evaluate_all_v1_for_test(
    inputs: &Inputs,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Vec<CheckResult> {
    eval::evaluate_all_with_versions(
        inputs,
        started_at,
        finished_at,
        eval::EvalVersions {
            leavers_removed_v1: true,
            admin_count_v1: true,
            members_linked_to_people_v1: true,
            members_allowed_domains_v1: true,
            no_inactive_members_v1: true,
            web_services_ip_allowlist_v1: true,
            postgres_storage_autoscaling_v1: true,
        },
    )
}
