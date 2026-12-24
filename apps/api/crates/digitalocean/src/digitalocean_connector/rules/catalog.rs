//! Rule identities, catalog descriptions, and custom read-only scope purposes for all 32
//! automated DigitalOcean checks.

use crate::connector_contract::{
    Provider, RuleIdentity,
    catalog::{CatalogRule, RuleVersion},
};

/// Custom read-only DigitalOcean Personal Access Token scopes and their mandatory companion
/// scopes. Never grant `api:read` (expands to `secret:read`), `secret:read`,
/// `database:view_credentials`, `kubernetes:access_cluster`, `function:admin`, `genai:read`,
/// or Spaces S3 Full Access (`All: Buckets & Objects`).
pub(crate) const SCOPE_PURPOSES: &[(&str, &str)] = &[
    (
        "account:read",
        "Identifies the connected DigitalOcean team/account UUID and status via GET /v2/account (0 companion scopes).",
    ),
    (
        "firewall:read",
        "Reads Cloud Firewalls and inbound rules via GET /v2/firewalls (0 companion scopes; recommended first check).",
    ),
    (
        "security:read",
        "Reads CSPM scans, findings, settings, and Secrets Manager metadata only (never plaintext secret values, which require excluded secret:read; 0 companion scopes).",
    ),
    (
        "certificate:read",
        "Reads TLS certificate state, type, DNS names, and expiry timestamps via GET /v2/certificates (0 companion scopes).",
    ),
    (
        "cdn:read",
        "Reads Spaces CDN endpoints, custom domains, and certificate bindings via GET /v2/cdn/endpoints (0 companion scopes; 5 req/10s limit).",
    ),
    (
        "ssh_key:read",
        "Reads team SSH public keys and fingerprints via GET /v2/account/keys (0 companion scopes; 10 GET req/60s limit).",
    ),
    (
        "tag:read",
        "Reads resource tags across Droplets, Firewalls, Databases, DOKS, Volumes, and Snapshots (0 companion scopes).",
    ),
    (
        "project:read",
        // Verified required by DigitalOcean OpenAPI v2 for `database_cluster_read.project_id` on
        // GET /v2/databases ("Requires `project:read` scope."):
        // https://docs.digitalocean.com/reference/api/reference/openapi.json
        "Reads project_id on GET /v2/databases for production-scope database checks (0 companion scopes).",
    ),
    (
        "actions:read",
        "Mandatory companion scope required by DigitalOcean for resource read scopes (0 companion scopes).",
    ),
    (
        "regions:read",
        "Mandatory companion scope required by DigitalOcean for resource read scopes (0 companion scopes).",
    ),
    (
        "sizes:read",
        "Mandatory companion scope required by DigitalOcean for resource read scopes (requires regions:read).",
    ),
    (
        "spaces:read",
        "Mandatory companion scope required by DigitalOcean when granting spaces_key:read.",
    ),
    (
        "spaces_key:read",
        "Reads Spaces access key metadata and bucket grants via GET /v2/spaces/keys; never returns secret keys (requires spaces:read, regions:read, sizes:read, actions:read).",
    ),
    (
        "droplet:read",
        "Reads standard and GPU Droplets, backup policies, backups, and firewall attachment IDs (requires regions:read, sizes:read, actions:read, image:read, snapshot:read).",
    ),
    (
        "image:read",
        "Mandatory companion scope for droplet:read and populates backup_ids on Droplets.",
    ),
    (
        "snapshot:read",
        "Reads Block Storage Volume snapshots via GET /v2/snapshots?resource_type=volume and is a companion scope for droplet:read.",
    ),
    (
        "block_storage:read",
        "Reads Block Storage Volumes via GET /v2/volumes (requires droplet:read, regions:read, sizes:read, actions:read, image:read, snapshot:read).",
    ),
    (
        "vpc:read",
        "Reads VPC networks, VPC members, and vpc_uuid on DOKS clusters (requires regions:read, sizes:read, actions:read).",
    ),
    (
        "load_balancer:read",
        "Reads Load Balancer forwarding rules, HTTPS redirects, and TLS cipher policies (requires regions:read, sizes:read, actions:read, droplet:read, image:read, snapshot:read, tag:read, vpc:read).",
    ),
    (
        "database:read",
        "Reads Managed Database clusters, options, trusted sources, TLS config, backups, and logsinks; excludes database:view_credentials (requires regions:read, sizes:read, actions:read).",
    ),
    (
        "kubernetes:read",
        "Reads DOKS cluster versions, HA/surge settings, VPC isolation, control-plane firewall, and OIDC SSO; excludes kubernetes:access_cluster (requires regions:read, sizes:read, actions:read).",
    ),
    (
        "app:read",
        "Reads App Platform domains, TLS, threat control, log destinations, and env var key/type metadata only — never stores env var values (requires regions:read, sizes:read, actions:read).",
    ),
    (
        "monitoring:read",
        "Reads Monitoring alert policies and OpenSearch log sinks/destinations (requires droplet:read, regions:read, sizes:read, actions:read, image:read, snapshot:read).",
    ),
    (
        "insights:read",
        "Optional: reads Insights alert rules and log-export destinations/policies where live on the team.",
    ),
    (
        "microvm:read",
        "Optional: reads MicroVMs and live access token expiry metadata (never returns token values).",
    ),
];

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
        provider: Provider::Digitalocean,
        permissions,
        check_prefix,
        record_addressed: true,
        title,
        statement,
    }
}

pub(crate) const PERMS_SPACES_KEYS: &[&str] = &[
    "spaces_key:read",
    "spaces:read",
    "regions:read",
    "sizes:read",
    "actions:read",
];
pub(crate) const PERMS_SSH_KEYS: &[&str] = &["ssh_key:read"];
pub(crate) const PERMS_LOG_EXPORT: &[&str] = &[
    "monitoring:read",
    "app:read",
    "droplet:read",
    "regions:read",
    "sizes:read",
    "actions:read",
    "image:read",
    "snapshot:read",
    "insights:read",
];
pub(crate) const PERMS_MICROVM: &[&str] = &["microvm:read"];
pub(crate) const PERMS_FIREWALL: &[&str] = &["firewall:read"];
pub(crate) const PERMS_DROPLET_FIREWALL: &[&str] = &[
    "droplet:read",
    "firewall:read",
    "tag:read",
    "regions:read",
    "sizes:read",
    "actions:read",
    "image:read",
    "snapshot:read",
];
pub(crate) const PERMS_VPC_ISOLATION: &[&str] = &[
    "vpc:read",
    "droplet:read",
    "database:read",
    "kubernetes:read",
    "load_balancer:read",
    "regions:read",
    "sizes:read",
    "actions:read",
    "image:read",
    "snapshot:read",
    "tag:read",
];
pub(crate) const PERMS_LOAD_BALANCER: &[&str] = &[
    "load_balancer:read",
    "regions:read",
    "sizes:read",
    "actions:read",
    "droplet:read",
    "image:read",
    "snapshot:read",
    "tag:read",
    "vpc:read",
];
pub(crate) const PERMS_DATABASE: &[&str] = &[
    "database:read",
    "regions:read",
    "sizes:read",
    "actions:read",
];
// `project:read` is documented as required for `database_cluster_read.project_id` on
// GET /v2/databases in https://docs.digitalocean.com/reference/api/reference/openapi.json.
pub(crate) const PERMS_DATABASE_HA: &[&str] = &[
    "database:read",
    "project:read",
    "tag:read",
    "regions:read",
    "sizes:read",
    "actions:read",
];
pub(crate) const PERMS_DOKS: &[&str] = &[
    "kubernetes:read",
    "regions:read",
    "sizes:read",
    "actions:read",
];
pub(crate) const PERMS_DOKS_HA: &[&str] = &[
    "kubernetes:read",
    "tag:read",
    "regions:read",
    "sizes:read",
    "actions:read",
];
pub(crate) const PERMS_DOKS_NET: &[&str] = &[
    "kubernetes:read",
    "vpc:read",
    "regions:read",
    "sizes:read",
    "actions:read",
];
pub(crate) const PERMS_CERTIFICATES: &[&str] = &["certificate:read"];
pub(crate) const PERMS_CDN_TLS: &[&str] = &["cdn:read", "certificate:read"];
pub(crate) const PERMS_APPS: &[&str] = &["app:read", "regions:read", "sizes:read", "actions:read"];
pub(crate) const PERMS_DROPLET_BACKUPS: &[&str] = &[
    "droplet:read",
    "image:read",
    "tag:read",
    "regions:read",
    "sizes:read",
    "actions:read",
    "snapshot:read",
];
pub(crate) const PERMS_VOLUME_SNAPSHOTS: &[&str] = &[
    "block_storage:read",
    "snapshot:read",
    "tag:read",
    "droplet:read",
    "regions:read",
    "sizes:read",
    "actions:read",
    "image:read",
];
pub(crate) const PERMS_MONITORING_ALERTS: &[&str] = &[
    "monitoring:read",
    "droplet:read",
    "database:read",
    "tag:read",
    "regions:read",
    "sizes:read",
    "actions:read",
    "image:read",
    "snapshot:read",
    "insights:read",
];
pub(crate) const PERMS_SECURITY: &[&str] = &["security:read"];

// 1
pub(crate) const SPACES_KEYS_LEAST_PRIVILEGE: RuleIdentity = identity(
    "digitalocean-spaces-keys-least-privilege",
    "digitalocean-spaces-keys-least-privilege@1",
    "do-spaces-keys-lp",
    PERMS_SPACES_KEYS,
    "Spaces access keys are scoped per bucket rather than granted blanket fullaccess",
    "Every DigitalOcean Spaces access key outside explicitly approved administration keys must be bucket-scoped rather than granted fullaccess.",
);

// 2
pub(crate) const SPACES_KEYS_ROTATED: RuleIdentity = identity(
    "digitalocean-spaces-keys-rotated",
    "digitalocean-spaces-keys-rotated@1",
    "do-spaces-keys-rot",
    PERMS_SPACES_KEYS,
    "Spaces access keys are rotated within the operator's maximum key age",
    "Every DigitalOcean Spaces access key must be younger than the configured maximum key age.",
);

// 3
pub(crate) const SSH_KEYS_STRONG_ALGORITHMS: RuleIdentity = identity(
    "digitalocean-ssh-keys-strong-algorithms",
    "digitalocean-ssh-keys-strong-algorithms@1",
    "do-ssh-keys-alg",
    PERMS_SSH_KEYS,
    "Team SSH public keys use approved modern key algorithms and key lengths",
    "Every registered team SSH public key must use Ed25519, ECDSA, FIDO security key, or RSA with at least the configured minimum modulus length.",
);

// 4
pub(crate) const SSH_KEYS_APPROVED_INVENTORY: RuleIdentity = identity(
    "digitalocean-ssh-keys-approved-inventory",
    "digitalocean-ssh-keys-approved-inventory@1",
    "do-ssh-keys-inv",
    PERMS_SSH_KEYS,
    "Only operator-approved SSH public keys are registered on the team",
    "Every team SSH public key fingerprint must match the operator-approved SSH key inventory.",
);

// 5
pub(crate) const LOG_EXPORT_CONFIGURED: RuleIdentity = identity(
    "digitalocean-log-export-configured",
    "digitalocean-log-export-configured@2",
    "do-log-export",
    PERMS_LOG_EXPORT,
    "Infrastructure, App Platform, and workload logs are forwarded to a retained external logging destination or sink",
    "Active external log forwarding (Insights log export, Monitoring OpenSearch sinks, or App Platform log destinations) must be enabled, with minLogRetentionDays verified via API on Monitoring OpenSearch sinks (external SIEM destination retention is not exposed by the DigitalOcean API).",
);

// 6
pub(crate) const MICROVM_TOKENS_EXPIRE: RuleIdentity = identity(
    "digitalocean-microvm-tokens-expire",
    "digitalocean-microvm-tokens-expire@1",
    "do-microvm-tok-exp",
    PERMS_MICROVM,
    "MicroVM access tokens have an expiration date set and do not exceed the operator's maximum lifetime",
    "Every live MicroVM access token must have an expiration date within the configured maximum lifetime.",
);

// 7
pub(crate) const FIREWALL_NO_OPEN_ADMIN_PORTS: RuleIdentity = identity(
    "digitalocean-firewall-no-open-admin-ports",
    "digitalocean-firewall-no-open-admin-ports@1",
    "do-fw-admin-ports",
    PERMS_FIREWALL,
    "No Cloud Firewall allows inbound SSH or RDP from the entire internet",
    "No in-scope DigitalOcean Cloud Firewall may allow inbound TCP port 22 (SSH), port 3389 (RDP), or all ports from 0.0.0.0/0 or ::/0.",
);

// 8
pub(crate) const FIREWALL_NO_OPEN_SENSITIVE_PORTS: RuleIdentity = identity(
    "digitalocean-firewall-no-open-sensitive-ports",
    "digitalocean-firewall-no-open-sensitive-ports@1",
    "do-fw-sens-ports",
    PERMS_FIREWALL,
    "No Cloud Firewall exposes sensitive database or internal service ports to the internet",
    "No in-scope DigitalOcean Cloud Firewall may allow inbound traffic on configured sensitive ports or all ports from 0.0.0.0/0 or ::/0.",
);

// 9
pub(crate) const DROPLETS_HAVE_FIREWALL: RuleIdentity = identity(
    "digitalocean-droplets-have-firewall",
    "digitalocean-droplets-have-firewall@1",
    "do-droplets-fw",
    PERMS_DROPLET_FIREWALL,
    "Every active public-facing Droplet is protected by a Cloud Firewall",
    "Every active standard or GPU Droplet with a public IPv4 or IPv6 address must be protected by at least one succeeded Cloud Firewall.",
);

// 10
pub(crate) const VPC_CUSTOM_ISOLATION: RuleIdentity = identity(
    "digitalocean-vpc-custom-isolation",
    "digitalocean-vpc-custom-isolation@1",
    "do-vpc-isolation",
    PERMS_VPC_ISOLATION,
    "Production workloads reside in dedicated non-default VPC networks",
    "In-scope workloads must reside in dedicated non-default VPC networks rather than a region's default VPC.",
);

// 11
pub(crate) const LB_HTTPS_AND_REDIRECT: RuleIdentity = identity(
    "digitalocean-lb-https-and-redirect",
    "digitalocean-lb-https-and-redirect@1",
    "do-lb-https",
    PERMS_LOAD_BALANCER,
    "External HTTP Load Balancers enforce HTTPS and redirect HTTP to HTTPS",
    "Every external regional or global Load Balancer must serve TLS and redirect HTTP traffic to HTTPS whenever an HTTP listener is configured.",
);

// 12
pub(crate) const LB_STRONG_TLS_CIPHER_POLICY: RuleIdentity = identity(
    "digitalocean-lb-strong-tls-cipher-policy",
    "digitalocean-lb-strong-tls-cipher-policy@1",
    "do-lb-tls-cipher",
    PERMS_LOAD_BALANCER,
    "TLS-terminating Load Balancers use the STRONG TLS cipher policy",
    "Every TLS-terminating Load Balancer outside approved exemptions must use the STRONG TLS cipher policy.",
);

// 13
pub(crate) const DATABASE_TRUSTED_SOURCES_RESTRICTED: RuleIdentity = identity(
    "digitalocean-database-trusted-sources-restricted",
    "digitalocean-database-trusted-sources-restricted@1",
    "do-db-trusted-src",
    PERMS_DATABASE,
    "Every Managed Database cluster restricts inbound access via Trusted Sources",
    "Every Managed Database cluster must define at least one Trusted Source rule and never permit 0.0.0.0/0.",
);

// 14
pub(crate) const DATABASE_TLS_ENFORCED: RuleIdentity = identity(
    "digitalocean-database-tls-enforced",
    "digitalocean-database-tls-enforced@1",
    "do-db-tls",
    PERMS_DATABASE,
    "Every Managed Database cluster requires TLS/SSL for client connections",
    "Every Managed Database cluster must require TLS/SSL on client connections, including redis_ssl/valkey_ssl for Caching and Valkey clusters.",
);

// 15
pub(crate) const DATABASE_SUPPORTED_VERSION: RuleIdentity = identity(
    "digitalocean-database-supported-version",
    "digitalocean-database-supported-version@2",
    "do-db-version",
    PERMS_DATABASE,
    "Every Managed Database cluster runs a supported engine version",
    "Every Managed Database cluster must run an engine version before its end-of-life window and have a weekly maintenance window configured.",
);

// 16
pub(crate) const DATABASE_BACKUPS_PRESENT: RuleIdentity = identity(
    "digitalocean-database-backups-present",
    "digitalocean-database-backups-present@2",
    "do-db-backups",
    PERMS_DATABASE,
    "Every backup-capable Managed Database cluster has recent automated backups",
    "At least one off-cluster backup-capable Managed Database cluster (PostgreSQL, MySQL, MongoDB, or OpenSearch) must have a recent automated backup within the configured maximum backup age, and any Valkey/Caching cluster must keep in-cluster RDB persistence enabled (Valkey/Caching alone evaluates to insufficient evidence).",
);

// 17
pub(crate) const DATABASE_HIGH_AVAILABILITY: RuleIdentity = identity(
    "digitalocean-database-high-availability",
    "digitalocean-database-high-availability@2",
    "do-db-ha",
    PERMS_DATABASE_HA,
    "Production Managed Database clusters run with high-availability node counts",
    "Every in-scope production Managed Database cluster must run with engine-appropriate high-availability node counts (2+ nodes with standby connection for PostgreSQL, Standard MySQL, Valkey, and Caching; 3+ consensus/replica nodes for Advanced MySQL, MongoDB, Kafka, and OpenSearch).",
);

// 18
pub(crate) const DATABASE_LOGSINK_AND_AUDIT_LOGGING: RuleIdentity = identity(
    "digitalocean-database-logsink-and-audit-logging",
    "digitalocean-database-logsink-and-audit-logging@2",
    "do-db-logsink",
    PERMS_DATABASE,
    "Managed Database clusters forward logs to a secure Logsink and enable engine audit logging",
    "Managed Database clusters must enable supported engine audit logging (pgaudit / OpenSearch security audit) and forward logs through TLS-secured Logsinks.",
);

// 19
pub(crate) const DOKS_SUPPORTED_VERSION_AND_AUTO_UPGRADE: RuleIdentity = identity(
    "digitalocean-doks-supported-version-and-auto-upgrade",
    "digitalocean-doks-supported-version-and-auto-upgrade@2",
    "do-doks-version",
    PERMS_DOKS,
    "Every DOKS cluster runs a supported Kubernetes version with auto-upgrade enabled",
    "Every DOKS cluster must run a supported Kubernetes minor release, have auto_upgrade enabled, and define a maintenance policy.",
);

// 20
pub(crate) const DOKS_HA_AND_SURGE_UPGRADE: RuleIdentity = identity(
    "digitalocean-doks-ha-and-surge-upgrade",
    "digitalocean-doks-ha-and-surge-upgrade@1",
    "do-doks-ha-surge",
    PERMS_DOKS_HA,
    "Production DOKS clusters enable High Availability control plane and surge upgrades",
    "Every in-scope production DOKS cluster must enable surge upgrades and (where subscribed) High Availability control plane.",
);

// 21
pub(crate) const DOKS_NETWORK_ISOLATION_AND_CONTROL_PLANE_FIREWALL: RuleIdentity = identity(
    "digitalocean-doks-network-isolation-and-control-plane-firewall",
    "digitalocean-doks-network-isolation-and-control-plane-firewall@2",
    "do-doks-net-iso",
    PERMS_DOKS_NET,
    "DOKS clusters are placed in a VPC and restrict control-plane / worker network exposure",
    "Every DOKS cluster must reside in a VPC, enable Control Plane Firewall without 0.0.0.0/0, and (where Isolated Workers are required and available) restrict worker network exposure.",
);

// 22
pub(crate) const DOKS_SSO_ENFORCED: RuleIdentity = identity(
    "digitalocean-doks-sso-enforced",
    "digitalocean-doks-sso-enforced@2",
    "do-doks-sso",
    PERMS_DOKS,
    "DOKS clusters enforce OIDC Single Sign-On for cluster authentication",
    "Every DOKS cluster must enable and enforce OIDC Single Sign-On (free GA) so static non-SSO tokens are disallowed.",
);

// 23
pub(crate) const CERTIFICATES_VALID_AND_NOT_EXPIRING: RuleIdentity = identity(
    "digitalocean-certificates-valid-and-not-expiring",
    "digitalocean-certificates-valid-and-not-expiring@1",
    "do-certs-valid",
    PERMS_CERTIFICATES,
    "All DigitalOcean TLS certificates are verified and not expiring soon",
    "Every in-scope DigitalOcean TLS certificate must be verified and have remaining validity beyond the configured minimum days.",
);

// 24
pub(crate) const CDN_CUSTOM_DOMAIN_TLS: RuleIdentity = identity(
    "digitalocean-cdn-custom-domain-tls",
    "digitalocean-cdn-custom-domain-tls@1",
    "do-cdn-tls",
    PERMS_CDN_TLS,
    "Every Spaces CDN custom domain uses a verified, non-expiring TLS certificate",
    "Every Spaces CDN endpoint with a custom domain must reference a verified TLS certificate valid beyond the configured minimum days.",
);

// 25
pub(crate) const APP_PLATFORM_TLS_AND_THREAT_CONTROL: RuleIdentity = identity(
    "digitalocean-app-platform-tls-and-threat-control",
    "digitalocean-app-platform-tls-and-threat-control@1",
    "do-app-tls-tc",
    PERMS_APPS,
    "App Platform domains enforce TLS 1.2+ with active certificates and threat control",
    "Every App Platform domain must have an active, non-expiring certificate with TLS 1.2+ and enhanced threat control when required.",
);

// 26
pub(crate) const DROPLET_BACKUPS_ENABLED: RuleIdentity = identity(
    "digitalocean-droplet-backups-enabled",
    "digitalocean-droplet-backups-enabled@2",
    "do-droplet-bak",
    PERMS_DROPLET_BACKUPS,
    "Every in-scope Droplet has automated backups enabled with recent backups",
    "Every in-scope stateful Droplet must have automated backups enabled and a recent backup within the configured age limit.",
);

// 27
pub(crate) const VOLUME_SNAPSHOTS_RECENT: RuleIdentity = identity(
    "digitalocean-volume-snapshots-recent",
    "digitalocean-volume-snapshots-recent@1",
    "do-vol-snaps",
    PERMS_VOLUME_SNAPSHOTS,
    "Every in-scope Block Storage Volume has a recent snapshot",
    "Every in-scope Block Storage Volume must have a snapshot created within the configured maximum snapshot age.",
);

// 28
pub(crate) const MONITORING_ALERT_POLICIES_ACTIVE: RuleIdentity = identity(
    "digitalocean-monitoring-alert-policies-active",
    "digitalocean-monitoring-alert-policies-active@2",
    "do-mon-alerts",
    PERMS_MONITORING_ALERTS,
    "Active monitoring alert policies cover production Droplets and Managed Databases",
    "Active monitoring or Insights alert policies with notification targets must cover in-scope active Droplets and Managed Databases.",
);

// 29
pub(crate) const APP_PLATFORM_SECRETS_ENCRYPTED: RuleIdentity = identity(
    "digitalocean-app-platform-secrets-encrypted",
    "digitalocean-app-platform-secrets-encrypted@1",
    "do-app-secrets",
    PERMS_APPS,
    "Sensitive App Platform environment variables are stored as encrypted SECRET variables",
    "Every App Platform environment variable whose key matches sensitive patterns must be stored with type SECRET rather than plaintext GENERAL.",
);

// 30
pub(crate) const SECRETS_MANAGER_ROTATION_HYGIENE: RuleIdentity = identity(
    "digitalocean-secrets-manager-rotation-hygiene",
    "digitalocean-secrets-manager-rotation-hygiene@1",
    "do-sm-rotation",
    PERMS_SECURITY,
    "DigitalOcean Secrets Manager secrets are rotated within the operator's age limit",
    "Every active secret in DigitalOcean Secrets Manager must be updated within the configured maximum age (metadata-only via security:read).",
);

// 31
pub(crate) const CSPM_RECENT_SCAN_COMPLETED: RuleIdentity = identity(
    "digitalocean-cspm-recent-scan-completed",
    "digitalocean-cspm-recent-scan-completed@1",
    "do-cspm-scan",
    PERMS_SECURITY,
    "DigitalOcean CSPM is enabled and has completed a recent security posture scan",
    "DigitalOcean CSPM must be enabled and have a completed posture scan within the configured maximum scan age.",
);

// 32
pub(crate) const CSPM_NO_CRITICAL_HIGH_FINDINGS: RuleIdentity = identity(
    "digitalocean-cspm-no-critical-high-findings",
    "digitalocean-cspm-no-critical-high-findings@2",
    "do-cspm-findings",
    PERMS_SECURITY,
    "No unresolved Critical or High DigitalOcean CSPM findings remain open",
    "The latest completed DigitalOcean CSPM scan must report zero active Critical or High findings older than the configured grace period.",
);

/// Historical `@1` rule identities for the 11 DigitalOcean rules bumped to `@2`, preserved
/// verbatim so earlier `@1` portable bundles remain replayable offline.
pub const V1_RULES: &[RuleIdentity] = &[
    identity(
        "digitalocean-log-export-configured",
        "digitalocean-log-export-configured@1",
        "do-log-export",
        PERMS_LOG_EXPORT,
        "Infrastructure, App Platform, and workload logs are forwarded to a retained external logging destination or sink",
        "Active external log forwarding (Insights log export, Monitoring OpenSearch sinks, or App Platform log destinations) must be enabled and retain logs for at least the configured minimum retention period.",
    ),
    identity(
        "digitalocean-database-supported-version",
        "digitalocean-database-supported-version@1",
        "do-db-version",
        PERMS_DATABASE,
        "Every Managed Database cluster runs a supported engine version",
        "Every Managed Database cluster must run an engine version before its end-of-life window and have a weekly maintenance window configured.",
    ),
    identity(
        "digitalocean-database-backups-present",
        "digitalocean-database-backups-present@1",
        "do-db-backups",
        PERMS_DATABASE,
        "Every backup-capable Managed Database cluster has recent automated backups",
        "Every backup-capable Managed Database cluster must have a recent automated backup within the configured maximum backup age.",
    ),
    identity(
        "digitalocean-database-high-availability",
        "digitalocean-database-high-availability@1",
        "do-db-ha",
        PERMS_DATABASE_HA,
        "Production Managed Database clusters have standby nodes for high availability",
        "Every in-scope production Managed Database cluster on an HA-capable edition must run with standby high availability.",
    ),
    identity(
        "digitalocean-database-logsink-and-audit-logging",
        "digitalocean-database-logsink-and-audit-logging@1",
        "do-db-logsink",
        PERMS_DATABASE,
        "Managed Database clusters forward logs to a secure Logsink and enable engine audit logging",
        "Managed Database clusters must enable supported engine audit logging (pgaudit / OpenSearch security audit) and forward logs through TLS-secured Logsinks.",
    ),
    identity(
        "digitalocean-doks-supported-version-and-auto-upgrade",
        "digitalocean-doks-supported-version-and-auto-upgrade@1",
        "do-doks-version",
        PERMS_DOKS,
        "Every DOKS cluster runs a supported Kubernetes version with auto-upgrade enabled",
        "Every DOKS cluster must run a supported Kubernetes version slug, have auto_upgrade enabled, and define a maintenance policy.",
    ),
    identity(
        "digitalocean-doks-network-isolation-and-control-plane-firewall",
        "digitalocean-doks-network-isolation-and-control-plane-firewall@1",
        "do-doks-net-iso",
        PERMS_DOKS_NET,
        "DOKS clusters are placed in a VPC and restrict control-plane / worker network exposure",
        "Every DOKS cluster must reside in a VPC and, where Control Plane Firewall or Isolated Workers are available, restrict exposure without 0.0.0.0/0.",
    ),
    identity(
        "digitalocean-doks-sso-enforced",
        "digitalocean-doks-sso-enforced@1",
        "do-doks-sso",
        PERMS_DOKS,
        "DOKS clusters enforce OIDC Single Sign-On for cluster authentication",
        "Every DOKS cluster with OIDC SSO configured must require SSO authentication so static non-SSO tokens are disallowed.",
    ),
    identity(
        "digitalocean-droplet-backups-enabled",
        "digitalocean-droplet-backups-enabled@1",
        "do-droplet-bak",
        PERMS_DROPLET_BACKUPS,
        "Every in-scope Droplet has automated backups enabled with recent backups",
        "Every in-scope stateful Droplet must have automated backups enabled and a recent backup within the configured age limit.",
    ),
    identity(
        "digitalocean-monitoring-alert-policies-active",
        "digitalocean-monitoring-alert-policies-active@1",
        "do-mon-alerts",
        PERMS_MONITORING_ALERTS,
        "Active monitoring alert policies cover production Droplets and Managed Databases",
        "Active monitoring or Insights alert policies with notification targets must cover in-scope active Droplets and Managed Databases.",
    ),
    identity(
        "digitalocean-cspm-no-critical-high-findings",
        "digitalocean-cspm-no-critical-high-findings@1",
        "do-cspm-findings",
        PERMS_SECURITY,
        "No unresolved Critical or High DigitalOcean CSPM findings remain open",
        "The latest completed DigitalOcean CSPM scan must report zero unsuppressed Critical or High findings older than the configured grace period.",
    ),
];

/// All 32 automated DigitalOcean rules (excluding the 6 manual-only team/access checks).
pub const RULES: &[RuleIdentity] = &[
    SPACES_KEYS_LEAST_PRIVILEGE,
    SPACES_KEYS_ROTATED,
    SSH_KEYS_STRONG_ALGORITHMS,
    SSH_KEYS_APPROVED_INVENTORY,
    LOG_EXPORT_CONFIGURED,
    MICROVM_TOKENS_EXPIRE,
    FIREWALL_NO_OPEN_ADMIN_PORTS,
    FIREWALL_NO_OPEN_SENSITIVE_PORTS,
    DROPLETS_HAVE_FIREWALL,
    VPC_CUSTOM_ISOLATION,
    LB_HTTPS_AND_REDIRECT,
    LB_STRONG_TLS_CIPHER_POLICY,
    DATABASE_TRUSTED_SOURCES_RESTRICTED,
    DATABASE_TLS_ENFORCED,
    DATABASE_SUPPORTED_VERSION,
    DATABASE_BACKUPS_PRESENT,
    DATABASE_HIGH_AVAILABILITY,
    DATABASE_LOGSINK_AND_AUDIT_LOGGING,
    DOKS_SUPPORTED_VERSION_AND_AUTO_UPGRADE,
    DOKS_HA_AND_SURGE_UPGRADE,
    DOKS_NETWORK_ISOLATION_AND_CONTROL_PLANE_FIREWALL,
    DOKS_SSO_ENFORCED,
    CERTIFICATES_VALID_AND_NOT_EXPIRING,
    CDN_CUSTOM_DOMAIN_TLS,
    APP_PLATFORM_TLS_AND_THREAT_CONTROL,
    DROPLET_BACKUPS_ENABLED,
    VOLUME_SNAPSHOTS_RECENT,
    MONITORING_ALERT_POLICIES_ACTIVE,
    APP_PLATFORM_SECRETS_ENCRYPTED,
    SECRETS_MANAGER_ROTATION_HYGIENE,
    CSPM_RECENT_SCAN_COMPLETED,
    CSPM_NO_CRITICAL_HIGH_FINDINGS,
];

/// Full catalog entries for all 32 automated DigitalOcean rules.
pub const CATALOG: &[CatalogRule] = &[
    CatalogRule {
        rule: SPACES_KEYS_LEAST_PRIVILEGE,
        resource_scope: "Every Spaces access key in the connected DigitalOcean team.",
        how_to_fix: "Replace fullaccess Spaces keys with Limited access keys scoped to specific buckets and minimum read or readwrite permissions; keep fullaccess keys only where strictly required for S3 bucket-logging or bucket-policy administration.",
        versions: &[RuleVersion {
            version: SPACES_KEYS_LEAST_PRIVILEGE.version,
            checks: "Lists every Spaces access key via GET /v2/spaces/keys and checks grants[].permission for blanket fullaccess outside approvedFullAccessKeyNames.",
            passes_when: "Every Spaces access key has no grant with permission fullaccess (except keys listed in approvedFullAccessKeyNames). Not applicable when the team has no Spaces access key (earlier releases recorded this as a pass).",
            fails_when: "At least one Spaces access key outside approvedFullAccessKeyNames holds a fullaccess grant.",
            insufficient_when: "The token lacks spaces_key:read or its mandatory companion scopes (spaces:read, regions:read, sizes:read, actions:read), or pagination did not complete.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: SPACES_KEYS_ROTATED,
        resource_scope: "Every Spaces access key in the connected DigitalOcean team.",
        how_to_fix: "Create a replacement Spaces access key, update dependent services, and delete or regenerate expired keys under Spaces Object Storage -> Access Keys.",
        versions: &[RuleVersion {
            version: SPACES_KEYS_ROTATED.version,
            checks: "Lists every Spaces access key via GET /v2/spaces/keys and compares created_at against maxSpacesKeyAgeDays.",
            passes_when: "Every Spaces access key was created within maxSpacesKeyAgeDays of the run. Not applicable when the team has no Spaces access key (earlier releases recorded this as a pass).",
            fails_when: "At least one Spaces access key is older than maxSpacesKeyAgeDays.",
            insufficient_when: "maxSpacesKeyAgeDays is unset, created_at is missing on a key, the token lacks spaces_key:read or companion scopes, or pagination did not complete.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: SSH_KEYS_STRONG_ALGORITHMS,
        resource_scope: "Every team SSH public key registered in DigitalOcean Settings -> Security -> SSH Keys.",
        how_to_fix: "Remove deprecated or weak SSH keys from Settings -> Security -> SSH Keys, replace them with Ed25519 (or compliant RSA/ECDSA/FIDO) keys, and rotate authorized_keys on existing Droplets separately.",
        versions: &[RuleVersion {
            version: SSH_KEYS_STRONG_ALGORITHMS.version,
            checks: "Lists team SSH keys via GET /v2/account/keys and parses OpenSSH key algorithms and RSA modulus bit lengths from public_key.",
            passes_when: "Every SSH key uses Ed25519, FIDO security key, ECDSA (P-256/384/521), or RSA with modulus >= minRsaKeyBits. Not applicable when the team has no SSH key (earlier releases recorded this as a pass).",
            fails_when: "At least one SSH key uses ssh-dss, an unapproved algorithm, or ssh-rsa with modulus length below minRsaKeyBits.",
            insufficient_when: "The token lacks ssh_key:read, minRsaKeyBits is unset while ssh-rsa keys exist, a public_key cannot be parsed, or pagination did not complete.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: SSH_KEYS_APPROVED_INVENTORY,
        resource_scope: "Every team SSH public key registered in the connected DigitalOcean team.",
        how_to_fix: "Delete unapproved or departed-staff SSH keys from Settings -> Security -> SSH Keys, and purge them from authorized_keys on existing Droplets.",
        versions: &[RuleVersion {
            version: SSH_KEYS_APPROVED_INVENTORY.version,
            checks: "Lists team SSH keys via GET /v2/account/keys and compares every key fingerprint against approvedSshKeyFingerprints.",
            passes_when: "Every registered team SSH key fingerprint appears in approvedSshKeyFingerprints. Not applicable when the team has no SSH key (earlier releases recorded this as a pass).",
            fails_when: "At least one registered team SSH key fingerprint is not in approvedSshKeyFingerprints.",
            insufficient_when: "approvedSshKeyFingerprints is not configured, the token lacks ssh_key:read, or pagination did not complete.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: LOG_EXPORT_CONFIGURED,
        resource_scope: "Insights log export destinations/policies, Monitoring OpenSearch log sinks, and App Platform component log destinations in the team.",
        how_to_fix: "Enable an Insights OTLP/HTTP log export destination and policy (for non-HIPAA-BAA teams), or configure a Monitoring OpenSearch sink with adequate retention or App Platform external log destinations.",
        versions: &[
            RuleVersion {
                version: LOG_EXPORT_CONFIGURED.version,
                checks: "Inspects optional Insights log-export destinations/policies (gracefully skipping HTTP 403/404 when insights:read is omitted), Monitoring OpenSearch log sinks (verifying retention_days against minLogRetentionDays), and App Platform component log_destinations.",
                passes_when: "At least one active external log forwarding path is enabled for in-scope regions/workloads, with minLogRetentionDays verified via API on Monitoring OpenSearch sinks (external SIEM retention on Insights and App Platform destinations is not exposed by the API).",
                fails_when: "Log forwarding is provisioned yet Insights policies/destinations for inScopeRegions are disabled or unhealthy, or a Monitoring OpenSearch sink sets retention_days below minLogRetentionDays.",
                insufficient_when: "No paid log forwarding destinations or sinks are provisioned (unsubscribed, HIPAA BAA restriction, or external host agents), required read scopes (monitoring:read, app:read) are missing, non-optional Insights errors occurred, or minLogRetentionDays is unset when evaluating Monitoring sinks.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: "digitalocean-log-export-configured@1",
                checks: "Inspects Insights log-export destinations/policies, Monitoring OpenSearch log sinks, and App Platform component log_destinations.",
                passes_when: "At least one active external log forwarding path is enabled for in-scope regions/workloads and meets minLogRetentionDays where applicable.",
                fails_when: "Log forwarding is provisioned yet Insights policies/destinations for inScopeRegions are disabled or a Monitoring OpenSearch sink sets retention_days below minLogRetentionDays.",
                insufficient_when: "No paid log forwarding destinations or sinks are provisioned (unsubscribed, HIPAA BAA restriction, or external host agents), required read scopes are missing, or minLogRetentionDays is unset when evaluating Monitoring sinks.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: MICROVM_TOKENS_EXPIRE,
        resource_scope: "Every live access token on every DigitalOcean MicroVM in the team.",
        how_to_fix: "Revoke non-expiring or over-long MicroVM access tokens under MicroVMs -> Settings -> Access Tokens and issue replacement tokens with bounded expiration.",
        versions: &[RuleVersion {
            version: MICROVM_TOKENS_EXPIRE.version,
            checks: "Lists MicroVMs via GET /v2/microvms and live token metadata via GET /v2/microvms/{id}/access_tokens (never returns token values).",
            passes_when: "Every live MicroVM access token sets expires_at with (expires_at - created_at) <= maxMicrovmTokenLifetimeDays. Not applicable when no MicroVM has an access token (earlier releases recorded this as a pass).",
            fails_when: "At least one MicroVM access token omits expires_at or has a lifetime exceeding maxMicrovmTokenLifetimeDays.",
            insufficient_when: "The token lacks microvm:read, the account is on a free trial (MicroVMs unavailable), maxMicrovmTokenLifetimeDays is unset while tokens exist, or pagination did not complete.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: FIREWALL_NO_OPEN_ADMIN_PORTS,
        resource_scope: "Every Cloud Firewall in the connected DigitalOcean team.",
        how_to_fix: "Restrict inbound SSH (22) and RDP (3389) rules on Cloud Firewalls to corporate/VPN CIDRs, bastion Droplets, or tags, and remove 0.0.0.0/0 and ::/0.",
        versions: &[RuleVersion {
            version: FIREWALL_NO_OPEN_ADMIN_PORTS.version,
            checks: "Reads GET /v2/firewalls (only firewall:read needed) and checks inbound TCP allow rules covering port 22, port 3389, or all ports ('0') from 0.0.0.0/0 or ::/0, whatever the status of the firewall.",
            passes_when: "No in-scope Cloud Firewall permits inbound TCP 22, 3389, or all ports from 0.0.0.0/0 or ::/0. Not applicable when no Cloud Firewall is in scope and no public Droplet runs (earlier releases recorded this as a pass).",
            fails_when: "At least one in-scope Cloud Firewall allows inbound TCP 22, 3389, or all ports from 0.0.0.0/0 or ::/0.",
            insufficient_when: "The token lacks firewall:read, GET /v2/firewalls failed or did not complete pagination, or the team has no active Cloud Firewall while a public Droplet runs or the Droplets cannot be read.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: FIREWALL_NO_OPEN_SENSITIVE_PORTS,
        resource_scope: "Every Cloud Firewall in the connected DigitalOcean team.",
        how_to_fix: "Restrict inbound rules on database and internal service ports to specific VPC peers, Droplets, tags, or narrow CIDRs instead of 0.0.0.0/0 or ::/0.",
        versions: &[RuleVersion {
            version: FIREWALL_NO_OPEN_SENSITIVE_PORTS.version,
            checks: "Reads GET /v2/firewalls and checks inbound allow rules exposing any port in sensitivePorts or all ports ('0') to 0.0.0.0/0 or ::/0, whatever the status of the firewall.",
            passes_when: "No in-scope Cloud Firewall permits inbound traffic on any configured sensitive port or all ports from 0.0.0.0/0 or ::/0. Not applicable when no Cloud Firewall is in scope and no public Droplet runs (earlier releases recorded this as a pass).",
            fails_when: "At least one in-scope Cloud Firewall permits inbound traffic on a configured sensitive port or all ports from 0.0.0.0/0 or ::/0.",
            insufficient_when: "sensitivePorts is unset or empty, the token lacks firewall:read, GET /v2/firewalls did not complete pagination, or the team has no active Cloud Firewall while a public Droplet runs or the Droplets cannot be read.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: DROPLETS_HAVE_FIREWALL,
        resource_scope: "Every active public-facing standard and GPU Droplet in the team.",
        how_to_fix: "Assign every active public-facing Droplet to an appropriate Cloud Firewall directly or via a resource tag.",
        versions: &[RuleVersion {
            version: DROPLETS_HAVE_FIREWALL.version,
            checks: "Lists standard Droplets (GET /v2/droplets), GPU Droplets (GET /v2/droplets?type=gpus), and Cloud Firewalls (GET /v2/firewalls) to confirm every active public Droplet matches a succeeded firewall.",
            passes_when: "Every non-exempt active Droplet with a public IPv4 or IPv6 interface is matched by at least one Cloud Firewall with status succeeded. Not applicable when no public Droplet in scope runs (earlier releases recorded this as a pass).",
            fails_when: "At least one non-exempt active public-facing Droplet has no succeeded Cloud Firewall applied.",
            insufficient_when: "The token lacks droplet:read, firewall:read, tag:read, or companion scopes, or Droplet/Firewall pagination did not complete.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: VPC_CUSTOM_ISOLATION,
        resource_scope: "Every VPC network and its member resources in the connected DigitalOcean team.",
        how_to_fix: "Create dedicated non-default VPC networks per environment and migrate production workloads out of each region's default VPC.",
        versions: &[RuleVersion {
            version: VPC_CUSTOM_ISOLATION.version,
            checks: "Lists VPC networks via GET /v2/vpcs and members via GET /v2/vpcs/{vpc_id}/members to verify in-scope workloads do not reside in default: true VPCs.",
            passes_when: "Every in-scope VPC member resides in a custom VPC (default: false) and no in-scope workload sits in a default VPC.",
            fails_when: "At least one in-scope workload resides in a region's default VPC (default: true).",
            insufficient_when: "The token lacks vpc:read or resource read scopes, listing VPCs or members failed, or no VPCs/in-scope workloads were returned.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: LB_HTTPS_AND_REDIRECT,
        resource_scope: "Every external REGIONAL or GLOBAL Load Balancer in the team.",
        how_to_fix: "Configure an HTTPS/HTTP2/HTTP3 forwarding rule with a valid TLS certificate (or TLS passthrough) and enable Redirect HTTP to HTTPS on every external Load Balancer.",
        versions: &[RuleVersion {
            version: LB_HTTPS_AND_REDIRECT.version,
            checks: "Lists Load Balancers via GET /v2/load_balancers and verifies external REGIONAL/GLOBAL Load Balancers serve TLS and enable redirect_http_to_https when HTTP is exposed.",
            passes_when: "Every non-exempt external REGIONAL/GLOBAL Load Balancer serves HTTPS/HTTP2/HTTP3 (with certificate_id or tls_passthrough) and sets redirect_http_to_https: true whenever an HTTP rule exists. A Load Balancer that only forwards TCP or UDP is listed and not judged. Not applicable when no external HTTP or HTTPS Load Balancer is in scope (earlier releases recorded this as a pass).",
            fails_when: "An in-scope external Load Balancer listens on HTTP with redirect_http_to_https false, or has an HTTP-family listener but no working HTTPS/TLS one.",
            insufficient_when: "The token lacks load_balancer:read or companion scopes, GET /v2/load_balancers did not complete pagination, or a Load Balancer lists no forwarding rule or forwards port 80 as TCP and not port 443.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: LB_STRONG_TLS_CIPHER_POLICY,
        resource_scope: "Every TLS-terminating Load Balancer in the team.",
        how_to_fix: "Set tls_cipher_policy to STRONG on TLS-terminating Load Balancers where legacy client compatibility is not required.",
        versions: &[RuleVersion {
            version: LB_STRONG_TLS_CIPHER_POLICY.version,
            checks: "Lists Load Balancers via GET /v2/load_balancers and checks tls_cipher_policy on every TLS-terminating Load Balancer.",
            passes_when: "Every non-exempt TLS-terminating Load Balancer sets tls_cipher_policy to STRONG. Not applicable when no TLS-terminating Load Balancer is in scope (earlier releases recorded this as a pass).",
            fails_when: "At least one non-exempt TLS-terminating Load Balancer sets tls_cipher_policy to DEFAULT.",
            insufficient_when: "The token lacks load_balancer:read, GET /v2/load_balancers failed, or tls_cipher_policy is absent from a Load Balancer record.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: DATABASE_TRUSTED_SOURCES_RESTRICTED,
        resource_scope: "Every Managed Database cluster in the team.",
        how_to_fix: "Configure Trusted Sources on every Managed Database cluster allowing only specific Droplets, DOKS clusters, App Platform apps, tags, or narrow CIDRs, and remove 0.0.0.0/0.",
        versions: &[RuleVersion {
            version: DATABASE_TRUSTED_SOURCES_RESTRICTED.version,
            checks: "Lists Managed Databases (GET /v2/databases) and firewall rules (GET /v2/databases/{uuid}/firewall) to verify non-empty Trusted Sources without 0.0.0.0/0.",
            passes_when: "Every Managed Database cluster has at least one Trusted Source rule and no ip_addr rule allowing 0.0.0.0/0. Not applicable when the team has no Managed Database cluster (earlier releases recorded this as a pass).",
            fails_when: "At least one Managed Database cluster has an empty Trusted Sources list or an ip_addr rule allowing 0.0.0.0/0.",
            insufficient_when: "The token lacks database:read or companion scopes, or listing clusters or firewall rules failed.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: DATABASE_TLS_ENFORCED,
        resource_scope: "Every Managed Database cluster in the team.",
        how_to_fix: "Enable redis_ssl / valkey_ssl in Managed Caching or Valkey configuration to disable plaintext port 25060, and require TLS on every Managed Database cluster.",
        versions: &[RuleVersion {
            version: DATABASE_TLS_ENFORCED.version,
            checks: "Checks connection.ssl (and private_connection.ssl) on GET /v2/databases plus config.redis_ssl / config.valkey_ssl on GET /v2/databases/{uuid}/config.",
            passes_when: "Every Managed Database cluster enforces TLS (connection.ssl: true and private_connection.ssl not false, plus redis_ssl/valkey_ssl: true for Caching/Valkey). Not applicable when the team has no Managed Database cluster (earlier releases recorded this as a pass).",
            fails_when: "Any Managed Database cluster reports connection.ssl: false, private_connection.ssl: false, or redis_ssl/valkey_ssl: false.",
            insufficient_when: "The token lacks database:read or companion scopes, or GET /v2/databases or /config failed or omitted SSL state.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: DATABASE_SUPPORTED_VERSION,
        resource_scope: "Every Managed Database cluster in the team.",
        how_to_fix: "Upgrade Managed Database clusters approaching or past version_end_of_life to a supported major version and configure a weekly maintenance window.",
        versions: &[
            RuleVersion {
                version: DATABASE_SUPPORTED_VERSION.version,
                checks: "Compares each cluster's version_end_of_life (falling back to /v2/databases/options when version_end_of_life is absent) against the run time plus optional eolWarningDays, treats End of Availability (EOA) options-list absence as informational when EOL is in the future, and verifies maintenance_window.",
                passes_when: "Every Managed Database cluster is not past (or within eolWarningDays of) version_end_of_life (even if past EOA for new clusters) and defines a weekly maintenance_window. Not applicable when the team has no Managed Database cluster (earlier releases recorded this as a pass).",
                fails_when: "At least one Managed Database cluster runs an engine version past version_end_of_life (or within eolWarningDays), is absent from /v2/databases/options when no EOL timestamp exists, or lacks a maintenance window.",
                insufficient_when: "The token lacks database:read or companion scopes, eolWarningDays is out of range, neither EOL timestamp nor engine supported versions catalog is available, or GET /v2/databases or /v2/databases/options failed.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: "digitalocean-database-supported-version@1",
                checks: "Compares each cluster's version_end_of_life (and /v2/databases/options availability) against the run time plus optional eolWarningDays, and verifies maintenance_window.",
                passes_when: "Every Managed Database cluster is not past (or within eolWarningDays of) version_end_of_life and defines a weekly maintenance_window.",
                fails_when: "At least one Managed Database cluster runs an engine version past version_end_of_life (or within eolWarningDays) or lacks a maintenance window.",
                insufficient_when: "The token lacks database:read or companion scopes, or GET /v2/databases or /v2/databases/options failed.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: DATABASE_BACKUPS_PRESENT,
        resource_scope: "Every backup-capable Managed Database cluster in the team.",
        how_to_fix: "Verify cluster backup health, enable RDB persistence on persistent Valkey/Caching clusters, and configure external backups for engines without native backups (such as Kafka).",
        versions: &[
            RuleVersion {
                version: DATABASE_BACKUPS_PRESENT.version,
                checks: "Checks GET /v2/databases/{uuid}/backups against maxBackupAgeHours for PostgreSQL, MySQL, MongoDB, and OpenSearch, and checks /config persistence for Valkey and Caching (Redis) without calling /backups on Valkey, Caching, or Kafka.",
                passes_when: "At least one off-cluster backup-capable cluster (PostgreSQL, MySQL, MongoDB, or OpenSearch) was evaluated with an off-cluster backup within maxBackupAgeHours, every other backup-capable cluster meets maxBackupAgeHours, and every Valkey/Caching cluster has in-cluster RDB crash-recovery persistence enabled (persistence: rdb).",
                fails_when: "A backup-capable Managed Database cluster has no backups or its newest backup is older than maxBackupAgeHours, or a Valkey/Caching cluster sets persistence off.",
                insufficient_when: "maxBackupAgeHours is unset, the token lacks database:read, no off-cluster backup-capable cluster (PostgreSQL, MySQL, MongoDB, or OpenSearch) was evaluated (including Valkey/Caching-only workspaces), a backup-capable cluster is younger than 24 hours with no first backup yet, Valkey/Caching persistence is undetermined, or the engine (such as Kafka) has no DigitalOcean-managed backups.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: "digitalocean-database-backups-present@1",
                checks: "Checks GET /v2/databases/{uuid}/backups (and /config persistence for Valkey/Redis) against maxBackupAgeHours.",
                passes_when: "Every backup-capable Managed Database cluster has a backup created within maxBackupAgeHours.",
                fails_when: "A backup-capable Managed Database cluster has no backups or its newest backup is older than maxBackupAgeHours (or persistent Valkey/Caching sets persistence off).",
                insufficient_when: "maxBackupAgeHours is unset, the token lacks database:read, a cluster is younger than 24 hours, or the cluster engine (e.g., Kafka) has no DigitalOcean-managed backups.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: DATABASE_HIGH_AVAILABILITY,
        resource_scope: "Production Managed Database clusters matched by productionDatabaseClusterIds, productionProjectIds, or productionTags.",
        how_to_fix: "Provision engine-appropriate HA node counts on production clusters (2+ nodes with standby on Advanced PostgreSQL, Valkey, or Caching; 3+ nodes on Advanced MySQL, MongoDB, Kafka, or OpenSearch; migrate Standard PostgreSQL/MySQL to Advanced Edition for HA).",
        versions: &[
            RuleVersion {
                version: DATABASE_HIGH_AVAILABILITY.version,
                checks: "Inspects num_nodes, standby_connection, and engine edition on production-scoped Managed Database clusters using engine-specific HA minimums (2+ nodes with standby_connection for pg/advanced_pg/mysql/valkey/redis; 3+ nodes without standby_connection for advanced_mysql/mongodb/kafka/opensearch).",
                passes_when: "Every in-scope production Managed Database cluster meets its engine's HA minimum (num_nodes >= 2 with standby_connection for pg/advanced_pg/mysql/valkey/redis; num_nodes >= 3 for advanced_mysql/mongodb/kafka/opensearch). Not applicable when production scope is set and no Managed Database cluster is in production (earlier releases recorded this as a pass).",
                fails_when: "An in-scope production cluster on an HA-capable Advanced Edition (advanced_pg with < 2 nodes or missing standby_connection; advanced_mysql with < 3 nodes) does not meet its HA minimum.",
                insufficient_when: "No production scope parameter is configured or it matches no cluster, required read scopes are missing, an engine is unrecognized, or a production cluster runs on Standard Edition PG/MySQL or lacks paid multi-node HA capacity on MongoDB/Valkey/Caching/Kafka/OpenSearch (paid HA add-on reads insufficientEvidence, never fail).",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: "digitalocean-database-high-availability@1",
                checks: "Inspects num_nodes, standby_connection, and engine edition on production-scoped Managed Database clusters.",
                passes_when: "Every in-scope production Managed Database cluster has num_nodes >= 2 and standby_connection present.",
                fails_when: "An in-scope production cluster on an HA-capable edition (e.g., advanced_pg or advanced_mysql) has num_nodes < 2.",
                insufficient_when: "No production scope parameter is configured, required read scopes are missing, or a production cluster runs on Standard Edition / a non-HA plan tier (paid HA add-on reads insufficientEvidence, never fail).",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: DATABASE_LOGSINK_AND_AUDIT_LOGGING,
        resource_scope: "Every Managed Database cluster in the team.",
        how_to_fix: "Enable pgaudit on PostgreSQL and enable_security_audit on OpenSearch, and configure TLS-enabled Logsinks forwarding logs to an external SIEM or OpenSearch cluster.",
        versions: &[
            RuleVersion {
                version: DATABASE_LOGSINK_AND_AUDIT_LOGGING.version,
                checks: "Checks GET /v2/databases/{uuid}/config for pgaudit / enable_security_audit and GET /v2/databases/{uuid}/logsink for at least one configured Logsink (free GA on all Managed Databases) with TLS enabled on every rsyslog sink.",
                passes_when: "Every PostgreSQL cluster enables pgaudit, every OpenSearch cluster enables enable_security_audit, and every cluster has at least one Logsink with TLS enabled on every rsyslog sink. Not applicable when the team has no Managed Database cluster (earlier releases recorded this as a pass).",
                fails_when: "A PostgreSQL cluster disables pgaudit, an OpenSearch cluster disables enable_security_audit, a cluster has zero Logsinks configured, or an rsyslog Logsink disables TLS.",
                insufficient_when: "The token lacks database:read, /config or /logsink could not be read, an rsyslog sink omits tls, or the engine exposes no audit-logging flag in /config.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: "digitalocean-database-logsink-and-audit-logging@1",
                checks: "Checks GET /v2/databases/{uuid}/config for pgaudit / enable_security_audit and GET /v2/databases/{uuid}/logsink for TLS-enabled log forwarding.",
                passes_when: "Every PostgreSQL cluster enables pgaudit, every OpenSearch cluster enables enable_security_audit, and every cluster has at least one Logsink with TLS enabled on every rsyslog sink.",
                fails_when: "A PostgreSQL cluster disables pgaudit, an OpenSearch cluster disables enable_security_audit, or an rsyslog Logsink disables TLS.",
                insufficient_when: "The token lacks database:read, a cluster has zero Logsinks configured (paid external/OpenSearch destination not subscribed), or the engine exposes no audit-logging flag in /config.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: DOKS_SUPPORTED_VERSION_AND_AUTO_UPGRADE,
        resource_scope: "Every DigitalOcean Kubernetes (DOKS) cluster in the team.",
        how_to_fix: "Enable auto_upgrade on every DOKS cluster, configure a maintenance_policy window, and upgrade clusters running unsupported Kubernetes versions.",
        versions: &[
            RuleVersion {
                version: DOKS_SUPPORTED_VERSION_AND_AUTO_UPGRADE.version,
                checks: "Compares each DOKS cluster's Kubernetes major.minor release from GET /v2/kubernetes/clusters against active supported minor releases in GET /v2/kubernetes/options, plus auto_upgrade and maintenance_policy.",
                passes_when: "Every DOKS cluster runs a supported Kubernetes major.minor release, has auto_upgrade: true, and defines a maintenance_policy. Not applicable when the team has no DOKS cluster (earlier releases recorded this as a pass).",
                fails_when: "Any DOKS cluster runs an unsupported/EOL Kubernetes minor release, has auto_upgrade: false, or lacks a maintenance_policy.",
                insufficient_when: "The token lacks kubernetes:read or companion scopes, or listing clusters or /v2/kubernetes/options failed or returned no supported versions.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: "digitalocean-doks-supported-version-and-auto-upgrade@1",
                checks: "Compares DOKS clusters from GET /v2/kubernetes/clusters against supported slugs in GET /v2/kubernetes/options, auto_upgrade, and maintenance_policy.",
                passes_when: "Every DOKS cluster runs a supported Kubernetes version slug, has auto_upgrade: true, and defines a maintenance_policy.",
                fails_when: "Any DOKS cluster runs an unsupported version slug, has auto_upgrade: false, or lacks a maintenance_policy.",
                insufficient_when: "The token lacks kubernetes:read or companion scopes, or listing clusters or options failed.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: DOKS_HA_AND_SURGE_UPGRADE,
        resource_scope: "Production DOKS clusters matched by productionDoksClusterIds or productionTags.",
        how_to_fix: "Enable Surge Upgrades (free) and High Availability Control Plane ($40/month per cluster) on production DOKS clusters.",
        versions: &[RuleVersion {
            version: DOKS_HA_AND_SURGE_UPGRADE.version,
            checks: "Inspects surge_upgrade ($0) and ha ($40/month paid add-on) on production-scoped DOKS clusters.",
            passes_when: "Every in-scope production DOKS cluster has both ha: true and surge_upgrade: true. Not applicable when production scope is set and no DOKS cluster is in production (earlier releases recorded this as a pass).",
            fails_when: "An in-scope production DOKS cluster has surge_upgrade: false.",
            insufficient_when: "No production scope parameter is configured or it matches no cluster, kubernetes:read/tag:read is missing, or an in-scope cluster has ha: false (paid HA add-on reads insufficientEvidence, never fail).",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: DOKS_NETWORK_ISOLATION_AND_CONTROL_PLANE_FIREWALL,
        resource_scope: "Every DigitalOcean Kubernetes (DOKS) cluster in the team.",
        how_to_fix: "Place every DOKS cluster in a VPC, enable Control Plane Firewall (free GA) with narrow CIDRs, and consider Isolated Worker Nodes with a VPC NAT Gateway.",
        versions: &[
            RuleVersion {
                version: DOKS_NETWORK_ISOLATION_AND_CONTROL_PLANE_FIREWALL.version,
                checks: "Checks vpc_uuid (free), control_plane_firewall (free GA), and isolated_workers (requires paid VPC NAT Gateway) on DOKS clusters.",
                passes_when: "Every DOKS cluster has a non-empty vpc_uuid, control_plane_firewall enabled without 0.0.0.0/0, and isolated_workers: true when requireIsolatedWorkers is true. Not applicable when the team has no DOKS cluster (earlier releases recorded this as a pass).",
                fails_when: "Any DOKS cluster lacks a vpc_uuid, disables or omits control_plane_firewall, or enables control_plane_firewall with 0.0.0.0/0 in allowed_addresses.",
                insufficient_when: "kubernetes:read or vpc:read is missing, listing clusters/VPCs failed, or isolated_workers is false when requireIsolatedWorkers is true (paid VPC NAT Gateway).",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: "digitalocean-doks-network-isolation-and-control-plane-firewall@1",
                checks: "Checks vpc_uuid (free), control_plane_firewall (invite-only early availability), and isolated_workers (requires paid VPC NAT Gateway) on DOKS clusters.",
                passes_when: "Every DOKS cluster has a non-empty vpc_uuid, control_plane_firewall enabled without 0.0.0.0/0, and isolated_workers: true when requireIsolatedWorkers is true.",
                fails_when: "Any DOKS cluster lacks a vpc_uuid or enables control_plane_firewall with 0.0.0.0/0 in allowed_addresses.",
                insufficient_when: "kubernetes:read or vpc:read is missing, control_plane_firewall is unavailable/disabled (invite-only), or isolated_workers is false when required (paid NAT Gateway).",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: DOKS_SSO_ENFORCED,
        resource_scope: "Every DigitalOcean Kubernetes (DOKS) cluster in the team.",
        how_to_fix: "Configure OIDC SSO on every DOKS cluster pointing to the corporate IdP and set sso.required to true to disable static token auth.",
        versions: &[
            RuleVersion {
                version: DOKS_SSO_ENFORCED.version,
                checks: "Checks sso.enabled, sso.required, sso.issuer_url, and sso.client_id on every DOKS cluster from GET /v2/kubernetes/clusters (DOKS OIDC SSO is free GA).",
                passes_when: "Every DOKS cluster has sso.enabled: true, sso.required: true, and non-empty issuer_url and client_id. Not applicable when the team has no DOKS cluster (earlier releases recorded this as a pass).",
                fails_when: "Any DOKS cluster omits OIDC SSO, has sso.enabled: false, or enables SSO without sso.required: true and valid issuer_url/client_id.",
                insufficient_when: "The token lacks kubernetes:read or listing clusters failed.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: "digitalocean-doks-sso-enforced@1",
                checks: "Checks sso.enabled, sso.required, sso.issuer_url, and sso.client_id on every DOKS cluster from GET /v2/kubernetes/clusters.",
                passes_when: "Every DOKS cluster has sso.enabled: true, sso.required: true, and non-empty issuer_url and client_id.",
                fails_when: "Any DOKS cluster has sso.enabled: true with sso.required: false (static non-SSO tokens still allowed).",
                insufficient_when: "The token lacks kubernetes:read, listing clusters failed, or sso is absent/disabled (external OIDC IdP not configured).",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: CERTIFICATES_VALID_AND_NOT_EXPIRING,
        resource_scope: "Every TLS certificate in the connected DigitalOcean team.",
        how_to_fix: "Renew and upload replacement custom TLS certificates before not_after, or migrate domains to auto-renewing Let's Encrypt certificates and resolve errored certificates.",
        versions: &[RuleVersion {
            version: CERTIFICATES_VALID_AND_NOT_EXPIRING.version,
            checks: "Lists TLS certificates via GET /v2/certificates and checks state and not_after against minCertificateValidityDays.",
            passes_when: "Every non-exempt certificate has state verified and not_after later than the run time plus minCertificateValidityDays. Not applicable when no certificate is in scope (earlier releases recorded this as a pass).",
            fails_when: "Any non-exempt certificate has state error, is expired, or expires within minCertificateValidityDays.",
            insufficient_when: "minCertificateValidityDays is unset, the token lacks certificate:read, a certificate is still pending, or pagination did not complete.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: CDN_CUSTOM_DOMAIN_TLS,
        resource_scope: "Every Spaces CDN endpoint with a custom domain in the team.",
        how_to_fix: "Attach a verified Let's Encrypt or valid custom TLS certificate to every Spaces CDN endpoint with a custom domain and update renewed certificates promptly.",
        versions: &[RuleVersion {
            version: CDN_CUSTOM_DOMAIN_TLS.version,
            checks: "Lists Spaces CDN endpoints (GET /v2/cdn/endpoints) and cross-references certificate_id against GET /v2/certificates.",
            passes_when: "Every CDN endpoint with custom_domain set references a verified certificate expiring beyond minCertificateValidityDays. Not applicable when no CDN endpoint has a custom domain (earlier releases recorded this as a pass).",
            fails_when: "Any CDN endpoint with custom_domain set lacks certificate_id or references a missing, errored, expired, or soon-expiring certificate.",
            insufficient_when: "minCertificateValidityDays is unset, the token lacks cdn:read or certificate:read, or listing endpoints/certificates failed or was rate-limited.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: APP_PLATFORM_TLS_AND_THREAT_CONTROL,
        resource_scope: "Every App Platform application and configured domain in the team.",
        how_to_fix: "Ensure App Platform domain certificates remain ACTIVE, set minimum_tls_version to 1.2 or 1.3, and enable enhanced_threat_control_enabled on public apps.",
        versions: &[RuleVersion {
            version: APP_PLATFORM_TLS_AND_THREAT_CONTROL.version,
            checks: "Lists App Platform apps via GET /v2/apps and inspects domains[] (phase, certificate_expires_at, minimum_tls_version) and enhanced_threat_control_enabled.",
            passes_when: "Every App Platform domain is ACTIVE with certificate validity beyond minCertificateValidityDays and minimum_tls_version in 1.2/1.3, plus enhanced_threat_control_enabled when required. Not applicable when the team has no App Platform app (earlier releases recorded this as a pass).",
            fails_when: "Any domain is in phase ERROR, uses TLS below 1.2, has an expired/soon-expiring certificate, or disables enhanced_threat_control_enabled when required.",
            insufficient_when: "minCertificateValidityDays is unset, the token lacks app:read or companion scopes, or listing GET /v2/apps did not complete pagination.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: DROPLET_BACKUPS_ENABLED,
        resource_scope: "Every in-scope stateful active Droplet (excluding k8s-worker nodes and operator exemptions).",
        how_to_fix: "Enable automated daily or weekly Droplet backups (or usage-based backup schedules) on all stateful Droplets.",
        versions: &[
            RuleVersion {
                version: DROPLET_BACKUPS_ENABLED.version,
                checks: "Lists standard and GPU Droplets, Droplet backup policies, and Droplet backups filtered to type == 'backup' (excluding manual snapshots) against maxDropletBackupAgeDays.",
                passes_when: "Every in-scope active Droplet has automated backups enabled and a type == 'backup' entry within maxDropletBackupAgeDays (excluding newly created Droplets within that window). Not applicable when no active Droplet is in scope (earlier releases recorded this as a pass).",
                fails_when: "At least one in-scope active Droplet has automated backups disabled or no type == 'backup' entry within maxDropletBackupAgeDays.",
                insufficient_when: "maxDropletBackupAgeDays is unset, required read scopes (droplet:read, image:read, tag:read) are missing, or listing Droplets/policies/backups failed.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: "digitalocean-droplet-backups-enabled@1",
                checks: "Lists standard and GPU Droplets, Droplet backup policies, and recent Droplet backups against maxDropletBackupAgeDays.",
                passes_when: "Every in-scope active Droplet has automated backups enabled and a backup within maxDropletBackupAgeDays (excluding newly created Droplets within that window).",
                fails_when: "At least one in-scope active Droplet has automated backups disabled or no backup within maxDropletBackupAgeDays.",
                insufficient_when: "maxDropletBackupAgeDays is unset, required read scopes (droplet:read, image:read, tag:read) are missing, or listing Droplets/policies/backups failed.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: VOLUME_SNAPSHOTS_RECENT,
        resource_scope: "Every in-scope Block Storage Volume in the team.",
        how_to_fix: "Schedule periodic Block Storage Volume snapshots, as DigitalOcean automated Droplet backups do not include attached Volumes.",
        versions: &[RuleVersion {
            version: VOLUME_SNAPSHOTS_RECENT.version,
            checks: "Lists Volumes via GET /v2/volumes and volume snapshots via GET /v2/snapshots?resource_type=volume against maxVolumeSnapshotAgeDays.",
            passes_when: "Every non-exempt Block Storage Volume has at least one snapshot created within maxVolumeSnapshotAgeDays. Not applicable when no Block Storage Volume is in scope (earlier releases recorded this as a pass).",
            fails_when: "At least one non-exempt Block Storage Volume has no snapshots or its newest snapshot is older than maxVolumeSnapshotAgeDays.",
            insufficient_when: "maxVolumeSnapshotAgeDays is unset, block_storage:read or snapshot:read is missing, or pagination did not complete.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: MONITORING_ALERT_POLICIES_ACTIVE,
        resource_scope: "Active Droplets and Managed Database clusters in the connected DigitalOcean team.",
        how_to_fix: "Install do-agent on Droplets and configure enabled Monitoring or Insights alert policies with email/Slack notification targets covering active Droplets and Managed Databases.",
        versions: &[
            RuleVersion {
                version: MONITORING_ALERT_POLICIES_ACTIVE.version,
                checks: "Reads GET /v2/monitoring/alerts (and optional GET /v2/insights/alert-rules), active Droplets, and Managed Databases, matching classic alert types (v1/insights/droplet/* for Droplets; v1/dbaas/* for Databases) and Insights metric prefixes (do.droplets.* for Droplets; do.databases.* for Databases) while requiring the Droplet monitoring feature (do-agent) for Droplet coverage.",
                passes_when: "Every non-exempt active Droplet (with the monitoring feature / do-agent enabled) and Managed Database is covered by at least one enabled resource-appropriate Monitoring or Insights alert policy with a notification target. Not applicable when no active Droplet or Managed Database is in scope (earlier releases recorded this as a pass).",
                fails_when: "Zero enabled alert policies exist while active Droplets/Databases exist, an active Droplet lacks the monitoring feature (do-agent), or an in-scope Droplet/Database lacks enabled resource-appropriate alert coverage.",
                insufficient_when: "monitoring:read, droplet:read, or database:read is missing, or listing alerts or resources failed.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: "digitalocean-monitoring-alert-policies-active@1",
                checks: "Reads GET /v2/monitoring/alerts (and optional GET /v2/insights/alert-rules), active Droplets, and Managed Databases to confirm alert coverage with active notification targets.",
                passes_when: "Every non-exempt active Droplet (with monitoring enabled or Insights rule) and Managed Database is covered by at least one enabled alert policy with a notification target.",
                fails_when: "Zero enabled alert policies exist while active Droplets/Databases exist, or an in-scope Droplet/Database lacks enabled alert coverage.",
                insufficient_when: "monitoring:read, droplet:read, or database:read is missing, or listing alerts or resources failed.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: APP_PLATFORM_SECRETS_ENCRYPTED,
        resource_scope: "Every App Platform application component environment variable (key and type metadata only).",
        how_to_fix: "Change sensitive App Platform environment variables from type GENERAL to encrypted type SECRET and rotate any secret previously stored or logged in plaintext.",
        versions: &[RuleVersion {
            version: APP_PLATFORM_SECRETS_ENCRYPTED.version,
            checks: "Inspects envs[].key and envs[].type metadata on App Platform apps via GET /v2/apps against secretKeyPatterns without ever reading or recording env var values.",
            passes_when: "Every environment variable matching secretKeyPatterns (outside exemptEnvKeys) has type SECRET. Not applicable when the team has no App Platform app (earlier releases recorded this as a pass).",
            fails_when: "At least one environment variable matching secretKeyPatterns has type GENERAL (or omitted).",
            insufficient_when: "secretKeyPatterns is unset or empty, app:read is missing, or listing GET /v2/apps failed.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: SECRETS_MANAGER_ROTATION_HYGIENE,
        resource_scope: "Active secrets metadata in DigitalOcean Secrets Manager across all regions (via security:read only).",
        how_to_fix: "Rotate stale credentials in both the target system and DigitalOcean Secrets Manager (updating a secret in Secrets Manager does not auto-rotate the target credential).",
        versions: &[RuleVersion {
            version: SECRETS_MANAGER_ROTATION_HYGIENE.version,
            checks: "Lists Secrets Manager metadata via GET /v2/security/secrets (security:read only — never calls GET /v2/security/secrets/{secret} or secret:read) and checks updated_at against maxSecretAgeDays.",
            passes_when: "At least one active secret exists, unavailable_regions is empty, and every non-exempt active secret was updated within maxSecretAgeDays.",
            fails_when: "At least one non-exempt active secret has updated_at older than maxSecretAgeDays.",
            insufficient_when: "maxSecretAgeDays is unset, security:read is missing, Secrets Manager is unused/unavailable (requires credit card on file), or unavailable_regions is non-empty.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: CSPM_RECENT_SCAN_COMPLETED,
        resource_scope: "DigitalOcean Cloud Security Posture Management (CSPM) for the connected team.",
        how_to_fix: "Enable DigitalOcean CSPM (Free plan is $0 across all regions) and run manual CSPM scans on a recurring operational schedule.",
        versions: &[RuleVersion {
            version: CSPM_RECENT_SCAN_COMPLETED.version,
            checks: "Reads GET /v2/security/scans/latest, /v2/security/scans, and /v2/security/settings to verify a recent completed CSPM scan and optional Basic tier_coverage.",
            passes_when: "Latest scan (or prior completed scan during an in-progress run) has status COMPLETED within maxScanAgeDays, and Basic tier_coverage is present when requireBasicWorkloadCoverage is true.",
            fails_when: "CSPM status is CSPM_NOT_ENABLED, SCAN_NOT_RUN, FAILED, or the latest COMPLETED scan is older than maxScanAgeDays.",
            insufficient_when: "maxScanAgeDays is unset, security:read is missing, latest scan is IN_PROGRESS with no prior completed scan, or requireBasicWorkloadCoverage is true without the paid Basic plan.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: CSPM_NO_CRITICAL_HIGH_FINDINGS,
        resource_scope: "CRITICAL and HIGH findings from the latest completed DigitalOcean CSPM scan.",
        how_to_fix: "Remediate all CRITICAL and HIGH CSPM findings following each finding's mitigation steps, then re-run a manual CSPM scan to verify resolution.",
        versions: &[
            RuleVersion {
                version: CSPM_NO_CRITICAL_HIGH_FINDINGS.version,
                checks: "Reads active CRITICAL and HIGH findings from GET /v2/security/scans/latest (paginating by page increment when links are omitted) and affected resource URNs via rule_uuid plus /v2/security/settings tier_coverage.",
                passes_when: "The latest completed CSPM scan is within maxScanAgeDays and reports zero active CRITICAL or HIGH findings older than maxFindingAgeDays.",
                fails_when: "The latest completed CSPM scan reports one or more active CRITICAL or HIGH findings older than maxFindingAgeDays (or any when maxFindingAgeDays is 0).",
                insufficient_when: "maxScanAgeDays or maxFindingAgeDays is unset, security:read is missing, CSPM is not enabled or has no completed scan within maxScanAgeDays, the scan came without a findings list, or pagination failed.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: "digitalocean-cspm-no-critical-high-findings@1",
                checks: "Reads CRITICAL and HIGH findings and affected resource URNs from the latest completed CSPM scan plus /v2/security/settings tier_coverage.",
                passes_when: "The latest completed CSPM scan is within maxScanAgeDays and reports zero unsuppressed CRITICAL or HIGH findings older than maxFindingAgeDays.",
                fails_when: "The latest completed CSPM scan reports one or more unsuppressed CRITICAL or HIGH findings older than maxFindingAgeDays (or any when maxFindingAgeDays is 0).",
                insufficient_when: "maxScanAgeDays or maxFindingAgeDays is unset, security:read is missing, CSPM is not enabled or has no completed scan within maxScanAgeDays, the scan came without a findings list, or pagination failed.",
                ..RuleVersion::BASE
            },
        ],
    },
];
