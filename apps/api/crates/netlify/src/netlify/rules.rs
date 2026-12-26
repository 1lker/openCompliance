//! The ten Netlify security posture rules over the public Swagger v2.65.0 REST API, as pure
//! functions of what one run read. Every run stores a self-contained [`Receipt`] whose inputs and
//! resolved test settings replay offline via [`Receipt::replay`], and every recorded check
//! reproduces its verdict offline via `connector_contract::portable::verify_judged`.
//!
//! No arbitrary environment variable values and no database connection strings appear in any type
//! or observation here.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Days, Duration, NaiveDate, Utc};
use open_compliance_connectors::connector_contract::latest_by_id;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::connector_contract::leavers::leaver_key;
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        format_when,
        portable::{self, Judge, Judged},
    },
    hr_roster::{self, MatchKey, Person, Status},
    test_settings::{self, Fixed, Kind, Parameter, RuleParameters, Setting, Settings, Sourced},
};

pub(crate) const SOURCE: &str = "Netlify REST API";
pub(crate) const COLLECTOR_VERSION: &str = "netlify-collector@1";

/// Role-based access labels: Netlify offers no OAuth/PAT scopes and no read-only admin role.
pub(crate) const PERM_ACCOUNT_READ: &str = "Team Owner or Developer role (account read)";
pub const PERM_MEMBERS_READ: &str = "Team Owner role (members read)";
pub const PERM_AUDIT_READ: &str = "Team Owner role (audit log read)";
pub(crate) const PERM_SITES_READ: &str = "Team Owner or Developer role (sites read)";
pub(crate) const PERM_TLS_READ: &str = "Team Owner or Developer role (TLS certificates read)";
pub const PERM_ENV_READ: &str = "Team Owner role (env vars read)";
pub(crate) const PERM_DB_SNAPSHOTS_READ: &str =
    "Team Owner or Developer role (database snapshots read)";

/// Sensitive environment variable key patterns inspected by the secret-marking and isolation rules.
/// Netlify's built-in `SECRETS_SCAN_*` configuration flags and Netlify-documented browser-bundled
/// framework prefixes are excluded from this match.
const SENSITIVE_KEY_PATTERNS: &[&str] = &[
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "APIKEY",
    "PRIVATE_KEY",
    "PRIVATE",
    "CREDENTIAL",
    "AUTH_KEY",
    "ACCESS_KEY",
    "CLIENT_SECRET",
    "SIGNING_KEY",
    "ENCRYPTION_KEY",
    "DATABASE_URL",
    "CONNECTION_STRING",
    "WEBHOOK_SECRET",
];

/// Framework-specific client-side environment variable prefixes explicitly documented by Netlify
/// as embedded into browser-accessible site builds (never secrets, and incompatible with Secrets
/// Controller build-output scanning):
/// `https://docs.netlify.com/build/frameworks/use-environment-variables-with-frameworks/`
///
/// Prefixes not listed in Netlify's documentation (such as `VITE_` or `PUBLIC_`) are not
/// implicitly treated as public; operators can allowlist individual keys via
/// [`NON_SECRET_KEY_ALLOWLIST`].
const NETLIFY_PUBLIC_KEY_PREFIXES: &[&str] = &[
    "NEXT_PUBLIC_",
    "REACT_APP_",
    "GATSBY_",
    "NUXT_ENV_",
    "VUE_APP_",
];

const fn identity(
    id: &'static str,
    version: &'static str,
    permissions: &'static [&'static str],
    title: &'static str,
    statement: &'static str,
) -> RuleIdentity {
    RuleIdentity {
        id,
        version,
        provider: Provider::Netlify,
        permissions,
        check_prefix: id,
        record_addressed: true,
        title,
        statement,
    }
}

pub const OWNER_COUNT: RuleIdentity = identity(
    "netlify-owner-count",
    "netlify-owner-count@1",
    &[PERM_ACCOUNT_READ, PERM_MEMBERS_READ],
    "Netlify team Owner count within allowed range",
    "The number of Netlify team members holding the Owner role stays within the operator's configured minimum and maximum range.",
);

pub const OWNER_ROSTER_APPROVED: RuleIdentity = identity(
    "netlify-owner-roster-approved",
    "netlify-owner-roster-approved@1",
    &[PERM_ACCOUNT_READ, PERM_MEMBERS_READ],
    "Only approved accounts hold the Netlify Owner role",
    "Every Netlify team member holding the Owner role appears in the operator's approved Owner email list.",
);

pub const LEAVERS_REMOVED: RuleIdentity = identity(
    "netlify-leavers-removed",
    "netlify-leavers-removed@1",
    &[PERM_ACCOUNT_READ, PERM_MEMBERS_READ],
    "People who left are removed from Netlify teams",
    "Every person the shared HR people roster records as having left is removed from the Netlify team once the operator's grace days after their end date have passed.",
);

pub const ACCOUNT_AUDIT_LOG_ACTIVE: RuleIdentity = identity(
    "netlify-account-audit-log-active",
    "netlify-account-audit-log-active@1",
    &[PERM_ACCOUNT_READ, PERM_AUDIT_READ],
    "Netlify team audit log is active",
    "The Netlify team's audit log is active and recording well-formed account and project events on Pro or Enterprise plans.",
);

pub const SITE_HTTPS_ENFORCED: RuleIdentity = identity(
    "netlify-site-https-enforced",
    "netlify-site-https-enforced@1",
    &[PERM_SITES_READ],
    "Every active Netlify site enforces HTTPS",
    "Every active in-scope Netlify site has SSL/TLS enabled and HTTP-to-HTTPS redirection enforced.",
);

pub const SITE_TLS_CERTIFICATE_VALID: RuleIdentity = identity(
    "netlify-site-tls-certificate-valid",
    "netlify-site-tls-certificate-valid@1",
    &[PERM_SITES_READ, PERM_TLS_READ],
    "Every Netlify custom-domain site has a valid TLS certificate",
    "Every active Netlify site with custom domains has a provisioned, unexpired TLS certificate covering all configured custom domains and aliases.",
);

pub const ENV_SENSITIVE_VARS_MARKED_SECRET: RuleIdentity = identity(
    "netlify-env-sensitive-vars-marked-secret",
    "netlify-env-sensitive-vars-marked-secret@1",
    &[PERM_ACCOUNT_READ, PERM_SITES_READ, PERM_ENV_READ],
    "Sensitive Netlify environment variables are marked secret",
    "Every sensitive environment variable is marked secret via Netlify Secrets Controller (is_secret: true) and no site stores variables in legacy build_settings.env.",
);

pub const ENV_PRODUCTION_SECRETS_ISOLATED: RuleIdentity = identity(
    "netlify-env-production-secrets-isolated",
    "netlify-env-production-secrets-isolated@1",
    &[PERM_ACCOUNT_READ, PERM_SITES_READ, PERM_ENV_READ],
    "Production Netlify secrets are isolated from non-production contexts",
    "No secret or sensitive environment variable is shared team-wide across sites or shares a single value across production and non-production deploy contexts.",
);

pub const SECRETS_SCANNING_NOT_DISABLED: RuleIdentity = identity(
    "netlify-secrets-scanning-not-disabled",
    "netlify-secrets-scanning-not-disabled@1",
    &[PERM_ACCOUNT_READ, PERM_SITES_READ, PERM_ENV_READ],
    "Netlify build-time secret scanning is not disabled",
    "Netlify-managed team and site environment variables do not disable build-time secret scanning (SECRETS_SCAN_ENABLED) or, on Personal, Pro, and Enterprise plans, smart secret detection (SECRETS_SCAN_SMART_DETECTION_ENABLED); repository netlify.toml overrides and SECRETS_SCAN_*OMIT* values are not inspected via the Netlify API.",
);

pub const DATABASE_BACKUPS_CURRENT: RuleIdentity = identity(
    "netlify-database-backups-current",
    "netlify-database-backups-current@1",
    &[PERM_ACCOUNT_READ, PERM_SITES_READ, PERM_DB_SNAPSHOTS_READ],
    "Netlify Database backups are current",
    "Every site with a provisioned Netlify Database on a Credit-based plan has recent completed production snapshots meeting configured age and retention limits.",
);

/// Every shipped Netlify rule in display and evaluation order.
pub const ALL: [RuleIdentity; 10] = [
    OWNER_COUNT,
    OWNER_ROSTER_APPROVED,
    LEAVERS_REMOVED,
    ACCOUNT_AUDIT_LOG_ACTIVE,
    SITE_HTTPS_ENFORCED,
    SITE_TLS_CERTIFICATE_VALID,
    ENV_SENSITIVE_VARS_MARKED_SECRET,
    ENV_PRODUCTION_SECRETS_ISOLATED,
    SECRETS_SCANNING_NOT_DISABLED,
    DATABASE_BACKUPS_CURRENT,
];

pub const CATALOG: [CatalogRule; 10] = [
    CatalogRule {
        rule: OWNER_COUNT,
        resource_scope: "The connected Netlify team and its member roster.",
        how_to_fix: "Review Team Owners at Team settings > Members and demote unnecessary Owners to Developer, Internal Builder, Publisher, or Reviewer (or update your IdP group if SCIM Directory Sync is active). Set Allowed Owner count range in this test's Settings section and use a Team Owner token.",
        versions: &[RuleVersion {
            version: OWNER_COUNT.version,
            checks: "Reads the Netlify team metadata and its complete member list, counts members holding the Owner role, cross-checks account owner_ids, and compares the count against the operator's allowed range.",
            passes_when: "The member list was read in full, owner_ids agree with the Owner member set when present, and the Owner count falls within the configured minimum and maximum range.",
            fails_when: "The team has more Owners than the configured maximum, or fewer Owners than the configured minimum on a plan that allows multiple Owners (Pro or Enterprise).",
            insufficient_when: "Allowed Owner count range is not set, the team or member list could not be read in full (for example 403 missing Team Owner role), the member list is empty, owner_ids disagree with the Owner set, or the configured minimum exceeds 1 on a single-Owner plan (Free, Personal, or Legacy Starter).",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: OWNER_ROSTER_APPROVED,
        resource_scope: "The connected Netlify team and every member holding the Owner role.",
        how_to_fix: "Demote or remove unapproved Owners at Team settings > Members (or update IdP directory group mappings when SCIM Directory Sync is enabled), or update Approved Owner emails in this test's Settings section after approval.",
        versions: &[RuleVersion {
            version: OWNER_ROSTER_APPROVED.version,
            checks: "Reads the complete member list of the Netlify team and compares the email address of every Owner member (and every account owner_id) against the operator's approved Owner email list, without regard to case.",
            passes_when: "The member list was read in full, Approved Owner emails is set, every Owner member's email appears on the approved list, and no unlisted ID appears in account owner_ids.",
            fails_when: "Any member with the Owner role has an email outside the approved list or no email, or an unlisted account owner_id is present.",
            insufficient_when: "Approved Owner emails is not set, or the team or member list could not be read in full or is empty.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: LEAVERS_REMOVED,
        resource_scope: "Every person the latest shared HR people roster records as having left, matched by work email against the Netlify team member list.",
        how_to_fix: "Remove departed personnel at Team settings > Members (or deprovision them in your IdP when SCIM Directory Sync is enabled), and also revoke their access in connected Git repositories. When evidence is insufficient, choose a source of people (People, Source) and wait until it is read in full, set Leaver grace days in Settings, and run again.",
        versions: &[RuleVersion {
            version: LEAVERS_REMOVED.version,
            checks: "Matches every person recorded as a leaver in the workspace's latest HR roster to the Netlify team member list by work email without regard to case. A leaver still present after their end date plus Leaver grace days fails; if no leaver is due yet, the result is not applicable.",
            passes_when: "Both the HR roster and Netlify member list were read in full, at least one leaver was judged, and every leaver past their end date plus grace days is absent from the Netlify team.",
            fails_when: "A leaver whose end date plus Leaver grace days is before the run date still appears in the Netlify team member list.",
            insufficient_when: "No complete HR roster exists, the Netlify member list could not be read in full or is empty, an active Netlify member has no email so unmatched leavers cannot be verified, or a leaver is still present while Leaver grace days is unset, their end date or work email is missing, or multiple HR roster people share the same work email.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: ACCOUNT_AUDIT_LOG_ACTIVE,
        resource_scope: "The Team Audit Log of the connected Netlify team.",
        how_to_fix: "Ensure the connector token belongs to a Team Owner and verify audit logging at Team settings > Audit log. Team Audit Logs require a Pro (7-day history) or Enterprise (full history) plan.",
        versions: &[RuleVersion {
            version: ACCOUNT_AUDIT_LOG_ACTIVE.version,
            checks: "Reads the team's plan tier and samples the first page of Team Audit Log events, verifying that valid events are recorded and, when Maximum silent days is configured, that the newest event falls within that window.",
            passes_when: "The team is on a Pro or Enterprise plan and the audit log returns at least one well-formed event, within Maximum silent days when configured.",
            fails_when: "The team is on a Pro or Enterprise plan and the audit log returns zero valid events, or the newest event is older than Maximum silent days.",
            insufficient_when: "The team is on a Free, Personal, or Legacy Starter plan where Team Audit Logs are not included (out of licence), the token lacks Team Owner audit log read access, or the endpoint could not be read.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: SITE_HTTPS_ENFORCED,
        resource_scope: "Every active site in the connected Netlify team, excluding any site IDs listed in Excluded site IDs.",
        how_to_fix: "Verify DNS for custom domains, provision a Let's Encrypt or custom TLS certificate under Domain management > HTTPS, and enable Force HTTPS for each listed site.",
        versions: &[RuleVersion {
            version: SITE_HTTPS_ENFORCED.version,
            checks: "Lists every site of the Netlify team and verifies that each active in-scope site has ssl enabled, force_ssl enabled, and an https:// ssl_url.",
            passes_when: "The site list was read in full, at least one active site is in scope, and every active in-scope site reports ssl: true and force_ssl: true with an https:// ssl_url.",
            fails_when: "Any active in-scope site reports ssl: false, force_ssl: false, or a non-HTTPS ssl_url.",
            insufficient_when: "The site list could not be read in full or an active in-scope site omits ssl, force_ssl or ssl_url.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: SITE_TLS_CERTIFICATE_VALID,
        resource_scope: "Every active site in the connected Netlify team that configures a custom domain or domain aliases.",
        how_to_fix: "Fix DNS/CAA records so Let's Encrypt can provision and renew the certificate, or upload a renewed custom X.509 certificate under Domain management > HTTPS.",
        versions: &[RuleVersion {
            version: SITE_TLS_CERTIFICATE_VALID.version,
            checks: "Reads the TLS certificate of every active site with a custom domain or domain aliases, verifying active state (provisioned, issued, or ready), domain coverage (including single-label wildcards), and expiry against Minimum certificate days remaining when configured.",
            passes_when: "Every active custom-domain site has an active (provisioned, issued, or ready), unexpired TLS certificate covering all configured custom domains and aliases, with remaining validity beyond Minimum certificate days remaining when set.",
            fails_when: "An active custom-domain site has no TLS certificate, a certificate in an error or unprovisioned state, a missing custom domain or alias on the certificate, or a certificate that is expired or expiring within Minimum certificate days remaining (regardless of state).",
            insufficient_when: "The site list or a site's TLS certificate could not be read, or a non-expiring certificate reports an undocumented state or omits expires_at.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: ENV_SENSITIVE_VARS_MARKED_SECRET,
        resource_scope: "Team-level and per-site environment variable metadata and legacy build_settings.env key names of the connected Netlify team.",
        how_to_fix: "Edit each flagged variable under Project configuration > Environment variables and enable Contains secret values (is_secret: true), add intentionally public browser keys to Non-secret key allowlist in Settings, and migrate any variables out of legacy build_settings.env.",
        versions: &[RuleVersion {
            version: ENV_SENSITIVE_VARS_MARKED_SECRET.version,
            checks: "Inspects environment variable key names and is_secret flags across team-level and per-site variables (never reading or storing arbitrary values), skipping Netlify-documented client-side public prefixes and operator-allowlisted non-secret keys, and checks that legacy site build_settings.env holds no keys.",
            passes_when: "Every sensitive-named environment variable outside Non-secret key allowlist (and outside Netlify-documented client-side public prefixes) has is_secret: true, and every active site has an empty legacy build_settings.env.",
            fails_when: "Any sensitive-named environment variable outside Non-secret key allowlist has is_secret: false, or any active site still stores keys in legacy build_settings.env.",
            insufficient_when: "The team, site list, or environment variable metadata could not be read in full, or Team Owner status could not be confirmed via GET /api/v1/user on a plan that supports shared team environment variables.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: ENV_PRODUCTION_SECRETS_ISOLATED,
        resource_scope: "Team-level and per-site environment variable metadata of the connected Netlify team.",
        how_to_fix: "Move shared team-level secrets into unique per-site environment variables, configure distinct contextual values for production instead of using All deploy contexts, or add intentionally public non-secret keys to Non-secret key allowlist in Settings.",
        versions: &[RuleVersion {
            version: ENV_PRODUCTION_SECRETS_ISOLATED.version,
            checks: "Inspects team-level shared variables and per-site secret/sensitive variable context assignments (never storing values) to verify that secrets are neither shared team-wide across sites nor reuse a single value across production and non-production contexts, excluding non-secret keys in Non-secret key allowlist or Netlify-documented client-side public prefixes.",
            passes_when: "No team-level shared variable is marked secret or is a non-allowlisted sensitive key, and no site-level secret or non-allowlisted sensitive variable uses context 'all' or shares a value across production and non-production contexts.",
            fails_when: "A team-level shared variable is marked secret or is a non-allowlisted sensitive key, or a site-level secret or non-allowlisted sensitive variable uses context 'all' or shares a value between production and non-production contexts.",
            insufficient_when: "The team, site list, or environment variable metadata could not be read in full, or Team Owner status could not be confirmed via GET /api/v1/user on a plan that supports shared team environment variables.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: SECRETS_SCANNING_NOT_DISABLED,
        resource_scope: "Netlify-managed team-level and per-site SECRETS_SCAN_* environment variables of the connected Netlify team (does not inspect repository netlify.toml files, which override UI and account settings at build time).",
        how_to_fix: "Remove SECRETS_SCAN_ENABLED=false and (on Personal, Pro, and Enterprise plans) SECRETS_SCAN_SMART_DETECTION_ENABLED=false from Netlify team and site environment variables, and verify repository netlify.toml files (which override UI/account settings at build time) and any SECRETS_SCAN_OMIT_PATHS, SECRETS_SCAN_OMIT_KEYS, or SECRETS_SCAN_SMART_DETECTION_OMIT_VALUES exclusions via repository review and branch protection.",
        versions: &[RuleVersion {
            version: SECRETS_SCANNING_NOT_DISABLED.version,
            checks: "Checks only the boolean flag state of SECRETS_SCAN_ENABLED and SECRETS_SCAN_SMART_DETECTION_ENABLED in Netlify-managed team and site environment variables (never persisting arbitrary variable values), skipping smart detection on Free and Legacy Starter plans where it is not included. Records only the presence (not values) of SECRETS_SCAN_OMIT_PATHS, SECRETS_SCAN_OMIT_KEYS, and SECRETS_SCAN_SMART_DETECTION_OMIT_VALUES, and cannot inspect repository netlify.toml overrides (which override UI/account settings at build time).",
            passes_when: "Neither Netlify-managed team-level nor site-level environment variables set SECRETS_SCAN_ENABLED to false, and on Personal, Pro, and Enterprise plans none sets SECRETS_SCAN_SMART_DETECTION_ENABLED to false. Repository netlify.toml overrides and omission variable values are outside Netlify API visibility and must be verified via repository review.",
            fails_when: "Netlify-managed team-level or site-level environment variables set SECRETS_SCAN_ENABLED to false, or on a plan that includes smart detection set SECRETS_SCAN_SMART_DETECTION_ENABLED to false.",
            insufficient_when: "The team, site list, or environment variable flags could not be read in full, Team Owner status could not be confirmed via GET /api/v1/user on a plan supporting shared variables, a SECRETS_SCAN_* control variable is marked is_secret: true with a redacted value, or SECRETS_SCAN_SMART_DETECTION_ENABLED=false was observed while the plan tier could not be determined.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: DATABASE_BACKUPS_CURRENT,
        resource_scope: "Every active site in the connected Netlify team with a provisioned Netlify Database on a Credit-based plan.",
        how_to_fix: "Verify Netlify Database backup status under Data & Storage > Database > Backups, upgrade to Pro or Enterprise if longer scheduled retention is required, and contact Netlify Support if daily snapshots have stopped.",
        versions: &[RuleVersion {
            version: DATABASE_BACKUPS_CURRENT.version,
            checks: "Reads database snapshots via GET /api/v1/sites/{site_id}/database/snapshots (never calling endpoints that return connection strings) for every active site on a Credit-based plan and checks snapshot freshness and optional retention against plan ceilings.",
            passes_when: "At least one site has a Netlify Database and every such site has a recent completed, unexpired production snapshot within Maximum snapshot age (and meeting Minimum snapshot retention when set and supported by the plan).",
            fails_when: "A site with a provisioned Netlify Database has no valid production snapshot, its newest snapshot exceeds Maximum snapshot age, or its snapshot retention is shorter than Minimum snapshot retention on a plan that supports it.",
            insufficient_when: "The team is on a Legacy pre-credit plan where Netlify Database is unavailable (out of licence), Minimum snapshot retention exceeds the plan's retention ceiling (out of licence), or the site list or snapshot endpoint could not be read.",
            ..RuleVersion::BASE
        }],
    },
];

// --- Test settings parameters ---

fn valid_email_like(value: &str) -> bool {
    let value = value.trim();
    if value.is_empty()
        || value.len() > open_compliance_core::limits::EMAIL_MAX
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty() && !domain.is_empty() && !domain.contains('@') && domain.contains('.')
}

fn valid_site_id(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Validates a Netlify environment variable key name per
/// `https://docs.netlify.com/build/environment-variables/overview/#limitations`:
/// 1 to 255 ASCII alphanumeric or underscore characters, starting with an ASCII letter.
fn valid_env_var_key(value: &str) -> bool {
    let bytes = value.trim().as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 255
        && bytes[0].is_ascii_alphabetic()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

pub const OWNER_COUNT_RANGE: Parameter = Parameter {
    key: "owner_count_range",
    label: "Allowed Owner count range",
    description: "Minimum and maximum number of Team Owners allowed on the Netlify team.",
    kind: Kind::Range,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const APPROVED_OWNER_EMAILS: Parameter = Parameter {
    key: "approved_owner_emails",
    label: "Approved Owner emails",
    description: "Email addresses authorised to hold the Netlify Team Owner role, compared without regard to case.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_email_like,
    name_hint: "email address such as owner@example.com",
    ignore_case: true,
};

pub const LEAVER_GRACE_DAYS: Parameter = Parameter {
    key: "leaver_grace_days",
    label: "Leaver grace days",
    description: "The whole days after a person's end date that someone who left may still hold Netlify team membership. 0 means the day after the end date.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const MAX_SILENT_DAYS: Parameter = Parameter {
    key: "max_silent_days",
    label: "Maximum silent days",
    description: "Optional maximum whole days allowed since the newest audit log event. Leave unset to check only that audit events are being recorded; Pro retains 7 days of history.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const EXCLUDED_SITE_IDS: Parameter = Parameter {
    key: "excluded_site_ids",
    label: "Excluded site IDs",
    description: "Optional Netlify site IDs excluded from HTTPS enforcement checks (for example archived or inactive sites).",
    kind: Kind::Names,
    default: None,
    valid_name: valid_site_id,
    name_hint: "Netlify site ID",
    ignore_case: true,
};

pub const MIN_CERT_DAYS_REMAINING: Parameter = Parameter {
    key: "min_cert_days_remaining",
    label: "Minimum certificate days remaining",
    description: "Optional minimum whole days remaining before a custom-domain TLS certificate expires. Leave unset to fail only expired or invalid certificates.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const MAX_SNAPSHOT_AGE_DAYS: Parameter = Parameter {
    key: "max_snapshot_age_days",
    label: "Maximum snapshot age",
    description: "The most whole days allowed since the newest completed production Netlify Database snapshot.",
    kind: Kind::Days,
    default: Some(Sourced {
        value: Fixed::Days(1),
        source: "Netlify Database backup and recovery documentation",
        version: "daily automatic scheduled backups",
    }),
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const MIN_SNAPSHOT_RETENTION_DAYS: Parameter = Parameter {
    key: "min_snapshot_retention_days",
    label: "Minimum snapshot retention",
    description: "Optional minimum whole days of scheduled database snapshot retention. Evaluates to insufficient evidence if the team's plan caps retention below this value.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Operator-approved non-secret environment variable keys per `out/IAN-395/tests-netlify.json`
/// (`nonSecretKeyAllowlist`). Keys are case-sensitive per Swagger v2.65.0
/// (`https://open-api.netlify.com/swagger.json`, `definitions.envVar.properties.key`).
pub const NON_SECRET_KEY_ALLOWLIST: Parameter = Parameter {
    key: "non_secret_key_allowlist",
    label: "Non-secret key allowlist",
    description: "Optional case-sensitive Netlify environment variable key names approved to remain non-secret (is_secret: false) even when matching a sensitive key pattern.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_env_var_key,
    name_hint: "Netlify environment variable key such as VITE_MAPS_API_KEY",
    ignore_case: false,
};

pub const OWNER_COUNT_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: OWNER_COUNT.id,
    parameters: &[OWNER_COUNT_RANGE],
};

pub const OWNER_ROSTER_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: OWNER_ROSTER_APPROVED.id,
    parameters: &[APPROVED_OWNER_EMAILS],
};

pub const LEAVERS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: LEAVERS_REMOVED.id,
    parameters: &[LEAVER_GRACE_DAYS],
};

pub const AUDIT_LOG_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: ACCOUNT_AUDIT_LOG_ACTIVE.id,
    parameters: &[MAX_SILENT_DAYS],
};

pub const SITE_HTTPS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: SITE_HTTPS_ENFORCED.id,
    parameters: &[EXCLUDED_SITE_IDS],
};

pub const TLS_CERT_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: SITE_TLS_CERTIFICATE_VALID.id,
    parameters: &[MIN_CERT_DAYS_REMAINING],
};

pub const ENV_MARKED_SECRET_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: ENV_SENSITIVE_VARS_MARKED_SECRET.id,
    parameters: &[NON_SECRET_KEY_ALLOWLIST],
};

pub const ENV_PRODUCTION_ISOLATED_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: ENV_PRODUCTION_SECRETS_ISOLATED.id,
    parameters: &[NON_SECRET_KEY_ALLOWLIST],
};

pub const DATABASE_BACKUPS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: DATABASE_BACKUPS_CURRENT.id,
    parameters: &[MAX_SNAPSHOT_AGE_DAYS, MIN_SNAPSHOT_RETENTION_DAYS],
};

/// All nine parameterized Netlify rules.
pub const PARAMETERS: [RuleParameters; 9] = [
    OWNER_COUNT_PARAMETERS,
    OWNER_ROSTER_PARAMETERS,
    LEAVERS_PARAMETERS,
    AUDIT_LOG_PARAMETERS,
    SITE_HTTPS_PARAMETERS,
    TLS_CERT_PARAMETERS,
    ENV_MARKED_SECRET_PARAMETERS,
    ENV_PRODUCTION_ISOLATED_PARAMETERS,
    DATABASE_BACKUPS_PARAMETERS,
];

/// Offline replay judges matching the nine parameterized rules.
pub const JUDGES: [Judge; 9] = [
    Judge {
        rule_id: OWNER_COUNT.id,
        rule_version: OWNER_COUNT.version,
        judge: judge_owner_count,
    },
    Judge {
        rule_id: OWNER_ROSTER_APPROVED.id,
        rule_version: OWNER_ROSTER_APPROVED.version,
        judge: judge_owner_roster,
    },
    Judge {
        rule_id: LEAVERS_REMOVED.id,
        rule_version: LEAVERS_REMOVED.version,
        judge: judge_leavers,
    },
    Judge {
        rule_id: ACCOUNT_AUDIT_LOG_ACTIVE.id,
        rule_version: ACCOUNT_AUDIT_LOG_ACTIVE.version,
        judge: judge_audit_log,
    },
    Judge {
        rule_id: SITE_HTTPS_ENFORCED.id,
        rule_version: SITE_HTTPS_ENFORCED.version,
        judge: judge_site_https,
    },
    Judge {
        rule_id: SITE_TLS_CERTIFICATE_VALID.id,
        rule_version: SITE_TLS_CERTIFICATE_VALID.version,
        judge: judge_tls_cert,
    },
    Judge {
        rule_id: ENV_SENSITIVE_VARS_MARKED_SECRET.id,
        rule_version: ENV_SENSITIVE_VARS_MARKED_SECRET.version,
        judge: judge_env_marked_secret,
    },
    Judge {
        rule_id: ENV_PRODUCTION_SECRETS_ISOLATED.id,
        rule_version: ENV_PRODUCTION_SECRETS_ISOLATED.version,
        judge: judge_env_production_isolated,
    },
    Judge {
        rule_id: DATABASE_BACKUPS_CURRENT.id,
        rule_version: DATABASE_BACKUPS_CURRENT.version,
        judge: judge_database_backups,
    },
];

// --- Domain & receipt types ---

/// Why a Netlify API read did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = NetlifySourceError)]
pub enum SourceError {
    /// HTTP 401: invalid, revoked, or expired token.
    Authentication,
    /// HTTP 403: token owner lacks the required role for this endpoint.
    PermissionDenied,
    /// Feature or endpoint is not included on the team's Netlify plan.
    OutOfLicence,
    /// HTTP 404 on a team or required resource.
    NotFound,
    /// HTTP 429 rate limit exhausted.
    RateLimited,
    /// A later page failed after earlier pages were read.
    PaginationGap,
    /// HTTP 5xx, timeout, or network failure.
    Unavailable,
    /// Unexpected or malformed response body or pagination link.
    InvalidResponse,
    /// A Netlify response exceeded the deployment's configured response size limit.
    ResponseTooLarge,
}

pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::Authentication | SourceError::PermissionDenied => {
            CoverageReason::MissingPermission
        }
        SourceError::OutOfLicence => CoverageReason::OutOfLicence,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::NotFound
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

/// Netlify plan classification across Credit-based and Legacy plan families.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = NetlifyPlanTier)]
pub enum PlanTier {
    Free,
    Personal,
    Pro,
    Enterprise,
    LegacyFree,
    LegacyStarter,
    LegacyPro,
    LegacyEnterprise,
    Unknown,
}

fn normalize_plan_label(raw: &str) -> String {
    raw.split(|ch: char| ch.is_ascii_whitespace() || ch == '-' || ch == '_')
        .filter(|part| !part.is_empty())
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join(" ")
}

fn classify_plan_label(raw: &str) -> PlanTier {
    match normalize_plan_label(raw).as_str() {
        "free" | "credit based free" | "free (credit based)" => PlanTier::Free,
        "personal" | "credit based personal" | "personal (credit based)" => PlanTier::Personal,
        "pro" | "credit based pro" | "pro (credit based)" => PlanTier::Pro,
        "enterprise"
        | "credit based enterprise"
        | "enterprise (credit based)"
        | "enterprise high performance"
        | "high performance enterprise" => PlanTier::Enterprise,
        "legacy free" | "free legacy" => PlanTier::LegacyFree,
        "starter" | "legacy starter" | "starter legacy" => PlanTier::LegacyStarter,
        "legacy pro" | "pro legacy" => PlanTier::LegacyPro,
        "legacy enterprise" | "enterprise legacy" | "business" | "legacy business"
        | "business legacy" => PlanTier::LegacyEnterprise,
        _ => PlanTier::Unknown,
    }
}

impl PlanTier {
    /// Classifies a Netlify account's plan from exact documented values of Swagger v2.65.0
    /// `accountMembership.{type, type_name}` (`https://open-api.netlify.com/swagger.json`) and
    /// live `type_slug` — never bare substrings (so `"Nonprofit"` never matches `Pro`) and never
    /// opaque `type_id` identifiers.
    ///
    /// Plan tiers follow Netlify's Credit-based (`Free`, `Personal`, `Pro`, `Enterprise`:
    /// `https://docs.netlify.com/manage/accounts-and-billing/billing/billing-for-credit-based-plans/credit-based-pricing-plans/`)
    /// and Legacy (`Free`, `Starter`, `Pro`, `Business`/`Enterprise`:
    /// `https://docs.netlify.com/manage/accounts-and-billing/billing/billing-for-legacy-plans/legacy-pricing-plans/`)
    /// documentation. Note: Swagger v2.65.0 exposes no separate credit-vs-legacy boolean on
    /// `accountMembership`, so pre-2025-09-04 Pro/Enterprise accounts that omit `"legacy"` from
    /// their plan label classify as `Pro`/`Enterprise` and rely on runtime HTTP 400/402/404
    /// handling on `/database/snapshots` to avoid failing on Legacy DB unavailability.
    pub fn classify(
        account_type: Option<&str>,
        type_name: Option<&str>,
        type_slug: Option<&str>,
    ) -> Self {
        let candidates: Vec<Self> = [type_name, type_slug, account_type]
            .into_iter()
            .flatten()
            .map(classify_plan_label)
            .filter(|tier| *tier != Self::Unknown)
            .collect();
        if let Some(&legacy) = candidates.iter().find(|tier| {
            matches!(
                tier,
                Self::LegacyFree | Self::LegacyStarter | Self::LegacyPro | Self::LegacyEnterprise
            )
        }) {
            return legacy;
        }
        candidates.first().copied().unwrap_or(Self::Unknown)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Free => "Free (Credit-based)",
            Self::Personal => "Personal (Credit-based)",
            Self::Pro => "Pro (Credit-based)",
            Self::Enterprise => "Enterprise (Credit-based)",
            Self::LegacyFree => "Legacy Free",
            Self::LegacyStarter => "Legacy Starter",
            Self::LegacyPro => "Legacy Pro",
            Self::LegacyEnterprise => "Legacy Enterprise",
            Self::Unknown => "Unknown plan",
        }
    }

    pub fn supports_multiple_owners(self) -> Option<bool> {
        match self {
            Self::Pro | Self::Enterprise | Self::LegacyPro | Self::LegacyEnterprise => Some(true),
            Self::Free | Self::Personal | Self::LegacyFree | Self::LegacyStarter => Some(false),
            Self::Unknown => None,
        }
    }

    pub fn supports_audit_log(self) -> Option<bool> {
        match self {
            Self::Pro | Self::Enterprise | Self::LegacyPro | Self::LegacyEnterprise => Some(true),
            Self::Free | Self::Personal | Self::LegacyFree | Self::LegacyStarter => Some(false),
            Self::Unknown => None,
        }
    }

    pub fn supports_shared_env_vars(self) -> Option<bool> {
        match self {
            Self::Pro | Self::Enterprise | Self::LegacyPro | Self::LegacyEnterprise => Some(true),
            Self::Free | Self::Personal | Self::LegacyFree | Self::LegacyStarter => Some(false),
            Self::Unknown => None,
        }
    }

    pub fn supports_smart_secret_detection(self) -> Option<bool> {
        match self {
            Self::Personal
            | Self::Pro
            | Self::Enterprise
            | Self::LegacyPro
            | Self::LegacyEnterprise => Some(true),
            Self::Free | Self::LegacyFree | Self::LegacyStarter => Some(false),
            Self::Unknown => None,
        }
    }

    pub fn supports_netlify_db(self) -> Option<bool> {
        match self {
            Self::Free | Self::Personal | Self::Pro | Self::Enterprise => Some(true),
            Self::LegacyFree | Self::LegacyStarter | Self::LegacyPro | Self::LegacyEnterprise => {
                Some(false)
            }
            Self::Unknown => None,
        }
    }

    pub fn db_snapshot_retention_days(self) -> Option<u16> {
        match self {
            Self::Free => Some(3),
            Self::Personal => Some(7),
            Self::Pro | Self::Enterprise => Some(30),
            Self::LegacyFree
            | Self::LegacyStarter
            | Self::LegacyPro
            | Self::LegacyEnterprise
            | Self::Unknown => None,
        }
    }
}

/// Outcome of one evaluated Netlify rule, matching the connector contract outcomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = NetlifyOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}

impl Outcome {
    pub fn from_contract(outcome: ContractOutcome) -> Self {
        match outcome {
            ContractOutcome::Passed => Self::Passed,
            ContractOutcome::Failed => Self::Failed,
            ContractOutcome::InsufficientEvidence => Self::InsufficientEvidence,
            ContractOutcome::NotApplicable => Self::NotApplicable,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::InsufficientEvidence => "insufficient_evidence",
            Self::NotApplicable => "not_applicable",
        }
    }
}

/// Summary of one check recorded by a Netlify run, stored in `netlify_runs.checks`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NetlifyCheckSummary)]
pub struct CheckSummary {
    pub rule_id: String,
    pub title: String,
    pub check_id: String,
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
}

/// Authenticated user identity returned by `GET /api/v1/user` (`getCurrentUser` in
/// `https://open-api.netlify.com/swagger.json`), used to verify Team Owner role for shared env vars.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NetlifyCurrentUser)]
pub struct CurrentUser {
    pub id: String,
    #[schema(required = true)]
    pub email: Option<String>,
}

/// Metadata of the connected Netlify team (`accountMembership`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NetlifyAccount)]
pub struct Account {
    pub id: String,
    pub slug: String,
    #[schema(required = true)]
    pub name: Option<String>,
    /// Swagger v2.65.0 `accountMembership.type` (`https://open-api.netlify.com/swagger.json`).
    #[serde(default)]
    #[schema(required = true)]
    pub account_type: Option<String>,
    #[schema(required = true)]
    pub type_name: Option<String>,
    #[schema(required = true)]
    pub type_slug: Option<String>,
    #[schema(required = true)]
    pub type_id: Option<String>,
    pub owner_ids: Vec<String>,
    pub roles_allowed: Vec<String>,
}

/// One Netlify team member. The role field is named `team_role` in Rust.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NetlifyMember)]
pub struct Member {
    pub id: String,
    #[schema(required = true)]
    pub full_name: Option<String>,
    #[schema(required = true)]
    pub email: Option<String>,
    #[schema(required = true)]
    pub team_role: Option<String>,
}

impl Member {
    fn is_owner(&self) -> bool {
        given(&self.team_role).is_some_and(|value| value.eq_ignore_ascii_case("owner"))
    }
}

/// One sampled audit event from `GET /api/v1/accounts/{account_id}/audit`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NetlifyAuditEvent)]
pub struct AuditEvent {
    pub id: String,
    #[schema(required = true)]
    pub action: Option<String>,
    #[schema(required = true)]
    pub log_type: Option<String>,
    #[schema(required = true)]
    pub actor_email: Option<String>,
    #[schema(required = true)]
    pub timestamp: Option<DateTime<Utc>>,
}

/// One Netlify site. Never stores legacy `build_settings.env` values—only key names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NetlifySite)]
pub struct Site {
    pub id: String,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub state: Option<String>,
    #[schema(required = true)]
    pub custom_domain: Option<String>,
    pub domain_aliases: Vec<String>,
    #[schema(required = true)]
    pub ssl: Option<bool>,
    #[schema(required = true)]
    pub force_ssl: Option<bool>,
    #[schema(required = true)]
    pub url: Option<String>,
    #[schema(required = true)]
    pub ssl_url: Option<String>,
    #[schema(required = true)]
    pub managed_dns: Option<bool>,
    /// Key names present in legacy `build_settings.env`; values are discarded during parsing.
    pub legacy_env_keys: Vec<String>,
}

impl Site {
    pub fn is_active(&self) -> bool {
        !given(&self.state).is_some_and(|state| state.eq_ignore_ascii_case("disabled"))
    }

    pub fn custom_domains(&self) -> Vec<String> {
        let mut domains = BTreeSet::new();
        if let Some(primary) = given(&self.custom_domain) {
            domains.insert(normalize_domain(primary));
        }
        for alias in &self.domain_aliases {
            let trimmed = alias.trim();
            if !trimmed.is_empty() {
                domains.insert(normalize_domain(trimmed));
            }
        }
        domains.into_iter().collect()
    }

    pub fn display_name(&self) -> &str {
        given(&self.name).unwrap_or(&self.id)
    }
}

/// TLS certificate metadata from `GET /api/v1/sites/{site_id}/ssl`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NetlifyCertificate)]
pub struct Certificate {
    #[schema(required = true)]
    pub state: Option<String>,
    pub domains: Vec<String>,
    #[schema(required = true)]
    pub created_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub updated_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Result of reading a site's custom-domain TLS certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[schema(as = NetlifyCertificateRead)]
pub enum CertificateRead {
    Present { certificate: Certificate },
    Missing,
    Error { error: SourceError },
}

/// One context entry of an environment variable. Never stores `value`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NetlifyEnvContext)]
pub struct EnvContext {
    pub context: String,
    #[schema(required = true)]
    pub context_parameter: Option<String>,
    #[schema(required = true)]
    pub value_id: Option<String>,
}

/// Metadata of one environment variable. Never stores `values[].value`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NetlifyEnvVar)]
pub struct EnvVar {
    pub key: String,
    pub is_secret: bool,
    pub scopes: Vec<String>,
    pub contexts: Vec<EnvContext>,
    #[schema(required = true)]
    pub updated_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub updated_by_email: Option<String>,
}

/// Boolean-flag summary of Netlify's `SECRETS_SCAN_*` configuration keys. Never holds arbitrary
/// environment variable values.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NetlifyScanOverrides)]
pub struct ScanOverrides {
    /// Contexts where `SECRETS_SCAN_ENABLED` was set to `"false"`.
    pub scan_disabled_contexts: Vec<String>,
    /// Contexts where `SECRETS_SCAN_SMART_DETECTION_ENABLED` was set to `"false"`.
    pub smart_detection_disabled_contexts: Vec<String>,
    /// Contexts where `SECRETS_SCAN_ENABLED` is marked `is_secret: true` with a redacted value.
    #[serde(default)]
    pub scan_redacted_contexts: Vec<String>,
    /// Contexts where `SECRETS_SCAN_SMART_DETECTION_ENABLED` is marked `is_secret: true` with a
    /// redacted value.
    #[serde(default)]
    pub smart_detection_redacted_contexts: Vec<String>,
    pub omit_keys_present: bool,
    pub omit_paths_present: bool,
    pub omit_values_present: bool,
}

/// Result of reading environment variable metadata for one site.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NetlifySiteEnvRead)]
pub struct SiteEnvRead {
    pub vars: Vec<EnvVar>,
    pub scan_overrides: ScanOverrides,
    #[schema(required = true)]
    pub error: Option<SourceError>,
}

/// Metadata of one Netlify Database snapshot. Never stores any connection string.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NetlifyDatabaseSnapshot)]
pub struct DatabaseSnapshot {
    pub id: String,
    #[schema(required = true)]
    pub source_branch_id: Option<String>,
    #[schema(required = true)]
    pub manual: Option<bool>,
    #[schema(required = true)]
    pub created_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub expires_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub timestamp: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub status: Option<String>,
    #[schema(required = true)]
    pub metadata_source: Option<String>,
    #[schema(required = true)]
    pub metadata_branch: Option<String>,
}

/// Result of reading Netlify Database snapshots for one site.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[schema(as = NetlifyDatabaseRead)]
pub enum DatabaseRead {
    Provisioned { snapshots: Vec<DatabaseSnapshot> },
    NotProvisioned,
    Error { error: SourceError },
}

/// Serializable snapshot of the workspace's shared HR people roster at collection time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NetlifyHrRoster)]
pub struct HrRosterInput {
    pub provider: Provider,
    pub roster: hr_roster::Roster,
}

/// Everything one Netlify run read, together with the resolved test settings at collection time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NetlifyInputs)]
pub struct Inputs {
    pub account_slug: String,
    pub observed_at: DateTime<Utc>,
    /// Resolved settings per parameterized rule ID.
    pub settings: BTreeMap<String, Vec<Setting>>,
    #[schema(required = true)]
    pub account: Option<Account>,
    #[schema(required = true)]
    pub account_error: Option<SourceError>,
    #[serde(default)]
    #[schema(required = true)]
    pub current_user: Option<CurrentUser>,
    #[serde(default)]
    #[schema(required = true)]
    pub current_user_error: Option<SourceError>,
    pub members: Vec<Member>,
    #[schema(required = true)]
    pub members_error: Option<SourceError>,
    #[schema(required = true)]
    pub hr_roster: Option<HrRosterInput>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hr_roster_conflicts: Vec<Provider>,
    pub audit_events: Vec<AuditEvent>,
    #[schema(required = true)]
    pub audit_error: Option<SourceError>,
    pub sites: Vec<Site>,
    #[schema(required = true)]
    pub sites_error: Option<SourceError>,
    pub site_certificates: BTreeMap<String, CertificateRead>,
    pub team_env: Vec<EnvVar>,
    pub team_scan_overrides: ScanOverrides,
    #[schema(required = true)]
    pub team_env_error: Option<SourceError>,
    pub site_env: BTreeMap<String, SiteEnvRead>,
    pub site_databases: BTreeMap<String, DatabaseRead>,
}

impl Inputs {
    pub fn plan_tier(&self) -> PlanTier {
        match &self.account {
            Some(account) => PlanTier::classify(
                account.account_type.as_deref(),
                account.type_name.as_deref(),
                account.type_slug.as_deref(),
            ),
            None => PlanTier::Unknown,
        }
    }

    /// Confirms whether the authorizing token holder from `GET /api/v1/user`
    /// (`https://open-api.netlify.com/swagger.json`) is a Team Owner on the target team via
    /// `account.owner_ids` or `members`. Required on plans supporting shared environment variables
    /// because `GET /api/v1/accounts/{account_id}/env` silently omits shared variables with HTTP
    /// 200 unless requested by a Team Owner
    /// (`https://docs.netlify.com/api-and-cli-guides/api-guides/get-started-with-api/#get-environment-variables`).
    pub fn is_confirmed_team_owner(&self) -> bool {
        let Some(user) = &self.current_user else {
            return false;
        };
        let user_id = user.id.trim();
        if user_id.is_empty() {
            return false;
        }
        if self
            .account
            .as_ref()
            .is_some_and(|account| account.owner_ids.iter().any(|id| id.trim() == user_id))
        {
            return true;
        }
        let user_email = given(&user.email).map(normalize_email);
        latest_by_id(&self.members, |m| &m.id)
            .into_iter()
            .any(|member| {
                member.is_owner()
                    && (member.id.trim() == user_id
                        || user_email.as_deref().is_some_and(|email| {
                            given(&member.email).map(normalize_email).as_deref() == Some(email)
                        }))
            })
    }

    pub fn target(&self) -> Target {
        let name = self
            .account
            .as_ref()
            .and_then(|account| given(&account.name))
            .unwrap_or(&self.account_slug)
            .to_owned();
        Target {
            id: self.account_slug.clone(),
            name,
        }
    }

    pub fn settings_for(&self, rule: &RuleParameters) -> Settings {
        if let Some(saved) = self.settings.get(rule.rule_id) {
            let resolved = Settings::new(saved.clone());
            if resolved.conforms(rule.parameters) {
                return resolved;
            }
        }
        Settings::defaults(rule.parameters)
    }
}

/// Stored offline-replayable record of one Netlify run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = NetlifyReceipt)]
pub struct Receipt {
    pub rule_versions: BTreeMap<String, String>,
    pub inputs: Inputs,
    pub outcomes: BTreeMap<String, Outcome>,
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        let rule_versions = ALL
            .iter()
            .map(|rule| (rule.id.to_owned(), rule.version.to_owned()))
            .collect();
        let outcomes = results("replay", &inputs, inputs.observed_at)
            .into_iter()
            .map(|result| {
                (
                    result.collection().rule.id.to_owned(),
                    Outcome::from_contract(result.outcome()),
                )
            })
            .collect();
        Self {
            rule_versions,
            inputs,
            outcomes,
        }
    }

    /// Replays all ten checks offline from the stored inputs and settings. Returns `None` if the
    /// receipt names an unknown rule or version.
    pub fn replay(&self) -> Option<BTreeMap<String, Outcome>> {
        if self.rule_versions.len() != ALL.len() {
            return None;
        }
        for rule in &ALL {
            if self.rule_versions.get(rule.id).map(String::as_str) != Some(rule.version) {
                return None;
            }
        }
        let outcomes = results("replay", &self.inputs, self.inputs.observed_at)
            .into_iter()
            .map(|result| {
                (
                    result.collection().rule.id.to_owned(),
                    Outcome::from_contract(result.outcome()),
                )
            })
            .collect();
        Some(outcomes)
    }
}

/// Evaluates every rule in [`ALL`] for one run and returns the ten contract [`CheckResult`]s. Those on
/// sites tell which disabled sites they passed over, named as their failures name them.
pub fn results(workspace: &str, inputs: &Inputs, started_at: DateTime<Utc>) -> Vec<CheckResult> {
    let started_at = started_at.min(inputs.observed_at);
    let on_sites = |result: CheckResult| {
        let disabled = inputs.sites.iter().filter(|site| !site.is_active());
        result.passing_over(disabled.map(|site| format!("site/{}", site.id)).collect())
    };
    vec![
        evaluate_owner_count(workspace, inputs, started_at),
        evaluate_owner_roster(workspace, inputs, started_at),
        evaluate_leavers(workspace, inputs, started_at),
        evaluate_audit_log(inputs, started_at),
        on_sites(evaluate_site_https(workspace, inputs, started_at)),
        on_sites(evaluate_tls_certs(workspace, inputs, started_at)),
        on_sites(evaluate_env_marked_secret(workspace, inputs, started_at)),
        on_sites(evaluate_env_production_isolated(
            workspace, inputs, started_at,
        )),
        on_sites(evaluate_secrets_scanning(workspace, inputs, started_at)),
        on_sites(evaluate_database_backups(workspace, inputs, started_at)),
    ]
}

/// Whether each permission label succeeded during the run. `None` when not tested (for example
/// plan-gated, token refused before reading, or no sites requiring that endpoint).
pub fn granted(inputs: &Inputs) -> [(&'static str, Option<bool>); 7] {
    let endpoint_state = |read_any: bool, error: Option<SourceError>| match error {
        None => Some(true),
        Some(SourceError::PermissionDenied) => Some(false),
        Some(SourceError::OutOfLicence) => None,
        Some(_) => read_any.then_some(true),
    };
    let tls_state = if inputs.site_certificates.is_empty() {
        None
    } else if inputs.site_certificates.values().any(|read| {
        matches!(
            read,
            CertificateRead::Error {
                error: SourceError::PermissionDenied
            }
        )
    }) {
        Some(false)
    } else if inputs.site_certificates.values().any(|read| {
        matches!(
            read,
            CertificateRead::Present { .. } | CertificateRead::Missing
        )
    }) {
        Some(true)
    } else {
        None
    };
    let shared_supported = inputs.plan_tier().supports_shared_env_vars() != Some(false);
    let env_auth_failed = inputs.team_env_error == Some(SourceError::Authentication)
        || inputs.current_user_error == Some(SourceError::Authentication)
        || inputs
            .site_env
            .values()
            .any(|read| read.error == Some(SourceError::Authentication));
    let shared_owner_unconfirmed =
        shared_supported && !env_auth_failed && !inputs.is_confirmed_team_owner();
    let env_denied = inputs.team_env_error == Some(SourceError::PermissionDenied)
        || shared_owner_unconfirmed
        || inputs
            .site_env
            .values()
            .any(|read| read.error == Some(SourceError::PermissionDenied));
    let env_ok =
        (inputs.team_env_error.is_none() && shared_supported && inputs.is_confirmed_team_owner())
            || (!shared_supported && inputs.site_env.values().any(|read| read.error.is_none()));
    let env_state = if env_denied {
        Some(false)
    } else if env_ok {
        Some(true)
    } else {
        None
    };
    let db_state = if inputs.site_databases.is_empty() {
        None
    } else if inputs.site_databases.values().any(|read| {
        matches!(
            read,
            DatabaseRead::Error {
                error: SourceError::PermissionDenied
            }
        )
    }) {
        Some(false)
    } else if inputs.site_databases.values().any(|read| {
        matches!(
            read,
            DatabaseRead::Provisioned { .. } | DatabaseRead::NotProvisioned
        )
    }) {
        Some(true)
    } else {
        None
    };
    let audit_state = if inputs.plan_tier().supports_audit_log() == Some(false) {
        None
    } else {
        endpoint_state(!inputs.audit_events.is_empty(), inputs.audit_error)
    };
    [
        (
            PERM_ACCOUNT_READ,
            endpoint_state(inputs.account.is_some(), inputs.account_error),
        ),
        (
            PERM_MEMBERS_READ,
            endpoint_state(!inputs.members.is_empty(), inputs.members_error),
        ),
        (PERM_AUDIT_READ, audit_state),
        (
            PERM_SITES_READ,
            endpoint_state(!inputs.sites.is_empty(), inputs.sites_error),
        ),
        (PERM_TLS_READ, tls_state),
        (PERM_ENV_READ, env_state),
        (PERM_DB_SNAPSHOTS_READ, db_state),
    ]
}

// --- Shared helpers ---

fn given(value: &Option<String>) -> Option<&str> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn normalize_email(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

fn normalize_domain(value: &str) -> String {
    value.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub(crate) fn is_netlify_documented_public_prefix(key: &str) -> bool {
    let trimmed = key.trim();
    NETLIFY_PUBLIC_KEY_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
}

pub(crate) fn is_sensitive_key(key: &str) -> bool {
    let trimmed = key.trim();
    if is_netlify_documented_public_prefix(trimmed) {
        return false;
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("SECRETS_SCAN_") {
        return false;
    }
    SENSITIVE_KEY_PATTERNS
        .iter()
        .any(|pattern| upper.contains(pattern))
}

/// Checks whether `domain` is covered by at least one certificate domain (exact match or RFC 6125
/// single-label wildcard `*.example.com`).
pub(crate) fn domain_covered(domain: &str, cert_domains: &[String]) -> bool {
    let target = normalize_domain(domain);
    if target.is_empty() {
        return false;
    }
    for entry in cert_domains {
        let candidate = normalize_domain(entry);
        if candidate == target {
            return true;
        }
        if let Some(suffix) = candidate.strip_prefix("*.") {
            let dot_suffix = format!(".{suffix}");
            if let Some(label) = target.strip_suffix(&dot_suffix)
                && !label.is_empty()
                && !label.contains('.')
            {
                return true;
            }
        }
    }
    false
}

fn collection(
    rule: RuleIdentity,
    inputs: &Inputs,
    started_at: DateTime<Utc>,
    requested_scope: &[&str],
    coverage: Coverage,
) -> Collection {
    Collection {
        rule,
        target: inputs.target(),
        run: CollectionRun {
            requested_scope: requested_scope.iter().map(|s| (*s).to_owned()).collect(),
            window_from: None,
            as_of: inputs.observed_at,
            collector_version: COLLECTOR_VERSION,
            started_at,
            finished_at: inputs.observed_at,
        },
        coverage,
    }
}

fn obs(
    key: impl Into<String>,
    label: impl Into<String>,
    detail: impl Into<String>,
    source: impl Into<String>,
    observed_at: DateTime<Utc>,
) -> Observation {
    Observation {
        key: key.into(),
        label: label.into(),
        detail: detail.into(),
        source: source.into(),
        observed_at,
    }
}

fn error_observation(
    key: &str,
    permission: &str,
    endpoint: &str,
    error: SourceError,
    observed_at: DateTime<Utc>,
) -> Observation {
    let (label, detail) = match error {
        SourceError::Authentication => (
            "Token refused",
            format!("Netlify refused the API token with HTTP 401 when reading {endpoint}."),
        ),
        SourceError::PermissionDenied => (
            "Missing permission",
            format!(
                "Netlify returned HTTP 403 when reading {endpoint}. Required permission: {permission}."
            ),
        ),
        SourceError::OutOfLicence => (
            "Not included in plan",
            format!(
                "Netlify reported that {endpoint} is not available on this team's plan (out of licence)."
            ),
        ),
        SourceError::NotFound => (
            "Resource not found",
            format!("Netlify returned HTTP 404 when reading {endpoint}."),
        ),
        SourceError::RateLimited => (
            "Rate limited",
            format!("Netlify rate-limited requests to {endpoint} (HTTP 429)."),
        ),
        SourceError::PaginationGap => (
            "Incomplete listing",
            format!("Pagination stopped before the last page when reading {endpoint}."),
        ),
        SourceError::Unavailable => (
            "Source unavailable",
            format!("Netlify could not be reached or returned an error for {endpoint}."),
        ),
        SourceError::InvalidResponse => (
            "Unexpected response",
            format!("Netlify returned an unexpected payload or pagination link for {endpoint}."),
        ),
        SourceError::ResponseTooLarge => (
            "Response exceeded size limit",
            format!(
                "Reading {endpoint} stopped because {}.",
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
            ),
        ),
    };
    obs(
        key,
        label,
        detail,
        format!("{SOURCE}, {endpoint}"),
        observed_at,
    )
}

fn bool_text(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "true",
        Some(false) => "false",
        None => "omitted",
    }
}

fn error_text(error: SourceError) -> &'static str {
    match error {
        SourceError::Authentication => "HTTP 401 token refused",
        SourceError::PermissionDenied => "HTTP 403 permission denied",
        SourceError::OutOfLicence => "not included in plan (out of licence)",
        SourceError::NotFound => "HTTP 404 not found",
        SourceError::RateLimited => "HTTP 429 rate limited",
        SourceError::PaginationGap => "incomplete pagination",
        SourceError::Unavailable => "source unavailable",
        SourceError::InvalidResponse => "unexpected response",
        SourceError::ResponseTooLarge => {
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        }
    }
}

fn day(value: NaiveDate) -> String {
    value.format("%-d %b %Y").to_string()
}

// Only provider IDs already in the evidence may reach the resource picker. A team
// finding (None) or a malformed ID invalidates the entire list.
fn name_failures<'a>(
    workspace: &str,
    result: CheckResult,
    judged_all: bool,
    kind: &str,
    failures: impl Iterator<Item = Option<(&'a str, Option<&'a str>)>>,
) -> CheckResult {
    if !judged_all
        || result.collection().coverage.state() != CoverageState::Complete
        || result.outcome() != ContractOutcome::Failed
    {
        return result;
    }
    let resources = failures
        .map(|failure| {
            let (id, name) = failure?;
            if id.is_empty()
                || id.len() + kind.len() + 1 > 256
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return None;
            }
            Some(FailingResource::named_or_id(
                format!("{kind}/{id}"),
                name,
                id,
            ))
        })
        .collect();
    portable::without_unfit_resources(workspace, result.with_failing_resources(resources))
}

fn fit_observations(
    workspace: &str,
    total: usize,
    build: impl Fn(usize) -> CheckResult,
) -> CheckResult {
    let whole = build(total);
    if total == 0 || portable::fits(workspace, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0, total);
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(workspace, &build(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    build(fitting)
}

// --- Rule 1: netlify-owner-count ---

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OwnerCountJudged {
    readable: bool,
    members_complete: bool,
    owner_count: u32,
    owner_ids_mismatch: bool,
    single_owner_plan: bool,
}

fn judge_owner_count(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(OWNER_COUNT_PARAMETERS.parameters) {
        return None;
    }
    let inputs: OwnerCountJudged = serde_json::from_value(judged.judged.clone()).ok()?;
    if !inputs.readable {
        return Some(ContractOutcome::InsufficientEvidence);
    }
    let Some((min, max)) = judged.settings.range(OWNER_COUNT_RANGE.key) else {
        return Some(ContractOutcome::InsufficientEvidence);
    };
    if inputs.owner_count > u32::from(max) {
        return Some(ContractOutcome::Failed);
    }
    if !inputs.members_complete {
        return Some(ContractOutcome::InsufficientEvidence);
    }
    if inputs.owner_count < u32::from(min) {
        return Some(if inputs.single_owner_plan && min > 1 {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Failed
        });
    }
    if inputs.owner_ids_mismatch {
        return Some(ContractOutcome::InsufficientEvidence);
    }
    Some(ContractOutcome::Passed)
}

fn evaluate_owner_count(
    workspace: &str,
    inputs: &Inputs,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let settings = inputs.settings_for(&OWNER_COUNT_PARAMETERS);
    let observed_at = inputs.observed_at;
    let mut coverage = Coverage::complete();
    let mut facts = Vec::new();
    if let Some(err) = inputs.account_error {
        coverage = coverage.and(inputs.account.is_some(), coverage_reason(err));
        facts.push(error_observation(
            "error-account",
            PERM_ACCOUNT_READ,
            "GET /api/v1/accounts",
            err,
            observed_at,
        ));
    }
    if let Some(err) = inputs.members_error {
        coverage = coverage.and(!inputs.members.is_empty(), coverage_reason(err));
        facts.push(error_observation(
            "error-members",
            PERM_MEMBERS_READ,
            &format!("GET /api/v1/{}/members", inputs.account_slug),
            err,
            observed_at,
        ));
    }
    let members = latest_by_id(&inputs.members, |m| &m.id);
    if inputs.members_error.is_none() && members.is_empty() {
        coverage = coverage.and(false, CoverageReason::NotStated);
        facts.push(obs(
            "empty-members",
            "Empty member list",
            format!(
                "Netlify returned no members for team {}, so the Owner count cannot be verified.",
                inputs.account_slug
            ),
            SOURCE,
            observed_at,
        ));
    }
    let owners: Vec<&Member> = members.iter().copied().filter(|m| m.is_owner()).collect();
    let owner_count = u32::try_from(owners.len()).unwrap_or(u32::MAX);
    let members_complete = inputs.members_error.is_none() && !members.is_empty();
    let readable = inputs.account_error.is_none() && (!members.is_empty());
    let single_owner_plan = inputs.plan_tier().supports_multiple_owners() == Some(false);
    let owner_ids_mismatch = if members_complete
        && let Some(account) = &inputs.account
        && !account.owner_ids.is_empty()
    {
        let declared: BTreeSet<&str> = account.owner_ids.iter().map(String::as_str).collect();
        let observed: BTreeSet<&str> = owners.iter().map(|m| m.id.as_str()).collect();
        declared != observed
    } else {
        false
    };
    let judged = OwnerCountJudged {
        readable,
        members_complete,
        owner_count,
        owner_ids_mismatch,
        single_owner_plan,
    };
    let range = settings.range(OWNER_COUNT_RANGE.key);
    let evaluated = if !readable {
        ContractOutcome::InsufficientEvidence
    } else if let Some((min, max)) = range {
        if owner_count > u32::from(max) {
            ContractOutcome::Failed
        } else if !members_complete {
            ContractOutcome::InsufficientEvidence
        } else if owner_count < u32::from(min) {
            if single_owner_plan && min > 1 {
                coverage = coverage.and(true, CoverageReason::OutOfLicence);
                facts.push(obs(
                    "plan-owner-ceiling",
                    "Plan restricts team to one Owner",
                    format!(
                        "Team {} is on {}, which allows at most 1 Team Owner; configured minimum {} requires Pro or Enterprise.",
                        inputs.account_slug,
                        inputs.plan_tier().label(),
                        min
                    ),
                    SOURCE,
                    observed_at,
                ));
                ContractOutcome::InsufficientEvidence
            } else {
                ContractOutcome::Failed
            }
        } else if owner_ids_mismatch {
            facts.push(obs(
                "owner-ids-mismatch",
                "Owner list mismatch",
                "The member records holding role Owner do not match account.owner_ids.",
                SOURCE,
                observed_at,
            ));
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        }
    } else {
        let observed_any = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed_any, CoverageReason::SettingNotSet);
        facts.push(obs(
            "parameter-unset",
            "Setting not configured",
            format!(
                "{} is not set on this test's Settings page, so the Owner count cannot be judged.",
                OWNER_COUNT_RANGE.label
            ),
            "Open Compliance test settings",
            observed_at,
        ));
        ContractOutcome::InsufficientEvidence
    };
    facts.push(obs(
        "summary",
        "Team Owners",
        format!(
            "Observed {owner_count} Owner(s) out of {} member(s) on team {} ({}).",
            members.len(),
            inputs.account_slug,
            inputs.plan_tier().label(),
        ),
        SOURCE,
        observed_at,
    ));
    let judged_value = serde_json::to_value(&judged).unwrap_or_default();
    let description = format!(
        "Netlify team Owner count ({owner_count}) for team {}.",
        inputs.account_slug
    );
    fit_observations(workspace, owners.len(), |kept| {
        let mut observations = facts.clone();
        for owner in &owners[..kept] {
            observations.push(obs(
                format!("owner-{}", owner.id),
                "Team Owner",
                format!(
                    "{} ({}) holds the Owner role.",
                    given(&owner.full_name).unwrap_or("Unnamed member"),
                    given(&owner.email).unwrap_or("no email"),
                ),
                format!("{SOURCE}, member {}", owner.id),
                observed_at,
            ));
        }
        if kept < owners.len() {
            observations.push(obs(
                "unlisted-owners",
                "Not listed",
                format!(
                    "{} more Owners are counted in the summary and omitted to fit one export.",
                    owners.len() - kept
                ),
                SOURCE,
                observed_at,
            ));
        }
        CheckResult::new(
            collection(
                OWNER_COUNT,
                inputs,
                started_at,
                &["accounts", "members"],
                coverage.clone(),
            ),
            evaluated,
            observations,
            description.clone(),
        )
        .with_blocking_settings([OWNER_COUNT_RANGE.key])
        .with_judged(judged_value.clone())
        .with_settings(settings.clone())
    })
}

// --- Rule 2: netlify-owner-roster-approved ---

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OwnerRosterJudged {
    readable: bool,
    members_complete: bool,
    owner_emails: Vec<String>,
    owner_missing_email: bool,
    unlisted_owner_ids: bool,
}

fn judge_owner_roster(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(OWNER_ROSTER_PARAMETERS.parameters) {
        return None;
    }
    let inputs: OwnerRosterJudged = serde_json::from_value(judged.judged.clone()).ok()?;
    if !inputs.readable {
        return Some(ContractOutcome::InsufficientEvidence);
    }
    let Some(approved) = judged.settings.names(APPROVED_OWNER_EMAILS.key) else {
        return Some(ContractOutcome::InsufficientEvidence);
    };
    let approved_set: BTreeSet<&str> = approved.iter().map(String::as_str).collect();
    if inputs.owner_missing_email
        || inputs
            .owner_emails
            .iter()
            .any(|email| !approved_set.contains(email.as_str()))
    {
        return Some(ContractOutcome::Failed);
    }
    if !inputs.members_complete {
        return Some(ContractOutcome::InsufficientEvidence);
    }
    if inputs.unlisted_owner_ids {
        return Some(ContractOutcome::Failed);
    }
    Some(ContractOutcome::Passed)
}

fn evaluate_owner_roster(
    workspace: &str,
    inputs: &Inputs,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let settings = inputs.settings_for(&OWNER_ROSTER_PARAMETERS);
    let observed_at = inputs.observed_at;
    let mut coverage = Coverage::complete();
    let mut facts = Vec::new();
    if let Some(err) = inputs.account_error {
        coverage = coverage.and(inputs.account.is_some(), coverage_reason(err));
        facts.push(error_observation(
            "error-account",
            PERM_ACCOUNT_READ,
            "GET /api/v1/accounts",
            err,
            observed_at,
        ));
    }
    if let Some(err) = inputs.members_error {
        coverage = coverage.and(!inputs.members.is_empty(), coverage_reason(err));
        facts.push(error_observation(
            "error-members",
            PERM_MEMBERS_READ,
            &format!("GET /api/v1/{}/members", inputs.account_slug),
            err,
            observed_at,
        ));
    }
    let members = latest_by_id(&inputs.members, |m| &m.id);
    if inputs.members_error.is_none() && members.is_empty() {
        coverage = coverage.and(false, CoverageReason::NotStated);
        facts.push(obs(
            "empty-members",
            "Empty member list",
            format!(
                "Netlify returned no members for team {}, so the Owner roster cannot be verified.",
                inputs.account_slug
            ),
            SOURCE,
            observed_at,
        ));
    }
    let member_by_id: BTreeMap<&str, &Member> = members
        .iter()
        .copied()
        .map(|m| (m.id.as_str(), m))
        .collect();
    let mut owner_members: Vec<&Member> =
        members.iter().copied().filter(|m| m.is_owner()).collect();
    let mut unlisted_owner_ids = Vec::new();
    if let Some(account) = &inputs.account {
        for owner_id in &account.owner_ids {
            if let Some(&member) = member_by_id.get(owner_id.as_str()) {
                if !owner_members
                    .iter()
                    .any(|existing| existing.id == member.id)
                {
                    owner_members.push(member);
                }
            } else {
                unlisted_owner_ids.push(owner_id.clone());
            }
        }
    }
    owner_members.sort_by(|a, b| (&a.email, &a.id).cmp(&(&b.email, &b.id)));
    let mut owner_emails_set = BTreeSet::new();
    let mut owner_missing_email = false;
    for owner in &owner_members {
        if let Some(email) = given(&owner.email) {
            owner_emails_set.insert(normalize_email(email));
        } else {
            owner_missing_email = true;
        }
    }
    let members_complete = inputs.members_error.is_none() && !members.is_empty();
    let readable = inputs.account_error.is_none() && !members.is_empty();
    let judged = OwnerRosterJudged {
        readable,
        members_complete,
        owner_emails: owner_emails_set.into_iter().collect(),
        owner_missing_email,
        unlisted_owner_ids: members_complete && !unlisted_owner_ids.is_empty(),
    };
    let approved = settings.names(APPROVED_OWNER_EMAILS.key);
    let approved_set: BTreeSet<&str> = approved
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();
    let evaluated = if !readable {
        ContractOutcome::InsufficientEvidence
    } else if approved.is_none() {
        let observed_any = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed_any, CoverageReason::SettingNotSet);
        facts.push(obs(
            "parameter-unset",
            "Setting not configured",
            format!(
                "{} is not set on this test's Settings page, so the Owner roster cannot be judged.",
                APPROVED_OWNER_EMAILS.label
            ),
            "Open Compliance test settings",
            observed_at,
        ));
        ContractOutcome::InsufficientEvidence
    } else if judged.owner_missing_email
        || judged
            .owner_emails
            .iter()
            .any(|email| !approved_set.contains(email.as_str()))
    {
        ContractOutcome::Failed
    } else if !members_complete {
        ContractOutcome::InsufficientEvidence
    } else if judged.unlisted_owner_ids {
        ContractOutcome::Failed
    } else {
        ContractOutcome::Passed
    };
    let mut unapproved = Vec::new();
    if approved.is_some() {
        for owner in &owner_members {
            let ok = given(&owner.email)
                .map(normalize_email)
                .is_some_and(|e| approved_set.contains(e.as_str()));
            if !ok {
                unapproved.push((owner.id.as_str(), given(&owner.email)));
            }
        }
    }
    facts.push(obs(
        "summary",
        "Owner roster review",
        format!(
            "Observed {} Owner(s) across {} team member(s) on team {}; {} unapproved Owner(s) and {} unlisted owner ID(s).",
            owner_members.len(),
            members.len(),
            inputs.account_slug,
            unapproved.len(),
            if members_complete {
                unlisted_owner_ids.len()
            } else {
                0
            },
        ),
        SOURCE,
        observed_at,
    ));
    if members_complete && !unlisted_owner_ids.is_empty() {
        facts.push(obs(
            "unlisted-owner-ids",
            "Unlisted account owner IDs",
            format!(
                "account.owner_ids contains ID(s) absent from the member list: {}.",
                unlisted_owner_ids.join(", ")
            ),
            SOURCE,
            observed_at,
        ));
    }
    // Sort unapproved owners first so any truncation still keeps every failing Owner.
    owner_members.sort_by_key(|owner| {
        let is_approved = approved.is_some()
            && given(&owner.email)
                .map(normalize_email)
                .is_some_and(|e| approved_set.contains(e.as_str()));
        (is_approved, owner.email.clone(), owner.id.clone())
    });
    let judged_value = serde_json::to_value(&judged).unwrap_or_default();
    let description = format!(
        "Approved Netlify Owner roster check for team {}.",
        inputs.account_slug
    );
    let result = fit_observations(workspace, owner_members.len(), |kept| {
        let mut observations = facts.clone();
        for owner in &owner_members[..kept] {
            let email = given(&owner.email).unwrap_or("no email");
            let status = if approved.is_none() {
                "Not judged (approved list not set)."
            } else if given(&owner.email)
                .map(normalize_email)
                .is_some_and(|e| approved_set.contains(e.as_str()))
            {
                "Approved Owner."
            } else {
                "Unapproved Owner."
            };
            observations.push(obs(
                format!("owner-{}", owner.id),
                if status == "Unapproved Owner." {
                    "Unapproved Owner"
                } else {
                    "Team Owner"
                },
                format!(
                    "{} ({email}). {status}",
                    given(&owner.full_name).unwrap_or("Unnamed member"),
                ),
                format!("{SOURCE}, member {}", owner.id),
                observed_at,
            ));
        }
        if kept < owner_members.len() {
            observations.push(obs(
                "unlisted-owners",
                "Not listed",
                format!(
                    "{} more Owners are counted in the summary and omitted to fit one export.",
                    owner_members.len() - kept
                ),
                SOURCE,
                observed_at,
            ));
        }
        CheckResult::new(
            collection(
                OWNER_ROSTER_APPROVED,
                inputs,
                started_at,
                &["accounts", "members"],
                coverage.clone(),
            ),
            evaluated,
            observations,
            description.clone(),
        )
        .with_blocking_settings([APPROVED_OWNER_EMAILS.key])
        .with_judged(judged_value.clone())
        .with_settings(settings.clone())
    });
    name_failures(
        workspace,
        result,
        members_complete,
        "member",
        unapproved
            .into_iter()
            .chain(unlisted_owner_ids.iter().map(|id| (id.as_str(), None)))
            .map(Some),
    )
}

// --- Rule 3: netlify-leavers-removed ---

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LeaverStanding {
    NoAccount,
    ActiveAfterGrace,
    NotDue,
    GraceNotSet,
    NoEndDate,
    NoWorkEmail,
    Ambiguous,
    /// No email-bearing Netlify member matched, but one or more Netlify team members lacked a
    /// non-empty email so removal cannot be confirmed.
    MissingMemberEmail,
}

impl LeaverStanding {
    fn passes(self) -> bool {
        self == Self::NoAccount
    }

    fn undecided(self) -> bool {
        matches!(
            self,
            Self::GraceNotSet
                | Self::NoEndDate
                | Self::NoWorkEmail
                | Self::Ambiguous
                | Self::MissingMemberEmail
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

fn leaver_due(end: NaiveDate, grace: u32, today: NaiveDate) -> bool {
    end.checked_add_days(Days::new(u64::from(grace)))
        .is_some_and(|last| last < today)
}

fn leaver_still_active(
    end: Option<NaiveDate>,
    grace: Option<u32>,
    today: NaiveDate,
) -> LeaverStanding {
    match (end, grace) {
        (None, _) => LeaverStanding::NoEndDate,
        (Some(end), Some(days)) if leaver_due(end, days, today) => LeaverStanding::ActiveAfterGrace,
        (Some(_), Some(_)) => LeaverStanding::NotDue,
        (Some(end), None) if !leaver_due(end, 0, today) => LeaverStanding::NotDue,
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
struct LeaverJudged {
    readable: bool,
    passed: usize,
    undecided: usize,
    still_active: BTreeMap<NaiveDate, usize>,
}

impl LeaverJudged {
    fn consistent(&self) -> bool {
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
        let passed = (self.passed > 0).then_some(LeaverStanding::NoAccount);
        let undecided = (self.undecided > 0).then_some(LeaverStanding::NoEndDate);
        leaver_verdict(
            passed.into_iter().chain(undecided).chain(
                self.still_active
                    .keys()
                    .map(|&end| leaver_still_active(Some(end), grace, today)),
            ),
        )
    }
}

fn judge_leavers(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(LEAVERS_PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<LeaverJudged>(judged.judged.clone())
        .ok()
        .filter(LeaverJudged::consistent)?;
    let grace = judged.settings.days(LEAVER_GRACE_DAYS.key).map(u32::from);
    Some(inputs.outcome(grace, judged.finished_at.date_naive()))
}

fn evaluate_leavers(workspace: &str, inputs: &Inputs, started_at: DateTime<Utc>) -> CheckResult {
    let settings = inputs.settings_for(&LEAVERS_PARAMETERS);
    let observed_at = inputs.observed_at;
    let not_judged = |coverage: Coverage, mut facts: Vec<Observation>, description: String| {
        if let Some(hr) = &inputs.hr_roster {
            let source = hr.roster.source_label(hr.provider);
            let leavers = hr
                .roster
                .people
                .iter()
                .filter(|p| p.status == Status::Leaver)
                .count();
            let detail = if hr.roster.complete {
                if hr.roster.conflicts.is_empty() {
                    format!(
                        "Read from {source} on {}: {} people, {leavers} recorded as having left.",
                        format_when(Some(hr.roster.as_of), "unknown"),
                        hr.roster.people.len(),
                    )
                } else {
                    let conflicts = hr.roster.conflicts.len();
                    format!(
                        "Read from {source} on {}: {} people, {leavers} recorded as having left, and {conflicts} conflicting HR {}.",
                        format_when(Some(hr.roster.as_of), "unknown"),
                        hr.roster.people.len(),
                        if conflicts == 1 { "record" } else { "records" },
                    )
                }
            } else {
                format!(
                    "Read from {source} on {}, {}.",
                    format_when(Some(hr.roster.as_of), "unknown"),
                    hr.roster.shortfall(hr.provider)
                )
            };
            facts.push(obs(
                "roster",
                "People roster",
                detail,
                format!("{source} people roster"),
                observed_at,
            ));
        }
        CheckResult::new(
            collection(
                LEAVERS_REMOVED,
                inputs,
                started_at,
                &["accounts", "members", "hr_roster"],
                coverage,
            ),
            ContractOutcome::InsufficientEvidence,
            facts,
            description,
        )
        .with_judged(serde_json::to_value(LeaverJudged::default()).unwrap_or_default())
        .with_settings(settings.clone())
    };

    if inputs.account_error.is_some() || inputs.members_error.is_some() {
        let mut coverage = Coverage::complete();
        let mut facts = Vec::new();
        if let Some(account_err) = inputs.account_error {
            coverage = coverage.and(inputs.account.is_some(), coverage_reason(account_err));
            facts.push(error_observation(
                "error-account",
                PERM_ACCOUNT_READ,
                "GET /api/v1/accounts",
                account_err,
                observed_at,
            ));
        }
        if let Some(members_err) = inputs.members_error {
            coverage = coverage.and(!inputs.members.is_empty(), coverage_reason(members_err));
            facts.push(error_observation(
                "error-members",
                PERM_MEMBERS_READ,
                &format!("GET /api/v1/{}/members", inputs.account_slug),
                members_err,
                observed_at,
            ));
        }
        return not_judged(
            coverage,
            facts,
            format!(
                "Leaver removal could not be judged for Netlify team {}.",
                inputs.account_slug
            ),
        );
    }

    if !inputs.hr_roster_conflicts.is_empty() {
        let detail = hr_roster::multiple_sources_detail(&inputs.hr_roster_conflicts);
        return not_judged(
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            vec![obs(
                "evidence-gap-roster",
                "Evidence gap",
                detail.clone(),
                "Open Compliance people roster",
                observed_at,
            )],
            format!(
                "Leaver removal could not be judged for Netlify team {}: {detail}",
                inputs.account_slug
            ),
        );
    }

    let Some(hr) = inputs.hr_roster.as_ref().filter(|hr| hr.roster.complete) else {
        let detail = match &inputs.hr_roster {
            None => "This workspace has no people list. Choose a source of people under People, Source, and run this check again.".to_owned(),
            Some(recorded) if !recorded.roster.sources.is_empty() => {
                hr_roster::incomplete_roster_detail(&hr_roster::Recorded {
                    provider: recorded.provider,
                    roster: recorded.roster.clone(),
                })
            }
            Some(recorded) => format!(
                "The latest people roster from {} on {} was not read in full, so it lists nobody. Run {} again once it reads the complete roster.",
                hr_roster::source_name(recorded.provider),
                format_when(Some(recorded.roster.as_of), "unknown"),
                hr_roster::source_name(recorded.provider),
            ),
        };
        return not_judged(
            Coverage::interrupted(
                false,
                crate::connector_contract::leavers::roster_gap_reason(inputs.hr_roster.is_some()),
            ),
            vec![obs(
                "evidence-gap-roster",
                "Evidence gap",
                detail,
                "Open Compliance people roster",
                observed_at,
            )],
            format!(
                "Leaver removal could not be judged for Netlify team {}: no complete HR roster is available.",
                inputs.account_slug
            ),
        );
    };

    let members = latest_by_id(&inputs.members, |m| &m.id);
    if members.is_empty() {
        return not_judged(
            Coverage::interrupted(false, CoverageReason::NotStated),
            vec![obs(
                "evidence-gap-members",
                "Evidence gap",
                format!(
                    "Netlify team {} returned no members, so departed personnel cannot be verified.",
                    inputs.account_slug
                ),
                SOURCE,
                observed_at,
            )],
            format!(
                "Leaver removal could not be judged for Netlify team {}: member list was empty.",
                inputs.account_slug
            ),
        );
    }

    let source = hr.roster.source_label(hr.provider);
    let grace = settings.days(LEAVER_GRACE_DAYS.key).map(u32::from);
    let today = observed_at.date_naive();

    // Swagger v2.65.0 (`https://open-api.netlify.com/swagger.json`, `definitions.member`) does not
    // require `email`, and exposes no suspended-member state: every returned member holds active
    // access. Track email-less members so unmatched leavers never pass on incomplete identity data,
    // and treat multiple Netlify members matching one HR leaver's email as unremoved access.
    let mut by_email: BTreeMap<String, Vec<&Member>> = BTreeMap::new();
    let mut emailless_members: Vec<&Member> = Vec::new();
    for &member in &members {
        if let Some(email) = given(&member.email) {
            by_email
                .entry(normalize_email(email))
                .or_default()
                .push(member);
        } else {
            emailless_members.push(member);
        }
    }
    // Count how many distinct HR roster people share each work email; reserve `Ambiguous` for
    // HR-side collisions only.
    let mut hr_email_counts: BTreeMap<String, usize> = BTreeMap::new();
    for person in &hr.roster.people {
        if let Some(key) = person.key(MatchKey::WorkEmail) {
            *hr_email_counts.entry(key).or_default() += 1;
        }
    }

    struct EvaluatedLeaver<'a> {
        person: &'a Person,
        members: Vec<&'a Member>,
        standing: LeaverStanding,
    }

    let mut evaluated_leavers: Vec<EvaluatedLeaver<'_>> = hr
        .roster
        .people
        .iter()
        .filter(|person| person.status == Status::Leaver)
        .map(|person| {
            let Some(key) = person.key(MatchKey::WorkEmail) else {
                return EvaluatedLeaver {
                    person,
                    members: Vec::new(),
                    standing: LeaverStanding::NoWorkEmail,
                };
            };
            if hr_email_counts.get(&key).copied().unwrap_or_default() > 1 {
                return EvaluatedLeaver {
                    person,
                    members: Vec::new(),
                    standing: LeaverStanding::Ambiguous,
                };
            }
            let matched = by_email.get(&key).cloned().unwrap_or_default();
            let standing = if matched.is_empty() {
                if emailless_members.is_empty() {
                    LeaverStanding::NoAccount
                } else {
                    LeaverStanding::MissingMemberEmail
                }
            } else {
                leaver_still_active(person.end_date, grace, today)
            };
            EvaluatedLeaver {
                person,
                members: matched,
                standing,
            }
        })
        .collect();

    evaluated_leavers.sort_by(|a, b| {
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

    let conflicts = hr.roster.conflicts.len();
    let mut judged = LeaverJudged {
        readable: true,
        undecided: conflicts,
        ..LeaverJudged::default()
    };
    let mut no_account = 0usize;
    let mut active_after = 0usize;
    let mut not_due = 0usize;
    let mut waiting_grace = 0usize;
    let mut undecided_total = 0usize;
    for leaver in &evaluated_leavers {
        match leaver.standing {
            LeaverStanding::NoAccount => {
                no_account += 1;
                judged.passed += 1;
            }
            LeaverStanding::ActiveAfterGrace => {
                active_after += 1;
                if let Some(end) = leaver.person.end_date {
                    *judged.still_active.entry(end).or_default() += 1;
                }
            }
            LeaverStanding::NotDue => {
                not_due += 1;
                if let Some(end) = leaver.person.end_date {
                    *judged.still_active.entry(end).or_default() += 1;
                }
            }
            LeaverStanding::GraceNotSet => {
                waiting_grace += 1;
                undecided_total += 1;
                if let Some(end) = leaver.person.end_date {
                    *judged.still_active.entry(end).or_default() += 1;
                }
            }
            LeaverStanding::NoEndDate
            | LeaverStanding::NoWorkEmail
            | LeaverStanding::Ambiguous
            | LeaverStanding::MissingMemberEmail => {
                undecided_total += 1;
                judged.undecided = judged.undecided.saturating_add(1);
            }
        }
    }

    let total = evaluated_leavers.len();
    let outcome = judged.outcome(grace, today);
    let mut coverage = Coverage::complete();
    if waiting_grace > 0 {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
    }
    if total > 0 && !emailless_members.is_empty() {
        coverage = coverage.and(!by_email.is_empty(), CoverageReason::NotStated);
    }
    let roster_detail = if conflicts == 0 {
        format!(
            "Read from {source} on {}: {} people, {total} recorded as having left.",
            format_when(Some(hr.roster.as_of), "unknown"),
            hr.roster.people.len(),
        )
    } else {
        format!(
            "Read from {source} on {}: {} people, {total} recorded as having left, and {conflicts} conflicting HR {}.",
            format_when(Some(hr.roster.as_of), "unknown"),
            hr.roster.people.len(),
            if conflicts == 1 { "record" } else { "records" },
        )
    };
    let summary_detail = if conflicts == 0 {
        format!(
            "{} of {total} people who left were judged. Removed: {no_account}. Still a Netlify member after grace days: {active_after}. Not due yet: {not_due}. Undecided: {undecided_total}.",
            no_account + active_after,
        )
    } else {
        format!(
            "{} of {total} people who left were judged. Removed: {no_account}. Still a Netlify member after grace days: {active_after}. Not due yet: {not_due}. Undecided: {undecided_total}. Conflicting HR records: {conflicts}.",
            no_account + active_after,
        )
    };
    let mut facts = vec![
        obs(
            "roster",
            "People roster",
            roster_detail,
            format!("{source} people roster"),
            observed_at,
        ),
        obs(
            "summary",
            "People who left",
            summary_detail,
            format!("{SOURCE} and the {source} people roster"),
            observed_at,
        ),
    ];
    if !emailless_members.is_empty() {
        let sample_ids: Vec<&str> = emailless_members
            .iter()
            .take(10)
            .map(|member| member.id.as_str())
            .collect();
        let extra = if emailless_members.len() > sample_ids.len() {
            format!(" (+{} more)", emailless_members.len() - sample_ids.len())
        } else {
            String::new()
        };
        facts.push(obs(
            "evidence-gap-emailless-members",
            "Evidence gap",
            format!(
                "{} active Netlify team member(s) in team {} have no email address (member IDs: {}{extra}), so unmatched departed personnel cannot be verified as removed.",
                emailless_members.len(),
                inputs.account_slug,
                sample_ids.join(", "),
            ),
            SOURCE,
            observed_at,
        ));
    }
    if waiting_grace > 0 {
        facts.push(obs(
            "evidence-gap-grace-days",
            "Evidence gap",
            format!(
                "{} is not set, so {waiting_grace} leaver(s) still present in Netlify after their end date cannot be judged. Set it on this test's Settings page and run again.",
                LEAVER_GRACE_DAYS.label,
            ),
            "Open Compliance test settings",
            observed_at,
        ));
    }
    if total == 0 && conflicts == 0 {
        facts.push(obs(
            "summary-nobody-left",
            "Nothing to check",
            format!("The {source} roster records nobody who has left."),
            format!("{source} people roster"),
            observed_at,
        ));
    }
    let description = format!(
        "Netlify team membership of the {total} people who left, from the {source} roster, in team {}.",
        inputs.account_slug
    );
    let conflict_facts = hr_roster::conflict_observations(&hr.roster.conflicts, observed_at);
    let failing_count = evaluated_leavers
        .iter()
        .take_while(|leaver| leaver.standing.order() == 0)
        .count();
    let listable_total = total.saturating_add(conflict_facts.len());
    let judged_value = serde_json::to_value(&judged).unwrap_or_default();
    let result = fit_observations(workspace, listable_total, |kept| {
        let kept_failing = kept.min(failing_count);
        let kept_conflicts = kept.saturating_sub(kept_failing).min(conflict_facts.len());
        let kept_rest = kept
            .saturating_sub(kept_failing)
            .saturating_sub(kept_conflicts);
        let kept_leavers = kept_failing.saturating_add(kept_rest).min(total);

        let mut observations = facts.clone();
        observations.extend(conflict_facts[..kept_conflicts].iter().cloned());
        if kept_conflicts < conflict_facts.len() {
            observations.push(crate::connector_contract::leavers::unlisted_conflicts_fact(
                conflict_facts.len() - kept_conflicts,
                observed_at,
            ));
        }
        for leaver in &evaluated_leavers[..kept_leavers] {
            let person = leaver.person;
            let person_source = person.source_label(hr.provider);
            let email = person.work_email.as_deref().unwrap_or("no work email");
            let left = person.end_date.map_or_else(
                || "with no end date recorded".to_owned(),
                |end| format!("on {}", day(end)),
            );
            let member_role = if leaver.members.is_empty() {
                "unknown role".to_owned()
            } else {
                leaver
                    .members
                    .iter()
                    .map(|member| given(&member.team_role).unwrap_or("unknown role"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let (label, detail) = match leaver.standing {
                LeaverStanding::ActiveAfterGrace => (
                    "Member still present",
                    format!(
                        "{email} left {left}. Still a Netlify member ({member_role}) {} days after the end date, past the {} grace days.",
                        person.end_date.map_or(0, |end| (today - end).num_days()),
                        grace.unwrap_or_default(),
                    ),
                ),
                LeaverStanding::NoAccount => (
                    "Removed",
                    format!("{email} left {left}. No Netlify team member has this email."),
                ),
                LeaverStanding::MissingMemberEmail => (
                    "Undecided",
                    format!(
                        "{email} left {left}. No Netlify team member with an email matches this address, but {} Netlify team {} no email address so removal cannot be confirmed.",
                        emailless_members.len(),
                        if emailless_members.len() == 1 {
                            "member has"
                        } else {
                            "members have"
                        },
                    ),
                ),
                LeaverStanding::NotDue => (
                    "Not due yet",
                    format!(
                        "{email} left {left}. Still a Netlify member ({member_role}); the end date plus grace days has not passed."
                    ),
                ),
                LeaverStanding::GraceNotSet => (
                    "Undecided",
                    format!(
                        "{email} left {left}. Still a Netlify member ({member_role}), and {} is not set.",
                        LEAVER_GRACE_DAYS.label,
                    ),
                ),
                LeaverStanding::NoEndDate => (
                    "Undecided",
                    format!(
                        "{email} is recorded as having left {left} and is still a Netlify member ({member_role})."
                    ),
                ),
                LeaverStanding::NoWorkEmail => (
                    "Undecided",
                    format!(
                        "A person recorded as having left {left} has no work email in {person_source}, so no Netlify member can be matched."
                    ),
                ),
                LeaverStanding::Ambiguous => (
                    "Undecided",
                    format!(
                        "{email} left {left}. More than one person on the {source} roster shares this work email."
                    ),
                ),
            };
            let obs_source = if leaver.members.is_empty() {
                format!("{person_source} person {}", person.id)
            } else {
                let ids: Vec<&str> = leaver.members.iter().map(|m| m.id.as_str()).collect();
                format!(
                    "{person_source} person {}; {SOURCE}, member(s) {}",
                    person.id,
                    ids.join(", ")
                )
            };
            observations.push(obs(
                leaver_key(leaver.standing.order(), &person.id),
                label,
                detail,
                obs_source,
                observed_at,
            ));
        }
        if kept_leavers < total {
            observations.push(obs(
                "unlisted-leavers",
                "Not listed",
                format!(
                    "{} more leavers are counted in the summary and omitted to fit one export.",
                    total - kept_leavers
                ),
                format!("{source} people roster"),
                observed_at,
            ));
        }
        CheckResult::new(
            collection(
                LEAVERS_REMOVED,
                inputs,
                started_at,
                &["accounts", "members", "hr_roster"],
                coverage.clone(),
            ),
            outcome,
            observations,
            description.clone(),
        )
        .with_blocking_settings((waiting_grace > 0).then_some(LEAVER_GRACE_DAYS.key))
        .with_judged(judged_value.clone())
        .with_settings(settings.clone())
    });
    name_failures(
        workspace,
        result,
        conflicts == 0 && undecided_total == 0,
        "member",
        evaluated_leavers
            .iter()
            .filter(|l| l.standing == LeaverStanding::ActiveAfterGrace)
            .flat_map(|l| &l.members)
            .map(|m| Some((m.id.as_str(), given(&m.email)))),
    )
}

// --- Rule 4: netlify-account-audit-log-active ---

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuditLogJudged {
    readable: bool,
    valid_event_count: u32,
    newest_event_at: Option<DateTime<Utc>>,
}

impl AuditLogJudged {
    fn consistent(&self) -> bool {
        if !self.readable {
            return self.valid_event_count == 0 && self.newest_event_at.is_none();
        }
        (self.valid_event_count > 0) == self.newest_event_at.is_some()
    }
}

fn judge_audit_log(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(AUDIT_LOG_PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<AuditLogJudged>(judged.judged.clone())
        .ok()
        .filter(AuditLogJudged::consistent)?;
    if !inputs.readable {
        return Some(ContractOutcome::InsufficientEvidence);
    }
    let Some(newest) = inputs.newest_event_at else {
        return Some(ContractOutcome::Failed);
    };
    let Some(max_days) = judged.settings.days(MAX_SILENT_DAYS.key) else {
        return Some(ContractOutcome::Passed);
    };
    let window = Duration::try_days(i64::from(max_days))?;
    Some(if judged.finished_at - newest <= window {
        ContractOutcome::Passed
    } else {
        ContractOutcome::Failed
    })
}

fn evaluate_audit_log(inputs: &Inputs, started_at: DateTime<Utc>) -> CheckResult {
    let settings = inputs.settings_for(&AUDIT_LOG_PARAMETERS);
    let observed_at = inputs.observed_at;
    let plan = inputs.plan_tier();
    let mut facts = Vec::new();

    if let Some(err) = inputs.account_error {
        facts.push(error_observation(
            "error-account",
            PERM_ACCOUNT_READ,
            "GET /api/v1/accounts",
            err,
            observed_at,
        ));
        return CheckResult::new(
            collection(
                ACCOUNT_AUDIT_LOG_ACTIVE,
                inputs,
                started_at,
                &["accounts", "audit"],
                Coverage::interrupted(false, coverage_reason(err)),
            ),
            ContractOutcome::InsufficientEvidence,
            facts,
            format!(
                "Team Audit Log status could not be checked for Netlify team {}.",
                inputs.account_slug
            ),
        )
        .with_judged(serde_json::to_value(AuditLogJudged::default()).unwrap_or_default())
        .with_settings(settings);
    }

    if plan.supports_audit_log() == Some(false) {
        facts.push(obs(
            "plan-gate-audit",
            "Not included in plan",
            format!(
                "Netlify team {} is on {}; Team Audit Logs require a Pro (7-day history) or Enterprise (full history) plan.",
                inputs.account_slug,
                plan.label(),
            ),
            SOURCE,
            observed_at,
        ));
        return CheckResult::new(
            collection(
                ACCOUNT_AUDIT_LOG_ACTIVE,
                inputs,
                started_at,
                &["accounts", "audit"],
                Coverage::interrupted(false, CoverageReason::OutOfLicence),
            ),
            ContractOutcome::InsufficientEvidence,
            facts,
            format!(
                "Team Audit Log is not included on Netlify team {}'s plan ({}).",
                inputs.account_slug,
                plan.label(),
            ),
        )
        .with_judged(serde_json::to_value(AuditLogJudged::default()).unwrap_or_default())
        .with_settings(settings);
    }

    if let Some(err) = inputs.audit_error {
        facts.push(error_observation(
            "error-audit",
            PERM_AUDIT_READ,
            "GET /api/v1/accounts/{account_id}/audit",
            err,
            observed_at,
        ));
        return CheckResult::new(
            collection(
                ACCOUNT_AUDIT_LOG_ACTIVE,
                inputs,
                started_at,
                &["accounts", "audit"],
                Coverage::interrupted(false, coverage_reason(err)),
            ),
            ContractOutcome::InsufficientEvidence,
            facts,
            format!(
                "Team Audit Log could not be read for Netlify team {}.",
                inputs.account_slug
            ),
        )
        .with_judged(serde_json::to_value(AuditLogJudged::default()).unwrap_or_default())
        .with_settings(settings);
    }

    let valid_events: Vec<&AuditEvent> = inputs
        .audit_events
        .iter()
        .filter(|ev| ev.timestamp.is_some() && given(&ev.action).is_some())
        .collect();
    let newest_event_at = valid_events.iter().filter_map(|ev| ev.timestamp).max();
    let oldest_event_at = valid_events.iter().filter_map(|ev| ev.timestamp).min();
    let valid_event_count = u32::try_from(valid_events.len()).unwrap_or(u32::MAX);
    let judged = AuditLogJudged {
        readable: true,
        valid_event_count,
        newest_event_at,
    };
    let max_days = settings.days(MAX_SILENT_DAYS.key);
    let evaluated = match newest_event_at {
        None => ContractOutcome::Failed,
        Some(newest) => match max_days {
            None => ContractOutcome::Passed,
            Some(days) => {
                if observed_at - newest <= Duration::days(i64::from(days)) {
                    ContractOutcome::Passed
                } else {
                    ContractOutcome::Failed
                }
            }
        },
    };
    let log_types: BTreeSet<&str> = valid_events
        .iter()
        .filter_map(|ev| given(&ev.log_type))
        .collect();
    facts.push(obs(
        "summary",
        "Team Audit Log",
        format!(
            "Sampled {} valid audit event(s) on team {} ({}); newest event: {}; oldest sampled event: {}; log types: {}.",
            valid_event_count,
            inputs.account_slug,
            plan.label(),
            format_when(newest_event_at, "unknown"),
            format_when(oldest_event_at, "unknown"),
            if log_types.is_empty() {
                "none".to_owned()
            } else {
                log_types.into_iter().collect::<Vec<_>>().join(", ")
            },
        ),
        SOURCE,
        observed_at,
    ));
    CheckResult::new(
        collection(
            ACCOUNT_AUDIT_LOG_ACTIVE,
            inputs,
            started_at,
            &["accounts", "audit"],
            Coverage::complete(),
        ),
        evaluated,
        facts,
        format!(
            "Netlify Team Audit Log liveness for team {} ({valid_event_count} valid events sampled).",
            inputs.account_slug
        ),
    )
    .with_judged(serde_json::to_value(&judged).unwrap_or_default())
    .with_settings(settings)
}

// --- Rule 5: netlify-site-https-enforced ---

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SiteHttpsStatus {
    Passed,
    Failed,
    Undecided,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SiteHttpsJudged {
    readable: bool,
    sites_complete: bool,
    sites: BTreeMap<String, SiteHttpsStatus>,
}

fn judge_site_https(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(SITE_HTTPS_PARAMETERS.parameters) {
        return None;
    }
    let inputs: SiteHttpsJudged = serde_json::from_value(judged.judged.clone()).ok()?;
    if !inputs.readable {
        return Some(ContractOutcome::InsufficientEvidence);
    }
    let excluded: BTreeSet<String> = judged
        .settings
        .names(EXCLUDED_SITE_IDS.key)
        .unwrap_or_default()
        .into_iter()
        .map(|id| id.trim().to_ascii_lowercase())
        .collect();
    let (mut has_failed, mut has_undecided, mut has_passed) = (false, false, false);
    for (site_id, status) in &inputs.sites {
        if excluded.contains(site_id) {
            continue;
        }
        match status {
            SiteHttpsStatus::Failed => has_failed = true,
            SiteHttpsStatus::Undecided => has_undecided = true,
            SiteHttpsStatus::Passed => has_passed = true,
        }
    }
    if has_failed {
        return Some(ContractOutcome::Failed);
    }
    if !inputs.sites_complete || has_undecided {
        return Some(ContractOutcome::InsufficientEvidence);
    }
    if has_passed {
        Some(ContractOutcome::Passed)
    } else {
        Some(ContractOutcome::NotApplicable)
    }
}

fn evaluate_site_https(workspace: &str, inputs: &Inputs, started_at: DateTime<Utc>) -> CheckResult {
    let settings = inputs.settings_for(&SITE_HTTPS_PARAMETERS);
    let observed_at = inputs.observed_at;
    let mut coverage = Coverage::complete();
    let mut facts = Vec::new();
    if let Some(err) = inputs.sites_error {
        coverage = coverage.and(!inputs.sites.is_empty(), coverage_reason(err));
        facts.push(error_observation(
            "error-sites",
            PERM_SITES_READ,
            &format!("GET /api/v1/{}/sites", inputs.account_slug),
            err,
            observed_at,
        ));
    }
    let excluded: BTreeSet<String> = settings
        .names(EXCLUDED_SITE_IDS.key)
        .unwrap_or_default()
        .into_iter()
        .map(|id| id.trim().to_ascii_lowercase())
        .collect();
    let all_sites = latest_by_id(&inputs.sites, |s| &s.id);
    let readable = inputs.sites_error.is_none() || !all_sites.is_empty();
    let sites_complete = inputs.sites_error.is_none();

    let mut judged_map = BTreeMap::new();
    let mut evaluated_sites: Vec<(&Site, SiteHttpsStatus, String)> = Vec::new();
    for &site in &all_sites {
        if !site.is_active() {
            continue;
        }
        let https_url = site
            .ssl_url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
            .map(|url| url.to_ascii_lowercase().starts_with("https://"));
        let (status, reason) = match (site.ssl, site.force_ssl) {
            (Some(false), _) => (SiteHttpsStatus::Failed, "SSL/TLS is disabled (ssl: false)."),
            (_, Some(false)) => (
                SiteHttpsStatus::Failed,
                "Force HTTPS redirection is disabled (force_ssl: false).",
            ),
            (Some(true), Some(true)) if https_url == Some(false) => {
                (SiteHttpsStatus::Failed, "ssl_url does not use https://.")
            }
            (Some(true), Some(true)) if https_url.is_none() => (
                SiteHttpsStatus::Undecided,
                "Netlify omitted ssl_url for this site.",
            ),
            (Some(true), Some(true)) => (
                SiteHttpsStatus::Passed,
                "HTTPS and Force HTTPS are enabled.",
            ),
            _ => (
                SiteHttpsStatus::Undecided,
                "Netlify omitted ssl or force_ssl for this site.",
            ),
        };
        let norm_id = site.id.trim().to_ascii_lowercase();
        judged_map.insert(norm_id.clone(), status);
        if !excluded.contains(&norm_id) {
            evaluated_sites.push((site, status, reason.to_owned()));
        }
    }
    evaluated_sites.sort_by_key(|(site, status, _)| {
        let rank = match status {
            SiteHttpsStatus::Failed => 0,
            SiteHttpsStatus::Undecided => 1,
            SiteHttpsStatus::Passed => 2,
        };
        (rank, site.id.clone())
    });

    let passed_count = evaluated_sites
        .iter()
        .filter(|(_, s, _)| *s == SiteHttpsStatus::Passed)
        .count();
    let failed_count = evaluated_sites
        .iter()
        .filter(|(_, s, _)| *s == SiteHttpsStatus::Failed)
        .count();
    let undecided_count = evaluated_sites
        .iter()
        .filter(|(_, s, _)| *s == SiteHttpsStatus::Undecided)
        .count();

    let judged = SiteHttpsJudged {
        readable,
        sites_complete,
        sites: judged_map,
    };
    let evaluated = if !readable {
        ContractOutcome::InsufficientEvidence
    } else if failed_count > 0 {
        ContractOutcome::Failed
    } else if !sites_complete || undecided_count > 0 {
        ContractOutcome::InsufficientEvidence
    } else if passed_count > 0 {
        ContractOutcome::Passed
    } else {
        ContractOutcome::NotApplicable
    };

    facts.push(obs(
        "summary",
        "Site HTTPS enforcement",
        format!(
            "{passed_count} of {} active in-scope site(s) enforce HTTPS; {failed_count} failing, {undecided_count} undecided.",
            evaluated_sites.len(),
        ),
        SOURCE,
        observed_at,
    ));
    let judged_value = serde_json::to_value(&judged).unwrap_or_default();
    let description = format!(
        "HTTPS enforcement across {} active Netlify site(s) in team {}.",
        evaluated_sites.len(),
        inputs.account_slug,
    );
    let result = fit_observations(workspace, evaluated_sites.len(), |kept| {
        let mut observations = facts.clone();
        for (site, status, detail) in &evaluated_sites[..kept] {
            let label = match status {
                SiteHttpsStatus::Passed => "HTTPS enforced",
                SiteHttpsStatus::Failed => "HTTPS not enforced",
                SiteHttpsStatus::Undecided => "HTTPS state unknown",
            };
            observations.push(obs(
                format!("site-{}", site.id),
                label,
                format!(
                    "Site {} ({}): ssl={}, force_ssl={}, ssl_url={}. {detail}",
                    site.display_name(),
                    site.id,
                    bool_text(site.ssl),
                    bool_text(site.force_ssl),
                    given(&site.ssl_url).unwrap_or("none"),
                ),
                format!("{SOURCE}, site {}", site.id),
                observed_at,
            ));
        }
        if kept < evaluated_sites.len() {
            observations.push(obs(
                "unlisted-sites",
                "Not listed",
                format!(
                    "{} more site(s) are counted in the summary and omitted to fit one export.",
                    evaluated_sites.len() - kept
                ),
                SOURCE,
                observed_at,
            ));
        }
        CheckResult::new(
            collection(
                SITE_HTTPS_ENFORCED,
                inputs,
                started_at,
                &["sites"],
                coverage.clone(),
            ),
            evaluated,
            observations,
            description.clone(),
        )
        .with_judged(judged_value.clone())
        .with_settings(settings.clone())
    });
    name_failures(
        workspace,
        result,
        sites_complete && undecided_count == 0,
        "site",
        evaluated_sites
            .iter()
            .filter(|(_, status, _)| *status == SiteHttpsStatus::Failed)
            .map(|(site, _, _)| Some((site.id.as_str(), given(&site.name)))),
    )
}

// --- Rule 6: netlify-site-tls-certificate-valid ---

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TlsCertJudged {
    readable: bool,
    sites_complete: bool,
    failed_sites: u32,
    undecided_sites: u32,
    valid_cert_count: u32,
    earliest_expires_at: Option<DateTime<Utc>>,
}

impl TlsCertJudged {
    fn consistent(&self) -> bool {
        (self.valid_cert_count == 0 || self.earliest_expires_at.is_some())
            && (self.earliest_expires_at.is_none()
                || self.valid_cert_count > 0
                || self.undecided_sites > 0
                || self.failed_sites > 0)
    }
}

fn judge_tls_cert(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(TLS_CERT_PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<TlsCertJudged>(judged.judged.clone())
        .ok()
        .filter(TlsCertJudged::consistent)?;
    if !inputs.readable {
        return Some(ContractOutcome::InsufficientEvidence);
    }
    let min_days = judged
        .settings
        .days(MIN_CERT_DAYS_REMAINING.key)
        .unwrap_or(0);
    let threshold = Duration::try_days(i64::from(min_days))?;
    let expiry_failed = inputs
        .earliest_expires_at
        .is_some_and(|exp| exp - judged.finished_at <= threshold);
    if inputs.failed_sites > 0 || expiry_failed {
        return Some(ContractOutcome::Failed);
    }
    if !inputs.sites_complete || inputs.undecided_sites > 0 {
        return Some(ContractOutcome::InsufficientEvidence);
    }
    if inputs.valid_cert_count > 0 {
        Some(ContractOutcome::Passed)
    } else {
        Some(ContractOutcome::NotApplicable)
    }
}

fn evaluate_tls_certs(workspace: &str, inputs: &Inputs, started_at: DateTime<Utc>) -> CheckResult {
    let settings = inputs.settings_for(&TLS_CERT_PARAMETERS);
    let observed_at = inputs.observed_at;
    let mut coverage = Coverage::complete();
    let mut facts = Vec::new();
    if let Some(err) = inputs.sites_error {
        coverage = coverage.and(!inputs.sites.is_empty(), coverage_reason(err));
        facts.push(error_observation(
            "error-sites",
            PERM_SITES_READ,
            &format!("GET /api/v1/{}/sites", inputs.account_slug),
            err,
            observed_at,
        ));
    }

    let all_sites = latest_by_id(&inputs.sites, |s| &s.id);
    let custom_sites: Vec<(&Site, Vec<String>)> = all_sites
        .iter()
        .copied()
        .filter(|site| site.is_active())
        .filter_map(|site| {
            let domains = site.custom_domains();
            (!domains.is_empty()).then_some((site, domains))
        })
        .collect();

    let readable = inputs.sites_error.is_none() || !all_sites.is_empty();
    let mut sites_complete = inputs.sites_error.is_none();
    let min_days = settings.days(MIN_CERT_DAYS_REMAINING.key).unwrap_or(0);
    let threshold = Duration::days(i64::from(min_days));

    let mut failed_sites = 0u32;
    let mut undecided_sites = 0u32;
    let mut valid_cert_count = 0u32;
    let mut earliest_expires_at: Option<DateTime<Utc>> = None;

    struct CertRow<'a> {
        site: &'a Site,
        rank: u8,
        label: &'static str,
        detail: String,
    }
    let mut rows: Vec<CertRow<'_>> = Vec::new();

    for (site, required_domains) in &custom_sites {
        match inputs.site_certificates.get(&site.id) {
            None => {
                sites_complete = false;
                undecided_sites = undecided_sites.saturating_add(1);
                coverage = coverage.and(true, CoverageReason::SourceUnavailable);
                rows.push(CertRow {
                    site,
                    rank: 1,
                    label: "Certificate not read",
                    detail: format!(
                        "Site {} ({}) has custom domains [{}] but its TLS certificate was not read.",
                        site.display_name(),
                        site.id,
                        required_domains.join(", "),
                    ),
                });
            }
            Some(CertificateRead::Error { error }) => {
                sites_complete = false;
                undecided_sites = undecided_sites.saturating_add(1);
                coverage = coverage.and(true, coverage_reason(*error));
                rows.push(CertRow {
                    site,
                    rank: 1,
                    label: "Certificate read error",
                    detail: format!(
                        "Site {} ({}): could not read GET /api/v1/sites/{}/ssl ({}; required permission: {PERM_TLS_READ}).",
                        site.display_name(),
                        site.id,
                        site.id,
                        error_text(*error),
                    ),
                });
            }
            Some(CertificateRead::Missing) => {
                failed_sites = failed_sites.saturating_add(1);
                rows.push(CertRow {
                    site,
                    rank: 0,
                    label: "No TLS certificate",
                    detail: format!(
                        "Site {} ({}) configures custom domains [{}] but has no TLS certificate (HTTP 404).",
                        site.display_name(),
                        site.id,
                        required_domains.join(", "),
                    ),
                });
            }
            Some(CertificateRead::Present { certificate }) => {
                let state = given(&certificate.state).map(str::to_ascii_lowercase);
                let bad_state = matches!(
                    state.as_deref(),
                    Some("error" | "failed" | "unprovisioned" | "expired" | "revoked" | "invalid")
                );
                // Swagger v2.65.0 (`https://open-api.netlify.com/swagger.json`,
                // `sniCertificate.state`) leaves `state` unconstrained; Netlify returns
                // `"provisioned"`, `"issued"`, or `"ready"` for active certificates
                // (`https://docs.netlify.com/manage/domains/secure-domains-with-https/https-ssl/`).
                let active_state =
                    matches!(state.as_deref(), Some("provisioned" | "issued" | "ready"));
                let missing_domains: Vec<&str> = required_domains
                    .iter()
                    .map(String::as_str)
                    .filter(|domain| !domain_covered(domain, &certificate.domains))
                    .collect();

                if bad_state {
                    failed_sites = failed_sites.saturating_add(1);
                    rows.push(CertRow {
                        site,
                        rank: 0,
                        label: "Invalid TLS certificate state",
                        detail: format!(
                            "Site {} ({}): certificate state is '{}' (expires {}).",
                            site.display_name(),
                            site.id,
                            state.as_deref().unwrap_or("unknown"),
                            format_when(certificate.expires_at, "unknown"),
                        ),
                    });
                } else if !missing_domains.is_empty() {
                    failed_sites = failed_sites.saturating_add(1);
                    rows.push(CertRow {
                        site,
                        rank: 0,
                        label: "Domain not covered by certificate",
                        detail: format!(
                            "Site {} ({}): TLS certificate domains [{}] do not cover [{}].",
                            site.display_name(),
                            site.id,
                            certificate.domains.join(", "),
                            missing_domains.join(", "),
                        ),
                    });
                } else if let Some(expires_at) = certificate.expires_at {
                    // Evaluate `expires_at` before falling into an undecided state so expired or
                    // expiring certificates always fail regardless of `state`.
                    earliest_expires_at = Some(
                        earliest_expires_at.map_or(expires_at, |earliest| earliest.min(expires_at)),
                    );
                    if active_state {
                        valid_cert_count = valid_cert_count.saturating_add(1);
                    } else {
                        undecided_sites = undecided_sites.saturating_add(1);
                    }
                    let remaining = expires_at - observed_at;
                    let remaining_days = remaining.num_days();
                    let state_label = state.as_deref().unwrap_or("absent");
                    if remaining <= Duration::zero() {
                        rows.push(CertRow {
                            site,
                            rank: 0,
                            label: "Expired TLS certificate",
                            detail: format!(
                                "Site {} ({}): certificate covering [{}] (state '{}') expired on {}.",
                                site.display_name(),
                                site.id,
                                required_domains.join(", "),
                                state_label,
                                format_when(Some(expires_at), "unknown"),
                            ),
                        });
                    } else if remaining <= threshold {
                        rows.push(CertRow {
                            site,
                            rank: 0,
                            label: "TLS certificate expiring soon",
                            detail: format!(
                                "Site {} ({}): certificate covering [{}] (state '{}') expires on {} ({remaining_days} days remaining, minimum required: {min_days} days).",
                                site.display_name(),
                                site.id,
                                required_domains.join(", "),
                                state_label,
                                format_when(Some(expires_at), "unknown"),
                            ),
                        });
                    } else if !active_state {
                        rows.push(CertRow {
                            site,
                            rank: 1,
                            label: "Undocumented certificate state",
                            detail: format!(
                                "Site {} ({}): certificate state '{}' is not an active state (provisioned, issued, or ready), so validity is undecided (expires {}).",
                                site.display_name(),
                                site.id,
                                state_label,
                                format_when(Some(expires_at), "unknown"),
                            ),
                        });
                    } else {
                        rows.push(CertRow {
                            site,
                            rank: 2,
                            label: "Valid TLS certificate",
                            detail: format!(
                                "Site {} ({}): active certificate (state '{}') covers [{}], expires {} ({remaining_days} days remaining).",
                                site.display_name(),
                                site.id,
                                state_label,
                                required_domains.join(", "),
                                format_when(Some(expires_at), "unknown"),
                            ),
                        });
                    }
                } else {
                    undecided_sites = undecided_sites.saturating_add(1);
                    if active_state {
                        rows.push(CertRow {
                            site,
                            rank: 1,
                            label: "Missing expiry timestamp",
                            detail: format!(
                                "Site {} ({}): certificate (state '{}') omitted expires_at.",
                                site.display_name(),
                                site.id,
                                state.as_deref().unwrap_or("absent"),
                            ),
                        });
                    } else {
                        rows.push(CertRow {
                            site,
                            rank: 1,
                            label: "Undocumented certificate state",
                            detail: format!(
                                "Site {} ({}): certificate state '{}' is not an active state and omitted expires_at, so validity is undecided.",
                                site.display_name(),
                                site.id,
                                state.as_deref().unwrap_or("absent"),
                            ),
                        });
                    }
                }
            }
        }
    }

    rows.sort_by(|a, b| (a.rank, &a.site.id).cmp(&(b.rank, &b.site.id)));
    let expiry_failed = earliest_expires_at.is_some_and(|exp| exp - observed_at <= threshold);
    let judged = TlsCertJudged {
        readable,
        sites_complete,
        failed_sites,
        undecided_sites,
        valid_cert_count,
        earliest_expires_at,
    };
    let evaluated = if !readable {
        ContractOutcome::InsufficientEvidence
    } else if failed_sites > 0 || expiry_failed {
        ContractOutcome::Failed
    } else if !sites_complete || undecided_sites > 0 {
        ContractOutcome::InsufficientEvidence
    } else if valid_cert_count > 0 {
        ContractOutcome::Passed
    } else {
        ContractOutcome::NotApplicable
    };

    facts.push(obs(
        "summary",
        "Custom-domain TLS certificates",
        format!(
            "Checked {} active site(s) with custom domains in team {} ({valid_cert_count} provisioned with expiry, {failed_sites} missing/invalid, {undecided_sites} undecided).",
            custom_sites.len(),
            inputs.account_slug,
        ),
        SOURCE,
        observed_at,
    ));
    let judged_value = serde_json::to_value(&judged).unwrap_or_default();
    let description = format!(
        "TLS certificate validity across {} custom-domain site(s) in Netlify team {}.",
        custom_sites.len(),
        inputs.account_slug,
    );
    let result = fit_observations(workspace, rows.len(), |kept| {
        let mut observations = facts.clone();
        for row in &rows[..kept] {
            observations.push(obs(
                format!("cert-{}", row.site.id),
                row.label,
                row.detail.clone(),
                format!("{SOURCE}, site {}", row.site.id),
                observed_at,
            ));
        }
        if kept < rows.len() {
            observations.push(obs(
                "unlisted-certs",
                "Not listed",
                format!(
                    "{} more custom-domain site(s) are counted in the summary and omitted to fit one export.",
                    rows.len() - kept
                ),
                SOURCE,
                observed_at,
            ));
        }
        CheckResult::new(
            collection(
                SITE_TLS_CERTIFICATE_VALID,
                inputs,
                started_at,
                &["sites", "ssl"],
                coverage.clone(),
            ),
            evaluated,
            observations,
            description.clone(),
        )
        .with_judged(judged_value.clone())
        .with_settings(settings.clone())
    });
    name_failures(
        workspace,
        result,
        sites_complete && undecided_sites == 0,
        "site",
        rows.iter()
            .filter(|row| row.rank == 0)
            .map(|row| Some((row.site.id.as_str(), given(&row.site.name)))),
    )
}

// --- Rule 7: netlify-env-sensitive-vars-marked-secret ---

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EnvMarkedSecretJudged {
    coverage_complete: bool,
    legacy_env_site_count: u32,
    /// Exact key names of unmasked (`is_secret: false`) sensitive-pattern variables observed
    /// across team and active site scopes (never values).
    unmasked_sensitive_keys: Vec<String>,
}

fn judge_env_marked_secret(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged
        .settings
        .conforms(ENV_MARKED_SECRET_PARAMETERS.parameters)
    {
        return None;
    }
    let inputs: EnvMarkedSecretJudged = serde_json::from_value(judged.judged.clone()).ok()?;
    let allowlisted = judged
        .settings
        .names(NON_SECRET_KEY_ALLOWLIST.key)
        .unwrap_or_default();
    let allowlist: BTreeSet<&str> = allowlisted.iter().map(String::as_str).collect();
    let has_unmasked = inputs
        .unmasked_sensitive_keys
        .iter()
        .any(|key| !allowlist.contains(key.trim()));
    if inputs.legacy_env_site_count > 0 || has_unmasked {
        Some(ContractOutcome::Failed)
    } else if !inputs.coverage_complete {
        Some(ContractOutcome::InsufficientEvidence)
    } else {
        Some(ContractOutcome::Passed)
    }
}

fn collect_env_coverage(inputs: &Inputs, facts: &mut Vec<Observation>) -> Coverage {
    let observed_at = inputs.observed_at;
    let mut coverage = Coverage::complete();
    if let Some(err) = inputs.account_error {
        coverage = coverage.and(inputs.account.is_some(), coverage_reason(err));
        facts.push(error_observation(
            "error-account",
            PERM_ACCOUNT_READ,
            "GET /api/v1/accounts",
            err,
            observed_at,
        ));
    }
    if let Some(err) = inputs.sites_error {
        coverage = coverage.and(!inputs.sites.is_empty(), coverage_reason(err));
        facts.push(error_observation(
            "error-sites",
            PERM_SITES_READ,
            &format!("GET /api/v1/{}/sites", inputs.account_slug),
            err,
            observed_at,
        ));
    }
    let shared_supported = inputs.plan_tier().supports_shared_env_vars() != Some(false);
    if shared_supported {
        if let Some(err) = inputs.team_env_error {
            coverage = coverage.and(!inputs.team_env.is_empty(), coverage_reason(err));
            facts.push(error_observation(
                "error-team-env",
                PERM_ENV_READ,
                "GET /api/v1/accounts/{account_id}/env",
                err,
                observed_at,
            ));
        } else if !inputs.is_confirmed_team_owner() {
            // Netlify silently omits shared team environment variables on HTTP 200 unless the
            // caller is a Team Owner:
            // https://docs.netlify.com/api-and-cli-guides/api-guides/get-started-with-api/#get-environment-variables
            coverage = coverage.and(
                !inputs.team_env.is_empty() || !inputs.site_env.is_empty(),
                CoverageReason::MissingPermission,
            );
            let detail = if let Some(err) = inputs.current_user_error {
                format!(
                    "GET /api/v1/user could not confirm Team Owner status ({}); Netlify silently omits shared team environment variables from HTTP 200 GET /api/v1/accounts/{{account_id}}/env responses for non-Owner tokens. Required permission: {PERM_ENV_READ}.",
                    error_text(err),
                )
            } else if let Some(user) = &inputs.current_user {
                format!(
                    "Authorizing user {} ({}) is not confirmed as a Team Owner on team {}; Netlify silently omits shared team environment variables from HTTP 200 GET /api/v1/accounts/{{account_id}}/env responses for non-Owner tokens. Required permission: {PERM_ENV_READ}.",
                    user.id,
                    given(&user.email).unwrap_or("no email"),
                    inputs.account_slug,
                )
            } else {
                format!(
                    "Authorizing token holder could not be confirmed as a Team Owner via GET /api/v1/user; Netlify silently omits shared team environment variables from HTTP 200 GET /api/v1/accounts/{{account_id}}/env responses for non-Owner tokens. Required permission: {PERM_ENV_READ}.",
                )
            };
            facts.push(obs(
                "error-team-env-owner",
                "Missing permission",
                detail,
                format!("{SOURCE}, GET /api/v1/user"),
                observed_at,
            ));
        }
    }
    let active_sites: Vec<&Site> = latest_by_id(&inputs.sites, |s| &s.id)
        .into_iter()
        .filter(|s| s.is_active())
        .collect();
    for site in active_sites {
        match inputs.site_env.get(&site.id) {
            None => {
                coverage = coverage.and(true, CoverageReason::SourceUnavailable);
                facts.push(obs(
                    format!("error-site-env-{}", site.id),
                    "Site environment variables not read",
                    format!(
                        "Environment variable metadata for site {} ({}) was not read.",
                        site.display_name(),
                        site.id,
                    ),
                    format!("{SOURCE}, site {}", site.id),
                    observed_at,
                ));
            }
            Some(SiteEnvRead {
                vars,
                error: Some(err),
                ..
            }) => {
                coverage = coverage.and(!vars.is_empty(), coverage_reason(*err));
                facts.push(error_observation(
                    &format!("error-site-env-{}", site.id),
                    PERM_ENV_READ,
                    &format!(
                        "GET /api/v1/accounts/{{account_id}}/env?site_id={}",
                        site.id
                    ),
                    *err,
                    observed_at,
                ));
            }
            Some(_) => {}
        }
    }
    coverage
}

// Observation key, label, detail and the affected site ID (None for team settings).
/// The name Netlify gives the site, when it gives one.
fn site_name<'a>(inputs: &'a Inputs, id: &str) -> Option<&'a str> {
    inputs
        .sites
        .iter()
        .find(|site| site.id == id)
        .and_then(|site| given(&site.name))
}

type EnvFinding<'a> = (String, String, String, Option<&'a str>);

fn evaluate_env_marked_secret(
    workspace: &str,
    inputs: &Inputs,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let settings = inputs.settings_for(&ENV_MARKED_SECRET_PARAMETERS);
    let allowlisted = settings
        .names(NON_SECRET_KEY_ALLOWLIST.key)
        .unwrap_or_default();
    let allowlist: BTreeSet<&str> = allowlisted.iter().map(String::as_str).collect();
    let observed_at = inputs.observed_at;
    let mut facts = Vec::new();
    let coverage = collect_env_coverage(inputs, &mut facts);

    let mut findings: Vec<EnvFinding<'_>> = Vec::new();
    let mut checked_sensitive = 0usize;
    let mut legacy_env_site_count = 0u32;
    let mut unmasked_sensitive_keys: BTreeSet<String> = BTreeSet::new();

    if inputs.plan_tier().supports_shared_env_vars() != Some(false) {
        for var in latest_by_id(&inputs.team_env, |v| v.key.trim()) {
            let key = var.key.trim();
            if is_sensitive_key(key) {
                checked_sensitive += 1;
                if !var.is_secret {
                    unmasked_sensitive_keys.insert(key.to_owned());
                    if !allowlist.contains(key) {
                        findings.push((
                            format!("finding-team-{key}"),
                            "Unmasked team sensitive variable".to_owned(),
                            format!(
                                "Team-level variable '{key}' matches a sensitive pattern but has is_secret: false (scopes: [{}]).",
                                var.scopes.join(", "),
                            ),
                            None,
                        ));
                    }
                }
            }
        }
    }

    for site in latest_by_id(&inputs.sites, |s| &s.id) {
        if !site.is_active() {
            continue;
        }
        if !site.legacy_env_keys.is_empty() {
            legacy_env_site_count = legacy_env_site_count.saturating_add(1);
            let mut keys = site.legacy_env_keys.clone();
            keys.sort_unstable();
            keys.dedup();
            findings.push((
                format!("finding-legacy-{}", site.id),
                "Legacy build_settings.env keys present".to_owned(),
                format!(
                    "Site {} ({}) stores {} key(s) in deprecated legacy build_settings.env: {}.",
                    site.display_name(),
                    site.id,
                    keys.len(),
                    keys.join(", "),
                ),
                Some(site.id.as_str()),
            ));
        }
        if let Some(read) = inputs.site_env.get(&site.id) {
            for var in latest_by_id(&read.vars, |v| v.key.trim()) {
                let key = var.key.trim();
                if is_sensitive_key(key) {
                    checked_sensitive += 1;
                    if !var.is_secret {
                        unmasked_sensitive_keys.insert(key.to_owned());
                        if !allowlist.contains(key) {
                            findings.push((
                                format!("finding-site-{}-{key}", site.id),
                                "Unmasked site sensitive variable".to_owned(),
                                format!(
                                    "Site {} ({}) variable '{key}' matches a sensitive pattern but has is_secret: false (scopes: [{}]).",
                                    site.display_name(),
                                    site.id,
                                    var.scopes.join(", "),
                                ),
                                Some(site.id.as_str()),
                            ));
                        }
                    }
                }
            }
        }
    }

    findings.sort_by(|a, b| a.0.cmp(&b.0));
    let coverage_complete = coverage.state() == CoverageState::Complete;
    let judged = EnvMarkedSecretJudged {
        coverage_complete,
        legacy_env_site_count,
        unmasked_sensitive_keys: unmasked_sensitive_keys.into_iter().collect(),
    };
    let evaluated = if !findings.is_empty() {
        ContractOutcome::Failed
    } else if !coverage_complete {
        ContractOutcome::InsufficientEvidence
    } else {
        ContractOutcome::Passed
    };

    facts.push(obs(
        "summary",
        "Sensitive environment variables",
        format!(
            "Inspected {checked_sensitive} sensitive-pattern environment variable(s) across team {} (values never read or stored); found {} violation(s).",
            inputs.account_slug,
            findings.len(),
        ),
        SOURCE,
        observed_at,
    ));
    let judged_value = serde_json::to_value(&judged).unwrap_or_default();
    let description = format!(
        "Sensitive environment variable secret marking for Netlify team {} ({} finding(s)).",
        inputs.account_slug,
        findings.len(),
    );
    let result = fit_observations(workspace, findings.len(), |kept| {
        let mut observations = facts.clone();
        for (key, label, detail, _) in &findings[..kept] {
            observations.push(obs(
                key.clone(),
                label.clone(),
                detail.clone(),
                SOURCE,
                observed_at,
            ));
        }
        if kept < findings.len() {
            observations.push(obs(
                "unlisted-findings",
                "Not listed",
                format!(
                    "{} more finding(s) are counted in the summary and omitted to fit one export.",
                    findings.len() - kept
                ),
                SOURCE,
                observed_at,
            ));
        }
        CheckResult::new(
            collection(
                ENV_SENSITIVE_VARS_MARKED_SECRET,
                inputs,
                started_at,
                &["accounts", "sites", "env"],
                coverage.clone(),
            ),
            evaluated,
            observations,
            description.clone(),
        )
        .with_judged(judged_value.clone())
        .with_settings(settings.clone())
    });
    name_failures(
        workspace,
        result,
        coverage_complete,
        "site",
        findings
            .iter()
            .map(|finding| finding.3.map(|id| (id, site_name(inputs, id)))),
    )
}

// --- Rule 8: netlify-env-production-secrets-isolated ---

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EnvProductionIsolatedJudged {
    coverage_complete: bool,
    /// Violations involving variables explicitly marked `is_secret: true` (never exempted by
    /// `non_secret_key_allowlist`).
    marked_secret_violation_count: u32,
    /// Exact key names of non-secret (`is_secret: false`) sensitive-pattern variables that are
    /// shared team-wide or mix production and non-production contexts (never values).
    sensitive_named_violation_keys: Vec<String>,
}

fn judge_env_production_isolated(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged
        .settings
        .conforms(ENV_PRODUCTION_ISOLATED_PARAMETERS.parameters)
    {
        return None;
    }
    let inputs: EnvProductionIsolatedJudged = serde_json::from_value(judged.judged.clone()).ok()?;
    let allowlisted = judged
        .settings
        .names(NON_SECRET_KEY_ALLOWLIST.key)
        .unwrap_or_default();
    let allowlist: BTreeSet<&str> = allowlisted.iter().map(String::as_str).collect();
    let has_sensitive_violation = inputs
        .sensitive_named_violation_keys
        .iter()
        .any(|key| !allowlist.contains(key.trim()));
    if inputs.marked_secret_violation_count > 0 || has_sensitive_violation {
        Some(ContractOutcome::Failed)
    } else if !inputs.coverage_complete {
        Some(ContractOutcome::InsufficientEvidence)
    } else {
        Some(ContractOutcome::Passed)
    }
}

fn secret_mixes_contexts(var: &EnvVar) -> Option<String> {
    let mut prod_value_ids: BTreeSet<&str> = BTreeSet::new();
    let mut non_prod_value_ids: BTreeSet<&str> = BTreeSet::new();
    for ctx in &var.contexts {
        let name = ctx.context.trim().to_ascii_lowercase();
        if name == "all" {
            return Some("context 'all' shares one value across production, preview, branch, and dev contexts".to_owned());
        }
        if let Some(id) = given(&ctx.value_id) {
            if name == "production" {
                prod_value_ids.insert(id);
            } else if !name.is_empty() {
                non_prod_value_ids.insert(id);
            }
        }
    }
    if prod_value_ids
        .intersection(&non_prod_value_ids)
        .next()
        .is_some()
    {
        return Some(
            "the same value entry is shared between production and non-production contexts"
                .to_owned(),
        );
    }
    None
}

fn evaluate_env_production_isolated(
    workspace: &str,
    inputs: &Inputs,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let settings = inputs.settings_for(&ENV_PRODUCTION_ISOLATED_PARAMETERS);
    let allowlisted = settings
        .names(NON_SECRET_KEY_ALLOWLIST.key)
        .unwrap_or_default();
    let allowlist: BTreeSet<&str> = allowlisted.iter().map(String::as_str).collect();
    let observed_at = inputs.observed_at;
    let mut facts = Vec::new();
    let coverage = collect_env_coverage(inputs, &mut facts);

    let mut findings: Vec<EnvFinding<'_>> = Vec::new();
    let mut secret_vars_checked = 0usize;
    let mut marked_secret_violation_count = 0u32;
    let mut sensitive_named_violation_keys: BTreeSet<String> = BTreeSet::new();

    if inputs.plan_tier().supports_shared_env_vars() != Some(false) {
        for var in latest_by_id(&inputs.team_env, |v| v.key.trim()) {
            let key = var.key.trim();
            if var.is_secret {
                secret_vars_checked += 1;
                marked_secret_violation_count = marked_secret_violation_count.saturating_add(1);
                findings.push((
                    format!("finding-team-shared-{key}"),
                    "Secret shared team-wide".to_owned(),
                    format!(
                        "Team-level shared variable '{key}' is marked secret (is_secret: true); move secrets into unique per-site variables.",
                    ),
                    None,
                ));
            } else if is_sensitive_key(key) {
                secret_vars_checked += 1;
                sensitive_named_violation_keys.insert(key.to_owned());
                if !allowlist.contains(key) {
                    findings.push((
                        format!("finding-team-shared-{key}"),
                        "Secret shared team-wide".to_owned(),
                        format!(
                            "Team-level shared variable '{key}' matches a sensitive pattern (is_secret: false); move secrets into unique per-site variables.",
                        ),
                        None,
                    ));
                }
            }
        }
    }

    for site in latest_by_id(&inputs.sites, |s| &s.id) {
        if !site.is_active() {
            continue;
        }
        if let Some(read) = inputs.site_env.get(&site.id) {
            for var in latest_by_id(&read.vars, |v| v.key.trim()) {
                let key = var.key.trim();
                if var.is_secret {
                    secret_vars_checked += 1;
                    if let Some(reason) = secret_mixes_contexts(var) {
                        marked_secret_violation_count =
                            marked_secret_violation_count.saturating_add(1);
                        findings.push((
                            format!("finding-site-context-{}-{key}", site.id),
                            "Production secret not isolated".to_owned(),
                            format!(
                                "Site {} ({}) secret variable '{key}': {reason}.",
                                site.display_name(),
                                site.id,
                            ),
                            Some(site.id.as_str()),
                        ));
                    }
                } else if is_sensitive_key(key) {
                    secret_vars_checked += 1;
                    if let Some(reason) = secret_mixes_contexts(var) {
                        sensitive_named_violation_keys.insert(key.to_owned());
                        if !allowlist.contains(key) {
                            findings.push((
                                format!("finding-site-context-{}-{key}", site.id),
                                "Production secret not isolated".to_owned(),
                                format!(
                                    "Site {} ({}) secret variable '{key}': {reason}.",
                                    site.display_name(),
                                    site.id,
                                ),
                                Some(site.id.as_str()),
                            ));
                        }
                    }
                }
            }
        }
    }

    findings.sort_by(|a, b| a.0.cmp(&b.0));
    let coverage_complete = coverage.state() == CoverageState::Complete;
    let judged = EnvProductionIsolatedJudged {
        coverage_complete,
        marked_secret_violation_count,
        sensitive_named_violation_keys: sensitive_named_violation_keys.into_iter().collect(),
    };
    let evaluated = if !findings.is_empty() {
        ContractOutcome::Failed
    } else if !coverage_complete {
        ContractOutcome::InsufficientEvidence
    } else {
        ContractOutcome::Passed
    };

    facts.push(obs(
        "summary",
        "Production secret isolation",
        format!(
            "Checked {secret_vars_checked} secret/sensitive variable(s) across team {} (values never persisted); found {} isolation violation(s).",
            inputs.account_slug,
            findings.len(),
        ),
        SOURCE,
        observed_at,
    ));
    let judged_value = serde_json::to_value(&judged).unwrap_or_default();
    let description = format!(
        "Production secret isolation for Netlify team {} ({} finding(s)).",
        inputs.account_slug,
        findings.len(),
    );
    let result = fit_observations(workspace, findings.len(), |kept| {
        let mut observations = facts.clone();
        for (key, label, detail, _) in &findings[..kept] {
            observations.push(obs(
                key.clone(),
                label.clone(),
                detail.clone(),
                SOURCE,
                observed_at,
            ));
        }
        if kept < findings.len() {
            observations.push(obs(
                "unlisted-findings",
                "Not listed",
                format!(
                    "{} more finding(s) are counted in the summary and omitted to fit one export.",
                    findings.len() - kept
                ),
                SOURCE,
                observed_at,
            ));
        }
        CheckResult::new(
            collection(
                ENV_PRODUCTION_SECRETS_ISOLATED,
                inputs,
                started_at,
                &["accounts", "sites", "env"],
                coverage.clone(),
            ),
            evaluated,
            observations,
            description.clone(),
        )
        .with_judged(judged_value.clone())
        .with_settings(settings.clone())
    });
    name_failures(
        workspace,
        result,
        coverage_complete,
        "site",
        findings
            .iter()
            .map(|finding| finding.3.map(|id| (id, site_name(inputs, id)))),
    )
}

// --- Rule 9: netlify-secrets-scanning-not-disabled (NO parameters / NO judge) ---

fn evaluate_secrets_scanning(
    workspace: &str,
    inputs: &Inputs,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let observed_at = inputs.observed_at;
    let plan = inputs.plan_tier();
    let smart_supported = plan.supports_smart_secret_detection();
    let mut facts = Vec::new();
    let mut coverage = collect_env_coverage(inputs, &mut facts);

    let mut findings: Vec<EnvFinding<'_>> = Vec::new();
    let mut smart_unknown_plan = false;
    let mut redacted_notes: Vec<String> = Vec::new();
    let mut bypass_notes: Vec<String> = Vec::new();

    let mut inspect_scope = |site_id,
                             scope_key: &str,
                             scope_label: &str,
                             overrides: &ScanOverrides| {
        if !overrides.scan_disabled_contexts.is_empty() {
            findings.push((
                format!("finding-scan-disabled-{scope_key}"),
                "Secret scanning disabled".to_owned(),
                format!(
                    "{scope_label} sets SECRETS_SCAN_ENABLED=false in context(s): {}.",
                    overrides.scan_disabled_contexts.join(", "),
                ),
                site_id,
            ));
        }
        if !overrides.smart_detection_disabled_contexts.is_empty() {
            match smart_supported {
                Some(true) => {
                    findings.push((
                        format!("finding-smart-disabled-{scope_key}"),
                        "Smart secret detection disabled".to_owned(),
                        format!(
                            "{scope_label} sets SECRETS_SCAN_SMART_DETECTION_ENABLED=false in context(s): {} (plan: {}).",
                            overrides.smart_detection_disabled_contexts.join(", "),
                            plan.label(),
                        ),
                        site_id,
                    ));
                }
                Some(false) => {
                    // Plan-gated: Free and Legacy Starter do not include smart secret detection.
                }
                None => {
                    smart_unknown_plan = true;
                }
            }
        }
        if !overrides.scan_redacted_contexts.is_empty() {
            redacted_notes.push(format!(
                "{scope_label}: SECRETS_SCAN_ENABLED redacted in context(s) {}",
                overrides.scan_redacted_contexts.join(", "),
            ));
        }
        if !overrides.smart_detection_redacted_contexts.is_empty() && smart_supported != Some(false)
        {
            redacted_notes.push(format!(
                "{scope_label}: SECRETS_SCAN_SMART_DETECTION_ENABLED redacted in context(s) {}",
                overrides.smart_detection_redacted_contexts.join(", "),
            ));
        }
        let mut flags = Vec::new();
        if overrides.omit_keys_present {
            flags.push("SECRETS_SCAN_OMIT_KEYS");
        }
        if overrides.omit_paths_present {
            flags.push("SECRETS_SCAN_OMIT_PATHS");
        }
        if overrides.omit_values_present {
            flags.push("SECRETS_SCAN_SMART_DETECTION_OMIT_VALUES");
        }
        if !flags.is_empty() {
            bypass_notes.push(format!("{scope_label}: {}", flags.join(", ")));
        }
    };

    if plan.supports_shared_env_vars() != Some(false) {
        inspect_scope(
            None,
            "team",
            "Team shared env vars",
            &inputs.team_scan_overrides,
        );
    }
    for site in latest_by_id(&inputs.sites, |s| &s.id) {
        if !site.is_active() {
            continue;
        }
        if let Some(read) = inputs.site_env.get(&site.id) {
            inspect_scope(
                Some(site.id.as_str()),
                &format!("site-{}", site.id),
                &format!("Site {} ({})", site.display_name(), site.id),
                &read.scan_overrides,
            );
        }
    }

    if smart_supported == Some(false) {
        facts.push(obs(
            "plan-note-smart-detection",
            "Smart secret detection plan note",
            format!(
                "Team {} is on {}, which does not include smart secret detection; only SECRETS_SCAN_ENABLED was enforced.",
                inputs.account_slug,
                plan.label(),
            ),
            SOURCE,
            observed_at,
        ));
    }
    if smart_unknown_plan {
        facts.push(obs(
            "unknown-plan-smart-detection",
            "Plan tier unknown",
            "SECRETS_SCAN_SMART_DETECTION_ENABLED=false was observed, but the team's plan tier could not be confirmed to include smart secret detection.",
            SOURCE,
            observed_at,
        ));
    }
    if !redacted_notes.is_empty() {
        coverage = coverage.and(true, CoverageReason::NotStated);
        facts.push(obs(
            "redacted-scan-control-keys",
            "Redacted secret scanning flag",
            format!(
                "Secret scanning control variable(s) are marked is_secret: true with redacted values and cannot be verified: {}.",
                redacted_notes.join("; "),
            ),
            SOURCE,
            observed_at,
        ));
    }
    if !bypass_notes.is_empty() {
        facts.push(obs(
            "bypass-flags",
            "Secret scanning omission keys present",
            format!(
                "Omission variables detected in Netlify-managed environment variables (presence only; values of SECRETS_SCAN_OMIT_PATHS, SECRETS_SCAN_OMIT_KEYS, and SECRETS_SCAN_SMART_DETECTION_OMIT_VALUES are not inspected or stored, so broad exclusions must be reviewed directly): {}.",
                bypass_notes.join("; "),
            ),
            SOURCE,
            observed_at,
        ));
    }

    findings.sort_by(|a, b| a.0.cmp(&b.0));
    let evaluated = if !findings.is_empty() {
        ContractOutcome::Failed
    } else if coverage.state() != CoverageState::Complete
        || smart_unknown_plan
        || !redacted_notes.is_empty()
    {
        ContractOutcome::InsufficientEvidence
    } else {
        ContractOutcome::Passed
    };

    facts.push(obs(
        "summary",
        "Build-time secret scanning",
        format!(
            "Checked Netlify-managed team and site SECRETS_SCAN_* environment variables for team {} ({}); {} disabled setting(s) found. Repository netlify.toml files (which override UI/account settings at build time) and SECRETS_SCAN_*OMIT* values are not inspected via the Netlify API and must be verified via repository review.",
            inputs.account_slug,
            plan.label(),
            findings.len(),
        ),
        SOURCE,
        observed_at,
    ));
    let description = format!(
        "Build-time secret scanning check of Netlify-managed environment variables for Netlify team {} ({} finding(s)); repository netlify.toml overrides and omission values are outside API scope.",
        inputs.account_slug,
        findings.len(),
    );
    let result = fit_observations(workspace, findings.len(), |kept| {
        let mut observations = facts.clone();
        for (key, label, detail, _) in &findings[..kept] {
            observations.push(obs(
                key.clone(),
                label.clone(),
                detail.clone(),
                SOURCE,
                observed_at,
            ));
        }
        if kept < findings.len() {
            observations.push(obs(
                "unlisted-findings",
                "Not listed",
                format!(
                    "{} more finding(s) are counted in the summary and omitted to fit one export.",
                    findings.len() - kept
                ),
                SOURCE,
                observed_at,
            ));
        }
        CheckResult::new(
            collection(
                SECRETS_SCANNING_NOT_DISABLED,
                inputs,
                started_at,
                &["accounts", "sites", "env"],
                coverage.clone(),
            ),
            evaluated,
            observations,
            description.clone(),
        )
    });
    name_failures(
        workspace,
        result,
        !smart_unknown_plan,
        "site",
        findings
            .iter()
            .map(|finding| finding.3.map(|id| (id, site_name(inputs, id)))),
    )
}

// --- Rule 10: netlify-database-backups-current ---

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DatabaseBackupsJudged {
    readable: bool,
    sites_complete: bool,
    plan_retention_cap_days: Option<u16>,
    db_site_count: u32,
    sites_with_snapshots: u32,
    empty_db_sites: u32,
    undecided_db_sites: u32,
    oldest_newest_snapshot_at: Option<DateTime<Utc>>,
    shortest_retention_secs: Option<i64>,
    missing_retention_info: bool,
}

impl DatabaseBackupsJudged {
    fn consistent(&self) -> bool {
        let sum = self
            .sites_with_snapshots
            .checked_add(self.empty_db_sites)
            .and_then(|s| s.checked_add(self.undecided_db_sites));
        sum == Some(self.db_site_count)
            && (self.sites_with_snapshots > 0) == self.oldest_newest_snapshot_at.is_some()
    }
}

fn judge_database_backups(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged
        .settings
        .conforms(DATABASE_BACKUPS_PARAMETERS.parameters)
    {
        return None;
    }
    let inputs = serde_json::from_value::<DatabaseBackupsJudged>(judged.judged.clone())
        .ok()
        .filter(DatabaseBackupsJudged::consistent)?;
    if !inputs.readable {
        return Some(ContractOutcome::InsufficientEvidence);
    }
    let max_age_days = judged.settings.days(MAX_SNAPSHOT_AGE_DAYS.key)?;
    let max_age = Duration::try_days(i64::from(max_age_days))?;
    let min_retention = judged.settings.days(MIN_SNAPSHOT_RETENTION_DAYS.key);
    let plan_capped = inputs.db_site_count > 0
        && matches!(
            (min_retention, inputs.plan_retention_cap_days),
            (Some(min), Some(cap)) if min > cap
        );
    let stale = inputs
        .oldest_newest_snapshot_at
        .is_some_and(|newest| judged.finished_at - newest > max_age);
    let short_retention = !plan_capped
        && min_retention.is_some_and(|min| {
            inputs
                .shortest_retention_secs
                .is_some_and(|secs| secs < i64::from(min) * 86_400)
        });
    if inputs.empty_db_sites > 0 || stale || short_retention {
        return Some(ContractOutcome::Failed);
    }
    if !inputs.sites_complete
        || inputs.undecided_db_sites > 0
        || plan_capped
        || (min_retention.is_some() && inputs.missing_retention_info)
    {
        return Some(ContractOutcome::InsufficientEvidence);
    }
    if inputs.db_site_count == 0 {
        Some(ContractOutcome::NotApplicable)
    } else {
        Some(ContractOutcome::Passed)
    }
}

fn is_completed_production_snapshot(
    snapshot: &DatabaseSnapshot,
    observed_at: DateTime<Utc>,
) -> bool {
    if let Some(status) = given(&snapshot.status) {
        let lower = status.to_ascii_lowercase();
        if !matches!(lower.as_str(), "completed" | "ready" | "available") {
            return false;
        }
    }
    if let Some(branch) = given(&snapshot.metadata_branch) {
        let lower = branch.to_ascii_lowercase();
        if !matches!(lower.as_str(), "main" | "production" | "prod") {
            return false;
        }
    }
    if let Some(expires_at) = snapshot.expires_at
        && expires_at <= observed_at
    {
        return false;
    }
    snapshot.timestamp.or(snapshot.created_at).is_some()
}

fn evaluate_database_backups(
    workspace: &str,
    inputs: &Inputs,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let settings = inputs.settings_for(&DATABASE_BACKUPS_PARAMETERS);
    let observed_at = inputs.observed_at;
    let plan = inputs.plan_tier();
    let mut facts = Vec::new();

    if let Some(err) = inputs.account_error {
        facts.push(error_observation(
            "error-account",
            PERM_ACCOUNT_READ,
            "GET /api/v1/accounts",
            err,
            observed_at,
        ));
        return CheckResult::new(
            collection(
                DATABASE_BACKUPS_CURRENT,
                inputs,
                started_at,
                &["accounts", "sites", "database_snapshots"],
                Coverage::interrupted(false, coverage_reason(err)),
            ),
            ContractOutcome::InsufficientEvidence,
            facts,
            format!(
                "Netlify Database backups could not be checked for team {}.",
                inputs.account_slug
            ),
        )
        .with_judged(serde_json::to_value(DatabaseBackupsJudged::default()).unwrap_or_default())
        .with_settings(settings);
    }

    if plan.supports_netlify_db() == Some(false) {
        facts.push(obs(
            "plan-gate-legacy-db",
            "Not included in Legacy plan",
            format!(
                "Netlify team {} is on {}; Netlify Database is available only on Credit-based plans.",
                inputs.account_slug,
                plan.label(),
            ),
            SOURCE,
            observed_at,
        ));
        return CheckResult::new(
            collection(
                DATABASE_BACKUPS_CURRENT,
                inputs,
                started_at,
                &["accounts", "sites", "database_snapshots"],
                Coverage::interrupted(false, CoverageReason::OutOfLicence),
            ),
            ContractOutcome::InsufficientEvidence,
            facts,
            format!(
                "Netlify Database is unavailable on Legacy plan ({}) for team {}.",
                plan.label(),
                inputs.account_slug,
            ),
        )
        .with_judged(serde_json::to_value(DatabaseBackupsJudged::default()).unwrap_or_default())
        .with_settings(settings);
    }

    let mut coverage = Coverage::complete();
    if let Some(err) = inputs.sites_error {
        coverage = coverage.and(!inputs.sites.is_empty(), coverage_reason(err));
        facts.push(error_observation(
            "error-sites",
            PERM_SITES_READ,
            &format!("GET /api/v1/{}/sites", inputs.account_slug),
            err,
            observed_at,
        ));
    }

    let active_sites: Vec<&Site> = latest_by_id(&inputs.sites, |s| &s.id)
        .into_iter()
        .filter(|s| s.is_active())
        .collect();
    let readable = inputs.sites_error.is_none() || !active_sites.is_empty();
    let mut sites_complete = inputs.sites_error.is_none();

    let max_age_days = settings.days(MAX_SNAPSHOT_AGE_DAYS.key).unwrap_or(1);
    let max_age = Duration::days(i64::from(max_age_days));
    let min_retention = settings.days(MIN_SNAPSHOT_RETENTION_DAYS.key);
    let plan_retention_cap_days = plan.db_snapshot_retention_days();
    let retention_exceeds_plan = matches!(
        (min_retention, plan_retention_cap_days),
        (Some(min), Some(cap)) if min > cap
    );

    let mut db_site_count = 0u32;
    let mut sites_with_snapshots = 0u32;
    let mut empty_db_sites = 0u32;
    let mut undecided_db_sites = 0u32;
    let mut oldest_newest_snapshot_at: Option<DateTime<Utc>> = None;
    let mut shortest_retention_secs: Option<i64> = None;
    let mut missing_retention_info = false;

    struct DbRow<'a> {
        site: &'a Site,
        rank: u8,
        label: &'static str,
        detail: String,
    }
    let mut rows: Vec<DbRow<'_>> = Vec::new();

    for site in &active_sites {
        match inputs.site_databases.get(&site.id) {
            None => {
                sites_complete = false;
                coverage = coverage.and(true, CoverageReason::SourceUnavailable);
                rows.push(DbRow {
                    site,
                    rank: 1,
                    label: "Snapshots not read",
                    detail: format!(
                        "Database snapshots for site {} ({}) were not read.",
                        site.display_name(),
                        site.id,
                    ),
                });
            }
            Some(DatabaseRead::NotProvisioned) => {}
            Some(DatabaseRead::Error { error }) => {
                sites_complete = false;
                db_site_count = db_site_count.saturating_add(1);
                undecided_db_sites = undecided_db_sites.saturating_add(1);
                coverage = coverage.and(true, coverage_reason(*error));
                rows.push(DbRow {
                    site,
                    rank: 1,
                    label: if *error == SourceError::OutOfLicence {
                        "Not included in plan"
                    } else {
                        "Snapshot read error"
                    },
                    detail: format!(
                        "Site {} ({}): could not read GET /api/v1/sites/{}/database/snapshots ({}; required permission: {PERM_DB_SNAPSHOTS_READ}).",
                        site.display_name(),
                        site.id,
                        site.id,
                        error_text(*error),
                    ),
                });
            }
            Some(DatabaseRead::Provisioned { snapshots }) => {
                db_site_count = db_site_count.saturating_add(1);
                let valid: Vec<&DatabaseSnapshot> = snapshots
                    .iter()
                    .filter(|s| is_completed_production_snapshot(s, observed_at))
                    .collect();
                let newest = valid
                    .iter()
                    .filter_map(|s| s.timestamp.or(s.created_at).map(|t| (*s, t)))
                    .max_by_key(|(_, t)| *t);

                let Some((latest_snap, latest_at)) = newest else {
                    empty_db_sites = empty_db_sites.saturating_add(1);
                    rows.push(DbRow {
                        site,
                        rank: 0,
                        label: "No valid production snapshot",
                        detail: format!(
                            "Site {} ({}) has a Netlify Database but zero completed unexpired production snapshots.",
                            site.display_name(),
                            site.id,
                        ),
                    });
                    continue;
                };

                sites_with_snapshots = sites_with_snapshots.saturating_add(1);
                oldest_newest_snapshot_at = Some(
                    oldest_newest_snapshot_at.map_or(latest_at, |oldest| oldest.min(latest_at)),
                );

                // Compute longest scheduled (or available) retention duration for this site.
                let site_retention_secs = valid
                    .iter()
                    .filter(|s| s.manual != Some(true))
                    .filter_map(|s| Some((s.expires_at? - s.created_at?).num_seconds()))
                    .max()
                    .or_else(|| {
                        valid
                            .iter()
                            .filter_map(|s| Some((s.expires_at? - s.created_at?).num_seconds()))
                            .max()
                    });
                if let Some(secs) = site_retention_secs {
                    shortest_retention_secs =
                        Some(shortest_retention_secs.map_or(secs, |shortest| shortest.min(secs)));
                } else {
                    missing_retention_info = true;
                }

                let age = observed_at - latest_at;
                let stale = age > max_age;
                let short_retention = !retention_exceeds_plan
                    && min_retention.is_some_and(|min| {
                        site_retention_secs.is_some_and(|secs| secs < i64::from(min) * 86_400)
                    });
                let (rank, label) = if stale {
                    (0, "Stale database snapshot")
                } else if short_retention {
                    (0, "Snapshot retention too short")
                } else if min_retention.is_some()
                    && !retention_exceeds_plan
                    && site_retention_secs.is_none()
                {
                    (1, "Snapshot retention unknown")
                } else {
                    (2, "Database snapshot current")
                };
                rows.push(DbRow {
                    site,
                    rank,
                    label,
                    detail: format!(
                        "Site {} ({}): {} valid snapshot(s); newest snapshot {} at {} (expires {}, source {}).",
                        site.display_name(),
                        site.id,
                        valid.len(),
                        latest_snap.id,
                        format_when(Some(latest_at), "unknown"),
                        format_when(latest_snap.expires_at, "unknown"),
                        given(&latest_snap.metadata_source).unwrap_or("unspecified"),
                    ),
                });
            }
        }
    }

    rows.sort_by(|a, b| (a.rank, &a.site.id).cmp(&(b.rank, &b.site.id)));
    let plan_capped = db_site_count > 0 && retention_exceeds_plan;
    if plan_capped {
        coverage = coverage.and(true, CoverageReason::OutOfLicence);
        facts.push(obs(
            "plan-retention-cap",
            "Retention exceeds plan ceiling",
            format!(
                "Configured minimum snapshot retention ({} days) exceeds the {} ceiling ({} days).",
                min_retention.unwrap_or_default(),
                plan.label(),
                plan_retention_cap_days.unwrap_or_default(),
            ),
            SOURCE,
            observed_at,
        ));
    }
    let judged = DatabaseBackupsJudged {
        readable,
        sites_complete,
        plan_retention_cap_days,
        db_site_count,
        sites_with_snapshots,
        empty_db_sites,
        undecided_db_sites,
        oldest_newest_snapshot_at,
        shortest_retention_secs,
        missing_retention_info,
    };
    let stale = oldest_newest_snapshot_at.is_some_and(|t| observed_at - t > max_age);
    let short_retention = !plan_capped
        && min_retention.is_some_and(|min| {
            shortest_retention_secs.is_some_and(|secs| secs < i64::from(min) * 86_400)
        });
    let evaluated = if !readable {
        ContractOutcome::InsufficientEvidence
    } else if empty_db_sites > 0 || stale || short_retention {
        ContractOutcome::Failed
    } else if !sites_complete
        || undecided_db_sites > 0
        || plan_capped
        || (min_retention.is_some() && missing_retention_info)
    {
        ContractOutcome::InsufficientEvidence
    } else if db_site_count == 0 {
        ContractOutcome::NotApplicable
    } else {
        ContractOutcome::Passed
    };

    facts.push(obs(
        "summary",
        "Netlify Database snapshots",
        format!(
            "Found {db_site_count} site(s) with Netlify Database across {} active site(s) in team {} ({}): {sites_with_snapshots} with valid snapshots, {empty_db_sites} empty, {undecided_db_sites} undecided.",
            active_sites.len(),
            inputs.account_slug,
            plan.label(),
        ),
        SOURCE,
        observed_at,
    ));
    let judged_value = serde_json::to_value(&judged).unwrap_or_default();
    let description = format!(
        "Netlify Database backup freshness across {db_site_count} database site(s) in team {}.",
        inputs.account_slug,
    );
    let result = fit_observations(workspace, rows.len(), |kept| {
        let mut observations = facts.clone();
        for row in &rows[..kept] {
            observations.push(obs(
                format!("db-{}", row.site.id),
                row.label,
                row.detail.clone(),
                format!("{SOURCE}, site {}", row.site.id),
                observed_at,
            ));
        }
        if kept < rows.len() {
            observations.push(obs(
                "unlisted-databases",
                "Not listed",
                format!(
                    "{} more site(s) are counted in the summary and omitted to fit one export.",
                    rows.len() - kept
                ),
                SOURCE,
                observed_at,
            ));
        }
        CheckResult::new(
            collection(
                DATABASE_BACKUPS_CURRENT,
                inputs,
                started_at,
                &["accounts", "sites", "database_snapshots"],
                coverage.clone(),
            ),
            evaluated,
            observations,
            description.clone(),
        )
        .with_judged(judged_value.clone())
        .with_settings(settings.clone())
    });
    name_failures(
        workspace,
        result,
        sites_complete
            && undecided_db_sites == 0
            && !plan_capped
            && !(min_retention.is_some() && missing_retention_info),
        "site",
        rows.iter()
            .filter(|row| row.rank == 0)
            .map(|row| Some((row.site.id.as_str(), given(&row.site.name)))),
    )
}
