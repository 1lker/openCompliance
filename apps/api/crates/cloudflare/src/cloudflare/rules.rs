//! The 10 Wave-1 Cloudflare security checks, as pure functions of one collected account reading.
//!
//! Every run stores a [`Receipt`] holding every collected fact, the optional HR people roster
//! snapshot, and the resolved operator test settings so [`Receipt::replay`] reproduces all 10
//! verdicts offline. Each parameterized rule also records its operator settings and judged inputs
//! on its [`CheckResult`] so [`portable::verify_judged`] verifies each exported check offline.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Days, Duration, NaiveDate, Utc};
use open_compliance_connectors::connector_contract::latest_by_id;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FAILING_RESOURCES_MAX, FailingResource, Observation, Outcome as ContractOutcome, Provider,
        RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        leavers::fit_within_export,
        portable::{self, Judge, Judged},
    },
    hr_roster::{MatchKey, Person, Recorded, Roster, Status},
    test_settings::{self, Kind, Parameter, RuleParameters, Setting, Settings, State},
};

/// Account-scoped read-only permission covering account settings, members, IAM user groups, and
/// Audit Logs v2.
pub const ACCOUNT_SETTINGS_READ: &str = "Account Settings Read";
/// Zone-scoped read-only permission covering zone listing and zone entitlements.
pub(crate) const ZONE_READ: &str = "Zone Read";
/// Zone-scoped read-only permission covering per-zone SSL/TLS settings.
pub(crate) const ZONE_SETTINGS_READ: &str = "Zone Settings Read";
/// Zone-scoped read-only permission covering zone WAF managed rulesets in the Ruleset Engine.
pub const ZONE_WAF_READ: &str = "Zone WAF Read";
/// Optional account-scoped read-only permission for Enterprise account-level WAF managed rulesets.
pub(crate) const ACCOUNT_WAF_READ: &str = "Account WAF Read";

/// Cloudflare Managed Ruleset ID in the Ruleset Engine (`http_request_firewall_managed` phase).
pub(crate) const CLOUDFLARE_MANAGED_RULESET_ID: &str = "efb7b8c949ac4650a09736fc376e9aee";
/// Cloudflare OWASP Core Ruleset ID in the Ruleset Engine (`http_request_firewall_managed` phase).
pub(crate) const CLOUDFLARE_OWASP_RULESET_ID: &str = "4814384a9e5d4991b9815dcfc25d2f1f";
/// Cloudflare OWASP Core Ruleset scoring rule ID (`949110: Inbound Anomaly Score Exceeded`)
/// whose `overrides.rules[]` entry controls OWASP enforcement action
/// (`https://developers.cloudflare.com/waf/managed-rules/reference/owasp-core-ruleset/configure-api/`).
pub(crate) const CLOUDFLARE_OWASP_SCORING_RULE_ID: &str = "6179ae15870a4bb7b2d480d4843b323c";
/// Suffix of Cloudflare's Free Managed Ruleset (not a paid WAF managed ruleset).
const FREE_MANAGED_RULESET_SUFFIX: &str = "dfb893ba";

pub const SOURCE: &str = "Cloudflare Client API v4";
pub const COLLECTOR_VERSION: &str = "cloudflare-collector@1";
pub(crate) const RECEIPT_VERSION_V1: &str = "cloudflare-receipt@1";
pub const RECEIPT_VERSION: &str = "cloudflare-receipt@2";
const SETTINGS_SOURCE: &str = "Open Compliance test settings";

const EMAIL_2FA_CAVEAT: &str = "Note: Cloudflare's 2FA status covers dashboard logins only (not API authentication) and counts Cloudflare Email 2FA alongside WebAuthn security keys and TOTP; factor strength is not exposed by the API.";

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
        provider: Provider::Cloudflare,
        permissions,
        check_prefix: id,
        record_addressed: true,
        title,
        statement,
    }
}

pub const ACCOUNT_2FA_ENFORCED: RuleIdentity = rule(
    "cloudflare-account-2fa-enforced",
    "cloudflare-account-2fa-enforced@1",
    &[ACCOUNT_SETTINGS_READ],
    "Cloudflare account enforces two-factor authentication",
    "The Cloudflare account must require two-factor authentication for all account members (settings.enforce_twofactor == true).",
);

pub const ADMINS_2FA: RuleIdentity = rule(
    "cloudflare-admins-2fa",
    "cloudflare-admins-2fa@1",
    &[ACCOUNT_SETTINGS_READ],
    "Cloudflare administrators have two-factor authentication enabled",
    "Every active Cloudflare Super Administrator and Administrator, assigned directly or through an IAM User Group, must have two-factor authentication enabled.",
);

pub const ALL_MEMBERS_2FA: RuleIdentity = rule(
    "cloudflare-all-members-2fa",
    "cloudflare-all-members-2fa@1",
    &[ACCOUNT_SETTINGS_READ],
    "Every active Cloudflare member has two-factor authentication enabled",
    "Every active Cloudflare account member outside the operator's excluded member emails must have two-factor authentication enabled.",
);

pub const SUPER_ADMIN_COUNT: RuleIdentity = rule(
    "cloudflare-super-admin-count",
    "cloudflare-super-admin-count@1",
    &[ACCOUNT_SETTINGS_READ],
    "Cloudflare Super Administrator count within allowed range",
    "The number of active Cloudflare Super Administrators (direct or via IAM User Groups) must stay within the operator's allowed range.",
);

pub const LEAVERS_REMOVED: RuleIdentity = rule(
    "cloudflare-leavers-removed",
    "cloudflare-leavers-removed@1",
    &[ACCOUNT_SETTINGS_READ],
    "Departed personnel are removed from the Cloudflare account",
    "Every person the HR people roster records as having left must have no active or pending Cloudflare account membership once the operator's grace days after their end date have passed.",
);

pub const AUDIT_LOGS_ACTIVE: RuleIdentity = rule(
    "cloudflare-audit-logs-active",
    "cloudflare-audit-logs-active@1",
    &[ACCOUNT_SETTINGS_READ],
    "Cloudflare account Audit Logs v2 are active and readable",
    "Cloudflare Account Audit Logs v2 must be readable via the API and, when configured, contain at least one event within the operator's lookback window.",
);

pub const SSL_MODE_FULL_STRICT: RuleIdentity = rule(
    "cloudflare-ssl-mode-full-strict",
    "cloudflare-ssl-mode-full-strict@1",
    &[ZONE_READ, ZONE_SETTINGS_READ],
    "Active Cloudflare zones enforce Full (strict) SSL/TLS mode",
    "Every active, unpaused Cloudflare zone outside the operator's exempt zones must use SSL/TLS encryption mode Full (strict).",
);

pub const ALWAYS_USE_HTTPS: RuleIdentity = rule(
    "cloudflare-always-use-https",
    "cloudflare-always-use-https@1",
    &[ZONE_READ, ZONE_SETTINGS_READ],
    "Active Cloudflare zones enable Always Use HTTPS",
    "Every active, unpaused Cloudflare zone outside the operator's exempt zones must enable Always Use HTTPS.",
);

pub const MIN_TLS_VERSION: RuleIdentity = rule(
    "cloudflare-min-tls-version",
    "cloudflare-min-tls-version@1",
    &[ZONE_READ, ZONE_SETTINGS_READ],
    "Active Cloudflare zones enforce Minimum TLS 1.2 or 1.3",
    "Every active, unpaused Cloudflare zone outside the operator's exempt zones must require Minimum TLS Version 1.2 or 1.3.",
);

pub const WAF_MANAGED_RULES_ENABLED: RuleIdentity = rule(
    "cloudflare-waf-managed-rules-enabled",
    "cloudflare-waf-managed-rules-enabled@2",
    &[ZONE_READ, ZONE_WAF_READ],
    "Cloudflare WAF Managed Rulesets are deployed and enforcing",
    "Every active, unpaused Cloudflare zone entitled to paid WAF managed rulesets must have Cloudflare Managed Ruleset or Cloudflare OWASP Core Ruleset deployed for full-zone traffic and actively enforcing.",
);

/// Previous version of [`WAF_MANAGED_RULES_ENABLED`], retained so historical `@1` portable check
/// exports remain replayable offline.
pub const WAF_MANAGED_RULES_ENABLED_V1: RuleIdentity = rule(
    "cloudflare-waf-managed-rules-enabled",
    "cloudflare-waf-managed-rules-enabled@1",
    &[ZONE_READ, ZONE_WAF_READ],
    "Cloudflare WAF Managed Rulesets are deployed and enforcing",
    "Every active, unpaused Cloudflare zone entitled to paid WAF managed rulesets must have Cloudflare Managed Ruleset or Cloudflare OWASP Core Ruleset deployed and enforcing.",
);

/// Historical Cloudflare rule versions retained for offline portable bundle replay.
pub const V1_RULES: [RuleIdentity; 1] = [WAF_MANAGED_RULES_ENABLED_V1];

/// Every Wave-1 Cloudflare rule identity, in canonical run order.
pub const RULES: [RuleIdentity; 10] = [
    ACCOUNT_2FA_ENFORCED,
    ADMINS_2FA,
    ALL_MEMBERS_2FA,
    SUPER_ADMIN_COUNT,
    LEAVERS_REMOVED,
    AUDIT_LOGS_ACTIVE,
    SSL_MODE_FULL_STRICT,
    ALWAYS_USE_HTTPS,
    MIN_TLS_VERSION,
    WAF_MANAGED_RULES_ENABLED,
];

pub const CATALOG: [CatalogRule; 10] = [
    CatalogRule {
        rule: ACCOUNT_2FA_ENFORCED,
        resource_scope: "The connected Cloudflare account's settings object (GET /client/v4/accounts/{account_id}).",
        how_to_fix: "As a Super Administrator, turn on 2FA Enforcement under Manage Account > Members in the Cloudflare dashboard. When evidence is insufficient, grant the custom Account API Token Account Settings Read and run the checks again.",
        versions: &[RuleVersion {
            version: ACCOUNT_2FA_ENFORCED.version,
            checks: "Reads GET /client/v4/accounts/{account_id} and inspects settings.enforce_twofactor. Notes that Cloudflare 2FA enforcement covers dashboard logins only and accepts Email 2FA alongside WebAuthn and TOTP.",
            passes_when: "The account record was read and settings.enforce_twofactor is true.",
            fails_when: "The account record was read and settings.enforce_twofactor is false.",
            insufficient_when: "The token lacks Account Settings Read (HTTP 403), the account could not be read, or settings.enforce_twofactor is omitted or null.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: ADMINS_2FA,
        resource_scope: "Every active Cloudflare account member holding Super Administrator or Administrator roles directly or via IAM User Groups.",
        how_to_fix: "Require every Cloudflare Super Administrator and Administrator to enrol a hardware security key (WebAuthn) or TOTP authenticator under My Profile > Authentication, and enable account-wide 2FA Enforcement.",
        versions: &[RuleVersion {
            version: ADMINS_2FA.version,
            checks: "Lists every account member and every IAM User Group (with members of admin groups) to resolve effective Super Administrator and Administrator privileges, then checks user.two_factor_authentication_enabled on each active administrator.",
            passes_when: "Members and IAM User Groups were read in full, at least one active administrator was found, and every active administrator has user.two_factor_authentication_enabled == true.",
            fails_when: "Any active Super Administrator or Administrator has user.two_factor_authentication_enabled == false.",
            insufficient_when: "Account Settings Read is missing, paging stopped early, no active administrator was found, or user.two_factor_authentication_enabled is absent on an administrator record.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: ALL_MEMBERS_2FA,
        resource_scope: "Every active (accepted) member of the connected Cloudflare account outside the operator's excluded member emails.",
        how_to_fix: "Enable account-wide 2FA Enforcement and require every listed member to enrol a WebAuthn security key or TOTP authenticator. Exclude documented exceptions in Excluded member emails on this test's Settings section, or confirm none.",
        versions: &[RuleVersion {
            version: ALL_MEMBERS_2FA.version,
            checks: "Lists every account member and checks user.two_factor_authentication_enabled on every active (status == 'accepted') member outside Excluded member emails. Records the setting and judged inputs for offline replay.",
            passes_when: "Members were read in full, at least one non-excluded active member was judged, and every non-excluded active member has user.two_factor_authentication_enabled == true.",
            fails_when: "Excluded member emails is set (or confirmed none) and at least one non-excluded active member has user.two_factor_authentication_enabled == false.",
            insufficient_when: "Account Settings Read is missing, paging stopped early, no non-excluded active member was found, a member's 2FA status is missing, a member's status is missing, or an active member lacks 2FA while Excluded member emails is unset.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: SUPER_ADMIN_COUNT,
        resource_scope: "Active Cloudflare account members holding Super Administrator - All Privileges directly or through IAM User Groups.",
        how_to_fix: "Review Super Administrators under Manage Account > Members and downgrade accounts that do not need full account privileges; maintain at least two Super Administrators for continuity, and set Super Administrators allowed in this test's Settings section.",
        versions: &[RuleVersion {
            version: SUPER_ADMIN_COUNT.version,
            checks: "Lists every account member and IAM User Group to count active members holding Super Administrator - All Privileges directly or through a group, then compares the count to Super Administrators allowed.",
            passes_when: "Members and IAM User Groups were read in full, Super Administrators allowed is set, and the active Super Administrator count is within the configured inclusive range.",
            fails_when: "Super Administrators allowed is set and the active Super Administrator count is above the maximum (or, on a complete listing, below the minimum).",
            insufficient_when: "Super Administrators allowed is unset, Account Settings Read is missing, the member list is empty, a member's status is missing, or paging stopped early without exceeding the maximum.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: LEAVERS_REMOVED,
        resource_scope: "Every person the workspace's latest HR people roster records as having left, matched by work email against Cloudflare account members.",
        how_to_fix: "Remove departed personnel under Manage Account > Members (and rotate Account API Tokens they created). Choose a source of people (People, Source), record work emails and end dates for leavers, and set Leaver grace days in this test's Settings section.",
        versions: &[RuleVersion {
            version: LEAVERS_REMOVED.version,
            checks: "Reads every Cloudflare account member and the latest complete HR people roster, matching leavers by case-insensitive work email against member.user.email and member.email. Active and pending memberships past end_date + Leaver grace days fail.",
            passes_when: "Members and the HR roster were read in full, at least one leaver was judged, zero leavers are undecided, and every due leaver has no Cloudflare account membership.",
            fails_when: "Any leaver still holds an accepted or pending Cloudflare account membership after end_date + Leaver grace days.",
            insufficient_when: "Members could not be read in full or are empty, no complete HR roster is recorded, a Cloudflare member lacks a status or an active or pending one lacks an email address while a leaver is unmatched, or a leaver is undecided (missing Leaver grace days after end date, missing end date, missing work email, or HR-side ambiguous email match).",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: AUDIT_LOGS_ACTIVE,
        resource_scope: "Cloudflare Account Audit Logs v2 (GET /client/v4/accounts/{account_id}/logs/audit).",
        how_to_fix: "Grant Account Settings Read to the custom Account API Token so Audit Logs v2 can be read. For retention beyond Cloudflare's 18-month API retention, configure Logpush separately and attach manual evidence.",
        versions: &[RuleVersion {
            version: AUDIT_LOGS_ACTIVE.version,
            checks: "Queries Account Audit Logs v2 over a recent window to confirm logging is active and readable, recording sample counts, event timestamps, and actor contexts. When Require audit events within days is set, verifies at least one event occurred within that window.",
            passes_when: "Audit Logs v2 responded HTTP 200 with success == true, and either Require audit events within days is unset or at least one event timestamp falls within that window.",
            fails_when: "Require audit events within days is set and zero audit log events exist within the configured window.",
            insufficient_when: "Account Settings Read is missing (HTTP 403), the API request failed or was rate limited, Require audit events within days is set to 0, or events within the configured window lacked timestamps.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: SSL_MODE_FULL_STRICT,
        resource_scope: "Active, unpaused Cloudflare zones in the connected account outside Exempt zones.",
        how_to_fix: "Install a trusted CA or Cloudflare Origin CA certificate on each listed origin and set SSL/TLS encryption mode to Full (strict). List DNS-only zones in Exempt zones on this test's Settings section, or confirm none.",
        versions: &[RuleVersion {
            version: SSL_MODE_FULL_STRICT.version,
            checks: "Lists active zones and reads GET /client/v4/zones/{zone_id}/settings/ssl for each active, unpaused zone outside Exempt zones.",
            passes_when: "Zones and SSL settings were read in full, at least one non-exempt active zone was evaluated, and every such zone has value == 'strict'.",
            fails_when: "Exempt zones is set (or confirmed none) and at least one non-exempt active zone has SSL mode 'off', 'flexible', or 'full'.",
            insufficient_when: "Zone Read or Zone Settings Read is missing, paging stopped early, no non-exempt active zone exists, a setting was unreadable, or a non-strict zone exists while Exempt zones is unset.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: ALWAYS_USE_HTTPS,
        resource_scope: "Active, unpaused Cloudflare zones in the connected account outside Exempt zones.",
        how_to_fix: "Enable Always Use HTTPS under Zone > SSL/TLS > Edge Certificates for each listed zone. List DNS-only zones in Exempt zones on this test's Settings section, or confirm none.",
        versions: &[RuleVersion {
            version: ALWAYS_USE_HTTPS.version,
            checks: "Lists active zones and reads GET /client/v4/zones/{zone_id}/settings/always_use_https for each active, unpaused zone outside Exempt zones.",
            passes_when: "Zones and Always Use HTTPS settings were read in full, at least one non-exempt active zone was evaluated, and every such zone has value == 'on'.",
            fails_when: "Exempt zones is set (or confirmed none) and at least one non-exempt active zone has value == 'off'.",
            insufficient_when: "Zone Read or Zone Settings Read is missing, paging stopped early, no non-exempt active zone exists, a setting was unreadable, or an 'off' zone exists while Exempt zones is unset.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: MIN_TLS_VERSION,
        resource_scope: "Active, unpaused Cloudflare zones in the connected account outside Exempt zones.",
        how_to_fix: "Set Minimum TLS Version to 1.2 or 1.3 under Zone > SSL/TLS > Edge Certificates for each listed zone (Cloudflare defaults new zones to TLS 1.0). List DNS-only zones in Exempt zones on this test's Settings section, or confirm none.",
        versions: &[RuleVersion {
            version: MIN_TLS_VERSION.version,
            checks: "Lists active zones and reads GET /client/v4/zones/{zone_id}/settings/min_tls_version for each active, unpaused zone outside Exempt zones.",
            passes_when: "Zones and Minimum TLS settings were read in full, at least one non-exempt active zone was evaluated, and every such zone uses '1.2' or '1.3'.",
            fails_when: "Exempt zones is set (or confirmed none) and at least one non-exempt active zone allows TLS '1.0' or '1.1'.",
            insufficient_when: "Zone Read or Zone Settings Read is missing, paging stopped early, no non-exempt active zone exists, a setting was unreadable, or a legacy-TLS zone exists while Exempt zones is unset.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: WAF_MANAGED_RULES_ENABLED,
        resource_scope: "Active, unpaused Cloudflare zones entitled to paid WAF managed rulesets (Pro, Business, or Enterprise).",
        how_to_fix: "Deploy the Cloudflare Managed Ruleset or Cloudflare OWASP Core Ruleset in phase http_request_firewall_managed with a full-zone expression (such as 'true') without disabling it, overriding its action to 'log' or 'skip', or overriding the OWASP scoring rule (6179ae15870a4bb7b2d480d4843b323c) to 'log' or disabled. Free-plan zones lack paid WAF managed rulesets and report insufficient evidence.",
        versions: &[
            RuleVersion {
                version: WAF_MANAGED_RULES_ENABLED.version,
                checks: "Lists active zones, checks zone entitlements and plan tier, and reads the Ruleset Engine http_request_firewall_managed entrypoint (falling back to the account-level entrypoint only for Enterprise-plan zones lacking an enforcing full-zone ruleset, verifying that the account rule expression covers the zone) to verify Cloudflare Managed Ruleset or OWASP Core Ruleset is actively enforcing across all zone traffic, including inspecting OWASP scoring rule (6179ae15870a4bb7b2d480d4843b323c) overrides and full-zone expression scope.",
                passes_when: "Zones, entitlements, and rulesets were read in full, at least one active zone was evaluated, and every active zone is entitled and enforces Cloudflare Managed Ruleset or OWASP Core Ruleset across full zone traffic (with neither ruleset-level nor OWASP scoring-rule monitor-only overrides).",
                fails_when: "Any active zone confirmed to be on Pro, Business, or Enterprise has no active enforcing paid WAF managed ruleset covering full zone traffic (including rulesets disabled, overridden to 'log'/'skip', with the OWASP scoring rule 6179ae15870a4bb7b2d480d4843b323c disabled or set to 'log'/'skip', or scoped to a subset of zone traffic).",
                insufficient_when: "A zone is on the Free plan (out_of_licence), plan entitlements cannot be determined, Zone Read / Zone WAF Read (or Account WAF Read when an Enterprise-plan zone lacks an enforcing zone-level WAF ruleset) is missing, an Enterprise account-level rule expression cannot be proven to cover the zone, or no active zone exists.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: WAF_MANAGED_RULES_ENABLED_V1.version,
                checks: "Lists active zones, checks zone entitlements and plan tier, and reads the Ruleset Engine http_request_firewall_managed entrypoint (falling back to the account-level entrypoint only for Enterprise-plan zones lacking an enforcing zone-level ruleset, verifying that the account rule expression covers the zone) to verify Cloudflare Managed Ruleset or OWASP Core Ruleset is actively enforcing.",
                passes_when: "Zones, entitlements, and rulesets were read in full, at least one active zone was evaluated, and every active zone is entitled and enforces Cloudflare Managed Ruleset or OWASP Core Ruleset.",
                fails_when: "Any active zone confirmed to be on Pro, Business, or Enterprise has no enforcing paid WAF managed ruleset deployed (or disables/overrides it to 'log').",
                insufficient_when: "A zone is on the Free plan (out_of_licence), plan entitlements cannot be determined, Zone Read / Zone WAF Read (or Account WAF Read when an Enterprise-plan zone lacks zone-level WAF) is missing, an Enterprise account-level rule expression cannot be proven to cover the zone, or no active zone exists.",
                ..RuleVersion::BASE
            },
        ],
    },
];

fn valid_email(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.len() < 3 || trimmed.len() > 254 {
        return false;
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return false;
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
}

fn valid_zone_ref(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 253
        && !trimmed.starts_with('.')
        && !trimmed.ends_with('.')
        && !trimmed.contains("..")
        && trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

pub const EXCLUDED_MEMBER_EMAILS: Parameter = Parameter {
    key: "excluded_member_emails",
    label: "Excluded member emails",
    description: "Email addresses of active Cloudflare members excluded from the all-members 2FA check, such as documented SSO-only service accounts.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_email,
    name_hint: "member email address (for example service@example.com)",
    ignore_case: true,
};

pub const SUPER_ADMIN_COUNT_RANGE: Parameter = Parameter {
    key: "super_admin_count_range",
    label: "Super Administrators allowed",
    description: "The fewest and the most active Cloudflare Super Administrators allowed on the account, both ends included.",
    kind: Kind::Range,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const LEAVER_GRACE_DAYS: Parameter = Parameter {
    key: "leaver_grace_days",
    label: "Leaver grace days",
    description: "The whole days after a person's end date that a departed person may still hold a Cloudflare account membership. 0 means the day after the end date.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const REQUIRE_EVENTS_IN_DAYS: Parameter = Parameter {
    key: "require_events_in_days",
    label: "Require audit events within days",
    description: "Optional lookback window in whole days (at least 1) within which at least one Audit Logs v2 event must exist. Leave unset to check only that Audit Logs v2 is active and readable.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const EXEMPT_ZONES: Parameter = Parameter {
    key: "exempt_zones",
    label: "Exempt zones",
    description: "Zone domain names (for example example.com) or zone IDs excluded from this check, such as DNS-only zones.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_zone_ref,
    name_hint: "zone domain name or zone ID",
    ignore_case: true,
};

/// Operator settings registered for the 7 parameterized Cloudflare rules.
pub const PARAMETERS: [RuleParameters; 7] = [
    RuleParameters {
        rule_id: ALL_MEMBERS_2FA.id,
        parameters: &[EXCLUDED_MEMBER_EMAILS],
    },
    RuleParameters {
        rule_id: SUPER_ADMIN_COUNT.id,
        parameters: &[SUPER_ADMIN_COUNT_RANGE],
    },
    RuleParameters {
        rule_id: LEAVERS_REMOVED.id,
        parameters: &[LEAVER_GRACE_DAYS],
    },
    RuleParameters {
        rule_id: AUDIT_LOGS_ACTIVE.id,
        parameters: &[REQUIRE_EVENTS_IN_DAYS],
    },
    RuleParameters {
        rule_id: SSL_MODE_FULL_STRICT.id,
        parameters: &[EXEMPT_ZONES],
    },
    RuleParameters {
        rule_id: ALWAYS_USE_HTTPS.id,
        parameters: &[EXEMPT_ZONES],
    },
    RuleParameters {
        rule_id: MIN_TLS_VERSION.id,
        parameters: &[EXEMPT_ZONES],
    },
];

/// Offline replay judges matching [`PARAMETERS`]. Unparameterized rules have no judge and record
/// neither settings nor judged inputs.
pub const JUDGES: [Judge; 7] = [
    Judge {
        rule_id: ALL_MEMBERS_2FA.id,
        rule_version: ALL_MEMBERS_2FA.version,
        judge: judge_all_members_2fa,
    },
    Judge {
        rule_id: SUPER_ADMIN_COUNT.id,
        rule_version: SUPER_ADMIN_COUNT.version,
        judge: judge_super_admin_count,
    },
    Judge {
        rule_id: LEAVERS_REMOVED.id,
        rule_version: LEAVERS_REMOVED.version,
        judge: judge_leavers_removed,
    },
    Judge {
        rule_id: AUDIT_LOGS_ACTIVE.id,
        rule_version: AUDIT_LOGS_ACTIVE.version,
        judge: judge_audit_logs_active,
    },
    Judge {
        rule_id: SSL_MODE_FULL_STRICT.id,
        rule_version: SSL_MODE_FULL_STRICT.version,
        judge: judge_zone_setting,
    },
    Judge {
        rule_id: ALWAYS_USE_HTTPS.id,
        rule_version: ALWAYS_USE_HTTPS.version,
        judge: judge_zone_setting,
    },
    Judge {
        rule_id: MIN_TLS_VERSION.id,
        rule_version: MIN_TLS_VERSION.version,
        judge: judge_zone_setting,
    },
];

/// Resolved operator settings for all 7 parameterized Cloudflare rules in one run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflareRuleSettings)]
pub struct RuleSettings {
    pub all_members_2fa: Vec<Setting>,
    pub super_admin_count: Vec<Setting>,
    pub leavers_removed: Vec<Setting>,
    pub audit_logs_active: Vec<Setting>,
    pub ssl_mode_full_strict: Vec<Setting>,
    pub always_use_https: Vec<Setting>,
    pub min_tls_version: Vec<Setting>,
}

impl Default for RuleSettings {
    fn default() -> Self {
        Self::defaults()
    }
}

impl RuleSettings {
    pub fn defaults() -> Self {
        Self {
            all_members_2fa: Settings::defaults(PARAMETERS[0].parameters).into_vec(),
            super_admin_count: Settings::defaults(PARAMETERS[1].parameters).into_vec(),
            leavers_removed: Settings::defaults(PARAMETERS[2].parameters).into_vec(),
            audit_logs_active: Settings::defaults(PARAMETERS[3].parameters).into_vec(),
            ssl_mode_full_strict: Settings::defaults(PARAMETERS[4].parameters).into_vec(),
            always_use_https: Settings::defaults(PARAMETERS[5].parameters).into_vec(),
            min_tls_version: Settings::defaults(PARAMETERS[6].parameters).into_vec(),
        }
    }

    pub async fn resolve(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            all_members_2fa: test_settings::resolve(connection, workspace, &PARAMETERS[0])
                .await?
                .into_vec(),
            super_admin_count: test_settings::resolve(connection, workspace, &PARAMETERS[1])
                .await?
                .into_vec(),
            leavers_removed: test_settings::resolve(connection, workspace, &PARAMETERS[2])
                .await?
                .into_vec(),
            audit_logs_active: test_settings::resolve(connection, workspace, &PARAMETERS[3])
                .await?
                .into_vec(),
            ssl_mode_full_strict: test_settings::resolve(connection, workspace, &PARAMETERS[4])
                .await?
                .into_vec(),
            always_use_https: test_settings::resolve(connection, workspace, &PARAMETERS[5])
                .await?
                .into_vec(),
            min_tls_version: test_settings::resolve(connection, workspace, &PARAMETERS[6])
                .await?
                .into_vec(),
        })
    }

    pub fn require_events_in_days(&self) -> Option<u16> {
        Settings::new(self.audit_logs_active.clone()).days(REQUIRE_EVENTS_IN_DAYS.key)
    }
}

/// Why one Cloudflare API read did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CloudflareSourceError)]
pub enum SourceError {
    /// Malformed, expired, or revoked Account API Token: HTTP 401, or a 400 or 403 that names it.
    Authentication,
    /// HTTP 403: valid token missing the required read-only permission.
    PermissionDenied,
    /// Feature or endpoint unavailable on the account or zone's Cloudflare plan.
    OutOfLicence,
    /// HTTP 429: rate limit exceeded and could not be waited out inside the run lease.
    RateLimited,
    /// Paging stopped after earlier pages arrived.
    PaginationGap,
    /// HTTP 404 on a required resource.
    NotFound,
    /// HTTP 5xx, network failure, or timeout.
    Unavailable,
    /// Response could not be decoded as a valid Cloudflare API v4 envelope.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

pub fn coverage_reason(error: SourceError) -> CoverageReason {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CloudflareOutcome)]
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflareAccount)]
pub struct Account {
    pub id: String,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub account_type: Option<String>,
    #[schema(required = true)]
    pub enforce_twofactor: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflareMemberRole)]
pub struct MemberRole {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflarePermissionGroup)]
pub struct PermissionGroup {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflarePolicy)]
pub struct Policy {
    pub id: String,
    #[schema(required = true)]
    pub access: Option<String>,
    pub permission_groups: Vec<PermissionGroup>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflareMember)]
pub struct Member {
    pub id: String,
    pub status: String,
    #[schema(required = true)]
    pub email: Option<String>,
    #[schema(required = true)]
    pub user_id: Option<String>,
    #[schema(required = true)]
    pub user_email: Option<String>,
    #[schema(required = true)]
    pub two_factor_enabled: Option<bool>,
    pub roles: Vec<MemberRole>,
    pub policies: Vec<Policy>,
}

impl Member {
    pub fn is_active(&self) -> bool {
        self.status.trim().eq_ignore_ascii_case("accepted")
    }

    /// Cloudflare left the membership status out, so the member may or may not be active.
    fn status_unstated(&self) -> bool {
        self.status.trim().is_empty()
    }

    pub fn is_active_or_pending(&self) -> bool {
        let status = self.status.trim();
        status.eq_ignore_ascii_case("accepted") || status.eq_ignore_ascii_case("pending")
    }

    pub fn primary_email(&self) -> Option<&str> {
        self.user_email
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .or_else(|| {
                self.email
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
            })
    }

    fn normalized_emails(&self) -> BTreeSet<String> {
        self.user_email
            .iter()
            .chain(&self.email)
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty())
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflareUserGroup)]
pub struct UserGroup {
    pub id: String,
    pub name: String,
    pub policies: Vec<Policy>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflareGroupMember)]
pub struct GroupMember {
    pub id: String,
    #[schema(required = true)]
    pub email: Option<String>,
    #[schema(required = true)]
    pub status: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflareGroupMembersListing)]
pub struct GroupMembersListing {
    pub group_id: String,
    pub group_name: String,
    pub members: Vec<GroupMember>,
    #[schema(required = true)]
    pub error: Option<SourceError>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflareAuditLogsSummary)]
pub struct AuditLogsSummary {
    pub window_since: DateTime<Utc>,
    pub window_before: DateTime<Utc>,
    pub sample_count: u32,
    #[schema(required = true)]
    pub newest_action_time: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub oldest_action_time: Option<DateTime<Utc>>,
    pub actor_contexts: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflareZone)]
pub struct Zone {
    pub id: String,
    pub name: String,
    pub status: String,
    pub paused: bool,
    #[schema(required = true)]
    pub zone_type: Option<String>,
    #[schema(required = true)]
    pub plan_id: Option<String>,
    #[schema(required = true)]
    pub plan_legacy_id: Option<String>,
    #[schema(required = true)]
    pub plan_name: Option<String>,
}

impl Zone {
    /// The listing asks Cloudflare for active zones only, so a zone returned without a status
    /// counts as active rather than dropping out of the check.
    pub fn in_scope(&self) -> bool {
        let status = self.status.trim();
        (status.is_empty() || status.eq_ignore_ascii_case("active"))
            && !self.paused
            && !self.zone_type.as_deref().is_some_and(|kind| {
                let kind = kind.trim();
                kind.eq_ignore_ascii_case("secondary") || kind.eq_ignore_ascii_case("internal")
            })
    }

    /// True when the zone's own plan metadata identifies an Enterprise-plan zone
    /// (`https://developers.cloudflare.com/api/resources/zones/methods/list/`).
    /// Cloudflare account-level WAF rulesets execute exclusively on Enterprise-plan zones
    /// (`cf.zone.plan eq "ENT"`), regardless of `account.type`
    /// (`https://developers.cloudflare.com/waf/account/managed-rulesets/deploy-api/`,
    /// `https://developers.cloudflare.com/api/resources/accounts/methods/get/`).
    pub fn is_enterprise_plan(&self) -> bool {
        if let Some(legacy) = self.plan_legacy_id.as_deref() {
            let lower = legacy.trim().to_ascii_lowercase();
            if !lower.is_empty() {
                if lower == "enterprise"
                    || lower.starts_with("enterprise_")
                    || lower.starts_with("enterprise-")
                    || lower == "ent"
                    || lower.starts_with("ent_")
                    || lower.starts_with("ent-")
                {
                    return true;
                }
                if lower == "free"
                    || lower.starts_with("free_")
                    || lower.starts_with("free-")
                    || lower == "pro"
                    || lower.starts_with("pro_")
                    || lower.starts_with("pro-")
                    || lower == "biz"
                    || lower.starts_with("biz_")
                    || lower.starts_with("biz-")
                    || lower == "business"
                    || lower.starts_with("business_")
                    || lower.starts_with("business-")
                {
                    return false;
                }
            }
        }
        self.plan_name.as_deref().is_some_and(|name| {
            name.split(|ch: char| !ch.is_ascii_alphanumeric())
                .any(|token| token.eq_ignore_ascii_case("enterprise"))
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflareZoneEntitlement)]
pub struct ZoneEntitlement {
    #[schema(required = true)]
    pub id: Option<String>,
    /// Numeric `int64` feature identifier from `GET /client/v4/zones/{zone_id}/entitlements`
    /// (`https://developers.cloudflare.com/api/resources/zones/subresources/entitlements/methods/list/`).
    #[schema(required = true)]
    pub feature_id: Option<i64>,
    #[schema(required = true)]
    pub feature_key: Option<String>,
    #[schema(required = true)]
    pub feature_name: Option<String>,
    #[schema(required = true)]
    pub allocated: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflareZoneSettingValue)]
pub struct ZoneSettingValue {
    #[schema(required = true)]
    pub value: Option<String>,
    #[schema(required = true)]
    pub editable: Option<bool>,
    #[schema(required = true)]
    pub modified_on: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflareWafRuleOverride)]
pub struct WafRuleOverride {
    pub id: String,
    #[schema(required = true)]
    pub enabled: Option<bool>,
    #[schema(required = true)]
    pub action: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflareWafRule)]
pub struct WafRule {
    pub id: String,
    pub action: String,
    #[schema(required = true)]
    pub enabled: Option<bool>,
    #[schema(required = true)]
    pub expression: Option<String>,
    #[schema(required = true)]
    pub ruleset_id: Option<String>,
    #[schema(required = true)]
    pub override_enabled: Option<bool>,
    #[schema(required = true)]
    pub override_action: Option<String>,
    #[serde(default)]
    pub override_rules: Vec<WafRuleOverride>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflareWafRuleset)]
pub struct WafRuleset {
    pub id: String,
    #[schema(required = true)]
    pub version: Option<String>,
    #[schema(required = true)]
    pub last_updated: Option<DateTime<Utc>>,
    pub rules: Vec<WafRule>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflareZoneObservation)]
pub struct ZoneObservation {
    pub zone: Zone,
    pub entitlements: Vec<ZoneEntitlement>,
    #[schema(required = true)]
    pub entitlements_error: Option<SourceError>,
    #[schema(required = true)]
    pub ssl: Option<ZoneSettingValue>,
    #[schema(required = true)]
    pub ssl_error: Option<SourceError>,
    #[schema(required = true)]
    pub always_use_https: Option<ZoneSettingValue>,
    #[schema(required = true)]
    pub always_use_https_error: Option<SourceError>,
    #[schema(required = true)]
    pub min_tls_version: Option<ZoneSettingValue>,
    #[schema(required = true)]
    pub min_tls_version_error: Option<SourceError>,
    pub waf_checked: bool,
    #[schema(required = true)]
    pub waf_ruleset: Option<WafRuleset>,
    #[schema(required = true)]
    pub waf_error: Option<SourceError>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflareStoredRoster)]
pub struct StoredRoster {
    pub provider: Provider,
    pub roster: Roster,
}

impl From<&Recorded> for StoredRoster {
    fn from(recorded: &Recorded) -> Self {
        Self {
            provider: recorded.provider,
            roster: recorded.roster.clone(),
        }
    }
}

/// Everything one Cloudflare run collected, plus the settings and HR roster snapshot it judged with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflareInputs)]
pub struct Inputs {
    pub account_id: String,
    pub started_at: DateTime<Utc>,
    pub observed_at: DateTime<Utc>,
    pub audit_window_since: DateTime<Utc>,
    pub audit_window_before: DateTime<Utc>,
    pub settings: RuleSettings,
    #[schema(required = true)]
    pub roster: Option<StoredRoster>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hr_roster_conflicts: Vec<Provider>,
    #[schema(required = true)]
    pub account: Option<Account>,
    #[schema(required = true)]
    pub account_error: Option<SourceError>,
    pub members: Vec<Member>,
    #[schema(required = true)]
    pub members_error: Option<SourceError>,
    pub user_groups: Vec<UserGroup>,
    #[schema(required = true)]
    pub user_groups_error: Option<SourceError>,
    pub group_members: Vec<GroupMembersListing>,
    #[schema(required = true)]
    pub audit_logs: Option<AuditLogsSummary>,
    #[schema(required = true)]
    pub audit_logs_error: Option<SourceError>,
    pub zones: Vec<ZoneObservation>,
    #[schema(required = true)]
    pub zones_error: Option<SourceError>,
    pub account_waf_checked: bool,
    #[schema(required = true)]
    pub account_waf_ruleset: Option<WafRuleset>,
    #[schema(required = true)]
    pub account_waf_error: Option<SourceError>,
}

impl Inputs {
    /// Every non-plan-gate Cloudflare API error seen during this run.
    pub fn api_errors(&self) -> Vec<SourceError> {
        let mut errors = Vec::new();
        let mut push = |error: Option<SourceError>| {
            if let Some(error) = error
                && error != SourceError::OutOfLicence
            {
                errors.push(error);
            }
        };
        push(self.account_error);
        push(self.members_error);
        push(self.user_groups_error);
        for listing in latest_by_id(&self.group_members, |listing| listing.group_id.as_str()) {
            push(listing.error);
        }
        push(self.audit_logs_error);
        push(self.zones_error);
        for zone in &self.zones {
            push(zone.entitlements_error);
            push(zone.ssl_error);
            push(zone.always_use_https_error);
            push(zone.min_tls_version_error);
            push(zone.waf_error);
        }
        if self.account_waf_checked && self.needs_account_waf_fallback() {
            push(self.account_waf_error);
        }
        errors
    }

    /// True when every Cloudflare API read attempted during the run finished without an API error
    /// (Free-plan `OutOfLicence` gates and unneeded optional Enterprise account-level WAF fallback
    /// errors do not mark the connection incomplete).
    pub fn cloudflare_complete(&self) -> bool {
        self.api_errors().is_empty()
    }

    /// True when at least one in-scope Enterprise-plan zone entitled to paid WAF lacks an
    /// enforcing zone-level paid WAF ruleset (without a zone-level WAF read error), so the
    /// optional Enterprise account-level WAF entrypoint fallback is needed
    /// (`https://developers.cloudflare.com/waf/account/managed-rulesets/deploy-api/`).
    pub fn needs_account_waf_fallback(&self) -> bool {
        latest_by_id(&self.zones, |entry| entry.zone.id.as_str())
            .into_iter()
            .any(|entry| {
                entry.zone.in_scope()
                    && entry.zone.is_enterprise_plan()
                    && entry.entitlements_error != Some(SourceError::PermissionDenied)
                    && zone_waf_entitlement(entry) == WafEntitlement::Entitled
                    && entry.waf_checked
                    && entry.waf_error.is_none()
                    && entry.waf_ruleset.as_ref().is_none_or(|rs| {
                        ruleset_enforces_paid_waf(rs, &entry.zone.name, true).is_empty()
                    })
            })
    }
}

/// Summary of one check produced by a run, stored in `cloudflare_runs.checks` and returned by
/// `GET /api/connectors/cloudflare`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflareCheckSummary)]
pub struct CheckSummary {
    pub rule_id: String,
    pub title: String,
    pub check_id: String,
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
}

/// Stored record of one run: its version, collected inputs, and evaluated outcomes per rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CloudflareReceipt)]
pub struct Receipt {
    pub receipt_version: String,
    pub inputs: Inputs,
    pub outcomes: BTreeMap<String, Outcome>,
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        let outcomes = assess(&inputs);
        Self {
            receipt_version: RECEIPT_VERSION.to_owned(),
            inputs,
            outcomes,
        }
    }

    /// Replays the receipt offline: recomputes all 10 rule outcomes strictly from `self.inputs`,
    /// preserving historical `@1` WAF evaluation semantics for stored `cloudflare-receipt@1`
    /// receipts. Returns `None` for an unknown receipt version.
    pub fn replay(&self) -> Option<BTreeMap<String, Outcome>> {
        match self.receipt_version.as_str() {
            RECEIPT_VERSION => Some(assess(&self.inputs)),
            RECEIPT_VERSION_V1 => Some(assess_v1(&self.inputs)),
            _ => None,
        }
    }
}

/// Whether a Cloudflare role or permission group name represents Super Administrator privileges.
pub(crate) fn is_super_admin_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower == "super administrator - all privileges"
        || lower == "super administrator"
        || lower.starts_with("super administrator -")
}

/// Whether a Cloudflare role or permission group name represents Super Administrator or
/// Administrator privileges (explicitly excluding Read Only administrator roles).
pub(crate) fn is_admin_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    is_super_admin_name(&lower) || lower == "administrator"
}

fn policy_allows(policy: &Policy) -> bool {
    policy
        .access
        .as_deref()
        .is_none_or(|access| !access.trim().eq_ignore_ascii_case("deny"))
}

pub(crate) fn group_grants_admin(group: &UserGroup) -> bool {
    group
        .policies
        .iter()
        .filter(|p| policy_allows(p))
        .any(|p| p.permission_groups.iter().any(|pg| is_admin_name(&pg.name)))
}

fn group_grants_super_admin(group: &UserGroup) -> bool {
    group.policies.iter().filter(|p| policy_allows(p)).any(|p| {
        p.permission_groups
            .iter()
            .any(|pg| is_super_admin_name(&pg.name))
    })
}

/// Deduplicates IAM User Groups by `group.id` (keeping the latest page's view) so duplicate group
/// IDs across pages never fetch `user_group_members` twice or emit duplicate observation keys.
pub(crate) fn unique_user_groups(groups: &[UserGroup]) -> Vec<&UserGroup> {
    latest_by_id(groups, |group| group.id.as_str())
}

/// Whether each of the 4 core permissions was granted on the latest run.
pub fn granted(inputs: &Inputs) -> [(&'static str, Option<bool>); 4] {
    let account_errors = [
        inputs.account_error,
        inputs.members_error,
        inputs.user_groups_error,
        inputs.audit_logs_error,
    ];
    let account_denied = account_errors.contains(&Some(SourceError::PermissionDenied))
        || latest_by_id(&inputs.group_members, |listing| listing.group_id.as_str())
            .into_iter()
            .any(|listing| listing.error == Some(SourceError::PermissionDenied));
    let account_read_any = inputs.account.is_some()
        || !inputs.members.is_empty()
        || inputs.members_error.is_none()
        || !inputs.user_groups.is_empty()
        || inputs.user_groups_error.is_none()
        || inputs.audit_logs.is_some();
    let account_granted = if account_denied {
        Some(false)
    } else if account_read_any {
        Some(true)
    } else {
        None
    };

    let zone_read_denied = inputs.zones_error == Some(SourceError::PermissionDenied)
        || inputs
            .zones
            .iter()
            .any(|zone| zone.entitlements_error == Some(SourceError::PermissionDenied));
    let zone_read_any = inputs.zones_error.is_none() || !inputs.zones.is_empty();
    let zone_read_granted = if zone_read_denied {
        Some(false)
    } else if zone_read_any {
        Some(true)
    } else {
        None
    };

    let zone_settings_denied = inputs.zones.iter().any(|zone| {
        zone.ssl_error == Some(SourceError::PermissionDenied)
            || zone.always_use_https_error == Some(SourceError::PermissionDenied)
            || zone.min_tls_version_error == Some(SourceError::PermissionDenied)
    });
    let zone_settings_any = inputs.zones.iter().any(|zone| {
        zone.ssl.is_some() || zone.always_use_https.is_some() || zone.min_tls_version.is_some()
    });
    let zone_settings_granted = if zone_settings_denied {
        Some(false)
    } else if zone_settings_any {
        Some(true)
    } else {
        None
    };

    let zone_waf_denied = inputs
        .zones
        .iter()
        .any(|zone| zone.waf_error == Some(SourceError::PermissionDenied));
    let zone_waf_any = inputs
        .zones
        .iter()
        .any(|zone| zone.waf_checked && zone.waf_error.is_none());
    let zone_waf_granted = if zone_waf_denied {
        Some(false)
    } else if zone_waf_any {
        Some(true)
    } else {
        None
    };

    [
        (ACCOUNT_SETTINGS_READ, account_granted),
        (ZONE_READ, zone_read_granted),
        (ZONE_SETTINGS_READ, zone_settings_granted),
        (ZONE_WAF_READ, zone_waf_granted),
    ]
}

fn target_for(inputs: &Inputs) -> Target {
    let name = inputs
        .account
        .as_ref()
        .and_then(|account| account.name.as_deref())
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map_or_else(
            || format!("Cloudflare {}", inputs.account_id),
            |name| format!("Cloudflare {name}"),
        );
    Target {
        id: inputs.account_id.clone(),
        name,
    }
}

fn collection_for(
    inputs: &Inputs,
    rule: RuleIdentity,
    scope: Vec<String>,
    window_from: Option<DateTime<Utc>>,
    coverage: Coverage,
) -> Collection {
    Collection {
        rule,
        target: target_for(inputs),
        run: CollectionRun {
            requested_scope: scope,
            window_from,
            as_of: inputs.observed_at,
            collector_version: COLLECTOR_VERSION,
            started_at: inputs.started_at,
            finished_at: inputs.observed_at,
        },
        coverage,
    }
}

fn error_observation(
    key: &str,
    permission: &str,
    what: &str,
    error: SourceError,
    observed_at: DateTime<Utc>,
) -> Observation {
    let (label, detail) = match error {
        SourceError::Authentication => (
            "Authentication failed",
            format!("Cloudflare refused the Account API Token (HTTP 401) while reading {what}."),
        ),
        SourceError::PermissionDenied => (
            "Permission missing",
            format!(
                "Cloudflare refused reading {what} (HTTP 403): the Account API Token lacks {permission}."
            ),
        ),
        SourceError::OutOfLicence => (
            "Plan limitation",
            format!("Cloudflare reported that {what} is unavailable on the current plan."),
        ),
        SourceError::RateLimited => (
            "Rate limited",
            format!("Cloudflare rate limited reading {what} (HTTP 429) before completion."),
        ),
        SourceError::PaginationGap => (
            "Incomplete listing",
            format!("Pagination stopped before every page of {what} was read."),
        ),
        SourceError::NotFound => (
            "Not found",
            format!("Cloudflare returned HTTP 404 while reading {what}."),
        ),
        SourceError::Unavailable => (
            "Source unavailable",
            format!("Cloudflare could not be reached while reading {what}."),
        ),
        SourceError::InvalidResponse => (
            "Invalid response",
            format!("Cloudflare returned an unexpected response while reading {what}."),
        ),
        SourceError::ResponseTooLarge => (
            "Response too large",
            format!(
                "Cloudflare returned a response while reading {what}, but {}.",
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
            ),
        ),
    };
    Observation {
        key: key.to_owned(),
        label: label.to_owned(),
        detail,
        source: SOURCE.to_owned(),
        observed_at,
    }
}

fn listed_names(settings: &Settings, key: &str) -> Option<Vec<String>> {
    match settings.get(key).map(|setting| &setting.state) {
        Some(State::Unset) | None => None,
        Some(_) => settings.names(key),
    }
}

fn format_timestamp(value: DateTime<Utc>) -> String {
    value.format("%-d %b %Y, %H:%M UTC").to_string()
}

fn format_day(value: NaiveDate) -> String {
    value.format("%-d %b %Y").to_string()
}

/// Names the failures by Cloudflare ID, which exceptions match, and by what people call each one:
/// its email or domain, already in the evidence. A gap or one unusable ID rules out resource
/// scope for the entire check, even when other failures are known.
fn name_failures<'a>(
    workspace: &str,
    result: CheckResult,
    kind: &str,
    fully_judged: bool,
    failures: impl Iterator<Item = (&'a str, Option<&'a str>)>,
) -> CheckResult {
    if result.outcome() != ContractOutcome::Failed
        || result.collection().coverage.state() != CoverageState::Complete
        || !fully_judged
    {
        return result;
    }
    let mut resources = Vec::new();
    for (id, name) in failures {
        if resources.len() == FAILING_RESOURCES_MAX
            || id != id.trim()
            || !super::valid_account_id(id)
        {
            return result;
        }
        resources.push(FailingResource::named_or_id(
            format!("{kind}/{id}"),
            name,
            id,
        ));
    }
    portable::without_unfit_resources(workspace, result.with_failing_resources(Some(resources)))
}

/// Bounds a list of per-resource observations inside `portable::MAX_BYTES` using binary search,
/// matching `rippling` and `google_directory`.
fn fit_observations<T>(
    workspace: &str,
    items: &[T],
    build_result: impl Fn(usize) -> CheckResult,
) -> CheckResult {
    let whole = build_result(items.len());
    if items.is_empty() || portable::fits(workspace, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0usize, items.len());
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(workspace, &build_result(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    build_result(fitting)
}

/// Resolved direct and group-inherited admin sources for one active member.
struct AdminMatch<'a> {
    member: &'a Member,
    sources: Vec<String>,
    is_super_admin: bool,
}

/// Says why members Cloudflare returned without a status leave a check undecided.
fn status_unstated_observation(count: usize, observed_at: DateTime<Utc>) -> Observation {
    Observation {
        key: "evidence-gap-members-without-status".to_owned(),
        label: "Evidence gap".to_owned(),
        detail: format!(
            "Cloudflare returned {count} member(s) without a membership status, so whether they have access could not be judged."
        ),
        source: SOURCE.to_owned(),
        observed_at,
    }
}

fn members_without_status(inputs: &Inputs) -> usize {
    latest_by_id(&inputs.members, |member| member.id.as_str())
        .into_iter()
        .filter(|member| member.status_unstated())
        .count()
}

fn resolve_admins<'a>(inputs: &'a Inputs) -> (Vec<AdminMatch<'a>>, Coverage) {
    let mut coverage = Coverage::complete();
    if let Some(error) = inputs.members_error {
        coverage = coverage.and(!inputs.members.is_empty(), coverage_reason(error));
    }
    if let Some(error) = inputs.user_groups_error {
        coverage = coverage.and(!inputs.user_groups.is_empty(), coverage_reason(error));
    }
    let group_members = latest_by_id(&inputs.group_members, |listing| listing.group_id.as_str());
    for listing in &group_members {
        if let Some(error) = listing.error {
            let observed_any = !inputs.members.is_empty() || !listing.members.is_empty();
            coverage = coverage.and(observed_any, coverage_reason(error));
        }
    }

    let groups_by_id: BTreeMap<&str, &UserGroup> =
        latest_by_id(&inputs.user_groups, |group| group.id.as_str())
            .into_iter()
            .map(|group| (group.id.as_str(), group))
            .collect();

    // Map member ID and normalized email -> groups granting admin / super-admin privileges.
    let mut group_admin_by_id: BTreeMap<&str, Vec<(&str, bool)>> = BTreeMap::new();
    let mut group_admin_by_email: BTreeMap<String, Vec<(&str, bool)>> = BTreeMap::new();
    for listing in &group_members {
        let Some(group) = groups_by_id.get(listing.group_id.as_str()) else {
            continue;
        };
        if !group_grants_admin(group) {
            continue;
        }
        let is_super = group_grants_super_admin(group);
        for gm in &listing.members {
            group_admin_by_id
                .entry(gm.id.as_str())
                .or_default()
                .push((group.name.as_str(), is_super));
            if let Some(email) = gm
                .email
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                group_admin_by_email
                    .entry(email.to_ascii_lowercase())
                    .or_default()
                    .push((group.name.as_str(), is_super));
            }
        }
    }

    let mut matches = Vec::new();
    for member in latest_by_id(&inputs.members, |member| member.id.as_str()) {
        if !member.is_active() && !member.status_unstated() {
            continue;
        }
        let mut sources = BTreeSet::new();
        let mut is_super_admin = false;
        for item in &member.roles {
            if is_admin_name(&item.name) {
                sources.insert(format!("direct role {}", item.name.trim()));
                if is_super_admin_name(&item.name) {
                    is_super_admin = true;
                }
            }
        }
        for policy in member.policies.iter().filter(|p| policy_allows(p)) {
            for pg in &policy.permission_groups {
                if is_admin_name(&pg.name) {
                    sources.insert(format!("direct policy {}", pg.name.trim()));
                    if is_super_admin_name(&pg.name) {
                        is_super_admin = true;
                    }
                }
            }
        }
        if let Some(entries) = group_admin_by_id.get(member.id.as_str()) {
            for &(group_name, super_flag) in entries {
                sources.insert(format!("user group {group_name}"));
                if super_flag {
                    is_super_admin = true;
                }
            }
        }
        for email in member.normalized_emails() {
            if let Some(entries) = group_admin_by_email.get(&email) {
                for &(group_name, super_flag) in entries {
                    sources.insert(format!("user group {group_name}"));
                    if super_flag {
                        is_super_admin = true;
                    }
                }
            }
        }
        if !sources.is_empty() && member.status_unstated() {
            coverage = coverage.and(true, CoverageReason::NotStated);
        } else if !sources.is_empty() {
            matches.push(AdminMatch {
                member,
                sources: sources.into_iter().collect(),
                is_super_admin,
            });
        }
    }
    matches.sort_by(|a, b| {
        (a.member.primary_email(), a.member.id.as_str())
            .cmp(&(b.member.primary_email(), b.member.id.as_str()))
    });
    (matches, coverage)
}

// ---------------------------------------------------------------------------
// Rule 1: cloudflare-account-2fa-enforced
// ---------------------------------------------------------------------------

fn check_account_2fa_enforced(inputs: &Inputs) -> CheckResult {
    let observed_at = inputs.observed_at;
    let scope = vec![format!("account:{}", inputs.account_id)];
    if let Some(error) = inputs.account_error {
        let coverage = Coverage::interrupted(false, coverage_reason(error));
        return CheckResult::new(
            collection_for(inputs, ACCOUNT_2FA_ENFORCED, scope, None, coverage),
            ContractOutcome::InsufficientEvidence,
            vec![error_observation(
                "account-error",
                ACCOUNT_SETTINGS_READ,
                &format!("account {}", inputs.account_id),
                error,
                observed_at,
            )],
            format!(
                "Could not verify account-wide 2FA enforcement for Cloudflare account {}.",
                inputs.account_id
            ),
        );
    }
    let Some(account) = &inputs.account else {
        let coverage = Coverage::interrupted(false, CoverageReason::SourceUnavailable);
        return CheckResult::new(
            collection_for(inputs, ACCOUNT_2FA_ENFORCED, scope, None, coverage),
            ContractOutcome::InsufficientEvidence,
            vec![Observation {
                key: "account-missing".to_owned(),
                label: "Account missing".to_owned(),
                detail: format!(
                    "Cloudflare returned no account record for {}.",
                    inputs.account_id
                ),
                source: SOURCE.to_owned(),
                observed_at,
            }],
            format!(
                "Could not verify account-wide 2FA enforcement for Cloudflare account {}.",
                inputs.account_id
            ),
        );
    };
    let account_name = account.name.as_deref().unwrap_or(&account.id);
    let account_type = account.account_type.as_deref().unwrap_or("unknown");
    let (coverage, outcome, status_text) = match account.enforce_twofactor {
        Some(true) => (
            Coverage::complete(),
            ContractOutcome::Passed,
            "settings.enforce_twofactor is true.",
        ),
        Some(false) => (
            Coverage::complete(),
            ContractOutcome::Failed,
            "settings.enforce_twofactor is false.",
        ),
        None => (
            Coverage::interrupted(true, CoverageReason::NotStated),
            ContractOutcome::InsufficientEvidence,
            "settings.enforce_twofactor was omitted or null.",
        ),
    };
    let observations = vec![
        Observation {
            key: "account-2fa-setting".to_owned(),
            label: "Account 2FA enforcement".to_owned(),
            detail: format!(
                "Account {account_name} (id {}, type {account_type}): {status_text}",
                account.id
            ),
            source: format!("{SOURCE}, GET /client/v4/accounts/{}", account.id),
            observed_at,
        },
        Observation {
            key: "email-2fa-caveat".to_owned(),
            label: "2FA factor caveat".to_owned(),
            detail: EMAIL_2FA_CAVEAT.to_owned(),
            source: SOURCE.to_owned(),
            observed_at,
        },
    ];
    CheckResult::new(
        collection_for(inputs, ACCOUNT_2FA_ENFORCED, scope, None, coverage),
        outcome,
        observations,
        format!(
            "Account-wide two-factor authentication enforcement on Cloudflare account {account_name}."
        ),
    )
}

// ---------------------------------------------------------------------------
// Rule 2: cloudflare-admins-2fa
// ---------------------------------------------------------------------------

fn check_admins_2fa(workspace: &str, inputs: &Inputs) -> CheckResult {
    let observed_at = inputs.observed_at;
    let scope = vec![
        format!("account:{}:members", inputs.account_id),
        format!("account:{}:iam/user_groups", inputs.account_id),
    ];
    let (admins, coverage) = resolve_admins(inputs);
    let mut facts = vec![Observation {
        key: "email-2fa-caveat".to_owned(),
        label: "2FA factor caveat".to_owned(),
        detail: EMAIL_2FA_CAVEAT.to_owned(),
        source: SOURCE.to_owned(),
        observed_at,
    }];
    let unstated = members_without_status(inputs);
    if unstated > 0 {
        facts.push(status_unstated_observation(unstated, observed_at));
    }
    if let Some(error) = inputs.members_error {
        facts.push(error_observation(
            "members-error",
            ACCOUNT_SETTINGS_READ,
            "account members",
            error,
            observed_at,
        ));
    }
    if let Some(error) = inputs.user_groups_error {
        facts.push(error_observation(
            "user-groups-error",
            ACCOUNT_SETTINGS_READ,
            "IAM user groups",
            error,
            observed_at,
        ));
    }
    for listing in latest_by_id(&inputs.group_members, |listing| listing.group_id.as_str()) {
        if let Some(error) = listing.error {
            facts.push(error_observation(
                &format!("group-members-error-{}", listing.group_id),
                ACCOUNT_SETTINGS_READ,
                &format!("members of IAM user group {}", listing.group_name),
                error,
                observed_at,
            ));
        }
    }

    let mut enabled_count = 0u32;
    let mut disabled_count = 0u32;
    let mut unknown_count = 0u32;
    for admin in &admins {
        match admin.member.two_factor_enabled {
            Some(true) => enabled_count = enabled_count.saturating_add(1),
            Some(false) => disabled_count = disabled_count.saturating_add(1),
            None => unknown_count = unknown_count.saturating_add(1),
        }
    }

    let evaluated = if disabled_count > 0 {
        ContractOutcome::Failed
    } else if coverage.state() != CoverageState::Complete
        || inputs.members.is_empty()
        || admins.is_empty()
        || unknown_count > 0
    {
        ContractOutcome::InsufficientEvidence
    } else {
        ContractOutcome::Passed
    };

    facts.push(Observation {
        key: "summary".to_owned(),
        label: "Administrators".to_owned(),
        detail: format!(
            "{enabled_count} of {} active administrators have 2FA enabled; {disabled_count} without 2FA, {unknown_count} unknown.",
            admins.len()
        ),
        source: SOURCE.to_owned(),
        observed_at,
    });
    if inputs.members_error.is_none() && admins.is_empty() {
        facts.push(Observation {
            key: "no-admins".to_owned(),
            label: "No administrators found".to_owned(),
            detail: "No active Super Administrator or Administrator was observed in the account."
                .to_owned(),
            source: SOURCE.to_owned(),
            observed_at,
        });
    }

    let mut ordered: Vec<&AdminMatch<'_>> = admins.iter().collect();
    ordered.sort_by_key(|admin| match admin.member.two_factor_enabled {
        Some(false) => 0u8,
        None => 1u8,
        Some(true) => 2u8,
    });

    let result = fit_observations(workspace, &ordered, |kept| {
        let mut observations = facts.clone();
        for admin in &ordered[..kept] {
            let email = admin.member.primary_email().unwrap_or("no email");
            let state = match admin.member.two_factor_enabled {
                Some(true) => "2FA enabled",
                Some(false) => "2FA disabled",
                None => "2FA status absent",
            };
            observations.push(Observation {
                key: format!("admin-{}", admin.member.id),
                label: format!("Administrator {email}"),
                detail: format!(
                    "Member {} (user {}, status {}): {state}; privileges via {}.",
                    admin.member.id,
                    admin.member.user_id.as_deref().unwrap_or("unknown"),
                    admin.member.status,
                    admin.sources.join(", ")
                ),
                source: format!("{SOURCE}, member {}", admin.member.id),
                observed_at,
            });
        }
        if kept < ordered.len() {
            observations.push(Observation {
                key: "admins-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more active administrators are counted in the summary and held in the receipt.",
                    ordered.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at,
            });
        }
        CheckResult::new(
            collection_for(inputs, ADMINS_2FA, scope.clone(), None, coverage.clone()),
            evaluated,
            observations,
            format!(
                "Two-factor authentication of {} active Cloudflare administrators.",
                admins.len()
            ),
        )
    });
    name_failures(
        workspace,
        result,
        "member",
        unknown_count == 0,
        admins.iter().filter_map(|admin| {
            (admin.member.two_factor_enabled == Some(false))
                .then_some((admin.member.id.as_str(), admin.member.primary_email()))
        }),
    )
}

// ---------------------------------------------------------------------------
// Rule 3: cloudflare-all-members-2fa (Parameterized + Judge)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Member2faRef {
    id: String,
    emails: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AllMembers2faInputs {
    listed: u32,
    /// Active members outside excluded emails with 2FA enabled.
    enabled: u32,
    /// Every active member with 2FA disabled, excluded or not.
    disabled: Vec<Member2faRef>,
    /// Every active member with absent 2FA state, excluded or not.
    unknown: Vec<Member2faRef>,
}

impl AllMembers2faInputs {
    fn consistent(&self) -> bool {
        let mut seen = BTreeSet::new();
        for entry in self.disabled.iter().chain(&self.unknown) {
            if entry.id.trim().is_empty() || !seen.insert(entry.id.as_str()) {
                return false;
            }
            if entry.emails.iter().any(|email| email.trim().is_empty()) {
                return false;
            }
        }
        let Ok(disabled_len) = u32::try_from(self.disabled.len()) else {
            return false;
        };
        let Ok(unknown_len) = u32::try_from(self.unknown.len()) else {
            return false;
        };
        self.enabled
            .checked_add(disabled_len)
            .and_then(|count| count.checked_add(unknown_len))
            .is_some_and(|total| total <= self.listed)
    }

    fn outcome(&self, settings: &Settings) -> ContractOutcome {
        let excluded = listed_names(settings, EXCLUDED_MEMBER_EMAILS.key);
        let excluded_slice = excluded.as_deref().unwrap_or_default();
        let is_excluded = |entry: &Member2faRef| {
            entry.emails.iter().any(|email| {
                excluded_slice
                    .iter()
                    .any(|item| item.eq_ignore_ascii_case(email))
            })
        };
        let failing = self.disabled.iter().filter(|e| !is_excluded(e)).count();
        let undecided = self.unknown.iter().filter(|e| !is_excluded(e)).count();
        if self.listed == 0 || (failing > 0 && excluded.is_none()) {
            ContractOutcome::InsufficientEvidence
        } else if failing > 0 {
            ContractOutcome::Failed
        } else if undecided > 0 || self.enabled == 0 {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        }
    }
}

fn judge_all_members_2fa(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS[0].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<AllMembers2faInputs>(judged.judged.clone())
        .ok()
        .filter(AllMembers2faInputs::consistent)?;
    Some(inputs.outcome(&judged.settings))
}

fn check_all_members_2fa(workspace: &str, inputs: &Inputs) -> CheckResult {
    let observed_at = inputs.observed_at;
    let settings = Settings::new(inputs.settings.all_members_2fa.clone());
    let scope = vec![format!("account:{}:members", inputs.account_id)];
    let mut coverage = Coverage::complete();
    if let Some(error) = inputs.members_error {
        coverage = coverage.and(!inputs.members.is_empty(), coverage_reason(error));
    }

    let excluded = listed_names(&settings, EXCLUDED_MEMBER_EMAILS.key);
    let excluded_slice = excluded.as_deref().unwrap_or_default();
    let members = latest_by_id(&inputs.members, |member| member.id.as_str());
    let is_excluded = |member: &Member| {
        member.normalized_emails().iter().any(|email| {
            excluded_slice
                .iter()
                .any(|item| item.eq_ignore_ascii_case(email))
        })
    };

    let mut active_enabled = 0u32;
    let mut undecided_status = 0_usize;
    let mut excluded_count = 0u32;
    let mut disabled = Vec::new();
    let mut unknown = Vec::new();
    let mut non_compliant_members: Vec<&Member> = Vec::new();
    let mut excluded_members: Vec<&Member> = Vec::new();

    for member in &members {
        if !member.is_active() && !member.status_unstated() {
            continue;
        }
        let emails: Vec<String> = member.normalized_emails().into_iter().collect();
        if member.status_unstated()
            && member.two_factor_enabled != Some(true)
            && !is_excluded(member)
        {
            undecided_status += 1;
        }
        // Without a status nobody can say that a member who lacks 2FA has access at all.
        let two_factor = member
            .two_factor_enabled
            .filter(|enabled| *enabled || !member.status_unstated());
        match two_factor {
            Some(true) => {
                if is_excluded(member) {
                    excluded_count = excluded_count.saturating_add(1);
                    excluded_members.push(member);
                } else {
                    active_enabled = active_enabled.saturating_add(1);
                }
            }
            Some(false) => {
                disabled.push(Member2faRef {
                    id: member.id.clone(),
                    emails,
                });
                if is_excluded(member) {
                    excluded_count = excluded_count.saturating_add(1);
                    excluded_members.push(member);
                } else {
                    non_compliant_members.push(member);
                }
            }
            None => {
                unknown.push(Member2faRef {
                    id: member.id.clone(),
                    emails,
                });
                if is_excluded(member) {
                    excluded_count = excluded_count.saturating_add(1);
                    excluded_members.push(member);
                } else {
                    non_compliant_members.push(member);
                }
            }
        }
    }

    let judged_inputs = AllMembers2faInputs {
        listed: u32::try_from(members.len()).unwrap_or(u32::MAX),
        enabled: active_enabled,
        disabled,
        unknown,
    };
    let evaluated = judged_inputs.outcome(&settings);
    let judged_value = serde_json::to_value(&judged_inputs).unwrap_or_default();

    let mut facts = vec![
        Observation {
            key: "email-2fa-caveat".to_owned(),
            label: "2FA factor caveat".to_owned(),
            detail: EMAIL_2FA_CAVEAT.to_owned(),
            source: SOURCE.to_owned(),
            observed_at,
        },
        Observation {
            key: "summary".to_owned(),
            label: "Active members".to_owned(),
            detail: format!(
                "{active_enabled} active non-excluded members have 2FA enabled; {} without 2FA or unknown; {excluded_count} excluded.",
                non_compliant_members.len()
            ),
            source: SOURCE.to_owned(),
            observed_at,
        },
    ];
    if undecided_status > 0 {
        coverage = coverage.and(true, CoverageReason::NotStated);
        facts.push(status_unstated_observation(undecided_status, observed_at));
    }
    if let Some(error) = inputs.members_error {
        facts.push(error_observation(
            "members-error",
            ACCOUNT_SETTINGS_READ,
            "account members",
            error,
            observed_at,
        ));
    }
    if excluded.is_none() && !judged_inputs.disabled.is_empty() {
        let observed_any = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed_any, CoverageReason::SettingNotSet);
        facts.push(Observation {
            key: "missing-setting-excluded-member-emails".to_owned(),
            label: "Setting not set".to_owned(),
            detail: format!(
                "{} is not set, and {} active members lack 2FA; any of them could be an excluded exception. Set it on this test's page, or confirm none.",
                EXCLUDED_MEMBER_EMAILS.label,
                judged_inputs.disabled.len()
            ),
            source: SETTINGS_SOURCE.to_owned(),
            observed_at,
        });
    }

    let mut listed_items: Vec<(&Member, bool)> = non_compliant_members
        .iter()
        .copied()
        .map(|member| (member, false))
        .chain(excluded_members.into_iter().map(|member| (member, true)))
        .collect();
    listed_items.sort_by(|a, b| {
        (a.1, a.0.primary_email(), a.0.id.as_str()).cmp(&(
            b.1,
            b.0.primary_email(),
            b.0.id.as_str(),
        ))
    });

    let result = fit_observations(workspace, &listed_items, |kept| {
        let mut observations = facts.clone();
        for &(member, was_excluded) in &listed_items[..kept] {
            let email = member.primary_email().unwrap_or("no email");
            let state = match member.two_factor_enabled {
                Some(true) => "2FA enabled",
                Some(false) => "2FA disabled",
                None => "2FA status absent",
            };
            let suffix = if was_excluded {
                " (excluded by operator setting)"
            } else {
                ""
            };
            observations.push(Observation {
                key: format!("member-{}", member.id),
                label: if was_excluded {
                    format!("Excluded member {email}")
                } else {
                    format!("Member {email}")
                },
                detail: format!(
                    "Member {} (user {}, status {}): {state}{suffix}.",
                    member.id,
                    member.user_id.as_deref().unwrap_or("unknown"),
                    member.status
                ),
                source: format!("{SOURCE}, member {}", member.id),
                observed_at,
            });
        }
        if kept < listed_items.len() {
            observations.push(Observation {
                key: "members-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more members without 2FA or excluded are counted above and held in the receipt.",
                    listed_items.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at,
            });
        }
        CheckResult::new(
            collection_for(
                inputs,
                ALL_MEMBERS_2FA,
                scope.clone(),
                None,
                coverage.clone(),
            ),
            evaluated,
            observations,
            format!(
                "Two-factor authentication across {} Cloudflare account members.",
                members.len()
            ),
        )
        .with_blocking_settings([EXCLUDED_MEMBER_EMAILS.key])
        .with_judged(judged_value.clone())
        .with_settings(settings.clone())
    });
    name_failures(
        workspace,
        result,
        "member",
        non_compliant_members
            .iter()
            .all(|member| member.two_factor_enabled.is_some()),
        non_compliant_members
            .iter()
            .map(|member| (member.id.as_str(), member.primary_email())),
    )
}

// ---------------------------------------------------------------------------
// Rule 4: cloudflare-super-admin-count (Parameterized + Judge)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SuperAdminCountInputs {
    complete: bool,
    listed: u32,
    super_admins: u32,
}

impl SuperAdminCountInputs {
    fn consistent(&self) -> bool {
        self.super_admins <= self.listed
    }

    fn outcome(&self, settings: &Settings) -> ContractOutcome {
        let Some((min, max)) = settings.range(SUPER_ADMIN_COUNT_RANGE.key) else {
            return ContractOutcome::InsufficientEvidence;
        };
        if self.listed == 0 {
            return ContractOutcome::InsufficientEvidence;
        }
        if self.super_admins > u32::from(max) {
            ContractOutcome::Failed
        } else if !self.complete {
            ContractOutcome::InsufficientEvidence
        } else if self.super_admins < u32::from(min) {
            ContractOutcome::Failed
        } else {
            ContractOutcome::Passed
        }
    }
}

fn judge_super_admin_count(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS[1].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<SuperAdminCountInputs>(judged.judged.clone())
        .ok()
        .filter(SuperAdminCountInputs::consistent)?;
    Some(inputs.outcome(&judged.settings))
}

fn check_super_admin_count(workspace: &str, inputs: &Inputs) -> CheckResult {
    let observed_at = inputs.observed_at;
    let settings = Settings::new(inputs.settings.super_admin_count.clone());
    let scope = vec![
        format!("account:{}:members", inputs.account_id),
        format!("account:{}:iam/user_groups", inputs.account_id),
    ];
    let (admins, mut coverage) = resolve_admins(inputs);
    let super_admins: Vec<&AdminMatch<'_>> =
        admins.iter().filter(|admin| admin.is_super_admin).collect();
    let listed =
        u32::try_from(latest_by_id(&inputs.members, |m| m.id.as_str()).len()).unwrap_or(u32::MAX);
    let count = u32::try_from(super_admins.len()).unwrap_or(u32::MAX);
    let judged_inputs = SuperAdminCountInputs {
        complete: coverage.state() == CoverageState::Complete,
        listed,
        super_admins: count,
    };
    let evaluated = judged_inputs.outcome(&settings);
    let judged_value = serde_json::to_value(&judged_inputs).unwrap_or_default();

    let range_text = settings.range(SUPER_ADMIN_COUNT_RANGE.key).map_or_else(
        || "not set".to_owned(),
        |(min, max)| format!("{min} to {max}"),
    );

    let mut facts = vec![Observation {
        key: "summary".to_owned(),
        label: "Super Administrators".to_owned(),
        detail: format!(
            "{count} active Super Administrators observed (allowed range: {range_text})."
        ),
        source: SOURCE.to_owned(),
        observed_at,
    }];
    if settings.range(SUPER_ADMIN_COUNT_RANGE.key).is_none() {
        let observed_any = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed_any, CoverageReason::SettingNotSet);
        facts.push(Observation {
            key: "missing-setting-super-admin-range".to_owned(),
            label: "Setting not set".to_owned(),
            detail: format!(
                "{} is not set on this test's Settings page, so the Super Administrator count cannot be judged.",
                SUPER_ADMIN_COUNT_RANGE.label
            ),
            source: SETTINGS_SOURCE.to_owned(),
            observed_at,
        });
    }
    let unstated = members_without_status(inputs);
    if unstated > 0 {
        facts.push(status_unstated_observation(unstated, observed_at));
    }
    if let Some(error) = inputs.members_error {
        facts.push(error_observation(
            "members-error",
            ACCOUNT_SETTINGS_READ,
            "account members",
            error,
            observed_at,
        ));
    }
    if let Some(error) = inputs.user_groups_error {
        facts.push(error_observation(
            "user-groups-error",
            ACCOUNT_SETTINGS_READ,
            "IAM user groups",
            error,
            observed_at,
        ));
    }
    for listing in latest_by_id(&inputs.group_members, |listing| listing.group_id.as_str()) {
        if let Some(error) = listing.error {
            facts.push(error_observation(
                &format!("group-members-error-{}", listing.group_id),
                ACCOUNT_SETTINGS_READ,
                &format!("members of IAM user group {}", listing.group_name),
                error,
                observed_at,
            ));
        }
    }

    fit_observations(workspace, &super_admins, |kept| {
        let mut observations = facts.clone();
        for admin in &super_admins[..kept] {
            let email = admin.member.primary_email().unwrap_or("no email");
            observations.push(Observation {
                key: format!("super-admin-{}", admin.member.id),
                label: format!("Super Administrator {email}"),
                detail: format!(
                    "Member {} (status {}): granted via {}.",
                    admin.member.id,
                    admin.member.status,
                    admin.sources.join(", ")
                ),
                source: format!("{SOURCE}, member {}", admin.member.id),
                observed_at,
            });
        }
        if kept < super_admins.len() {
            observations.push(Observation {
                key: "super-admins-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more active Super Administrators are counted above and held in the receipt.",
                    super_admins.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at,
            });
        }
        CheckResult::new(
            collection_for(
                inputs,
                SUPER_ADMIN_COUNT,
                scope.clone(),
                None,
                coverage.clone(),
            ),
            evaluated,
            observations,
            format!("{count} active Cloudflare Super Administrators (allowed: {range_text})."),
        )
        .with_blocking_settings([SUPER_ADMIN_COUNT_RANGE.key])
        .with_judged(judged_value.clone())
        .with_settings(settings.clone())
    })
}

// ---------------------------------------------------------------------------
// Rule 5: cloudflare-leavers-removed (Parameterized + Judge; PR #266 parity)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LeaverStanding {
    NoAccount,
    StillMemberAfterGrace,
    NotDue,
    GraceNotSet,
    NoEndDate,
    NoWorkEmail,
    Ambiguous,
    /// No email-bearing Cloudflare member matched, but one or more members lacked a status, or
    /// were active or pending without a non-empty email, so removal cannot be confirmed.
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
        if self == Self::StillMemberAfterGrace {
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

struct EvaluatedLeaver<'a> {
    person: &'a Person,
    members: Vec<&'a Member>,
    standing: LeaverStanding,
}

fn leaver_due(end: NaiveDate, grace: u32, today: NaiveDate) -> bool {
    end.checked_add_days(Days::new(u64::from(grace)))
        .is_some_and(|last| last < today)
}

fn still_member_standing(
    end: Option<NaiveDate>,
    grace: Option<u32>,
    today: NaiveDate,
) -> LeaverStanding {
    match (end, grace) {
        (None, _) => LeaverStanding::NoEndDate,
        (Some(end), Some(days)) if leaver_due(end, days, today) => {
            LeaverStanding::StillMemberAfterGrace
        }
        (Some(_), Some(_)) => LeaverStanding::NotDue,
        (Some(end), None) if !leaver_due(end, 0, today) => LeaverStanding::NotDue,
        (Some(_), None) => LeaverStanding::GraceNotSet,
    }
}

fn leaver_verdict(standings: impl IntoIterator<Item = LeaverStanding>) -> ContractOutcome {
    let (mut failed, mut undecided, mut passed) = (false, false, false);
    for standing in standings {
        failed |= standing == LeaverStanding::StillMemberAfterGrace;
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
    passed: usize,
    undecided: usize,
    still_member: BTreeMap<NaiveDate, usize>,
}

impl LeaverInputs {
    fn consistent(&self) -> bool {
        self.still_member.values().all(|&count| count > 0)
            && self
                .still_member
                .values()
                .try_fold(self.passed, |total, &count| total.checked_add(count))
                .and_then(|total| total.checked_add(self.undecided))
                .is_some()
    }

    fn outcome(&self, grace: Option<u32>, today: NaiveDate) -> ContractOutcome {
        let passed = (self.passed > 0).then_some(LeaverStanding::NoAccount);
        let undecided = (self.undecided > 0).then_some(LeaverStanding::NoEndDate);
        leaver_verdict(
            passed.into_iter().chain(undecided).chain(
                self.still_member
                    .keys()
                    .map(|&end| still_member_standing(Some(end), grace, today)),
            ),
        )
    }
}

fn judge_leavers_removed(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS[2].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<LeaverInputs>(judged.judged.clone())
        .ok()
        .filter(LeaverInputs::consistent)?;
    let grace = judged.settings.days(LEAVER_GRACE_DAYS.key).map(u32::from);
    Some(inputs.outcome(grace, judged.finished_at.date_naive()))
}

fn roster_observation(recorded: &StoredRoster, observed_at: DateTime<Utc>) -> Observation {
    let source = recorded.roster.source_label(recorded.provider);
    let leavers = recorded
        .roster
        .people
        .iter()
        .filter(|person| person.status == Status::Leaver)
        .count();
    let detail = if recorded.roster.complete {
        if recorded.roster.conflicts.is_empty() {
            format!(
                "Read from {source} on {}: {} people, {leavers} recorded as having left.",
                format_timestamp(recorded.roster.as_of),
                recorded.roster.people.len()
            )
        } else {
            let conflicts = recorded.roster.conflicts.len();
            format!(
                "Read from {source} on {}: {} people, {leavers} recorded as having left, and {conflicts} conflicting HR {}.",
                format_timestamp(recorded.roster.as_of),
                recorded.roster.people.len(),
                if conflicts == 1 { "record" } else { "records" },
            )
        }
    } else {
        format!(
            "Read from {source} on {}, {}.",
            format_timestamp(recorded.roster.as_of),
            recorded.roster.shortfall(recorded.provider)
        )
    };
    Observation {
        key: "roster".to_owned(),
        label: "People roster".to_owned(),
        detail,
        source: format!("{source} people roster"),
        observed_at,
    }
}

fn check_leavers_removed(workspace: &str, inputs: &Inputs) -> CheckResult {
    let observed_at = inputs.observed_at;
    let settings = Settings::new(inputs.settings.leavers_removed.clone());
    let scope = vec![
        format!("account:{}:members", inputs.account_id),
        "hr_roster".to_owned(),
    ];
    let not_judged = |coverage: Coverage, gap: Observation, description: String| {
        let mut facts = vec![gap];
        if let Some(recorded) = &inputs.roster {
            facts.push(roster_observation(recorded, observed_at));
        }
        CheckResult::new(
            collection_for(inputs, LEAVERS_REMOVED, scope.clone(), None, coverage),
            ContractOutcome::InsufficientEvidence,
            facts,
            description,
        )
        .with_judged(serde_json::to_value(LeaverInputs::default()).unwrap_or_default())
        .with_settings(settings.clone())
    };

    if let Some(error) = inputs.members_error {
        return not_judged(
            Coverage::interrupted(!inputs.members.is_empty(), coverage_reason(error)),
            error_observation(
                "evidence-gap",
                ACCOUNT_SETTINGS_READ,
                "account members",
                error,
                observed_at,
            ),
            format!(
                "Could not judge Cloudflare memberships of departed personnel for account {}.",
                inputs.account_id
            ),
        );
    }

    if !inputs.hr_roster_conflicts.is_empty() {
        let detail = crate::hr_roster::multiple_sources_detail(&inputs.hr_roster_conflicts);
        return not_judged(
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            Observation {
                key: "evidence-gap-roster".to_owned(),
                label: "Evidence gap".to_owned(),
                detail: detail.clone(),
                source: "Open Compliance people roster".to_owned(),
                observed_at,
            },
            format!(
                "Could not judge Cloudflare memberships of departed personnel for account {}: {detail}",
                inputs.account_id
            ),
        );
    }

    let Some(recorded) = inputs
        .roster
        .as_ref()
        .filter(|recorded| recorded.roster.complete)
    else {
        let detail = match &inputs.roster {
            None => "This workspace has no people list. Choose a source of people under People, Source, and run this check again.".to_owned(),
            Some(recorded) if !recorded.roster.sources.is_empty() => {
                crate::hr_roster::incomplete_roster_detail(&Recorded {
                    provider: recorded.provider,
                    roster: recorded.roster.clone(),
                })
            }
            Some(recorded) => format!(
                "The latest people roster, read from {} on {}, was not read in full. Run {} again once it can read the whole roster, and run this check again.",
                crate::hr_roster::source_name(recorded.provider),
                format_timestamp(recorded.roster.as_of),
                crate::hr_roster::source_name(recorded.provider),
            ),
        };
        return not_judged(
            Coverage::interrupted(
                false,
                crate::connector_contract::leavers::roster_gap_reason(inputs.roster.is_some()),
            ),
            Observation {
                key: "evidence-gap-roster".to_owned(),
                label: "Evidence gap".to_owned(),
                detail,
                source: "Open Compliance people roster".to_owned(),
                observed_at,
            },
            format!(
                "Could not judge Cloudflare memberships of departed personnel for account {}: no complete HR roster.",
                inputs.account_id
            ),
        );
    };

    let members = latest_by_id(&inputs.members, |member| member.id.as_str());
    if members.is_empty() {
        return not_judged(
            Coverage::interrupted(false, CoverageReason::NotStated),
            Observation {
                key: "evidence-gap-members".to_owned(),
                label: "Evidence gap".to_owned(),
                detail: format!(
                    "Cloudflare account {} returned no members, so departed personnel cannot be matched.",
                    inputs.account_id
                ),
                source: SOURCE.to_owned(),
                observed_at,
            },
            format!(
                "Could not judge Cloudflare memberships of departed personnel for account {}: member list is empty.",
                inputs.account_id
            ),
        );
    }

    let grace = settings.days(LEAVER_GRACE_DAYS.key).map(u32::from);
    let today = observed_at.date_naive();
    let source = recorded.roster.source_label(recorded.provider);

    // https://developers.cloudflare.com/api/resources/accounts/subresources/members/methods/list/
    // Both `email` and `user.email` are optional; active or pending Cloudflare members lacking a
    // non-empty email cannot be matched to HR leavers and must prevent a false `Passed` verdict.
    let mut by_email: BTreeMap<String, Vec<&Member>> = BTreeMap::new();
    let mut members_without_email: Vec<&Member> = Vec::new();
    let mut members_without_status = 0_usize;
    for &member in &members {
        if member.status_unstated() {
            members_without_status += 1;
            continue;
        }
        if !member.is_active_or_pending() {
            continue;
        }
        let emails = member.normalized_emails();
        if emails.is_empty() {
            members_without_email.push(member);
            continue;
        }
        for address in emails {
            by_email.entry(address).or_default().push(member);
        }
    }

    // Reserve `Ambiguous` for HR-side collisions only (multiple HR roster people sharing a work
    // email or reaching the same Cloudflare member). Cloudflare has no suspended-member state
    // (`accepted` and `pending` both represent live or pending access,
    // https://developers.cloudflare.com/api/resources/accounts/subresources/members/methods/list/),
    // so a single HR leaver matching multiple active/pending Cloudflare records is unremoved
    // access and fails once past grace.
    let mut hr_email_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut hr_member_holders: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for person in &recorded.roster.people {
        if let Some(key) = person.key(MatchKey::WorkEmail) {
            if let Some(matched) = by_email.get(&key) {
                for member in matched {
                    hr_member_holders
                        .entry(member.id.as_str())
                        .or_default()
                        .insert(format!("person:{}", person.id));
                }
            }
            *hr_email_counts.entry(key).or_default() += 1;
        }
    }
    for (index, conflict) in recorded.roster.conflicts.iter().enumerate() {
        let key = conflict.work_email.trim().to_ascii_lowercase();
        if !key.is_empty() {
            if let Some(matched) = by_email.get(&key) {
                for member in matched {
                    hr_member_holders
                        .entry(member.id.as_str())
                        .or_default()
                        .insert(format!("conflict:{index}"));
                }
            }
            *hr_email_counts.entry(key).or_default() += 1;
        }
    }

    let mut leavers: Vec<EvaluatedLeaver<'_>> = recorded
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
            if matched.iter().any(|member| {
                hr_member_holders
                    .get(member.id.as_str())
                    .is_some_and(|people| people.len() > 1)
            }) {
                return EvaluatedLeaver {
                    person,
                    members: matched,
                    standing: LeaverStanding::Ambiguous,
                };
            }
            let standing = if matched.is_empty() {
                if members_without_email.is_empty() && members_without_status == 0 {
                    LeaverStanding::NoAccount
                } else {
                    LeaverStanding::MissingMemberEmail
                }
            } else {
                still_member_standing(person.end_date, grace, today)
            };
            EvaluatedLeaver {
                person,
                members: matched,
                standing,
            }
        })
        .collect();

    leavers.sort_by(|a, b| {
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

    let conflicts = recorded.roster.conflicts.len();
    let mut judged_inputs = LeaverInputs {
        undecided: conflicts,
        ..LeaverInputs::default()
    };
    for leaver in &leavers {
        match leaver.standing {
            LeaverStanding::NoAccount => judged_inputs.passed += 1,
            LeaverStanding::NoWorkEmail
            | LeaverStanding::Ambiguous
            | LeaverStanding::NoEndDate
            | LeaverStanding::MissingMemberEmail => {
                judged_inputs.undecided = judged_inputs.undecided.saturating_add(1);
            }
            LeaverStanding::StillMemberAfterGrace
            | LeaverStanding::NotDue
            | LeaverStanding::GraceNotSet => {
                if let Some(end) = leaver.person.end_date {
                    *judged_inputs.still_member.entry(end).or_default() += 1;
                }
            }
        }
    }
    let evaluated = judged_inputs.outcome(grace, today);
    let count = |standing: LeaverStanding| {
        leavers
            .iter()
            .filter(|leaver| leaver.standing == standing)
            .count()
    };
    let total = leavers.len();
    let undecided_count = leavers.iter().filter(|l| l.standing.undecided()).count();
    let waiting = count(LeaverStanding::GraceNotSet);
    let mut coverage = Coverage::complete();
    if waiting > 0 {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
    }
    if total > 0 && (!members_without_email.is_empty() || members_without_status > 0) {
        coverage = coverage.and(!by_email.is_empty(), CoverageReason::NotStated);
    }

    let summary_detail = if conflicts == 0 {
        format!(
            "{} of {total} people who left were judged. Removed: {}. Still on Cloudflare after grace days: {}. Not due yet: {}. Undecided: {undecided_count}.",
            count(LeaverStanding::NoAccount) + count(LeaverStanding::StillMemberAfterGrace),
            count(LeaverStanding::NoAccount),
            count(LeaverStanding::StillMemberAfterGrace),
            count(LeaverStanding::NotDue),
        )
    } else {
        format!(
            "{} of {total} people who left were judged. Removed: {}. Still on Cloudflare after grace days: {}. Not due yet: {}. Undecided: {undecided_count}. Conflicting HR records: {conflicts}.",
            count(LeaverStanding::NoAccount) + count(LeaverStanding::StillMemberAfterGrace),
            count(LeaverStanding::NoAccount),
            count(LeaverStanding::StillMemberAfterGrace),
            count(LeaverStanding::NotDue),
        )
    };
    let mut facts = vec![
        roster_observation(recorded, observed_at),
        Observation {
            key: "summary".to_owned(),
            label: "People who left".to_owned(),
            detail: summary_detail,
            source: format!("{SOURCE} and the {source} people roster"),
            observed_at,
        },
    ];
    if !members_without_email.is_empty() {
        let listed_ids: Vec<&str> = members_without_email
            .iter()
            .take(5)
            .map(|member| member.id.as_str())
            .collect();
        let more = members_without_email.len().saturating_sub(listed_ids.len());
        let suffix = if more > 0 {
            format!(" (and {more} more)")
        } else {
            String::new()
        };
        facts.push(Observation {
            key: "evidence-gap-members-without-email".to_owned(),
            label: "Evidence gap".to_owned(),
            detail: format!(
                "{} active or pending Cloudflare {} no non-empty email address ({}{suffix}), so unmatched departed personnel cannot be proven removed.",
                members_without_email.len(),
                if members_without_email.len() == 1 {
                    "member has"
                } else {
                    "members have"
                },
                listed_ids.join(", "),
            ),
            source: SOURCE.to_owned(),
            observed_at,
        });
    }
    if members_without_status > 0 {
        facts.push(status_unstated_observation(
            members_without_status,
            observed_at,
        ));
    }
    if waiting > 0 {
        facts.push(Observation {
            key: "missing-setting-grace-days".to_owned(),
            label: "Evidence gap".to_owned(),
            detail: format!(
                "{} is not set, so {waiting} {} who left and still hold a Cloudflare membership after their end date {} undecided. Set it on this test's page and run again.",
                LEAVER_GRACE_DAYS.label,
                if waiting == 1 { "person" } else { "people" },
                if waiting == 1 { "is" } else { "are" },
            ),
            source: SETTINGS_SOURCE.to_owned(),
            observed_at,
        });
    }
    if total == 0 && conflicts == 0 {
        facts.push(Observation {
            key: "summary-nobody-left".to_owned(),
            label: "Nothing to check".to_owned(),
            detail: format!("The {source} roster records nobody who has left."),
            source: format!("{source} people roster"),
            observed_at,
        });
    }

    let conflict_facts =
        crate::hr_roster::conflict_observations(&recorded.roster.conflicts, observed_at);
    let failing_count = leavers
        .iter()
        .take_while(|leaver| leaver.standing.order() == 0)
        .count();
    let listable_total = total.saturating_add(conflict_facts.len());
    let judged_value = serde_json::to_value(&judged_inputs).unwrap_or_default();
    let result = fit_within_export(workspace, listable_total, |kept| {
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
        for leaver in &leavers[..kept_leavers] {
            let person_source = leaver.person.source_label(recorded.provider);
            let email = leaver
                .person
                .work_email
                .as_deref()
                .unwrap_or("no work email");
            let left = leaver.person.end_date.map_or_else(
                || "with no end date recorded".to_owned(),
                |end| format!("on {}", format_day(end)),
            );
            let member_status = if leaver.members.is_empty() {
                "unknown".to_owned()
            } else {
                leaver
                    .members
                    .iter()
                    .map(|member| member.status.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let (label, detail) = match leaver.standing {
                LeaverStanding::StillMemberAfterGrace => (
                    "Membership still present",
                    format!(
                        "{email} left {left}. Cloudflare membership (status {member_status}) is still present {} days after the end date, past {} grace days.",
                        leaver
                            .person
                            .end_date
                            .map_or(0, |end| (today - end).num_days()),
                        grace.unwrap_or_default(),
                    ),
                ),
                LeaverStanding::NoAccount => (
                    "No membership",
                    format!(
                        "{email} left {left}. No Cloudflare account membership matches this email."
                    ),
                ),
                LeaverStanding::MissingMemberEmail => (
                    "Undecided",
                    format!(
                        "{email} left {left}. No active or pending Cloudflare membership matches this address, but {} Cloudflare member(s) came without an email address or a status, so removal cannot be confirmed.",
                        members_without_email.len() + members_without_status,
                    ),
                ),
                LeaverStanding::NotDue => (
                    "Not due yet",
                    format!(
                        "{email} left {left}. Cloudflare membership (status {member_status}) is within the grace window."
                    ),
                ),
                LeaverStanding::GraceNotSet => (
                    "Undecided",
                    format!(
                        "{email} left {left}. Cloudflare membership (status {member_status}) is still present and Leaver grace days is not set."
                    ),
                ),
                LeaverStanding::NoEndDate => (
                    "Undecided",
                    format!(
                        "{email} is recorded as having left {left} and still holds a Cloudflare membership (status {member_status})."
                    ),
                ),
                LeaverStanding::NoWorkEmail => (
                    "Undecided",
                    format!(
                        "A person recorded as having left {left} has no work email in {person_source}, so no Cloudflare membership can be matched."
                    ),
                ),
                LeaverStanding::Ambiguous => (
                    "Undecided",
                    format!(
                        "{email} left {left}. More than one person on the HR roster shares this email or matches the same Cloudflare member."
                    ),
                ),
            };
            let obs_source = if leaver.members.is_empty() {
                format!("{person_source} person {}", leaver.person.id)
            } else {
                let ids = leaver
                    .members
                    .iter()
                    .map(|member| member.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(
                    "{person_source} person {}; {SOURCE}, member {ids}",
                    leaver.person.id
                )
            };
            observations.push(Observation {
                key: format!("who-left-{}-{}", leaver.standing.order(), leaver.person.id),
                label: label.to_owned(),
                detail,
                source: obs_source,
                observed_at,
            });
        }
        if kept_leavers < total {
            observations.push(Observation {
                key: "unlisted-leavers".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more people who left are counted in the summary and held in the receipt.",
                    total - kept_leavers
                ),
                source: format!("{source} people roster"),
                observed_at,
            });
        }
        CheckResult::new(
            collection_for(
                inputs,
                LEAVERS_REMOVED,
                scope.clone(),
                None,
                coverage.clone(),
            ),
            evaluated,
            observations,
            format!(
                "Cloudflare account memberships of the {total} people who left from the {source} roster."
            ),
        )
        .with_blocking_settings([LEAVER_GRACE_DAYS.key])
        .with_judged(judged_value.clone())
        .with_settings(settings.clone())
    });
    name_failures(
        workspace,
        result,
        "member",
        conflicts == 0 && undecided_count == 0,
        leavers
            .iter()
            .filter(|leaver| leaver.standing == LeaverStanding::StillMemberAfterGrace)
            .flat_map(|leaver| {
                leaver
                    .members
                    .iter()
                    .map(|member| (member.id.as_str(), member.primary_email()))
            }),
    )
}

// ---------------------------------------------------------------------------
// Rule 6: cloudflare-audit-logs-active (Parameterized + Judge)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuditLogsInputs {
    readable: bool,
    window_since: DateTime<Utc>,
    window_before: DateTime<Utc>,
    sample_count: u32,
    newest_action_time: Option<DateTime<Utc>>,
}

impl AuditLogsInputs {
    fn consistent(&self) -> bool {
        if self.window_since >= self.window_before {
            return false;
        }
        if !self.readable {
            return self.sample_count == 0 && self.newest_action_time.is_none();
        }
        if self.sample_count == 0 && self.newest_action_time.is_some() {
            return false;
        }
        true
    }

    fn outcome(&self, settings: &Settings) -> ContractOutcome {
        if !self.readable {
            return ContractOutcome::InsufficientEvidence;
        }
        let Some(days) = settings.days(REQUIRE_EVENTS_IN_DAYS.key) else {
            return ContractOutcome::Passed;
        };
        if days == 0 {
            return ContractOutcome::InsufficientEvidence;
        }
        let window = Duration::days(i64::from(days));
        if let Some(newest) = self.newest_action_time {
            if self.window_before.signed_duration_since(newest) <= window {
                return ContractOutcome::Passed;
            }
            if self.window_before.signed_duration_since(self.window_since) >= window {
                return ContractOutcome::Failed;
            }
            return ContractOutcome::InsufficientEvidence;
        }
        if self.sample_count > 0 {
            return ContractOutcome::InsufficientEvidence;
        }
        if self.window_before.signed_duration_since(self.window_since) >= window {
            ContractOutcome::Failed
        } else {
            ContractOutcome::InsufficientEvidence
        }
    }
}

fn judge_audit_logs_active(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS[3].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<AuditLogsInputs>(judged.judged.clone())
        .ok()
        .filter(AuditLogsInputs::consistent)?;
    Some(inputs.outcome(&judged.settings))
}

fn check_audit_logs_active(inputs: &Inputs) -> CheckResult {
    let observed_at = inputs.observed_at;
    let settings = Settings::new(inputs.settings.audit_logs_active.clone());
    let scope = vec![format!("account:{}:logs/audit", inputs.account_id)];
    let safe_window_before = inputs.audit_window_before.min(observed_at);
    let safe_window_since = inputs
        .audit_window_since
        .min(safe_window_before - Duration::seconds(1));
    if let Some(error) = inputs.audit_logs_error {
        let coverage = Coverage::interrupted(false, coverage_reason(error));
        let judged_inputs = AuditLogsInputs {
            readable: false,
            window_since: safe_window_since,
            window_before: safe_window_before,
            sample_count: 0,
            newest_action_time: None,
        };
        return CheckResult::new(
            collection_for(
                inputs,
                AUDIT_LOGS_ACTIVE,
                scope,
                Some(safe_window_since),
                coverage,
            ),
            ContractOutcome::InsufficientEvidence,
            vec![error_observation(
                "audit-logs-error",
                ACCOUNT_SETTINGS_READ,
                "Account Audit Logs v2",
                error,
                observed_at,
            )],
            format!(
                "Could not read Account Audit Logs v2 for Cloudflare account {}.",
                inputs.account_id
            ),
        )
        .with_judged(serde_json::to_value(&judged_inputs).unwrap_or_default())
        .with_settings(settings);
    }

    let Some(summary) = &inputs.audit_logs else {
        let coverage = Coverage::interrupted(false, CoverageReason::SourceUnavailable);
        let judged_inputs = AuditLogsInputs {
            readable: false,
            window_since: safe_window_since,
            window_before: safe_window_before,
            sample_count: 0,
            newest_action_time: None,
        };
        return CheckResult::new(
            collection_for(
                inputs,
                AUDIT_LOGS_ACTIVE,
                scope,
                Some(safe_window_since),
                coverage,
            ),
            ContractOutcome::InsufficientEvidence,
            vec![Observation {
                key: "audit-logs-missing".to_owned(),
                label: "Audit logs unreadable".to_owned(),
                detail: "Cloudflare Account Audit Logs v2 returned no summary.".to_owned(),
                source: SOURCE.to_owned(),
                observed_at,
            }],
            format!(
                "Could not read Account Audit Logs v2 for Cloudflare account {}.",
                inputs.account_id
            ),
        )
        .with_judged(serde_json::to_value(&judged_inputs).unwrap_or_default())
        .with_settings(settings);
    };

    let judged_inputs = AuditLogsInputs {
        readable: true,
        window_since: summary.window_since,
        window_before: summary.window_before,
        sample_count: summary.sample_count,
        newest_action_time: summary.newest_action_time,
    };
    let evaluated = judged_inputs.outcome(&settings);
    let newest = summary
        .newest_action_time
        .map_or_else(|| "none".to_owned(), format_timestamp);
    let oldest = summary
        .oldest_action_time
        .map_or_else(|| "none".to_owned(), format_timestamp);
    let contexts = if summary.actor_contexts.is_empty() {
        "none".to_owned()
    } else {
        summary.actor_contexts.join(", ")
    };

    let mut observations = vec![
        Observation {
            key: "audit-logs-v2".to_owned(),
            label: "Audit Logs v2".to_owned(),
            detail: format!(
                "Queried {} to {}: {} events sampled; newest event {newest}; oldest sampled {oldest}; actor contexts: {contexts}. Cloudflare retains Audit Logs v2 for 18 months via the API on all plans.",
                format_timestamp(summary.window_since),
                format_timestamp(summary.window_before),
                summary.sample_count,
            ),
            source: format!("{SOURCE}, GET /client/v4/accounts/{}/logs/audit", inputs.account_id),
            observed_at,
        },
        Observation {
            key: "logpush-boundary".to_owned(),
            label: "Long-term export boundary".to_owned(),
            detail: "Listing Logpush jobs requires Logs Write and is excluded from this strictly read-only connector; attach Logpush configuration as manual evidence if retention beyond 18 months is required.".to_owned(),
            source: SOURCE.to_owned(),
            observed_at,
        },
    ];
    if settings.days(REQUIRE_EVENTS_IN_DAYS.key) == Some(0) {
        observations.push(Observation {
            key: "invalid-setting-require-events-in-days".to_owned(),
            label: "Invalid setting".to_owned(),
            detail: format!(
                "{} is set to 0 days; configure at least 1 day, or leave it unset to check only that Audit Logs v2 is active and readable.",
                REQUIRE_EVENTS_IN_DAYS.label
            ),
            source: SETTINGS_SOURCE.to_owned(),
            observed_at,
        });
    }

    CheckResult::new(
        collection_for(
            inputs,
            AUDIT_LOGS_ACTIVE,
            scope,
            Some(summary.window_since),
            Coverage::complete(),
        ),
        evaluated,
        observations,
        format!(
            "Cloudflare Account Audit Logs v2 readability ({} events sampled).",
            summary.sample_count
        ),
    )
    .with_judged(serde_json::to_value(&judged_inputs).unwrap_or_default())
    .with_settings(settings)
}

// ---------------------------------------------------------------------------
// Rules 7, 8, 9: Zone SSL/TLS Settings (Parameterized with exempt_zones + Judge)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ZoneKey {
    id: String,
    name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ZoneSettingInputs {
    listed: u32,
    /// Active, unpaused, non-exempt zones with compliant setting value.
    compliant: u32,
    /// Active, unpaused zones with non-compliant value (before exempt_zones).
    non_compliant: Vec<ZoneKey>,
    /// Active, unpaused zones whose setting could not be read or was unrecognized (before exempt_zones).
    unknown: Vec<ZoneKey>,
}

fn zone_is_exempt(id: &str, name: &str, exempt: &[String]) -> bool {
    exempt
        .iter()
        .any(|entry| entry.eq_ignore_ascii_case(name) || entry.eq_ignore_ascii_case(id))
}

impl ZoneSettingInputs {
    fn consistent(&self) -> bool {
        let mut seen = BTreeSet::new();
        for zone in self.non_compliant.iter().chain(&self.unknown) {
            if zone.id.trim().is_empty()
                || zone.name.trim().is_empty()
                || !seen.insert(zone.id.as_str())
            {
                return false;
            }
        }
        let Ok(non_compliant_len) = u32::try_from(self.non_compliant.len()) else {
            return false;
        };
        let Ok(unknown_len) = u32::try_from(self.unknown.len()) else {
            return false;
        };
        self.compliant
            .checked_add(non_compliant_len)
            .and_then(|count| count.checked_add(unknown_len))
            .is_some_and(|total| total <= self.listed)
    }

    fn outcome(&self, settings: &Settings) -> ContractOutcome {
        let exempt = listed_names(settings, EXEMPT_ZONES.key);
        let exempt_slice = exempt.as_deref().unwrap_or_default();
        let failing = self
            .non_compliant
            .iter()
            .filter(|zone| !zone_is_exempt(&zone.id, &zone.name, exempt_slice))
            .count();
        let undecided = self
            .unknown
            .iter()
            .filter(|zone| !zone_is_exempt(&zone.id, &zone.name, exempt_slice))
            .count();
        if self.listed == 0 || (failing > 0 && exempt.is_none()) {
            ContractOutcome::InsufficientEvidence
        } else if failing > 0 {
            ContractOutcome::Failed
        } else if undecided > 0 || self.compliant == 0 {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        }
    }
}

fn judge_zone_setting(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(&[EXEMPT_ZONES]) {
        return None;
    }
    let inputs = serde_json::from_value::<ZoneSettingInputs>(judged.judged.clone())
        .ok()
        .filter(ZoneSettingInputs::consistent)?;
    Some(inputs.outcome(&judged.settings))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SettingStanding {
    Compliant,
    NonCompliant,
    Unknown,
    Exempt,
}

struct ZoneSettingEval<'a> {
    zone: &'a Zone,
    value: Option<&'a str>,
    error: Option<SourceError>,
    standing: SettingStanding,
}

struct ZoneSettingSpec {
    rule: RuleIdentity,
    key: &'static str,
    label: &'static str,
}

fn check_zone_setting(
    workspace: &str,
    inputs: &Inputs,
    spec: ZoneSettingSpec,
    raw_settings: &[Setting],
    extract: impl Fn(&ZoneObservation) -> (&Option<ZoneSettingValue>, Option<SourceError>),
    classify: impl Fn(&str) -> Option<bool>,
) -> CheckResult {
    let rule = spec.rule;
    let setting_key = spec.key;
    let setting_label = spec.label;
    let observed_at = inputs.observed_at;
    let settings = Settings::new(raw_settings.to_vec());
    let scope = vec![
        format!("account:{}:zones", inputs.account_id),
        format!("zone:settings/{setting_key}"),
    ];
    let exempt = listed_names(&settings, EXEMPT_ZONES.key);
    let exempt_slice = exempt.as_deref().unwrap_or_default();

    let mut coverage = Coverage::complete();
    if let Some(error) = inputs.zones_error {
        coverage = coverage.and(!inputs.zones.is_empty(), coverage_reason(error));
    }

    let zones = latest_by_id(&inputs.zones, |entry| entry.zone.id.as_str());
    let any_setting_read = zones.iter().any(|entry| {
        entry.zone.in_scope()
            && !zone_is_exempt(&entry.zone.id, &entry.zone.name, exempt_slice)
            && extract(entry).0.is_some()
    });
    let mut active_zones = 0u32;
    let mut compliant_count = 0u32;
    let mut exempt_count = 0u32;
    let mut non_compliant_keys = Vec::new();
    let mut unknown_keys = Vec::new();
    let mut evals: Vec<ZoneSettingEval<'_>> = Vec::new();
    let mut setting_permission_denied = false;

    for entry in &zones {
        if !entry.zone.in_scope() {
            continue;
        }
        active_zones = active_zones.saturating_add(1);
        let (setting_value, setting_error) = extract(entry);
        let is_exempt = zone_is_exempt(&entry.zone.id, &entry.zone.name, exempt_slice);
        let value = setting_value
            .as_ref()
            .and_then(|item| item.value.as_deref())
            .map(str::trim);

        let key = ZoneKey {
            id: entry.zone.id.clone(),
            name: entry.zone.name.clone(),
        };

        let raw_standing = match (setting_error, value.and_then(&classify)) {
            (Some(_), _) => {
                unknown_keys.push(key);
                SettingStanding::Unknown
            }
            (None, Some(true)) => SettingStanding::Compliant,
            (None, Some(false)) => {
                non_compliant_keys.push(key);
                SettingStanding::NonCompliant
            }
            (None, None) => {
                unknown_keys.push(key);
                SettingStanding::Unknown
            }
        };

        let standing = if is_exempt {
            exempt_count = exempt_count.saturating_add(1);
            SettingStanding::Exempt
        } else {
            if let Some(error) = setting_error {
                coverage = coverage.and(any_setting_read, coverage_reason(error));
                if error == SourceError::PermissionDenied {
                    setting_permission_denied = true;
                }
            } else if raw_standing == SettingStanding::Compliant {
                compliant_count = compliant_count.saturating_add(1);
            }
            raw_standing
        };

        evals.push(ZoneSettingEval {
            zone: &entry.zone,
            value,
            error: setting_error,
            standing,
        });
    }

    let judged_inputs = ZoneSettingInputs {
        listed: active_zones,
        compliant: compliant_count,
        non_compliant: non_compliant_keys,
        unknown: unknown_keys,
    };
    let evaluated = judged_inputs.outcome(&settings);
    let judged_value = serde_json::to_value(&judged_inputs).unwrap_or_default();

    // Without this reason the result would ask for evidence and never say what is missing.
    let no_active_zones = inputs.zones_error.is_none() && active_zones == 0;
    if no_active_zones {
        coverage = coverage.and(false, CoverageReason::NotInUse);
    }
    let non_compliant_active = evals
        .iter()
        .filter(|e| e.standing == SettingStanding::NonCompliant)
        .count();
    let unknown_active = evals
        .iter()
        .filter(|e| e.standing == SettingStanding::Unknown)
        .count();

    let mut facts = vec![Observation {
        key: "summary".to_owned(),
        label: format!("Zones ({setting_label})"),
        detail: format!(
            "{compliant_count} of {active_zones} active unpaused zones pass; {non_compliant_active} fail; {unknown_active} unknown; {exempt_count} exempt."
        ),
        source: SOURCE.to_owned(),
        observed_at,
    }];
    if let Some(error) = inputs.zones_error {
        facts.push(error_observation(
            "zones-error",
            ZONE_READ,
            "active zones",
            error,
            observed_at,
        ));
    }
    if setting_permission_denied {
        facts.push(error_observation(
            "zone-settings-permission",
            ZONE_SETTINGS_READ,
            &format!("zone setting {setting_key}"),
            SourceError::PermissionDenied,
            observed_at,
        ));
    }
    if exempt.is_none() && !judged_inputs.non_compliant.is_empty() {
        let observed_any = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed_any, CoverageReason::SettingNotSet);
        facts.push(Observation {
            key: "missing-setting-exempt-zones".to_owned(),
            label: "Setting not set".to_owned(),
            detail: format!(
                "{} is not set, and {} active zones do not meet {setting_label}; any of them could be an exempt DNS-only zone. Set it on this test's page, or confirm none.",
                EXEMPT_ZONES.label,
                judged_inputs.non_compliant.len()
            ),
            source: SETTINGS_SOURCE.to_owned(),
            observed_at,
        });
    }
    if no_active_zones {
        facts.push(Observation {
            key: "no-active-zones".to_owned(),
            label: "No active zones".to_owned(),
            detail: "No active, unpaused Cloudflare zones were found in the account.".to_owned(),
            source: SOURCE.to_owned(),
            observed_at,
        });
    }

    evals.sort_by(|a, b| {
        let rank = |standing: SettingStanding| match standing {
            SettingStanding::NonCompliant => 0u8,
            SettingStanding::Unknown => 1u8,
            SettingStanding::Exempt => 2u8,
            SettingStanding::Compliant => 3u8,
        };
        (rank(a.standing), &a.zone.name, &a.zone.id).cmp(&(
            rank(b.standing),
            &b.zone.name,
            &b.zone.id,
        ))
    });

    let result = fit_observations(workspace, &evals, |kept| {
        let mut observations = facts.clone();
        for eval in &evals[..kept] {
            let detail = match (eval.standing, eval.error, eval.value) {
                (SettingStanding::Exempt, _, Some(val)) => {
                    format!(
                        "Zone {} (id {}): {setting_key}={val} (exempt by operator setting).",
                        eval.zone.name, eval.zone.id
                    )
                }
                (SettingStanding::Exempt, _, None) => {
                    format!(
                        "Zone {} (id {}): exempt by operator setting.",
                        eval.zone.name, eval.zone.id
                    )
                }
                (_, Some(SourceError::PermissionDenied), _) => format!(
                    "Zone {} (id {}): HTTP 403 reading settings/{setting_key}; token lacks {ZONE_SETTINGS_READ}.",
                    eval.zone.name, eval.zone.id
                ),
                (_, Some(error), _) => format!(
                    "Zone {} (id {}): could not read settings/{setting_key} ({}).",
                    eval.zone.name,
                    eval.zone.id,
                    coverage_reason(error).as_str()
                ),
                (SettingStanding::Compliant, None, Some(val)) => format!(
                    "Zone {} (id {}): {setting_key}={val} (meets the rule).",
                    eval.zone.name, eval.zone.id
                ),
                (SettingStanding::NonCompliant, None, Some(val)) => format!(
                    "Zone {} (id {}): {setting_key}={val} (does not meet the rule).",
                    eval.zone.name, eval.zone.id
                ),
                (_, None, val) => format!(
                    "Zone {} (id {}): {setting_key}={} (unrecognized or missing).",
                    eval.zone.name,
                    eval.zone.id,
                    val.unwrap_or("missing")
                ),
            };
            observations.push(Observation {
                key: format!("zone-{}", eval.zone.id),
                label: format!("Zone {}", eval.zone.name),
                detail,
                source: format!(
                    "{SOURCE}, GET /client/v4/zones/{}/settings/{setting_key}",
                    eval.zone.id
                ),
                observed_at,
            });
        }
        if kept < evals.len() {
            observations.push(Observation {
                key: "zones-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more active zones are counted above and held in the receipt.",
                    evals.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at,
            });
        }
        CheckResult::new(
            collection_for(inputs, rule, scope.clone(), None, coverage.clone()),
            evaluated,
            observations,
            format!("{setting_label} across {active_zones} active Cloudflare zones."),
        )
        .with_blocking_settings([EXEMPT_ZONES.key])
        .with_judged(judged_value.clone())
        .with_settings(settings.clone())
    });
    name_failures(
        workspace,
        result,
        "zone",
        evals
            .iter()
            .all(|eval| eval.standing != SettingStanding::Unknown),
        evals
            .iter()
            .filter(|eval| eval.standing == SettingStanding::NonCompliant)
            .map(|eval| (eval.zone.id.as_str(), Some(eval.zone.name.as_str()))),
    )
}

fn check_ssl_mode_full_strict(workspace: &str, inputs: &Inputs) -> CheckResult {
    check_zone_setting(
        workspace,
        inputs,
        ZoneSettingSpec {
            rule: SSL_MODE_FULL_STRICT,
            key: "ssl",
            label: "SSL/TLS encryption mode",
        },
        &inputs.settings.ssl_mode_full_strict,
        |zone| (&zone.ssl, zone.ssl_error),
        |value| match value.to_ascii_lowercase().as_str() {
            "strict" => Some(true),
            "off" | "flexible" | "full" => Some(false),
            _ => None,
        },
    )
}

fn check_always_use_https(workspace: &str, inputs: &Inputs) -> CheckResult {
    check_zone_setting(
        workspace,
        inputs,
        ZoneSettingSpec {
            rule: ALWAYS_USE_HTTPS,
            key: "always_use_https",
            label: "Always Use HTTPS",
        },
        &inputs.settings.always_use_https,
        |zone| (&zone.always_use_https, zone.always_use_https_error),
        |value| match value.to_ascii_lowercase().as_str() {
            "on" => Some(true),
            "off" => Some(false),
            _ => None,
        },
    )
}

fn check_min_tls_version(workspace: &str, inputs: &Inputs) -> CheckResult {
    check_zone_setting(
        workspace,
        inputs,
        ZoneSettingSpec {
            rule: MIN_TLS_VERSION,
            key: "min_tls_version",
            label: "Minimum TLS Version",
        },
        &inputs.settings.min_tls_version,
        |zone| (&zone.min_tls_version, zone.min_tls_version_error),
        |value| match value {
            "1.2" | "1.3" => Some(true),
            "1.0" | "1.1" => Some(false),
            _ => None,
        },
    )
}

// ---------------------------------------------------------------------------
// Rule 10: cloudflare-waf-managed-rules-enabled (unparameterized, plan-gated)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WafEntitlement {
    Entitled,
    FreePlan,
    Unknown,
}

fn entitlement_mentions_paid_waf(entry: &ZoneEntitlement) -> bool {
    [
        entry.feature_key.as_deref(),
        entry.feature_name.as_deref(),
        entry.id.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|text| {
        let lower = text.to_ascii_lowercase();
        !lower.contains("free")
            && (lower.contains("waf.managed")
                || lower.contains("waf_managed")
                || lower.contains("managed_rules")
                || lower.contains("owasp")
                || lower.contains("http_request_firewall_managed"))
    })
}

pub(crate) fn zone_waf_entitlement(zone: &ZoneObservation) -> WafEntitlement {
    let mut explicit_true = false;
    let mut explicit_false = false;
    for entry in &zone.entitlements {
        if entitlement_mentions_paid_waf(entry) {
            match entry.allocated {
                Some(true) => explicit_true = true,
                Some(false) => explicit_false = true,
                None => {}
            }
        }
    }
    if explicit_true {
        return WafEntitlement::Entitled;
    }
    if explicit_false {
        return WafEntitlement::FreePlan;
    }
    if let Some(legacy) = zone.zone.plan_legacy_id.as_deref() {
        let lower = legacy.trim().to_ascii_lowercase();
        if lower == "free" || lower.starts_with("free_") || lower.starts_with("free-") {
            return WafEntitlement::FreePlan;
        }
        if lower.starts_with("pro")
            || lower.starts_with("biz")
            || lower.starts_with("business")
            || lower.starts_with("ent")
            || lower.starts_with("enterprise")
        {
            return WafEntitlement::Entitled;
        }
    }
    if let Some(name) = zone.zone.plan_name.as_deref() {
        let lower = name.trim().to_ascii_lowercase();
        if lower.starts_with("free") {
            return WafEntitlement::FreePlan;
        }
        if lower.contains("pro") || lower.contains("business") || lower.contains("enterprise") {
            return WafEntitlement::Entitled;
        }
    }
    WafEntitlement::Unknown
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WafRuleVersion {
    V1,
    V2,
}

fn is_monitor_only_action(action: &str) -> bool {
    let action = action.trim();
    action.eq_ignore_ascii_case("log") || action.eq_ignore_ascii_case("skip")
}

/// True when `rule` targets the OWASP Core Ruleset and overrides its anomaly scoring rule
/// (`6179ae15870a4bb7b2d480d4843b323c`, rule 949110) to disabled (`enabled: false`) or a
/// monitor-only action (`log` or `skip`).
fn owasp_scoring_rule_is_non_enforcing(rule: &WafRule) -> bool {
    rule.override_rules.iter().any(|entry| {
        entry
            .id
            .trim()
            .eq_ignore_ascii_case(CLOUDFLARE_OWASP_SCORING_RULE_ID)
            && (entry.enabled == Some(false)
                || entry.action.as_deref().is_some_and(is_monitor_only_action))
    })
}

/// Returns the paid managed WAF ruleset ID executed by `rule` when the rule is an enabled,
/// non-log/non-skip `execute` rule targeting Cloudflare Managed Ruleset or OWASP Core Ruleset.
/// Under `V2`, also rejects OWASP Core Ruleset rules whose scoring rule
/// (`6179ae15870a4bb7b2d480d4843b323c`) is disabled or overridden to `log`/`skip`.
fn paid_waf_execute_ruleset_id_with_version(
    rule: &WafRule,
    version: WafRuleVersion,
) -> Option<&str> {
    if !rule.action.trim().eq_ignore_ascii_case("execute") {
        return None;
    }
    if rule.enabled == Some(false) {
        return None;
    }
    let target_id = rule.ruleset_id.as_deref().map(str::trim)?;
    if target_id
        .to_ascii_lowercase()
        .ends_with(FREE_MANAGED_RULESET_SUFFIX)
    {
        return None;
    }
    let is_paid_managed = target_id.eq_ignore_ascii_case(CLOUDFLARE_MANAGED_RULESET_ID)
        || target_id.eq_ignore_ascii_case(CLOUDFLARE_OWASP_RULESET_ID);
    if !is_paid_managed {
        return None;
    }
    if rule.override_enabled == Some(false) {
        return None;
    }
    if rule
        .override_action
        .as_deref()
        .is_some_and(is_monitor_only_action)
    {
        return None;
    }
    if version == WafRuleVersion::V2
        && target_id.eq_ignore_ascii_case(CLOUDFLARE_OWASP_RULESET_ID)
        && owasp_scoring_rule_is_non_enforcing(rule)
    {
        return None;
    }
    Some(target_id)
}

fn ruleset_enforces_paid_waf_with_version(
    ruleset: &WafRuleset,
    zone_name: &str,
    is_enterprise: bool,
    version: WafRuleVersion,
) -> Vec<String> {
    let mut active = Vec::new();
    for rule in &ruleset.rules {
        match version {
            WafRuleVersion::V1 => {
                if rule
                    .expression
                    .as_deref()
                    .is_some_and(|expr| expr.trim().eq_ignore_ascii_case("false"))
                {
                    continue;
                }
            }
            WafRuleVersion::V2 => {
                if zone_waf_expression_scope(rule.expression.as_deref(), zone_name, is_enterprise)
                    != TriState::True
                {
                    continue;
                }
            }
        }
        if let Some(target_id) = paid_waf_execute_ruleset_id_with_version(rule, version) {
            active.push(target_id.to_owned());
        }
    }
    active
}

fn ruleset_enforces_paid_waf(
    ruleset: &WafRuleset,
    zone_name: &str,
    is_enterprise: bool,
) -> Vec<String> {
    ruleset_enforces_paid_waf_with_version(ruleset, zone_name, is_enterprise, WafRuleVersion::V2)
}

#[derive(Default)]
struct WafNonEnforcingNotes {
    owasp_scoring_monitor_or_disabled: bool,
    ruleset_override_monitor_only: bool,
    narrow_expression: bool,
    expression_does_not_match: bool,
    disabled_rule_or_override: bool,
}

impl WafNonEnforcingNotes {
    fn record_rule_overrides(&mut self, rule: &WafRule, target_id: &str) {
        if rule.enabled == Some(false) || rule.override_enabled == Some(false) {
            self.disabled_rule_or_override = true;
            return;
        }
        if rule
            .override_action
            .as_deref()
            .is_some_and(is_monitor_only_action)
        {
            self.ruleset_override_monitor_only = true;
        }
        if target_id.eq_ignore_ascii_case(CLOUDFLARE_OWASP_RULESET_ID)
            && owasp_scoring_rule_is_non_enforcing(rule)
        {
            self.owasp_scoring_monitor_or_disabled = true;
        }
    }

    fn record_zone_ruleset(&mut self, ruleset: &WafRuleset, zone_name: &str, is_enterprise: bool) {
        for rule in &ruleset.rules {
            if !rule.action.trim().eq_ignore_ascii_case("execute") {
                continue;
            }
            let Some(target_id) = rule.ruleset_id.as_deref().map(str::trim) else {
                continue;
            };
            if target_id
                .to_ascii_lowercase()
                .ends_with(FREE_MANAGED_RULESET_SUFFIX)
            {
                continue;
            }
            if !target_id.eq_ignore_ascii_case(CLOUDFLARE_MANAGED_RULESET_ID)
                && !target_id.eq_ignore_ascii_case(CLOUDFLARE_OWASP_RULESET_ID)
            {
                continue;
            }
            self.record_rule_overrides(rule, target_id);
            if rule.enabled != Some(false) && rule.override_enabled != Some(false) {
                match zone_waf_expression_scope(
                    rule.expression.as_deref(),
                    zone_name,
                    is_enterprise,
                ) {
                    TriState::True => {}
                    TriState::Unknown => self.narrow_expression = true,
                    TriState::False => self.expression_does_not_match = true,
                }
            }
        }
    }

    fn record_account_ruleset(&mut self, ruleset: &WafRuleset, zone_name: &str) {
        for rule in &ruleset.rules {
            if !rule.action.trim().eq_ignore_ascii_case("execute") {
                continue;
            }
            let Some(target_id) = rule.ruleset_id.as_deref().map(str::trim) else {
                continue;
            };
            if target_id
                .to_ascii_lowercase()
                .ends_with(FREE_MANAGED_RULESET_SUFFIX)
            {
                continue;
            }
            if !target_id.eq_ignore_ascii_case(CLOUDFLARE_MANAGED_RULESET_ID)
                && !target_id.eq_ignore_ascii_case(CLOUDFLARE_OWASP_RULESET_ID)
            {
                continue;
            }
            if account_waf_expression_scope(rule.expression.as_deref(), zone_name)
                == TriState::False
            {
                continue;
            }
            self.record_rule_overrides(rule, target_id);
        }
    }

    fn suffix(&self) -> String {
        let mut reasons = Vec::new();
        if self.owasp_scoring_monitor_or_disabled {
            reasons.push(
                "OWASP scoring rule 6179ae15870a4bb7b2d480d4843b323c is disabled or overridden to monitor-only ('log'/'skip')",
            );
        }
        if self.ruleset_override_monitor_only {
            reasons.push("ruleset override action is monitor-only ('log'/'skip')");
        }
        if self.narrow_expression {
            reasons.push("zone execute rule expression is scoped to a traffic subset rather than full zone traffic ('true')");
        }
        if self.expression_does_not_match {
            reasons.push("zone execute rule expression evaluates to false for this zone");
        }
        if self.disabled_rule_or_override {
            reasons.push("paid WAF execute rule or ruleset override is disabled");
        }
        if reasons.is_empty() {
            ".".to_owned()
        } else {
            format!(" ({}).", reasons.join("; "))
        }
    }
}

/// Three-valued Kleene logic used to evaluate Cloudflare zone-level and account-level WAF
/// Wirefilter `execute` rule expressions for a specific zone
/// (`https://developers.cloudflare.com/waf/managed-rules/reference/cloudflare-managed-ruleset/`,
/// `https://developers.cloudflare.com/waf/account/managed-rulesets/`,
/// `https://developers.cloudflare.com/waf/account/managed-rulesets/deploy-api/`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TriState {
    True,
    False,
    Unknown,
}

impl TriState {
    fn from_bool(value: bool) -> Self {
        if value { Self::True } else { Self::False }
    }

    fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }

    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }
}

enum ExprToken {
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
    And,
    Or,
    Not,
    Eq,
    Ne,
    In,
    Str(String),
    Word(String),
}

fn tokenize_waf_expression(input: &str) -> Option<Vec<ExprToken>> {
    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch.is_whitespace() {
            continue;
        }
        match ch {
            '(' => tokens.push(ExprToken::LParen),
            ')' => tokens.push(ExprToken::RParen),
            '{' => tokens.push(ExprToken::LBrace),
            '}' => tokens.push(ExprToken::RBrace),
            ',' => tokens.push(ExprToken::Comma),
            '"' => {
                let mut text = String::new();
                loop {
                    let next = chars.next()?;
                    match next {
                        '\\' => {
                            let escaped = chars.next()?;
                            text.push(escaped);
                        }
                        '"' => break,
                        other => text.push(other),
                    }
                }
                tokens.push(ExprToken::Str(text));
            }
            '&' if chars.peek() == Some(&'&') => {
                chars.next();
                tokens.push(ExprToken::And);
            }
            '|' if chars.peek() == Some(&'|') => {
                chars.next();
                tokens.push(ExprToken::Or);
            }
            '=' if chars.peek() == Some(&'=') => {
                chars.next();
                tokens.push(ExprToken::Eq);
            }
            '!' if chars.peek() == Some(&'=') => {
                chars.next();
                tokens.push(ExprToken::Ne);
            }
            '!' => tokens.push(ExprToken::Not),
            other => {
                let mut word = String::new();
                word.push(other);
                while let Some(&peek) = chars.peek() {
                    if peek.is_whitespace()
                        || matches!(
                            peek,
                            '(' | ')' | '{' | '}' | ',' | '"' | '&' | '|' | '=' | '!'
                        )
                    {
                        break;
                    }
                    word.push(peek);
                    chars.next();
                }
                let token = if word.eq_ignore_ascii_case("and") {
                    ExprToken::And
                } else if word.eq_ignore_ascii_case("or") {
                    ExprToken::Or
                } else if word.eq_ignore_ascii_case("not") {
                    ExprToken::Not
                } else if word.eq_ignore_ascii_case("eq") {
                    ExprToken::Eq
                } else if word.eq_ignore_ascii_case("ne") {
                    ExprToken::Ne
                } else if word.eq_ignore_ascii_case("in") {
                    ExprToken::In
                } else {
                    ExprToken::Word(word)
                };
                tokens.push(token);
            }
        }
    }
    Some(tokens)
}

fn parse_string_set(inner: &[ExprToken]) -> Option<Vec<&str>> {
    let mut values = Vec::new();
    for token in inner {
        match token {
            ExprToken::Str(value) => values.push(value.as_str()),
            ExprToken::Comma => {}
            _ => return None,
        }
    }
    Some(values)
}

fn eval_waf_atom(atom: &[ExprToken], zone_name: &str, is_enterprise: bool) -> TriState {
    match atom {
        [ExprToken::Word(word)] if word.eq_ignore_ascii_case("true") => TriState::True,
        [ExprToken::Word(word)] if word.eq_ignore_ascii_case("false") => TriState::False,
        [ExprToken::Word(field), ExprToken::Eq, ExprToken::Str(value)]
        | [ExprToken::Str(value), ExprToken::Eq, ExprToken::Word(field)] => {
            if field.eq_ignore_ascii_case("cf.zone.plan") {
                if is_enterprise {
                    TriState::from_bool(value.eq_ignore_ascii_case("ENT"))
                } else {
                    TriState::Unknown
                }
            } else if field.eq_ignore_ascii_case("cf.zone.name") {
                TriState::from_bool(value.eq_ignore_ascii_case(zone_name))
            } else {
                TriState::Unknown
            }
        }
        [ExprToken::Word(field), ExprToken::Ne, ExprToken::Str(value)]
        | [ExprToken::Str(value), ExprToken::Ne, ExprToken::Word(field)] => {
            if field.eq_ignore_ascii_case("cf.zone.plan") {
                if is_enterprise {
                    TriState::from_bool(!value.eq_ignore_ascii_case("ENT"))
                } else {
                    TriState::Unknown
                }
            } else if field.eq_ignore_ascii_case("cf.zone.name") {
                TriState::from_bool(!value.eq_ignore_ascii_case(zone_name))
            } else {
                TriState::Unknown
            }
        }
        [
            ExprToken::Word(field),
            ExprToken::In,
            ExprToken::LBrace,
            inner @ ..,
            ExprToken::RBrace,
        ] => {
            let Some(values) = parse_string_set(inner) else {
                return TriState::Unknown;
            };
            if field.eq_ignore_ascii_case("cf.zone.plan") {
                if is_enterprise {
                    TriState::from_bool(values.iter().any(|v| v.eq_ignore_ascii_case("ENT")))
                } else {
                    TriState::Unknown
                }
            } else if field.eq_ignore_ascii_case("cf.zone.name") {
                TriState::from_bool(values.iter().any(|v| v.eq_ignore_ascii_case(zone_name)))
            } else {
                TriState::Unknown
            }
        }
        _ => TriState::Unknown,
    }
}

const MAX_WAF_EXPR_DEPTH: usize = 32;

struct WafExprParser<'a> {
    tokens: &'a [ExprToken],
    pos: usize,
    depth: usize,
    zone_name: &'a str,
    is_enterprise: bool,
}

impl<'a> WafExprParser<'a> {
    fn peek(&self) -> Option<&'a ExprToken> {
        self.tokens.get(self.pos)
    }

    fn parse_or(&mut self) -> Option<TriState> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek(), Some(ExprToken::Or)) {
            self.pos += 1;
            let rhs = self.parse_and()?;
            lhs = lhs.or(rhs);
        }
        Some(lhs)
    }

    fn parse_and(&mut self) -> Option<TriState> {
        let mut lhs = self.parse_not()?;
        while matches!(self.peek(), Some(ExprToken::And)) {
            self.pos += 1;
            let rhs = self.parse_not()?;
            lhs = lhs.and(rhs);
        }
        Some(lhs)
    }

    fn parse_not(&mut self) -> Option<TriState> {
        if matches!(self.peek(), Some(ExprToken::Not)) {
            if self.depth >= MAX_WAF_EXPR_DEPTH {
                return None;
            }
            self.pos += 1;
            self.depth += 1;
            let inner = self.parse_not();
            self.depth -= 1;
            return inner.map(TriState::not);
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Option<TriState> {
        if matches!(self.peek(), Some(ExprToken::LParen)) {
            if self.depth >= MAX_WAF_EXPR_DEPTH {
                return None;
            }
            self.pos += 1;
            self.depth += 1;
            let inner = self.parse_or();
            self.depth -= 1;
            let val = inner?;
            if !matches!(self.peek(), Some(ExprToken::RParen)) {
                return None;
            }
            self.pos += 1;
            return Some(val);
        }
        let start = self.pos;
        let mut nesting = 0usize;
        while let Some(token) = self.peek() {
            match token {
                ExprToken::LParen | ExprToken::LBrace => {
                    nesting += 1;
                    self.pos += 1;
                }
                ExprToken::RParen | ExprToken::RBrace => {
                    if nesting == 0 {
                        break;
                    }
                    nesting -= 1;
                    self.pos += 1;
                }
                ExprToken::And | ExprToken::Or if nesting == 0 => break,
                _ => {
                    self.pos += 1;
                }
            }
        }
        if nesting != 0 || self.pos == start {
            return None;
        }
        Some(eval_waf_atom(
            &self.tokens[start..self.pos],
            self.zone_name,
            self.is_enterprise,
        ))
    }
}

fn eval_waf_expression(expression: Option<&str>, zone_name: &str, is_enterprise: bool) -> TriState {
    let Some(expression) = expression.map(str::trim).filter(|expr| !expr.is_empty()) else {
        return TriState::Unknown;
    };
    let Some(tokens) = tokenize_waf_expression(expression) else {
        return TriState::Unknown;
    };
    if tokens.is_empty() {
        return TriState::Unknown;
    }
    let mut parser = WafExprParser {
        tokens: &tokens,
        pos: 0,
        depth: 0,
        zone_name,
        is_enterprise,
    };
    match parser.parse_or() {
        Some(result) if parser.pos == tokens.len() => result,
        _ => TriState::Unknown,
    }
}

/// Evaluates whether a zone-level WAF `execute` rule expression covers all incoming traffic for
/// `zone_name`. Omitted or blank expressions apply to full zone traffic (`TriState::True`);
/// `cf.zone.plan` predicates evaluate to `TriState::Unknown` on non-Enterprise zones so
/// `cf.zone.plan eq "ENT"` or `cf.zone.plan ne "PRO"` never falsely pass a Pro or Business zone.
fn zone_waf_expression_scope(
    expression: Option<&str>,
    zone_name: &str,
    is_enterprise: bool,
) -> TriState {
    if expression.map(str::trim).is_none_or(str::is_empty) {
        return TriState::True;
    }
    eval_waf_expression(expression, zone_name, is_enterprise)
}

/// Evaluates whether an account-level WAF `execute` rule expression applies to all traffic of an
/// Enterprise-plan zone named `zone_name`. Unrecognized predicates (such as `http.host` or URI
/// path filters) evaluate to `TriState::Unknown` so partial or unparseable expressions never
/// falsely pass a zone.
fn account_waf_expression_scope(expression: Option<&str>, zone_name: &str) -> TriState {
    eval_waf_expression(expression, zone_name, true)
}

enum AccountWafMatch {
    /// At least one active, enforcing paid managed ruleset execute rule provably covers the zone.
    Enforcing(Vec<String>),
    /// At least one active, enforcing paid managed ruleset execute rule exists, but its scoping
    /// expression cannot be proven to cover all traffic of this zone.
    Unproven(Vec<String>),
    /// No active, enforcing paid managed ruleset execute rule applies to this zone.
    NotCovering,
}

fn account_ruleset_paid_waf_for_zone_with_version(
    ruleset: &WafRuleset,
    zone_name: &str,
    version: WafRuleVersion,
) -> AccountWafMatch {
    let mut enforcing = Vec::new();
    let mut unproven = Vec::new();
    for rule in &ruleset.rules {
        let Some(target_id) = paid_waf_execute_ruleset_id_with_version(rule, version) else {
            continue;
        };
        match account_waf_expression_scope(rule.expression.as_deref(), zone_name) {
            TriState::True => enforcing.push(target_id.to_owned()),
            TriState::Unknown => unproven.push(target_id.to_owned()),
            TriState::False => {}
        }
    }
    if !enforcing.is_empty() {
        AccountWafMatch::Enforcing(enforcing)
    } else if !unproven.is_empty() {
        AccountWafMatch::Unproven(unproven)
    } else {
        AccountWafMatch::NotCovering
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WafZoneStanding {
    Enforcing,
    NotEnforcing,
    OutOfLicence,
    MissingPermission,
    Unreadable,
}

struct WafZoneEval<'a> {
    zone: &'a Zone,
    standing: WafZoneStanding,
    detail: String,
}

fn check_waf_managed_rules_enabled_with_version(
    workspace: &str,
    inputs: &Inputs,
    version: WafRuleVersion,
) -> CheckResult {
    let rule_identity = match version {
        WafRuleVersion::V1 => WAF_MANAGED_RULES_ENABLED_V1,
        WafRuleVersion::V2 => WAF_MANAGED_RULES_ENABLED,
    };
    let observed_at = inputs.observed_at;
    let scope = vec![
        format!("account:{}:zones", inputs.account_id),
        "zone:entitlements".to_owned(),
        "zone:rulesets/phases/http_request_firewall_managed/entrypoint".to_owned(),
    ];
    let mut coverage = Coverage::complete();
    if let Some(error) = inputs.zones_error {
        coverage = coverage.and(!inputs.zones.is_empty(), coverage_reason(error));
    }

    let zones = latest_by_id(&inputs.zones, |entry| entry.zone.id.as_str());
    let mut active_zones = 0u32;
    let mut enforcing_count = 0u32;
    let mut failing_count = 0u32;
    let mut out_of_licence_count = 0u32;
    let mut missing_zone_waf_permission = false;
    let mut missing_account_waf_permission = false;
    let mut missing_entitlements_permission = false;
    let mut gap_reasons: Vec<CoverageReason> = Vec::new();
    let mut evals: Vec<WafZoneEval<'_>> = Vec::new();

    for entry in &zones {
        if !entry.zone.in_scope() {
            continue;
        }
        active_zones = active_zones.saturating_add(1);
        let plan_label = entry
            .zone
            .plan_name
            .as_deref()
            .or(entry.zone.plan_legacy_id.as_deref())
            .unwrap_or("unknown");

        if entry.entitlements_error == Some(SourceError::PermissionDenied) {
            missing_entitlements_permission = true;
            gap_reasons.push(CoverageReason::MissingPermission);
            evals.push(WafZoneEval {
                zone: &entry.zone,
                standing: WafZoneStanding::MissingPermission,
                detail: format!(
                    "Zone {} (id {}): HTTP 403 reading zone entitlements; token lacks {ZONE_READ}.",
                    entry.zone.name, entry.zone.id
                ),
            });
            continue;
        }

        let entitlement = zone_waf_entitlement(entry);
        match entitlement {
            WafEntitlement::FreePlan => {
                out_of_licence_count = out_of_licence_count.saturating_add(1);
                gap_reasons.push(CoverageReason::OutOfLicence);
                evals.push(WafZoneEval {
                    zone: &entry.zone,
                    standing: WafZoneStanding::OutOfLicence,
                    detail: format!(
                        "Zone {} (id {}, plan {plan_label}): paid WAF managed rulesets require Pro, Business, or Enterprise (out_of_licence; never failed on Free).",
                        entry.zone.name, entry.zone.id
                    ),
                });
            }
            WafEntitlement::Unknown => {
                let reason = entry
                    .entitlements_error
                    .map_or(CoverageReason::NotStated, coverage_reason);
                gap_reasons.push(reason);
                evals.push(WafZoneEval {
                    zone: &entry.zone,
                    standing: WafZoneStanding::Unreadable,
                    detail: format!(
                        "Zone {} (id {}): could not confirm paid WAF managed ruleset entitlement.",
                        entry.zone.name, entry.zone.id
                    ),
                });
            }
            WafEntitlement::Entitled => {
                let zone_is_enterprise = entry.zone.is_enterprise_plan();
                let zone_waf_ids: Vec<String> = entry
                    .waf_ruleset
                    .as_ref()
                    .map(|rs| {
                        ruleset_enforces_paid_waf_with_version(
                            rs,
                            &entry.zone.name,
                            zone_is_enterprise,
                            version,
                        )
                    })
                    .unwrap_or_default();
                if !zone_waf_ids.is_empty() {
                    enforcing_count = enforcing_count.saturating_add(1);
                    evals.push(WafZoneEval {
                        zone: &entry.zone,
                        standing: WafZoneStanding::Enforcing,
                        detail: format!(
                            "Zone {} (id {}, plan {plan_label}): active zone WAF managed rulesets enforcing ({}).",
                            entry.zone.name,
                            entry.zone.id,
                            zone_waf_ids.join(", ")
                        ),
                    });
                } else if let Some(error) = entry.waf_error {
                    if error == SourceError::PermissionDenied {
                        missing_zone_waf_permission = true;
                        gap_reasons.push(CoverageReason::MissingPermission);
                        evals.push(WafZoneEval {
                            zone: &entry.zone,
                            standing: WafZoneStanding::MissingPermission,
                            detail: format!(
                                "Zone {} (id {}): HTTP 403 reading WAF entrypoint; token lacks {ZONE_WAF_READ}.",
                                entry.zone.name, entry.zone.id
                            ),
                        });
                    } else if error == SourceError::OutOfLicence {
                        out_of_licence_count = out_of_licence_count.saturating_add(1);
                        gap_reasons.push(CoverageReason::OutOfLicence);
                        evals.push(WafZoneEval {
                            zone: &entry.zone,
                            standing: WafZoneStanding::OutOfLicence,
                            detail: format!(
                                "Zone {} (id {}): Cloudflare reported paid WAF managed rulesets are unavailable on this zone's plan.",
                                entry.zone.name, entry.zone.id
                            ),
                        });
                    } else {
                        gap_reasons.push(coverage_reason(error));
                        evals.push(WafZoneEval {
                            zone: &entry.zone,
                            standing: WafZoneStanding::Unreadable,
                            detail: format!(
                                "Zone {} (id {}): could not read WAF managed ruleset entrypoint ({}).",
                                entry.zone.name,
                                entry.zone.id,
                                coverage_reason(error).as_str()
                            ),
                        });
                    }
                } else if !entry.waf_checked {
                    gap_reasons.push(CoverageReason::SourceUnavailable);
                    evals.push(WafZoneEval {
                        zone: &entry.zone,
                        standing: WafZoneStanding::Unreadable,
                        detail: format!(
                            "Zone {} (id {}): WAF managed ruleset entrypoint was not read.",
                            entry.zone.name, entry.zone.id
                        ),
                    });
                } else if zone_is_enterprise {
                    // https://developers.cloudflare.com/waf/account/managed-rulesets/deploy-api/
                    // Account-level WAF rulesets execute only on Enterprise-plan zones
                    // (`cf.zone.plan eq "ENT"`), and only when the execute rule's expression
                    // covers the zone.
                    if inputs.account_waf_error == Some(SourceError::PermissionDenied) {
                        missing_account_waf_permission = true;
                        gap_reasons.push(CoverageReason::MissingPermission);
                        evals.push(WafZoneEval {
                            zone: &entry.zone,
                            standing: WafZoneStanding::MissingPermission,
                            detail: format!(
                                "Zone {} (id {}): no zone-level WAF managed ruleset deployed, and account-level WAF check returned HTTP 403; token lacks {ACCOUNT_WAF_READ}.",
                                entry.zone.name, entry.zone.id
                            ),
                        });
                    } else if let Some(error) = inputs.account_waf_error {
                        gap_reasons.push(coverage_reason(error));
                        evals.push(WafZoneEval {
                            zone: &entry.zone,
                            standing: WafZoneStanding::Unreadable,
                            detail: format!(
                                "Zone {} (id {}): no zone-level WAF managed ruleset deployed, and Enterprise account-level WAF could not be read ({}).",
                                entry.zone.name,
                                entry.zone.id,
                                coverage_reason(error).as_str()
                            ),
                        });
                    } else if !inputs.account_waf_checked {
                        gap_reasons.push(CoverageReason::SourceUnavailable);
                        evals.push(WafZoneEval {
                            zone: &entry.zone,
                            standing: WafZoneStanding::Unreadable,
                            detail: format!(
                                "Zone {} (id {}): no zone-level WAF managed ruleset deployed, and Enterprise account-level WAF entrypoint was not checked.",
                                entry.zone.name, entry.zone.id
                            ),
                        });
                    } else {
                        match inputs.account_waf_ruleset.as_ref().map(|rs| {
                            account_ruleset_paid_waf_for_zone_with_version(
                                rs,
                                &entry.zone.name,
                                version,
                            )
                        }) {
                            Some(AccountWafMatch::Enforcing(ids)) => {
                                enforcing_count = enforcing_count.saturating_add(1);
                                evals.push(WafZoneEval {
                                    zone: &entry.zone,
                                    standing: WafZoneStanding::Enforcing,
                                    detail: format!(
                                        "Zone {} (id {}, plan {plan_label}): active Enterprise account-level WAF managed rulesets enforcing ({}).",
                                        entry.zone.name,
                                        entry.zone.id,
                                        ids.join(", ")
                                    ),
                                });
                            }
                            Some(AccountWafMatch::Unproven(ids)) => {
                                gap_reasons.push(CoverageReason::NotStated);
                                evals.push(WafZoneEval {
                                    zone: &entry.zone,
                                    standing: WafZoneStanding::Unreadable,
                                    detail: format!(
                                        "Zone {} (id {}, plan {plan_label}): no enforcing full-zone WAF managed ruleset deployed, and Enterprise account-level WAF rule(s) ({}) use a scoping expression that cannot be proven to cover all traffic for this zone.",
                                        entry.zone.name,
                                        entry.zone.id,
                                        ids.join(", ")
                                    ),
                                });
                            }
                            Some(AccountWafMatch::NotCovering) | None => {
                                failing_count = failing_count.saturating_add(1);
                                let suffix = if version == WafRuleVersion::V2 {
                                    let mut notes = WafNonEnforcingNotes::default();
                                    if let Some(rs) = entry.waf_ruleset.as_ref() {
                                        notes.record_zone_ruleset(rs, &entry.zone.name, true);
                                    }
                                    if let Some(rs) = inputs.account_waf_ruleset.as_ref() {
                                        notes.record_account_ruleset(rs, &entry.zone.name);
                                    }
                                    notes.suffix()
                                } else {
                                    ".".to_owned()
                                };
                                evals.push(WafZoneEval {
                                    zone: &entry.zone,
                                    standing: WafZoneStanding::NotEnforcing,
                                    detail: format!(
                                        "Zone {} (id {}, plan {plan_label}): no active enforcing Cloudflare Managed Ruleset or OWASP Core Ruleset deployed for full zone traffic at zone or Enterprise account scope for this zone{suffix}",
                                        entry.zone.name, entry.zone.id
                                    ),
                                });
                            }
                        }
                    }
                } else {
                    failing_count = failing_count.saturating_add(1);
                    let suffix = if version == WafRuleVersion::V2 {
                        let mut notes = WafNonEnforcingNotes::default();
                        if let Some(rs) = entry.waf_ruleset.as_ref() {
                            notes.record_zone_ruleset(rs, &entry.zone.name, false);
                        }
                        notes.suffix()
                    } else {
                        ".".to_owned()
                    };
                    evals.push(WafZoneEval {
                        zone: &entry.zone,
                        standing: WafZoneStanding::NotEnforcing,
                        detail: format!(
                            "Zone {} (id {}, plan {plan_label}): no active enforcing Cloudflare Managed Ruleset or OWASP Core Ruleset deployed for full zone traffic in http_request_firewall_managed{suffix}",
                            entry.zone.name, entry.zone.id
                        ),
                    });
                }
            }
        }
    }

    let no_active_zones = inputs.zones_error.is_none() && active_zones == 0;
    if no_active_zones {
        gap_reasons.push(CoverageReason::NotInUse);
    }
    let observed_any_waf = enforcing_count > 0 || failing_count > 0;
    for reason in gap_reasons {
        coverage = coverage.and(observed_any_waf, reason);
    }

    let evaluated = if failing_count > 0 {
        ContractOutcome::Failed
    } else if coverage.state() != CoverageState::Complete || active_zones == 0 {
        ContractOutcome::InsufficientEvidence
    } else {
        ContractOutcome::Passed
    };

    let mut facts = vec![Observation {
        key: "summary".to_owned(),
        label: "WAF Managed Rulesets".to_owned(),
        detail: format!(
            "{enforcing_count} of {active_zones} active zones enforcing paid WAF managed rulesets; {failing_count} failing; {out_of_licence_count} Free-plan (out of licence)."
        ),
        source: SOURCE.to_owned(),
        observed_at,
    }];
    if let Some(error) = inputs.zones_error {
        facts.push(error_observation(
            "zones-error",
            ZONE_READ,
            "active zones",
            error,
            observed_at,
        ));
    }
    if missing_entitlements_permission {
        facts.push(error_observation(
            "entitlements-permission",
            ZONE_READ,
            "zone entitlements",
            SourceError::PermissionDenied,
            observed_at,
        ));
    }
    if missing_zone_waf_permission {
        facts.push(error_observation(
            "zone-waf-permission",
            ZONE_WAF_READ,
            "zone WAF managed rulesets",
            SourceError::PermissionDenied,
            observed_at,
        ));
    }
    if missing_account_waf_permission {
        facts.push(error_observation(
            "account-waf-permission",
            ACCOUNT_WAF_READ,
            "Enterprise account-level WAF managed rulesets",
            SourceError::PermissionDenied,
            observed_at,
        ));
    }
    if no_active_zones {
        facts.push(Observation {
            key: "no-active-zones".to_owned(),
            label: "No active zones".to_owned(),
            detail: "No active, unpaused Cloudflare zones were found in the account.".to_owned(),
            source: SOURCE.to_owned(),
            observed_at,
        });
    }

    evals.sort_by(|a, b| {
        let rank = |standing: WafZoneStanding| match standing {
            WafZoneStanding::NotEnforcing => 0u8,
            WafZoneStanding::MissingPermission => 1u8,
            WafZoneStanding::Unreadable => 2u8,
            WafZoneStanding::OutOfLicence => 3u8,
            WafZoneStanding::Enforcing => 4u8,
        };
        (rank(a.standing), &a.zone.name, &a.zone.id).cmp(&(
            rank(b.standing),
            &b.zone.name,
            &b.zone.id,
        ))
    });

    let result = fit_observations(workspace, &evals, |kept| {
        let mut observations = facts.clone();
        for eval in &evals[..kept] {
            observations.push(Observation {
                key: format!("zone-{}", eval.zone.id),
                label: format!("Zone {}", eval.zone.name),
                detail: eval.detail.clone(),
                source: format!(
                    "{SOURCE}, GET /client/v4/zones/{}/rulesets/phases/http_request_firewall_managed/entrypoint",
                    eval.zone.id
                ),
                observed_at,
            });
        }
        if kept < evals.len() {
            observations.push(Observation {
                key: "zones-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more active zones are counted above and held in the receipt.",
                    evals.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at,
            });
        }
        CheckResult::new(
            collection_for(inputs, rule_identity, scope.clone(), None, coverage.clone()),
            evaluated,
            observations,
            format!("WAF managed rulesets across {active_zones} active Cloudflare zones."),
        )
    });
    name_failures(
        workspace,
        result,
        "zone",
        true,
        evals
            .iter()
            .filter(|eval| eval.standing == WafZoneStanding::NotEnforcing)
            .map(|eval| (eval.zone.id.as_str(), Some(eval.zone.name.as_str()))),
    )
}

fn results_with_waf_version(
    workspace: &str,
    inputs: &Inputs,
    waf_version: WafRuleVersion,
) -> Vec<CheckResult> {
    vec![
        check_account_2fa_enforced(inputs),
        check_admins_2fa(workspace, inputs),
        check_all_members_2fa(workspace, inputs),
        check_super_admin_count(workspace, inputs),
        check_leavers_removed(workspace, inputs),
        check_audit_logs_active(inputs),
        check_ssl_mode_full_strict(workspace, inputs),
        check_always_use_https(workspace, inputs),
        check_min_tls_version(workspace, inputs),
        check_waf_managed_rules_enabled_with_version(workspace, inputs, waf_version),
    ]
}

/// The tests that judge zones only while [`Zone::in_scope`].
const ZONE_TESTS: [RuleIdentity; 4] = [
    SSL_MODE_FULL_STRICT,
    ALWAYS_USE_HTTPS,
    MIN_TLS_VERSION,
    WAF_MANAGED_RULES_ENABLED,
];

/// All 10 Wave-1 [`CheckResult`]s for one run in `workspace`, in [`RULES`] order. Those on zones tell
/// which zones they passed over, such as a paused one, named as their failures name them.
pub fn results(workspace: &str, inputs: &Inputs) -> Vec<CheckResult> {
    let passed_over = || {
        let zones = inputs.zones.iter().map(|entry| &entry.zone);
        zones
            .filter(|zone| !zone.in_scope())
            .map(|zone| format!("zone/{}", zone.id))
            .collect()
    };
    results_with_waf_version(workspace, inputs, WafRuleVersion::V2)
        .into_iter()
        .map(|result| {
            let rule = result.collection().rule.id;
            if ZONE_TESTS.iter().any(|test| test.id == rule) {
                result.passing_over(passed_over())
            } else {
                result
            }
        })
        .collect()
}

fn assess_with_waf_version(
    inputs: &Inputs,
    waf_version: WafRuleVersion,
) -> BTreeMap<String, Outcome> {
    results_with_waf_version("replay", inputs, waf_version)
        .into_iter()
        .map(|check| {
            (
                check.collection().rule.id.to_owned(),
                Outcome::from_contract(check.outcome()),
            )
        })
        .collect()
}

/// Pure outcome map (rule ID -> [`Outcome`]) of all 10 Wave-1 checks for offline receipt replay.
pub fn assess(inputs: &Inputs) -> BTreeMap<String, Outcome> {
    assess_with_waf_version(inputs, WafRuleVersion::V2)
}

/// Legacy `@1` outcome map preserving `cloudflare-receipt@1` replay semantics for
/// `cloudflare-waf-managed-rules-enabled@1`.
pub fn assess_v1(inputs: &Inputs) -> BTreeMap<String, Outcome> {
    assess_with_waf_version(inputs, WafRuleVersion::V1)
}
