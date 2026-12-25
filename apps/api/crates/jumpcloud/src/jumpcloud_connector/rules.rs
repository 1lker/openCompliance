//! The five critical JumpCloud tests from IAN-220 and IAN-562:
//!
//! 1. `jumpcloud.admin-mfa`: organisation administrator MFA flag (`settings.requireAdminMFA`,
//!    Global MFA Requirement under `Settings > Security > Admin Accounts`; does not apply to
//!    administrators using Sign in with Google) and, for provider (MSP) tenants, each active
//!    administrator's `enableMultiFactor`. A single-organisation tenant never passes on the flag
//!    alone as per-administrator proof: it records insufficient evidence, states what it could not
//!    see and asks for a screenshot of the Administrators list as manual evidence.
//! 2. `jumpcloud.users-mfa-configured`: every active user (`activated == true && suspended == false`)
//!    outside operator-listed service accounts has MFA configured (`mfa.configured == true` when
//!    the `mfa` object is present, or `totp_enabled == true` when `mfa` is absent), no MFA
//!    exclusion (`mfa.exclusion != true`), and per-user User Portal MFA required
//!    (`enable_user_portal_multifactor == true`). Conditional Access Policies are not read, and
//!    `mfa.configured` counts SMS alongside other enrolled factors.
//! 3. `jumpcloud.leavers-suspended`: every person recorded as having left in the workspace's
//!    latest HR roster (`hr_roster`) has no JumpCloud account or a suspended one once the
//!    operator's leaver grace days have passed.
//! 4. `jumpcloud.directory-insights-enabled`: `settings.features.directoryInsights.enabled` is
//!    true and the Directory Insights probe (`POST /insights/directory/v1/events/count`) succeeds.
//! 5. `jumpcloud.disk-encryption`: every managed macOS, Windows, and Linux computer returned by
//!    `GET /api/systems` outside operator-listed excluded systems (never excluding sleeping
//!    laptops with `active: false`) reports full-disk encryption enabled without
//!    `fde.keyPresent = false`, a non-empty serial number, and a recent `lastContact`, verified
//!    with System Insights (`disk_encryption` / `bitlocker_info`) and with no unrostered System
//!    Insights computer absent from `/api/systems`. Also builds the shared `device_rosters`
//!    snapshot.
//!
//! Every rule is a pure function of one run's recorded inputs and settings, so both
//! [`Receipt::replay`] and `connector_contract::portable::Bundle::replay_judged` reproduce every
//! outcome offline without contacting JumpCloud.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Days, Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::client::{DIRECTORY_INSIGHTS_RETENTION_DAYS, valid_jumpcloud_id};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FAILING_RESOURCES_MAX, FailingResource, Observation, Outcome as ContractOutcome, Provider,
        RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        checked_count, format_when, leavers as shared_leavers,
        portable::{self, Judge, Judged},
        rebuilt_coverage,
    },
    device_roster,
    hr_roster::{MatchKey, Person, Recorded, Roster, Status},
    test_settings::{self, Kind, Parameter, RuleParameters, Setting, Settings},
};

/// Read organisation record and settings (`GET /api/organizations`, `GET /api/organizations/{id}`).
pub(crate) const ORGANIZATIONS_SCOPE: &str = "organizations.readonly";
/// Read provider (MSP) administrators (`GET /api/v2/providers/{provider_id}/administrators`).
pub(crate) const PROVIDERS_SCOPE: &str = "providers.readonly";
/// Read system users (`GET /api/systemusers`).
pub(crate) const USERS_SCOPE: &str = "users.readonly";
/// Query Directory Insights event counts (`POST /insights/directory/v1/events/count`).
pub(crate) const DIRECTORY_INSIGHTS_SCOPE: &str = "directoryinsights.readonly";
/// Read managed systems (`GET /api/systems`).
pub(crate) const SYSTEMS_SCOPE: &str = "systems.readonly";
/// Read System Insights disk encryption and BitLocker tables
/// (`GET /api/v2/systeminsights/disk_encryption`, `GET /api/v2/systeminsights/bitlocker_info`).
pub(crate) const SYSTEM_INSIGHTS_SCOPE: &str = "systeminsights.readonly";

const ADMIN_MFA_SCOPES: [&str; 2] = [ORGANIZATIONS_SCOPE, PROVIDERS_SCOPE];
const USERS_MFA_SCOPES: [&str; 1] = [USERS_SCOPE];
const LEAVERS_SCOPES: [&str; 1] = [USERS_SCOPE];
const DIRECTORY_INSIGHTS_SCOPES: [&str; 2] = [ORGANIZATIONS_SCOPE, DIRECTORY_INSIGHTS_SCOPE];
const DISK_ENCRYPTION_SCOPES: [&str; 2] = [SYSTEMS_SCOPE, SYSTEM_INSIGHTS_SCOPE];

const COLLECTOR_VERSION: &str = "jumpcloud-collector@1";
pub(crate) const RECEIPT_VERSION: &str = "jumpcloud-receipt@1";

const ORG_SOURCE: &str = "JumpCloud API v1 /api/organizations";
const PROVIDER_ADMINS_SOURCE: &str =
    "JumpCloud API v2 /api/v2/providers/{provider_id}/administrators";
const USERS_SOURCE: &str = "JumpCloud API v1 /api/systemusers";
const INSIGHTS_SOURCE: &str =
    "JumpCloud Directory Insights API /insights/directory/v1/events/count";
const SYSTEMS_SOURCE: &str = "JumpCloud API v1 /api/systems";
const SYSTEM_INSIGHTS_DISK_ENCRYPTION_SOURCE: &str =
    "JumpCloud System Insights API /api/v2/systeminsights/disk_encryption";
const SYSTEM_INSIGHTS_BITLOCKER_SOURCE: &str =
    "JumpCloud System Insights API /api/v2/systeminsights/bitlocker_info";

pub const ADMIN_MFA: RuleIdentity = RuleIdentity {
    id: "jumpcloud.admin-mfa",
    version: "jumpcloud.admin-mfa@1",
    provider: Provider::Jumpcloud,
    permissions: &ADMIN_MFA_SCOPES,
    check_prefix: "jumpcloud-admin-mfa",
    record_addressed: true,
    title: "JumpCloud requires MFA for every administrator of the Admin Portal",
    statement: "The organisation setting requireAdminMFA (Global MFA Requirement under Settings > Security > Admin Accounts) must be enabled and, for provider (MSP) tenants, every active administrator must have multi-factor authentication enabled. JumpCloud's admin MFA requirement does not apply to administrators using Sign in with Google, who rely on Google account MFA. For a single-organisation tenant, the flag alone never passes as per-administrator proof and requires manual evidence of the Administrators list.",
};

pub const USERS_MFA_CONFIGURED: RuleIdentity = RuleIdentity {
    id: "jumpcloud.users-mfa-configured",
    version: "jumpcloud.users-mfa-configured@2",
    provider: Provider::Jumpcloud,
    permissions: &USERS_MFA_SCOPES,
    check_prefix: "jumpcloud-users-mfa",
    record_addressed: true,
    title: "Every active JumpCloud user has MFA configured",
    statement: "Every active JumpCloud user (activated and not suspended), except operator-listed service accounts, must have MFA configured (mfa.configured true, or totp_enabled true when mfa is absent), no MFA exclusion in force, and per-user User Portal MFA required (enable_user_portal_multifactor true). Conditional Access Policies are not read by this connector, and mfa.configured counts SMS alongside TOTP, Push, WebAuthn, and JumpCloud Go.",
};

/// Historical `@1` identity of `jumpcloud.users-mfa-configured` (before per-user
/// `enable_user_portal_multifactor` enforcement was checked), retained so historical `@1`
/// portable bundles and receipts replay offline.
pub const USERS_MFA_CONFIGURED_V1: RuleIdentity = RuleIdentity {
    version: "jumpcloud.users-mfa-configured@1",
    statement: "Every active JumpCloud user (activated and not suspended), except operator-listed service accounts, must have MFA configured and must not have an MFA exclusion in force.",
    ..USERS_MFA_CONFIGURED
};

pub const LEAVERS_SUSPENDED: RuleIdentity = RuleIdentity {
    id: "jumpcloud.leavers-suspended",
    version: "jumpcloud.leavers-suspended@1",
    provider: Provider::Jumpcloud,
    permissions: &LEAVERS_SCOPES,
    check_prefix: "jumpcloud-leavers-suspended",
    record_addressed: true,
    title: "Every person recorded as having left is suspended or removed in JumpCloud",
    statement: "Every person the people roster records as having left must have no JumpCloud user, or a suspended one, once the operator's grace days after their end date have passed.",
};

pub const DIRECTORY_INSIGHTS_ENABLED: RuleIdentity = RuleIdentity {
    id: "jumpcloud.directory-insights-enabled",
    version: "jumpcloud.directory-insights-enabled@1",
    provider: Provider::Jumpcloud,
    permissions: &DIRECTORY_INSIGHTS_SCOPES,
    check_prefix: "jumpcloud-directory-insights",
    record_addressed: true,
    title: "Directory Insights is turned on so administrator and sign-in events are recorded",
    statement: "JumpCloud Directory Insights must be enabled for the organisation (requires a qualifying JumpCloud package plan; returns HTTP 402 / out_of_licence otherwise) so administrator and sign-in events are recorded (kept 90 days in JumpCloud; export to long-term storage if the audit period exceeds 90 days).",
};

pub const DISK_ENCRYPTION: RuleIdentity = RuleIdentity {
    id: "jumpcloud.disk-encryption",
    version: "jumpcloud.disk-encryption@1",
    provider: Provider::Jumpcloud,
    permissions: &DISK_ENCRYPTION_SCOPES,
    check_prefix: "jumpcloud-disk-encryption",
    record_addressed: true,
    title: "Full-disk encryption is enabled on every managed JumpCloud computer",
    statement: "Every managed macOS, Windows, and Linux computer in JumpCloud outside the operator's excluded systems must report full-disk encryption enabled without an unescrowed recovery key (where reported), a non-empty serial number, and a last contact within the operator's check-in age window, with no System Insights device absent from the managed systems roster.",
};

/// All five shipped JumpCloud rules, in catalog order.
pub const RULES: [RuleIdentity; 5] = [
    ADMIN_MFA,
    USERS_MFA_CONFIGURED,
    LEAVERS_SUSPENDED,
    DIRECTORY_INSIGHTS_ENABLED,
    DISK_ENCRYPTION,
];

/// Historical `@1` JumpCloud rules kept replayable offline after a rule version bump.
pub const V1_RULES: [RuleIdentity; 1] = [USERS_MFA_CONFIGURED_V1];

const ADMIN_MFA_CATALOG: CatalogRule = CatalogRule {
    rule: ADMIN_MFA,
    resource_scope: "The connected JumpCloud organisation settings and, for provider (MSP) tenants, every administrator of the provider.",
    how_to_fix: "Confirm the Global MFA Requirement under Settings > Security > Admin Accounts is enabled and have each administrator enrol in MFA (administrators using Sign in with Google rely on Google account MFA). For a single-organisation tenant, upload a screenshot of the JumpCloud Admin Portal Administrators list as manual evidence. When access is denied with HTTP 403, use an API key from an administrator assigned the built-in Read Only role (or a Custom Admin Role with read access to Organization settings, and Multi-Tenant Portal / Administrators for provider tenants; OpenAPI scopes organizations.readonly and providers.readonly) and run the check again.",
    versions: &[RuleVersion {
        version: ADMIN_MFA.version,
        checks: "Reads settings.requireAdminMFA (Global MFA Requirement under Settings > Security > Admin Accounts) from the organisation record and, for provider (MSP) tenants, lists administrators and checks enableMultiFactor on every non-suspended administrator. JumpCloud's admin MFA requirement does not apply when administrators use Sign in with Google, where MFA configured on the Google account applies instead.",
        passes_when: "settings.requireAdminMFA is true and, on a provider (MSP) tenant, the administrator listing was read in full with at least one active administrator and every active administrator has enableMultiFactor true.",
        fails_when: "settings.requireAdminMFA is false, or on a provider tenant any active administrator has enableMultiFactor false.",
        insufficient_when: "The organisation record or settings.requireAdminMFA could not be read (organizations.readonly missing, key refused, or field absent), a provider tenant's administrator listing could not be read in full (providers.readonly missing) or has an unknown MFA state, or this is a single-organisation tenant where JumpCloud exposes no documented per-administrator listing endpoint (the flag alone never passes as per-administrator proof and asks for a screenshot of the Administrators list as manual evidence).",
        ..RuleVersion::BASE
    }],
};

const USERS_MFA_CATALOG: CatalogRule = CatalogRule {
    rule: USERS_MFA_CONFIGURED,
    resource_scope: "Every user returned by GET /api/systemusers in the connected JumpCloud organisation, except operator-listed service accounts.",
    how_to_fix: "Enrol each listed user in MFA, remove MFA exclusions, and turn on Require Multi-factor Authentication for User Portal (enable_user_portal_multifactor) — or verify Conditional Access Policy enforcement separately, as this connector does not read Conditional Access Policies. Exclude only service accounts by JumpCloud user ID under Excluded service accounts in this test's Settings section. When access is denied with HTTP 403, use an API key from an administrator assigned the built-in Read Only role (or a Custom Admin Role with Users read access; OpenAPI scope users.readonly) and run the check again.",
    versions: &[
        RuleVersion {
            version: USERS_MFA_CONFIGURED.version,
            checks: "Pages through GET /api/systemusers (limit 100, sort=_id, stop on short page) and checks that every user with activated true and suspended false outside the operator-listed service accounts has mfa.configured true when the mfa object is present (or totp_enabled true when mfa is absent), mfa.exclusion not true, and enable_user_portal_multifactor true, while recording mfaEnrollment details. Conditional Access Policies (Security > Conditional Access Policies) are not read (they require additional authn.readonly and group-read scopes), and mfa.configured counts SMS enrolment (recorded in mfaEnrollment.smsStatus) alongside TOTP, Push, WebAuthn, and JumpCloud Go.",
            passes_when: "The user list was read in full, at least one active non-excluded user was judged, and every active user outside operator-listed service accounts has MFA configured, no MFA exclusion in force, and enable_user_portal_multifactor true.",
            fails_when: "Any active user outside operator-listed service accounts has MFA not configured, an MFA exclusion in force, or enable_user_portal_multifactor false.",
            insufficient_when: "The user list could not be read in full (users.readonly missing, key refused, or pagination gap), the list is empty, no active user was left to judge, a user record is missing activated, or an active user record is missing mfa.configured (or has no mfa object without totp_enabled true) or is missing enable_user_portal_multifactor.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: USERS_MFA_CONFIGURED_V1.version,
            checks: "Pages through GET /api/systemusers (limit 100, stop on short page) and checks that every user with activated true and suspended false outside the operator-listed service accounts has mfa.configured true when the mfa object is present (or totp_enabled true when mfa is absent) and mfa.exclusion not true, while recording mfaEnrollment details.",
            passes_when: "The user list was read in full, at least one active non-excluded user was judged, and every active user outside operator-listed service accounts has MFA configured and no MFA exclusion in force.",
            fails_when: "Any active user outside operator-listed service accounts has MFA not configured or an MFA exclusion in force.",
            insufficient_when: "The user list could not be read in full (users.readonly missing, key refused, or pagination gap), the list is empty, no active user was left to judge, a user record is missing activated, or an active user record is missing mfa.configured (or has no mfa object without totp_enabled true).",
            ..RuleVersion::BASE
        },
    ],
};

const LEAVERS_CATALOG: CatalogRule = CatalogRule {
    rule: LEAVERS_SUSPENDED,
    resource_scope: "Every person the latest people roster of an HR connector records as having left, matched by work email to JumpCloud users.",
    how_to_fix: "Suspend or delete leavers' JumpCloud users as part of offboarding. Where a user that is not suspended has no email address, add the address, or suspend the user if they have left. When evidence is insufficient, choose a source of people (People, Source) and wait until it is read in full, record a work email and end date for every person who left, set Leaver grace days in this test's Settings section, and run the check again.",
    versions: &[RuleVersion {
        version: LEAVERS_SUSPENDED.version,
        checks: "Lists every JumpCloud user and reads the latest people roster an HR connector recorded, matching each person marked as having left by work email (case-insensitively). A JumpCloud user with suspended false counts against the person once their end date plus the operator's grace days is before the day of the run.",
        passes_when: "The user list and the people roster were read in full, and every person who left has no JumpCloud user or a suspended one, or is not due yet, with at least one person judged.",
        fails_when: "Any person who left still has a JumpCloud user with suspended false after their end date plus the grace days.",
        insufficient_when: "The user list could not be read in full or is empty, no HR connector has recorded a complete people roster, or a person who left has no work email, has an ambiguous match, matches no user while a user that is not suspended has no email address, or has an active user after their end date while no end date or no Leaver grace days setting is recorded.",
        ..RuleVersion::BASE
    }],
};

const DIRECTORY_INSIGHTS_CATALOG: CatalogRule = CatalogRule {
    rule: DIRECTORY_INSIGHTS_ENABLED,
    resource_scope: "The connected JumpCloud organisation's Directory Insights feature setting and events API.",
    how_to_fix: "Enable Directory Insights on a qualifying JumpCloud package plan (HTTP 402 / out_of_licence indicates Directory Insights is not included on the organisation's plan) and export events to long-term storage (such as S3) if the audit period exceeds 90 days. When access is denied with HTTP 403, use an API key from an administrator assigned the built-in Read Only role (or a Custom Admin Role with Organization read and Insights access; OpenAPI scopes organizations.readonly and directoryinsights.readonly — Command Runner roles cannot query Directory Insights) and run the check again.",
    versions: &[RuleVersion {
        version: DIRECTORY_INSIGHTS_ENABLED.version,
        checks: "Reads settings.features.directoryInsights.enabled and directoryInsightsPremium from the organisation record and probes POST /insights/directory/v1/events/count over the documented 90-day retention window. Directory Insights requires a qualifying JumpCloud package plan (returns HTTP 402 / out_of_licence when not included).",
        passes_when: "settings.features.directoryInsights.enabled is true and the Directory Insights probe succeeds.",
        fails_when: "settings.features.directoryInsights.enabled is false or absent from the organisation record.",
        insufficient_when: "The organisation record could not be read (organizations.readonly missing, key refused, not found, rate-limited or unavailable), or settings.features.directoryInsights.enabled is true while the Directory Insights probe did not run or failed (HTTP 402 / out_of_licence because Directory Insights requires a qualifying JumpCloud package plan, HTTP 403 directoryinsights.readonly missing or Command Runner role, HTTP 401 key refused, HTTP 429 rate-limited, or JumpCloud unavailable or unreadable).",
        ..RuleVersion::BASE
    }],
};

const DISK_ENCRYPTION_CATALOG: CatalogRule = CatalogRule {
    rule: DISK_ENCRYPTION,
    resource_scope: "Every managed macOS, Windows, and Linux computer returned by GET /api/systems in the connected JumpCloud organisation, excluding operator-listed system IDs (mobile and non-computer platforms such as iOS, iPadOS, Android, and ChromeOS are out of scope).",
    how_to_fix: "Enable FileVault on macOS, BitLocker on Windows, or LUKS/dm-crypt full-disk encryption on Linux via JumpCloud MDM policies, escrow recovery keys on macOS and Windows, and reconcile any computer missing from /api/systems or reporting a blank serial number. Where a device's last contact is dated in the future, check the clock of the server that runs Open Compliance first, then the device's own clock, and let the device report again. When evidence is insufficient, grant an administrator API key read-only Systems (systems.readonly) and System Insights (systeminsights.readonly) access without recovery-key access, enable the System Insights add-on if you manage Linux computers or computers without reported encryption status, set Check-in age window (max_days_since_last_checkin) in this test's Settings section, and run the check again.",
    versions: &[RuleVersion {
        version: DISK_ENCRYPTION.version,
        checks: "Pages through GET /api/systems (limit 100, sort=_id) and, where licensed, GET /api/v2/systeminsights/disk_encryption and GET /api/v2/systeminsights/bitlocker_info (limit 10000) without ever calling recovery-key endpoints (/fdekey). Evaluates every managed computer regardless of system.active (sleeping laptops stay in scope; staleness uses lastContact against max_days_since_last_checkin). On macOS and Windows, /api/systems fde (active and keyPresent) decides encryption status when System Insights is not licensed or has no rows for that computer; where System Insights is licensed and returns rows, it adds per-volume detail (macOS requires fde.active = true and at least one encrypted osquery volume; Windows checks C: BitLocker rows when present, otherwise all reported volumes, for protection_status = 1 and conversion_status = 1). On Linux, System Insights disk_encryption must report at least one encrypted volume without a contradictory fde.active = false (JumpCloud does not escrow Linux recovery keys).",
        passes_when: "At least one managed computer is in scope, Check-in age window is set, /api/systems completed cleanly (and System Insights completed cleanly when any in-scope computer requires it), every in-scope computer has a non-empty serial number and lastContact within the window, every in-scope computer satisfies its platform encryption checks without an unescrowed recovery key on macOS or Windows, and no System Insights computer is missing from /api/systems.",
        fails_when: "Any in-scope computer with a recent lastContact reports fde.active = false, fde.keyPresent = false on macOS or Windows, unencrypted macOS/Linux volumes with no encrypted volume, Windows BitLocker conversion_status in {0, 3, 5} or protection_status = 0 outside in-progress/paused encryption (conversion_status in {2, 4}), or no encryption telemetry when both /api/systems and the relevant System Insights listing completed cleanly, or any non-excluded System Insights system_id is absent from a complete /api/systems listing.",
        insufficient_when: "Check-in age window (max_days_since_last_checkin) is unset, /api/systems returned an error, a System Insights endpoint returned a permission or API error (or the System Insights add-on is not enabled while at least one in-scope Linux computer or computer without reported encryption status requires it), no managed computer is in scope, or an in-scope computer has an unrecognized OS, missing/stale lastContact or one in the future, missing serial number, or undecided encryption state.",
        ..RuleVersion::BASE
    }],
};

/// All five catalog entries for `controls::test_catalog::SHIPPED`.
pub const CATALOG: [CatalogRule; 5] = [
    ADMIN_MFA_CATALOG,
    USERS_MFA_CATALOG,
    LEAVERS_CATALOG,
    DIRECTORY_INSIGHTS_CATALOG,
    DISK_ENCRYPTION_CATALOG,
];

/// Operator-listed JumpCloud service account user IDs excluded from `jumpcloud.users-mfa-configured`.
pub(crate) const EXCLUDED_ACCOUNTS: Parameter = Parameter {
    key: "excluded_accounts",
    label: "Excluded service accounts",
    description: "JumpCloud system user IDs of operator-listed service accounts excluded from the user MFA check.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_jumpcloud_id,
    name_hint: "JumpCloud user ID",
    ignore_case: false,
};

/// Whole days after a person's end date by which their JumpCloud user must be suspended or
/// removed. The research states no default value (`not_stated`), so it starts unset.
pub(crate) const LEAVER_GRACE_DAYS: Parameter = Parameter {
    key: "leaver_grace_days",
    label: "Leaver grace days",
    description: "The whole days after a person's end date by which their JumpCloud user must be suspended or removed. 0 means the day after the end date.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Maximum age of a computer's `lastContact` before its disk encryption state is treated as
/// undecided. JumpCloud states no default window, so it starts unset (`setting_not_set`).
pub const MAX_DAYS_SINCE_LAST_CHECKIN: Parameter = Parameter {
    key: "max_days_since_last_checkin",
    label: "Check-in age window",
    description: "The most whole days since a managed computer's last JumpCloud contact (lastContact) before its disk encryption state is treated as undecided.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Operator-listed JumpCloud system IDs excluded from `jumpcloud.disk-encryption`.
pub const EXCLUDED_SYSTEM_IDS: Parameter = Parameter {
    key: "excluded_system_ids",
    label: "Excluded systems",
    description: "JumpCloud system IDs excluded from the disk encryption check, such as lab or kiosk machines.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_jumpcloud_id,
    name_hint: "JumpCloud system ID",
    ignore_case: false,
};

pub(crate) const USERS_MFA_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: USERS_MFA_CONFIGURED.id,
    parameters: &[EXCLUDED_ACCOUNTS],
};

pub(crate) const LEAVERS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: LEAVERS_SUSPENDED.id,
    parameters: &[LEAVER_GRACE_DAYS],
};

pub(crate) const DISK_ENCRYPTION_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: DISK_ENCRYPTION.id,
    parameters: &[MAX_DAYS_SINCE_LAST_CHECKIN, EXCLUDED_SYSTEM_IDS],
};

/// All JumpCloud rule parameter definitions for `controls::test_catalog::rule_parameters`.
pub const PARAMETERS: [RuleParameters; 3] = [
    USERS_MFA_PARAMETERS,
    LEAVERS_PARAMETERS,
    DISK_ENCRYPTION_PARAMETERS,
];

/// Offline replay judges for all five JumpCloud rules, including historical `@1` for
/// `jumpcloud.users-mfa-configured` (`controls::test_catalog::replay_judges`).
pub const JUDGES: [Judge; 6] = [
    Judge {
        rule_id: ADMIN_MFA.id,
        rule_version: ADMIN_MFA.version,
        judge: judge_admin_mfa,
    },
    Judge {
        rule_id: USERS_MFA_CONFIGURED.id,
        rule_version: USERS_MFA_CONFIGURED.version,
        judge: judge_users_mfa,
    },
    Judge {
        rule_id: USERS_MFA_CONFIGURED_V1.id,
        rule_version: USERS_MFA_CONFIGURED_V1.version,
        judge: judge_users_mfa,
    },
    Judge {
        rule_id: LEAVERS_SUSPENDED.id,
        rule_version: LEAVERS_SUSPENDED.version,
        judge: judge_leavers,
    },
    Judge {
        rule_id: DIRECTORY_INSIGHTS_ENABLED.id,
        rule_version: DIRECTORY_INSIGHTS_ENABLED.version,
        judge: judge_directory_insights,
    },
    Judge {
        rule_id: DISK_ENCRYPTION.id,
        rule_version: DISK_ENCRYPTION.version,
        judge: judge_disk_encryption,
    },
];

/// Why a JumpCloud API read did not finish.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JumpcloudSourceError)]
pub enum SourceError {
    /// HTTP 401: API key was reset, revoked or invalid. Distinct from a missing permission/scope.
    Authentication,
    /// HTTP 403: the administrator role behind the API key lacks the required read-only scope (or
    /// is a Command Runner calling Directory Insights).
    ScopeDenied,
    /// HTTP 402: Directory Insights or System Insights is not enabled on the organisation's plan.
    /// Distinct from 401/403.
    PaymentRequired,
    /// HTTP 404: the requested organisation or provider ID was not found.
    NotFound,
    /// HTTP 429: JumpCloud limited requests.
    RateLimited,
    /// A later page of a listing failed or looped after earlier pages arrived.
    PaginationGap,
    /// JumpCloud was unreachable or answered 5xx.
    Unavailable,
    /// JumpCloud returned a response that could not be parsed.
    InvalidResponse,
    /// A JumpCloud response exceeded the deployment's configured response size limit.
    ResponseTooLarge,
}

pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        // HTTP 401 (revoked/reset credential) is NOT a missing permission.
        SourceError::Authentication => CoverageReason::CredentialRefused,
        SourceError::ScopeDenied => CoverageReason::MissingPermission,
        SourceError::PaymentRequired => CoverageReason::OutOfLicence,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::NotFound
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

/// Directory Insights enablement flag from `settings.features.directoryInsights`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudDirectoryInsightsStatus)]
pub struct DirectoryInsightsStatus {
    #[schema(required = true)]
    pub enabled: Option<bool>,
}

/// Directory Insights Premium metadata from `settings.features.directoryInsightsPremium`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudDirectoryInsightsPremium)]
pub struct DirectoryInsightsPremium {
    #[schema(required = true)]
    pub enabled: Option<bool>,
    #[schema(required = true)]
    pub created_at: Option<String>,
    #[schema(required = true)]
    pub updated_at: Option<String>,
}

/// Organisation settings observed from `GET /api/organizations/{id}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudOrganization)]
pub struct Organization {
    pub id: String,
    pub display_name: String,
    #[schema(required = true)]
    pub require_admin_mfa: Option<bool>,
    #[schema(required = true)]
    pub directory_insights: Option<DirectoryInsightsStatus>,
    #[schema(required = true)]
    pub directory_insights_premium: Option<DirectoryInsightsPremium>,
}

/// One administrator returned by `GET /api/v2/providers/{provider_id}/administrators`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudAdministrator)]
pub struct Administrator {
    pub id: String,
    #[schema(required = true)]
    pub email: Option<String>,
    #[schema(required = true)]
    pub role_name: Option<String>,
    pub suspended: bool,
    #[schema(required = true)]
    pub enable_multi_factor: Option<bool>,
}

/// User MFA settings from `systemuserreturn.mfa`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudUserMfa)]
pub struct UserMfa {
    #[schema(required = true)]
    pub configured: Option<bool>,
    #[schema(required = true)]
    pub exclusion: Option<bool>,
    #[schema(required = true)]
    pub exclusion_until: Option<String>,
    #[schema(required = true)]
    pub exclusion_days: Option<i64>,
}

/// Per-factor enrolment status from `systemuserreturn.mfaEnrollment`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudMfaEnrollment)]
pub struct MfaEnrollment {
    #[schema(required = true)]
    pub totp_status: Option<String>,
    #[schema(required = true)]
    pub web_authn_status: Option<String>,
    #[schema(required = true)]
    pub push_status: Option<String>,
    #[schema(required = true)]
    pub sms_status: Option<String>,
    #[schema(required = true)]
    pub overall_status: Option<String>,
    #[schema(required = true)]
    pub jc_go_status: Option<String>,
}

/// One system user returned by `GET /api/systemusers` (no secret or credential fields).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudSystemUser)]
pub struct SystemUser {
    pub id: String,
    #[schema(required = true)]
    pub username: Option<String>,
    #[schema(required = true)]
    pub email: Option<String>,
    #[schema(required = true)]
    pub state: Option<String>,
    /// `None` when JumpCloud left the field out, so nobody can say whether the user is active.
    #[schema(required = true)]
    pub activated: Option<bool>,
    pub suspended: bool,
    #[schema(required = true)]
    pub mfa: Option<UserMfa>,
    #[schema(required = true)]
    pub totp_enabled: Option<bool>,
    #[schema(required = true)]
    pub enable_user_portal_multifactor: Option<bool>,
    #[schema(required = true)]
    pub mfa_enrollment: Option<MfaEnrollment>,
}

impl SystemUser {
    /// Suspended, or stated as not activated. A user JumpCloud does not state `activated` for is
    /// not inactive: skipping them would hide them from the check.
    fn is_inactive(&self) -> bool {
        self.suspended || self.activated == Some(false)
    }

    fn display_label(&self) -> String {
        self.email
            .as_deref()
            .or(self.username.as_deref())
            .unwrap_or(self.id.as_str())
            .to_owned()
    }
}

/// Snapshot of the latest HR roster read at collection time, stored in the receipt for offline
/// replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudPeopleRoster)]
pub struct RecordedRoster {
    pub provider: Provider,
    pub roster: Roster,
}

impl From<Recorded> for RecordedRoster {
    fn from(recorded: Recorded) -> Self {
        Self {
            provider: recorded.provider,
            roster: recorded.roster,
        }
    }
}

/// Full-disk encryption summary returned on `GET /api/systems` (`system.fde`).
/// Never holds recovery key material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudSystemFde)]
pub struct SystemFde {
    #[schema(required = true)]
    pub active: Option<bool>,
    #[schema(required = true)]
    pub key_present: Option<bool>,
}

/// One managed system returned by `GET /api/systems` (no secret or recovery-key fields).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudManagedSystem)]
pub struct ManagedSystem {
    pub id: String,
    #[schema(required = true)]
    pub hostname: Option<String>,
    #[schema(required = true)]
    pub display_name: Option<String>,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub os: Option<String>,
    #[schema(required = true)]
    pub os_version: Option<String>,
    /// Agent online indicator (telemetry/display only; never excludes sleeping laptops).
    #[schema(required = true)]
    pub active: Option<bool>,
    #[schema(required = true)]
    pub last_contact: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub fde: Option<SystemFde>,
}

/// One osquery disk-encryption row returned by `GET /api/v2/systeminsights/disk_encryption`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudDiskEncryptionVolume)]
pub struct DiskEncryptionVolume {
    pub system_id: String,
    #[schema(required = true)]
    pub encrypted: Option<i64>,
    #[schema(required = true)]
    pub encryption_status: Option<String>,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub volume_type: Option<String>,
    #[schema(required = true)]
    pub uuid: Option<String>,
    #[schema(required = true)]
    pub collection_time: Option<String>,
}

/// One Windows BitLocker row returned by `GET /api/v2/systeminsights/bitlocker_info`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudBitlockerVolume)]
pub struct BitlockerVolume {
    pub system_id: String,
    #[schema(required = true)]
    pub device_id: Option<String>,
    #[schema(required = true)]
    pub persistent_volume_id: Option<String>,
    #[schema(required = true)]
    pub drive_letter: Option<String>,
    #[schema(required = true)]
    pub protection_status: Option<i64>,
    #[schema(required = true)]
    pub conversion_status: Option<i64>,
    #[schema(required = true)]
    pub percentage_encrypted: Option<i64>,
    #[schema(required = true)]
    pub encryption_method: Option<String>,
    #[schema(required = true)]
    pub collection_time: Option<String>,
}

/// What System Insights reports of one computer's firewall and antivirus: on a Mac the application
/// firewall (`GET /api/v2/systeminsights/alf`), on Windows what Windows Security Center says
/// (`GET /api/v2/systeminsights/windows_security_center`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudSystemProtection)]
pub struct SystemProtection {
    pub system_id: String,
    #[schema(required = true)]
    pub firewall: Option<bool>,
    #[schema(required = true)]
    pub antivirus: Option<bool>,
    /// When the JumpCloud agent collected these values, as JumpCloud wrote it.
    #[schema(required = true)]
    pub collection_time: Option<String>,
}

/// Everything one run observed and the settings snapshot it judged with: the receipt's inputs.
/// Contains zero API keys or secret material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudObservedInputs)]
pub struct Inputs {
    pub org_id: String,
    pub org_name: String,
    #[schema(required = true)]
    pub provider_id: Option<String>,
    pub started_at: DateTime<Utc>,
    pub observed_at: DateTime<Utc>,
    /// Read-only scopes refused with HTTP 403 during this run.
    pub missing_scopes: Vec<String>,
    #[schema(required = true)]
    pub organization: Option<Organization>,
    #[schema(required = true)]
    pub organization_error: Option<SourceError>,
    /// Provider administrators when `provider_id` is configured; null on single-organisation
    /// tenants or when the listing did not start.
    #[schema(required = true)]
    pub administrators: Option<Vec<Administrator>>,
    #[schema(required = true)]
    pub administrators_error: Option<SourceError>,
    pub users: Vec<SystemUser>,
    #[schema(required = true)]
    pub users_error: Option<SourceError>,
    /// Event count returned by `POST /insights/directory/v1/events/count` over the 90-day window.
    #[schema(required = true)]
    pub insights_event_count: Option<usize>,
    #[schema(required = true)]
    pub insights_error: Option<SourceError>,
    /// Latest HR roster available when the run started; null when no HR connector recorded one.
    #[schema(required = true)]
    pub hr_roster: Option<RecordedRoster>,
    /// Conflicting active HR providers when two or more non-disconnected HR sources had rosters.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hr_roster_conflicts: Vec<Provider>,
    /// Snapshot of `jumpcloud.users-mfa-configured` operator settings at run start.
    pub users_mfa_settings: Vec<Setting>,
    /// Snapshot of `jumpcloud.leavers-suspended` operator settings at run start.
    pub leavers_settings: Vec<Setting>,
    /// Managed systems returned by `GET /api/systems`. Empty on pre-MDM receipts.
    #[serde(default)]
    pub systems: Vec<ManagedSystem>,
    #[serde(default)]
    pub systems_error: Option<SourceError>,
    /// macOS / Linux disk encryption rows returned by `GET /api/v2/systeminsights/disk_encryption`.
    #[serde(default)]
    pub disk_encryption_volumes: Vec<DiskEncryptionVolume>,
    #[serde(default)]
    pub disk_encryption_error: Option<SourceError>,
    /// Windows BitLocker rows returned by `GET /api/v2/systeminsights/bitlocker_info`.
    #[serde(default)]
    pub bitlocker_volumes: Vec<BitlockerVolume>,
    #[serde(default)]
    pub bitlocker_error: Option<SourceError>,
    /// Snapshot of `jumpcloud.disk-encryption` operator settings at run start.
    #[serde(default)]
    pub disk_encryption_settings: Vec<Setting>,
    /// Firewall and antivirus of each computer. No test judges them; the device register shows
    /// them. Empty when System Insights is not readable and in receipts recorded before they were read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protections: Vec<SystemProtection>,
}

/// Outcome of one JumpCloud check as stored in receipts and run summaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JumpcloudOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}

impl Outcome {
    pub(crate) fn from_contract(outcome: ContractOutcome) -> Self {
        match outcome {
            ContractOutcome::Passed => Self::Passed,
            ContractOutcome::Failed => Self::Failed,
            ContractOutcome::InsufficientEvidence => Self::InsufficientEvidence,
            ContractOutcome::NotApplicable => Self::NotApplicable,
        }
    }

    pub(crate) fn contract(self) -> ContractOutcome {
        match self {
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
            Self::NotApplicable => ContractOutcome::NotApplicable,
        }
    }
}

/// What `jumpcloud.disk-encryption` established for one device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JumpcloudDiskEncryptionStanding)]
pub enum DiskEncryptionStanding {
    /// In scope, recent `lastContact`, non-empty serial, platform encryption verified without
    /// `fde.keyPresent = false`.
    Encrypted,
    /// In scope, recent `lastContact`, confirmed not encrypted via `fde.active = false` or System
    /// Insights volume telemetry.
    NotEncrypted,
    /// In scope, recent `lastContact`, `fde.keyPresent = false` reported.
    KeyNotEscrowed,
    /// In scope, recent `lastContact`, no `system.fde` and no System Insights rows when both
    /// `/api/systems` and the relevant System Insights listing completed cleanly.
    MissingEncryptionReport,
    /// Reported by System Insights (`disk_encryption` or `bitlocker_info`) but absent from a
    /// complete `/api/systems` roster.
    MissingFromRoster,
    /// In scope, recent `lastContact`, no encryption failure proven, serial number missing or blank.
    MissingSerial,
    /// In scope, `lastContact` missing, in the future, or older than
    /// `max_days_since_last_checkin`.
    CheckinStale,
    /// In scope, recent `lastContact`, required System Insights endpoint errored or encryption
    /// telemetry is incomplete or in progress.
    UndecidedState,
    /// Managed system omits `os` or reports an unrecognized platform (`Platform::Other`).
    PlatformUnknown,
    /// Required operator parameter `max_days_since_last_checkin` is unset.
    NotDecided,
    /// Recognized non-computer platform (`iOS`, `iPadOS`, `Android`, `ChromeOS`) or excluded system.
    OutOfScope,
}

impl DiskEncryptionStanding {
    fn failed(self) -> bool {
        matches!(
            self,
            Self::NotEncrypted
                | Self::KeyNotEscrowed
                | Self::MissingEncryptionReport
                | Self::MissingFromRoster
        )
    }

    fn undecided(self) -> bool {
        matches!(
            self,
            Self::MissingSerial
                | Self::CheckinStale
                | Self::UndecidedState
                | Self::PlatformUnknown
                | Self::NotDecided
        )
    }

    fn outcome(self) -> Option<Outcome> {
        match self {
            Self::Encrypted => Some(Outcome::Passed),
            standing if standing.failed() => Some(Outcome::Failed),
            Self::OutOfScope => None,
            _ => Some(Outcome::InsufficientEvidence),
        }
    }
}

/// Per-device disk encryption receipt record for `jumpcloud.disk-encryption`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudDiskEncryptionDeviceResult)]
pub struct DiskEncryptionDeviceResult {
    pub system_id: String,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub display_name: Option<String>,
    #[schema(required = true)]
    pub hostname: Option<String>,
    #[schema(required = true)]
    pub os: Option<String>,
    #[schema(required = true)]
    pub os_version: Option<String>,
    pub platform: device_roster::Platform,
    /// Agent online indicator from `/api/systems` (display only; never excludes sleeping laptops).
    #[schema(required = true)]
    pub active: Option<bool>,
    #[schema(required = true)]
    pub last_contact: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub fde_active: Option<bool>,
    #[schema(required = true)]
    pub key_present: Option<bool>,
    #[schema(required = true)]
    pub collection_time: Option<String>,
    pub standing: DiskEncryptionStanding,
    #[schema(required = true)]
    pub outcome: Option<Outcome>,
    pub reason: String,
}

/// Detailed fleet disk-encryption assessment embedded in `Assessment::disk_encryption_detail`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudDiskEncryptionAssessment)]
pub struct DiskEncryptionAssessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub in_scope: u32,
    pub encrypted: u32,
    pub not_encrypted: u32,
    pub key_not_escrowed: u32,
    pub missing_from_roster: u32,
    pub missing_encryption_report: u32,
    pub undecided: u32,
    pub devices: Vec<DiskEncryptionDeviceResult>,
}

/// Summary of one rule inside a JumpCloud run receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudRuleSummary)]
pub struct RuleSummary {
    pub rule_id: String,
    pub rule_version: String,
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub description: String,
}

/// Combined assessment of JumpCloud critical tests from one run's inputs.
/// Historical pre-MDM `jumpcloud-receipt@1` rows carry `disk_encryption: None` and
/// `disk_encryption_detail: None`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudAssessment)]
pub struct Assessment {
    pub admin_mfa: RuleSummary,
    pub users_mfa: RuleSummary,
    pub leavers: RuleSummary,
    pub directory_insights: RuleSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_encryption: Option<RuleSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_encryption_detail: Option<DiskEncryptionAssessment>,
}

impl Assessment {
    #[cfg(test)]
    pub(crate) fn outcomes(&self) -> Vec<(&str, Outcome)> {
        let mut out = vec![
            (self.admin_mfa.rule_id.as_str(), self.admin_mfa.outcome),
            (self.users_mfa.rule_id.as_str(), self.users_mfa.outcome),
            (self.leavers.rule_id.as_str(), self.leavers.outcome),
            (
                self.directory_insights.rule_id.as_str(),
                self.directory_insights.outcome,
            ),
        ];
        if let Some(de) = &self.disk_encryption {
            out.push((de.rule_id.as_str(), de.outcome));
        }
        out
    }
}

/// The stored record of one JumpCloud run: its inputs and rule assessments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JumpcloudReceipt)]
pub struct Receipt {
    pub receipt_version: String,
    pub inputs: Inputs,
    pub assessment: Assessment,
}

impl Receipt {
    #[cfg(test)]
    pub(crate) fn new(workspace: &str, inputs: Inputs) -> Self {
        let (_, assessment) = evaluate_run(workspace, &inputs);
        Self {
            receipt_version: RECEIPT_VERSION.to_owned(),
            inputs,
            assessment,
        }
    }

    /// Replays JumpCloud rules offline from the recorded inputs and settings snapshot without
    /// contacting JumpCloud or reading live settings. Dispatches `users_mfa` on its recorded
    /// `rule_version` (`@1` vs `@2`) and preserves historical 4-rule pre-MDM receipts (where
    /// `disk_encryption` is `None`). Returns `None` for an unknown receipt or rule version.
    pub fn replay(&self, workspace: &str) -> Option<Assessment> {
        if self.receipt_version != RECEIPT_VERSION {
            return None;
        }
        let users_mfa_version = self.assessment.users_mfa.rule_version.as_str();
        let users_mfa_rule = if users_mfa_version == USERS_MFA_CONFIGURED.version {
            USERS_MFA_CONFIGURED
        } else if users_mfa_version == USERS_MFA_CONFIGURED_V1.version {
            USERS_MFA_CONFIGURED_V1
        } else {
            return None;
        };
        let legacy = [
            admin_mfa_result(workspace, &self.inputs),
            users_mfa_result_for(workspace, &self.inputs, users_mfa_rule),
            leavers_result(workspace, &self.inputs),
            directory_insights_result(&self.inputs),
        ];
        match &self.assessment.disk_encryption {
            None => {
                if self.assessment.disk_encryption_detail.is_some() {
                    return None;
                }
                Some(Assessment {
                    admin_mfa: summary_of(&legacy[0]),
                    users_mfa: summary_of(&legacy[1]),
                    leavers: summary_of(&legacy[2]),
                    directory_insights: summary_of(&legacy[3]),
                    disk_encryption: None,
                    disk_encryption_detail: None,
                })
            }
            Some(recorded) => {
                if recorded.rule_version != DISK_ENCRYPTION.version {
                    return None;
                }
                let detail = assess_disk_encryption(&self.inputs);
                let de_result = disk_encryption_result(workspace, &self.inputs, &detail);
                Some(Assessment {
                    admin_mfa: summary_of(&legacy[0]),
                    users_mfa: summary_of(&legacy[1]),
                    leavers: summary_of(&legacy[2]),
                    directory_insights: summary_of(&legacy[3]),
                    disk_encryption: Some(summary_of(&de_result)),
                    disk_encryption_detail: Some(detail),
                })
            }
        }
    }
}

/// Computes which scopes were granted, refused or unknown during one run.
/// When JumpCloud refused the API key itself (HTTP 401) or returned HTTP 402 (feature not
/// licensed on plan), the affected scope is unknown (`None`), never marked missing (`false`).
pub(crate) fn scope_grants(inputs: &Inputs) -> Vec<(&'static str, Option<bool>)> {
    let org_granted = match (&inputs.organization, inputs.organization_error) {
        (Some(_), None) => Some(true),
        (_, Some(SourceError::ScopeDenied)) => Some(false),
        _ => None,
    };
    let providers_granted = match (
        &inputs.provider_id,
        &inputs.administrators,
        inputs.administrators_error,
    ) {
        (None, _, _) => None,
        (Some(_), Some(_), None) => Some(true),
        (Some(_), _, Some(SourceError::ScopeDenied)) => Some(false),
        _ => None,
    };
    let users_granted = match inputs.users_error {
        None => Some(true),
        Some(SourceError::ScopeDenied) => Some(false),
        _ => None,
    };
    let insights_granted = match (inputs.insights_event_count, inputs.insights_error) {
        (Some(_), None) => Some(true),
        (_, Some(SourceError::ScopeDenied)) => Some(false),
        // HTTP 402 means Directory Insights is not enabled for the org, NOT missing scope.
        // HTTP 401 means API key refused, NOT missing scope.
        _ => None,
    };
    let systems_granted = match inputs.systems_error {
        None => Some(true),
        Some(SourceError::ScopeDenied) => Some(false),
        _ => None,
    };
    let system_insights_granted = match (inputs.disk_encryption_error, inputs.bitlocker_error) {
        (None, None) => Some(true),
        (Some(SourceError::ScopeDenied), _) | (_, Some(SourceError::ScopeDenied)) => Some(false),
        // HTTP 402 means System Insights is not enabled on the plan, NOT missing scope.
        // HTTP 401 means API key refused, NOT missing scope.
        _ => None,
    };
    vec![
        (ORGANIZATIONS_SCOPE, org_granted),
        (PROVIDERS_SCOPE, providers_granted),
        (USERS_SCOPE, users_granted),
        (DIRECTORY_INSIGHTS_SCOPE, insights_granted),
        (SYSTEMS_SCOPE, systems_granted),
        (SYSTEM_INSIGHTS_SCOPE, system_insights_granted),
    ]
}

/// Computes scope grants for a stored receipt, leaving MDM scopes unknown (`None`) on historical
/// pre-MDM 4-rule receipts that never called `/api/systems` or System Insights.
pub(crate) fn receipt_scope_grants(receipt: &Receipt) -> Vec<(&'static str, Option<bool>)> {
    let mut grants = scope_grants(&receipt.inputs);
    if receipt.assessment.disk_encryption.is_none() {
        for (scope, granted) in &mut grants {
            if *scope == SYSTEMS_SCOPE || *scope == SYSTEM_INSIGHTS_SCOPE {
                *granted = None;
            }
        }
    }
    grants
}

fn summary_of(result: &CheckResult) -> RuleSummary {
    let collection = result.collection();
    RuleSummary {
        rule_id: collection.rule.id.to_owned(),
        rule_version: collection.rule.version.to_owned(),
        outcome: Outcome::from_contract(result.outcome()),
        coverage: collection.coverage.state(),
        coverage_reasons: collection.coverage.reasons().to_vec(),
        description: result.description().to_owned(),
    }
}

pub(crate) fn assessment_from_results(
    results: &[CheckResult; 5],
    disk_encryption_detail: DiskEncryptionAssessment,
) -> Assessment {
    Assessment {
        admin_mfa: summary_of(&results[0]),
        users_mfa: summary_of(&results[1]),
        leavers: summary_of(&results[2]),
        directory_insights: summary_of(&results[3]),
        disk_encryption: Some(summary_of(&results[4])),
        disk_encryption_detail: Some(disk_encryption_detail),
    }
}

/// Evaluates all five JumpCloud critical tests and builds their combined receipt assessment.
pub(crate) fn evaluate_run(workspace: &str, inputs: &Inputs) -> ([CheckResult; 5], Assessment) {
    let detail = assess_disk_encryption(inputs);
    let results = [
        admin_mfa_result(workspace, inputs),
        users_mfa_result(workspace, inputs),
        leavers_result(workspace, inputs),
        directory_insights_result(inputs),
        disk_encryption_result(workspace, inputs, &detail),
    ];
    let assessment = assessment_from_results(&results, detail);
    (results, assessment)
}

/// Evaluates all five JumpCloud critical tests from one run's inputs.
#[cfg(test)]
pub(crate) fn evaluate_all(workspace: &str, inputs: &Inputs) -> [CheckResult; 5] {
    evaluate_run(workspace, inputs).0
}

fn collection(inputs: &Inputs, rule: RuleIdentity, coverage: Coverage) -> Collection {
    let org_id = if inputs.org_id.is_empty() {
        "jumpcloud".to_owned()
    } else {
        inputs.org_id.clone()
    };
    let org_name = inputs
        .organization
        .as_ref()
        .map(|org| org.display_name.clone())
        .filter(|name| !name.is_empty())
        .or_else(|| (!inputs.org_name.is_empty()).then(|| inputs.org_name.clone()))
        .unwrap_or_else(|| org_id.clone());
    // Fit `connector_check_records.target_name` (`CHECK (length(target_name) BETWEEN 1 AND 256)` in
    // `0058_connector_check_contract.sql`).
    let target_name = super::store::bounded_org_name(&format!("JumpCloud {org_name}"), &org_id);
    Collection {
        rule,
        target: Target {
            id: org_id.clone(),
            name: target_name,
        },
        run: CollectionRun {
            requested_scope: vec![org_id],
            window_from: None,
            as_of: inputs.observed_at,
            collector_version: COLLECTOR_VERSION,
            started_at: inputs.started_at,
            finished_at: inputs.observed_at,
        },
        coverage,
    }
}

fn opt_bool(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "true",
        Some(false) => "false",
        None => "absent",
    }
}

fn error_observation(
    key: &str,
    scope: &str,
    source: &str,
    error: SourceError,
    observed_at: DateTime<Utc>,
) -> Observation {
    let (label, detail) = match error {
        SourceError::Authentication => (
            "API key refused",
            "JumpCloud returned HTTP 401 Unauthorized: the API key was reset, revoked, or is invalid. Resetting the key in JumpCloud breaks the connection; replace the key file and reconnect."
                .to_owned(),
        ),
        SourceError::ScopeDenied => (
            "Scope not granted",
            if scope == DIRECTORY_INSIGHTS_SCOPE {
                format!(
                    "JumpCloud returned HTTP 403 Forbidden: the administrator role behind the API key lacks read access (OpenAPI scope {scope}), or is a Command Runner role (which cannot query Directory Insights). Use the built-in Read Only role or a Custom Admin Role with Insights access."
                )
            } else {
                format!(
                    "JumpCloud returned HTTP 403 Forbidden: the administrator role behind the API key lacks read access (OpenAPI scope {scope}). Use the built-in Read Only role or a Custom Admin Role with the required read permissions."
                )
            },
        ),
        SourceError::PaymentRequired => {
            if scope == SYSTEM_INSIGHTS_SCOPE {
                (
                    "System Insights not enabled",
                    "System Insights is not enabled on this organisation's JumpCloud plan (requires the System Insights add-on). Linux computers and computers without reported encryption status cannot be judged without System Insights."
                        .to_owned(),
                )
            } else {
                (
                    "Directory Insights not enabled",
                    "JumpCloud returned HTTP 402 Payment Required: Directory Insights is not enabled on this organisation's JumpCloud package plan."
                        .to_owned(),
                )
            }
        }
        SourceError::NotFound => (
            "Resource not found",
            "JumpCloud returned HTTP 404 Not Found: verify the configured organisation ID (x-org-id) or provider ID."
                .to_owned(),
        ),
        SourceError::RateLimited => (
            "Rate limited",
            "JumpCloud returned HTTP 429 Too Many Requests before the listing finished.".to_owned(),
        ),
        SourceError::PaginationGap => (
            "Listing incomplete",
            "A later page failed or repeated records before the JumpCloud listing finished."
                .to_owned(),
        ),
        SourceError::Unavailable => (
            "Source unavailable",
            "JumpCloud could not be reached or returned a server error.".to_owned(),
        ),
        SourceError::InvalidResponse => (
            "Unreadable response",
            "JumpCloud returned a response that could not be parsed.".to_owned(),
        ),
        SourceError::ResponseTooLarge => (
            "Response exceeded size limit",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON.to_owned(),
        ),
    };
    Observation {
        key: key.to_owned(),
        label: label.to_owned(),
        detail,
        source: source.to_owned(),
        observed_at,
    }
}

// ============================================================================
// Rule 1: jumpcloud.admin-mfa
// ============================================================================

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AdminMfaJudged {
    require_admin_mfa: Option<bool>,
    provider_tenant: bool,
    active_admins_total: usize,
    active_admins_with_mfa: usize,
    active_admins_without_mfa: usize,
    active_admins_unknown_mfa: usize,
    admin_listing_complete: bool,
}

impl AdminMfaJudged {
    fn consistent(&self) -> bool {
        let sum = self
            .active_admins_with_mfa
            .checked_add(self.active_admins_without_mfa)
            .and_then(|total| total.checked_add(self.active_admins_unknown_mfa));
        sum == Some(self.active_admins_total)
            && (self.provider_tenant
                || (self.active_admins_total == 0 && !self.admin_listing_complete))
    }

    fn outcome(&self) -> ContractOutcome {
        if self.require_admin_mfa == Some(false) {
            return ContractOutcome::Failed;
        }
        if self.provider_tenant && self.active_admins_without_mfa > 0 {
            return ContractOutcome::Failed;
        }
        // Single-organisation tenants NEVER pass on the flag alone as per-administrator proof
        // (IAN-220 Acceptance #2).
        if self.require_admin_mfa == Some(true)
            && self.provider_tenant
            && self.admin_listing_complete
            && self.active_admins_total > 0
            && self.active_admins_unknown_mfa == 0
            && self.active_admins_with_mfa == self.active_admins_total
        {
            return ContractOutcome::Passed;
        }
        ContractOutcome::InsufficientEvidence
    }
}

fn judge_admin_mfa(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.all().is_empty() {
        return None;
    }
    let inputs = serde_json::from_value::<AdminMfaJudged>(judged.judged.clone())
        .ok()
        .filter(AdminMfaJudged::consistent)?;
    Some(inputs.outcome())
}

/// Fit the evidence first. A resource list may never displace observations or name
/// only a subset of failures. Matched by JumpCloud ID and named as the evidence names each.
fn name_failures<'a>(
    workspace: &str,
    result: CheckResult,
    kind: &str,
    failures: impl Iterator<Item = (&'a str, Option<&'a str>)>,
) -> CheckResult {
    if result.outcome() != ContractOutcome::Failed
        || result.collection().coverage.state() != CoverageState::Complete
    {
        return result;
    }
    let mut resources = Vec::new();
    for (id, name) in failures {
        if resources.len() == FAILING_RESOURCES_MAX || !valid_jumpcloud_id(id) {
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

fn admin_mfa_result(workspace: &str, inputs: &Inputs) -> CheckResult {
    let observed_at = inputs.observed_at;
    let provider_tenant = inputs.provider_id.is_some();
    let observed_admins = provider_tenant
        && inputs
            .administrators
            .as_ref()
            .is_some_and(|list| !list.is_empty());
    let observed_any = inputs.organization.is_some() || observed_admins;
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();

    if let Some(error) = inputs.organization_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
        observations.push(error_observation(
            "evidence-gap-organization",
            ORGANIZATIONS_SCOPE,
            ORG_SOURCE,
            error,
            observed_at,
        ));
    }

    let require_admin_mfa = inputs
        .organization
        .as_ref()
        .and_then(|org| org.require_admin_mfa);

    if let Some(org) = &inputs.organization {
        let flag_text = match org.require_admin_mfa {
            Some(true) => "true (Global MFA Requirement under Settings > Security > Admin Accounts is enabled; does not apply to administrators signing in with Google, who rely on Google account MFA)".to_owned(),
            Some(false) => "false (administrator MFA is not required in organisation settings)".to_owned(),
            None => "absent from the organisation record".to_owned(),
        };
        observations.push(Observation {
            key: "organization-require-admin-mfa".to_owned(),
            label: "Organisation administrator MFA setting".to_owned(),
            detail: format!(
                "Organisation {} ({}): settings.requireAdminMFA is {flag_text}.",
                org.display_name, org.id
            ),
            source: format!("{ORG_SOURCE}/{}", org.id),
            observed_at,
        });
        if org.require_admin_mfa.is_none() {
            coverage = coverage.and(true, CoverageReason::NotStated);
            observations.push(Observation {
                key: "evidence-gap-require-admin-mfa-absent".to_owned(),
                label: "Evidence gap".to_owned(),
                detail: "The settings.requireAdminMFA field was absent from the JumpCloud organisation record, so administrator MFA enforcement could not be confirmed."
                    .to_owned(),
                source: format!("{ORG_SOURCE}/{}", org.id),
                observed_at,
            });
        }
    } else if inputs.organization_error.is_none() {
        coverage = coverage.and(observed_any, CoverageReason::SourceUnavailable);
    }

    let mut active_admins_total: usize = 0;
    let mut active_admins_with_mfa: usize = 0;
    let mut active_admins_without_mfa: usize = 0;
    let mut active_admins_unknown_mfa: usize = 0;
    let mut suspended_admins: usize = 0;
    let mut admin_listing_complete = false;
    let mut admin_rows: Vec<(u8, Observation)> = Vec::new();

    if provider_tenant {
        if let Some(error) = inputs.administrators_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
            observations.push(error_observation(
                "evidence-gap-provider-administrators",
                PROVIDERS_SCOPE,
                PROVIDER_ADMINS_SOURCE,
                error,
                observed_at,
            ));
        }
        if let Some(admins) = &inputs.administrators {
            admin_listing_complete = inputs.administrators_error.is_none();
            for admin in admins {
                let email = admin.email.as_deref().unwrap_or(admin.id.as_str());
                let role = admin.role_name.as_deref().unwrap_or("unspecified role");
                if admin.suspended {
                    suspended_admins = suspended_admins.saturating_add(1);
                    admin_rows.push((
                        3,
                        Observation {
                            key: format!("admin-{}", admin.id),
                            label: "Suspended administrator".to_owned(),
                            detail: format!(
                                "{email} ({role}) is suspended; enableMultiFactor is {}.",
                                admin.enable_multi_factor.map_or("absent", |v| if v {
                                    "true"
                                } else {
                                    "false"
                                })
                            ),
                            source: format!("{PROVIDER_ADMINS_SOURCE}, administrator {}", admin.id),
                            observed_at,
                        },
                    ));
                    continue;
                }
                active_admins_total = active_admins_total.saturating_add(1);
                match admin.enable_multi_factor {
                    Some(true) => {
                        active_admins_with_mfa = active_admins_with_mfa.saturating_add(1);
                        admin_rows.push((
                            2,
                            Observation {
                                key: format!("admin-{}", admin.id),
                                label: "Administrator MFA enabled".to_owned(),
                                detail: format!(
                                    "{email} ({role}) is active with enableMultiFactor true."
                                ),
                                source: format!(
                                    "{PROVIDER_ADMINS_SOURCE}, administrator {}",
                                    admin.id
                                ),
                                observed_at,
                            },
                        ));
                    }
                    Some(false) => {
                        active_admins_without_mfa = active_admins_without_mfa.saturating_add(1);
                        admin_rows.push((
                            0,
                            Observation {
                                key: format!("admin-{}", admin.id),
                                label: "Administrator missing MFA".to_owned(),
                                detail: format!(
                                    "{email} ({role}) is active with enableMultiFactor false."
                                ),
                                source: format!(
                                    "{PROVIDER_ADMINS_SOURCE}, administrator {}",
                                    admin.id
                                ),
                                observed_at,
                            },
                        ));
                    }
                    None => {
                        active_admins_unknown_mfa = active_admins_unknown_mfa.saturating_add(1);
                        coverage = coverage.and(true, CoverageReason::NotStated);
                        admin_rows.push((
                            1,
                            Observation {
                                key: format!("admin-{}", admin.id),
                                label: "Administrator MFA state absent".to_owned(),
                                detail: format!(
                                    "{email} ({role}) is active, but enableMultiFactor was absent."
                                ),
                                source: format!(
                                    "{PROVIDER_ADMINS_SOURCE}, administrator {}",
                                    admin.id
                                ),
                                observed_at,
                            },
                        ));
                    }
                }
            }
            if admin_listing_complete && active_admins_total == 0 {
                coverage = coverage.and(observed_any, CoverageReason::NotStated);
                observations.push(Observation {
                    key: "evidence-gap-no-active-admins".to_owned(),
                    label: "Evidence gap".to_owned(),
                    detail: "JumpCloud returned no active provider administrators, so per-administrator MFA enrolment could not be verified."
                        .to_owned(),
                    source: PROVIDER_ADMINS_SOURCE.to_owned(),
                    observed_at,
                });
            }
            if admin_listing_complete || !admins.is_empty() {
                observations.push(Observation {
                    key: "provider-administrators-summary".to_owned(),
                    label: "Provider administrators".to_owned(),
                    detail: format!(
                        "{active_admins_with_mfa} of {active_admins_total} active administrators have enableMultiFactor true (missing MFA: {active_admins_without_mfa}, absent: {active_admins_unknown_mfa}, suspended: {suspended_admins})."
                    ),
                    source: PROVIDER_ADMINS_SOURCE.to_owned(),
                    observed_at,
                });
            }
        } else if inputs.administrators_error.is_none() {
            coverage = coverage.and(observed_any, CoverageReason::SourceUnavailable);
        }
    } else {
        // Single-organisation tenant: JumpCloud exposes NO documented read endpoint for the
        // administrator roster or each administrator's MFA enrolment. Per Acceptance #2, the
        // organisation flag alone NEVER passes as per-administrator proof.
        coverage = coverage.and(observed_any, CoverageReason::NotStated);
        observations.push(Observation {
            key: "evidence-gap-single-org-admins".to_owned(),
            label: "Per-administrator roster not readable".to_owned(),
            detail: "For a single-organisation tenant, JumpCloud provides no documented read endpoint to list administrators or each administrator's MFA enrolment. The organisation requireAdminMFA flag alone is not per-administrator proof; upload a screenshot of the JumpCloud Admin Portal Administrators list as manual evidence."
                .to_owned(),
            source: ORG_SOURCE.to_owned(),
            observed_at,
        });
    }

    admin_rows.sort_by(|a, b| (a.0, &a.1.key).cmp(&(b.0, &b.1.key)));

    let judged = AdminMfaJudged {
        require_admin_mfa,
        provider_tenant,
        active_admins_total,
        active_admins_with_mfa,
        active_admins_without_mfa,
        active_admins_unknown_mfa,
        admin_listing_complete,
    };
    let evaluated = judged.outcome();
    let judged_json = serde_json::to_value(&judged).unwrap_or_default();
    let flag_label = opt_bool(require_admin_mfa);
    let description = if provider_tenant {
        format!(
            "JumpCloud administrator MFA for provider tenant organisation {}: requireAdminMFA is {flag_label}, {active_admins_with_mfa} of {active_admins_total} active administrators have MFA enabled.",
            inputs.org_name
        )
    } else {
        format!(
            "JumpCloud administrator MFA for single-organisation tenant {}: requireAdminMFA is {flag_label}; per-administrator roster requires manual Administrators list screenshot.",
            inputs.org_name
        )
    };

    let build = |kept: usize| {
        let mut facts = observations.clone();
        facts.extend(admin_rows[..kept].iter().map(|(_, obs)| obs.clone()));
        if kept < admin_rows.len() {
            facts.push(Observation {
                key: "admins-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more administrators are counted above and not listed here, so that the record fits in one export.",
                    admin_rows.len() - kept
                ),
                source: PROVIDER_ADMINS_SOURCE.to_owned(),
                observed_at,
            });
        }
        CheckResult::new(
            collection(inputs, ADMIN_MFA, coverage.clone()),
            evaluated,
            facts,
            description.clone(),
        )
        .with_judged(judged_json.clone())
    };
    let result = fit_rows(workspace, admin_rows.len(), build);
    if require_admin_mfa != Some(true) || !admin_listing_complete || active_admins_unknown_mfa > 0 {
        return result;
    }
    let failures = inputs
        .administrators
        .iter()
        .flatten()
        .filter(|admin| !admin.suspended && admin.enable_multi_factor == Some(false))
        .map(|admin| (admin.id.as_str(), admin.email.as_deref()));
    name_failures(workspace, result, "administrator", failures)
}

// ============================================================================
// Rule 2: jumpcloud.users-mfa-configured
// ============================================================================

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UsersMfaJudged {
    listed: usize,
    configured: usize,
    failing: Vec<String>,
    /// Additional non-excluded failing active users omitted from `failing` so the record fits
    /// within one 64 KiB portable export. Excluded accounts are always retained in `failing`, so
    /// offline replay keeps exact `excluded_accounts` parity.
    #[serde(default)]
    failing_omitted: usize,
    missing_mfa: Vec<String>,
    /// Additional non-excluded active users with missing MFA state omitted from `missing_mfa` so
    /// the record fits within one 64 KiB portable export. Excluded accounts are always retained in
    /// `missing_mfa`.
    #[serde(default)]
    missing_mfa_omitted: usize,
}

fn unique_valid_ids(ids: &[String]) -> bool {
    ids.iter().all(|id| valid_jumpcloud_id(id))
        && ids.iter().collect::<BTreeSet<_>>().len() == ids.len()
}

impl UsersMfaJudged {
    fn consistent(&self) -> bool {
        if !unique_valid_ids(&self.failing) || !unique_valid_ids(&self.missing_mfa) {
            return false;
        }
        let failing_set: BTreeSet<&str> = self.failing.iter().map(String::as_str).collect();
        let disjoint = self
            .missing_mfa
            .iter()
            .all(|id| !failing_set.contains(id.as_str()));
        disjoint
            && self
                .configured
                .checked_add(self.failing.len())
                .and_then(|sum| sum.checked_add(self.failing_omitted))
                .and_then(|sum| sum.checked_add(self.missing_mfa.len()))
                .and_then(|sum| sum.checked_add(self.missing_mfa_omitted))
                .is_some_and(|judged| judged <= self.listed)
    }

    fn outcome(&self, excluded: &BTreeSet<String>) -> ContractOutcome {
        let failing_left = self
            .failing
            .iter()
            .filter(|id| !excluded.contains(*id))
            .count()
            .saturating_add(self.failing_omitted);
        if failing_left > 0 {
            return ContractOutcome::Failed;
        }
        let missing_left = self
            .missing_mfa
            .iter()
            .filter(|id| !excluded.contains(*id))
            .count()
            .saturating_add(self.missing_mfa_omitted);
        if self.listed == 0 || missing_left > 0 || self.configured == 0 {
            return ContractOutcome::InsufficientEvidence;
        }
        ContractOutcome::Passed
    }
}

fn normalized_excluded_accounts(settings: &Settings) -> BTreeSet<String> {
    settings
        .names(EXCLUDED_ACCOUNTS.key)
        .unwrap_or_default()
        .into_iter()
        .map(|id| id.trim().to_owned())
        .filter(|id| !id.is_empty())
        .collect()
}

fn judge_users_mfa(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(USERS_MFA_PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<UsersMfaJudged>(judged.judged.clone())
        .ok()
        .filter(UsersMfaJudged::consistent)?;
    let excluded = normalized_excluded_accounts(&judged.settings);
    Some(inputs.outcome(&excluded))
}

fn enrollment_summary(enrollment: Option<&MfaEnrollment>) -> String {
    let Some(enr) = enrollment else {
        return "mfaEnrollment absent".to_owned();
    };
    let mut parts = Vec::new();
    for (label, value) in [
        ("overall", &enr.overall_status),
        ("totp", &enr.totp_status),
        ("webAuthn", &enr.web_authn_status),
        ("push", &enr.push_status),
        ("sms", &enr.sms_status),
        ("jcGo", &enr.jc_go_status),
    ] {
        if let Some(status) = value.as_deref().filter(|s| !s.is_empty()) {
            parts.push(format!("{label}={status}"));
        }
    }
    if parts.is_empty() {
        "mfaEnrollment empty".to_owned()
    } else {
        format!("mfaEnrollment({})", parts.join(", "))
    }
}

/// Classification of one active user's MFA posture before operator `excluded_accounts` filtering.
///
/// JumpCloud API v1 OpenAPI 3.1.0 (`https://docs.jumpcloud.com/api/1.0/index.yaml`,
/// `components.schemas.systemuserreturn` and `components.schemas.mfa`):
/// - `systemuserreturn.mfa`: object with `configured` (boolean), `exclusion` (boolean),
///   `exclusionUntil` (date-time string) and `exclusionDays` (integer >= 1).
/// - `systemuserreturn.totp_enabled`: boolean covering TOTP only; users enrolled in WebAuthn,
///   Push or JumpCloud Go legitimately carry `totp_enabled: false`.
/// - `systemuserreturn.enable_user_portal_multifactor`: per-user User Portal MFA enforcement flag
///   (`Require Multi-factor Authentication for User Portal`).
/// - `systemuserreturn.mfaEnrollment`: per-factor enrollment status object (`totpStatus`,
///   `webAuthnStatus`, `pushStatus`, `smsStatus`, `jcGoStatus`, `overallStatus`).
///
/// When the `mfa` object is present, `mfa.exclusion == Some(true)` fails and otherwise
/// `mfa.configured` decides factor enrolment (`true` continues, `false` fails, absent is
/// insufficient evidence). `totp_enabled: false` never fails a user on its own. When the `mfa`
/// object is absent, `totp_enabled == Some(true)` continues and anything else is insufficient
/// evidence. Under `@2`, `enable_user_portal_multifactor == Some(false)` always fails as
/// `PortalMfaNotRequired` even when `mfa` or `mfa.configured` is absent (while `ExclusionInForce`
/// and `NotConfigured` keep their failing classifications); once a factor is configured,
/// `enable_user_portal_multifactor` must be `Some(true)` (`None` is insufficient evidence as
/// `MissingPortalMfa`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UserMfaStanding {
    Configured,
    ExclusionInForce,
    NotConfigured,
    PortalMfaNotRequired,
    MissingObject,
    MissingConfigured,
    MissingPortalMfa,
}

fn classify_user_mfa_v1(user: &SystemUser) -> UserMfaStanding {
    match &user.mfa {
        Some(mfa) if mfa.exclusion == Some(true) => UserMfaStanding::ExclusionInForce,
        Some(mfa) => match mfa.configured {
            Some(true) => UserMfaStanding::Configured,
            Some(false) => UserMfaStanding::NotConfigured,
            None => UserMfaStanding::MissingConfigured,
        },
        None if user.totp_enabled == Some(true) => UserMfaStanding::Configured,
        None => UserMfaStanding::MissingObject,
    }
}

fn classify_user_mfa(user: &SystemUser) -> UserMfaStanding {
    match classify_user_mfa_v1(user) {
        UserMfaStanding::Configured => match user.enable_user_portal_multifactor {
            Some(true) => UserMfaStanding::Configured,
            Some(false) => UserMfaStanding::PortalMfaNotRequired,
            None => UserMfaStanding::MissingPortalMfa,
        },
        UserMfaStanding::MissingObject | UserMfaStanding::MissingConfigured
            if user.enable_user_portal_multifactor == Some(false) =>
        {
            UserMfaStanding::PortalMfaNotRequired
        }
        other => other,
    }
}

fn mfa_standing_phrase(user: &SystemUser) -> &'static str {
    match user.mfa.as_ref() {
        Some(m) if m.configured == Some(true) => "with MFA configured",
        None if user.totp_enabled == Some(true) => "with TOTP enabled (mfa object absent)",
        Some(_) => "with mfa.configured absent",
        None => "with mfa object absent",
    }
}

fn users_mfa_result(workspace: &str, inputs: &Inputs) -> CheckResult {
    users_mfa_result_for(workspace, inputs, USERS_MFA_CONFIGURED)
}

fn users_mfa_result_for(workspace: &str, inputs: &Inputs, rule: RuleIdentity) -> CheckResult {
    let is_v1 = rule.version == USERS_MFA_CONFIGURED_V1.version;
    let observed_at = inputs.observed_at;
    let settings = if inputs.users_mfa_settings.is_empty() {
        Settings::defaults(USERS_MFA_PARAMETERS.parameters)
    } else {
        Settings::new(inputs.users_mfa_settings.clone())
    };
    let excluded = normalized_excluded_accounts(&settings);

    let mut coverage = Coverage::complete();
    let mut facts = Vec::new();
    if let Some(error) = inputs.users_error {
        coverage = coverage.and(!inputs.users.is_empty(), coverage_reason(error));
        facts.push(error_observation(
            "evidence-gap-users",
            USERS_SCOPE,
            USERS_SOURCE,
            error,
            observed_at,
        ));
    }

    let mut incomplete_mfa = false;
    let mut configured_count: usize = 0;
    let mut inactive_count: usize = 0;
    let mut excluded_count: usize = 0;
    let mut failing_excluded: Vec<String> = Vec::new();
    let mut failing_non_excluded: Vec<String> = Vec::new();
    let mut missing_excluded: Vec<String> = Vec::new();
    let mut missing_non_excluded: Vec<String> = Vec::new();
    let mut user_rows: Vec<(u8, Observation)> = Vec::new();

    for user in &inputs.users {
        if user.is_inactive() {
            inactive_count = inactive_count.saturating_add(1);
            continue;
        }
        // A definite failure can mask an unknown second MFA requirement.
        if !excluded.contains(&user.id)
            && (user.enable_user_portal_multifactor.is_none()
                || user
                    .mfa
                    .as_ref()
                    .map_or(user.totp_enabled != Some(true), |mfa| {
                        mfa.configured.is_none()
                    }))
        {
            incomplete_mfa = true;
        }
        let label_name = user.display_label();
        let state = user.state.as_deref().unwrap_or("unknown");
        let enr = enrollment_summary(user.mfa_enrollment.as_ref());
        let portal = opt_bool(user.enable_user_portal_multifactor);
        let totp = opt_bool(user.totp_enabled);
        let standing = if is_v1 {
            classify_user_mfa_v1(user)
        } else {
            classify_user_mfa(user)
        };

        if excluded.contains(&user.id) {
            excluded_count = excluded_count.saturating_add(1);
            user_rows.push((
                2,
                Observation {
                    key: format!("excluded-user-{}", user.id),
                    label: "Excluded service account".to_owned(),
                    detail: format!(
                        "{label_name} (state {state}, activated {}, suspended {}) is listed in excluded service accounts; totp_enabled={totp}, enable_user_portal_multifactor={portal}, {enr}.",
                        opt_bool(user.activated),
                        user.suspended
                    ),
                    source: format!("{USERS_SOURCE}, user {}", user.id),
                    observed_at,
                },
            ));
            if user.activated.is_none() {
                missing_excluded.push(user.id.clone());
                continue;
            }
            // Track in failing/missing_mfa BEFORE exclusion if applicable, so replay can filter
            // against the recorded excluded_accounts setting cleanly.
            match standing {
                UserMfaStanding::Configured => {}
                UserMfaStanding::ExclusionInForce
                | UserMfaStanding::NotConfigured
                | UserMfaStanding::PortalMfaNotRequired => {
                    failing_excluded.push(user.id.clone());
                }
                UserMfaStanding::MissingObject
                | UserMfaStanding::MissingConfigured
                | UserMfaStanding::MissingPortalMfa => {
                    missing_excluded.push(user.id.clone());
                }
            }
            continue;
        }

        if user.activated.is_none() {
            missing_non_excluded.push(user.id.clone());
            coverage = coverage.and(true, CoverageReason::NotStated);
            user_rows.push((
                1,
                Observation {
                    key: format!("missing-activated-user-{}", user.id),
                    label: "Activation state absent".to_owned(),
                    detail: format!(
                        "{label_name} (state {state}) has no activated field in the user record, so whether this account is in use could not be judged; totp_enabled={totp}, enable_user_portal_multifactor={portal}, {enr}."
                    ),
                    source: format!("{USERS_SOURCE}, user {}", user.id),
                    observed_at,
                },
            ));
            continue;
        }

        match standing {
            UserMfaStanding::Configured => {
                configured_count = configured_count.saturating_add(1);
            }
            UserMfaStanding::ExclusionInForce => {
                failing_non_excluded.push(user.id.clone());
                let mfa = user.mfa.as_ref();
                let until = mfa
                    .and_then(|m| m.exclusion_until.as_deref())
                    .unwrap_or("no expiry recorded");
                let configured_text = opt_bool(mfa.and_then(|m| m.configured));
                user_rows.push((
                    0,
                    Observation {
                        key: format!("failing-user-{}", user.id),
                        label: "MFA exclusion in force".to_owned(),
                        detail: format!(
                            "{label_name} (state {state}) is active with mfa.exclusion true (exclusionUntil: {until}); mfa.configured={configured_text}, totp_enabled={totp}, enable_user_portal_multifactor={portal}, {enr}."
                        ),
                        source: format!("{USERS_SOURCE}, user {}", user.id),
                        observed_at,
                    },
                ));
            }
            UserMfaStanding::NotConfigured => {
                failing_non_excluded.push(user.id.clone());
                let mfa = user.mfa.as_ref();
                let configured_text = opt_bool(mfa.and_then(|m| m.configured));
                let exclusion_text = opt_bool(mfa.and_then(|m| m.exclusion));
                user_rows.push((
                    0,
                    Observation {
                        key: format!("failing-user-{}", user.id),
                        label: "MFA not configured".to_owned(),
                        detail: format!(
                            "{label_name} (state {state}) is active without MFA configured (mfa.configured={configured_text}, totp_enabled={totp}, mfa.exclusion={exclusion_text}, enable_user_portal_multifactor={portal}, {enr})."
                        ),
                        source: format!("{USERS_SOURCE}, user {}", user.id),
                        observed_at,
                    },
                ));
            }
            UserMfaStanding::PortalMfaNotRequired => {
                failing_non_excluded.push(user.id.clone());
                let mfa = user.mfa.as_ref();
                let configured_text = opt_bool(mfa.and_then(|m| m.configured));
                let exclusion_text = opt_bool(mfa.and_then(|m| m.exclusion));
                let mfa_status = mfa_standing_phrase(user);
                user_rows.push((
                    0,
                    Observation {
                        key: format!("failing-user-{}", user.id),
                        label: "User Portal MFA not required".to_owned(),
                        detail: format!(
                            "{label_name} (state {state}) is active {mfa_status} (mfa.configured={configured_text}, totp_enabled={totp}, mfa.exclusion={exclusion_text}, {enr}), and enable_user_portal_multifactor=false. Per-user User Portal MFA is not required; Conditional Access Policies are not read by this connector."
                        ),
                        source: format!("{USERS_SOURCE}, user {}", user.id),
                        observed_at,
                    },
                ));
            }
            UserMfaStanding::MissingObject => {
                missing_non_excluded.push(user.id.clone());
                coverage = coverage.and(true, CoverageReason::NotStated);
                user_rows.push((
                    1,
                    Observation {
                        key: format!("missing-mfa-user-{}", user.id),
                        label: "MFA object absent".to_owned(),
                        detail: format!(
                            "{label_name} (state {state}) is active, but the user record has no mfa object; totp_enabled={totp}, enable_user_portal_multifactor={portal}, {enr}."
                        ),
                        source: format!("{USERS_SOURCE}, user {}", user.id),
                        observed_at,
                    },
                ));
            }
            UserMfaStanding::MissingConfigured => {
                missing_non_excluded.push(user.id.clone());
                coverage = coverage.and(true, CoverageReason::NotStated);
                user_rows.push((
                    1,
                    Observation {
                        key: format!("missing-mfa-user-{}", user.id),
                        label: "MFA state absent".to_owned(),
                        detail: format!(
                            "{label_name} (state {state}) is active, but mfa.configured was absent from the mfa object (totp_enabled={totp}, enable_user_portal_multifactor={portal}, {enr})."
                        ),
                        source: format!("{USERS_SOURCE}, user {}", user.id),
                        observed_at,
                    },
                ));
            }
            UserMfaStanding::MissingPortalMfa => {
                missing_non_excluded.push(user.id.clone());
                coverage = coverage.and(true, CoverageReason::NotStated);
                let mfa = user.mfa.as_ref();
                let configured_text = opt_bool(mfa.and_then(|m| m.configured));
                let exclusion_text = opt_bool(mfa.and_then(|m| m.exclusion));
                let mfa_status = mfa_standing_phrase(user);
                user_rows.push((
                    1,
                    Observation {
                        key: format!("missing-mfa-user-{}", user.id),
                        label: "User Portal MFA state absent".to_owned(),
                        detail: format!(
                            "{label_name} (state {state}) is active {mfa_status} (mfa.configured={configured_text}, totp_enabled={totp}, mfa.exclusion={exclusion_text}, {enr}), but enable_user_portal_multifactor was absent from the user record."
                        ),
                        source: format!("{USERS_SOURCE}, user {}", user.id),
                        observed_at,
                    },
                ));
            }
        }
    }

    failing_excluded.sort();
    failing_excluded.dedup();
    failing_non_excluded.sort();
    failing_non_excluded.dedup();
    missing_excluded.sort();
    missing_excluded.dedup();
    missing_non_excluded.sort();
    missing_non_excluded.dedup();

    let non_excluded_failing = failing_non_excluded.len();
    let non_excluded_missing = missing_non_excluded.len();

    if inputs.users_error.is_none() && inputs.users.is_empty() {
        coverage = coverage.and(false, CoverageReason::NotStated);
        facts.push(Observation {
            key: "evidence-gap-empty-users".to_owned(),
            label: "Evidence gap".to_owned(),
            detail:
                "JumpCloud returned no system users, so user MFA enrolment could not be judged."
                    .to_owned(),
            source: USERS_SOURCE.to_owned(),
            observed_at,
        });
    } else if inputs.users_error.is_none()
        && configured_count == 0
        && non_excluded_failing == 0
        && non_excluded_missing == 0
    {
        coverage = coverage.and(true, CoverageReason::NotStated);
        facts.push(Observation {
            key: "evidence-gap-no-active-users".to_owned(),
            label: "Evidence gap".to_owned(),
            detail: "No active JumpCloud user outside excluded service accounts was left to judge."
                .to_owned(),
            source: USERS_SOURCE.to_owned(),
            observed_at,
        });
    }

    let judged_active = configured_count
        .saturating_add(non_excluded_failing)
        .saturating_add(non_excluded_missing);
    let summary_detail = if is_v1 {
        format!(
            "{configured_count} of {judged_active} judged active users have MFA configured with no exclusion. Failing (no MFA or exclusion in force): {non_excluded_failing}. Missing MFA state: {non_excluded_missing}. Excluded service accounts: {excluded_count}. Inactive or suspended users: {inactive_count}."
        )
    } else {
        format!(
            "{configured_count} of {judged_active} judged active users have MFA configured with no exclusion and User Portal MFA required. Failing (no MFA, exclusion in force, or User Portal MFA not required): {non_excluded_failing}. Missing MFA, portal MFA or activation state: {non_excluded_missing}. Excluded service accounts: {excluded_count}. Inactive or suspended users: {inactive_count}. Conditional Access Policies are not read by this connector; mfa.configured counts SMS alongside other enrolled factors."
        )
    };
    facts.push(Observation {
        key: "summary".to_owned(),
        label: "Active users MFA".to_owned(),
        detail: summary_detail,
        source: USERS_SOURCE.to_owned(),
        observed_at,
    });

    user_rows.sort_by(|a, b| (a.0, &a.1.key).cmp(&(b.0, &b.1.key)));

    let evaluated = UsersMfaJudged {
        listed: inputs.users.len(),
        configured: configured_count,
        failing: failing_excluded.clone(),
        failing_omitted: non_excluded_failing,
        missing_mfa: missing_excluded.clone(),
        missing_mfa_omitted: non_excluded_missing,
    }
    .outcome(&excluded);
    let description = if is_v1 {
        format!(
            "MFA configuration for {judged_active} active JumpCloud users in {} ({configured_count} configured, {non_excluded_failing} failing).",
            inputs.org_name
        )
    } else {
        format!(
            "MFA configuration and User Portal MFA enforcement for {judged_active} active JumpCloud users in {} ({configured_count} compliant, {non_excluded_failing} failing).",
            inputs.org_name
        )
    };

    let trimmable_judged = non_excluded_failing.saturating_add(non_excluded_missing);
    let build = |kept_rows: usize, kept_judged: usize| {
        let kept_failing = kept_judged.min(non_excluded_failing);
        let kept_missing = kept_judged.saturating_sub(non_excluded_failing);
        let mut failing = Vec::with_capacity(failing_excluded.len() + kept_failing);
        failing.extend_from_slice(&failing_excluded);
        failing.extend_from_slice(&failing_non_excluded[..kept_failing]);
        failing.sort();
        let mut missing_mfa = Vec::with_capacity(missing_excluded.len() + kept_missing);
        missing_mfa.extend_from_slice(&missing_excluded);
        missing_mfa.extend_from_slice(&missing_non_excluded[..kept_missing]);
        missing_mfa.sort();
        let judged = UsersMfaJudged {
            listed: inputs.users.len(),
            configured: configured_count,
            failing,
            failing_omitted: non_excluded_failing - kept_failing,
            missing_mfa,
            missing_mfa_omitted: non_excluded_missing - kept_missing,
        };
        let judged_json = serde_json::to_value(&judged).unwrap_or_default();

        let mut observations = facts.clone();
        observations.extend(user_rows[..kept_rows].iter().map(|(_, obs)| obs.clone()));
        if kept_rows < user_rows.len() {
            let judged_omitted = trimmable_judged - kept_judged;
            let detail = if judged_omitted == 0 {
                format!(
                    "{} more user findings are counted in the summary and not listed here, so that the record fits in one export.",
                    user_rows.len() - kept_rows
                )
            } else {
                format!(
                    "{} more user findings are counted in the summary and not listed here ({judged_omitted} non-excluded user IDs also counted in judged omission totals), so that the record fits in one export.",
                    user_rows.len() - kept_rows
                )
            };
            observations.push(Observation {
                key: "users-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail,
                source: USERS_SOURCE.to_owned(),
                observed_at,
            });
        }
        CheckResult::new(
            collection(inputs, rule, coverage.clone()),
            evaluated,
            observations,
            description.clone(),
        )
        .with_judged(judged_json)
        .with_settings(settings.clone())
    };

    let full = build(user_rows.len(), trimmable_judged);
    let result = if portable::fits(workspace, &full) {
        full
    } else if portable::fits(workspace, &build(0, trimmable_judged)) {
        fit_rows(workspace, user_rows.len(), |kept| {
            build(kept, trimmable_judged)
        })
    } else {
        fit_rows(workspace, trimmable_judged, |kept| build(0, kept))
    };
    if is_v1 || incomplete_mfa || non_excluded_missing > 0 {
        return result;
    }
    let names: BTreeMap<&str, Option<&str>> = inputs
        .users
        .iter()
        .map(|user| {
            (
                user.id.as_str(),
                user.email.as_deref().or(user.username.as_deref()),
            )
        })
        .collect();
    name_failures(
        workspace,
        result,
        "user",
        failing_non_excluded
            .iter()
            .map(|id| (id.as_str(), names.get(id.as_str()).copied().flatten())),
    )
}

// ============================================================================
// Rule 3: jumpcloud.leavers-suspended
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LeaverStanding {
    NoAccount,
    Suspended,
    ActiveAfterGrace,
    NotDue,
    GraceNotSet,
    NoEndDate,
    NoWorkEmail,
    Ambiguous,
    /// No user matches, while a user that is not suspended has no email address.
    UserWithoutEmail,
}

impl LeaverStanding {
    fn passes(self) -> bool {
        matches!(self, Self::NoAccount | Self::Suspended)
    }

    fn undecided(self) -> bool {
        matches!(
            self,
            Self::GraceNotSet
                | Self::NoEndDate
                | Self::NoWorkEmail
                | Self::Ambiguous
                | Self::UserWithoutEmail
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

struct EvaluatedLeaver<'a> {
    person: &'a Person,
    account: Option<&'a SystemUser>,
    standing: LeaverStanding,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LeaverInputs {
    passed: usize,
    undecided: usize,
    still_active: BTreeMap<NaiveDate, usize>,
}

fn normalized_email(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

fn due(end: NaiveDate, grace: u32, today: NaiveDate) -> bool {
    end.checked_add_days(Days::new(u64::from(grace)))
        .is_some_and(|last| last < today)
}

fn still_active_standing(
    end: Option<NaiveDate>,
    grace: Option<u32>,
    today: NaiveDate,
) -> LeaverStanding {
    match (end, grace) {
        (None, _) => LeaverStanding::NoEndDate,
        (Some(end), Some(days)) if due(end, days, today) => LeaverStanding::ActiveAfterGrace,
        (Some(_), Some(_)) => LeaverStanding::NotDue,
        (Some(end), None) if !due(end, 0, today) => LeaverStanding::NotDue,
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

impl LeaverInputs {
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
        let passed = (self.passed > 0).then_some(LeaverStanding::NoAccount);
        let undecided = (self.undecided > 0).then_some(LeaverStanding::NoEndDate);
        leaver_verdict(
            passed.into_iter().chain(undecided).chain(
                self.still_active
                    .keys()
                    .map(|&end| still_active_standing(Some(end), grace, today)),
            ),
        )
    }
}

fn grace_days(settings: &Settings) -> Option<u32> {
    settings.days(LEAVER_GRACE_DAYS.key).map(u32::from)
}

fn judge_leavers(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(LEAVERS_PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<LeaverInputs>(judged.judged.clone())
        .ok()
        .filter(LeaverInputs::consistent)?;
    Some(inputs.outcome(
        grace_days(&judged.settings),
        judged.finished_at.date_naive(),
    ))
}

fn format_day(date: NaiveDate) -> String {
    date.format("%-d %b %Y").to_string()
}

fn leaver_roster_fact(recorded: &RecordedRoster, observed_at: DateTime<Utc>) -> Observation {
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
                "Read from {source} on {}: {} people, {leavers} of them recorded as having left.",
                recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
                recorded.roster.people.len(),
            )
        } else {
            let conflicts = recorded.roster.conflicts.len();
            format!(
                "Read from {source} on {}: {} people, {leavers} of them recorded as having left, and {conflicts} conflicting HR {}.",
                recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
                recorded.roster.people.len(),
                if conflicts == 1 { "record" } else { "records" },
            )
        }
    } else {
        format!(
            "Read from {source} on {}, {}.",
            recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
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

fn leavers_not_judged(
    inputs: &Inputs,
    coverage: Coverage,
    gap: Observation,
    roster: Option<&RecordedRoster>,
    settings: &Settings,
    description: String,
) -> CheckResult {
    let mut facts = vec![gap];
    if let Some(recorded) = roster {
        facts.push(leaver_roster_fact(recorded, inputs.observed_at));
    }
    CheckResult::new(
        collection(inputs, LEAVERS_SUSPENDED, coverage),
        ContractOutcome::InsufficientEvidence,
        facts,
        description,
    )
    .with_judged(serde_json::to_value(LeaverInputs::default()).unwrap_or_default())
    .with_settings(settings.clone())
}

fn leavers_result(workspace: &str, inputs: &Inputs) -> CheckResult {
    let observed_at = inputs.observed_at;
    let settings = if inputs.leavers_settings.is_empty() {
        Settings::defaults(LEAVERS_PARAMETERS.parameters)
    } else {
        Settings::new(inputs.leavers_settings.clone())
    };
    let not_judged_description = format!(
        "The JumpCloud accounts of people who left could not be judged in {}.",
        inputs.org_name
    );

    if let Some(error) = inputs.users_error {
        return leavers_not_judged(
            inputs,
            Coverage::interrupted(!inputs.users.is_empty(), coverage_reason(error)),
            error_observation(
                "evidence-gap-users",
                USERS_SCOPE,
                USERS_SOURCE,
                error,
                observed_at,
            ),
            inputs.hr_roster.as_ref(),
            &settings,
            not_judged_description,
        );
    }

    if !inputs.hr_roster_conflicts.is_empty() {
        let detail = crate::hr_roster::multiple_sources_detail(&inputs.hr_roster_conflicts);
        return leavers_not_judged(
            inputs,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            Observation {
                key: "evidence-gap-roster".to_owned(),
                label: "Evidence gap".to_owned(),
                detail: detail.clone(),
                source: "Open Compliance people roster".to_owned(),
                observed_at,
            },
            None,
            &settings,
            format!(
                "The JumpCloud accounts of people who left could not be judged in {}: {detail}",
                inputs.org_name
            ),
        );
    }

    let Some(recorded) = inputs
        .hr_roster
        .as_ref()
        .filter(|recorded| recorded.roster.complete)
    else {
        let detail = match &inputs.hr_roster {
            None => "This workspace has no people list. Choose a source of people under People, Source, and run this check again."
                .to_owned(),
            Some(recorded) => crate::hr_roster::incomplete_roster_detail(&Recorded {
                provider: recorded.provider,
                roster: recorded.roster.clone(),
            }),
        };
        return leavers_not_judged(
            inputs,
            Coverage::interrupted(
                false,
                crate::connector_contract::leavers::roster_gap_reason(inputs.hr_roster.is_some()),
            ),
            Observation {
                key: "evidence-gap-roster".to_owned(),
                label: "Evidence gap".to_owned(),
                detail,
                source: "Open Compliance people roster".to_owned(),
                observed_at,
            },
            inputs.hr_roster.as_ref(),
            &settings,
            format!(
                "The JumpCloud accounts of people who left could not be judged in {}: no complete people roster is available.",
                inputs.org_name
            ),
        );
    };

    if inputs.users.is_empty() {
        return leavers_not_judged(
            inputs,
            Coverage::interrupted(false, CoverageReason::NotStated),
            Observation {
                key: "evidence-gap-empty-users".to_owned(),
                label: "Evidence gap".to_owned(),
                detail: format!(
                    "JumpCloud {} returned no users, so no person who left can be matched to an account.",
                    inputs.org_name
                ),
                source: USERS_SOURCE.to_owned(),
                observed_at,
            },
            Some(recorded),
            &settings,
            not_judged_description,
        );
    }

    let source = recorded.roster.source_label(recorded.provider);
    let grace = grace_days(&settings);
    let today = observed_at.date_naive();

    let mut by_email: BTreeMap<String, Vec<&SystemUser>> = BTreeMap::new();
    let mut users_without_email: usize = 0;
    for user in &inputs.users {
        if let Some(email) = user
            .email
            .as_deref()
            .map(normalized_email)
            .filter(|e| !e.is_empty())
        {
            by_email.entry(email).or_default().push(user);
        } else if !user.suspended {
            users_without_email += 1;
        }
    }
    let mut holders: BTreeMap<&str, usize> = BTreeMap::new();
    for person in &recorded.roster.people {
        if let Some(key) = person.key(MatchKey::WorkEmail)
            && let Some([account]) = by_email.get(&key).map(Vec::as_slice)
        {
            *holders.entry(account.id.as_str()).or_default() += 1;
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
                    account: None,
                    standing: LeaverStanding::NoWorkEmail,
                };
            };
            let account = match by_email.get(&key).map(Vec::as_slice).unwrap_or_default() {
                [] => None,
                [account] => Some(*account),
                _ => {
                    return EvaluatedLeaver {
                        person,
                        account: None,
                        standing: LeaverStanding::Ambiguous,
                    };
                }
            };
            let standing = match account {
                None if users_without_email > 0 => LeaverStanding::UserWithoutEmail,
                None => LeaverStanding::NoAccount,
                Some(account) if account.suspended => LeaverStanding::Suspended,
                Some(account)
                    if holders
                        .get(account.id.as_str())
                        .copied()
                        .unwrap_or_default()
                        > 1 =>
                {
                    LeaverStanding::Ambiguous
                }
                Some(_) => still_active_standing(person.end_date, grace, today),
            };
            EvaluatedLeaver {
                person,
                account,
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

    let mut judged_inputs = LeaverInputs::default();
    let mut no_account_count: usize = 0;
    let mut suspended_count: usize = 0;
    let mut active_after_grace_count: usize = 0;
    let mut not_due_count: usize = 0;
    let mut waiting_grace_count: usize = 0;
    let mut undecided_count: usize = 0;

    for leaver in &leavers {
        match leaver.standing {
            LeaverStanding::NoAccount => {
                no_account_count += 1;
                judged_inputs.passed += 1;
            }
            LeaverStanding::Suspended => {
                suspended_count += 1;
                judged_inputs.passed += 1;
            }
            LeaverStanding::NoWorkEmail
            | LeaverStanding::Ambiguous
            | LeaverStanding::NoEndDate
            | LeaverStanding::UserWithoutEmail => {
                undecided_count += 1;
                judged_inputs.undecided += 1;
            }
            LeaverStanding::ActiveAfterGrace => {
                active_after_grace_count += 1;
                if let Some(end) = leaver.person.end_date {
                    *judged_inputs.still_active.entry(end).or_default() += 1;
                }
            }
            LeaverStanding::NotDue => {
                not_due_count += 1;
                if let Some(end) = leaver.person.end_date {
                    *judged_inputs.still_active.entry(end).or_default() += 1;
                }
            }
            LeaverStanding::GraceNotSet => {
                waiting_grace_count += 1;
                undecided_count += 1;
                if let Some(end) = leaver.person.end_date {
                    *judged_inputs.still_active.entry(end).or_default() += 1;
                }
            }
        }
    }

    let total = leavers.len();
    let conflicts = recorded.roster.conflicts.len();
    judged_inputs.undecided = judged_inputs.undecided.saturating_add(conflicts);
    let judged_count = no_account_count
        .saturating_add(suspended_count)
        .saturating_add(active_after_grace_count);
    let base_outcome = leaver_verdict(leavers.iter().map(|leaver| leaver.standing));
    let evaluated = if base_outcome != ContractOutcome::Failed && conflicts > 0 {
        ContractOutcome::InsufficientEvidence
    } else {
        base_outcome
    };
    let unconfirmed_count = leavers
        .iter()
        .filter(|leaver| leaver.standing == LeaverStanding::UserWithoutEmail)
        .count();
    let mut coverage = Coverage::complete();
    if waiting_grace_count > 0 {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
    }
    if unconfirmed_count > 0 {
        coverage = coverage.and(true, CoverageReason::NotStated);
    }

    let summary_detail = if conflicts == 0 {
        format!(
            "{judged_count} of {total} people who left were judged. No JumpCloud user: {no_account_count}. Suspended user: {suspended_count}. Still active after grace days: {active_after_grace_count}. Not due yet: {not_due_count}. Undecided: {undecided_count}."
        )
    } else {
        format!(
            "{judged_count} of {total} people who left were judged. No JumpCloud user: {no_account_count}. Suspended user: {suspended_count}. Still active after grace days: {active_after_grace_count}. Not due yet: {not_due_count}. Undecided: {undecided_count}. Conflicting HR records: {conflicts}."
        )
    };
    let mut facts = vec![
        leaver_roster_fact(recorded, observed_at),
        Observation {
            key: "summary".to_owned(),
            label: "People who left".to_owned(),
            detail: summary_detail,
            source: format!("{USERS_SOURCE} and the {source} people roster"),
            observed_at,
        },
    ];
    if waiting_grace_count > 0 {
        facts.push(Observation {
            key: "evidence-gap-grace-days".to_owned(),
            label: "Evidence gap".to_owned(),
            detail: format!(
                "{} is not set, so {waiting_grace_count} {} who left and whose JumpCloud user is still active after the end date {} not judged. Set it on this test's page and run the check again.",
                LEAVER_GRACE_DAYS.label,
                if waiting_grace_count == 1 { "person" } else { "people" },
                if waiting_grace_count == 1 { "is" } else { "are" },
            ),
            source: "Open Compliance test settings".to_owned(),
            observed_at,
        });
    }
    if unconfirmed_count > 0 {
        facts.push(Observation {
            key: "evidence-gap-users-without-email".to_owned(),
            label: "Evidence gap".to_owned(),
            detail: format!(
                "JumpCloud users that are not suspended and have no email address: {users_without_email}. People who left and match no user cannot be confirmed as removed: {unconfirmed_count}. Add the missing email addresses in JumpCloud, or suspend those users, and run the check again."
            ),
            source: USERS_SOURCE.to_owned(),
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

    let leaver_rows: Vec<Observation> = leavers
        .iter()
        .map(|leaver| {
            let person = leaver.person;
            let person_source = person.source_label(recorded.provider);
            let name = person.work_email.as_deref().unwrap_or("no work email");
            let left = person.end_date.map_or_else(
                || "with no end date recorded".to_owned(),
                |end| format!("on {}", format_day(end)),
            );
            let account_desc = match leaver.account {
                Some(account) => format!(
                    "JumpCloud user {} (state {}, suspended={}, activated={})",
                    account.id,
                    account.state.as_deref().unwrap_or("unknown"),
                    account.suspended,
                    opt_bool(account.activated)
                ),
                None => "no matching JumpCloud user".to_owned(),
            };
            let (label, detail) = match leaver.standing {
                LeaverStanding::ActiveAfterGrace => (
                    "User still active",
                    format!(
                        "{name} left {left}. {account_desc} is still active {} days after the end date, past the {} grace days.",
                        person.end_date.map_or(0, |end| (today - end).num_days()),
                        grace.unwrap_or_default(),
                    ),
                ),
                LeaverStanding::NoAccount => (
                    "No JumpCloud user",
                    format!("{name} left {left}. No JumpCloud user matches this work email."),
                ),
                LeaverStanding::Suspended => (
                    "User suspended",
                    format!("{name} left {left}. {account_desc} is suspended."),
                ),
                LeaverStanding::NotDue => (
                    "Not due yet",
                    format!(
                        "{name} left {left}. {account_desc} is still active; the end date plus grace days has not passed."
                    ),
                ),
                LeaverStanding::GraceNotSet => (
                    "Undecided",
                    format!(
                        "{name} left {left}. {account_desc} is still active, and Leaver grace days is not set."
                    ),
                ),
                LeaverStanding::NoEndDate => (
                    "Undecided",
                    format!("{name} is recorded as having left {left}. {account_desc} is still active."),
                ),
                LeaverStanding::NoWorkEmail => (
                    "Undecided",
                    format!(
                        "A person recorded as having left {left} has no work email in {person_source}, so no JumpCloud user can be matched."
                    ),
                ),
                LeaverStanding::UserWithoutEmail => (
                    "Undecided",
                    format!(
                        "{name} left {left}. No JumpCloud user matches this work email, but a user that is not suspended has no email address."
                    ),
                ),
                LeaverStanding::Ambiguous => (
                    "Undecided",
                    format!(
                        "{name} left {left}. More than one JumpCloud user shares this email, or more than one roster person reaches the user."
                    ),
                ),
            };
            let fact_source = match leaver.account {
                Some(account) => format!(
                    "{person_source} person {}; {USERS_SOURCE}, user {}",
                    person.id, account.id
                ),
                None => format!("{person_source} person {}", person.id),
            };
            Observation {
                key: format!("who-left-{}-{}", leaver.standing.order(), person.id),
                label: label.to_owned(),
                detail,
                source: fact_source,
                observed_at,
            }
        })
        .collect();

    let conflict_rows =
        crate::hr_roster::conflict_observations(&recorded.roster.conflicts, observed_at);
    let failing_count = leavers
        .iter()
        .take_while(|leaver| leaver.standing.order() == 0)
        .count();
    let listable_total = total + conflict_rows.len();

    let judged_json = serde_json::to_value(&judged_inputs).unwrap_or_default();
    let description = format!(
        "JumpCloud accounts of the {total} people who left, from the {source} roster, in {}.",
        inputs.org_name
    );

    let build = |kept: usize| {
        let kept_failing = kept.min(failing_count);
        let kept_conflicts = (kept - kept_failing).min(conflict_rows.len());
        let kept_rest = kept - kept_failing - kept_conflicts;
        let kept_leavers = kept_failing + kept_rest;

        let mut observations = facts.clone();
        observations.extend(conflict_rows[..kept_conflicts].iter().cloned());
        if kept_conflicts < conflict_rows.len() {
            observations.push(shared_leavers::unlisted_conflicts_fact(
                conflict_rows.len() - kept_conflicts,
                observed_at,
            ));
        }
        observations.extend(leaver_rows[..kept_leavers].iter().cloned());
        if kept_leavers < total {
            observations.push(Observation {
                key: "unlisted-leavers".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more people who left are counted in the summary and not listed here, so that the record fits in one export.",
                    total - kept_leavers
                ),
                source: format!("{source} people roster"),
                observed_at,
            });
        }
        CheckResult::new(
            collection(inputs, LEAVERS_SUSPENDED, coverage.clone()),
            evaluated,
            observations,
            description.clone(),
        )
        .with_blocking_settings((waiting_grace_count > 0).then_some(LEAVER_GRACE_DAYS.key))
        .with_judged(judged_json.clone())
        .with_settings(settings.clone())
    };
    let result = fit_rows(workspace, listable_total, build);
    if undecided_count > 0 || conflicts > 0 || waiting_grace_count > 0 {
        return result;
    }
    let failures = leavers
        .iter()
        .filter(|leaver| leaver.standing == LeaverStanding::ActiveAfterGrace)
        .map(|leaver| {
            leaver.account.map_or(("", None), |account| {
                (
                    account.id.as_str(),
                    account.email.as_deref().or(account.username.as_deref()),
                )
            })
        });
    name_failures(workspace, result, "user", failures)
}

// ============================================================================
// Rule 4: jumpcloud.directory-insights-enabled
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ProbeStatus {
    Ok,
    PaymentRequired,
    ScopeDenied,
    Authentication,
    Unavailable,
    Skipped,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DirectoryInsightsJudged {
    org_readable: bool,
    enabled: Option<bool>,
    probe_status: ProbeStatus,
    probe_event_count: Option<usize>,
}

impl DirectoryInsightsJudged {
    fn consistent(&self) -> bool {
        (self.org_readable || self.enabled.is_none())
            && ((self.probe_status == ProbeStatus::Ok) == self.probe_event_count.is_some())
    }

    fn outcome(&self) -> ContractOutcome {
        if !self.org_readable {
            return ContractOutcome::InsufficientEvidence;
        }
        if self.enabled != Some(true) {
            return ContractOutcome::Failed;
        }
        match self.probe_status {
            ProbeStatus::Ok => ContractOutcome::Passed,
            ProbeStatus::PaymentRequired
            | ProbeStatus::ScopeDenied
            | ProbeStatus::Authentication
            | ProbeStatus::Unavailable
            | ProbeStatus::Skipped => ContractOutcome::InsufficientEvidence,
        }
    }
}

fn judge_directory_insights(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.all().is_empty() {
        return None;
    }
    let inputs = serde_json::from_value::<DirectoryInsightsJudged>(judged.judged.clone())
        .ok()
        .filter(DirectoryInsightsJudged::consistent)?;
    Some(inputs.outcome())
}

fn directory_insights_result(inputs: &Inputs) -> CheckResult {
    let observed_at = inputs.observed_at;
    let org_readable = inputs.organization.is_some();
    let probe_observed = inputs.insights_event_count.is_some() && inputs.insights_error.is_none();
    let observed_any = org_readable || probe_observed;
    let mut coverage = Coverage::complete();
    let mut facts = Vec::new();

    if let Some(error) = inputs.organization_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
        facts.push(error_observation(
            "evidence-gap-organization",
            ORGANIZATIONS_SCOPE,
            ORG_SOURCE,
            error,
            observed_at,
        ));
    }

    let enabled = inputs
        .organization
        .as_ref()
        .and_then(|org| org.directory_insights.as_ref())
        .and_then(|di| di.enabled);

    if let Some(org) = &inputs.organization {
        let enabled_text = match enabled {
            Some(true) => "true",
            Some(false) => "false",
            None => "absent (treated as disabled)",
        };
        facts.push(Observation {
            key: "directory-insights-setting".to_owned(),
            label: "Directory Insights setting".to_owned(),
            detail: format!(
                "Organisation {} ({}): settings.features.directoryInsights.enabled is {enabled_text}.",
                org.display_name, org.id
            ),
            source: format!("{ORG_SOURCE}/{}", org.id),
            observed_at,
        });
        if let Some(premium) = &org.directory_insights_premium {
            facts.push(Observation {
                key: "directory-insights-premium".to_owned(),
                label: "Directory Insights Premium".to_owned(),
                detail: format!(
                    "settings.features.directoryInsightsPremium: enabled={}, createdAt={}, updatedAt={}.",
                    opt_bool(premium.enabled),
                    premium.created_at.as_deref().unwrap_or("absent"),
                    premium.updated_at.as_deref().unwrap_or("absent"),
                ),
                source: format!("{ORG_SOURCE}/{}", org.id),
                observed_at,
            });
        }
    } else if inputs.organization_error.is_none() {
        coverage = coverage.and(observed_any, CoverageReason::SourceUnavailable);
    }

    facts.push(Observation {
        key: "directory-insights-retention".to_owned(),
        label: "Retention window".to_owned(),
        detail: format!(
            "JumpCloud Directory Insights retains administrator and sign-in events for {DIRECTORY_INSIGHTS_RETENTION_DAYS} days (JumpCloud Directory Insights API 1.0 spec). Export events to long-term storage (such as S3 via JumpCloud's AWS Serverless Application) if the audit period exceeds {DIRECTORY_INSIGHTS_RETENTION_DAYS} days; longer retention is manual evidence."
        ),
        source: INSIGHTS_SOURCE.to_owned(),
        observed_at,
    });

    let probe_status = match (inputs.insights_event_count, inputs.insights_error) {
        (Some(count), None) => {
            facts.push(Observation {
                key: "directory-insights-probe".to_owned(),
                label: "Directory Insights probe".to_owned(),
                detail: format!(
                    "Probe query over the {DIRECTORY_INSIGHTS_RETENTION_DAYS}-day window succeeded and returned {count} event(s)."
                ),
                source: INSIGHTS_SOURCE.to_owned(),
                observed_at,
            });
            ProbeStatus::Ok
        }
        (_, Some(error)) => {
            coverage = coverage.and(observed_any, coverage_reason(error));
            facts.push(error_observation(
                "evidence-gap-directory-insights-probe",
                DIRECTORY_INSIGHTS_SCOPE,
                INSIGHTS_SOURCE,
                error,
                observed_at,
            ));
            match error {
                SourceError::PaymentRequired => ProbeStatus::PaymentRequired,
                SourceError::ScopeDenied => ProbeStatus::ScopeDenied,
                SourceError::Authentication => ProbeStatus::Authentication,
                _ => ProbeStatus::Unavailable,
            }
        }
        (None, None) => {
            coverage = coverage.and(observed_any, CoverageReason::SourceUnavailable);
            facts.push(Observation {
                key: "evidence-gap-directory-insights-probe".to_owned(),
                label: "Evidence gap".to_owned(),
                detail: "The Directory Insights probe did not run, so live Directory Insights access could not be confirmed."
                    .to_owned(),
                source: INSIGHTS_SOURCE.to_owned(),
                observed_at,
            });
            ProbeStatus::Skipped
        }
    };

    let judged = DirectoryInsightsJudged {
        org_readable,
        enabled,
        probe_status,
        probe_event_count: if probe_status == ProbeStatus::Ok {
            inputs.insights_event_count
        } else {
            None
        },
    };
    let evaluated = judged.outcome();
    let probe_label = match probe_status {
        ProbeStatus::Ok => "succeeded",
        ProbeStatus::PaymentRequired => "HTTP 402 (not enabled for organisation)",
        ProbeStatus::ScopeDenied => "HTTP 403 (missing directoryinsights.readonly)",
        ProbeStatus::Authentication => "HTTP 401 (API key refused)",
        ProbeStatus::Unavailable => "unavailable",
        ProbeStatus::Skipped => "not run",
    };
    let description = format!(
        "JumpCloud Directory Insights status for {}: enabled is {}, probe {probe_label}.",
        inputs.org_name,
        opt_bool(enabled),
    );

    CheckResult::new(
        collection(inputs, DIRECTORY_INSIGHTS_ENABLED, coverage),
        evaluated,
        facts,
        description,
    )
    .with_judged(serde_json::to_value(&judged).unwrap_or_default())
}

// ============================================================================
// Rule 5: jumpcloud.disk-encryption & shared device_rosters producer
// ============================================================================

const CHECKIN_WINDOW_PARAMETER: &str = "maxDaysSinceLastCheckin";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct DiskEncryptionParameters {
    max_days_since_last_checkin: Option<u32>,
    excluded_system_ids: Vec<String>,
}

fn normalize_system_ids(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .map(|id| id.trim().to_owned())
        .filter(|id| valid_jumpcloud_id(id))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

impl DiskEncryptionParameters {
    fn from_settings(settings: &Settings) -> Self {
        let max_days_since_last_checkin = settings
            .days(MAX_DAYS_SINCE_LAST_CHECKIN.key)
            .map(u32::from);
        let excluded_system_ids =
            normalize_system_ids(settings.names(EXCLUDED_SYSTEM_IDS.key).unwrap_or_default());
        Self {
            max_days_since_last_checkin,
            excluded_system_ids,
        }
    }

    fn missing(&self) -> Vec<String> {
        let mut missing = Vec::new();
        if self.max_days_since_last_checkin.is_none() {
            missing.push(CHECKIN_WINDOW_PARAMETER.to_owned());
        }
        missing
    }
}

pub(crate) fn disk_encryption_settings_from_vec(values: Vec<Setting>) -> Settings {
    if values.is_empty() {
        Settings::defaults(DISK_ENCRYPTION_PARAMETERS.parameters)
    } else {
        Settings::new(values)
    }
}

pub(crate) fn disk_encryption_settings_decided(settings: &Settings) -> bool {
    DiskEncryptionParameters::from_settings(settings)
        .max_days_since_last_checkin
        .is_some()
}

fn disk_encryption_settings_of(inputs: &Inputs) -> Settings {
    disk_encryption_settings_from_vec(inputs.disk_encryption_settings.clone())
}

fn latest_systems_by_id(systems: &[ManagedSystem]) -> BTreeMap<&str, &ManagedSystem> {
    let mut latest = BTreeMap::new();
    for system in systems {
        latest.insert(system.id.as_str(), system);
    }
    latest
}

fn disk_encryption_by_system(
    rows: &[DiskEncryptionVolume],
) -> BTreeMap<&str, Vec<&DiskEncryptionVolume>> {
    let mut grouped: BTreeMap<&str, Vec<&DiskEncryptionVolume>> = BTreeMap::new();
    for row in rows {
        grouped.entry(row.system_id.as_str()).or_default().push(row);
    }
    grouped
}

fn bitlocker_by_system(rows: &[BitlockerVolume]) -> BTreeMap<&str, Vec<&BitlockerVolume>> {
    let mut grouped: BTreeMap<&str, Vec<&BitlockerVolume>> = BTreeMap::new();
    for row in rows {
        grouped.entry(row.system_id.as_str()).or_default().push(row);
    }
    grouped
}

fn system_platform(system: &ManagedSystem) -> device_roster::Platform {
    system
        .os
        .as_deref()
        .map(device_roster::Platform::parse)
        .unwrap_or(device_roster::Platform::Other)
}

fn has_serial(serial_number: Option<&str>) -> bool {
    serial_number.is_some_and(|raw| !raw.trim().is_empty())
}

fn disk_encryption_row_explicitly_unencrypted(row: &DiskEncryptionVolume) -> bool {
    row.encrypted == Some(0)
        || row.encryption_status.as_deref().is_some_and(|status| {
            matches!(
                status.trim().to_ascii_lowercase().as_str(),
                "not encrypted" | "unencrypted"
            )
        })
}

fn selected_bitlocker_rows<'a>(rows: &[&'a BitlockerVolume]) -> Vec<&'a BitlockerVolume> {
    let c_rows: Vec<&'a BitlockerVolume> = rows
        .iter()
        .copied()
        .filter(|row| {
            row.drive_letter
                .as_deref()
                .is_some_and(|letter| letter.trim().eq_ignore_ascii_case("C:"))
        })
        .collect();
    if !c_rows.is_empty() {
        c_rows
    } else {
        rows.to_vec()
    }
}

fn bitlocker_row_failed(row: &BitlockerVolume) -> bool {
    matches!(row.conversion_status, Some(0 | 3 | 5))
        || (row.protection_status == Some(0) && !matches!(row.conversion_status, Some(2 | 4)))
}

fn bitlocker_row_encrypted(row: &BitlockerVolume) -> bool {
    row.protection_status == Some(1) && row.conversion_status == Some(1)
}

fn latest_collection_time(
    platform: device_roster::Platform,
    de_rows: &[&DiskEncryptionVolume],
    bl_rows: &[&BitlockerVolume],
) -> Option<String> {
    match platform {
        device_roster::Platform::Windows => bl_rows
            .iter()
            .filter_map(|row| row.collection_time.as_deref())
            .max()
            .map(str::to_owned),
        _ => de_rows
            .iter()
            .filter_map(|row| row.collection_time.as_deref())
            .max()
            .map(str::to_owned),
    }
}

enum EncryptionFailure {
    NotEncrypted(String),
    KeyNotEscrowed(String),
    MissingEncryptionReport(String),
}

enum EncryptionPosture {
    Failed(EncryptionFailure),
    Encrypted(String),
    Undecided(String),
}

/// Evaluates encryption posture of a rostered macOS/Windows/Linux computer independently of
/// check-in window and serial number, shared verbatim between live assessment and offline
/// [`DiskEncryptionJudged`].
fn classify_encryption_posture(
    system: &ManagedSystem,
    platform: device_roster::Platform,
    de_rows: &[&DiskEncryptionVolume],
    bl_rows: &[&BitlockerVolume],
    inputs: &Inputs,
) -> EncryptionPosture {
    let fde_active = system.fde.as_ref().and_then(|fde| fde.active);
    let key_present = system.fde.as_ref().and_then(|fde| fde.key_present);

    // 1. Confirmed NotEncrypted signals.
    if fde_active == Some(false) {
        return EncryptionPosture::Failed(EncryptionFailure::NotEncrypted(
            "JumpCloud /api/systems reports fde.active = false on this managed computer."
                .to_owned(),
        ));
    }

    match platform {
        device_roster::Platform::Macos | device_roster::Platform::Linux => {
            let has_encrypted = de_rows.iter().any(|row| row.encrypted == Some(1));
            let has_explicit_unencrypted = de_rows
                .iter()
                .copied()
                .any(disk_encryption_row_explicitly_unencrypted);
            if !de_rows.is_empty() && !has_encrypted && has_explicit_unencrypted {
                return EncryptionPosture::Failed(EncryptionFailure::NotEncrypted(
                    "System Insights disk_encryption reports unencrypted volume(s) and no encrypted volume for this computer."
                        .to_owned(),
                ));
            }
        }
        device_roster::Platform::Windows => {
            let evaluated = selected_bitlocker_rows(bl_rows);
            if evaluated.iter().copied().any(bitlocker_row_failed) {
                return EncryptionPosture::Failed(EncryptionFailure::NotEncrypted(
                    "System Insights bitlocker_info reports BitLocker protection disabled or a decrypted/decrypting volume."
                        .to_owned(),
                ));
            }
        }
        _ => {}
    }

    // 2. Confirmed KeyNotEscrowed signal (only on platforms where JumpCloud supports recovery-key
    //    escrow; JumpCloud does not escrow Linux LUKS recovery keys).
    if matches!(
        platform,
        device_roster::Platform::Macos | device_roster::Platform::Windows
    ) && key_present == Some(false)
    {
        return EncryptionPosture::Failed(EncryptionFailure::KeyNotEscrowed(
            "JumpCloud reports fde.keyPresent = false: the recovery key is not escrowed."
                .to_owned(),
        ));
    }

    // 3. Confirmed MissingEncryptionReport: neither fde.active nor fde.keyPresent (covering both
    //    absent `fde` and empty `"fde": {}`) and no System Insights rows in the relevant endpoint
    //    when BOTH /api/systems and that endpoint completed without error.
    let (relevant_error, has_relevant_rows) = match platform {
        device_roster::Platform::Windows => (inputs.bitlocker_error, !bl_rows.is_empty()),
        device_roster::Platform::Macos | device_roster::Platform::Linux => {
            (inputs.disk_encryption_error, !de_rows.is_empty())
        }
        _ => (None, false),
    };
    if fde_active.is_none()
        && key_present.is_none()
        && !has_relevant_rows
        && inputs.systems_error.is_none()
        && relevant_error.is_none()
    {
        return EncryptionPosture::Failed(EncryptionFailure::MissingEncryptionReport(
            "Managed computer has no system.fde encryption fields and no System Insights encryption report despite complete listings."
                .to_owned(),
        ));
    }

    // 4. Relevant System Insights endpoint errored.
    if let Some(error) = relevant_error {
        if error != SourceError::PaymentRequired {
            return EncryptionPosture::Undecided(match error {
                SourceError::ScopeDenied => format!(
                    "Undecided: JumpCloud denied System Insights access (missing {SYSTEM_INSIGHTS_SCOPE})."
                ),
                _ => "Undecided: required System Insights listing did not complete.".to_owned(),
            });
        }
        return match platform {
            device_roster::Platform::Macos => {
                if fde_active == Some(true) {
                    EncryptionPosture::Encrypted(if key_present == Some(true) {
                        "FileVault full-disk encryption is active with recovery key escrowed (reported by JumpCloud /api/systems)."
                            .to_owned()
                    } else {
                        "FileVault full-disk encryption is active (reported by JumpCloud /api/systems)."
                            .to_owned()
                    })
                } else {
                    EncryptionPosture::Undecided(
                        "Undecided: JumpCloud /api/systems did not report fde.active for this Mac and the System Insights add-on is not enabled on this JumpCloud plan."
                            .to_owned(),
                    )
                }
            }
            device_roster::Platform::Windows => {
                if fde_active == Some(true) {
                    EncryptionPosture::Encrypted(if key_present == Some(true) {
                        "BitLocker OS-volume full-disk encryption is active with recovery key escrowed (reported by JumpCloud /api/systems)."
                            .to_owned()
                    } else {
                        "BitLocker OS-volume full-disk encryption is active (reported by JumpCloud /api/systems)."
                            .to_owned()
                    })
                } else {
                    EncryptionPosture::Undecided(
                        "Undecided: JumpCloud /api/systems did not report fde.active for this Windows computer and the System Insights add-on is not enabled on this JumpCloud plan."
                            .to_owned(),
                    )
                }
            }
            device_roster::Platform::Linux => EncryptionPosture::Undecided(
                "Undecided: Linux full-disk encryption requires the System Insights add-on, which is not enabled on this JumpCloud plan."
                    .to_owned(),
            ),
            _ => EncryptionPosture::Undecided(
                "Undecided: platform could not be verified.".to_owned(),
            ),
        };
    }

    // 5. Relevant System Insights endpoint completed without error.
    match platform {
        device_roster::Platform::Macos => {
            if fde_active != Some(true) {
                return EncryptionPosture::Undecided(
                    "Undecided: JumpCloud /api/systems did not report fde.active = true for this Mac."
                        .to_owned(),
                );
            }
            if !de_rows.is_empty() {
                let has_encrypted = de_rows.iter().any(|row| row.encrypted == Some(1));
                if !has_encrypted {
                    return EncryptionPosture::Undecided(
                        "Undecided: System Insights disk_encryption did not report an encrypted volume for this Mac."
                            .to_owned(),
                    );
                }
                EncryptionPosture::Encrypted(if key_present == Some(true) {
                    "FileVault full-disk encryption is active with recovery key escrowed and verified in System Insights."
                        .to_owned()
                } else {
                    "FileVault full-disk encryption is active and verified in System Insights."
                        .to_owned()
                })
            } else {
                EncryptionPosture::Encrypted(if key_present == Some(true) {
                    "FileVault full-disk encryption is active with recovery key escrowed (reported by JumpCloud /api/systems)."
                        .to_owned()
                } else {
                    "FileVault full-disk encryption is active (reported by JumpCloud /api/systems)."
                        .to_owned()
                })
            }
        }
        device_roster::Platform::Windows => {
            let evaluated = selected_bitlocker_rows(bl_rows);
            if !evaluated.is_empty() {
                if evaluated.iter().copied().all(bitlocker_row_encrypted) {
                    EncryptionPosture::Encrypted(if key_present == Some(true) {
                        "BitLocker protection is on and conversion is fully encrypted with recovery key escrowed."
                            .to_owned()
                    } else {
                        "BitLocker protection is on and conversion is fully encrypted.".to_owned()
                    })
                } else {
                    EncryptionPosture::Undecided(
                        "Undecided: System Insights bitlocker_info reports encryption in progress, paused, or incomplete status fields."
                            .to_owned(),
                    )
                }
            } else if fde_active == Some(true) {
                EncryptionPosture::Encrypted(if key_present == Some(true) {
                    "BitLocker OS-volume full-disk encryption is active with recovery key escrowed (reported by JumpCloud /api/systems)."
                        .to_owned()
                } else {
                    "BitLocker OS-volume full-disk encryption is active (reported by JumpCloud /api/systems)."
                        .to_owned()
                })
            } else {
                EncryptionPosture::Undecided(
                    "Undecided: JumpCloud /api/systems did not report fde.active = true and System Insights bitlocker_info returned no volume rows for this Windows computer."
                        .to_owned(),
                )
            }
        }
        device_roster::Platform::Linux => {
            let has_encrypted = de_rows.iter().any(|row| row.encrypted == Some(1));
            if !has_encrypted {
                return EncryptionPosture::Undecided(
                    "Undecided: System Insights disk_encryption did not report an encrypted volume for this Linux computer."
                        .to_owned(),
                );
            }
            EncryptionPosture::Encrypted(
                "Full-disk encryption is verified in System Insights disk_encryption.".to_owned(),
            )
        }
        _ => EncryptionPosture::Undecided("Undecided: platform could not be verified.".to_owned()),
    }
}

/// Evaluates one rostered JumpCloud system in exact total-order standing precedence.
/// `system.active == Some(false)` NEVER excludes a sleeping or offline laptop.
fn jumpcloud_disk_encryption_standing(
    system: &ManagedSystem,
    de_rows: &[&DiskEncryptionVolume],
    bl_rows: &[&BitlockerVolume],
    inputs: &Inputs,
    parameters: &DiskEncryptionParameters,
) -> (DiskEncryptionStanding, String) {
    let platform = system_platform(system);
    // 1. OutOfScope
    if platform.is_non_computer() {
        return (
            DiskEncryptionStanding::OutOfScope,
            format!(
                "Out of scope: {} is not a desktop/laptop computer platform.",
                system.os.as_deref().unwrap_or("non-computer")
            ),
        );
    }
    if parameters
        .excluded_system_ids
        .binary_search(&system.id)
        .is_ok()
    {
        return (
            DiskEncryptionStanding::OutOfScope,
            "Out of scope: system ID is listed in excluded systems.".to_owned(),
        );
    }
    // 2. PlatformUnknown
    if platform == device_roster::Platform::Other {
        return (
            DiskEncryptionStanding::PlatformUnknown,
            "Undecided: JumpCloud did not report a recognized operating system for this system."
                .to_owned(),
        );
    }
    // 3. NotDecided
    let Some(days) = parameters.max_days_since_last_checkin else {
        return (
            DiskEncryptionStanding::NotDecided,
            format!("Undecided: operator parameter {CHECKIN_WINDOW_PARAMETER} is not set."),
        );
    };
    // 4. CheckinStale
    if system
        .last_contact
        .is_some_and(|contact| device_roster::is_future_contact(contact, inputs.observed_at))
    {
        return (
            DiskEncryptionStanding::CheckinStale,
            device_roster::FUTURE_CONTACT_REASON.to_owned(),
        );
    }
    let recent = system.last_contact.is_some_and(|last_contact| {
        inputs.observed_at - last_contact <= Duration::days(i64::from(days))
    });
    if !recent {
        return (
            DiskEncryptionStanding::CheckinStale,
            "Undecided: system lastContact is missing or older than the operator's check-in age window."
                .to_owned(),
        );
    }
    // 5. Confirmed encryption failure (evaluated BEFORE MissingSerial so a missing serial never
    //    hides a fresh unencrypted computer or unescrowed recovery key).
    let posture = classify_encryption_posture(system, platform, de_rows, bl_rows, inputs);
    if let EncryptionPosture::Failed(failure) = posture {
        return match failure {
            EncryptionFailure::NotEncrypted(reason) => {
                (DiskEncryptionStanding::NotEncrypted, reason)
            }
            EncryptionFailure::KeyNotEscrowed(reason) => {
                (DiskEncryptionStanding::KeyNotEscrowed, reason)
            }
            EncryptionFailure::MissingEncryptionReport(reason) => {
                (DiskEncryptionStanding::MissingEncryptionReport, reason)
            }
        };
    }
    // 6. MissingSerial
    if !has_serial(system.serial_number.as_deref()) {
        return (
            DiskEncryptionStanding::MissingSerial,
            "Undecided: system serial number is missing or blank.".to_owned(),
        );
    }
    // 7 & 8. UndecidedState / Encrypted
    match posture {
        EncryptionPosture::Undecided(reason) => (DiskEncryptionStanding::UndecidedState, reason),
        EncryptionPosture::Encrypted(reason) => (DiskEncryptionStanding::Encrypted, reason),
        EncryptionPosture::Failed(_) => unreachable!(),
    }
}

/// Unique System Insights `system_id`s absent from `/api/systems` and not in `excluded_system_ids`,
/// paired with their latest observed `collection_time` for audit display.
fn unrostered_system_ids<'a>(
    systems_by_id: &BTreeMap<&str, &ManagedSystem>,
    disk_encryption: &'a [DiskEncryptionVolume],
    bitlocker: &'a [BitlockerVolume],
    excluded_system_ids: &[String],
) -> BTreeMap<&'a str, Option<&'a str>> {
    let mut missing: BTreeMap<&'a str, Option<&'a str>> = BTreeMap::new();
    for row in disk_encryption {
        let id = row.system_id.as_str();
        if !systems_by_id.contains_key(id)
            && excluded_system_ids
                .binary_search_by(|candidate| candidate.as_str().cmp(id))
                .is_err()
        {
            let entry = missing.entry(id).or_insert(None);
            if let Some(ts) = row.collection_time.as_deref()
                && entry.is_none_or(|prev| ts > prev)
            {
                *entry = Some(ts);
            }
        }
    }
    for row in bitlocker {
        let id = row.system_id.as_str();
        if !systems_by_id.contains_key(id)
            && excluded_system_ids
                .binary_search_by(|candidate| candidate.as_str().cmp(id))
                .is_err()
        {
            let entry = missing.entry(id).or_insert(None);
            if let Some(ts) = row.collection_time.as_deref()
                && entry.is_none_or(|prev| ts > prev)
            {
                *entry = Some(ts);
            }
        }
    }
    missing
}

pub(crate) fn effective_disk_encryption_error_for(
    inputs: &Inputs,
    excluded_system_ids: &[String],
) -> Option<SourceError> {
    let error = inputs.disk_encryption_error?;
    if error != SourceError::PaymentRequired {
        return Some(error);
    }
    let needs_system_insights = latest_systems_by_id(&inputs.systems)
        .into_values()
        .any(|system| {
            if excluded_system_ids.iter().any(|id| id == &system.id) {
                return false;
            }
            let fde_active = system.fde.as_ref().and_then(|fde| fde.active);
            let key_present = system.fde.as_ref().and_then(|fde| fde.key_present);
            match system_platform(system) {
                device_roster::Platform::Linux => fde_active != Some(false),
                device_roster::Platform::Macos => {
                    fde_active.is_none() && key_present != Some(false)
                }
                _ => false,
            }
        });
    needs_system_insights.then_some(SourceError::PaymentRequired)
}

pub(crate) fn effective_bitlocker_error_for(
    inputs: &Inputs,
    excluded_system_ids: &[String],
) -> Option<SourceError> {
    let error = inputs.bitlocker_error?;
    if error != SourceError::PaymentRequired {
        return Some(error);
    }
    let needs_system_insights = latest_systems_by_id(&inputs.systems)
        .into_values()
        .any(|system| {
            if excluded_system_ids.iter().any(|id| id == &system.id) {
                return false;
            }
            let fde_active = system.fde.as_ref().and_then(|fde| fde.active);
            let key_present = system.fde.as_ref().and_then(|fde| fde.key_present);
            matches!(system_platform(system), device_roster::Platform::Windows)
                && fde_active.is_none()
                && key_present != Some(false)
        });
    needs_system_insights.then_some(SourceError::PaymentRequired)
}

pub(crate) fn effective_disk_encryption_error(inputs: &Inputs) -> Option<SourceError> {
    let settings = disk_encryption_settings_of(inputs);
    let parameters = DiskEncryptionParameters::from_settings(&settings);
    effective_disk_encryption_error_for(inputs, &parameters.excluded_system_ids)
}

pub(crate) fn effective_bitlocker_error(inputs: &Inputs) -> Option<SourceError> {
    let settings = disk_encryption_settings_of(inputs);
    let parameters = DiskEncryptionParameters::from_settings(&settings);
    effective_bitlocker_error_for(inputs, &parameters.excluded_system_ids)
}

fn disk_encryption_coverage(inputs: &Inputs) -> Coverage {
    let observed_any = !inputs.systems.is_empty()
        || !inputs.disk_encryption_volumes.is_empty()
        || !inputs.bitlocker_volumes.is_empty();
    let mut coverage = Coverage::complete();
    if let Some(error) = inputs.systems_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
    }
    if let Some(error) = effective_disk_encryption_error(inputs) {
        coverage = coverage.and(observed_any, coverage_reason(error));
    }
    if let Some(error) = effective_bitlocker_error(inputs) {
        coverage = coverage.and(observed_any, coverage_reason(error));
    }
    coverage
}

fn primary_disk_encryption_error(inputs: &Inputs) -> Option<(SourceError, &'static str)> {
    let candidates = [
        (inputs.systems_error, SYSTEMS_SCOPE),
        (
            effective_disk_encryption_error(inputs),
            SYSTEM_INSIGHTS_SCOPE,
        ),
        (effective_bitlocker_error(inputs), SYSTEM_INSIGHTS_SCOPE),
    ];
    [
        SourceError::Authentication,
        SourceError::PaymentRequired,
        SourceError::ScopeDenied,
        SourceError::RateLimited,
        SourceError::PaginationGap,
        SourceError::NotFound,
        SourceError::ResponseTooLarge,
        SourceError::InvalidResponse,
        SourceError::Unavailable,
    ]
    .into_iter()
    .find_map(|priority| {
        candidates
            .iter()
            .find(|(error, _)| *error == Some(priority))
            .map(|&(_, scope)| (priority, scope))
    })
}

fn disk_encryption_error_summary(error: SourceError, scope: &str) -> String {
    match error {
        SourceError::Authentication => {
            "JumpCloud rejected the API key (HTTP 401).".to_owned()
        }
        SourceError::PaymentRequired => {
            "JumpCloud System Insights is not enabled on this organisation's plan; Linux computers and computers without reported encryption status cannot be judged without the System Insights add-on."
                .to_owned()
        }
        SourceError::ScopeDenied => format!(
            "JumpCloud denied access with HTTP 403 Forbidden (missing read-only scope {scope})."
        ),
        SourceError::RateLimited => {
            "JumpCloud rate limited requests before device encryption listings completed."
                .to_owned()
        }
        SourceError::PaginationGap => {
            "A JumpCloud systems or System Insights listing stopped before all pages were read."
                .to_owned()
        }
        SourceError::NotFound => {
            "JumpCloud returned HTTP 404 Not Found while reading systems or System Insights."
                .to_owned()
        }
        SourceError::InvalidResponse => {
            "JumpCloud returned an unreadable systems or System Insights response.".to_owned()
        }
        SourceError::ResponseTooLarge => {
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON.to_owned()
        }
        SourceError::Unavailable => {
            "JumpCloud was unavailable while reading systems or System Insights.".to_owned()
        }
    }
}

pub(crate) fn assess_disk_encryption(inputs: &Inputs) -> DiskEncryptionAssessment {
    let settings = disk_encryption_settings_of(inputs);
    let parameters = DiskEncryptionParameters::from_settings(&settings);
    let mut coverage = disk_encryption_coverage(inputs);

    let systems_by_id = latest_systems_by_id(&inputs.systems);
    let de_by_id = disk_encryption_by_system(&inputs.disk_encryption_volumes);
    let bl_by_id = bitlocker_by_system(&inputs.bitlocker_volumes);

    let mut devices: Vec<DiskEncryptionDeviceResult> = systems_by_id
        .values()
        .map(|system| {
            let platform = system_platform(system);
            let de_rows = de_by_id
                .get(system.id.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let bl_rows = bl_by_id
                .get(system.id.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let (standing, reason) =
                jumpcloud_disk_encryption_standing(system, de_rows, bl_rows, inputs, &parameters);
            DiskEncryptionDeviceResult {
                system_id: system.id.clone(),
                serial_number: system.serial_number.clone(),
                display_name: system.display_name.clone(),
                hostname: system.hostname.clone(),
                os: system.os.clone(),
                os_version: system.os_version.clone(),
                platform,
                active: system.active,
                last_contact: system.last_contact,
                fde_active: system.fde.as_ref().and_then(|fde| fde.active),
                key_present: system.fde.as_ref().and_then(|fde| fde.key_present),
                collection_time: latest_collection_time(platform, de_rows, bl_rows),
                standing,
                outcome: standing.outcome(),
                reason,
            }
        })
        .collect();

    if inputs.systems_error.is_none() {
        for (system_id, collection_time) in unrostered_system_ids(
            &systems_by_id,
            &inputs.disk_encryption_volumes,
            &inputs.bitlocker_volumes,
            &parameters.excluded_system_ids,
        ) {
            let (standing, reason) = if parameters.max_days_since_last_checkin.is_some() {
                (
                    DiskEncryptionStanding::MissingFromRoster,
                    "System reported by System Insights is absent from the managed /api/systems roster."
                        .to_owned(),
                )
            } else {
                (
                    DiskEncryptionStanding::NotDecided,
                    format!("Undecided: operator parameter {CHECKIN_WINDOW_PARAMETER} is not set."),
                )
            };
            let inferred_platform = if bl_by_id.contains_key(system_id) {
                device_roster::Platform::Windows
            } else {
                device_roster::Platform::Other
            };
            devices.push(DiskEncryptionDeviceResult {
                system_id: system_id.to_owned(),
                serial_number: None,
                display_name: None,
                hostname: None,
                os: None,
                os_version: None,
                platform: inferred_platform,
                active: None,
                last_contact: None,
                fde_active: None,
                key_present: None,
                collection_time: collection_time.map(str::to_owned),
                standing,
                outcome: standing.outcome(),
                reason,
            });
        }
    }

    devices.sort_by(|a, b| (&a.serial_number, &a.system_id).cmp(&(&b.serial_number, &b.system_id)));

    let counts = (|| {
        let encrypted = checked_count(&devices, |d| {
            d.standing == DiskEncryptionStanding::Encrypted
        })?;
        let not_encrypted = checked_count(&devices, |d| {
            d.standing == DiskEncryptionStanding::NotEncrypted
        })?;
        let key_not_escrowed = checked_count(&devices, |d| {
            d.standing == DiskEncryptionStanding::KeyNotEscrowed
        })?;
        let missing_from_roster = checked_count(&devices, |d| {
            d.standing == DiskEncryptionStanding::MissingFromRoster
        })?;
        let missing_encryption_report = checked_count(&devices, |d| {
            d.standing == DiskEncryptionStanding::MissingEncryptionReport
        })?;
        let undecided = checked_count(&devices, |d| d.standing.undecided())?;
        let failed = not_encrypted
            .checked_add(key_not_escrowed)?
            .checked_add(missing_from_roster)?
            .checked_add(missing_encryption_report)?;
        let in_scope = encrypted.checked_add(failed)?.checked_add(undecided)?;
        Some((
            in_scope,
            encrypted,
            not_encrypted,
            key_not_escrowed,
            missing_from_roster,
            missing_encryption_report,
            failed,
            undecided,
        ))
    })();

    let (
        in_scope,
        encrypted,
        not_encrypted,
        key_not_escrowed,
        missing_from_roster,
        missing_encryption_report,
        failed,
        undecided,
        overflow,
    ) = match counts {
        Some((
            in_scope,
            encrypted,
            not_encrypted,
            key_not_escrowed,
            missing_from_roster,
            missing_encryption_report,
            failed,
            undecided,
        )) => (
            in_scope,
            encrypted,
            not_encrypted,
            key_not_escrowed,
            missing_from_roster,
            missing_encryption_report,
            failed,
            undecided,
            false,
        ),
        None => (u32::MAX, 0, 0, 0, 0, 0, 0, u32::MAX, true),
    };

    let missing_parameters = parameters.missing();
    let (outcome, reason) = if overflow {
        (
            Outcome::InsufficientEvidence,
            "Device counts exceeded supported bounds.".to_owned(),
        )
    } else if !missing_parameters.is_empty() {
        let observed = coverage.state() != CoverageState::Unknown
            || !inputs.systems.is_empty()
            || !inputs.disk_encryption_volumes.is_empty()
            || !inputs.bitlocker_volumes.is_empty();
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        (
            Outcome::InsufficientEvidence,
            format!(
                "Required operator parameter not set: {}.",
                missing_parameters.join(", ")
            ),
        )
    } else if failed > 0 {
        (
            Outcome::Failed,
            format!(
                "{failed} of {in_scope} managed computers in scope failed disk encryption verification ({not_encrypted} not encrypted, {key_not_escrowed} key not escrowed, {missing_encryption_report} missing encryption report, {missing_from_roster} missing from roster)."
            ),
        )
    } else if let Some((error, scope)) = primary_disk_encryption_error(inputs) {
        (
            Outcome::InsufficientEvidence,
            disk_encryption_error_summary(error, scope),
        )
    } else if coverage.state() != CoverageState::Complete {
        (
            Outcome::InsufficientEvidence,
            "JumpCloud systems or System Insights coverage is incomplete.".to_owned(),
        )
    } else if in_scope == 0 {
        (
            Outcome::InsufficientEvidence,
            "No managed computers were found in scope.".to_owned(),
        )
    } else if undecided > 0 {
        (
            Outcome::InsufficientEvidence,
            format!(
                "{undecided} of {in_scope} managed computers in scope are undecided (stale or future contact, missing serial, unrecognized OS, or incomplete telemetry)."
            ),
        )
    } else {
        (
            Outcome::Passed,
            format!(
                "All {encrypted} managed computers in scope report full-disk encryption enabled with recent contact and valid serial numbers."
            ),
        )
    };

    DiskEncryptionAssessment {
        outcome,
        reason,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        in_scope,
        encrypted,
        not_encrypted,
        key_not_escrowed,
        missing_from_roster,
        missing_encryption_report,
        undecided,
        devices,
    }
}

fn sorted_unique_jumpcloud_ids(ids: &[String]) -> bool {
    ids.iter().all(|id| valid_jumpcloud_id(id)) && ids.windows(2).all(|pair| pair[0] < pair[1])
}

/// Compact summary of judged inputs for `jumpcloud.disk-encryption@1`, bounded independently of
/// fleet size so portable check exports fit within `portable::MAX_BYTES` while replaying
/// accurately against `excluded_system_ids`, `max_days_since_last_checkin`, and `finished_at`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DiskEncryptionJudged {
    excluded_system_ids: Vec<String>,
    /// Window-independent failures (System Insights system_ids absent from completed /api/systems).
    missing_from_roster: u32,
    /// Rostered computers with valid serial, lastContact, and verified encryption posture.
    encrypted: u32,
    oldest_encrypted_checkin_at: Option<DateTime<Utc>>,
    /// Rostered computers with lastContact that fail encryption, key escrow, or missing-report.
    failing_rostered: u32,
    newest_failing_checkin_at: Option<DateTime<Utc>>,
    /// Rostered computers undecided regardless of check-in window (no usable lastContact, unknown OS,
    /// incomplete telemetry, or missing serial on a non-failing computer).
    undecided: u32,
    /// True when any of `/api/systems`, `disk_encryption`, or `bitlocker_info` returned an error.
    source_incomplete: bool,
}

impl DiskEncryptionJudged {
    fn of(inputs: &Inputs, parameters: &DiskEncryptionParameters) -> Option<Self> {
        let excluded_system_ids = parameters.excluded_system_ids.clone();
        let systems_by_id = latest_systems_by_id(&inputs.systems);
        let de_by_id = disk_encryption_by_system(&inputs.disk_encryption_volumes);
        let bl_by_id = bitlocker_by_system(&inputs.bitlocker_volumes);
        let source_incomplete = inputs.systems_error.is_some()
            || effective_disk_encryption_error_for(inputs, &excluded_system_ids).is_some()
            || effective_bitlocker_error_for(inputs, &excluded_system_ids).is_some();

        let mut judged = Self {
            excluded_system_ids,
            source_incomplete,
            ..Self::default()
        };

        for system in systems_by_id.values() {
            let platform = system_platform(system);
            if platform.is_non_computer()
                || judged.excluded_system_ids.binary_search(&system.id).is_ok()
            {
                continue;
            }
            if platform == device_roster::Platform::Other {
                judged.undecided = judged.undecided.checked_add(1)?;
                continue;
            }
            let Some(last_contact) = system
                .last_contact
                .filter(|contact| !device_roster::is_future_contact(*contact, inputs.observed_at))
            else {
                judged.undecided = judged.undecided.checked_add(1)?;
                continue;
            };
            let de_rows = de_by_id
                .get(system.id.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let bl_rows = bl_by_id
                .get(system.id.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);

            match classify_encryption_posture(system, platform, de_rows, bl_rows, inputs) {
                EncryptionPosture::Failed(_) => {
                    judged.failing_rostered = judged.failing_rostered.checked_add(1)?;
                    judged.newest_failing_checkin_at = Some(
                        judged
                            .newest_failing_checkin_at
                            .map_or(last_contact, |newest| newest.max(last_contact)),
                    );
                }
                EncryptionPosture::Encrypted(_) => {
                    if !has_serial(system.serial_number.as_deref()) {
                        judged.undecided = judged.undecided.checked_add(1)?;
                    } else {
                        judged.encrypted = judged.encrypted.checked_add(1)?;
                        judged.oldest_encrypted_checkin_at = Some(
                            judged
                                .oldest_encrypted_checkin_at
                                .map_or(last_contact, |oldest| oldest.min(last_contact)),
                        );
                    }
                }
                EncryptionPosture::Undecided(_) => {
                    judged.undecided = judged.undecided.checked_add(1)?;
                }
            }
        }

        if inputs.systems_error.is_none() {
            let unrostered = unrostered_system_ids(
                &systems_by_id,
                &inputs.disk_encryption_volumes,
                &inputs.bitlocker_volumes,
                &judged.excluded_system_ids,
            );
            for _ in unrostered.keys() {
                judged.missing_from_roster = judged.missing_from_roster.checked_add(1)?;
            }
        }

        Some(judged)
    }

    fn consistent(&self, expected_excluded: &[String]) -> bool {
        if self.excluded_system_ids != expected_excluded
            || !sorted_unique_jumpcloud_ids(&self.excluded_system_ids)
            || (self.encrypted > 0) != self.oldest_encrypted_checkin_at.is_some()
            || (self.failing_rostered > 0) != self.newest_failing_checkin_at.is_some()
        {
            return false;
        }
        self.missing_from_roster
            .checked_add(self.encrypted)
            .and_then(|total| total.checked_add(self.failing_rostered))
            .and_then(|total| total.checked_add(self.undecided))
            .is_some()
    }

    fn outcome(
        &self,
        parameters: &DiskEncryptionParameters,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        let Some(days) = parameters.max_days_since_last_checkin else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        let window = Duration::try_days(i64::from(days))?;
        let has_in_scope = self.missing_from_roster > 0
            || self.encrypted > 0
            || self.failing_rostered > 0
            || self.undecided > 0;
        let has_failed = self.missing_from_roster > 0
            || self
                .newest_failing_checkin_at
                .is_some_and(|newest| observed_at - newest <= window);
        let has_undecided = self.source_incomplete
            || self.undecided > 0
            || self
                .newest_failing_checkin_at
                .is_some_and(|newest| observed_at - newest > window)
            || self
                .oldest_encrypted_checkin_at
                .is_some_and(|oldest| observed_at - oldest > window);
        Some(if has_failed {
            ContractOutcome::Failed
        } else if has_undecided || !has_in_scope {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        })
    }
}

fn judge_disk_encryption(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged
        .settings
        .conforms(DISK_ENCRYPTION_PARAMETERS.parameters)
    {
        return None;
    }
    let parameters = DiskEncryptionParameters::from_settings(&judged.settings);
    let parsed = serde_json::from_value::<DiskEncryptionJudged>(judged.judged.clone())
        .ok()
        .filter(|value| value.consistent(&parameters.excluded_system_ids))?;
    parsed.outcome(&parameters, judged.finished_at)
}

fn disk_encryption_observation(
    device: &DiskEncryptionDeviceResult,
    observed_at: DateTime<Utc>,
) -> Observation {
    let name = device
        .display_name
        .as_deref()
        .or(device.hostname.as_deref())
        .unwrap_or("unknown");
    let os_label = match (device.os.as_deref(), device.os_version.as_deref()) {
        (Some(os), Some(version)) => format!("{os} {version}"),
        (Some(os), None) => os.to_owned(),
        (None, Some(version)) => version.to_owned(),
        (None, None) => "unknown".to_owned(),
    };
    let detail = format!(
        "Name {name}; serial {}; OS {os_label}; active {}; fde.active {}; fde.keyPresent {}; lastContact {}; collectionTime {}. {}",
        device.serial_number.as_deref().unwrap_or("missing"),
        opt_bool(device.active),
        opt_bool(device.fde_active),
        opt_bool(device.key_present),
        format_when(device.last_contact, "never"),
        device.collection_time.as_deref().unwrap_or("absent"),
        device.reason,
    );
    Observation {
        key: format!("system-{}", device.system_id),
        label: format!(
            "System {}",
            device
                .serial_number
                .as_deref()
                .or(device.display_name.as_deref())
                .or(device.hostname.as_deref())
                .unwrap_or(&device.system_id)
        ),
        detail,
        source: format!("{SYSTEMS_SOURCE}, system {}", device.system_id),
        observed_at,
    }
}

fn disk_encryption_result(
    workspace: &str,
    inputs: &Inputs,
    assessment: &DiskEncryptionAssessment,
) -> CheckResult {
    let observed_at = inputs.observed_at;
    let settings = disk_encryption_settings_of(inputs);
    let parameters = DiskEncryptionParameters::from_settings(&settings);
    let failed = assessment
        .not_encrypted
        .saturating_add(assessment.key_not_escrowed)
        .saturating_add(assessment.missing_from_roster)
        .saturating_add(assessment.missing_encryption_report);
    let mut facts = vec![Observation {
        key: "devices".to_owned(),
        label: "Managed computers in scope".to_owned(),
        detail: format!(
            "{} of {} managed computers in scope are encrypted; {} failed, {} undecided. {}",
            assessment.encrypted,
            assessment.in_scope,
            failed,
            assessment.undecided,
            assessment.reason,
        ),
        source: SYSTEMS_SOURCE.to_owned(),
        observed_at,
    }];
    if !assessment.missing_parameters.is_empty() {
        facts.push(Observation {
            key: format!("parameter-{CHECKIN_WINDOW_PARAMETER}"),
            label: "Parameter not set".to_owned(),
            detail: format!(
                "{} ({}) is not set on this test's Settings page, so the check cannot decide.",
                MAX_DAYS_SINCE_LAST_CHECKIN.label, MAX_DAYS_SINCE_LAST_CHECKIN.key
            ),
            source: "Open Compliance test settings".to_owned(),
            observed_at,
        });
    }
    if let Some(error) = inputs.systems_error {
        facts.push(error_observation(
            "evidence-gap-systems",
            SYSTEMS_SCOPE,
            SYSTEMS_SOURCE,
            error,
            observed_at,
        ));
    }
    if let Some(error) = effective_disk_encryption_error(inputs) {
        facts.push(error_observation(
            "evidence-gap-system-insights-disk-encryption",
            SYSTEM_INSIGHTS_SCOPE,
            SYSTEM_INSIGHTS_DISK_ENCRYPTION_SOURCE,
            error,
            observed_at,
        ));
    }
    if let Some(error) = effective_bitlocker_error(inputs) {
        facts.push(error_observation(
            "evidence-gap-system-insights-bitlocker",
            SYSTEM_INSIGHTS_SCOPE,
            SYSTEM_INSIGHTS_BITLOCKER_SOURCE,
            error,
            observed_at,
        ));
    }

    let judged_json = DiskEncryptionJudged::of(inputs, &parameters)
        .and_then(|value| serde_json::to_value(value).ok())
        .unwrap_or_default();
    let blocking_settings: Vec<&'static str> = if assessment
        .coverage_reasons
        .contains(&CoverageReason::SettingNotSet)
    {
        vec![MAX_DAYS_SINCE_LAST_CHECKIN.key]
    } else {
        Vec::new()
    };
    let mut listed: Vec<&DiskEncryptionDeviceResult> = assessment
        .devices
        .iter()
        .filter(|device| device.standing != DiskEncryptionStanding::OutOfScope)
        .collect();
    listed.sort_by_key(|device| {
        if device.standing.failed() {
            0
        } else if device.standing == DiskEncryptionStanding::Encrypted {
            2
        } else {
            1
        }
    });
    let coverage = rebuilt_coverage(assessment.coverage, &assessment.coverage_reasons);
    let description = format!(
        "Full-disk encryption of {} managed computers in scope in {}.",
        assessment.in_scope, inputs.org_name
    );

    let build = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|device| disk_encryption_observation(device, observed_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "devices-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more managed computers in scope are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SYSTEMS_SOURCE.to_owned(),
                observed_at,
            });
        }
        CheckResult::new(
            collection(inputs, DISK_ENCRYPTION, coverage.clone()),
            assessment.outcome.contract(),
            observations,
            description.clone(),
        )
        .with_judged(judged_json.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    };
    let result = fit_rows(workspace, listed.len(), build);
    if assessment.undecided > 0 {
        return result;
    }
    let failures = listed
        .iter()
        .filter(|device| device.standing.failed())
        .map(|device| {
            let name = device
                .display_name
                .as_deref()
                .or(device.hostname.as_deref())
                .or(device.serial_number.as_deref());
            (device.system_id.as_str(), name)
        });
    name_failures(workspace, result, "system", failures)
}

/// The shared device roster one JumpCloud run read from `GET /api/systems`.
///
/// Complete whenever `/api/systems` succeeded without error. Every managed system in `/api/systems`
/// (including sleeping/offline laptops with `active: false`) is included with its parsed
/// [`device_roster::Platform`]; blank serial numbers remain `None`. An incomplete roster lists no
/// devices.
pub(crate) fn device_roster(inputs: &Inputs) -> device_roster::Roster {
    if inputs.systems_error.is_some() {
        return device_roster::Roster {
            as_of: inputs.observed_at,
            complete: false,
            devices: Vec::new(),
        };
    }
    let latest = latest_systems_by_id(&inputs.systems);
    let devices = latest
        .into_values()
        .map(|system| {
            let serial_number = system
                .serial_number
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let hostname = system
                .hostname
                .as_deref()
                .or(system.display_name.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            device_roster::Device {
                id: system.id.clone(),
                serial_number,
                hostname,
                entra_device_id: None,
                platform: system_platform(system),
                source_platform: system.os.clone(),
            }
        })
        .collect();
    device_roster::Roster {
        as_of: inputs.observed_at,
        complete: true,
        devices,
    }
}

/// What the JumpCloud run read about each system of [`device_roster`]: full-disk encryption,
/// firewall, antivirus, OS version and last contact. The system listing names no assigned user, and
/// JumpCloud does not state the screen lock.
pub(crate) fn device_postures(inputs: &Inputs) -> Vec<device_roster::DevicePosture> {
    let verdicts: BTreeMap<String, DiskEncryptionStanding> = assess_disk_encryption(inputs)
        .devices
        .into_iter()
        .map(|device| (device.system_id, device.standing))
        .collect();
    let days = DiskEncryptionParameters::from_settings(&disk_encryption_settings_of(inputs))
        .max_days_since_last_checkin;
    // Both settings come from System Insights, a paid add-on. Without it JumpCloud cannot state them.
    let licensed = ![inputs.disk_encryption_error, inputs.bitlocker_error]
        .contains(&Some(SourceError::PaymentRequired));
    let mut protections: BTreeMap<&str, (Option<bool>, Option<bool>)> = BTreeMap::new();
    let mut earlier: BTreeMap<&str, (Option<bool>, Option<bool>)> = BTreeMap::new();
    // What JumpCloud stated while the operator has not set the window yet.
    let mut waiting: BTreeMap<&str, (Option<bool>, Option<bool>)> = BTreeMap::new();
    for row in &inputs.protections {
        // A value collected before the operator's window is no longer current, however recently the
        // computer itself was in contact.
        let collected = row
            .collection_time
            .as_deref()
            .and_then(|time| DateTime::parse_from_rfc3339(time).ok())
            .map(|time| time.to_utc());
        let target = if device_roster::reported_within(collected, inputs.observed_at, days) {
            &mut protections
        } else if device_roster::reported_before(collected, inputs.observed_at, days) {
            &mut earlier
        } else if days.is_none() {
            &mut waiting
        } else {
            continue;
        };
        let entry = target.entry(row.system_id.as_str()).or_default();
        entry.0 = device_roster::stricter(entry.0, row.firewall);
        entry.1 = device_roster::stricter(entry.1, row.antivirus);
    }
    latest_systems_by_id(&inputs.systems)
        .into_values()
        .map(|system| {
            let current = protections
                .get(system.id.as_str())
                .copied()
                .unwrap_or_default();
            let mut old = earlier.get(system.id.as_str()).copied().unwrap_or_default();
            if device_roster::reported_before(system.last_contact, inputs.observed_at, days) {
                old = (old.0.or(current.0), old.1.or(current.1));
            }
            let (firewall, antivirus) =
                if device_roster::reported_within(system.last_contact, inputs.observed_at, days) {
                    current
                } else {
                    (None, None)
                };
            let waiting = waiting.get(system.id.as_str()).copied().unwrap_or_default();
            device_roster::DevicePosture {
                device_id: system.id.clone(),
                disk_encrypted: match verdicts.get(&system.id) {
                    Some(DiskEncryptionStanding::Encrypted) => Some(true),
                    Some(DiskEncryptionStanding::NotEncrypted) => Some(false),
                    _ => None,
                },
                firewall,
                antivirus,
                reportable: match system_platform(system) {
                    _ if !licensed => Vec::new(),
                    device_roster::Platform::Macos => vec![device_roster::Setting::Firewall],
                    device_roster::Platform::Windows => vec![
                        device_roster::Setting::Firewall,
                        device_roster::Setting::Antivirus,
                    ],
                    _ => Vec::new(),
                },
                outdated: [
                    (old.0.is_some() && firewall.is_none())
                        .then_some(device_roster::Setting::Firewall),
                    (old.1.is_some() && antivirus.is_none())
                        .then_some(device_roster::Setting::Antivirus),
                ]
                .into_iter()
                .flatten()
                .collect(),
                needs_setup: [
                    waiting.0.map(|_| device_roster::Setting::Firewall),
                    waiting.1.map(|_| device_roster::Setting::Antivirus),
                ]
                .into_iter()
                .flatten()
                .collect(),
                os_version: system.os_version.clone(),
                last_seen_at: system.last_contact,
                ..Default::default()
            }
        })
        .collect()
}

/// Binary-searches the maximum number of detail rows that still fit inside one 64 KiB portable
/// connector-check export.
fn fit_rows(workspace: &str, total: usize, build: impl Fn(usize) -> CheckResult) -> CheckResult {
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
