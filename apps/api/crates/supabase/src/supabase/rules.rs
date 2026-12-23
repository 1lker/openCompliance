//! The 15 Supabase security rules, as pure functions of what one run read. A stored receipt
//! carries every input and the operator test settings the run used, so [`Receipt::replay`]
//! reproduces all 15 checks offline, and every check exports and verifies through
//! `connector_contract::portable`.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Days, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::connector_contract::leavers::leaver_key;
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
    },
    hr_roster::{MatchKey, Person, Roster, Status as HrStatus},
    test_settings::{self, Kind, Parameter, RuleParameters, Setting, Settings},
};

/// Fine-grained read-only Scoped PAT permissions (`x-fga-permissions`).
/// Verified against https://api.supabase.com/api/v1-json, https://api.supabase.com/api/v2-json,
/// and https://supabase.com/docs/guides/platform/personal-access-tokens.
pub(crate) const MEMBERS_READ: &str = "members_read";
/// `GET /v1/organizations/{slug}` (`v1-get-an-organization`) requires `organization_admin_read`
/// ("Organization settings (Read only)"), not `organizations_read` (which authorizes only
/// `GET /v1/organizations`).
pub const ORGANIZATION_ADMIN_READ: &str = "organization_admin_read";
pub(crate) const ORGANIZATION_PROJECTS_READ: &str = "organization_projects_read";
pub(crate) const NETWORK_RESTRICTIONS_READ: &str = "database_network_restrictions_read";
pub(crate) const SSL_CONFIG_READ: &str = "database_ssl_config_read";
pub(crate) const BACKUPS_READ: &str = "backups_read";
pub const ADVISORS_READ: &str = "advisors_read";
pub const STORAGE_READ: &str = "storage_read";
pub(crate) const AUTH_CONFIG_READ: &str = "auth_config_read";

/// Every read-only permission the Supabase connector uses.
pub const PERMISSIONS: [&str; 9] = [
    MEMBERS_READ,
    ORGANIZATION_ADMIN_READ,
    ORGANIZATION_PROJECTS_READ,
    NETWORK_RESTRICTIONS_READ,
    SSL_CONFIG_READ,
    BACKUPS_READ,
    ADVISORS_READ,
    STORAGE_READ,
    AUTH_CONFIG_READ,
];

pub(crate) const SOURCE: &str = "Supabase Management API";
pub(crate) const COLLECTOR_VERSION: &str = "supabase-collector@1";

const ACTIVE_HEALTHY: &str = "ACTIVE_HEALTHY";
/// The shortest Auth minimum password length the password-length test accepts.
const MIN_PASSWORD_LENGTH: i64 = 8;

/// Historical `@1` RLS and Data API exposure lint names kept for offline replay of stored `@1`
/// receipts.
const RLS_EXPOSURE_LINTS_V1: [&str; 14] = [
    "rls_disabled_in_public",
    "rls_enabled_no_policy",
    "sensitive_columns_exposed",
    "policy_exists_rls_disabled",
    "security_definer_view",
    "rls_references_user_metadata",
    "auth_users_exposed",
    "permissive_rls_policy",
    "pg_graphql_anon_table_exposed",
    "pg_graphql_authenticated_table_exposed",
    "anon_security_definer_function_executable",
    "authenticated_security_definer_function_executable",
    "anon_dynamic_sql_function_executable",
    "authenticated_dynamic_sql_function_executable",
];

/// RLS and Data API exposure lint names checked at ERROR level by
/// `supabase-security-advisor-rls-protected@2`.
/// `rls_policy_always_true` is emitted at `WARN` level by `supabase/splinter` and is evaluated at
/// both `WARN` and `ERROR` by `@2`, while every other lint keeps the `ERROR`-only filter.
/// Verified against https://raw.githubusercontent.com/supabase/splinter/main/splinter.sql
/// and https://raw.githubusercontent.com/supabase/supabase/master/apps/studio/components/interfaces/Linter/Linter.utils.tsx.
const RLS_EXPOSURE_LINTS: [&str; 15] = [
    "rls_disabled_in_public",
    "rls_enabled_no_policy",
    "sensitive_columns_exposed",
    "policy_exists_rls_disabled",
    "security_definer_view",
    "rls_references_user_metadata",
    "auth_users_exposed",
    "rls_policy_always_true",
    "insecure_queue_exposed_in_api",
    "pg_graphql_anon_table_exposed",
    "pg_graphql_authenticated_table_exposed",
    "anon_security_definer_function_executable",
    "authenticated_security_definer_function_executable",
    "anon_dynamic_sql_function_executable",
    "authenticated_dynamic_sql_function_executable",
];

/// RLS exposure lints evaluated at WARN level (in addition to ERROR) by
/// `supabase-security-advisor-rls-protected@2`.
/// Verified against https://github.com/supabase/splinter/blob/main/splinter.sql
/// and https://github.com/supabase/splinter/blob/main/docs/0024_permissive_rls_policy.md
/// where `rls_policy_always_true` is emitted at `WARN` level.
const RLS_WARN_EXPOSURE_LINTS: [&str; 1] = ["rls_policy_always_true"];

/// Historical `@1` plan-gated lint names kept for offline replay of stored `@1` receipts.
const FREE_PLAN_GATED_LINTS_V1: [&str; 5] = [
    "pitr_not_enabled",
    "auth_leaked_password_protection",
    "network_restrictions_not_set",
    "no_backup_admin",
    "ssl_not_enforced",
];

/// Security Advisor lints whose remediation requires a paid plan, add-on, or configurable tier.
/// Lint names verified against https://api.supabase.com/api/v1-json (`v1-get-security-advisors`)
/// and plan gates against https://supabase.com/pricing.md (Free includes Unlimited team members
/// and Owner/Admin/Developer roles, so `no_backup_admin` is remediable on Free and not plan-gated).
const FREE_PLAN_GATED_LINTS: [&str; 4] = [
    "pitr_not_enabled",
    "auth_leaked_password_protection",
    "network_restrictions_not_set",
    "ssl_not_enforced",
];

const fn rule(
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
        provider: Provider::Supabase,
        permissions,
        check_prefix,
        record_addressed: true,
        title,
        statement,
    }
}

pub const ORG_ADMINS_MFA: RuleIdentity = rule(
    "supabase-org-admins-mfa",
    "supabase-org-admins-mfa@1",
    "supabase-org-admins-mfa",
    &[MEMBERS_READ],
    "Supabase organization Owners and Administrators have MFA enabled",
    "Every member holding an Owner or Administrator role in the Supabase organization has multi-factor authentication enabled.",
);

pub const ORG_MEMBERS_MFA: RuleIdentity = rule(
    "supabase-org-members-mfa",
    "supabase-org-members-mfa@1",
    "supabase-org-members-mfa",
    &[MEMBERS_READ],
    "Every Supabase organization member has MFA enabled",
    "Every member of the Supabase organization has multi-factor authentication enabled.",
);

pub const ORG_LEAVERS_REMOVED: RuleIdentity = rule(
    "supabase-org-leavers-removed",
    "supabase-org-leavers-removed@1",
    "supabase-org-leavers-removed",
    &[MEMBERS_READ],
    "People recorded as having left in HR are removed from the Supabase organization",
    "Every person the people roster records as having left has no remaining membership in the Supabase organization once the operator's grace days after their end date have passed.",
);

pub const NETWORK_RESTRICTIONS_APPLIED: RuleIdentity = rule(
    "supabase-network-restrictions-applied",
    "supabase-network-restrictions-applied@1",
    "supabase-network-restrictions",
    &[ORGANIZATION_PROJECTS_READ, NETWORK_RESTRICTIONS_READ],
    "Database network restrictions block unrestricted internet access",
    "Every active non-branch Supabase project with network restrictions entitlement has applied CIDR restrictions that do not permit 0.0.0.0/0 or ::/0.",
);

pub const SSL_ENFORCEMENT_ENABLED: RuleIdentity = rule(
    "supabase-ssl-enforcement-enabled",
    "supabase-ssl-enforcement-enabled@1",
    "supabase-ssl-enforcement",
    &[ORGANIZATION_PROJECTS_READ, SSL_CONFIG_READ],
    "Postgres SSL/TLS enforcement is enabled and applied",
    "Every active non-branch Supabase project with configurable SSL enforcement requires SSL/TLS on incoming database connections and has the setting applied.",
);

pub const DATABASE_BACKUPS_ENABLED: RuleIdentity = rule(
    "supabase-database-backups-enabled",
    "supabase-database-backups-enabled@1",
    "supabase-database-backups",
    &[
        ORGANIZATION_ADMIN_READ,
        ORGANIZATION_PROJECTS_READ,
        BACKUPS_READ,
    ],
    "Automated database backups are active and completing without failure",
    "Every active non-branch Supabase project on a paid plan has healthy PITR backups or completed automated daily backups with no failed latest backup.",
);

pub const SECURITY_ADVISOR_RLS_PROTECTED: RuleIdentity = rule(
    "supabase-security-advisor-rls-protected",
    "supabase-security-advisor-rls-protected@2",
    "supabase-advisor-rls",
    &[ORGANIZATION_PROJECTS_READ, ADVISORS_READ],
    "Row Level Security and Data API exposure checks have no ERROR or always-true policy findings",
    "Every active non-branch Supabase project has zero ERROR-level Security Advisor findings for Row Level Security or exposed Data API objects, and zero WARN-level rls_policy_always_true findings.",
);

pub const SECURITY_ADVISOR_RLS_PROTECTED_V1: RuleIdentity = RuleIdentity {
    version: "supabase-security-advisor-rls-protected@1",
    title: "Row Level Security and Data API exposure checks have no ERROR findings",
    statement: "Every active non-branch Supabase project has zero ERROR-level Security Advisor findings for Row Level Security or exposed Data API objects.",
    ..SECURITY_ADVISOR_RLS_PROTECTED
};

pub const SECURITY_ADVISOR_NO_CRITICAL_FINDINGS: RuleIdentity = rule(
    "supabase-security-advisor-no-critical-findings",
    "supabase-security-advisor-no-critical-findings@2",
    "supabase-advisor-critical",
    &[
        ORGANIZATION_ADMIN_READ,
        ORGANIZATION_PROJECTS_READ,
        ADVISORS_READ,
    ],
    "No unresolved ERROR-level Supabase Security Advisor findings remain open",
    "Every active non-branch Supabase project has zero unresolved non-plan-gated ERROR-level Security Advisor findings.",
);

pub const SECURITY_ADVISOR_NO_CRITICAL_FINDINGS_V1: RuleIdentity = RuleIdentity {
    version: "supabase-security-advisor-no-critical-findings@1",
    ..SECURITY_ADVISOR_NO_CRITICAL_FINDINGS
};

pub const STORAGE_BUCKETS_NOT_PUBLIC: RuleIdentity = rule(
    "supabase-storage-buckets-not-public",
    "supabase-storage-buckets-not-public@1",
    "supabase-storage-buckets",
    &[ORGANIZATION_PROJECTS_READ, STORAGE_READ],
    "No unapproved Supabase Storage bucket is publicly accessible",
    "Every publicly accessible Supabase Storage bucket across active non-branch projects is on the operator's approved intentionally public buckets list.",
);

pub const DATABASE_PITR_ENABLED: RuleIdentity = rule(
    "supabase-database-pitr-enabled",
    "supabase-database-pitr-enabled@1",
    "supabase-database-pitr",
    &[
        ORGANIZATION_ADMIN_READ,
        ORGANIZATION_PROJECTS_READ,
        BACKUPS_READ,
    ],
    "Point-in-Time Recovery (PITR) is active and healthy on provisioned projects",
    "Every active non-branch Supabase project with Point-in-Time Recovery enabled has WAL-G active with valid physical backup timestamps.",
);

pub const AUTH_MFA_ENABLED: RuleIdentity = rule(
    "supabase-auth-mfa-enabled",
    "supabase-auth-mfa-enabled@2",
    "supabase-auth-mfa",
    &[ORGANIZATION_PROJECTS_READ, AUTH_CONFIG_READ],
    "Project Supabase Auth enables MFA enrollment and verification",
    "Every active non-branch Supabase project enables both enrollment and verification for at least one Supabase Auth MFA factor with at least one allowed enrolled factor.",
);

pub const AUTH_MFA_ENABLED_V1: RuleIdentity = RuleIdentity {
    version: "supabase-auth-mfa-enabled@1",
    ..AUTH_MFA_ENABLED
};

pub const AUTH_LEAKED_PASSWORDS: RuleIdentity = rule(
    "supabase-auth-leaked-passwords",
    "supabase-auth-leaked-passwords@1",
    "supabase-auth-leaked-passwords",
    &[
        ORGANIZATION_ADMIN_READ,
        ORGANIZATION_PROJECTS_READ,
        AUTH_CONFIG_READ,
    ],
    "Leaked password protection is enabled",
    "Leaked password protection is enabled in every active non-branch Supabase project.",
);

pub const AUTH_PASSWORD_LENGTH: RuleIdentity = rule(
    "supabase-auth-password-length",
    "supabase-auth-password-length@1",
    "supabase-auth-password-length",
    &[ORGANIZATION_PROJECTS_READ, AUTH_CONFIG_READ],
    "The minimum password length is at least eight characters",
    "The minimum password length is at least eight characters in every active non-branch Supabase project.",
);

pub const AUTH_EMAIL_CONFIRMATION: RuleIdentity = rule(
    "supabase-auth-email-confirmation",
    "supabase-auth-email-confirmation@1",
    "supabase-auth-email-confirmation",
    &[ORGANIZATION_PROJECTS_READ, AUTH_CONFIG_READ],
    "Automatic email confirmation is disabled",
    "Automatic email confirmation is disabled in every active non-branch Supabase project.",
);

pub const AUTH_REFRESH_ROTATION: RuleIdentity = rule(
    "supabase-auth-refresh-rotation",
    "supabase-auth-refresh-rotation@1",
    "supabase-auth-refresh-rotation",
    &[ORGANIZATION_PROJECTS_READ, AUTH_CONFIG_READ],
    "Refresh token rotation is enabled",
    "Refresh token rotation is enabled in every active non-branch Supabase project.",
);

/// All 15 Supabase rules, in canonical order.
pub const ALL: [RuleIdentity; 15] = [
    ORG_ADMINS_MFA,
    ORG_MEMBERS_MFA,
    ORG_LEAVERS_REMOVED,
    NETWORK_RESTRICTIONS_APPLIED,
    SSL_ENFORCEMENT_ENABLED,
    DATABASE_BACKUPS_ENABLED,
    SECURITY_ADVISOR_RLS_PROTECTED,
    SECURITY_ADVISOR_NO_CRITICAL_FINDINGS,
    STORAGE_BUCKETS_NOT_PUBLIC,
    DATABASE_PITR_ENABLED,
    AUTH_MFA_ENABLED,
    AUTH_LEAKED_PASSWORDS,
    AUTH_PASSWORD_LENGTH,
    AUTH_EMAIL_CONFIRMATION,
    AUTH_REFRESH_ROTATION,
];

/// Historical `@1` versions of Supabase rules, kept replayable for records
/// stored before `@2`.
pub const V1_RULES: [RuleIdentity; 3] = [
    AUTH_MFA_ENABLED_V1,
    SECURITY_ADVISOR_RLS_PROTECTED_V1,
    SECURITY_ADVISOR_NO_CRITICAL_FINDINGS_V1,
];

/// Catalog descriptions for all 15 Supabase rules.
pub const CATALOG: [CatalogRule; 15] = [
    CatalogRule {
        rule: ORG_ADMINS_MFA,
        resource_scope: "Every Owner and Administrator of the connected Supabase organization.",
        how_to_fix: "Have each listed Owner or Administrator enable TOTP MFA in Supabase Account Security settings, and on Pro, Team or Enterprise plans enable Require MFA to access organization. When evidence is insufficient, grant the token members_read and run the check again.",
        versions: &[RuleVersion {
            version: ORG_ADMINS_MFA.version,
            checks: "Lists every member of the Supabase organization (Management API v2 with v1 fallback) and inspects mfa_enabled for every member holding an Owner or Administrator role (org-wide or project-scoped). SSO accounts still require Supabase MFA enabled.",
            passes_when: "The member list was read in full, at least one Owner or Administrator was found, and every Owner and Administrator has mfa_enabled set to true.",
            fails_when: "Any Owner or Administrator has mfa_enabled set to false.",
            insufficient_when: "The member list could not be read in full (missing members_read, refused token, rate limit or pagination gap), no members or no Owners/Administrators were returned, or mfa_enabled or roles were missing.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: ORG_MEMBERS_MFA,
        resource_scope: "Every member of the connected Supabase organization.",
        how_to_fix: "Have each listed member enable TOTP MFA in Supabase Account Security settings, and on Pro, Team or Enterprise plans enable Require MFA to access organization. When evidence is insufficient, grant the token members_read and run the check again.",
        versions: &[RuleVersion {
            version: ORG_MEMBERS_MFA.version,
            checks: "Lists every member of the Supabase organization (Management API v2 with v1 fallback) and inspects mfa_enabled for every member regardless of role. SSO accounts still require Supabase MFA enabled.",
            passes_when: "The member list was read in full, is non-empty, and every member has mfa_enabled set to true.",
            fails_when: "Any organization member has mfa_enabled set to false.",
            insufficient_when: "The member list could not be read in full (missing members_read, refused token, rate limit or pagination gap), no members were returned, or mfa_enabled was absent for a member.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: ORG_LEAVERS_REMOVED,
        resource_scope: "Every person the latest people roster of an HR connector records as having left, matched against active members of the connected Supabase organization.",
        how_to_fix: "Remove departed personnel from the Supabase organization under Organization Settings -> Team (including both SSO and legacy non-SSO accounts sharing the leaver's email). When evidence is insufficient, connect an HR system such as Rippling, ensure leavers have work emails and end dates recorded, set Leaver grace days in this test's Settings section, and run the check again.",
        versions: &[RuleVersion {
            version: ORG_LEAVERS_REMOVED.version,
            checks: "Reads every Supabase organization member and the latest complete people roster recorded by an HR connector, matching each leaver's work email against member primary emails without regard to case. Multiple Supabase accounts (such as SSO and non-SSO) sharing one leaver's email all count as unremoved access for that leaver. When nobody who left is due yet, the result is not applicable.",
            passes_when: "The member list and HR roster were read in full, at least one leaver was judged, and every leaver past their end date plus Leaver grace days has no remaining Supabase organization membership.",
            fails_when: "Any leaver past their end date plus Leaver grace days still has one or more active memberships in the Supabase organization.",
            insufficient_when: "The Supabase member list could not be read in full or is empty, any Supabase member lacks a primary email so unmatched leavers cannot be confirmed removed, no complete HR people roster is recorded, a leaver lacks a work email, multiple HR people share the matched email, or a leaver is still a member after their end date while Leaver grace days or their end date is unset.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: NETWORK_RESTRICTIONS_APPLIED,
        resource_scope: "Every active non-branch project in the connected Supabase organization (preview branches are skipped).",
        how_to_fix: "Configure explicit IPv4 and IPv6 CIDR allowlists (or Restrict all access for PrivateLink-only connectivity) under Database Settings -> Network Restrictions and confirm status is applied. When evidence is insufficient, grant organization_projects_read and database_network_restrictions_read, or verify plan eligibility.",
        versions: &[RuleVersion {
            version: NETWORK_RESTRICTIONS_APPLIED.version,
            checks: "Enumerates non-branch projects in the organization and reads GET /v1/projects/{ref}/network-restrictions to check entitlement, applied status, and IPv4/IPv6 CIDR allowlists.",
            passes_when: "Every active non-branch project has entitlement allowed, status applied, and neither 0.0.0.0/0 nor ::/0 in its allowed CIDRs (empty CIDR lists with status applied pass as restrict-all-access).",
            fails_when: "An entitled active non-branch project does not have status applied or permits 0.0.0.0/0 or ::/0.",
            insufficient_when: "Projects or network restrictions could not be read (missing organization_projects_read or database_network_restrictions_read), the project is not ACTIVE_HEALTHY, entitlement is disallowed or plan/HA-gated, or the response is malformed.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: SSL_ENFORCEMENT_ENABLED,
        resource_scope: "Every active non-branch project in the connected Supabase organization (preview branches are skipped).",
        how_to_fix: "Enable Enforce SSL on incoming connections under Database Settings -> SSL Configuration and confirm it applies cleanly. When evidence is insufficient, grant organization_projects_read and database_ssl_config_read, or verify plan/High Availability eligibility.",
        versions: &[RuleVersion {
            version: SSL_ENFORCEMENT_ENABLED.version,
            checks: "Enumerates non-branch projects in the organization and reads GET /v1/projects/{ref}/ssl-enforcement to verify currentConfig.database and appliedSuccessfully.",
            passes_when: "Every active non-branch project reports currentConfig.database as true and appliedSuccessfully as true.",
            fails_when: "An eligible active non-branch project reports currentConfig.database as false or appliedSuccessfully as false.",
            insufficient_when: "Projects or SSL configuration could not be read (missing organization_projects_read or database_ssl_config_read), the project is not ACTIVE_HEALTHY, the endpoint is plan-gated or rejected on a High Availability project, or required fields are absent.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: DATABASE_BACKUPS_ENABLED,
        resource_scope: "Every active non-branch project in the connected Supabase organization on a paid plan (preview branches are skipped).",
        how_to_fix: "Upgrade production organizations to Pro, Team or Enterprise for automated daily backups (or enable PITR), and investigate any failed backup jobs. When evidence is insufficient, grant organization_admin_read, organization_projects_read and backups_read.",
        versions: &[RuleVersion {
            version: DATABASE_BACKUPS_ENABLED.version,
            checks: "Reads the organization plan and each active non-branch project's backup state via GET /v1/projects/{ref}/database/backups, verifying either healthy PITR physical backups or completed daily backups with no failed latest backup.",
            passes_when: "The organization is on a paid plan and every active non-branch project either has healthy PITR with WAL-G and valid physical backup timestamps, or has at least one COMPLETED backup and its newest non-PENDING backup is COMPLETED.",
            fails_when: "An active non-branch project on a paid plan has no COMPLETED backup, has a FAILED newest non-PENDING backup, or has PITR enabled with unhealthy WAL-G or physical backup timestamps.",
            insufficient_when: "The organization is on the Free plan (out of licence), projects are not ACTIVE_HEALTHY, or organization, project or backup endpoints could not be read (missing organization_admin_read, organization_projects_read or backups_read).",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: SECURITY_ADVISOR_RLS_PROTECTED,
        resource_scope: "Every active non-branch project in the connected Supabase organization (preview branches are skipped).",
        how_to_fix: "Enable Row Level Security with restrictive policies on every table and queue in exposed schemas, switch public views to security_invoker=on, avoid referencing user_metadata in RLS policies, and remove auth.users exposure. When evidence is insufficient, grant organization_projects_read and advisors_read.",
        versions: &[
            RuleVersion {
                version: SECURITY_ADVISOR_RLS_PROTECTED.version,
                checks: "Reads GET /v1/projects/{ref}/advisors/security for every active non-branch project and inspects ERROR-level security lints covering Row Level Security and Data API exposure (including insecure_queue_exposed_in_api), plus WARN-level rls_policy_always_true (the level Supabase's linter emits it at).",
                passes_when: "Security Advisor ran cleanly on every active non-branch project and reported zero ERROR-level RLS or Data API exposure findings and zero rls_policy_always_true findings (at WARN or ERROR).",
                fails_when: "One or more active non-branch projects have an ERROR-level RLS or Data API exposure finding, or an rls_policy_always_true finding (at WARN or ERROR).",
                insufficient_when: "Projects or Security Advisor could not be read (missing organization_projects_read or advisors_read), a project is not ACTIVE_HEALTHY, Security Advisor reported advisor_check_unavailable or project_not_active, a relevant finding has no known level, or the response is malformed.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: SECURITY_ADVISOR_RLS_PROTECTED_V1.version,
                checks: "Reads GET /v1/projects/{ref}/advisors/security for every active non-branch project and inspects ERROR-level security lints covering Row Level Security and Data API exposure.",
                passes_when: "Security Advisor ran cleanly on every active non-branch project and reported zero ERROR-level RLS or Data API exposure findings.",
                fails_when: "One or more active non-branch projects have an ERROR-level RLS or Data API exposure finding.",
                insufficient_when: "Projects or Security Advisor could not be read (missing organization_projects_read or advisors_read), a project is not ACTIVE_HEALTHY, Security Advisor reported advisor_check_unavailable or project_not_active, a relevant finding has no known level, or the response is malformed.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: SECURITY_ADVISOR_NO_CRITICAL_FINDINGS,
        resource_scope: "Every active non-branch project in the connected Supabase organization (preview branches are skipped).",
        how_to_fix: "Review and remediate every open ERROR-level Security Advisor finding in the Supabase Dashboard. When evidence is insufficient, grant organization_admin_read, organization_projects_read and advisors_read.",
        versions: &[
            RuleVersion {
                version: SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.version,
                checks: "Reads GET /v1/projects/{ref}/advisors/security for every active non-branch project and evaluates all ERROR-level SECURITY findings, excluding plan-gated paid-feature lints that are unavailable on the workspace's plan or add-ons (treating no_backup_admin as remediable on all plans including Free).",
                passes_when: "Security Advisor ran cleanly on every active non-branch project and reported zero ERROR-level SECURITY findings.",
                fails_when: "One or more active non-branch projects have an unresolved non-plan-gated ERROR-level SECURITY finding.",
                insufficient_when: "Projects or Security Advisor could not be read (missing organization_projects_read or advisors_read), a project is not ACTIVE_HEALTHY, Security Advisor reported advisor_check_unavailable or project_not_active, a security finding has no known level, a potentially plan- or add-on-gated ERROR finding appeared while plan/add-on eligibility could not be verified (missing organization_admin_read or feature endpoint error), or the only ERROR findings are gated by a paid plan or add-on the organization lacks.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: SECURITY_ADVISOR_NO_CRITICAL_FINDINGS_V1.version,
                checks: "Reads GET /v1/projects/{ref}/advisors/security for every active non-branch project and evaluates all ERROR-level SECURITY findings, excluding plan-gated paid-feature lints that are unavailable on the workspace's plan or add-ons.",
                passes_when: "Security Advisor ran cleanly on every active non-branch project and reported zero ERROR-level SECURITY findings.",
                fails_when: "One or more active non-branch projects have an unresolved non-plan-gated ERROR-level SECURITY finding.",
                insufficient_when: "Projects or Security Advisor could not be read (missing organization_projects_read or advisors_read), a project is not ACTIVE_HEALTHY, Security Advisor reported advisor_check_unavailable or project_not_active, a security finding has no known level, a potentially plan- or add-on-gated ERROR finding appeared while plan/add-on eligibility could not be verified (missing organization_admin_read or feature endpoint error), or the only ERROR findings are gated by a paid plan or add-on the organization lacks.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: STORAGE_BUCKETS_NOT_PUBLIC,
        resource_scope: "Storage buckets of every active non-branch project in the connected Supabase organization (preview branches are skipped).",
        how_to_fix: "Set buckets holding private data to Private so downloads require JWT + RLS or signed URLs, or record intentionally public buckets (project_ref/bucket_name) in this test's Settings section. When evidence is insufficient, grant organization_projects_read and storage_read, or confirm the intentionally public buckets setting.",
        versions: &[RuleVersion {
            version: STORAGE_BUCKETS_NOT_PUBLIC.version,
            checks: "Lists Storage buckets via GET /v1/projects/{ref}/storage/buckets for every active non-branch project and checks each bucket's public flag against Intentionally public buckets.",
            passes_when: "Every active non-branch project's buckets were read and every bucket with public set to true is listed in Intentionally public buckets (or no bucket is public).",
            fails_when: "At least one bucket with public set to true is not on the operator's Intentionally public buckets list (including when confirmed none).",
            insufficient_when: "Projects or Storage buckets could not be read (missing organization_projects_read or storage_read), a project is not ACTIVE_HEALTHY, a bucket lacks a public flag, or a public bucket exists while Intentionally public buckets is unset.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: DATABASE_PITR_ENABLED,
        resource_scope: "Every active non-branch project in the connected Supabase organization with the Point-in-Time Recovery add-on (preview branches are skipped).",
        how_to_fix: "Enable the Point-in-Time Recovery add-on under Project Settings -> Add-ons on Pro, Team or Enterprise plans and verify WAL-G archival timestamps populate. When evidence is insufficient, grant organization_admin_read, organization_projects_read and backups_read, or enable the PITR add-on.",
        versions: &[RuleVersion {
            version: DATABASE_PITR_ENABLED.version,
            checks: "Reads the organization plan and each active non-branch project's backup state via GET /v1/projects/{ref}/database/backups to confirm PITR and WAL-G are enabled with valid physical backup timestamps.",
            passes_when: "The organization is on a paid plan and every active non-branch project has pitr_enabled true, walg_enabled true, and valid physical_backup_data earliest and latest Unix timestamps.",
            fails_when: "An active non-branch project has pitr_enabled true yet walg_enabled is false or physical_backup_data lacks valid earliest and latest Unix timestamps.",
            insufficient_when: "The organization is on the Free plan or pitr_enabled is false (paid PITR add-on not enabled, out of licence), a project is not ACTIVE_HEALTHY, or organization, project or backup endpoints could not be read (missing organization_admin_read, organization_projects_read or backups_read).",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: AUTH_MFA_ENABLED,
        resource_scope: "Supabase Auth configuration of every active non-branch project in the connected Supabase organization (preview branches are skipped).",
        how_to_fix: "Enable MFA enrollment and verification (TOTP, WebAuthn or Phone) under Project -> Authentication -> Multi-Factor and ensure mfa_max_enrolled_factors is at least 1. When evidence is insufficient, grant organization_projects_read and auth_config_read.",
        versions: &[
            RuleVersion {
                version: AUTH_MFA_ENABLED.version,
                checks: "Reads GET /v1/projects/{ref}/config/auth for every active non-branch project and verifies that at least one MFA factor (TOTP, WebAuthn or Phone) has both enroll and verify enabled and mfa_max_enrolled_factors is at least 1.",
                passes_when: "Every active non-branch project has both enroll and verify enabled for at least one MFA factor and reports mfa_max_enrolled_factors of at least 1.",
                fails_when: "An active non-branch project has MFA enrollment or verification disabled across all enabled factors, or sets mfa_max_enrolled_factors below 1.",
                insufficient_when: "Projects or Auth configuration could not be read (missing organization_projects_read or auth_config_read), a project is not ACTIVE_HEALTHY, or MFA configuration fields are absent.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: AUTH_MFA_ENABLED_V1.version,
                checks: "Reads GET /v1/projects/{ref}/config/auth for every active non-branch project and verifies that at least one MFA factor (TOTP, WebAuthn or Phone) has both enroll and verify enabled and mfa_max_enrolled_factors is at least 1.",
                passes_when: "Every active non-branch project has both enroll and verify enabled for at least one MFA factor and does not set mfa_max_enrolled_factors below 1.",
                fails_when: "An active non-branch project has MFA enrollment or verification disabled across all enabled factors, or sets mfa_max_enrolled_factors below 1.",
                insufficient_when: "Projects or Auth configuration could not be read (missing organization_projects_read or auth_config_read), a project is not ACTIVE_HEALTHY, or MFA configuration fields are absent.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: AUTH_LEAKED_PASSWORDS,
        resource_scope: "Auth configuration of every non-branch project in the connected Supabase organization.",
        how_to_fix: "Enable leaked password protection on Pro or above.",
        versions: &[RuleVersion {
            version: AUTH_LEAKED_PASSWORDS.version,
            checks: "Reads password_hibp_enabled from GET /v1/projects/{ref}/config/auth.",
            passes_when: "Every project is active and healthy and reports password_hibp_enabled as true.",
            fails_when: "An active project reports password_hibp_enabled as false.",
            insufficient_when: "Project inventory or Auth settings are incomplete, a project is unavailable, or the field is missing or null. The organization plan is unknown or below Pro.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: AUTH_PASSWORD_LENGTH,
        resource_scope: "Auth configuration of every non-branch project in the connected Supabase organization.",
        how_to_fix: "Set the minimum password length to eight or more characters.",
        versions: &[RuleVersion {
            version: AUTH_PASSWORD_LENGTH.version,
            checks: "Reads password_min_length from GET /v1/projects/{ref}/config/auth.",
            passes_when: "Every project is active and healthy and reports password_min_length as at least 8.",
            fails_when: "An active project reports password_min_length as below 8.",
            insufficient_when: "Project inventory or Auth settings are incomplete, a project is unavailable, or the field is missing or null.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: AUTH_EMAIL_CONFIRMATION,
        resource_scope: "Auth configuration of every non-branch project in the connected Supabase organization.",
        how_to_fix: "Enable email confirmation in Auth settings.",
        versions: &[RuleVersion {
            version: AUTH_EMAIL_CONFIRMATION.version,
            checks: "Reads mailer_autoconfirm from GET /v1/projects/{ref}/config/auth.",
            passes_when: "Every project is active and healthy and reports mailer_autoconfirm as false.",
            fails_when: "An active project reports mailer_autoconfirm as true.",
            insufficient_when: "Project inventory or Auth settings are incomplete, a project is unavailable, or the field is missing or null.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: AUTH_REFRESH_ROTATION,
        resource_scope: "Auth configuration of every non-branch project in the connected Supabase organization.",
        how_to_fix: "Enable refresh token rotation in Auth settings.",
        versions: &[RuleVersion {
            version: AUTH_REFRESH_ROTATION.version,
            checks: "Reads refresh_token_rotation_enabled from GET /v1/projects/{ref}/config/auth.",
            passes_when: "Every project is active and healthy and reports refresh_token_rotation_enabled as true.",
            fails_when: "An active project reports refresh_token_rotation_enabled as false.",
            insufficient_when: "Project inventory or Auth settings are incomplete, a project is unavailable, or the field is missing or null.",
            ..RuleVersion::BASE
        }],
    },
];

/// Validates one entry in `intentionally_public_buckets`: `project_ref/bucket_name` or
/// `bucket_name`, without whitespace, control characters or path traversal.
pub(crate) fn valid_bucket_entry(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return false;
    }
    match trimmed.split_once('/') {
        Some((project_ref, bucket_name)) => {
            !project_ref.is_empty()
                && project_ref.len() <= 128
                && project_ref
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                && !bucket_name.is_empty()
                && bucket_name.len() <= 128
                && !bucket_name.contains('/')
                && !matches!(bucket_name, "." | "..")
        }
        None => trimmed.len() <= 128 && !matches!(trimmed, "." | ".."),
    }
}

/// The days after a person's end date that their Supabase organization membership may remain.
/// Starts unset with no default so no threshold is invented.
pub const LEAVER_GRACE_DAYS: Parameter = Parameter {
    key: "leaver_grace_days",
    label: "Leaver grace days",
    description: "The whole days after a person's end date that a departed person's Supabase organization membership may remain before it must be removed. 0 means the day after the end date.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Storage buckets intentionally configured as public. Specific to the organization, so it has no
/// default.
pub const INTENTIONALLY_PUBLIC_BUCKETS: Parameter = Parameter {
    key: "intentionally_public_buckets",
    label: "Intentionally public buckets",
    description: "Storage buckets approved to be public, entered as project_ref/bucket_name or bucket_name. Any public bucket not on this list fails.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_bucket_entry,
    name_hint: "project_ref/bucket_name or bucket_name",
    ignore_case: true,
};

pub const LEAVERS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: ORG_LEAVERS_REMOVED.id,
    parameters: &[LEAVER_GRACE_DAYS],
};

pub const STORAGE_BUCKETS_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: STORAGE_BUCKETS_NOT_PUBLIC.id,
    parameters: &[INTENTIONALLY_PUBLIC_BUCKETS],
};

/// Test settings definitions for the parameterized Supabase rules.
pub const PARAMETERS: [RuleParameters; 2] = [LEAVERS_PARAMETERS, STORAGE_BUCKETS_PARAMETERS];

pub const LEAVERS_JUDGE: Judge = Judge {
    rule_id: ORG_LEAVERS_REMOVED.id,
    rule_version: ORG_LEAVERS_REMOVED.version,
    judge: judge_leavers,
};

pub const STORAGE_BUCKETS_JUDGE: Judge = Judge {
    rule_id: STORAGE_BUCKETS_NOT_PUBLIC.id,
    rule_version: STORAGE_BUCKETS_NOT_PUBLIC.version,
    judge: judge_storage_buckets,
};

/// Offline replay judges for the parameterized Supabase rules.
pub const JUDGES: [Judge; 2] = [LEAVERS_JUDGE, STORAGE_BUCKETS_JUDGE];

/// Why a Supabase Management API read failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SupabaseSourceError)]
pub enum SourceError {
    /// HTTP 401: invalid, expired or revoked token (not a missing permission).
    Authentication,
    /// HTTP 403: token lacks the required read-only FGA permission or role.
    PermissionDenied,
    /// HTTP 402 or documented HTTP 400 plan, add-on, or High Availability refusal.
    PlanGated,
    /// HTTP 429: Management API rate limit exceeded.
    RateLimited,
    /// A later page of a paginated endpoint failed after earlier pages were read.
    PaginationGap,
    /// 5xx, network error, or timeout.
    Unavailable,
    /// Response body was malformed or lacked required fields.
    InvalidResponse,
    /// A Supabase response exceeded the deployment's configured response size limit.
    ResponseTooLarge,
}

pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::Authentication | SourceError::PermissionDenied => {
            CoverageReason::MissingPermission
        }
        SourceError::PlanGated => CoverageReason::OutOfLicence,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Unavailable | SourceError::InvalidResponse | SourceError::ResponseTooLarge => {
            CoverageReason::SourceUnavailable
        }
    }
}

/// Serializable check outcome matching the connector contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SupabaseOutcome)]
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

    pub fn contract(self) -> ContractOutcome {
        match self {
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
            Self::NotApplicable => ContractOutcome::NotApplicable,
        }
    }

    pub fn as_str(self) -> &'static str {
        self.contract().as_str()
    }
}

/// Normalized Supabase organization metadata from `GET /v1/organizations/{slug}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Organization {
    pub id: Option<String>,
    pub slug: String,
    pub name: Option<String>,
    pub plan: Option<String>,
}

/// One project scope on a v2 role assignment (`attributes.roles[].projects[]`).
/// Spec: https://api.supabase.com/api/v2-json (`v2-list-organization-members`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MemberRoleProject {
    pub ref_id: String,
    pub name: String,
}

/// One role assignment held by a Supabase organization member.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MemberRole {
    pub name: String,
    pub scope: Option<String>,
    pub projects: Vec<MemberRoleProject>,
}

/// Normalized Supabase organization member from v2 (primary) or v1 (fallback).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OrgMember {
    pub id: String,
    pub username: Option<String>,
    pub primary_email: Option<String>,
    pub mfa_enabled: Option<bool>,
    pub is_sso_user: Option<bool>,
    pub roles: Vec<MemberRole>,
}

/// Normalized Supabase project summary from `GET /v1/organizations/{slug}/projects`
/// (`v1-get-all-projects-for-organization`, https://api.supabase.com/api/v1-json).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Project {
    pub ref_id: String,
    pub name: Option<String>,
    pub region: Option<String>,
    pub status: Option<String>,
    pub is_branch: Option<bool>,
    pub inserted_at: Option<String>,
}

/// Normalized `GET /v1/projects/{ref}/network-restrictions` response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkRestrictions {
    pub entitlement: Option<String>,
    pub status: Option<String>,
    pub has_config: bool,
    pub db_allowed_cidrs: Vec<String>,
    pub db_allowed_cidrs_v6: Vec<String>,
}

/// Normalized `GET /v1/projects/{ref}/ssl-enforcement` response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SslEnforcement {
    pub database_enforced: Option<bool>,
    pub applied_successfully: Option<bool>,
}

/// One daily/logical backup entry from `GET /v1/projects/{ref}/database/backups`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupEntry {
    pub id: Option<i64>,
    pub is_physical_backup: Option<bool>,
    pub status: Option<String>,
    pub inserted_at: Option<String>,
}

/// Physical WAL-G backup timestamp boundaries for PITR.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PhysicalBackupData {
    pub earliest_physical_backup_date_unix: Option<i64>,
    pub latest_physical_backup_date_unix: Option<i64>,
}

/// Normalized `GET /v1/projects/{ref}/database/backups` response
/// (`v1-list-all-backups`, https://api.supabase.com/api/v1-json).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Backups {
    pub region: Option<String>,
    pub walg_enabled: Option<bool>,
    pub pitr_enabled: Option<bool>,
    pub physical_backup_data: Option<PhysicalBackupData>,
    pub backups: Vec<BackupEntry>,
}

/// One finding from `GET /v1/projects/{ref}/advisors/security`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdvisorLint {
    pub name: String,
    pub title: Option<String>,
    pub level: Option<String>,
    pub categories: Vec<String>,
    pub detail: Option<String>,
    pub entity: Option<String>,
    pub cache_key: Option<String>,
    pub remediation: Option<String>,
}

/// Normalized `GET /v1/projects/{ref}/advisors/security` response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecurityAdvisorReport {
    pub lints: Vec<AdvisorLint>,
}

/// Normalized bucket entry from `GET /v1/projects/{ref}/storage/buckets`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StorageBucket {
    pub id: String,
    pub name: String,
    pub public: Option<bool>,
}

/// Non-secret MFA flags decoded from `GET /v1/projects/{ref}/config/auth`
/// (`v1-get-auth-service-config`, https://api.supabase.com/api/v1-json).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hibp_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_min_length: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mailer_autoconfirm: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token_rotation_enabled: Option<bool>,
    pub mfa_totp_enroll_enabled: Option<bool>,
    pub mfa_totp_verify_enabled: Option<bool>,
    pub mfa_phone_enroll_enabled: Option<bool>,
    pub mfa_phone_verify_enabled: Option<bool>,
    pub mfa_web_authn_enroll_enabled: Option<bool>,
    pub mfa_web_authn_verify_enabled: Option<bool>,
    pub mfa_max_enrolled_factors: Option<i64>,
}

/// Per-project read-only readings collected for one active non-branch project.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectSnapshot {
    pub network_restrictions: Option<NetworkRestrictions>,
    pub network_restrictions_error: Option<SourceError>,
    pub ssl_enforcement: Option<SslEnforcement>,
    pub ssl_enforcement_error: Option<SourceError>,
    pub backups: Option<Backups>,
    pub backups_error: Option<SourceError>,
    pub security_advisors: Option<SecurityAdvisorReport>,
    pub security_advisors_error: Option<SourceError>,
    pub storage_buckets: Option<Vec<StorageBucket>>,
    pub storage_buckets_error: Option<SourceError>,
    pub auth_config: Option<AuthConfig>,
    pub auth_config_error: Option<SourceError>,
}

/// Serializable snapshot of the latest HR people roster read from `hr_rosters`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HrRosterSnapshot {
    pub provider: Provider,
    pub roster: Roster,
}

/// Everything one Supabase run read, plus the settings it judged parameterized rules with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Inputs {
    pub target: String,
    pub started_at: DateTime<Utc>,
    pub observed_at: DateTime<Utc>,
    pub missing_permissions: Vec<String>,
    pub organization: Option<Organization>,
    pub organization_error: Option<SourceError>,
    pub members: Vec<OrgMember>,
    pub members_error: Option<SourceError>,
    pub projects: Vec<Project>,
    pub projects_error: Option<SourceError>,
    pub project_snapshots: BTreeMap<String, ProjectSnapshot>,
    pub hr_roster: Option<HrRosterSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hr_roster_conflicts: Vec<Provider>,
    pub leaver_settings: Vec<Setting>,
    pub storage_settings: Vec<Setting>,
}

/// Summary of one recorded check in a Supabase run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SupabaseCheckSummary)]
pub struct CheckSummary {
    pub rule_id: String,
    pub title: String,
    pub check_id: String,
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
}

/// Stored record of one Supabase run: every normalized input and check summary, replaying offline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub collector_version: String,
    pub rule_versions: BTreeMap<String, String>,
    pub inputs: Inputs,
    pub checks: Vec<CheckSummary>,
}

impl Receipt {
    /// Evaluates all 15 rules from `inputs` and builds the stored receipt alongside the 15
    /// contract check results.
    pub fn build(workspace: &str, inputs: Inputs) -> (Self, Vec<CheckResult>) {
        let results = evaluate_all(workspace, &inputs);
        let rule_versions = ALL
            .iter()
            .map(|item| (item.id.to_owned(), item.version.to_owned()))
            .collect();
        let checks = results
            .iter()
            .map(|result| {
                let check_id = portable::export(workspace, result)
                    .map(|bundle| bundle.check_id)
                    .unwrap_or_default();
                let coverage = &result.collection().coverage;
                CheckSummary {
                    rule_id: result.collection().rule.id.to_owned(),
                    title: result.collection().rule.title.to_owned(),
                    check_id,
                    outcome: Outcome::from_contract(result.outcome()),
                    coverage: coverage.state(),
                    coverage_reasons: coverage.reasons().to_vec(),
                }
            })
            .collect();
        (
            Self {
                collector_version: COLLECTOR_VERSION.to_owned(),
                rule_versions,
                inputs,
                checks,
            },
            results,
        )
    }

    /// Replays all 15 checks offline purely from the receipt's stored inputs. Returns `None` if
    /// the receipt names a collector or rule version this release does not recognize.
    pub fn replay(&self, workspace: &str) -> Option<Vec<CheckResult>> {
        // Receipts predating the four Auth checks contain exactly the original eleven rules.
        let count = self.rule_versions.len();
        if self.collector_version != COLLECTOR_VERSION
            || (count != 11 && count != ALL.len())
            || self.checks.len() != count
        {
            return None;
        }
        let mut rls_v1 = None;
        let mut critical_v1 = None;
        for item in &ALL[..count] {
            let recorded = self.rule_versions.get(item.id).map(String::as_str)?;
            if item.id == SECURITY_ADVISOR_RLS_PROTECTED.id {
                if recorded == SECURITY_ADVISOR_RLS_PROTECTED.version {
                    rls_v1 = Some(false);
                } else if recorded == SECURITY_ADVISOR_RLS_PROTECTED_V1.version {
                    rls_v1 = Some(true);
                } else {
                    return None;
                }
            } else if item.id == SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id {
                if recorded == SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.version {
                    critical_v1 = Some(false);
                } else if recorded == SECURITY_ADVISOR_NO_CRITICAL_FINDINGS_V1.version {
                    critical_v1 = Some(true);
                } else {
                    return None;
                }
            } else if item.id == AUTH_MFA_ENABLED.id && count == 11 {
                if recorded != AUTH_MFA_ENABLED_V1.version {
                    return None;
                }
            } else if recorded != item.version {
                return None;
            }
        }
        let mut results =
            evaluate_all_with_versions(workspace, &self.inputs, rls_v1?, critical_v1?, count == 11);
        results.truncate(count);
        // The optional resource list participates in the record digest. Older receipts
        // judged the same inputs but addressed the result without that list.
        for (result, recorded) in results.iter_mut().zip(&self.checks) {
            if !result.failing_resources().is_empty() {
                let original = result.clone().with_failing_resources(None);
                if portable::export(workspace, &original)
                    .is_ok_and(|bundle| bundle.check_id == recorded.check_id)
                {
                    *result = original;
                }
            }
        }
        Some(results)
    }
}

/// Evaluates all 15 Supabase rules from `inputs` in canonical order.
pub fn evaluate_all(workspace: &str, inputs: &Inputs) -> Vec<CheckResult> {
    evaluate_all_with_versions(workspace, inputs, false, false, false)
}

fn evaluate_all_with_versions(
    workspace: &str,
    inputs: &Inputs,
    rls_v1: bool,
    critical_v1: bool,
    legacy: bool,
) -> Vec<CheckResult> {
    let (rls_rule, rls_lints) = if rls_v1 {
        (
            SECURITY_ADVISOR_RLS_PROTECTED_V1,
            RLS_EXPOSURE_LINTS_V1.as_slice(),
        )
    } else {
        (
            SECURITY_ADVISOR_RLS_PROTECTED,
            RLS_EXPOSURE_LINTS.as_slice(),
        )
    };
    let rls_warn_lints: &[&str] = if rls_v1 {
        &[]
    } else {
        RLS_WARN_EXPOSURE_LINTS.as_slice()
    };
    let (critical_rule, plan_gated_lints) = if critical_v1 {
        (
            SECURITY_ADVISOR_NO_CRITICAL_FINDINGS_V1,
            FREE_PLAN_GATED_LINTS_V1.as_slice(),
        )
    } else {
        (
            SECURITY_ADVISOR_NO_CRITICAL_FINDINGS,
            FREE_PLAN_GATED_LINTS.as_slice(),
        )
    };
    vec![
        evaluate_org_admins_mfa(workspace, inputs),
        evaluate_org_members_mfa(workspace, inputs),
        evaluate_org_leavers_removed(workspace, inputs),
        evaluate_network_restrictions(workspace, inputs),
        evaluate_ssl_enforcement(workspace, inputs),
        evaluate_database_backups(workspace, inputs),
        evaluate_security_advisor_rls(workspace, inputs, rls_rule, rls_lints, rls_warn_lints),
        evaluate_security_advisor_critical(workspace, inputs, critical_rule, plan_gated_lints),
        evaluate_storage_buckets(workspace, inputs),
        evaluate_database_pitr(workspace, inputs),
        evaluate_auth_mfa(workspace, inputs, legacy),
        evaluate_auth_setting(workspace, inputs, AUTH_LEAKED_PASSWORDS, |auth| {
            auth.password_hibp_enabled.map(|on| {
                (
                    on,
                    "Leaked password protection is off (password_hibp_enabled is false)."
                        .to_owned(),
                )
            })
        }),
        evaluate_auth_setting(workspace, inputs, AUTH_PASSWORD_LENGTH, |auth| {
            auth.password_min_length.map(|length| {
                (
                    length >= MIN_PASSWORD_LENGTH,
                    format!(
                        "The minimum password length is {length} characters, below {MIN_PASSWORD_LENGTH}."
                    ),
                )
            })
        }),
        evaluate_auth_setting(workspace, inputs, AUTH_EMAIL_CONFIRMATION, |auth| {
            auth.mailer_autoconfirm.map(|auto| {
                (
                    !auto,
                    "New sign-ups are confirmed automatically (mailer_autoconfirm is true)."
                        .to_owned(),
                )
            })
        }),
        evaluate_auth_setting(workspace, inputs, AUTH_REFRESH_ROTATION, |auth| {
            auth.refresh_token_rotation_enabled.map(|on| {
                (
                    on,
                    "Refresh token rotation is off (refresh_token_rotation_enabled is false)."
                        .to_owned(),
                )
            })
        }),
    ]
}

/// Whether each FGA permission was accepted during the run, `None` when not exercised or stopped
/// before reaching the permission check.
pub fn granted(inputs: &Inputs) -> [(&'static str, Option<bool>); 9] {
    let top_level = |read: bool, error: Option<SourceError>| match error {
        None => Some(true),
        Some(SourceError::PermissionDenied) => Some(false),
        Some(SourceError::PlanGated) => Some(true),
        Some(_) => read.then_some(true),
    };
    let per_project = |select: fn(&ProjectSnapshot) -> (bool, Option<SourceError>)| {
        let mut saw_allowed = false;
        for snapshot in inputs.project_snapshots.values() {
            let (has_value, err) = select(snapshot);
            if err == Some(SourceError::PermissionDenied) {
                return Some(false);
            }
            if has_value || err == Some(SourceError::PlanGated) {
                saw_allowed = true;
            }
        }
        saw_allowed.then_some(true)
    };
    [
        (
            MEMBERS_READ,
            top_level(!inputs.members.is_empty(), inputs.members_error),
        ),
        (
            ORGANIZATION_ADMIN_READ,
            top_level(inputs.organization.is_some(), inputs.organization_error),
        ),
        (
            ORGANIZATION_PROJECTS_READ,
            top_level(!inputs.projects.is_empty(), inputs.projects_error),
        ),
        (
            NETWORK_RESTRICTIONS_READ,
            per_project(|s| {
                (
                    s.network_restrictions.is_some(),
                    s.network_restrictions_error,
                )
            }),
        ),
        (
            SSL_CONFIG_READ,
            per_project(|s| (s.ssl_enforcement.is_some(), s.ssl_enforcement_error)),
        ),
        (
            BACKUPS_READ,
            per_project(|s| (s.backups.is_some(), s.backups_error)),
        ),
        (
            ADVISORS_READ,
            per_project(|s| (s.security_advisors.is_some(), s.security_advisors_error)),
        ),
        (
            STORAGE_READ,
            per_project(|s| (s.storage_buckets.is_some(), s.storage_buckets_error)),
        ),
        (
            AUTH_CONFIG_READ,
            per_project(|s| (s.auth_config.is_some(), s.auth_config_error)),
        ),
    ]
}

fn target_of(inputs: &Inputs) -> Target {
    let name = inputs
        .organization
        .as_ref()
        .and_then(|org| org.name.as_deref())
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map_or_else(
            || format!("Supabase {}", inputs.target),
            |name| format!("Supabase {name} ({})", inputs.target),
        );
    Target {
        id: inputs.target.clone(),
        name,
    }
}

fn collection(rule: RuleIdentity, inputs: &Inputs, coverage: Coverage) -> Collection {
    Collection {
        rule,
        target: target_of(inputs),
        run: CollectionRun {
            requested_scope: vec![inputs.target.clone()],
            window_from: None,
            as_of: inputs.observed_at,
            collector_version: COLLECTOR_VERSION,
            started_at: inputs.started_at,
            finished_at: inputs.observed_at,
        },
        coverage,
    }
}

fn observation(
    inputs: &Inputs,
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
        observed_at: inputs.observed_at,
    }
}

fn error_detail(permission: &str, error: SourceError, resource: &str) -> String {
    match error {
        SourceError::Authentication => format!(
            "Could not read {resource}: Supabase refused the authentication token (HTTP 401)."
        ),
        SourceError::PermissionDenied => format!(
            "Could not read {resource}: token lacks the read-only permission {permission} (HTTP 403)."
        ),
        SourceError::PlanGated => format!(
            "Could not read {resource}: feature is not available on this workspace's Supabase plan or project tier."
        ),
        SourceError::RateLimited => format!(
            "Could not read {resource}: Supabase Management API rate limit exceeded (HTTP 429)."
        ),
        SourceError::PaginationGap => format!(
            "Could not read {resource} in full: a later page failed after earlier pages were read."
        ),
        SourceError::Unavailable => {
            format!("Could not read {resource}: Supabase Management API was unavailable.")
        }
        SourceError::InvalidResponse => format!(
            "Could not read {resource}: Supabase returned an unexpected or incomplete response."
        ),
        SourceError::ResponseTooLarge => format!(
            "Could not read {resource}: {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
    }
}

fn latest_members(members: &[OrgMember]) -> Vec<&OrgMember> {
    let mut by_id = BTreeMap::new();
    for member in members {
        by_id.insert(member.id.as_str(), member);
    }
    by_id.into_values().collect()
}

fn latest_projects(projects: &[Project]) -> Vec<&Project> {
    let mut by_ref = BTreeMap::new();
    for project in projects {
        by_ref.insert(project.ref_id.as_str(), project);
    }
    by_ref.into_values().collect()
}

fn partition_projects(projects: &[Project]) -> (Vec<&Project>, usize) {
    let mut main_projects = Vec::new();
    let mut skipped_branches = 0usize;
    for project in latest_projects(projects) {
        if project.is_branch == Some(true) {
            skipped_branches = skipped_branches.saturating_add(1);
        } else {
            main_projects.push(project);
        }
    }
    (main_projects, skipped_branches)
}

fn is_active_healthy(project: &Project) -> bool {
    project
        .status
        .as_deref()
        .map(str::trim)
        .is_some_and(|status| status.eq_ignore_ascii_case(ACTIVE_HEALTHY))
}

fn project_label(project: &Project) -> String {
    match project
        .name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
    {
        Some(name) => format!("{name} ({})", project.ref_id),
        None => project.ref_id.clone(),
    }
}

fn is_admin_member(member: &OrgMember) -> bool {
    member.roles.iter().any(|entry| {
        let name = entry.name.trim();
        name.eq_ignore_ascii_case("owner") || name.eq_ignore_ascii_case("administrator")
    })
}

fn member_display(member: &OrgMember) -> String {
    member
        .primary_email
        .as_deref()
        .or(member.username.as_deref())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(&member.id)
        .to_owned()
}

fn member_resource(member: &OrgMember) -> Option<FailingResource> {
    super::client::valid_path_segment(&member.id).then(|| {
        FailingResource::new(
            format!("member/{}", member.id),
            format!("Member {}", member.id),
        )
    })
}

fn mfa_failures(members: &[&OrgMember]) -> Option<Vec<FailingResource>> {
    members
        .iter()
        .filter(|m| m.mfa_enabled == Some(false))
        .map(|m| member_resource(m))
        .collect()
}

fn bounded_result(
    workspace: &str,
    build: impl Fn(usize) -> CheckResult,
    item_count: usize,
    resources: Option<Vec<FailingResource>>,
) -> CheckResult {
    // Fit the evidence first. Never truncate a failing list to make it fit.
    let result = portable::fit_check(workspace, item_count, build);
    if result.collection().coverage.state() != CoverageState::Complete {
        return result;
    }
    portable::without_unfit_resources(workspace, result.with_failing_resources(resources))
}

fn evaluate_org_admins_mfa(workspace: &str, inputs: &Inputs) -> CheckResult {
    let members = latest_members(&inputs.members);
    let mut coverage = Coverage::complete();
    let mut base_facts = Vec::new();
    if let Some(err) = inputs.members_error {
        coverage = coverage.and(!members.is_empty(), coverage_reason(err));
        base_facts.push(observation(
            inputs,
            "gap-members",
            "Evidence gap",
            error_detail(MEMBERS_READ, err, "organization members"),
            SOURCE,
        ));
    }
    let mut admins: Vec<&OrgMember> = members
        .iter()
        .copied()
        .filter(|m| is_admin_member(m))
        .collect();
    let missing_roles_count = members.iter().filter(|m| m.roles.is_empty()).count();
    admins.sort_by(|a, b| {
        let rank = |m: &OrgMember| match m.mfa_enabled {
            Some(false) => 0u8,
            None => 1u8,
            Some(true) => 2u8,
        };
        (rank(a), &a.id).cmp(&(rank(b), &b.id))
    });
    let failed_count = admins
        .iter()
        .filter(|m| m.mfa_enabled == Some(false))
        .count();
    let unknown_mfa_count = admins.iter().filter(|m| m.mfa_enabled.is_none()).count();
    let passed_count = admins
        .iter()
        .filter(|m| m.mfa_enabled == Some(true))
        .count();

    if inputs.members_error.is_none() && (members.is_empty() || admins.is_empty()) {
        coverage = coverage.and(false, CoverageReason::SourceUnavailable);
        base_facts.push(observation(
            inputs,
            "gap-no-admins",
            "Evidence gap",
            if members.is_empty() {
                "Supabase returned an empty organization member list, so administrator MFA cannot be verified."
            } else {
                "Supabase returned no Owner or Administrator members for the organization, so administrator MFA cannot be verified."
            },
            SOURCE,
        ));
    }
    if missing_roles_count > 0 {
        coverage = coverage.and(!admins.is_empty(), CoverageReason::SourceUnavailable);
        base_facts.push(observation(
            inputs,
            "gap-missing-roles",
            "Missing role data",
            format!(
                "{missing_roles_count} organization member(s) had no role names returned, so administrator scope is incomplete."
            ),
            SOURCE,
        ));
    }
    if unknown_mfa_count > 0 {
        coverage = coverage.and(
            passed_count > 0 || failed_count > 0,
            CoverageReason::SourceUnavailable,
        );
    }
    let evaluated = if failed_count > 0 {
        ContractOutcome::Failed
    } else if inputs.members_error.is_some()
        || members.is_empty()
        || admins.is_empty()
        || unknown_mfa_count > 0
        || missing_roles_count > 0
    {
        ContractOutcome::InsufficientEvidence
    } else {
        ContractOutcome::Passed
    };
    base_facts.push(observation(
        inputs,
        "summary",
        "Organization administrators",
        format!(
            "{passed_count} of {} Owner/Administrator members have MFA enabled; {failed_count} without MFA, {unknown_mfa_count} with unknown MFA state.",
            admins.len()
        ),
        SOURCE,
    ));
    let description = format!(
        "MFA status of the {} Owner and Administrator accounts in Supabase organization {}.",
        admins.len(),
        inputs.target
    );
    bounded_result(
        workspace,
        |kept| {
            let mut facts = base_facts.clone();
            for member in &admins[..kept] {
                let roles_text: Vec<&str> = member.roles.iter().map(|r| r.name.as_str()).collect();
                let state = match member.mfa_enabled {
                    Some(true) => "MFA enabled.",
                    Some(false) => "MFA not enabled.",
                    None => "MFA state not returned.",
                };
                let sso_note = match member.is_sso_user {
                    Some(true) => " SSO user (Supabase MFA still required).",
                    Some(false) | None => "",
                };
                facts.push(observation(
                    inputs,
                    format!("member-{}", member.id),
                    format!("Admin {}", member_display(member)),
                    format!("Roles: {}. {state}{sso_note}", roles_text.join(", ")),
                    format!("{SOURCE}, member {}", member.id),
                ));
            }
            if kept < admins.len() {
                facts.push(observation(
                    inputs,
                    "not-listed",
                    "Not listed",
                    format!(
                        "{} additional administrators are counted in the summary and omitted to keep the export bounded.",
                        admins.len() - kept
                    ),
                    SOURCE,
                ));
            }
            CheckResult::new(
                collection(ORG_ADMINS_MFA, inputs, coverage.clone()),
                evaluated,
                facts,
                description.clone(),
            )
        },
        admins.len(),
        mfa_failures(&admins),
    )
}

fn evaluate_org_members_mfa(workspace: &str, inputs: &Inputs) -> CheckResult {
    let mut members = latest_members(&inputs.members);
    let mut coverage = Coverage::complete();
    let mut base_facts = Vec::new();
    if let Some(err) = inputs.members_error {
        coverage = coverage.and(!members.is_empty(), coverage_reason(err));
        base_facts.push(observation(
            inputs,
            "gap-members",
            "Evidence gap",
            error_detail(MEMBERS_READ, err, "organization members"),
            SOURCE,
        ));
    }
    if inputs.members_error.is_none() && members.is_empty() {
        coverage = coverage.and(false, CoverageReason::SourceUnavailable);
        base_facts.push(observation(
            inputs,
            "gap-empty-members",
            "Evidence gap",
            "Supabase returned an empty organization member list, so member MFA cannot be verified.",
            SOURCE,
        ));
    }
    members.sort_by(|a, b| {
        let rank = |m: &OrgMember| match m.mfa_enabled {
            Some(false) => 0u8,
            None => 1u8,
            Some(true) => 2u8,
        };
        (rank(a), &a.id).cmp(&(rank(b), &b.id))
    });
    let failed_count = members
        .iter()
        .filter(|m| m.mfa_enabled == Some(false))
        .count();
    let unknown_count = members.iter().filter(|m| m.mfa_enabled.is_none()).count();
    let passed_count = members
        .iter()
        .filter(|m| m.mfa_enabled == Some(true))
        .count();
    let sso_count = members
        .iter()
        .filter(|m| m.is_sso_user == Some(true))
        .count();
    if unknown_count > 0 {
        coverage = coverage.and(
            passed_count > 0 || failed_count > 0,
            CoverageReason::SourceUnavailable,
        );
    }
    let evaluated = if failed_count > 0 {
        ContractOutcome::Failed
    } else if inputs.members_error.is_some() || members.is_empty() || unknown_count > 0 {
        ContractOutcome::InsufficientEvidence
    } else {
        ContractOutcome::Passed
    };
    base_facts.push(observation(
        inputs,
        "summary",
        "Organization members",
        format!(
            "{passed_count} of {} organization members have MFA enabled; {failed_count} without MFA, {unknown_count} unknown, {sso_count} SSO accounts.",
            members.len()
        ),
        SOURCE,
    ));
    let notable: Vec<&OrgMember> = members
        .iter()
        .copied()
        .filter(|m| m.mfa_enabled != Some(true))
        .collect();
    let description = format!(
        "MFA status of all {} organization members in Supabase organization {}.",
        members.len(),
        inputs.target
    );
    bounded_result(
        workspace,
        |kept| {
            let mut facts = base_facts.clone();
            for member in &notable[..kept] {
                let state = match member.mfa_enabled {
                    Some(false) => "MFA not enabled.",
                    None => "MFA state not returned.",
                    Some(true) => "MFA enabled.",
                };
                let sso_note = match member.is_sso_user {
                    Some(true) => " SSO user (Supabase MFA still required).",
                    Some(false) | None => "",
                };
                facts.push(observation(
                    inputs,
                    format!("member-{}", member.id),
                    format!("Member {}", member_display(member)),
                    format!("{state}{sso_note}"),
                    format!("{SOURCE}, member {}", member.id),
                ));
            }
            if kept < notable.len() {
                facts.push(observation(
                    inputs,
                    "not-listed",
                    "Not listed",
                    format!(
                        "{} additional non-compliant or unknown members are counted in the summary.",
                        notable.len() - kept
                    ),
                    SOURCE,
                ));
            }
            CheckResult::new(
                collection(ORG_MEMBERS_MFA, inputs, coverage.clone()),
                evaluated,
                facts,
                description.clone(),
            )
        },
        notable.len(),
        mfa_failures(&notable),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaverStanding {
    Removed,
    ActiveAfterGrace,
    NotDue,
    GraceNotSet,
    NoEndDate,
    NoWorkEmail,
    Ambiguous,
    /// No email-bearing Supabase member matched, but one or more Supabase members lacked a primary
    /// email so removal could not be confirmed.
    MissingMemberEmail,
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

fn normalized_email(value: &str) -> String {
    value.trim().to_ascii_lowercase()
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
struct LeaverInputs {
    passed: usize,
    undecided: usize,
    still_active: BTreeMap<NaiveDate, usize>,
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
        let passed = (self.passed > 0).then_some(LeaverStanding::Removed);
        let undecided = (self.undecided > 0).then_some(LeaverStanding::NoEndDate);
        leaver_verdict(
            passed.into_iter().chain(undecided).chain(
                self.still_active
                    .keys()
                    .map(|&end| still_member_standing(Some(end), grace, today)),
            ),
        )
    }
}

fn effective_settings(recorded: &[Setting], spec: &RuleParameters) -> Settings {
    let candidate = Settings::new(recorded.to_vec());
    if candidate.conforms(spec.parameters) {
        candidate
    } else {
        Settings::defaults(spec.parameters)
    }
}

fn judge_leavers(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(LEAVERS_PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<LeaverInputs>(judged.judged.clone())
        .ok()
        .filter(LeaverInputs::consistent)?;
    let grace = judged.settings.days(LEAVER_GRACE_DAYS.key).map(u32::from);
    Some(inputs.outcome(grace, judged.finished_at.date_naive()))
}

fn leaver_not_judged(
    inputs: &Inputs,
    coverage: Coverage,
    gap: Observation,
    roster_obs: Option<Observation>,
    settings: Settings,
    description: String,
) -> CheckResult {
    let mut facts = vec![gap];
    facts.extend(roster_obs);
    CheckResult::new(
        collection(ORG_LEAVERS_REMOVED, inputs, coverage),
        ContractOutcome::InsufficientEvidence,
        facts,
        description,
    )
    .with_judged(serde_json::to_value(LeaverInputs::default()).unwrap_or_default())
    .with_settings(settings)
}

fn roster_observation(inputs: &Inputs, recorded: &HrRosterSnapshot) -> Observation {
    let source = recorded.roster.source_label(recorded.provider);
    let leavers = recorded
        .roster
        .people
        .iter()
        .filter(|person| person.status == HrStatus::Leaver)
        .count();
    let detail = if recorded.roster.complete {
        if recorded.roster.conflicts.is_empty() {
            format!(
                "Read from {source} on {}: {} people, {leavers} recorded as having left.",
                recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
                recorded.roster.people.len(),
            )
        } else {
            let conflicts = recorded.roster.conflicts.len();
            format!(
                "Read from {source} on {}: {} people, {leavers} recorded as having left, and {conflicts} conflicting HR {}.",
                recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
                recorded.roster.people.len(),
                if conflicts == 1 { "record" } else { "records" },
            )
        }
    } else if recorded.roster.sources.len() >= 2 {
        let incomplete = crate::hr_roster::format_provider_names(
            &recorded.roster.incomplete_providers(recorded.provider),
        );
        format!(
            "Read from {source} on {}, not in full (incomplete: {incomplete}).",
            recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
        )
    } else {
        format!(
            "Read from {source} on {}, not in full.",
            recorded.roster.as_of.format("%-d %b %Y, %H:%M UTC"),
        )
    };
    observation(
        inputs,
        "roster",
        "People roster",
        detail,
        format!("{source} people roster"),
    )
}

fn evaluate_org_leavers_removed(workspace: &str, inputs: &Inputs) -> CheckResult {
    let settings = effective_settings(&inputs.leaver_settings, &LEAVERS_PARAMETERS);
    let roster_obs = inputs
        .hr_roster
        .as_ref()
        .map(|recorded| roster_observation(inputs, recorded));
    let not_judged_desc = format!(
        "Removed membership of departed personnel could not be judged for Supabase organization {}.",
        inputs.target
    );
    if let Some(err) = inputs.members_error {
        return leaver_not_judged(
            inputs,
            Coverage::interrupted(!inputs.members.is_empty(), coverage_reason(err)),
            observation(
                inputs,
                "gap-members",
                "Evidence gap",
                error_detail(MEMBERS_READ, err, "organization members"),
                SOURCE,
            ),
            roster_obs,
            settings,
            not_judged_desc,
        );
    }
    if !inputs.hr_roster_conflicts.is_empty() {
        let detail = crate::hr_roster::multiple_sources_detail(&inputs.hr_roster_conflicts);
        return leaver_not_judged(
            inputs,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            observation(
                inputs,
                "gap-roster",
                "Evidence gap",
                detail.clone(),
                "Open Compliance people roster",
            ),
            None,
            settings,
            format!(
                "Removed membership of departed personnel could not be judged for Supabase organization {}: {detail}",
                inputs.target
            ),
        );
    }
    let Some(recorded) = inputs.hr_roster.as_ref().filter(|r| r.roster.complete) else {
        let detail = match &inputs.hr_roster {
            None => "No HR connector has read a people roster for this workspace yet. Connect an HR system such as Rippling, run it, and run this check again."
                .to_owned(),
            Some(recorded) if !recorded.roster.sources.is_empty() => {
                crate::hr_roster::incomplete_roster_detail(&crate::hr_roster::Recorded {
                    provider: recorded.provider,
                    roster: recorded.roster.clone(),
                })
            }
            Some(recorded) => format!(
                "The latest people roster from {} was not read in full, so no leavers can be judged.",
                crate::hr_roster::source_name(recorded.provider),
            ),
        };
        return leaver_not_judged(
            inputs,
            Coverage::interrupted(
                false,
                crate::connector_contract::leavers::roster_gap_reason(inputs.hr_roster.is_some()),
            ),
            observation(
                inputs,
                "gap-roster",
                "Evidence gap",
                detail,
                "Open Compliance people roster",
            ),
            roster_obs,
            settings,
            not_judged_desc,
        );
    };
    let members = latest_members(&inputs.members);
    if members.is_empty() {
        return leaver_not_judged(
            inputs,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            observation(
                inputs,
                "gap-empty-members",
                "Evidence gap",
                format!(
                    "Supabase organization {} returned no members, so departed personnel cannot be matched.",
                    inputs.target
                ),
                SOURCE,
            ),
            roster_obs,
            settings,
            not_judged_desc,
        );
    }

    // Group Supabase members by normalized primary email. In https://api.supabase.com/api/v2-json
    // (`v2-list-organization-members`), `attributes.primary_email` is `nullable: true`, and in
    // https://api.supabase.com/api/v1-json (`v1-list-organization-members`), `email` is optional.
    // Track email-less members instead of dropping them so unmatched leavers settle to
    // `insufficient_evidence` (`source_unavailable`) rather than `passed`. Multiple Supabase
    // member records sharing one leaver's email (such as SSO + legacy non-SSO accounts) all
    // represent unremoved access for that leaver.
    let mut members_by_email: BTreeMap<String, Vec<&OrgMember>> = BTreeMap::new();
    let mut members_without_email: Vec<&OrgMember> = Vec::new();
    for member in &members {
        if let Some(email) = member
            .primary_email
            .as_deref()
            .map(normalized_email)
            .filter(|email| !email.is_empty())
        {
            members_by_email.entry(email).or_default().push(*member);
        } else {
            members_without_email.push(*member);
        }
    }
    let email_less_count = members_without_email.len();
    // Count how many distinct HR roster people share each work email: >1 is Ambiguous.
    let mut hr_email_counts: BTreeMap<String, usize> = BTreeMap::new();
    for person in &recorded.roster.people {
        if let Some(key) = person.key(MatchKey::WorkEmail) {
            *hr_email_counts.entry(key).or_default() += 1;
        }
    }

    let grace = settings.days(LEAVER_GRACE_DAYS.key).map(u32::from);
    let today = inputs.observed_at.date_naive();

    struct EvaluatedLeaver<'a> {
        person: &'a Person,
        matched: Vec<&'a OrgMember>,
        standing: LeaverStanding,
    }

    let mut leavers: Vec<EvaluatedLeaver<'_>> = recorded
        .roster
        .people
        .iter()
        .filter(|person| person.status == HrStatus::Leaver)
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
            let matched = members_by_email.get(&key).cloned().unwrap_or_default();
            let standing = if matched.is_empty() {
                if email_less_count == 0 {
                    LeaverStanding::Removed
                } else {
                    LeaverStanding::MissingMemberEmail
                }
            } else {
                still_member_standing(person.end_date, grace, today)
            };
            EvaluatedLeaver {
                person,
                matched,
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
    let mut judged = LeaverInputs {
        undecided: conflicts,
        ..LeaverInputs::default()
    };
    let mut removed_count = 0usize;
    let mut active_after_grace = 0usize;
    let mut not_due = 0usize;
    let mut waiting = 0usize;
    let mut undecided_count = 0usize;
    for leaver in &leavers {
        match leaver.standing {
            LeaverStanding::Removed => {
                removed_count = removed_count.saturating_add(1);
                judged.passed = judged.passed.saturating_add(1);
            }
            LeaverStanding::ActiveAfterGrace => {
                active_after_grace = active_after_grace.saturating_add(1);
                if let Some(end) = leaver.person.end_date {
                    *judged.still_active.entry(end).or_default() += 1;
                }
            }
            LeaverStanding::NotDue => {
                not_due = not_due.saturating_add(1);
                if let Some(end) = leaver.person.end_date {
                    *judged.still_active.entry(end).or_default() += 1;
                }
            }
            LeaverStanding::GraceNotSet => {
                waiting = waiting.saturating_add(1);
                undecided_count = undecided_count.saturating_add(1);
                if let Some(end) = leaver.person.end_date {
                    *judged.still_active.entry(end).or_default() += 1;
                }
            }
            LeaverStanding::NoWorkEmail
            | LeaverStanding::Ambiguous
            | LeaverStanding::NoEndDate
            | LeaverStanding::MissingMemberEmail => {
                undecided_count = undecided_count.saturating_add(1);
                judged.undecided = judged.undecided.saturating_add(1);
            }
        }
    }

    let total = leavers.len();
    let evaluated = judged.outcome(grace, today);
    let mut coverage = Coverage::complete();
    if waiting > 0 {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
    }
    if total > 0 && email_less_count > 0 {
        coverage = coverage.and(
            !members_by_email.is_empty(),
            CoverageReason::SourceUnavailable,
        );
    }
    let source = recorded.roster.source_label(recorded.provider);
    let summary_detail = if conflicts == 0 {
        format!(
            "{} of {total} people who left were judged. Removed: {removed_count}. Still member after grace days: {active_after_grace}. Not due yet: {not_due}. Undecided: {undecided_count}.",
            removed_count.saturating_add(active_after_grace)
        )
    } else {
        format!(
            "{} of {total} people who left were judged. Removed: {removed_count}. Still member after grace days: {active_after_grace}. Not due yet: {not_due}. Undecided: {undecided_count}. Conflicting HR records: {conflicts}.",
            removed_count.saturating_add(active_after_grace)
        )
    };
    let mut base_facts = vec![
        roster_observation(inputs, recorded),
        observation(
            inputs,
            "summary",
            "People who left",
            summary_detail,
            format!("{SOURCE} and the {source} people roster"),
        ),
    ];
    if email_less_count > 0 {
        let listed_ids: Vec<&str> = members_without_email
            .iter()
            .take(5)
            .map(|m| m.id.as_str())
            .collect();
        let more = email_less_count.saturating_sub(listed_ids.len());
        let suffix = if more > 0 {
            format!(" (+{more} more)")
        } else {
            String::new()
        };
        base_facts.push(observation(
            inputs,
            "gap-members-missing-email",
            "Evidence gap",
            format!(
                "{email_less_count} Supabase organization member(s) lacked a primary email ({}{suffix}), so unmatched departed personnel cannot be confirmed removed.",
                listed_ids.join(", "),
            ),
            SOURCE,
        ));
    }
    if waiting > 0 {
        base_facts.push(observation(
            inputs,
            "gap-grace-days",
            "Evidence gap",
            format!(
                "{} is not set, so {waiting} departed {} still holding Supabase membership after their end date cannot be judged.",
                LEAVER_GRACE_DAYS.label,
                if waiting == 1 { "person" } else { "people" }
            ),
            "Open Compliance test settings",
        ));
    }
    if total == 0 && conflicts == 0 {
        base_facts.push(observation(
            inputs,
            "summary-nobody-left",
            "Nothing to check",
            format!("The {source} roster records nobody who has left."),
            format!("{source} people roster"),
        ));
    }
    let conflict_facts =
        crate::hr_roster::conflict_observations(&recorded.roster.conflicts, inputs.observed_at);
    let failing_count = leavers
        .iter()
        .take_while(|leaver| leaver.standing.order() == 0)
        .count();
    let listable_total = total.saturating_add(conflict_facts.len());
    let judged_value = serde_json::to_value(&judged).unwrap_or_default();
    let description = format!(
        "Supabase organization membership of the {total} people who left, from the {source} roster, in Supabase organization {}.",
        inputs.target
    );
    bounded_result(
        workspace,
        |kept| {
            let kept_failing = kept.min(failing_count);
            let kept_conflicts = kept.saturating_sub(kept_failing).min(conflict_facts.len());
            let kept_rest = kept
                .saturating_sub(kept_failing)
                .saturating_sub(kept_conflicts);
            let kept_leavers = kept_failing.saturating_add(kept_rest).min(total);

            let mut facts = base_facts.clone();
            facts.extend(conflict_facts[..kept_conflicts].iter().cloned());
            if kept_conflicts < conflict_facts.len() {
                facts.push(crate::connector_contract::leavers::unlisted_conflicts_fact(
                    conflict_facts.len() - kept_conflicts,
                    inputs.observed_at,
                ));
            }
            for leaver in &leavers[..kept_leavers] {
                let person = leaver.person;
                let person_source = person.source_label(recorded.provider);
                let email = person.work_email.as_deref().unwrap_or("no work email");
                let ids: Vec<&str> = leaver.matched.iter().map(|m| m.id.as_str()).collect();
                let accounts_desc = if ids.len() > 1 {
                    format!(
                        "{} Supabase accounts ({}) still match this email",
                        ids.len(),
                        ids.join(", ")
                    )
                } else if let [single] = ids.as_slice() {
                    format!("Supabase account {single} still matches this email")
                } else {
                    "No Supabase account matches this email".to_owned()
                };
                let (label, detail) = match leaver.standing {
                    LeaverStanding::ActiveAfterGrace => (
                        "Still a Supabase member",
                        format!(
                            "{email} left on {}. {accounts_desc} past the {} grace days.",
                            person
                                .end_date
                                .map_or_else(|| "unknown date".to_owned(), |d| d.to_string()),
                            grace.unwrap_or_default()
                        ),
                    ),
                    LeaverStanding::Removed => (
                        "Removed",
                        format!("{email} has no remaining Supabase organization membership."),
                    ),
                    LeaverStanding::NotDue => (
                        "Not due yet",
                        format!("{email}: {accounts_desc}; grace period has not elapsed."),
                    ),
                    LeaverStanding::GraceNotSet => (
                        "Undecided",
                        format!("{email}: {accounts_desc}, and Leaver grace days is not set."),
                    ),
                    LeaverStanding::NoEndDate => (
                        "Undecided",
                        format!("{email}: {accounts_desc}, and the HR roster has no end date."),
                    ),
                    LeaverStanding::NoWorkEmail => (
                        "Undecided",
                        if !recorded.roster.sources.is_empty() {
                            format!(
                                "HR person {} ({person_source}) has no work email, so Supabase membership cannot be matched.",
                                person.id
                            )
                        } else {
                            format!(
                                "HR person {} has no work email, so Supabase membership cannot be matched.",
                                person.id
                            )
                        },
                    ),
                    LeaverStanding::Ambiguous => (
                        "Undecided",
                        format!(
                            "{email} is shared by multiple people on the {source} roster, so membership cannot be attributed to one person."
                        ),
                    ),
                    LeaverStanding::MissingMemberEmail => (
                        "Undecided",
                        format!(
                            "{email} matched no email-bearing Supabase member, but {email_less_count} Supabase member(s) lacked a primary email so removal cannot be confirmed."
                        ),
                    ),
                };
                facts.push(observation(
                    inputs,
                    leaver_key(leaver.standing.order(), &person.id),
                    label,
                    detail,
                    if ids.is_empty() {
                        format!("{person_source} person {}", person.id)
                    } else {
                        format!(
                            "{person_source} person {}; {SOURCE}, members {}",
                            person.id,
                            ids.join(", ")
                        )
                    },
                ));
            }
            if kept_leavers < total {
                facts.push(observation(
                    inputs,
                    "not-listed",
                    "Not listed",
                    format!(
                        "{} additional people who left are counted in the summary.",
                        total - kept_leavers
                    ),
                    format!("{source} people roster"),
                ));
            }
            CheckResult::new(
                collection(ORG_LEAVERS_REMOVED, inputs, coverage.clone()),
                evaluated,
                facts,
                description.clone(),
            )
            .with_blocking_settings((waiting > 0).then_some(LEAVER_GRACE_DAYS.key))
            .with_judged(judged_value.clone())
            .with_settings(settings.clone())
        },
        listable_total,
        if conflicts == 0 && undecided_count == 0 {
            leavers
                .iter()
                .filter(|l| matches!(l.standing, LeaverStanding::ActiveAfterGrace))
                .flat_map(|l| &l.matched)
                .map(|m| member_resource(m))
                .collect()
        } else {
            None
        },
    )
}

enum ProjectVerdict {
    Passed(String),
    Failed(String),
    FailedEntities(String, Option<Vec<FailingResource>>),
    Insufficient(CoverageReason, String),
}

fn aggregate_project_rule(
    workspace: &str,
    rule: RuleIdentity,
    inputs: &Inputs,
    extra_base_facts: Vec<Observation>,
    description: String,
    evaluate_project: impl Fn(&Project, Option<&ProjectSnapshot>) -> ProjectVerdict,
) -> CheckResult {
    let (main_projects, skipped_branches) = partition_projects(&inputs.projects);
    let mut coverage = Coverage::complete();
    let mut base_facts = extra_base_facts;
    if let Some(err) = inputs.projects_error {
        coverage = coverage.and(!main_projects.is_empty(), coverage_reason(err));
        base_facts.push(observation(
            inputs,
            "gap-projects",
            "Evidence gap",
            error_detail(ORGANIZATION_PROJECTS_READ, err, "organization projects"),
            SOURCE,
        ));
    }
    if skipped_branches > 0 {
        base_facts.push(observation(
            inputs,
            "preview-branches",
            "Preview branches skipped",
            format!("Skipped {skipped_branches} preview branch project(s) with is_branch=true."),
            SOURCE,
        ));
    }

    let mut per_project: Vec<(&Project, ProjectVerdict)> = main_projects
        .iter()
        .map(|project| {
            let verdict = if !is_active_healthy(project) {
                ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    format!(
                        "Project status is {}, not ACTIVE_HEALTHY.",
                        project.status.as_deref().unwrap_or("unknown")
                    ),
                )
            } else {
                evaluate_project(project, inputs.project_snapshots.get(&project.ref_id))
            };
            (*project, verdict)
        })
        .collect();
    per_project.sort_by(|(a, va), (b, vb)| {
        let rank = |v: &ProjectVerdict| match v {
            ProjectVerdict::Failed(_) | ProjectVerdict::FailedEntities(..) => 0u8,
            ProjectVerdict::Insufficient(_, _) => 1u8,
            ProjectVerdict::Passed(_) => 2u8,
        };
        (rank(va), &a.ref_id).cmp(&(rank(vb), &b.ref_id))
    });

    let passed = per_project
        .iter()
        .filter(|(_, v)| matches!(v, ProjectVerdict::Passed(_)))
        .count();
    let failed = per_project
        .iter()
        .filter(|(_, v)| {
            matches!(
                v,
                ProjectVerdict::Failed(_) | ProjectVerdict::FailedEntities(..)
            )
        })
        .count();
    let insufficient = per_project
        .iter()
        .filter(|(_, v)| matches!(v, ProjectVerdict::Insufficient(_, _)))
        .count();
    let observed_any = passed > 0 || failed > 0;
    for (_, verdict) in &per_project {
        if let ProjectVerdict::Insufficient(reason, _) = verdict {
            coverage = coverage.and(observed_any, *reason);
        }
    }

    let evaluated = if failed > 0 {
        ContractOutcome::Failed
    } else if inputs.projects_error.is_some() || insufficient > 0 {
        ContractOutcome::InsufficientEvidence
    } else if main_projects.is_empty() {
        ContractOutcome::NotApplicable
    } else {
        ContractOutcome::Passed
    };

    base_facts.push(observation(
        inputs,
        "summary",
        "Projects evaluated",
        if main_projects.is_empty() && inputs.projects_error.is_none() {
            "No non-branch projects found in the Supabase organization.".to_owned()
        } else {
            format!(
                "{passed} of {} non-branch projects passed; {failed} failed, {insufficient} insufficient evidence.",
                main_projects.len()
            )
        },
        SOURCE,
    ));

    let resources = per_project
        .iter()
        .try_fold(Vec::new(), |mut list, (project, verdict)| {
            let reference = &project.ref_id;
            match verdict {
                ProjectVerdict::Failed(_) if super::client::valid_path_segment(reference) => {
                    list.push(FailingResource::new(
                        format!("project/{reference}"),
                        format!("Project {reference}"),
                    ));
                }
                ProjectVerdict::FailedEntities(_, entities) => {
                    list.extend_from_slice(entities.as_ref()?)
                }
                ProjectVerdict::Passed(_) => {}
                _ => return None,
            }
            Some(list)
        });
    bounded_result(
        workspace,
        |kept| {
            let mut facts = base_facts.clone();
            for (project, verdict) in &per_project[..kept] {
                let detail = match verdict {
                    ProjectVerdict::Passed(msg)
                    | ProjectVerdict::Failed(msg)
                    | ProjectVerdict::FailedEntities(msg, _)
                    | ProjectVerdict::Insufficient(_, msg) => msg.clone(),
                };
                facts.push(observation(
                    inputs,
                    format!("project-{}", project.ref_id),
                    format!("Project {}", project_label(project)),
                    detail,
                    format!("{SOURCE}, project {}", project.ref_id),
                ));
            }
            if kept < per_project.len() {
                facts.push(observation(
                    inputs,
                    "not-listed",
                    "Not listed",
                    format!(
                        "{} additional projects are counted in the summary.",
                        per_project.len() - kept
                    ),
                    SOURCE,
                ));
            }
            CheckResult::new(
                collection(rule, inputs, coverage.clone()),
                evaluated,
                facts,
                description.clone(),
            )
        },
        per_project.len(),
        resources,
    )
}

fn is_unrestricted_cidr(cidr: &str) -> bool {
    let trimmed = cidr.trim();
    trimmed == "0.0.0.0/0" || trimmed == "::/0" || trimmed.ends_with("/0")
}

fn evaluate_network_restrictions(workspace: &str, inputs: &Inputs) -> CheckResult {
    let description = format!(
        "Database network restrictions across non-branch projects in Supabase organization {}.",
        inputs.target
    );
    aggregate_project_rule(
        workspace,
        NETWORK_RESTRICTIONS_APPLIED,
        inputs,
        Vec::new(),
        description,
        |_project, snapshot| {
            let Some(snapshot) = snapshot else {
                return ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "Network restrictions were not read for this project.".to_owned(),
                );
            };
            if let Some(err) = snapshot.network_restrictions_error {
                return ProjectVerdict::Insufficient(
                    coverage_reason(err),
                    error_detail(NETWORK_RESTRICTIONS_READ, err, "network restrictions"),
                );
            }
            let Some(nr) = &snapshot.network_restrictions else {
                return ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "Network restrictions response was missing.".to_owned(),
                );
            };
            match nr.entitlement.as_deref().map(str::trim) {
                Some(entitlement) if entitlement.eq_ignore_ascii_case("disallowed") => {
                    return ProjectVerdict::Insufficient(
                        CoverageReason::OutOfLicence,
                        "Network restrictions entitlement is disallowed on this project's plan or tier."
                            .to_owned(),
                    );
                }
                Some(entitlement) if entitlement.eq_ignore_ascii_case("allowed") => {}
                other => {
                    return ProjectVerdict::Insufficient(
                        CoverageReason::SourceUnavailable,
                        format!(
                            "Unexpected network restrictions entitlement ({}).",
                            other.unwrap_or("missing")
                        ),
                    );
                }
            }
            let applied = nr
                .status
                .as_deref()
                .map(str::trim)
                .is_some_and(|status| status.eq_ignore_ascii_case("applied"));
            if !applied {
                return ProjectVerdict::Failed(format!(
                    "Network restrictions are not applied (status: {}).",
                    nr.status
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("unset")
                ));
            }
            if !nr.has_config {
                return ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "Network restrictions reported applied without a config object.".to_owned(),
                );
            }
            let open_cidrs: Vec<&str> = nr
                .db_allowed_cidrs
                .iter()
                .chain(&nr.db_allowed_cidrs_v6)
                .map(String::as_str)
                .filter(|cidr| is_unrestricted_cidr(cidr))
                .collect();
            if !open_cidrs.is_empty() {
                return ProjectVerdict::Failed(format!(
                    "Network restrictions allow unrestricted internet access ({}).",
                    open_cidrs.join(", ")
                ));
            }
            if nr.db_allowed_cidrs.is_empty() && nr.db_allowed_cidrs_v6.is_empty() {
                ProjectVerdict::Passed(
                    "Network restrictions applied in restrict-all-access mode (empty IPv4 and IPv6 CIDR lists)."
                        .to_owned(),
                )
            } else {
                ProjectVerdict::Passed(format!(
                    "Network restrictions applied with {} IPv4 and {} IPv6 restricted CIDR(s).",
                    nr.db_allowed_cidrs.len(),
                    nr.db_allowed_cidrs_v6.len()
                ))
            }
        },
    )
}

fn evaluate_ssl_enforcement(workspace: &str, inputs: &Inputs) -> CheckResult {
    let description = format!(
        "Postgres SSL/TLS enforcement across non-branch projects in Supabase organization {}.",
        inputs.target
    );
    aggregate_project_rule(
        workspace,
        SSL_ENFORCEMENT_ENABLED,
        inputs,
        Vec::new(),
        description,
        |_project, snapshot| {
            let Some(snapshot) = snapshot else {
                return ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "SSL enforcement configuration was not read for this project.".to_owned(),
                );
            };
            if let Some(err) = snapshot.ssl_enforcement_error {
                return ProjectVerdict::Insufficient(
                    coverage_reason(err),
                    error_detail(SSL_CONFIG_READ, err, "SSL enforcement configuration"),
                );
            }
            let Some(ssl) = &snapshot.ssl_enforcement else {
                return ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "SSL enforcement response was missing.".to_owned(),
                );
            };
            match (ssl.database_enforced, ssl.applied_successfully) {
                (Some(true), Some(true)) => {
                    ProjectVerdict::Passed("SSL enforcement is enabled and applied.".to_owned())
                }
                (Some(false), _) => ProjectVerdict::Failed(
                    "SSL enforcement is disabled (currentConfig.database is false).".to_owned(),
                ),
                (Some(true), Some(false)) => ProjectVerdict::Failed(
                    "SSL enforcement has not applied successfully (appliedSuccessfully is false)."
                        .to_owned(),
                ),
                _ => ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "SSL enforcement response lacked required configuration fields.".to_owned(),
                ),
            }
        },
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlanTier {
    Free,
    Paid,
    Unknown,
}

fn plan_tier(inputs: &Inputs) -> PlanTier {
    let Some(plan) = inputs
        .organization
        .as_ref()
        .and_then(|org| org.plan.as_deref())
        .map(str::trim)
        .filter(|p| !p.is_empty())
    else {
        return PlanTier::Unknown;
    };
    if plan.eq_ignore_ascii_case("free") {
        PlanTier::Free
    } else if ["pro", "team", "enterprise", "platform"]
        .iter()
        .any(|known| plan.eq_ignore_ascii_case(known))
    {
        PlanTier::Paid
    } else {
        PlanTier::Unknown
    }
}

fn physical_backup_healthy(backups: &Backups) -> bool {
    if backups.walg_enabled != Some(true) {
        return false;
    }
    let Some(data) = &backups.physical_backup_data else {
        return false;
    };
    matches!(
        (
            data.earliest_physical_backup_date_unix,
            data.latest_physical_backup_date_unix
        ),
        (Some(earliest), Some(latest)) if earliest > 0 && latest >= earliest
    )
}

fn plan_gate_result(
    rule: RuleIdentity,
    inputs: &Inputs,
    feature_label: &str,
    description: String,
) -> Option<CheckResult> {
    if let Some(err) = inputs.organization_error {
        return Some(CheckResult::new(
            collection(
                rule,
                inputs,
                Coverage::interrupted(false, coverage_reason(err)),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![observation(
                inputs,
                "gap-org",
                "Evidence gap",
                error_detail(ORGANIZATION_ADMIN_READ, err, "organization plan"),
                SOURCE,
            )],
            description,
        ));
    }
    match plan_tier(inputs) {
        PlanTier::Free => Some(CheckResult::new(
            collection(
                rule,
                inputs,
                Coverage::interrupted(false, CoverageReason::OutOfLicence),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![observation(
                inputs,
                "organization-plan",
                "Out of licence",
                format!(
                    "Supabase organization {} is on the Free plan, which does not include {feature_label}.",
                    inputs.target
                ),
                SOURCE,
            )],
            description,
        )),
        PlanTier::Unknown => Some(CheckResult::new(
            collection(
                rule,
                inputs,
                Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            ),
            ContractOutcome::InsufficientEvidence,
            vec![observation(
                inputs,
                "organization-plan",
                "Evidence gap",
                format!(
                    "Supabase organization {} plan could not be determined, so {feature_label} eligibility cannot be verified.",
                    inputs.target
                ),
                SOURCE,
            )],
            description,
        )),
        PlanTier::Paid => None,
    }
}

fn evaluate_database_backups(workspace: &str, inputs: &Inputs) -> CheckResult {
    let description = format!(
        "Automated database backups across non-branch projects in Supabase organization {}.",
        inputs.target
    );
    if let Some(gated) = plan_gate_result(
        DATABASE_BACKUPS_ENABLED,
        inputs,
        "automated database backups",
        description.clone(),
    ) {
        return gated;
    }
    let plan_name = inputs
        .organization
        .as_ref()
        .and_then(|o| o.plan.as_deref())
        .unwrap_or("paid");
    let plan_fact = observation(
        inputs,
        "organization-plan",
        "Organization plan",
        format!("Organization {} is on the {plan_name} plan.", inputs.target),
        SOURCE,
    );
    aggregate_project_rule(
        workspace,
        DATABASE_BACKUPS_ENABLED,
        inputs,
        vec![plan_fact],
        description,
        |_project, snapshot| {
            let Some(snapshot) = snapshot else {
                return ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "Database backups were not read for this project.".to_owned(),
                );
            };
            if let Some(err) = snapshot.backups_error {
                return ProjectVerdict::Insufficient(
                    coverage_reason(err),
                    error_detail(BACKUPS_READ, err, "database backups"),
                );
            }
            let Some(backups) = &snapshot.backups else {
                return ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "Database backups response was missing.".to_owned(),
                );
            };
            match backups.pitr_enabled {
                Some(true) => {
                    if physical_backup_healthy(backups) {
                        ProjectVerdict::Passed(
                            "PITR with WAL-G physical backups is active and healthy.".to_owned(),
                        )
                    } else {
                        ProjectVerdict::Failed(
                            "PITR is enabled, but WAL-G or physical backup timestamps are missing or unhealthy."
                                .to_owned(),
                        )
                    }
                }
                Some(false) => {
                    let mut non_pending: Vec<&BackupEntry> = backups
                        .backups
                        .iter()
                        .filter(|entry| {
                            !entry
                                .status
                                .as_deref()
                                .is_some_and(|s| s.trim().eq_ignore_ascii_case("PENDING"))
                        })
                        .collect();
                    fn backup_key(
                        entry: &BackupEntry,
                    ) -> (Option<DateTime<Utc>>, Option<&str>, Option<i64>) {
                        let parsed = entry
                            .inserted_at
                            .as_deref()
                            .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
                            .map(|ts| ts.with_timezone(&Utc));
                        (parsed, entry.inserted_at.as_deref(), entry.id)
                    }
                    non_pending.sort_by(|a, b| backup_key(a).cmp(&backup_key(b)));
                    let completed_count = non_pending
                        .iter()
                        .filter(|entry| {
                            entry
                                .status
                                .as_deref()
                                .is_some_and(|s| s.trim().eq_ignore_ascii_case("COMPLETED"))
                        })
                        .count();
                    let latest = non_pending.last().copied();
                    let latest_status = latest.and_then(|entry| entry.status.as_deref());
                    if completed_count == 0 {
                        ProjectVerdict::Failed(
                            "No COMPLETED automated database backup was found.".to_owned(),
                        )
                    } else if latest_status
                        .is_some_and(|status| status.trim().eq_ignore_ascii_case("COMPLETED"))
                    {
                        ProjectVerdict::Passed(format!(
                            "{completed_count} COMPLETED backup(s) recorded and the latest completed/failed backup is COMPLETED."
                        ))
                    } else {
                        ProjectVerdict::Failed(format!(
                            "Latest non-pending database backup has status {}.",
                            latest_status.unwrap_or("unknown")
                        ))
                    }
                }
                None => ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "Database backups response lacked pitr_enabled.".to_owned(),
                ),
            }
        },
    )
}

fn is_security_category(lint: &AdvisorLint) -> bool {
    lint.categories.is_empty()
        || lint
            .categories
            .iter()
            .any(|category| category.trim().eq_ignore_ascii_case("SECURITY"))
}

fn is_error_level(lint: &AdvisorLint) -> bool {
    lint.level
        .as_deref()
        .map(str::trim)
        .is_some_and(|level| level.eq_ignore_ascii_case("ERROR"))
}

fn is_warn_level(lint: &AdvisorLint) -> bool {
    lint.level
        .as_deref()
        .map(str::trim)
        .is_some_and(|level| level.eq_ignore_ascii_case("WARN"))
}

/// Supabase lints are `ERROR`, `WARN` or `INFO`. One without a level, or with a level this release
/// does not know, may be an open finding, so it is never dropped as harmless.
fn level_unstated(lint: &AdvisorLint) -> bool {
    let known = is_error_level(lint)
        || is_warn_level(lint)
        || lint
            .level
            .as_deref()
            .is_some_and(|level| level.trim().eq_ignore_ascii_case("INFO"));
    !known
}

fn level_unstated_verdict(names: &[&str]) -> ProjectVerdict {
    ProjectVerdict::Insufficient(
        CoverageReason::NotStated,
        format!(
            "Security Advisor returned {} finding(s) without a level it documents, so their severity could not be judged: {}.",
            names.len(),
            names.join(", ")
        ),
    )
}

fn matches_lint_name(lint: &AdvisorLint, allowed: &[&str]) -> bool {
    let name = lint.name.trim();
    allowed.iter().any(|n| name.eq_ignore_ascii_case(n))
}

fn advisor_unavailable(report: &SecurityAdvisorReport) -> Option<&str> {
    report.lints.iter().find_map(|lint| {
        let name = lint.name.trim();
        (name.eq_ignore_ascii_case("advisor_check_unavailable")
            || name.eq_ignore_ascii_case("project_not_active"))
        .then_some(name)
    })
}

// An unnamed finding must not expand a table exception to the entire project.
fn add_entity(resources: &mut Option<Vec<FailingResource>>, project: &Project, lint: &AdvisorLint) {
    let reference = &project.ref_id;
    let Some(entity) = lint
        .entity
        .as_deref()
        .filter(|s| !s.is_empty() && s.trim() == *s && !s.chars().any(char::is_control))
    else {
        *resources = None;
        return;
    };
    if !super::client::valid_path_segment(reference) {
        *resources = None;
    }
    if let Some(list) = resources {
        list.push(FailingResource::new(
            format!("entity/{reference}/{entity}"),
            format!("{reference}/{entity}"),
        ));
    }
}

fn evaluate_security_advisor_rls(
    workspace: &str,
    inputs: &Inputs,
    rule: RuleIdentity,
    rls_exposure_lints: &[&str],
    rls_warn_lints: &[&str],
) -> CheckResult {
    let description = format!(
        "Row Level Security and Data API exposure findings across non-branch projects in Supabase organization {}.",
        inputs.target
    );
    aggregate_project_rule(
        workspace,
        rule,
        inputs,
        Vec::new(),
        description,
        |project, snapshot| {
            let Some(snapshot) = snapshot else {
                return ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "Security Advisor findings were not read for this project.".to_owned(),
                );
            };
            if let Some(err) = snapshot.security_advisors_error {
                return ProjectVerdict::Insufficient(
                    coverage_reason(err),
                    error_detail(ADVISORS_READ, err, "Security Advisor"),
                );
            }
            let Some(report) = &snapshot.security_advisors else {
                return ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "Security Advisor response was missing.".to_owned(),
                );
            };
            if let Some(marker) = advisor_unavailable(report) {
                return ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    format!("Security Advisor reported {marker}."),
                );
            }
            let unstated: Vec<&str> = report
                .lints
                .iter()
                .filter(|lint| {
                    is_security_category(lint)
                        && level_unstated(lint)
                        && (matches_lint_name(lint, rls_exposure_lints)
                            || matches_lint_name(lint, rls_warn_lints))
                })
                .map(|lint| lint.name.trim())
                .collect();
            let mut resources = Some(Vec::new());
            let findings: Vec<String> = report
                .lints
                .iter()
                .filter(|lint| {
                    if !is_security_category(lint) {
                        return false;
                    }
                    (is_error_level(lint) && matches_lint_name(lint, rls_exposure_lints))
                        || (is_warn_level(lint) && matches_lint_name(lint, rls_warn_lints))
                })
                .map(|lint| {
                    add_entity(&mut resources, project, lint);
                    match lint.entity.as_deref() {
                        Some(entity) if !entity.trim().is_empty() => {
                            format!("{} ({})", lint.name.trim(), entity.trim())
                        }
                        _ => lint.name.trim().to_owned(),
                    }
                })
                .collect();
            if !unstated.is_empty() {
                // One finding of unknown severity makes the list of failing tables incomplete.
                resources = None;
            }
            if findings.is_empty() && !unstated.is_empty() {
                level_unstated_verdict(&unstated)
            } else if findings.is_empty() {
                let detail = if rls_warn_lints.is_empty() {
                    "Zero ERROR-level RLS or Data API exposure findings."
                } else {
                    "Zero ERROR-level RLS or Data API exposure findings and zero WARN-level rls_policy_always_true findings."
                };
                ProjectVerdict::Passed(detail.to_owned())
            } else if rls_warn_lints.is_empty() {
                ProjectVerdict::FailedEntities(
                    format!(
                        "{} ERROR-level RLS/Data API exposure finding(s): {}.",
                        findings.len(),
                        findings.join(", ")
                    ),
                    resources,
                )
            } else {
                ProjectVerdict::FailedEntities(
                    format!(
                        "{} RLS/Data API exposure finding(s): {}.",
                        findings.len(),
                        findings.join(", ")
                    ),
                    resources,
                )
            }
        },
    )
}

enum AdvisorLintDisposition {
    Active,
    OutOfLicence,
    Unverified(CoverageReason, String),
}

fn org_plan_unverified(inputs: &Inputs) -> (CoverageReason, String) {
    match inputs.organization_error {
        Some(err) => (
            coverage_reason(err),
            error_detail(ORGANIZATION_ADMIN_READ, err, "organization plan"),
        ),
        None => (
            CoverageReason::SourceUnavailable,
            "Organization plan could not be determined.".to_owned(),
        ),
    }
}

fn coverage_reason_priority(reason: CoverageReason) -> u8 {
    match reason {
        CoverageReason::MissingPermission => 0,
        CoverageReason::RateLimit => 1,
        CoverageReason::PaginationGap => 2,
        CoverageReason::SourceUnavailable
        | CoverageReason::CredentialRefused
        | CoverageReason::NotStated
        | CoverageReason::NotInUse
        | CoverageReason::TooEarly
        | CoverageReason::Contradictory => 3,
        CoverageReason::UnconfirmedRoster | CoverageReason::NoPeopleRoster => 4,
        CoverageReason::SettingNotSet | CoverageReason::OverlappingSettings => 5,
        CoverageReason::OutOfLicence => 6,
    }
}

/// Classifies an ERROR-level Security Advisor lint against verified organization plan tier and
/// per-project readings. Potentially plan- or add-on-gated lints never fail when eligibility could
/// not be verified (`PlanTier::Unknown` or operational endpoint errors).
///
/// Verified against https://api.supabase.com/api/v1-json (`v1-get-security-advisors`) and
/// https://supabase.com/pricing.md.
fn classify_advisor_lint(
    lint_name: &str,
    tier: PlanTier,
    inputs: &Inputs,
    snapshot: &ProjectSnapshot,
    plan_gated_lints: &[&str],
) -> AdvisorLintDisposition {
    let is_plan_gated_lint = plan_gated_lints
        .iter()
        .any(|name| lint_name.eq_ignore_ascii_case(name));
    if !is_plan_gated_lint {
        return AdvisorLintDisposition::Active;
    }
    if tier == PlanTier::Free {
        return AdvisorLintDisposition::OutOfLicence;
    }
    if lint_name.eq_ignore_ascii_case("pitr_not_enabled") {
        if snapshot.backups_error == Some(SourceError::PlanGated) {
            return AdvisorLintDisposition::OutOfLicence;
        }
        if let Some(err) = snapshot.backups_error {
            return AdvisorLintDisposition::Unverified(
                coverage_reason(err),
                error_detail(BACKUPS_READ, err, "database backups"),
            );
        }
        return match snapshot.backups.as_ref().and_then(|b| b.pitr_enabled) {
            Some(false) => AdvisorLintDisposition::OutOfLicence,
            Some(true) => {
                if tier == PlanTier::Unknown {
                    let (reason, detail) = org_plan_unverified(inputs);
                    AdvisorLintDisposition::Unverified(reason, detail)
                } else {
                    AdvisorLintDisposition::Active
                }
            }
            None => AdvisorLintDisposition::Unverified(
                CoverageReason::SourceUnavailable,
                "Database backups did not report pitr_enabled.".to_owned(),
            ),
        };
    }
    if lint_name.eq_ignore_ascii_case("network_restrictions_not_set") {
        if snapshot.network_restrictions_error == Some(SourceError::PlanGated) {
            return AdvisorLintDisposition::OutOfLicence;
        }
        if let Some(err) = snapshot.network_restrictions_error {
            return AdvisorLintDisposition::Unverified(
                coverage_reason(err),
                error_detail(NETWORK_RESTRICTIONS_READ, err, "network restrictions"),
            );
        }
        return match snapshot
            .network_restrictions
            .as_ref()
            .and_then(|nr| nr.entitlement.as_deref())
            .map(str::trim)
        {
            Some(entitlement) if entitlement.eq_ignore_ascii_case("disallowed") => {
                AdvisorLintDisposition::OutOfLicence
            }
            Some(entitlement) if entitlement.eq_ignore_ascii_case("allowed") => {
                if tier == PlanTier::Unknown {
                    let (reason, detail) = org_plan_unverified(inputs);
                    AdvisorLintDisposition::Unverified(reason, detail)
                } else {
                    AdvisorLintDisposition::Active
                }
            }
            _ => AdvisorLintDisposition::Unverified(
                CoverageReason::SourceUnavailable,
                "Network restrictions entitlement could not be determined.".to_owned(),
            ),
        };
    }
    if lint_name.eq_ignore_ascii_case("ssl_not_enforced") {
        if snapshot.ssl_enforcement_error == Some(SourceError::PlanGated) {
            return AdvisorLintDisposition::OutOfLicence;
        }
        if let Some(err) = snapshot.ssl_enforcement_error {
            return AdvisorLintDisposition::Unverified(
                coverage_reason(err),
                error_detail(SSL_CONFIG_READ, err, "SSL enforcement configuration"),
            );
        }
        if snapshot.ssl_enforcement.is_none() {
            return AdvisorLintDisposition::Unverified(
                CoverageReason::SourceUnavailable,
                "SSL enforcement configuration was not read for this project.".to_owned(),
            );
        }
        return if tier == PlanTier::Unknown {
            let (reason, detail) = org_plan_unverified(inputs);
            AdvisorLintDisposition::Unverified(reason, detail)
        } else {
            AdvisorLintDisposition::Active
        };
    }
    // Paid-plan-only lints (`auth_leaked_password_protection`, plus `no_backup_admin` under
    // historical `@1` replay):
    if tier == PlanTier::Unknown {
        let (reason, detail) = org_plan_unverified(inputs);
        AdvisorLintDisposition::Unverified(reason, detail)
    } else {
        AdvisorLintDisposition::Active
    }
}

fn evaluate_security_advisor_critical(
    workspace: &str,
    inputs: &Inputs,
    rule: RuleIdentity,
    plan_gated_lints: &[&str],
) -> CheckResult {
    let tier = plan_tier(inputs);
    let description = format!(
        "ERROR-level Security Advisor findings across non-branch projects in Supabase organization {}.",
        inputs.target
    );
    aggregate_project_rule(
        workspace,
        rule,
        inputs,
        Vec::new(),
        description,
        |project, snapshot| {
            let Some(snapshot) = snapshot else {
                return ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "Security Advisor findings were not read for this project.".to_owned(),
                );
            };
            if let Some(err) = snapshot.security_advisors_error {
                return ProjectVerdict::Insufficient(
                    coverage_reason(err),
                    error_detail(ADVISORS_READ, err, "Security Advisor"),
                );
            }
            let Some(report) = &snapshot.security_advisors else {
                return ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "Security Advisor response was missing.".to_owned(),
                );
            };
            if let Some(marker) = advisor_unavailable(report) {
                return ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    format!("Security Advisor reported {marker}."),
                );
            }
            let mut resources = Some(Vec::new());
            let mut active_findings = Vec::new();
            let mut unverified_findings: Vec<(String, CoverageReason, String)> = Vec::new();
            let mut gated_findings = Vec::new();
            let mut unstated: Vec<&str> = Vec::new();
            for lint in &report.lints {
                if is_security_category(lint) && level_unstated(lint) {
                    unstated.push(lint.name.trim());
                    continue;
                }
                if !is_error_level(lint) || !is_security_category(lint) {
                    continue;
                }
                let name = lint.name.trim();
                let label = match lint.entity.as_deref() {
                    Some(entity) if !entity.trim().is_empty() => {
                        format!("{name} ({})", entity.trim())
                    }
                    _ => name.to_owned(),
                };
                match classify_advisor_lint(name, tier, inputs, snapshot, plan_gated_lints) {
                    AdvisorLintDisposition::Active => {
                        add_entity(&mut resources, project, lint);
                        active_findings.push(label);
                    }
                    AdvisorLintDisposition::OutOfLicence => gated_findings.push(label),
                    AdvisorLintDisposition::Unverified(reason, detail) => {
                        unverified_findings.push((label, reason, detail));
                    }
                }
            }
            if !active_findings.is_empty() {
                ProjectVerdict::FailedEntities(
                    format!(
                        "{} unresolved ERROR-level security finding(s): {}.",
                        active_findings.len(),
                        active_findings.join(", ")
                    ),
                    if unverified_findings.is_empty() && unstated.is_empty() {
                        resources
                    } else {
                        None
                    },
                )
            } else if !unstated.is_empty() {
                level_unstated_verdict(&unstated)
            } else if !unverified_findings.is_empty() {
                let reason = unverified_findings
                    .iter()
                    .map(|(_, reason, _)| *reason)
                    .min_by_key(|reason| coverage_reason_priority(*reason))
                    .unwrap_or(CoverageReason::SourceUnavailable);
                let labels: Vec<&str> = unverified_findings
                    .iter()
                    .map(|(label, _, _)| label.as_str())
                    .collect();
                let details: Vec<&str> = unverified_findings
                    .iter()
                    .map(|(_, _, detail)| detail.as_str())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                ProjectVerdict::Insufficient(
                    reason,
                    format!(
                        "Could not verify plan/add-on eligibility for potentially plan-gated ERROR-level finding(s) ({}): {}",
                        labels.join(", "),
                        details.join(" ")
                    ),
                )
            } else if !gated_findings.is_empty() {
                ProjectVerdict::Insufficient(
                    CoverageReason::OutOfLicence,
                    format!(
                        "Only plan-gated ERROR-level finding(s) present ({}); unavailable on current plan/add-ons.",
                        gated_findings.join(", ")
                    ),
                )
            } else {
                ProjectVerdict::Passed("Zero unresolved ERROR-level security findings.".to_owned())
            }
        },
    )
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StorageBucketInputs {
    active_projects: usize,
    public_buckets: Vec<String>,
}

impl StorageBucketInputs {
    fn consistent(&self) -> bool {
        if !self.public_buckets.is_empty() && self.active_projects == 0 {
            return false;
        }
        let mut previous: Option<&str> = None;
        for entry in &self.public_buckets {
            if !entry.contains('/') || !valid_bucket_entry(entry) {
                return false;
            }
            if entry != &entry.to_ascii_lowercase() {
                return false;
            }
            if previous.is_some_and(|prev| prev >= entry.as_str()) {
                return false;
            }
            previous = Some(entry.as_str());
        }
        true
    }

    fn outcome(&self, settings: &Settings) -> ContractOutcome {
        if self.active_projects == 0 {
            return ContractOutcome::NotApplicable;
        }
        if self.public_buckets.is_empty() {
            return ContractOutcome::Passed;
        }
        let Some(approved) = settings.names(INTENTIONALLY_PUBLIC_BUCKETS.key) else {
            return ContractOutcome::InsufficientEvidence;
        };
        let all_approved = self
            .public_buckets
            .iter()
            .all(|bucket| bucket_is_approved(&approved, bucket));
        if all_approved {
            ContractOutcome::Passed
        } else {
            ContractOutcome::Failed
        }
    }
}

fn bucket_is_approved(approved: &[String], project_bucket: &str) -> bool {
    let bare = project_bucket.split_once('/').map(|(_, name)| name);
    approved.iter().any(|entry| {
        entry.eq_ignore_ascii_case(project_bucket)
            || bare.is_some_and(|name| entry.eq_ignore_ascii_case(name))
    })
}

fn judge_storage_buckets(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged
        .settings
        .conforms(STORAGE_BUCKETS_PARAMETERS.parameters)
    {
        return None;
    }
    let inputs = serde_json::from_value::<StorageBucketInputs>(judged.judged.clone())
        .ok()
        .filter(StorageBucketInputs::consistent)?;
    Some(inputs.outcome(&judged.settings))
}

fn evaluate_storage_buckets(workspace: &str, inputs: &Inputs) -> CheckResult {
    let settings = effective_settings(&inputs.storage_settings, &STORAGE_BUCKETS_PARAMETERS);
    let (main_projects, skipped_branches) = partition_projects(&inputs.projects);
    let mut coverage = Coverage::complete();
    let mut base_facts = Vec::new();
    if let Some(err) = inputs.projects_error {
        coverage = coverage.and(!main_projects.is_empty(), coverage_reason(err));
        base_facts.push(observation(
            inputs,
            "gap-projects",
            "Evidence gap",
            error_detail(ORGANIZATION_PROJECTS_READ, err, "organization projects"),
            SOURCE,
        ));
    }
    if skipped_branches > 0 {
        base_facts.push(observation(
            inputs,
            "preview-branches",
            "Preview branches skipped",
            format!("Skipped {skipped_branches} preview branch project(s) with is_branch=true."),
            SOURCE,
        ));
    }

    let mut active_projects = 0usize;
    let approved = settings.names(INTENTIONALLY_PUBLIC_BUCKETS.key);
    let mut resources = Some(Vec::new());
    let mut public_set: BTreeSet<String> = BTreeSet::new();
    let mut total_buckets = 0usize;
    let mut unread_projects: Vec<(String, CoverageReason, String)> = Vec::new();

    for project in &main_projects {
        if !is_active_healthy(project) {
            unread_projects.push((
                project.ref_id.clone(),
                CoverageReason::SourceUnavailable,
                format!(
                    "Project {} status is {}, not ACTIVE_HEALTHY.",
                    project_label(project),
                    project.status.as_deref().unwrap_or("unknown")
                ),
            ));
            continue;
        }
        let Some(snapshot) = inputs.project_snapshots.get(&project.ref_id) else {
            unread_projects.push((
                project.ref_id.clone(),
                CoverageReason::SourceUnavailable,
                format!(
                    "Storage buckets were not read for project {}.",
                    project_label(project)
                ),
            ));
            continue;
        };
        if let Some(err) = snapshot.storage_buckets_error {
            unread_projects.push((
                project.ref_id.clone(),
                coverage_reason(err),
                format!(
                    "Project {}: {}",
                    project_label(project),
                    error_detail(STORAGE_READ, err, "Storage buckets")
                ),
            ));
            continue;
        }
        let Some(buckets) = &snapshot.storage_buckets else {
            unread_projects.push((
                project.ref_id.clone(),
                CoverageReason::SourceUnavailable,
                format!(
                    "Storage buckets response was missing for project {}.",
                    project_label(project)
                ),
            ));
            continue;
        };
        let mut missing_flag = false;
        for bucket in buckets {
            total_buckets = total_buckets.saturating_add(1);
            match bucket.public {
                Some(true) => {
                    let key = format!(
                        "{}/{}",
                        project.ref_id.trim().to_ascii_lowercase(),
                        bucket.name.trim().to_ascii_lowercase()
                    );
                    if valid_bucket_entry(&key) {
                        if approved
                            .as_deref()
                            .is_some_and(|list| !bucket_is_approved(list, &key))
                        {
                            let reference = &project.ref_id;
                            let id = &bucket.id;
                            if !super::client::valid_path_segment(reference)
                                || !valid_bucket_entry(&format!("{reference}/{id}"))
                                || bucket.name.trim() != bucket.name
                                || id.trim() != id
                            {
                                resources = None;
                            } else if let Some(list) = &mut resources {
                                list.push(FailingResource::new(
                                    format!("bucket/{reference}/{id}"),
                                    format!("{reference}/{}", bucket.name),
                                ));
                            }
                        }
                        public_set.insert(key);
                    } else {
                        missing_flag = true;
                    }
                }
                Some(false) => {}
                None => {
                    missing_flag = true;
                }
            }
        }
        active_projects = active_projects.saturating_add(1);
        if missing_flag {
            unread_projects.push((
                project.ref_id.clone(),
                CoverageReason::SourceUnavailable,
                format!(
                    "Project {} had a bucket with a missing public flag or invalid name.",
                    project_label(project)
                ),
            ));
        }
    }

    let observed_any = active_projects > 0;
    for (_, reason, _) in &unread_projects {
        coverage = coverage.and(observed_any, *reason);
    }

    let judged_inputs = StorageBucketInputs {
        active_projects,
        public_buckets: public_set.into_iter().collect(),
    };
    let evaluated = judged_inputs.outcome(&settings);
    let unapproved_count = match &approved {
        Some(list) => judged_inputs
            .public_buckets
            .iter()
            .filter(|bucket| !bucket_is_approved(list, bucket))
            .count(),
        None => 0,
    };

    if !judged_inputs.public_buckets.is_empty() && approved.is_none() {
        let observed_any = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed_any, CoverageReason::SettingNotSet);
        base_facts.push(observation(
            inputs,
            "gap-public-buckets",
            "Setting not set",
            format!(
                "{} is not set, and {} public bucket(s) were found. Set approved buckets or confirm none on this test's Settings page.",
                INTENTIONALLY_PUBLIC_BUCKETS.label,
                judged_inputs.public_buckets.len()
            ),
            "Open Compliance test settings",
        ));
    }
    for (ref_id, _, detail) in &unread_projects {
        base_facts.push(observation(
            inputs,
            format!("gap-project-{ref_id}"),
            format!("Project {ref_id} not read"),
            detail.clone(),
            format!("{SOURCE}, project {ref_id}"),
        ));
    }
    base_facts.push(observation(
        inputs,
        "summary",
        "Storage buckets",
        format!(
            "Checked {total_buckets} bucket(s) across {active_projects} active project(s); {} public bucket(s), {unapproved_count} unapproved.",
            judged_inputs.public_buckets.len()
        ),
        SOURCE,
    ));

    let mut ordered_public: Vec<&String> = judged_inputs.public_buckets.iter().collect();
    ordered_public.sort_by_key(|bucket| {
        let is_unapproved = approved
            .as_deref()
            .is_some_and(|list| !bucket_is_approved(list, bucket));
        (u8::from(!is_unapproved), (*bucket).as_str())
    });

    let judged_value = serde_json::to_value(&judged_inputs).unwrap_or_default();
    let description = format!(
        "Public accessibility of Storage buckets across non-branch projects in Supabase organization {}.",
        inputs.target
    );
    bounded_result(
        workspace,
        |kept| {
            let mut facts = base_facts.clone();
            for (idx, bucket) in ordered_public[..kept].iter().enumerate() {
                let status = match &approved {
                    None => "Public bucket; awaiting Intentionally public buckets setting.",
                    Some(list) if bucket_is_approved(list, bucket) => {
                        "Public bucket approved in Intentionally public buckets."
                    }
                    Some(_) => "Public bucket not on Intentionally public buckets list.",
                };
                facts.push(observation(
                    inputs,
                    format!("bucket-{idx}-{bucket}"),
                    format!("Bucket {bucket}"),
                    status,
                    SOURCE,
                ));
            }
            if kept < ordered_public.len() {
                facts.push(observation(
                    inputs,
                    "not-listed",
                    "Not listed",
                    format!(
                        "{} additional public buckets are counted in the summary.",
                        ordered_public.len() - kept
                    ),
                    SOURCE,
                ));
            }
            CheckResult::new(
                collection(STORAGE_BUCKETS_NOT_PUBLIC, inputs, coverage.clone()),
                evaluated,
                facts,
                description.clone(),
            )
            .with_blocking_settings([INTENTIONALLY_PUBLIC_BUCKETS.key])
            .with_judged(judged_value.clone())
            .with_settings(settings.clone())
        },
        ordered_public.len(),
        resources,
    )
}

fn evaluate_database_pitr(workspace: &str, inputs: &Inputs) -> CheckResult {
    let description = format!(
        "Point-in-Time Recovery (PITR) across non-branch projects in Supabase organization {}.",
        inputs.target
    );
    if let Some(gated) = plan_gate_result(
        DATABASE_PITR_ENABLED,
        inputs,
        "Point-in-Time Recovery (PITR)",
        description.clone(),
    ) {
        return gated;
    }
    let plan_name = inputs
        .organization
        .as_ref()
        .and_then(|o| o.plan.as_deref())
        .unwrap_or("paid");
    let plan_fact = observation(
        inputs,
        "organization-plan",
        "Organization plan",
        format!("Organization {} is on the {plan_name} plan.", inputs.target),
        SOURCE,
    );
    aggregate_project_rule(
        workspace,
        DATABASE_PITR_ENABLED,
        inputs,
        vec![plan_fact],
        description,
        |_project, snapshot| {
            let Some(snapshot) = snapshot else {
                return ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "Database backups were not read for this project.".to_owned(),
                );
            };
            if let Some(err) = snapshot.backups_error {
                return ProjectVerdict::Insufficient(
                    coverage_reason(err),
                    error_detail(BACKUPS_READ, err, "database backups"),
                );
            }
            let Some(backups) = &snapshot.backups else {
                return ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "Database backups response was missing.".to_owned(),
                );
            };
            match backups.pitr_enabled {
                Some(true) => {
                    if physical_backup_healthy(backups) {
                        ProjectVerdict::Passed(
                            "PITR and WAL-G are enabled with valid physical backup timestamps."
                                .to_owned(),
                        )
                    } else {
                        ProjectVerdict::Failed(
                            "PITR is enabled but WAL-G is disabled or physical_backup_data lacks valid earliest/latest timestamps."
                                .to_owned(),
                        )
                    }
                }
                Some(false) => ProjectVerdict::Insufficient(
                    CoverageReason::OutOfLicence,
                    "Paid PITR add-on is not enabled on this project (pitr_enabled is false)."
                        .to_owned(),
                ),
                None => ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "Database backups response lacked pitr_enabled.".to_owned(),
                ),
            }
        },
    )
}

fn evaluate_auth_mfa(workspace: &str, inputs: &Inputs, legacy: bool) -> CheckResult {
    let description = format!(
        "Supabase Auth end-user MFA configuration across non-branch projects in Supabase organization {}.",
        inputs.target
    );
    aggregate_project_rule(
        workspace,
        if legacy {
            AUTH_MFA_ENABLED_V1
        } else {
            AUTH_MFA_ENABLED
        },
        inputs,
        Vec::new(),
        description,
        |_project, snapshot| {
            let Some(snapshot) = snapshot else {
                return ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "Auth configuration was not read for this project.".to_owned(),
                );
            };
            if let Some(err) = snapshot.auth_config_error {
                return ProjectVerdict::Insufficient(
                    coverage_reason(err),
                    error_detail(AUTH_CONFIG_READ, err, "project Auth configuration"),
                );
            }
            let Some(auth) = &snapshot.auth_config else {
                return ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "Auth configuration response was missing.".to_owned(),
                );
            };
            if let Some(max_factors) = auth.mfa_max_enrolled_factors
                && max_factors < 1
            {
                return ProjectVerdict::Failed(format!(
                    "mfa_max_enrolled_factors is {max_factors} (must be at least 1)."
                ));
            }
            // All `mfa_*` fields on `GET /v1/projects/{ref}/config/auth` are `nullable: true` in
            // https://api.supabase.com/api/v1-json (`v1-get-auth-service-config`). Paid Phone and
            // WebAuthn factors commonly report `false`, so fail only when every factor is
            // explicitly known to be disabled (`enroll` or `verify` is `Some(false)` for each),
            // never when another factor's flags are `null`/absent.
            let factor_enabled = |enroll: Option<bool>, verify: Option<bool>| {
                enroll == Some(true) && verify == Some(true)
            };
            let factor_disabled = |enroll: Option<bool>, verify: Option<bool>| {
                enroll == Some(false) || verify == Some(false)
            };
            let totp_enabled =
                factor_enabled(auth.mfa_totp_enroll_enabled, auth.mfa_totp_verify_enabled);
            let phone_enabled =
                factor_enabled(auth.mfa_phone_enroll_enabled, auth.mfa_phone_verify_enabled);
            let web_authn_enabled = factor_enabled(
                auth.mfa_web_authn_enroll_enabled,
                auth.mfa_web_authn_verify_enabled,
            );

            let mut enabled_factors = Vec::new();
            if totp_enabled {
                enabled_factors.push("TOTP");
            }
            if web_authn_enabled {
                enabled_factors.push("WebAuthn");
            }
            if phone_enabled {
                enabled_factors.push("Phone");
            }
            if !enabled_factors.is_empty() && !legacy && auth.mfa_max_enrolled_factors.is_none() {
                return ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "The MFA enrollment limit was missing or null.".to_owned(),
                );
            }
            if !enabled_factors.is_empty() {
                return ProjectVerdict::Passed(format!(
                    "Auth MFA enrollment and verification enabled for: {}.",
                    enabled_factors.join(", ")
                ));
            }
            let totp_disabled =
                factor_disabled(auth.mfa_totp_enroll_enabled, auth.mfa_totp_verify_enabled);
            let web_authn_disabled = factor_disabled(
                auth.mfa_web_authn_enroll_enabled,
                auth.mfa_web_authn_verify_enabled,
            );
            let phone_disabled =
                factor_disabled(auth.mfa_phone_enroll_enabled, auth.mfa_phone_verify_enabled);
            if totp_disabled && web_authn_disabled && phone_disabled {
                ProjectVerdict::Failed(
                    "Every Auth MFA factor (TOTP, WebAuthn, Phone) has enrollment or verification disabled."
                        .to_owned(),
                )
            } else {
                ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "Auth configuration response had null or missing MFA enrollment/verification flags so MFA status could not be determined."
                        .to_owned(),
                )
            }
        },
    )
}

fn evaluate_auth_setting(
    workspace: &str,
    inputs: &Inputs,
    rule: RuleIdentity,
    // Whether the setting meets the check, with what a failing project reports.
    enabled: impl Fn(&AuthConfig) -> Option<(bool, String)>,
) -> CheckResult {
    let description = format!("{} in Supabase organization {}.", rule.title, inputs.target);
    if rule.id == AUTH_LEAKED_PASSWORDS.id
        && let Some(gated) = plan_gate_result(
            rule,
            inputs,
            "leaked password protection",
            description.clone(),
        )
    {
        return gated;
    }
    aggregate_project_rule(
        workspace,
        rule,
        inputs,
        Vec::new(),
        description,
        |_, snapshot| {
            if let Some(err) = snapshot.and_then(|s| s.auth_config_error) {
                return ProjectVerdict::Insufficient(
                    coverage_reason(err),
                    error_detail(AUTH_CONFIG_READ, err, "project Auth configuration"),
                );
            }
            match snapshot
                .and_then(|s| s.auth_config.as_ref())
                .and_then(&enabled)
            {
                Some((true, _)) => ProjectVerdict::Passed(format!("{}.", rule.title)),
                Some((false, reported)) => ProjectVerdict::Failed(reported),
                None => ProjectVerdict::Insufficient(
                    CoverageReason::SourceUnavailable,
                    "The required Auth setting was missing or null.".to_owned(),
                ),
            }
        },
    )
}
