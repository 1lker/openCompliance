//! Catalog metadata for all 29 shipped Render compliance rules.

use super::{
    ADMIN_COUNT, ADMINS_MFA, ALL_MEMBERS_MFA, CUSTOM_DOMAIN_ONRENDER_SUBDOMAIN_DISABLED,
    CUSTOM_DOMAINS_VERIFIED, DISKS_SNAPSHOTS_RECENT, ENV_GROUPS_SCOPED_TO_ENVIRONMENTS,
    ENVIRONMENT_NETWORK_ISOLATION, KEY_VALUE_IP_ALLOWLIST_RESTRICTED,
    KEY_VALUE_PERSISTENCE_ENABLED, KEY_VALUE_SUPPORTED_ENGINE, LEAVERS_REMOVED,
    LOG_STREAM_CONFIGURED, MEMBERS_ALLOWED_DOMAINS, MEMBERS_LINKED_TO_PEOPLE, NO_INACTIVE_MEMBERS,
    ORG_AUDIT_LOGS_ACTIVE, POSTGRES_CREDENTIAL_ROTATION, POSTGRES_HIGH_AVAILABILITY,
    POSTGRES_IP_ALLOWLIST_RESTRICTED, POSTGRES_PITR_AVAILABLE, POSTGRES_STORAGE_AUTOSCALING,
    POSTGRES_SUPPORTED_VERSION, PRODUCTION_ENVIRONMENTS_PROTECTED, PUBLIC_SERVICES_APPROVED,
    SERVICES_DEPLOY_AFTER_CI_OR_MANUAL, STATIC_SITES_HSTS_HEADER,
    WEB_SERVICES_IP_ALLOWLIST_RESTRICTED, WORKSPACE_AUDIT_LOGS_ACTIVE,
};
use crate::connector_contract::catalog::{CatalogRule, RuleVersion};

pub(super) const CATALOG: &[CatalogRule] = &[
    CatalogRule {
        rule: ADMINS_MFA,
        resource_scope: "Active ADMIN members of a Render team workspace, or the single owner of a personal Hobby workspace.",
        how_to_fix: "Require every workspace administrator to enable two-factor authentication under Account Settings -> Account Security, and enable 'Enforce Two-Factor Authentication' under Workspace Settings -> Security (available on Pro, Scale, and Enterprise).",
        versions: &[RuleVersion {
            version: ADMINS_MFA.version,
            checks: "Lists the connected Render workspace and its members, checking mfaEnabled on every active ADMIN member (or owner.twoFactorAuthEnabled on a single-user Hobby workspace).",
            passes_when: "Every active ADMIN member in a team workspace (with at least one active ADMIN) has mfaEnabled true, or owner.twoFactorAuthEnabled is true on a single-user workspace.",
            fails_when: "Any active ADMIN member has mfaEnabled false, or owner.twoFactorAuthEnabled is false on a single-user workspace.",
            insufficient_when: "Workspace or member endpoints cannot be read, the team workspace member list is empty or contains no active ADMIN, or MFA status is absent.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: ALL_MEMBERS_MFA,
        resource_scope: "All active members of a Render team workspace, or the single owner of a personal Hobby workspace.",
        how_to_fix: "Enable 'Enforce Two-Factor Authentication' in Workspace Settings -> Security (Pro, Scale, or Enterprise) and require every active member to enrol in 2FA under Account Settings -> Account Security.",
        versions: &[RuleVersion {
            version: ALL_MEMBERS_MFA.version,
            checks: "Reads all members of the connected Render workspace and verifies mfaEnabled is true for every active member across all roles (or owner.twoFactorAuthEnabled on a single-user Hobby workspace).",
            passes_when: "At least one active member exists and every active member has mfaEnabled true, or owner.twoFactorAuthEnabled is true on a single-user workspace.",
            fails_when: "Any active member has mfaEnabled false, or owner.twoFactorAuthEnabled is false on a single-user workspace.",
            insufficient_when: "Workspace or member endpoints cannot be read, the team workspace has no active members, or MFA status is absent.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: LEAVERS_REMOVED,
        resource_scope: "People recorded as leavers in the workspace HR roster compared against Render team workspace members.",
        how_to_fix: "Remove departed team members from each Render workspace (Workspace Settings -> Team members -> Remove team member) or deprovision them automatically via SCIM 2.0 on Scale or Enterprise. When a member that is not inactive has no email address, find out who it is and have the address added to their Render account, or remove the member if they have left, and run the check again.",
        versions: &[
            RuleVersion {
                version: LEAVERS_REMOVED.version,
                checks: "Compares leavers from the workspace's latest shared HR people roster against Render workspace members case-insensitively by work email, checking that every due leaver is absent or inactive.",
                passes_when: "The Render member list and HR roster are complete, leaverGraceDays is set, at least one leaver was judged, and every due leaver is absent or inactive with no undecided leaver.",
                fails_when: "Any leaver matches an active Render workspace member whose end date plus leaverGraceDays is strictly before the day of the run.",
                insufficient_when: "The workspace is on the Hobby plan (including tea- Hobby workspaces) or is a personal single-user workspace (out of licence), the Render member list or HR roster is missing or incomplete, leaverGraceDays is unset, or any leaver is undecided (missing email/end date, ambiguous match, or no match while a member that is not inactive has no email address).",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: "render-leavers-removed@1",
                checks: "Compares leavers from the workspace's latest shared HR people roster against Render workspace members case-insensitively by work email, checking that every due leaver is absent or inactive.",
                passes_when: "The Render member list and HR roster are complete, leaverGraceDays is set, at least one leaver was judged, and every due leaver is absent or inactive with no undecided leaver.",
                fails_when: "Any leaver matches an active Render workspace member whose end date plus leaverGraceDays is strictly before the day of the run.",
                insufficient_when: "The workspace is a single-user Hobby workspace, the Render member list or HR roster is missing or incomplete, leaverGraceDays is unset, or any leaver is undecided (missing email/end date or ambiguous match).",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: WORKSPACE_AUDIT_LOGS_ACTIVE,
        resource_scope: "Workspace audit log stream for a Pro, Scale, or Enterprise Render workspace.",
        how_to_fix: "Upgrade the workspace to Pro, Scale, or Enterprise to enable workspace audit logs (retained >= 90 days), grant 'Audit logs > Read workspace audit logs: Read' on an ADMIN-created scoped API key, and set auditLogLookbackDays within 90 days.",
        versions: &[RuleVersion {
            version: WORKSPACE_AUDIT_LOGS_ACTIVE.version,
            checks: "Queries GET /v1/owners/{ownerId}/audit-logs across the operator's auditLogLookbackDays window (up to Render's 90-day guaranteed retention floor) to verify workspace audit logging is active.",
            passes_when: "Workspace audit logs return HTTP 200 with at least one event recorded inside auditLogLookbackDays.",
            fails_when: "Workspace audit logs return HTTP 200 (confirming Pro+ plan and valid permission) yet zero events exist inside auditLogLookbackDays.",
            insufficient_when: "The workspace is on the Hobby plan (out of licence), auditLogLookbackDays is unset or exceeds 90 days, the key lacks Audit logs: Read or ADMIN role (403), or the API cannot be read.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: ORG_AUDIT_LOGS_ACTIVE,
        resource_scope: "Organization audit log stream for a Scale or Enterprise Render organization.",
        how_to_fix: "On Scale or Enterprise organizations, have an Org Owner create a dedicated read-only Organization Audit log API key under Organization Settings -> Audit Logs -> Audit Log API Keys, configure OPEN_COMPLIANCE_RENDER_ORG_ID and OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE on the server, and set orgAuditLogLookbackDays within 90 days.",
        versions: &[RuleVersion {
            version: ORG_AUDIT_LOGS_ACTIVE.version,
            checks: "Queries GET /v1/organizations/{orgId}/audit-logs using the configured Organization Audit log API key across orgAuditLogLookbackDays to verify organization-level governance audit logging is active.",
            passes_when: "Organization audit logs return HTTP 200 with at least one event recorded inside orgAuditLogLookbackDays.",
            fails_when: "Organization audit logs return HTTP 200 (confirming Scale/Enterprise and valid key) yet zero events exist inside orgAuditLogLookbackDays.",
            insufficient_when: "The workspace is on Hobby or Pro (out of licence), orgId or the Organization Audit log API key is not configured, orgAuditLogLookbackDays is unset or exceeds 90 days, or the endpoint cannot be read.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: ADMIN_COUNT,
        resource_scope: "Active ADMIN members of a Render team workspace.",
        how_to_fix: "Review workspace ADMIN holders under Workspace Settings -> Team members and move users who do not require admin rights to Developer (Pro+) or Contributor/Viewer/Billing (Scale/Enterprise).",
        versions: &[
            RuleVersion {
                version: ADMIN_COUNT.version,
                checks: "Counts active members holding the ADMIN role in the Render workspace and compares against the operator's minAdmins and maxAdmins bounds.",
                passes_when: "At least one bound is configured and the active ADMIN count is within [minAdmins, maxAdmins].",
                fails_when: "The active ADMIN count is below minAdmins or above maxAdmins.",
                insufficient_when: "The workspace is on the Hobby plan (including tea- Hobby workspaces) or is a personal single-user workspace (out of licence), the member list cannot be read or is empty, or neither minAdmins nor maxAdmins is configured.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: "render-admin-count@1",
                checks: "Counts active members holding the ADMIN role in the Render workspace and compares against the operator's minAdmins and maxAdmins bounds.",
                passes_when: "At least one bound is configured and the active ADMIN count is within [minAdmins, maxAdmins].",
                fails_when: "The active ADMIN count is below minAdmins or above maxAdmins.",
                insufficient_when: "The workspace is a single-user Hobby workspace, the member list cannot be read or is empty, or neither minAdmins nor maxAdmins is configured.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: MEMBERS_LINKED_TO_PEOPLE,
        resource_scope: "All active members of a Render team workspace compared against the workspace HR roster.",
        how_to_fix: "Remove unrecognised or unauthorised workspace members under Workspace Settings -> Team members, or document approved external guests/contractors in approvedExternalEmails.",
        versions: &[
            RuleVersion {
                version: MEMBERS_LINKED_TO_PEOPLE.version,
                checks: "Matches every active Render workspace member case-insensitively by email against active people on the shared HR roster or approvedExternalEmails.",
                passes_when: "Every active Render workspace member matches an active person on the complete HR roster or appears in approvedExternalEmails.",
                fails_when: "At least one active Render workspace member matches no active person on the HR roster and is not in approvedExternalEmails.",
                insufficient_when: "The workspace is on the Hobby plan (including tea- Hobby workspaces) or is a personal single-user workspace (out of licence), the Render member list or HR roster is missing or incomplete, or no active Render members were returned.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: "render-members-linked-to-people@1",
                checks: "Matches every active Render workspace member case-insensitively by email against active people on the shared HR roster or approvedExternalEmails.",
                passes_when: "Every active Render workspace member matches an active person on the complete HR roster or appears in approvedExternalEmails.",
                fails_when: "At least one active Render workspace member matches no active person on the HR roster and is not in approvedExternalEmails.",
                insufficient_when: "The workspace is a single-user Hobby workspace, the Render member list or HR roster is missing or incomplete, or no active Render members were returned.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: MEMBERS_ALLOWED_DOMAINS,
        resource_scope: "All active members of a Render team workspace.",
        how_to_fix: "Remove members using personal or unapproved external email addresses, enforce SAML SSO on verified corporate domains (Scale/Enterprise) or Google Workspace login (Pro+), and list approved guests in approvedExternalEmails.",
        versions: &[
            RuleVersion {
                version: MEMBERS_ALLOWED_DOMAINS.version,
                checks: "Checks the email domain of every active Render workspace member against allowedMemberDomains, exempting addresses listed in approvedExternalEmails.",
                passes_when: "Every active member's email domain is in allowedMemberDomains or their full email is in approvedExternalEmails.",
                fails_when: "At least one active member uses an email domain outside allowedMemberDomains and is not in approvedExternalEmails.",
                insufficient_when: "The workspace is on the Hobby plan (including tea- Hobby workspaces) or is a personal single-user workspace (out of licence), the member list cannot be read or is empty, or allowedMemberDomains is unset or empty.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: "render-members-allowed-domains@1",
                checks: "Checks the email domain of every active Render workspace member against allowedMemberDomains, exempting addresses listed in approvedExternalEmails.",
                passes_when: "Every active member's email domain is in allowedMemberDomains or their full email is in approvedExternalEmails.",
                fails_when: "At least one active member uses an email domain outside allowedMemberDomains and is not in approvedExternalEmails.",
                insufficient_when: "The workspace is a single-user Hobby workspace, the member list cannot be read or is empty, or allowedMemberDomains is unset or empty.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: NO_INACTIVE_MEMBERS,
        resource_scope: "All members returned for a Render team workspace.",
        how_to_fix: "Review inactive members in Workspace Settings -> Team members and remove stale accounts or revoke unused invitations.",
        versions: &[
            RuleVersion {
                version: NO_INACTIVE_MEMBERS.version,
                checks: "Inspects status on every member returned by GET /v1/owners/{ownerId}/members and flags any member with status inactive.",
                passes_when: "Every returned workspace member has status active.",
                fails_when: "One or more workspace members have status inactive.",
                insufficient_when: "The workspace is on the Hobby plan (including tea- Hobby workspaces) or is a personal single-user workspace (out of licence), the member list cannot be read or is empty, or member status is absent.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: "render-no-inactive-members@1",
                checks: "Inspects status on every member returned by GET /v1/owners/{ownerId}/members and flags any member with status inactive.",
                passes_when: "Every returned workspace member has status active.",
                fails_when: "One or more workspace members have status inactive.",
                insufficient_when: "The workspace is a single-user Hobby workspace, the member list cannot be read or is empty, or member status is absent.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: POSTGRES_IP_ALLOWLIST_RESTRICTED,
        resource_scope: "Active Render Postgres primary instances and read replicas.",
        how_to_fix: "Remove 0.0.0.0/0 from each Postgres database's Info page under Networking (IP allow list) to disable external access ([]) or allow only specific trusted IPv4 CIDRs.",
        versions: &[RuleVersion {
            version: POSTGRES_IP_ALLOWLIST_RESTRICTED.version,
            checks: "Inspects ipAllowList on every active in-scope Render Postgres primary and read replica for unrestricted 0.0.0.0/0 entries, prefixes broader than minAllowedPrefixLength, or CIDRs outside approvedExternalCidrs.",
            passes_when: "Every active in-scope Postgres instance has an empty ipAllowList or only specific approved non-0.0.0.0/0 IPv4 CIDRs. Not applicable when no active Postgres instance is in scope (earlier releases recorded this as a pass).",
            fails_when: "Any active in-scope Postgres instance allows 0.0.0.0/0, a CIDR broader than minAllowedPrefixLength, or a CIDR outside approvedExternalCidrs.",
            insufficient_when: "GET /v1/postgres cannot be read in full or ipAllowList is missing on any returned database.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: KEY_VALUE_IP_ALLOWLIST_RESTRICTED,
        resource_scope: "Active Render Key Value instances.",
        how_to_fix: "Clear ipAllowList (to disable external access) or remove 0.0.0.0/0 and restrict entries to trusted IPv4 CIDRs under Networking on the Key Value Info page.",
        versions: &[RuleVersion {
            version: KEY_VALUE_IP_ALLOWLIST_RESTRICTED.version,
            checks: "Inspects ipAllowList on every active Render Key Value instance for unrestricted 0.0.0.0/0 entries, prefixes broader than minAllowedPrefixLength, or CIDRs outside approvedExternalCidrs.",
            passes_when: "Every active Key Value instance has an empty ipAllowList or only specific approved non-0.0.0.0/0 IPv4 CIDRs. Not applicable when the workspace has no active Key Value instance (earlier releases recorded this as a pass).",
            fails_when: "Any active Key Value instance allows 0.0.0.0/0, a CIDR broader than minAllowedPrefixLength, or a CIDR outside approvedExternalCidrs.",
            insufficient_when: "GET /v1/key-value cannot be read in full or ipAllowList is missing on any returned Key Value instance.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: POSTGRES_PITR_AVAILABLE,
        resource_scope: "Active primary Render Postgres databases.",
        how_to_fix: "Upgrade production Postgres databases off the Free compute plan to a paid plan so continuous PITR backups activate automatically; upgrade the workspace to Pro+ for 7-day PITR retention.",
        versions: &[RuleVersion {
            version: POSTGRES_PITR_AVAILABLE.version,
            checks: "Checks GET /v1/postgres/{postgresId}/recovery for every active paid primary Postgres instance to verify recoveryStatus is AVAILABLE (and optional minRecoveryWindowDays when workspace plan allows).",
            passes_when: "Every active paid primary Postgres instance reports recoveryStatus AVAILABLE with startsAt present (and satisfies minRecoveryWindowDays when configured). Not applicable when the workspace has no active primary Postgres instance (earlier releases recorded this as a pass).",
            fails_when: "Any active paid primary Postgres instance past initialBackupGraceHours reports NOT_AVAILABLE or BACKUP_NOT_READY, or falls short of minRecoveryWindowDays.",
            insufficient_when: "Any primary Postgres instance is on the Free compute plan (out of licence), a paid instance is still within initialBackupGraceHours, minRecoveryWindowDays > 3 is requested without a confirmed Pro+ workspace plan, or Postgres/recovery endpoints cannot be read.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: POSTGRES_SUPPORTED_VERSION,
        resource_scope: "Active Render Postgres primary instances and read replicas.",
        how_to_fix: "Upgrade end-of-life Render Postgres instances to an upstream-supported PostgreSQL major version (PostgreSQL 15 through 19 as of December 2026).",
        versions: &[RuleVersion {
            version: POSTGRES_SUPPORTED_VERSION.version,
            checks: "Checks the PostgreSQL major version of every active Render Postgres instance against minimumSupportedPostgresMajorVersion (defaults to PostgreSQL 15 per postgresql.org/support/versioning/).",
            passes_when: "Every active Render Postgres instance runs a major version >= minimumSupportedPostgresMajorVersion. Not applicable when the workspace has no active Postgres instance (earlier releases recorded this as a pass).",
            fails_when: "Any active Render Postgres instance runs an end-of-life major version below minimumSupportedPostgresMajorVersion.",
            insufficient_when: "GET /v1/postgres cannot be read in full or a database version is missing or unparseable.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: PRODUCTION_ENVIRONMENTS_PROTECTED,
        resource_scope: "Designated production Render project environments.",
        how_to_fix: "Place production services, datastores, and environment groups in a dedicated Render Project environment and set Permissions to Protected in the environment's settings.",
        versions: &[RuleVersion {
            version: PRODUCTION_ENVIRONMENTS_PROTECTED.version,
            checks: "Inspects protectedStatus on every project environment matching protectedEnvironmentIds or protectedEnvironmentNamePatterns.",
            passes_when: "At least one production environment is matched and every matched environment has protectedStatus protected.",
            fails_when: "Any designated production environment has protectedStatus unprotected.",
            insufficient_when: "Project environments cannot be read in full, no project environments exist, or neither protectedEnvironmentIds nor protectedEnvironmentNamePatterns matches any environment.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: LOG_STREAM_CONFIGURED,
        resource_scope: "Workspace default log stream and per-resource log stream overrides for active non-static resources.",
        how_to_fix: "Configure a workspace default log stream under Integrations -> Observability -> Log Streams and remove any drop overrides on production services and datastores.",
        versions: &[RuleVersion {
            version: LOG_STREAM_CONFIGURED.version,
            checks: "Checks GET /v1/logs/streams/owner/{ownerId} for a configured non-empty workspace log stream endpoint and GET /v1/logs/streams/resource for any in-scope resource override with setting drop.",
            passes_when: "A non-empty workspace default log stream endpoint is configured and no active in-scope non-static resource drops logs.",
            fails_when: "No workspace default log stream is configured (HTTP 404 or empty endpoint), or an active in-scope non-static resource has a drop override.",
            insufficient_when: "Workspace or log stream endpoints fail with 401, 403, 429, or 5xx (note: on Hobby workspaces where per-resource overrides are unavailable, a valid owner log stream passes).",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: ENVIRONMENT_NETWORK_ISOLATION,
        resource_scope: "In-scope Render project environments.",
        how_to_fix: "On a Pro, Scale, or Enterprise workspace, enable 'Block cross-environment connections' (networkIsolationEnabled: true) on each project environment.",
        versions: &[RuleVersion {
            version: ENVIRONMENT_NETWORK_ISOLATION.version,
            checks: "Inspects networkIsolationEnabled on all project environments (or isolatedEnvironmentIds when configured).",
            passes_when: "Every in-scope project environment has networkIsolationEnabled true.",
            fails_when: "Pro, Scale, or Enterprise entitlement is confirmed and at least one in-scope project environment has networkIsolationEnabled false.",
            insufficient_when: "The workspace is on Hobby or Pro+ entitlement cannot be confirmed (out of licence), no project environments exist, or GET /v1/environments cannot be read in full.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: PUBLIC_SERVICES_APPROVED,
        resource_scope: "Active Render web services and static sites.",
        how_to_fix: "Redeploy internal-only services as Private Services, Background Workers, or Cron Jobs, or add intentionally public services to approvedPublicServiceIds.",
        versions: &[RuleVersion {
            version: PUBLIC_SERVICES_APPROVED.version,
            checks: "Compares every active internet-facing Render service (type web_service or static_site) against the operator's approvedPublicServiceIds inventory.",
            passes_when: "approvedPublicServiceIds is configured and every active web_service or static_site appears in it. Not applicable when the workspace has no active service (earlier releases recorded this as a pass).",
            fails_when: "At least one active web_service or static_site is not listed in approvedPublicServiceIds.",
            insufficient_when: "GET /v1/services cannot be read in full or approvedPublicServiceIds is not configured.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: CUSTOM_DOMAINS_VERIFIED,
        resource_scope: "Custom domains attached to active Render web services and static sites.",
        how_to_fix: "Complete DNS configuration (and CAA records permitting letsencrypt.org and pki.goog if CAA is used) and verify the domain in Render, or remove stale unverified custom domains.",
        versions: &[RuleVersion {
            version: CUSTOM_DOMAINS_VERIFIED.version,
            checks: "Reads custom domains on every active web_service and static_site and checks that verificationStatus is verified.",
            passes_when: "Every custom domain attached to an active web service or static site has verificationStatus verified. Not applicable when no custom domain is attached (earlier releases recorded this as a pass).",
            fails_when: "Any custom domain on an active web service or static site is unverified (past verificationGraceHours if configured).",
            insufficient_when: "Services or custom domains cannot be read in full or verificationStatus is absent.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: POSTGRES_HIGH_AVAILABILITY,
        resource_scope: "Active primary Render Postgres databases in production scope.",
        how_to_fix: "Enable High Availability on the Postgres Plan page (requires >= 1 CPU compute plan and PostgreSQL >= 13; upgrade compute plan or PostgreSQL version first where needed).",
        versions: &[RuleVersion {
            version: POSTGRES_HIGH_AVAILABILITY.version,
            checks: "Checks highAvailabilityEnabled on every active primary Render Postgres instance in scope whose compute plan (>= 1 CPU or legacy pro/pro_plus) and PostgreSQL version (>= 13) support High Availability.",
            passes_when: "Every eligible active primary Postgres instance in scope has highAvailabilityEnabled true. Not applicable when the workspace has no active primary Postgres instance (earlier releases recorded this as a pass).",
            fails_when: "Any eligible active primary Postgres instance in scope has highAvailabilityEnabled false.",
            insufficient_when: "Any in-scope primary Postgres instance runs on a sub-1-CPU plan, Free plan, unconfirmed custom plan, or PostgreSQL < 13 (out of licence), GET /v1/postgres cannot be read in full, or no database is in the configured production environments.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: DISKS_SNAPSHOTS_RECENT,
        resource_scope: "Render persistent disks attached to active paid services.",
        how_to_fix: "Confirm the disk's parent service is healthy and running on a paid compute plan; if automatic daily snapshots have not been produced within 24 hours on an active disk, contact Render Support.",
        versions: &[RuleVersion {
            version: DISKS_SNAPSHOTS_RECENT.version,
            checks: "Lists persistent disks and each disk's snapshots (accepting HTTP 200 or 201), verifying every active disk older than maxSnapshotAgeHours (default 24h per Render docs) has a snapshot within that window.",
            passes_when: "Every persistent disk attached to an active service has a snapshot within maxSnapshotAgeHours. Not applicable when the workspace has no persistent disk (earlier releases recorded this as a pass).",
            fails_when: "Any active persistent disk older than maxSnapshotAgeHours has zero snapshots or its newest snapshot is older than maxSnapshotAgeHours.",
            insufficient_when: "Active disk-capable services are on the Free compute plan with no disks (out of licence), a newly created disk is younger than maxSnapshotAgeHours without its first snapshot yet, or disk/snapshot endpoints cannot be read.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: ENV_GROUPS_SCOPED_TO_ENVIRONMENTS,
        resource_scope: "Render environment groups (metadata only, no secret values).",
        how_to_fix: "Move workspace-global environment groups into their respective Project environments (Environment Group -> Manage -> Move group) or record approved non-sensitive global groups in approvedGlobalEnvGroupIds.",
        versions: &[RuleVersion {
            version: ENV_GROUPS_SCOPED_TO_ENVIRONMENTS.version,
            checks: "Reads environment group metadata via GET /v1/env-groups (no variable values or secret files) and verifies each group outside approvedGlobalEnvGroupIds sets environmentId.",
            passes_when: "At least one project environment exists and every environment group outside approvedGlobalEnvGroupIds has a non-empty environmentId. Not applicable when the workspace has no environment group (earlier releases recorded this as a pass).",
            fails_when: "Any environment group outside approvedGlobalEnvGroupIds has no environmentId (shared workspace-wide).",
            insufficient_when: "GET /v1/env-groups or GET /v1/environments cannot be read in full, or the workspace has zero project environments configured.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: KEY_VALUE_SUPPORTED_ENGINE,
        resource_scope: "Active Render Key Value instances.",
        how_to_fix: "Provision a new Render Key Value instance running Valkey 8, update application connection strings, and decommission any legacy Redis 6.2.14 instance.",
        versions: &[RuleVersion {
            version: KEY_VALUE_SUPPORTED_ENGINE.version,
            checks: "Checks the engine major version of every active Render Key Value instance against minimumKeyValueMajorVersion (defaults to 8 for Valkey 8 per Render docs).",
            passes_when: "Every active Key Value instance runs major version >= minimumKeyValueMajorVersion. Not applicable when the workspace has no active Key Value instance (earlier releases recorded this as a pass).",
            fails_when: "Any active Key Value instance runs legacy Redis 6 or a major version below minimumKeyValueMajorVersion.",
            insufficient_when: "GET /v1/key-value cannot be read in full or a Key Value version string is missing or unparseable.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: SERVICES_DEPLOY_AFTER_CI_OR_MANUAL,
        resource_scope: "Active Git-backed production Render services with a non-empty repo field (image-only and buildSourceId-only services without repo are out of scope).",
        how_to_fix: "In each production service's Settings -> Build & Deploy -> Auto-Deploy, select 'After CI Checks Pass' (checksPass) or 'Off' (off) for CD-gated deploys.",
        versions: &[RuleVersion {
            version: SERVICES_DEPLOY_AFTER_CI_OR_MANUAL.version,
            checks: "Inspects autoDeployTrigger (or deprecated autoDeploy) on every active Git-backed production service with a non-empty repo field (excluding image-only and buildSourceId-only services).",
            passes_when: "Every active Git-backed production service in scope (non-empty repo) has autoDeployTrigger equal to checksPass or off (or deprecated autoDeploy equal to no). Not applicable when no Git-backed service is in production (earlier releases recorded this as a pass).",
            fails_when: "Any active Git-backed production service in scope (non-empty repo) has autoDeployTrigger equal to commit (or deprecated autoDeploy equal to yes).",
            insufficient_when: "GET /v1/services cannot be read in full, multiple environments exist while neither productionEnvironmentIds nor productionServiceIds is configured, or no service is in the configured production scope.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: WEB_SERVICES_IP_ALLOWLIST_RESTRICTED,
        resource_scope: "Operator-designated restricted Render web services and static sites.",
        how_to_fix: "On a Scale or Enterprise workspace, configure Inbound IP Restrictions at the service, environment, or workspace level to remove 0.0.0.0/0 and allow only trusted IPv4 CIDRs.",
        versions: &[
            RuleVersion {
                version: WEB_SERVICES_IP_ALLOWLIST_RESTRICTED.version,
                checks: "Evaluates the logical AND of workspace, environment, and service ipAllowList rules (using 4-state evaluation for explicit CIDRs, empty allow lists, unrestricted 0.0.0.0/0 or ::/0, and omitted/unparseable entries) for services in restrictedServiceIds or restrictedEnvironmentIds.",
                passes_when: "Every designated restricted web service or static site is confirmed restricted from 0.0.0.0/0 and ::/0 by at least one level's valid CIDR allow list (or an empty allow list on a confirmed Scale or Enterprise workspace).",
                fails_when: "Scale or Enterprise entitlement is confirmed and at least one designated restricted service explicitly permits unrestricted inbound traffic (0.0.0.0/0 or ::/0) across all applicable levels.",
                insufficient_when: "The workspace is on Hobby or Pro or Scale/Enterprise entitlement cannot be confirmed (out of licence), neither restrictedServiceIds nor restrictedEnvironmentIds is configured, ipAllowList is omitted or contains an unparseable CIDR across applicable levels without any restricting rule, or required endpoints cannot be read.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: "render-web-services-ip-allowlist-restricted@1",
                checks: "Evaluates the logical AND of workspace, environment, and service ipAllowList rules for services in restrictedServiceIds or restrictedEnvironmentIds.",
                passes_when: "Every designated restricted web service or static site is effectively restricted from 0.0.0.0/0 by at least one level's IP allow list.",
                fails_when: "Scale or Enterprise entitlement is confirmed and at least one designated restricted service effectively permits 0.0.0.0/0 across all levels.",
                insufficient_when: "The workspace is on Hobby or Pro or Scale/Enterprise entitlement cannot be confirmed (out of licence), neither restrictedServiceIds nor restrictedEnvironmentIds is configured, or required endpoints cannot be read.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: CUSTOM_DOMAIN_ONRENDER_SUBDOMAIN_DISABLED,
        resource_scope: "Active Render web services and static sites that have verified custom domains.",
        how_to_fix: "In each service's Settings -> Custom Domains section, set Render Subdomain to Disabled (renderSubdomainPolicy: disabled) so traffic cannot bypass custom-domain WAF or CDN controls.",
        versions: &[RuleVersion {
            version: CUSTOM_DOMAIN_ONRENDER_SUBDOMAIN_DISABLED.version,
            checks: "Checks serviceDetails.renderSubdomainPolicy on every active in-scope web service or static site that has at least one verified custom domain.",
            passes_when: "Every active in-scope service with a verified custom domain sets renderSubdomainPolicy to disabled. Not applicable when no service has a verified custom domain (earlier releases recorded this as a pass).",
            fails_when: "Any active in-scope service with a verified custom domain leaves renderSubdomainPolicy enabled.",
            insufficient_when: "Services or custom domains cannot be read in full or renderSubdomainPolicy is absent.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: STATIC_SITES_HSTS_HEADER,
        resource_scope: "Active Render static sites.",
        how_to_fix: "Add a response header rule on path /* with name Strict-Transport-Security and a max-age directive meeting your organisation's TLS policy in the static site's Headers tab or render.yaml.",
        versions: &[RuleVersion {
            version: STATIC_SITES_HSTS_HEADER.version,
            checks: "Reads response header rules on every active in-scope Render static site and checks for Strict-Transport-Security on path /* with max-age >= minHstsMaxAgeSeconds.",
            passes_when: "Every active in-scope static site sets Strict-Transport-Security on path /* with max-age >= minHstsMaxAgeSeconds. Not applicable when no static site is in scope (earlier releases recorded this as a pass).",
            fails_when: "Any active in-scope static site lacks Strict-Transport-Security on path /* or sets max-age below minHstsMaxAgeSeconds.",
            insufficient_when: "Services or headers cannot be read in full, or active static sites exist while minHstsMaxAgeSeconds is unset.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: KEY_VALUE_PERSISTENCE_ENABLED,
        resource_scope: "Operator-designated stateful Render Key Value instances.",
        how_to_fix: "Upgrade stateful Key Value instances to a paid compute plan and configure Persistence Mode to Journal + Snapshot (journal_snapshot) with maxmemory policy noeviction for queues.",
        versions: &[RuleVersion {
            version: KEY_VALUE_PERSISTENCE_ENABLED.version,
            checks: "Inspects plan and options.persistenceMode on Key Value instances designated in persistentKeyValueIds against requiredPersistenceModes (defaults to journal_snapshot per Render docs).",
            passes_when: "Every designated stateful Key Value instance runs on a paid plan with persistenceMode in requiredPersistenceModes.",
            fails_when: "Any paid designated stateful Key Value instance has persistenceMode off or outside requiredPersistenceModes.",
            insufficient_when: "GET /v1/key-value cannot be read in full, persistentKeyValueIds is empty, or a designated instance runs on the Free plan (out of licence).",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: POSTGRES_STORAGE_AUTOSCALING,
        resource_scope: "Active primary Render Postgres databases on flexible paid compute plans (read replicas automatically mirror their primary's compute plan and storage).",
        how_to_fix: "Enable Storage Autoscaling on the primary database's Plan page in the Render Dashboard (or migrate legacy fixed-storage instances to a flexible paid compute plan).",
        versions: &[
            RuleVersion {
                version: POSTGRES_STORAGE_AUTOSCALING.version,
                checks: "Inspects diskAutoscalingEnabled on every active primary in-scope Render Postgres instance running on a flexible paid compute plan.",
                passes_when: "Every active primary in-scope Postgres instance on a flexible paid compute plan has diskAutoscalingEnabled true. Not applicable when no active Postgres instance is in scope (earlier releases recorded this as a pass).",
                fails_when: "Any active primary in-scope Postgres instance on a flexible paid compute plan has diskAutoscalingEnabled false.",
                insufficient_when: "Any active primary in-scope Postgres instance runs on Free, legacy fixed-storage (starter, standard, pro, pro_plus), or an unconfirmed custom plan (out of licence), or GET /v1/postgres cannot be read in full.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: "render-postgres-storage-autoscaling@1",
                checks: "Inspects diskAutoscalingEnabled on every active in-scope Render Postgres instance running on a flexible paid compute plan.",
                passes_when: "Every active in-scope Postgres instance on a flexible paid compute plan has diskAutoscalingEnabled true.",
                fails_when: "Any active in-scope Postgres instance on a flexible paid compute plan has diskAutoscalingEnabled false.",
                insufficient_when: "Any in-scope Postgres instance runs on Free, legacy fixed-storage (starter, standard, pro, pro_plus), or an unconfirmed custom plan (out of licence), or GET /v1/postgres cannot be read in full.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: POSTGRES_CREDENTIAL_ROTATION,
        resource_scope: "Render-managed credentials on active primary Render Postgres databases.",
        how_to_fix: "Rotate the default Postgres credential in Info -> Credential Rotation, update connected services, verify zero open connections on the superseded user, and delete the old user.",
        versions: &[RuleVersion {
            version: POSTGRES_CREDENTIAL_ROTATION.version,
            checks: "Reads credential metadata (username, default, createdAt, openConnections — no passwords) via GET /v1/postgres/{postgresId}/credentials to verify the default credential is within maxCredentialAgeDays (default 365d per Render guidance) and zero-connection non-default credentials are removed past staleCredentialGraceDays.",
            passes_when: "Every active primary Postgres instance has a default Render-managed credential within maxCredentialAgeDays and no stale zero-connection non-default credential past staleCredentialGraceDays. Not applicable when the workspace has no active primary Postgres instance (earlier releases recorded this as a pass).",
            fails_when: "Any active primary Postgres instance's default credential exceeds maxCredentialAgeDays, or a zero-connection non-default credential remains past staleCredentialGraceDays after rotation.",
            insufficient_when: "GET /v1/postgres fails, Render denies GET /v1/postgres/{postgresId}/credentials (HTTP 403) under Postgres > Postgres instances: Read (other Postgres checks remain unaffected; do not grant Postgres credentials and connection details: Read because it exposes plaintext passwords on /connection-info), default credential timestamps are missing, or a zero-connection non-default credential exists while staleCredentialGraceDays is unset.",
            ..RuleVersion::BASE
        }],
    },
];
