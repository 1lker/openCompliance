//! Versioned catalog of the rules connectors run, shipped with the release.
//!
//! Each entry describes one rule in plain language and the provider permissions and
//! resource scope it needs. The framework requirements a rule supports come only from its
//! direct mappings ([`direct`]), written per pack from the connector research; the controls it
//! is meant for come from the starter control library entries that name it. A rule never
//! supports a requirement because a control it checks maps to it. The API refuses to start
//! when the catalog, the library and the direct mappings disagree with each other or the packs.

use std::{collections::HashSet, fmt, io};

pub mod direct;

pub use direct::{DirectMappings, Supported};

use open_compliance_hr::people_joins;

pub use crate::connector_contract::catalog::{CatalogRule, RuleVersion};
use crate::{
    anthropic, auth0,
    aws_connector::rules as aws,
    azure::rules as azure,
    azure_devops::rules as ado,
    bamboohr,
    bitbucket::rules as bitbucket,
    clerk,
    cloudflare::rules as cloudflare,
    confluence,
    connector_contract::{RuleIdentity, github, google, google_directory, portable::Judge},
    control_register::starter_controls::library::{self, Library, LibraryEntry},
    crowdstrike_falcon, datadog, deel, digitalocean_connector, doppler,
    entra::rules as entra,
    fleet,
    framework_packs::catalogue,
    github_tests,
    gitlab::rules as gitlab,
    google_cloud::rules as gcp,
    hetzner, hibob, intune, jamf_pro, jira, jumpcloud_connector, kandji, knowbe4, kubernetes,
    linear, microsoft_defender_endpoint, mongodb_atlas_connector,
    netlify::rules as netlify,
    notion, oci, okta_connector, onepassword, openai, pagerduty_connector, personio, posthog,
    qualys_vmdr, render_connector, rippling, sentinelone, sentry,
    slack_connector::rules as slack,
    snowflake, snyk, sophos_central,
    supabase::rules as supabase,
    tailscale, tenable_vm, terraform,
    test_settings::{Parameter, ParameterInput, RuleParameterInput, RuleParameters},
    vercel::rules as vercel,
    zendesk,
};

/// A requirement code a starter library entry maps to, as startup errors name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RequirementRef<'a> {
    framework: &'a str,
    edition: &'a str,
    identifier: &'a str,
}

/// Every test this release ships. A rule's title is also a line of the web app's
/// `src/i18n/en/test-titles.json`, word for word, where the other languages find its translation.
pub const SHIPPED: &[CatalogRule] = &[
    CatalogRule {
        rule: github::RULE,
        resource_scope: "Merged pull requests in the repository the GitHub connection is set up for.",
        how_to_fix: "Require an approving review from someone other than the author before merging, and ask for a new review after pushing more changes. For an emergency change, set the emergency change label and the retrospective approval window, then record the independent approval on the GitHub connection within that window. When evidence is insufficient, give the GitHub App read access to pull requests and run the check again.",
        versions: &[
            RuleVersion {
                version: github::RULE.version,
                why_it_matters: Some(
                    "A final review can catch risky changes added after an earlier approval.",
                ),
                checks: "Every merged pull request was approved by someone other than its author, on its final changes, before it was merged, or is an emergency change that was approved independently afterwards.",
                passes_when: "The latest decision of an independent reviewer approves the final pull request head before the merge, or the pull request carries the emergency change label and an approval by someone other than its author was recorded in Open Compliance within the days set after the merge.",
                fails_when: "The pull request was merged without an independent approval of its final head and is not an emergency change, a reviewer had requested changes, or an emergency change passed its approval window without an independent approval.",
                insufficient_when: "Reviews, dismissals or labels could not be read in full, an emergency change still waits inside its approval window, or only one of the two emergency change settings is set and the pull request needs the other.",
            },
            RuleVersion {
                version: crate::github_approval::RULE_VERSION_V1,
                why_it_matters: Some(
                    "A final review can catch risky changes added after an earlier approval.",
                ),
                checks: "Every merged pull request was approved by someone other than its author, on its final changes, before it was merged.",
                passes_when: "The latest decision of an independent reviewer approves the final pull request head before the merge.",
                fails_when: "The pull request was merged without an independent approval of its final head, or the reviewer later requested changes.",
                insufficient_when: "Reviews or dismissals could not be read in full, for example because a permission is missing, GitHub limited requests or the source was unavailable.",
            },
        ],
    },
    CatalogRule {
        rule: google::ADMIN_RULE,
        resource_scope: "The administrator roster an operator confirmed for the connected Google Workspace tenant.",
        how_to_fix: "Turn on 2-Step Verification for each listed account and enforce it in the Google Admin console. Accept or exclude every roster difference. When evidence is insufficient, reconnect Google Workspace with every requested read-only scope and run the check again.",
        versions: &[
            RuleVersion {
                version: google::ADMIN_RULE.version,
                checks: "Every active account in the confirmed administrator roster is enrolled in 2-Step Verification and has it enforced. Enrollment and enforcement are recorded as separate parts; suspended and archived administrators are reported separately.",
                passes_when: "Every administrator Google reports is in the confirmed roster or excluded with a reason, and every active roster account is enrolled and enforced.",
                fails_when: "An active roster account is not enrolled in 2-Step Verification or does not have it enforced.",
                insufficient_when: "Role assignments or a roster account could not be read, a scope was not granted, consent was withdrawn, or an administrator difference is not yet accepted or excluded.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: google::RULE.version,
                checks: "Every selected super admin account is active, enrolled in 2-Step Verification and has it enforced.",
                passes_when: "Every selected account is an active super admin with 2-Step Verification enrolled and enforced.",
                fails_when: "A selected account is suspended, is not a super admin, or does not have 2-Step Verification enrolled and enforced.",
                insufficient_when: "One or more selected accounts could not be read, for example because consent was withdrawn, a permission is missing or Google was unavailable.",
                ..RuleVersion::BASE
            },
        ],
    },
    google_directory::ALL_USERS_2SV_CATALOG,
    google_directory::SUPER_ADMIN_COUNT_CATALOG,
    google_directory::ENFORCEMENT_POLICY_CATALOG,
    google_directory::LEAVERS_SUSPENDED_CATALOG,
    google_directory::alert_center::ALERT_CENTER_ALERTS_TRIAGED_CATALOG,
    google_directory::SYSTEM_ALERT_NOTIFICATIONS_CATALOG,
    google_directory::essential_eight::CATALOG[0],
    google_directory::essential_eight::CATALOG[1],
    google_directory::essential_eight::CATALOG[2],
    google_directory::essential_eight::CATALOG[3],
    CatalogRule {
        rule: gcp::BASIC_ROLES,
        resource_scope: "The allow policy of each Google Cloud project the connector reads. When the connector reads an organization, also the allow policies of the organization and of each folder above the project.",
        how_to_fix: "Replace basic roles with predefined or custom roles. When evidence is insufficient, grant the connector's service account Security Reviewer on the project, or on the organization when the connector reads one, and run the tests again.",
        versions: &[RuleVersion {
            version: gcp::BASIC_ROLES.version,
            checks: "Reads the project's allow policy and, when the connector reads an organization, the allow policies of the organization and of each folder above the project. Looks for bindings of roles/owner, roles/editor and roles/viewer, which grant broad access across all services. With a list of projects the inherited policies are not read, and the result says so.",
            passes_when: "No binding in any policy read grants roles/owner, roles/editor or roles/viewer.",
            fails_when: "At least one binding grants a basic role; each principal, role and the resource that grants it is listed.",
            insufficient_when: "The service account lacks getIamPolicy on the project, or on the organization or a folder above it when the connector reads an organization, or one of them could not be read; the result says what was not read.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: gcp::KEYS_ROTATED,
        resource_scope: "User-managed keys of the service accounts in each Google Cloud project the connector reads.",
        how_to_fix: "Rotate or delete keys older than the limit, and prefer short-lived credentials over keys. When evidence is insufficient, grant the connector's service account Security Reviewer on the project and run the tests again.",
        versions: &[RuleVersion {
            version: gcp::KEYS_ROTATED.version,
            checks: "Compares the validity start of every user-managed service account key with the run time. The key-age limit is an operator parameter; its default is 90 days, the limit Google's finding and the CIS item use.",
            passes_when: "Every user-managed key became valid within the key-age limit, or the project has no such keys.",
            fails_when: "At least one user-managed key is older than the key-age limit; each key and its age are listed.",
            insufficient_when: "A project could not be read: the API is not enabled, the service account lacks a permission, Google limited requests or a listing could not be read to its last page. The result names what was not read and does not pass.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: gcp::BUCKET_NOT_PUBLIC,
        resource_scope: "Cloud Storage buckets of each Google Cloud project the connector reads.",
        how_to_fix: "Remove the public grants and enforce public access prevention. A bucket served publicly on purpose can be listed in the intentionally public buckets parameter. When evidence is insufficient, grant the connector's service account Security Reviewer on the project and run the tests again.",
        versions: &[RuleVersion {
            version: gcp::BUCKET_NOT_PUBLIC.version,
            checks: "Lists the buckets of the project and reads each bucket's allow policy, ACL and default object ACL for grants to allUsers or allAuthenticatedUsers.",
            passes_when: "No bucket outside the intentionally public list grants access to allUsers or allAuthenticatedUsers. Not applicable when the project has no bucket (earlier releases recorded this as a pass).",
            fails_when: "At least one bucket outside the intentionally public list grants public access; each bucket and grant is listed.",
            insufficient_when: "A project could not be read: the API is not enabled, the service account lacks a permission, Google limited requests or a listing could not be read to its last page. The result names what was not read and does not pass.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: gcp::BUCKET_UNIFORM_ACCESS,
        resource_scope: "Cloud Storage buckets of each Google Cloud project the connector reads.",
        how_to_fix: "Turn on uniform bucket-level access, or enforce the storage.uniformBucketLevelAccess organization policy. When evidence is insufficient, grant the connector's service account Security Reviewer on the project and run the tests again.",
        versions: &[RuleVersion {
            version: gcp::BUCKET_UNIFORM_ACCESS.version,
            checks: "Reads whether uniform bucket-level access is enabled on every bucket of the project.",
            passes_when: "Every bucket has uniform bucket-level access enabled. Not applicable when the project has no bucket (earlier releases recorded this as a pass).",
            fails_when: "At least one bucket uses fine-grained ACLs; each bucket is listed.",
            insufficient_when: "A project could not be read: the API is not enabled, the service account lacks a permission, Google limited requests or a listing could not be read to its last page. The result names what was not read and does not pass.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: gcp::NO_DEFAULT_NETWORK,
        resource_scope: "VPC networks of each Google Cloud project the connector reads.",
        how_to_fix: "Delete the default network and set the compute.skipDefaultNetworkCreation organization policy. When evidence is insufficient, enable the Compute Engine API or grant the connector's service account Security Reviewer on the project and run the tests again.",
        versions: &[RuleVersion {
            version: gcp::NO_DEFAULT_NETWORK.version,
            checks: "Lists the VPC networks of the project and looks for a network named default.",
            passes_when: "The project has no VPC network named default.",
            fails_when: "The project has the default network.",
            insufficient_when: "A project could not be read: the API is not enabled, the service account lacks a permission, Google limited requests or a listing could not be read to its last page. The result names what was not read and does not pass.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: gcp::NO_PUBLIC_SSH,
        resource_scope: "Firewall rules of each Google Cloud project the connector reads.",
        how_to_fix: "Narrow the source ranges or remove the rule, and reach instances through Identity-Aware Proxy or a bastion. When evidence is insufficient, enable the Compute Engine API or grant the connector's service account Security Reviewer on the project and run the tests again. An attached firewall policy also leaves a passing result insufficient, whatever is granted, until policy rules are judged.",
        versions: &[
            RuleVersion {
                version: gcp::NO_PUBLIC_SSH.version,
                checks: "Reads every enabled ingress VPC firewall rule and looks for an allow entry covering TCP or SCTP port 22 from a public source range (by default 0.0.0.0/0). An entry with no ports covers every port of its protocol, and port ranges are expanded. Also lists firewall policies; their rules are not judged yet. With a list of projects hierarchical policies are not looked for.",
                passes_when: "No enabled ingress rule allows TCP or SCTP port 22 from a public source range, and no firewall policy found is attached.",
                fails_when: "At least one such rule exists; each rule, network, matching port and target is listed.",
                insufficient_when: "A project could not be read: the API is not enabled, the service account lacks a permission, Google limited requests or a listing could not be read to its last page. The result names what was not read and does not pass. Also when no VPC rule fails and a firewall policy is attached, or policies could not be listed (compute.firewallPolicies.list).",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: gcp::NO_PUBLIC_SSH_V1.version,
                checks: "Reads every enabled ingress firewall rule and looks for an allow entry covering TCP or SCTP port 22 from a public source range (by default 0.0.0.0/0). An entry with no ports covers every port of its protocol, and port ranges are expanded.",
                passes_when: "No enabled ingress rule allows TCP or SCTP port 22 from a public source range.",
                fails_when: "At least one such rule exists; each rule, network, matching port and target is listed.",
                insufficient_when: "A project could not be read: the API is not enabled, the service account lacks a permission, Google limited requests or a listing could not be read to its last page. The result names what was not read and does not pass.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: gcp::NO_PUBLIC_RDP,
        resource_scope: "Firewall rules of each Google Cloud project the connector reads.",
        how_to_fix: "Narrow the source ranges or remove the rule. When evidence is insufficient, enable the Compute Engine API or grant the connector's service account Security Reviewer on the project and run the tests again. An attached firewall policy also leaves a passing result insufficient, whatever is granted, until policy rules are judged.",
        versions: &[
            RuleVersion {
                version: gcp::NO_PUBLIC_RDP.version,
                checks: "Reads every enabled ingress VPC firewall rule and looks for an allow entry covering TCP or UDP port 3389 from a public source range (by default 0.0.0.0/0). An entry with no ports covers every port of its protocol, and port ranges are expanded. Also lists firewall policies; their rules are not judged yet. With a list of projects hierarchical policies are not looked for.",
                passes_when: "No enabled ingress rule allows TCP or UDP port 3389 from a public source range, and no firewall policy found is attached.",
                fails_when: "At least one such rule exists; each rule, network, matching port and target is listed.",
                insufficient_when: "A project could not be read: the API is not enabled, the service account lacks a permission, Google limited requests or a listing could not be read to its last page. The result names what was not read and does not pass. Also when no VPC rule fails and a firewall policy is attached, or policies could not be listed (compute.firewallPolicies.list).",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: gcp::NO_PUBLIC_RDP_V1.version,
                checks: "Reads every enabled ingress firewall rule and looks for an allow entry covering TCP or UDP port 3389 from a public source range (by default 0.0.0.0/0). An entry with no ports covers every port of its protocol, and port ranges are expanded.",
                passes_when: "No enabled ingress rule allows TCP or UDP port 3389 from a public source range.",
                fails_when: "At least one such rule exists; each rule, network, matching port and target is listed.",
                insufficient_when: "A project could not be read: the API is not enabled, the service account lacks a permission, Google limited requests or a listing could not be read to its last page. The result names what was not read and does not pass.",
                ..RuleVersion::BASE
            },
        ],
    },
    CatalogRule {
        rule: gcp::SQL_NOT_OPEN,
        resource_scope: "Cloud SQL instances of each Google Cloud project the connector reads.",
        how_to_fix: "Replace the 0.0.0.0/0 authorized network with specific addresses or ranges, or use private IP or the Cloud SQL Auth Proxy. When evidence is insufficient, grant the connector's service account Security Reviewer on the project and run the tests again.",
        versions: &[RuleVersion {
            version: gcp::SQL_NOT_OPEN.version,
            checks: "Reads the authorized networks of every Cloud SQL instance in the project and looks for 0.0.0.0/0 or ::/0, which accept connections from any address.",
            passes_when: "No instance has an authorized network of 0.0.0.0/0 or ::/0. Not applicable when the project has no Cloud SQL instance (earlier releases recorded this as a pass).",
            fails_when: "At least one instance authorizes 0.0.0.0/0 or ::/0; each instance is listed.",
            insufficient_when: "A project could not be read: the API is not enabled, the service account lacks a permission, Google limited requests, a listing could not be read to its last page or Google marked the instance listing incomplete, for example because a region could not be reached. The result names what was not read and does not pass.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: gcp::SQL_SSL_ENFORCED,
        resource_scope: "Cloud SQL instances of each Google Cloud project the connector reads.",
        how_to_fix: "Set the instance to allow only SSL/TLS connections (SSL mode ENCRYPTED_ONLY or stricter). When evidence is insufficient, grant the connector's service account Security Reviewer on the project and run the tests again.",
        versions: &[RuleVersion {
            version: gcp::SQL_SSL_ENFORCED.version,
            checks: "Reads the SSL mode of every Cloud SQL instance in the project, and the older requireSsl setting when the SSL mode is unspecified.",
            passes_when: "Every instance has SSL mode ENCRYPTED_ONLY or TRUSTED_CLIENT_CERTIFICATE_REQUIRED, or, with the SSL mode unspecified, requires SSL. Not applicable when the project has no Cloud SQL instance (earlier releases recorded this as a pass).",
            fails_when: "At least one instance allows unencrypted connections; each instance and its SSL mode are listed.",
            insufficient_when: "A project could not be read: the API is not enabled, the service account lacks a permission, Google limited requests, a listing could not be read to its last page or Google marked the instance listing incomplete, for example because a region could not be reached. The result names what was not read and does not pass.",
            ..RuleVersion::BASE
        }],
    },
    gcp::CATALOG_BACKUPDR_VAULT_IAM_CONTROLS,
    gcp::CATALOG_VM_OS_VULNERABILITY_REMEDIATION_SLA,
    gcp::CATALOG_VULNERABILITY_SCANNING_CADENCE,
    gcp::CATALOG_SCC_VULNERABILITY_SLA,
    gcp::CATALOG_OSCONFIG_APP_CONTROL_POLICIES,
    gcp::CATALOG_OSCONFIG_WINDOWS_INVENTORY,
    gcp::CATALOG_VM_OS_VERSION_AND_EOL,
    gcp::CATALOG_VM_OS_RELEASE_CURRENCY,
    gcp::CATALOG_BACKUPDR_PLAN_COVERAGE_AND_JOBS,
    gcp::CATALOG_BACKUPDR_RESTORE_OPERATIONS,
    gcp::CATALOG_BACKUPDR_VAULT_IMMUTABILITY_LOCK,
    gcp::CATALOG_BACKUPDR_VAULT_SECURITY_AND_RESILIENCE,
    gcp::CATALOG_CLOUD_LOGGING_APP_CONTROL_EVENTS,
    gcp::CATALOG_STORAGE_BUCKET_LOCK_IMMUTABILITY,
    gcp::CATALOG_UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    gcp::CATALOG_AUDIT_LOGS_DATA_ACCESS,
    gcp::CATALOG_IAM_SA_NO_ADMIN_ROLES,
    gcp::CATALOG_FW_NO_PUBLIC_ALL_PORTS,
    gcp::CATALOG_RUN_NO_PUBLIC_INVOKER,
    gcp::CATALOG_FUNCTIONS_NO_PUBLIC_INVOKER,
    gcp::CATALOG_SQL_AUTOMATED_BACKUPS,
    gcp::CATALOG_KMS_KEY_NOT_PUBLIC,
    gcp::CATALOG_BQ_DATASET_NOT_PUBLIC,
    gcp::CATALOG_ESSENTIAL_CONTACTS_SECURITY,
    gcp::CATALOG_SCC_THREAT_DETECTION_ENABLED,
    gcp::CATALOG_SCC_THREAT_FINDINGS_TRIAGED,
    gcp::CATALOG_LOGGING_SINKS_AND_ALERTS,
    gcp::CATALOG_LOGGING_BUCKET_AND_SINK_IMMUTABILITY,
    CatalogRule {
        rule: slack::ADMINS_TWO_FACTOR,
        resource_scope: "Active owners and admins of the connected Slack workspace.",
        how_to_fix: "Require two-factor authentication for the workspace (Admin, Security settings), or require SSO and enforce MFA at the identity provider. When evidence is insufficient, connect Slack with a workspace owner's or admin's token and run the tests again.",
        versions: &[RuleVersion {
            version: slack::ADMINS_TWO_FACTOR.version,
            checks: "Lists the workspace members with users.list (users:read) and reads the two-factor state of every active owner and admin (not deactivated, not a bot). On the Enterprise organization install it also reads each user's two-factor and SSO state, and the organization's admins and owners, with admin.users.list (admin.users:read).",
            passes_when: "Every active owner and admin has two-factor authentication on, or, on the Enterprise organization install, signs in through SSO where the operator confirmed that the identity provider enforces multi-factor authentication.",
            fails_when: "On the Enterprise organization install, an active owner or admin has neither two-factor authentication nor SSO sign-in. Without that install SSO sign-in cannot be read, so this test cannot fail.",
            insufficient_when: "The member list or admin.users.list could not be read to its last page or was refused, Slack listed no active member, Slack left out whether an active member is an owner or admin, the token is not an owner's or admin's so two-factor state is hidden, an owner or admin without two-factor authentication may sign in through SSO, which the workspace's plan or install does not show, or an owner or admin signs in through SSO and the operator has not confirmed that the identity provider enforces multi-factor authentication. The result names the plan.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: slack::MEMBERS_TWO_FACTOR,
        resource_scope: "Active members of the connected Slack workspace.",
        how_to_fix: "Require two-factor authentication for all members (Admin, Security settings), or require SSO with an identity provider that enforces MFA. When evidence is insufficient, connect Slack with a workspace owner's or admin's token and run the tests again.",
        versions: &[RuleVersion {
            version: slack::MEMBERS_TWO_FACTOR.version,
            checks: "Lists the workspace members with users.list (users:read) and reads the two-factor state of every active member (not deactivated, not a bot). On the Enterprise organization install it also reads each user's two-factor and SSO state with admin.users.list (admin.users:read).",
            passes_when: "Every active member has two-factor authentication on, or, on the Enterprise organization install, signs in through SSO where the operator confirmed that the identity provider enforces multi-factor authentication.",
            fails_when: "On the Enterprise organization install, an active member has neither two-factor authentication nor SSO sign-in. Without that install SSO sign-in cannot be read, so this test cannot fail.",
            insufficient_when: "The member list or admin.users.list could not be read to its last page or was refused, Slack listed no active member, the token is not an owner's or admin's so two-factor state is hidden, a member without two-factor authentication may sign in through SSO, which the workspace's plan or install does not show, or a member signs in through SSO and the operator has not confirmed that the identity provider enforces multi-factor authentication. The result names the plan.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: slack::OWNER_ADMIN_COUNT,
        resource_scope: "Active owners and admins of the connected Slack workspace.",
        how_to_fix: "Remove owner and admin roles that are not needed. When evidence is insufficient, set Maximum owners and admins in this test's Settings section and run the check again.",
        versions: &[
            RuleVersion {
                version: slack::OWNER_ADMIN_COUNT.version,
                checks: "Counts the active members with the Slack owner or admin role (users.list, users:read) and, on the Enterprise organization install, the organization's admins and owners (admin.users.list, admin.users:read), and compares the count with the limit set in this test's settings. Slack states no number, so there is no default.",
                passes_when: "The number of active owners and admins is at most the limit.",
                fails_when: "More active owners and admins than the limit.",
                insufficient_when: "Maximum owners and admins is not set, a listing could not be read to its last page or was refused, Slack listed no active member, Slack left out whether an active member is an owner or admin, or the workspace is on the Enterprise plan without the Enterprise organization install, so organization-level owners and admins cannot be read.",
                ..RuleVersion::BASE
            },
            RuleVersion {
                version: slack::OWNER_ADMIN_COUNT_V1.version,
                checks: "Counts the active members with the Slack owner or admin role (users.list, users:read) and, on the Enterprise organization install, the organization's admins and owners (admin.users.list, admin.users:read), and compares the count with the limit the operator set on the Slack connection. Slack states no number, so there is no default.",
                passes_when: "The number of active owners and admins is at most the limit.",
                fails_when: "More active owners and admins than the limit.",
                insufficient_when: "No limit is set, a listing could not be read to its last page or was refused, Slack listed no active member, Slack left out whether an active member is an owner or admin, or the workspace is on the Enterprise plan without the Enterprise organization install, so organization-level owners and admins cannot be read.",
                ..RuleVersion::BASE
            },
        ],
    },
    slack::LEAVERS_DEACTIVATED_CATALOG,
    crate::email_domain::CATALOG[0],
    crate::email_domain::CATALOG[1],
    crate::email_domain::CATALOG[2],
    crate::email_domain::CATALOG[3],
    crate::email_domain::CATALOG[4],
    crate::email_domain::CATALOG[5],
    crate::email_domain::CATALOG[6],
    crate::email_domain::CATALOG[7],
    crate::email_domain::CATALOG[8],
    crate::email_domain::CATALOG[9],
    crate::email_domain::CATALOG[10],
    crate::email_domain::CATALOG[11],
    crate::websites::CATALOG[0],
    crate::websites::CATALOG[1],
    crate::websites::CATALOG[2],
    crate::websites::CATALOG[3],
    azure::CATALOG[0],
    azure::CATALOG[1],
    azure::CATALOG[2],
    azure::CATALOG[3],
    azure::CATALOG[4],
    azure::CATALOG[5],
    azure::CATALOG[6],
    azure::CATALOG[7],
    azure::CATALOG[8],
    azure::CATALOG[9],
    azure::CATALOG[10],
    azure::CATALOG[11],
    azure::CATALOG[12],
    azure::CATALOG[13],
    azure::CATALOG[14],
    azure::CATALOG[15],
    azure::CATALOG[16],
    azure::CATALOG[17],
    azure::CATALOG[18],
    azure::CATALOG[19],
    azure::CATALOG[20],
    azure::CATALOG[21],
    azure::CATALOG[22],
    azure::CATALOG[23],
    azure::CATALOG[24],
    azure::CATALOG[25],
    azure::CATALOG[26],
    azure::CATALOG[27],
    azure::CATALOG[28],
    azure::CATALOG[29],
    azure::CATALOG[30],
    azure::CATALOG[31],
    github_tests::rules::CATALOG[0],
    github_tests::rules::CATALOG[1],
    github_tests::rules::CATALOG[2],
    github_tests::rules::CATALOG[3],
    github_tests::rules::CATALOG[4],
    github_tests::rules::CATALOG[5],
    github_tests::rules::CATALOG[6],
    github_tests::rules::CATALOG[7],
    github_tests::rules::CATALOG[8],
    github_tests::rules::CATALOG[9],
    github_tests::rules::CATALOG[10],
    github_tests::rules::CATALOG[11],
    github_tests::rules::CATALOG[12],
    github_tests::rules::CATALOG[13],
    github_tests::rules::CATALOG[14],
    github_tests::rules::CATALOG[15],
    github_tests::rules::CATALOG[16],
    github_tests::rules::CATALOG[17],
    github_tests::rules::CATALOG[18],
    github_tests::rules::CATALOG[19],
    github_tests::rules::CATALOG[20],
    github_tests::rules::CATALOG[21],
    github_tests::rules::CATALOG[22],
    aws::CATALOG_S3_PUBLIC_ACCESS,
    aws::CATALOG_CLOUDTRAIL,
    aws::CATALOG_ROOT_MFA,
    aws::CATALOG_ROOT_ACCESS_KEYS,
    aws::CATALOG_PASSWORD_POLICY,
    aws::CATALOG_GUARDDUTY,
    aws::CATALOG_EBS_ENCRYPTION,
    aws::CATALOG_ACCESS_ANALYZER,
    aws::CATALOG_CONFIG_RECORDER,
    aws::CATALOG_SECURITY_HUB,
    aws::CATALOG_CONSOLE_USERS_MFA,
    aws::CATALOG_ADMIN_USERS_MFA,
    aws::CATALOG_FULL_ADMIN_POLICIES,
    aws::CATALOG_ADMIN_PORTS,
    aws::CATALOG_HIGH_RISK_PORTS,
    aws::CATALOG_VOLUMES_ENCRYPTED,
    aws::CATALOG_PUBLIC_SNAPSHOTS,
    aws::CATALOG_PUBLIC_IMAGES,
    aws::CATALOG_RDS_NOT_PUBLIC,
    aws::CATALOG_RDS_ENCRYPTED,
    aws::CATALOG_RDS_BACKUPS,
    aws::CATALOG_ACCESS_KEYS_ROTATED,
    aws::CATALOG_KMS_KEY_ROTATION,
    aws::CATALOG_VPC_FLOW_LOGS,
    aws::CATALOG_ACM_CERTIFICATES,
    aws::CATALOG_CLOUDFRONT_HTTPS,
    aws::CATALOG_CLOUDFRONT_WAF,
    aws::CATALOG_EC2_IMDSV2,
    aws::CATALOG_S3_HTTPS_ONLY,
    aws::CATALOG_RDS_SNAPSHOTS_NOT_PUBLIC,
    aws::CATALOG_RDS_SNAPSHOTS_ENCRYPTED,
    aws::CATALOG_DOCUMENTDB_ENCRYPTED,
    aws::CATALOG_DOCUMENTDB_SNAPSHOTS_NOT_PUBLIC,
    aws::CATALOG_NEPTUNE_ENCRYPTED,
    aws::CATALOG_NEPTUNE_SNAPSHOTS_NOT_PUBLIC,
    aws::CATALOG_QUEUE_POLICY,
    aws::CATALOG_TOPIC_POLICY,
    aws::CATALOG_KEY_POLICY,
    aws::CATALOG_FUNCTION_POLICY,
    aws::CATALOG_FUNCTION_URL_AUTH,
    aws::CATALOG_REPOSITORY_POLICY,
    aws::CATALOG_PUBLIC_DOCUMENTS,
    aws::CATALOG_EFS_ENCRYPTED,
    aws::CATALOG_ELASTICACHE_ENCRYPTED,
    aws::CATALOG_OPENSEARCH_ENCRYPTED,
    aws::CATALOG_REDSHIFT_ENCRYPTED,
    aws::CATALOG_DAX_ENCRYPTED,
    aws::CATALOG_RECOVERY_POINTS_ENCRYPTED,
    aws::CATALOG_REDSHIFT_NOT_PUBLIC,
    aws::CATALOG_REDSHIFT_PORT_NOT_OPEN,
    aws::CATALOG_REDSHIFT_SERVERLESS_NOT_PUBLIC,
    aws::CATALOG_INSPECTOR_VULNERABILITY_SLA,
    aws::CATALOG_BACKUP_VAULT_ACCESS_CONTROLS,
    aws::CATALOG_INSPECTOR_SCANNING_COVERAGE,
    aws::CATALOG_SSM_WINDOWS_FEATURE_INVENTORY,
    aws::CATALOG_SSM_APP_CONTROL_COMPLIANCE,
    aws::CATALOG_SSM_OS_VERSION_AND_EOL,
    aws::CATALOG_SSM_OS_RELEASE_CURRENCY,
    aws::CATALOG_BACKUP_PLAN_COVERAGE_AND_JOBS,
    aws::CATALOG_BACKUP_RESTORE_TESTING,
    aws::CATALOG_BACKUP_VAULT_LOCK_IMMUTABILITY,
    aws::CATALOG_BACKUP_VAULT_SECURITY_AND_RESILIENCE,
    aws::CATALOG_CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
    aws::CATALOG_S3_OBJECT_LOCK_COMPLIANCE,
    aws::CATALOG_UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    aws::CATALOG_ACCOUNT_SECURITY_CONTACT,
    aws::CATALOG_CLOUDTRAIL_LOG_PROTECTION,
    aws::CATALOG_CLOUDWATCH_LOG_GROUP_PROTECTION,
    aws::CATALOG_CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS,
    aws::CATALOG_GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
    aws::CATALOG_SECURITY_FINDINGS_TIMELY_TRIAGE,
    aws::CATALOG_IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
    aws::CATALOG_IDENTITY_CENTER_LEAVERS_DEACTIVATED,
    aws::CATALOG_IDENTITY_CENTER_SESSION_DURATION,
    aws::CATALOG_S3_BUCKETS_NOT_PUBLIC,
    aws::CATALOG_AUTOSCALING_LAUNCHCONFIG_NO_PUBLIC_IP,
    aws::CATALOG_BEDROCK_AGENTCORE_RUNTIME_VPC,
    aws::CATALOG_BEDROCK_AGENTCORE_GATEWAY_AUTHORIZER,
    aws::CATALOG_BEDROCK_AGENTCORE_BROWSER_VPC,
    aws::CATALOG_BEDROCK_AGENTCORE_CODE_INTERPRETER_PRIVATE,
    aws::CATALOG_CODEBUILD_NO_PLAINTEXT_AWS_CREDENTIALS,
    aws::CATALOG_DMS_REPLICATION_INSTANCE_NOT_PUBLIC,
    aws::CATALOG_EMR_PRIMARY_NODE_NO_PUBLIC_IP,
    aws::CATALOG_EMR_BLOCK_PUBLIC_ACCESS,
    aws::CATALOG_OPENSEARCH_IN_VPC,
    aws::CATALOG_MSK_NOT_PUBLIC,
    aws::CATALOG_SAGEMAKER_NOTEBOOK_NO_DIRECT_INTERNET,
    entra::CATALOG,
    entra::ESSENTIAL_EIGHT_CATALOG[0],
    entra::ESSENTIAL_EIGHT_CATALOG[1],
    entra::ESSENTIAL_EIGHT_CATALOG[2],
    entra::ESSENTIAL_EIGHT_CATALOG[3],
    entra::ESSENTIAL_EIGHT_CATALOG[4],
    entra::M365_CATALOG[0],
    entra::M365_CATALOG[1],
    entra::M365_CATALOG[2],
    entra::M365_CATALOG[3],
    entra::CATALOG_RISK_DETECTIONS_TRIAGED,
    entra::CATALOG_LEAVERS_DISABLED,
    entra::CATALOG_USERS_MFA,
    okta_connector::rules::CATALOG,
    okta_connector::log_streams::CATALOG,
    okta_connector::posture::CATALOG[0],
    okta_connector::posture::CATALOG[1],
    okta_connector::posture::CATALOG[2],
    okta_connector::posture::CATALOG[3],
    okta_connector::posture::CATALOG[4],
    okta_connector::posture::CATALOG[5],
    rippling::rules::CATALOG,
    rippling::leavers::END_DATE_CATALOG,
    jumpcloud_connector::rules::CATALOG[0],
    jumpcloud_connector::rules::CATALOG[1],
    jumpcloud_connector::rules::CATALOG[2],
    jumpcloud_connector::rules::CATALOG[3],
    jumpcloud_connector::rules::CATALOG[4],
    supabase::CATALOG[0],
    supabase::CATALOG[1],
    supabase::CATALOG[2],
    supabase::CATALOG[3],
    supabase::CATALOG[4],
    supabase::CATALOG[5],
    supabase::CATALOG[6],
    supabase::CATALOG[7],
    supabase::CATALOG[8],
    supabase::CATALOG[9],
    supabase::CATALOG[10],
    supabase::CATALOG[11],
    supabase::CATALOG[12],
    supabase::CATALOG[13],
    supabase::CATALOG[14],
    vercel::CATALOG[0],
    vercel::CATALOG[1],
    vercel::CATALOG[2],
    vercel::CATALOG[3],
    vercel::CATALOG[4],
    vercel::CATALOG[5],
    vercel::CATALOG[6],
    vercel::CATALOG[7],
    vercel::CATALOG[8],
    vercel::CATALOG[9],
    cloudflare::CATALOG[0],
    cloudflare::CATALOG[1],
    cloudflare::CATALOG[2],
    cloudflare::CATALOG[3],
    cloudflare::CATALOG[4],
    cloudflare::CATALOG[5],
    cloudflare::CATALOG[6],
    cloudflare::CATALOG[7],
    cloudflare::CATALOG[8],
    cloudflare::CATALOG[9],
    netlify::CATALOG[0],
    netlify::CATALOG[1],
    netlify::CATALOG[2],
    netlify::CATALOG[3],
    netlify::CATALOG[4],
    netlify::CATALOG[5],
    netlify::CATALOG[6],
    netlify::CATALOG[7],
    netlify::CATALOG[8],
    netlify::CATALOG[9],
    // Render (29 rules)
    render_connector::rules::CATALOG[0],
    render_connector::rules::CATALOG[1],
    render_connector::rules::CATALOG[2],
    render_connector::rules::CATALOG[3],
    render_connector::rules::CATALOG[4],
    render_connector::rules::CATALOG[5],
    render_connector::rules::CATALOG[6],
    render_connector::rules::CATALOG[7],
    render_connector::rules::CATALOG[8],
    render_connector::rules::CATALOG[9],
    render_connector::rules::CATALOG[10],
    render_connector::rules::CATALOG[11],
    render_connector::rules::CATALOG[12],
    render_connector::rules::CATALOG[13],
    render_connector::rules::CATALOG[14],
    render_connector::rules::CATALOG[15],
    render_connector::rules::CATALOG[16],
    render_connector::rules::CATALOG[17],
    render_connector::rules::CATALOG[18],
    render_connector::rules::CATALOG[19],
    render_connector::rules::CATALOG[20],
    render_connector::rules::CATALOG[21],
    render_connector::rules::CATALOG[22],
    render_connector::rules::CATALOG[23],
    render_connector::rules::CATALOG[24],
    render_connector::rules::CATALOG[25],
    render_connector::rules::CATALOG[26],
    render_connector::rules::CATALOG[27],
    render_connector::rules::CATALOG[28],
    // DigitalOcean (32 rules)
    digitalocean_connector::rules::CATALOG[0],
    digitalocean_connector::rules::CATALOG[1],
    digitalocean_connector::rules::CATALOG[2],
    digitalocean_connector::rules::CATALOG[3],
    digitalocean_connector::rules::CATALOG[4],
    digitalocean_connector::rules::CATALOG[5],
    digitalocean_connector::rules::CATALOG[6],
    digitalocean_connector::rules::CATALOG[7],
    digitalocean_connector::rules::CATALOG[8],
    digitalocean_connector::rules::CATALOG[9],
    digitalocean_connector::rules::CATALOG[10],
    digitalocean_connector::rules::CATALOG[11],
    digitalocean_connector::rules::CATALOG[12],
    digitalocean_connector::rules::CATALOG[13],
    digitalocean_connector::rules::CATALOG[14],
    digitalocean_connector::rules::CATALOG[15],
    digitalocean_connector::rules::CATALOG[16],
    digitalocean_connector::rules::CATALOG[17],
    digitalocean_connector::rules::CATALOG[18],
    digitalocean_connector::rules::CATALOG[19],
    digitalocean_connector::rules::CATALOG[20],
    digitalocean_connector::rules::CATALOG[21],
    digitalocean_connector::rules::CATALOG[22],
    digitalocean_connector::rules::CATALOG[23],
    digitalocean_connector::rules::CATALOG[24],
    digitalocean_connector::rules::CATALOG[25],
    digitalocean_connector::rules::CATALOG[26],
    digitalocean_connector::rules::CATALOG[27],
    digitalocean_connector::rules::CATALOG[28],
    digitalocean_connector::rules::CATALOG[29],
    digitalocean_connector::rules::CATALOG[30],
    digitalocean_connector::rules::CATALOG[31],
    // MongoDB Atlas (25 rules)
    mongodb_atlas_connector::rules::CATALOG[0],
    mongodb_atlas_connector::rules::CATALOG[1],
    mongodb_atlas_connector::rules::CATALOG[2],
    mongodb_atlas_connector::rules::CATALOG[3],
    mongodb_atlas_connector::rules::CATALOG[4],
    mongodb_atlas_connector::rules::CATALOG[5],
    mongodb_atlas_connector::rules::CATALOG[6],
    mongodb_atlas_connector::rules::CATALOG[7],
    mongodb_atlas_connector::rules::CATALOG[8],
    mongodb_atlas_connector::rules::CATALOG[9],
    mongodb_atlas_connector::rules::CATALOG[10],
    mongodb_atlas_connector::rules::CATALOG[11],
    mongodb_atlas_connector::rules::CATALOG[12],
    mongodb_atlas_connector::rules::CATALOG[13],
    mongodb_atlas_connector::rules::CATALOG[14],
    mongodb_atlas_connector::rules::CATALOG[15],
    mongodb_atlas_connector::rules::CATALOG[16],
    mongodb_atlas_connector::rules::CATALOG[17],
    mongodb_atlas_connector::rules::CATALOG[18],
    mongodb_atlas_connector::rules::CATALOG[19],
    mongodb_atlas_connector::rules::CATALOG[20],
    mongodb_atlas_connector::rules::CATALOG[21],
    mongodb_atlas_connector::rules::CATALOG[22],
    mongodb_atlas_connector::rules::CATALOG[23],
    mongodb_atlas_connector::rules::CATALOG[24],
    intune::rules::CATALOG[0],
    intune::rules::CATALOG[1],
    intune::rules::CATALOG[2],
    intune::rules::CATALOG[3],
    jamf_pro::rules::CATALOG[0],
    jamf_pro::rules::CATALOG[1],
    kandji::rules::CATALOG[0],
    fleet::rules::CATALOG[0],
    personio::rules::CATALOG[0],
    hibob::rules::CATALOG[0],
    auth0::rules::CATALOG[0],
    tailscale::rules::CATALOG[0],
    sentinelone::rules::CATALOG[0],
    oci::rules::CATALOG[0],
    oci::rules::CATALOG[1],
    oci::rules::CATALOG[2],
    oci::rules::CATALOG[3],
    oci::rules::CATALOG[4],
    anthropic::rules::CATALOG[0],
    anthropic::rules::CATALOG[1],
    openai::rules::CATALOG[0],
    openai::rules::CATALOG[1],
    openai::rules::CATALOG[2],
    clerk::rules::CATALOG[0],
    doppler::rules::CATALOG[0],
    hetzner::rules::CATALOG[0],
    doppler::rules::CATALOG[1],
    hetzner::rules::CATALOG[1],
    hetzner::rules::CATALOG[2],
    hetzner::rules::CATALOG[3],
    hetzner::rules::CATALOG[4],
    terraform::rules::CATALOG[0],
    terraform::rules::CATALOG[1],
    terraform::rules::CATALOG[2],
    kubernetes::rules::CATALOG[0],
    kubernetes::rules::CATALOG[1],
    kubernetes::rules::CATALOG[2],
    kubernetes::rules::CATALOG[3],
    kubernetes::rules::CATALOG[4],
    sentry::rules::CATALOG[0],
    posthog::rules::CATALOG[0],
    posthog::rules::CATALOG[1],
    posthog::rules::CATALOG[2],
    posthog::rules::CATALOG[3],
    posthog::rules::CATALOG[4],
    posthog::rules::CATALOG[5],
    posthog::rules::CATALOG[6],
    posthog::rules::CATALOG[7],
    notion::rules::CATALOG[0],
    confluence::rules::CATALOG[0],
    zendesk::rules::CATALOG[0],
    ado::CATALOG[0],
    ado::CATALOG[1],
    ado::CATALOG[2],
    ado::CATALOG[3],
    ado::CATALOG[4],
    ado::CATALOG[5],
    ado::CATALOG[6],
    ado::CATALOG[7],
    ado::CATALOG[8],
    ado::CATALOG[9],
    ado::CATALOG[10],
    ado::CATALOG[11],
    bitbucket::CATALOG[0],
    bitbucket::CATALOG[1],
    bitbucket::CATALOG[2],
    bitbucket::CATALOG[3],
    bitbucket::CATALOG[4],
    bitbucket::CATALOG[5],
    bitbucket::CATALOG[6],
    bitbucket::CATALOG[7],
    bitbucket::CATALOG[8],
    gitlab::CATALOG[0],
    gitlab::CATALOG[1],
    gitlab::CATALOG[2],
    gitlab::CATALOG[3],
    crowdstrike_falcon::CATALOGS[0],
    crowdstrike_falcon::CATALOGS[1],
    crowdstrike_falcon::CATALOGS[2],
    crowdstrike_falcon::CATALOGS[3],
    crowdstrike_falcon::CATALOGS[4],
    crowdstrike_falcon::CATALOGS[5],
    microsoft_defender_endpoint::ALL_CATALOG[0],
    microsoft_defender_endpoint::ALL_CATALOG[1],
    microsoft_defender_endpoint::ALL_CATALOG[2],
    microsoft_defender_endpoint::ALL_CATALOG[3],
    microsoft_defender_endpoint::ALL_CATALOG[4],
    microsoft_defender_endpoint::ALL_CATALOG[5],
    datadog::CATALOG,
    knowbe4::CATALOG,
    onepassword::CATALOG[0],
    onepassword::CATALOG[1],
    pagerduty_connector::CATALOG[0],
    pagerduty_connector::CATALOG[1],
    pagerduty_connector::CATALOG[2],
    pagerduty_connector::CATALOG[3],
    bamboohr::CATALOG,
    deel::CATALOG,
    jira::CATALOG,
    jira::ACCESS_CATALOG,
    linear::CATALOG,
    linear::ACCESS_CATALOG,
    snyk::rules::CATALOG[0],
    snyk::rules::CATALOG[1],
    sophos_central::CATALOG,
    snowflake::CATALOG[0],
    snowflake::CATALOG[1],
    people_joins::CATALOG[0],
    people_joins::CATALOG[1],
    people_joins::CATALOG[2],
    tenable_vm::rules::CATALOG[0],
    tenable_vm::rules::CATALOG[1],
    qualys_vmdr::rules::CATALOG[0],
    qualys_vmdr::rules::CATALOG[1],
];

/// Rules whose recorded checks can be replayed offline.
///
/// Each connector's rules are added to one vector instead of chained into one iterator. The chain
/// is a single value that grows with every connector, and an unoptimized build gives each step of
/// building it, and each copy a caller makes of it, its own stack slot: building it alone took
/// over a megabyte of stack, and a test that replays several exports overflowed its thread's
/// stack. A vector's iterator is as small to move however many connectors ship.
pub fn replayable_rules() -> impl Iterator<Item = RuleIdentity> {
    let mut rules: Vec<RuleIdentity> = Vec::new();
    rules.extend([
        github::RULE,
        google::RULE,
        google::ADMIN_RULE,
        google_directory::ALL_USERS_2SV,
        google_directory::ALL_USERS_2SV_V1,
        google_directory::SUPER_ADMIN_COUNT,
        google_directory::SUPER_ADMIN_COUNT_V1,
        google_directory::ENFORCEMENT_POLICY,
        google_directory::ENFORCEMENT_POLICY_V1,
        google_directory::LEAVERS_SUSPENDED,
        google_directory::LEAVERS_SUSPENDED_V1,
        google_directory::alert_center::ALERT_CENTER_ALERTS_TRIAGED,
        google_directory::SYSTEM_ALERT_NOTIFICATIONS,
    ]);
    rules.extend(google_directory::essential_eight::RULES);
    rules.extend(google_directory::essential_eight::HISTORICAL_RULES);
    rules.extend(crate::email_domain::CATALOG.iter().map(|entry| entry.rule));
    rules.extend(crate::websites::CATALOG.iter().map(|entry| entry.rule));
    rules.extend(crate::azure::rules::RULES);
    rules.extend(azure::V1_RULES);
    rules.extend(azure::V2_RULES);
    rules.extend(gcp::RULES.iter().copied());
    rules.extend(gcp::V1_RULES);
    rules.extend(gcp::FIREWALL_V1_RULES);
    rules.extend(aws::ALL);
    rules.extend(aws::ESSENTIAL_EIGHT_V1);
    rules.extend(aws::permission_history());
    rules.extend(crate::entra::rules::RULES);
    rules.extend(entra::HISTORICAL_RULES);
    rules.extend([
        crate::okta_connector::rules::RULE,
        crate::okta_connector::log_streams::RULE,
    ]);
    rules.extend(crate::okta_connector::posture::RULES);
    rules.extend(crate::okta_connector::posture::HISTORICAL_RULES);
    rules.extend([
        crate::rippling::rules::RULE,
        crate::rippling::rules::RULE_V1,
    ]);
    rules.extend([crate::rippling::leavers::END_DATE_RULE]);
    rules.extend(intune::rules::RULES);
    rules.extend(intune::rules::V1_RULES);
    rules.extend(jamf_pro::rules::RULES);
    rules.extend(kandji::rules::RULES);
    rules.extend(fleet::rules::RULES);
    rules.extend(personio::rules::RULES);
    rules.extend(hibob::rules::RULES);
    rules.extend(auth0::rules::RULES);
    rules.extend(tailscale::rules::RULES);
    rules.extend(sentinelone::rules::RULES);
    rules.extend(oci::rules::RULES);
    rules.extend(anthropic::rules::RULES);
    rules.extend(openai::rules::RULES);
    rules.extend(clerk::rules::RULES);
    rules.extend(doppler::rules::RULES);
    rules.extend(hetzner::rules::RULES);
    rules.extend(terraform::rules::RULES);
    rules.extend(kubernetes::rules::RULES);
    rules.extend(sentry::rules::RULES);
    rules.extend(posthog::rules::RULES);
    rules.extend(notion::rules::RULES);
    rules.extend(confluence::rules::RULES);
    rules.extend(zendesk::rules::RULES);
    rules.extend(crate::crowdstrike_falcon::RULES);
    rules.extend([
        crate::datadog::RULE,
        crate::knowbe4::RULE,
        crate::bamboohr::RULE,
        crate::deel::RULE,
        crate::jira::RULE,
        crate::jira::RULE_V1,
        crate::jira::ACCESS_RULE,
    ]);
    rules.extend(crate::jira::LEGACY_PERMISSION_RULES);
    rules.extend([
        crate::linear::RULE,
        crate::linear::RULE_V2,
        crate::linear::RULE_V1,
        crate::linear::ACCESS_RULE,
    ]);
    rules.extend(crate::microsoft_defender_endpoint::ALL_RULES);
    rules.extend(pagerduty_connector::RULES);
    rules.extend(crate::onepassword::RULES);
    rules.extend(crate::onepassword::V1_RULES);
    rules.extend([
        slack::ADMINS_TWO_FACTOR,
        slack::MEMBERS_TWO_FACTOR,
        slack::OWNER_ADMIN_COUNT,
        slack::OWNER_ADMIN_COUNT_V1,
        slack::LEAVERS_DEACTIVATED,
    ]);
    rules.extend(crate::jumpcloud_connector::rules::RULES);
    rules.extend(crate::jumpcloud_connector::rules::V1_RULES);
    rules.extend(github_tests::rules::REPOSITORY_RULES);
    rules.push(github_tests::rules::CODE_SCANNING_V1);
    rules.push(github_tests::rules::SECRET_ALERTS_RESOLVED_V1);
    rules.extend(github_tests::rules::JUDGED_RULES);
    rules.extend(github_tests::rules::ORGANIZATION_RULES);
    rules.extend(supabase::ALL);
    rules.extend(supabase::V1_RULES);
    rules.extend(vercel::ALL);
    rules.extend(vercel::V1_RULES);
    rules.extend(cloudflare::RULES);
    rules.extend(cloudflare::V1_RULES);
    rules.extend(netlify::ALL);
    rules.extend(render_connector::rules::RULES.iter().copied());
    rules.extend(render_connector::rules::V1_RULES.iter().copied());
    rules.extend(digitalocean_connector::rules::RULES.iter().copied());
    rules.extend(digitalocean_connector::rules::V1_RULES.iter().copied());
    rules.extend(mongodb_atlas_connector::rules::RULES.iter().copied());
    rules.extend(mongodb_atlas_connector::rules::V1_RULES.iter().copied());
    rules.extend(ado::RULES);
    rules.extend(ado::LEGACY_PERMISSION_RULES);
    rules.extend(bitbucket::RULES);
    rules.extend(gitlab::RULES);
    rules.extend(gitlab::V1_RULES);
    rules.extend(snyk::rules::RULES);
    rules.extend([sophos_central::RULE]);
    rules.extend(people_joins::RULES);
    rules.extend(snowflake::RULES);
    rules.extend(snowflake::LEGACY_PERMISSION_RULES);
    rules.extend(tenable_vm::rules::RULES);
    rules.extend(qualys_vmdr::rules::RULES);
    rules.into_iter()
}

/// The settings each rule judges with, by rule. A rule with none has no Settings section.
pub fn rule_parameters() -> impl Iterator<Item = RuleParameters> {
    google_directory::PARAMETERS
        .into_iter()
        .chain([
            google_directory::LEAVERS_PARAMETERS,
            google_directory::alert_center::PARAMETERS,
            google_directory::SYSTEM_ALERT_NOTIFICATIONS_PARAMETERS,
            crate::rippling::rules::PARAMETERS,
            crate::datadog::PARAMETERS,
            crate::knowbe4::PARAMETERS,
            crate::jira::PARAMETERS,
            crate::jira::ACCESS_PARAMETERS,
            crate::linear::PARAMETERS,
            crate::linear::ACCESS_PARAMETERS,
            crate::okta_connector::log_streams::PARAMETERS,
            slack::LEAVERS_PARAMETERS,
            slack::OWNER_ADMIN_COUNT_PARAMETERS,
        ])
        .chain(crate::okta_connector::posture::PARAMETERS)
        .chain(crate::microsoft_defender_endpoint::ALL_PARAMETERS)
        .chain(google_directory::essential_eight::PARAMETERS)
        .chain(entra::PARAMETERS)
        .chain(entra::M365_PARAMETERS)
        .chain(entra::IDENTITY_PROTECTION_PARAMETERS)
        .chain([entra::LEAVERS_PARAMETERS, entra::USERS_MFA_PARAMETERS])
        .chain(intune::rules::PARAMETERS)
        .chain(jamf_pro::rules::PARAMETERS)
        .chain(kandji::rules::PARAMETERS)
        .chain(fleet::rules::PARAMETERS)
        .chain(personio::rules::PARAMETERS)
        .chain(hibob::rules::PARAMETERS)
        .chain(auth0::rules::PARAMETERS)
        .chain(tailscale::rules::PARAMETERS)
        .chain(sentinelone::rules::PARAMETERS)
        .chain(oci::rules::PARAMETERS)
        .chain(anthropic::rules::PARAMETERS)
        .chain(openai::rules::PARAMETERS)
        .chain(clerk::rules::PARAMETERS)
        .chain(doppler::rules::PARAMETERS)
        .chain(hetzner::rules::PARAMETERS)
        .chain(terraform::rules::PARAMETERS)
        .chain(sentry::rules::PARAMETERS)
        .chain(notion::rules::PARAMETERS)
        .chain(confluence::rules::PARAMETERS)
        .chain(zendesk::rules::PARAMETERS)
        .chain([github::EMERGENCY_PARAMETERS])
        .chain(github_tests::rules::PARAMETERS)
        .chain(aws::PARAMETERS)
        .chain(aws::IDENTITY_CENTER_PARAMETERS)
        .chain(gcp::PARAMETERS)
        .chain(azure::PARAMETERS)
        .chain(jumpcloud_connector::rules::PARAMETERS)
        .chain(supabase::PARAMETERS)
        .chain(vercel::PARAMETERS)
        .chain(cloudflare::PARAMETERS)
        .chain(netlify::PARAMETERS)
        .chain(ado::PARAMETERS)
        .chain(bitbucket::PARAMETERS)
        .chain(gitlab::PARAMETERS)
        .chain(pagerduty_connector::PARAMETERS)
        .chain(snyk::rules::PARAMETERS)
        .chain([sophos_central::PARAMETERS])
        .chain(crate::onepassword::ALL_PARAMETERS)
        .chain(crate::crowdstrike_falcon::ALL_PARAMETERS)
        .chain(people_joins::PARAMETERS)
        .chain([snowflake::rules::LEAVERS_PARAMETERS])
        .chain(tenable_vm::rules::PARAMETERS)
        .chain(qualys_vmdr::rules::PARAMETERS)
}

/// The parameters of `rule_id`, or none.
pub fn parameters(rule_id: &str) -> Option<RuleParameters> {
    rule_parameters().find(|rule| rule.rule_id == rule_id)
}

/// Explicit parameter input metadata registered by connector crates whose controls, bounds, or
/// allowed options extend [`ParameterInput::default_for`].
pub fn rule_parameter_inputs() -> impl Iterator<Item = RuleParameterInput> {
    aws::PARAMETER_INPUTS
        .iter()
        .chain(sentry::rules::PARAMETER_INPUTS)
        .chain(hibob::rules::PARAMETER_INPUTS)
        .chain(aws::IDENTITY_CENTER_PARAMETER_INPUTS)
        .chain(gcp::PARAMETER_INPUTS)
        .chain(azure::PARAMETER_INPUTS)
        .chain(entra::PARAMETER_INPUTS)
        .chain(entra::M365_PARAMETER_INPUTS)
        .chain(entra::IDENTITY_PROTECTION_PARAMETER_INPUTS)
        .chain(google_directory::LEAVERS_PARAMETER_INPUTS)
        .chain(google_directory::essential_eight::PARAMETER_INPUTS)
        .chain(google_directory::alert_center::PARAMETER_INPUTS)
        .chain(datadog::PARAMETER_INPUTS)
        .chain(knowbe4::PARAMETER_INPUTS)
        .chain(onepassword::PARAMETER_INPUTS)
        .chain(pagerduty_connector::PARAMETER_INPUTS)
        .chain(crate::jira::PARAMETER_INPUTS)
        .chain(crate::linear::PARAMETER_INPUTS)
        .chain(snyk::rules::PARAMETER_INPUTS)
        .chain(sophos_central::PARAMETER_INPUTS)
        .chain(okta_connector::log_streams::PARAMETER_INPUTS)
        .chain(okta_connector::posture::PARAMETER_INPUTS)
        .chain(microsoft_defender_endpoint::alerts_triaged::PARAMETER_INPUTS)
        .chain(microsoft_defender_endpoint::asset_discovery::PARAMETER_INPUTS)
        .chain(microsoft_defender_endpoint::incidents_handled::PARAMETER_INPUTS)
        .chain(microsoft_defender_endpoint::edr_telemetry::PARAMETER_INPUTS)
        .chain(microsoft_defender_endpoint::vuln_freshness::PARAMETER_INPUTS)
        .chain(crate::crowdstrike_falcon::PARAMETER_INPUTS)
        .chain(ado::PARAMETER_INPUTS)
        .chain(people_joins::PARAMETER_INPUTS)
        .chain(snowflake::rules::PARAMETER_INPUTS)
        .chain(tenable_vm::rules::PARAMETER_INPUTS)
        .chain(qualys_vmdr::rules::PARAMETER_INPUTS)
        .copied()
}

/// UI control, numeric bounds, and allowed options for `parameter` of `rule_id`.
pub fn parameter_input(rule_id: &str, parameter: &Parameter) -> ParameterInput {
    rule_parameter_inputs()
        .find(|entry| entry.rule_id == rule_id && entry.key == parameter.key)
        .map_or_else(
            || ParameterInput::default_for(parameter),
            |entry| entry.input,
        )
}

/// The rules whose replay judges their recorded inputs again with their recorded settings.
pub fn replay_judges() -> Vec<Judge> {
    google_directory::JUDGES
        .into_iter()
        .chain([
            google_directory::LEAVERS_JUDGE,
            google_directory::LEAVERS_JUDGE_V1,
            google_directory::alert_center::JUDGE,
            google_directory::SYSTEM_ALERT_NOTIFICATIONS_JUDGE,
            crate::rippling::rules::JUDGE,
            crate::datadog::JUDGE,
            crate::knowbe4::JUDGE,
            crate::jira::JUDGE,
            crate::jira::JUDGE_V1,
            crate::jira::ACCESS_JUDGE,
            crate::linear::JUDGE,
            crate::linear::JUDGE_V2,
            crate::linear::JUDGE_V1,
            crate::linear::ACCESS_JUDGE,
            crate::okta_connector::log_streams::JUDGE,
            slack::LEAVERS_JUDGE,
            slack::OWNER_ADMIN_COUNT_JUDGE,
        ])
        .chain(crate::okta_connector::posture::JUDGES)
        .chain(crate::microsoft_defender_endpoint::ALL_JUDGES)
        .chain(google_directory::essential_eight::JUDGES)
        .chain(google_directory::essential_eight::HISTORICAL_JUDGES)
        .chain(entra::JUDGES)
        .chain(entra::HISTORICAL_JUDGES)
        .chain(entra::M365_JUDGES)
        .chain(entra::IDENTITY_PROTECTION_JUDGES)
        .chain([entra::LEAVERS_JUDGE, entra::USERS_MFA_JUDGE])
        .chain(intune::rules::JUDGES)
        .chain(jamf_pro::rules::JUDGES)
        .chain(kandji::rules::JUDGES)
        .chain(fleet::rules::JUDGES)
        .chain(personio::rules::JUDGES)
        .chain(hibob::rules::JUDGES)
        .chain(auth0::rules::JUDGES)
        .chain(tailscale::rules::JUDGES)
        .chain(sentinelone::rules::JUDGES)
        .chain(oci::rules::JUDGES)
        .chain(anthropic::rules::JUDGES)
        .chain(openai::rules::JUDGES)
        .chain(clerk::rules::JUDGES)
        .chain(doppler::rules::JUDGES)
        .chain(hetzner::rules::JUDGES)
        .chain(terraform::rules::JUDGES)
        .chain(kubernetes::rules::JUDGES)
        .chain(sentry::rules::JUDGES)
        .chain(posthog::rules::JUDGES)
        .chain(notion::rules::JUDGES)
        .chain(confluence::rules::JUDGES)
        .chain(zendesk::rules::JUDGES)
        .chain(github_tests::rules::JUDGES)
        .chain(aws::JUDGES)
        .chain(aws::IDENTITY_CENTER_JUDGES)
        .chain(gcp::JUDGES)
        .chain(azure::JUDGES)
        .chain(azure::HISTORICAL_JUDGES)
        .chain(jumpcloud_connector::rules::JUDGES)
        .chain(supabase::JUDGES)
        .chain(vercel::JUDGES)
        .chain(cloudflare::JUDGES)
        .chain(netlify::JUDGES)
        .chain(ado::JUDGES)
        .chain(bitbucket::JUDGES)
        .chain(gitlab::JUDGES)
        .chain(pagerduty_connector::JUDGES)
        .chain(snyk::rules::JUDGES)
        .chain([sophos_central::JUDGE])
        .chain(crate::onepassword::JUDGES)
        .chain(crate::crowdstrike_falcon::JUDGES)
        .chain(people_joins::JUDGES)
        .chain(snowflake::JUDGES)
        .chain(tenable_vm::rules::JUDGES)
        .chain(qualys_vmdr::rules::JUDGES)
        .collect()
}

/// A defect in catalog data, or a disagreement between the catalog and the starter control
/// library. Any problem stops the API from starting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CatalogProblem {
    DuplicateRule(&'static str),
    MissingVersion(&'static str),
    CurrentVersionMismatch(&'static str),
    DuplicateVersion(&'static str),
    /// A library entry names a rule version the catalog does not describe, so its codes
    /// reach no catalog rule.
    UnknownRule {
        rule: String,
        entry: String,
        codes: Vec<String>,
    },
    /// No library entry names the rule, so it would list no intended control.
    UnnamedRule(&'static str),
}

/// One code as `framework/edition identifier`, the form startup errors name codes in.
fn code(requirement: &RequirementRef) -> String {
    format!(
        "{}/{} {}",
        requirement.framework, requirement.edition, requirement.identifier
    )
}

impl fmt::Display for CatalogProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateRule(rule) => write!(formatter, "{rule} is listed twice"),
            Self::MissingVersion(rule) => write!(formatter, "{rule} describes no version"),
            Self::CurrentVersionMismatch(rule) => {
                write!(
                    formatter,
                    "{rule} does not describe the version it runs first"
                )
            }
            Self::DuplicateVersion(version) => write!(formatter, "{version} is described twice"),
            Self::UnknownRule { rule, entry, codes } => write!(
                formatter,
                "starter entry {entry} names {rule}, which the test catalog does not describe, for {}",
                codes.join(", ")
            ),
            Self::UnnamedRule(rule) => write!(
                formatter,
                "{rule} is named by no starter entry, so no control is meant for it"
            ),
        }
    }
}

/// Checks the catalog on its own and against the starter control library: every rule the
/// library names is in the catalog, and every catalog rule is named by at least one library
/// entry. The codes a library entry maps to are the library's own check.
pub fn validate(rules: &[CatalogRule], library: &Library) -> Result<(), Vec<CatalogProblem>> {
    let mut problems = Vec::new();
    let mut seen = HashSet::new();
    for entry in rules {
        let id = entry.rule.id;
        if !seen.insert(id) {
            problems.push(CatalogProblem::DuplicateRule(id));
        }
        match entry.versions.first() {
            None => problems.push(CatalogProblem::MissingVersion(id)),
            Some(current) if current.version != entry.rule.version => {
                problems.push(CatalogProblem::CurrentVersionMismatch(id));
            }
            Some(_) => {}
        }
        let mut versions = HashSet::new();
        for version in entry.versions {
            if !versions.insert(version.version) {
                problems.push(CatalogProblem::DuplicateVersion(version.version));
            }
        }
        if entry.starter_entries(library).next().is_none() {
            problems.push(CatalogProblem::UnnamedRule(id));
        }
    }
    for entry in &library.entries {
        for rule in entry.named_rules() {
            if find_version(rules, rule).is_none() {
                problems.push(CatalogProblem::UnknownRule {
                    rule: rule.to_owned(),
                    entry: entry.id.clone(),
                    codes: entry_requirements(entry).iter().map(code).collect(),
                });
            }
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// Refuses to start, and refuses to print the API contract, when a shipped framework pack, the
/// shipped test catalog, the shipped starter control library or the shipped direct test
/// mappings are invalid, or they disagree. A refused pack is named first, so a library entry or
/// a mapping that cites it does not hide why it is missing.
pub fn ensure_shipped_valid() -> io::Result<()> {
    let problems: Vec<String> = [
        catalogue::require_valid().err(),
        ensure_valid(SHIPPED, library::SHIPPED).err(),
        ensure_direct_valid(SHIPPED, direct::SHIPPED_FILE).err(),
    ]
    .into_iter()
    .flatten()
    .map(|error| error.to_string())
    .collect();
    if problems.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(problems.join("; ")))
    }
}

/// The check of the direct mapping file that runs before the API starts: every rule it names is
/// a catalog rule and every code a mappable requirement of a shipped pack, so an unknown pack or
/// requirement stops the start.
pub(crate) fn ensure_direct_valid(rules: &[CatalogRule], direct_file: &str) -> io::Result<()> {
    direct::parse(direct_file, rules)
        .map(drop)
        .map_err(|problems| {
            io::Error::other(format!(
                "The shipped test requirement mappings are invalid: {}",
                problems.join("; ")
            ))
        })
}

/// The one check of the catalog and the library file that runs before the API starts. It
/// reads the library as written and runs the catalog's cross-check and the library's own
/// check together, so the error lists every problem, each naming the entry, the rule and
/// the codes involved, whichever check finds it.
pub fn ensure_valid(rules: &[CatalogRule], library_file: &str) -> io::Result<()> {
    let library = library::deserialize(library_file).map_err(|problems| {
        io::Error::other(format!(
            "The shipped starter control library failed validation: {}",
            problems.join("; ")
        ))
    })?;
    let mut problems: Vec<String> = validate(rules, &library)
        .err()
        .iter()
        .flatten()
        .map(ToString::to_string)
        .collect();
    problems.extend(
        library::validate(library, catalogue::all())
            .err()
            .into_iter()
            .flatten(),
    );
    if problems.is_empty() {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "The shipped test catalog and starter control library are invalid: {}",
        problems.join("; ")
    )))
}

/// Every code a library entry maps to, in the library's order.
fn entry_requirements(entry: &LibraryEntry) -> Vec<RequirementRef<'_>> {
    entry
        .mappings
        .iter()
        .flat_map(|mapping| {
            mapping
                .requirements
                .iter()
                .map(|identifier| RequirementRef {
                    framework: &mapping.framework,
                    edition: &mapping.edition,
                    identifier,
                })
        })
        .collect()
}

pub fn find<'a>(rules: &'a [CatalogRule], rule_id: &str) -> Option<&'a CatalogRule> {
    rules.iter().find(|entry| entry.rule.id == rule_id)
}

/// The rule that a rule identifier with its version names: any version described.
fn find_version<'a>(rules: &'a [CatalogRule], identifier: &str) -> Option<&'a CatalogRule> {
    rules.iter().find(|entry| entry.knows_version(identifier))
}

/// The shipped rule that a rule identifier with its version, such as
/// `github.change-approval@1`, names: any version this release describes.
pub fn rule_of(identifier: &str) -> Option<&'static CatalogRule> {
    find_version(SHIPPED, identifier)
}

/// Whether the shipped email domain rule reads a listed domain that sends mail (`true`) or a
/// parked one (`false`). A rule of another source reads neither.
pub fn reads_email_domain(rule_id: &str, sends_mail: bool) -> bool {
    crate::email_domain::rules::ALL
        .into_iter()
        .find(|rule| rule.identity().id == rule_id)
        .is_some_and(|rule| rule.reads(sends_mail))
}

/// What the starter library says about a catalog rule.
pub trait LibraryRule {
    /// Starter library entries whose automated rule is a version of this rule: the controls
    /// the rule is meant to evidence once they are adopted. The requirements those entries map
    /// to are not requirements the rule supports.
    fn starter_entries<'a>(&self, library: &'a Library) -> impl Iterator<Item = &'a LibraryEntry>;
}

impl LibraryRule for CatalogRule {
    fn starter_entries<'a>(&self, library: &'a Library) -> impl Iterator<Item = &'a LibraryEntry> {
        library
            .entries
            .iter()
            .filter(|entry| entry.named_rules().any(|named| self.knows_version(named)))
    }
}
