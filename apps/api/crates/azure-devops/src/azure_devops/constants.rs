//! Published Microsoft Azure DevOps Services constants, API versions, read-only scopes, and
//! documented limits. Every fixed value cites its official Microsoft Learn reference.

/// Microsoft Entra ID public cloud sign-in host.
/// https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow
pub(crate) const ENTRA_LOGIN_HOST: &str = "https://login.microsoftonline.com";

/// Scope requested from Microsoft Entra ID when calling Azure DevOps REST APIs with a service
/// principal or managed identity bearer token.
/// https://learn.microsoft.com/en-us/azure/devops/integrate/get-started/authentication/service-principal-managed-identity?view=azure-devops
pub(crate) const ADO_ENTRA_SCOPE: &str = "https://app.vssps.visualstudio.com/.default";

/// Azure DevOps Services Microsoft Entra application/resource ID used for managed identity IMDS
/// token requests.
/// https://learn.microsoft.com/en-us/azure/devops/integrate/get-started/authentication/service-principal-managed-identity?view=azure-devops
pub(crate) const ADO_ENTRA_RESOURCE_ID: &str = "499b84ac-1321-427f-aa17-267ca6975798";

/// Azure Instance Metadata Service (IMDS) managed identity token endpoint.
/// https://learn.microsoft.com/en-us/azure/devops/integrate/get-started/authentication/service-principal-managed-identity?view=azure-devops
pub(crate) const IMDS_TOKEN_URL: &str = "http://169.254.169.254/metadata/identity/oauth2/token";

/// IMDS API version for managed identity bearer tokens.
/// https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/how-to-use-vm-token
pub(crate) const IMDS_API_VERSION: &str = "2018-02-01";

/// Lifetime of a signed Entra certificate client assertion, matching MSAL and `crates/entra`.
pub(crate) const ASSERTION_LIFETIME_MINUTES: i64 = 10;

/// Core, Git, Policy, and Security Azure DevOps Services host.
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-requests/get-pull-requests?view=azure-devops-rest-7.1
pub(crate) const DEV_AZURE_HOST: &str = "https://dev.azure.com";

/// Azure DevOps Graph host (groups, memberships, users, service principals).
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/graph/groups/list?view=azure-devops-rest-7.1
pub(crate) const VSSPS_HOST: &str = "https://vssps.dev.azure.com";

/// Azure DevOps Member Entitlement Management host (user entitlements).
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/memberentitlementmanagement/user-entitlements/search-user-entitlements?view=azure-devops-rest-7.1
pub(crate) const VSAEX_HOST: &str = "https://vsaex.dev.azure.com";

/// Azure DevOps Audit Service host (audit log query and audit streams).
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/audit/audit-log/query?view=azure-devops-rest-7.1
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/audit/streams/query-all-streams?view=azure-devops-rest-7.1
pub(crate) const AUDIT_HOST: &str = "https://auditservice.dev.azure.com";

/// GitHub Advanced Security for Azure DevOps host (enablement and alerts).
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/advancedsecurity/alerts/list?view=azure-devops-rest-7.2
pub(crate) const ADVSEC_HOST: &str = "https://advsec.dev.azure.com";

/// Stable Azure DevOps Services REST API version 7.1 (Git, Projects, Policy, User Entitlements).
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-requests/get-pull-requests?view=azure-devops-rest-7.1
pub(crate) const API_VERSION_7_1: &str = "7.1";

/// Preview Azure DevOps Services REST API version 7.1-preview.1 (Graph, Audit Log, Audit Streams).
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/graph/groups/list?view=azure-devops-rest-7.1
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/graph/service-principals/get?view=azure-devops-rest-7.1
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/audit/audit-log/query?view=azure-devops-rest-7.1
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/audit/streams/query-all-streams?view=azure-devops-rest-7.1
pub(crate) const API_VERSION_7_1_PREVIEW_1: &str = "7.1-preview.1";

/// Preview Azure DevOps Advanced Security Alerts REST API version 7.2-preview.1.
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/advancedsecurity/alerts/list?view=azure-devops-rest-7.2
pub(crate) const API_VERSION_7_2_PREVIEW_1: &str = "7.2-preview.1";

/// Preview Azure DevOps Advanced Security Enablement REST API version 7.2-preview.3.
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/advancedsecurity/repo-enablement/get?view=azure-devops-rest-7.2
pub(crate) const API_VERSION_7_2_PREVIEW_3: &str = "7.2-preview.3";

/// Maximum Azure DevOps organization name length: Microsoft Learn states organization names must
/// be "under 50 Unicode characters", using only English ASCII letters, numbers, and hyphens,
/// starting and ending with a letter or number (error `VS850015`).
/// https://learn.microsoft.com/en-us/azure/devops/organizations/accounts/create-organization?view=azure-devops
pub(crate) const MAX_ORGANIZATION_LEN: usize = 49;

/// Maximum DNS domain name length per RFC 1035 / Microsoft Entra verified domain naming.
/// https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow
pub(crate) const MAX_ENTRA_DOMAIN_LEN: usize = 253;

/// Maximum DNS label length per RFC 1035.
pub(crate) const MAX_ENTRA_DOMAIN_LABEL_LEN: usize = 63;

/// Maximum Git ref name length accepted by `normalize_ref_name` (matching `valid_short_text`).
pub(crate) const MAX_REF_NAME_LEN: usize = 256;

/// Documented default `$top` page size on Azure DevOps `Pull Requests - Get Pull Requests` and
/// `Projects - List`.
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-requests/get-pull-requests?view=azure-devops-rest-7.1
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/core/projects/list?view=azure-devops-rest-7.1
pub(crate) const DEFAULT_TOP_PAGE_SIZE: usize = 100;

/// Maximum documented Azure DevOps rate-limit delay in seconds (Microsoft documents delays up to
/// 30 seconds and a `Retry-After` response header).
/// https://learn.microsoft.com/en-us/azure/devops/integrate/concepts/rate-limits?view=azure-devops
pub(crate) const MAX_RETRY_AFTER_SECONDS: u64 = 30;

/// Floor on HTTP 429 retry backoff so `Retry-After: 0` or a past HTTP-date never tight-loops.
/// Matches `open_compliance_core::http_defaults::BACKOFF_UNIT` (1 second).
pub(crate) const MIN_RETRY_AFTER_SECONDS: u64 = 1;

/// Maximum retry attempts after HTTP 429 on a single request during a collection run before
/// surfacing `RateLimited`.
pub(crate) const MAX_RATE_LIMIT_RETRIES: u8 = 3;

/// Documented Azure DevOps audit log retention period (90 days).
/// https://learn.microsoft.com/en-us/azure/devops/organizations/audit/azure-devops-auditing?view=azure-devops
pub(crate) const AUDIT_RETENTION_DAYS: u16 = 90;

/// How recent an audit entry must be to show that auditing is on. Entries written before auditing
/// was turned off stay for [`AUDIT_RETENTION_DAYS`], so an older one says nothing about today.
/// Reading the audit log is itself an audited action (`AuditLog.AccessLog`), so with auditing on,
/// the connector's previous run leaves an entry even in an organisation where nothing else happens:
/// one day more than the longest schedule (168 hours) keeps that entry inside the window.
/// https://learn.microsoft.com/en-us/azure/devops/organizations/audit/auditing-events?view=azure-devops
pub(crate) const AUDIT_ACTIVITY_DAYS: u16 = 8;

/// Minimal `batchSize` used when probing `GET /_apis/audit/auditlog` solely to check whether
/// organisation auditing is enabled (never reading full audit log event payloads).
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/audit/audit-log/query?view=azure-devops-rest-7.1
pub(crate) const AUDIT_LOG_PROBE_BATCH_SIZE: &str = "1";

/// The `consumerType` identifiers the `required_consumer_types` setting offers. Microsoft names the
/// Audit Stream targets by their portal labels, and its REST page shows `consumerType` only as
/// `Splunk` in a sample; no Microsoft page or captured response confirms `AzureMonitorLogs` or
/// `EventGrid` as `consumerType` values.
/// https://learn.microsoft.com/en-us/azure/devops/organizations/audit/auditing-streaming?view=azure-devops
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/audit/streams/query-all-streams?view=azure-devops-rest-7.1
pub(crate) const AUDIT_STREAM_CONSUMER_TYPES: [&str; 3] =
    ["AzureMonitorLogs", "Splunk", "EventGrid"];

/// Documented Azure DevOps `AuditStreamStatus` enumeration values.
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/audit/streams/query-all-streams?view=azure-devops-rest-7.1
pub(crate) const AUDIT_STREAM_STATUS_UNKNOWN: &str = "unknown";
pub(crate) const AUDIT_STREAM_STATUS_ENABLED: &str = "enabled";
pub(crate) const AUDIT_STREAM_STATUS_DISABLED_BY_USER: &str = "disabledByUser";
pub(crate) const AUDIT_STREAM_STATUS_DISABLED_BY_SYSTEM: &str = "disabledBySystem";
pub(crate) const AUDIT_STREAM_STATUS_DELETED: &str = "deleted";
pub(crate) const AUDIT_STREAM_STATUS_BACKFILLING: &str = "backfilling";

/// Policy type GUID for "Minimum approval count" branch policy.
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/policy/configurations/create?view=azure-devops-rest-7.1
pub(crate) const MIN_APPROVAL_COUNT_POLICY_TYPE_ID: &str = "fa4e907d-c16b-4a4c-9dfa-4906e5d171dd";

/// AuditLog security namespace GUID for optional permission checking.
/// https://learn.microsoft.com/en-us/azure/devops/organizations/security/namespace-reference?view=azure-devops
pub(crate) const AUDIT_LOG_NAMESPACE_ID: &str = "a6cc6381-a1ca-4b36-b3c1-4e65211e82b6";

/// Security token evaluated against [`AUDIT_LOG_NAMESPACE_ID`].
/// https://learn.microsoft.com/en-us/azure/devops/organizations/security/namespace-reference?view=azure-devops
pub(crate) const AUDIT_LOG_TOKEN: &str = "/AllPermissions";

/// Action name for reading the audit log in [`AUDIT_LOG_NAMESPACE_ID`].
/// https://learn.microsoft.com/en-us/azure/devops/organizations/security/namespace-reference?view=azure-devops
pub(crate) const AUDIT_LOG_READ_ACTION: &str = "Read";

/// Suffix of the organisation-scoped Project Collection Administrators group `principalName`:
/// `[{organization}]\Project Collection Administrators` with `origin == "vsts"`.
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/graph/groups/list?view=azure-devops-rest-7.1
pub(crate) const PCA_PRINCIPAL_NAME_SUFFIX: &str = "\\Project Collection Administrators";

/// Descriptor prefix for Microsoft Entra service principals in Azure DevOps Graph.
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/graph/service-principals/get?view=azure-devops-rest-7.1
pub(crate) const GRAPH_SERVICE_PRINCIPAL_PREFIX: &str = "aadsp.";

/// Continuation token response header documented across Policy, Graph, Projects, and AdvSec APIs.
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/graph/groups/list?view=azure-devops-rest-7.1
pub(crate) const CONTINUATION_TOKEN_HEADER: &str = "x-ms-continuationtoken";

/// Azure DevOps PR reviewer vote values from `IdentityRefWithVote`.
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-requests/get-pull-requests?view=azure-devops-rest-7.1
pub(crate) const VOTE_APPROVED: i32 = 10;
pub(crate) const VOTE_APPROVED_WITH_SUGGESTIONS: i32 = 5;
pub(crate) const VOTE_NO_VOTE: i32 = 0;
pub(crate) const VOTE_WAITING_FOR_AUTHOR: i32 = -5;
pub(crate) const VOTE_REJECTED: i32 = -10;

/// Valid documented `IdentityRefWithVote.vote` values.
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-requests/get-pull-requests?view=azure-devops-rest-7.1
pub(crate) const VALID_VOTES: [i32; 5] = [
    VOTE_APPROVED,
    VOTE_APPROVED_WITH_SUGGESTIONS,
    VOTE_NO_VOTE,
    VOTE_WAITING_FOR_AUTHOR,
    VOTE_REJECTED,
];

/// Read-only scopes used across the Azure DevOps tests. `vso.tokenadministration` is explicitly
/// excluded because it can revoke tokens, and no write scope is ever requested.
/// https://learn.microsoft.com/en-us/azure/devops/integrate/get-started/authentication/oauth?view=azure-devops
pub(crate) const SCOPE_CODE: &str = "vso.code";
pub(crate) const SCOPE_PROJECT: &str = "vso.project";
pub(crate) const SCOPE_GRAPH: &str = "vso.graph";
pub(crate) const SCOPE_MEMBER_ENTITLEMENT: &str = "vso.memberentitlementmanagement";
pub(crate) const SCOPE_AUDIT_LOG: &str = "vso.auditlog";
pub(crate) const SCOPE_ADVSEC: &str = "vso.advsec";

/// Azure DevOps fine-grained permissions paired with the scopes above.
/// https://learn.microsoft.com/en-us/azure/devops/organizations/audit/azure-devops-auditing?view=azure-devops
/// https://learn.microsoft.com/en-us/azure/devops/repos/security/github-advanced-security-permissions?view=azure-devops
pub(crate) const PERM_VIEW_AUDIT_LOG: &str = "View audit log";
pub(crate) const PERM_ADVSEC_VIEW_ALERTS: &str = "Advanced Security: view alerts";

/// Missing-permission labels reused by `client.rs` (kept in lockstep with the `SCOPE_*`
/// and `PERM_*` constants above).
pub(crate) const SCOPE_PROJECTS_READ: &str = SCOPE_PROJECT;
pub(crate) const SCOPE_AUDIT_LOG_READ: &str = "vso.auditlog and View audit log permission";
pub(crate) const SCOPE_ADVSEC_ALERTS_READ: &str =
    "vso.advsec and Advanced Security: view alerts permission";

/// Scope purposes shown in connection details and setup documentation.
pub(crate) const SCOPE_PURPOSES: [(&str, &str); 8] = [
    (
        SCOPE_CODE,
        "Read repositories, completed pull requests and their labels, and branch policy configurations.",
    ),
    (
        SCOPE_PROJECT,
        "List organisation projects and read project visibility.",
    ),
    (
        SCOPE_GRAPH,
        "List groups, expand group memberships, and resolve user and service principal descriptors for Project Collection Administrators.",
    ),
    (
        SCOPE_MEMBER_ENTITLEMENT,
        "Read user entitlements, access levels, status, and account identifiers for HR people linking.",
    ),
    (
        SCOPE_AUDIT_LOG,
        "Query the organisation audit log and list its audit streams.",
    ),
    (
        PERM_VIEW_AUDIT_LOG,
        "Azure DevOps permission paired with vso.auditlog to read the audit log and streams (Manage audit streams is not requested).",
    ),
    (
        SCOPE_ADVSEC,
        "Read GitHub Advanced Security enablement settings and active dependency, code, and secret alerts (marked high privilege by Microsoft, read-only).",
    ),
    (
        PERM_ADVSEC_VIEW_ALERTS,
        "Azure DevOps permission paired with vso.advsec to list Advanced Security alerts (Contributors hold it by default).",
    ),
];
