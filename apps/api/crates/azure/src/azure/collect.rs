//! Reads one subscription for the shipped tests: its identity first, then each listing the
//! tests evaluate, each read once and to its last page.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fmt::Write,
};

use chrono::{DateTime, Duration, Utc};
use serde_json::Value;

#[cfg(test)]
use super::groups::GroupContext;
use super::{
    groups::{GroupMembers, GroupRun},
    rules::EssentialEightSettings,
    source::{
        Fetch, GRAPH, Listing, RESOURCE_MANAGER, SourceError, list_all, query_resource_graph,
    },
};

/// API versions of the reads, verified against Microsoft Learn REST API references.
pub const SUBSCRIPTIONS_API: &str = "2022-12-01";
pub const PRICINGS_API: &str = "2024-01-01";
pub const SECURITY_CONTACTS_API: &str = "2023-12-01-preview";
pub const STORAGE_API: &str = "2026-09-01";
pub const NETWORK_API: &str = "2026-03-01";
pub const SQL_API: &str = "2025-01-01";
pub const KEY_VAULT_API: &str = "2024-11-01";
pub const DIAGNOSTIC_SETTINGS_API: &str = "2021-05-01-preview";
pub const PERMISSIONS_API: &str = "2022-04-01";
pub const ASSESSMENTS_API: &str = "2020-01-01";
pub const SUB_ASSESSMENTS_API: &str = "2019-01-01-preview";
pub const COMPUTE_API: &str = "2026-04-01";
pub const GUEST_CONFIG_API: &str = "2024-04-05";
pub const MONITOR_DCR_API: &str = "2024-03-11";
/// Recovery Services vaults and Recovery Services Backup sub-endpoints (`/vaults`,
/// `/backupPolicies`, `/backupProtectedItems`, `/backupJobs`, `/backupResourceGuardProxies`,
/// `/backupstorageconfig/vaultstorageconfig`), Microsoft Learn REST reference `2025-02-01`.
pub const RECOVERY_SERVICES_API: &str = "2025-02-01";
/// Data Protection backup vaults and sub-endpoints (`Microsoft.DataProtection/backupVaults`),
/// Microsoft Learn REST reference `2026-07-01`.
pub const DATA_PROTECTION_API: &str = "2026-07-01";
pub const WEB_APPS_API: &str = "2024-11-01";
pub const AKS_API: &str = "2025-05-01";

/// Azure Resource Graph KQL query for pending OS software patches (Update Manager).
pub(crate) const PATCH_SOFTWARE_PATCHES_QUERY: &str = "patchassessmentresources | where type =~ 'microsoft.compute/virtualmachines/patchassessmentresults/softwarepatches' | project id, type, properties";

/// Azure Resource Graph KQL query for latest VM OS patch assessment records (Update Manager).
pub(crate) const PATCH_ASSESSMENT_RESULTS_QUERY: &str = "patchassessmentresources | where type =~ 'microsoft.compute/virtualmachines/patchassessmentresults' | project id, type, properties";

/// The state Azure reports for a subscription the tests can read.
const ENABLED: &str = "Enabled";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Subscription {
    pub(crate) id: String,
    pub(crate) name: String,
}

/// Why a configured subscription is not read at all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Azure did not return the subscription to this identity.
    Unreadable(SourceError),
    /// The subscription belongs to another tenant than the configured one.
    OtherTenant,
    /// The subscription is not Enabled (for example Disabled, Warned or PastDue).
    NotEnabled(String),
}

impl Refusal {
    pub(crate) fn describe(&self) -> String {
        match self {
            Self::Unreadable(error) => {
                format!("The subscription could not be read: {}.", error.describe())
            }
            Self::OtherTenant => {
                "The subscription belongs to another tenant than the configured one, so it was not read.".to_owned()
            }
            Self::NotEnabled(state) => {
                format!("The subscription is {state}, not Enabled, so its resources were not read.")
            }
        }
    }
}

/// The SQL servers of a subscription with each server's firewall rules, auditing settings,
/// databases and Transparent Data Encryption states.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct SqlServers {
    pub(crate) servers: Listing,
    /// Firewall rules per server, in the order of `servers`.
    pub(crate) firewall_rules: Vec<Listing>,
    /// Default blob auditing policy per server, in the order of `servers`.
    pub(crate) auditing_settings: Vec<Result<Value, SourceError>>,
    /// Databases per server, in the order of `servers`.
    pub(crate) databases: Vec<Listing>,
    /// Transparent Data Encryption (`transparentDataEncryption/current`) per database of
    /// each server, in the order of `databases[server_idx].items`. `None` for `master`.
    pub(crate) database_tde: Vec<Vec<Option<Result<Value, SourceError>>>>,
}

/// Virtual machines with each VM's instance view and Data Collection Rule associations.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct VirtualMachines {
    pub(crate) vms: Listing,
    /// Instance view per VM, in the order of `vms`.
    pub(crate) instance_views: Vec<Result<Value, SourceError>>,
    /// Data Collection Rule associations per VM, in the order of `vms`.
    pub(crate) dcr_associations: Vec<Listing>,
}

/// Recovery Services vaults with each vault's RBAC assignments, backup policies, protected items,
/// restore jobs, Resource Guard proxies and vault config.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct RecoveryVaults {
    pub(crate) vaults: Listing,
    pub(crate) role_assignments: Vec<Listing>,
    pub(crate) policies: Vec<Listing>,
    pub(crate) protected_items: Vec<Listing>,
    pub(crate) restore_jobs: Vec<Listing>,
    pub(crate) resource_guard_proxies: Vec<Listing>,
    pub(crate) vault_configs: Vec<Result<Value, SourceError>>,
}

/// Data Protection backup vaults with each vault's RBAC assignments, backup policies, backup
/// instances, backup jobs and Resource Guard proxies.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct BackupVaults {
    pub(crate) vaults: Listing,
    pub(crate) role_assignments: Vec<Listing>,
    pub(crate) policies: Vec<Listing>,
    pub(crate) backup_instances: Vec<Listing>,
    pub(crate) backup_jobs: Vec<Listing>,
    pub(crate) resource_guard_proxies: Vec<Listing>,
}

/// App Service sites with each site's web configuration.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct WebApps {
    pub(crate) sites: Listing,
    pub(crate) configs: Vec<Result<Value, SourceError>>,
}

/// One entry from Microsoft Graph `user.identities` (`objectIdentity`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GraphUserIdentity {
    pub(crate) sign_in_type: Option<String>,
    pub(crate) issuer: Option<String>,
}

/// Parsed Microsoft Graph v1.0 user profile fields evaluated by RBAC rules, including the B2B
/// external-user properties documented at:
/// https://learn.microsoft.com/en-us/entra/external-id/user-properties
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GraphUser {
    pub(crate) id: Option<String>,
    pub(crate) user_principal_name: Option<String>,
    pub(crate) user_type: Option<String>,
    pub(crate) account_enabled: Option<bool>,
    pub(crate) external_user_state: Option<String>,
    pub(crate) creation_type: Option<String>,
    pub(crate) identities: Vec<GraphUserIdentity>,
}

fn non_empty_str(value: &Value) -> Option<String> {
    value
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

impl GraphUser {
    pub(crate) fn from_value(value: &Value) -> Self {
        let identities = value["identities"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|entry| GraphUserIdentity {
                sign_in_type: non_empty_str(&entry["signInType"]),
                issuer: non_empty_str(&entry["issuer"]),
            })
            .filter(|identity| identity.sign_in_type.is_some() || identity.issuer.is_some())
            .collect();
        Self {
            id: non_empty_str(&value["id"]),
            user_principal_name: non_empty_str(&value["userPrincipalName"]),
            user_type: non_empty_str(&value["userType"]),
            account_enabled: value["accountEnabled"].as_bool(),
            external_user_state: non_empty_str(&value["externalUserState"]),
            creation_type: non_empty_str(&value["creationType"]),
            identities,
        }
    }
}

/// Whether a Microsoft Graph error applies across the tenant or bearer token (`403`, `401`, `429`)
/// and should stop remaining Graph user lookups in the current run. Per-object failures such as
/// `404 NotFound` return `false` so remaining users are still read.
pub(crate) fn is_tenant_wide_graph_error(error: SourceError) -> bool {
    matches!(
        error,
        SourceError::PermissionDenied | SourceError::CredentialExpired | SourceError::RateLimited
    )
}

/// Per-run cache of Microsoft Graph user lookups reused across subscriptions within a single run,
/// preserving both individual lookup results and any tenant-wide/token-wide failure that stopped
/// remaining Graph user requests.
#[derive(Clone, Debug, Default)]
pub(crate) struct GraphUserCache {
    users: HashMap<String, Result<GraphUser, SourceError>>,
    aborted: Option<SourceError>,
}

/// Everything the shipped tests read from one subscription.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Snapshot {
    pub(crate) subscription: Subscription,
    pub(crate) refusal: Option<Refusal>,
    pub(crate) pricings: Listing,
    pub(crate) security_contacts: Listing,
    pub(crate) storage_accounts: Listing,
    pub(crate) network_security_groups: Listing,
    pub(crate) sql: SqlServers,
    pub(crate) key_vaults: Listing,
    pub(crate) diagnostic_settings: Listing,
    pub(crate) security_assessments: Listing,
    pub(crate) security_sub_assessments: Listing,
    pub(crate) security_alerts: Listing,
    pub(crate) patch_software_patches: Listing,
    pub(crate) patch_assessment_results: Listing,
    pub(crate) virtual_machines: VirtualMachines,
    pub(crate) network_interfaces: Listing,
    pub(crate) public_ip_addresses: Listing,
    pub(crate) load_balancers: Listing,
    pub(crate) application_gateways: Listing,
    pub(crate) guest_config_assignments: Listing,
    pub(crate) data_collection_rules: Listing,
    /// Data Collection Rules referenced by VM associations outside the subscription's own DCR
    /// listing (e.g. a centralized Management subscription), keyed by lowercased ARM resource ID.
    pub(crate) referenced_dcrs: HashMap<String, Result<Value, SourceError>>,
    pub(crate) scheduled_query_rules: Listing,
    pub(crate) event_log_immutability: super::collect_immutability::EventLogImmutabilityData,
    pub(crate) role_definitions: Listing,
    pub(crate) recovery_vaults: RecoveryVaults,
    pub(crate) backup_vaults: BackupVaults,
    pub(crate) web_apps: WebApps,
    pub(crate) aks_clusters: Listing,
    pub(crate) subscription_role_assignments: Listing,
    pub(crate) all_subscription_role_assignments: Listing,
    pub(crate) graph_users: HashMap<String, Result<GraphUser, SourceError>>,
    pub(crate) entra_group_members: HashMap<String, GroupMembers>,
}

impl Snapshot {
    /// A subscription that was not read: every test records insufficient evidence.
    pub(crate) fn refused(subscription: Subscription, refusal: Refusal) -> Self {
        Self {
            subscription,
            refusal: Some(refusal),
            pricings: Listing::default(),
            security_contacts: Listing::default(),
            storage_accounts: Listing::default(),
            network_security_groups: Listing::default(),
            sql: SqlServers::default(),
            key_vaults: Listing::default(),
            diagnostic_settings: Listing::default(),
            security_assessments: Listing::default(),
            security_sub_assessments: Listing::default(),
            security_alerts: Listing::default(),
            patch_software_patches: Listing::default(),
            patch_assessment_results: Listing::default(),
            virtual_machines: VirtualMachines::default(),
            network_interfaces: Listing::default(),
            public_ip_addresses: Listing::default(),
            load_balancers: Listing::default(),
            application_gateways: Listing::default(),
            guest_config_assignments: Listing::default(),
            data_collection_rules: Listing::default(),
            referenced_dcrs: HashMap::new(),
            scheduled_query_rules: Listing::default(),
            event_log_immutability: super::collect_immutability::EventLogImmutabilityData::default(
            ),
            role_definitions: Listing::default(),
            recovery_vaults: RecoveryVaults::default(),
            backup_vaults: BackupVaults::default(),
            web_apps: WebApps::default(),
            aks_clusters: Listing::default(),
            subscription_role_assignments: Listing::default(),
            all_subscription_role_assignments: Listing::default(),
            graph_users: HashMap::new(),
            entra_group_members: HashMap::new(),
        }
    }
}

fn subscription_url(id: &str) -> String {
    format!("{RESOURCE_MANAGER}/subscriptions/{id}")
}

pub fn permissions_url(id: &str) -> String {
    format!(
        "{}/providers/Microsoft.Authorization/permissions?api-version={PERMISSIONS_API}",
        subscription_url(id)
    )
}

/// URL for listing direct and inherited Azure RBAC role assignments at or above subscription scope
/// (`$filter=atScope()`). Used by `azure-rbac-owner-count-max`.
pub fn subscription_role_assignments_url(id: &str) -> String {
    format!(
        "{}/providers/Microsoft.Authorization/roleAssignments?api-version={PERMISSIONS_API}&$filter=atScope()",
        subscription_url(id)
    )
}

/// URL for listing all Azure RBAC role assignments that apply to a subscription — at the
/// subscription, inherited from above (management groups and root), and at every scope inside it
/// (resource groups and individual resources). Omitting `$filter=atScope()` returns assignments at
/// subscopes as well as at and above the subscription; used by `azure-rbac-no-guest-owners` and
/// `azure-rbac-no-disabled-accounts`. See Microsoft Learn Role Assignments - List For Subscription:
/// https://learn.microsoft.com/en-us/rest/api/authorization/role-assignments/list-for-subscription
pub fn subscription_all_role_assignments_url(id: &str) -> String {
    format!(
        "{}/providers/Microsoft.Authorization/roleAssignments?api-version={PERMISSIONS_API}",
        subscription_url(id)
    )
}

/// URL for reading a single Microsoft Entra ID user through Microsoft Graph v1.0.
/// Selects the B2B external-user properties (`userPrincipalName`, `externalUserState`,
/// `creationType`, `identities`) alongside `userType` and `accountEnabled` so external accounts
/// with `userType` `Member` are identified in the same call; see Microsoft Learn,
/// Properties of a Microsoft Entra B2B collaboration user:
/// https://learn.microsoft.com/en-us/entra/external-id/user-properties
pub fn graph_user_url(principal_id: &str) -> String {
    format!(
        "{GRAPH}/users/{principal_id}?$select=id,userPrincipalName,userType,accountEnabled,externalUserState,creationType,identities"
    )
}

/// Lightweight Microsoft Graph v1.0 probe verifying `User.Read.All` tenant admin consent without
/// requesting PII (`userPrincipalName`, email, or display name) and without relying on basic-only
/// attributes covered by `User.ReadBasic.All`. See Microsoft Learn, List users:
/// https://learn.microsoft.com/en-us/graph/api/user-list
pub fn graph_users_probe_url() -> String {
    format!("{GRAPH}/users?$top=1&$select=id,userType,accountEnabled")
}

/// URL for reading an Azure SQL server's default blob auditing policy.
pub fn sql_auditing_url(server_id: &str) -> String {
    format!(
        "{RESOURCE_MANAGER}{}/auditingSettings/default?api-version={SQL_API}",
        encode_resource_id(server_id)
    )
}

/// URL for listing databases on an Azure SQL server.
pub fn sql_databases_url(server_id: &str) -> String {
    format!(
        "{RESOURCE_MANAGER}{}/databases?api-version={SQL_API}",
        encode_resource_id(server_id)
    )
}

/// URL for reading an Azure SQL database's current Transparent Data Encryption setting.
/// Percent-encodes each path segment of `database_id` so valid Azure SQL database name characters
/// such as `#` are not parsed as URL fragments; see Microsoft Learn, Naming rules and restrictions
/// for Azure resources:
/// https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/resource-name-rules#microsoftsql
pub fn sql_tde_url(database_id: &str) -> String {
    format!(
        "{RESOURCE_MANAGER}{}/transparentDataEncryption/current?api-version={SQL_API}",
        encode_resource_id(database_id)
    )
}

/// URL for listing direct and inherited Azure RBAC role assignments at a vault scope.
pub fn vault_role_assignments_url(vault_id: &str) -> String {
    format!(
        "{RESOURCE_MANAGER}{}/providers/Microsoft.Authorization/roleAssignments?api-version={PERMISSIONS_API}&$filter=atScope()",
        encode_resource_id(vault_id)
    )
}

/// URL for reading a Recovery Services vault's backup storage config (`storageModelType`,
/// `crossRegionRestoreFlag`), per Microsoft Learn Backup Resource Storage Configs - Get.
pub fn vault_storage_config_url(vault_id: &str) -> String {
    format!(
        "{RESOURCE_MANAGER}{}/backupstorageconfig/vaultstorageconfig?api-version={RECOVERY_SERVICES_API}",
        encode_resource_id(vault_id)
    )
}

fn percent_encode(raw: &str) -> String {
    let mut encoded = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

/// Percent-encodes each path segment of an Azure Resource Manager resource ID while keeping `/`
/// separators intact. Azure allows characters such as `#` in resource names — for example
/// `Microsoft.Sql/servers/databases` permits every character except `< > * % & : \ / ?` and
/// control characters — so raw interpolation would truncate child paths and `api-version` queries.
/// See Microsoft Learn, Naming rules and restrictions for Azure resources:
/// https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/resource-name-rules#microsoftsql
pub(crate) fn encode_resource_id(resource_id: &str) -> String {
    resource_id
        .split('/')
        .map(percent_encode)
        .collect::<Vec<_>>()
        .join("/")
}

/// Normalizes an Azure Resource Manager ID or scope for case-insensitive comparison.
pub(crate) fn normalize_arm_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "/" {
        return "/".to_owned();
    }
    let stripped = trimmed
        .trim_end_matches(|ch: char| ch == '/' || ch.is_whitespace())
        .to_ascii_lowercase();
    if stripped.is_empty() && trimmed.starts_with('/') {
        "/".to_owned()
    } else {
        stripped
    }
}

/// URL for listing Recovery Services Restore jobs with RFC 3986 percent-encoded OData `$filter`
/// and optional UTC `startTime`/`endTime` bounds (Microsoft Learn Backup Jobs - List format:
/// `startTime eq 'YYYY-MM-DD HH:MM:SS AM' and endTime eq 'YYYY-MM-DD HH:MM:SS AM'`).
pub fn recovery_restore_jobs_url(
    vault_id: &str,
    window: Option<(DateTime<Utc>, DateTime<Utc>)>,
) -> String {
    let filter = match window {
        Some((start, end)) => format!(
            "startTime eq '{}' and endTime eq '{}' and operation eq 'Restore'",
            start.format("%Y-%m-%d %I:%M:%S %p"),
            end.format("%Y-%m-%d %I:%M:%S %p"),
        ),
        None => "operation eq 'Restore'".to_owned(),
    };
    format!(
        "{RESOURCE_MANAGER}{}/backupJobs?api-version={RECOVERY_SERVICES_API}&$filter={}",
        encode_resource_id(vault_id),
        percent_encode(&filter)
    )
}

fn valid_dcr_resource_id(raw: &str) -> Option<&str> {
    let trimmed = raw
        .trim()
        .trim_end_matches(|ch: char| ch == '/' || ch.is_whitespace());
    let lower = trimmed.to_ascii_lowercase();
    let valid = lower.starts_with("/subscriptions/")
        && lower.contains("/providers/microsoft.insights/datacollectionrules/")
        && !lower.ends_with("/providers/microsoft.insights/datacollectionrules")
        && !trimmed.contains('?')
        && !trimmed.contains('#')
        && !trimmed.contains("..")
        && !trimmed.contains('\\')
        && !trimmed.chars().any(char::is_whitespace);
    valid.then_some(trimmed)
}

/// Reads the subscription itself: its display name, its tenant and its state.
pub(crate) async fn subscription(
    fetch: &impl Fetch,
    id: &str,
    tenant: &str,
) -> (Subscription, Option<Refusal>) {
    let read = fetch
        .get(format!(
            "{}?api-version={SUBSCRIPTIONS_API}",
            subscription_url(id)
        ))
        .await;
    let fallback = Subscription {
        id: id.to_owned(),
        name: id.to_owned(),
    };
    let value = match read {
        Ok(value) => value,
        Err(error) => return (fallback, Some(Refusal::Unreadable(error))),
    };
    let returned = value["subscriptionId"]
        .as_str()
        .map(str::to_ascii_lowercase);
    if returned.as_deref() != Some(id) {
        return (
            fallback,
            Some(Refusal::Unreadable(SourceError::Unavailable)),
        );
    }
    let subscription = Subscription {
        id: id.to_owned(),
        name: value["displayName"]
            .as_str()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or(id)
            .to_owned(),
    };
    let tenant_matches = value["tenantId"]
        .as_str()
        .is_some_and(|returned| returned.eq_ignore_ascii_case(tenant));
    if !tenant_matches {
        return (subscription, Some(Refusal::OtherTenant));
    }
    match value["state"].as_str() {
        Some(ENABLED) => (subscription, None),
        Some(state) => (subscription, Some(Refusal::NotEnabled(state.to_owned()))),
        None => (
            subscription,
            Some(Refusal::Unreadable(SourceError::Unavailable)),
        ),
    }
}

fn provider_url(subscription: &str, path: &str, api: &str) -> String {
    format!(
        "{}/providers/{path}?api-version={api}",
        subscription_url(subscription)
    )
}

fn valid_resource_id(item: &Value) -> Option<&str> {
    item["id"]
        .as_str()
        .map(str::trim)
        .filter(|id| id.starts_with('/'))
}

async fn list_child(fetch: &impl Fetch, item: &Value, suffix: &str) -> Listing {
    match valid_resource_id(item) {
        Some(resource_id) => {
            list_all(
                fetch,
                format!(
                    "{RESOURCE_MANAGER}{}{suffix}",
                    encode_resource_id(resource_id)
                ),
            )
            .await
        }
        None => Listing {
            items: Vec::new(),
            gap: Some(SourceError::Unavailable),
        },
    }
}

async fn get_child(fetch: &impl Fetch, item: &Value, suffix: &str) -> Result<Value, SourceError> {
    match valid_resource_id(item) {
        Some(resource_id) => {
            fetch
                .get(format!(
                    "{RESOURCE_MANAGER}{}{suffix}",
                    encode_resource_id(resource_id)
                ))
                .await
        }
        None => Err(SourceError::Unavailable),
    }
}

/// Reads every listing the shipped tests evaluate. A listing that fails keeps what it read
/// and names its gap; the other listings are read regardless.
#[cfg(test)]
pub(crate) async fn snapshot(
    fetch: &impl Fetch,
    id: &str,
    tenant: &str,
    e8_settings: &EssentialEightSettings,
    as_of: DateTime<Utc>,
) -> Snapshot {
    snapshot_with_groups(
        fetch,
        id,
        tenant,
        e8_settings,
        as_of,
        GroupContext::NotConfigured,
    )
    .await
}

/// Reads every listing for a single subscription, with a fresh per-run Graph user cache and
/// Entra group session.
#[cfg(test)]
pub(crate) async fn snapshot_with_groups(
    fetch: &impl Fetch,
    id: &str,
    tenant: &str,
    e8_settings: &EssentialEightSettings,
    as_of: DateTime<Utc>,
    groups: GroupContext<'_>,
) -> Snapshot {
    snapshot_with_subscriptions(
        fetch,
        id,
        tenant,
        e8_settings,
        as_of,
        groups,
        &[id.to_owned()],
    )
    .await
}

/// Reads every listing for a single subscription while informing cross-subscription collectors of
/// all subscriptions connected on the same Azure connector.
#[cfg(test)]
pub(crate) async fn snapshot_with_subscriptions(
    fetch: &impl Fetch,
    id: &str,
    tenant: &str,
    e8_settings: &EssentialEightSettings,
    as_of: DateTime<Utc>,
    groups: GroupContext<'_>,
    connected_subscriptions: &[String],
) -> Snapshot {
    let mut graph_cache = GraphUserCache::default();
    let mut group_run = GroupRun::new(groups);
    snapshot_for_run(
        fetch,
        id,
        tenant,
        e8_settings,
        as_of,
        &mut graph_cache,
        &mut group_run,
        connected_subscriptions,
    )
    .await
}

/// Reads every listing the shipped tests evaluate for one subscription within a run, reusing
/// `graph_cache` for Microsoft Graph user lookups and `group_run` for Entra ID group resolution
/// across subscriptions in the same run.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn snapshot_for_run(
    fetch: &impl Fetch,
    id: &str,
    tenant: &str,
    e8_settings: &EssentialEightSettings,
    as_of: DateTime<Utc>,
    graph_cache: &mut GraphUserCache,
    group_run: &mut GroupRun<'_>,
    connected_subscriptions: &[String],
) -> Snapshot {
    let (subscription, refusal) = subscription(fetch, id, tenant).await;
    if let Some(refusal) = refusal {
        return Snapshot::refused(subscription, refusal);
    }
    let url = |path: &str, api: &str| provider_url(id, path, api);
    let pricings = list_all(fetch, url("Microsoft.Security/pricings", PRICINGS_API)).await;
    let security_contacts = list_all(
        fetch,
        url("Microsoft.Security/securityContacts", SECURITY_CONTACTS_API),
    )
    .await;
    let storage_accounts =
        list_all(fetch, url("Microsoft.Storage/storageAccounts", STORAGE_API)).await;
    let network_security_groups = list_all(
        fetch,
        url("Microsoft.Network/networkSecurityGroups", NETWORK_API),
    )
    .await;
    let servers = list_all(fetch, url("Microsoft.Sql/servers", SQL_API)).await;
    let mut firewall_rules = Vec::with_capacity(servers.items.len());
    let mut auditing_settings = Vec::with_capacity(servers.items.len());
    let mut databases = Vec::with_capacity(servers.items.len());
    let mut database_tde = Vec::with_capacity(servers.items.len());
    for server in &servers.items {
        firewall_rules.push(
            list_child(
                fetch,
                server,
                &format!("/firewallRules?api-version={SQL_API}"),
            )
            .await,
        );
        auditing_settings.push(
            get_child(
                fetch,
                server,
                &format!("/auditingSettings/default?api-version={SQL_API}"),
            )
            .await,
        );
        let dbs = list_child(fetch, server, &format!("/databases?api-version={SQL_API}")).await;
        let mut tde_for_server = Vec::with_capacity(dbs.items.len());
        for db in &dbs.items {
            if super::rules::critical::is_master_database(db) {
                tde_for_server.push(None);
            } else {
                tde_for_server.push(Some(
                    get_child(
                        fetch,
                        db,
                        &format!("/transparentDataEncryption/current?api-version={SQL_API}"),
                    )
                    .await,
                ));
            }
        }
        databases.push(dbs);
        database_tde.push(tde_for_server);
    }
    let key_vaults = list_all(fetch, url("Microsoft.KeyVault/vaults", KEY_VAULT_API)).await;
    let diagnostic_settings = list_all(
        fetch,
        url(
            "Microsoft.Insights/diagnosticSettings",
            DIAGNOSTIC_SETTINGS_API,
        ),
    )
    .await;

    // Essential Eight reads
    let security_assessments = list_all(
        fetch,
        url("Microsoft.Security/assessments", ASSESSMENTS_API),
    )
    .await;
    let security_sub_assessments = list_all(
        fetch,
        url("Microsoft.Security/subAssessments", SUB_ASSESSMENTS_API),
    )
    .await;
    let security_alerts = list_all(
        fetch,
        url(
            "Microsoft.Security/alerts",
            super::rules::defender_alerts::SECURITY_ALERTS_API,
        ),
    )
    .await;
    let patch_software_patches =
        query_resource_graph(fetch, id, PATCH_SOFTWARE_PATCHES_QUERY).await;
    let patch_assessment_results =
        query_resource_graph(fetch, id, PATCH_ASSESSMENT_RESULTS_QUERY).await;

    let vms = list_all(fetch, url("Microsoft.Compute/virtualMachines", COMPUTE_API)).await;
    let mut instance_views = Vec::with_capacity(vms.items.len());
    let mut dcr_associations = Vec::with_capacity(vms.items.len());
    for vm in &vms.items {
        instance_views.push(
            get_child(
                fetch,
                vm,
                &format!("/instanceView?api-version={COMPUTE_API}"),
            )
            .await,
        );
        dcr_associations.push(
            list_child(
                fetch,
                vm,
                &format!(
                    "/providers/Microsoft.Insights/dataCollectionRuleAssociations?api-version={MONITOR_DCR_API}"
                ),
            )
            .await,
        );
    }
    let network_interfaces = list_all(
        fetch,
        url("Microsoft.Network/networkInterfaces", NETWORK_API),
    )
    .await;
    let public_ip_addresses = list_all(
        fetch,
        url("Microsoft.Network/publicIPAddresses", NETWORK_API),
    )
    .await;
    let load_balancers = list_all(fetch, url("Microsoft.Network/loadBalancers", NETWORK_API)).await;
    let application_gateways = list_all(
        fetch,
        url("Microsoft.Network/applicationGateways", NETWORK_API),
    )
    .await;
    let guest_config_assignments = list_all(
        fetch,
        url(
            "Microsoft.GuestConfiguration/guestConfigurationAssignments",
            GUEST_CONFIG_API,
        ),
    )
    .await;
    let data_collection_rules = list_all(
        fetch,
        url("Microsoft.Insights/dataCollectionRules", MONITOR_DCR_API),
    )
    .await;
    // Follow VM DCR associations to referenced DCRs outside this subscription's DCR listing
    // (e.g. a centralized Management subscription) using `Microsoft.Insights/dataCollectionRules/read`.
    let local_dcr_ids: HashSet<String> = data_collection_rules
        .items
        .iter()
        .filter_map(|dcr| {
            dcr["id"]
                .as_str()
                .map(normalize_arm_id)
                .filter(|id| !id.is_empty())
        })
        .collect();
    let mut referenced_dcrs = HashMap::new();
    for associations in &dcr_associations {
        for assoc in &associations.items {
            let Some(raw_id) = assoc["properties"]["dataCollectionRuleId"]
                .as_str()
                .map(str::trim)
                .filter(|id| !id.is_empty())
            else {
                continue;
            };
            let norm = normalize_arm_id(raw_id);
            if norm.is_empty()
                || local_dcr_ids.contains(&norm)
                || referenced_dcrs.contains_key(&norm)
            {
                continue;
            }
            let fetched = match valid_dcr_resource_id(raw_id) {
                Some(dcr_id) => {
                    fetch
                        .get(format!(
                            "{RESOURCE_MANAGER}{dcr_id}?api-version={MONITOR_DCR_API}"
                        ))
                        .await
                }
                None => Err(SourceError::Unavailable),
            };
            referenced_dcrs.insert(norm, fetched);
        }
    }
    let role_definitions = list_all(
        fetch,
        url("Microsoft.Authorization/roleDefinitions", PERMISSIONS_API),
    )
    .await;
    let scheduled_query_rules = list_all(
        fetch,
        url(
            "Microsoft.Insights/scheduledQueryRules",
            super::rules::server_log_alerts::SCHEDULED_QUERY_RULES_API,
        ),
    )
    .await;
    let event_log_immutability = super::collect_immutability::collect(
        fetch,
        id,
        &diagnostic_settings,
        &storage_accounts,
        &data_collection_rules,
        &referenced_dcrs,
        &e8_settings.event_log_immutability,
        connected_subscriptions,
    )
    .await;

    let rsvs = list_all(
        fetch,
        url("Microsoft.RecoveryServices/vaults", RECOVERY_SERVICES_API),
    )
    .await;
    let mut rsv_roles = Vec::with_capacity(rsvs.items.len());
    let mut rsv_policies = Vec::with_capacity(rsvs.items.len());
    let mut rsv_protected = Vec::with_capacity(rsvs.items.len());
    let mut rsv_restores = Vec::with_capacity(rsvs.items.len());
    let mut rsv_proxies = Vec::with_capacity(rsvs.items.len());
    let mut rsv_configs = Vec::with_capacity(rsvs.items.len());
    let restore_window = e8_settings
        .backup_restore_test_interval_days()
        .and_then(|days| Duration::try_days(i64::from(days)))
        .and_then(|delta| as_of.checked_sub_signed(delta))
        .map(|start| (start, as_of));
    for vault in &rsvs.items {
        rsv_roles.push(match valid_resource_id(vault) {
            Some(vault_id) => list_all(fetch, vault_role_assignments_url(vault_id)).await,
            None => Listing {
                items: Vec::new(),
                gap: Some(SourceError::Unavailable),
            },
        });
        rsv_policies.push(
            list_child(
                fetch,
                vault,
                &format!("/backupPolicies?api-version={RECOVERY_SERVICES_API}"),
            )
            .await,
        );
        rsv_protected.push(
            list_child(
                fetch,
                vault,
                &format!("/backupProtectedItems?api-version={RECOVERY_SERVICES_API}"),
            )
            .await,
        );
        rsv_restores.push(match valid_resource_id(vault) {
            Some(vault_id) => {
                list_all(fetch, recovery_restore_jobs_url(vault_id, restore_window)).await
            }
            None => Listing {
                items: Vec::new(),
                gap: Some(SourceError::Unavailable),
            },
        });
        rsv_proxies.push(
            list_child(
                fetch,
                vault,
                &format!("/backupResourceGuardProxies?api-version={RECOVERY_SERVICES_API}"),
            )
            .await,
        );
        rsv_configs.push(match valid_resource_id(vault) {
            Some(vault_id) => fetch.get(vault_storage_config_url(vault_id)).await,
            None => Err(SourceError::Unavailable),
        });
    }

    let dpvs = list_all(
        fetch,
        url("Microsoft.DataProtection/backupVaults", DATA_PROTECTION_API),
    )
    .await;
    let mut dpv_roles = Vec::with_capacity(dpvs.items.len());
    let mut dpv_policies = Vec::with_capacity(dpvs.items.len());
    let mut dpv_instances = Vec::with_capacity(dpvs.items.len());
    let mut dpv_jobs = Vec::with_capacity(dpvs.items.len());
    let mut dpv_proxies = Vec::with_capacity(dpvs.items.len());
    for vault in &dpvs.items {
        dpv_roles.push(match valid_resource_id(vault) {
            Some(vault_id) => list_all(fetch, vault_role_assignments_url(vault_id)).await,
            None => Listing {
                items: Vec::new(),
                gap: Some(SourceError::Unavailable),
            },
        });
        dpv_policies.push(
            list_child(
                fetch,
                vault,
                &format!("/backupPolicies?api-version={DATA_PROTECTION_API}"),
            )
            .await,
        );
        dpv_instances.push(
            list_child(
                fetch,
                vault,
                &format!("/backupInstances?api-version={DATA_PROTECTION_API}"),
            )
            .await,
        );
        dpv_jobs.push(
            list_child(
                fetch,
                vault,
                &format!("/backupJobs?api-version={DATA_PROTECTION_API}"),
            )
            .await,
        );
        dpv_proxies.push(
            list_child(
                fetch,
                vault,
                &format!("/backupResourceGuardProxies?api-version={DATA_PROTECTION_API}"),
            )
            .await,
        );
    }

    let sites = list_all(fetch, url("Microsoft.Web/sites", WEB_APPS_API)).await;
    let mut site_configs = Vec::with_capacity(sites.items.len());
    for site in &sites.items {
        site_configs.push(
            get_child(
                fetch,
                site,
                &format!("/config/web?api-version={WEB_APPS_API}"),
            )
            .await,
        );
    }
    let aks_clusters = list_all(
        fetch,
        url("Microsoft.ContainerService/managedClusters", AKS_API),
    )
    .await;

    let subscription_role_assignments =
        list_all(fetch, subscription_role_assignments_url(id)).await;
    // Unfiltered List For Subscription returns assignments at, above, and below the subscription
    // (resource groups and individual resources), paged via `nextLink` until exhausted:
    // https://learn.microsoft.com/en-us/rest/api/authorization/role-assignments/list-for-subscription
    let all_subscription_role_assignments =
        list_all(fetch, subscription_all_role_assignments_url(id)).await;
    let user_principal_ids: BTreeSet<String> = all_subscription_role_assignments
        .items
        .iter()
        .filter(|assignment| {
            assignment["properties"]["principalType"]
                .as_str()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("User"))
        })
        .filter_map(|assignment| {
            assignment["properties"]["principalId"]
                .as_str()
                .map(|pid| pid.trim().to_ascii_lowercase())
                .filter(|pid| !pid.is_empty())
        })
        .collect();
    let mut graph_users = HashMap::with_capacity(user_principal_ids.len());
    for principal_id in user_principal_ids {
        if let Some(cached) = graph_cache.users.get(&principal_id) {
            graph_users.insert(principal_id, cached.clone());
            continue;
        }
        if !super::valid_guid(&principal_id) {
            let err = Err(SourceError::Unavailable);
            graph_cache.users.insert(principal_id.clone(), err.clone());
            graph_users.insert(principal_id, err);
            continue;
        }
        if let Some(abort_err) = graph_cache.aborted {
            graph_users.insert(principal_id, Err(abort_err));
            continue;
        }
        let fetched = match fetch.get_graph(graph_user_url(&principal_id)).await {
            Ok(value) if value.is_object() => {
                let user = GraphUser::from_value(&value);
                if user
                    .id
                    .as_deref()
                    .is_some_and(|returned| !returned.eq_ignore_ascii_case(&principal_id))
                {
                    Err(SourceError::Unavailable)
                } else {
                    Ok(user)
                }
            }
            Ok(_) => Err(SourceError::Unavailable),
            Err(err) => {
                if is_tenant_wide_graph_error(err) {
                    graph_cache.aborted = Some(err);
                }
                Err(err)
            }
        };
        graph_cache
            .users
            .insert(principal_id.clone(), fetched.clone());
        graph_users.insert(principal_id, fetched);
    }

    // Skip Microsoft Entra ID group resolution for each rule whose approved-admin list is unset:
    // the rule stays InsufficientEvidence with Complete coverage and must not spend Entra calls or
    // let an Entra read error degrade Azure connector health. Both an operator list and
    // `State::None` (zero approved principals) activate resolution.
    let mut group_ids: BTreeSet<String> = BTreeSet::new();
    if e8_settings.approved_backup_admins_configured() {
        group_ids.extend(
            rsv_roles
                .iter()
                .chain(dpv_roles.iter())
                .flat_map(|listing| listing.items.iter())
                .filter_map(|assignment| {
                    let props = &assignment["properties"];
                    let is_group = props["principalType"]
                        .as_str()
                        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("Group"));
                    if !is_group {
                        return None;
                    }
                    let role_def_id = props["roleDefinitionId"].as_str().unwrap_or_default();
                    if !matches!(
                        super::rules::essential_eight::classify_role(
                            role_def_id,
                            &role_definitions.items
                        ),
                        super::rules::essential_eight::RoleAccess::Privileged(_)
                    ) {
                        return None;
                    }
                    props["principalId"]
                        .as_str()
                        .map(|pid| pid.trim().to_ascii_lowercase())
                        .filter(|pid| !pid.is_empty())
                }),
        );
    }
    if e8_settings.approved_log_admins_configured() {
        group_ids.extend(super::collect_immutability::privileged_log_group_ids(
            id,
            &event_log_immutability,
            &all_subscription_role_assignments,
            &role_definitions,
        ));
    }
    let entra_group_members = if group_ids.is_empty() {
        HashMap::new()
    } else {
        group_run.resolve_for_subscription(tenant, &group_ids).await
    };

    Snapshot {
        subscription,
        refusal: None,
        pricings,
        security_contacts,
        storage_accounts,
        network_security_groups,
        sql: SqlServers {
            servers,
            firewall_rules,
            auditing_settings,
            databases,
            database_tde,
        },
        key_vaults,
        diagnostic_settings,
        security_assessments,
        security_sub_assessments,
        security_alerts,
        patch_software_patches,
        patch_assessment_results,
        virtual_machines: VirtualMachines {
            vms,
            instance_views,
            dcr_associations,
        },
        network_interfaces,
        public_ip_addresses,
        load_balancers,
        application_gateways,
        guest_config_assignments,
        data_collection_rules,
        referenced_dcrs,
        scheduled_query_rules,
        event_log_immutability,
        role_definitions,
        recovery_vaults: RecoveryVaults {
            vaults: rsvs,
            role_assignments: rsv_roles,
            policies: rsv_policies,
            protected_items: rsv_protected,
            restore_jobs: rsv_restores,
            resource_guard_proxies: rsv_proxies,
            vault_configs: rsv_configs,
        },
        backup_vaults: BackupVaults {
            vaults: dpvs,
            role_assignments: dpv_roles,
            policies: dpv_policies,
            backup_instances: dpv_instances,
            backup_jobs: dpv_jobs,
            resource_guard_proxies: dpv_proxies,
        },
        web_apps: WebApps {
            sites,
            configs: site_configs,
        },
        aks_clusters,
        subscription_role_assignments,
        all_subscription_role_assignments,
        graph_users,
        entra_group_members,
    }
}

/// A resource's name, or its ID when it has none.
pub(crate) fn resource_name(value: &Value) -> String {
    value["name"]
        .as_str()
        .or_else(|| value["id"].as_str())
        .unwrap_or("unnamed resource")
        .to_owned()
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use chrono::Utc;
    use serde_json::{Value, json};
    use url::Url;

    use super::*;
    use crate::azure::groups::{BoxFuture, GroupDirectory};

    const SUB_1: &str = "11111111-1111-1111-1111-111111111111";
    const SUB_2: &str = "22222222-2222-2222-2222-222222222222";
    const TENANT: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    const USER_1: &str = "00000000-0000-0000-0000-000000000001";
    const USER_2: &str = "00000000-0000-0000-0000-000000000002";
    const USER_3: &str = "00000000-0000-0000-0000-000000000003";
    const USER_4: &str = "00000000-0000-0000-0000-000000000004";
    const GROUP_1: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    const OWNER_ROLE_GUID: &str = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";
    const CONTRIBUTOR_ROLE_GUID: &str = "b24988ac-6180-42a0-ab88-20f7382dd24c";

    struct MockFetch {
        arm: HashMap<String, Result<Value, SourceError>>,
        graph: HashMap<String, Result<Value, SourceError>>,
        arm_calls: Mutex<Vec<String>>,
        graph_calls: Mutex<Vec<String>>,
    }

    impl MockFetch {
        fn new() -> Self {
            Self {
                arm: HashMap::new(),
                graph: HashMap::new(),
                arm_calls: Mutex::new(Vec::new()),
                graph_calls: Mutex::new(Vec::new()),
            }
        }

        fn with_subscription(mut self, sub_id: &str) -> Self {
            self.arm.insert(
                format!(
                    "{RESOURCE_MANAGER}/subscriptions/{sub_id}?api-version={SUBSCRIPTIONS_API}"
                ),
                Ok(json!({
                    "subscriptionId": sub_id,
                    "displayName": format!("sub-{sub_id}"),
                    "tenantId": TENANT,
                    "state": "Enabled"
                })),
            );
            self.arm.insert(
                provider_url(
                    sub_id,
                    "Microsoft.Authorization/roleDefinitions",
                    PERMISSIONS_API,
                ),
                Ok(json!({
                    "value": [
                        {
                            "id": format!("/subscriptions/{sub_id}/providers/Microsoft.Authorization/roleDefinitions/{OWNER_ROLE_GUID}"),
                            "name": OWNER_ROLE_GUID,
                            "properties": { "roleName": "Owner", "type": "BuiltInRole" }
                        },
                        {
                            "id": format!("/subscriptions/{sub_id}/providers/Microsoft.Authorization/roleDefinitions/{CONTRIBUTOR_ROLE_GUID}"),
                            "name": CONTRIBUTOR_ROLE_GUID,
                            "properties": { "roleName": "Contributor", "type": "BuiltInRole" }
                        }
                    ]
                })),
            );
            self
        }

        fn set_arm(&mut self, url: String, response: Result<Value, SourceError>) {
            self.arm.insert(url, response);
        }

        fn set_graph(&mut self, user_id: &str, response: Result<Value, SourceError>) {
            self.graph.insert(graph_user_url(user_id), response);
        }

        fn arm_requests(&self) -> Vec<String> {
            self.arm_calls.lock().unwrap().clone()
        }

        fn graph_requests(&self) -> Vec<String> {
            self.graph_calls.lock().unwrap().clone()
        }
    }

    impl Fetch for MockFetch {
        async fn get(&self, url: String) -> Result<Value, SourceError> {
            self.arm_calls.lock().unwrap().push(url.clone());
            self.arm
                .get(&url)
                .cloned()
                .unwrap_or_else(|| Ok(json!({ "value": [] })))
        }

        async fn post_resource_graph(&self, _body: Value) -> Result<Value, SourceError> {
            Ok(json!({ "data": [] }))
        }

        async fn get_graph(&self, url: String) -> Result<Value, SourceError> {
            self.graph_calls.lock().unwrap().push(url.clone());
            self.graph
                .get(&url)
                .cloned()
                .unwrap_or(Err(SourceError::NotFound))
        }
    }

    struct CountingDirectory {
        tenant_calls: AtomicUsize,
        resolve_calls: AtomicUsize,
    }

    impl CountingDirectory {
        fn new() -> Self {
            Self {
                tenant_calls: AtomicUsize::new(0),
                resolve_calls: AtomicUsize::new(0),
            }
        }

        fn total_calls(&self) -> usize {
            self.tenant_calls.load(Ordering::SeqCst) + self.resolve_calls.load(Ordering::SeqCst)
        }
    }

    impl GroupDirectory for CountingDirectory {
        fn tenant_for(&self, _workspace: &str) -> Option<&str> {
            self.tenant_calls.fetch_add(1, Ordering::SeqCst);
            Some(TENANT)
        }

        fn resolve_groups<'a>(
            &'a self,
            _workspace: &'a str,
            _group_ids: &'a [String],
        ) -> BoxFuture<'a, std::collections::BTreeMap<String, GroupMembers>> {
            self.resolve_calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { std::collections::BTreeMap::new() })
        }
    }

    fn user_assignment(sub_id: &str, scope: &str, role_guid: &str, principal_id: &str) -> Value {
        json!({
            "id": format!("{scope}/providers/Microsoft.Authorization/roleAssignments/{principal_id}"),
            "name": principal_id,
            "properties": {
                "principalId": principal_id,
                "principalType": "User",
                "roleDefinitionId": format!("/subscriptions/{sub_id}/providers/Microsoft.Authorization/roleDefinitions/{role_guid}"),
                "scope": scope
            }
        })
    }

    fn member_profile(id: &str, enabled: bool) -> Value {
        json!({
            "id": id,
            "userPrincipalName": format!("user-{id}@northwind.example"),
            "userType": "Member",
            "accountEnabled": enabled
        })
    }

    #[tokio::test]
    async fn sql_tde_url_and_child_reads_percent_encode_database_name_with_hash() {
        let server_id = format!(
            "/subscriptions/{SUB_1}/resourceGroups/rg-prod/providers/Microsoft.Sql/servers/nw-sql-01"
        );
        let db_id = format!("{server_id}/databases/orders#1");
        let url = sql_tde_url(&db_id);
        assert!(url.contains("/databases/orders%231/transparentDataEncryption/current"));
        assert!(!url.contains('#'));

        let parsed = Url::parse(&url).expect("encoded TDE URL must parse cleanly");
        assert_eq!(parsed.fragment(), None);
        assert_eq!(
            parsed.path(),
            format!(
                "/subscriptions/{SUB_1}/resourceGroups/rg-prod/providers/Microsoft.Sql/servers/nw-sql-01/databases/orders%231/transparentDataEncryption/current"
            )
        );
        assert_eq!(
            parsed.query(),
            Some(format!("api-version={SQL_API}").as_str())
        );

        // Segments containing `?` or `%` are encoded per segment without encoding `/`.
        let tricky_id = format!("{server_id}/databases/a?b%23c#d");
        let tricky_url = sql_tde_url(&tricky_id);
        let tricky_parsed = Url::parse(&tricky_url).unwrap();
        assert_eq!(tricky_parsed.fragment(), None);
        assert_eq!(
            tricky_parsed.query(),
            Some(format!("api-version={SQL_API}").as_str())
        );
        assert!(
            tricky_parsed
                .path()
                .ends_with("/databases/a%3Fb%2523c%23d/transparentDataEncryption/current")
        );

        // End-to-end collection through `get_child` and `list_child` requests the encoded URL.
        let mut fetch = MockFetch::new().with_subscription(SUB_1);
        fetch.set_arm(
            provider_url(SUB_1, "Microsoft.Sql/servers", SQL_API),
            Ok(json!({ "value": [{ "id": server_id, "name": "nw-sql-01" }] })),
        );
        fetch.set_arm(
            sql_databases_url(&server_id),
            Ok(json!({ "value": [{ "id": db_id, "name": "orders#1" }] })),
        );
        fetch.set_arm(
            url.clone(),
            Ok(json!({ "name": "current", "properties": { "state": "Disabled" } })),
        );

        let snap = snapshot(
            &fetch,
            SUB_1,
            TENANT,
            &EssentialEightSettings::defaults(),
            Utc::now(),
        )
        .await;
        assert!(fetch.arm_requests().contains(&url));
        let tde = snap.sql.database_tde[0][0]
            .as_ref()
            .expect("user database TDE should be queried")
            .as_ref()
            .expect("encoded TDE URL should succeed");
        assert_eq!(tde["properties"]["state"], "Disabled");

        // `list_child` also percent-encodes `#` in parent resource ID segments.
        let child_listing = list_child(
            &fetch,
            &json!({ "id": format!("/subscriptions/{SUB_1}/resourceGroups/rg#1/providers/Microsoft.Sql/servers/srv#1") }),
            &format!("/databases?api-version={SQL_API}"),
        )
        .await;
        assert!(child_listing.gap.is_none());
        let expected_list_url = format!(
            "{RESOURCE_MANAGER}/subscriptions/{SUB_1}/resourceGroups/rg%231/providers/Microsoft.Sql/servers/srv%231/databases?api-version={SQL_API}"
        );
        assert!(fetch.arm_requests().contains(&expected_list_url));
    }

    #[test]
    fn graph_user_url_selects_and_parses_b2b_external_user_properties() {
        let url = graph_user_url(USER_1);
        let parsed = Url::parse(&url).unwrap();
        let select = parsed
            .query_pairs()
            .find_map(|(k, v)| (k == "$select").then(|| v.into_owned()))
            .expect("$select query parameter present");
        for field in [
            "id",
            "userPrincipalName",
            "userType",
            "accountEnabled",
            "externalUserState",
            "creationType",
            "identities",
        ] {
            assert!(
                select.split(',').any(|selected| selected == field),
                "$select must include {field}; got {select}"
            );
        }

        let external_member = GraphUser::from_value(&json!({
            "id": USER_1,
            "userPrincipalName": "pat_partner.example#EXT#@northwind.onmicrosoft.com",
            "userType": "Member",
            "accountEnabled": true,
            "externalUserState": "Accepted",
            "creationType": "Invitation",
            "identities": [
                {
                    "signInType": "federated",
                    "issuer": "ExternalAzureAD",
                    "issuerAssignedId": "pat@partner.example"
                }
            ]
        }));
        assert_eq!(external_member.user_type.as_deref(), Some("Member"));
        assert_eq!(
            external_member.user_principal_name.as_deref(),
            Some("pat_partner.example#EXT#@northwind.onmicrosoft.com")
        );
        assert_eq!(
            external_member.external_user_state.as_deref(),
            Some("Accepted")
        );
        assert_eq!(external_member.creation_type.as_deref(), Some("Invitation"));
        assert_eq!(external_member.identities.len(), 1);
        assert_eq!(
            external_member.identities[0].sign_in_type.as_deref(),
            Some("federated")
        );
        assert_eq!(
            external_member.identities[0].issuer.as_deref(),
            Some("ExternalAzureAD")
        );

        let minimal_internal = GraphUser::from_value(&member_profile(USER_2, true));
        assert_eq!(minimal_internal.external_user_state, None);
        assert_eq!(minimal_internal.creation_type, None);
        assert!(minimal_internal.identities.is_empty());
    }

    #[tokio::test]
    async fn snapshot_collects_graph_users_from_all_subscope_role_assignments() {
        let rg_scope = format!("/subscriptions/{SUB_1}/resourceGroups/rg-app");
        let res_scope = format!(
            "/subscriptions/{SUB_1}/resourceGroups/rg-app/providers/Microsoft.Storage/storageAccounts/appstore"
        );
        let mut fetch = MockFetch::new().with_subscription(SUB_1);
        fetch.set_arm(
            subscription_role_assignments_url(SUB_1),
            Ok(json!({ "value": [] })),
        );
        fetch.set_arm(
            subscription_all_role_assignments_url(SUB_1),
            Ok(json!({
                "value": [
                    user_assignment(SUB_1, &rg_scope, CONTRIBUTOR_ROLE_GUID, USER_1),
                    user_assignment(SUB_1, &res_scope, CONTRIBUTOR_ROLE_GUID, USER_2)
                ]
            })),
        );
        fetch.set_graph(USER_1, Ok(member_profile(USER_1, false)));
        fetch.set_graph(USER_2, Ok(member_profile(USER_2, true)));

        let snap = snapshot(
            &fetch,
            SUB_1,
            TENANT,
            &EssentialEightSettings::defaults(),
            Utc::now(),
        )
        .await;
        assert_eq!(fetch.graph_requests().len(), 2);
        assert_eq!(
            snap.graph_users
                .get(USER_1)
                .and_then(|res| res.as_ref().ok())
                .and_then(|u| u.account_enabled),
            Some(false)
        );
        assert_eq!(
            snap.graph_users
                .get(USER_2)
                .and_then(|res| res.as_ref().ok())
                .and_then(|u| u.account_enabled),
            Some(true)
        );
    }

    #[tokio::test]
    async fn snapshot_skips_entra_group_resolution_when_approved_backup_admins_unset() {
        let rsv_id = format!(
            "/subscriptions/{SUB_1}/resourceGroups/rg-bkp/providers/Microsoft.RecoveryServices/vaults/nw-rsv"
        );
        let mut fetch = MockFetch::new().with_subscription(SUB_1);
        fetch.set_arm(
            provider_url(
                SUB_1,
                "Microsoft.RecoveryServices/vaults",
                RECOVERY_SERVICES_API,
            ),
            Ok(json!({ "value": [{ "id": rsv_id, "name": "nw-rsv" }] })),
        );
        fetch.set_arm(
            vault_role_assignments_url(&rsv_id),
            Ok(json!({
                "value": [{
                    "name": "vault-group",
                    "properties": {
                        "principalId": GROUP_1,
                        "principalType": "Group",
                        "roleDefinitionId": format!("/subscriptions/{SUB_1}/providers/Microsoft.Authorization/roleDefinitions/{OWNER_ROLE_GUID}"),
                        "scope": rsv_id
                    }
                }]
            })),
        );

        let directory = CountingDirectory::new();
        let e8_settings = EssentialEightSettings::defaults();
        assert!(!e8_settings.approved_backup_admins_configured());

        let snap = snapshot_with_groups(
            &fetch,
            SUB_1,
            TENANT,
            &e8_settings,
            Utc::now(),
            GroupContext::Connected {
                directory: &directory,
                workspace: "northwind",
            },
        )
        .await;

        assert_eq!(directory.total_calls(), 0);
        assert!(snap.entra_group_members.is_empty());

        // Confirming none (`State::None`) DOES activate Entra group resolution.
        let none_settings = EssentialEightSettings::defaults().with_no_approved_backup_admins();
        assert!(none_settings.approved_backup_admins_configured());
        let snap_none = snapshot_with_groups(
            &fetch,
            SUB_1,
            TENANT,
            &none_settings,
            Utc::now(),
            GroupContext::Connected {
                directory: &directory,
                workspace: "northwind",
            },
        )
        .await;
        assert!(directory.total_calls() > 0);
        assert!(snap_none.entra_group_members.contains_key(GROUP_1));
    }

    #[tokio::test]
    async fn graph_user_lookups_short_circuit_on_403_401_429_and_continue_on_404() {
        let sub_scope = format!("/subscriptions/{SUB_1}");

        for abort_err in [
            SourceError::PermissionDenied,
            SourceError::CredentialExpired,
            SourceError::RateLimited,
        ] {
            let mut fetch = MockFetch::new().with_subscription(SUB_1);
            fetch.set_arm(
                subscription_all_role_assignments_url(SUB_1),
                Ok(json!({
                    "value": [
                        user_assignment(SUB_1, &sub_scope, OWNER_ROLE_GUID, USER_1),
                        user_assignment(SUB_1, &sub_scope, OWNER_ROLE_GUID, USER_2),
                        user_assignment(SUB_1, &sub_scope, OWNER_ROLE_GUID, USER_3)
                    ]
                })),
            );
            fetch.set_graph(USER_1, Ok(member_profile(USER_1, false)));
            fetch.set_graph(USER_2, Err(abort_err));
            fetch.set_graph(USER_3, Ok(member_profile(USER_3, true)));

            let snap = snapshot(
                &fetch,
                SUB_1,
                TENANT,
                &EssentialEightSettings::defaults(),
                Utc::now(),
            )
            .await;
            assert_eq!(
                fetch.graph_requests(),
                vec![graph_user_url(USER_1), graph_user_url(USER_2)],
                "Graph lookups must stop after {abort_err:?}"
            );
            assert!(snap.graph_users.get(USER_1).is_some_and(Result::is_ok));
            assert_eq!(snap.graph_users.get(USER_2), Some(&Err(abort_err)));
            assert_eq!(snap.graph_users.get(USER_3), Some(&Err(abort_err)));
        }

        // Per-object 404 NotFound does not short-circuit remaining users.
        let mut fetch = MockFetch::new().with_subscription(SUB_1);
        fetch.set_arm(
            subscription_all_role_assignments_url(SUB_1),
            Ok(json!({
                "value": [
                    user_assignment(SUB_1, &sub_scope, OWNER_ROLE_GUID, USER_1),
                    user_assignment(SUB_1, &sub_scope, OWNER_ROLE_GUID, USER_2),
                    user_assignment(SUB_1, &sub_scope, OWNER_ROLE_GUID, USER_3)
                ]
            })),
        );
        fetch.set_graph(USER_1, Err(SourceError::NotFound));
        fetch.set_graph(USER_2, Ok(member_profile(USER_2, true)));
        fetch.set_graph(USER_3, Ok(member_profile(USER_3, false)));

        let snap = snapshot(
            &fetch,
            SUB_1,
            TENANT,
            &EssentialEightSettings::defaults(),
            Utc::now(),
        )
        .await;
        assert_eq!(fetch.graph_requests().len(), 3);
        assert_eq!(
            snap.graph_users.get(USER_1),
            Some(&Err(SourceError::NotFound))
        );
        assert!(snap.graph_users.get(USER_2).is_some_and(Result::is_ok));
        assert!(snap.graph_users.get(USER_3).is_some_and(Result::is_ok));
    }

    #[tokio::test]
    async fn graph_user_cache_reuses_results_and_abort_across_two_subscriptions() {
        // Part 1: resolved users and per-object 404s are reused on subscription 2.
        let mut fetch = MockFetch::new()
            .with_subscription(SUB_1)
            .with_subscription(SUB_2);
        let scope_1 = format!("/subscriptions/{SUB_1}");
        let scope_2 = format!("/subscriptions/{SUB_2}");
        fetch.set_arm(
            subscription_all_role_assignments_url(SUB_1),
            Ok(json!({
                "value": [
                    user_assignment(SUB_1, &scope_1, OWNER_ROLE_GUID, USER_1),
                    user_assignment(SUB_1, &scope_1, CONTRIBUTOR_ROLE_GUID, USER_2)
                ]
            })),
        );
        fetch.set_arm(
            subscription_all_role_assignments_url(SUB_2),
            Ok(json!({
                "value": [
                    user_assignment(SUB_2, &scope_2, OWNER_ROLE_GUID, USER_1),
                    user_assignment(SUB_2, &scope_2, CONTRIBUTOR_ROLE_GUID, USER_2),
                    user_assignment(SUB_2, &scope_2, CONTRIBUTOR_ROLE_GUID, USER_3)
                ]
            })),
        );
        fetch.set_graph(USER_1, Ok(member_profile(USER_1, true)));
        fetch.set_graph(USER_2, Err(SourceError::NotFound));
        fetch.set_graph(USER_3, Ok(member_profile(USER_3, false)));

        let mut cache = GraphUserCache::default();
        let mut group_run = GroupRun::new(GroupContext::NotConfigured);
        let e8_settings = EssentialEightSettings::defaults();
        let now = Utc::now();

        let snap_1 = snapshot_for_run(
            &fetch,
            SUB_1,
            TENANT,
            &e8_settings,
            now,
            &mut cache,
            &mut group_run,
            &[SUB_1.to_owned()],
        )
        .await;
        assert_eq!(fetch.graph_requests().len(), 2);

        let snap_2 = snapshot_for_run(
            &fetch,
            SUB_2,
            TENANT,
            &e8_settings,
            now,
            &mut cache,
            &mut group_run,
            &[SUB_2.to_owned()],
        )
        .await;
        assert_eq!(
            fetch.graph_requests(),
            vec![
                graph_user_url(USER_1),
                graph_user_url(USER_2),
                graph_user_url(USER_3)
            ]
        );
        assert_eq!(
            snap_1.graph_users.get(USER_1),
            snap_2.graph_users.get(USER_1)
        );
        assert_eq!(
            snap_2.graph_users.get(USER_2),
            Some(&Err(SourceError::NotFound))
        );
        assert_eq!(
            snap_2
                .graph_users
                .get(USER_3)
                .and_then(|res| res.as_ref().ok())
                .and_then(|u| u.account_enabled),
            Some(false)
        );

        // Part 2: a tenant-wide 403 abort on subscription 1 prevents Graph calls on subscription 2.
        let mut abort_fetch = MockFetch::new()
            .with_subscription(SUB_1)
            .with_subscription(SUB_2);
        abort_fetch.set_arm(
            subscription_all_role_assignments_url(SUB_1),
            Ok(json!({
                "value": [
                    user_assignment(SUB_1, &scope_1, OWNER_ROLE_GUID, USER_1),
                    user_assignment(SUB_1, &scope_1, CONTRIBUTOR_ROLE_GUID, USER_2)
                ]
            })),
        );
        abort_fetch.set_arm(
            subscription_all_role_assignments_url(SUB_2),
            Ok(json!({
                "value": [
                    user_assignment(SUB_2, &scope_2, OWNER_ROLE_GUID, USER_1),
                    user_assignment(SUB_2, &scope_2, CONTRIBUTOR_ROLE_GUID, USER_4)
                ]
            })),
        );
        abort_fetch.set_graph(USER_1, Ok(member_profile(USER_1, true)));
        abort_fetch.set_graph(USER_2, Err(SourceError::PermissionDenied));
        abort_fetch.set_graph(USER_4, Ok(member_profile(USER_4, true)));

        let mut abort_cache = GraphUserCache::default();
        let mut abort_groups = GroupRun::new(GroupContext::NotConfigured);
        let _ = snapshot_for_run(
            &abort_fetch,
            SUB_1,
            TENANT,
            &e8_settings,
            now,
            &mut abort_cache,
            &mut abort_groups,
            &[SUB_1.to_owned()],
        )
        .await;
        assert_eq!(abort_fetch.graph_requests().len(), 2);

        let abort_snap_2 = snapshot_for_run(
            &abort_fetch,
            SUB_2,
            TENANT,
            &e8_settings,
            now,
            &mut abort_cache,
            &mut abort_groups,
            &[SUB_2.to_owned()],
        )
        .await;
        assert_eq!(abort_fetch.graph_requests().len(), 2);
        assert!(
            abort_snap_2
                .graph_users
                .get(USER_1)
                .is_some_and(Result::is_ok)
        );
        assert_eq!(
            abort_snap_2.graph_users.get(USER_4),
            Some(&Err(SourceError::PermissionDenied))
        );
    }
}
