//! Reads one subscription for the shipped tests: its identity first, then each listing the
//! tests evaluate, each read once and to its last page.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fmt::Write,
};

use chrono::{DateTime, Duration, Utc};
use serde_json::Value;

use super::{
    Parameters,
    groups::{GroupContext, GroupMembers, GroupResolutionError},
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
    pub(crate) role_definitions: Listing,
    pub(crate) recovery_vaults: RecoveryVaults,
    pub(crate) backup_vaults: BackupVaults,
    pub(crate) web_apps: WebApps,
    pub(crate) aks_clusters: Listing,
    pub(crate) subscription_role_assignments: Listing,
    pub(crate) all_subscription_role_assignments: Listing,
    pub(crate) graph_users: HashMap<String, Result<Value, SourceError>>,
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
/// (`$filter=atScope()`). Used by `azure-rbac-owner-count-max` and `azure-rbac-no-disabled-accounts`.
pub fn subscription_role_assignments_url(id: &str) -> String {
    format!(
        "{}/providers/Microsoft.Authorization/roleAssignments?api-version={PERMISSIONS_API}&$filter=atScope()",
        subscription_url(id)
    )
}

/// URL for listing all Azure RBAC role assignments that apply to a subscription — at the
/// subscription, inherited from above (management groups and root), and at every scope inside it
/// (resource groups and individual resources). Omitting `$filter=atScope()` returns assignments at
/// subscopes as well as at and above the subscription; see Microsoft Learn
/// Role Assignments - List For Subscription:
/// https://learn.microsoft.com/en-us/rest/api/authorization/role-assignments/list-for-subscription
pub fn subscription_all_role_assignments_url(id: &str) -> String {
    format!(
        "{}/providers/Microsoft.Authorization/roleAssignments?api-version={PERMISSIONS_API}",
        subscription_url(id)
    )
}

/// URL for reading a single Microsoft Entra ID user through Microsoft Graph v1.0.
pub fn graph_user_url(principal_id: &str) -> String {
    format!("{GRAPH}/users/{principal_id}?$select=id,userPrincipalName,userType,accountEnabled")
}

/// URL for reading an Azure SQL server's default blob auditing policy.
pub fn sql_auditing_url(server_id: &str) -> String {
    format!("{RESOURCE_MANAGER}{server_id}/auditingSettings/default?api-version={SQL_API}")
}

/// URL for listing databases on an Azure SQL server.
pub fn sql_databases_url(server_id: &str) -> String {
    format!("{RESOURCE_MANAGER}{server_id}/databases?api-version={SQL_API}")
}

/// URL for reading an Azure SQL database's current Transparent Data Encryption setting.
pub fn sql_tde_url(database_id: &str) -> String {
    format!(
        "{RESOURCE_MANAGER}{database_id}/transparentDataEncryption/current?api-version={SQL_API}"
    )
}

/// URL for listing direct and inherited Azure RBAC role assignments at a vault scope.
pub fn vault_role_assignments_url(vault_id: &str) -> String {
    format!(
        "{RESOURCE_MANAGER}{vault_id}/providers/Microsoft.Authorization/roleAssignments?api-version={PERMISSIONS_API}&$filter=atScope()"
    )
}

/// URL for reading a Recovery Services vault's backup storage config (`storageModelType`,
/// `crossRegionRestoreFlag`), per Microsoft Learn Backup Resource Storage Configs - Get.
pub fn vault_storage_config_url(vault_id: &str) -> String {
    format!(
        "{RESOURCE_MANAGER}{vault_id}/backupstorageconfig/vaultstorageconfig?api-version={RECOVERY_SERVICES_API}"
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
        "{RESOURCE_MANAGER}{vault_id}/backupJobs?api-version={RECOVERY_SERVICES_API}&$filter={}",
        percent_encode(&filter)
    )
}

fn valid_dcr_resource_id(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let valid = lower.starts_with("/subscriptions/")
        && lower.contains("/providers/microsoft.insights/datacollectionrules/")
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
            list_all(fetch, format!("{RESOURCE_MANAGER}{resource_id}{suffix}")).await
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
                .get(format!("{RESOURCE_MANAGER}{resource_id}{suffix}"))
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
    parameters: &Parameters,
    as_of: DateTime<Utc>,
) -> Snapshot {
    snapshot_with_groups(
        fetch,
        id,
        tenant,
        parameters,
        as_of,
        GroupContext::NotConfigured,
    )
    .await
}

/// Reads every listing the shipped tests evaluate, optionally resolving Entra ID group
/// memberships for privileged Azure Backup vault assignments through `groups`.
pub(crate) async fn snapshot_with_groups(
    fetch: &impl Fetch,
    id: &str,
    tenant: &str,
    parameters: &Parameters,
    as_of: DateTime<Utc>,
    groups: GroupContext<'_>,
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
        .filter_map(|dcr| dcr["id"].as_str().map(|id| id.trim().to_ascii_lowercase()))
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
            let norm = raw_id.to_ascii_lowercase();
            if local_dcr_ids.contains(&norm) || referenced_dcrs.contains_key(&norm) {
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
    let restore_window = parameters
        .backup_restore_test_interval_days
        .map(|days| (as_of - Duration::days(i64::from(days)), as_of));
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
    let owner_roles = super::rules::critical::OwnerRoleMatcher::resolve(&role_definitions.items);
    let user_principal_ids: BTreeSet<String> = subscription_role_assignments
        .items
        .iter()
        .chain(
            all_subscription_role_assignments
                .items
                .iter()
                .filter(|assignment| {
                    let role_def_id = assignment["properties"]["roleDefinitionId"]
                        .as_str()
                        .unwrap_or_default();
                    owner_roles.matches(role_def_id)
                }),
        )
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
        let fetched = if super::valid_guid(&principal_id) {
            fetch.get_graph(graph_user_url(&principal_id)).await
        } else {
            Err(SourceError::Unavailable)
        };
        graph_users.insert(principal_id, fetched);
    }

    let backup_group_ids: BTreeSet<String> = rsv_roles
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
                super::rules::essential_eight::classify_role(role_def_id, &role_definitions.items),
                super::rules::essential_eight::RoleAccess::Privileged(_)
            ) {
                return None;
            }
            props["principalId"]
                .as_str()
                .map(|pid| pid.trim().to_ascii_lowercase())
                .filter(|pid| !pid.is_empty())
        })
        .collect();
    let mut entra_group_members = HashMap::new();
    if !backup_group_ids.is_empty() {
        match groups {
            GroupContext::NotConfigured => {
                for group_id in backup_group_ids {
                    entra_group_members.insert(
                        group_id,
                        GroupMembers::failed(GroupResolutionError::EntraNotConfigured),
                    );
                }
            }
            GroupContext::Disconnected => {
                for group_id in backup_group_ids {
                    entra_group_members.insert(
                        group_id,
                        GroupMembers::failed(GroupResolutionError::EntraDisconnected),
                    );
                }
            }
            GroupContext::Connected {
                directory,
                workspace,
            } => match directory.tenant_for(workspace) {
                None => {
                    for group_id in backup_group_ids {
                        entra_group_members.insert(
                            group_id,
                            GroupMembers::failed(GroupResolutionError::EntraNotConfigured),
                        );
                    }
                }
                Some(entra_tenant) if !entra_tenant.eq_ignore_ascii_case(tenant) => {
                    for group_id in backup_group_ids {
                        entra_group_members.insert(
                            group_id,
                            GroupMembers::failed(GroupResolutionError::DifferentTenant),
                        );
                    }
                }
                Some(_) => {
                    let mut valid_ids = Vec::new();
                    for group_id in backup_group_ids {
                        if super::valid_guid(&group_id) {
                            valid_ids.push(group_id);
                        } else {
                            entra_group_members.insert(
                                group_id,
                                GroupMembers::failed(GroupResolutionError::ReadFailed(
                                    SourceError::Unavailable,
                                )),
                            );
                        }
                    }
                    if !valid_ids.is_empty() {
                        let mut resolved: HashMap<String, GroupMembers> = directory
                            .resolve_groups(workspace, &valid_ids)
                            .await
                            .into_iter()
                            .map(|(key, value)| (key.trim().to_ascii_lowercase(), value))
                            .collect();
                        for group_id in valid_ids {
                            let members = resolved.remove(&group_id).unwrap_or_else(|| {
                                GroupMembers::failed(GroupResolutionError::ReadFailed(
                                    SourceError::Unavailable,
                                ))
                            });
                            entra_group_members.insert(group_id, members);
                        }
                    }
                }
            },
        }
    }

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
