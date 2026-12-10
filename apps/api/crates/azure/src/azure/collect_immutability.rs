//! Collection helpers and RBAC scope classification for the Azure event log immutability and
//! access-protection test (`azure-event-log-immutability-and-access-protection`, `ISM-1815`).
//!
//! Reads only the ARM endpoints missing from the shared subscription snapshot:
//! - Log Analytics workspaces (`Microsoft.OperationalInsights/workspaces`, `2025-02-01`)
//! - Management locks (`Microsoft.Authorization/locks`, `2016-09-01`)
//! - Blob containers (`.../blobServices/default/containers`, `STORAGE_API`) and their container
//!   immutability policies (`.../immutabilityPolicies/default`, `STORAGE_API`) for referenced and
//!   operator-listed log Storage Accounts only.
//!
//! All list calls follow `nextLink` via [`list_all`] until exhausted and inherit W17-I's HTTP 429
//! `Retry-After` / exponential-backoff retry handling in [`super::source::Arm`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, btree_map::Entry};

use serde_json::Value;

use super::{
    collect::{STORAGE_API, encode_resource_id, normalize_arm_id},
    routes::action_matches,
    source::{Fetch, Listing, RESOURCE_MANAGER, SourceError, list_all},
    valid_guid,
};
use crate::test_settings::Settings;

/// Azure Monitor Log Analytics Workspaces REST API version (Workspaces - List):
/// https://learn.microsoft.com/en-us/rest/api/loganalytics/workspaces/list
pub const LOG_ANALYTICS_API: &str = "2025-02-01";

/// Azure Resource Manager Management Locks REST API version (List At Subscription Level):
/// https://learn.microsoft.com/en-us/rest/api/resources/management-locks/list-at-subscription-level
pub const LOCKS_API: &str = "2016-09-01";

/// Shared parameter key for optional operator-listed log Storage Accounts and Log Analytics
/// workspaces outside subscription diagnostic settings (for example Entra ID archive stores).
pub const ADDITIONAL_LOG_RESOURCE_IDS_KEY: &str = "additional_log_resource_ids";

/// Built-in read-only Azure RBAC role definition GUIDs that never permit purging, deleting,
/// shortening retention, removing locks, or modifying diagnostic settings / immutability policies.
/// Verified against Microsoft Learn built-in roles (General, Monitor, Storage):
/// https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/monitor
/// https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/storage
const READ_ONLY_LOG_ROLE_IDS: &[&str] = &[
    // Reader
    "acdd72a7-3385-48ef-bd42-f606fba81ae7",
    // Log Analytics Reader
    "73c42c96-874c-492b-b04d-ab87d138a893",
    // Monitoring Reader
    "43d0d8ad-25c7-4714-9337-8ba259a9fe05",
    // Storage Blob Data Reader
    "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1",
];

/// Control-plane authorization and lock-tampering actions that let a principal remove management
/// locks or grant themselves purge/delete access at any log-relevant scope.
const AUTH_AND_LOCK_ACTIONS: &[&str] = &[
    "Microsoft.Authorization/locks/delete",
    "Microsoft.Authorization/locks/write",
    "Microsoft.Authorization/roleAssignments/write",
    "Microsoft.Authorization/roleAssignments/delete",
    "Microsoft.Authorization/roleDefinitions/write",
    "Microsoft.Authorization/elevateAccess/action",
];

/// Control-plane actions that delete or alter subscription diagnostic settings.
const DIAGNOSTIC_SETTING_ACTIONS: &[&str] = &[
    "Microsoft.Insights/diagnosticSettings/delete",
    "Microsoft.Insights/diagnosticSettings/write",
];

/// Control-plane actions that delete or alter Azure Monitor Data Collection Rules or associations.
const DCR_ACTIONS: &[&str] = &[
    "Microsoft.Insights/dataCollectionRules/delete",
    "Microsoft.Insights/dataCollectionRules/write",
    "Microsoft.Insights/dataCollectionRuleAssociations/delete",
    "Microsoft.Insights/dataCollectionRuleAssociations/write",
];

/// Control-plane actions that purge, delete, shorten retention on, or obtain shared keys for
/// Log Analytics workspaces.
const WORKSPACE_ACTIONS: &[&str] = &[
    "Microsoft.OperationalInsights/workspaces/purge/action",
    "Microsoft.OperationalInsights/workspaces/delete",
    "Microsoft.OperationalInsights/workspaces/write",
    "Microsoft.OperationalInsights/workspaces/tables/write",
    "Microsoft.OperationalInsights/workspaces/tables/delete",
    "Microsoft.OperationalInsights/workspaces/sharedKeys/action",
];

/// Control-plane actions that delete or modify log Storage Accounts, access keys, SAS tokens,
/// blob services/containers, or container WORM immutability policies.
const STORAGE_CONTROL_ACTIONS: &[&str] = &[
    "Microsoft.Storage/storageAccounts/delete",
    "Microsoft.Storage/storageAccounts/write",
    "Microsoft.Storage/storageAccounts/listKeys/action",
    "Microsoft.Storage/storageAccounts/regenerateKey/action",
    "Microsoft.Storage/storageAccounts/listAccountSas/action",
    "Microsoft.Storage/storageAccounts/listServiceSas/action",
    "Microsoft.Storage/storageAccounts/blobServices/write",
    "Microsoft.Storage/storageAccounts/blobServices/containers/delete",
    "Microsoft.Storage/storageAccounts/blobServices/containers/write",
    "Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies/write",
    "Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies/delete",
];

/// Data-plane actions (`dataActions`) that write, modify, or delete blobs in log containers,
/// including WORM super-user overrides.
const STORAGE_DATA_ACTIONS: &[&str] = &[
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete",
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write",
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/add/action",
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/permanentDelete/action",
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/modifyPermissions/action",
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/immutableStorage/runAsSuperUser/action",
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/runAsSuperUser/action",
];

/// URL for listing all Log Analytics workspaces in a subscription.
/// https://learn.microsoft.com/en-us/rest/api/loganalytics/workspaces/list
pub fn workspaces_url(subscription_id: &str) -> String {
    format!(
        "{RESOURCE_MANAGER}/subscriptions/{subscription_id}/providers/Microsoft.OperationalInsights/workspaces?api-version={LOG_ANALYTICS_API}"
    )
}

/// URL for listing all management locks in a subscription (subscription, resource group, and
/// resource levels).
/// https://learn.microsoft.com/en-us/rest/api/resources/management-locks/list-at-subscription-level
pub fn locks_url(subscription_id: &str) -> String {
    format!(
        "{RESOURCE_MANAGER}/subscriptions/{subscription_id}/providers/Microsoft.Authorization/locks?api-version={LOCKS_API}"
    )
}

/// URL for listing blob containers of an Azure Storage Account.
/// https://learn.microsoft.com/en-us/rest/api/storagerp/blob-containers/list
pub fn blob_containers_url(storage_account_id: &str) -> String {
    format!(
        "{RESOURCE_MANAGER}{}/blobServices/default/containers?api-version={STORAGE_API}",
        encode_resource_id(storage_account_id)
    )
}

/// URL for reading a blob container's WORM time-based immutability policy.
/// https://learn.microsoft.com/en-us/rest/api/storagerp/blob-containers/get-immutability-policy
pub fn container_immutability_policy_url(container_id: &str) -> String {
    format!(
        "{RESOURCE_MANAGER}{}/immutabilityPolicies/default?api-version={STORAGE_API}",
        encode_resource_id(container_id)
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum LogResourceKind {
    StorageAccount,
    LogAnalyticsWorkspace,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedLogResourceId {
    pub(crate) normalized: String,
    pub(crate) display: String,
    pub(crate) subscription_id: String,
    pub(crate) kind: LogResourceKind,
}

fn safe_arm_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && !segment.contains("..")
        && !segment.contains('?')
        && !segment.contains('#')
        && !segment.contains('\\')
        && !segment
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
}

/// Parses an Azure Storage Account or Log Analytics Workspace ARM resource ID:
/// `/subscriptions/{guid}/resourceGroups/{rg}/providers/Microsoft.Storage/storageAccounts/{name}`
/// or `/subscriptions/{guid}/resourceGroups/{rg}/providers/Microsoft.OperationalInsights/workspaces/{name}`.
pub(crate) fn parse_log_resource_id(raw: &str) -> Option<ParsedLogResourceId> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') || trimmed.ends_with('/') {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() != 9 || !parts[0].is_empty() {
        return None;
    }
    if !parts[1].eq_ignore_ascii_case("subscriptions")
        || !valid_guid(parts[2])
        || !parts[3].eq_ignore_ascii_case("resourceGroups")
        || !safe_arm_segment(parts[4])
        || !parts[5].eq_ignore_ascii_case("providers")
        || !safe_arm_segment(parts[8])
    {
        return None;
    }
    let kind = if parts[6].eq_ignore_ascii_case("Microsoft.Storage")
        && parts[7].eq_ignore_ascii_case("storageAccounts")
    {
        LogResourceKind::StorageAccount
    } else if parts[6].eq_ignore_ascii_case("Microsoft.OperationalInsights")
        && parts[7].eq_ignore_ascii_case("workspaces")
    {
        LogResourceKind::LogAnalyticsWorkspace
    } else {
        return None;
    };
    Some(ParsedLogResourceId {
        normalized: trimmed.to_ascii_lowercase(),
        display: trimmed.to_owned(),
        subscription_id: parts[2].to_ascii_lowercase(),
        kind,
    })
}

/// Validates an operator-supplied ARM resource ID for `additional_log_resource_ids`.
pub(crate) fn valid_log_resource_id(raw: &str) -> bool {
    parse_log_resource_id(raw).is_some()
}

/// Blob containers and per-container `immutabilityPolicies/default` reads for one in-scope log
/// Storage Account.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct StorageContainersData {
    pub(crate) storage_account_id: String,
    pub(crate) containers: Listing,
    /// Keyed by lowercased container ARM ID.
    pub(crate) immutability_policies: BTreeMap<String, Result<Value, SourceError>>,
}

/// A cross-subscription or malformed destination discovered from diagnostic settings or DCRs.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct DiscoveredDestination {
    pub(crate) resource_id: String,
    pub(crate) display_id: String,
    pub(crate) source: String,
}

/// All subscription-scoped collection results for `azure-event-log-immutability-and-access-protection`.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct EventLogImmutabilityData {
    pub(crate) workspaces: Listing,
    pub(crate) locks: Listing,
    /// Keyed by lowercased Storage Account ARM ID.
    pub(crate) storage_containers: BTreeMap<String, StorageContainersData>,
    /// In-subscription log Storage Account IDs (lowercased -> display ARM ID).
    pub(crate) in_sub_storage_ids: BTreeMap<String, String>,
    /// Present only for Storage Accounts referenced solely by DCR destinations that explicitly
    /// named `containerName`(s); maps lowercased Storage Account ARM ID -> lowercased container names.
    pub(crate) dcr_only_storage_containers: BTreeMap<String, BTreeSet<String>>,
    /// In-subscription Log Analytics Workspace IDs (lowercased -> display ARM ID).
    pub(crate) in_sub_workspace_ids: BTreeMap<String, String>,
    /// In-subscription DCR ARM IDs (lowercased) that route logs to a Storage Account or Workspace.
    pub(crate) in_sub_dcr_ids: BTreeSet<String>,
    pub(crate) cross_subscription_destinations: Vec<DiscoveredDestination>,
    pub(crate) malformed_destinations: Vec<DiscoveredDestination>,
    pub(crate) has_active_diagnostic_settings: bool,
}

impl EventLogImmutabilityData {
    /// True when at least one in-subscription log Storage Account or Log Analytics Workspace was
    /// discovered for this subscription.
    pub(crate) fn has_in_sub_log_resources(&self) -> bool {
        !self.in_sub_storage_ids.is_empty() || !self.in_sub_workspace_ids.is_empty()
    }
}

/// Which in-scope log targets an Azure RBAC role assignment scope covers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ScopeTargets {
    pub(crate) diagnostic_settings: bool,
    pub(crate) dcrs: bool,
    pub(crate) storage: bool,
    pub(crate) workspaces: bool,
}

impl ScopeTargets {
    pub(crate) fn any(self) -> bool {
        self.diagnostic_settings || self.dcrs || self.storage || self.workspaces
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LogRoleAccess {
    ReadOnly,
    Privileged(String),
    Unknown,
}

/// Whether `ancestor_scope` covers `target_id` in Azure RBAC (including root `/`, inherited
/// management groups, subscription, resource group, or exact resource match).
pub(crate) fn rbac_scope_covers(ancestor_scope: &str, target_id: &str) -> bool {
    let scope = normalize_arm_id(ancestor_scope);
    let target = normalize_arm_id(target_id);
    if scope.is_empty() || target.is_empty() {
        return false;
    }
    if scope == "/" || scope.starts_with("/providers/microsoft.management/managementgroups/") {
        return true;
    }
    target == scope || target.starts_with(&format!("{scope}/"))
}

/// Determines which in-scope event log targets a role assignment at `scope` can affect.
pub(crate) fn assignment_scope_targets(
    subscription_id: &str,
    scope: &str,
    data: &EventLogImmutabilityData,
) -> ScopeTargets {
    let norm_scope = normalize_arm_id(scope);
    if norm_scope.is_empty() {
        return ScopeTargets::default();
    }
    let sub_scope = format!(
        "/subscriptions/{}",
        subscription_id.trim().to_ascii_lowercase()
    );
    let diagnostic_settings =
        data.has_in_sub_log_resources() && rbac_scope_covers(&norm_scope, &sub_scope);
    let dcrs = data
        .in_sub_dcr_ids
        .iter()
        .any(|dcr_id| rbac_scope_covers(&norm_scope, dcr_id));
    let storage = data.in_sub_storage_ids.keys().any(|sa_id| {
        if rbac_scope_covers(&norm_scope, sa_id) {
            return true;
        }
        let child_prefix = format!("{sa_id}/");
        if !norm_scope.starts_with(&child_prefix) {
            return false;
        }
        // Container-scoped role assignments apply unless the storage account is restricted solely
        // to specific DCR container names and this assignment targets a different container.
        if let Some(allowed_containers) = data.dcr_only_storage_containers.get(sa_id) {
            let suffix = &norm_scope[child_prefix.len()..];
            if let Some(rest) = suffix.strip_prefix("blobservices/default/containers/") {
                let container_name = rest.split('/').next().unwrap_or_default();
                return allowed_containers.contains(container_name);
            }
        }
        true
    });
    let workspaces = data.in_sub_workspace_ids.keys().any(|ws_id| {
        rbac_scope_covers(&norm_scope, ws_id) || norm_scope.starts_with(&format!("{ws_id}/"))
    });
    ScopeTargets {
        diagnostic_settings,
        dcrs,
        storage,
        workspaces,
    }
}

/// Classifies an Azure RBAC role definition against the log-protection targets covered by an
/// assignment's scope.
pub(crate) fn classify_log_role(
    role_definition_id: &str,
    definitions: &[Value],
    targets: ScopeTargets,
) -> LogRoleAccess {
    if !targets.any() {
        return LogRoleAccess::ReadOnly;
    }
    let norm = normalize_arm_id(role_definition_id);
    let guid = norm.rsplit('/').next().unwrap_or(norm.as_str());

    if READ_ONLY_LOG_ROLE_IDS
        .iter()
        .any(|known| guid.eq_ignore_ascii_case(known))
    {
        return LogRoleAccess::ReadOnly;
    }

    // Well-known Azure built-in roles verified against Microsoft Learn RBAC references.
    if guid.eq_ignore_ascii_case("8e3af657-a8ff-443c-a75c-2fe8c4bcb635") {
        return LogRoleAccess::Privileged("Owner".to_owned());
    }
    if guid.eq_ignore_ascii_case("b24988ac-6180-42a0-ab88-20f7382dd24c") {
        return LogRoleAccess::Privileged("Contributor".to_owned());
    }
    if guid.eq_ignore_ascii_case("18d7d88d-d35e-4fb5-a5c3-7773c20a72d9") {
        return LogRoleAccess::Privileged("User Access Administrator".to_owned());
    }
    if guid.eq_ignore_ascii_case("92aaf0da-9dab-42b6-94a3-d43ce8d16293") {
        // Log Analytics Contributor grants Microsoft.OperationalInsights/*,
        // Microsoft.Insights/diagnosticSettings/*, and Microsoft.Storage/storageAccounts/listKeys/action.
        return if targets.diagnostic_settings || targets.workspaces || targets.storage {
            LogRoleAccess::Privileged("Log Analytics Contributor".to_owned())
        } else {
            LogRoleAccess::ReadOnly
        };
    }
    if guid.eq_ignore_ascii_case("150f5e0c-0603-4f03-8c7f-cf70034c4e90") {
        return if targets.workspaces {
            LogRoleAccess::Privileged("Data Purger".to_owned())
        } else {
            LogRoleAccess::ReadOnly
        };
    }
    if guid.eq_ignore_ascii_case("749f88d5-cbae-40b8-bcfc-e573ddc772fa") {
        return if targets.diagnostic_settings || targets.dcrs || targets.workspaces {
            LogRoleAccess::Privileged("Monitoring Contributor".to_owned())
        } else {
            LogRoleAccess::ReadOnly
        };
    }
    if guid.eq_ignore_ascii_case("17d1049b-9a84-46fb-8f53-869881c3d3ab") {
        // Storage Account Contributor grants Microsoft.Storage/storageAccounts/* and
        // Microsoft.Insights/diagnosticSettings/*.
        return if targets.storage || targets.diagnostic_settings {
            LogRoleAccess::Privileged("Storage Account Contributor".to_owned())
        } else {
            LogRoleAccess::ReadOnly
        };
    }
    if guid.eq_ignore_ascii_case("b7e6dc6d-f1e8-4753-8033-0f276bb0955b") {
        return if targets.storage {
            LogRoleAccess::Privileged("Storage Blob Data Owner".to_owned())
        } else {
            LogRoleAccess::ReadOnly
        };
    }
    if guid.eq_ignore_ascii_case("ba92f5b4-2d11-453d-a403-e96b0029c9fe") {
        return if targets.storage {
            LogRoleAccess::Privileged("Storage Blob Data Contributor".to_owned())
        } else {
            LogRoleAccess::ReadOnly
        };
    }

    // Dynamic inspection for custom roles and all other built-in roles.
    let found = definitions.iter().find(|def| {
        def["id"]
            .as_str()
            .is_some_and(|id| normalize_arm_id(id) == norm)
            || def["name"]
                .as_str()
                .is_some_and(|name| normalize_arm_id(name) == guid)
    });
    let Some(def) = found else {
        return LogRoleAccess::Unknown;
    };
    let props = &def["properties"];
    let role_name = props["roleName"]
        .as_str()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or(guid)
        .to_owned();
    let Some(perms) = props["permissions"].as_array() else {
        return LogRoleAccess::Unknown;
    };
    if perms.is_empty() {
        return LogRoleAccess::Unknown;
    }

    let mut control_targets: Vec<&str> = AUTH_AND_LOCK_ACTIONS.to_vec();
    if targets.diagnostic_settings {
        control_targets.extend_from_slice(DIAGNOSTIC_SETTING_ACTIONS);
    }
    if targets.dcrs {
        control_targets.extend_from_slice(DCR_ACTIONS);
    }
    if targets.workspaces {
        control_targets.extend_from_slice(WORKSPACE_ACTIONS);
    }
    if targets.storage {
        control_targets.extend_from_slice(STORAGE_CONTROL_ACTIONS);
    }

    for entry in perms {
        let actions: Vec<&str> = entry["actions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let not_actions: Vec<&str> = entry["notActions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        for target in &control_targets {
            if actions
                .iter()
                .any(|pattern| action_matches(pattern, target))
                && !not_actions
                    .iter()
                    .any(|excluded| action_matches(excluded, target))
            {
                return LogRoleAccess::Privileged(role_name);
            }
        }
        if targets.storage {
            let data_actions: Vec<&str> = entry["dataActions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let not_data_actions: Vec<&str> = entry["notDataActions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            for target in STORAGE_DATA_ACTIONS {
                if data_actions
                    .iter()
                    .any(|pattern| action_matches(pattern, target))
                    && !not_data_actions
                        .iter()
                        .any(|excluded| action_matches(excluded, target))
                {
                    return LogRoleAccess::Privileged(role_name);
                }
            }
        }
    }

    LogRoleAccess::ReadOnly
}

/// Returns the Microsoft Entra ID group object IDs holding a privileged purge/delete/modify role
/// over any in-scope log resource, diagnostic setting, or DCR in `subscription_id`, so `collect.rs`
/// can resolve their transitive members through the shared per-run [`super::groups::GroupRun`].
pub(crate) fn privileged_log_group_ids(
    subscription_id: &str,
    data: &EventLogImmutabilityData,
    all_role_assignments: &Listing,
    role_definitions: &Listing,
) -> BTreeSet<String> {
    if !data.has_in_sub_log_resources() {
        return BTreeSet::new();
    }
    all_role_assignments
        .items
        .iter()
        .filter_map(|assignment| {
            let props = &assignment["properties"];
            let is_group = props["principalType"]
                .as_str()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("Group"));
            if !is_group {
                return None;
            }
            let scope = props["scope"].as_str().unwrap_or_default();
            let targets = assignment_scope_targets(subscription_id, scope, data);
            if !targets.any() {
                return None;
            }
            let role_def_id = props["roleDefinitionId"].as_str().unwrap_or_default();
            if !matches!(
                classify_log_role(role_def_id, &role_definitions.items, targets),
                LogRoleAccess::Privileged(_)
            ) {
                return None;
            }
            props["principalId"]
                .as_str()
                .map(|pid| pid.trim().to_ascii_lowercase())
                .filter(|pid| !pid.is_empty())
        })
        .collect()
}

fn diagnostic_setting_is_active(setting: &Value) -> bool {
    setting["properties"]["logs"]
        .as_array()
        .is_some_and(|logs| logs.iter().any(|log| log["enabled"] == Value::Bool(true)))
}

fn routed_dcr_destination_names(dcr: &Value) -> HashSet<String> {
    dcr["properties"]["dataFlows"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|flow| {
            flow["destinations"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(|name| name.trim().to_ascii_lowercase())
                .filter(|name| !name.is_empty())
        })
        .collect()
}

fn dcr_destination_routed(dest: &Value, routed: &HashSet<String>) -> bool {
    dest["name"]
        .as_str()
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .is_some_and(|name| routed.contains(&name))
}

fn non_empty_trimmed(value: &Value) -> Option<&str> {
    value.as_str().map(str::trim).filter(|s| !s.is_empty())
}

pub(crate) fn container_is_system(name: &str) -> bool {
    name.trim().starts_with('$')
}

pub(crate) fn container_arm_id(storage_account_id: &str, container: &Value) -> Option<String> {
    if let Some(id) = non_empty_trimmed(&container["id"]).filter(|id| id.starts_with('/')) {
        return Some(id.to_owned());
    }
    let name = non_empty_trimmed(&container["name"])?;
    if !safe_arm_segment(name) || name.contains('/') {
        return None;
    }
    Some(format!(
        "{}/blobServices/default/containers/{name}",
        storage_account_id.trim_end_matches('/')
    ))
}

struct DestinationCollector<'a> {
    sub_norm: &'a str,
    data: &'a mut EventLogImmutabilityData,
    cross_sub: &'a mut BTreeSet<DiscoveredDestination>,
    malformed: &'a mut BTreeSet<DiscoveredDestination>,
    full_storage_accounts: &'a mut BTreeSet<String>,
    dcr_container_names: &'a mut BTreeMap<String, BTreeSet<String>>,
}

impl DestinationCollector<'_> {
    fn record(
        &mut self,
        raw: &str,
        expected: LogResourceKind,
        source: String,
        container_name: Option<&str>,
    ) {
        match parse_log_resource_id(raw) {
            Some(parsed) if parsed.kind == expected => {
                if parsed.subscription_id == self.sub_norm {
                    match parsed.kind {
                        LogResourceKind::StorageAccount => {
                            self.data
                                .in_sub_storage_ids
                                .entry(parsed.normalized.clone())
                                .or_insert(parsed.display);
                            if let Some(cname) = container_name {
                                self.dcr_container_names
                                    .entry(parsed.normalized)
                                    .or_default()
                                    .insert(cname.trim().to_ascii_lowercase());
                            } else {
                                self.full_storage_accounts.insert(parsed.normalized);
                            }
                        }
                        LogResourceKind::LogAnalyticsWorkspace => {
                            self.data
                                .in_sub_workspace_ids
                                .entry(parsed.normalized)
                                .or_insert(parsed.display);
                        }
                    }
                } else {
                    self.cross_sub.insert(DiscoveredDestination {
                        resource_id: parsed.normalized,
                        display_id: parsed.display,
                        source,
                    });
                }
            }
            _ => {
                self.malformed.insert(DiscoveredDestination {
                    resource_id: normalize_arm_id(raw),
                    display_id: raw.trim().to_owned(),
                    source,
                });
            }
        }
    }
}

/// Discovers event log destinations from subscription diagnostic settings, Data Collection Rules,
/// and optional `additional_log_resource_ids`, then collects Log Analytics workspaces, management
/// locks, and per-log-storage-account blob containers and WORM immutability policies.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn collect(
    fetch: &impl Fetch,
    subscription_id: &str,
    diagnostic_settings: &Listing,
    storage_accounts: &Listing,
    data_collection_rules: &Listing,
    referenced_dcrs: &HashMap<String, Result<Value, SourceError>>,
    settings: &Settings,
    connected_subscriptions: &[String],
) -> EventLogImmutabilityData {
    let sub_norm = subscription_id.trim().to_ascii_lowercase();
    let connected_subs: HashSet<String> = connected_subscriptions
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .chain(std::iter::once(sub_norm.clone()))
        .collect();
    let mut data = EventLogImmutabilityData::default();
    let mut cross_sub: BTreeSet<DiscoveredDestination> = BTreeSet::new();
    let mut malformed: BTreeSet<DiscoveredDestination> = BTreeSet::new();
    // Storage accounts referenced without a container-name filter (diagnostic settings,
    // additional_log_resource_ids, or DCR destinations that omit containerName).
    let mut full_storage_accounts: BTreeSet<String> = BTreeSet::new();
    let mut dcr_container_names: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    {
        let mut collector = DestinationCollector {
            sub_norm: &sub_norm,
            data: &mut data,
            cross_sub: &mut cross_sub,
            malformed: &mut malformed,
            full_storage_accounts: &mut full_storage_accounts,
            dcr_container_names: &mut dcr_container_names,
        };

        // 1. Subscription diagnostic settings destinations.
        for setting in &diagnostic_settings.items {
            if !diagnostic_setting_is_active(setting) {
                continue;
            }
            let name = non_empty_trimmed(&setting["name"]).unwrap_or("unnamed diagnostic setting");
            let props = &setting["properties"];
            let mut setting_has_dest = false;
            if let Some(sa_id) = non_empty_trimmed(&props["storageAccountId"]) {
                setting_has_dest = true;
                collector.record(
                    sa_id,
                    LogResourceKind::StorageAccount,
                    format!("diagnostic setting {name}"),
                    None,
                );
            }
            if let Some(ws_id) = non_empty_trimmed(&props["workspaceId"]) {
                setting_has_dest = true;
                collector.record(
                    ws_id,
                    LogResourceKind::LogAnalyticsWorkspace,
                    format!("diagnostic setting {name}"),
                    None,
                );
            }
            if setting_has_dest {
                collector.data.has_active_diagnostic_settings = true;
            }
        }

        // 2. Local and referenced Data Collection Rule log destinations.
        let all_dcrs = data_collection_rules
            .items
            .iter()
            .chain(referenced_dcrs.values().filter_map(|res| res.as_ref().ok()));
        for dcr in all_dcrs {
            let dcr_name = non_empty_trimmed(&dcr["name"]).unwrap_or("unnamed DCR");
            let dcr_id_norm = non_empty_trimmed(&dcr["id"]).map(normalize_arm_id);
            let routed = routed_dcr_destination_names(dcr);
            let destinations = &dcr["properties"]["destinations"];
            let mut dcr_has_log_dest = false;

            if let Some(law_dests) = destinations["logAnalytics"].as_array() {
                for dest in law_dests {
                    if !dcr_destination_routed(dest, &routed) {
                        continue;
                    }
                    if let Some(ws_id) = non_empty_trimmed(&dest["workspaceResourceId"]) {
                        dcr_has_log_dest = true;
                        collector.record(
                            ws_id,
                            LogResourceKind::LogAnalyticsWorkspace,
                            format!("Data Collection Rule {dcr_name}"),
                            None,
                        );
                    }
                }
            }

            for field in ["storageAccounts", "storageBlobsDirect"] {
                if let Some(sa_dests) = destinations[field].as_array() {
                    for dest in sa_dests {
                        if !dcr_destination_routed(dest, &routed) {
                            continue;
                        }
                        if let Some(sa_id) = non_empty_trimmed(&dest["storageAccountResourceId"]) {
                            dcr_has_log_dest = true;
                            let cname = non_empty_trimmed(&dest["containerName"]);
                            collector.record(
                                sa_id,
                                LogResourceKind::StorageAccount,
                                format!("Data Collection Rule {dcr_name}"),
                                cname,
                            );
                        }
                    }
                }
            }

            if dcr_has_log_dest
                && let Some(id_norm) = dcr_id_norm
                && id_norm.starts_with(&format!("/subscriptions/{sub_norm}/"))
            {
                collector.data.in_sub_dcr_ids.insert(id_norm);
            }
        }
    }

    // 3. Optional operator-listed `additional_log_resource_ids` belonging to this subscription.
    if let Some(extra_ids) = settings.names(ADDITIONAL_LOG_RESOURCE_IDS_KEY) {
        for raw in extra_ids {
            match parse_log_resource_id(&raw) {
                Some(parsed) if parsed.subscription_id == sub_norm => match parsed.kind {
                    LogResourceKind::StorageAccount => {
                        data.in_sub_storage_ids
                            .entry(parsed.normalized.clone())
                            .or_insert(parsed.display);
                        full_storage_accounts.insert(parsed.normalized);
                    }
                    LogResourceKind::LogAnalyticsWorkspace => {
                        data.in_sub_workspace_ids
                            .entry(parsed.normalized)
                            .or_insert(parsed.display);
                    }
                },
                // Defer only when the target subscription is also connected on this connector.
                Some(parsed) if connected_subs.contains(&parsed.subscription_id) => {}
                Some(parsed) => {
                    cross_sub.insert(DiscoveredDestination {
                        resource_id: parsed.normalized,
                        display_id: parsed.display,
                        source: format!("setting {ADDITIONAL_LOG_RESOURCE_IDS_KEY}"),
                    });
                }
                None => {
                    malformed.insert(DiscoveredDestination {
                        resource_id: normalize_arm_id(&raw),
                        display_id: raw.trim().to_owned(),
                        source: format!("setting {ADDITIONAL_LOG_RESOURCE_IDS_KEY}"),
                    });
                }
            }
        }
    }

    for (sa_id, names) in dcr_container_names {
        if !full_storage_accounts.contains(&sa_id) && !names.is_empty() {
            data.dcr_only_storage_containers.insert(sa_id, names);
        }
    }
    data.cross_subscription_destinations = cross_sub.into_iter().collect();
    data.malformed_destinations = malformed.into_iter().collect();

    // 4. List Log Analytics workspaces only when at least one in-subscription workspace is in scope.
    if !data.in_sub_workspace_ids.is_empty() {
        data.workspaces = list_all(fetch, workspaces_url(subscription_id)).await;
    }

    // 5. List management locks whenever any in-subscription log resource is in scope.
    if data.has_in_sub_log_resources() {
        data.locks = list_all(fetch, locks_url(subscription_id)).await;
    }

    // 6. List blob containers and immutability policies only for in-scope log Storage Accounts.
    if !data.in_sub_storage_ids.is_empty() {
        let storage_by_id: HashMap<String, String> = storage_accounts
            .items
            .iter()
            .filter_map(|account| {
                let raw_id = non_empty_trimmed(&account["id"])?;
                Some((normalize_arm_id(raw_id), raw_id.to_owned()))
            })
            .collect();

        for sa_norm in data.in_sub_storage_ids.keys() {
            let Some(sa_arm_id) = storage_by_id.get(sa_norm) else {
                continue;
            };
            let containers = list_all(fetch, blob_containers_url(sa_arm_id)).await;
            let allowed_names = data.dcr_only_storage_containers.get(sa_norm);
            let mut immutability_policies = BTreeMap::new();
            for container in &containers.items {
                let name = non_empty_trimmed(&container["name"]).unwrap_or_default();
                if container_is_system(name) {
                    continue;
                }
                if let Some(allowed) = allowed_names
                    && !allowed.contains(&name.to_ascii_lowercase())
                {
                    continue;
                }
                match container_arm_id(sa_arm_id, container) {
                    Some(cid) => {
                        let key = normalize_arm_id(&cid);
                        if let Entry::Vacant(slot) = immutability_policies.entry(key) {
                            let policy = fetch.get(container_immutability_policy_url(&cid)).await;
                            slot.insert(policy);
                        }
                    }
                    None => {
                        let fallback_key = format!(
                            "{sa_norm}/blobservices/default/containers/{}",
                            name.to_ascii_lowercase()
                        );
                        immutability_policies.insert(fallback_key, Err(SourceError::Unavailable));
                    }
                }
            }
            data.storage_containers.insert(
                sa_norm.clone(),
                StorageContainersData {
                    storage_account_id: sa_arm_id.clone(),
                    containers,
                    immutability_policies,
                },
            );
        }
    }

    data
}
