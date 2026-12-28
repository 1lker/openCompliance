//! The first Azure tests. Each reads one subscription's snapshot and records one check per
//! subscription through the connector contract. Rule text, permissions and parameters come
//! from the audited research of 4 December 2026.

pub mod critical;
pub mod defender_alerts;
pub mod essential_eight;
pub mod event_log_immutability;
pub mod server_log_alerts;

pub use critical::{
    CATALOG_NSG_NO_ALL_PORTS, CATALOG_RBAC_NO_DISABLED_ACCOUNTS, CATALOG_RBAC_NO_GUEST_OWNERS,
    CATALOG_RBAC_OWNER_COUNT_MAX, CATALOG_SQL_AUDITING_ENABLED, CATALOG_SQL_TDE_ENABLED,
    GRAPH_USER_READ_ALL, NSG_NO_ALL_PORTS, RBAC_NO_DISABLED_ACCOUNTS, RBAC_NO_GUEST_OWNERS,
    RBAC_OWNER_COUNT_MAX, SQL_AUDITING_ENABLED, SQL_TDE_ENABLED,
};
pub use defender_alerts::{
    CATALOG as CATALOG_DEFENDER_ALERTS_TIMELY_TRIAGE, RULE as DEFENDER_ALERTS_TIMELY_TRIAGE,
};
pub use essential_eight::{
    BACKUP_COVERAGE_AND_JOBS, BACKUP_COVERAGE_AND_JOBS_V1, BACKUP_RESTORE_JOBS,
    BACKUP_RESTORE_JOBS_V1, BACKUP_VAULT_IMMUTABILITY_LOCK, BACKUP_VAULT_IMMUTABILITY_LOCK_V1,
    BACKUP_VAULT_RBAC_CONTROLS, BACKUP_VAULT_RBAC_CONTROLS_V1,
    BACKUP_VAULT_SECURITY_AND_RESILIENCE, BACKUP_VAULT_SECURITY_AND_RESILIENCE_V1,
    CATALOG_BACKUP_COVERAGE_AND_JOBS, CATALOG_BACKUP_RESTORE_JOBS,
    CATALOG_BACKUP_VAULT_IMMUTABILITY_LOCK, CATALOG_BACKUP_VAULT_RBAC_CONTROLS,
    CATALOG_BACKUP_VAULT_SECURITY_AND_RESILIENCE, CATALOG_DEFENDER_VULNERABILITY_SCANNING_COVERAGE,
    CATALOG_DEFENDER_VULNERABILITY_SLA, CATALOG_MACHINE_CONFIG_WINDOWS_HARDENING,
    CATALOG_MONITOR_DCR_WINDOWS_EVENT_LOGGING, CATALOG_UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    CATALOG_VM_OS_RELEASE_CURRENCY, CATALOG_VM_OS_VERSION_AND_EOL,
    DEFENDER_VULNERABILITY_SCANNING_COVERAGE, DEFENDER_VULNERABILITY_SLA, EssentialEightSettings,
    HISTORICAL_JUDGES, MACHINE_CONFIG_WINDOWS_HARDENING, MACHINE_CONFIG_WINDOWS_HARDENING_V1,
    MONITOR_DCR_WINDOWS_EVENT_LOGGING, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    UNSUPPORTED_ONLINE_SERVICE_RUNTIMES_V1, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES_V2, V1_RULES,
    V2_RULES, VM_OS_RELEASE_CURRENCY, VM_OS_VERSION_AND_EOL, VM_OS_VERSION_AND_EOL_V1,
    VM_OS_VERSION_AND_EOL_V2,
};
pub use event_log_immutability::{
    CATALOG as CATALOG_EVENT_LOG_IMMUTABILITY_AND_ACCESS_PROTECTION,
    RULE as EVENT_LOG_IMMUTABILITY_AND_ACCESS_PROTECTION,
};
pub use server_log_alerts::{
    CATALOG as CATALOG_MONITOR_SERVER_LOG_COLLECTION_AND_ALERTS,
    RULE as MONITOR_SERVER_LOG_COLLECTION_AND_ALERTS,
};

pub const PARAMETERS: [crate::test_settings::RuleParameters; 12] = [
    essential_eight::PARAMETERS[0],
    essential_eight::PARAMETERS[1],
    essential_eight::PARAMETERS[2],
    essential_eight::PARAMETERS[3],
    essential_eight::PARAMETERS[4],
    essential_eight::PARAMETERS[5],
    essential_eight::PARAMETERS[6],
    essential_eight::PARAMETERS[7],
    essential_eight::PARAMETERS[8],
    defender_alerts::PARAMETERS,
    event_log_immutability::PARAMETERS,
    server_log_alerts::PARAMETERS,
];

pub const PARAMETER_INPUTS: &[crate::test_settings::RuleParameterInput] = &[
    essential_eight::PARAMETER_INPUTS[0],
    essential_eight::PARAMETER_INPUTS[1],
    essential_eight::PARAMETER_INPUTS[2],
    essential_eight::PARAMETER_INPUTS[3],
    essential_eight::PARAMETER_INPUTS[4],
    essential_eight::PARAMETER_INPUTS[5],
    essential_eight::PARAMETER_INPUTS[6],
    essential_eight::PARAMETER_INPUTS[7],
    essential_eight::PARAMETER_INPUTS[8],
    defender_alerts::PARAMETER_INPUTS[0],
    defender_alerts::PARAMETER_INPUTS[1],
    defender_alerts::PARAMETER_INPUTS[2],
    defender_alerts::PARAMETER_INPUTS[3],
    defender_alerts::PARAMETER_INPUTS[4],
    event_log_immutability::PARAMETER_INPUTS[0],
    server_log_alerts::PARAMETER_INPUTS[0],
];

pub const JUDGES: [crate::connector_contract::portable::Judge; 12] = [
    essential_eight::JUDGES[0],
    essential_eight::JUDGES[1],
    essential_eight::JUDGES[2],
    essential_eight::JUDGES[3],
    essential_eight::JUDGES[4],
    essential_eight::JUDGES[5],
    essential_eight::JUDGES[6],
    essential_eight::JUDGES[7],
    essential_eight::JUDGES[8],
    defender_alerts::JUDGE,
    event_log_immutability::JUDGE,
    server_log_alerts::JUDGE,
];

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde_json::Value;

use super::{
    ALERT_SEVERITIES, Parameters, TLS_VERSIONS,
    collect::{Snapshot, normalize_arm_id, resource_name},
    source::{Listing, SourceError},
};
use crate::{
    address_ranges,
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, FAILING_RESOURCES_MAX,
        FailingResource, Observation, Outcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable,
    },
    test_settings::{self, Parameter, Settings},
};

const COLLECTOR_VERSION: &str = "azure-resource-manager-collector@1";
const SOURCE: &str = "Azure Resource Manager";

/// Read permission of the subscription itself, which every run needs to match the tenant.
pub(crate) const SUBSCRIPTION_READ: &str = "Microsoft.Resources/subscriptions/read";
pub(super) const PRICINGS_READ: &str = "Microsoft.Security/pricings/read";
const SECURITY_CONTACTS_READ: &str = "Microsoft.Security/securityContacts/read";
const STORAGE_READ: &str = "Microsoft.Storage/storageAccounts/read";
pub(super) const NSG_READ: &str = "Microsoft.Network/networkSecurityGroups/read";
pub(super) const SQL_SERVERS_READ: &str = "Microsoft.Sql/servers/read";
const SQL_FIREWALL_READ: &str = "Microsoft.Sql/servers/firewallRules/read";
const KEY_VAULT_READ: &str = "Microsoft.KeyVault/vaults/read";
const DIAGNOSTIC_SETTINGS_READ: &str = "Microsoft.Insights/DiagnosticSettings/Read";

pub(super) const fn rule(
    id: &'static str,
    version: &'static str,
    permissions: &'static [&'static str],
    title: &'static str,
    statement: &'static str,
) -> RuleIdentity {
    RuleIdentity {
        id,
        version,
        provider: Provider::Azure,
        permissions,
        check_prefix: id,
        record_addressed: true,
        title,
        statement,
    }
}

pub const DEFENDER_PLANS: RuleIdentity = rule(
    "azure-defender-plans-enabled",
    "azure-defender-plans-enabled@1",
    &[PRICINGS_READ],
    "Defender for Cloud plans on",
    "The Defender for Cloud plans the operator requires are on for each subscription.",
);
pub const SECURITY_CONTACT: RuleIdentity = rule(
    "azure-defender-security-contact",
    "azure-defender-security-contact@1",
    &[SECURITY_CONTACTS_READ],
    "Defender security contact",
    "Defender for Cloud has an enabled security contact with an email address for each subscription.",
);
pub const ALERT_NOTIFICATIONS: RuleIdentity = rule(
    "azure-defender-alert-notifications",
    "azure-defender-alert-notifications@1",
    &[SECURITY_CONTACTS_READ],
    "Defender alert notifications",
    "Defender for Cloud emails alerts at the accepted severities to the contact and to the required roles.",
);
pub const STORAGE_SECURE_TRANSFER: RuleIdentity = rule(
    "azure-storage-secure-transfer",
    "azure-storage-secure-transfer@1",
    &[STORAGE_READ],
    "Storage accepts HTTPS only",
    "Every storage account accepts HTTPS only.",
);
pub const STORAGE_MIN_TLS: RuleIdentity = rule(
    "azure-storage-min-tls",
    "azure-storage-min-tls@1",
    &[STORAGE_READ],
    "Storage minimum TLS version",
    "Every storage account requires at least the configured minimum TLS version.",
);
pub const STORAGE_NO_PUBLIC_BLOB: RuleIdentity = rule(
    "azure-storage-no-public-blob-access",
    "azure-storage-no-public-blob-access@1",
    &[STORAGE_READ],
    "No anonymous blob access",
    "No storage account allows anonymous public blob access.",
);
pub const NSG_NO_RDP: RuleIdentity = rule(
    "azure-nsg-no-rdp-from-internet",
    "azure-nsg-no-rdp-from-internet@1",
    &[NSG_READ],
    "No RDP from the Internet",
    "No network security group allows RDP from the Internet.",
);
pub const NSG_NO_SSH: RuleIdentity = rule(
    "azure-nsg-no-ssh-from-internet",
    "azure-nsg-no-ssh-from-internet@1",
    &[NSG_READ],
    "No SSH from the Internet",
    "No network security group allows SSH from the Internet.",
);
pub const SQL_PUBLIC_NETWORK: RuleIdentity = rule(
    "azure-sql-public-network",
    "azure-sql-public-network@1",
    &[SQL_SERVERS_READ, SQL_FIREWALL_READ],
    "SQL servers not open to the Internet",
    "No Azure SQL server accepts connections from every address or, outside the accepted servers, from every Azure service.",
);
pub const KEY_VAULT_RECOVERABLE: RuleIdentity = rule(
    "azure-keyvault-recoverable",
    "azure-keyvault-recoverable@1",
    &[KEY_VAULT_READ],
    "Key vaults recoverable",
    "Every key vault has soft delete and purge protection.",
);
pub const ACTIVITY_LOG_EXPORTED: RuleIdentity = rule(
    "azure-activitylog-diagnostic-setting",
    "azure-activitylog-diagnostic-setting@1",
    &[DIAGNOSTIC_SETTINGS_READ],
    "Activity Log exported",
    "Each subscription exports the required Activity Log categories to a retained destination.",
);

/// Every shipped Azure test, in the order the connection screen lists them.
pub const RULES: [RuleIdentity; 32] = [
    DEFENDER_PLANS,
    SECURITY_CONTACT,
    ALERT_NOTIFICATIONS,
    STORAGE_SECURE_TRANSFER,
    STORAGE_MIN_TLS,
    STORAGE_NO_PUBLIC_BLOB,
    NSG_NO_RDP,
    NSG_NO_SSH,
    SQL_PUBLIC_NETWORK,
    KEY_VAULT_RECOVERABLE,
    ACTIVITY_LOG_EXPORTED,
    DEFENDER_VULNERABILITY_SLA,
    BACKUP_VAULT_RBAC_CONTROLS,
    MACHINE_CONFIG_WINDOWS_HARDENING,
    DEFENDER_VULNERABILITY_SCANNING_COVERAGE,
    MONITOR_DCR_WINDOWS_EVENT_LOGGING,
    VM_OS_VERSION_AND_EOL,
    VM_OS_RELEASE_CURRENCY,
    BACKUP_COVERAGE_AND_JOBS,
    BACKUP_RESTORE_JOBS,
    BACKUP_VAULT_IMMUTABILITY_LOCK,
    BACKUP_VAULT_SECURITY_AND_RESILIENCE,
    UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    RBAC_OWNER_COUNT_MAX,
    RBAC_NO_GUEST_OWNERS,
    RBAC_NO_DISABLED_ACCOUNTS,
    NSG_NO_ALL_PORTS,
    SQL_AUDITING_ENABLED,
    SQL_TDE_ENABLED,
    DEFENDER_ALERTS_TIMELY_TRIAGE,
    EVENT_LOG_IMMUTABILITY_AND_ACCESS_PROTECTION,
    MONITOR_SERVER_LOG_COLLECTION_AND_ALERTS,
];

/// Every Azure Resource Manager permission a run reads with: the subscription itself and each
/// test's ARM reads (excluding Microsoft Graph application permissions).
pub fn permissions() -> Vec<&'static str> {
    let mut all = vec![SUBSCRIPTION_READ];
    for rule in RULES {
        for permission in rule.permissions {
            if permission.contains('/') && !all.contains(permission) {
                all.push(permission);
            }
        }
    }
    all
}

/// Every Microsoft Graph application permission the shipped Azure tests read with.
pub fn graph_permissions() -> Vec<&'static str> {
    let mut all: Vec<&'static str> = Vec::new();
    for rule in RULES {
        for &permission in rule.permissions {
            if !permission.contains('/') && !all.contains(&permission) {
                all.push(permission);
            }
        }
    }
    all
}

/// Every permission the shipped Azure tests read with: Azure Resource Manager permissions
/// followed by Microsoft Graph application permissions (deduplicated).
pub fn all_permissions() -> Vec<&'static str> {
    let mut all = permissions();
    for permission in graph_permissions() {
        if !all.contains(&permission) {
            all.push(permission);
        }
    }
    all
}

pub(super) const UNREAD: &str = "A subscription could not be read: the identity lacks Reader or a listed permission there (403 AuthorizationFailed), it belongs to another tenant, it is not Enabled, Azure limited requests, or a listing ended before its last page. The result names what was not read and does not pass.";

pub(super) const fn version(
    rule: RuleIdentity,
    checks: &'static str,
    passes_when: &'static str,
    fails_when: &'static str,
    insufficient_when: &'static str,
) -> RuleVersion {
    RuleVersion {
        version: rule.version,
        checks,
        passes_when,
        fails_when,
        insufficient_when,
        ..RuleVersion::BASE
    }
}

/// The catalog entries of the Azure tests, listed in the shipped test catalog.
pub const CATALOG: [CatalogRule; 32] = [
    CatalogRule {
        rule: DEFENDER_PLANS,
        resource_scope: "The Defender for Cloud pricing configuration of each configured Azure subscription.",
        how_to_fix: "Turn on the listed Defender plans in Defender for Cloud, Environment settings. The required plans are an operator parameter. When evidence is insufficient, assign the connector's identity Reader on the subscription with deploy/azure/setup-read-only.sh, then choose Verify connection and Run now.",
        versions: &[version(
            DEFENDER_PLANS,
            "Reads the Defender pricing configuration of the subscription and checks each required plan. By default the required plans are the plans behind the Defender recommendations that a Defender plan should be enabled: VirtualMachines, SqlServers, SqlServerVirtualMachines, OpenSourceRelationalDatabases, StorageAccounts, AppServices, KeyVaults, Arm, Containers, Dns and Api. A deprecated plan is checked through the plans that replace it.",
            "Every required plan has pricing tier Standard.",
            "At least one required plan has pricing tier Free; each plan is listed.",
            "A required plan is not offered for the subscription, or the subscription could not be read: the identity lacks Reader there, it belongs to another tenant, it is not Enabled, or Azure limited requests. The result does not pass.",
        )],
    },
    CatalogRule {
        rule: SECURITY_CONTACT,
        resource_scope: "The Defender for Cloud security contacts of each configured Azure subscription.",
        how_to_fix: "Add an email address to the security contact in Defender for Cloud, Environment settings, Email notifications, and keep it enabled. When evidence is insufficient, assign the connector's identity Reader on the subscription with deploy/azure/setup-read-only.sh, then choose Verify connection and Run now.",
        versions: &[version(
            SECURITY_CONTACT,
            "Reads the subscription's security contacts and checks that one is enabled with at least one email address. Addresses are not recorded, only whether they are set.",
            "A security contact is enabled and has at least one email address.",
            "No security contact exists, or none is enabled with an email address.",
            UNREAD,
        )],
    },
    CatalogRule {
        rule: ALERT_NOTIFICATIONS,
        resource_scope: "The Defender for Cloud security contacts of each configured Azure subscription.",
        how_to_fix: "In Defender for Cloud, Email notifications, notify about alerts at the accepted severity and turn on notifications for the required roles. When evidence is insufficient, assign the connector's identity Reader on the subscription with deploy/azure/setup-read-only.sh, then choose Verify connection and Run now.",
        versions: &[version(
            ALERT_NOTIFICATIONS,
            "Reads the Alert notification source and the role notifications of each security contact. A contact's minimal severity is a threshold: it is sent every alert at or above it. The accepted severities (by default High) and the roles that must be notified (by default Owner) are operator parameters.",
            "An enabled contact has an email address or role notifications on, an Alert source whose minimal severity is at or below the most severe accepted severity, so it is sent those alerts, and role notifications on for every required role. With the default High, a minimal severity of Low, Medium or High passes.",
            "No contact meets all of those conditions.",
            UNREAD,
        )],
    },
    CatalogRule {
        rule: STORAGE_SECURE_TRANSFER,
        resource_scope: "Storage accounts of each configured Azure subscription.",
        how_to_fix: "Turn on Secure transfer required in each listed storage account's configuration. When evidence is insufficient, assign the connector's identity Reader on the subscription with deploy/azure/setup-read-only.sh, then choose Verify connection and Run now.",
        versions: &[version(
            STORAGE_SECURE_TRANSFER,
            "Reads supportsHttpsTrafficOnly of every storage account in the subscription.",
            "Every storage account accepts HTTPS only.",
            "At least one storage account accepts plain HTTP; each account is listed.",
            UNREAD,
        )],
    },
    CatalogRule {
        rule: STORAGE_MIN_TLS,
        resource_scope: "Storage accounts of each configured Azure subscription.",
        how_to_fix: "Set the minimum TLS version of each listed storage account to the required version or later. When evidence is insufficient, assign the connector's identity Reader on the subscription with deploy/azure/setup-read-only.sh, then choose Verify connection and Run now.",
        versions: &[version(
            STORAGE_MIN_TLS,
            "Reads minimumTlsVersion of every storage account. The required version is an operator parameter, by default TLS1_2. An unset value means the oldest version.",
            "Every storage account requires at least the required TLS version.",
            "At least one storage account allows an older TLS version or has none set; each account is listed.",
            UNREAD,
        )],
    },
    CatalogRule {
        rule: STORAGE_NO_PUBLIC_BLOB,
        resource_scope: "Storage accounts of each configured Azure subscription.",
        how_to_fix: "Turn off Allow Blob anonymous access on each listed storage account. When evidence is insufficient, assign the connector's identity Reader on the subscription with deploy/azure/setup-read-only.sh, then choose Verify connection and Run now.",
        versions: &[version(
            STORAGE_NO_PUBLIC_BLOB,
            "Reads allowBlobPublicAccess of every storage account. An absent value was never set and is not judged.",
            "Every storage account has anonymous blob access turned off.",
            "At least one storage account allows anonymous public blob access; each account is listed.",
            "A storage account does not state the setting, or a subscription could not be read: the identity lacks Reader there, it belongs to another tenant, it is not Enabled, Azure limited requests, or a listing ended before its last page. The result does not pass.",
        )],
    },
    CatalogRule {
        rule: NSG_NO_RDP,
        resource_scope: "Network security groups of each configured Azure subscription.",
        how_to_fix: "Remove or narrow the listed inbound rules and reach machines through Azure Bastion or just-in-time access. When evidence is insufficient, assign the connector's identity Reader on the subscription with deploy/azure/setup-read-only.sh, then choose Run now.",
        versions: &[version(
            NSG_NO_RDP,
            "Evaluates every inbound Allow rule of every network security group, including the default rules, for a source in the Internet source prefixes (by default *, Internet, 0.0.0.0/0 and ::/0, case ignored) and a destination port range that covers a TCP port in the RDP ports (by default 3389). Both are operator parameters. Rule priority is not modelled: a matching Allow rule is reported even if a higher-priority Deny rule covers the same traffic.",
            "No network security group has an inbound Allow rule from an Internet source that covers an RDP port.",
            "At least one network security group has such a rule; each group, rule and priority is listed.",
            "A subscription could not be read: the identity lacks Reader there, it belongs to another tenant, it is not Enabled, Azure limited requests, a listing ended before its last page, or Azure returned a group without its rules. The result does not pass.",
        )],
    },
    CatalogRule {
        rule: NSG_NO_SSH,
        resource_scope: "Network security groups of each configured Azure subscription.",
        how_to_fix: "Remove or narrow the listed inbound rules and reach machines through Azure Bastion or just-in-time access. When evidence is insufficient, assign the connector's identity Reader on the subscription with deploy/azure/setup-read-only.sh, then choose Run now.",
        versions: &[version(
            NSG_NO_SSH,
            "Evaluates every inbound Allow rule of every network security group, including the default rules, for a source in the Internet source prefixes (by default *, Internet, 0.0.0.0/0 and ::/0, case ignored) and a destination port range that covers a TCP port in the SSH ports (by default 22). Both are operator parameters. Rule priority is not modelled: a matching Allow rule is reported even if a higher-priority Deny rule covers the same traffic.",
            "No network security group has an inbound Allow rule from an Internet source that covers an SSH port.",
            "At least one network security group has such a rule; each group, rule and priority is listed.",
            "A subscription could not be read: the identity lacks Reader there, it belongs to another tenant, it is not Enabled, Azure limited requests, a listing ended before its last page, or Azure returned a group without its rules. The result does not pass.",
        )],
    },
    CatalogRule {
        rule: SQL_PUBLIC_NETWORK,
        resource_scope: "Azure SQL servers and their firewall rules in each configured Azure subscription.",
        how_to_fix: "Disable public network access, or remove the firewall rules that let every address in (0.0.0.0 to 255.255.255.255, for example) and the allow-Azure-services rule; a server that needs Azure services can be listed as an accepted exception. When evidence is insufficient, assign the connector's identity Reader on the subscription with deploy/azure/setup-read-only.sh, then choose Verify connection and Run now.",
        versions: &[version(
            SQL_PUBLIC_NETWORK,
            "Reads publicNetworkAccess of every SQL server and, where public access is on, its firewall rules.",
            "Every server has public network access Disabled or SecuredByPerimeter, or no firewall rule, alone or together with the server's other rules, lets every internet address in (0.0.0.0 to 255.255.255.255, for example) and the allow-Azure-services rule (start and end 0.0.0.0) appears only on accepted servers.",
            "A server with public access on has one or more rules that let every internet address in, or the allow-Azure-services rule on a server that is not accepted; each server and rule is listed.",
            UNREAD,
        )],
    },
    CatalogRule {
        rule: KEY_VAULT_RECOVERABLE,
        resource_scope: "Key vaults of each configured Azure subscription.",
        how_to_fix: "Turn on purge protection for each listed key vault (soft delete is on by default and cannot be turned off on new vaults). When evidence is insufficient, assign the connector's identity Reader on the subscription with deploy/azure/setup-read-only.sh, then choose Verify connection and Run now.",
        versions: &[version(
            KEY_VAULT_RECOVERABLE,
            "Reads enableSoftDelete and enablePurgeProtection of every key vault. An absent soft delete value means on.",
            "Every key vault has soft delete and purge protection on.",
            "At least one key vault has soft delete off or purge protection off; each vault is listed.",
            UNREAD,
        )],
    },
    CatalogRule {
        rule: ACTIVITY_LOG_EXPORTED,
        resource_scope: "The subscription diagnostic settings of each configured Azure subscription.",
        how_to_fix: "Add a subscription diagnostic setting that sends the required Activity Log categories to a Log Analytics workspace, storage account or event hub. When evidence is insufficient, assign the connector's identity Reader on the subscription with deploy/azure/setup-read-only.sh, then choose Run now.",
        versions: &[version(
            ACTIVITY_LOG_EXPORTED,
            "Reads the subscription diagnostic settings and checks that one enables every required Activity Log category (a category group of allLogs counts as all) and sends them to a destination of a required kind (any of workspace, storage account or event hub when none is required). The required categories are an operator parameter, by default Administrative, Alert, Policy and Security.",
            "At least one diagnostic setting enables every required category and has a destination of a required kind.",
            "No diagnostic setting does; the settings and their categories are listed.",
            "A subscription could not be read: the identity lacks Reader there, it belongs to another tenant, it is not Enabled, Azure limited requests, or a listing ended before its last page. The result does not pass.",
        )],
    },
    CATALOG_DEFENDER_VULNERABILITY_SLA,
    CATALOG_BACKUP_VAULT_RBAC_CONTROLS,
    CATALOG_MACHINE_CONFIG_WINDOWS_HARDENING,
    CATALOG_DEFENDER_VULNERABILITY_SCANNING_COVERAGE,
    CATALOG_MONITOR_DCR_WINDOWS_EVENT_LOGGING,
    CATALOG_VM_OS_VERSION_AND_EOL,
    CATALOG_VM_OS_RELEASE_CURRENCY,
    CATALOG_BACKUP_COVERAGE_AND_JOBS,
    CATALOG_BACKUP_RESTORE_JOBS,
    CATALOG_BACKUP_VAULT_IMMUTABILITY_LOCK,
    CATALOG_BACKUP_VAULT_SECURITY_AND_RESILIENCE,
    CATALOG_UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    CATALOG_RBAC_OWNER_COUNT_MAX,
    CATALOG_RBAC_NO_GUEST_OWNERS,
    CATALOG_RBAC_NO_DISABLED_ACCOUNTS,
    CATALOG_NSG_NO_ALL_PORTS,
    CATALOG_SQL_AUDITING_ENABLED,
    CATALOG_SQL_TDE_ENABLED,
    CATALOG_DEFENDER_ALERTS_TIMELY_TRIAGE,
    CATALOG_EVENT_LOG_IMMUTABILITY_AND_ACCESS_PROTECTION,
    CATALOG_MONITOR_SERVER_LOG_COLLECTION_AND_ALERTS,
];

/// What one rule found in one subscription.
pub(super) struct Evaluation {
    pub(super) outcome: Outcome,
    /// Canonical ARM ID to display ID. None once any part is unnamed or undecidable.
    failures: Option<BTreeMap<String, String>>,
    pub(super) coverage: Coverage,
    pub(super) facts: Vec<(String, String, String)>,
    /// Detailed per-item observations trimmed to the longest prefix that fits
    /// `portable::MAX_BYTES` (plus one omitted-count observation) when the full check would
    /// exceed one portable export. Rules append higher-priority rows (such as failures) before
    /// undecided rows.
    pub(super) trimmable: Vec<(String, String, String)>,
    /// Resolved workspace test settings attached for `@2` judged rules.
    pub(super) settings: Option<Settings>,
    /// Setting parameter keys (or operator parameter names) that blocked this verdict.
    pub(super) blocking_settings: Vec<String>,
    /// Recorded judged inputs attached for offline replay of `@2` judged rules.
    pub(super) judged: Option<Value>,
}

impl Evaluation {
    pub(super) fn new() -> Self {
        Self {
            outcome: Outcome::Passed,
            failures: Some(BTreeMap::new()),
            coverage: Coverage::complete(),
            facts: Vec::new(),
            trimmable: Vec::new(),
            settings: None,
            blocking_settings: Vec::new(),
            judged: None,
        }
    }

    pub(super) fn fact(&mut self, key: String, label: &str, detail: String) {
        self.facts.push((key, label.to_owned(), detail));
    }

    pub(super) fn trimmable_fact(&mut self, key: String, label: &str, detail: String) {
        self.trimmable.push((key, label.to_owned(), detail));
    }

    pub(super) fn note_gap(&mut self, has_items: bool, reason: CoverageReason) {
        self.failures = None;
        self.coverage =
            std::mem::replace(&mut self.coverage, Coverage::complete()).and(has_items, reason);
    }

    pub(super) fn gap(&mut self, listing: &Listing, what: &str) {
        if let Some(error) = listing.gap {
            self.note_gap(!listing.items.is_empty(), error.reason());
            self.fact(
                format!("gap-{what}"),
                "Not read",
                format!(
                    "The {what} could not be read in full: {}.",
                    error.describe()
                ),
            );
        }
    }

    pub(super) fn single_gap(&mut self, error: SourceError, what: &str) {
        self.note_gap(false, error.reason());
        self.fact(
            format!("gap-{what}"),
            "Not read",
            format!("The {what} could not be read: {}.", error.describe()),
        );
    }

    pub(super) fn partial_gap(
        &mut self,
        error: SourceError,
        has_items: bool,
        key: String,
        detail: String,
    ) {
        self.note_gap(has_items, error.reason());
        self.fact(key, "Not read", detail);
    }

    pub(super) fn fail(&mut self) {
        self.outcome = Outcome::Failed;
        self.failures = None;
    }

    fn fail_resource(&mut self, resource: &Value) {
        self.fail_id(resource["id"].as_str());
    }

    fn fail_id(&mut self, id: Option<&str>) {
        self.outcome = Outcome::Failed;
        let Some(failures) = &mut self.failures else {
            return;
        };
        let Some(raw) =
            id.filter(|id| id.chars().count() <= 256 && !id.chars().any(char::is_control))
        else {
            self.failures = None;
            return;
        };
        // ARM IDs already include the provider and resource kind. Never use a name,
        // observation index or truncated ID as a substitute for a resource path.
        let key = normalize_arm_id(raw);
        let parts: Vec<_> = key.split('/').collect();
        let path = match parts.as_slice() {
            [
                "",
                "subscriptions",
                _,
                "resourcegroups",
                _,
                "providers",
                path @ ..,
            ]
            | ["", "subscriptions", _, "providers", path @ ..] => path,
            _ => &[],
        };
        if path.len() < 3
            || path.len().is_multiple_of(2)
            || !path[0].starts_with("microsoft.")
            || parts.iter().skip(1).any(|part| {
                part.is_empty()
                    || matches!(*part, "." | "..")
                    || part.trim() != *part
                    || part.contains(['?', '#', '\\', '%', '@', '&', '='])
            })
        {
            self.failures = None;
            return;
        }
        failures.entry(key).or_insert_with(|| raw.to_owned());
        if failures.len() > FAILING_RESOURCES_MAX {
            self.failures = None;
        }
    }

    /// Something the rule could not decide; a failure elsewhere still stands.
    pub(super) fn undecided(&mut self) {
        self.failures = None;
        if self.outcome != Outcome::Failed {
            self.outcome = Outcome::InsufficientEvidence;
        }
    }

    /// Leaves a network security group that Azure returned without its rule list undecided: a
    /// missing list is not an empty one.
    pub(super) fn security_rules_unstated(&mut self, group: &Value) {
        if properties(group)["securityRules"].is_array() {
            return;
        }
        let name = resource_name(group);
        self.undecided();
        self.note_gap(true, CoverageReason::NotStated);
        self.fact(
            format!("nsg-rules-unstated-{name}"),
            "Rules not reported",
            format!("Azure returned {name} without its security rules."),
        );
    }

    /// No resource of the kind exists: nothing to pass or fail, unless a gap hid some.
    pub(super) fn not_applicable_when_empty(&mut self, listing: &Listing, what: &str) {
        if listing.items.is_empty() && listing.gap.is_none() {
            self.outcome = Outcome::NotApplicable;
            self.fact(
                format!("none-{what}"),
                "Nothing to check",
                format!("The subscription has no {what}."),
            );
        }
    }

    pub(super) fn note_setting_not_set(&mut self, setting: impl Into<String>) {
        if self.outcome == Outcome::InsufficientEvidence {
            let observed =
                self.coverage.state() != crate::connector_contract::CoverageState::Unknown;
            self.note_gap(observed, CoverageReason::SettingNotSet);
            let setting = setting.into();
            if !setting.is_empty() && !self.blocking_settings.contains(&setting) {
                self.blocking_settings.push(setting);
            }
        }
    }

    pub(super) fn missing_parameter(&mut self, name: &str, label: &str) {
        self.undecided();
        self.note_setting_not_set(label);
        self.fact(
            format!("parameter-{name}"),
            "Parameter not set",
            format!("The operator parameter {name} is not set, so the test cannot decide."),
        );
    }

    pub(super) fn missing_setting(&mut self, parameter: &Parameter) {
        self.undecided();
        self.note_setting_not_set(parameter.key);
        self.fact(
            format!("missing-setting-{}", parameter.key),
            "Setting not set",
            test_settings::missing_setting_detail(parameter),
        );
    }

    pub(super) fn missing_setting_or_none(&mut self, parameter: &Parameter, is_none: bool) {
        self.undecided();
        self.note_setting_not_set(parameter.key);
        let detail = if is_none {
            format!(
                "{} ({}) is set to none, so this test cannot decide. Add at least one value on this test's Settings page.",
                parameter.label, parameter.key
            )
        } else {
            test_settings::missing_setting_detail(parameter)
        };
        self.fact(
            format!("missing-setting-{}", parameter.key),
            "Setting not set",
            detail,
        );
    }
}

pub(super) fn properties(value: &Value) -> &Value {
    &value["properties"]
}

fn defender_plans(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let mut eval = Evaluation::new();
    let listing = &snapshot.pricings;
    eval.gap(listing, "Defender pricing configuration");
    let tier = |name: &str| {
        listing.items.iter().find(|item| {
            item["name"]
                .as_str()
                .is_some_and(|plan| plan.eq_ignore_ascii_case(name))
        })
    };
    for plan in &parameters.defender_plans {
        let Some(item) = tier(plan) else {
            if listing.gap.is_none() {
                eval.undecided();
            }
            eval.fact(
                format!("plan-{plan}"),
                "Defender plan",
                format!("{plan} is not offered for this subscription."),
            );
            continue;
        };
        let replaced: Vec<&str> = properties(item)["replacedBy"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let checked: Vec<(&str, Option<&str>)> =
            if properties(item)["deprecated"] == Value::Bool(true) && !replaced.is_empty() {
                replaced
                    .iter()
                    .map(|name| {
                        (
                            *name,
                            tier(name).and_then(|item| properties(item)["pricingTier"].as_str()),
                        )
                    })
                    .collect()
            } else {
                vec![(plan.as_str(), properties(item)["pricingTier"].as_str())]
            };
        for (name, pricing) in checked {
            match pricing {
                Some("Standard") => {}
                Some("Free") => eval.fail_id(tier(name).and_then(|plan| plan["id"].as_str())),
                _ => eval.undecided(),
            }
            eval.fact(
                format!("plan-{name}"),
                "Defender plan",
                format!(
                    "{name}: pricing tier {}.",
                    pricing.unwrap_or("not reported")
                ),
            );
        }
    }
    eval
}

fn contact_enabled(contact: &Value) -> bool {
    properties(contact)["isEnabled"] == Value::Bool(true)
}

fn contact_has_email(contact: &Value) -> bool {
    properties(contact)["emails"]
        .as_str()
        .is_some_and(|emails| emails.split(';').any(|email| !email.trim().is_empty()))
}

fn security_contact(snapshot: &Snapshot) -> Evaluation {
    let mut eval = Evaluation::new();
    let listing = &snapshot.security_contacts;
    eval.gap(listing, "security contacts");
    let mut met = false;
    for contact in &listing.items {
        let enabled = contact_enabled(contact);
        let email = contact_has_email(contact);
        met |= enabled && email;
        eval.fact(
            format!("contact-{}", resource_name(contact)),
            "Security contact",
            format!(
                "{} is {} and {} an email address.",
                resource_name(contact),
                if enabled { "enabled" } else { "not enabled" },
                if email { "has" } else { "has no" }
            ),
        );
    }
    if !met {
        if listing.gap.is_some() {
            eval.undecided();
        } else {
            eval.fail();
        }
    }
    if listing.items.is_empty() && listing.gap.is_none() {
        eval.fact(
            "contact-none".to_owned(),
            "Security contact",
            "The subscription has no security contact.".to_owned(),
        );
    }
    eval
}

/// Where an alert severity stands in `ALERT_SEVERITIES`: 0 is the most severe.
fn severity_rank(severity: &str) -> Option<usize> {
    ALERT_SEVERITIES
        .iter()
        .position(|known| known.eq_ignore_ascii_case(severity))
}

fn alert_notifications(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let mut eval = Evaluation::new();
    let listing = &snapshot.security_contacts;
    eval.gap(listing, "security contacts");
    // A contact is sent every alert at or above its minimal severity, so it is sent the
    // accepted alerts when its minimal severity is at or below the most severe accepted one.
    let most_severe_accepted = parameters
        .alert_severities
        .iter()
        .filter_map(|severity| severity_rank(severity))
        .min();
    let mut met = false;
    for contact in &listing.items {
        let props = properties(contact);
        let by_role = &props["notificationsByRole"];
        let roles_on = by_role["state"].as_str() == Some("On");
        let roles: Vec<&str> = by_role["roles"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let severity = props["notificationsSources"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|source| source["sourceType"].as_str() == Some("Alert"))
            .and_then(|source| source["minimalSeverity"].as_str());
        let severity_accepted = severity
            .and_then(severity_rank)
            .zip(most_severe_accepted)
            .is_some_and(|(minimal, accepted)| minimal >= accepted);
        let roles_covered = parameters
            .notified_roles
            .iter()
            .all(|required| roles.iter().any(|role| role.eq_ignore_ascii_case(required)));
        met |= contact_enabled(contact) && roles_on && severity_accepted && roles_covered;
        eval.fact(
            format!("notifications-{}", resource_name(contact)),
            "Alert notifications",
            format!(
                "{}: alerts from severity {}; role notifications {} for {}.",
                resource_name(contact),
                severity.unwrap_or("not set"),
                if roles_on { "on" } else { "off" },
                if roles.is_empty() {
                    "no role".to_owned()
                } else {
                    roles.join(", ")
                }
            ),
        );
    }
    if !met {
        if listing.gap.is_some() {
            eval.undecided();
        } else {
            eval.fail();
        }
    }
    eval
}

/// Evaluates one property of every storage account.
fn storage(
    snapshot: &Snapshot,
    label: &str,
    verdict: impl Fn(&Value) -> (Option<bool>, String),
) -> Evaluation {
    let mut eval = Evaluation::new();
    let listing = &snapshot.storage_accounts;
    eval.gap(listing, "storage accounts");
    for account in &listing.items {
        let (passes, detail) = verdict(properties(account));
        match passes {
            Some(true) => {}
            Some(false) => eval.fail_resource(account),
            None => eval.undecided(),
        }
        let name = resource_name(account);
        eval.fact(
            format!("storage-{name}"),
            label,
            format!("{name}: {detail}"),
        );
    }
    eval.not_applicable_when_empty(listing, "storage accounts");
    eval
}

fn storage_secure_transfer(snapshot: &Snapshot) -> Evaluation {
    storage(
        snapshot,
        "Secure transfer",
        |props| match props["supportsHttpsTrafficOnly"].as_bool() {
            Some(true) => (Some(true), "HTTPS only.".to_owned()),
            Some(false) => (Some(false), "accepts plain HTTP.".to_owned()),
            None => (None, "secure transfer not reported.".to_owned()),
        },
    )
}

fn storage_min_tls(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let rank = |version: &str| TLS_VERSIONS.iter().position(|known| *known == version);
    let required = rank(&parameters.minimum_tls_version);
    storage(
        snapshot,
        "Minimum TLS version",
        |props| match props["minimumTlsVersion"].as_str() {
            Some(version) => match (rank(version), required) {
                (Some(found), Some(required)) => (
                    Some(found >= required),
                    format!("minimum TLS version {version}."),
                ),
                _ => (
                    None,
                    format!("minimum TLS version {version} is not recognised."),
                ),
            },
            None => (Some(false), "no minimum TLS version set.".to_owned()),
        },
    )
}

fn storage_no_public_blob(snapshot: &Snapshot) -> Evaluation {
    storage(snapshot, "Anonymous blob access", |props| {
        // Azure leaves the property out until someone sets it, and Microsoft's own remediation
        // lists such an account among those to fix:
        // https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-prevent
        match props["allowBlobPublicAccess"].as_bool() {
            Some(true) => (Some(false), "allows anonymous blob access.".to_owned()),
            Some(false) => (Some(true), "anonymous blob access off.".to_owned()),
            None => (
                None,
                "Allow Blob anonymous access was never set, so Azure does not state whether it is off. Set it to Disabled.".to_owned(),
            ),
        }
    })
}

pub(super) fn strings<'a>(single: &'a Value, many: &'a Value) -> Vec<&'a str> {
    single
        .as_str()
        .into_iter()
        .chain(
            many.as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str),
        )
        .filter(|value| !value.is_empty())
        .collect()
}

/// Whether an NSG port range (`*`, `n` or `a-b`) covers the port.
fn covers(range: &str, port: u16) -> bool {
    let range = range.trim();
    if range == "*" {
        return true;
    }
    match range.split_once('-') {
        Some((low, high)) => match (low.trim().parse::<u16>(), high.trim().parse::<u16>()) {
            (Ok(low), Ok(high)) => (low..=high).contains(&port),
            _ => false,
        },
        None => range.parse::<u16>().is_ok_and(|single| single == port),
    }
}

fn nsg_exposure(
    snapshot: &Snapshot,
    parameters: &Parameters,
    ports: &[u16],
    ports_name: &str,
    ports_label: &str,
    label: &str,
) -> Evaluation {
    let mut eval = Evaluation::new();
    let listing = &snapshot.network_security_groups;
    eval.gap(listing, "network security groups");
    if parameters.internet_sources.is_empty() {
        eval.missing_parameter("internetSourcePrefixes", "Internet source prefixes");
    }
    if ports.is_empty() {
        eval.missing_parameter(ports_name, ports_label);
    }
    if parameters.internet_sources.is_empty() || ports.is_empty() {
        return eval;
    }
    for group in &listing.items {
        let group_name = resource_name(group);
        eval.security_rules_unstated(group);
        let rules = properties(group)["securityRules"]
            .as_array()
            .into_iter()
            .flatten()
            .chain(
                properties(group)["defaultSecurityRules"]
                    .as_array()
                    .into_iter()
                    .flatten(),
            );
        for rule in rules {
            let props = properties(rule);
            let inbound_allow = props["direction"].as_str() == Some("Inbound")
                && props["access"].as_str() == Some("Allow");
            let tcp = props["protocol"]
                .as_str()
                .is_some_and(|protocol| protocol == "*" || protocol.eq_ignore_ascii_case("Tcp"));
            let sources = strings(
                &props["sourceAddressPrefix"],
                &props["sourceAddressPrefixes"],
            );
            let from_internet =
                !address_ranges::public_sources(&sources, &parameters.internet_sources).is_empty();
            let ranges = strings(
                &props["destinationPortRange"],
                &props["destinationPortRanges"],
            );
            let matched: Vec<u16> = ports
                .iter()
                .copied()
                .filter(|port| ranges.iter().any(|range| covers(range, *port)))
                .collect();
            if inbound_allow && tcp && from_internet && !matched.is_empty() {
                eval.fail_resource(group);
                let rule_name = resource_name(rule);
                eval.fact(
                    format!("rule-{group_name}-{rule_name}"),
                    label,
                    format!(
                        "{group_name}, rule {rule_name} (priority {}): allows TCP port {} from {}.",
                        props["priority"]
                            .as_i64()
                            .map_or_else(|| "not reported".to_owned(), |p| p.to_string()),
                        matched
                            .iter()
                            .map(u16::to_string)
                            .collect::<Vec<_>>()
                            .join(", "),
                        sources.join(", ")
                    ),
                );
            }
        }
    }
    eval.not_applicable_when_empty(listing, "network security groups");
    eval
}

/// The firewall rule that lets every Azure service in.
const ANY_AZURE_SERVICE: (&str, &str) = ("0.0.0.0", "0.0.0.0");

/// The first and last address of a SQL firewall rule.
fn firewall_range(rule: &Value) -> (&str, &str) {
    let props = properties(rule);
    (
        props["startIpAddress"].as_str().unwrap_or_default(),
        props["endIpAddress"].as_str().unwrap_or_default(),
    )
}

fn sql_public_network(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let mut eval = Evaluation::new();
    let servers = &snapshot.sql.servers;
    eval.gap(servers, "SQL servers");
    for (index, server) in servers.items.iter().enumerate() {
        let name = resource_name(server);
        let access = properties(server)["publicNetworkAccess"]
            .as_str()
            .unwrap_or("Enabled");
        if matches!(access, "Disabled" | "SecuredByPerimeter") {
            eval.fact(
                format!("sql-{name}"),
                "SQL server",
                format!("{name}: public network access {access}."),
            );
            continue;
        }
        let accepted = parameters
            .azure_services_exceptions
            .iter()
            .any(|exception| {
                exception.eq_ignore_ascii_case(&name)
                    || server["id"]
                        .as_str()
                        .is_some_and(|id| exception.eq_ignore_ascii_case(id))
            });
        let Some(rules) = snapshot.sql.firewall_rules.get(index) else {
            eval.undecided();
            continue;
        };
        eval.gap(rules, &format!("firewall rules of {name}"));
        let one_opens = rules
            .items
            .iter()
            .any(|rule| address_ranges::ranges_hold_internet([firewall_range(rule)]));
        // Rules that only together let every address in open the server too.
        let all_open = !one_opens
            && address_ranges::ranges_hold_internet(rules.items.iter().map(firewall_range));
        let mut open = Vec::new();
        for rule in &rules.items {
            let span = firewall_range(rule);
            let azure_services = span == ANY_AZURE_SERVICE;
            if (azure_services && !accepted)
                || (!azure_services && all_open)
                || address_ranges::ranges_hold_internet([span])
            {
                open.push(format!(
                    "{} ({} to {})",
                    resource_name(rule),
                    span.0,
                    span.1
                ));
            }
        }
        if !open.is_empty() {
            eval.fail_resource(server);
        } else if rules.gap.is_some() {
            eval.undecided();
        }
        eval.fact(
            format!("sql-{name}"),
            "SQL server",
            if open.is_empty() {
                format!(
                    "{name}: public network access {access}; no rule opens it to every address."
                )
            } else {
                format!(
                    "{name}: public network access {access}; open through {}.",
                    open.join(", ")
                )
            },
        );
    }
    eval.not_applicable_when_empty(servers, "SQL servers");
    eval
}

fn key_vault_recoverable(snapshot: &Snapshot) -> Evaluation {
    let mut eval = Evaluation::new();
    let listing = &snapshot.key_vaults;
    eval.gap(listing, "key vaults");
    for vault in &listing.items {
        let props = properties(vault);
        let soft_delete = props["enableSoftDelete"] != Value::Bool(false);
        let purge_protection = props["enablePurgeProtection"] == Value::Bool(true);
        if !soft_delete || !purge_protection {
            eval.fail_resource(vault);
        }
        let name = resource_name(vault);
        eval.fact(
            format!("vault-{name}"),
            "Key vault",
            format!(
                "{name}: soft delete {}, purge protection {}.",
                if soft_delete { "on" } else { "off" },
                if purge_protection { "on" } else { "off" }
            ),
        );
    }
    eval.not_applicable_when_empty(listing, "key vaults");
    eval
}

fn activity_log_exported(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let mut eval = Evaluation::new();
    let listing = &snapshot.diagnostic_settings;
    eval.gap(listing, "subscription diagnostic settings");
    if parameters.activity_log_categories.is_empty() {
        eval.missing_parameter(
            "requiredActivityLogCategories",
            "Required Activity Log categories",
        );
        return eval;
    }
    let mut met = false;
    for setting in &listing.items {
        let props = properties(setting);
        let logs: Vec<&Value> = props["logs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|log| log["enabled"] == Value::Bool(true))
            .collect();
        let all_logs = logs.iter().any(|log| {
            log["categoryGroup"]
                .as_str()
                .is_some_and(|group| group.eq_ignore_ascii_case("allLogs"))
        });
        let enabled: Vec<&str> = logs
            .iter()
            .filter_map(|log| log["category"].as_str())
            .collect();
        let categories = all_logs
            || parameters.activity_log_categories.iter().all(|required| {
                enabled
                    .iter()
                    .any(|category| category.eq_ignore_ascii_case(required))
            });
        let destinations: Vec<&str> = [
            ("workspace", "workspaceId"),
            ("storage", "storageAccountId"),
            ("event_hub", "eventHubAuthorizationRuleId"),
        ]
        .into_iter()
        .filter(|(_, field)| props[*field].as_str().is_some_and(|id| !id.is_empty()))
        .map(|(kind, _)| kind)
        .collect();
        let destination = if parameters.activity_log_destinations.is_empty() {
            !destinations.is_empty()
        } else {
            destinations.iter().any(|kind| {
                parameters
                    .activity_log_destinations
                    .iter()
                    .any(|required| required == kind)
            })
        };
        met |= categories && destination;
        let name = resource_name(setting);
        eval.fact(
            format!("setting-{name}"),
            "Diagnostic setting",
            format!(
                "{name}: {}; sends to {}.",
                if all_logs {
                    "all categories".to_owned()
                } else if enabled.is_empty() {
                    "no category enabled".to_owned()
                } else {
                    enabled.join(", ")
                },
                if destinations.is_empty() {
                    "no destination".to_owned()
                } else {
                    destinations.join(", ")
                }
            ),
        );
    }
    if !met {
        if listing.gap.is_some() {
            eval.undecided();
        } else {
            eval.fail();
            if listing.items.is_empty() {
                eval.fact(
                    "setting-none".to_owned(),
                    "Diagnostic setting",
                    "The subscription has no diagnostic setting.".to_owned(),
                );
            }
        }
    }
    eval
}

fn evaluate(
    rule: &RuleIdentity,
    snapshot: &Snapshot,
    parameters: &Parameters,
    e8_settings: &EssentialEightSettings,
    as_of: DateTime<Utc>,
) -> Evaluation {
    if let Some(refusal) = &snapshot.refusal {
        let reason = match refusal {
            super::collect::Refusal::Unreadable(error) => error.reason(),
            _ => SourceError::Unavailable.reason(),
        };
        let mut eval = Evaluation::new();
        eval.outcome = Outcome::InsufficientEvidence;
        eval.coverage = Coverage::interrupted(false, reason);
        eval.fact(
            "subscription".to_owned(),
            "Subscription not read",
            refusal.describe(),
        );
        if let Some((settings, judged)) = essential_eight::unreadable_replay(rule, e8_settings) {
            eval.settings = Some(settings);
            eval.judged = Some(judged);
        } else if rule.id == DEFENDER_ALERTS_TIMELY_TRIAGE.id {
            let (settings, judged) =
                defender_alerts::unreadable_replay(&e8_settings.defender_alerts);
            eval.settings = Some(settings);
            eval.judged = Some(judged);
        } else if rule.id == EVENT_LOG_IMMUTABILITY_AND_ACCESS_PROTECTION.id {
            let (settings, judged) =
                event_log_immutability::unreadable_replay(&e8_settings.event_log_immutability);
            eval.settings = Some(settings);
            eval.judged = Some(judged);
        } else if rule.id == MONITOR_SERVER_LOG_COLLECTION_AND_ALERTS.id {
            let (settings, judged) =
                server_log_alerts::unreadable_replay(&e8_settings.server_log_alerts);
            eval.settings = Some(settings);
            eval.judged = Some(judged);
        }
        return eval;
    }
    if rule.id == DEFENDER_ALERTS_TIMELY_TRIAGE.id {
        return defender_alerts::evaluate(snapshot, &e8_settings.defender_alerts, as_of);
    }
    if rule.id == EVENT_LOG_IMMUTABILITY_AND_ACCESS_PROTECTION.id {
        return event_log_immutability::evaluate(
            snapshot,
            &e8_settings.event_log_immutability,
            as_of,
        );
    }
    if rule.id == MONITOR_SERVER_LOG_COLLECTION_AND_ALERTS.id {
        return server_log_alerts::evaluate(snapshot, &e8_settings.server_log_alerts, as_of);
    }
    if let Some(eval) = essential_eight::evaluate(rule, snapshot, e8_settings, as_of) {
        return eval;
    }
    if let Some(eval) = critical::evaluate(rule, snapshot, parameters) {
        return eval;
    }
    match rule.id {
        id if id == DEFENDER_PLANS.id => defender_plans(snapshot, parameters),
        id if id == SECURITY_CONTACT.id => security_contact(snapshot),
        id if id == ALERT_NOTIFICATIONS.id => alert_notifications(snapshot, parameters),
        id if id == STORAGE_SECURE_TRANSFER.id => storage_secure_transfer(snapshot),
        id if id == STORAGE_MIN_TLS.id => storage_min_tls(snapshot, parameters),
        id if id == STORAGE_NO_PUBLIC_BLOB.id => storage_no_public_blob(snapshot),
        id if id == NSG_NO_RDP.id => nsg_exposure(
            snapshot,
            parameters,
            &parameters.rdp_ports,
            "rdpPorts",
            "RDP ports",
            "RDP open to the Internet",
        ),
        id if id == NSG_NO_SSH.id => nsg_exposure(
            snapshot,
            parameters,
            &parameters.ssh_ports,
            "sshPorts",
            "SSH ports",
            "SSH open to the Internet",
        ),
        id if id == SQL_PUBLIC_NETWORK.id => sql_public_network(snapshot, parameters),
        id if id == KEY_VAULT_RECOVERABLE.id => key_vault_recoverable(snapshot),
        _ => activity_log_exported(snapshot, parameters),
    }
}

fn build_observations(
    facts: Vec<(String, String, String)>,
    source: &str,
    observed_at: DateTime<Utc>,
) -> Vec<Observation> {
    facts
        .into_iter()
        .map(|(key, label, detail)| Observation {
            key,
            label,
            detail,
            source: source.to_owned(),
            observed_at,
        })
        .collect()
}

/// Builds a `CheckResult` keeping all `fixed` observations plus the longest prefix of `trimmable`
/// whose exported portable bundle fits within `portable::MAX_BYTES`, adding one observation
/// counting any omitted rows.
fn fit_observations(
    workspace: &str,
    build: impl Fn(Vec<Observation>) -> CheckResult,
    fixed: Vec<Observation>,
    trimmable: Vec<Observation>,
    source: &str,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let keeping = |kept: usize| {
        let omitted = trimmable.len().saturating_sub(kept);
        let mut observations = Vec::with_capacity(fixed.len() + kept + usize::from(omitted > 0));
        observations.extend(fixed.iter().cloned());
        observations.extend(trimmable.iter().take(kept).cloned());
        if omitted > 0 {
            let noun = if omitted == 1 {
                "observation"
            } else {
                "observations"
            };
            observations.push(Observation {
                key: "observations-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{omitted} additional {noun} not listed here so that the record fits in one export."
                ),
                source: source.to_owned(),
                observed_at: finished_at,
            });
        }
        build(observations)
    };

    let whole = keeping(trimmable.len());
    if trimmable.is_empty() || portable::fits(workspace, &whole) {
        return whole;
    }
    let mut low = 0usize;
    let mut high = trimmable.len();
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if portable::fits(workspace, &keeping(mid)) {
            low = mid;
        } else {
            high = mid;
        }
    }
    keeping(low)
}

/// One check per shipped test for the subscription.
pub(crate) fn results(
    workspace: &str,
    snapshot: &Snapshot,
    parameters: &Parameters,
    e8_settings: &EssentialEightSettings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Vec<CheckResult> {
    let subscription = &snapshot.subscription;
    let source = format!("{SOURCE}, subscription {}", subscription.id);
    RULES
        .iter()
        .map(|rule| {
            let eval = evaluate(rule, snapshot, parameters, e8_settings, finished_at);
            let fixed = build_observations(eval.facts, &source, finished_at);
            let trimmable = build_observations(eval.trimmable, &source, finished_at);
            let collection = Collection {
                rule: *rule,
                target: Target {
                    id: subscription.id.clone(),
                    name: subscription.name.clone(),
                },
                run: CollectionRun {
                    requested_scope: vec![subscription.id.clone()],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: eval.coverage,
            };
            let summary = format!(
                "{} in Azure subscription {}.",
                rule.title, subscription.name
            );
            let outcome = eval.outcome;
            let settings = eval.settings;
            let blocking_settings = eval.blocking_settings;
            let judged = eval.judged;
            let result = fit_observations(
                workspace,
                |observations| {
                    let mut result = CheckResult::new(
                        collection.clone(),
                        outcome,
                        observations,
                        summary.clone(),
                    );
                    if let Some(settings) = &settings {
                        result = result.with_settings(settings.clone());
                    }
                    if !blocking_settings.is_empty() {
                        result = result
                            .with_blocking_settings(blocking_settings.iter().map(String::as_str));
                    }
                    if let Some(judged) = &judged {
                        result = result.with_judged(judged.clone());
                    }
                    result
                },
                fixed,
                trimmable,
                &source,
                finished_at,
            );
            let result = if rule.id == server_log_alerts::RULE.id {
                result.passing_over(server_log_alerts::stopped_vms(snapshot))
            } else {
                result
            };
            let Some(failures) = eval.failures.filter(|ids| !ids.is_empty()) else {
                return result;
            };
            let scope = format!("/subscriptions/{}/", subscription.id.to_ascii_lowercase());
            let resources = failures
                .into_iter()
                .map(|(id, name)| {
                    id.starts_with(&scope)
                        .then(|| FailingResource::new(id, name))
                })
                .collect();
            portable::without_unfit_resources(workspace, result.with_failing_resources(resources))
        })
        .collect()
}

/// Coverage reasons the results recorded, for the run summary and health.
pub(crate) fn first_gap(results: &[CheckResult]) -> Option<CoverageReason> {
    results.iter().find_map(|result| {
        result
            .collection()
            .coverage
            .reasons()
            .iter()
            .copied()
            .find(|reason| reason.is_connection_gap())
    })
}
