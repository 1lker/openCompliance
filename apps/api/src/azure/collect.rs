//! Reads one subscription for the shipped tests: its identity first, then each listing the
//! tests evaluate, each read once and to its last page.

use serde_json::Value;

use super::source::{Fetch, Listing, RESOURCE_MANAGER, SourceError, list_all};

/// API versions of the reads, as the audited research names them.
pub(crate) const SUBSCRIPTIONS_API: &str = "2022-12-01";
pub(crate) const PRICINGS_API: &str = "2024-01-01";
pub(crate) const SECURITY_CONTACTS_API: &str = "2023-12-01-preview";
pub(crate) const STORAGE_API: &str = "2026-09-01";
pub(crate) const NETWORK_API: &str = "2026-03-01";
pub(crate) const SQL_API: &str = "2025-01-01";
pub(crate) const KEY_VAULT_API: &str = "2024-11-01";
pub(crate) const DIAGNOSTIC_SETTINGS_API: &str = "2021-05-01-preview";
pub(crate) const PERMISSIONS_API: &str = "2022-04-01";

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

/// The SQL servers of a subscription with each server's firewall rules.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct SqlServers {
    pub(crate) servers: Listing,
    /// Firewall rules per server, in the order of `servers`.
    pub(crate) firewall_rules: Vec<Listing>,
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
        }
    }
}

fn subscription_url(id: &str) -> String {
    format!("{RESOURCE_MANAGER}/subscriptions/{id}")
}

pub(crate) fn permissions_url(id: &str) -> String {
    format!(
        "{}/providers/Microsoft.Authorization/permissions?api-version={PERMISSIONS_API}",
        subscription_url(id)
    )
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

/// Reads every listing the shipped tests evaluate. A listing that fails keeps what it read
/// and names its gap; the other listings are read regardless.
pub(crate) async fn snapshot(fetch: &impl Fetch, id: &str, tenant: &str) -> Snapshot {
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
    let mut firewall_rules = Vec::new();
    for server in &servers.items {
        firewall_rules.push(match server["id"].as_str() {
            Some(server) if server.starts_with('/') => {
                list_all(
                    fetch,
                    format!("{RESOURCE_MANAGER}{server}/firewallRules?api-version={SQL_API}"),
                )
                .await
            }
            _ => Listing {
                items: Vec::new(),
                gap: Some(SourceError::Unavailable),
            },
        });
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
        },
        key_vaults,
        diagnostic_settings,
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
