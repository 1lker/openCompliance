//! The systems of a subscription as assets, from the listings the tests read.

use serde_json::Value;

use super::{
    collect::{Snapshot, normalize_arm_id, resource_name},
    rules::critical::is_master_database,
    source::Listing,
};
use crate::asset_inventory::systems::{System, SystemListing};

/// `None` when the item names no resource.
fn system(item: &Value) -> Option<System> {
    // Resource Manager compares IDs without case, and not every API returns the same one.
    let id = normalize_arm_id(item["id"].as_str()?);
    (!id.is_empty()).then(|| System {
        id,
        name: resource_name(item),
        region: item["location"]
            .as_str()
            // Some APIs return the display name, "West Europe", of the region `westeurope`.
            .map(|location| location.replace(' ', "").to_ascii_lowercase()),
    })
}

/// The systems of `listing` that `keep` admits; `None` when it has a gap.
fn systems(listing: &Listing, keep: impl Fn(&Value) -> bool) -> Option<Vec<System>> {
    if listing.gap.is_some() {
        return None;
    }
    listing
        .items
        .iter()
        .filter(|item| keep(item))
        .map(system)
        .collect()
}

/// A site's `kind` lists `functionapp` when it runs functions.
fn is_function_app(site: &Value) -> bool {
    site["kind"].as_str().is_some_and(|kind| {
        kind.split(',')
            .any(|part| part.trim().eq_ignore_ascii_case("functionapp"))
    })
}

pub(super) fn listings(snapshot: &Snapshot) -> Vec<SystemListing> {
    let read = snapshot.refusal.is_none();
    let listing = |service, systems: Option<Vec<System>>| SystemListing {
        service,
        systems: systems.filter(|_| read),
    };
    let all = |_: &Value| true;
    let sites = &snapshot.web_apps.sites;
    let sql = &snapshot.sql;
    let databases = systems(&sql.servers, all).and_then(|_| {
        sql.databases
            .iter()
            .map(|databases| systems(databases, |database| !is_master_database(database)))
            .collect::<Option<Vec<_>>>()
            .map(|databases| databases.concat())
    });
    vec![
        listing(
            "Azure Virtual Machines",
            systems(&snapshot.virtual_machines.vms, all),
        ),
        listing("Azure SQL Database", databases),
        listing("Azure Storage", systems(&snapshot.storage_accounts, all)),
        listing("Azure Key Vault", systems(&snapshot.key_vaults, all)),
        listing(
            "Azure App Service",
            systems(sites, |site| !is_function_app(site)),
        ),
        listing("Azure Functions", systems(sites, is_function_app)),
        listing(
            "Azure Kubernetes Service",
            systems(&snapshot.aks_clusters, all),
        ),
    ]
}
