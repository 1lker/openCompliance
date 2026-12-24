//! The systems of a DigitalOcean account as assets, from the listings the tests read.

use super::rules::{Inputs, SourceError};
use crate::asset_inventory::systems::{System, SystemListing};

/// DigitalOcean tags the Droplet under a Kubernetes node with `k8s:` and its cluster's ID:
/// https://docs.digitalocean.com/reference/api/reference/kubernetes/
/// Nodes come and go with their cluster, which is the asset.
const CLUSTER_TAG_PREFIX: &str = "k8s:";

fn listing(
    service: &'static str,
    error: Option<SourceError>,
    systems: impl Iterator<Item = (String, String, Option<String>)>,
) -> Option<SystemListing> {
    // A token made for fewer permissions than the tests can use lists nothing of this product,
    // by its owner's choice: that is no listing, not an incomplete one.
    if error == Some(SourceError::PermissionDenied) {
        return None;
    }
    Some(SystemListing {
        service,
        systems: error.is_none().then(|| {
            systems
                .map(|(id, name, region)| System { id, name, region })
                .collect()
        }),
    })
}

pub(super) fn listings(inputs: &Inputs) -> Vec<SystemListing> {
    [
        listing(
            "DigitalOcean Droplets",
            inputs.droplets_error,
            inputs
                .droplets
                .iter()
                .filter(|droplet| {
                    !droplet
                        .tags
                        .iter()
                        .any(|tag| tag.starts_with(CLUSTER_TAG_PREFIX))
                })
                .map(|droplet| {
                    (
                        droplet.id.to_string(),
                        droplet.name.clone(),
                        Some(droplet.region.clone()),
                    )
                }),
        ),
        listing(
            "DigitalOcean Managed Databases",
            inputs.databases_error,
            inputs.databases.iter().map(|database| {
                (
                    database.id.clone(),
                    database.name.clone(),
                    Some(database.region.clone()),
                )
            }),
        ),
        listing(
            "DigitalOcean Kubernetes",
            inputs.doks_error,
            inputs.doks_clusters.iter().map(|cluster| {
                (
                    cluster.id.clone(),
                    cluster.name.clone(),
                    Some(cluster.region.clone()),
                )
            }),
        ),
        listing(
            "DigitalOcean App Platform",
            inputs.apps_error,
            inputs
                .apps
                .iter()
                .map(|app| (app.id.clone(), app.name.clone(), None)),
        ),
    ]
    .into_iter()
    .flatten()
    .collect()
}
