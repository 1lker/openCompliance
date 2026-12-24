//! The namespaces of a cluster as assets, from the listing the tests read.

use super::rules::{Inputs, SourceError};
use crate::asset_inventory::systems::{System, SystemListing};

/// Where the inputs keep the error of the namespace listing, in the order of `client::LISTS`.
const NAMESPACES: usize = 1;
/// The namespaces Kubernetes makes for itself:
/// https://kubernetes.io/docs/concepts/overview/working-with-objects/namespaces/#initial-namespaces
const OWN_NAMESPACES: [&str; 3] = ["kube-system", "kube-public", "kube-node-lease"];

pub(super) fn listings(inputs: &Inputs) -> Vec<SystemListing> {
    let error = inputs.errors[NAMESPACES];
    // A role made without the permission to list namespaces lists none, by its owner's choice:
    // that is no listing, not an incomplete one.
    if error == Some(SourceError::PermissionDenied) {
        return Vec::new();
    }
    // A namespace made again under the same name is another one, so its UID names it. One without
    // a UID leaves the listing incomplete.
    let systems = || {
        inputs
            .namespaces
            .keys()
            .filter(|name| !OWN_NAMESPACES.contains(&name.as_str()))
            .map(|name| {
                Some(System {
                    id: inputs.namespace_uids.get(name)?.clone(),
                    name: name.clone(),
                    region: None,
                })
            })
            .collect::<Option<Vec<_>>>()
    };
    vec![SystemListing {
        service: "Kubernetes namespaces",
        systems: error.is_none().then(systems).flatten(),
    }]
}
