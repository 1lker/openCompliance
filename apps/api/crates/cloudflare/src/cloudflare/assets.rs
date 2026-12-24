//! The active zones of a Cloudflare account as assets, from the listing the tests read.

use super::rules::{Inputs, SourceError};
use crate::asset_inventory::systems::{System, SystemListing};

pub(super) fn listings(inputs: &Inputs) -> Vec<SystemListing> {
    // A token made without the zone permission lists none, by its owner's choice:
    // that is no listing, not an incomplete one.
    if inputs.zones_error == Some(SourceError::PermissionDenied) {
        return Vec::new();
    }
    vec![SystemListing {
        service: "Cloudflare zones",
        systems: inputs.zones_error.is_none().then(|| {
            inputs
                .zones
                .iter()
                .map(|read| System {
                    id: read.zone.id.clone(),
                    name: read.zone.name.clone(),
                    region: None,
                })
                .collect()
        }),
    }]
}
