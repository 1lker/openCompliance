//! The systems of a Render workspace as assets, from the listings the tests read.

use super::rules::{Inputs, SourceError};
use crate::asset_inventory::systems::{System, SystemListing};

fn listing(
    service: &'static str,
    error: Option<SourceError>,
    systems: impl Iterator<Item = (String, String, Option<String>)>,
) -> Option<SystemListing> {
    // An API key made without the scope of this product lists none of it, by its owner's choice:
    // that is no listing, not an incomplete one.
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
            "Render services",
            inputs.services_error,
            inputs
                .services
                .iter()
                // The connector does not read a service's region.
                .map(|service| (service.id.clone(), service.name.clone(), None)),
        ),
        listing(
            "Render Postgres",
            inputs.postgres_error,
            inputs.postgres.iter().map(|database| {
                (
                    database.id.clone(),
                    database.name.clone(),
                    database.region.clone(),
                )
            }),
        ),
        listing(
            "Render Key Value",
            inputs.key_value_error,
            inputs
                .key_value
                .iter()
                .map(|store| (store.id.clone(), store.name.clone(), store.region.clone())),
        ),
    ]
    .into_iter()
    .flatten()
    .collect()
}
