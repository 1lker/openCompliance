//! The sites of a Netlify team as assets, from the listing the tests read.

use super::rules::Inputs;
use crate::asset_inventory::systems::{System, SystemListing};

pub(super) fn listings(inputs: &Inputs) -> Vec<SystemListing> {
    vec![SystemListing {
        service: "Netlify sites",
        systems: inputs.sites_error.is_none().then(|| {
            inputs
                .sites
                .iter()
                .map(|site| System {
                    id: site.id.clone(),
                    name: site.display_name().to_owned(),
                    region: None,
                })
                .collect()
        }),
    }]
}
