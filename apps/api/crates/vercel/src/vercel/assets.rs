//! The projects of a Vercel team as assets, from the listing the tests read.

use super::rules::Inputs;
use crate::asset_inventory::systems::{System, SystemListing};

pub(super) fn listings(inputs: &Inputs) -> Vec<SystemListing> {
    vec![SystemListing {
        service: "Vercel projects",
        systems: inputs.projects_error.is_none().then(|| {
            inputs
                .projects
                .iter()
                .map(|project| System {
                    id: project.id.clone(),
                    name: project.name.clone(),
                    region: None,
                })
                .collect()
        }),
    }]
}
