//! The projects of a Supabase organization as assets, from the listing the tests read.

use super::rules::{Inputs, Project, SourceError};
use crate::asset_inventory::systems::{System, SystemListing};

/// The status of a project that was deleted: https://api.supabase.com/api/v1-json
const REMOVED: &str = "REMOVED";

/// A preview branch comes and goes with its project, which is the asset.
fn is_system(project: &Project) -> bool {
    project.is_branch != Some(true)
        && !project
            .status
            .as_deref()
            .is_some_and(|status| status.trim().eq_ignore_ascii_case(REMOVED))
}

pub(super) fn listings(inputs: &Inputs) -> Vec<SystemListing> {
    // A token made without the projects permission lists none, by its owner's choice:
    // that is no listing, not an incomplete one.
    if inputs.projects_error == Some(SourceError::PermissionDenied) {
        return Vec::new();
    }
    vec![SystemListing {
        service: "Supabase projects",
        systems: inputs.projects_error.is_none().then(|| {
            inputs
                .projects
                .iter()
                .filter(|project| is_system(project))
                .map(|project| System {
                    id: project.ref_id.clone(),
                    name: project.name.clone().unwrap_or_default(),
                    region: project.region.clone(),
                })
                .collect()
        }),
    }]
}
