//! The GitHub connector: its routes, repository selection, schedule, capture stores, remediation
//! and the portable bundle. It uses `core`, `connectors` and the GitHub client.

pub mod github_inventory;
pub mod github_remediation;
pub mod github_remediation_store;
pub mod github_repositories;
pub mod github_routes;
pub mod github_schedule;
pub mod github_schedule_store;
pub mod github_store;
pub mod github_tests;
pub mod github_window_store;
pub mod portable_bundle;

use open_compliance_connectors::{
    checks, collection_catch_up, connector_contract, connector_inventory,
};
use open_compliance_core::{
    ApiError, ApiFailure, AppState, access, api_error, config, evidence_store, oidc_store, people,
    valid_id,
};
use open_compliance_github_client::{github_approval, github_source, github_transport};

#[cfg(test)]
use open_compliance_api::{app, members};
