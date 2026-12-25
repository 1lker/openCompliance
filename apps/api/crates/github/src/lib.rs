//! The GitHub connector: its routes, repository selection, schedule, capture stores, remediation
//! and the portable bundle. It uses `core`, `connectors` and the GitHub client.

pub mod github_emergency;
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
mod routes;

use open_compliance_connectors::{
    asset_inventory, checks, collection_catch_up, connector_contract, connector_inventory,
    hr_roster, test_settings,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, connection_wait, errors,
    evidence_store, oidc_store, people, valid_id, validation,
};
use open_compliance_github_client::{
    github_approval, github_refusal, github_source, github_transport,
};

pub use routes::routes;
