//! The connector platform: the contract every connector rule implements, checks, collection
//! catch-up and the connector inventory. It uses `core` and the two client crates only.

pub mod checks;
pub mod collection_catch_up;
pub mod connector_contract;
pub mod connector_inventory;

use open_compliance_core::{ApiFailure, AppState, access, api_error, config, people, valid_id};
use open_compliance_github_client::{github_approval, github_transport};

#[cfg(test)]
use open_compliance_api::{app, members};
