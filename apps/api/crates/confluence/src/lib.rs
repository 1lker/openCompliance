//! Confluence connector: an API token of an Atlassian account lists the spaces of one
//! Confluence Cloud site and each space's permission assignments, evaluates that no space is
//! open to anonymous visitors, and stores a receipt that replays offline.
//! It uses `core`, `connectors`, and `google-workspace` (its request timeout).

pub mod confluence;
mod routes;

use open_compliance_connectors::{connector_contract, connector_inventory, test_settings};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
