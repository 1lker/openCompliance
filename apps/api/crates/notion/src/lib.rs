//! Notion connector: an internal integration token that may read user information lists the
//! members of one Notion workspace, evaluates that each member's email address belongs to a
//! domain the operator allows, and stores a receipt that replays offline.
//! It uses `core`, `connectors`, and `google-workspace` (its request timeout).

pub mod notion;
mod routes;

use open_compliance_connectors::{connector_contract, connector_inventory, test_settings};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
