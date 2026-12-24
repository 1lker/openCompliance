//! Read-only Oracle Cloud Infrastructure connector.
pub mod oci;
mod routes;

use open_compliance_connectors::{
    asset_inventory, connector_contract, connector_inventory, test_settings,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
