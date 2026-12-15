//! The AWS connector: one account read through a read-only role, the rules and their schedule.
//! It uses `core` and `connectors`.

pub mod aws_connector;
mod routes;

use open_compliance_connectors::{
    connector_contract, connector_inventory, hr_roster, lifecycle_catalog, test_settings,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, oidc_provider, valid_id,
};

pub use routes::routes;
