//! The Okta connector: a read-only API service app, the administrator multi-factor rule over an
//! operator-confirmed roster, and its schedule. It uses `core` and `connectors`.

pub mod okta_connector;
mod routes;

use open_compliance_connectors::{
    admin_roster, connector_contract, connector_inventory, hr_roster, test_settings,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, people, valid_id,
};

pub use routes::routes;
