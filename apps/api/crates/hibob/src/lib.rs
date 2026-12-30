//! HiBob connector: a service user that may only view four fields of people lists the people of
//! one HiBob company, evaluates whether the roster is complete, and stores a receipt that
//! replays offline. It uses `core` and `connectors`.

pub mod hibob;
mod routes;

use open_compliance_connectors::{
    connector_contract, connector_inventory, hr_roster, test_settings, token_account,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
