//! Read-only organization access and project key checks for the OpenAI API Platform.

pub mod openai;
mod routes;

use open_compliance_connectors::{
    connector_contract, connector_inventory, hr_roster, test_settings, token_account,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
