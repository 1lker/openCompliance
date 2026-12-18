//! Auth0 connector: a machine-to-machine application with two read-only Management API scopes
//! reads the tenant's multi-factor authentication policy and factors, evaluates whether the
//! tenant always requires a second factor, and stores a receipt that replays offline. It uses
//! `core`, `connectors`, and `google-workspace`.

pub mod auth0;
mod routes;

use open_compliance_connectors::{connector_contract, connector_inventory, test_settings};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
