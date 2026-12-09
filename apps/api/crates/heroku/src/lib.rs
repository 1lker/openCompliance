//! The Heroku connector: a strictly read-only Platform API v3 integration (`identity` and `read`
//! scopes only), its 28 compliance rules, schedule, and operator routes. It uses `core` and
//! `connectors`.

pub mod heroku_connector;
mod routes;

use open_compliance_connectors::{connector_contract, connector_inventory, hr_roster};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, oidc_provider, people,
    server_secret, valid_id,
};

pub use routes::routes;
