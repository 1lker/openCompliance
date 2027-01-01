//! Sophos Central connector: an OAuth2 client-credentials API client using the built-in
//! `Service Principal Read-Only` role discovers the tenant via `GET /whoami/v1`, lists every
//! endpoint via `GET /endpoint/v1/endpoints`, joins them to the workspace's recorded device roster,
//! and evaluates endpoint sensor coverage on demand and on the schedule an operator enables.
//! It uses `core` and `connectors`.

mod routes;
pub mod sophos_central;

use open_compliance_connectors::{
    connector_contract, connector_inventory, device_roster, http_support, secret_file,
    test_settings, token_account,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
