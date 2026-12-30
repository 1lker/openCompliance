//! Tailscale connector: an OAuth client with the read-only `devices:core:read` scope lists the
//! devices of one tailnet, evaluates whether each user device keeps key expiry on, and stores a
//! receipt that replays offline. It uses `core` and `connectors`.

mod routes;
pub mod tailscale;

use open_compliance_connectors::{
    connector_contract, connector_inventory, test_settings, token_account,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
