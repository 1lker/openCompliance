//! Fleet connector: a Bearer API token of a read-only (Observer) API-only user lists hosts on a
//! self-hosted or Fleet-hosted server, records the shared device roster, evaluates disk
//! encryption on Mac, Windows, and Linux computers, and stores a receipt that replays offline.
//! It uses `core`, `connectors`, and `google-workspace`.

pub mod fleet;
mod routes;

use open_compliance_connectors::{connector_contract, connector_inventory, test_settings};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
