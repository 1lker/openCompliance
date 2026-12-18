//! SentinelOne connector: the API token of a read-only (Viewer) service user lists the agents of
//! one Management Console, evaluates whether each one protects and is not disabled, and stores a
//! receipt that replays offline. It uses `core`, `connectors`, and `google-workspace`.

mod routes;
pub mod sentinelone;

use open_compliance_connectors::{connector_contract, connector_inventory, test_settings};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
