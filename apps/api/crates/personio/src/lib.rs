//! Personio connector: an API credential with the read-only `personio:persons:read` scope lists
//! the people of one Personio account, evaluates whether the roster is complete, and stores a
//! receipt that replays offline. It uses `core`, `connectors`, and `google-workspace`.

pub mod personio;
mod routes;

use open_compliance_connectors::{
    connector_contract, connector_inventory, hr_roster, test_settings,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
