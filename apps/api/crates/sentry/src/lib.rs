//! Sentry connector: a Bearer auth token with the read-only `member:read` scope lists the
//! members of one Sentry organization, evaluates that each signs in with two-factor authentication
//! or through SSO, and stores a receipt that replays offline.
//! It uses `core`, `connectors`, and `google-workspace` (its request timeout).

mod routes;
pub mod sentry;

use open_compliance_connectors::{connector_contract, connector_inventory, test_settings};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
