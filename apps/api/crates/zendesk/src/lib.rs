//! Zendesk connector: an admin-owned OAuth client or API token lists the admins and agents of one Zendesk
//! account, evaluates that each has two-factor authentication turned on, and stores a receipt
//! that replays offline.
//! It uses `core` and `connectors`.

mod routes;
pub mod zendesk;

use open_compliance_connectors::{
    connector_contract, connector_inventory, test_settings, token_account,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
