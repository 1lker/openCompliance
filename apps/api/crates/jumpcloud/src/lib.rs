//! The JumpCloud connector: read-only API key connection sealed at rest, the five critical
//! identity, logging, and MDM checks (administrator MFA, user MFA, leavers suspended, Directory
//! Insights enabled, and managed computer disk encryption), shared device roster recording,
//! offline replay receipts, and scheduled collection. It uses `core` and `connectors` only.

pub mod jumpcloud_connector;
mod routes;

use open_compliance_connectors::{
    asset_inventory, connector_contract, connector_inventory, device_roster, hr_roster,
    saved_settings, test_settings,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, installation_identity, people,
    server_secret, valid_id,
};

pub use routes::routes;
