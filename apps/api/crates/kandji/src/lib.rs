//! Kandji (Iru Endpoint Management) connector: a read-only Bearer API token reads managed device
//! inventory and FileVault disk encryption status from Kandji Prism endpoints, records the shared
//! device roster, evaluates FileVault encryption on managed Macs, and stores a receipt that
//! replays offline. It uses `core` and `connectors`.

pub mod kandji;
mod routes;

use open_compliance_connectors::{
    connector_contract, connector_inventory, test_settings, token_account,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
