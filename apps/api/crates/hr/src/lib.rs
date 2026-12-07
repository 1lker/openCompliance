//! HR system connectors: each reads the people roster an HR system holds into the common shape
//! of `connectors::hr_roster`, which every people test reads, and runs the system's own checks.
//! Rippling is the first; it uses `core` and `connectors`.

pub mod rippling;

pub use open_compliance_connectors::hr_roster;
use open_compliance_connectors::{connector_contract, connector_inventory, test_settings};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};
