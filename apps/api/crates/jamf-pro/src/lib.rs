//! Jamf Pro connector: an OAuth2 client-credentials API client holding only the `Read Computers`
//! privilege reads managed Mac inventory for FileVault disk encryption and approved anti-malware
//! or EDR application presence. It uses `core`, `connectors`, and `google-workspace`.

pub mod jamf_pro;
mod routes;

use open_compliance_connectors::{connector_contract, connector_inventory, test_settings};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
