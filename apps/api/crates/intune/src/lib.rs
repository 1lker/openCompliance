//! The Microsoft Intune connector: Microsoft Entra app sign-in, read-only Microsoft Graph v1.0
//! collection of managed devices, compliance policies, per-device policy statuses, and Windows
//! Defender protection states, the three critical device rules, offline replay, and scheduling.

pub mod intune;
mod routes;

use open_compliance_connectors::{connector_contract, connector_inventory, test_settings};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
