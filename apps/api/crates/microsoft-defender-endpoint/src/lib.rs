//! Microsoft Defender for Endpoint connector: authenticates with its own Microsoft Entra app
//! registration, lists machines of one tenant through the Defender for Endpoint API, and joins
//! them with the workspace's recorded device roster to verify endpoint onboarding and reporting.
//! It uses `core` and `connectors`, and `google-workspace` for its content digest in tests.

pub mod microsoft_defender_endpoint;
mod routes;

use open_compliance_connectors::{
    connector_contract, connector_inventory, device_roster, test_settings,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
