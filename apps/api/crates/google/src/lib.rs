//! The Google Workspace connector: consent, the directory screen and roster, collection and its
//! schedule. It uses `core`, `connectors` and the Google Workspace client.

pub mod google_routes;
pub mod google_schedule;
mod routes;

use open_compliance_connectors::{
    admin_roster, asset_inventory, connector_contract, connector_inventory, hr_roster,
    test_settings,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, oidc_store, people,
    server_secret, valid_id, validation,
};

pub use routes::routes;
