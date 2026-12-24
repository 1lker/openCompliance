//! The MongoDB Atlas connector: strictly read-only OAuth 2.0 Service Account (`ORG_READ_ONLY`)
//! collection, 25 compliance rules, scheduled and on-demand runs, and offline-replayable receipts.
//! It depends only on `open-compliance-core` and `open-compliance-connectors`.

pub mod mongodb_atlas_connector;
mod routes;

use open_compliance_connectors::{
    connector_contract, connector_inventory, hr_roster, people_list, saved_settings,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, http_defaults, people,
    server_secret, valid_id,
};

pub use routes::routes;
