//! The Bitbucket Cloud connector: scoped read-only API token authentication, pull request
//! change-approval checks, workspace security and coverage rules, manual evidence records for
//! admin-only settings, and scheduled collection. It uses `core` and `connectors`.

pub mod bitbucket;
mod routes;

use open_compliance_connectors::{
    connector_contract, connector_inventory, hr_roster, people_list, saved_settings, secret_file,
    test_settings,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, evidence_store, people,
    server_secret, valid_id,
};

pub use routes::routes;
