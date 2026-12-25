//! The GitLab connector: project or group access token (`read_api`) connections for GitLab.com
//! and Self-Managed instances, merge request approval evidence collection, project approval
//! configuration checks, and scheduled collection windows. It uses `core` and `connectors`.

pub mod gitlab;
mod routes;

use open_compliance_connectors::{
    collection_catch_up, connector_contract, connector_inventory, saved_settings, secret_file,
    test_settings,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, evidence_store, http_defaults,
    limits, people, server_secret, valid_id, validation,
};

pub use routes::routes;
