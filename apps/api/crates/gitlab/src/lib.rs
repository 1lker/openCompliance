//! The GitLab connector: project or group access token (`read_api`) connections for GitLab.com
//! and Self-Managed instances, merge request approval evidence collection, project approval
//! configuration checks, and scheduled collection windows. It uses `core` and `connectors`.

pub mod gitlab;

use open_compliance_connectors::{
    collection_catch_up, connector_contract, connector_inventory, secret_file, test_settings,
};
use open_compliance_core::{
    ApiFailure, AppState, access, api_error, config, evidence_store, limits, oidc_provider, people,
    server_secret, valid_id,
};
