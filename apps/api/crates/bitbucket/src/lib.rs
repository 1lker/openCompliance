//! The Bitbucket Cloud connector: scoped read-only API token authentication, pull request
//! change-approval checks, workspace security and coverage rules, manual evidence records for
//! admin-only settings, and scheduled collection. It uses `core` and `connectors`.

pub mod bitbucket;

use open_compliance_connectors::{
    connector_contract, connector_inventory, hr_roster, secret_file, test_settings,
};
use open_compliance_core::{
    ApiError, ApiFailure, AppState, access, api_error, config, evidence_store, oidc_provider,
    people, server_secret, valid_id,
};
