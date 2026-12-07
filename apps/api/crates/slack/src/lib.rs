//! The Slack connector: installation, the workspace roster, the rules and their schedule. It uses
//! `core` and `connectors`.

pub mod slack_connector;

use open_compliance_connectors::{connector_contract, hr_roster, test_settings};
use open_compliance_core::{
    ApiFailure, AppState, access, api_error, config, oidc_provider, people, server_secret, valid_id,
};
