//! The GitLab connector: project or group access token (`read_api`) connections for GitLab.com
//! and Self-Managed instances, merge request approval evidence collection, project approval
//! configuration checks, and scheduled collection windows. It uses `core` and `connectors`.

pub mod gitlab;

use open_compliance_connectors::{connector_contract, test_settings};
use open_compliance_core::{
    ApiFailure, AppState, access, api_error, oidc_provider, server_secret,
};
