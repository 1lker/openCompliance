//! The DigitalOcean read-only connector: custom-scoped PAT authentication, read-only API v2
//! collection, 32 automated security posture rules, offline receipt replay, and scheduled runs.
//! It uses `core` and `connectors` only.

pub mod digitalocean_connector;

use open_compliance_connectors::{connector_contract, connector_inventory};
use open_compliance_core::{
    ApiError, ApiFailure, AppState, access, api_error, config, oidc_provider, people,
    server_secret, valid_id,
};
