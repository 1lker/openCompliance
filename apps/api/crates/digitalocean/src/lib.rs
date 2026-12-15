//! The DigitalOcean read-only connector: custom-scoped PAT authentication, read-only API v2
//! collection, 32 automated security posture rules, offline receipt replay, and scheduled runs.
//! It uses `core` and `connectors` only.

pub mod digitalocean_connector;
mod routes;

use open_compliance_connectors::{connector_contract, connector_inventory};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, oidc_provider, people,
    server_secret, valid_id,
};

pub use routes::routes;
