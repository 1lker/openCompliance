//! Netlify security evidence connector: reads one Netlify team over the public Swagger v2.65.0
//! REST API using strictly read-only GET requests and evaluates ten critical security posture
//! rules on demand and on the workspace's schedule. Every run records checks through the shared
//! connector contract and keeps an offline-replayable receipt.

pub mod netlify;
mod routes;

pub use open_compliance_connectors::hr_roster;
use open_compliance_connectors::{
    asset_inventory, connector_contract, connector_inventory, test_settings, token_account,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
