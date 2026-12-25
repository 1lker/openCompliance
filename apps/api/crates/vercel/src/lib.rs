//! Vercel connector: a Team-scoped Access Token of a read-only Viewer service account reads
//! team metadata, team members, Audit Log Drains, projects, active WAF configurations, custom
//! domains, TLS certificates and environment variable metadata. Every run records checks through
//! the shared connector contract and keeps a receipt that replays offline.

mod routes;
pub mod vercel;

pub use open_compliance_connectors::hr_roster;
use open_compliance_connectors::{
    asset_inventory, connector_contract, connector_inventory, test_settings, token_account,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
