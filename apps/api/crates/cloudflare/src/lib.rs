//! Cloudflare connector: a custom read-only Account API Token reads one Cloudflare account's
//! 2FA enforcement, members and IAM user groups, Audit Logs v2, active zones, zone SSL/TLS
//! settings, zone entitlements and WAF managed ruleset entrypoints. One run records all 10
//! Wave-1 checks on the schedule an operator enables for the workspace and on demand; every run
//! keeps a receipt that replays offline.

pub mod cloudflare;
mod routes;

pub use open_compliance_connectors::hr_roster;
use open_compliance_connectors::{
    asset_inventory, connector_contract, connector_inventory, saved_settings, test_settings,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, server_secret, valid_id,
};

pub use routes::routes;
