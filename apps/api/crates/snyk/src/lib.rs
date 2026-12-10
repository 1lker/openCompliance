//! Snyk connector: a read-only Enterprise Service Account API token reads accessible
//! organizations, targets, active projects, and open project issues from Snyk REST API
//! `2024-10-15`, feeds findings into the vulnerabilities register, evaluates repository scan
//! coverage and critical/high remediation SLA compliance, and stores receipts that replay
//! offline. It uses `core` and `connectors`.

mod routes;
pub mod snyk;

use open_compliance_connectors::{
    connector_contract, connector_inventory, http_support, repository_scope, secret_file,
    test_settings, vulnerability_feed,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, limits, valid_id,
};

pub use routes::routes;
