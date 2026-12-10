//! Jira Cloud and Jira Service Management connector: a read-only HTTP `GET` API client lists
//! sampled change and access request tickets, reads their status transitions, JSM approval
//! records, and linked pull requests, and evaluates independent pre-implementation approval on
//! demand and on the schedule an operator enables. It uses `core` and `connectors`.

pub mod jira;
mod routes;

use open_compliance_connectors::{
    connector_contract, connector_inventory, secret_file, test_settings, ticketing_approval,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, evidence_store,
    installation_identity, limits, valid_id,
};

pub use routes::routes;
