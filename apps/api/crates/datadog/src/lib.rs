//! Datadog connector: a read-only API client reads log indexes and retention periods, log archive
//! destinations and states, Cloud SIEM security monitoring rules, and alerting monitors on demand
//! and on the schedule an operator enables. It uses `core` and `connectors`.

pub mod datadog;
mod routes;

use open_compliance_connectors::{
    connector_contract, connector_inventory, http_support, test_settings, token_account,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
