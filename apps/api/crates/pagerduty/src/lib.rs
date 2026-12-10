//! PagerDuty connector: a read-only REST API v2 client reads services, escalation policies,
//! schedules, active on-call assignments, and users (supporting both Read-only General Access API
//! keys and Scoped OAuth 2.0 Private Apps across US and EU service regions) and evaluates
//! service on-call coverage on demand and on the schedule an operator enables. Every run keeps a
//! full receipt that replays offline.

pub mod pagerduty_connector;
mod routes;

use open_compliance_connectors::{connector_contract, connector_inventory, test_settings};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
