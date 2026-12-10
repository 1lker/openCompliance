//! Linear connector: a read-only GraphQL client verifies the workspace organization slug, resolves
//! accessible teams, lists sampled change and access request issues, reads their workflow state
//! transitions and sanitized linked pull requests, and evaluates independent pre-implementation
//! approval on demand and on the schedule an operator enables. It uses `core` and `connectors`.

pub mod linear;
mod routes;

use open_compliance_connectors::{
    connector_contract, connector_inventory, secret_file, test_settings, ticketing_approval,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, evidence_store,
    installation_identity, limits, valid_id,
};

pub use routes::routes;
