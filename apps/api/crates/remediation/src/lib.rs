//! Remediation tasks: their routes, store and limits. It uses `core`, `connectors`, `controls`
//! and `github`.

pub mod remediation_tasks;

use open_compliance_connectors::checks;
use open_compliance_controls::{control_register, evidence_documents};
use open_compliance_core::{
    ApiError, ApiFailure, AppState, access, api_error, config, limits, people, route_guard,
    valid_id,
};
use open_compliance_github::{github_inventory, github_routes};
