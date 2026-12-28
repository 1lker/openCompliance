//! The Azure DevOps Services connector: Microsoft Entra service principal, managed identity,
//! delegated token, or PAT authentication (never deprecated Azure DevOps OAuth), the compliance
//! checks listed in `azure_devops::rules::RULES`, repository selection with "not covered"
//! tracking, retrospective emergency approvals, offline deterministic receipt replay, and
//! scheduled collection.

pub mod azure_devops;
mod routes;

use open_compliance_connectors::{
    checks, connector_contract, connector_inventory, hr_roster, saved_settings, secret_file,
    test_settings,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, evidence_store, http_defaults,
    limits, oidc_provider, people, server_secret, valid_id,
};

pub use routes::routes;
