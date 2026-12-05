//! Workspace members: membership administration and sign-in codes, the member picker and identity
//! sign-in. It uses `core` only.

pub mod assignment_members;
pub mod members;
pub mod oidc_routes;

use open_compliance_core::{
    ApiError, ApiFailure, AppState, access, api_error, config, oidc_provider, oidc_store, valid_id,
};

#[cfg(test)]
use open_compliance_api::app;
