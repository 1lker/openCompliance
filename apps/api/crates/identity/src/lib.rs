//! Workspace members: membership administration and sign-in codes, the member picker, identity
//! sign-in and API token administration, the workspace's display name, and the browser setup of
//! a deployment's first administrator. It uses `core` only.

pub mod ai_assistant;
pub mod api_tokens;
pub mod assignment_members;
pub mod embedding;
pub mod first_setup;
pub mod language_settings;
pub mod members;
pub mod my_name;
pub mod oidc_routes;
pub mod password_sign_in;
pub mod roles;
mod routes;
pub mod scim;
pub mod session_settings;
pub mod website_profile;
pub mod workspace_brand;
pub mod workspace_name;
pub mod workspace_period_settings;

use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, capabilities, config, errors, limits,
    malware_scan, oidc_provider, oidc_store, people, route_guard, valid_id, validation,
};

pub mod platform;
pub use routes::{platform_routes, routes, signup_routes};
pub mod saml;
