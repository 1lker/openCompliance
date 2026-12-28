//! 1Password connector: a read-only OAuth2 API client lists active and suspended 1Password users
//! and 120-day MFA and sign-in audit event metadata, joins them against the workspace's recorded
//! HR people roster, and checks workforce enrolment and leaver suspension on demand and on the
//! schedule an operator enables. It uses `core` and `connectors`.

pub mod onepassword;
mod routes;

use open_compliance_connectors::{
    connector_contract, connector_inventory, hr_roster, test_settings, token_account,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
