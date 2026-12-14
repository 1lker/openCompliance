//! Snowflake connector: uses key-pair JWT authentication against Snowflake's SQL API v2 to
//! inspect database role membership (`SNOWFLAKE.SECURITY_VIEWER`,
//! `SNOWFLAKE.GOVERNANCE_VIEWER`, `SNOWFLAKE.OBJECT_VIEWER`) and read `SNOWFLAKE.ACCOUNT_USAGE`
//! metadata views (`USERS`, `GRANTS_TO_USERS`, `LOGIN_HISTORY`) without reading customer table
//! data. Evaluates MFA/SSO enforcement for active Snowflake users and leaver disablement against
//! the HR people roster, storing offline-replayable receipts. It uses `core` and `connectors`.

mod routes;
pub mod snowflake;

use open_compliance_connectors::{
    connector_contract, connector_inventory, hr_roster, http_support, secret_file, test_settings,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
