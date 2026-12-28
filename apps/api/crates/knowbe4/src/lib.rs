//! KnowBe4 Reporting API connector: a read-only Bearer-token client lists the account, users,
//! training campaigns, and training enrolments over HTTPS, joins them to the workspace's recorded
//! HR people roster, and checks security awareness training completion on demand and on the
//! schedule an operator enables. It uses `core` and `connectors`.

pub mod knowbe4;
mod routes;

use open_compliance_connectors::{
    connector_contract, connector_inventory, hr_roster, test_settings, token_account,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
