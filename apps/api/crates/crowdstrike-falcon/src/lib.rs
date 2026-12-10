//! CrowdStrike Falcon connector: a read-only OAuth2 API client lists the tenant's hosts, joins
//! them to the workspace's recorded device roster, and checks sensor coverage on demand and on the
//! schedule an operator enables. It uses `core` and `connectors`.

pub mod crowdstrike_falcon;
mod routes;

use open_compliance_connectors::{
    connector_contract, connector_inventory, device_roster, test_settings,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
