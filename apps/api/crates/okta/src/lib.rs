//! The Okta connector: a read-only API service app, the administrator multi-factor rule over an
//! operator-confirmed roster, and its schedule. It uses `core` and `connectors`.

pub mod okta_connector;

use open_compliance_connectors::{connector_contract, connector_inventory};
use open_compliance_core::{
    ApiError, ApiFailure, AppState, access, api_error, config, limits, people, valid_id,
};
