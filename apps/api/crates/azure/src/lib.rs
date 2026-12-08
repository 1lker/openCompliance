//! The Azure connector: subscription sign-in, collection, the rules and their schedule. It uses
//! `core` and `connectors`.

pub mod azure;

use open_compliance_connectors::{
    checks, connector_contract, connector_inventory, lifecycle_catalog, test_settings,
};
use open_compliance_core::{ApiError, ApiFailure, AppState, access, api_error, config, valid_id};
