//! The Google Cloud connector: project sign-in, collection, the rules and their schedule. It uses
//! `core` and `connectors`.

pub mod google_cloud;

use open_compliance_connectors::{
    address_ranges, asset_inventory, checks, connector_contract, connector_inventory,
    lifecycle_catalog, test_settings,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, people, valid_id, validation,
};
