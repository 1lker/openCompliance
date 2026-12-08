//! The Google Cloud connector: project sign-in, collection, the rules and their schedule. It uses
//! `core` and `connectors`.

pub mod google_cloud;

use open_compliance_connectors::{checks, connector_contract, lifecycle_catalog, test_settings};
use open_compliance_core::{ApiError, ApiFailure, AppState, access, api_error, config, valid_id};
