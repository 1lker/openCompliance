//! HR system connectors: the people roster an HR system holds, in one shape every people test
//! reads, and each system's own check. Rippling is the first; it uses `core` and `connectors`.

pub mod hr_roster;
pub mod rippling;

use open_compliance_connectors::{connector_contract, connector_inventory};
use open_compliance_core::{ApiError, ApiFailure, AppState, access, api_error, config, valid_id};
