//! The Microsoft Entra ID connector: app sign-in, collection of the privileged role holders and
//! their multi-factor facts, the administrator MFA rule and its schedule. It uses `core` and
//! `connectors`.

pub mod entra;

use open_compliance_connectors::{
    checks, connector_contract, connector_inventory, lifecycle_catalog, test_settings,
};
use open_compliance_core::{ApiError, ApiFailure, AppState, access, api_error, config, valid_id};
