//! The Microsoft Entra ID connector: app sign-in, collection of the privileged role holders and
//! their multi-factor facts, the administrator MFA rule and its schedule. It uses `core` and
//! `connectors`.

pub mod entra;

use open_compliance_connectors::{
    admin_roster, checks, connector_contract, connector_inventory, hr_roster, lifecycle_catalog,
    test_settings,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};
