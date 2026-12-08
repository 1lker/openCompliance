//! The JumpCloud connector: read-only API key connection sealed at rest, the four critical
//! identity and logging checks (administrator MFA, user MFA, leavers suspended, Directory
//! Insights enabled), offline replay receipts, and scheduled collection. It uses `core` and
//! `connectors` only.

pub mod jumpcloud_connector;

use open_compliance_connectors::{
    connector_contract, connector_inventory, hr_roster, test_settings,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, installation_identity,
    oidc_provider, people, server_secret, valid_id,
};
