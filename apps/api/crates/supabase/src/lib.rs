//! Supabase connector: reads one Supabase organization with a read-only Scoped Personal Access
//! Token and evaluates organization membership, database network and SSL controls, backups,
//! Security Advisor findings, Storage bucket access and project Auth MFA. Every run keeps a
//! receipt that replays offline.

mod routes;
pub mod supabase;

pub use open_compliance_connectors::hr_roster;
use open_compliance_connectors::{
    address_ranges, asset_inventory, connector_contract, connector_inventory, test_settings,
    token_account,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
