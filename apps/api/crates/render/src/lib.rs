//! The Render connector: read-only scoped API key collection across workspace
//! access, audit logs, services, datastores, environments and disks, with 29 compliance rules and
//! offline-replayable receipts. The connector never reads or stores secrets (never calls
//! `/v1/webhooks`, `/env-vars`, `/secret-files`, `/connection-info`, or `/exports`), though
//! Render bundles `View webhooks` (`webhook.secret`) under the required Workspaces Read scope.
//! It uses `core` and `connectors`.

pub mod render_connector;
mod routes;

use open_compliance_connectors::{
    asset_inventory, connector_contract, connector_inventory, hr_roster, people_list,
    saved_settings,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, http_defaults, people,
    server_secret, valid_id,
};

pub use routes::routes;
