//! Qualys VMDR connector: read-only Reader-role API credentials read host inventory
//! (`/api/2.0/fo/asset/host/`) and host VM detections (`/api/2.0/fo/asset/host/vm/detection/`)
//! from a configured official Qualys regional platform, feed open findings into the
//! vulnerabilities register, evaluate host scan coverage and critical/high remediation SLA
//! compliance, and store receipts that replay offline. It uses `core` and `connectors`.

pub mod qualys_vmdr;
mod routes;

use open_compliance_connectors::{
    connector_contract, connector_inventory, http_support, secret_file, test_settings,
    vulnerability_feed,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, limits, valid_id,
};

pub use routes::routes;
