//! Read-only Kubernetes API collection and offline evidence replay.

pub mod kubernetes;
mod routes;

use open_compliance_connectors::{asset_inventory, connector_contract, connector_inventory};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;
