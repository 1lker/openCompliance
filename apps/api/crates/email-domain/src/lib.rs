//! The email domain connector: DNS records, the rules over them, runs and their schedule. It uses
//! `core` and `connectors`.

pub mod email_domain;
pub mod public_signals;
mod routes;

use open_compliance_connectors::connector_contract;
use open_compliance_core::{ApiError, AppError, AppState, ErrorCode, access, errors};

pub use routes::routes;
