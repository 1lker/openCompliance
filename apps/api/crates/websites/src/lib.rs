//! The Websites connector: what the organisation's own websites answer on ports 443 and 80, the
//! rules over it, runs and their schedule. It uses `core` and `connectors`.

mod routes;
pub mod websites;

use open_compliance_connectors::{connector_contract, public_tls};
use open_compliance_core::{ApiError, AppError, AppState, ErrorCode, access, errors};

pub use routes::routes;
