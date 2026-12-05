//! The email domain connector: DNS records, the rules over them, runs and their schedule. It uses
//! `core` and `connectors`.

pub mod email_domain;

use open_compliance_connectors::connector_contract;
use open_compliance_core::{ApiError, ApiFailure, AppState, access, api_error};
