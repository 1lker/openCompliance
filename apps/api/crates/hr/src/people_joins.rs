//! People joins (`IAN-222` & `IAN-558`): joins the workspace's shared HR people roster with
//! structured pre-employment screening imports (CSV or HRIS fields) and security awareness
//! training records (KnowBe4 CSV export, HR training CSV/fields export, and KnowBe4 Reporting API
//! snapshots).
//!
//! `people_joins` has no external connection or credential of its own. All inputs are strictly
//! whitelisted at parse time so zero raw CSV bytes, zero screening report files/URLs/contents, and
//! zero personal PII beyond the configured match key ever enter PostgreSQL, logs, responses, or
//! offline-replayable receipts.

pub mod parser;
pub mod routes;
pub mod rules;
pub mod store;

#[cfg(test)]
mod tests;

use crate::connector_contract::Provider;

pub use self::rules::{CATALOG, JUDGES, PARAMETER_INPUTS, PARAMETERS, RULES};

/// Connector provider identity for people-joins rules.
pub const PROVIDER: Provider = Provider::PeopleJoins;

/// Collector version stamped onto every people-joins contract check run.
pub const COLLECTOR_VERSION: &str = "people-joins@1";

/// Activity event recorded when an operator uploads a pre-employment screening import.
pub const SCREENING_IMPORTED: &str = "people_joins_screening_imported";

/// Activity event recorded when an operator uploads a training completion import.
pub const TRAINING_IMPORTED: &str = "people_joins_training_imported";

/// Activity event recorded when an operator runs the people-joins checks.
pub const COLLECTED: &str = "people_joins_collected";

/// Explicit operator setup notice required by IAN-558 Acceptance #4.
pub const SETUP_NOTE: &str = "No direct pre-employment screening connector exists until a vendor confirms a read-only credential. Connect one or more HR connectors for the people roster, upload a structured screening CSV export or HRIS screening fields, and upload a training completion CSV export or connect KnowBe4.";
