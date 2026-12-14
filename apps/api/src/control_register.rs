//! `open_compliance_controls::control_register`, with the control register tests that drive the
//! router with other modules' test helpers, and the helpers other modules' tests use.

pub(crate) use open_compliance_controls::control_register::*;
#[cfg(test)]
use {
    crate::AppState, crate::access, crate::access::Role, axum::http::HeaderMap,
    axum::http::StatusCode, chrono::DateTime, chrono::NaiveDate, chrono::Utc,
};
/// `open_compliance_controls::control_register::starter_controls`, with the starter library
/// tests that use the control register's test helpers.
pub(crate) mod starter_controls {
    pub(crate) use open_compliance_controls::control_register::starter_controls::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_controls::control_register::starter_risks`, with the starter risk tests that
/// adopt starter controls and risks through the router.
pub(crate) mod starter_risks {
    pub(crate) use open_compliance_controls::control_register::starter_risks::*;
    #[cfg(test)]
    mod tests;
}
/// `open_compliance_controls::control_register::evidence_items`, with the evidence item tests
/// that adopt starter entries and link documents through the router.
pub(crate) mod evidence_items {
    pub(crate) use open_compliance_controls::control_register::evidence_items::*;
    #[cfg(test)]
    mod tests;
}
#[cfg(test)]
pub(crate) mod tests;
