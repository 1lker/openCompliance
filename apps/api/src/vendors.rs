//! `open_compliance_audit::vendors`, with the vendor tests that use the control register's test
//! helpers and the GitHub test harness.

pub(crate) use open_compliance_audit::vendors::*;
#[cfg(test)]
use {
    crate::AppState, crate::access, crate::access::Member, crate::access::Role,
    crate::config::DueSoonWindow, crate::control_register::PAGE_SIZE,
    crate::control_register::TEXT_MAX, crate::control_register::TODAY_UTC, axum::http::StatusCode,
    chrono::Utc,
};
#[cfg(test)]
mod tests;
