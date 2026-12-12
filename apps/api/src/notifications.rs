//! `open_compliance_views::notifications`, with the notification tests that use the control
//! register's test helpers.

pub(crate) use open_compliance_views::notifications::*;
#[cfg(test)]
mod tests;
#[cfg(test)]
#[path = "notifications/tests/connector_and_checks.rs"]
mod connector_and_checks;
