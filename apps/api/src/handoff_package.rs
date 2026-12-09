//! `open_compliance_audit::handoff_package`, with the router with package signing set up that
//! other modules' route tests use.

pub(crate) use open_compliance_audit::handoff_package::*;
#[cfg(test)]
mod signed_app;
#[cfg(test)]
pub(crate) use signed_app::signed_app;
