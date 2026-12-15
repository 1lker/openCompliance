//! `open_compliance_identity::assignment_members`, with the member picker tests that drive the
//! router.

pub(crate) use open_compliance_identity::assignment_members::*;
#[cfg(test)]
use {crate::AppState, crate::access, crate::access::Role, axum::http::StatusCode};
#[cfg(test)]
mod tests;
