//! `open_compliance_views::workspace_activity`, with the activity tests that drive the router.

pub(crate) use open_compliance_views::workspace_activity::*;
#[cfg(test)]
use {crate::AppState, crate::access, axum::http::StatusCode};
#[cfg(test)]
mod tests;
