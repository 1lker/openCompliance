//! The router with handoff package signing set up, for the route tests that export a package.

use std::path::Path;

use axum::{Extension, Router};

use super::test_support::secret;
use crate::AppState;

/// The application with signing set up, as a configured server runs it.
pub(crate) fn signed_app(state: AppState, web_dist: &Path) -> Router {
    crate::app(state, web_dist).layer(Extension(secret()))
}
