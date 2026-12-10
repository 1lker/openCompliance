//! The application's router, built from the declared routes in `api_routes`, and the route
//! tests that need that list: the route matrix, the public route list and the source check.

use std::path::Path;

use axum::Router;
#[cfg(test)]
use axum::http::Method;

use crate::AppState;
#[cfg(test)]
use crate::route_guard::{ADMISSION, Admission, Requirement, writes};

/// The application's router. Every API route in it comes from `api_routes`, so each one has a
/// declared requirement; no other code builds a router.
pub fn app(state: AppState, web_dist: &Path) -> Router {
    crate::api_routes(&state.access).into_app(state, web_dist)
}

/// Runs `future` as the handler of a declared route, for a test that calls a handler's
/// function directly instead of through the router.
#[cfg(test)]
pub(crate) async fn serving<F: std::future::Future>(
    access: &crate::access::AccessPolicy,
    method: Method,
    path: &str,
    future: F,
) -> F::Output {
    let requirement = crate::api_routes(access)
        .declared()
        .iter()
        .find(|route| route.method == method && route.path == path)
        .map(|route| route.requirement)
        .expect("the route is declared");
    let admission = Admission {
        admits: requirement.admits().expect("the route needs a session"),
        write: writes(&method),
        record_refusal: matches!(requirement, Requirement::MembersRecordingRefusals(_)),
    };
    ADMISSION.scope(admission, future).await
}

#[cfg(test)]
mod presets;
#[cfg(test)]
mod security_headers;
#[cfg(test)]
mod tests;
