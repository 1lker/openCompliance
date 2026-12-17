//! The application's router, built from the declared routes in `api_routes`, and the route
//! tests that need that list: the route matrix, the public route list and the source check.

use std::path::Path;

#[cfg(test)]
use axum::http::Method;
use axum::{Extension, Router};
use open_compliance_core::outbound_mail::Mailer;

use crate::AppState;
#[cfg(test)]
use crate::route_guard::{ADMISSION, Admission, Requirement, writes};

/// The application's router. Every API route in it comes from `api_routes`, so each one has a
/// declared requirement; no other code builds a router.
pub fn app(state: AppState, web_dist: &Path) -> Router {
    crate::api_routes(&state.access)
        .into_app_with_pages(
            state,
            web_dist,
            Some(open_compliance_audit::trust_center::pages::renderer()),
        )
        .layer(Extension(crate::audit_engagement::phases::policy_changes()))
}

/// The public Trust Center site's router, for the workspace `OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN`
/// serves: its anonymous Trust Center routes, the web app's assets and its pages, nothing else.
pub fn trust_center_site(state: AppState, web_dist: &Path) -> Option<Router> {
    let site = state.access.trust_center.clone()?;
    Some(
        open_compliance_audit::trust_center_site_routes().into_trust_center_site(
            state,
            web_dist,
            open_compliance_audit::trust_center::pages::renderer(),
            &site,
        ),
    )
}

/// `router` with the server's outgoing mail, when it can send any: the app and the Trust Center
/// site both take access requests, and a request from an approved domain is answered by email.
pub fn with_mailer(router: Router, mailer: Option<&Mailer>) -> Router {
    match mailer {
        Some(mailer) => router.layer(Extension(Mailer::clone(mailer))),
        None => router,
    }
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
