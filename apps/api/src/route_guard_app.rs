//! The application's router, built from the declared routes in `api_routes`, and the route
//! tests that need that list: the route matrix, the public route list and the source check.

use std::path::Path;

#[cfg(test)]
use axum::http::Method;
use axum::{Extension, Router};
use open_compliance_core::{outbound_mail::Mailer, signin_throttle::SignInThrottle};

use crate::AppState;
#[cfg(test)]
use crate::route_guard::ADMISSION;

/// The application's router. Every API route in it comes from `api_routes`, so each one has a
/// declared requirement; no other code builds a router.
pub fn app(state: AppState, web_dist: &Path) -> Router {
    crate::api_routes(&state.access).into_app_with_pages(
        state,
        web_dist,
        Some(open_compliance_audit::trust_center::pages::renderer()),
    )
}

/// The public Trust Center site's router, for the workspace whose Trust Center the site serves
/// (`OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN`, or the address chosen in a workspace's settings; on a
/// shared installation the workspace that verified the request's host name): its anonymous Trust
/// Center routes, the web app's assets and its pages, nothing else.
///
/// It takes the server's one throttle, which the app has too: the listener trusts the same proxies,
/// and a visitor has one share of a public form, whichever address it is sent to.
pub fn trust_center_site(state: AppState, web_dist: &Path, throttle: SignInThrottle) -> Router {
    open_compliance_audit::trust_center_site_routes()
        .into_trust_center_site(
            state,
            web_dist,
            open_compliance_audit::trust_center::pages::renderer(),
        )
        .layer(Extension(throttle))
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
    let admission = requirement
        .admission(&method)
        .expect("the route needs a session");
    ADMISSION.scope(admission, future).await
}

#[cfg(test)]
mod presets;
#[cfg(test)]
mod security_headers;
#[cfg(test)]
mod tests;
