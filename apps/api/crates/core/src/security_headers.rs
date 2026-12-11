//! Default HTTP security headers applied by the API router on every response.
//!
//! Handlers that set a stricter or route-specific header (such as `Content-Security-Policy:
//! sandbox; default-src 'none'` on downloads and exports, `Referrer-Policy: no-referrer` on
//! `/api/oidc/callback` responses, or `Referrer-Policy: origin` on OAuth callback confirmation
//! pages) keep their own value; every other response receives these defaults so direct deployments
//! without a reverse proxy remain protected.

use axum::{
    http::{HeaderName, HeaderValue, header},
    response::Response,
};

use crate::AppState;

/// Header name for browser Permissions-Policy restrictions.
const PERMISSIONS_POLICY_HEADER: HeaderName = HeaderName::from_static("permissions-policy");

const X_CONTENT_TYPE_OPTIONS: &str = "nosniff";
const X_FRAME_OPTIONS: &str = "DENY";
/// Omits `Referer` on all cross-origin requests while preserving the same-origin `Origin` header on
/// native `<form method="post">` navigations (such as `/api/oidc/start`), which `no-referrer`
/// causes browsers to serialize as `Origin: null` per the Fetch standard.
const REFERRER_POLICY: &str = "same-origin";
const PERMISSIONS_POLICY: &str = "camera=(), geolocation=(), microphone=(), payment=(), usb=()";

/// Default Content-Security-Policy for the built single-page application and API responses:
/// - same-origin scripts, stylesheets (with `'unsafe-inline'` for embedded SVG brand marks and
///   printable questionnaire styles), local bundled fonts, and same-origin images;
/// - same-origin API calls plus `blob:` URLs used by browser exports;
/// - framing, plugins, and `<base>` tags disallowed;
/// - form submissions restricted to same origin and GitHub's App manifest endpoint (plus the
///   configured OIDC authorization endpoint origin when OIDC is enabled).
const BASE_CSP: &str = concat!(
    "default-src 'none'; ",
    "script-src 'self'; ",
    "style-src 'self' 'unsafe-inline'; ",
    "font-src 'self'; ",
    "img-src 'self'; ",
    "connect-src 'self' blob:; ",
    "object-src 'none'; ",
    "base-uri 'none'; ",
    "frame-ancestors 'none'; ",
    "form-action 'self' https://github.com",
);

#[derive(Clone, Debug)]
pub(crate) struct Policy {
    content_security_policy: HeaderValue,
}

impl Policy {
    pub(crate) fn for_state(state: &AppState) -> Self {
        let oidc_origin = state
            .oidc
            .as_deref()
            .map(crate::oidc_provider::Provider::authorization_origin);
        Self::with_oidc_origin(oidc_origin)
    }

    fn with_oidc_origin(oidc_origin: Option<&str>) -> Self {
        let content_security_policy = match oidc_origin.filter(|origin| {
            !origin.is_empty()
                && *origin != "null"
                && *origin != "https://github.com"
                && !origin.bytes().any(|b| b.is_ascii_whitespace() || b == b';')
        }) {
            Some(origin) => HeaderValue::from_str(&format!("{BASE_CSP} {origin}"))
                .unwrap_or_else(|_| HeaderValue::from_static(BASE_CSP)),
            None => HeaderValue::from_static(BASE_CSP),
        };
        Self {
            content_security_policy,
        }
    }

    /// Applies the default security headers without weakening headers already set by a handler.
    pub(crate) fn apply(&self, mut response: Response) -> Response {
        let headers = response.headers_mut();
        headers
            .entry(header::X_CONTENT_TYPE_OPTIONS)
            .or_insert(HeaderValue::from_static(X_CONTENT_TYPE_OPTIONS));
        headers
            .entry(header::X_FRAME_OPTIONS)
            .or_insert(HeaderValue::from_static(X_FRAME_OPTIONS));
        headers
            .entry(header::REFERRER_POLICY)
            .or_insert(HeaderValue::from_static(REFERRER_POLICY));
        headers
            .entry(PERMISSIONS_POLICY_HEADER)
            .or_insert(HeaderValue::from_static(PERMISSIONS_POLICY));
        headers
            .entry(header::CONTENT_SECURITY_POLICY)
            .or_insert_with(|| self.content_security_policy.clone());
        response
    }
}

#[cfg(test)]
mod tests {
    use axum::response::IntoResponse;

    use super::*;
    use crate::attachment;

    #[test]
    fn policy_preserves_stricter_download_csp_and_adds_missing_headers() {
        let policy = Policy::with_oidc_origin(None);
        let download = attachment::response("application/pdf", "report.pdf", b"%PDF-1.7".to_vec());
        let response = policy.apply(download);
        let headers = response.headers();
        assert_eq!(
            headers[header::CONTENT_SECURITY_POLICY],
            attachment::ATTACHMENT_CSP
        );
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(headers[header::REFERRER_POLICY], "same-origin");
        assert_eq!(headers[&PERMISSIONS_POLICY_HEADER], PERMISSIONS_POLICY);
    }

    #[test]
    fn policy_preserves_stricter_handler_referrer_policy() {
        let policy = Policy::with_oidc_origin(None);
        let mut redirect = "ok".into_response();
        redirect.headers_mut().insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        );
        let response = policy.apply(redirect);
        assert_eq!(response.headers()[header::REFERRER_POLICY], "no-referrer");
    }

    #[test]
    fn policy_appends_oidc_origin_to_form_action_when_configured() {
        let policy = Policy::with_oidc_origin(Some("https://idp.example.test"));
        let response = policy.apply("ok".into_response());
        assert_eq!(
            response.headers()[header::CONTENT_SECURITY_POLICY],
            format!("{BASE_CSP} https://idp.example.test").as_str()
        );
    }
}
