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
/// What the file server sends for an HTML file.
const HTML_WITHOUT_CHARSET: &str = "text/html";
/// Every page the app serves is UTF-8, and says so.
const HTML_UTF_8: &str = "text/html; charset=utf-8";
/// Omits `Referer` on all cross-origin requests while preserving the same-origin `Origin` header on
/// native `<form method="post">` navigations (such as `/api/oidc/start`), which `no-referrer`
/// causes browsers to serialize as `Origin: null` per the Fetch standard.
const REFERRER_POLICY: &str = "same-origin";
const PERMISSIONS_POLICY: &str = "camera=(), geolocation=(), microphone=(), payment=(), usb=()";

/// Default Content-Security-Policy for the built single-page application and API responses:
/// - same-origin scripts, stylesheets (with `'unsafe-inline'` for embedded SVG brand marks and
///   printable questionnaire styles), local bundled fonts, and same-origin images plus
///   `blob:` URLs, which preview a logo the browser holds before it is saved;
/// - same-origin API calls plus `blob:` URLs used by browser exports;
/// - framing, plugins, and `<base>` tags disallowed;
/// - form submissions restricted to same origin and GitHub's App manifest endpoint (plus the
///   configured OIDC authorization endpoint origin when OIDC is enabled).
const BASE_CSP: &str = concat!(
    "default-src 'none'; ",
    "script-src 'self'; ",
    "style-src 'self' 'unsafe-inline'; ",
    "font-src 'self'; ",
    "img-src 'self' blob:; ",
    "connect-src 'self' blob:; ",
    "object-src 'none'; ",
    "base-uri 'none'; ",
    "frame-ancestors 'none'; ",
    "form-action 'self' https://github.com",
);

/// Only a verified browser bootstrap or a current embedded workspace page can opt in.
#[derive(Clone, Debug)]
pub struct FrameOrigins(pub Vec<String>);

impl FrameOrigins {
    pub fn valid(origin: &str) -> bool {
        origin.len() <= 255
            && origin.starts_with("https://")
            && !origin.contains(['*', ';', ',', ' ', '\t', '\n', '\r'])
            && url::Url::parse(origin).is_ok_and(|url| {
                url.origin().ascii_serialization() == origin && url.port() != Some(0)
            })
    }

    pub(crate) async fn for_page(
        state: &AppState,
        method: &axum::http::Method,
        uri: &axum::http::Uri,
        headers: &axum::http::HeaderMap,
    ) -> Option<Self> {
        if *method != axum::http::Method::GET || !state.access.uses_embed_cookie(headers) {
            return None;
        }
        let mut embed = false;
        for (key, value) in url::form_urlencoded::parse(uri.query()?.as_bytes()) {
            match key.as_ref() {
                "embed" if !embed && value == "1" => embed = true,
                "embed" | "signIn" | "view" => return None,
                _ => {}
            }
        }
        // Only workspace routes may opt in. Keep public pages, sign-in and settings closed.
        if !embed
            || !matches!(
                uri.path().split('/').nth(1)?,
                "" | "access-reviews"
                    | "applicability-statements"
                    | "assigned-policies"
                    | "audits"
                    | "aws"
                    | "azure"
                    | "azure-devops"
                    | "bamboohr"
                    | "bitbucket"
                    | "changes"
                    | "cloudflare"
                    | "connectors"
                    | "controls"
                    | "corrective-actions"
                    | "crowdstrike-falcon"
                    | "datadog"
                    | "deel"
                    | "digitalocean"
                    | "email-domains"
                    | "websites"
                    | "entra"
                    | "evidence"
                    | "fleet"
                    | "personio"
                    | "hibob"
                    | "auth0"
                    | "tailscale"
                    | "sentinelone"
                    | "oci"
                    | "anthropic"
                    | "openai"
                    | "clerk"
                    | "doppler"
                    | "hetzner"
                    | "terraform"
                    | "kubernetes"
                    | "sentry"
                    | "posthog"
                    | "notion"
                    | "confluence"
                    | "zendesk"
                    | "frameworks"
                    | "github"
                    | "gitlab"
                    | "google-cloud"
                    | "google-workspace"
                    | "governance"
                    | "inbox"
                    | "incidents"
                    | "intune"
                    | "iso-27001"
                    | "jamf-pro"
                    | "jira"
                    | "jumpcloud"
                    | "kandji"
                    | "knowbe4"
                    | "linear"
                    | "microsoft-defender-endpoint"
                    | "mongodb-atlas"
                    | "my-work"
                    | "netlify"
                    | "okta"
                    | "onepassword"
                    | "overview"
                    | "pagerduty"
                    | "people"
                    | "people-joins"
                    | "policies"
                    | "privacy"
                    | "qualys-vmdr"
                    | "render"
                    | "rippling"
                    | "risk-register"
                    | "slack"
                    | "snowflake"
                    | "snyk"
                    | "sophos-central"
                    | "supabase"
                    | "tenable-vm"
                    | "tests"
                    | "trust-center"
                    | "vendors"
                    | "vercel"
                    | "vulnerabilities"
            )
        {
            return None;
        }
        let origins = crate::access::embedded_frame_origins(state, headers).await?;
        Some(Self(origins))
    }
}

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
        let origins = response.extensions_mut().remove::<FrameOrigins>();
        let success = response.status().is_success();
        let headers = response.headers_mut();
        if success
            && !headers.contains_key(header::CONTENT_SECURITY_POLICY)
            && !headers.contains_key(header::X_FRAME_OPTIONS)
            && let Some(FrameOrigins(list)) = origins
            && !list.is_empty()
            && list.iter().all(|o| FrameOrigins::valid(o))
            && let Ok(base) = self.content_security_policy.to_str()
            && let Ok(csp) = HeaderValue::from_str(&base.replace(
                "frame-ancestors 'none'",
                &format!("frame-ancestors {}", list.join(" ")),
            ))
        {
            headers.insert(header::CONTENT_SECURITY_POLICY, csp);
            headers.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            );
        } else {
            headers
                .entry(header::X_FRAME_OPTIONS)
                .or_insert(HeaderValue::from_static(X_FRAME_OPTIONS));
        }
        headers
            .entry(header::X_CONTENT_TYPE_OPTIONS)
            .or_insert(HeaderValue::from_static(X_CONTENT_TYPE_OPTIONS));
        // The file server names a page's type without its character set.
        if headers
            .get(header::CONTENT_TYPE)
            .is_some_and(|kind| kind == HTML_WITHOUT_CHARSET)
        {
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(HTML_UTF_8));
        }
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
