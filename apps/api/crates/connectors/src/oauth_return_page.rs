//! The page a provider's consent returns to.
//!
//! The provider's cross-site redirect cannot carry the Strict session cookie, so the return is
//! finished by a form the member submits from our own origin. The page says so in the app's own
//! look instead of a bare button.

use axum::{
    http::header,
    response::{Html, IntoResponse, Response},
};

/// The page's whole policy: its own inline style, a form to this origin, and nothing else.
pub const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

const STYLE: &str = "\
:root{color-scheme:light dark}\
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;box-sizing:border-box;\
font:15px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;background:#f7f7f5;color:#1c1c1a}\
main{width:100%;max-width:26rem;background:#fff;border:1px solid #e3e3df;border-radius:12px;padding:28px;box-sizing:border-box}\
p.product{margin:0 0 20px;font-size:13px;color:#6b6b66}\
h1{margin:0 0 8px;font-size:20px;line-height:1.3;font-weight:600}\
p{margin:0 0 12px;overflow-wrap:anywhere}\
p.why{font-size:13px;color:#6b6b66}\
form{margin:20px 0 0;display:flex;flex-wrap:wrap;gap:12px;align-items:center}\
button{font:inherit;font-weight:600;padding:9px 16px;border:0;border-radius:8px;background:#1c1c1a;color:#fff;cursor:pointer}\
button:focus-visible,a:focus-visible{outline:2px solid #2f7d4f;outline-offset:2px}\
a{color:inherit}\
@media (prefers-color-scheme:dark){\
body{background:#141413;color:#ededea}\
main{background:#1e1e1c;border-color:#33332f}\
p.product,p.why{color:#a3a39c}\
button{background:#ededea;color:#141413}}";

/// What one provider's return page says and where its form goes. Every field is fixed text of
/// ours; only `state` and `code` come from the request.
pub struct ReturnPage<'a> {
    /// The browser tab's title.
    pub title: &'a str,
    /// The page heading, such as "Finish connecting Slack".
    pub heading: &'a str,
    /// One sentence on what the provider just did and what the button starts.
    pub next: &'a str,
    /// The button's label.
    pub button: &'a str,
    /// The same-origin path the form posts to.
    pub action: &'a str,
    /// The connector's screen, for the way back without finishing.
    pub screen: &'a str,
}

impl ReturnPage<'_> {
    /// Renders the page. `state` and `code` must already have passed the caller's character
    /// check: they are written into attributes as they are.
    pub fn response(&self, state: &str, code: &str) -> Response {
        let html = format!(
            r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{title}</title><style>{STYLE}</style><main><p class="product">Open Compliance</p><h1>{heading}</h1><p>{next}</p><p class="why">One more click is needed because your browser does not send your sign-in along when another site sends you back here.</p><form method="post" action="{action}"><input type="hidden" name="state" value="{state}"><input type="hidden" name="code" value="{code}"><button>{button}</button><a href="{screen}">Go back without finishing</a></form></main></html>"#,
            title = self.title,
            heading = self.heading,
            next = self.next,
            action = self.action,
            button = self.button,
            screen = self.screen,
        );
        (
            [
                (header::REFERRER_POLICY, "origin"),
                (header::CONTENT_SECURITY_POLICY, CSP),
            ],
            Html(html),
        )
            .into_response()
    }
}
