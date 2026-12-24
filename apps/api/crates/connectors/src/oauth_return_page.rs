//! The page a provider's consent returns to.
//!
//! The provider's cross-site redirect cannot carry the Strict session cookie, so the return is
//! finished by a form the member submits from our own origin. The page says so in the app's own
//! look instead of a bare button.

use axum::{
    http::header,
    response::{Html, IntoResponse, Response},
};
use open_compliance_core::server_page::{CSP, STYLE};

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
