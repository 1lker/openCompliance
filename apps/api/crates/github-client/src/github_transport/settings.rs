//! Read-only reads of repository and organization settings for the GitHub settings tests.
//!
//! Every read returns what GitHub answered, including the documented "not set" statuses
//! (404 for an unprotected branch, 204 or 404 for Dependabot alerts), so the tests decide
//! what an answer means and an unreadable source is never taken as "not set".

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

use reqwest::{StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use super::{
    AppCredentials, GRAPHQL_PATH, GitHubTransport, InstallationToken, PAGE_SIZE, SourceError,
    decode,
};

/// The installation as GitHub describes it: the account it is installed on and the
/// permissions its owner has accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installation {
    pub account_id: NonZeroU64,
    pub account_login: String,
    /// Whether the installation is on an organization rather than a personal account.
    pub organization: bool,
    pub permissions: BTreeMap<String, String>,
}

/// What a single settings read returned.
#[derive(Clone, Debug, PartialEq)]
pub enum Answer {
    /// 200 with its JSON body.
    Body(Value),
    /// A success without a body, such as 204.
    Empty(StatusCode),
    /// 404: the setting is not on, or the path does not exist.
    NotFound,
}

impl GitHubTransport {
    /// The installation's account and accepted permissions, read with the App's own
    /// assertion. https://docs.github.com/en/rest/apps/apps#get-an-installation-for-the-authenticated-app
    pub async fn installation(
        &self,
        credentials: &AppCredentials,
    ) -> Result<Installation, SourceError> {
        #[derive(Deserialize)]
        struct Account {
            id: NonZeroU64,
            login: String,
            #[serde(rename = "type")]
            kind: String,
        }
        #[derive(Deserialize)]
        struct Described {
            account: Account,
            #[serde(default)]
            permissions: BTreeMap<String, String>,
        }
        let installation = credentials.installation_id().to_string();
        let request = self
            .client
            .get(self.url(&["app", "installations", &installation]))
            .bearer_auth(credentials.assertion()?);
        let described: Described = decode(self.send(request, true).await?).await?;
        if described.account.login.is_empty() {
            return Err(SourceError::InvalidResponse);
        }
        Ok(Installation {
            account_id: described.account.id,
            account_login: described.account.login,
            organization: described.account.kind == "Organization",
            permissions: described.permissions,
        })
    }

    /// A token limited to `permissions`, all read, and to `repository_ids` when given.
    /// https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app
    pub async fn settings_token(
        &self,
        credentials: &AppCredentials,
        repository_ids: Option<&[NonZeroU64]>,
        permissions: &[&str],
    ) -> Result<String, SourceError> {
        #[derive(Serialize)]
        struct Restrictions {
            #[serde(skip_serializing_if = "Option::is_none")]
            repository_ids: Option<Vec<u64>>,
            permissions: BTreeMap<String, &'static str>,
        }
        if permissions.is_empty() || repository_ids.is_some_and(<[NonZeroU64]>::is_empty) {
            return Err(SourceError::Configuration);
        }
        let restrictions = Restrictions {
            repository_ids: repository_ids.map(|ids| ids.iter().map(|id| id.get()).collect()),
            permissions: permissions
                .iter()
                .map(|permission| ((*permission).to_owned(), "read"))
                .collect(),
        };
        let installation = credentials.installation_id().to_string();
        let request = self
            .client
            .post(self.url(&["app", "installations", &installation, "access_tokens"]))
            .bearer_auth(credentials.assertion()?)
            .json(&restrictions);
        let token: InstallationToken = decode(self.send(request, false).await?).await?;
        if token.token.is_empty() {
            return Err(SourceError::InvalidResponse);
        }
        Ok(token.token)
    }

    /// One GET of a settings path. 404 and bodiless successes are answers, not errors.
    pub async fn read_setting(
        &self,
        token: &str,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<Answer, SourceError> {
        let request = self
            .client
            .get(self.url(segments))
            .bearer_auth(token)
            .query(query)
            .header(header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", super::API_VERSION);
        let response = request.send().await.map_err(|_| SourceError::Unavailable)?;
        let rate_limited = response.headers().contains_key(header::RETRY_AFTER)
            || response
                .headers()
                .get("x-ratelimit-remaining")
                .is_some_and(|value| value == "0");
        match response.status() {
            StatusCode::OK => Ok(Answer::Body(decode(response).await?)),
            StatusCode::NOT_FOUND => Ok(Answer::NotFound),
            status if status.is_success() => Ok(Answer::Empty(status)),
            StatusCode::UNAUTHORIZED => Err(SourceError::Authentication),
            StatusCode::TOO_MANY_REQUESTS => {
                self.note_rate_limit(response.headers());
                Err(SourceError::RateLimited)
            }
            StatusCode::FORBIDDEN if rate_limited => {
                self.note_rate_limit(response.headers());
                Err(SourceError::RateLimited)
            }
            StatusCode::FORBIDDEN => Err(SourceError::ScopeDenied),
            _ => Err(SourceError::Unavailable),
        }
    }

    /// Every page of a settings listing, such as the rules for a branch.
    pub async fn read_setting_pages(
        &self,
        token: &str,
        segments: &[&str],
    ) -> (Vec<Value>, Option<SourceError>) {
        let (collected, failure) = self.pages::<Value>(token, segments).await;
        (collected.records, failure)
    }

    /// Every page of a settings listing narrowed by `query`, such as an organization's members
    /// filtered by their two-factor authentication.
    pub async fn read_setting_pages_where(
        &self,
        token: &str,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> (Vec<Value>, Option<SourceError>) {
        let (collected, failure) = self.pages_where::<Value>(token, segments, query).await;
        (collected.records, failure)
    }

    /// Every page of an alert listing narrowed by `query`. Each next page is the original endpoint
    /// with the `after` cursor, or with `paging` allowing it the page number, that the `rel="next"`
    /// link names. A next link this cannot follow, one that names a cursor already read or a page
    /// out of order, or a page larger than asked for ends the read as incomplete. A 403 that is
    /// not a rate limit and a 404 are returned as they are, for the caller to read against what
    /// GitHub documents for the listing.
    /// https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api
    pub async fn read_alert_pages(
        &self,
        token: &str,
        segments: &[&str],
        query: &[(&str, &str)],
        paging: Paging,
    ) -> Result<Vec<Value>, Unlisted> {
        let invalid = Unlisted::Failed(SourceError::InvalidResponse);
        let endpoint = self.url(segments);
        let mut records = Vec::new();
        let mut next: Option<Next> = None;
        let mut read = BTreeSet::new();
        loop {
            let mut request = self
                .client
                .get(endpoint.clone())
                .bearer_auth(token)
                .query(query)
                .query(&[("per_page", PAGE_SIZE)]);
            match &next {
                Some(Next::Cursor(cursor)) => {
                    request = request.query(&[("after", cursor.as_str())])
                }
                Some(Next::Page(page)) => request = request.query(&[("page", page)]),
                None => {}
            }
            let response = self
                .respond(request, true)
                .await
                .map_err(|refused| match refused {
                    (Some(StatusCode::FORBIDDEN), SourceError::ScopeDenied) => Unlisted::Forbidden,
                    (Some(StatusCode::NOT_FOUND), SourceError::ScopeDenied) => Unlisted::NotFound,
                    (Some(StatusCode::GONE), _) => Unlisted::Gone,
                    (_, error) => Unlisted::Failed(error),
                })?;
            let linked = next_link(response.headers(), &endpoint, paging);
            let batch: Vec<Value> = decode(response).await.map_err(Unlisted::Failed)?;
            if batch.len() > PAGE_SIZE {
                return Err(invalid);
            }
            records.extend(batch);
            next = match (linked.map_err(Unlisted::Failed)?, next.take()) {
                (None, _) => return Ok(records),
                (Some(Next::Cursor(cursor)), None | Some(Next::Cursor(_)))
                    if read.insert(cursor.clone()) =>
                {
                    Some(Next::Cursor(cursor))
                }
                (Some(Next::Page(page)), None) if page == 2 => Some(Next::Page(page)),
                (Some(Next::Page(page)), Some(Next::Page(current))) if page == current + 1 => {
                    Some(Next::Page(page))
                }
                _ => return Err(invalid),
            };
        }
    }

    /// Whether the organization requires two-factor authentication, as GraphQL reports it.
    /// https://docs.github.com/en/graphql/reference/objects#organization
    pub async fn organization_requires_two_factor(
        &self,
        token: &str,
        login: &str,
    ) -> Result<Option<bool>, SourceError> {
        const QUERY: &str = "query($login: String!) { organization(login: $login) { requiresTwoFactorAuthentication } }";
        let request = self
            .client
            .post(self.url(&[GRAPHQL_PATH]))
            .bearer_auth(token)
            .json(&json!({ "query": QUERY, "variables": { "login": login } }));
        let body: Value = decode(self.send(request, true).await?).await?;
        Ok(body
            .pointer("/data/organization/requiresTwoFactorAuthentication")
            .and_then(Value::as_bool))
    }
}

/// How GitHub names the next page of a listing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Paging {
    /// By the `after` cursor only, as GitHub documents for Dependabot alerts.
    Cursor,
    /// By the `after` cursor or the page number, as GitHub documents for code scanning and secret
    /// scanning alerts.
    CursorOrPage,
}

/// Why an alert listing was not read in full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unlisted {
    /// GitHub answered 403, and not because of a rate limit.
    Forbidden,
    /// GitHub answered 404.
    NotFound,
    /// GitHub answered 410 (for example, Issues is disabled for the repository).
    Gone,
    /// Any other failure.
    Failed(SourceError),
}

/// The next page a `rel="next"` link names.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Next {
    Cursor(String),
    Page(usize),
}

/// The next page of the `rel="next"` link, or `None` when GitHub names no next page. The link
/// must stay on the API's origin and carry exactly one non-empty `after` cursor or, where
/// `paging` allows it, exactly one page number, never both.
fn next_link(
    headers: &header::HeaderMap,
    endpoint: &Url,
    paging: Paging,
) -> Result<Option<Next>, SourceError> {
    let invalid = SourceError::InvalidResponse;
    let mut next = None;
    for value in headers.get_all(header::LINK) {
        for link in value.to_str().map_err(|_| invalid)?.split(',') {
            let (target, relation) = link.trim().split_once('>').ok_or(invalid)?;
            let target = target.strip_prefix('<').ok_or(invalid)?;
            let relation = relation.trim().strip_prefix(';').ok_or(invalid)?.trim();
            match relation {
                "rel=\"prev\"" | "rel=\"first\"" | "rel=\"last\"" => continue,
                "rel=\"next\"" if next.is_none() => {}
                _ => return Err(invalid),
            }
            let target = Url::parse(target).map_err(|_| invalid)?;
            if target.origin() != endpoint.origin()
                || !target.username().is_empty()
                || target.password().is_some()
                || target.fragment().is_some()
            {
                return Err(invalid);
            }
            let named = |name: &str| -> Vec<String> {
                target
                    .query_pairs()
                    .filter(|(key, _)| key == name)
                    .map(|(_, value)| value.into_owned())
                    .collect()
            };
            next = Some(match (&named("after")[..], &named("page")[..], paging) {
                ([cursor], [], _) if !cursor.is_empty() => Next::Cursor(cursor.clone()),
                ([], [page], Paging::CursorOrPage) => {
                    Next::Page(page.parse().map_err(|_| invalid)?)
                }
                _ => return Err(invalid),
            });
        }
    }
    Ok(next)
}

/// What GitHub returns once for an App created from a manifest. The private key is shown to
/// the operator once and never stored.
#[derive(Deserialize)]
pub struct CreatedApp {
    pub id: NonZeroU64,
    pub slug: String,
    pub name: String,
    pub html_url: String,
    pub owner: Option<CreatedAppOwner>,
    pub pem: String,
}

#[derive(Deserialize)]
pub struct CreatedAppOwner {
    pub login: String,
}

impl GitHubTransport {
    /// Exchanges the temporary code GitHub returns after an App is registered from a
    /// manifest. The code is valid for one hour and one exchange; the call needs no token.
    /// https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest
    pub async fn convert_manifest(&self, code: &str) -> Result<CreatedApp, SourceError> {
        let request = self
            .client
            .post(self.url(&["app-manifests", code, "conversions"]));
        let created: CreatedApp = decode(self.send(request, false).await?).await?;
        if created.pem.is_empty() || created.slug.is_empty() {
            return Err(SourceError::InvalidResponse);
        }
        Ok(created)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::{
        Json, Router,
        extract::{Query, State},
        http::HeaderMap,
        response::{IntoResponse, Response},
        routing::get,
    };
    use tokio::net::TcpListener;

    use super::*;

    const ENDPOINT: &str =
        "https://api.github.com/repos/northwind/payments-api/secret-scanning/alerts";
    /// How long a test waits for a listing of a few local pages. A listing that loops fails the
    /// test at this bound instead of hanging it, as the API crate's GitHub tests guard their reads.
    const GUARD: std::time::Duration = std::time::Duration::from_secs(5);

    fn linked(link: &str, paging: Paging) -> Result<Option<Next>, SourceError> {
        let mut headers = header::HeaderMap::new();
        headers.insert(header::LINK, header::HeaderValue::from_str(link).unwrap());
        next_link(&headers, &Url::parse(ENDPOINT).unwrap(), paging)
    }

    #[test]
    fn a_next_link_names_one_cursor_or_page_on_the_api_origin() {
        let headers = header::HeaderMap::new();
        assert_eq!(
            next_link(&headers, &Url::parse(ENDPOINT).unwrap(), Paging::Cursor),
            Ok(None)
        );
        assert_eq!(
            linked(
                "<https://api.github.com/repositories/101/secret-scanning/alerts?per_page=100&after=Y3>; rel=\"next\"",
                Paging::Cursor
            ),
            Ok(Some(Next::Cursor("Y3".to_owned())))
        );
        assert_eq!(
            linked(
                "<https://api.github.com/repositories/101/secret-scanning/alerts?per_page=100&page=2>; rel=\"next\", <https://api.github.com/repositories/101/secret-scanning/alerts?per_page=100&page=4>; rel=\"last\"",
                Paging::CursorOrPage
            ),
            Ok(Some(Next::Page(2)))
        );
        // Only the links to other pages: no next page.
        assert_eq!(
            linked(
                "<https://api.github.com/?page=1>; rel=\"prev\", <https://api.github.com/?page=1>; rel=\"first\", <https://api.github.com/?page=3>; rel=\"last\"",
                Paging::CursorOrPage
            ),
            Ok(None)
        );
        for (link, paging) in [
            // Another origin, userinfo or a fragment.
            (
                "<https://elsewhere.example/?after=Y3>; rel=\"next\"",
                Paging::Cursor,
            ),
            (
                "<http://api.github.com/?after=Y3>; rel=\"next\"",
                Paging::Cursor,
            ),
            (
                "<https://reader@api.github.com/?after=Y3>; rel=\"next\"",
                Paging::Cursor,
            ),
            (
                "<https://reader:secret@api.github.com/?after=Y3>; rel=\"next\"",
                Paging::Cursor,
            ),
            (
                "<https://api.github.com/?after=Y3#more>; rel=\"next\"",
                Paging::Cursor,
            ),
            // An empty, a repeated or no cursor; a page number where only cursors are documented.
            (
                "<https://api.github.com/?after=>; rel=\"next\"",
                Paging::Cursor,
            ),
            (
                "<https://api.github.com/?after=Y3&after=Y4>; rel=\"next\"",
                Paging::Cursor,
            ),
            (
                "<https://api.github.com/?per_page=100>; rel=\"next\"",
                Paging::CursorOrPage,
            ),
            (
                "<https://api.github.com/?page=2>; rel=\"next\"",
                Paging::Cursor,
            ),
            // Both forms, two page numbers or one that is not a number.
            (
                "<https://api.github.com/?after=Y3&page=2>; rel=\"next\"",
                Paging::CursorOrPage,
            ),
            (
                "<https://api.github.com/?page=2&page=3>; rel=\"next\"",
                Paging::CursorOrPage,
            ),
            (
                "<https://api.github.com/?page=two>; rel=\"next\"",
                Paging::CursorOrPage,
            ),
            // Two next links, or a relation GitHub does not send.
            (
                "<https://api.github.com/?after=Y3>; rel=\"next\", <https://api.github.com/?after=Y4>; rel=\"next\"",
                Paging::Cursor,
            ),
            (
                "<https://api.github.com/?after=Y3>; rel=\"other\"",
                Paging::Cursor,
            ),
            ("not a link", Paging::Cursor),
        ] {
            assert_eq!(
                linked(link, paging),
                Err(SourceError::InvalidResponse),
                "{link}"
            );
        }
    }

    /// The links each page of the listing names, by the `after` cursor or page it was asked for.
    #[derive(Clone, Default)]
    struct Pages {
        next: Arc<Mutex<BTreeMap<String, String>>>,
        records: usize,
        status: Option<StatusCode>,
        asked: Arc<Mutex<Vec<String>>>,
    }

    async fn listing(
        State(pages): State<Pages>,
        Query(query): Query<BTreeMap<String, String>>,
        headers: HeaderMap,
    ) -> Response {
        let asked = query
            .get("after")
            .map(|cursor| format!("after={cursor}"))
            .or_else(|| query.get("page").map(|page| format!("page={page}")))
            .unwrap_or_default();
        pages.asked.lock().unwrap().push(asked.clone());
        if let Some(status) = pages.status {
            return status.into_response();
        }
        let host = headers[header::HOST].to_str().unwrap().to_owned();
        let records: Vec<Value> = (0..pages.records)
            .map(|number| json!({ "number": number }))
            .collect();
        let mut response = Json(records).into_response();
        if let Some(next) = pages.next.lock().unwrap().get(&asked) {
            let link = format!("<http://{host}/alerts?per_page=100&{next}>; rel=\"next\"");
            response
                .headers_mut()
                .insert(header::LINK, link.parse().unwrap());
        }
        response
    }

    async fn listed(pages: &Pages, paging: Paging) -> Result<Vec<Value>, Unlisted> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let routes = Router::new()
            .route("/alerts", get(listing))
            .with_state(pages.clone());
        let server = tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
        let read = tokio::time::timeout(
            GUARD,
            GitHubTransport::with_api(api).unwrap().read_alert_pages(
                "token",
                &["alerts"],
                &[("state", "open")],
                paging,
            ),
        )
        .await;
        server.abort();
        read.expect("the listing ends instead of following its links forever")
    }

    fn chain(links: &[(&str, &str)]) -> Pages {
        Pages {
            next: Arc::new(Mutex::new(
                links
                    .iter()
                    .map(|(asked, next)| ((*asked).to_owned(), (*next).to_owned()))
                    .collect(),
            )),
            records: 1,
            ..Pages::default()
        }
    }

    #[tokio::test]
    async fn an_alert_listing_follows_either_link_form_to_the_end_and_never_loops() {
        // By cursor, and by page number where GitHub documents both.
        let cursors = chain(&[("", "after=c2"), ("after=c2", "after=c3")]);
        assert_eq!(listed(&cursors, Paging::Cursor).await.unwrap().len(), 3);
        assert_eq!(*cursors.asked.lock().unwrap(), ["", "after=c2", "after=c3"]);
        let numbered = chain(&[("", "page=2"), ("page=2", "page=3")]);
        assert_eq!(
            listed(&numbered, Paging::CursorOrPage).await.unwrap().len(),
            3
        );
        assert_eq!(
            listed(&numbered, Paging::Cursor).await,
            Err(Unlisted::Failed(SourceError::InvalidResponse))
        );
        // A cursor already read, a page out of order or a change of form ends the read incomplete.
        for (links, paging) in [
            (
                vec![("", "after=c2"), ("after=c2", "after=c2")],
                Paging::Cursor,
            ),
            (vec![("", "page=3")], Paging::CursorOrPage),
            (
                vec![("", "page=2"), ("page=2", "page=2")],
                Paging::CursorOrPage,
            ),
            (
                vec![("", "page=2"), ("page=2", "after=c3")],
                Paging::CursorOrPage,
            ),
            (
                vec![("", "after=c2"), ("after=c2", "page=3")],
                Paging::CursorOrPage,
            ),
        ] {
            assert_eq!(
                listed(&chain(&links), paging).await,
                Err(Unlisted::Failed(SourceError::InvalidResponse)),
                "{links:?}"
            );
        }
        // A page larger than asked for.
        let oversized = Pages {
            records: PAGE_SIZE + 1,
            ..Pages::default()
        };
        assert_eq!(
            listed(&oversized, Paging::Cursor).await,
            Err(Unlisted::Failed(SourceError::InvalidResponse))
        );
    }

    #[tokio::test]
    async fn an_alert_listing_returns_a_refusal_as_github_answered_it() {
        for (status, unlisted) in [
            (StatusCode::FORBIDDEN, Unlisted::Forbidden),
            (StatusCode::NOT_FOUND, Unlisted::NotFound),
            (StatusCode::GONE, Unlisted::Gone),
            (
                StatusCode::TOO_MANY_REQUESTS,
                Unlisted::Failed(SourceError::RateLimited),
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Unlisted::Failed(SourceError::Unavailable),
            ),
        ] {
            let refused = Pages {
                status: Some(status),
                ..Pages::default()
            };
            assert_eq!(
                listed(&refused, Paging::CursorOrPage).await,
                Err(unlisted),
                "{status}"
            );
        }
    }
}
