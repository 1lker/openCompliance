//! Read-only reads of repository and organization settings for the GitHub settings tests.
//!
//! Every read returns what GitHub answered, including the documented "not set" statuses
//! (404 for an unprotected branch, 204 or 404 for Dependabot alerts), so the tests decide
//! what an answer means and an unreadable source is never taken as "not set".

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

use reqwest::{Response, StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::github_refusal::{
    ForbiddenReason, SettingAnswer, SettingsPageError, classify_forbidden_body,
};

use super::{
    AppCredentials, GRAPHQL_PATH, GitHubTransport, InstallationToken, MAX_BODY, PAGE_SIZE,
    SourceError, decode, next_page,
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

    /// One GET of a settings path, classifying documented 403 bodies (plan limits or disabled
    /// features) separately from real permission refusals (`SourceError::ScopeDenied`).
    /// 404 and bodiless successes are answers, not errors.
    pub async fn read_setting(
        &self,
        token: &str,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<SettingAnswer, SourceError> {
        let request = self
            .client
            .get(self.url(segments))
            .bearer_auth(token)
            .query(query);
        let response = self.send_request(request, true).await?;
        let rate_limited = Self::is_rate_limited(response.headers());
        match response.status() {
            StatusCode::OK => Ok(SettingAnswer::Body(decode(response).await?)),
            StatusCode::NOT_FOUND => Ok(SettingAnswer::NotFound),
            status if status.is_success() => Ok(SettingAnswer::Empty(status)),
            StatusCode::UNAUTHORIZED => Err(SourceError::Authentication),
            StatusCode::TOO_MANY_REQUESTS => {
                self.note_rate_limit(response.headers());
                Err(SourceError::RateLimited)
            }
            StatusCode::FORBIDDEN if rate_limited => {
                self.note_rate_limit(response.headers());
                Err(SourceError::RateLimited)
            }
            StatusCode::FORBIDDEN => match classify_forbidden(response).await? {
                Some(reason) => Ok(SettingAnswer::Forbidden(reason)),
                None => Err(SourceError::ScopeDenied),
            },
            _ => Err(SourceError::Unavailable),
        }
    }

    /// Every page of a settings listing (such as rules for a branch), classifying documented 403
    /// bodies separately from real permission refusals.
    pub async fn read_setting_pages(
        &self,
        token: &str,
        segments: &[&str],
    ) -> Result<Vec<Value>, SettingsPageError> {
        self.read_setting_pages_where(token, segments, &[]).await
    }

    /// Every page of a settings listing narrowed by `query` (such as an organization's members
    /// filtered by their two-factor authentication), classifying documented 403 bodies separately
    /// from real permission refusals.
    pub async fn read_setting_pages_where(
        &self,
        token: &str,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<Vec<Value>, SettingsPageError> {
        let endpoint = self.url(segments);
        let mut records = Vec::new();
        let mut last_page = None;
        let mut page = 0;
        loop {
            page += 1;
            let request = self
                .client
                .get(endpoint.clone())
                .bearer_auth(token)
                .query(query)
                .query(&[("per_page", PAGE_SIZE), ("page", page)]);
            let response = self
                .send_request(request, true)
                .await
                .map_err(SettingsPageError::Source)?;
            let rate_limited = Self::is_rate_limited(response.headers());
            let status = response.status();
            if status == StatusCode::TOO_MANY_REQUESTS
                || (status == StatusCode::FORBIDDEN && rate_limited)
            {
                self.note_rate_limit(response.headers());
                return Err(SettingsPageError::Source(SourceError::RateLimited));
            }
            match status {
                StatusCode::OK => {}
                status if status.is_success() => {
                    return Err(SettingsPageError::Source(SourceError::InvalidResponse));
                }
                StatusCode::UNAUTHORIZED => {
                    return Err(SettingsPageError::Source(SourceError::Authentication));
                }
                StatusCode::FORBIDDEN => {
                    return match classify_forbidden(response)
                        .await
                        .map_err(SettingsPageError::Source)?
                    {
                        Some(reason) => Err(SettingsPageError::Forbidden(reason)),
                        None => Err(SettingsPageError::Source(SourceError::ScopeDenied)),
                    };
                }
                StatusCode::NOT_FOUND => {
                    return Err(SettingsPageError::Source(SourceError::ScopeDenied));
                }
                _ => return Err(SettingsPageError::Source(SourceError::Unavailable)),
            }
            let next = next_page(response.headers(), &endpoint, page, &mut last_page);
            let batch: Vec<Value> = decode(response).await.map_err(SettingsPageError::Source)?;
            let oversized_page = batch.len() > PAGE_SIZE;
            records.extend(batch);
            if oversized_page || next.is_err() {
                return Err(SettingsPageError::Source(SourceError::InvalidResponse));
            }
            if next == Ok(false) {
                return Ok(records);
            }
        }
    }

    /// Every page of a paginated listing narrowed by `query`, following each `rel="next"` URL from
    /// GitHub's `Link` header as sent rather than rebuilding it from its parameters. A `rel="next"`
    /// link to another origin or another listing path, a link already followed, a non-cursor link
    /// when `Paging::Cursor` is requested, or a page larger than asked for ends the read as
    /// incomplete. A non-rate-limited 403 is classified by its documented JSON error body (failing
    /// closed as `Unlisted::Failed(SourceError::ScopeDenied)` for real permission refusals or
    /// unrecognised bodies), while 404 and 410 are returned as they are for the caller to read
    /// against what GitHub documents for the listing.
    /// https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api
    pub async fn read_alert_pages(
        &self,
        token: &str,
        segments: &[&str],
        query: &[(&str, &str)],
        paging: Paging,
    ) -> Result<Vec<Value>, Unlisted> {
        let invalid = Unlisted::Failed(SourceError::InvalidResponse);
        let mut url = self.url(segments);
        {
            let page_size = PAGE_SIZE.to_string();
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
            pairs.append_pair("per_page", &page_size);
        }
        let mut records = Vec::new();
        let mut seen = BTreeSet::from([url.to_string()]);
        loop {
            let request = self.client.get(url.clone()).bearer_auth(token);
            let response = self
                .send_request(request, true)
                .await
                .map_err(Unlisted::Failed)?;
            let rate_limited = Self::is_rate_limited(response.headers());
            let status = response.status();
            if status == StatusCode::TOO_MANY_REQUESTS
                || (status == StatusCode::FORBIDDEN && rate_limited)
            {
                self.note_rate_limit(response.headers());
                return Err(Unlisted::Failed(SourceError::RateLimited));
            }
            match status {
                StatusCode::OK => {}
                status if status.is_success() => return Err(invalid),
                StatusCode::UNAUTHORIZED => {
                    return Err(Unlisted::Failed(SourceError::Authentication));
                }
                StatusCode::FORBIDDEN => {
                    return match classify_forbidden(response)
                        .await
                        .map_err(Unlisted::Failed)?
                    {
                        Some(reason) => Err(Unlisted::Forbidden(reason)),
                        None => Err(Unlisted::Failed(SourceError::ScopeDenied)),
                    };
                }
                StatusCode::NOT_FOUND => return Err(Unlisted::NotFound),
                StatusCode::GONE => return Err(Unlisted::Gone),
                _ => return Err(Unlisted::Failed(SourceError::Unavailable)),
            }
            let linked = next_link(response.headers(), &url, paging);
            let batch: Vec<Value> = decode(response).await.map_err(Unlisted::Failed)?;
            if batch.len() > PAGE_SIZE {
                return Err(invalid);
            }
            records.extend(batch);
            let Some(next) = linked.map_err(Unlisted::Failed)? else {
                return Ok(records);
            };
            if !seen.insert(next.to_string()) {
                return Err(invalid);
            }
            url = next;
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
    /// By the `after` cursor only, as GitHub documents for Dependabot alerts and code security
    /// configuration listings.
    Cursor,
    /// Following GitHub's `rel="next"` URL as sent (cursor, page number, or both on page 1), as
    /// GitHub documents for code scanning alerts, secret scanning alerts, and repository issues.
    CursorOrPage,
}

/// Why an alert listing was not read in full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unlisted {
    /// GitHub answered 403 with a documented JSON body showing a plan limit or disabled feature.
    Forbidden(ForbiddenReason),
    /// GitHub answered 404.
    NotFound,
    /// GitHub answered 410 (for example, Issues is disabled for the repository).
    Gone,
    /// Any other failure, including a real permission refusal or unrecognised 403 body
    /// (`SourceError::ScopeDenied`).
    Failed(SourceError),
}

async fn classify_forbidden(response: Response) -> Result<Option<ForbiddenReason>, SourceError> {
    use open_compliance_core::connector_response_limit::{BodyReadError, read_response_body};

    let bytes = read_response_body(response, None, Some(MAX_BODY))
        .await
        .map_err(|err| match err {
            BodyReadError::TooLarge => SourceError::ResponseTooLarge,
            BodyReadError::TimedOut | BodyReadError::Transport => SourceError::Unavailable,
        })?;
    Ok(classify_forbidden_body(&bytes))
}

/// The link-values of one `Link` header (RFC 8288): split at commas outside `<...>` targets and
/// outside quoted parameters.
fn link_values(header: &str) -> Vec<&str> {
    let mut values = Vec::new();
    let (mut start, mut in_target, mut in_quote) = (0, false, false);
    for (index, character) in header.char_indices() {
        match character {
            '<' if !in_quote => in_target = true,
            '>' if !in_quote => in_target = false,
            '"' if !in_target => in_quote = !in_quote,
            ',' if !in_target && !in_quote => {
                values.push(&header[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    values.push(&header[start..]);
    values
}

fn is_numeric_id(segment: &str) -> bool {
    !segment.starts_with('0')
        && segment.bytes().all(|byte| byte.is_ascii_digit())
        && segment.parse::<NonZeroU64>().is_ok()
}

/// Whether `target` stays on the same listing path as `current`. GitHub's `Link` headers may
/// canonicalize a named `/repos/{owner}/{name}/...` or `/orgs/{org}/...` endpoint to its numeric
/// `/repositories/{id}/...` or `/organizations/{id}/...` path on the first hop, as shown in
/// https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api#using-link-headers
fn same_listing_path(current: &Url, target: &Url) -> bool {
    if target.path() == current.path() {
        return true;
    }
    let (Some(current_segments), Some(target_segments)) =
        (current.path_segments(), target.path_segments())
    else {
        return false;
    };
    let current_segments: Vec<&str> = current_segments.collect();
    let target_segments: Vec<&str> = target_segments.collect();
    let shared = current_segments
        .iter()
        .zip(&target_segments)
        .take_while(|(left, right)| left == right)
        .count();
    if current_segments[..shared]
        .iter()
        .any(|&segment| matches!(segment, "repos" | "repositories" | "orgs" | "organizations"))
    {
        return false;
    }
    match (&current_segments[shared..], &target_segments[shared..]) {
        (["repos", owner, repo, rest @ ..], ["repositories", id, target_rest @ ..]) => {
            !owner.is_empty()
                && !repo.is_empty()
                && is_numeric_id(id)
                && !rest.is_empty()
                && rest == target_rest
        }
        (["orgs", org, rest @ ..], ["organizations", id, target_rest @ ..]) => {
            !org.is_empty() && is_numeric_id(id) && !rest.is_empty() && rest == target_rest
        }
        _ => false,
    }
}

/// The `rel="next"` URL from GitHub's `Link` header, or `None` when GitHub names no next page.
/// Follows GitHub's REST pagination guide by taking the `rel="next"` URL as sent rather than
/// rebuilding it from its query parameters, refusing links to another origin or another listing
/// path (and non-cursor links when `Paging::Cursor` is required).
/// https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api#using-link-headers
fn next_link(
    headers: &header::HeaderMap,
    current: &Url,
    paging: Paging,
) -> Result<Option<Url>, SourceError> {
    let invalid = SourceError::InvalidResponse;
    let mut next = None;
    for value in headers.get_all(header::LINK) {
        for link in link_values(value.to_str().map_err(|_| invalid)?) {
            let (target, relation) = link.trim().split_once('>').ok_or(invalid)?;
            let target = target.strip_prefix('<').ok_or(invalid)?;
            let relation = relation.trim().strip_prefix(';').ok_or(invalid)?.trim();
            match relation {
                "rel=\"prev\"" | "rel=\"first\"" | "rel=\"last\"" => continue,
                "rel=\"next\"" if next.is_none() => {}
                _ => return Err(invalid),
            }
            let target = Url::parse(target).map_err(|_| invalid)?;
            if target.origin() != current.origin()
                || !target.username().is_empty()
                || target.password().is_some()
                || target.fragment().is_some()
                || !same_listing_path(current, &target)
            {
                return Err(invalid);
            }
            if paging == Paging::Cursor {
                let mut after = target.query_pairs().filter(|(key, _)| key == "after");
                let has_one_cursor = matches!(
                    (after.next(), after.next()),
                    (Some((_, cursor)), None) if !cursor.is_empty()
                );
                let has_page = target.query_pairs().any(|(key, _)| key == "page");
                if !has_one_cursor || has_page {
                    return Err(invalid);
                }
            }
            next = Some(target);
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

/// Validates that a GitHub App's `html_url` uses the strict `https://github.com` origin and
/// points to a GitHub App page (`/apps/<slug>`), returning the canonical URL without a trailing
/// slash.
pub fn valid_github_app_html_url(raw: &str) -> Option<String> {
    if raw.contains("..") {
        return None;
    }
    let parsed = Url::parse(raw).ok()?;
    if parsed.scheme() != "https"
        || parsed.host_str() != Some("github.com")
        || parsed.port().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    let path = parsed.path().strip_suffix('/').unwrap_or(parsed.path());
    let slug = path.strip_prefix("/apps/")?;
    if slug.is_empty()
        || slug.contains('/')
        || !slug
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return None;
    }
    Some(format!("https://github.com/apps/{slug}"))
}

impl GitHubTransport {
    /// Exchanges the temporary code GitHub returns after an App is registered from a
    /// manifest. The code is valid for one hour and one exchange; the call needs no token.
    /// https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest
    pub async fn convert_manifest(&self, code: &str) -> Result<CreatedApp, SourceError> {
        let request = self
            .client
            .post(self.url(&["app-manifests", code, "conversions"]));
        let mut created: CreatedApp = decode(self.send(request, false).await?).await?;
        let Some(html_url) = valid_github_app_html_url(&created.html_url) else {
            return Err(SourceError::InvalidResponse);
        };
        if created.pem.is_empty() || created.slug.is_empty() {
            return Err(SourceError::InvalidResponse);
        }
        created.html_url = html_url;
        Ok(created)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::{
        Json, Router,
        extract::State,
        http::{HeaderMap, Uri},
        response::{IntoResponse, Response},
        routing::get,
    };
    use tokio::net::TcpListener;

    use super::*;

    const ENDPOINT: &str =
        "https://api.github.com/repos/northwind/payments-api/secret-scanning/alerts";
    const ISSUES_ENDPOINT: &str = "https://api.github.com/repos/northwind/payments-api/issues";
    const CONFIGS_ENDPOINT: &str =
        "https://api.github.com/orgs/northwind/code-security/configurations";
    const CONFIG_REPOS_ENDPOINT: &str =
        "https://api.github.com/orgs/northwind/code-security/configurations/1/repositories";
    /// How long a test waits for a listing of a few local pages. A listing that loops fails the
    /// test at this bound instead of hanging it, as the API crate's GitHub tests guard their reads.
    const GUARD: std::time::Duration = std::time::Duration::from_secs(5);

    fn linked_from(endpoint: &str, link: &str, paging: Paging) -> Result<Option<Url>, SourceError> {
        let mut headers = header::HeaderMap::new();
        headers.insert(header::LINK, header::HeaderValue::from_str(link).unwrap());
        next_link(&headers, &Url::parse(endpoint).unwrap(), paging)
    }

    fn linked(link: &str, paging: Paging) -> Result<Option<Url>, SourceError> {
        linked_from(ENDPOINT, link, paging)
    }

    #[test]
    fn a_next_link_follows_github_urls_and_refuses_other_origins_and_paths() {
        let headers = header::HeaderMap::new();
        assert_eq!(
            next_link(&headers, &Url::parse(ENDPOINT).unwrap(), Paging::Cursor),
            Ok(None)
        );
        // Cursor link on GitHub's canonical numeric repository path.
        let cursor_url =
            "https://api.github.com/repositories/101/secret-scanning/alerts?per_page=100&after=Y3";
        assert_eq!(
            linked(&format!("<{cursor_url}>; rel=\"next\""), Paging::Cursor),
            Ok(Some(Url::parse(cursor_url).unwrap()))
        );
        // Cursor links on GitHub's canonical numeric organization path.
        let org_configs_url = "https://api.github.com/organizations/9001/code-security/configurations?per_page=100&after=c2";
        assert_eq!(
            linked_from(
                CONFIGS_ENDPOINT,
                &format!("<{org_configs_url}>; rel=\"next\""),
                Paging::Cursor,
            ),
            Ok(Some(Url::parse(org_configs_url).unwrap()))
        );
        let org_repos_url = "https://api.github.com/organizations/9001/code-security/configurations/1/repositories?status=all&per_page=100&after=c2";
        assert_eq!(
            linked_from(
                CONFIG_REPOS_ENDPOINT,
                &format!("<{org_repos_url}>; rel=\"next\""),
                Paging::Cursor,
            ),
            Ok(Some(Url::parse(org_repos_url).unwrap()))
        );
        // Page-number link with rel="last".
        let page_url =
            "https://api.github.com/repositories/101/secret-scanning/alerts?per_page=100&page=2";
        assert_eq!(
            linked(
                &format!(
                    "<{page_url}>; rel=\"next\", <https://api.github.com/repositories/101/secret-scanning/alerts?per_page=100&page=4>; rel=\"last\""
                ),
                Paging::CursorOrPage,
            ),
            Ok(Some(Url::parse(page_url).unwrap()))
        );
        // Page-1 issues link carrying both `after` and `page` (as live api.github.com returns),
        // including a comma inside the target URL's query parameters.
        let dual_issues_url = "https://api.github.com/repositories/724712/issues?state=open&labels=C-bug,p1&per_page=100&after=Y3Vyc29yOnYy%3D&page=2";
        assert_eq!(
            linked_from(
                ISSUES_ENDPOINT,
                &format!("<{dual_issues_url}>; rel=\"next\""),
                Paging::CursorOrPage,
            ),
            Ok(Some(Url::parse(dual_issues_url).unwrap()))
        );
        // Only the links to other pages: no next page.
        assert_eq!(
            linked(
                "<https://api.github.com/?page=1>; rel=\"prev\", <https://api.github.com/?page=1>; rel=\"first\", <https://api.github.com/?page=3>; rel=\"last\"",
                Paging::CursorOrPage,
            ),
            Ok(None)
        );
        for (endpoint, link, paging) in [
            // Another origin, scheme, userinfo or fragment.
            (
                ENDPOINT,
                "<https://elsewhere.example/repositories/101/secret-scanning/alerts?after=Y3>; rel=\"next\"",
                Paging::Cursor,
            ),
            (
                ENDPOINT,
                "<http://api.github.com/repositories/101/secret-scanning/alerts?after=Y3>; rel=\"next\"",
                Paging::Cursor,
            ),
            (
                ENDPOINT,
                "<https://reader@api.github.com/repositories/101/secret-scanning/alerts?after=Y3>; rel=\"next\"",
                Paging::Cursor,
            ),
            (
                ENDPOINT,
                "<https://reader:secret@api.github.com/repositories/101/secret-scanning/alerts?after=Y3>; rel=\"next\"",
                Paging::Cursor,
            ),
            (
                ENDPOINT,
                "<https://api.github.com/repositories/101/secret-scanning/alerts?after=Y3#more>; rel=\"next\"",
                Paging::Cursor,
            ),
            // Another path (root, different endpoint, different repo, invalid or switched ID).
            (
                ENDPOINT,
                "<https://api.github.com/?after=Y3>; rel=\"next\"",
                Paging::Cursor,
            ),
            (
                ISSUES_ENDPOINT,
                "<https://api.github.com/repos/northwind/payments-api/pulls?page=2>; rel=\"next\"",
                Paging::CursorOrPage,
            ),
            (
                ISSUES_ENDPOINT,
                "<https://api.github.com/repositories/101/pulls?after=c2>; rel=\"next\"",
                Paging::CursorOrPage,
            ),
            (
                ISSUES_ENDPOINT,
                "<https://api.github.com/repos/other/payments-api/issues?page=2>; rel=\"next\"",
                Paging::CursorOrPage,
            ),
            (
                ISSUES_ENDPOINT,
                "<https://api.github.com/repositories/abc/issues?after=c2>; rel=\"next\"",
                Paging::CursorOrPage,
            ),
            (
                ISSUES_ENDPOINT,
                "<https://api.github.com/repositories/0/issues?after=c2>; rel=\"next\"",
                Paging::CursorOrPage,
            ),
            (
                "https://api.github.com/repositories/101/issues?after=c2&page=2",
                "<https://api.github.com/repositories/999/issues?after=c4>; rel=\"next\"",
                Paging::CursorOrPage,
            ),
            (
                CONFIG_REPOS_ENDPOINT,
                "<https://api.github.com/organizations/9001/code-security/configurations/2/repositories?after=c2>; rel=\"next\"",
                Paging::Cursor,
            ),
            // Cursor-only enforcement: empty, duplicate, missing cursor, or page parameter.
            (
                ENDPOINT,
                "<https://api.github.com/repositories/101/secret-scanning/alerts?after=>; rel=\"next\"",
                Paging::Cursor,
            ),
            (
                ENDPOINT,
                "<https://api.github.com/repositories/101/secret-scanning/alerts?after=Y3&after=Y4>; rel=\"next\"",
                Paging::Cursor,
            ),
            (
                ENDPOINT,
                "<https://api.github.com/repositories/101/secret-scanning/alerts?per_page=100>; rel=\"next\"",
                Paging::Cursor,
            ),
            (
                ENDPOINT,
                "<https://api.github.com/repositories/101/secret-scanning/alerts?page=2>; rel=\"next\"",
                Paging::Cursor,
            ),
            (
                ENDPOINT,
                "<https://api.github.com/repositories/101/secret-scanning/alerts?after=Y3&page=2>; rel=\"next\"",
                Paging::Cursor,
            ),
            // Two next links, or a relation GitHub does not send.
            (
                ENDPOINT,
                "<https://api.github.com/repositories/101/secret-scanning/alerts?after=Y3>; rel=\"next\", <https://api.github.com/repositories/101/secret-scanning/alerts?after=Y4>; rel=\"next\"",
                Paging::Cursor,
            ),
            (
                ENDPOINT,
                "<https://api.github.com/repositories/101/secret-scanning/alerts?after=Y3>; rel=\"other\"",
                Paging::Cursor,
            ),
            (ENDPOINT, "not a link", Paging::Cursor),
        ] {
            assert_eq!(
                linked_from(endpoint, link, paging),
                Err(SourceError::InvalidResponse),
                "{endpoint} -> {link}"
            );
        }
    }

    /// The `rel="next"` URL template each requested path+query returns (`{host}` is replaced with
    /// the test server's `Host` header).
    #[derive(Clone, Default)]
    struct Pages {
        next: Arc<Mutex<BTreeMap<String, String>>>,
        records: usize,
        status: Option<StatusCode>,
        body: Option<Value>,
        rate_limited: bool,
        asked: Arc<Mutex<Vec<String>>>,
    }

    async fn listing(State(pages): State<Pages>, uri: Uri, headers: HeaderMap) -> Response {
        let asked = uri.to_string();
        pages.asked.lock().unwrap().push(asked.clone());
        if let Some(status) = pages.status {
            let mut response = match &pages.body {
                Some(body) => (status, Json(body.clone())).into_response(),
                None => status.into_response(),
            };
            if pages.rate_limited {
                response.headers_mut().insert(
                    axum::http::header::HeaderName::from_static("x-ratelimit-remaining"),
                    axum::http::header::HeaderValue::from_static("0"),
                );
            }
            return response;
        }
        let host = headers[header::HOST].to_str().unwrap().to_owned();
        let records: Vec<Value> = (0..pages.records)
            .map(|number| json!({ "number": number }))
            .collect();
        let mut response = Json(records).into_response();
        if let Some(template) = pages.next.lock().unwrap().get(&asked) {
            let target = template.replace("{host}", &host);
            let link = format!("<{target}>; rel=\"next\"");
            response
                .headers_mut()
                .insert(header::LINK, link.parse().unwrap());
        }
        response
    }

    async fn listed_at(
        pages: &Pages,
        segments: &[&str],
        query: &[(&str, &str)],
        paging: Paging,
    ) -> Result<Vec<Value>, Unlisted> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let routes = Router::new()
            .route("/alerts", get(listing))
            .route("/repos/{owner}/{name}/issues", get(listing))
            .route("/repositories/{id}/issues", get(listing))
            .route("/repos/{owner}/{name}/pulls", get(listing))
            .with_state(pages.clone());
        let server = tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
        let read = tokio::time::timeout(
            GUARD,
            GitHubTransport::with_api(api)
                .unwrap()
                .read_alert_pages("token", segments, query, paging),
        )
        .await;
        server.abort();
        read.expect("the listing ends instead of following its links forever")
    }

    async fn listed(pages: &Pages, paging: Paging) -> Result<Vec<Value>, Unlisted> {
        listed_at(pages, &["alerts"], &[("state", "open")], paging).await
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
    async fn an_alert_listing_follows_next_links_as_sent_and_stops_on_bad_or_repeated_links() {
        // Page-1 link carrying both `after` and `page`, followed by cursor-only pages on
        // GitHub's canonical numeric repository path.
        let issues = chain(&[
            (
                "/repos/northwind/payments-api/issues?state=open&labels=security&per_page=100",
                "http://{host}/repositories/101/issues?state=open&labels=security&per_page=100&after=c2&page=2",
            ),
            (
                "/repositories/101/issues?state=open&labels=security&per_page=100&after=c2&page=2",
                "http://{host}/repositories/101/issues?state=open&labels=security&per_page=100&after=c4",
            ),
        ]);
        assert_eq!(
            listed_at(
                &issues,
                &["repos", "northwind", "payments-api", "issues"],
                &[("state", "open"), ("labels", "security")],
                Paging::CursorOrPage,
            )
            .await
            .unwrap()
            .len(),
            3
        );
        assert_eq!(
            *issues.asked.lock().unwrap(),
            [
                "/repos/northwind/payments-api/issues?state=open&labels=security&per_page=100",
                "/repositories/101/issues?state=open&labels=security&per_page=100&after=c2&page=2",
                "/repositories/101/issues?state=open&labels=security&per_page=100&after=c4",
            ]
        );

        // Cursor-only and page-number listings follow each link as sent; Paging::Cursor refuses
        // page numbers.
        let cursors = chain(&[
            (
                "/alerts?state=open&per_page=100",
                "http://{host}/alerts?state=open&per_page=100&after=c2",
            ),
            (
                "/alerts?state=open&per_page=100&after=c2",
                "http://{host}/alerts?state=open&per_page=100&after=c3",
            ),
        ]);
        assert_eq!(listed(&cursors, Paging::Cursor).await.unwrap().len(), 3);
        assert_eq!(
            *cursors.asked.lock().unwrap(),
            [
                "/alerts?state=open&per_page=100",
                "/alerts?state=open&per_page=100&after=c2",
                "/alerts?state=open&per_page=100&after=c3",
            ]
        );
        let numbered = chain(&[
            (
                "/alerts?state=open&per_page=100",
                "http://{host}/alerts?state=open&per_page=100&page=2",
            ),
            (
                "/alerts?state=open&per_page=100&page=2",
                "http://{host}/alerts?state=open&per_page=100&page=3",
            ),
        ]);
        assert_eq!(
            listed(&numbered, Paging::CursorOrPage).await.unwrap().len(),
            3
        );
        assert_eq!(
            listed(&numbered, Paging::Cursor).await,
            Err(Unlisted::Failed(SourceError::InvalidResponse))
        );

        // Off-origin link is refused before issuing a second request.
        let off_origin = chain(&[(
            "/alerts?state=open&per_page=100",
            "https://elsewhere.example/alerts?state=open&per_page=100&after=c2",
        )]);
        assert_eq!(
            listed(&off_origin, Paging::CursorOrPage).await,
            Err(Unlisted::Failed(SourceError::InvalidResponse))
        );
        assert_eq!(off_origin.asked.lock().unwrap().len(), 1);

        // Different-path links are refused (including switching numeric repository IDs mid-read).
        let other_path = chain(&[(
            "/repos/northwind/payments-api/issues?state=open&per_page=100",
            "http://{host}/repos/northwind/payments-api/pulls?state=open&per_page=100&page=2",
        )]);
        assert_eq!(
            listed_at(
                &other_path,
                &["repos", "northwind", "payments-api", "issues"],
                &[("state", "open")],
                Paging::CursorOrPage,
            )
            .await,
            Err(Unlisted::Failed(SourceError::InvalidResponse))
        );
        assert_eq!(other_path.asked.lock().unwrap().len(), 1);

        let switched_repo = chain(&[
            (
                "/repos/northwind/payments-api/issues?state=open&per_page=100",
                "http://{host}/repositories/101/issues?state=open&per_page=100&after=c2&page=2",
            ),
            (
                "/repositories/101/issues?state=open&per_page=100&after=c2&page=2",
                "http://{host}/repositories/999/issues?state=open&per_page=100&after=c4",
            ),
        ]);
        assert_eq!(
            listed_at(
                &switched_repo,
                &["repos", "northwind", "payments-api", "issues"],
                &[("state", "open")],
                Paging::CursorOrPage,
            )
            .await,
            Err(Unlisted::Failed(SourceError::InvalidResponse))
        );
        assert_eq!(switched_repo.asked.lock().unwrap().len(), 2);

        // Repeated / already-followed links stop loops cleanly (self-loop, repeat, and cycle).
        for (links, paging, expected_requests) in [
            (
                vec![(
                    "/alerts?state=open&per_page=100",
                    "http://{host}/alerts?state=open&per_page=100",
                )],
                Paging::CursorOrPage,
                1,
            ),
            (
                vec![
                    (
                        "/alerts?state=open&per_page=100",
                        "http://{host}/alerts?state=open&per_page=100&after=c2",
                    ),
                    (
                        "/alerts?state=open&per_page=100&after=c2",
                        "http://{host}/alerts?state=open&per_page=100&after=c2",
                    ),
                ],
                Paging::Cursor,
                2,
            ),
            (
                vec![
                    (
                        "/alerts?state=open&per_page=100",
                        "http://{host}/alerts?state=open&per_page=100&after=c2&page=2",
                    ),
                    (
                        "/alerts?state=open&per_page=100&after=c2&page=2",
                        "http://{host}/alerts?state=open&per_page=100&after=c4",
                    ),
                    (
                        "/alerts?state=open&per_page=100&after=c4",
                        "http://{host}/alerts?state=open&per_page=100&after=c2&page=2",
                    ),
                ],
                Paging::CursorOrPage,
                3,
            ),
        ] {
            let pages = chain(&links);
            assert_eq!(
                listed(&pages, paging).await,
                Err(Unlisted::Failed(SourceError::InvalidResponse)),
                "{links:?}"
            );
            assert_eq!(
                pages.asked.lock().unwrap().len(),
                expected_requests,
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
        for (status, body, rate_limited, unlisted) in [
            // Bare 403 and real permission refusals fail closed as ScopeDenied.
            (
                StatusCode::FORBIDDEN,
                None,
                false,
                Unlisted::Failed(SourceError::ScopeDenied),
            ),
            (
                StatusCode::FORBIDDEN,
                Some(json!({
                    "message": "Resource not accessible by integration",
                    "documentation_url": "https://docs.github.com/rest/code-scanning/code-scanning#list-code-scanning-alerts-for-a-repository",
                    "status": "403"
                })),
                false,
                Unlisted::Failed(SourceError::ScopeDenied),
            ),
            // Documented plan limits and disabled features are classified from the 403 JSON body.
            (
                StatusCode::FORBIDDEN,
                Some(json!({
                    "message": "Secret scanning is disabled on this repository.",
                    "documentation_url": "https://docs.github.com/rest/secret-scanning/secret-scanning#list-secret-scanning-alerts-for-a-repository",
                    "status": "403"
                })),
                false,
                Unlisted::Forbidden(ForbiddenReason::SecretScanningDisabled),
            ),
            (
                StatusCode::FORBIDDEN,
                Some(json!({
                    "message": "Dependabot alerts are disabled for this repository.",
                    "documentation_url": "https://docs.github.com/rest/dependabot/alerts#list-dependabot-alerts-for-a-repository",
                    "status": "403"
                })),
                false,
                Unlisted::Forbidden(ForbiddenReason::DependabotAlertsDisabled),
            ),
            (
                StatusCode::FORBIDDEN,
                Some(json!({
                    "message": "Advanced Security must be enabled for this repository to use code scanning.",
                    "documentation_url": "https://docs.github.com/rest/code-scanning/code-scanning#list-code-scanning-alerts-for-a-repository",
                    "status": "403"
                })),
                false,
                Unlisted::Forbidden(ForbiddenReason::AdvancedSecurityRequired),
            ),
            (
                StatusCode::FORBIDDEN,
                Some(json!({
                    "message": "Upgrade to GitHub Pro or make this repository public to enable this feature.",
                    "status": "403"
                })),
                false,
                Unlisted::Forbidden(ForbiddenReason::PlanRequired),
            ),
            // Rate-limited 403 stays RateLimited even when the body looks like a plan limit.
            (
                StatusCode::FORBIDDEN,
                Some(json!({
                    "message": "Upgrade to GitHub Pro or make this repository public to enable this feature."
                })),
                true,
                Unlisted::Failed(SourceError::RateLimited),
            ),
            (StatusCode::NOT_FOUND, None, false, Unlisted::NotFound),
            (StatusCode::GONE, None, false, Unlisted::Gone),
            (
                StatusCode::TOO_MANY_REQUESTS,
                None,
                false,
                Unlisted::Failed(SourceError::RateLimited),
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                None,
                false,
                Unlisted::Failed(SourceError::Unavailable),
            ),
        ] {
            let refused = Pages {
                status: Some(status),
                body,
                rate_limited,
                ..Pages::default()
            };
            assert_eq!(
                listed(&refused, Paging::CursorOrPage).await,
                Err(unlisted),
                "{status}"
            );
        }
    }

    #[tokio::test]
    async fn classified_settings_reads_tell_plan_limits_and_disabled_features_apart_from_missing_permissions()
     {
        let routes = Router::new()
            .route(
                "/repos/example/app/branches/main/protection",
                get(|| async {
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "message": "Upgrade to GitHub Pro or make this repository public to enable this feature.",
                            "documentation_url": "https://docs.github.com/rest/branches/branch-protection#get-branch-protection",
                            "status": "403"
                        })),
                    )
                }),
            )
            .route(
                "/repos/example/app/rules/branches/main",
                get(|| async {
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "message": "Upgrade to GitHub Pro or make this repository public to enable this feature.",
                            "documentation_url": "https://docs.github.com/rest/repos/rules#get-rules-for-a-branch",
                            "status": "403"
                        })),
                    )
                }),
            )
            .route(
                "/repos/example/app/code-scanning/default-setup",
                get(|| async {
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "message": "Code scanning is not enabled for this repository",
                            "documentation_url": "https://docs.github.com/rest/code-scanning/code-scanning#get-a-code-scanning-default-setup-configuration",
                            "status": "403"
                        })),
                    )
                }),
            )
            .route(
                "/repos/example/app/permission-denied",
                get(|| async {
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "message": "Resource not accessible by integration",
                            "documentation_url": "https://docs.github.com/rest/branches/branch-protection#get-branch-protection",
                            "status": "403"
                        })),
                    )
                }),
            )
            .route(
                "/repos/example/app/rate-limited",
                get(|| async {
                    let mut response = (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "message": "Upgrade to GitHub Pro or make this repository public to enable this feature."
                        })),
                    )
                        .into_response();
                    response.headers_mut().insert(
                        axum::http::header::HeaderName::from_static("x-ratelimit-remaining"),
                        axum::http::header::HeaderValue::from_static("0"),
                    );
                    response
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
        let transport = GitHubTransport::with_api(api).unwrap();

        assert_eq!(
            transport
                .read_setting(
                    "token",
                    &["repos", "example", "app", "branches", "main", "protection"],
                    &[],
                )
                .await,
            Ok(SettingAnswer::Forbidden(ForbiddenReason::PlanRequired))
        );
        assert_eq!(
            transport
                .read_setting_pages(
                    "token",
                    &["repos", "example", "app", "rules", "branches", "main"],
                )
                .await,
            Err(SettingsPageError::Forbidden(ForbiddenReason::PlanRequired))
        );
        assert_eq!(
            transport
                .read_setting(
                    "token",
                    &["repos", "example", "app", "code-scanning", "default-setup"],
                    &[],
                )
                .await,
            Ok(SettingAnswer::Forbidden(
                ForbiddenReason::CodeScanningDisabled
            ))
        );
        assert_eq!(
            transport
                .read_setting(
                    "token",
                    &["repos", "example", "app", "permission-denied"],
                    &[],
                )
                .await,
            Err(SourceError::ScopeDenied)
        );
        assert_eq!(
            transport
                .read_setting_pages(
                    "token",
                    &["repos", "example", "app", "permission-denied"],
                )
                .await,
            Err(SettingsPageError::Source(SourceError::ScopeDenied))
        );
        assert_eq!(
            transport
                .read_setting(
                    "token",
                    &["repos", "example", "app", "rate-limited"],
                    &[],
                )
                .await,
            Err(SourceError::RateLimited)
        );

        server.abort();
    }

    #[test]
    fn github_app_html_url_requires_strict_https_github_origin() {
        assert_eq!(
            valid_github_app_html_url("https://github.com/apps/open-compliance-northwind"),
            Some("https://github.com/apps/open-compliance-northwind".to_owned())
        );
        assert_eq!(
            valid_github_app_html_url("https://github.com/apps/open_compliance_1/"),
            Some("https://github.com/apps/open_compliance_1".to_owned())
        );
        for bad in [
            "http://github.com/apps/open-compliance",
            "https://evil.example/apps/open-compliance",
            "https://github.com.evil.example/apps/open-compliance",
            "https://user@github.com/apps/open-compliance",
            "https://github.com:8443/apps/open-compliance",
            "https://github.com/apps/open-compliance?next=https://evil.example",
            "https://github.com/apps/open-compliance#frag",
            "https://github.com/apps/",
            "https://github.com/apps/open-compliance/extra",
            "https://github.com/apps/../other",
            "https://github.com/other/open-compliance",
            "javascript:alert(1)",
            "",
        ] {
            assert_eq!(
                valid_github_app_html_url(bad),
                None,
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[tokio::test]
    async fn convert_manifest_rejects_non_github_html_url() {
        use axum::routing::post;
        use serde_json::json;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let routes = Router::new().route(
            "/app-manifests/{code}/conversions",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "id": 31337,
                        "slug": "open-compliance-northwind",
                        "name": "Open Compliance Northwind",
                        "html_url": "https://evil.example/apps/open-compliance-northwind",
                        "owner": { "login": "northwind" },
                        "pem": "-----BEGIN RSA PRIVATE KEY-----\nsynthetic\n-----END RSA PRIVATE KEY-----\n"
                    })),
                )
            }),
        );
        let server = tokio::spawn(async move {
            axum::serve(listener, routes).await.unwrap();
        });
        let transport = GitHubTransport::with_api(api).unwrap();
        assert!(matches!(
            transport.convert_manifest("fresh").await,
            Err(SourceError::InvalidResponse)
        ));
        server.abort();
    }
}
