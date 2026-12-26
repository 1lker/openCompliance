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
    AppCredentials, GitHubTransport, InstallationToken, MAX_BODY, PAGE_SIZE, SourceError, decode,
    next_page,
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
    /// from real permission refusals. A list of more than one page is checked with a second look at
    /// all but its last page (see [`all_listed`]).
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
        // The page that ended the list, once the pages before it are read again.
        let mut ended = None;
        loop {
            page += 1;
            let (headers, batch) = self.setting_page(token, &endpoint, query, page).await?;
            let next = next_page(&headers, &endpoint, page, &mut last_page);
            let oversized_page = batch.len() > PAGE_SIZE;
            let missed = ended.is_some() && !all_listed(&records, &batch);
            if ended.is_none() {
                records.extend(batch);
            }
            if missed || oversized_page || next.is_err() {
                return Err(SettingsPageError::Source(SourceError::InvalidResponse));
            }
            if next == Ok(false) && ended.is_none() {
                ended = Some(page);
                page = 0;
            }
            if ended.is_some_and(|ended| page + 1 >= ended) {
                return Ok(records);
            }
        }
    }

    /// One page of a settings listing with the headers that name the next one.
    async fn setting_page(
        &self,
        token: &str,
        endpoint: &Url,
        query: &[(&str, &str)],
        page: usize,
    ) -> Result<(header::HeaderMap, Vec<Value>), SettingsPageError> {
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
        let headers = response.headers().clone();
        let batch = decode(response).await.map_err(SettingsPageError::Source)?;
        Ok((headers, batch))
    }

    /// The pages of a listing that grows at its top while it is read, up to and including the page
    /// with a row `last` accepts, or every page when it accepts none. What was read before `deadline`
    /// or a failure is returned beside the reason the rest is missing. The caller decides whether
    /// a row that moved to the top meanwhile needs a second look; none is taken here.
    pub async fn read_growing_pages(
        &self,
        token: &str,
        segments: &[&str],
        query: &[(&str, &str)],
        last: impl Fn(&Value) -> bool,
        deadline: tokio::time::Instant,
    ) -> (Vec<Value>, Option<SettingsPageError>) {
        let endpoint = self.url(segments);
        let mut records = Vec::new();
        for page in 1.. {
            let read =
                tokio::time::timeout_at(deadline, self.setting_page(token, &endpoint, query, page))
                    .await
                    .unwrap_or(Err(SettingsPageError::Source(SourceError::Unavailable)));
            let (headers, batch) = match read {
                Ok(read) => read,
                Err(error) => return (records, Some(error)),
            };
            let oversized = batch.len() > PAGE_SIZE;
            let ended = batch.iter().any(&last);
            records.extend(batch);
            // The number of the last page grows with the listing, so it is not held against the
            // one an earlier page named.
            match next_page(&headers, &endpoint, page, &mut None) {
                _ if oversized => break,
                Ok(true) if !ended => {}
                Ok(_) => return (records, None),
                Err(_) => break,
            }
        }
        (
            records,
            Some(SettingsPageError::Source(SourceError::InvalidResponse)),
        )
    }

    /// The one alert at `segments`, by its number.
    /// https://docs.github.com/en/rest/dependabot/alerts#get-a-dependabot-alert
    pub async fn read_alert(&self, token: &str, segments: &[&str]) -> Result<Value, Unlisted> {
        let request = self.client.get(self.url(segments)).bearer_auth(token);
        let response = self
            .send_request(request, true)
            .await
            .map_err(Unlisted::Failed)?;
        let response = self.alert_response(response).await?;
        decode(response).await.map_err(Unlisted::Failed)
    }

    /// `response` when GitHub answered 200, or why it holds no alerts.
    async fn alert_response(&self, response: Response) -> Result<Response, Unlisted> {
        let rate_limited = Self::is_rate_limited(response.headers());
        let status = response.status();
        if status == StatusCode::TOO_MANY_REQUESTS
            || (status == StatusCode::FORBIDDEN && rate_limited)
        {
            self.note_rate_limit(response.headers());
            return Err(Unlisted::Failed(SourceError::RateLimited));
        }
        match status {
            StatusCode::OK => Ok(response),
            status if status.is_success() => Err(Unlisted::Failed(SourceError::InvalidResponse)),
            StatusCode::UNAUTHORIZED => Err(Unlisted::Failed(SourceError::Authentication)),
            StatusCode::FORBIDDEN => Err(
                match classify_forbidden(response)
                    .await
                    .map_err(Unlisted::Failed)?
                {
                    Some(reason) => Unlisted::Forbidden(reason),
                    None => Unlisted::Failed(SourceError::ScopeDenied),
                },
            ),
            StatusCode::NOT_FOUND => Err(Unlisted::NotFound),
            StatusCode::GONE => Err(Unlisted::Gone),
            _ => Err(Unlisted::Failed(SourceError::Unavailable)),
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
        let mut pages = vec![url.clone()];
        // The pages still to be read again, once the list has ended.
        let mut again: Option<std::vec::IntoIter<Url>> = None;
        loop {
            let request = self.client.get(url.clone()).bearer_auth(token);
            let response = self
                .send_request(request, true)
                .await
                .map_err(Unlisted::Failed)?;
            let response = self.alert_response(response).await?;
            let linked = next_link(response.headers(), &url, paging);
            let batch: Vec<Value> = decode(response).await.map_err(Unlisted::Failed)?;
            if batch.len() > PAGE_SIZE {
                return Err(invalid);
            }
            if again.is_some() {
                if !all_listed(&records, &batch) {
                    return Err(invalid);
                }
            } else {
                records.extend(batch);
                if let Some(next) = linked.map_err(Unlisted::Failed)? {
                    if !seen.insert(next.to_string()) {
                        return Err(invalid);
                    }
                    pages.push(next.clone());
                    url = next;
                    continue;
                }
                // A cursor skips nothing when a record leaves the list; a page number does.
                pages.pop();
                if url.query_pairs().any(|(key, _)| key == "after") {
                    pages.clear();
                }
            }
            match again
                .get_or_insert_with(|| std::mem::take(&mut pages).into_iter())
                .next()
            {
                Some(next) => url = next,
                None => return Ok(records),
            }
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
            .post(self.server.graphql.clone())
            .bearer_auth(token)
            .json(&json!({ "query": QUERY, "variables": { "login": login } }));
        let body: Value = decode(self.send(request, true).await?).await?;
        Ok(body
            .pointer("/data/organization/requiresTwoFactorAuthentication")
            .and_then(Value::as_bool))
    }
}

/// Whether every row of `page`, read a second time, is among `records`. GitHub states no total: a
/// record that left the list while its pages were read moved one that was not read yet onto an
/// earlier page, where only this second look finds it.
fn all_listed(records: &[Value], page: &[Value]) -> bool {
    // An alert has a number and no ID. Rows with neither, such as the rules of a branch, are
    // compared whole.
    let key = |row: &Value| {
        let id = row.get("id").or_else(|| row.get("number"));
        id.unwrap_or(row).to_string()
    };
    let listed: BTreeSet<String> = records.iter().map(key).collect();
    page.iter().all(|row| listed.contains(&key(row)))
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

impl GitHubTransport {
    /// Exchanges the temporary code GitHub returns after an App is registered from a
    /// manifest. The code is valid for one hour and one exchange; the call needs no token.
    /// https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest
    pub async fn convert_manifest(&self, code: &str) -> Result<CreatedApp, SourceError> {
        let request = self
            .client
            .post(self.url(&["app-manifests", code, "conversions"]));
        let mut created: CreatedApp = decode(self.send(request, false).await?).await?;
        let Some(html_url) = self.server.app_page(&created.html_url) else {
            return Err(SourceError::InvalidResponse);
        };
        if created.pem.is_empty() || created.slug.is_empty() {
            return Err(SourceError::InvalidResponse);
        }
        created.html_url = html_url;
        Ok(created)
    }
}

/// Where a GitHub App is installed: one organization or account.
#[derive(Deserialize)]
pub struct AppInstallation {
    pub id: NonZeroU64,
    pub account: Option<CreatedAppOwner>,
    #[serde(default)]
    pub suspended_at: Option<String>,
}

impl GitHubTransport {
    /// The App's installations, read as the App itself, so nobody copies an installation's ID
    /// from GitHub. The first hundred: an installation's own App has a handful.
    /// https://docs.github.com/en/rest/apps/apps#list-installations-for-the-authenticated-app
    pub async fn app_installations(
        &self,
        app_id: NonZeroU64,
        pem: &[u8],
    ) -> Result<Vec<AppInstallation>, SourceError> {
        // The assertion names the App only; the installation is what is being looked up.
        let credentials = super::AppCredentials::new(app_id, NonZeroU64::MIN, pem)?;
        let request = self
            .client
            .get(self.url(&["app", "installations"]))
            .query(&[("per_page", "100")])
            .bearer_auth(credentials.assertion()?);
        decode(self.send(request, true).await?).await
    }

    /// The App's own page on its GitHub (`https://github.com/apps/<slug>`), read as the App, so
    /// the page can link to its install page from any browser.
    /// https://docs.github.com/en/rest/apps/apps#get-the-authenticated-app
    pub async fn app_page(&self, app_id: NonZeroU64, pem: &[u8]) -> Result<String, SourceError> {
        #[derive(Deserialize)]
        struct App {
            html_url: String,
        }
        let credentials = super::AppCredentials::new(app_id, NonZeroU64::MIN, pem)?;
        let request = self
            .client
            .get(self.url(&["app"]))
            .bearer_auth(credentials.assertion()?);
        let app: App = decode(self.send(request, true).await?).await?;
        self.server
            .app_page(&app.html_url)
            .ok_or(SourceError::InvalidResponse)
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::github_transport::GitHubServer;

    const ENDPOINT: &str =
        "https://api.github.com/repos/northwind/payments-api/secret-scanning/alerts";
    const ISSUES_ENDPOINT: &str = "https://api.github.com/repos/northwind/payments-api/issues";
    const CONFIGS_ENDPOINT: &str =
        "https://api.github.com/orgs/northwind/code-security/configurations";
    const CONFIG_REPOS_ENDPOINT: &str =
        "https://api.github.com/orgs/northwind/code-security/configurations/1/repositories";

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

    #[test]
    fn github_app_html_url_requires_the_origin_of_its_github() {
        let app_page = |raw| GitHubServer::github_com().app_page(raw);
        assert_eq!(
            app_page("https://github.com/apps/open-compliance-northwind"),
            Some("https://github.com/apps/open-compliance-northwind".to_owned())
        );
        assert_eq!(
            app_page("https://github.com/apps/open_compliance_1/"),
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
            assert_eq!(app_page(bad), None, "expected {bad:?} to be rejected");
        }
        let own = GitHubServer::parse("https://github.example.com").unwrap();
        let page = "https://github.example.com/github-apps/open-compliance";
        assert_eq!(own.app_page(page), Some(page.to_owned()));
        assert_eq!(
            own.app_page("https://github.com/apps/open-compliance"),
            None
        );
        for elsewhere in [
            "http://github.example.com",
            "https://user@github.example.com",
            "https://github.example.com/api/v3",
            "https://api.github.com",
            "https://github.com.",
            "https://ghe.com",
            "https://api.northwind.ghe.com",
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://[::1]",
        ] {
            assert_eq!(GitHubServer::parse(elsewhere), None, "{elsewhere}");
        }
        for (address, api, graphql) in [
            (
                "https://github.com/",
                "https://api.github.com/",
                "https://api.github.com/graphql",
            ),
            (
                "https://northwind.ghe.com",
                "https://api.northwind.ghe.com/",
                "https://api.northwind.ghe.com/graphql",
            ),
            (
                "https://github.example.com:8443",
                "https://github.example.com:8443/api/v3/",
                "https://github.example.com:8443/api/graphql",
            ),
        ] {
            let server = GitHubServer::parse(address).unwrap();
            assert_eq!(
                (server.api.as_str(), server.graphql.as_str()),
                (api, graphql)
            );
        }
    }
}
