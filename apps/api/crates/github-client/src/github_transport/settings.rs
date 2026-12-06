//! Read-only reads of repository and organization settings for the GitHub settings tests.
//!
//! Every read returns what GitHub answered, including the documented "not set" statuses
//! (404 for an unprotected branch, 204 or 404 for Dependabot alerts), so the tests decide
//! what an answer means and an unreadable source is never taken as "not set".

use std::{collections::BTreeMap, num::NonZeroU64};

use reqwest::{StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    AppCredentials, GRAPHQL_PATH, GitHubTransport, InstallationToken, SourceError, decode,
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
