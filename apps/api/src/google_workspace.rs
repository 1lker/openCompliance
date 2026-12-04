//! Read-only Google Directory observations for an explicitly selected super-admin roster.

pub mod oauth;
pub mod portable;

use std::{collections::BTreeSet, fmt, time::Duration};

use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Serialize};
use url::Url;

pub const RULE_VERSION: &str = "google-workspace.selected-super-admin-2sv@1";
pub const READ_SCOPE: &str = "https://www.googleapis.com/auth/admin.directory.user.readonly";

const DIRECTORY_ORIGIN: &str = "https://admin.googleapis.com/";
const FIELDS: &str = "id,customerId,isAdmin,suspended,archived,isEnrolledIn2Sv,isEnforcedIn2Sv";
const MAX_ACCOUNTS: usize = 25;
const MAX_ID_LENGTH: usize = 128;
const MAX_TOKEN_LENGTH: usize = 8192;
const MAX_BODY: usize = 4096;
/// Longest wait for one Google API request.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const COLLECTION_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = GoogleDirectorySourceError)]
pub enum SourceError {
    Configuration,
    Authentication,
    ScopeDenied,
    RateLimited,
    Unavailable,
    InvalidResponse,
}

impl fmt::Display for SourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Configuration => "invalid Google Workspace collection scope",
            Self::Authentication => "Google Directory authentication failed",
            Self::ScopeDenied => "Google Directory did not grant access to the selected account",
            Self::RateLimited => "Google Directory rate limited the collection",
            Self::Unavailable => "Google Directory collection is unavailable",
            Self::InvalidResponse => {
                "Google Directory returned invalid or out-of-scope account data"
            }
        })
    }
}

impl std::error::Error for SourceError {}

#[derive(Debug)]
pub struct Scope {
    customer_id: String,
    user_ids: Vec<String>,
}

impl Scope {
    pub fn new(customer_id: String, mut user_ids: Vec<String>) -> Result<Self, SourceError> {
        if !valid_id(&customer_id)
            || customer_id == "my_customer"
            || !(1..=MAX_ACCOUNTS).contains(&user_ids.len())
            || user_ids.iter().any(|id| !valid_id(id))
        {
            return Err(SourceError::Configuration);
        }
        user_ids.sort_unstable();
        if user_ids.windows(2).any(|ids| ids[0] == ids[1]) {
            return Err(SourceError::Configuration);
        }
        Ok(Self {
            customer_id,
            user_ids,
        })
    }

    pub fn customer_id(&self) -> &str {
        &self.customer_id
    }

    pub fn user_ids(&self) -> &[String] {
        &self.user_ids
    }
}

fn valid_id(id: &str) -> bool {
    (1..=MAX_ID_LENGTH).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[derive(utoipa::ToSchema, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GoogleDirectoryObservation)]
pub struct AccountObservation {
    #[serde(rename = "id")]
    pub user_id: String,
    pub customer_id: String,
    #[serde(rename = "isAdmin")]
    pub super_admin: bool,
    pub suspended: bool,
    pub archived: bool,
    #[serde(rename = "isEnrolledIn2Sv")]
    pub enrolled: bool,
    #[serde(rename = "isEnforcedIn2Sv")]
    pub enforced: bool,
}

#[derive(utoipa::ToSchema, Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[schema(as = GoogleDirectoryOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
}

#[derive(utoipa::ToSchema, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleDirectoryEvaluation)]
pub struct Evaluation {
    pub rule_version: &'static str,
    pub outcome: Outcome,
}

pub fn evaluate(scope: &Scope, observations: &[AccountObservation]) -> Evaluation {
    let mut observed = BTreeSet::new();
    let complete = observations.len() == scope.user_ids.len()
        && observations.iter().all(|account| {
            account.customer_id == scope.customer_id
                && scope.user_ids.binary_search(&account.user_id).is_ok()
                && observed.insert(account.user_id.as_str())
                && account.super_admin
                && !account.suspended
                && !account.archived
        });
    let outcome = if !complete {
        Outcome::InsufficientEvidence
    } else if observations
        .iter()
        .all(|account| account.enrolled && account.enforced)
    {
        Outcome::Passed
    } else {
        Outcome::Failed
    };
    Evaluation {
        rule_version: RULE_VERSION,
        outcome,
    }
}

pub struct Directory {
    client: Client,
    endpoint: Url,
}

impl Directory {
    pub fn new() -> Result<Self, SourceError> {
        Self::with_endpoint(Url::parse(DIRECTORY_ORIGIN).expect("valid Google Directory origin"))
    }

    fn with_endpoint(endpoint: Url) -> Result<Self, SourceError> {
        let client = Client::builder()
            .https_only(endpoint.scheme() == "https")
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent("Open Compliance")
            .build()
            .map_err(|_| SourceError::Configuration)?;
        Ok(Self { client, endpoint })
    }

    /// Collects all selected account facts. A source failure returns no partial observations.
    pub async fn collect(
        &self,
        scope: &Scope,
        access_token: &str,
    ) -> Result<Vec<AccountObservation>, SourceError> {
        if !(1..=MAX_TOKEN_LENGTH).contains(&access_token.len())
            || !access_token.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(SourceError::Authentication);
        }
        let mut authorization = header::HeaderValue::from_str(&format!("Bearer {access_token}"))
            .map_err(|_| SourceError::Authentication)?;
        authorization.set_sensitive(true);

        tokio::time::timeout(COLLECTION_TIMEOUT, async {
            let mut observations = Vec::with_capacity(scope.user_ids.len());
            for user_id in &scope.user_ids {
                observations.push(self.read_account(scope, user_id, &authorization).await?);
            }
            Ok(observations)
        })
        .await
        .map_err(|_| SourceError::Unavailable)?
    }

    async fn read_account(
        &self,
        scope: &Scope,
        user_id: &str,
        authorization: &header::HeaderValue,
    ) -> Result<AccountObservation, SourceError> {
        let mut url = self.endpoint.clone();
        url.path_segments_mut()
            .expect("Google Directory origin supports path segments")
            .pop_if_empty()
            .extend(["admin", "directory", "v1", "users", user_id]);
        let mut response = self
            .client
            .get(url)
            .header(header::AUTHORIZATION, authorization.clone())
            .header(header::ACCEPT, "application/json")
            .query(&[("viewType", "admin_view"), ("fields", FIELDS)])
            .send()
            .await
            .map_err(|_| SourceError::Unavailable)?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
            StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => return Err(SourceError::ScopeDenied),
            StatusCode::TOO_MANY_REQUESTS => return Err(SourceError::RateLimited),
            _ => return Err(SourceError::Unavailable),
        }

        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| SourceError::Unavailable)?
        {
            if chunk.len() > MAX_BODY - bytes.len() {
                return Err(SourceError::InvalidResponse);
            }
            bytes.extend_from_slice(&chunk);
        }
        let account: AccountObservation =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        if account.user_id != user_id || account.customer_id != scope.customer_id {
            return Err(SourceError::InvalidResponse);
        }
        Ok(account)
    }
}

#[cfg(test)]
mod tests;
