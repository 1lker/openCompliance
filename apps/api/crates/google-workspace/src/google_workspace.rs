//! Read-only Google Directory observations: the administrators that role assignments name, and
//! their 2-Step Verification settings. Stored receipts of the earlier selected super-admin list
//! still replay through [`Scope`] and [`evaluate`].

pub mod admins;
pub mod alert_center;
pub mod chrome_policy;
pub mod chrome_reports;
pub mod constants;
pub mod devices;
pub mod oauth;
pub mod policy;
pub mod portable;
pub mod refusals;
pub mod system_alerts;
pub mod users;

use std::{collections::BTreeSet, fmt, time::Duration};

use reqwest::{Client, header, redirect::Policy};
use serde::{Deserialize, Serialize};
use url::Url;

pub const RULE_VERSION: &str = "google-workspace.selected-super-admin-2sv@1";
/// Users: `isEnrolledIn2Sv`, `isEnforcedIn2Sv`, `suspended`, `archived`, and the primary email and
/// name operators recognise each administrator by.
pub const READ_SCOPE: &str = "https://www.googleapis.com/auth/admin.directory.user.readonly";
/// Roles and role assignments, which name every administrator.
pub const ROLE_SCOPE: &str =
    "https://www.googleapis.com/auth/admin.directory.rolemanagement.readonly";
/// Members of groups that hold an administrator role.
pub const GROUP_MEMBER_SCOPE: &str =
    "https://www.googleapis.com/auth/admin.directory.group.member.readonly";
/// The 2-Step Verification enforcement policy of each organizational unit and group, read through
/// the Cloud Identity Policy API. Only a super administrator can read policies.
pub const POLICY_SCOPE: &str = "https://www.googleapis.com/auth/cloud-identity.policies.readonly";
/// Organizational units of the Workspace tenant, enumerated so Chrome browser policies can be
/// resolved for every in-scope unit.
pub const ORGUNIT_SCOPE: &str = "https://www.googleapis.com/auth/admin.directory.orgunit.readonly";
/// Resolved Chrome browser and ChromeOS policies read through the Chrome Policy API v1.
pub const CHROME_POLICY_SCOPE: &str =
    "https://www.googleapis.com/auth/chrome.management.policy.readonly";
/// Managed ChromeOS device inventory (`osVersion`, `autoUpdateThrough`, `autoUpdateExpiration`,
/// `lastSync`).
pub const CHROMEOS_DEVICES_SCOPE: &str =
    "https://www.googleapis.com/auth/admin.directory.device.chromeos.readonly";
/// Managed mobile device inventory (`os`, `releaseVersion`, `lastSync`).
pub const MOBILE_DEVICES_SCOPE: &str =
    "https://www.googleapis.com/auth/admin.directory.device.mobile.readonly";
/// Managed Chrome browser version counts and installed Chrome extension reports.
pub const CHROME_REPORTS_SCOPE: &str =
    "https://www.googleapis.com/auth/chrome.management.reports.readonly";
/// The scopes the administrator roster collection reads with. Receipts recorded under it name
/// exactly these.
pub const DIRECTORY_SCOPES: [&str; 3] = [READ_SCOPE, ROLE_SCOPE, GROUP_MEMBER_SCOPE];
/// Every scope consent asks for; each is read-only.
pub const SCOPES: [&str; 9] = [
    READ_SCOPE,
    ROLE_SCOPE,
    GROUP_MEMBER_SCOPE,
    POLICY_SCOPE,
    ORGUNIT_SCOPE,
    CHROME_POLICY_SCOPE,
    CHROMEOS_DEVICES_SCOPE,
    MOBILE_DEVICES_SCOPE,
    CHROME_REPORTS_SCOPE,
];

const DIRECTORY_ORIGIN: &str = "https://admin.googleapis.com/";
const POLICY_ORIGIN: &str = "https://cloudidentity.googleapis.com/";
const FIELDS: &str = "id,customerId,isAdmin,suspended,archived,isEnrolledIn2Sv,isEnforcedIn2Sv,primaryEmail,name/fullName";
const MAX_ACCOUNTS: usize = 25;
const MAX_ID_LENGTH: usize = 128;
const MAX_TOKEN_LENGTH: usize = 8192;
const MAX_BODY: usize = 4096;
/// Longest wait for one Google API request.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const COLLECTION_TIMEOUT: Duration = Duration::from_secs(30);
/// Google's exponential backoff for Directory API quota errors waits one second, then doubles
/// the wait up to sixteen seconds and stops:
/// <https://developers.google.com/workspace/admin/directory/v1/limits>. A connector whose
/// rate-limited read can name no wait of its own takes the same schedule: the wait of the
/// first retry and the number of times it doubles before the read stops as rate limited.
pub const BACKOFF_UNIT: Duration = Duration::from_secs(1);
pub const BACKOFF_DOUBLINGS: u32 = 4;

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
    ResponseTooLarge,
}

impl fmt::Display for SourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Configuration => "invalid Google Workspace collection scope",
            Self::Authentication => "Google Directory authentication failed",
            Self::ScopeDenied => "Google did not grant access to what the collection reads",
            Self::RateLimited => "Google Directory rate limited the collection",
            Self::Unavailable => "Google Directory collection is unavailable",
            Self::InvalidResponse => {
                "Google Directory returned invalid or out-of-scope account data"
            }
            Self::ResponseTooLarge => {
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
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
        if !valid_directory_id(&customer_id)
            || customer_id == "my_customer"
            || !(1..=MAX_ACCOUNTS).contains(&user_ids.len())
            || user_ids.iter().any(|id| !valid_directory_id(id))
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

/// A permanent Google customer ID, never the `my_customer` alias.
pub fn valid_customer(id: &str) -> bool {
    valid_directory_id(id) && id != "my_customer"
}

/// Validates a Google Directory identifier (customer ID, user ID, role ID, group ID, or
/// organizational unit ID): 1 to [`MAX_ID_LENGTH`] ASCII alphanumeric characters, hyphens, or
/// underscores. Distinct from Open Compliance's lowercase workspace/member `valid_id` because
/// Google Directory customer and resource IDs carry uppercase ASCII letters (for example `C01abc`)
/// and may exceed 64 bytes.
fn valid_directory_id(id: &str) -> bool {
    (1..=MAX_ID_LENGTH).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[derive(utoipa::ToSchema, Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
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
    /// The account's primary email, so operators recognise the person. Receipts recorded before
    /// it was read have none.
    #[serde(
        rename = "primaryEmail",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub primary_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<AccountName>,
}

#[derive(utoipa::ToSchema, Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GoogleDirectoryAccountName)]
pub struct AccountName {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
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

/// What one collection read from the full user list. A part that did not finish holds why.
#[derive(Debug)]
pub struct Reading {
    pub users: Result<Vec<users::User>, SourceError>,
    pub policies: Result<Vec<policy::Policy>, SourceError>,
}

impl Reading {
    /// A reading whose every part failed for `error`, such as a collection that never obtained
    /// an access token.
    pub fn unread(error: SourceError) -> Self {
        Self {
            users: Err(error),
            policies: Err(error),
        }
    }
}

/// What one collection read for the Essential Eight Google Workspace checks. Each source carries
/// its own result so an ungranted Chrome or device scope degrades only that check without breaking
/// existing directory or 2-Step Verification runs.
#[derive(Debug)]
pub struct EssentialEightReading {
    pub chrome_policies: Result<chrome_policy::Snapshot, SourceError>,
    pub devices: devices::DeviceReading,
    pub chrome_reports: Result<chrome_reports::Snapshot, SourceError>,
}

impl EssentialEightReading {
    /// A reading whose every part failed for `error`, such as when no access token was obtained.
    pub fn unread(error: SourceError) -> Self {
        Self {
            chrome_policies: Err(error),
            devices: devices::DeviceReading::unread(error),
            chrome_reports: Err(error),
        }
    }
}

pub struct Directory {
    client: Client,
    endpoint: Url,
    policy_endpoint: Url,
    chrome_policy_endpoint: Url,
    chrome_management_endpoint: Url,
    backoff_unit: std::time::Duration,
}

impl Directory {
    pub fn new() -> Result<Self, SourceError> {
        let mut directory = Self::with_endpoint(
            Url::parse(DIRECTORY_ORIGIN).expect("valid Google Directory origin"),
        )?;
        directory.policy_endpoint =
            Url::parse(POLICY_ORIGIN).expect("valid Google Cloud Identity origin");
        directory.chrome_policy_endpoint =
            Url::parse(constants::CHROME_POLICY_ORIGIN).expect("valid Google Chrome Policy origin");
        directory.chrome_management_endpoint = Url::parse(constants::CHROME_MANAGEMENT_ORIGIN)
            .expect("valid Google Chrome Management origin");
        Ok(directory)
    }

    /// A Directory, Cloud Identity Policy, Chrome Policy, and Chrome Management API all served
    /// from `endpoint`, such as a synthetic one in tests.
    pub fn with_endpoint(endpoint: Url) -> Result<Self, SourceError> {
        let client = Client::builder()
            .https_only(endpoint.scheme() == "https")
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent("Open Compliance")
            .build()
            .map_err(|_| SourceError::Configuration)?;
        Ok(Self {
            client,
            policy_endpoint: endpoint.clone(),
            chrome_policy_endpoint: endpoint.clone(),
            chrome_management_endpoint: endpoint.clone(),
            endpoint,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    /// The same backoff schedule counted in `unit` instead of seconds.
    pub fn with_backoff_unit(mut self, unit: std::time::Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    /// Collects all selected account facts. A source failure returns no partial observations.
    pub async fn collect(
        &self,
        scope: &Scope,
        access_token: &str,
    ) -> Result<Vec<AccountObservation>, SourceError> {
        let authorization = bearer(access_token)?;
        let deadline = tokio::time::Instant::now() + COLLECTION_TIMEOUT;
        tokio::time::timeout(COLLECTION_TIMEOUT, async {
            let mut observations = Vec::with_capacity(scope.user_ids.len());
            for user_id in &scope.user_ids {
                let account = self
                    .read_account(&scope.customer_id, user_id, &authorization, deadline)
                    .await?
                    .ok_or(SourceError::ScopeDenied)?;
                observations.push(account);
            }
            Ok(observations)
        })
        .await
        .map_err(|_| SourceError::Unavailable)?
    }

    /// Reads the lists the tests over every user judge. A list whose scope was not granted is not
    /// read and reports [`SourceError::ScopeDenied`]. A customer ID that cannot be a permanent one
    /// is refused before Google is asked.
    pub async fn read(&self, customer_id: &str, granted: &[String], access_token: &str) -> Reading {
        if !valid_customer(customer_id) {
            return Reading::unread(SourceError::Configuration);
        }
        let authorization = match bearer(access_token) {
            Ok(authorization) => authorization,
            Err(error) => return Reading::unread(error),
        };
        let granted = |scope: &str| granted.iter().any(|item| item == scope);
        let users = async {
            if !granted(READ_SCOPE) {
                return Err(SourceError::ScopeDenied);
            }
            let deadline = tokio::time::Instant::now() + COLLECTION_TIMEOUT;
            tokio::time::timeout_at(
                deadline,
                self.list_users(customer_id, &authorization, deadline),
            )
            .await
            .unwrap_or(Err(SourceError::Unavailable))
        };
        let policies = async {
            if !granted(POLICY_SCOPE) {
                return Err(SourceError::ScopeDenied);
            }
            let deadline = tokio::time::Instant::now() + COLLECTION_TIMEOUT;
            tokio::time::timeout_at(
                deadline,
                self.list_policies(customer_id, &authorization, deadline),
            )
            .await
            .unwrap_or(Err(SourceError::Unavailable))
        };
        let (users, policies) = tokio::join!(users, policies);
        Reading { users, policies }
    }

    /// Reads the Chrome browser policy, ChromeOS/mobile device inventory, and Chrome browser
    /// version/extension report inputs for Essential Eight checks. Any source whose read-only
    /// scope was not granted returns [`SourceError::ScopeDenied`] without calling Google.
    pub async fn read_essential_eight(
        &self,
        customer_id: &str,
        granted: &[String],
        access_token: &str,
    ) -> EssentialEightReading {
        self.read_essential_eight_with_policy_schemas(customer_id, granted, access_token, &[])
            .await
    }

    /// Reads the Essential Eight sources while also resolving any distinct Chrome Policy API
    /// sub-namespaces present in operator-configured `extra_policy_schemas` (since Google's
    /// `policySchemaFilter` `*` wildcard is leaf-only).
    pub async fn read_essential_eight_with_policy_schemas(
        &self,
        customer_id: &str,
        granted: &[String],
        access_token: &str,
        extra_policy_schemas: &[String],
    ) -> EssentialEightReading {
        if !valid_customer(customer_id) {
            return EssentialEightReading::unread(SourceError::Configuration);
        }
        let authorization = match bearer(access_token) {
            Ok(authorization) => authorization,
            Err(error) => return EssentialEightReading::unread(error),
        };
        let has_scope = |scope: &str| granted.iter().any(|item| item == scope);
        let chrome_policies = async {
            if !has_scope(ORGUNIT_SCOPE) || !has_scope(CHROME_POLICY_SCOPE) {
                return Err(SourceError::ScopeDenied);
            }
            let deadline = tokio::time::Instant::now() + COLLECTION_TIMEOUT;
            tokio::time::timeout_at(
                deadline,
                self.collect_chrome_policies(
                    customer_id,
                    extra_policy_schemas,
                    &authorization,
                    deadline,
                ),
            )
            .await
            .unwrap_or(Err(SourceError::Unavailable))
        };
        let chromeos = async {
            if !has_scope(CHROMEOS_DEVICES_SCOPE) {
                return Err(SourceError::ScopeDenied);
            }
            let deadline = tokio::time::Instant::now() + COLLECTION_TIMEOUT;
            tokio::time::timeout_at(
                deadline,
                self.list_chromeos_devices(customer_id, &authorization, deadline),
            )
            .await
            .unwrap_or(Err(SourceError::Unavailable))
        };
        let mobile = async {
            if !has_scope(MOBILE_DEVICES_SCOPE) {
                return Err(SourceError::ScopeDenied);
            }
            let deadline = tokio::time::Instant::now() + COLLECTION_TIMEOUT;
            tokio::time::timeout_at(
                deadline,
                self.list_mobile_devices(customer_id, &authorization, deadline),
            )
            .await
            .unwrap_or(Err(SourceError::Unavailable))
        };
        let chrome_reports = async {
            if !has_scope(CHROME_REPORTS_SCOPE) {
                return Err(SourceError::ScopeDenied);
            }
            let deadline = tokio::time::Instant::now() + COLLECTION_TIMEOUT;
            tokio::time::timeout_at(
                deadline,
                self.collect_chrome_reports(customer_id, &authorization, deadline),
            )
            .await
            .unwrap_or(Err(SourceError::Unavailable))
        };
        let (chrome_policies, chromeos, mobile, chrome_reports) =
            tokio::join!(chrome_policies, chromeos, mobile, chrome_reports);
        EssentialEightReading {
            chrome_policies,
            devices: devices::DeviceReading { chromeos, mobile },
            chrome_reports,
        }
    }

    /// One account's facts; `None` when the Directory has no such account.
    async fn read_account(
        &self,
        customer_id: &str,
        user_id: &str,
        authorization: &header::HeaderValue,
        deadline: tokio::time::Instant,
    ) -> Result<Option<AccountObservation>, SourceError> {
        let Some(bytes) = self
            .get(
                &["users", user_id],
                &[("viewType", "admin_view"), ("fields", FIELDS)],
                authorization,
                MAX_BODY,
                deadline,
            )
            .await?
        else {
            return Ok(None);
        };
        let account: AccountObservation =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        if account.user_id != user_id || account.customer_id != customer_id {
            return Err(SourceError::InvalidResponse);
        }
        Ok(Some(account))
    }

    fn directory_url(&self, path: &[&str]) -> Url {
        let mut url = self.endpoint.clone();
        url.path_segments_mut()
            .expect("Google Directory origin supports path segments")
            .pop_if_empty()
            .extend(["admin", "directory", "v1"])
            .extend(path);
        url
    }

    fn policy_url(&self) -> Url {
        let mut url = self.policy_endpoint.clone();
        url.path_segments_mut()
            .expect("Google Cloud Identity origin supports path segments")
            .pop_if_empty()
            .extend(["v1", "policies"]);
        url
    }

    fn chrome_policy_resolve_url(&self, customer_id: &str) -> Url {
        let mut url = self.chrome_policy_endpoint.clone();
        url.path_segments_mut()
            .expect("Google Chrome Policy origin supports path segments")
            .pop_if_empty()
            .extend(["v1", "customers", customer_id, "policies:resolve"]);
        url
    }

    fn chrome_management_report_url(&self, customer_id: &str, report: &str) -> Url {
        let mut url = self.chrome_management_endpoint.clone();
        url.path_segments_mut()
            .expect("Google Chrome Management origin supports path segments")
            .pop_if_empty()
            .extend(["v1", "customers", customer_id, report]);
        url
    }

    /// One Directory read under `admin/directory/v1/`. See [`Self::fetch`].
    async fn get(
        &self,
        path: &[&str],
        query: &[(&str, &str)],
        authorization: &header::HeaderValue,
        limit: usize,
        deadline: tokio::time::Instant,
    ) -> Result<Option<Vec<u8>>, SourceError> {
        self.fetch(
            self.directory_url(path),
            query,
            authorization,
            limit,
            deadline,
        )
        .await
    }

    /// One read of `url`. Quota errors are retried on Google's backoff schedule, or after the
    /// wait the response names, while the wait ends before `deadline`. `None` when the resource
    /// does not exist.
    async fn fetch(
        &self,
        url: Url,
        query: &[(&str, &str)],
        authorization: &header::HeaderValue,
        limit: usize,
        deadline: tokio::time::Instant,
    ) -> Result<Option<Vec<u8>>, SourceError> {
        let mut doublings = 0;
        loop {
            let response = self
                .client
                .get(url.clone())
                .header(header::AUTHORIZATION, authorization.clone())
                .header(header::ACCEPT, "application/json")
                .query(query)
                .send()
                .await
                .map_err(|_| SourceError::Unavailable)?;
            let status = response.status();
            let named_wait = response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u64>().ok())
                .map(std::time::Duration::from_secs);
            let body = read_body(response, limit).await;
            match status.as_u16() {
                200 => return body.map(Some),
                404 => return Ok(None),
                code => match classify_http_error(code, body.as_deref().ok()) {
                    HttpFailure::RetryableQuota => {}
                    HttpFailure::Error(error) => {
                        log_refusal(&url, code, body.as_deref().ok(), &error);
                        return Err(error);
                    }
                },
            }
            if doublings > BACKOFF_DOUBLINGS {
                return Err(SourceError::RateLimited);
            }
            let wait = named_wait.unwrap_or(self.backoff_unit * 2u32.pow(doublings));
            // A named wait too long to add to the clock ends past any deadline.
            match tokio::time::Instant::now().checked_add(wait) {
                Some(resume) if resume < deadline => {}
                _ => return Err(SourceError::RateLimited),
            }
            tokio::time::sleep(wait).await;
            doublings += 1;
        }
    }
}

/// Shared read-only JSON POST helper with redirect refusal, body bound, error classification, and
/// quota backoff, usable from [`Directory`] and bounded concurrent Chrome Policy tasks.
async fn post_json_with(
    client: &Client,
    backoff_unit: Duration,
    url: Url,
    payload: &serde_json::Value,
    authorization: &header::HeaderValue,
    limit: Option<usize>,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, SourceError> {
    let mut doublings = 0;
    loop {
        let response = client
            .post(url.clone())
            .header(header::AUTHORIZATION, authorization.clone())
            .header(header::ACCEPT, "application/json")
            .json(payload)
            .send()
            .await
            .map_err(|_| SourceError::Unavailable)?;
        let status = response.status();
        let named_wait = response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .map(std::time::Duration::from_secs);
        let body = read_body_with_limit(response, limit).await;
        match status.as_u16() {
            200 => return body,
            404 => return Err(SourceError::Unavailable),
            code => match classify_http_error(code, body.as_deref().ok()) {
                HttpFailure::RetryableQuota => {}
                HttpFailure::Error(error) => {
                    log_refusal(&url, code, body.as_deref().ok(), &error);
                    return Err(error);
                }
            },
        }
        if doublings > BACKOFF_DOUBLINGS {
            return Err(SourceError::RateLimited);
        }
        let wait = named_wait.unwrap_or(backoff_unit * 2u32.pow(doublings));
        match tokio::time::Instant::now().checked_add(wait) {
            Some(resume) if resume < deadline => {}
            _ => return Err(SourceError::RateLimited),
        }
        tokio::time::sleep(wait).await;
        doublings += 1;
    }
}

/// Classification of a non-200 Google API HTTP response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpFailure {
    /// Quota / rate limit error eligible for exponential backoff retry.
    RetryableQuota,
    /// Non-retryable source error.
    Error(SourceError),
}

#[derive(Deserialize)]
struct GoogleErrorEnvelope {
    #[serde(default)]
    error: Option<GoogleErrorField>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum GoogleErrorField {
    Code(String),
    Detail(GoogleErrorDetail),
}

#[derive(Deserialize)]
struct GoogleErrorDetail {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    errors: Vec<GoogleErrorReason>,
    #[serde(default)]
    details: Vec<GoogleErrorInfo>,
}

#[derive(Deserialize)]
struct GoogleErrorReason {
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
struct GoogleErrorInfo {
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    metadata: std::collections::BTreeMap<String, serde_json::Value>,
}

/// The reason words Google gave for a refusal (`SERVICE_DISABLED`, `accessNotConfigured`,
/// `forbidden`...) and the number of the Google Cloud project it named. Free text such as
/// `message` is never read: it can name a person or a project.
fn refusal_reasons(body: &[u8]) -> (Vec<String>, Option<String>) {
    let word = |value: Option<String>| {
        value.filter(|value| {
            (1..=64).contains(&value.len())
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
    };
    let Ok(envelope) = serde_json::from_slice::<GoogleErrorEnvelope>(body) else {
        return (Vec::new(), None);
    };
    let mut project = None;
    let mut reasons: Vec<String> = match envelope.error {
        Some(GoogleErrorField::Code(code)) => word(Some(code)).into_iter().collect(),
        Some(GoogleErrorField::Detail(detail)) => {
            // `consumer` is `projects/<number>` where Google names the project.
            project = detail.details.iter().find_map(|info| {
                let number = info
                    .metadata
                    .get("consumer")?
                    .as_str()?
                    .strip_prefix("projects/")?;
                ((1..=20).contains(&number.len()) && number.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| number.to_owned())
            });
            word(detail.status)
                .into_iter()
                .chain(detail.errors.into_iter().filter_map(|e| word(e.reason)))
                .chain(detail.details.into_iter().filter_map(|e| word(e.reason)))
                .collect()
        }
        None => Vec::new(),
    };
    reasons.dedup();
    reasons.truncate(6);
    (reasons, project)
}

/// Says in the server log which Google read was refused and with which reason words, so an
/// operator can tell an API that is not enabled from an account that may not read. A path part
/// that names a person or a group is left out.
fn log_refusal(url: &Url, status: u16, body: Option<&[u8]>, error: &SourceError) {
    // The part after `users` or `groups` names one person or group, also when it is a number.
    let mut names_one = false;
    let path: String = url
        .path()
        .split('/')
        .map(|part| {
            let hidden = names_one || part.contains('@');
            names_one = matches!(part, "users" | "groups");
            if hidden { "-" } else { part }
        })
        .collect::<Vec<_>>()
        .join("/");
    let (reasons, project) = body.map(refusal_reasons).unwrap_or_default();
    let host = url.host_str().unwrap_or_default();
    if *error == SourceError::ScopeDenied && !host.is_empty() {
        refusals::record(refusals::Refusal {
            kind: refusals::kind(&reasons),
            service: host.to_owned(),
            project,
        });
    }
    tracing::warn!(
        host,
        path,
        status,
        reasons = reasons.join(","),
        outcome = ?error,
        "Google refused a read"
    );
}

/// The reason words Google gave for a refusal (`SERVICE_DISABLED`, `accessNotConfigured`,
/// `forbidden`...), for the log only. Free text such as `message` is never read: it can name a
/// person or a project.
fn refusal_reasons(body: &[u8]) -> String {
    let word = |value: Option<String>| {
        value.filter(|value| {
            (1..=64).contains(&value.len())
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
    };
    let Ok(envelope) = serde_json::from_slice::<GoogleErrorEnvelope>(body) else {
        return String::new();
    };
    let mut reasons: Vec<String> = match envelope.error {
        Some(GoogleErrorField::Code(code)) => word(Some(code)).into_iter().collect(),
        Some(GoogleErrorField::Detail(detail)) => word(detail.status)
            .into_iter()
            .chain(detail.errors.into_iter().filter_map(|e| word(e.reason)))
            .chain(detail.details.into_iter().filter_map(|e| word(e.reason)))
            .collect(),
        None => Vec::new(),
    };
    reasons.dedup();
    reasons.truncate(6);
    reasons.join(",")
}

/// Says in the server log which Google read was refused and with which reason words, so an
/// operator can tell an API that is not enabled from an account that may not read. A path part
/// with an address in it is left out.
fn log_refusal(url: &Url, status: u16, body: Option<&[u8]>, error: &SourceError) {
    let path: String = url
        .path()
        .split('/')
        .map(|part| if part.contains('@') { "-" } else { part })
        .collect::<Vec<_>>()
        .join("/");
    tracing::warn!(
        host = url.host_str().unwrap_or_default(),
        path,
        status,
        reasons = body.map(refusal_reasons).unwrap_or_default(),
        outcome = ?error,
        "Google refused a read"
    );
}

fn is_auth_error(body: &[u8]) -> bool {
    let Ok(envelope) = serde_json::from_slice::<GoogleErrorEnvelope>(body) else {
        return false;
    };
    match envelope.error {
        Some(GoogleErrorField::Code(code)) => matches!(
            code.as_str(),
            "invalid_grant" | "invalid_token" | "unauthorized_client"
        ),
        Some(GoogleErrorField::Detail(detail)) => {
            detail.status.as_deref() == Some("UNAUTHENTICATED")
                || detail.errors.iter().any(|error| {
                    matches!(
                        error.reason.as_deref(),
                        Some("authError" | "invalidCredentials" | "invalid_grant" | "expired")
                    )
                })
                || detail.details.iter().any(|info| {
                    matches!(
                        info.reason.as_deref(),
                        Some("ACCESS_TOKEN_EXPIRED" | "UNAUTHENTICATED")
                    )
                })
        }
        None => false,
    }
}

fn is_quota_error(body: &[u8]) -> bool {
    let Ok(envelope) = serde_json::from_slice::<GoogleErrorEnvelope>(body) else {
        return false;
    };
    let Some(GoogleErrorField::Detail(detail)) = envelope.error else {
        return false;
    };
    detail.status.as_deref() == Some("RESOURCE_EXHAUSTED")
        || detail.errors.iter().any(|error| {
            matches!(
                error.reason.as_deref(),
                Some(
                    "rateLimitExceeded"
                        | "userRateLimitExceeded"
                        | "quotaExceeded"
                        | "dailyLimitExceeded"
                )
            )
        })
        || detail.details.iter().any(|info| {
            matches!(
                info.reason.as_deref(),
                Some("RATE_LIMIT_EXCEEDED" | "QUOTA_EXCEEDED")
            )
        })
}

/// Strictly classifies a non-200 Google API HTTP error.
///
/// Expired or revoked credentials (`401`, `invalid_grant`, `UNAUTHENTICATED`, `authError`)
/// classify as [`SourceError::Authentication`], never as missing scope/permission. Missing
/// scopes or API refusals (`403` `PERMISSION_DENIED` / `insufficientPermissions` /
/// `ACCESS_TOKEN_SCOPE_INSUFFICIENT` / `SERVICE_DISABLED`) classify as
/// [`SourceError::ScopeDenied`]. Unknown status codes and unknown error bodies never grant
/// permission.
pub fn classify_http_error(status: u16, body: Option<&[u8]>) -> HttpFailure {
    match status {
        401 => HttpFailure::Error(SourceError::Authentication),
        429 => HttpFailure::RetryableQuota,
        403 => {
            if body.is_some_and(is_auth_error) {
                HttpFailure::Error(SourceError::Authentication)
            } else if body.is_some_and(is_quota_error) {
                HttpFailure::RetryableQuota
            } else {
                HttpFailure::Error(SourceError::ScopeDenied)
            }
        }
        400 if body.is_some_and(is_auth_error) => HttpFailure::Error(SourceError::Authentication),
        _ => HttpFailure::Error(SourceError::Unavailable),
    }
}

fn bearer(access_token: &str) -> Result<header::HeaderValue, SourceError> {
    if !(1..=MAX_TOKEN_LENGTH).contains(&access_token.len())
        || !access_token.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(SourceError::Authentication);
    }
    let mut authorization = header::HeaderValue::from_str(&format!("Bearer {access_token}"))
        .map_err(|_| SourceError::Authentication)?;
    authorization.set_sensitive(true);
    Ok(authorization)
}

/// The response body, refused when it exceeds the deployment limit (or `limit` when unset).
async fn read_body(response: reqwest::Response, limit: usize) -> Result<Vec<u8>, SourceError> {
    read_body_with_limit(
        response,
        open_compliance_core::connector_response_limit::effective_limit(Some(limit)),
    )
    .await
}

/// The response body, refused when it exceeds `limit`.
async fn read_body_with_limit(
    response: reqwest::Response,
    limit: Option<usize>,
) -> Result<Vec<u8>, SourceError> {
    use open_compliance_core::connector_response_limit::{
        BodyReadError, read_response_body_with_limit,
    };

    read_response_body_with_limit(response, None, limit)
        .await
        .map_err(|err| match err {
            BodyReadError::TooLarge => SourceError::ResponseTooLarge,
            BodyReadError::TimedOut | BodyReadError::Transport => SourceError::Unavailable,
        })
}

#[cfg(test)]
mod tests;
