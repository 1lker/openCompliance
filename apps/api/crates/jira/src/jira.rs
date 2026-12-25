//! Jira Cloud and Jira Service Management connector: a read-only HTTP `GET` API client lists
//! sampled change and access request tickets, reads their status transitions, JSM approval
//! records, and sanitized linked pull requests, and evaluates independent pre-implementation
//! approval on demand and on the schedule an operator enables. Every run keeps a full receipt that
//! replays offline.

pub mod client;
pub mod routes;
pub mod rules;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

use std::{collections::BTreeSet, fmt, io, path::PathBuf, sync::Arc, time::Duration};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{API_ORIGIN, ApiToken, ApprovalFetchError, JiraClient, RemoteLinksFetchError},
    rules::{
        AccessJudgedInputs, AccessParameters, ApprovalFetch, ChangelogFetch, CheckTarget, Inputs,
        JudgedInputs, ObservedTicket, Outcome, Parameters, Receipt, RemoteLinksFetch, SourceError,
    },
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{
        CheckResult, CoverageReason, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL, release_unrecorded},
        store,
    },
    connector_inventory::{self, CollectionState, SecretReference},
    installation_identity,
    test_settings::{self, Settings},
    ticketing_approval::{self, ConfiguredNames},
};

pub use self::rules::{
    ACCESS_CATALOG, ACCESS_JUDGE, ACCESS_PARAMETERS, ACCESS_RULE, CATALOG, JUDGE, JUDGE_V1,
    LEGACY_PERMISSION_RULES, PARAMETER_INPUTS, PARAMETERS, RULE, RULE_V1, RULES, RuleSettings,
};

/// Connector provider identity for Jira Cloud + Jira Service Management.
pub const PROVIDER: Provider = Provider::Jira;
/// Collector version recorded on every contract check run.
pub const COLLECTOR_VERSION: &str = rules::COLLECTOR_VERSION;

const WORKSPACE: &str = "OPEN_COMPLIANCE_JIRA_WORKSPACE";
const CLOUD_ID: &str = "OPEN_COMPLIANCE_JIRA_CLOUD_ID";
const TOKEN_FILE: &str = "OPEN_COMPLIANCE_JIRA_TOKEN_FILE";
const ACCOUNT_EMAIL: &str = "OPEN_COMPLIANCE_JIRA_ACCOUNT_EMAIL";
const SITE_URL: &str = "OPEN_COMPLIANCE_JIRA_SITE_URL";

/// Every Jira Cloud deployment setting; the connector is configured when any is set.
pub const SETTINGS: [&str; 5] = [WORKSPACE, CLOUD_ID, TOKEN_FILE, ACCOUNT_EMAIL, SITE_URL];

/// The Activity event recorded when an operator triggers a manual Jira Cloud run.
pub const COLLECTED: &str = "jira_collected";

/// Which Atlassian authentication mode is configured for this deployment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JiraAuthMode)]
pub enum AuthMode {
    /// Atlassian Scoped API Token sent as HTTP Basic Auth (`email:token`).
    ScopedApiToken,
    /// Atlassian OAuth 2.0 (3LO) access token sent as `Authorization: Bearer`.
    OauthBearer,
}

/// Deployment settings for one workspace's Jira Cloud + JSM connection. The token file is read
/// fresh at run time via `secret_file::read` so rotation requires no restart; neither the file
/// path, account email, nor token contents ever print in `Debug`.
pub struct Config {
    workspace: String,
    cloud_id: String,
    token_file: PathBuf,
    account_email: Option<String>,
    site_url: Option<String>,
    site_host: Option<String>,
    client: JiraClient,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("cloud_id", &self.cloud_id)
            .field("site_url", &self.site_url)
            .field("auth_mode", &self.auth_mode())
            .finish_non_exhaustive()
    }
}

impl Config {
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(header) = ApiToken::parse(value)
            .and_then(|token| token.authorization_header(self.account_email()).ok())
        else {
            return false;
        };
        self.client.probe(&header, deadline()).await.is_ok()
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// Canonical lowercase Atlassian Cloud ID UUID.
    pub fn cloud_id(&self) -> &str {
        &self.cloud_id
    }

    /// Optional display-only Jira Cloud site origin (`https://<subdomain>.atlassian.net`).
    pub fn site_url(&self) -> Option<&str> {
        self.site_url.as_deref()
    }

    /// Optional Atlassian account email used for HTTP Basic Auth with a Scoped API Token.
    pub fn account_email(&self) -> Option<&str> {
        self.account_email.as_deref()
    }

    /// Authentication mode derived from whether `OPEN_COMPLIANCE_JIRA_ACCOUNT_EMAIL` is configured.
    pub fn auth_mode(&self) -> AuthMode {
        if self.account_email.is_some() {
            AuthMode::ScopedApiToken
        } else {
            AuthMode::OauthBearer
        }
    }

    /// Human-readable target display name for contract checks.
    pub fn target_name(&self) -> String {
        match self.site_host.as_deref() {
            Some(host) => format!("Jira Cloud ({host})"),
            None => format!("Jira Cloud ({})", self.cloud_id),
        }
    }

    /// Where the Jira API token is read from; the token itself stays in memory only.
    pub fn token_file(&self) -> &std::path::Path {
        &self.token_file
    }

    /// Connector inventory secret reference for this deployment bootstrap.
    pub fn secret_reference(&self) -> SecretReference {
        SecretReference::file(self.token_file.display().to_string())
    }

    /// Reads deployment settings at startup. Returns `Ok(None)` when none of the Jira Cloud
    /// settings are present. Refuses public demo mode, approval example mode, and starting without
    /// shared OIDC.
    pub fn load(policy: &access::AccessPolicy, shared_oidc: bool) -> io::Result<Option<Arc<Self>>> {
        Self::from_settings(policy, shared_oidc, setting)
    }

    pub fn from_settings(
        policy: &access::AccessPolicy,
        shared_oidc: bool,
        read: impl Fn(&str) -> Option<String>,
    ) -> io::Result<Option<Arc<Self>>> {
        if SETTINGS.iter().all(|key| read(key).is_none()) {
            return Ok(None);
        }
        if policy.public_demo {
            return Err(io::Error::other(
                "the Jira Cloud connector is unavailable in public demo mode",
            ));
        }
        if policy.approval_example {
            return Err(io::Error::other(
                "the Jira Cloud connector is unavailable in approval example mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Jira Cloud connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let cloud_id = read(CLOUD_ID)
            .as_deref()
            .and_then(client::parse_cloud_id)
            .ok_or_else(|| {
                invalid_setting(
                    CLOUD_ID,
                    "must be the Atlassian Cloud ID UUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)",
                )
            })?;
        let token_file = read(TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    TOKEN_FILE,
                    "must name the Jira API token file on the server",
                )
            })?;
        let account_email = match read(ACCOUNT_EMAIL) {
            Some(raw) => {
                let trimmed = raw.trim().to_owned();
                if !client::valid_email(&trimmed) {
                    return Err(invalid_setting(
                        ACCOUNT_EMAIL,
                        "must be a valid Atlassian account email address",
                    ));
                }
                Some(trimmed)
            }
            None => None,
        };
        let (site_url, site_host) = match read(SITE_URL) {
            Some(raw) => {
                let (url, host) = client::parse_site_url(&raw).ok_or_else(|| {
                    invalid_setting(
                        SITE_URL,
                        "must be an https://<subdomain>.atlassian.net URL with no path, query, or fragment",
                    )
                })?;
                (Some(url), Some(host))
            }
            None => (None, None),
        };
        let origin = Url::parse(API_ORIGIN)
            .map_err(|_| io::Error::other("invalid Atlassian API gateway origin"))?;
        let client = JiraClient::new(origin, cloud_id.clone())
            .map_err(|_| io::Error::other("no HTTPS client for Jira Cloud"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            cloud_id,
            token_file,
            account_email,
            site_url,
            site_host,
            client,
        })))
    }

    /// A connector served from a local synthetic HTTP origin in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(
        workspace: &str,
        origin: Url,
        cloud_id: &str,
        token_file: PathBuf,
        account_email: Option<&str>,
        site_url: Option<&str>,
    ) -> Arc<Self> {
        let canonical_cloud_id = client::parse_cloud_id(cloud_id).expect("valid fixture cloud_id");
        let (parsed_site_url, parsed_site_host) = match site_url {
            Some(raw) => {
                let (url, host) = client::parse_site_url(raw).expect("valid fixture site_url");
                (Some(url), Some(host))
            }
            None => (None, None),
        };
        Arc::new(Self {
            workspace: workspace.to_owned(),
            cloud_id: canonical_cloud_id.clone(),
            token_file,
            account_email: account_email.map(|email| email.trim().to_owned()),
            site_url: parsed_site_url,
            site_host: parsed_site_host,
            client: JiraClient::new(origin, canonical_cloud_id).unwrap(),
        })
    }

    /// A fixture connector with a custom retry backoff unit so rate-limit tests run quickly.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_with_backoff(
        workspace: &str,
        origin: Url,
        cloud_id: &str,
        token_file: PathBuf,
        account_email: Option<&str>,
        site_url: Option<&str>,
        backoff_unit: Duration,
    ) -> Arc<Self> {
        let canonical_cloud_id = client::parse_cloud_id(cloud_id).expect("valid fixture cloud_id");
        let (parsed_site_url, parsed_site_host) = match site_url {
            Some(raw) => {
                let (url, host) = client::parse_site_url(raw).expect("valid fixture site_url");
                (Some(url), Some(host))
            }
            None => (None, None),
        };
        Arc::new(Self {
            workspace: workspace.to_owned(),
            cloud_id: canonical_cloud_id.clone(),
            token_file,
            account_email: account_email.map(|email| email.trim().to_owned()),
            site_url: parsed_site_url,
            site_host: parsed_site_host,
            client: JiraClient::new(origin, canonical_cloud_id)
                .unwrap()
                .with_backoff_unit(backoff_unit),
        })
    }
}

/// Who started a Jira Cloud run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JiraRunTrigger)]
pub enum RunTrigger {
    Scheduled,
    Manual,
}

/// Why a run failed at token load or authentication/transport before completing collection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JiraRunFailure)]
pub enum Failure {
    /// The API token file could not be read or held no usable token.
    TokenUnreadable,
    /// Jira Cloud refused the API token with HTTP 401 (invalid, expired, or revoked).
    TokenRefused,
    /// Jira Cloud rate-limited requests beyond the retry budget or run deadline.
    RateLimited,
    /// Jira Cloud was unreachable or returned a transient 5xx error.
    Unavailable,
}

impl Failure {
    fn as_str(self) -> &'static str {
        match self {
            Self::TokenUnreadable => "token_unreadable",
            Self::TokenRefused => "token_refused",
            Self::RateLimited => "rate_limited",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Summary returned after storing one completed run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunSummary {
    pub id: i64,
    pub check_id: String,
    pub access_request_check_id: Option<String>,
    pub outcome: Outcome,
    pub access_request_outcome: Option<Outcome>,
    pub complete: bool,
}

/// What one run read from Jira Cloud and JSM before storing to PostgreSQL.
pub struct Collected {
    pub started_at: DateTime<Utc>,
    pub settings: Settings,
    pub access_settings: Settings,
    pub receipt: Receipt,
    pub(crate) judged: JudgedInputs,
    pub(crate) access_judged: AccessJudgedInputs,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

fn push_scope(scopes: &mut Vec<String>, scope: &str) {
    if !scopes.iter().any(|existing| existing == scope) {
        scopes.push(scope.to_owned());
    }
}

fn empty_inputs(observed_at: DateTime<Utc>) -> Inputs {
    Inputs {
        observed_at,
        queried: false,
        listing_error: None,
        missing_scopes: Vec::new(),
        unseen_projects: Vec::new(),
        unknown_names: Vec::new(),
        names_unread: None,
        tickets: Vec::new(),
    }
}

fn set_transient_failure(failure: &mut Option<Failure>, candidate: Failure) {
    if failure.is_none() {
        *failure = Some(candidate);
    }
}

struct CollectSpec<'a> {
    project_keys: &'a [String],
    issue_types: &'a [String],
    target_statuses: &'a [String],
    approved_statuses: &'a [String],
    standard_lookback_days: u32,
    collection_lookback_days: u32,
    emergency_label: Option<&'a str>,
    fetch_remote_links: bool,
    started_at: DateTime<Utc>,
    deadline: tokio::time::Instant,
}

#[derive(Default)]
struct CollectState {
    auth_revoked: bool,
    issue_linking_disabled: bool,
    failure: Option<Failure>,
}

async fn collect_tickets(
    config: &Config,
    auth: &reqwest::header::HeaderValue,
    spec: &CollectSpec<'_>,
    state: &mut CollectState,
    inputs: &mut Inputs,
) {
    inputs.queried = true;
    let configured_types = ConfiguredNames::new(spec.issue_types.iter().map(String::as_str));
    // Jira refuses a whole search that names an issue type it does not have, so the types are
    // looked up first, and the unknown ones are named and left out. The search uses Jira's spelling.
    let mut issue_types = spec.issue_types.to_vec();
    if !issue_types.is_empty() {
        match config
            .client
            .listed_names(auth, client::NameKind::IssueType, spec.deadline)
            .await
        {
            Ok(listed) => {
                issue_types = listed
                    .into_iter()
                    .filter(|name| {
                        spec.issue_types
                            .iter()
                            .any(|configured| ticketing_approval::same_name(configured, name))
                    })
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                inputs.unknown_names.extend(
                    spec.issue_types
                        .iter()
                        .filter(|name| {
                            !issue_types
                                .iter()
                                .any(|known| ticketing_approval::same_name(known, name))
                        })
                        .cloned(),
                );
            }
            Err(error) => inputs.names_unread = Some(error),
        }
    }
    let no_known_type = issue_types.is_empty() && !spec.issue_types.is_empty();
    // Read before the search and left out of it: Jira may refuse a search that names a project
    // the account cannot browse, and then nothing would say which one.
    let mut listing = match config
        .client
        .unseen_projects(auth, spec.project_keys, spec.deadline)
        .await
    {
        Ok(unseen) => {
            let visible: Vec<String> = spec
                .project_keys
                .iter()
                .filter(|key| {
                    !unseen
                        .iter()
                        .any(|gone| gone.eq_ignore_ascii_case(key.trim()))
                })
                .cloned()
                .collect();
            inputs.unseen_projects = unseen;
            if visible.is_empty() || no_known_type {
                client::Listing {
                    items: Vec::new(),
                    error: None,
                }
            } else {
                let jql = client::build_jql(&visible, &issue_types, spec.collection_lookback_days);
                config.client.search_issues(auth, &jql, spec.deadline).await
            }
        }
        Err(error) => client::Listing {
            items: Vec::new(),
            error: Some(error),
        },
    };
    inputs.listing_error = listing.error;

    match inputs.listing_error {
        Some(SourceError::Authentication) => {
            state.auth_revoked = true;
            state.failure = Some(Failure::TokenRefused);
        }
        Some(SourceError::ScopeDenied) => {
            push_scope(&mut inputs.missing_scopes, rules::WORK_SCOPE);
        }
        Some(SourceError::RateLimited) if listing.items.is_empty() => {
            set_transient_failure(&mut state.failure, Failure::RateLimited);
        }
        Some(SourceError::Unavailable) if listing.items.is_empty() => {
            set_transient_failure(&mut state.failure, Failure::Unavailable);
        }
        _ => {}
    }

    let project_set: BTreeSet<String> = spec.project_keys.iter().cloned().collect();
    let type_set: BTreeSet<String> = spec.issue_types.iter().cloned().collect();
    let target_status_set: BTreeSet<String> = spec.target_statuses.iter().cloned().collect();
    let standard_fetch_window_start =
        ticketing_approval::window_from_days(spec.started_at, Some(spec.standard_lookback_days));
    let emergency_fetch_window_start =
        ticketing_approval::window_from_days(spec.started_at, Some(spec.collection_lookback_days));
    let widened_for_emergency = spec.collection_lookback_days > spec.standard_lookback_days
        && spec.emergency_label.is_some();
    let standard_updated_cutoff = standard_fetch_window_start
        .and_then(|start| start.checked_sub_signed(ChronoDuration::days(1)));

    let configured_statuses = ConfiguredNames::new(
        spec.target_statuses
            .iter()
            .chain(spec.approved_statuses)
            .map(String::as_str),
    );
    let configured_label = ConfiguredNames::new(spec.emergency_label);
    let mut unseen_statuses: BTreeSet<String> = target_status_set
        .iter()
        .chain(spec.approved_statuses)
        .cloned()
        .collect();
    for listed in &mut listing.items {
        configured_types.adopt(&mut listed.issue_type);
        configured_statuses.adopt(&mut listed.current_status);
        for label in &mut listed.labels {
            configured_label.adopt(label);
        }
        unseen_statuses.remove(&rules::normalize_token(&listed.current_status));
    }

    for listed in listing.items {
        let proj_norm = listed.project_key.trim().to_ascii_lowercase();
        if !project_set.contains(&proj_norm) {
            continue;
        }
        let type_norm = listed.issue_type.trim().to_ascii_lowercase();
        if !type_set.is_empty() && !type_set.contains(&type_norm) {
            continue;
        }
        let is_emergency =
            ticketing_approval::matched_emergency_label(&listed.labels, spec.emergency_label)
                .is_some();
        if widened_for_emergency
            && !is_emergency
            && standard_updated_cutoff
                .is_some_and(|cutoff| listed.updated_at.is_some_and(|updated| updated < cutoff))
        {
            continue;
        }

        if state.auth_revoked {
            inputs.tickets.push(ObservedTicket {
                issue_id: listed.issue_id,
                key: listed.key,
                project_key: listed.project_key,
                project_type_key: listed.project_type_key,
                issue_type: listed.issue_type,
                labels: listed.labels,
                title: listed.title,
                current_status: listed.current_status,
                created_at: listed.created_at,
                updated_at: listed.updated_at,
                requester: listed.requester,
                changelog: ChangelogFetch::Error {
                    error: SourceError::Authentication,
                },
                approvals: ApprovalFetch::NotRequested,
                remote_links: RemoteLinksFetch::NotRequested,
            });
            continue;
        }

        let changelog = match config
            .client
            .issue_changelog(auth, &listed.key, spec.deadline)
            .await
        {
            Ok(mut transitions) => {
                for transition in &mut transitions {
                    for status in [&mut transition.from_status, &mut transition.to_status]
                        .into_iter()
                        .flatten()
                    {
                        configured_statuses.adopt(status);
                    }
                }
                ChangelogFetch::Ok { transitions }
            }
            Err(error) => {
                if error == SourceError::ScopeDenied {
                    push_scope(&mut inputs.missing_scopes, rules::WORK_SCOPE);
                } else if error == SourceError::Authentication {
                    state.auth_revoked = true;
                    state.failure = Some(Failure::TokenRefused);
                }
                ChangelogFetch::Error { error }
            }
        };

        let mut approvals = ApprovalFetch::NotRequested;
        let mut remote_links = RemoteLinksFetch::NotRequested;
        let ticket_fetch_window_start = if is_emergency {
            emergency_fetch_window_start
        } else {
            standard_fetch_window_start
        };

        if let ChangelogFetch::Ok { transitions } = &changelog
            && rules::has_implementation_entry_since(
                transitions,
                &listed.current_status,
                listed.created_at,
                &target_status_set,
                ticket_fetch_window_start,
            )
        {
            let is_service_desk = listed
                .project_type_key
                .as_deref()
                .map(rules::normalize_token)
                .as_deref()
                == Some("service_desk");
            if is_service_desk {
                approvals = match config
                    .client
                    .issue_approvals(auth, &listed.key, spec.deadline)
                    .await
                {
                    Ok(records) => ApprovalFetch::Ok { records },
                    Err(ApprovalFetchError::NotServiceDeskRequest) => {
                        ApprovalFetch::NotServiceDeskRequest
                    }
                    Err(ApprovalFetchError::Source(error)) => {
                        if error == SourceError::ScopeDenied {
                            push_scope(&mut inputs.missing_scopes, rules::SERVICEDESK_SCOPE);
                        } else if error == SourceError::Authentication {
                            state.auth_revoked = true;
                            state.failure = Some(Failure::TokenRefused);
                        }
                        ApprovalFetch::Error { error }
                    }
                };
            }

            if spec.fetch_remote_links && !state.auth_revoked {
                remote_links = if state.issue_linking_disabled {
                    RemoteLinksFetch::IssueLinkingDisabled
                } else {
                    match config
                        .client
                        .issue_remote_links(auth, &listed.key, spec.deadline)
                        .await
                    {
                        Ok(links) => RemoteLinksFetch::Ok { links },
                        Err(RemoteLinksFetchError::IssueLinkingDisabled) => {
                            state.issue_linking_disabled = true;
                            RemoteLinksFetch::IssueLinkingDisabled
                        }
                        Err(RemoteLinksFetchError::Source(error)) => {
                            if error == SourceError::ScopeDenied {
                                push_scope(&mut inputs.missing_scopes, rules::WORK_SCOPE);
                            } else if error == SourceError::Authentication {
                                state.auth_revoked = true;
                                state.failure = Some(Failure::TokenRefused);
                            }
                            RemoteLinksFetch::Error { error }
                        }
                    }
                };
            }
        }

        if let ChangelogFetch::Ok { transitions } = &changelog {
            for transition in transitions {
                if let Some(status) = &transition.to_status {
                    unseen_statuses.remove(&rules::normalize_token(status));
                }
            }
        }

        inputs.tickets.push(ObservedTicket {
            issue_id: listed.issue_id,
            key: listed.key,
            project_key: listed.project_key,
            project_type_key: listed.project_type_key,
            issue_type: listed.issue_type,
            labels: listed.labels,
            title: listed.title,
            current_status: listed.current_status,
            created_at: listed.created_at,
            updated_at: listed.updated_at,
            requester: listed.requester,
            changelog,
            approvals,
            remote_links,
        });
    }

    // A Service Management ticket is judged by its approval record, never by an approved status.
    if !inputs
        .tickets
        .iter()
        .any(|ticket| ticket.approval_rule() == Some(rules::ApprovalRule::WorkflowStatusTransition))
    {
        unseen_statuses.retain(|status| target_status_set.contains(status));
    }

    // A status on no ticket that was read may be one nobody uses yet, or a misspelled one: then
    // tickets were left out, or an approval was missed.
    if unseen_statuses.is_empty() || inputs.listing_error.is_some() || state.auth_revoked {
        return;
    }
    match config
        .client
        .listed_names(auth, client::NameKind::Status, spec.deadline)
        .await
    {
        Ok(listed) => {
            inputs
                .unknown_names
                .extend(unseen_statuses.into_iter().filter(|name| {
                    !listed
                        .iter()
                        .any(|known| ticketing_approval::same_name(known, name))
                }));
        }
        Err(error) => inputs.names_unread = Some(error),
    }
}

/// Order-independent proven-scope invariant across both change and access-request queries in the
/// same run: never report a scope as missing when another call in the same run already proved it
/// granted.
fn normalize_proven_scopes(change: &mut Inputs, access: &mut Inputs) {
    let inputs_prove_work = |inp: &Inputs| -> bool {
        inp.queried
            && (inp.listing_error.is_none()
                || inp.tickets.iter().any(|ticket| {
                    matches!(ticket.changelog, ChangelogFetch::Ok { .. })
                        || matches!(ticket.remote_links, RemoteLinksFetch::Ok { .. })
                }))
    };
    let inputs_prove_jsm = |inp: &Inputs| -> bool {
        inp.tickets
            .iter()
            .any(|ticket| matches!(ticket.approvals, ApprovalFetch::Ok { .. }))
    };

    let work_scope_proven = inputs_prove_work(change) || inputs_prove_work(access);
    let servicedesk_scope_proven = inputs_prove_jsm(change) || inputs_prove_jsm(access);

    for inputs in [change, access] {
        if work_scope_proven {
            inputs
                .missing_scopes
                .retain(|scope| scope != rules::WORK_SCOPE);
            if inputs.listing_error == Some(SourceError::ScopeDenied) {
                inputs.listing_error = Some(SourceError::Unavailable);
            }
            for ticket in &mut inputs.tickets {
                if matches!(
                    ticket.changelog,
                    ChangelogFetch::Error {
                        error: SourceError::ScopeDenied
                    }
                ) {
                    ticket.changelog = ChangelogFetch::Error {
                        error: SourceError::Unavailable,
                    };
                }
                if matches!(
                    ticket.remote_links,
                    RemoteLinksFetch::Error {
                        error: SourceError::ScopeDenied
                    }
                ) {
                    ticket.remote_links = RemoteLinksFetch::Error {
                        error: SourceError::Unavailable,
                    };
                }
            }
        }
        if servicedesk_scope_proven {
            inputs
                .missing_scopes
                .retain(|scope| scope != rules::SERVICEDESK_SCOPE);
            for ticket in &mut inputs.tickets {
                if matches!(
                    ticket.approvals,
                    ApprovalFetch::Error {
                        error: SourceError::ScopeDenied
                    }
                ) {
                    ticket.approvals = ApprovalFetch::Error {
                        error: SourceError::Unavailable,
                    };
                }
            }
        }
        inputs.missing_scopes.sort();
        inputs.missing_scopes.dedup();
    }
}

/// Performs one Jira Cloud + JSM collection without database access for the change-approval rule
/// (leaving access-request settings unset), evaluating under `settings` within `deadline`.
pub async fn observe(
    config: &Config,
    settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    observe_all(
        config,
        &RuleSettings {
            change: settings.clone(),
            access: Settings::defaults(rules::ACCESS_PARAMETERS.parameters),
        },
        deadline,
    )
    .await
}

/// Performs one Jira Cloud + JSM collection without database access across both the change-approval
/// and access-request-approval rules within `deadline`, reading the token file once.
pub async fn observe_all(
    config: &Config,
    settings: &RuleSettings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut change_inputs = empty_inputs(started_at);
    let mut access_inputs = empty_inputs(started_at);

    let token = open_compliance_connectors::saved_settings::credential(
        Provider::Jira,
        TOKEN_FILE,
        &config.token_file,
        ApiToken::parse,
    )
    .await;

    let mut state = CollectState::default();
    let mut probe: Option<Result<(), SourceError>> = None;
    let change_params = Parameters::from_settings(&settings.change).normalized();
    let access_params = AccessParameters::from_settings(&settings.access).normalized();
    let change_ready =
        change_params.blocking_keys().is_empty() && change_params.overlapping_statuses().is_empty();
    let access_ready =
        access_params.blocking_keys().is_empty() && access_params.overlapping_statuses().is_empty();

    match token {
        None => {
            change_inputs.listing_error = Some(SourceError::Authentication);
            access_inputs.listing_error = Some(SourceError::Authentication);
            state.failure = Some(Failure::TokenUnreadable);
        }
        Some(token) => {
            // With no test set up yet the run still makes one small read: it proves the credential
            // and the site, so the connection is not left unchecked. Nothing goes into the inputs.
            if !(change_ready || access_ready) {
                match token.authorization_header(config.account_email()) {
                    Err(_) => state.failure = Some(Failure::TokenUnreadable),
                    Ok(auth) => {
                        let answer = config.client.probe(&auth, deadline).await;
                        match answer {
                            Err(SourceError::Authentication) => {
                                state.failure = Some(Failure::TokenRefused);
                            }
                            Err(SourceError::RateLimited) => {
                                set_transient_failure(&mut state.failure, Failure::RateLimited);
                            }
                            Err(SourceError::Unavailable) => {
                                set_transient_failure(&mut state.failure, Failure::Unavailable);
                            }
                            _ => {}
                        }
                        probe = Some(answer);
                    }
                }
            }
            if change_ready || access_ready {
                match token.authorization_header(config.account_email()) {
                    Err(_) => {
                        change_inputs.listing_error = Some(SourceError::Authentication);
                        access_inputs.listing_error = Some(SourceError::Authentication);
                        state.failure = Some(Failure::TokenUnreadable);
                    }
                    Ok(auth) => {
                        if change_ready {
                            let project_keys = change_params.project_keys.as_deref().unwrap_or(&[]);
                            let issue_types = change_params.issue_types.as_deref().unwrap_or(&[]);
                            let implemented_statuses =
                                change_params.implemented_statuses.as_deref().unwrap_or(&[]);
                            let standard_lookback_days = change_params.lookback_days.unwrap_or(1);
                            let collection_lookback_days =
                                change_params.effective_collection_days().unwrap_or(1);
                            let emergency_label = change_params
                                .retrospective_approval_days
                                .and(change_params.emergency_label.as_deref());
                            collect_tickets(
                                config,
                                &auth,
                                &CollectSpec {
                                    project_keys,
                                    issue_types,
                                    target_statuses: implemented_statuses,
                                    approved_statuses: change_params
                                        .approved_statuses
                                        .as_deref()
                                        .unwrap_or(&[]),
                                    standard_lookback_days,
                                    collection_lookback_days,
                                    emergency_label,
                                    fetch_remote_links: true,
                                    started_at,
                                    deadline,
                                },
                                &mut state,
                                &mut change_inputs,
                            )
                            .await;
                        }

                        if access_ready {
                            if state.auth_revoked {
                                access_inputs.queried = true;
                                access_inputs.listing_error = Some(SourceError::Authentication);
                            } else {
                                let project_keys =
                                    access_params.project_keys.as_deref().unwrap_or(&[]);
                                let issue_types =
                                    access_params.issue_types.as_deref().unwrap_or(&[]);
                                let granted_statuses =
                                    access_params.granted_statuses.as_deref().unwrap_or(&[]);
                                let lookback_days = access_params.lookback_days.unwrap_or(1);
                                collect_tickets(
                                    config,
                                    &auth,
                                    &CollectSpec {
                                        project_keys,
                                        issue_types,
                                        target_statuses: granted_statuses,
                                        approved_statuses: access_params
                                            .approved_statuses
                                            .as_deref()
                                            .unwrap_or(&[]),
                                        standard_lookback_days: lookback_days,
                                        collection_lookback_days: lookback_days,
                                        emergency_label: None,
                                        fetch_remote_links: false,
                                        started_at,
                                        deadline,
                                    },
                                    &mut state,
                                    &mut access_inputs,
                                )
                                .await;
                            }
                        }

                        normalize_proven_scopes(&mut change_inputs, &mut access_inputs);
                    }
                }
            }
        }
    }

    let observed_at = Utc::now().max(started_at);
    change_inputs.observed_at = observed_at;
    access_inputs.observed_at = observed_at;
    let mut health = rules::run_health_all(&change_inputs, Some(&access_inputs), state.failure);
    // Neither test was ready, so the inputs say nothing about the connection: the one small read does.
    if health.state == HealthState::Configured {
        match probe {
            Some(Ok(())) => health.state = HealthState::Verified,
            Some(Err(SourceError::ScopeDenied)) => {
                health = HealthChange {
                    state: HealthState::Degraded,
                    reason: Some(CoverageReason::MissingPermission),
                };
            }
            Some(Err(_)) => {
                health = HealthChange {
                    state: HealthState::Degraded,
                    reason: Some(CoverageReason::SourceUnavailable),
                };
            }
            None => {}
        }
    }
    let (receipt, judged, access_judged) = Receipt::build_with_access(
        change_inputs,
        &settings.change,
        access_inputs,
        &settings.access,
    );
    Collected {
        started_at,
        settings: settings.change.clone(),
        access_settings: settings.access.clone(),
        receipt,
        judged,
        access_judged,
        failure: state.failure,
        health,
    }
}

/// Reads test settings for both Jira rules from PostgreSQL, releases the connection, and performs
/// one Jira Cloud + JSM collection over HTTP.
pub async fn collect(
    pool: &PgPool,
    config: &Config,
    deadline: tokio::time::Instant,
) -> Result<Collected, sqlx::Error> {
    let settings = {
        let mut connection = pool.acquire().await?;
        let change =
            test_settings::resolve(&mut connection, &config.workspace, &rules::PARAMETERS).await?;
        let access = test_settings::resolve(
            &mut connection,
            &config.workspace,
            &rules::ACCESS_PARAMETERS,
        )
        .await?;
        RuleSettings { change, access }
    };
    Ok(observe_all(config, &settings, deadline).await)
}

#[derive(Debug)]
pub enum RunError {
    Disconnected,
    Superseded,
    Store,
}

impl From<sqlx::Error> for RunError {
    fn from(_: sqlx::Error) -> Self {
        Self::Store
    }
}

impl From<store::StoreError> for RunError {
    fn from(_: store::StoreError) -> Self {
        Self::Store
    }
}

/// Deadline for a run holding the schedule lease.
pub fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// A run's hold on the workspace's schedule row; only the newest claim may record.
#[derive(Clone, Debug)]
pub struct Claim {
    pub(crate) workspace: String,
    pub(crate) fence: i64,
}

/// Whether a run finished without a connection or provider gap. A check left undecided only by
/// an unset or overlapping test setting does not mark the run incomplete.
pub(crate) fn run_complete(
    collected: &Collected,
    change_result: &CheckResult,
    access_result: Option<&CheckResult>,
) -> bool {
    collected.failure.is_none()
        && change_result
            .collection()
            .coverage
            .complete_for_connection()
        && access_result.is_none_or(|result| result.collection().coverage.complete_for_connection())
}

/// Stores one run in the caller's transaction: both contract check records (change approvals and
/// access-request approvals), connection health, full receipt, and for a manual run its Activity
/// event. Refuses recording if the connector was disconnected while the run read.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: RunTrigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<RunSummary, RunError> {
    if connector_inventory::disconnected_held(connection, &config.workspace, PROVIDER).await? {
        return Err(RunError::Disconnected);
    }
    let receipt = &collected.receipt;
    let target_name = config.target_name();
    let target = CheckTarget {
        workspace: &config.workspace,
        target_id: config.cloud_id(),
        target_name: &target_name,
        started_at: collected.started_at,
    };
    let result = rules::result_with_judged(
        target,
        &receipt.inputs,
        &receipt.assessment,
        &collected.judged,
        &collected.settings,
    );
    let access_result = receipt.access_requests.as_ref().map(|access| {
        rules::access_result_with_judged(
            target,
            &access.inputs,
            &access.assessment,
            &collected.access_judged,
            &collected.access_settings,
        )
    });
    let check_id = store::record(connection, &config.workspace, &result).await?;
    let access_request_check_id = match access_result.as_ref() {
        Some(access_res) => Some(store::record(connection, &config.workspace, access_res).await?),
        None => None,
    };
    health::record_change(connection, &config.workspace, PROVIDER, collected.health).await?;
    let complete = run_complete(&collected, &result, access_result.as_ref());
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO jira_runs (workspace_id, cloud_id, trigger,
             requested_by_member_id, started_at, finished_at, outcome, complete, failure,
             check_id, access_request_check_id, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(config.cloud_id())
    .bind(match trigger {
        RunTrigger::Scheduled => "scheduled",
        RunTrigger::Manual => "manual",
    })
    .bind(member)
    .bind(collected.started_at)
    .bind(receipt.inputs.observed_at)
    .bind(result.outcome().as_str())
    .bind(complete)
    .bind(collected.failure.map(Failure::as_str))
    .bind(&check_id)
    .bind(&access_request_check_id)
    .bind(Json(receipt))
    .fetch_one(&mut *connection)
    .await?;
    if let Some(member) = member {
        access::event(
            connection,
            &config.workspace,
            member,
            COLLECTED,
            Some(&check_id),
        )
        .await?;
    }
    Ok(RunSummary {
        id,
        check_id,
        access_request_check_id,
        outcome: receipt.assessment.outcome,
        access_request_outcome: receipt
            .access_requests
            .as_ref()
            .map(|access| access.assessment.outcome),
        complete,
    })
}

/// Whether the latest recorded run for `(workspace, cloud_id)` reached a decided outcome
/// (`passed` or `failed`) for `rule_id`, covered the upstream collection scope of that rule's
/// current settings, and replaying its stored receipt under those settings still reaches a decided
/// outcome (`passed` or `failed`).
pub async fn rule_scope_decided(
    connection: &mut PgConnection,
    workspace: &str,
    cloud_id: &str,
    rule_id: &str,
) -> Result<bool, sqlx::Error> {
    let row = sqlx::query_scalar::<_, Json<serde_json::Value>>(
        "SELECT receipt
         FROM jira_runs
         WHERE workspace_id = $1 AND cloud_id = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(cloud_id)
    .fetch_optional(&mut *connection)
    .await?;
    let Some(Json(raw_receipt)) = row else {
        return Ok(false);
    };
    let Ok(receipt) = serde_json::from_value::<Receipt>(raw_receipt) else {
        return Ok(false);
    };
    match rule_id {
        rules::RULE_ID => {
            if !matches!(
                receipt.assessment.outcome,
                Outcome::Passed | Outcome::Failed
            ) {
                return Ok(false);
            }
            let settings =
                test_settings::resolve(connection, workspace, &rules::PARAMETERS).await?;
            Ok(receipt.decided_under(&settings))
        }
        rules::ACCESS_RULE_ID => {
            let Some(access) = receipt.access_requests.as_ref() else {
                return Ok(false);
            };
            if !matches!(access.assessment.outcome, Outcome::Passed | Outcome::Failed) {
                return Ok(false);
            }
            let settings =
                test_settings::resolve(connection, workspace, &rules::ACCESS_PARAMETERS).await?;
            Ok(access.decided_under(&settings))
        }
        _ => Ok(false),
    }
}

/// The enabled schedule interval in hours for `workspace`, if any.
pub async fn interval_hours(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<i32>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT interval_hours FROM jira_check_schedules
         WHERE workspace_id = $1 AND enabled",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

/// Current recorded connection health for `workspace`.
pub async fn health(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<HealthState, sqlx::Error> {
    health::current(connection, workspace, PROVIDER).await
}

/// Executes one claimed run and records it if it still holds the newest claim fence; releases its
/// own lease on every exit path.
pub async fn run(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
    trigger: RunTrigger,
    member: Option<&str>,
) -> Result<RunSummary, RunError> {
    let recorded = async {
        let mut connection = pool.acquire().await?;
        let state = connector_inventory::collection_state(
            &mut connection,
            &config.workspace,
            PROVIDER,
            true,
        )
        .await?;
        if state == CollectionState::Disconnected {
            return Err(RunError::Disconnected);
        }
        drop(connection);
        let collected = collect(pool, config, deadline).await?;
        let mut tx = pool.begin().await?;
        if !lock_claim(&mut tx, claim).await? {
            return Err(RunError::Superseded);
        }
        let summary = store_run(&mut tx, config, trigger, member, collected).await?;
        release(&mut tx, claim).await?;
        tx.commit().await?;
        Ok(summary)
    }
    .await;
    if recorded.is_err() {
        release_unrecorded(pool, PROVIDER, &claim.workspace, claim.fence).await;
    }
    recorded
}

/// Executes a claimed manual run on behalf of `member`.
pub async fn run_now(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
    member: &str,
) -> Result<RunSummary, RunError> {
    run(
        pool,
        config,
        claim,
        deadline,
        RunTrigger::Manual,
        Some(member),
    )
    .await
}

/// Runs a claimed collection with failures logged; a failed run is recorded and the schedule
/// continues.
pub async fn run_logged(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
    trigger: RunTrigger,
    member: Option<&str>,
) {
    match run(pool, config, claim, deadline, trigger, member).await {
        Ok(_) | Err(RunError::Disconnected) => {}
        Err(RunError::Superseded) => {
            tracing::warn!(
                "Jira Cloud run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("Jira Cloud run could not be recorded"),
    }
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = jira_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when enabled, due, not paused on a restored installation, and
/// no run currently holds the lease.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE jira_check_schedules
         SET {TAKE}, next_due_at = statement_timestamp() + make_interval(hours => interval_hours)
         WHERE workspace_id = $2 AND enabled AND next_due_at <= statement_timestamp()
           AND (lease_until IS NULL OR lease_until <= statement_timestamp())
         RETURNING claim_fence"
    )))
    .bind(f64::from(LEASE_SECONDS))
    .bind(workspace)
    .fetch_optional(&mut *tx)
    .await?
    .map(|fence| Claim {
        workspace: workspace.to_owned(),
        fence,
    });
    tx.commit().await?;
    Ok(claim)
}

/// Takes the lease for a manual run in the caller's transaction; returns `None` while another run
/// holds the lease.
pub async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    Ok(crate::connector_contract::schedule::claim_manual(
        connection,
        crate::connector_contract::Provider::Jira,
        workspace,
    )
    .await?
    .map(|fence| Claim {
        workspace: workspace.to_owned(),
        fence,
    }))
}

async fn lock_claim(connection: &mut PgConnection, claim: &Claim) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM jira_check_schedules
         WHERE workspace_id = $1 AND claim_fence = $2
         FOR UPDATE",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .fetch_optional(connection)
    .await?
    .is_some())
}

async fn release(connection: &mut PgConnection, claim: &Claim) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE jira_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}

/// Background scheduler loop: polls the workspace's schedule and runs due checks while connected.
pub async fn schedule(pool: PgPool, config: Arc<Config>) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    loop {
        tick.tick().await;
        let disconnected = match pool.acquire().await {
            Ok(mut connection) => connector_inventory::collection_state(
                &mut connection,
                &config.workspace,
                PROVIDER,
                true,
            )
            .await
            .map(|state| state == CollectionState::Disconnected),
            Err(error) => Err(error),
        };
        match disconnected {
            Ok(true) => continue,
            Ok(false) => {}
            Err(_) => {
                tracing::error!("Jira Cloud connection state could not be read");
                continue;
            }
        }
        let deadline = deadline();
        match claim_due(&pool, &config.workspace).await {
            Ok(Some(claim)) => {
                run_logged(
                    &pool,
                    &config,
                    &claim,
                    deadline,
                    RunTrigger::Scheduled,
                    None,
                )
                .await;
            }
            Ok(None) => {}
            Err(_) => tracing::error!("Jira Cloud schedule could not be read"),
        }
    }
}

#[cfg(test)]
mod tests;
