//! Linear connector: a read-only GraphQL client verifies the workspace organization slug, resolves
//! accessible teams, lists sampled change and access request issues, reads their workflow state
//! transitions and sanitized linked pull requests, and evaluates independent pre-implementation
//! approval on demand and on the schedule an operator enables. Supports both OAuth 2.0
//! `client_credentials` apps (`POST https://api.linear.app/oauth/token`) and backwards-compatible
//! OAuth 2.0 bearer token files. Every run keeps a full receipt that replays offline.

pub mod auth;
pub mod client;
pub mod routes;
pub mod rules;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
use url::Url;
use utoipa::ToSchema;

use self::{
    auth::{
        AuthSession, CLIENT_ID, CLIENT_SECRET_FILE, ClientSecret, ORGANIZATION, TOKEN_FILE,
        TokenFailure, WORKSPACE, valid_client_id,
    },
    client::{API_ORIGIN, AccessibleTeams, ApiToken, FirstPage, LinearClient, TeamsError},
    rules::{
        AccessJudgedInputs, AccessParameters, AttachmentsFetch, HistoryFetch, Inputs, JudgedInputs,
        ObservedTicket, Outcome, Parameters, Receipt, SourceError,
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

pub use self::{
    auth::{AuthMode, Credentials, SETTINGS},
    rules::{
        ACCESS_CATALOG, ACCESS_JUDGE, ACCESS_PARAMETERS, ACCESS_RULE, CATALOG, JUDGE, JUDGE_V1,
        JUDGE_V2, PARAMETER_INPUTS, PARAMETERS, RULE, RULE_V1, RULE_V2, RULES, RuleSettings,
    },
};

/// Connector provider identity for Linear.
pub const PROVIDER: Provider = Provider::Linear;
/// Collector version recorded on every contract check run.
pub const COLLECTOR_VERSION: &str = rules::COLLECTOR_VERSION;

/// The Activity event recorded when an operator triggers a manual Linear run.
pub const COLLECTED: &str = "linear_collected";

/// Deployment settings for one workspace's Linear connection. Credential files are read fresh at
/// run time via `secret_file::read` so rotation requires no restart; neither file paths nor
/// secret contents ever print in `Debug`.
pub struct Config {
    workspace: String,
    organization: String,
    credentials: Credentials,
    client: LinearClient,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("organization", &self.organization)
            .field("auth_mode", &self.credentials.mode())
            .finish_non_exhaustive()
    }
}

impl Config {
    /// Check the submitted credential with the configured client and target only.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let until = deadline();
        let secret;
        let mut auth = match &self.credentials {
            Credentials::TokenFile { .. } => {
                let Some(header) =
                    ApiToken::parse(value).and_then(|token| token.authorization_header().ok())
                else {
                    return false;
                };
                AuthSession::from_static(header)
            }
            Credentials::OauthApp { client_id, .. } => {
                let Some(parsed) = ClientSecret::parse(value) else {
                    return false;
                };
                secret = parsed;
                let Ok(token) = self
                    .client
                    .request_oauth_token(client_id, &secret, until)
                    .await
                else {
                    return false;
                };
                AuthSession::from_oauth(client_id, &secret, token)
            }
        };
        self.client
            .list_accessible_teams(&mut auth, &self.organization, until)
            .await
            .is_ok()
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// Canonical lowercase Linear organization `urlKey` slug.
    pub fn organization(&self) -> &str {
        &self.organization
    }

    /// Human-readable target display name for contract checks.
    pub fn target_name(&self) -> String {
        format!("Linear ({})", self.organization)
    }

    /// Server-side authentication mode (`TokenFile` or `OauthApp`).
    pub const fn auth_mode(&self) -> AuthMode {
        self.credentials.mode()
    }

    /// Server-side credentials configuration (internal; paths never emitted in HTTP or `Debug`).
    pub fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    /// Connector inventory secret reference for this deployment bootstrap.
    pub fn secret_reference(&self) -> SecretReference {
        SecretReference::file(self.credentials.file_path_string())
    }

    /// Reads deployment settings at startup. Returns `Ok(None)` when none of the Linear settings
    /// are present. Refuses public demo mode, approval example mode, and starting without shared
    /// OIDC.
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
                "the Linear connector is unavailable in public demo mode",
            ));
        }
        if policy.approval_example {
            return Err(io::Error::other(
                "the Linear connector is unavailable in approval example mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Linear connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let organization = read(ORGANIZATION)
            .as_deref()
            .and_then(client::parse_organization)
            .ok_or_else(|| {
                invalid_setting(
                    ORGANIZATION,
                    "must be the Linear organization urlKey slug (lowercase ASCII letters, digits, and hyphens, max 64 characters)",
                )
            })?;

        let token_file_raw = read(TOKEN_FILE);
        let client_id_raw = read(CLIENT_ID);
        let client_secret_raw = read(CLIENT_SECRET_FILE);

        let has_token_file = token_file_raw.is_some();
        let has_oauth = client_id_raw.is_some() || client_secret_raw.is_some();

        if has_token_file && has_oauth {
            return Err(io::Error::other(format!(
                "{TOKEN_FILE} and {CLIENT_ID}/{CLIENT_SECRET_FILE} are both set; keep one and remove the other: either the API key, or the client ID with its client secret"
            )));
        }
        if !has_token_file && !has_oauth {
            return Err(io::Error::other(format!(
                "set {TOKEN_FILE} or both {CLIENT_ID} and {CLIENT_SECRET_FILE}"
            )));
        }

        let credentials = if let Some(raw_file) = token_file_raw {
            let file = raw_file.trim().to_owned();
            if file.is_empty() {
                return Err(invalid_setting(
                    TOKEN_FILE,
                    "must name the Linear OAuth token file on the server",
                ));
            }
            Credentials::TokenFile {
                file: PathBuf::from(file),
            }
        } else {
            let client_id = client_id_raw
                .map(|id| id.trim().to_owned())
                .filter(|id| valid_client_id(id))
                .ok_or_else(|| {
                    invalid_setting(
                        CLIENT_ID,
                        "must be the Linear OAuth 2.0 app client ID with no whitespace",
                    )
                })?;
            let client_secret_file = client_secret_raw
                .map(|file| file.trim().to_owned())
                .filter(|file| !file.is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| {
                    invalid_setting(
                        CLIENT_SECRET_FILE,
                        "must name the Linear OAuth 2.0 client secret file on the server",
                    )
                })?;
            Credentials::OauthApp {
                client_id,
                client_secret_file,
            }
        };

        let origin = Url::parse(API_ORIGIN)
            .map_err(|_| io::Error::other("invalid Linear GraphQL API origin"))?;
        let client = LinearClient::new(origin)
            .map_err(|_| io::Error::other("no HTTPS client for Linear"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            organization,
            credentials,
            client,
        })))
    }

    /// A bearer-token-file connector served from a local synthetic HTTP origin in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(
        workspace: &str,
        origin: Url,
        organization: &str,
        token_file: PathBuf,
    ) -> Arc<Self> {
        let canonical_org =
            client::parse_organization(organization).expect("valid fixture organization");
        Arc::new(Self {
            workspace: workspace.to_owned(),
            organization: canonical_org,
            credentials: Credentials::TokenFile { file: token_file },
            client: LinearClient::new(origin).unwrap(),
        })
    }

    /// A bearer-token-file fixture connector with a custom retry backoff unit so rate-limit tests
    /// run quickly.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_with_backoff(
        workspace: &str,
        origin: Url,
        organization: &str,
        token_file: PathBuf,
        backoff_unit: Duration,
    ) -> Arc<Self> {
        let canonical_org =
            client::parse_organization(organization).expect("valid fixture organization");
        Arc::new(Self {
            workspace: workspace.to_owned(),
            organization: canonical_org,
            credentials: Credentials::TokenFile { file: token_file },
            client: LinearClient::new(origin)
                .unwrap()
                .with_backoff_unit(backoff_unit),
        })
    }

    /// An OAuth 2.0 `client_credentials` connector served from a local synthetic HTTP origin in
    /// tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_oauth(
        workspace: &str,
        origin: Url,
        organization: &str,
        client_id: &str,
        client_secret_file: PathBuf,
    ) -> Arc<Self> {
        let canonical_org =
            client::parse_organization(organization).expect("valid fixture organization");
        Arc::new(Self {
            workspace: workspace.to_owned(),
            organization: canonical_org,
            credentials: Credentials::OauthApp {
                client_id: client_id.to_owned(),
                client_secret_file,
            },
            client: LinearClient::new(origin).unwrap(),
        })
    }
}

/// Who started a Linear run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = LinearRunTrigger)]
pub enum RunTrigger {
    Scheduled,
    Manual,
}

/// Why a run failed at token load or authentication/transport before completing collection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = LinearRunFailure)]
pub enum Failure {
    /// The token file or client secret file could not be read or held no usable credential.
    TokenUnreadable,
    /// Linear refused the OAuth token or `client_credentials` app credentials (HTTP 401 /
    /// `AUTHENTICATION_ERROR` / refused grant) or `organization.urlKey` did not match
    /// `OPEN_COMPLIANCE_LINEAR_ORGANIZATION`.
    TokenRefused,
    /// Linear rate-limited requests (HTTP 429 / `RATELIMITED`) beyond the retry budget or deadline.
    RateLimited,
    /// Linear was unreachable or returned a transient 5xx error.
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

/// What one run read from Linear before storing to PostgreSQL.
pub struct Collected {
    pub started_at: DateTime<Utc>,
    pub settings: Settings,
    pub access_settings: Settings,
    pub receipt: Receipt,
    pub(crate) judged: JudgedInputs,
    pub(crate) access_judged: Option<AccessJudgedInputs>,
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
        missing_teams: Vec::new(),
        unknown_names: Vec::new(),
        names_unread: None,
        organization_mismatch: false,
        tickets: Vec::new(),
    }
}

fn set_transient_failure(failure: &mut Option<Failure>, candidate: Failure) {
    if failure.is_none() {
        *failure = Some(candidate);
    }
}

enum LoadedCredential<'a> {
    Static(ApiToken),
    Oauth {
        client_id: &'a str,
        secret: ClientSecret,
    },
}

struct CollectContext<'a> {
    config: &'a Config,
    started_at: DateTime<Utc>,
    deadline: tokio::time::Instant,
}

struct IssueFilter<'a> {
    team_keys: &'a [String],
    ticket_labels: &'a [String],
    standard_lookback_days: u32,
    collection_days: u32,
    emergency_label: Option<&'a str>,
    /// Implemented (change) or access-granted states: an issue that never reaches one is not
    /// judged, so its pull request attachments are not read further.
    target_states: &'a [String],
    approved_states: &'a [String],
    domain: ticketing_approval::ApprovalDomain,
}

struct IssueCollectSink<'a> {
    auth_revoked: &'a mut bool,
    inputs: &'a mut Inputs,
    failure: &'a mut Option<Failure>,
}

struct CollectionSink<'a> {
    change_inputs: &'a mut Inputs,
    access_inputs: &'a mut Inputs,
    failure: &'a mut Option<Failure>,
}

async fn collect_issues_with_auth(
    ctx: &CollectContext<'_>,
    auth: &mut AuthSession<'_>,
    accessible: &AccessibleTeams,
    filter: IssueFilter<'_>,
    sink: IssueCollectSink<'_>,
) {
    sink.inputs.queried = true;
    let team_ids = match accessible.resolve_keys(filter.team_keys) {
        Ok(ids) => ids,
        Err(missing) => {
            sink.inputs.missing_teams = missing;
            sink.inputs.listing_error = Some(SourceError::ScopeDenied);
            return;
        }
    };

    let skew = ChronoDuration::seconds(i64::from(LEASE_SECONDS));
    let standard_window_start =
        ticketing_approval::window_from_days(ctx.started_at, Some(filter.standard_lookback_days));
    let updated_after =
        ticketing_approval::window_from_days(ctx.started_at, Some(filter.collection_days))
            .and_then(|start| start.checked_sub_signed(skew))
            .unwrap_or(ctx.started_at);
    let widened_for_emergency =
        filter.collection_days > filter.standard_lookback_days && filter.emergency_label.is_some();
    let standard_updated_cutoff =
        standard_window_start.and_then(|start| start.checked_sub_signed(skew));

    let listing = ctx
        .config
        .client
        .list_issues(auth, &team_ids, updated_after, filter.domain, ctx.deadline)
        .await;
    sink.inputs.listing_error = listing.error;

    match listing.error {
        Some(SourceError::Authentication) => {
            *sink.auth_revoked = true;
            *sink.failure = Some(Failure::TokenRefused);
        }
        Some(SourceError::ScopeDenied) => {
            push_scope(&mut sink.inputs.missing_scopes, rules::READ_SCOPE);
        }
        Some(SourceError::RateLimited) if listing.items.is_empty() => {
            set_transient_failure(sink.failure, Failure::RateLimited);
        }
        Some(SourceError::Unavailable) if listing.items.is_empty() => {
            set_transient_failure(sink.failure, Failure::Unavailable);
        }
        _ => {}
    }

    let team_set: BTreeSet<String> = filter.team_keys.iter().cloned().collect();
    let label_set: BTreeSet<String> = filter.ticket_labels.iter().cloned().collect();
    let target_set: BTreeSet<String> = filter.target_states.iter().cloned().collect();

    let mut unseen_labels = label_set.clone();
    let mut unseen_states: BTreeSet<String> = target_set
        .iter()
        .chain(filter.approved_states)
        .cloned()
        .collect();
    let configured_labels = ConfiguredNames::new(
        filter
            .ticket_labels
            .iter()
            .map(String::as_str)
            .chain(filter.emergency_label),
    );
    let configured_states = ConfiguredNames::new(
        filter
            .target_states
            .iter()
            .chain(filter.approved_states)
            .map(String::as_str),
    );
    let mut kept = Vec::new();
    for mut listed in listing.items {
        configured_states.adopt(&mut listed.current_state);
        for label in &mut listed.labels {
            configured_labels.adopt(label);
            unseen_labels.remove(&label.trim().to_ascii_lowercase());
        }
        unseen_states.remove(&listed.current_state.trim().to_ascii_lowercase());
        let team_norm = listed.team_key.trim().to_ascii_lowercase();
        if !team_set.contains(&team_norm) {
            continue;
        }
        if !label_set.is_empty()
            && !listed
                .labels
                .iter()
                .any(|label| label_set.contains(&label.trim().to_ascii_lowercase()))
        {
            continue;
        }
        let is_emergency =
            ticketing_approval::matched_emergency_label(&listed.labels, filter.emergency_label)
                .is_some();
        if widened_for_emergency
            && !is_emergency
            && standard_updated_cutoff
                .is_some_and(|cutoff| listed.updated_at.is_some_and(|updated| updated < cutoff))
        {
            continue;
        }
        kept.push(listed);
    }

    // The listing carries each issue's first history page; only issues with more history ask
    // again, many at a time.
    let pending: Vec<(String, String)> = kept
        .iter()
        .filter_map(|listed| match &listed.history {
            Ok(FirstPage {
                next_cursor: Some(cursor),
                ..
            }) => Some((listed.issue_id.clone(), cursor.clone())),
            _ => None,
        })
        .collect();
    let mut remaining = if pending.is_empty() || *sink.auth_revoked {
        BTreeMap::new()
    } else {
        ctx.config
            .client
            .remaining_histories(auth, pending, filter.domain, ctx.deadline)
            .await
    };

    for listed in kept {
        let mut history = if *sink.auth_revoked {
            HistoryFetch::Error {
                error: SourceError::Authentication,
            }
        } else {
            match listed.history {
                Err(error) => HistoryFetch::Error { error },
                Ok(first) => {
                    let mut events = first.items;
                    let rest = match first.next_cursor {
                        Some(_) => remaining
                            .remove(&listed.issue_id)
                            .unwrap_or(Err(SourceError::PaginationGap)),
                        None => Ok(Vec::new()),
                    };
                    match rest {
                        Ok(more) => {
                            let mut transitions = Vec::new();
                            let mut assignments = Vec::new();
                            events.extend(more);
                            for event in events {
                                match event {
                                    client::HistoryEvent::State(state) => transitions.push(state),
                                    client::HistoryEvent::Assignment(change) => {
                                        assignments.push(change)
                                    }
                                }
                            }
                            assignments.sort_by_key(|change| change.created_at);
                            transitions.sort_by(|a, b| {
                                (a.created_at, &a.from_state, &a.to_state).cmp(&(
                                    b.created_at,
                                    &b.from_state,
                                    &b.to_state,
                                ))
                            });
                            HistoryFetch::Ok {
                                transitions,
                                assignments: (filter.domain
                                    == ticketing_approval::ApprovalDomain::Change)
                                    .then_some(assignments),
                            }
                        }
                        Err(error) => HistoryFetch::Error { error },
                    }
                }
            }
        };

        if let HistoryFetch::Ok { transitions, .. } = &mut history {
            for transition in transitions {
                for state in [&mut transition.from_state, &mut transition.to_state]
                    .into_iter()
                    .flatten()
                {
                    configured_states.adopt(state);
                }
            }
        }

        // Pull request links matter only on an issue that is judged: one that reached a target
        // state, or whose history could not be read.
        let judged = match &history {
            HistoryFetch::Ok { transitions, .. } => {
                rules::reaches_target(transitions, &listed.current_state, &target_set)
            }
            HistoryFetch::Error { .. } => true,
        };
        let attachments = if filter.domain != ticketing_approval::ApprovalDomain::Change
            || !judged
            || *sink.auth_revoked
        {
            AttachmentsFetch::NotRequested
        } else {
            match listed.attachments {
                Err(error) => AttachmentsFetch::Error { error },
                Ok(first) => {
                    ctx.config
                        .client
                        .remaining_attachments(auth, &listed.issue_id, first, ctx.deadline)
                        .await
                }
            }
        };

        for err in [
            match history {
                HistoryFetch::Error { error } => Some(error),
                HistoryFetch::Ok { .. } => None,
            },
            match attachments {
                AttachmentsFetch::Error { error } => Some(error),
                AttachmentsFetch::NotRequested | AttachmentsFetch::Ok { .. } => None,
            },
        ]
        .into_iter()
        .flatten()
        {
            if err == SourceError::ScopeDenied {
                push_scope(&mut sink.inputs.missing_scopes, rules::READ_SCOPE);
            } else if err == SourceError::Authentication {
                *sink.auth_revoked = true;
                *sink.failure = Some(Failure::TokenRefused);
            }
        }

        if let HistoryFetch::Ok { transitions, .. } = &history {
            for transition in transitions {
                if let Some(state) = &transition.to_state {
                    unseen_states.remove(&state.trim().to_ascii_lowercase());
                }
            }
        }

        sink.inputs.tickets.push(ObservedTicket {
            issue_id: listed.issue_id,
            identifier: listed.identifier,
            team_key: listed.team_key,
            labels: listed.labels,
            title: listed.title,
            current_state: listed.current_state,
            created_at: listed.created_at,
            completed_at: listed.completed_at,
            requester: listed.requester,
            assignee: listed.assignee,
            history,
            attachments,
        });
    }

    // A name on no issue that was read may be one nobody uses yet, or a misspelled one: then
    // issues were left out, or an approval was missed.
    for (kind, names) in [
        (client::NameKind::Label, unseen_labels),
        (client::NameKind::State, unseen_states),
    ] {
        if names.is_empty() || sink.inputs.listing_error.is_some() || *sink.auth_revoked {
            continue;
        }
        match ctx
            .config
            .client
            .unknown_names(auth, kind, names, ctx.deadline)
            .await
        {
            Ok(unknown) => sink.inputs.unknown_names.extend(unknown),
            Err(error) => sink.inputs.names_unread = Some(error),
        }
    }
}

async fn collect_all_with_auth(
    ctx: &CollectContext<'_>,
    auth: &mut AuthSession<'_>,
    change_params: Option<&Parameters>,
    access_params: Option<&AccessParameters>,
    sink: &mut CollectionSink<'_>,
) -> Result<(), Option<SourceError>> {
    let accessible = match ctx
        .config
        .client
        .list_accessible_teams(auth, ctx.config.organization(), ctx.deadline)
        .await
    {
        Ok(accessible) => accessible,
        Err(TeamsError::OrganizationMismatch) => {
            if change_params.is_some() {
                sink.change_inputs.queried = true;
                sink.change_inputs.organization_mismatch = true;
                sink.change_inputs.listing_error = Some(SourceError::Authentication);
            }
            if access_params.is_some() {
                sink.access_inputs.queried = true;
                sink.access_inputs.organization_mismatch = true;
                sink.access_inputs.listing_error = Some(SourceError::Authentication);
            }
            *sink.failure = Some(Failure::TokenRefused);
            return Err(None);
        }
        Err(TeamsError::Source(error)) => {
            if change_params.is_some() {
                sink.change_inputs.queried = true;
                sink.change_inputs.listing_error = Some(error);
                if error == SourceError::ScopeDenied {
                    push_scope(&mut sink.change_inputs.missing_scopes, rules::READ_SCOPE);
                }
            }
            if access_params.is_some() {
                sink.access_inputs.queried = true;
                sink.access_inputs.listing_error = Some(error);
                if error == SourceError::ScopeDenied {
                    push_scope(&mut sink.access_inputs.missing_scopes, rules::READ_SCOPE);
                }
            }
            match error {
                SourceError::Authentication => {
                    *sink.failure = Some(Failure::TokenRefused);
                }
                SourceError::RateLimited => {
                    set_transient_failure(sink.failure, Failure::RateLimited);
                }
                SourceError::Unavailable => {
                    set_transient_failure(sink.failure, Failure::Unavailable);
                }
                SourceError::ScopeDenied
                | SourceError::PaginationGap
                | SourceError::InvalidResponse
                | SourceError::ResponseTooLarge => {}
            }
            return Err(Some(error));
        }
    };

    let mut auth_revoked = false;

    if let Some(params) = change_params {
        let team_keys = params.team_keys.as_deref().unwrap_or(&[]);
        let ticket_labels = params.ticket_labels.as_deref().unwrap_or(&[]);
        let standard_lookback_days = params.lookback_days.unwrap_or(1);
        let collection_days = params.effective_collection_days().unwrap_or(1);
        let emergency_label = params
            .emergency_label
            .as_deref()
            .filter(|label| !label.trim().is_empty());
        collect_issues_with_auth(
            ctx,
            auth,
            &accessible,
            IssueFilter {
                team_keys,
                ticket_labels,
                standard_lookback_days,
                collection_days,
                emergency_label,
                target_states: params.implemented_states.as_deref().unwrap_or(&[]),
                approved_states: params.approved_states.as_deref().unwrap_or(&[]),
                domain: ticketing_approval::ApprovalDomain::Change,
            },
            IssueCollectSink {
                auth_revoked: &mut auth_revoked,
                inputs: sink.change_inputs,
                failure: sink.failure,
            },
        )
        .await;
    }

    if let Some(params) = access_params {
        if auth_revoked {
            sink.access_inputs.queried = true;
            sink.access_inputs.listing_error = Some(SourceError::Authentication);
        } else {
            let team_keys = params.team_keys.as_deref().unwrap_or(&[]);
            let ticket_labels = params.ticket_labels.as_deref().unwrap_or(&[]);
            let collection_days = params.lookback_days.unwrap_or(1);
            collect_issues_with_auth(
                ctx,
                auth,
                &accessible,
                IssueFilter {
                    team_keys,
                    ticket_labels,
                    standard_lookback_days: collection_days,
                    collection_days,
                    emergency_label: None,
                    target_states: params.granted_states.as_deref().unwrap_or(&[]),
                    approved_states: params.approved_states.as_deref().unwrap_or(&[]),
                    domain: ticketing_approval::ApprovalDomain::AccessRequest,
                },
                IssueCollectSink {
                    auth_revoked: &mut auth_revoked,
                    inputs: sink.access_inputs,
                    failure: sink.failure,
                },
            )
            .await;
        }
    }
    Ok(())
}

/// Performs one Linear GraphQL collection without database access for the change-approval rule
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

/// Performs one Linear GraphQL collection without database access across both the change-approval
/// and access-request-approval rules within `deadline`, sharing one credential load, OAuth
/// session, and accessible-teams listing.
pub async fn observe_all(
    config: &Config,
    settings: &RuleSettings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut change_inputs = empty_inputs(started_at);
    let mut access_inputs = empty_inputs(started_at);

    let loaded = match &config.credentials {
        Credentials::TokenFile { file } => open_compliance_connectors::saved_settings::credential(
            Provider::Linear,
            TOKEN_FILE,
            file,
            ApiToken::parse,
        )
        .await
        .map(LoadedCredential::Static),
        Credentials::OauthApp {
            client_id,
            client_secret_file,
        } => open_compliance_connectors::saved_settings::credential(
            Provider::Linear,
            CLIENT_SECRET_FILE,
            client_secret_file,
            ClientSecret::parse,
        )
        .await
        .map(|secret| LoadedCredential::Oauth {
            client_id: client_id.as_str(),
            secret,
        }),
    };

    let mut failure = None;
    let mut reached = None;
    let change_params = Parameters::from_settings(&settings.change).normalized();
    let access_params = AccessParameters::from_settings(&settings.access).normalized();
    let change_ready =
        change_params.blocking_keys().is_empty() && change_params.overlapping_states().is_empty();
    let access_ready =
        access_params.blocking_keys().is_empty() && access_params.overlapping_states().is_empty();

    match loaded {
        None => {
            change_inputs.listing_error = Some(SourceError::Authentication);
            access_inputs.listing_error = Some(SourceError::Authentication);
            failure = Some(Failure::TokenUnreadable);
        }
        Some(credential) => {
            // With no test set up yet the run still lists the teams once: that one read proves the
            // credential and the organization, so the connection is not left unchecked.
            {
                let active_change = change_ready.then_some(&change_params);
                let active_access = access_ready.then_some(&access_params);
                let ctx = CollectContext {
                    config,
                    started_at,
                    deadline,
                };
                match credential {
                    LoadedCredential::Static(token) => match token.authorization_header() {
                        Err(_) => {
                            change_inputs.listing_error = Some(SourceError::Authentication);
                            access_inputs.listing_error = Some(SourceError::Authentication);
                            failure = Some(Failure::TokenUnreadable);
                        }
                        Ok(header) => {
                            let mut auth = AuthSession::from_static(header);
                            let mut sink = CollectionSink {
                                change_inputs: &mut change_inputs,
                                access_inputs: &mut access_inputs,
                                failure: &mut failure,
                            };
                            reached = Some(
                                collect_all_with_auth(
                                    &ctx,
                                    &mut auth,
                                    active_change,
                                    active_access,
                                    &mut sink,
                                )
                                .await,
                            );
                        }
                    },
                    LoadedCredential::Oauth { client_id, secret } => {
                        match config
                            .client
                            .request_oauth_token(client_id, &secret, deadline)
                            .await
                        {
                            Ok(oauth_token) => {
                                let mut auth =
                                    AuthSession::from_oauth(client_id, &secret, oauth_token);
                                let mut sink = CollectionSink {
                                    change_inputs: &mut change_inputs,
                                    access_inputs: &mut access_inputs,
                                    failure: &mut failure,
                                };
                                reached = Some(
                                    collect_all_with_auth(
                                        &ctx,
                                        &mut auth,
                                        active_change,
                                        active_access,
                                        &mut sink,
                                    )
                                    .await,
                                );
                            }
                            Err(TokenFailure::Refused) => {
                                if change_ready {
                                    change_inputs.listing_error = Some(SourceError::Authentication);
                                }
                                if access_ready {
                                    access_inputs.listing_error = Some(SourceError::Authentication);
                                }
                                failure = Some(Failure::TokenRefused);
                            }
                            Err(TokenFailure::ScopeDenied) => {
                                reached = Some(Err(Some(SourceError::ScopeDenied)));
                                if change_ready {
                                    change_inputs.queried = true;
                                    change_inputs.listing_error = Some(SourceError::ScopeDenied);
                                    push_scope(
                                        &mut change_inputs.missing_scopes,
                                        rules::READ_SCOPE,
                                    );
                                }
                                if access_ready {
                                    access_inputs.queried = true;
                                    access_inputs.listing_error = Some(SourceError::ScopeDenied);
                                    push_scope(
                                        &mut access_inputs.missing_scopes,
                                        rules::READ_SCOPE,
                                    );
                                }
                            }
                            Err(TokenFailure::RateLimited) => {
                                if change_ready {
                                    change_inputs.listing_error = Some(SourceError::RateLimited);
                                }
                                if access_ready {
                                    access_inputs.listing_error = Some(SourceError::RateLimited);
                                }
                                failure = Some(Failure::RateLimited);
                            }
                            Err(TokenFailure::Unavailable) => {
                                if change_ready {
                                    change_inputs.listing_error = Some(SourceError::Unavailable);
                                }
                                if access_ready {
                                    access_inputs.listing_error = Some(SourceError::Unavailable);
                                }
                                failure = Some(Failure::Unavailable);
                            }
                            Err(TokenFailure::ResponseTooLarge) => {
                                if change_ready {
                                    change_inputs.listing_error =
                                        Some(SourceError::ResponseTooLarge);
                                }
                                if access_ready {
                                    access_inputs.listing_error =
                                        Some(SourceError::ResponseTooLarge);
                                }
                                failure = Some(Failure::Unavailable);
                            }
                        }
                    }
                }
            }
        }
    }

    for inputs in [&mut change_inputs, &mut access_inputs] {
        inputs.missing_scopes.sort();
        inputs.missing_scopes.dedup();
        inputs.missing_teams.sort();
        inputs.missing_teams.dedup();
    }
    let observed_at = Utc::now().max(started_at);
    change_inputs.observed_at = observed_at;
    access_inputs.observed_at = observed_at;
    let mut health = rules::run_health_all(&change_inputs, Some(&access_inputs), failure);
    // Neither test was ready, so the inputs say nothing about the connection: the one team listing does.
    if health.state == HealthState::Configured {
        match reached {
            Some(Ok(())) => health.state = HealthState::Verified,
            Some(Err(Some(SourceError::ScopeDenied))) => {
                health = HealthChange {
                    state: HealthState::Degraded,
                    reason: Some(CoverageReason::MissingPermission),
                };
            }
            Some(Err(Some(_))) => {
                health = HealthChange {
                    state: HealthState::Degraded,
                    reason: Some(CoverageReason::SourceUnavailable),
                };
            }
            Some(Err(None)) | None => {}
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
        access_judged: Some(access_judged),
        failure,
        health,
    }
}

/// Reads test settings for both Linear rules from PostgreSQL, releases the connection, and
/// performs one Linear collection over HTTPS.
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
    let target = rules::CheckTarget {
        workspace: &config.workspace,
        target_id: config.organization(),
        target_name: &target_name,
    };
    let result = rules::result_with_judged(
        target,
        &receipt.inputs,
        &receipt.assessment,
        &collected.judged,
        &collected.settings,
        collected.started_at,
    );
    let access_result = receipt
        .access_requests
        .as_ref()
        .zip(collected.access_judged.as_ref())
        .map(|(access, access_judged)| {
            rules::access_result_with_judged(
                target,
                &access.inputs,
                &access.assessment,
                access_judged,
                &collected.access_settings,
                collected.started_at,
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
        "INSERT INTO linear_runs (workspace_id, organization, trigger,
             requested_by_member_id, started_at, finished_at, outcome, complete, failure,
             check_id, access_request_check_id, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(config.organization())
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

/// Whether the latest recorded run for `(workspace, organization)` reached a decided outcome
/// (`passed` or `failed`) for `rule_id`, covered the upstream collection scope of that rule's
/// current settings, and replaying its stored receipt under those settings still reaches a decided
/// outcome (`passed` or `failed`).
pub async fn rule_scope_decided(
    connection: &mut PgConnection,
    workspace: &str,
    organization: &str,
    rule_id: &str,
) -> Result<bool, sqlx::Error> {
    let row = sqlx::query_scalar::<_, Json<serde_json::Value>>(
        "SELECT receipt
         FROM linear_runs
         WHERE workspace_id = $1 AND organization = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(organization)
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
            Ok(receipt_decides_under(&receipt, &settings))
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

/// Pure helper for [`rule_scope_decided`]: returns true only when `receipt` was collected over a
/// scope that covers `settings` AND replaying `receipt` under `settings` reaches a decided outcome
/// (`passed` or `failed`).
pub(crate) fn receipt_decides_under(receipt: &Receipt, settings: &Settings) -> bool {
    if receipt.rule_version != rules::RULE_VERSION {
        return false;
    }
    let requested = Parameters::from_settings(settings).normalized();
    if !ticketing_approval::rule_version_supports_emergency_settings(
        &receipt.rule_version,
        rules::RULE_VERSION_V1,
        requested.emergency_label.as_deref(),
        requested.retrospective_approval_days,
    ) {
        return false;
    }
    if !receipt.parameters.covers(&requested) {
        return false;
    }
    receipt
        .replay_with_settings(settings)
        .is_ok_and(|assessment| matches!(assessment.outcome, Outcome::Passed | Outcome::Failed))
}

/// The enabled schedule interval in hours for `workspace`, if any.
pub async fn interval_hours(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<i32>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT interval_hours FROM linear_check_schedules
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

/// Executes a claimed scheduled run.
pub async fn run_scheduled(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
) -> Result<RunSummary, RunError> {
    run(pool, config, claim, deadline, RunTrigger::Scheduled, None).await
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
                "Linear run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("Linear run could not be recorded"),
    }
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = linear_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when enabled, due, not paused on a restored installation, and
/// no run currently holds the lease.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE linear_check_schedules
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
        crate::connector_contract::Provider::Linear,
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
        "SELECT true FROM linear_check_schedules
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
        "UPDATE linear_check_schedules SET lease_until = NULL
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
                tracing::error!("Linear connection state could not be read");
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
            Err(_) => tracing::error!("Linear schedule could not be read"),
        }
    }
}

#[cfg(test)]
mod tests;
