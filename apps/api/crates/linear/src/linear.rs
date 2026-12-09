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

use std::{collections::BTreeSet, fmt, io, path::PathBuf, sync::Arc, time::Duration};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
use url::Url;
use utoipa::ToSchema;

use self::{
    auth::{
        AuthSession, CLIENT_ID, CLIENT_SECRET_FILE, ClientSecret, ORGANIZATION, TOKEN_FILE,
        TokenFailure, WORKSPACE, read_client_secret_file, valid_client_id,
    },
    client::{API_ORIGIN, ApiToken, LinearClient, TeamsError},
    rules::{
        AttachmentsFetch, HistoryFetch, Inputs, ObservedTicket, Outcome, Parameters, Receipt,
        SourceError,
    },
};
use crate::{
    access,
    config::setting,
    connector_contract::{
        CheckResult, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
        store,
    },
    connector_inventory::{self, CollectionState, SecretReference},
    installation_identity, secret_file,
    test_settings::{self, Settings},
};

pub use self::{
    auth::{AuthMode, Credentials, SETTINGS},
    rules::{CATALOG, JUDGE, JUDGE_V1, PARAMETER_INPUTS, PARAMETERS, RULE, RULE_V1},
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

fn invalid(key: &str, problem: &str) -> io::Error {
    io::Error::other(format!("{key} {problem}"))
}

impl Config {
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
            .ok_or_else(|| invalid(WORKSPACE, "must name the workspace that owns the connector"))?;
        let organization = read(ORGANIZATION)
            .as_deref()
            .and_then(client::parse_organization)
            .ok_or_else(|| {
                invalid(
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
                "{TOKEN_FILE} and {CLIENT_ID}/{CLIENT_SECRET_FILE} are both set; configure either an OAuth bearer token file or an OAuth client_credentials app, not both"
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
                return Err(invalid(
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
                    invalid(
                        CLIENT_ID,
                        "must be the Linear OAuth 2.0 app client ID with no whitespace",
                    )
                })?;
            let client_secret_file = client_secret_raw
                .map(|file| file.trim().to_owned())
                .filter(|file| !file.is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| {
                    invalid(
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

    /// An OAuth 2.0 `client_credentials` fixture connector with custom retry backoff for fast
    /// rate-limit tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_oauth_with_backoff(
        workspace: &str,
        origin: Url,
        organization: &str,
        client_id: &str,
        client_secret_file: PathBuf,
        backoff_unit: Duration,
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
            client: LinearClient::new(origin)
                .unwrap()
                .with_backoff_unit(backoff_unit),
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
    /// The OAuth token file or client secret file could not be read, held no usable credential,
    /// or held a `lin_api_` Personal API Key.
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
    pub outcome: Outcome,
    pub complete: bool,
}

/// What one run read from Linear before storing to PostgreSQL.
pub struct Collected {
    pub started_at: DateTime<Utc>,
    pub settings: Settings,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

fn push_scope(scopes: &mut Vec<String>, scope: &str) {
    if !scopes.iter().any(|existing| existing == scope) {
        scopes.push(scope.to_owned());
    }
}

enum LoadedCredential<'a> {
    Static(ApiToken),
    Oauth {
        client_id: &'a str,
        secret: ClientSecret,
    },
}

async fn collect_with_auth(
    config: &Config,
    auth: &mut AuthSession<'_>,
    parameters: &Parameters,
    started_at: DateTime<Utc>,
    deadline: tokio::time::Instant,
    inputs: &mut Inputs,
    failure: &mut Option<Failure>,
) {
    inputs.queried = true;
    let team_keys = parameters.team_keys.as_deref().unwrap_or(&[]);
    let ticket_labels = parameters.ticket_labels.as_deref().unwrap_or(&[]);
    let lookback_days = parameters.lookback_days.unwrap_or(1);

    match config
        .client
        .resolve_teams(auth, config.organization(), team_keys, deadline)
        .await
    {
        Err(TeamsError::OrganizationMismatch) => {
            inputs.organization_mismatch = true;
            inputs.listing_error = Some(SourceError::Authentication);
            *failure = Some(Failure::TokenRefused);
        }
        Err(TeamsError::MissingTeams(missing)) => {
            inputs.missing_teams = missing;
            inputs.listing_error = Some(SourceError::ScopeDenied);
        }
        Err(TeamsError::Source(error)) => {
            inputs.listing_error = Some(error);
            match error {
                SourceError::Authentication => {
                    *failure = Some(Failure::TokenRefused);
                }
                SourceError::ScopeDenied => {
                    push_scope(&mut inputs.missing_scopes, rules::READ_SCOPE);
                }
                SourceError::RateLimited => {
                    *failure = Some(Failure::RateLimited);
                }
                SourceError::Unavailable => {
                    *failure = Some(Failure::Unavailable);
                }
                SourceError::PaginationGap | SourceError::InvalidResponse => {}
            }
        }
        Ok(resolved) => {
            let window = ChronoDuration::try_days(i64::from(lookback_days))
                .unwrap_or_else(ChronoDuration::zero);
            let skew = ChronoDuration::seconds(i64::from(LEASE_SECONDS));
            let updated_after = started_at
                .checked_sub_signed(window)
                .and_then(|start| start.checked_sub_signed(skew))
                .unwrap_or(started_at);

            let listing = config
                .client
                .list_issues(auth, &resolved.team_ids, updated_after, deadline)
                .await;
            inputs.listing_error = listing.error;

            let mut auth_revoked = false;
            match listing.error {
                Some(SourceError::Authentication) => {
                    auth_revoked = true;
                    *failure = Some(Failure::TokenRefused);
                }
                Some(SourceError::ScopeDenied) => {
                    push_scope(&mut inputs.missing_scopes, rules::READ_SCOPE);
                }
                Some(SourceError::RateLimited) if listing.items.is_empty() => {
                    *failure = Some(Failure::RateLimited);
                }
                Some(SourceError::Unavailable) if listing.items.is_empty() => {
                    *failure = Some(Failure::Unavailable);
                }
                _ => {}
            }

            let team_set: BTreeSet<String> = team_keys.iter().cloned().collect();
            let label_set: BTreeSet<String> = ticket_labels.iter().cloned().collect();

            for listed in listing.items {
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

                if auth_revoked {
                    inputs.tickets.push(ObservedTicket {
                        issue_id: listed.issue_id,
                        identifier: listed.identifier,
                        team_key: listed.team_key,
                        labels: listed.labels,
                        title: listed.title,
                        current_state: listed.current_state,
                        created_at: listed.created_at,
                        completed_at: listed.completed_at,
                        requester: listed.requester,
                        history: HistoryFetch::Error {
                            error: SourceError::Authentication,
                        },
                        attachments: AttachmentsFetch::NotRequested,
                    });
                    continue;
                }

                let details = config
                    .client
                    .issue_details(auth, &listed.issue_id, deadline)
                    .await;

                for err in [
                    match details.history {
                        HistoryFetch::Error { error } => Some(error),
                        HistoryFetch::Ok { .. } => None,
                    },
                    match details.attachments {
                        AttachmentsFetch::Error { error } => Some(error),
                        AttachmentsFetch::NotRequested | AttachmentsFetch::Ok { .. } => None,
                    },
                ]
                .into_iter()
                .flatten()
                {
                    if err == SourceError::ScopeDenied {
                        push_scope(&mut inputs.missing_scopes, rules::READ_SCOPE);
                    } else if err == SourceError::Authentication {
                        auth_revoked = true;
                        *failure = Some(Failure::TokenRefused);
                    }
                }

                inputs.tickets.push(ObservedTicket {
                    issue_id: listed.issue_id,
                    identifier: listed.identifier,
                    team_key: listed.team_key,
                    labels: listed.labels,
                    title: listed.title,
                    current_state: listed.current_state,
                    created_at: listed.created_at,
                    completed_at: listed.completed_at,
                    requester: listed.requester,
                    history: details.history,
                    attachments: details.attachments,
                });
            }
        }
    }
}

/// Performs one Linear GraphQL collection without database access, evaluating under `settings`
/// within `deadline`.
pub async fn observe(
    config: &Config,
    settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        observed_at: started_at,
        queried: false,
        listing_error: None,
        missing_scopes: Vec::new(),
        missing_teams: Vec::new(),
        organization_mismatch: false,
        tickets: Vec::new(),
    };

    let loaded = match &config.credentials {
        Credentials::TokenFile { file } => secret_file::read(file)
            .await
            .ok()
            .and_then(|buffer| ApiToken::parse(buffer.as_str()))
            .map(LoadedCredential::Static),
        Credentials::OauthApp {
            client_id,
            client_secret_file,
        } => read_client_secret_file(client_secret_file)
            .await
            .map(|secret| LoadedCredential::Oauth {
                client_id: client_id.as_str(),
                secret,
            }),
    };

    let mut failure = None;
    let parameters = Parameters::from_settings(settings).normalized();

    match loaded {
        None => {
            inputs.listing_error = Some(SourceError::Authentication);
            failure = Some(Failure::TokenUnreadable);
        }
        Some(credential) => {
            if parameters.blocking_keys().is_empty() && parameters.overlapping_states().is_empty() {
                match credential {
                    LoadedCredential::Static(token) => match token.authorization_header() {
                        Err(_) => {
                            inputs.listing_error = Some(SourceError::Authentication);
                            failure = Some(Failure::TokenUnreadable);
                        }
                        Ok(header) => {
                            let mut auth = AuthSession::from_static(header);
                            collect_with_auth(
                                config,
                                &mut auth,
                                &parameters,
                                started_at,
                                deadline,
                                &mut inputs,
                                &mut failure,
                            )
                            .await;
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
                                collect_with_auth(
                                    config,
                                    &mut auth,
                                    &parameters,
                                    started_at,
                                    deadline,
                                    &mut inputs,
                                    &mut failure,
                                )
                                .await;
                            }
                            Err(TokenFailure::Refused) => {
                                inputs.listing_error = Some(SourceError::Authentication);
                                failure = Some(Failure::TokenRefused);
                            }
                            Err(TokenFailure::ScopeDenied) => {
                                inputs.queried = true;
                                inputs.listing_error = Some(SourceError::ScopeDenied);
                                push_scope(&mut inputs.missing_scopes, rules::READ_SCOPE);
                            }
                            Err(TokenFailure::RateLimited) => {
                                inputs.listing_error = Some(SourceError::RateLimited);
                                failure = Some(Failure::RateLimited);
                            }
                            Err(TokenFailure::Unavailable) => {
                                inputs.listing_error = Some(SourceError::Unavailable);
                                failure = Some(Failure::Unavailable);
                            }
                        }
                    }
                }
            }
        }
    }

    inputs.missing_scopes.sort();
    inputs.missing_scopes.dedup();
    inputs.missing_teams.sort();
    inputs.missing_teams.dedup();
    inputs.observed_at = Utc::now().max(started_at);
    let health = rules::run_health(&inputs, failure);
    let receipt = Receipt::new(inputs, settings);
    Collected {
        started_at,
        settings: settings.clone(),
        receipt,
        failure,
        health,
    }
}

/// Reads test settings from PostgreSQL, releases the connection, and performs one Linear
/// collection over HTTPS.
pub async fn collect(
    pool: &PgPool,
    config: &Config,
    deadline: tokio::time::Instant,
) -> Result<Collected, sqlx::Error> {
    let settings = {
        let mut connection = pool.acquire().await?;
        test_settings::resolve(&mut connection, &config.workspace, &rules::PARAMETERS).await?
    };
    Ok(observe(config, &settings, deadline).await)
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
    workspace: String,
    fence: i64,
}

/// Whether a run finished without a connection or provider gap. A check left undecided only by
/// an unset or overlapping test setting does not mark the run incomplete.
pub(crate) fn run_complete(collected: &Collected, result: &CheckResult) -> bool {
    collected.failure.is_none() && result.collection().coverage.complete_for_connection()
}

/// Stores one run in the caller's transaction: the contract check record, connection health, full
/// receipt, and for a manual run its Activity event. Refuses recording if the connector was
/// disconnected while the run read.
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
    let result = rules::result(
        &config.workspace,
        config.organization(),
        &target_name,
        &receipt.inputs,
        &receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    let check_id = store::record(connection, &config.workspace, &result).await?;
    health::record_change(connection, &config.workspace, PROVIDER, collected.health).await?;
    let complete = run_complete(&collected, &result);
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO linear_runs (workspace_id, organization, trigger,
             requested_by_member_id, started_at, finished_at, outcome, complete, failure,
             check_id, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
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
        outcome: receipt.assessment.outcome,
        complete,
    })
}

/// Pure helper for [`latest_run_decided`]: returns true only when `receipt` was collected over a
/// scope that covers `settings` AND replaying `receipt` under `settings` reaches a decided outcome
/// (`passed` or `failed`).
pub(crate) fn receipt_decides_under(receipt: &Receipt, settings: &Settings) -> bool {
    let requested = Parameters::from_settings(settings);
    if !receipt.parameters.covers(&requested) {
        return false;
    }
    receipt
        .replay_with_settings(settings)
        .is_ok_and(|assessment| matches!(assessment.outcome, Outcome::Passed | Outcome::Failed))
}

/// Whether the latest recorded run for `(workspace, organization)` reached a decided outcome
/// (`passed` or `failed`), collected a scope covering current resolved settings, AND replaying
/// that run's stored receipt under current resolved settings still reaches a decided outcome
/// (`passed` or `failed`).
pub async fn latest_run_decided(
    connection: &mut PgConnection,
    workspace: &str,
    organization: &str,
    settings: &Settings,
) -> Result<bool, sqlx::Error> {
    let row = sqlx::query_as::<_, (String, Json<serde_json::Value>)>(
        "SELECT outcome, receipt
         FROM linear_runs
         WHERE workspace_id = $1 AND organization = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(organization)
    .fetch_optional(connection)
    .await?;
    let Some((outcome, Json(raw_receipt))) = row else {
        return Ok(false);
    };
    if outcome != "passed" && outcome != "failed" {
        return Ok(false);
    }
    let Ok(receipt) = serde_json::from_value::<Receipt>(raw_receipt) else {
        return Ok(false);
    };
    Ok(receipt_decides_under(&receipt, settings))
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
        let released = match pool.acquire().await {
            Ok(mut connection) => release(&mut connection, claim).await,
            Err(error) => Err(error),
        };
        if released.is_err() {
            tracing::error!("Linear run lease could not be released");
        }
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
    let claim = sqlx::query_scalar::<_, i64>(&format!(
        "UPDATE linear_check_schedules
         SET {TAKE}, next_due_at = statement_timestamp() + make_interval(hours => interval_hours)
         WHERE workspace_id = $2 AND enabled AND next_due_at <= statement_timestamp()
           AND (lease_until IS NULL OR lease_until <= statement_timestamp())
         RETURNING claim_fence"
    ))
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
    Ok(sqlx::query_scalar::<_, i64>(&format!(
        "INSERT INTO linear_check_schedules (workspace_id, lease_until, claim_fence)
         VALUES ($2, statement_timestamp() + make_interval(secs => $1), 1)
         ON CONFLICT (workspace_id) DO UPDATE SET {TAKE}
         WHERE linear_check_schedules.lease_until IS NULL
            OR linear_check_schedules.lease_until <= statement_timestamp()
         RETURNING claim_fence"
    ))
    .bind(f64::from(LEASE_SECONDS))
    .bind(workspace)
    .fetch_optional(connection)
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
