//! Snowflake connector: validates deployment settings, collects Snowflake `ACCOUNT_USAGE` views
//! via SQL API v2 (`KEYPAIR_JWT`), evaluates MFA/SSO & leaver rules, and persists runs and health.

pub mod client;
pub mod model;
pub mod routes;
pub mod rules;
pub mod schedule;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

#[cfg(any(test, feature = "test-support"))]
use std::time::Duration;
use std::{fmt, io, path::PathBuf, sync::Arc};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use url::Url;
use utoipa::ToSchema;

use self::{
    client::SnowflakeClient,
    model::{
        CollectionOutput, DEFAULT_ROLE, SourceError, canonical_base_url, normalize_identifier,
    },
};
pub use self::{
    rules::{
        ALL_PARAMETERS, CATALOG, JUDGES, LEAVERS_RULE, LEGACY_PERMISSION_RULES, MFA_RULE, RULES,
        Receipt, RuleSettings,
    },
    schedule::{deadline, run, run_logged},
    store::{RunError, RunSummary, rule_scope_decided, store_run},
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{Provider, health::HealthChange},
    hr_roster,
    token_account::{self, Claim, TokenAccount, TokenSource},
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_SNOWFLAKE_WORKSPACE";
const ACCOUNT: &str = "OPEN_COMPLIANCE_SNOWFLAKE_ACCOUNT";
const USER: &str = "OPEN_COMPLIANCE_SNOWFLAKE_USER";
const ROLE: &str = "OPEN_COMPLIANCE_SNOWFLAKE_ROLE";
const WAREHOUSE: &str = "OPEN_COMPLIANCE_SNOWFLAKE_WAREHOUSE";
const PRIVATE_KEY_FILE: &str = "OPEN_COMPLIANCE_SNOWFLAKE_PRIVATE_KEY_FILE";

/// Every Snowflake deployment setting, as Setup check inspects them.
pub const SETTINGS: [&str; 6] = [WORKSPACE, ACCOUNT, USER, ROLE, WAREHOUSE, PRIVATE_KEY_FILE];

/// Activity event recorded when an operator triggers a manual Snowflake collection.
pub const COLLECTED: &str = "snowflake_collected";

/// The Snowflake account that one workspace reads. The private key never prints in `Debug`.
pub struct Config {
    workspace: String,
    account: String,
    /// The user, role and warehouse as the settings hold them.
    rest: [String; 3],
    user: String,
    role: String,
    warehouse: String,
    private_key: TokenSource,
    client: SnowflakeClient,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("account", &self.account)
            .field("user", &self.user)
            .field("role", &self.role)
            .field("warehouse", &self.warehouse)
            .finish_non_exhaustive()
    }
}

/// The Snowflake connector of this server.
pub type Connector = token_account::Connector<Config>;

impl TokenAccount for Config {
    type Client = SnowflakeClient;

    const PROVIDER: Provider = Provider::Snowflake;
    const ACCOUNT: &'static str = ACCOUNT;
    const TOKEN: &'static str = PRIVATE_KEY_FILE;
    const REST: &'static [&'static str] = &[USER, ROLE, WAREHOUSE];
    const ORIGIN: &'static str = "https://snowflakecomputing.com";

    fn client(origin: Url) -> Option<SnowflakeClient> {
        // Plain HTTP is a local test fixture.
        SnowflakeClient::new(origin, cfg!(any(test, feature = "test-support"))).ok()
    }

    fn valid_account(account: &str) -> bool {
        Self::named(account.to_owned()).is_some()
    }

    fn valid_rest(_key: &str, value: &str) -> bool {
        normalize_identifier(value).is_some()
    }

    fn named(account: String) -> Option<String> {
        normalize_identifier(&account).filter(|account| canonical_base_url(account).is_some())
    }

    fn new(
        workspace: String,
        account: String,
        private_key: TokenSource,
        client: SnowflakeClient,
    ) -> Self {
        let client = match canonical_base_url(&account) {
            Some(url) => client.at(&url),
            // `named` lets no other account through.
            None => client,
        };
        Self {
            workspace,
            account,
            rest: Default::default(),
            user: String::new(),
            role: String::new(),
            warehouse: String::new(),
            private_key,
            client,
        }
    }

    fn with_rest(mut self, rest: Vec<String>) -> Self {
        self.rest = rest.try_into().unwrap_or_default();
        // Neither a save nor a start of the server takes a value that is no identifier.
        [self.user, self.role, self.warehouse] = self
            .rest
            .each_ref()
            .map(|value| normalize_identifier(value).unwrap_or_default());
        self
    }

    fn rest(&self) -> &[String] {
        &self.rest
    }

    fn workspace(&self) -> &str {
        &self.workspace
    }

    fn target(&self) -> &str {
        &self.account
    }

    fn token(&self) -> &TokenSource {
        &self.private_key
    }

    async fn run_scheduled(
        &self,
        pool: &PgPool,
        claim: &Claim,
        deadline: tokio::time::Instant,
    ) -> bool {
        run_logged(pool, self, claim, deadline, Trigger::Scheduled, None).await
    }
}

impl Config {
    /// Check the submitted credential with the configured client and target only.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Ok(token) = client::mint_bearer_token_from_pem(
            &self.account,
            &self.user,
            value,
            Utc::now().timestamp(),
        ) else {
            return false;
        };
        let result = self
            .client
            .collect_with_token(&self.role, &self.warehouse, &token, deadline())
            .await;
        result.role_check_error.is_none()
            && result.users_error.is_none()
            && result.grants_error.is_none()
            && result.login_history_error.is_none()
    }

    pub fn account(&self) -> &str {
        &self.account
    }

    pub fn user(&self) -> &str {
        &self.user
    }

    pub fn role(&self) -> &str {
        &self.role
    }

    pub fn warehouse(&self) -> &str {
        &self.warehouse
    }

    pub fn target_name(&self) -> String {
        format!("Snowflake {}", self.account)
    }

    pub fn client(&self) -> &SnowflakeClient {
        &self.client
    }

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
                "the Snowflake connector is unavailable in public demo mode",
            ));
        }
        if policy.approval_example {
            return Err(io::Error::other(
                "the Snowflake connector is unavailable in approval example mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Snowflake connector",
            ));
        }

        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let account = read(ACCOUNT)
            .as_deref()
            .and_then(normalize_identifier)
            .ok_or_else(|| {
                invalid_setting(
                    ACCOUNT,
                    "must name the Snowflake account identifier (e.g. ORG-ACCOUNT or locator)",
                )
            })?;
        let user = read(USER)
            .as_deref()
            .and_then(normalize_identifier)
            .ok_or_else(|| {
                invalid_setting(
                    USER,
                    "must name the read-only Snowflake service user identifier",
                )
            })?;
        let role = match read(ROLE) {
            Some(raw) => normalize_identifier(&raw).ok_or_else(|| {
                invalid_setting(ROLE, "must be a valid Snowflake role identifier")
            })?,
            None => DEFAULT_ROLE.to_owned(),
        };
        let warehouse = read(WAREHOUSE)
            .as_deref()
            .and_then(normalize_identifier)
            .ok_or_else(|| {
                invalid_setting(
                    WAREHOUSE,
                    "must name the Snowflake warehouse used to run ACCOUNT_USAGE queries",
                )
            })?;
        let private_key_file = read(PRIVATE_KEY_FILE)
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    PRIVATE_KEY_FILE,
                    "must name the Snowflake RSA private key PEM file on the server",
                )
            })?;

        let account = Self::named(account).ok_or_else(|| {
            invalid_setting(ACCOUNT, "could not derive valid Snowflake SQL API URL")
        })?;
        let key = TokenSource::File(private_key_file);
        let config = Self::new(workspace, account, key, Self::production()?);
        Ok(Some(Arc::new(
            config.with_rest(vec![user, role, warehouse]),
        )))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_origin_for_test(
        workspace: &str,
        account: &str,
        user: &str,
        role: &str,
        warehouse: &str,
        origin: Url,
        private_key_file: PathBuf,
    ) -> Arc<Self> {
        let client = SnowflakeClient::new(origin, true)
            .expect("valid loopback Snowflake fixture origin")
            .with_backoff_unit(Duration::from_millis(1));
        let config = Self {
            workspace: workspace.to_owned(),
            account: normalize_identifier(account).expect("valid Snowflake test account"),
            rest: Default::default(),
            user: String::new(),
            role: String::new(),
            warehouse: String::new(),
            private_key: TokenSource::File(private_key_file),
            client,
        };
        Arc::new(config.with_rest([user, role, warehouse].map(str::to_owned).to_vec()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SnowflakeRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SnowflakeRunFailure)]
pub enum Failure {
    KeyUnreadable,
    AuthenticationFailed,
    RateLimited,
    Unavailable,
}

impl Failure {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KeyUnreadable => "key_unreadable",
            Self::AuthenticationFailed => "authentication_failed",
            Self::RateLimited => "rate_limited",
            Self::Unavailable => "unavailable",
        }
    }
}

pub struct Collected {
    pub started_at: DateTime<Utc>,
    pub settings: RuleSettings,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

pub async fn observe_latest(
    config: &Config,
    roster: hr_roster::Latest,
    settings: &RuleSettings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let (roster, hr_roster_conflicts) = roster.into_parts();

    let credential = config
        .read_token(|pem| {
            Some(client::mint_bearer_token_from_pem(
                &config.account,
                &config.user,
                pem,
                started_at.timestamp(),
            ))
        })
        .await;
    let (collection, failure) = match credential {
        None => (
            CollectionOutput {
                role_check_error: Some(SourceError::Authentication),
                users_error: Some(SourceError::Authentication),
                grants_error: Some(SourceError::Authentication),
                login_history_error: Some(SourceError::Authentication),
                ..CollectionOutput::default()
            },
            Some(Failure::KeyUnreadable),
        ),
        Some(minted) => match minted {
            Err(_) => (
                CollectionOutput {
                    role_check_error: Some(SourceError::Authentication),
                    users_error: Some(SourceError::Authentication),
                    grants_error: Some(SourceError::Authentication),
                    login_history_error: Some(SourceError::Authentication),
                    ..CollectionOutput::default()
                },
                Some(Failure::KeyUnreadable),
            ),
            Ok(token) => {
                let out = config
                    .client
                    .collect_with_token(&config.role, &config.warehouse, &token, deadline)
                    .await;
                drop(token);
                let errors = [
                    out.role_check_error,
                    out.users_error,
                    out.grants_error,
                    out.login_history_error,
                ];
                let failure = if errors.contains(&Some(SourceError::Authentication)) {
                    Some(Failure::AuthenticationFailed)
                } else if errors.contains(&Some(SourceError::RateLimit)) {
                    Some(Failure::RateLimited)
                } else if out.role_check_error == Some(SourceError::SourceUnavailable)
                    && out.users_error == Some(SourceError::SourceUnavailable)
                {
                    Some(Failure::Unavailable)
                } else {
                    None
                };
                (out, failure)
            }
        },
    };

    let observed_at = Utc::now().max(started_at);
    let health = rules::run_health(&collection);
    let inputs = rules::Inputs {
        observed_at,
        roster: roster.map(rules::RosterSnapshot::from_recorded),
        hr_roster_conflicts,
        collection,
    };
    let receipt = Receipt::new(&config.account, inputs, settings);

    Collected {
        started_at,
        settings: settings.clone(),
        receipt,
        failure,
        health,
    }
}

pub async fn collect(
    pool: &PgPool,
    config: &Config,
    deadline: tokio::time::Instant,
) -> Result<Collected, sqlx::Error> {
    let (settings, roster) = {
        let mut connection = pool.acquire().await?;
        let settings = RuleSettings::resolve(&mut connection, &config.workspace).await?;
        let roster =
            hr_roster::latest_for_checks_of_any_age(&mut connection, &config.workspace).await?;
        (settings, roster)
    };
    Ok(observe_latest(config, roster, &settings, deadline).await)
}

#[cfg(test)]
mod tests;
