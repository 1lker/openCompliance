//! Kandji (Iru Endpoint Management) connector: a read-only Bearer API token reads managed device
//! inventory (`GET /api/v1/prism/device_information`) and FileVault status
//! (`GET /api/v1/prism/filevault`), records the shared `device_rosters` snapshot, evaluates
//! `kandji.filevault-enabled@1`, and stores a receipt that replays offline.

pub mod client;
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
use url::{Host, Url};
use utoipa::ToSchema;

use self::{
    client::{ApiToken, Kandji},
    rules::{
        DEVICE_INFO_PERMISSION, FILEVAULT_PERMISSION, FileVaultParameters, Inputs, Receipt,
        SourceError,
    },
};
pub use self::{
    schedule::{deadline, run, run_logged},
    store::{RunError, rule_scope_decided, store_run},
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{
        CoverageReason, Provider,
        health::{HealthChange, HealthState},
    },
    test_settings::Settings,
    token_account::{self, Claim, TokenAccount, TokenSource},
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_KANDJI_WORKSPACE";
const API_URL: &str = "OPEN_COMPLIANCE_KANDJI_URL";
const API_TOKEN_FILE: &str = "OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE";

/// Every Kandji (Iru) deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 3] = [WORKSPACE, API_URL, API_TOKEN_FILE];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "kandji_collected";

const OFFICIAL_SUFFIXES: [&str; 4] = [
    ".api.kandji.io",
    ".api.eu.kandji.io",
    ".api.iru.com",
    ".api.eu.iru.com",
];

const MAX_DNS_LABEL_LEN: usize = 63;

/// The Kandji (Iru) tenant that one workspace reads. The Bearer API token is read when each run
/// starts, so a rotated one needs no restart; it never prints.
pub struct Config {
    workspace: String,
    api_host: String,
    token: TokenSource,
    kandji: Kandji,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("api_host", &self.api_host)
            .finish_non_exhaustive()
    }
}

fn valid_subdomain_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    (1..=MAX_DNS_LABEL_LEN).contains(&bytes.len())
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
}

/// Validates a production Kandji (Iru) tenant API origin: strict `https://` origin matching
/// `https://{subdomain}.api.{,eu.}{kandji.io,iru.com}` with a valid single DNS subdomain label,
/// no userinfo, no port, no path (other than optional trailing `/`), no query, no fragment, and
/// no IP literal.
pub(crate) fn api_origin(value: &str) -> Option<Url> {
    let trimmed = value.trim();
    if !trimmed.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() < 8 || !bytes[..8].eq_ignore_ascii_case(b"https://") {
        return None;
    }
    let after_scheme = &trimmed[8..];
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains(':') || authority.contains('@') {
        return None;
    }
    let url = Url::parse(trimmed).ok()?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let Host::Domain(domain) = url.host()? else {
        return None;
    };
    let lower = domain.to_ascii_lowercase();
    let suffix = OFFICIAL_SUFFIXES
        .iter()
        .copied()
        .find(|suffix| lower.ends_with(suffix))?;
    let subdomain = lower.strip_suffix(suffix)?;
    if !valid_subdomain_label(subdomain) {
        return None;
    }
    Url::parse(&format!("https://{lower}")).ok()
}

/// The Kandji (Iru) connector of this server.
pub type Connector = token_account::Connector<Config>;

impl TokenAccount for Config {
    type Client = Kandji;

    const PROVIDER: Provider = Provider::Kandji;
    const ACCOUNT: &'static str = API_URL;
    const TOKEN: &'static str = API_TOKEN_FILE;
    const ORIGIN: &'static str = "https://api.kandji.io/";

    fn client(origin: Url) -> Option<Kandji> {
        Kandji::new(origin).ok()
    }

    fn valid_account(account: &str) -> bool {
        api_origin(account).is_some()
    }

    fn named(account: String) -> Option<String> {
        Some(api_origin(&account)?.host_str()?.to_owned())
    }

    fn new(workspace: String, api_host: String, token: TokenSource, kandji: Kandji) -> Self {
        let kandji = kandji.at(&api_host);
        Self {
            workspace,
            api_host,
            token,
            kandji,
        }
    }

    fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The Kandji (Iru) tenant API hostname, such as `northwind.api.kandji.io`.
    fn target(&self) -> &str {
        &self.api_host
    }

    fn token(&self) -> &TokenSource {
        &self.token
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
    /// Read from the connected target without recording evidence or changing health.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = ApiToken::new(value) else {
            return false;
        };
        let until = deadline();
        self.kandji
            .list_device_information(&token, until)
            .await
            .error
            .is_none()
            && self
                .kandji
                .list_filevault(&token, until)
                .await
                .error
                .is_none()
    }

    /// Reads the settings at startup. `None` when no Kandji setting is present. Refuses to start
    /// without shared OIDC sign-in or in public demo mode.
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
                "the Kandji (Iru) connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Kandji (Iru) connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let origin = read(API_URL)
            .as_deref()
            .and_then(api_origin)
            .ok_or_else(|| {
                invalid_setting(
                    API_URL,
                    "must be an official Kandji (Iru) tenant API origin (https://{subdomain}.api.{,eu.}{kandji.io,iru.com}) with no path or port",
                )
            })?;
        let token_file = read(API_TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    API_TOKEN_FILE,
                    "must name the Kandji (Iru) API token file on the server",
                )
            })?;
        let api_host = origin.host_str().unwrap_or_default().to_owned();
        let token = TokenSource::File(token_file);
        let account = Self::new(workspace, api_host, token, Self::production()?);
        Ok(Some(Arc::new(account)))
    }

    /// A connector served from a test origin (`http://127.0.0.1:<port>`), for unit and router
    /// tests against a synthetic Kandji server.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_origin_for_test(workspace: &str, origin: Url, token_file: PathBuf) -> Arc<Self> {
        let api_host = origin.host_str().unwrap_or("kandji.fixture").to_owned();
        let kandji = Kandji::new(origin)
            .unwrap()
            .with_backoff_unit(Duration::from_millis(1));
        Self::with_client_for_test(workspace, &api_host, token_file, kandji)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_client_for_test(
        workspace: &str,
        api_host: &str,
        token_file: PathBuf,
        kandji: Kandji,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            api_host: api_host.to_owned(),
            token: TokenSource::File(token_file),
            kandji,
        })
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = KandjiRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach Kandji (Iru).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = KandjiRunFailure)]
pub enum Failure {
    /// The API token file could not be read, is not a regular file, exceeds 64 KiB, or holds no
    /// usable token.
    SecretUnreadable,
    /// Kandji (Iru) refused the Bearer API token (HTTP 401).
    TokenRefused,
    /// Kandji (Iru) endpoints could not be reached or timed out before returning any data.
    Unavailable,
}

impl Failure {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::SecretUnreadable => "secret_unreadable",
            Self::TokenRefused => "token_refused",
            Self::Unavailable => "unavailable",
        }
    }
}

/// What one run read, before it is stored.
pub struct Collected {
    pub(crate) started_at: DateTime<Utc>,
    pub filevault_settings: Settings,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

/// Connection health after a run: HTTP 401 token refusal revokes the connection with no permission
/// reason; an unreadable token file, missing permission (403), rate limit (429), pagination gap,
/// or unavailability degrades the connection.
fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if failure == Some(Failure::TokenRefused)
        || inputs.device_information_error == Some(SourceError::Authentication)
        || inputs.filevault_error == Some(SourceError::Authentication)
    {
        return HealthChange {
            state: HealthState::Revoked,
            reason: None,
        };
    }
    if matches!(
        failure,
        Some(Failure::SecretUnreadable | Failure::Unavailable)
    ) {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::SourceUnavailable),
        };
    }
    match rules::primary_source_error(inputs) {
        Some(error) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(rules::coverage_reason(error)),
        },
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    }
}

/// Reads the Kandji (Iru) tenant API for one run without holding a transaction: loads the Bearer token through
/// the active credential source, pages `prism/device_information` and `prism/filevault`, and evaluates
/// `kandji.filevault-enabled@1` under the resolved settings.
pub async fn observe(
    config: &Config,
    filevault_settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        api_host: config.api_host.clone(),
        observed_at: started_at,
        parameters: FileVaultParameters::from_settings(filevault_settings),
        missing_permissions: Vec::new(),
        expected_total_devices: None,
        devices: Vec::new(),
        device_information_error: None,
        expected_total_filevault: None,
        filevault: Vec::new(),
        filevault_error: None,
        firewall: Vec::new(),
    };

    let token = config.read_token(ApiToken::new).await;

    let failure = match token {
        None => {
            inputs.device_information_error = Some(SourceError::SecretUnreadable);
            inputs.filevault_error = Some(SourceError::SecretUnreadable);
            Some(Failure::SecretUnreadable)
        }
        Some(token) => {
            let device_listing = config
                .kandji
                .list_device_information(&token, deadline)
                .await;
            if device_listing.error == Some(SourceError::Authentication)
                && device_listing.items.is_empty()
            {
                inputs.device_information_error = Some(SourceError::Authentication);
                inputs.filevault_error = Some(SourceError::Authentication);
                Some(Failure::TokenRefused)
            } else {
                if device_listing.error == Some(SourceError::PermissionDenied) {
                    inputs
                        .missing_permissions
                        .push(DEVICE_INFO_PERMISSION.to_owned());
                }
                inputs.expected_total_devices = device_listing.expected_total;
                inputs.devices = device_listing.items;
                inputs.device_information_error = device_listing.error;

                let filevault_listing = config.kandji.list_filevault(&token, deadline).await;
                if filevault_listing.error == Some(SourceError::PermissionDenied) {
                    inputs
                        .missing_permissions
                        .push(FILEVAULT_PERMISSION.to_owned());
                }
                inputs.expected_total_filevault = filevault_listing.expected_total;
                inputs.filevault = filevault_listing.items;
                inputs.filevault_error = filevault_listing.error;

                // Only the device register shows the firewall, so a token that may not read it
                // leaves the connection's health and its test as they are.
                if inputs.device_information_error.is_none() && inputs.filevault_error.is_none() {
                    inputs.firewall = config.kandji.list_firewall(&token, deadline).await.items;
                }

                if inputs.device_information_error == Some(SourceError::Authentication)
                    || inputs.filevault_error == Some(SourceError::Authentication)
                {
                    Some(Failure::TokenRefused)
                } else if inputs.device_information_error == Some(SourceError::Unavailable)
                    && inputs.filevault_error == Some(SourceError::Unavailable)
                    && inputs.devices.is_empty()
                    && inputs.filevault.is_empty()
                {
                    Some(Failure::Unavailable)
                } else {
                    None
                }
            }
        }
    };

    inputs.observed_at = Utc::now().max(started_at);
    let health = run_health(&inputs, failure);
    Collected {
        started_at,
        filevault_settings: filevault_settings.clone(),
        receipt: Receipt::new(inputs),
        failure,
        health,
    }
}

#[cfg(test)]
mod tests;
