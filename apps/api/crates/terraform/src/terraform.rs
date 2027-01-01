//! Read-only HCP Terraform and Terraform Enterprise collection: an organization's sign-in policy,
//! its workspaces' apply settings and its administrators. It never reads state, variables, runs
//! or plans, and refuses a token that could.
pub mod client;
pub mod constants;
pub mod routes;
pub mod rules;
pub mod schedule;
pub mod store;
#[cfg(feature = "test-support")]
pub mod test_support;

use std::{fmt, io, path::PathBuf, sync::Arc};

use chrono::{DateTime, Utc};
use open_compliance_connectors::{
    http_support::https_host_origin,
    saved_settings::{self, Change, Current},
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{AuthToken, Data, Terraform, collect},
    constants::DEFAULT_URL,
    rules::{Inputs, Parameters, Receipt, SourceError},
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

const WORKSPACE: &str = "OPEN_COMPLIANCE_TERRAFORM_WORKSPACE";
const API_URL: &str = "OPEN_COMPLIANCE_TERRAFORM_URL";
const ORGANIZATION: &str = "OPEN_COMPLIANCE_TERRAFORM_ORGANIZATION";
const AUTH_TOKEN_FILE: &str = "OPEN_COMPLIANCE_TERRAFORM_TOKEN_FILE";
const CA_FILE: &str = "OPEN_COMPLIANCE_TERRAFORM_CA_FILE";

/// Every Terraform deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 5] = [WORKSPACE, API_URL, ORGANIZATION, AUTH_TOKEN_FILE, CA_FILE];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "terraform_collected";

/// The Terraform organization that one workspace reads. The token and the certificate are read when
/// each run starts, so a rotated one needs no restart; the token never prints.
pub struct Config {
    workspace: String,
    target: String,
    /// Where Terraform answers, as the settings hold it: empty for `app.terraform.io`.
    address: String,
    token: TokenSource,
    terraform: Terraform,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

/// An organization name: letters, digits, hyphens and underscores.
fn organization_name(value: &str) -> Option<String> {
    let name = value.trim();
    ((1..=constants::NAME_MAX).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')))
    .then(|| name.to_owned())
}

/// The origin a saved address names; [`DEFAULT_URL`] when none is saved.
fn origin(address: &str) -> Option<Url> {
    let address = address.trim();
    https_host_origin(if address.is_empty() {
        DEFAULT_URL
    } else {
        address
    })
}

/// The Terraform connector of this server.
pub type Connector = token_account::Connector<Config>;

impl TokenAccount for Config {
    type Client = Terraform;

    const PROVIDER: Provider = Provider::Terraform;
    const ACCOUNT: &'static str = ORGANIZATION;
    const TOKEN: &'static str = AUTH_TOKEN_FILE;
    const REST: &'static [&'static str] = &[API_URL];
    const OPTIONAL: &'static [&'static str] = Self::REST;
    const ORIGIN: &'static str = DEFAULT_URL;

    fn client(origin: Url) -> Option<Terraform> {
        Terraform::for_own_service(origin).ok()
    }

    fn valid_account(organization: &str) -> bool {
        organization_name(organization).is_some()
    }

    /// A workspace of a shared installation may name only HashiCorp's own services. An administrator
    /// of the installation may also name a Terraform Enterprise server, but one of a workspace must
    /// not point the server at a host of the installation's network.
    fn valid_rest(_key: &str, address: &str) -> bool {
        origin(address).is_some_and(|origin| client::hosted(&origin))
    }

    fn named(organization: String) -> Option<String> {
        organization_name(&organization)
    }

    fn new(
        workspace: String,
        organization: String,
        token: TokenSource,
        terraform: Terraform,
    ) -> Self {
        let config = Self {
            workspace,
            target: String::new(),
            address: String::new(),
            token,
            terraform: terraform.of(organization),
        };
        config.at(String::new())
    }

    fn with_rest(self, rest: Vec<String>) -> Self {
        self.at(rest.into_iter().next().unwrap_or_default())
    }

    fn rest(&self) -> &[String] {
        std::slice::from_ref(&self.address)
    }

    fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The organization the connection reads, as host and name, such as
    /// `app.terraform.io/northwind`: the same name on another server is another organization.
    fn target(&self) -> &str {
        &self.target
    }

    fn account(&self) -> &str {
        self.terraform.organization_name()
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

/// Whether a workspace can connect with its own settings once `changes` are saved over `fields`. A
/// certificate is for a Terraform Enterprise server, which no workspace can name.
pub fn valid_setup(fields: &[Current], changes: &[(String, Change)]) -> bool {
    token_account::valid_setup::<Config>(fields, changes)
        && !saved_settings::set_after(fields, changes, CA_FILE)
}

impl Config {
    /// The same organization at `address`, as the settings hold it.
    fn at(mut self, address: String) -> Self {
        // Neither a save nor a start of the server takes a value that is no address.
        if let Some(origin) = origin(&address) {
            let host = origin.host_str().unwrap_or_default();
            let port = origin.port().map(|port| format!(":{port}"));
            self.target = format!("{host}{}/{}", port.unwrap_or_default(), self.account());
            self.terraform = self.terraform.at(host);
        }
        self.address = address;
        self
    }

    /// Reads the connected organization with a proposed token, without recording evidence or
    /// changing health. A token that could change Terraform or read secrets is not accepted.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = AuthToken::new(value) else {
            return false;
        };
        let data = collect(&self.terraform, &token, &Parameters::default(), deadline()).await;
        data.organization.is_ok() && data.workspaces.error.is_none()
    }

    /// The file with the private authority's certificates, when the server has one.
    pub fn certificate_file(&self) -> Option<&std::path::Path> {
        self.terraform.ca_file()
    }

    /// Reads the settings at startup. `None` when no Terraform setting is present. Refuses to start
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
                "the Terraform connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Terraform connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let address = read(API_URL).unwrap_or_default();
        let origin = origin(&address).ok_or_else(|| {
            invalid_setting(
                API_URL,
                "must be the https:// address of Terraform, with a DNS name and no path",
            )
        })?;
        let organization = read(ORGANIZATION)
            .as_deref()
            .and_then(organization_name)
            .ok_or_else(|| {
                invalid_setting(
                    ORGANIZATION,
                    "must be the organization name, as in the address of its Terraform pages",
                )
            })?;
        let file = |key: &str| {
            read(key)
                .map(|file| file.trim().to_owned())
                .filter(|file| !file.is_empty())
                .map(PathBuf::from)
        };
        let token_file = file(AUTH_TOKEN_FILE).ok_or_else(|| {
            invalid_setting(
                AUTH_TOKEN_FILE,
                "must name the Terraform team token file on the server",
            )
        })?;
        let config = Self::new(
            workspace,
            organization,
            TokenSource::File(token_file),
            Terraform::new(origin, file(CA_FILE)),
        );
        Ok(Some(Arc::new(config.with_rest(vec![address]))))
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TerraformRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate or reach Terraform.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TerraformRunFailure)]
pub enum Failure {
    /// The token file could not be read, is not a regular file, exceeds 64 KiB, or holds no
    /// usable token, or the certificate file holds no certificate.
    SecretUnreadable,
    /// Terraform refused the token (HTTP 401).
    TokenRefused,
    /// Terraform could not be reached or timed out before returning any data.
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
    pub settings: [Settings; 3],
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

/// Connection health after a run: a refused token revokes the connection; an unreadable file, a
/// token with too many rights, a part Terraform does not show, a rate limit, a pagination gap or
/// unavailability degrades it.
fn run_health(inputs: &Inputs) -> HealthChange {
    let error = rules::primary_source_error(inputs);
    let (state, reason) = match error {
        None if rules::hidden_part(inputs).is_some() => (
            HealthState::Degraded,
            Some(CoverageReason::MissingPermission),
        ),
        None => (HealthState::Verified, None),
        Some(SourceError::Authentication) => (HealthState::Revoked, None),
        Some(error) => (HealthState::Degraded, Some(rules::coverage_reason(error))),
    };
    HealthChange { state, reason }
}

/// Why the run read nothing at all.
fn run_failure(data: &Data) -> Option<Failure> {
    match data.organization.as_ref().err()? {
        SourceError::SecretUnreadable | SourceError::CertificateUnreadable => {
            Some(Failure::SecretUnreadable)
        }
        SourceError::Authentication => Some(Failure::TokenRefused),
        SourceError::Unavailable | SourceError::AddressRefused => Some(Failure::Unavailable),
        _ => None,
    }
}

/// Reads Terraform for one run without holding a transaction and evaluates its checks under the
/// resolved settings.
pub async fn observe(
    config: &Config,
    settings: [Settings; 3],
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let parameters = Parameters::from_settings(&settings);
    let token = config.read_token(AuthToken::new).await;
    let data = match token {
        None => Data::unread(SourceError::SecretUnreadable),
        Some(token) => collect(&config.terraform, &token, &parameters, deadline).await,
    };
    let failure = run_failure(&data);
    let inputs = Inputs {
        target: config.target.clone(),
        observed_at: Utc::now().max(started_at),
        parameters,
        data,
    };
    let health = run_health(&inputs);
    Collected {
        started_at,
        settings,
        receipt: Receipt::new(inputs),
        failure,
        health,
    }
}
