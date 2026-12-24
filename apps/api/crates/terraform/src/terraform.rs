//! Read-only HCP Terraform and Terraform Enterprise collection: an organization's sign-in policy,
//! its workspaces' apply settings and its administrators. It never reads state, variables, runs
//! or plans, and refuses a token that could.
pub mod client;
pub mod constants;
pub mod routes;
pub mod rules;
pub mod schedule;
pub mod store;

use std::{fmt, io, path::PathBuf, sync::Arc};

use chrono::{DateTime, Utc};
use open_compliance_connectors::http_support::https_host_origin;
use serde::{Deserialize, Serialize};
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{AuthToken, Data, Terraform, collect},
    constants::DEFAULT_URL,
    rules::{Inputs, Parameters, Receipt, SourceError},
};
pub use self::{
    schedule::{deadline, run, run_logged, schedule},
    store::{Claim, RunError, claim_due, rule_scope_decided, store_run},
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{
        Provider,
        health::{HealthChange, HealthState},
    },
    test_settings::Settings,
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

/// The Terraform connection settings of this installation. The token and the certificate are read
/// from their files when each run starts, so a rotated one needs no restart; the token never
/// prints.
pub struct Config {
    workspace: String,
    target: String,
    token_file: PathBuf,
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

impl Config {
    /// Reads the connected organization with a proposed token, without recording evidence or
    /// changing health. A token that could change Terraform or read secrets is not accepted.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = AuthToken::new(value) else {
            return false;
        };
        let data = collect(&self.terraform, &token, deadline()).await;
        data.organization.is_ok() && data.workspaces.is_ok()
    }

    #[cfg(feature = "test-support")]
    pub fn fixture(workspace: &str, address: std::net::SocketAddr, token_file: PathBuf) -> Self {
        Self {
            workspace: workspace.into(),
            target: "app.terraform.io/example".into(),
            token_file,
            terraform: Terraform::fixture(address, "example"),
        }
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The organization the connection reads, as host and name, such as
    /// `app.terraform.io/northwind`: the same name on another server is another organization.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Where the token is read from; the token itself stays in memory only.
    pub fn token_file(&self) -> String {
        self.token_file.display().to_string()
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
        let origin: Url = https_host_origin(
            read(API_URL)
                .as_deref()
                .map(str::trim)
                .filter(|address| !address.is_empty())
                .unwrap_or(DEFAULT_URL),
        )
        .ok_or_else(|| {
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
        let host = match origin.port() {
            Some(port) => format!("{}:{port}", origin.host_str().unwrap_or_default()),
            None => origin.host_str().unwrap_or_default().to_owned(),
        }
        .to_ascii_lowercase();
        Ok(Some(Arc::new(Self {
            workspace,
            target: format!("{host}/{organization}"),
            token_file,
            terraform: Terraform::new(origin, organization, file(CA_FILE)),
        })))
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
    let token = open_compliance_connectors::saved_settings::credential(
        Provider::Terraform,
        AUTH_TOKEN_FILE,
        &config.token_file,
        AuthToken::new,
    )
    .await;
    let data = match token {
        None => Data::unread(SourceError::SecretUnreadable),
        Some(token) => collect(&config.terraform, &token, deadline).await,
    };
    let failure = run_failure(&data);
    let inputs = Inputs {
        target: config.target.clone(),
        observed_at: Utc::now().max(started_at),
        parameters: Parameters::from_settings(&settings),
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
