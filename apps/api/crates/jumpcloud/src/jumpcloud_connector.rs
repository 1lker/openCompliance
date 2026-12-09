//! JumpCloud connector: an administrator API key (`x-api-key`, read from a server secret file and
//! sealed at rest with the server encryption secret; with optional `x-org-id` for multi-tenant MSP
//! administrators and optional `provider_id` for provider administrator listing) reads
//! organisation settings, system users, provider administrators (when configured as a provider
//! tenant), Directory Insights, managed systems, and System Insights disk encryption / BitLocker
//! telemetry. Every run records five checks through the connector contract, updates the shared
//! device roster when JumpCloud serves managed devices, and keeps a receipt that replays offline
//! without contacting JumpCloud.

pub mod client;
pub mod routes;
pub mod rules;
pub mod schedule;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

pub use store::disk_encryption_scope_decided;

use std::{fmt, io, path::PathBuf, sync::Arc};

use ring::aead::LessSafeKey;
use serde::{Deserialize, Serialize};
use url::Url;
use utoipa::ToSchema;

use self::client::{ApiKey, JumpCloud};
use crate::{
    access,
    config::{Lookup, setting},
    server_secret::{self, EncryptionSecret, Purpose},
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE";
const API_KEY_FILE: &str = "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE";
const REGION: &str = "OPEN_COMPLIANCE_JUMPCLOUD_REGION";
/// Every JumpCloud deployment setting.
const SETTINGS: [&str; 3] = [WORKSPACE, API_KEY_FILE, REGION];

/// The Activity events recorded by JumpCloud operator actions.
pub(crate) const CONNECTED: &str = "jumpcloud_connected";
pub(crate) const DISCONNECTED: &str = "jumpcloud_disconnected";
pub(crate) const COLLECTED: &str = "jumpcloud_collected";
pub(crate) const SCHEDULE_CONFIGURED: &str = "jumpcloud_schedule_configured";

/// JumpCloud API region from JumpCloud's OpenAPI specifications:
/// - v1 (`https://docs.jumpcloud.com/api/1.0/index.yaml`, `servers`)
/// - v2 (`https://docs.jumpcloud.com/api/2.0/index.yaml`, `servers`)
/// - Directory Insights 1.0 (`https://docs.jumpcloud.com/api/insights/directory/1.0/index.yaml`,
///   `servers`: `us` -> `https://api.jumpcloud.com/insights/directory/v1`,
///   `eu` -> `https://api.eu.jumpcloud.com/insights/directory/v1`,
///   `in` -> `https://api.in.jumpcloud.com/insights/directory/v1`)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JumpcloudRegion)]
pub enum Region {
    #[default]
    Us,
    Eu,
    In,
}

impl Region {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "us" => Some(Self::Us),
            "eu" => Some(Self::Eu),
            "in" => Some(Self::In),
            _ => None,
        }
    }

    pub(crate) fn api_origin(self) -> &'static str {
        match self {
            Self::Us => client::API_ORIGIN_US,
            Self::Eu => client::API_ORIGIN_EU,
            Self::In => client::API_ORIGIN_IN,
        }
    }

    pub(crate) fn insights_origin(self) -> &'static str {
        match self {
            Self::Us => client::INSIGHTS_ORIGIN_US,
            Self::Eu => client::INSIGHTS_ORIGIN_EU,
            Self::In => client::INSIGHTS_ORIGIN_IN,
        }
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JumpcloudRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run read nothing from JumpCloud.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JumpcloudRunFailure)]
pub enum Failure {
    /// The sealed API key could not be opened.
    KeyUnreadable,
    /// JumpCloud refused the API key (HTTP 401): reset, revoked or invalid. Not a missing scope.
    KeyRefused,
    /// JumpCloud could not be reached.
    Unavailable,
}

impl Failure {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::KeyUnreadable => "key_unreadable",
            Self::KeyRefused => "key_refused",
            Self::Unavailable => "unavailable",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "key_unreadable" => Some(Self::KeyUnreadable),
            "key_refused" => Some(Self::KeyRefused),
            "unavailable" => Some(Self::Unavailable),
            _ => None,
        }
    }
}

/// The key that seals JumpCloud API keys at rest. Its bytes never leave this value.
pub(crate) struct ApiKeySeal(LessSafeKey);

impl fmt::Debug for ApiKeySeal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApiKeySeal(..)")
    }
}

fn aad(workspace: &str, org_id: &str) -> Vec<u8> {
    let mut aad = workspace.as_bytes().to_vec();
    aad.push(0);
    aad.extend_from_slice(org_id.as_bytes());
    aad
}

impl ApiKeySeal {
    pub(crate) fn new(secret: &EncryptionSecret) -> Self {
        Self(secret.key(Purpose::JumpcloudApiKey))
    }

    pub(crate) fn seal(&self, workspace: &str, org_id: &str, key: &ApiKey) -> Option<Vec<u8>> {
        server_secret::seal(&self.0, &aad(workspace, org_id), key.sealable()).ok()
    }

    pub(crate) fn open(&self, workspace: &str, org_id: &str, sealed: &[u8]) -> Option<ApiKey> {
        server_secret::open(
            &self.0,
            &aad(workspace, org_id),
            sealed,
            ApiKey::from_opened,
        )
    }
}

/// The JumpCloud connection settings of this installation. The API key lives in a server-side
/// secret file read at connect time and sealed at rest in PostgreSQL; it never passes through
/// browser requests, responses, logs, checks or receipts.
pub struct Config {
    workspace: String,
    region: Region,
    api_key_file: PathBuf,
    seal: ApiKeySeal,
    jumpcloud: JumpCloud,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("region", &self.region)
            .finish_non_exhaustive()
    }
}

impl Config {
    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    pub(crate) fn region(&self) -> Region {
        self.region
    }

    /// Where the API key is read from at connect time; the key itself never prints.
    pub fn api_key_file(&self) -> String {
        self.api_key_file.display().to_string()
    }

    pub(crate) fn api_key_path(&self) -> &PathBuf {
        &self.api_key_file
    }

    pub(crate) fn seal(&self) -> &ApiKeySeal {
        &self.seal
    }

    pub(crate) fn jumpcloud(&self) -> &JumpCloud {
        &self.jumpcloud
    }

    /// Reads the settings at startup. `None` when no JumpCloud setting is present. Refuses to
    /// start without shared OIDC sign-in, in public demo mode, or without the server encryption
    /// secret that seals the API key at rest.
    pub fn load(policy: &access::AccessPolicy, shared_oidc: bool) -> io::Result<Option<Arc<Self>>> {
        Self::load_with(policy, shared_oidc, &setting, server_secret::configure)
    }

    pub fn load_with(
        policy: &access::AccessPolicy,
        shared_oidc: bool,
        lookup: Lookup<'_>,
        secret: impl FnOnce() -> io::Result<Option<EncryptionSecret>>,
    ) -> io::Result<Option<Arc<Self>>> {
        if SETTINGS.iter().all(|key| lookup(key).is_none()) {
            return Ok(None);
        }
        let invalid = |reason: &str| {
            io::Error::other(format!(
                "Invalid JumpCloud connector configuration: {reason}"
            ))
        };
        if !shared_oidc {
            return Err(invalid("shared OIDC sign-in is required"));
        }
        if policy.public_demo {
            return Err(invalid("the public demo cannot hold JumpCloud credentials"));
        }
        let workspace = lookup(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE must name a private workspace")
            })?;
        let api_key_file = lookup(API_KEY_FILE)
            .map(|path| path.trim().to_owned())
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid("OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE must name the API key file on the server")
            })?;
        let region = match lookup(REGION) {
            None => Region::Us,
            Some(value) => Region::parse(&value)
                .ok_or_else(|| invalid("OPEN_COMPLIANCE_JUMPCLOUD_REGION must be us, eu, or in"))?,
        };
        let Some(secret) = secret()? else {
            return Err(invalid(
                "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE is required to seal the JumpCloud API key",
            ));
        };
        let api_origin =
            Url::parse(region.api_origin()).map_err(|_| invalid("invalid JumpCloud API origin"))?;
        let insights_origin = Url::parse(region.insights_origin())
            .map_err(|_| invalid("invalid JumpCloud Directory Insights origin"))?;
        let jumpcloud = JumpCloud::new(api_origin, insights_origin)
            .map_err(|_| invalid("no HTTPS client for JumpCloud"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            region,
            api_key_file,
            seal: ApiKeySeal::new(&secret),
            jumpcloud,
        })))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(
        workspace: &str,
        api_origin: Url,
        insights_origin: Url,
        api_key_file: PathBuf,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            region: Region::Us,
            api_key_file,
            seal: ApiKeySeal::new(&EncryptionSecret::from_bytes(&[9; 32])),
            jumpcloud: JumpCloud::new(api_origin, insights_origin).unwrap(),
        })
    }
}

#[cfg(test)]
mod tests;
