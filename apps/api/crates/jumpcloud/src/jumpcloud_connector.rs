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
use sqlx::{PgConnection, PgExecutor};
use url::Url;
use utoipa::ToSchema;

use self::client::{ApiKey, JumpCloud};
use crate::{
    access,
    config::{Lookup, setting},
    connector_contract::Provider,
    connector_inventory::SecretReference,
    saved_settings::{self, Candidate, WorkspaceSecrets},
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
    const ALL: [Self; 3] = [Self::Us, Self::Eu, Self::In];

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

/// Which workspaces a server collects for, and where a workspace's region and API key are read.
enum Serves {
    /// `single` mode: the workspace the connector's settings name, its region and its key file.
    Workspace {
        id: String,
        region: Region,
        api_key_file: PathBuf,
    },
    /// `multi` mode: every workspace that saved an API key of its own.
    EachWorkspace(Box<WorkspaceSecrets>),
}

/// The JumpCloud connection settings of this server. An API key is read once, when an
/// administrator connects, and sealed at rest in PostgreSQL; it never passes through responses,
/// logs, checks or receipts.
pub struct Config {
    serves: Serves,
    seal: ApiKeySeal,
    /// One client for each of [`Region::ALL`], in that order.
    clients: [JumpCloud; Region::ALL.len()],
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = formatter.debug_struct("Config");
        if let Serves::Workspace { id, region, .. } = &self.serves {
            shown.field("workspace", id).field("region", region);
        }
        shown.finish_non_exhaustive()
    }
}

/// JumpCloud as one workspace has it set up on this server.
#[derive(Clone, Debug)]
pub struct WorkspaceConfig {
    server: Arc<Config>,
    workspace: String,
    region: Region,
}

impl WorkspaceConfig {
    pub(crate) fn workspace(&self) -> &str {
        &self.workspace
    }

    pub(crate) fn region(&self) -> Region {
        self.region
    }

    pub(crate) fn seal(&self) -> &ApiKeySeal {
        &self.server.seal
    }

    pub(crate) fn jumpcloud(&self) -> &JumpCloud {
        &self.server.clients[self.region as usize]
    }

    /// Safe metadata describing where the API key is read from; never contains a secret.
    pub fn secret_reference(&self) -> SecretReference {
        match self.server.api_key_file() {
            Some(path) => SecretReference::file(path),
            None => SecretReference::setting(API_KEY_FILE),
        }
    }

    /// The API key to connect with: from the operator's file, or the one the workspace saved for
    /// itself. `None` when there is none that can be read.
    pub(crate) async fn read_api_key<'e>(
        &self,
        executor: impl PgExecutor<'e>,
    ) -> Result<Option<ApiKey>, sqlx::Error> {
        match &self.server.serves {
            Serves::Workspace { api_key_file, .. } => {
                saved_settings::credential_or(
                    executor,
                    Provider::Jumpcloud,
                    API_KEY_FILE,
                    api_key_file,
                    ApiKey::parse,
                    async {
                        let raw = tokio::fs::read_to_string(api_key_file).await.ok()?;
                        ApiKey::parse(&raw)
                    },
                )
                .await
            }
            Serves::EachWorkspace(secrets) => {
                secrets
                    .read(
                        executor,
                        &self.workspace,
                        Provider::Jumpcloud,
                        API_KEY_FILE,
                        ApiKey::parse,
                    )
                    .await
            }
        }
    }

    /// Whether the workspace still has JumpCloud set up in the same region.
    pub(crate) async fn still_set_up(
        &self,
        connection: &mut PgConnection,
    ) -> Result<bool, sqlx::Error> {
        let now = self.server.set_up_for(connection, &self.workspace).await?;
        Ok(now.is_some_and(|now| now.region == self.region))
    }

    /// Whether `key`, read before the network call, and this region are still the ones the
    /// workspace connects with. A key the workspace saved stays locked until the caller's
    /// transaction ends, so a change of its settings waits and then finds this connection.
    pub(crate) async fn still_connects_with(
        &self,
        connection: &mut PgConnection,
        key: &ApiKey,
    ) -> Result<bool, sqlx::Error> {
        if let Serves::Workspace { .. } = self.server.serves {
            return Ok(true);
        }
        Ok(self
            .read_api_key(&mut *connection)
            .await?
            .is_some_and(|saved| saved == *key)
            && self.still_set_up(connection).await?)
    }
}

/// Whether the region in `changes`, if there is one, is a region of JumpCloud.
pub fn valid_region(changes: &Candidate<'_>) -> bool {
    changes
        .get(REGION)
        .is_none_or(|value| Region::parse(value).is_some())
}

impl Config {
    /// The one workspace a server in `single` mode collects for; none in `multi` mode.
    pub fn workspace(&self) -> Option<&str> {
        match &self.serves {
            Serves::Workspace { id, .. } => Some(id),
            Serves::EachWorkspace(_) => None,
        }
    }

    /// The path of the operator's API key file; none when each workspace saves its own key.
    pub fn api_key_file(&self) -> Option<String> {
        match &self.serves {
            Serves::Workspace { api_key_file, .. } => Some(api_key_file.display().to_string()),
            Serves::EachWorkspace(_) => None,
        }
    }

    fn of(self: &Arc<Self>, workspace: &str, region: Region) -> WorkspaceConfig {
        WorkspaceConfig {
            server: self.clone(),
            workspace: workspace.to_owned(),
            region,
        }
    }

    /// The region `workspace` reads JumpCloud in, or `None` when that is not known: the settings
    /// name another workspace, or this one saved a value that names no region.
    async fn region_of(
        &self,
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Option<Region>, sqlx::Error> {
        match &self.serves {
            Serves::Workspace { id, region, .. } => Ok((id == workspace).then_some(*region)),
            Serves::EachWorkspace(_) => {
                Ok(
                    saved_settings::own_value(connection, workspace, Provider::Jumpcloud, REGION)
                        .await?
                        .map_or(Some(Region::default()), |value| Region::parse(&value)),
                )
            }
        }
    }

    /// JumpCloud as `workspace` has it set up on this server now: it is the workspace the settings
    /// name, or it saved an API key of its own and did not turn the connector off.
    pub(crate) async fn set_up_for(
        self: &Arc<Self>,
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Option<WorkspaceConfig>, sqlx::Error> {
        if let Serves::EachWorkspace(_) = self.serves
            && !saved_settings::in_use(
                &mut *connection,
                workspace,
                Provider::Jumpcloud,
                &[API_KEY_FILE],
            )
            .await?
        {
            return Ok(None);
        }
        let region = self.region_of(connection, workspace).await?;
        Ok(region.map(|region| self.of(workspace, region)))
    }

    /// JumpCloud as it would be set up for `workspace` with the settings in `candidate`, to check
    /// them before they are saved. `None` when this server does not serve the workspace.
    pub(crate) async fn proposed_for(
        self: &Arc<Self>,
        connection: &mut PgConnection,
        workspace: &str,
        candidate: &Candidate<'_>,
    ) -> Result<Option<WorkspaceConfig>, sqlx::Error> {
        let region = match candidate.get(REGION) {
            Some(value) => Region::parse(value),
            None => self.region_of(connection, workspace).await?,
        };
        Ok(region.map(|region| self.of(workspace, region)))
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
        let clients =
            production_clients().ok_or_else(|| invalid("no HTTPS client for JumpCloud"))?;
        Ok(Some(Arc::new(Self {
            serves: Serves::Workspace {
                id: workspace,
                region,
                api_key_file,
            },
            seal: ApiKeySeal::new(&secret),
            clients,
        })))
    }

    /// The configuration of a server in `multi` mode: each workspace's administrator saves that
    /// workspace's own API key and region, and no environment setting or file is read.
    pub fn for_each_workspace(secret: &EncryptionSecret) -> io::Result<Arc<Self>> {
        let clients = production_clients()
            .ok_or_else(|| io::Error::other("The HTTPS client for JumpCloud could not be built"))?;
        Ok(Self::each_workspace(secret, clients))
    }

    fn each_workspace(
        secret: &EncryptionSecret,
        clients: [JumpCloud; Region::ALL.len()],
    ) -> Arc<Self> {
        Arc::new(Self {
            serves: Serves::EachWorkspace(Box::new(WorkspaceSecrets::new(secret))),
            seal: ApiKeySeal::new(secret),
            clients,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(
        workspace: &str,
        api_origin: Url,
        insights_origin: Url,
        api_key_file: PathBuf,
    ) -> Arc<Self> {
        let client = JumpCloud::new(api_origin, insights_origin).unwrap();
        Arc::new(Self {
            serves: Serves::Workspace {
                id: workspace.to_owned(),
                region: Region::Us,
                api_key_file,
            },
            seal: ApiKeySeal::new(&EncryptionSecret::from_bytes(&[9; 32])),
            clients: Region::ALL.map(|_| client.clone()),
        })
    }

    /// Test helper: [`Config::for_each_workspace`] reading each region from the Console API and
    /// Directory Insights origins that `origins` names for it.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_for_each_workspace(
        secret: &EncryptionSecret,
        origins: impl Fn(Region) -> (Url, Url),
    ) -> Arc<Self> {
        let clients = Region::ALL.map(|region| {
            let (api, insights) = origins(region);
            JumpCloud::new(api, insights).unwrap()
        });
        Self::each_workspace(secret, clients)
    }
}

/// The clients for JumpCloud's own origins, in the order of [`Region::ALL`].
fn production_clients() -> Option<[JumpCloud; Region::ALL.len()]> {
    let client = |region: Region| {
        let api = Url::parse(region.api_origin()).ok()?;
        JumpCloud::new(api, Url::parse(region.insights_origin()).ok()?).ok()
    };
    let [us, eu, india] = Region::ALL.map(client);
    Some([us?, eu?, india?])
}

#[cfg(test)]
mod tests;
