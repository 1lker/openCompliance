//! The operator's connector inventory: which providers are enabled, which resources each
//! may read, where its secret comes from, and how its runs went.
//!
//! Environment settings stay the bootstrap. The inventory records the active choices and
//! lets an operator change the resource selection and the secret reference at runtime,
//! and disconnect without losing any earlier run, check or receipt. Connection
//! health is its own state, recorded through [`crate::connector_contract::health`] and never
//! merged with coverage or a check result.

pub mod accounts;
pub mod example;
pub(crate) mod limits;
pub mod secret_reference;
pub mod store;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{
    AppError, ErrorCode,
    connector_contract::{
        CoverageReason, Provider,
        health::{self, HealthState},
    },
    errors,
    people::PersonRef,
};

/// Whether a provider may collect for a workspace. Other features, such as a rule catalog
/// that marks rules of an unavailable source, read this instead of the settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConnectorCollectionState)]
pub enum CollectionState {
    NotConfigured,
    Connected,
    Disconnected,
}

/// `configured` says whether the deployment enables the provider for this workspace.
pub async fn collection_state(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    configured: bool,
) -> Result<CollectionState, sqlx::Error> {
    if !configured {
        return Ok(CollectionState::NotConfigured);
    }
    Ok(
        if disconnected(connection, workspace, provider, "").await? {
            CollectionState::Disconnected
        } else {
            CollectionState::Connected
        },
    )
}

/// Refuses a new collection run of a disconnected connector. The inventory row is held
/// `FOR SHARE` until the caller's transaction ends, so a disconnect waits for the run this
/// check admits and the next run is refused.
pub async fn require_connected(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<(), AppError> {
    if disconnected(connection, workspace, provider, "FOR SHARE")
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }
    Ok(())
}

/// When the provider's inventory row last changed, read `FOR SHARE` as [`require_connected`]
/// reads it; `None` while the workspace has no row. Two reads that differ across an upstream
/// call tell the caller a disconnect or a reconnect happened in between.
pub async fn changed_at(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT updated_at FROM connector_inventory
         WHERE workspace_id = $1 AND provider = $2 FOR SHARE",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .fetch_optional(connection)
    .await
}

/// Whether the connector is disconnected, with its inventory row held `FOR SHARE` until the
/// caller's transaction ends, as [`require_connected`] holds it.
pub async fn disconnected_held(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<bool, sqlx::Error> {
    disconnected(connection, workspace, provider, "FOR SHARE").await
}

/// Result of checking whether a connector is connected and capturing its inventory change fence
/// in one `FOR SHARE` query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectedFence {
    /// Connected; holds the inventory row's `updated_at` (`None` when no inventory row exists yet).
    Connected(Option<DateTime<Utc>>),
    /// Disconnected in `connector_inventory`.
    Disconnected,
}

/// Checks whether `provider` is connected for `workspace` and reads its `updated_at` change fence
/// atomically in one `FOR SHARE` query.
pub async fn connected_fence(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<ConnectedFence, sqlx::Error> {
    let row = sqlx::query_as::<_, (bool, DateTime<Utc>)>(
        "SELECT disconnected_at IS NOT NULL, updated_at FROM connector_inventory
         WHERE workspace_id = $1 AND provider = $2 FOR SHARE",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .fetch_optional(connection)
    .await?;
    Ok(match row {
        None => ConnectedFence::Connected(None),
        Some((true, _)) => ConnectedFence::Disconnected,
        Some((false, updated_at)) => ConnectedFence::Connected(Some(updated_at)),
    })
}

/// Whether `provider` is connected for `workspace` and its inventory row's `updated_at` still
/// equals `fence` captured at claim time, holding any existing row `FOR SHARE` until the
/// transaction ends.
pub async fn connected_since(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    fence: Option<DateTime<Utc>>,
) -> Result<bool, sqlx::Error> {
    Ok(connected_fence(connection, workspace, provider).await? == ConnectedFence::Connected(fence))
}

/// Acquires a transaction-scoped advisory lock for `(workspace, provider)` so a first-ever
/// disconnect (before any `connector_inventory` row exists to lock `FOR SHARE` / `FOR UPDATE`)
/// serializes cleanly with in-flight connector run commits and claims.
///
/// Callers must acquire this lock before locking `connector_inventory`, connector schedule rows,
/// or run/finding tables so lock order stays strictly acyclic.
pub async fn lock_provider(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array('connector-disconnect'::text, $1::text, $2::text)::text,
             0
         ))",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .execute(connection)
    .await?;
    Ok(())
}

/// Serializes with a concurrent first-ever disconnect via [`lock_provider`], then checks whether
/// `provider` is connected for `workspace` and captures its `updated_at` change fence.
pub async fn lock_connected_fence(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<ConnectedFence, sqlx::Error> {
    lock_provider(&mut *connection, workspace, provider).await?;
    connected_fence(connection, workspace, provider).await
}

/// Serializes with a concurrent first-ever disconnect via [`lock_provider`], then verifies that
/// `provider` is still connected for `workspace` and its inventory row's `updated_at` still
/// equals `fence` captured at claim time.
pub async fn lock_connected_since(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    fence: Option<DateTime<Utc>>,
) -> Result<bool, sqlx::Error> {
    lock_provider(&mut *connection, workspace, provider).await?;
    connected_since(connection, workspace, provider, fence).await
}

async fn disconnected(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    locking: &str,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!(
        "SELECT disconnected_at IS NOT NULL FROM connector_inventory
         WHERE workspace_id = $1 AND provider = $2 {locking}"
    )))
    .bind(workspace)
    .bind(provider.as_str())
    .fetch_optional(connection)
    .await?
    .unwrap_or(false))
}

/// Connection health as the inventory shows it, separate from coverage and check results.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConnectorInventoryHealth)]
pub enum Health {
    /// No validation or run has recorded health yet.
    Unchecked,
    Healthy,
    /// Rate limited or partial.
    Degraded,
    /// Access denied, credential invalid or source unreachable.
    Failing,
    Disconnected,
}

impl Health {
    pub fn from_recorded(state: HealthState) -> Self {
        match state {
            HealthState::Verified => Self::Healthy,
            HealthState::Degraded => Self::Degraded,
            HealthState::Revoked => Self::Failing,
            HealthState::NotConfigured | HealthState::Configured => Self::Unchecked,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConnectorSecretSource)]
pub(crate) enum SecretSource {
    /// A file path or a name inside the connector secret directory.
    File,
    /// An environment setting, named here without its value.
    Setting,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ConnectorSecretReference)]
pub struct SecretReference {
    source: SecretSource,
    reference: String,
}

impl SecretReference {
    pub fn file(reference: impl Into<String>) -> Self {
        Self {
            source: SecretSource::File,
            reference: reference.into(),
        }
    }

    pub fn setting(name: &str) -> Self {
        Self {
            source: SecretSource::Setting,
            reference: name.to_owned(),
        }
    }

    pub fn reference(&self) -> &str {
        &self.reference
    }
}

/// Why the active secret reference cannot serve source calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConnectorSecretProblem)]
pub enum SecretProblem {
    /// The reference names nothing that can be read.
    Unreadable,
    /// The reference is a link, leaves the secret directory, or is not a small regular file.
    Refused,
    /// The file was read but holds no valid private key.
    InvalidKey,
}

/// The one resource a provider's runs read when it reads only one of its selection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ConnectorCollectedResource)]
pub(crate) struct CollectedResource {
    resource: String,
    /// False when the selection leaves it out: then no run starts and no next run is shown.
    selected: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConnectorRunCoverage)]
pub enum RunCoverage {
    Complete,
    Incomplete,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ConnectorDisconnection)]
pub struct Disconnection {
    at: DateTime<Utc>,
    by: PersonRef,
}

/// What an operator can change for a provider in this version.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ConnectorActions)]
pub(crate) struct Actions {
    change_scope: bool,
    rotate_secret: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ConnectorInventoryItem)]
pub struct Connector {
    provider: Provider,
    collection: CollectionState,
    health: Health,
    /// The provider's reason category for a degraded or failing health, as the latest
    /// validation or run recorded it: a permission missing, the source unreachable, a rate
    /// limit or an incomplete listing. Null for any other health, and for a credential the
    /// provider refused, which records no category.
    #[schema(required = true)]
    health_reason: Option<CoverageReason>,
    /// Repositories for GitHub; the customer for Google Workspace.
    resources: Vec<String>,
    /// The name the source last reported for the first resource (an organization's name), so a
    /// screen names the account rather than show its identifier. Null when the recorded results
    /// carry only the identifier.
    #[schema(required = true)]
    resource_name: Option<String>,
    /// Whether an administrator left out part of what `resources` name, as projects of a Google
    /// Cloud organization, so that the connector does not read all of it.
    part_left_out: bool,
    secret_reference: SecretReference,
    /// The reference replaced by the last rotation, kept until the new one completes a run.
    #[schema(required = true)]
    previous_secret_reference: Option<String>,
    #[schema(required = true)]
    rotated_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub disconnected: Option<Disconnection>,
    #[schema(required = true)]
    last_attempt_at: Option<DateTime<Utc>>,
    /// Only a run with complete coverage advances this time.
    #[schema(required = true)]
    last_complete_run_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    last_run_coverage: Option<RunCoverage>,
    #[schema(required = true)]
    pub next_run_at: Option<DateTime<Utc>>,
    /// GitHub collects only the deployment's repository; null for a provider that reads
    /// every selected resource.
    #[schema(required = true)]
    collected_resource: Option<CollectedResource>,
    /// Set while the active secret reference cannot serve source calls; health is failing.
    #[schema(required = true)]
    secret_problem: Option<SecretProblem>,
    actions: Actions,
}

impl Connector {
    pub fn provider(&self) -> Provider {
        self.provider
    }

    /// Marks a disconnected response as unconfigured when no server settings remain (for example,
    /// after disconnecting an unconfigured HR provider that still had an active roster row).
    pub fn mark_unconfigured(&mut self) {
        self.collection = CollectionState::NotConfigured;
    }
}

/// The bootstrap a provider starts from: environment settings read at start.
pub struct Bootstrap {
    pub provider: Provider,
    pub resources: Vec<String>,
    /// GitHub repositories selected by ID: then they are the selection, which the
    /// repository decisions change and the inventory only shows.
    pub selected_by_id: bool,
    pub secret: SecretReference,
    pub runtime_changes: bool,
    /// The one resource runs read, when the provider reads only one of its selection.
    pub collected: Option<String>,
    /// Whether a secret directory is configured, so a reference can be rotated.
    pub rotatable: bool,
    pub secret_problem: Option<SecretProblem>,
    /// Whether the provider has an active stored connection (always true for deployment-only
    /// providers; false for workspace-connected providers before `/connect` or after disconnect).
    pub has_connection: bool,
}

/// GitHub owner and repository names compare case-insensitively, as GitHub treats them.
pub fn selects(resources: &[String], resource: &str) -> bool {
    resources
        .iter()
        .any(|selected| selected.eq_ignore_ascii_case(resource))
}

impl Bootstrap {
    /// The selection and secret reference in force: the inventory's, else the bootstrap's.
    pub fn effective(&self, row: Option<&store::Row>) -> (Vec<String>, SecretReference) {
        let resources = match row {
            Some(row) if !self.selected_by_id => row.resources.clone(),
            _ => self.resources.clone(),
        };
        let secret = row
            .and_then(|row| row.secret_reference.clone())
            .map_or_else(|| self.secret.clone(), SecretReference::file);
        (resources, secret)
    }
}

/// The connectors whose account ID people cannot read, so the list shows the name the source
/// reported for it. Only these read it: every other provider's row shows its resources as set.
const NAMES_ITS_RESOURCE: [Provider; 3] = [Provider::Anthropic, Provider::Openai, Provider::Clerk];

pub async fn describe(
    connection: &mut PgConnection,
    workspace: &str,
    bootstrap: &Bootstrap,
) -> Result<Connector, sqlx::Error> {
    let provider = bootstrap.provider;
    let row = store::read(connection, workspace, provider).await?;
    let (resources, secret_reference) = bootstrap.effective(row.as_ref());
    let times = store::run_times(connection, workspace, provider, &bootstrap.resources).await?;
    let resource_name = match resources.first() {
        Some(resource) if NAMES_ITS_RESOURCE.contains(&provider) => {
            store::resource_name(connection, workspace, provider, resource).await?
        }
        _ => None,
    };
    let part_left_out = provider == Provider::GoogleCloud
        && store::part_left_out(connection, workspace, &resources).await?;
    let disconnected = row.as_ref().and_then(|row| {
        Some(Disconnection {
            at: row.disconnected_at?,
            by: row.disconnected_by.clone()?,
        })
    });
    let (health, health_reason) = if disconnected.is_some() {
        (Health::Disconnected, None)
    } else {
        let latest = health::latest(connection, workspace, provider).await?;
        let health = Health::from_recorded(latest.state);
        let reason = latest
            .reason
            .filter(|_| matches!(health, Health::Degraded | Health::Failing));
        (health, reason)
    };
    let connected = disconnected.is_none() && bootstrap.has_connection;
    let collection = if disconnected.is_some() {
        CollectionState::Disconnected
    } else if bootstrap.has_connection {
        CollectionState::Connected
    } else {
        CollectionState::NotConfigured
    };
    let collected_resource = bootstrap
        .collected
        .as_ref()
        .map(|resource| CollectedResource {
            selected: selects(&resources, resource),
            resource: resource.clone(),
        });
    let collecting = connected
        && collected_resource
            .as_ref()
            .is_none_or(|collected| collected.selected);
    Ok(Connector {
        provider,
        collection,
        health,
        health_reason,
        resources,
        resource_name,
        part_left_out,
        secret_reference,
        previous_secret_reference: row
            .as_ref()
            .and_then(|row| row.previous_secret_reference.clone()),
        rotated_at: row.as_ref().and_then(|row| row.rotated_at),
        disconnected,
        last_attempt_at: times.last_attempt_at,
        last_complete_run_at: times.last_complete_run_at,
        last_run_coverage: times.last_run_complete.map(|complete| {
            if complete {
                RunCoverage::Complete
            } else {
                RunCoverage::Incomplete
            }
        }),
        next_run_at: times.next_run_at.filter(|_| collecting),
        collected_resource,
        secret_problem: bootstrap.secret_problem.filter(|_| connected),
        actions: Actions {
            change_scope: connected && bootstrap.runtime_changes,
            rotate_secret: connected && bootstrap.runtime_changes && bootstrap.rotatable,
        },
    })
}
