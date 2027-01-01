//! Connector settings an administrator saves in the app instead of the server's environment, and
//! the connectors an administrator turned off.
//!
//! The server reads both when it starts and again each time an administrator saves
//! ([`request_reload`]): [`apply`] opens each sealed secret, writes it to a file only the server
//! can read, and installs the values in `core::config`, where `setting` reads them after the
//! environment. A connector's settings read as unset while it is turned off, whether they came
//! from the app or the environment.

pub mod registry;

use std::{
    collections::{HashMap, HashSet},
    fs, io,
    path::{Path, PathBuf},
    sync::{LazyLock, PoisonError, RwLock},
};

use open_compliance_core::{
    config,
    server_secret::{EncryptionSecret, Purpose},
};
use sqlx::PgExecutor;
use tokio::sync::watch;

use crate::{connector_contract::Provider, device_roster, startup};

pub use registry::{CONNECTIONS, Connection, Field, connection};

/// The setting naming the directory the server writes saved secrets to. It defaults to a
/// directory under the system temporary directory, which the container keeps off its image.
pub const RUNTIME_DIRECTORY: &str = "OPEN_COMPLIANCE_CONNECTOR_RUNTIME_DIRECTORY";

/// The most bytes one saved secret may hold, the same cap as a credential file.
pub const MAX_SECRET_BYTES: usize = crate::secret_file::MAX_CREDENTIAL_FILE_BYTES as usize;

/// The most characters one saved non-secret value may hold.
pub const MAX_VALUE_CHARS: usize = 4096;

/// Whose settings a read or a write means. Neither kind ever stands in for the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope<'a> {
    /// The installation's one set, the only one in `single` mode. The environment's values come
    /// before it.
    Installation,
    /// One workspace's own set. The environment never fills it in.
    Workspace(&'a str),
}

impl<'a> Scope<'a> {
    /// The `workspace_id` of this scope's rows; the installation's rows have none.
    pub fn workspace_id(self) -> Option<&'a str> {
        match self {
            Self::Installation => None,
            Self::Workspace(id) => Some(id),
        }
    }

    /// Whether the server's environment sets `key` for this scope.
    fn set_in_environment(self, key: &str) -> bool {
        self == Self::Installation && config::set_in_environment(key)
    }
}

/// The connectors a workspace connects with settings of its own in `multi` mode. The connection
/// form answers 404 there for every other one: no part of the server reads its settings by
/// workspace yet.
pub const WORKSPACE_PROVIDERS: &[Provider] = &[
    Provider::Anthropic,
    Provider::Auth0,
    Provider::Bamboohr,
    Provider::Clerk,
    Provider::Cloudflare,
    Provider::Confluence,
    Provider::Datadog,
    Provider::Deel,
    Provider::Digitalocean,
    Provider::Doppler,
    Provider::Hetzner,
    Provider::Hibob,
    Provider::Jumpcloud,
    Provider::Kandji,
    Provider::Knowbe4,
    Provider::MongodbAtlas,
    Provider::Netlify,
    Provider::Notion,
    Provider::Onepassword,
    Provider::Openai,
    Provider::Personio,
    Provider::Posthog,
    Provider::Render,
    Provider::Rippling,
    Provider::Sentry,
    Provider::Snowflake,
    Provider::SophosCentral,
    Provider::Supabase,
    Provider::Tailscale,
    Provider::Terraform,
    Provider::Vercel,
    Provider::Zendesk,
];

/// The first part of the additional data of a workspace's own setting. No provider has this name,
/// so a value sealed for a workspace never opens as the installation's, or the other way round.
pub const WORKSPACE_AAD: &str = "connector-setting/v2";

/// The additional data a sealed setting is bound to: the provider and the setting's name, and for
/// a workspace's own setting the workspace before them.
pub fn aad(scope: Scope<'_>, provider: Provider, key: &str) -> Vec<u8> {
    let own = [provider.as_str(), key];
    match scope {
        Scope::Installation => own.join("\0"),
        Scope::Workspace(id) => [WORKSPACE_AAD, id, own[0], own[1]].join("\0"),
    }
    .into_bytes()
}

/// One saved row, as the database holds it.
#[derive(sqlx::FromRow)]
struct Row {
    provider: String,
    setting: String,
    value: Option<String>,
    sealed_value: Option<Vec<u8>>,
}

/// What the server took from the saved settings at its last start or reload.
#[derive(Debug, Default)]
pub struct Applied {
    /// Saved secrets that could not be opened (no encryption secret, or another one), by setting.
    pub unreadable: Vec<String>,
}

/// Deletes the installation's row that names the workspace a connection serves once nothing else of
/// that connection is saved. Otherwise a removed connection would keep reading as one that still
/// needs its settings. The row stays when the environment sets a field of the connection or gives
/// it a credential the form does not show.
async fn remove_leftovers<'e>(
    executor: impl PgExecutor<'e>,
    connections: &[&'static Connection],
) -> Result<(), sqlx::Error> {
    let (providers, settings): (Vec<&str>, Vec<&str>) = connections
        .iter()
        .filter(|connection| {
            let mut fields = connection.fields.iter();
            !environment_credential(connection.provider, &config::environment)
                && !fields.any(|field| config::set_in_environment(field.key))
        })
        .map(|connection| (connection.provider.as_str(), connection.workspace))
        .unzip();
    sqlx::query(
        "DELETE FROM connector_settings leftover
          USING unnest($1::text[], $2::text[]) AS removed(provider, setting)
          WHERE leftover.provider = removed.provider AND leftover.setting = removed.setting
            AND leftover.workspace_id IS NULL
            AND NOT EXISTS (
                SELECT 1 FROM connector_settings other
                 WHERE other.provider = leftover.provider AND other.setting <> leftover.setting
                   AND other.workspace_id IS NULL)",
    )
    .bind(providers)
    .bind(settings)
    .execute(executor)
    .await
    .map(|_| ())
}

/// Reads the installation's saved settings and switches and installs them for `config::setting`.
/// Returns which saved secrets could not be opened; their connectors then read the setting as
/// unset. A workspace's own settings are never installed for the whole server.
pub async fn apply(
    executor: &sqlx::PgPool,
    secret: Option<&EncryptionSecret>,
) -> Result<Applied, sqlx::Error> {
    // A connection removed before the last setting took its row along left one behind.
    remove_leftovers(executor, &CONNECTIONS.iter().collect::<Vec<_>>()).await?;
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT provider, setting, value, sealed_value FROM connector_settings
          WHERE workspace_id IS NULL ORDER BY provider, setting",
    )
    .fetch_all(executor)
    .await?;
    let turned_off: Vec<String> =
        sqlx::query_scalar("SELECT provider FROM connector_switches WHERE workspace_id IS NULL")
            .fetch_all(executor)
            .await?;
    let directory = runtime_directory();
    let applied = install(&rows, &turned_off, secret, &directory);
    *ACTIVE.write().unwrap_or_else(PoisonError::into_inner) = secret.map(|secret| {
        std::sync::Arc::new(ActiveCredentials {
            pool: executor.clone(),
            key: secret.key(Purpose::ConnectorSetting),
            directory,
        })
    });
    end_removals(executor).await?;
    startup::clear_refusals();
    *LOADED_AT.write().unwrap_or_else(PoisonError::into_inner) = Some(chrono::Utc::now());
    Ok(applied)
}

/// Opens the secrets workspaces saved for themselves, one workspace's at a time. It never reads
/// the installation's settings, the environment or a file.
pub struct WorkspaceSecrets(ring::aead::LessSafeKey);

impl WorkspaceSecrets {
    pub fn new(secret: &EncryptionSecret) -> Self {
        Self(secret.key(Purpose::ConnectorSetting))
    }

    /// The secret `workspace` saved as `key`, or `None` when it saved none or the saved one does
    /// not open. The row stays locked against a change for the rest of the caller's transaction.
    pub async fn read<'e, T>(
        &self,
        executor: impl PgExecutor<'e>,
        workspace: &str,
        provider: Provider,
        key: &str,
        parse: impl FnOnce(&str) -> Option<T>,
    ) -> Result<Option<T>, sqlx::Error> {
        let saved = self.read_optional(executor, workspace, provider, key, parse);
        Ok(saved.await?.flatten())
    }

    /// The same for a secret the workspace may leave out: `None` when it saved none, and
    /// `Some(None)` when the saved one does not open.
    pub async fn read_optional<'e, T>(
        &self,
        executor: impl PgExecutor<'e>,
        workspace: &str,
        provider: Provider,
        key: &str,
        parse: impl FnOnce(&str) -> Option<T>,
    ) -> Result<Option<Option<T>>, sqlx::Error> {
        let sealed: Option<Option<Vec<u8>>> = sqlx::query_scalar(
            "SELECT sealed_value FROM connector_settings
              WHERE workspace_id = $1 AND provider = $2 AND setting = $3 FOR SHARE",
        )
        .bind(workspace)
        .bind(provider.as_str())
        .bind(key)
        .fetch_optional(executor)
        .await?;
        Ok(sealed.map(|sealed| {
            open_compliance_core::server_secret::open(
                &self.0,
                &aad(Scope::Workspace(workspace), provider, key),
                &sealed?,
                |plain| parse(std::str::from_utf8(plain).ok()?),
            )
        }))
    }

    /// The two secrets `workspace` saved as `keys`, or `None` unless it saved both and both open.
    /// They are read in one statement, which takes their locks in the order of [`lock_own`].
    pub async fn read_pair<'e, T>(
        &self,
        executor: impl PgExecutor<'e>,
        workspace: &str,
        provider: Provider,
        keys: [&str; 2],
        parse: impl FnOnce(&str, &str) -> Option<T>,
    ) -> Result<Option<T>, sqlx::Error> {
        let saved: Vec<(String, Option<Vec<u8>>)> = sqlx::query_as(
            "SELECT setting, sealed_value FROM connector_settings
              WHERE workspace_id = $1 AND provider = $2 AND setting = ANY($3)
              ORDER BY setting FOR SHARE",
        )
        .bind(workspace)
        .bind(provider.as_str())
        .bind(keys)
        .fetch_all(executor)
        .await?;
        let sealed = |key: &str| saved.iter().find(|(name, _)| name == key)?.1.as_deref();
        let [first, second] = keys;
        let Some((left, right)) = sealed(first).zip(sealed(second)) else {
            return Ok(None);
        };
        use open_compliance_core::server_secret::open;
        let aad = |key| aad(Scope::Workspace(workspace), provider, key);
        Ok(open(&self.0, &aad(first), left, |left| {
            open(&self.0, &aad(second), right, |right| {
                let left = std::str::from_utf8(left).ok()?;
                parse(left, std::str::from_utf8(right).ok()?)
            })
        }))
    }
}

/// The plain value `workspace` saved for itself as `key`, if it saved one. Never the
/// installation's.
pub async fn own_value<'e>(
    executor: impl PgExecutor<'e>,
    workspace: &str,
    provider: Provider,
    key: &str,
) -> Result<Option<String>, sqlx::Error> {
    let value: Option<Option<String>> = sqlx::query_scalar(
        "SELECT value FROM connector_settings
          WHERE workspace_id = $1 AND provider = $2 AND setting = $3",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(key)
    .fetch_optional(executor)
    .await?;
    Ok(value.flatten())
}

/// [`own_value`] for each of `keys`, all as they were at one moment.
pub async fn own_values<'e>(
    executor: impl PgExecutor<'e>,
    workspace: &str,
    provider: Provider,
    keys: &[&str],
) -> Result<Vec<Option<String>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT own.value FROM unnest($3::text[]) WITH ORDINALITY asked (setting, position)
           LEFT JOIN connector_settings own ON own.workspace_id = $1 AND own.provider = $2
                 AND own.setting = asked.setting
          ORDER BY asked.position",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(keys)
    .fetch_all(executor)
    .await
}

/// When the installation's `key` was last saved in the app, or `None` when the app holds none or
/// the environment sets it.
pub async fn saved_at<'e>(
    executor: impl PgExecutor<'e>,
    provider: Provider,
    key: &str,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, sqlx::Error> {
    if config::set_in_environment(key) {
        return Ok(None);
    }
    sqlx::query_scalar(
        "SELECT updated_at FROM connector_settings
          WHERE workspace_id IS NULL AND provider = $1 AND setting = $2",
    )
    .bind(provider.as_str())
    .bind(key)
    .fetch_optional(executor)
    .await
}

/// The SQL condition that the workspace named by the expression `workspace` connects `provider`
/// with settings of its own: it saved one of `keys` and has not turned the connector off.
/// `workspace` and `keys` come from the source, never from a request.
pub fn in_use_sql(workspace: &'static str, provider: Provider, keys: &[&'static str]) -> String {
    let provider = provider.as_str();
    let keys = keys.join("', '");
    format!(
        "(EXISTS (SELECT FROM connector_settings own
                   WHERE own.workspace_id = {workspace} AND own.provider = '{provider}'
                     AND own.setting IN ('{keys}'))
          AND NOT EXISTS (SELECT FROM connector_switches off
                           WHERE off.workspace_id = {workspace} AND off.provider = '{provider}'))"
    )
}

/// Whether `workspace` connects `provider` with settings of its own now. See [`in_use_sql`].
pub async fn in_use<'e>(
    executor: impl PgExecutor<'e>,
    workspace: &str,
    provider: Provider,
    keys: &[&'static str],
) -> Result<bool, sqlx::Error> {
    let condition = in_use_sql("$1", provider, keys);
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {condition}")))
        .bind(workspace)
        .fetch_one(executor)
        .await
}

/// What tells the account `workspace` connects now from those it left before: when it last had its
/// settings again after a removal, or after a secret that nothing tied to the account before. Empty
/// when it never left one.
pub async fn connected_since<'e>(
    executor: impl PgExecutor<'e>,
    workspace: &str,
    provider: Provider,
) -> Result<String, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT coalesce(max(restored_at)::text, '') FROM connector_settings_removals
          WHERE workspace_id = $1 AND provider = $2",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .fetch_one(executor)
    .await
}

/// The secret of a connector that keeps no connection of its own and reads its account with the
/// saved settings every time, or each of the secrets that can take its place; none for one that
/// seals a copy of the secret with its connection.
fn read_every_time(provider: Provider) -> Option<Vec<&'static str>> {
    match provider {
        // Their secret field that is not optional in the registry or one of its alternatives, so
        // the key is written in one place.
        Provider::Anthropic
        | Provider::Auth0
        | Provider::Bamboohr
        | Provider::Clerk
        | Provider::Cloudflare
        | Provider::Confluence
        | Provider::Datadog
        | Provider::Deel
        | Provider::Doppler
        | Provider::Hetzner
        | Provider::Hibob
        | Provider::Kandji
        | Provider::Knowbe4
        | Provider::Netlify
        | Provider::Notion
        | Provider::Onepassword
        | Provider::Openai
        | Provider::Personio
        | Provider::Posthog
        | Provider::Rippling
        | Provider::Sentry
        | Provider::Snowflake
        | Provider::SophosCentral
        | Provider::Supabase
        | Provider::Tailscale
        | Provider::Terraform
        | Provider::Vercel
        | Provider::Zendesk => {
            let fields = connection(provider)?.fields.iter();
            let secrets =
                fields.filter(|field| field.secret && (!field.optional || field.alternative));
            Some(secrets.map(|field| field.key).collect())
        }
        _ => None,
    }
}

/// Whether `workspace` has connected an account of `provider`, one of [`WORKSPACE_PROVIDERS`].
pub async fn connected<'e>(
    executor: impl PgExecutor<'e>,
    workspace: &str,
    provider: Provider,
) -> Result<bool, sqlx::Error> {
    if let Some(keys) = read_every_time(provider) {
        return in_use(executor, workspace, provider, &keys).await;
    }
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT FROM {}_connections WHERE workspace_id = $1)",
        provider.as_str()
    )))
    .bind(workspace)
    .fetch_one(executor)
    .await
}

/// Locks `workspace`'s saved settings of `provider` before a save writes anything else, in the
/// order every reader that connects with them takes its locks.
pub async fn lock_own<'e>(
    executor: impl PgExecutor<'e>,
    workspace: &str,
    provider: Provider,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT FROM connector_settings WHERE workspace_id = $1 AND provider = $2
          ORDER BY setting FOR UPDATE",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .execute(executor)
    .await
    .map(|_| ())
}

// The runtime files remain available to setup checks. For a connector with live
// rotation the committed setting is authoritative even before the next reload.
struct ActiveCredentials {
    pool: sqlx::PgPool,
    key: ring::aead::LessSafeKey,
    directory: PathBuf,
}

static ACTIVE: RwLock<Option<std::sync::Arc<ActiveCredentials>>> = RwLock::new(None);

impl ActiveCredentials {
    /// Those in force, when `path` is the file the app keeps `name` in.
    fn keeping(name: &str, path: &Path) -> Option<std::sync::Arc<Self>> {
        let active = ACTIVE
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()?;
        (path == active.directory.join(name) && !config::set_in_environment(name)).then_some(active)
    }

    /// The installation's saved `name`, or `None` when it is gone or does not open.
    async fn read<'e, T>(
        &self,
        executor: impl PgExecutor<'e>,
        provider: Provider,
        name: &str,
        parse: impl FnOnce(&str) -> Option<T>,
    ) -> Result<Option<T>, sqlx::Error> {
        let sealed: Option<Option<Vec<u8>>> = sqlx::query_scalar(
            "SELECT sealed_value FROM connector_settings
             WHERE workspace_id IS NULL AND provider=$1 AND setting=$2",
        )
        .bind(provider.as_str())
        .bind(name)
        .fetch_optional(executor)
        .await?;
        Ok(sealed.flatten().and_then(|sealed| {
            open_compliance_core::server_secret::open(
                &self.key,
                &aad(Scope::Installation, provider, name),
                &sealed,
                |plain| parse(std::str::from_utf8(plain).ok()?),
            )
        }))
    }
}

/// Read a run's app-managed credential at one database snapshot, or use the
/// deployment's file for an environment-managed connection. Never fall back to a
/// stale file when a saved credential is gone or cannot be decrypted.
pub async fn credential<T>(
    provider: Provider,
    name: &str,
    path: &Path,
    parse: impl FnOnce(&str) -> Option<T>,
) -> Option<T> {
    if let Some(active) = ActiveCredentials::keeping(name, path) {
        return active
            .read(&active.pool, provider, name, parse)
            .await
            .ok()?;
    }
    let file = crate::secret_file::read(path).await.ok()?;
    parse(file.as_str())
}

/// [`credential`] read through `executor`, for a caller that holds a connection and has its own way
/// to read the `file` of the server's environment.
pub async fn credential_or<'e, T>(
    executor: impl PgExecutor<'e>,
    provider: Provider,
    name: &str,
    path: &Path,
    parse: impl FnOnce(&str) -> Option<T>,
    file: impl std::future::Future<Output = Option<T>>,
) -> Result<Option<T>, sqlx::Error> {
    match ActiveCredentials::keeping(name, path) {
        Some(active) => active.read(executor, provider, name, parse).await,
        None => Ok(file.await),
    }
}

// A provider's normal authentication code may read the file more than once
// (for example ARM and Graph). Override exactly that file only in the verification
// future. Parallel runs never see the proposal, even if this request is cancelled.
struct Proposal {
    path: PathBuf,
    value: open_compliance_core::secret_wipe::WipedString,
    used: std::cell::Cell<bool>,
}

tokio::task_local! { static PROPOSAL: Proposal; }

pub async fn verify_file(
    name: &str,
    value: &str,
    check: impl std::future::Future<Output = bool>,
) -> bool {
    let Some(active) = ACTIVE
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
    else {
        return false;
    };
    let proposed = Proposal {
        path: active.directory.join(name),
        value: open_compliance_core::secret_wipe::WipedString::new(value.to_owned()),
        used: std::cell::Cell::new(false),
    };
    PROPOSAL
        .scope(proposed, async {
            check.await && PROPOSAL.with(|candidate| candidate.used.get())
        })
        .await
}

/// Shared authentication clients take just a file path. A scoped probe may read
/// only its proposed file. A normal run resolves the app-owned setting by name.
pub async fn auth_file(path: &Path) -> Option<String> {
    if let Ok(value) = PROPOSAL.try_with(|candidate| {
        (candidate.path == path).then(|| {
            candidate.used.set(true);
            candidate.value.as_str().to_owned()
        })
    }) {
        return value;
    }
    let name = path.file_name()?.to_str()?;
    if let Some(connection) = CONNECTIONS
        .iter()
        .find(|c| c.field(name).is_some_and(|f| f.secret))
    {
        return credential(connection.provider, name, path, |value| {
            Some(value.to_owned())
        })
        .await;
    }
    tokio::fs::read_to_string(path).await.ok()
}

/// Read two app-owned secrets in one statement. Mixed or external configurations
/// are not eligible for pair replacement and continue to use their files.
pub async fn secret_pair<T>(
    provider: Provider,
    (first, a): (&str, &Path),
    (second, b): (&str, &Path),
    parse: impl FnOnce(&str, &str) -> Option<T>,
) -> Option<T> {
    let active = ACTIVE
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if let Some(active) = active
        && a == active.directory.join(first)
        && b == active.directory.join(second)
        && !config::set_in_environment(first)
        && !config::set_in_environment(second)
    {
        let (left, right): (Vec<u8>, Vec<u8>) = sqlx::query_as(
            "SELECT a.sealed_value,b.sealed_value FROM connector_settings a
             JOIN connector_settings b ON a.provider=b.provider
             WHERE a.workspace_id IS NULL AND b.workspace_id IS NULL
               AND a.provider=$1 AND a.setting=$2 AND b.setting=$3",
        )
        .bind(provider.as_str())
        .bind(first)
        .bind(second)
        .fetch_optional(&active.pool)
        .await
        .ok()??;
        use open_compliance_core::server_secret::open;
        let aad = |name| aad(Scope::Installation, provider, name);
        return open(&active.key, &aad(first), &left, |l| {
            open(&active.key, &aad(second), &right, |r| {
                parse(std::str::from_utf8(l).ok()?, std::str::from_utf8(r).ok()?)
            })
        });
    }
    let left = crate::secret_file::read(a).await.ok()?;
    let right = crate::secret_file::read(b).await.ok()?;
    parse(left.as_str(), right.as_str())
}

/// Read a key and its public identifier in one statement so a concurrent replacement
/// cannot mix the old identifier with the new secret. Environment fields stay pinned.
pub async fn credential_pair<T>(
    provider: Provider,
    name: &str,
    identifier: &str,
    path: &Path,
    configured_id: &str,
    parse: impl FnOnce(&str, &str) -> Option<T>,
) -> Option<T> {
    let active = ACTIVE
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if let Some(active) = active
        && path == active.directory.join(name)
        && !config::set_in_environment(name)
    {
        let (sealed, id): (Vec<u8>, Option<String>) = sqlx::query_as(
            "SELECT s.sealed_value, i.value FROM connector_settings s
             LEFT JOIN connector_settings i
               ON i.workspace_id IS NULL AND i.provider=s.provider AND i.setting=$3
             WHERE s.workspace_id IS NULL AND s.provider=$1 AND s.setting=$2",
        )
        .bind(provider.as_str())
        .bind(name)
        .bind(identifier)
        .fetch_optional(&active.pool)
        .await
        .ok()??;
        let id = if config::set_in_environment(identifier) {
            configured_id
        } else {
            id.as_deref()?
        };
        return open_compliance_core::server_secret::open(
            &active.key,
            &aad(Scope::Installation, provider, name),
            &sealed,
            |plain| parse(id, std::str::from_utf8(plain).ok()?),
        );
    }
    let file = crate::secret_file::read(path).await.ok()?;
    parse(configured_id, file.as_str())
}

/// When the server last loaded its connectors with the saved settings.
static LOADED_AT: RwLock<Option<chrono::DateTime<chrono::Utc>>> = RwLock::new(None);

/// When the server last loaded its connectors with the saved settings: a page that saved
/// settings waits for this to change, then reads whether the server refused them.
pub fn loaded_at() -> Option<chrono::DateTime<chrono::Utc>> {
    *LOADED_AT.read().unwrap_or_else(PoisonError::into_inner)
}

fn runtime_directory() -> PathBuf {
    config::setting(RUNTIME_DIRECTORY)
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("open-compliance-connectors"))
}

fn install(
    rows: &[Row],
    turned_off: &[String],
    secret: Option<&EncryptionSecret>,
    directory: &Path,
) -> Applied {
    let mut applied = Applied::default();
    let mut values = HashMap::new();
    let files_ready = prepare_directory(directory)
        .inspect_err(|error| {
            tracing::warn!(%error, "Could not prepare the directory for saved connector secrets");
        })
        .is_ok();
    for row in rows {
        let Some(provider) = registry::provider_named(&row.provider) else {
            continue;
        };
        let Some(connection) = connection(provider) else {
            continue;
        };
        // Only a setting the connector's form names is ever installed.
        if !connection.keys().any(|key| key == row.setting) {
            continue;
        }
        match (&row.value, &row.sealed_value) {
            (Some(value), None) => {
                values.insert(row.setting.clone(), value.clone());
            }
            (None, Some(sealed)) => {
                let opened = files_ready
                    .then(|| {
                        secret.and_then(|secret| {
                            write_secret(secret, provider, &row.setting, sealed, directory)
                        })
                    })
                    .flatten();
                match opened {
                    Some(path) => {
                        values.insert(row.setting.clone(), path.to_string_lossy().into_owned());
                    }
                    None => {
                        tracing::warn!(
                            setting = %row.setting,
                            "A connector secret saved in the app could not be opened"
                        );
                        applied.unreadable.push(row.setting.clone());
                    }
                }
            }
            _ => {}
        }
    }
    let masked: HashSet<String> = turned_off
        .iter()
        .filter_map(|name| registry::provider_named(name))
        .filter_map(connection)
        .flat_map(|connection| connection.keys().map(str::to_owned))
        .collect();
    config::install_saved_settings(values, masked);
    *UNREADABLE.write().unwrap_or_else(PoisonError::into_inner) = applied.unreadable.clone();
    applied
}

/// The saved secrets the last start or reload could not open.
static UNREADABLE: LazyLock<RwLock<Vec<String>>> = LazyLock::new(Default::default);

/// The saved secrets (by setting) the server could not open at its last start or reload.
pub fn unreadable() -> Vec<String> {
    UNREADABLE
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// The secrets `workspace` saved for `connection` that do not open with the server's encryption
/// secret, by setting.
pub async fn unreadable_own<'e>(
    executor: impl PgExecutor<'e>,
    workspace: &str,
    connection: &'static Connection,
    secret: Option<&EncryptionSecret>,
) -> Result<Vec<String>, sqlx::Error> {
    let sealed: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT setting, sealed_value FROM connector_settings
          WHERE workspace_id = $1 AND provider = $2 AND sealed_value IS NOT NULL ORDER BY setting",
    )
    .bind(workspace)
    .bind(connection.provider.as_str())
    .fetch_all(executor)
    .await?;
    Ok(sealed
        .into_iter()
        .filter(|(key, sealed)| {
            let aad = aad(Scope::Workspace(workspace), connection.provider, key);
            !secret.is_some_and(|secret| secret.can_open(Purpose::ConnectorSetting, &aad, sealed))
        })
        .map(|(key, _)| key)
        .collect())
}

/// Empties `directory` (only the files this module wrote) and makes it readable by the server's
/// user alone.
fn prepare_directory(directory: &Path) -> io::Result<()> {
    if directory.exists() {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            if entry.file_type()?.is_file()
                && entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("OPEN_COMPLIANCE_")
            {
                fs::remove_file(entry.path())?;
            }
        }
    } else {
        fs::create_dir_all(directory)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_secret(
    secret: &EncryptionSecret,
    provider: Provider,
    key: &str,
    sealed: &[u8],
    directory: &Path,
) -> Option<PathBuf> {
    let path = directory.join(key);
    secret
        .open_for(
            Purpose::ConnectorSetting,
            &aad(Scope::Installation, provider, key),
            sealed,
            |plain| {
                (!plain.is_empty())
                    .then(|| write_private(&path, plain).ok())
                    .flatten()
            },
        )
        .map(|()| path)
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Counts the reloads asked for; the server reloads its connectors each time it changes.
static RELOAD: LazyLock<watch::Sender<u64>> = LazyLock::new(|| watch::channel(0).0);

/// Asks the server to load its connectors again, after an administrator saved settings or turned
/// a connector on or off.
pub fn request_reload() {
    RELOAD.send_modify(|count| *count = count.wrapping_add(1));
}

/// Wakes when a reload is asked for after this call.
pub fn reloads() -> watch::Receiver<u64> {
    RELOAD.subscribe()
}

/// Where a connector setting's value comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The server's environment sets it; the app cannot change it.
    Environment,
    /// An administrator saved it in the app.
    App,
    /// Nothing sets it.
    Unset,
}

/// One setting of a connector as the form shows it. A secret's value never leaves the server.
#[derive(Debug)]
pub struct Current {
    pub field: &'static Field,
    pub source: Source,
    /// The value, for a non-secret setting.
    pub value: Option<String>,
}

/// Each field of `connection` with where its value comes from now.
pub async fn current<'e>(
    executor: impl PgExecutor<'e>,
    scope: Scope<'_>,
    connection: &'static Connection,
) -> Result<Vec<Current>, sqlx::Error> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT provider, setting, value, sealed_value FROM connector_settings
          WHERE provider = $1 AND workspace_id IS NOT DISTINCT FROM $2",
    )
    .bind(connection.provider.as_str())
    .bind(scope.workspace_id())
    .fetch_all(executor)
    .await?;
    Ok(connection
        .fields
        .iter()
        .map(|field| {
            if scope.set_in_environment(field.key) {
                let value = (!field.secret)
                    .then(|| config::environment(field.key))
                    .flatten();
                return Current {
                    field,
                    source: Source::Environment,
                    value,
                };
            }
            match rows.iter().find(|row| row.setting == field.key) {
                Some(row) => Current {
                    field,
                    source: Source::App,
                    value: if field.secret {
                        None
                    } else {
                        row.value.clone()
                    },
                },
                None => Current {
                    field,
                    source: Source::Unset,
                    value: None,
                },
            }
        })
        .collect())
}

/// The credentials of a connector that only the server's environment gives and its form does not
/// show: a switch for the server's own identity, or a file.
const ENVIRONMENT_CREDENTIALS: &[(Provider, &str)] = &[
    (
        Provider::AzureDevops,
        "OPEN_COMPLIANCE_AZURE_DEVOPS_MANAGED_IDENTITY",
    ),
    (
        Provider::AzureDevops,
        "OPEN_COMPLIANCE_AZURE_DEVOPS_DELEGATED_TOKEN_FILE",
    ),
];

/// Whether `connection` has what it needs to connect now ([`configured`]).
pub async fn is_configured<'e>(
    executor: impl PgExecutor<'e>,
    scope: Scope<'_>,
    connection: &'static Connection,
) -> Result<bool, sqlx::Error> {
    Ok(setup(executor, scope, connection).await?.configured)
}

/// The settings that together name the account a connector reads, with the domain a value may be
/// written with (an empty one for a whole address). An edit that changes one reads another account,
/// so what was read before counts no more. AWS, Azure and Google Cloud are not here: they record
/// each account, subscription or project on its own and leave those they no longer read. Neither is
/// Hetzner: only its tokens tell its projects apart, so an edit of one ends what was read before.
const ACCOUNT_SETTINGS: &[(Provider, &str, Option<&str>)] = &[
    (
        Provider::Anthropic,
        "OPEN_COMPLIANCE_ANTHROPIC_ORGANIZATION",
        None,
    ),
    (Provider::Auth0, "OPEN_COMPLIANCE_AUTH0_DOMAIN", Some("")),
    (
        Provider::Bamboohr,
        "OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN",
        Some(".bamboohr.com"),
    ),
    (Provider::Clerk, "OPEN_COMPLIANCE_CLERK_INSTANCE_ID", None),
    (
        Provider::Cloudflare,
        "OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID",
        None,
    ),
    (
        Provider::Confluence,
        "OPEN_COMPLIANCE_CONFLUENCE_SITE",
        Some(".atlassian.net"),
    ),
    (
        Provider::CrowdstrikeFalcon,
        "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
        Some(""),
    ),
    (Provider::Datadog, "OPEN_COMPLIANCE_DATADOG_SITE", Some("")),
    (
        Provider::Doppler,
        "OPEN_COMPLIANCE_DOPPLER_WORKPLACE_ID",
        None,
    ),
    (Provider::Entra, "OPEN_COMPLIANCE_ENTRA_TENANT_ID", None),
    (Provider::Fleet, "OPEN_COMPLIANCE_FLEET_URL", Some("")),
    (
        Provider::Hibob,
        "OPEN_COMPLIANCE_HIBOB_SERVICE_USER_ID",
        None,
    ),
    (Provider::Intune, "OPEN_COMPLIANCE_INTUNE_TENANT_ID", None),
    (Provider::JamfPro, "OPEN_COMPLIANCE_JAMF_PRO_URL", Some("")),
    (Provider::Jira, "OPEN_COMPLIANCE_JIRA_CLOUD_ID", None),
    (Provider::Kandji, "OPEN_COMPLIANCE_KANDJI_URL", Some("")),
    (
        Provider::Knowbe4,
        "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
        Some(""),
    ),
    (
        Provider::Kubernetes,
        "OPEN_COMPLIANCE_KUBERNETES_URL",
        Some(""),
    ),
    (
        Provider::Linear,
        "OPEN_COMPLIANCE_LINEAR_ORGANIZATION",
        None,
    ),
    (
        Provider::MicrosoftDefenderEndpoint,
        "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
        None,
    ),
    (
        Provider::Netlify,
        "OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG",
        None,
    ),
    (Provider::Oci, "OPEN_COMPLIANCE_OCI_TENANCY", None),
    (Provider::Okta, "OPEN_COMPLIANCE_OKTA_ORG_URL", Some("")),
    (
        Provider::Onepassword,
        "OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID",
        None,
    ),
    (
        Provider::Openai,
        "OPEN_COMPLIANCE_OPENAI_ORGANIZATION",
        None,
    ),
    (
        Provider::Pagerduty,
        "OPEN_COMPLIANCE_PAGERDUTY_REGION",
        None,
    ),
    (
        Provider::Personio,
        "OPEN_COMPLIANCE_PERSONIO_CLIENT_ID",
        None,
    ),
    (
        Provider::Posthog,
        "OPEN_COMPLIANCE_POSTHOG_ORGANIZATION",
        None,
    ),
    (Provider::Posthog, "OPEN_COMPLIANCE_POSTHOG_PROJECT", None),
    (
        Provider::QualysVmdr,
        "OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM",
        None,
    ),
    (
        Provider::Sentinelone,
        "OPEN_COMPLIANCE_SENTINELONE_URL",
        Some(""),
    ),
    (Provider::Sentry, "OPEN_COMPLIANCE_SENTRY_URL", Some("")),
    (
        Provider::Sentry,
        "OPEN_COMPLIANCE_SENTRY_ORGANIZATION",
        None,
    ),
    (
        Provider::Snowflake,
        "OPEN_COMPLIANCE_SNOWFLAKE_ACCOUNT",
        Some(".snowflakecomputing.com"),
    ),
    (Provider::Snyk, "OPEN_COMPLIANCE_SNYK_REGION", None),
    (Provider::Snyk, "OPEN_COMPLIANCE_SNYK_ORG_ID", None),
    (
        Provider::Supabase,
        "OPEN_COMPLIANCE_SUPABASE_ORG_SLUG",
        None,
    ),
    (
        Provider::Tailscale,
        "OPEN_COMPLIANCE_TAILSCALE_TAILNET",
        None,
    ),
    (
        Provider::Terraform,
        "OPEN_COMPLIANCE_TERRAFORM_URL",
        Some(""),
    ),
    (
        Provider::Terraform,
        "OPEN_COMPLIANCE_TERRAFORM_ORGANIZATION",
        None,
    ),
    (Provider::Vercel, "OPEN_COMPLIANCE_VERCEL_TEAM_ID", None),
    (
        Provider::Zendesk,
        "OPEN_COMPLIANCE_ZENDESK_SUBDOMAIN",
        Some(".zendesk.com"),
    ),
];

/// The account a setting names, however it is written: `https://Northwind.zendesk.com/` and
/// `northwind` are the same subdomain of `domain`. The connector reads its setting the same way.
fn account_named(value: &str, domain: Option<&str>) -> String {
    let value = value.trim();
    let Some(domain) = domain else {
        return value.to_owned();
    };
    let name = value.to_ascii_lowercase();
    let host = name.strip_prefix("https://").unwrap_or(&name);
    let host = host.split('/').next().unwrap_or_default();
    host.strip_suffix(domain).unwrap_or(host).to_owned()
}

/// What a connector is set up to read, before or after a save.
pub struct Setup {
    /// Whether it has every setting it needs ([`is_configured`]).
    pub configured: bool,
    /// The account its settings name, one value for each of its [`ACCOUNT_SETTINGS`].
    pub account: Vec<Option<String>>,
}

/// What `connection` is set up to read now.
pub async fn setup(
    executor: impl PgExecutor<'_>,
    scope: Scope<'_>,
    connection: &'static Connection,
) -> Result<Setup, sqlx::Error> {
    let from_environment = scope == Scope::Installation
        && environment_credential(connection.provider, &config::environment);
    let fields = current(executor, scope, connection).await?;
    let account: Vec<Option<String>> = ACCOUNT_SETTINGS
        .iter()
        .filter(|(provider, _, _)| *provider == connection.provider)
        .map(|(_, key, domain)| {
            let field = fields.iter().find(|field| field.field.key == *key)?;
            Some(account_named(field.value.as_deref()?, *domain))
        })
        .collect();
    Ok(Setup {
        configured: from_environment || configured(&fields),
        account,
    })
}

/// Whether the server's environment connects the installation's `connection` by itself, so removing
/// what the app saved (`fields`) does not stop it.
pub fn connects_without_saved(connection: &Connection, fields: &[Current]) -> bool {
    environment_credential(connection.provider, &config::environment)
        || configured_where(fields, |field| field.source == Source::Environment)
}

/// Whether `changes` only forget values, and every one the app saved among `fields`: the member
/// removes the connection, and does not edit it.
pub fn forgets_all_saved(fields: &[Current], changes: &[(String, Change)]) -> bool {
    let saved: std::collections::BTreeSet<&str> = fields
        .iter()
        .filter(|field| field.source == Source::App)
        .map(|field| field.field.key)
        .collect();
    !saved.is_empty()
        && changes
            .iter()
            .all(|(_, change)| matches!(change, Change::Clear))
        && saved == changes.iter().map(|(key, _)| key.as_str()).collect()
}

/// Whether the environment gives `provider` a credential its form does not show. A switch set to
/// `false` or `0` gives none.
fn environment_credential(provider: Provider, lookup: config::Lookup<'_>) -> bool {
    ENVIRONMENT_CREDENTIALS
        .iter()
        .filter(|(of, _)| *of == provider)
        .filter_map(|(_, key)| lookup(key))
        .any(|value| !value.trim().eq_ignore_ascii_case("false") && value.trim() != "0")
}

/// Whether `fields` hold what the connector needs to connect: every required setting, one of the
/// form's alternatives, and, of a form that names neither, a secret.
fn configured(fields: &[Current]) -> bool {
    configured_where(fields, |field| field.source != Source::Unset)
}

/// [`configured`], counting only the fields that are `set`.
fn configured_where(fields: &[Current], set: impl Fn(&Current) -> bool) -> bool {
    let required = |field: &&Current| !field.field.optional && !field.field.alternative;
    let one_of = |choice: fn(&Field) -> bool| {
        let mut choices = fields.iter().filter(|field| choice(field.field)).peekable();
        choices.peek().is_none() || choices.any(&set)
    };
    fields.iter().filter(required).all(&set)
        && one_of(|field| field.alternative)
        && (fields
            .iter()
            .any(|field| required(&field) || field.field.alternative)
            || one_of(|field| field.secret))
}

/// Records what a save did to the settings the connector needs, given what it was set up to read
/// `before`: since when it lacks them, or since when it has them again. The results read in between
/// count no more (`connector_result_counts`). A connector that never had them all is left alone.
/// With `left`, the account is left: a member removed the connection itself, or gave it a secret
/// nothing ties to the account read before. What it read counts no more, also when the server's
/// environment supplies the settings from now on. The same holds when the settings now name another
/// account. The devices a device manager listed go too: the caller holds its [`device_roster::lock`].
/// True when this save took them away: the connector has them no more.
pub async fn record_removal(
    tx: &mut sqlx::PgConnection,
    scope: Scope<'_>,
    connection: &'static Connection,
    workspace: &str,
    member_id: &str,
    before: &Setup,
    left: bool,
) -> Result<bool, sqlx::Error> {
    let provider = connection.provider.as_str();
    let after = setup(&mut *tx, scope, connection).await?;
    if after.configured {
        sqlx::query(
            "UPDATE connector_settings_removals SET restored_at = statement_timestamp()
             WHERE workspace_id = $1 AND provider = $2 AND restored_at IS NULL",
        )
        .bind(workspace)
        .bind(provider)
        .execute(&mut *tx)
        .await?;
    }
    let left = left || after.account != before.account;
    if before.configured && (left || !after.configured) {
        sqlx::query(
            "INSERT INTO connector_settings_removals
                 (workspace_id, provider, removed_by_member_id, restored_at)
             VALUES ($1, $2, $3, CASE WHEN $4 THEN statement_timestamp() END)",
        )
        .bind(workspace)
        .bind(provider)
        .bind(member_id)
        .bind(after.configured)
        .execute(&mut *tx)
        .await?;
        if device_roster::is_provider(connection.provider) {
            device_roster::remove(tx, workspace, connection.provider).await?;
        }
    }
    Ok(before.configured && !after.configured)
}

/// Deletes every value the app keeps for `connection` in `scope`, also one the environment hides
/// from the form. True when there was one.
pub async fn delete_saved(
    tx: &mut sqlx::PgConnection,
    scope: Scope<'_>,
    connection: &'static Connection,
) -> Result<bool, sqlx::Error> {
    let keys: Vec<&str> = connection.fields.iter().map(|field| field.key).collect();
    let deleted = sqlx::query(
        "DELETE FROM connector_settings
          WHERE provider = $1 AND setting = ANY($2) AND workspace_id IS NOT DISTINCT FROM $3",
    )
    .bind(connection.provider.as_str())
    .bind(keys)
    .bind(scope.workspace_id())
    .execute(&mut *tx)
    .await?
    .rows_affected()
        > 0;
    if scope == Scope::Installation {
        remove_leftovers(tx, &[connection]).await?;
    }
    Ok(deleted)
}

/// Whether the installation's settings of `connection` are those of `workspace`.
async fn serves<'e>(
    executor: impl PgExecutor<'e>,
    connection: &'static Connection,
    workspace: &str,
) -> Result<bool, sqlx::Error> {
    let named = match config::environment(connection.workspace) {
        Some(named) => Some(named),
        None => sqlx::query_scalar::<_, Option<String>>(
            "SELECT value FROM connector_settings
                  WHERE workspace_id IS NULL AND provider = $1 AND setting = $2",
        )
        .bind(connection.provider.as_str())
        .bind(connection.workspace)
        .fetch_optional(executor)
        .await?
        .flatten(),
    };
    Ok(named.is_some_and(|named| named.trim() == workspace))
}

/// What [`forget`] deleted.
#[must_use = "the server still runs the connector with a deleted key until it reloads"]
#[derive(Clone, Copy, Debug, Default)]
pub struct Forgotten {
    /// The connector has no longer everything it needs to connect.
    pub unconfigured: bool,
    installation: bool,
}

impl Forgotten {
    /// Loads the server's connectors again without the installation's deleted settings. Call it
    /// once the deletion is committed. A workspace's own settings are read when they are used.
    pub fn reload(self) {
        if self.installation {
            request_reload();
        }
    }
}

/// Deletes what the app keeps to connect `provider` for `workspace`. Disconnect calls it for a
/// connector that seals a copy of its key with the connection: it says that the key is deleted, so
/// the one the form saved goes too. Take [`lock_own`] before the connector's other locks.
pub async fn forget(
    tx: &mut sqlx::PgConnection,
    provider: Provider,
    workspace: &str,
    member_id: &str,
) -> Result<Forgotten, sqlx::Error> {
    let mut forgotten = Forgotten::default();
    let Some(connection) = connection(provider) else {
        return Ok(forgotten);
    };
    for scope in [Scope::Workspace(workspace), Scope::Installation] {
        if scope == Scope::Installation && !serves(&mut *tx, connection, workspace).await? {
            continue;
        }
        let before = setup(&mut *tx, scope, connection).await?;
        if delete_saved(tx, scope, connection).await? {
            forgotten.unconfigured |=
                record_removal(tx, scope, connection, workspace, member_id, &before, true).await?;
            forgotten.installation |= scope == Scope::Installation;
        }
    }
    Ok(forgotten)
}

/// Ends the removals of connectors that have their settings again without a save in the app: the
/// server's environment now sets them.
async fn end_removals(pool: &sqlx::PgPool) -> Result<(), sqlx::Error> {
    let removed: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT provider FROM connector_settings_removals WHERE restored_at IS NULL",
    )
    .fetch_all(pool)
    .await?;
    for provider in removed {
        let Some(connection) = CONNECTIONS
            .iter()
            .find(|connection| connection.provider.as_str() == provider)
        else {
            continue;
        };
        if is_configured(pool, Scope::Installation, connection).await? {
            sqlx::query(
                "UPDATE connector_settings_removals SET restored_at = statement_timestamp()
                 WHERE provider = $1 AND restored_at IS NULL",
            )
            .bind(&provider)
            .execute(pool)
            .await?;
        }
    }
    Ok(())
}

/// Whether an administrator turned `provider` off.
pub async fn turned_off<'e>(
    executor: impl PgExecutor<'e>,
    scope: Scope<'_>,
    provider: Provider,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM connector_switches
                        WHERE provider = $1 AND workspace_id IS NOT DISTINCT FROM $2)",
    )
    .bind(provider.as_str())
    .bind(scope.workspace_id())
    .fetch_one(executor)
    .await
}

/// What an administrator asked for one field.
#[derive(Debug)]
pub enum Change {
    /// Save this value (sealed for a secret).
    Set(String),
    /// Forget the saved value.
    Clear,
}

/// Prepared with no transaction open. The settings writer executes this compare-and-swap
/// only after checking the same session again, in the transaction that saves the settings.
pub type CredentialUpdate =
    sqlx::query::Query<'static, sqlx::Postgres, sqlx::postgres::PgArguments>;

/// Only submitted values may change. An omitted field retains its active value. Never
/// validate the first occurrence of a field and then save a different occurrence.
pub struct Candidate<'a>(pub &'a [(String, Change)]);

impl Candidate<'_> {
    pub fn only(&self, allowed: &[&str]) -> bool {
        !self.0.is_empty()
            && self.0.iter().enumerate().all(|(index, (key, value))| {
                matches!(value, Change::Set(_))
                    && allowed.contains(&key.as_str())
                    && !self.0[..index].iter().any(|(seen, _)| seen == key)
            })
    }

    pub fn pair<T>(
        &self,
        first: &str,
        second: &str,
        parse: impl FnOnce(&str, &str) -> Option<T>,
    ) -> Option<T> {
        parse(self.get(first)?, self.get(second)?)
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.iter().find_map(|(name, change)| match change {
            Change::Set(value) if name == key => Some(value.trim()),
            _ => None,
        })
    }
}

/// A connector's settings as they would be once a change is saved, to check them before that. A
/// secret is the name of its file, as the server hands it to the connector; a secret in the change
/// gets a private file of its own that is gone when this value is dropped.
pub struct Proposed {
    values: HashMap<&'static str, String>,
    form: &'static Connection,
    _files: Vec<ProposedFile>,
}

struct ProposedFile(PathBuf);

impl Drop for ProposedFile {
    fn drop(&mut self) {
        // A reload may have emptied the directory already.
        let _ = fs::remove_file(&self.0);
    }
}

impl Proposed {
    /// `changes` over `fields`, for a connection that serves `workspace`.
    pub fn new(
        connection: &'static Connection,
        workspace: &str,
        fields: &[Current],
        changes: &[(String, Change)],
    ) -> io::Result<Self> {
        let directory = runtime_directory();
        let mut values = HashMap::from([(connection.workspace, workspace.to_owned())]);
        let mut files = Vec::new();
        for current in fields {
            let key = current.field.key;
            let change = changes.iter().find(|(name, _)| name == key);
            let value = match (change, current.source) {
                (Some((_, Change::Clear)), _) | (None, Source::Unset) => continue,
                (Some((_, Change::Set(value))), _) if current.field.secret => {
                    let name = open_compliance_core::access::random_token()?;
                    let file = ProposedFile(directory.join(format!("OPEN_COMPLIANCE_{name}")));
                    if !directory.exists() {
                        prepare_directory(&directory)?;
                    }
                    write_private(&file.0, value.trim().as_bytes())?;
                    let path = file.0.to_string_lossy().into_owned();
                    files.push(file);
                    path
                }
                (Some((_, Change::Set(value))), _) => value.trim().to_owned(),
                (None, Source::App) if current.field.secret => {
                    directory.join(key).to_string_lossy().into_owned()
                }
                (None, Source::Environment) if current.field.secret => {
                    config::environment(key).unwrap_or_default()
                }
                (None, _) => current.value.clone().unwrap_or_default(),
            };
            values.insert(key, value);
        }
        Ok(Self {
            values,
            form: connection,
            _files: files,
        })
    }

    /// The value of `key`, like `config::setting` once the change is saved. A setting outside the
    /// form keeps the server's own value.
    pub fn read(&self, key: &str) -> Option<String> {
        self.values.get(key).cloned().or_else(|| {
            (!self.form.keys().any(|own| own == key))
                .then(|| config::setting(key))
                .flatten()
        })
    }
}

/// Whether the app's own value of `key` is set once `changes` are saved over `fields`.
pub fn set_after(fields: &[Current], changes: &[(String, Change)], key: &str) -> bool {
    match changes.iter().rfind(|(name, _)| name == key) {
        Some((_, change)) => matches!(change, Change::Set(_)),
        None => fields
            .iter()
            .any(|current| current.field.key == key && current.source == Source::App),
    }
}

/// The settings that decide which server receives the connector's secret: a whole address, or a
/// site, account or region under its provider's own domain. An identifier the provider reads on
/// one fixed address, such as a tenant or an organization, is not one. HiBob's service user is one
/// all the same: its token opens nothing for another service user, so the two change together.
const ADDRESSES: &[&str] = &[
    "OPEN_COMPLIANCE_AUTH0_DOMAIN",
    "OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN",
    "OPEN_COMPLIANCE_CONFLUENCE_SITE",
    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
    "OPEN_COMPLIANCE_DATADOG_SITE",
    "OPEN_COMPLIANCE_FLEET_URL",
    "OPEN_COMPLIANCE_GITHUB_URL",
    "OPEN_COMPLIANCE_HIBOB_SERVICE_USER_ID",
    "OPEN_COMPLIANCE_JAMF_PRO_URL",
    "OPEN_COMPLIANCE_KANDJI_URL",
    "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
    "OPEN_COMPLIANCE_KUBERNETES_URL",
    "OPEN_COMPLIANCE_OKTA_ORG_URL",
    "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL",
    "OPEN_COMPLIANCE_PAGERDUTY_REGION",
    "OPEN_COMPLIANCE_POSTHOG_URL",
    "OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM",
    "OPEN_COMPLIANCE_SENTINELONE_URL",
    "OPEN_COMPLIANCE_SENTRY_URL",
    "OPEN_COMPLIANCE_SNOWFLAKE_ACCOUNT",
    "OPEN_COMPLIANCE_SNYK_REGION",
    "OPEN_COMPLIANCE_TENABLE_VM_DEPLOYMENT",
    "OPEN_COMPLIANCE_TERRAFORM_URL",
    "OPEN_COMPLIANCE_ZENDESK_SUBDOMAIN",
];

/// Certificates a form keeps like a secret. Sending one to another server gives nothing away, but
/// it says which server is trusted with the secret, so adding or replacing it moves the secret like
/// an address.
pub const PUBLIC_CERTIFICATES: &[&str] = &[
    "OPEN_COMPLIANCE_GITHUB_CA_FILE",
    "OPEN_COMPLIANCE_KUBERNETES_CA_FILE",
    "OPEN_COMPLIANCE_TERRAFORM_CA_FILE",
];

/// Whether a new value of `key` sends the connector's kept secrets to another address, or trusts
/// another server with them, so that they have to be entered again with it.
pub fn moves_secrets(key: &str) -> bool {
    ADDRESSES.contains(&key)
        || PUBLIC_CERTIFICATES.contains(&key)
        // The sealed connection checks its key in the region it is saved with.
        || key == "OPEN_COMPLIANCE_JUMPCLOUD_REGION"
}

/// The address an empty `OPEN_COMPLIANCE_GITHUB_URL` stands for.
const GITHUB_COM: &str = "https://github.com";

/// Secrets a connector also reads from the environment under a name the form has no field for.
const ENVIRONMENT_SECRETS: &[(Provider, &str)] =
    &[(Provider::Github, "OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY")];

/// Whether `connection` has a setting that decides where its secret goes.
pub fn has_address(connection: &Connection) -> bool {
    connection
        .fields
        .iter()
        .any(|field| ADDRESSES.contains(&field.key))
}

/// Whether `changes` point the connector at another server while keeping a secret it has over
/// `fields`. A secret goes only to the address it was entered for, so the save must enter it
/// again or remove it, whether the connector runs or is turned off.
pub fn sends_kept_secret_elsewhere(fields: &[Current], changes: &[(String, Change)]) -> bool {
    kept_secrets_sent_elsewhere(fields, changes)
        .next()
        .is_some()
}

/// Whether one of the secrets of [`sends_kept_secret_elsewhere`] is the server's environment's. The
/// form cannot take it again, so the change belongs in the environment too.
pub fn sends_environment_secret_elsewhere(
    fields: &[Current],
    changes: &[(String, Change)],
) -> bool {
    kept_secrets_sent_elsewhere(fields, changes).any(|kept| kept.source == Source::Environment)
}

/// Whether two values of the setting `key` name one address. An empty GitHub address is github.com.
fn same_address(key: &str, saved: &str, entered: &str) -> bool {
    let address = |value: &str| {
        let value = value.trim();
        if key != "OPEN_COMPLIANCE_GITHUB_URL" {
            return value.to_owned();
        }
        match value.trim_end_matches('/').to_ascii_lowercase() {
            github_com if github_com == GITHUB_COM => String::new(),
            other => other,
        }
    };
    address(saved) == address(entered)
}

fn kept_secrets_sent_elsewhere<'a>(
    fields: &'a [Current],
    changes: &'a [(String, Change)],
) -> impl Iterator<Item = &'a Current> {
    let moved = fields.iter().any(|current| {
        let certificate = PUBLIC_CERTIFICATES.contains(&current.field.key);
        (certificate || ADDRESSES.contains(&current.field.key))
            && changes.iter().any(|(key, change)| {
                key == current.field.key
                    && match change {
                        Change::Set(_) if certificate => true,
                        Change::Set(value) => !same_address(
                            current.field.key,
                            current.value.as_deref().unwrap_or_default(),
                            value,
                        ),
                        // Without it only public authorities vouch for the same address.
                        Change::Clear => {
                            !certificate
                                && current.source != Source::Unset
                                && !same_address(
                                    current.field.key,
                                    current.value.as_deref().unwrap_or_default(),
                                    "",
                                )
                        }
                    }
            })
    });
    fields.iter().filter(move |current| {
        moved
            && current.field.secret
            && !PUBLIC_CERTIFICATES.contains(&current.field.key)
            && current.source != Source::Unset
            && !changes.iter().any(|(key, _)| key == current.field.key)
    })
}

/// Why a save was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum SaveError {
    /// The form has no field of this name.
    UnknownSetting(String),
    /// The server's environment sets it; the app cannot change it.
    SetByEnvironment(String),
    /// The value is empty, too long, or holds a line break where one cannot be.
    InvalidValue(String),
    /// A secret was given and the server has no encryption secret to seal it with.
    NoEncryptionSecret,
}

/// One checked change: the field, and its sealed secret or its text value (neither forgets it).
pub type Checked = (&'static Field, Option<Vec<u8>>, Option<String>);

/// Checks every change before anything is written; returns the rows to write, sealed for `scope`.
pub fn validate(
    scope: Scope<'_>,
    connection: &'static Connection,
    changes: &[(String, Change)],
    secret: Option<&EncryptionSecret>,
) -> Result<Vec<Checked>, SaveError> {
    let mut rows = Vec::with_capacity(changes.len());
    for (key, change) in changes {
        let field = connection
            .field(key)
            .ok_or_else(|| SaveError::UnknownSetting(key.clone()))?;
        // A key only the environment can hold belongs to the address the environment gives it.
        if scope.set_in_environment(field.key)
            || (matches!(change, Change::Set(_))
                && moves_secrets(field.key)
                && ENVIRONMENT_SECRETS.iter().any(|(provider, secret)| {
                    *provider == connection.provider && scope.set_in_environment(secret)
                }))
        {
            return Err(SaveError::SetByEnvironment(key.clone()));
        }
        match change {
            Change::Clear => rows.push((field, None, None)),
            Change::Set(value) if field.secret => {
                let trimmed = value.trim();
                if trimmed.is_empty() || trimmed.len() > MAX_SECRET_BYTES {
                    return Err(SaveError::InvalidValue(key.clone()));
                }
                let secret = secret.ok_or(SaveError::NoEncryptionSecret)?;
                let sealed = secret
                    .seal_for(
                        Purpose::ConnectorSetting,
                        &aad(scope, connection.provider, field.key),
                        trimmed.as_bytes(),
                    )
                    .map_err(|_| SaveError::NoEncryptionSecret)?;
                rows.push((field, Some(sealed), None));
            }
            Change::Set(value) => {
                let trimmed = value.trim();
                if trimmed.is_empty()
                    || trimmed.chars().count() > MAX_VALUE_CHARS
                    || trimmed.chars().any(char::is_control)
                {
                    return Err(SaveError::InvalidValue(key.clone()));
                }
                rows.push((field, None, Some(trimmed.to_owned())));
            }
        }
    }
    Ok(rows)
}

/// Writes the checked rows of `connection` in `scope`, the one they were validated for. The
/// installation's set also names the workspace it serves: `workspace_id`, the administrator's own.
pub async fn save(
    tx: &mut sqlx::PgConnection,
    scope: Scope<'_>,
    connection: &'static Connection,
    workspace_id: &str,
    member_id: &str,
    rows: Vec<Checked>,
) -> Result<(), sqlx::Error> {
    // A workspace's own rows are written for that workspace alone, never one named apart.
    debug_assert!(
        !matches!(scope, Scope::Workspace(own) if own != workspace_id),
        "a workspace's settings saved on behalf of another workspace"
    );
    if scope == Scope::Installation && !config::set_in_environment(connection.workspace) {
        upsert(
            tx,
            scope,
            connection.provider,
            connection.workspace,
            Some(workspace_id),
            None,
            member_id,
        )
        .await?;
    }
    for (field, sealed, value) in rows {
        if sealed.is_none() && value.is_none() {
            sqlx::query(
                "DELETE FROM connector_settings
                  WHERE provider = $1 AND setting = $2 AND workspace_id IS NOT DISTINCT FROM $3",
            )
            .bind(connection.provider.as_str())
            .bind(field.key)
            .bind(scope.workspace_id())
            .execute(&mut *tx)
            .await?;
        } else {
            upsert(
                tx,
                scope,
                connection.provider,
                field.key,
                value.as_deref(),
                sealed.as_deref(),
                member_id,
            )
            .await?;
        }
    }
    if scope == Scope::Installation {
        remove_leftovers(&mut *tx, &[connection]).await?;
    }
    if crate::account_identity::tracked(connection.provider) {
        sqlx::query("SELECT request_connector_identity($1,$2,true)")
            .bind(workspace_id)
            .bind(connection.provider.as_str())
            .execute(&mut *tx)
            .await?;
    }
    Ok(())
}

async fn upsert(
    tx: &mut sqlx::PgConnection,
    scope: Scope<'_>,
    provider: Provider,
    key: &str,
    value: Option<&str>,
    sealed: Option<&[u8]>,
    member_id: &str,
) -> Result<(), sqlx::Error> {
    // Each kind of row has its own unique index, and an upsert names one of them.
    let target = match scope {
        Scope::Installation => "(provider, setting) WHERE workspace_id IS NULL",
        Scope::Workspace(_) => "(workspace_id, provider, setting)",
    };
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO connector_settings
            (provider, setting, value, sealed_value, updated_by_member_id, workspace_id)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT {target} DO UPDATE
            SET value = EXCLUDED.value,
                sealed_value = EXCLUDED.sealed_value,
                updated_by_member_id = EXCLUDED.updated_by_member_id,
                updated_at = statement_timestamp()"
    )))
    .bind(provider.as_str())
    .bind(key)
    .bind(value)
    .bind(sealed)
    .bind(member_id)
    .bind(scope.workspace_id())
    .execute(&mut *tx)
    .await
    .map(|_| ())
}

/// Turns `provider` off or on in `scope`. Returns whether anything changed.
pub async fn switch(
    tx: &mut sqlx::PgConnection,
    scope: Scope<'_>,
    provider: Provider,
    on: bool,
    member_id: &str,
) -> Result<bool, sqlx::Error> {
    let changed = if on {
        // What was read before counts no more: the connector may now read another account.
        sqlx::query(
            "INSERT INTO connector_settings_removals
                 (workspace_id, provider, removed_at, removed_by_member_id, restored_at)
             SELECT workspace.id, off.provider, off.updated_at, off.updated_by_member_id,
                    statement_timestamp()
             FROM connector_switches off
             JOIN workspaces workspace
               ON off.workspace_id IS NULL OR workspace.id = off.workspace_id
             WHERE off.provider = $1 AND off.workspace_id IS NOT DISTINCT FROM $2
             ON CONFLICT (workspace_id, provider, removed_at) DO NOTHING",
        )
        .bind(provider.as_str())
        .bind(scope.workspace_id())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM connector_switches
              WHERE provider = $1 AND workspace_id IS NOT DISTINCT FROM $2",
        )
        .bind(provider.as_str())
        .bind(scope.workspace_id())
        .execute(&mut *tx)
        .await?
    } else {
        sqlx::query(
            "INSERT INTO connector_switches (provider, updated_by_member_id, workspace_id)
             VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(provider.as_str())
        .bind(member_id)
        .bind(scope.workspace_id())
        .execute(&mut *tx)
        .await?
    };
    Ok(changed.rows_affected() > 0)
}

/// Why `connection`'s connector is off after the last start or reload, if the server refused its
/// settings.
pub fn refusal(connection: &Connection) -> Option<String> {
    startup::refusal(connection.startup_name)
}

#[cfg(test)]
mod tests;
