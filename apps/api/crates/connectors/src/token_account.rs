//! Connectors that keep no connection of their own: every run reads one account with a token and
//! the settings as they stand. In `single` mode these are the installation's settings, in `multi`
//! mode the ones each workspace saved for itself.

use std::{
    future::Future,
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use axum::Extension;
use chrono::{DateTime, Utc};
use open_compliance_core::{installation_identity, server_secret::EncryptionSecret};
use sqlx::{AssertSqlSafe, PgConnection, PgPool};
use tokio::time::Instant;
use url::Url;

use crate::{
    account_identity,
    connector_contract::{
        Provider,
        health::provider_display_name,
        schedule::{self, LEASE_SECONDS, POLL_INTERVAL},
    },
    connector_inventory::{self, SecretReference},
    saved_settings::{self, Candidate, Change, Current, WorkspaceSecrets},
};

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

/// Where a run reads the token of its account.
pub enum TokenSource {
    /// The file the settings name, or the secret an administrator of the installation saved.
    File(PathBuf),
    /// The secret the workspace saved for itself.
    Saved {
        pool: PgPool,
        secrets: Arc<WorkspaceSecrets>,
    },
}

/// The account one workspace reads, as each connector's crate implements it.
pub trait TokenAccount: Sized + Send + Sync + 'static {
    /// The provider's API at one origin.
    type Client: Clone + Send + Sync + 'static;

    const PROVIDER: Provider;
    /// The setting that names the account, and the one that holds its token. The same one for a
    /// provider that has no name to enter, because each token opens a single account: there
    /// [`Self::account`] only tells apart what was read before and after the token was let go.
    const ACCOUNT: &'static str;
    const TOKEN: &'static str;
    /// Every setting that can hold the token, for a provider that takes one of several kinds. A
    /// workspace saves one of them.
    const TOKENS: &'static [&'static str] = &[Self::TOKEN];
    /// The setting of a second secret, for a provider whose token opens an account only together
    /// with it. A workspace saves both or neither.
    const PAIRED: Option<&'static str> = None;
    /// The other plain settings a run needs, such as the email address the token belongs to.
    const REST: &'static [&'static str] = &[];
    /// Those of [`Self::REST`] that a run does without. One that is not saved reads as empty.
    const OPTIONAL: &'static [&'static str] = &[];
    /// Where the provider serves its API; the domain they share for one that serves each account at
    /// an address of its own.
    const ORIGIN: &'static str;

    fn client(origin: Url) -> Option<Self::Client>;

    /// Whether `account` can name an account of the provider.
    fn valid_account(account: &str) -> bool;

    /// Whether `value` can be the setting `key`, one of [`Self::REST`].
    fn valid_rest(_key: &str, _value: &str) -> bool {
        true
    }

    /// The [`Self::account`] that a saved [`Self::ACCOUNT`] names: an address can be written in more
    /// than one way.
    fn named(account: String) -> Option<String> {
        Some(account)
    }

    fn new(workspace: String, account: String, token: TokenSource, client: Self::Client) -> Self;

    /// Takes the values of [`Self::REST`], in its order.
    fn with_rest(self, _rest: Vec<String>) -> Self {
        self
    }

    fn rest(&self) -> &[String] {
        &[]
    }

    /// Takes the one of [`Self::TOKENS`] that holds the token.
    fn with_token_in(self, _setting: &'static str) -> Self {
        self
    }

    fn token_setting(&self) -> &'static str {
        Self::TOKEN
    }

    fn workspace(&self) -> &str;

    fn target(&self) -> &str;

    /// What [`Self::ACCOUNT`] names: the target, unless that also holds one of [`Self::REST`].
    fn account(&self) -> &str {
        self.target()
    }

    fn token(&self) -> &TokenSource;

    /// The file [`Self::PAIRED`] is read from; none when the workspace saved it itself.
    fn paired_file(&self) -> Option<&Path> {
        None
    }

    /// The account as the provider itself names it, for a connector whose [`Self::ACCOUNT`] does not
    /// tell two accounts apart: a replacement token is held to it. See [`account_identity`].
    fn named_by_provider(&self) -> impl Future<Output = Option<String>> + Send {
        std::future::ready(None)
    }

    /// Makes the scheduled run that `claim` stands for. Returns whether the database took what the
    /// run had to say.
    fn run_scheduled(
        &self,
        pool: &PgPool,
        claim: &Claim,
        deadline: Instant,
    ) -> impl Future<Output = bool> + Send;

    /// The provider's own API.
    fn production() -> io::Result<Self::Client> {
        let origin = Url::parse(Self::ORIGIN).map_err(io::Error::other)?;
        Self::client(origin).ok_or_else(|| {
            let name = provider_display_name(Self::PROVIDER);
            io::Error::other(format!("no HTTPS client for {name}"))
        })
    }

    /// The file the token is read from; none when the workspace saved the token itself.
    fn token_file(&self) -> Option<&Path> {
        match self.token() {
            TokenSource::File(path) => Some(path),
            TokenSource::Saved { .. } => None,
        }
    }

    /// Where the token is kept; the token itself stays in memory only.
    fn secret_reference(&self) -> SecretReference {
        match self.token_file() {
            Some(path) => SecretReference::file(path.display().to_string()),
            None => SecretReference::setting(self.token_setting()),
        }
    }

    /// The token as it stands now, if it can be read.
    fn read_token<T: Send>(
        &self,
        parse: impl FnOnce(&str) -> Option<T> + Send,
    ) -> impl Future<Output = Option<T>> + Send {
        async move {
            match self.token() {
                TokenSource::File(path) => {
                    saved_settings::credential(Self::PROVIDER, self.token_setting(), path, parse)
                        .await
                }
                TokenSource::Saved { pool, secrets } => {
                    let mut tx = pool.begin().await.ok()?;
                    let token = secrets
                        .read(
                            &mut *tx,
                            self.workspace(),
                            Self::PROVIDER,
                            self.token_setting(),
                            parse,
                        )
                        .await
                        .ok()??;
                    // A save changes nothing until this ends, so the token is only sent to the
                    // account it was saved for.
                    self.still_set_up(&mut tx).await.ok()?.then_some(token)
                }
            }
        }
    }

    /// The token and the secret of [`Self::PAIRED`] as they stand now, if both can be read. They
    /// are read at once, so a save cannot mix the secrets of two accounts.
    fn read_pair<T: Send>(
        &self,
        parse: impl FnOnce(&str, &str) -> Option<T> + Send,
    ) -> impl Future<Output = Option<T>> + Send {
        async move {
            let paired = Self::PAIRED?;
            let token = self.token_setting();
            match self.token() {
                TokenSource::File(path) => {
                    let second = (paired, self.paired_file()?);
                    saved_settings::secret_pair(Self::PROVIDER, (token, path), second, parse).await
                }
                TokenSource::Saved { pool, secrets } => {
                    let mut tx = pool.begin().await.ok()?;
                    let keys = [token, paired];
                    let pair = secrets
                        .read_pair(&mut *tx, self.workspace(), Self::PROVIDER, keys, parse)
                        .await
                        .ok()??;
                    // As for a token alone: see `read_token`.
                    self.still_set_up(&mut tx).await.ok()?.then_some(pair)
                }
            }
        }
    }

    /// Whether the workspace still reads this account: it did not remove its own settings, save
    /// another account or another kind of token, or turn the connector off. The installation's
    /// settings change with a restart or a reload, which replaces this account.
    fn still_set_up(
        &self,
        connection: &mut PgConnection,
    ) -> impl Future<Output = Result<bool, sqlx::Error>> + Send {
        async move {
            match self.token() {
                TokenSource::File(_) => Ok(true),
                TokenSource::Saved { .. } => {
                    let own = own_account::<Self>(connection, self.workspace()).await?;
                    Ok(own.is_some_and(|own| {
                        own.account == self.account()
                            && own.token == self.token_setting()
                            && own.rest == self.rest()
                    }))
                }
            }
        }
    }
}

/// What a workspace saved for itself.
struct OwnAccount {
    account: String,
    /// The one of [`TokenAccount::TOKENS`] that it saved.
    token: &'static str,
    /// See [`TokenAccount::REST`].
    rest: Vec<String>,
}

/// The account `workspace` saved for itself, while its own settings are in use.
async fn own_account<A: TokenAccount>(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<OwnAccount>, sqlx::Error> {
    let mut saved = None;
    for token in A::TOKENS {
        if saved_settings::in_use(&mut *connection, workspace, A::PROVIDER, &[token]).await? {
            saved = Some(*token);
            break;
        }
    }
    let Some(token) = saved else {
        return Ok(None);
    };
    let keys = [&[A::ACCOUNT], A::REST].concat();
    let saved = saved_settings::own_values(&mut *connection, workspace, A::PROVIDER, &keys).await?;
    let mut saved = saved.into_iter();
    let account = match saved.next().flatten() {
        None if A::ACCOUNT == A::TOKEN => {
            Some(saved_settings::connected_since(connection, workspace, A::PROVIDER).await?)
        }
        account => account.and_then(A::named),
    };
    let rest = A::REST.iter().zip(saved).map(|(key, value)| {
        let optional = A::OPTIONAL.contains(key);
        value.or_else(|| optional.then(String::new))
    });
    Ok(account
        .zip(rest.collect())
        .map(|(account, rest)| OwnAccount {
            account,
            token,
            rest,
        }))
}

/// Whether a workspace can connect with its own settings once `changes` are saved over `fields`.
/// No start of the server would report that the account cannot be one, that a token has none, that
/// two kinds of token are saved, or only one secret of a pair.
pub fn valid_setup<A: TokenAccount>(fields: &[Current], changes: &[(String, Change)]) -> bool {
    let set = |key| saved_settings::set_after(fields, changes, key);
    let changed = Candidate(changes);
    let tokens = A::TOKENS.iter().filter(|key| set(key)).count();
    changed.get(A::ACCOUNT).is_none_or(A::valid_account)
        && A::REST.iter().all(|key| {
            let value = changed.get(key);
            value.is_none_or(|value| A::valid_rest(key, value))
        })
        && A::PAIRED.is_none_or(|key| set(key) == (tokens > 0))
        && (tokens == 0
            || (tokens == 1
                && set(A::ACCOUNT)
                && A::REST
                    .iter()
                    .all(|key| set(key) || A::OPTIONAL.contains(key))))
}

/// One such connector of this server.
pub enum Connector<A: TokenAccount> {
    /// `single` mode: the account the connector's settings name, for the workspace they name.
    Workspace(Arc<A>),
    /// `multi` mode: every workspace that saved an account and a token of its own.
    EachWorkspace {
        pool: PgPool,
        secrets: Arc<WorkspaceSecrets>,
        client: A::Client,
    },
}

impl<A: TokenAccount> Connector<A> {
    /// The connector of a server in `single` mode.
    pub fn of(source: Arc<A>) -> Arc<Self> {
        Arc::new(Self::Workspace(source))
    }

    /// The connector of a server in `multi` mode: each workspace's administrator saves that
    /// workspace's own account and token, and no environment setting or file is read.
    pub fn for_each_workspace(secret: &EncryptionSecret, pool: PgPool) -> io::Result<Arc<Self>> {
        Ok(Self::each_workspace(secret, pool, A::production()?))
    }

    fn each_workspace(secret: &EncryptionSecret, pool: PgPool, client: A::Client) -> Arc<Self> {
        Arc::new(Self::EachWorkspace {
            pool,
            secrets: Arc::new(WorkspaceSecrets::new(secret)),
            client,
        })
    }

    /// The one workspace a server in `single` mode collects for; none in `multi` mode.
    pub fn workspace(&self) -> Option<&str> {
        match self {
            Self::Workspace(source) => Some(source.workspace()),
            Self::EachWorkspace { .. } => None,
        }
    }

    /// The account `workspace` reads now; none when the settings name another workspace, or when it
    /// saved no account and token of its own or turned the connector off.
    pub async fn for_workspace(
        &self,
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Option<Arc<A>>, sqlx::Error> {
        match self {
            Self::Workspace(source) => {
                Ok((source.workspace() == workspace).then(|| source.clone()))
            }
            Self::EachWorkspace {
                pool,
                secrets,
                client,
            } => {
                let own = own_account::<A>(connection, workspace).await?;
                Ok(own.map(|own| {
                    let token = TokenSource::Saved {
                        pool: pool.clone(),
                        secrets: secrets.clone(),
                    };
                    let account = A::new(workspace.to_owned(), own.account, token, client.clone());
                    Arc::new(account.with_rest(own.rest).with_token_in(own.token))
                }))
            }
        }
    }

    /// Asks the provider for the accounts whose names the database waits for, with the settings
    /// this server loaded at `loaded` or those each workspace saved for itself.
    pub async fn look_up_accounts(
        &self,
        pool: &PgPool,
        loaded: DateTime<Utc>,
    ) -> Result<(), sqlx::Error> {
        let look_up = |source: Arc<A>, request| async move {
            let named = Box::pin(source.named_by_provider());
            account_identity::look_up(pool, source.workspace(), A::PROVIDER, request, named).await;
        };
        if let Self::Workspace(source) = self {
            let workspace = source.workspace();
            let request = account_identity::claim(pool, workspace, A::PROVIDER, loaded).await?;
            if let Some(request) = request {
                look_up(source.clone(), request).await;
            }
            return Ok(());
        }
        while let Some((workspace, request)) =
            account_identity::claim_own(pool, A::PROVIDER, A::TOKENS).await?
        {
            let source = {
                let mut connection = pool.acquire().await?;
                self.for_workspace(&mut connection, &workspace).await?
            };
            // Removed or turned off since the claim, which lapses by itself.
            if let Some(source) = source {
                look_up(source, request).await;
            }
        }
        Ok(())
    }
}

/// What a request's own workspace reads its account with; any other workspace sees none.
pub async fn configured_for<A: TokenAccount>(
    connector: &Option<Extension<Arc<Connector<A>>>>,
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Arc<A>>, sqlx::Error> {
    match connector {
        Some(Extension(connector)) => connector.for_workspace(connection, workspace).await,
        None => Ok(None),
    }
}

/// A run's hold on its workspace's schedule row: only the newest claim may record.
#[derive(Clone, Debug)]
pub struct Claim {
    pub workspace: String,
    /// When the connector's inventory row last changed as the claim was taken, for
    /// [`connector_inventory::lock_connected_since`].
    pub connected_at: Option<DateTime<Utc>>,
    fence: i64,
}

fn schedules<A: TokenAccount>() -> String {
    format!("{}_check_schedules", A::PROVIDER.as_str())
}

/// Claims a schedule that an operator enabled, when its run is due and no run holds the lease. A
/// workspace whose schedule was never enabled is never due, nor is one that disconnected the
/// connector in its inventory: its schedule waits as it is. `only` is the one workspace the server
/// serves. Without it, the claim takes the schedule due longest among the workspaces that connect
/// with a token of their own.
pub async fn claim_due<A: TokenAccount>(
    pool: &PgPool,
    only: Option<&str>,
) -> Result<Option<Claim>, sqlx::Error> {
    let table = schedules::<A>();
    let inventory = |schedule: &str| {
        format!(
            "FROM connector_inventory i
              WHERE i.workspace_id = {schedule}.workspace_id AND i.provider = '{}'",
            A::PROVIDER.as_str()
        )
    };
    // The same conditions pick a schedule among several and guard the update. A disconnected
    // connector keeps its due time, so its read starts at the next poll after it is reconnected.
    let due = |schedule: &str| {
        format!(
            "{schedule}.enabled AND {schedule}.next_due_at <= statement_timestamp()
           AND ({schedule}.lease_until IS NULL OR {schedule}.lease_until <= statement_timestamp())
           AND NOT EXISTS (SELECT {} AND i.disconnected_at IS NOT NULL)",
            inventory(schedule)
        )
    };
    let workspace = match only {
        Some(_) => "$2".to_owned(),
        None => format!(
            "(SELECT s.workspace_id FROM {table} s
              WHERE {} AND {}
              ORDER BY s.next_due_at, s.workspace_id LIMIT 1 FOR UPDATE OF s SKIP LOCKED)",
            due("s"),
            saved_settings::in_use_sql("s.workspace_id", A::PROVIDER, A::TOKENS),
        ),
    };
    let mut tx = pool.begin().await?;
    if installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let statement = format!(
        "UPDATE {table}
         SET claim_fence = {table}.claim_fence + 1,
             lease_until = statement_timestamp() + make_interval(secs => $1),
             next_due_at = statement_timestamp() + make_interval(hours => interval_hours)
         WHERE workspace_id = {workspace} AND {}
         RETURNING workspace_id, claim_fence, (SELECT i.updated_at {})",
        due(&table),
        inventory(&table),
    );
    let mut query =
        sqlx::query_as::<_, (String, i64, Option<DateTime<Utc>>)>(AssertSqlSafe(statement))
            .bind(f64::from(LEASE_SECONDS));
    if let Some(only) = only {
        query = query.bind(only);
    }
    let claim = query
        .fetch_optional(&mut *tx)
        .await?
        .map(|(workspace, fence, connected_at)| Claim {
            workspace,
            connected_at,
            fence,
        });
    tx.commit().await?;
    Ok(claim)
}

/// Takes the lease for a run the operator asked for, with or without a saved schedule, in the
/// caller's transaction. None while another run holds it.
pub async fn claim_now<A: TokenAccount>(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    // The inventory row before the schedule row, the order every run takes them in.
    let connected_at =
        connector_inventory::changed_at(&mut *connection, workspace, A::PROVIDER).await?;
    let fence = schedule::claim_manual(connection, A::PROVIDER, workspace).await?;
    Ok(fence.map(|fence| Claim {
        workspace: workspace.to_owned(),
        connected_at,
        fence,
    }))
}

/// Whether `claim` is still the newest, held for the rest of the caller's transaction.
pub async fn lock_claim<A: TokenAccount>(
    connection: &mut PgConnection,
    claim: &Claim,
) -> Result<bool, sqlx::Error> {
    let held: Option<bool> = sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT true FROM {} WHERE workspace_id = $1 AND claim_fence = $2 FOR UPDATE",
        schedules::<A>()
    )))
    .bind(&claim.workspace)
    .bind(claim.fence)
    .fetch_optional(connection)
    .await?;
    Ok(held.is_some())
}

/// Ends the lease of `claim`, and no later one's.
pub async fn release<A: TokenAccount>(
    connection: &mut PgConnection,
    claim: &Claim,
) -> Result<(), sqlx::Error> {
    sqlx::query(AssertSqlSafe(format!(
        "UPDATE {} SET lease_until = NULL WHERE workspace_id = $1 AND claim_fence = $2",
        schedules::<A>()
    )))
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}

/// Ends the lease of a run that recorded nothing and makes the next read due soon; see
/// [`schedule::release_unrecorded`].
pub async fn release_unrecorded<A: TokenAccount>(pool: &PgPool, claim: &Claim) {
    schedule::release_unrecorded(pool, A::PROVIDER, &claim.workspace, claim.fence).await;
}

/// Runs one schedule that is due, with several workspaces the one due longest. Returns whether
/// another one may be due. A failure to record says no: the next claim would meet the same database.
async fn run_due<A: TokenAccount>(
    pool: &PgPool,
    connector: &Connector<A>,
) -> Result<bool, sqlx::Error> {
    // A claimed run has to end within its lease.
    let deadline = Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()));
    let Some(claim) = claim_due::<A>(pool, connector.workspace()).await? else {
        return Ok(false);
    };
    let source = {
        let mut connection = pool.acquire().await?;
        let source = connector
            .for_workspace(&mut connection, &claim.workspace)
            .await?;
        if source.is_none() {
            // Removed or turned off since the claim.
            release::<A>(&mut connection, &claim).await?;
        }
        source
    };
    let recorded = match source {
        Some(source) => source.run_scheduled(pool, &claim, deadline).await,
        None => true,
    };
    Ok(recorded && connector.workspace().is_none())
}

/// Runs the checks whenever an operator's schedule is due, each workspace's with its own account. A
/// failed run is recorded and the schedule carries on; only an operator turns it off.
pub async fn schedule<A: TokenAccount>(pool: PgPool, connector: Arc<Connector<A>>) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    let mut more = false;
    loop {
        // A claim moves its schedule on, so every workspace that is due gets its turn before the
        // next wait.
        if !more {
            tick.tick().await;
        }
        more = run_due(&pool, &connector).await.unwrap_or_else(|_| {
            tracing::error!(
                "{} schedule could not be read",
                provider_display_name(A::PROVIDER)
            );
            false
        });
    }
}
