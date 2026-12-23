//! Disposable per-test PostgreSQL databases removed without terminating other sessions.
//!
//! Tests that need a fresh database (for example to verify a migration against an earlier schema)
//! run through [`ScratchDatabase::run`]. After the test body finishes or panics, the helper closes
//! its own connection pool and issues plain `DROP DATABASE` without `WITH (FORCE)`.
//!
//! Plain `DROP DATABASE` lets PostgreSQL cancel any attached autovacuum worker internally without
//! checking `pg_terminate_backend` privileges. By contrast, `DROP DATABASE ... WITH (FORCE)` checks
//! `pg_terminate_backend`-style permissions against every backend connected to the target database,
//! which fails with SQLSTATE `42501` (`permission denied to terminate process`) for a non-superuser
//! `CREATEDB` role whenever autovacuum attaches to the scratch database.

use std::{
    any::Any,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use sha2::{Digest, Sha256};
use sqlx::{
    Connection, PgConnection, PgPool,
    migrate::{MigrateError, Migrator},
    postgres::{PgConnectOptions, PgPoolOptions},
};

use crate::{access, canonical_json::hex_lower};

/// Maximum scratch database identifier length, matching the existing 48-character convention used
/// across migration tests (and within PostgreSQL's 63-byte `NAMEDATALEN - 1` limit).
const MAX_NAME_LEN: usize = 48;

/// Bounded PostgreSQL `lock_timeout` applied to test connections and test databases so a
/// lock-queue cycle fails fast with SQLSTATE `55P03` instead of hanging the suite.
/// Kept in sync with `LOCK_TIMEOUT` in `scripts/test-database.sh`.
pub const DEFAULT_TEST_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// Returns the default PostgreSQL `lock_timeout` enforced on test pools.
pub fn default_lock_timeout() -> Duration {
    DEFAULT_TEST_LOCK_TIMEOUT
}

/// Appends PostgreSQL's `lock_timeout` session option derived from [`default_lock_timeout`].
pub fn with_default_lock_timeout(options: PgConnectOptions) -> PgConnectOptions {
    let ms = default_lock_timeout().as_millis();
    assert!(ms > 0, "default_lock_timeout must be at least 1ms");
    options.options([("lock_timeout", format!("{ms}ms"))])
}

/// A [`PgPool`] guaranteed to target a disposable [`ScratchDatabase`] rather than a shared test
/// database. Its private inner field prevents constructing one from a shared pool.
#[derive(Clone)]
pub struct ScratchPool(PgPool);

impl ScratchPool {
    /// Borrows the underlying [`PgPool`] connected to this scratch database.
    pub fn pool(&self) -> &PgPool {
        &self.0
    }

    /// Consumes the proof wrapper and returns the underlying [`PgPool`].
    pub fn into_pool(self) -> PgPool {
        self.0
    }
}

struct ScratchDatabaseGuard {
    admin: PgConnectOptions,
    name: String,
    active: bool,
}

impl ScratchDatabaseGuard {
    fn new(admin: PgConnectOptions, name: String) -> Self {
        Self {
            admin,
            name,
            active: true,
        }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for ScratchDatabaseGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let admin = self.admin.clone();
        let name = self.name.clone();
        // Run fallback cleanup on a fresh OS thread with its own Tokio runtime so async
        // cancellation (including on a single-threaded #[tokio::test] runtime) still drops the
        // database synchronously before the task finishes or the runtime shuts down.
        if let Ok(handle) = std::thread::Builder::new()
            .name("scratch-db-drop".into())
            .spawn(move || {
                if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    runtime.block_on(drop_named_database_on_cancel(&admin, &name));
                }
            })
        {
            let _ = handle.join();
        }
    }
}

/// Source specification for [`ScratchDatabase`] creation: either a blank PostgreSQL database
/// (from any `&str` or `&String` admin URL) or a clone of the migrated template database every
/// test process shares ([`ScratchDatabase::migrated`]).
#[derive(Clone, Copy)]
pub enum ScratchSource<'a> {
    /// Creates an empty scratch database from PostgreSQL's default template.
    Blank(&'a str),
    /// Clones the shared template database, to which `migrator` is applied once.
    Migrated {
        admin_url: &'a str,
        migrator: &'static Migrator,
    },
}

impl<'a> ScratchSource<'a> {
    fn admin_url(self) -> &'a str {
        match self {
            Self::Blank(url) | Self::Migrated { admin_url: url, .. } => url,
        }
    }

    fn migrator(self) -> Option<&'static Migrator> {
        match self {
            Self::Blank(_) => None,
            Self::Migrated { migrator, .. } => Some(migrator),
        }
    }
}

impl<'a> From<&'a str> for ScratchSource<'a> {
    fn from(admin_url: &'a str) -> Self {
        Self::Blank(admin_url)
    }
}

impl<'a> From<&'a String> for ScratchSource<'a> {
    fn from(admin_url: &'a String) -> Self {
        Self::Blank(admin_url.as_str())
    }
}

fn is_retryable_db_lifecycle_error(err: &sqlx::Error) -> bool {
    matches!(
        err.as_database_error()
            .and_then(|db_err| db_err.code())
            .as_deref(),
        Some("55006" | "53300")
    )
}

/// Characters of the migrations' digest in a template's name.
const TEMPLATE_DIGEST_LEN: usize = 12;
/// What follows the admin database's name in a template's name. `scripts/test-database.sh` drops
/// the templates of its own databases by this name when it exits.
const TEMPLATE_INFIX: &str = "_tpl_";
/// The comment on a template database that holds every migration. One without it was left by a
/// process that ended while it migrated.
const TEMPLATE_READY: &str = "migrated";
/// How long to wait before trying a refused `CREATE DATABASE` or `DROP DATABASE` again.
const LIFECYCLE_RETRY_DELAY: Duration = Duration::from_millis(50);

/// The template's name: the admin database it belongs to and what `migrator` holds, so a changed
/// migration gets a new template.
fn template_name(admin: &PgConnectOptions, migrator: &Migrator) -> String {
    let mut digest = Sha256::new();
    for migration in migrator.iter() {
        digest.update(migration.version.to_be_bytes());
        digest.update(&migration.checksum);
    }
    let digest = hex_lower(&digest.finalize());
    let owner = admin.get_database().unwrap_or(admin.get_username());
    let owner_len = MAX_NAME_LEN - TEMPLATE_INFIX.len() - TEMPLATE_DIGEST_LEN;
    let owner: String = owner
        .chars()
        .filter(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || *ch == '_')
        .take(owner_len)
        .collect();
    format!("{owner}{TEMPLATE_INFIX}{}", &digest[..TEMPLATE_DIGEST_LEN])
}

async fn template_is_ready(
    connection: &mut PgConnection,
    template: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM pg_database
         WHERE datname = $1 AND shobj_description(oid, 'pg_database') = $2)",
    )
    .bind(template)
    .bind(TEMPLATE_READY)
    .fetch_one(connection)
    .await
}

/// Returns the name of a database that holds every migration of `migrator`, creating it the first
/// time. cargo-nextest runs each test in its own process, so the template lives on the server and
/// an advisory lock lets one process create it while the others wait.
async fn ensure_migrated_template(
    admin: &PgConnectOptions,
    migrator: &Migrator,
) -> Result<String, sqlx::Error> {
    let template = template_name(admin, migrator);
    let mut connection =
        PgConnection::connect_with(&admin.clone().options([("lock_timeout", "0")])).await?;
    let result = async {
        if template_is_ready(&mut connection, &template).await? {
            return Ok(());
        }
        // The lock ends with the connection.
        sqlx::query("SELECT pg_advisory_lock(hashtext($1))")
            .bind(&template)
            .execute(&mut connection)
            .await?;
        if template_is_ready(&mut connection, &template).await? {
            return Ok(());
        }
        create_migrated_template(admin, migrator, &template, &mut connection).await
    }
    .await;
    let _ = connection.close().await;
    result.map(|()| template)
}

async fn create_migrated_template(
    admin: &PgConnectOptions,
    migrator: &Migrator,
    template: &str,
    connection: &mut PgConnection,
) -> Result<(), sqlx::Error> {
    for statement in [
        format!("DROP DATABASE IF EXISTS {template}"),
        format!("CREATE DATABASE {template}"),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(&mut *connection)
            .await?;
    }
    let options = admin
        .clone()
        .database(template)
        .options([("lock_timeout", "0")]);
    let mut database = PgConnection::connect_with(&options).await?;
    let migrated = migrator.run(&mut database).await;
    let _ = database.close().await;
    migrated.map_err(|error| match error {
        MigrateError::Execute(error) => error,
        other => sqlx::Error::Protocol(format!("template migration failed: {other}")),
    })?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "COMMENT ON DATABASE {template} IS '{TEMPLATE_READY}'"
    )))
    .execute(connection)
    .await?;
    Ok(())
}

/// Creates the database `name`, empty or as a clone of `template`.
async fn create_database(
    admin: &PgConnectOptions,
    name: &str,
    template: Option<&str>,
) -> Result<ScratchDatabaseGuard, sqlx::Error> {
    let statement = match template {
        Some(template) => format!("CREATE DATABASE {name} TEMPLATE {template}"),
        None => format!("CREATE DATABASE {name}"),
    };
    let deadline = tokio::time::Instant::now() + default_lock_timeout();
    loop {
        match try_create_database(admin, name, &statement).await {
            Err(error)
                if is_retryable_db_lifecycle_error(&error)
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(LIFECYCLE_RETRY_DELAY).await;
            }
            result => return result,
        }
    }
}

async fn try_create_database(
    admin: &PgConnectOptions,
    name: &str,
    statement: &str,
) -> Result<ScratchDatabaseGuard, sqlx::Error> {
    let mut connection = PgConnection::connect_with(admin).await?;
    // Armed before CREATE DATABASE, so a cancelled test or a lost connection still drops a
    // database that PostgreSQL went on to create.
    let mut guard = ScratchDatabaseGuard::new(admin.clone(), name.to_owned());
    let created = sqlx::query(sqlx::AssertSqlSafe(statement))
        .execute(&mut connection)
        .await;
    let _ = connection.close().await;
    match created {
        Ok(_) => Ok(guard),
        Err(error) => {
            if error.as_database_error().is_some() {
                guard.disarm();
            }
            Err(error)
        }
    }
}

/// A disposable per-test PostgreSQL database owned by one test run.
///
/// Field declaration order is load-bearing: Rust drops `pool` before `guard`, releasing all pooled
/// connections before [`ScratchDatabaseGuard::drop`] issues fallback `DROP DATABASE IF EXISTS` on
/// async cancellation or early drop.
pub struct ScratchDatabase {
    pool: PgPool,
    guard: ScratchDatabaseGuard,
}

impl ScratchDatabase {
    /// Selects the shared template database already migrated with `migrator` as the source
    /// for [`ScratchDatabase::run`], [`ScratchDatabase::run_with_max_connections`],
    /// [`ScratchDatabase::run_with_options`], or [`ScratchDatabase::run_scratch_pool`].
    pub fn migrated<'a>(admin_url: &'a str, migrator: &'static Migrator) -> ScratchSource<'a> {
        ScratchSource::Migrated {
            admin_url,
            migrator,
        }
    }

    /// Creates a fresh scratch database on the server named by `source`, runs `body` with a
    /// pool connected to that database, closes the pool, and drops the database without
    /// `WITH (FORCE)` whether `body` returns normally or panics.
    pub fn run<'a, F, Fut, T>(
        source: impl Into<ScratchSource<'a>>,
        prefix: &str,
        body: F,
    ) -> impl Future<Output = T>
    where
        F: FnOnce(PgPool) -> Fut,
        Fut: Future<Output = T>,
    {
        let source = source.into();
        Self::run_with_options_inner(
            source.admin_url().to_owned(),
            source.migrator(),
            prefix.to_owned(),
            10,
            move |pool, _| body(pool),
        )
    }

    /// Like [`ScratchDatabase::run`], configuring the pool's `max_connections`.
    pub fn run_with_max_connections<'a, F, Fut, T>(
        source: impl Into<ScratchSource<'a>>,
        prefix: &str,
        max_connections: u32,
        body: F,
    ) -> impl Future<Output = T>
    where
        F: FnOnce(PgPool) -> Fut,
        Fut: Future<Output = T>,
    {
        let source = source.into();
        Self::run_with_options_inner(
            source.admin_url().to_owned(),
            source.migrator(),
            prefix.to_owned(),
            max_connections,
            move |pool, _| body(pool),
        )
    }

    /// Like [`ScratchDatabase::run_with_max_connections`], passing a [`ScratchPool`] proof wrapper
    /// so helper functions that execute table-locking DDL can accept only scratch-database pools.
    pub fn run_scratch_pool<'a, F, Fut, T>(
        source: impl Into<ScratchSource<'a>>,
        prefix: &str,
        max_connections: u32,
        body: F,
    ) -> impl Future<Output = T>
    where
        F: FnOnce(ScratchPool) -> Fut,
        Fut: Future<Output = T>,
    {
        let source = source.into();
        Self::run_with_options_inner(
            source.admin_url().to_owned(),
            source.migrator(),
            prefix.to_owned(),
            max_connections,
            move |pool, _| body(ScratchPool(pool)),
        )
    }

    /// Like [`ScratchDatabase::run_with_max_connections`], also handing `body` the scratch
    /// database's [`PgConnectOptions`] for tests that open a tagged secondary pool. Callers must
    /// close any secondary pool before `body` completes so plain `DROP DATABASE` succeeds.
    pub fn run_with_options<'a, F, Fut, T>(
        source: impl Into<ScratchSource<'a>>,
        prefix: &str,
        max_connections: u32,
        body: F,
    ) -> impl Future<Output = T>
    where
        F: FnOnce(PgPool, PgConnectOptions) -> Fut,
        Fut: Future<Output = T>,
    {
        let source = source.into();
        Self::run_with_options_inner(
            source.admin_url().to_owned(),
            source.migrator(),
            prefix.to_owned(),
            max_connections,
            body,
        )
    }

    async fn run_with_options_inner<F, Fut, T>(
        admin_url: String,
        migrator: Option<&'static Migrator>,
        prefix: String,
        max_connections: u32,
        body: F,
    ) -> T
    where
        F: FnOnce(PgPool, PgConnectOptions) -> Fut,
        Fut: Future<Output = T>,
    {
        let db =
            Self::create_with_max_connections(admin_url, migrator, prefix, max_connections).await;
        let pool = db.pool.clone();
        let options = with_default_lock_timeout(db.guard.admin.clone().database(&db.guard.name));
        match catch_unwind(async move { body(pool, options).await }).await {
            Ok(value) => {
                db.close().await;
                value
            }
            Err(payload) => {
                let _ = db.close_best_effort().await;
                std::panic::resume_unwind(payload);
            }
        }
    }

    async fn create_with_max_connections(
        admin_url: String,
        migrator: Option<&'static Migrator>,
        prefix: String,
        max_connections: u32,
    ) -> Self {
        let name = database_name(&prefix);
        let admin: PgConnectOptions = admin_url.parse().unwrap();
        let template = match migrator {
            Some(migrator) => Some(ensure_migrated_template(&admin, migrator).await.unwrap()),
            None => None,
        };
        let guard = create_database(&admin, &name, template.as_deref())
            .await
            .unwrap();
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .connect_with(with_default_lock_timeout(admin.database(&name)))
            .await
            .unwrap();
        Self { pool, guard }
    }

    async fn close(self) {
        self.close_best_effort().await.unwrap();
    }

    async fn close_best_effort(mut self) -> Result<(), sqlx::Error> {
        self.pool.close().await;
        let result = drop_named_database(&self.guard.admin, &self.guard.name).await;
        if result.is_ok() {
            self.guard.disarm();
        }
        result
    }
}

async fn drop_named_database(admin: &PgConnectOptions, name: &str) -> Result<(), sqlx::Error> {
    let mut connection = PgConnection::connect_with(admin).await?;
    let result = sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE {name}")))
        .execute(&mut connection)
        .await
        .map(|_| ());
    let _ = connection.close().await;
    result
}

async fn drop_named_database_if_exists(
    admin: &PgConnectOptions,
    name: &str,
) -> Result<(), sqlx::Error> {
    let mut connection = PgConnection::connect_with(admin).await?;
    let result = sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {name}"
    )))
    .execute(&mut connection)
    .await
    .map(|_| ());
    let _ = connection.close().await;
    result
}

async fn drop_named_database_on_cancel(admin: &PgConnectOptions, name: &str) {
    let deadline = tokio::time::Instant::now() + default_lock_timeout();
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return;
        }
        match tokio::time::timeout(remaining, drop_named_database_if_exists(admin, name)).await {
            Ok(Ok(())) => return,
            Ok(Err(err)) if is_retryable_db_lifecycle_error(&err) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Ok(Err(_)) | Err(_) => return,
        }
    }
}

fn database_name(prefix: &str) -> String {
    assert!(
        !prefix.is_empty()
            && prefix.len() + 2 <= MAX_NAME_LEN
            && prefix
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_lowercase() || byte == b'_')
            && prefix
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'),
        "invalid scratch database prefix: {prefix:?}"
    );
    let suffix: String = access::random_token()
        .unwrap()
        .to_lowercase()
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
        .collect();
    let name: String = format!("{prefix}_{suffix}")
        .chars()
        .take(MAX_NAME_LEN)
        .collect();
    assert!(
        name.len() > prefix.len() + 1,
        "scratch database name lacked random suffix: {name}"
    );
    name
}

async fn catch_unwind<F, T>(future: F) -> Result<T, Box<dyn Any + Send>>
where
    F: Future<Output = T>,
{
    struct CatchUnwind<F>(Pin<Box<F>>);

    impl<F: Future> Future for CatchUnwind<F> {
        type Output = Result<F::Output, Box<dyn Any + Send>>;

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.0.as_mut().poll(cx)
            })) {
                Ok(Poll::Pending) => Poll::Pending,
                Ok(Poll::Ready(value)) => Poll::Ready(Ok(value)),
                Err(payload) => Poll::Ready(Err(payload)),
            }
        }
    }

    CatchUnwind(Box::pin(future)).await
}
