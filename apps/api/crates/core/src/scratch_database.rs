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
    collections::HashMap,
    ffi::c_int,
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex as StdMutex, Once, OnceLock},
    task::{Context, Poll},
    time::Duration,
};

use sqlx::{
    Connection, PgConnection, PgPool,
    migrate::{MigrateError, Migrator},
    postgres::{PgConnectOptions, PgPoolOptions},
};
use tokio::sync::{Mutex as AsyncMutex, OnceCell};

use crate::access;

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
        #[cfg(test)]
        record_guard_fallback_drop(&self.name);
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
/// (from any `&str` or `&String` admin URL) or a clone of a process-local migrated template
/// database ([`ScratchDatabase::migrated`]).
#[derive(Clone, Copy)]
pub enum ScratchSource<'a> {
    /// Creates an empty scratch database from PostgreSQL's default template.
    Blank(&'a str),
    /// Clones a process-local template database to which `migrator` has already been applied once.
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

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct TemplateKey {
    host: String,
    socket: Option<PathBuf>,
    port: u16,
    username: String,
    migrator_addr: usize,
}

impl TemplateKey {
    fn from_parts(admin: &PgConnectOptions, migrator: &'static Migrator) -> Self {
        Self {
            host: admin.get_host().to_owned(),
            socket: admin.get_socket().cloned(),
            port: admin.get_port(),
            username: admin.get_username().to_owned(),
            migrator_addr: std::ptr::from_ref(migrator) as usize,
        }
    }
}

struct MigratedTemplate {
    name: String,
    clone_lock: AsyncMutex<()>,
}

type TemplateCache = StdMutex<HashMap<TemplateKey, Arc<OnceCell<Arc<MigratedTemplate>>>>>;
type RegisteredTemplateList = StdMutex<Vec<(TemplateKey, PgConnectOptions, String)>>;
type TemplateInitFuture =
    Pin<Box<dyn Future<Output = Result<Arc<MigratedTemplate>, sqlx::Error>> + Send>>;

static MIGRATED_TEMPLATES: OnceLock<TemplateCache> = OnceLock::new();
static TEMPLATES_TO_DROP: OnceLock<RegisteredTemplateList> = OnceLock::new();

#[cfg(test)]
static GUARD_FALLBACK_DROPS: OnceLock<StdMutex<Vec<String>>> = OnceLock::new();

#[cfg(test)]
fn record_guard_fallback_drop(name: &str) {
    let list = GUARD_FALLBACK_DROPS.get_or_init(|| StdMutex::new(Vec::new()));
    list.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(name.to_owned());
}

unsafe extern "C" {
    fn atexit(cb: extern "C" fn()) -> c_int;
}

extern "C" fn drop_registered_templates() {
    let _ = std::panic::catch_unwind(|| {
        let templates = TEMPLATES_TO_DROP
            .get()
            .map(|list| {
                let mut guard = list
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                std::mem::take(&mut *guard)
            })
            .unwrap_or_default();
        if templates.is_empty() {
            return;
        }
        if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            runtime.block_on(async move {
                for (_, admin, name) in templates {
                    drop_named_database_on_cancel(&admin, &name).await;
                }
            });
        }
    });
}

fn register_template_for_cleanup(key: TemplateKey, admin: PgConnectOptions, name: String) {
    let list = TEMPLATES_TO_DROP.get_or_init(|| StdMutex::new(Vec::new()));
    list.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((key, admin, name));
    static REGISTER_ATEXIT: Once = Once::new();
    REGISTER_ATEXIT.call_once(|| {
        // SAFETY: `drop_registered_templates` catches all panics and only reads static cleanup
        // state before process exit.
        unsafe {
            let _ = atexit(drop_registered_templates);
        }
    });
}

fn is_retryable_db_lifecycle_error(err: &sqlx::Error) -> bool {
    matches!(
        err.as_database_error()
            .and_then(|db_err| db_err.code())
            .as_deref(),
        Some("55006" | "53300")
    )
}

async fn ensure_migrated_template(
    admin: &PgConnectOptions,
    migrator: &'static Migrator,
) -> Result<Arc<MigratedTemplate>, sqlx::Error> {
    let key = TemplateKey::from_parts(admin, migrator);
    let cell = {
        let cache = MIGRATED_TEMPLATES.get_or_init(|| StdMutex::new(HashMap::new()));
        let mut guard = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            guard
                .entry(key.clone())
                .or_insert_with(|| Arc::new(OnceCell::new())),
        )
    };
    cell.get_or_try_init(|| -> TemplateInitFuture {
        Box::pin(create_migrated_template(key, admin.clone(), migrator))
    })
    .await
    .map(Arc::clone)
}

trait ScratchAdminConnection {
    fn close_best_effort(self) -> impl Future<Output = ()> + Send;
}

impl ScratchAdminConnection for PgConnection {
    async fn close_best_effort(self) {
        let _ = self.close().await;
    }
}

#[cfg(test)]
impl ScratchAdminConnection for () {
    async fn close_best_effort(self) {}
}

async fn create_blank_database(
    admin: &PgConnectOptions,
    name: &str,
) -> Result<ScratchDatabaseGuard, sqlx::Error> {
    let (mut guard, connection) = create_blank_database_with(
        admin,
        name,
        |options| async move { PgConnection::connect_with(&options).await },
        |mut connection, statement| async move {
            let result = sqlx::query(sqlx::AssertSqlSafe(&statement[..]))
                .execute(&mut connection)
                .await
                .map(|_| ());
            (connection, result)
        },
        |admin, name| async move { drop_named_database_if_exists(&admin, &name).await },
    )
    .await?;
    if let Err(err) = connection.close().await {
        if drop_named_database_if_exists(admin, name).await.is_ok() {
            guard.disarm();
        }
        return Err(err);
    }
    Ok(guard)
}

async fn create_blank_database_with<C, CFut, E, EFut, D, DFut, Conn>(
    admin: &PgConnectOptions,
    name: &str,
    connect: C,
    execute: E,
    cleanup: D,
) -> Result<(ScratchDatabaseGuard, Conn), sqlx::Error>
where
    C: FnOnce(PgConnectOptions) -> CFut,
    CFut: Future<Output = Result<Conn, sqlx::Error>>,
    E: FnOnce(Conn, String) -> EFut,
    EFut: Future<Output = (Conn, Result<(), sqlx::Error>)>,
    D: FnOnce(PgConnectOptions, String) -> DFut,
    DFut: Future<Output = Result<(), sqlx::Error>>,
    Conn: ScratchAdminConnection,
{
    let conn = connect(admin.clone()).await?;
    // Arm the drop guard after admin connect succeeds and immediately before CREATE DATABASE so
    // async cancellation, panic, or a non-DatabaseError failure after PostgreSQL commits DDL
    // still drops the database.
    let mut guard = ScratchDatabaseGuard::new(admin.clone(), name.to_owned());
    let statement = format!("CREATE DATABASE {name}");
    match execute(conn, statement).await {
        (conn, Ok(())) => Ok((guard, conn)),
        (conn, Err(err)) => {
            if err.as_database_error().is_some() {
                guard.disarm();
                conn.close_best_effort().await;
                return Err(err);
            }
            conn.close_best_effort().await;
            if cleanup(admin.clone(), name.to_owned()).await.is_ok() {
                guard.disarm();
            }
            Err(err)
        }
    }
}

async fn create_migrated_template(
    key: TemplateKey,
    admin: PgConnectOptions,
    migrator: &'static Migrator,
) -> Result<Arc<MigratedTemplate>, sqlx::Error> {
    let name = database_name("oc_tpl");
    // Hold the local drop guard until the template finishes migrating and is handed off to the
    // process-exit registry, so any failure or cancellation leaves no leaked template database.
    let mut guard = create_blank_database(&admin, &name).await?;

    let tpl_options = admin
        .clone()
        .database(&name)
        .options([("lock_timeout", "0")]);
    let tpl_pool = match PgPoolOptions::new()
        .max_connections(1)
        .connect_with(tpl_options)
        .await
    {
        Ok(pool) => pool,
        Err(err) => {
            if drop_named_database_if_exists(&admin, &name).await.is_ok() {
                guard.disarm();
            }
            return Err(err);
        }
    };
    let migrate_result = migrator.run(&tpl_pool).await;
    tpl_pool.close().await;
    if let Err(err) = migrate_result {
        if drop_named_database_if_exists(&admin, &name).await.is_ok() {
            guard.disarm();
        }
        return Err(match err {
            MigrateError::Execute(sqlx_err) => sqlx_err,
            other => sqlx::Error::Protocol(format!("template migration failed: {other}")),
        });
    }

    register_template_for_cleanup(key, admin, name.clone());
    guard.disarm();
    Ok(Arc::new(MigratedTemplate {
        name,
        clone_lock: AsyncMutex::new(()),
    }))
}

async fn create_database_from_template(
    admin: &PgConnectOptions,
    name: &str,
    template: &MigratedTemplate,
) -> Result<ScratchDatabaseGuard, sqlx::Error> {
    let (mut guard, connection) = create_database_from_template_with(
        admin,
        name,
        template,
        |options| async move { PgConnection::connect_with(&options).await },
        |mut connection, statement| async move {
            let result = sqlx::query(sqlx::AssertSqlSafe(&statement[..]))
                .execute(&mut connection)
                .await
                .map(|_| ());
            (connection, result)
        },
        |admin, name| async move { drop_named_database_if_exists(&admin, &name).await },
    )
    .await?;
    if let Err(err) = connection.close().await {
        if drop_named_database_if_exists(admin, name).await.is_ok() {
            guard.disarm();
        }
        return Err(err);
    }
    Ok(guard)
}

async fn create_database_from_template_with<C, CFut, E, EFut, D, DFut, Conn>(
    admin: &PgConnectOptions,
    name: &str,
    template: &MigratedTemplate,
    mut connect: C,
    mut execute: E,
    cleanup: D,
) -> Result<(ScratchDatabaseGuard, Conn), sqlx::Error>
where
    C: FnMut(PgConnectOptions) -> CFut,
    CFut: Future<Output = Result<Conn, sqlx::Error>>,
    E: FnMut(Conn, String) -> EFut,
    EFut: Future<Output = (Conn, Result<(), sqlx::Error>)>,
    D: FnOnce(PgConnectOptions, String) -> DFut,
    DFut: Future<Output = Result<(), sqlx::Error>>,
    Conn: ScratchAdminConnection,
{
    let _clone_guard = template.clone_lock.lock().await;
    let deadline = tokio::time::Instant::now() + default_lock_timeout();
    let statement = format!("CREATE DATABASE {name} TEMPLATE {}", template.name);
    loop {
        let conn = match connect(admin.clone()).await {
            Ok(conn) => conn,
            Err(err)
                if is_retryable_db_lifecycle_error(&err)
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            Err(err) => return Err(err),
        };
        // Arm the drop guard after admin connect succeeds and immediately before CREATE DATABASE
        // so async cancellation, panic, or a non-DatabaseError failure after PostgreSQL commits
        // DDL still drops the database.
        let mut guard = ScratchDatabaseGuard::new(admin.clone(), name.to_owned());
        match execute(conn, statement.clone()).await {
            (conn, Ok(())) => return Ok((guard, conn)),
            (conn, Err(err)) => {
                if err.as_database_error().is_some() {
                    guard.disarm();
                    conn.close_best_effort().await;
                    if is_retryable_db_lifecycle_error(&err)
                        && tokio::time::Instant::now() < deadline
                    {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                    return Err(err);
                }
                conn.close_best_effort().await;
                if cleanup(admin.clone(), name.to_owned()).await.is_ok() {
                    guard.disarm();
                }
                return Err(err);
            }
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
    /// Selects a process-local template database already migrated with `migrator` as the source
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

    #[cfg(test)]
    fn create<'a>(
        source: impl Into<ScratchSource<'a>>,
        prefix: &str,
    ) -> impl Future<Output = Self> {
        let source = source.into();
        Self::create_with_max_connections(
            source.admin_url().to_owned(),
            source.migrator(),
            prefix.to_owned(),
            10,
        )
    }

    async fn create_with_max_connections(
        admin_url: String,
        migrator: Option<&'static Migrator>,
        prefix: String,
        max_connections: u32,
    ) -> Self {
        Self::create_with_parts(admin_url, migrator, prefix, |options| async move {
            PgPoolOptions::new()
                .max_connections(max_connections)
                .connect_with(options)
                .await
        })
        .await
        .unwrap()
    }

    #[cfg(test)]
    fn create_with<'a, F, Fut>(
        source: impl Into<ScratchSource<'a>>,
        prefix: &str,
        connect_pool: F,
    ) -> impl Future<Output = Result<Self, sqlx::Error>>
    where
        F: FnOnce(PgConnectOptions) -> Fut,
        Fut: Future<Output = Result<PgPool, sqlx::Error>>,
    {
        let source = source.into();
        Self::create_with_parts(
            source.admin_url().to_owned(),
            source.migrator(),
            prefix.to_owned(),
            connect_pool,
        )
    }

    async fn create_with_parts<F, Fut>(
        admin_url: String,
        migrator: Option<&'static Migrator>,
        prefix: String,
        connect_pool: F,
    ) -> Result<Self, sqlx::Error>
    where
        F: FnOnce(PgConnectOptions) -> Fut,
        Fut: Future<Output = Result<PgPool, sqlx::Error>>,
    {
        let name = database_name(&prefix);
        let admin: PgConnectOptions = admin_url.parse()?;
        Self::try_create_with_pool_connector(admin, name, migrator, connect_pool).await
    }

    async fn try_create_with_pool_connector<F, Fut>(
        admin: PgConnectOptions,
        name: String,
        migrator: Option<&'static Migrator>,
        connect_pool: F,
    ) -> Result<Self, sqlx::Error>
    where
        F: FnOnce(PgConnectOptions) -> Fut,
        Fut: Future<Output = Result<PgPool, sqlx::Error>>,
    {
        let template = match migrator {
            Some(migrator) => Some(ensure_migrated_template(&admin, migrator).await?),
            None => None,
        };
        let mut guard = match template.as_deref() {
            Some(template) => create_database_from_template(&admin, &name, template).await?,
            None => create_blank_database(&admin, &name).await?,
        };
        let options = with_default_lock_timeout(admin.clone().database(&name));
        match catch_unwind(async move { connect_pool(options).await }).await {
            Ok(Ok(pool)) => Ok(Self { pool, guard }),
            Ok(Err(err)) => {
                if drop_named_database(&admin, &name).await.is_ok() {
                    guard.disarm();
                }
                Err(err)
            }
            Err(payload) => {
                if drop_named_database(&admin, &name).await.is_ok() {
                    guard.disarm();
                }
                std::panic::resume_unwind(payload);
            }
        }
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

#[cfg(test)]
mod tests {
    use std::{
        borrow::Cow,
        net::TcpListener,
        sync::{
            LazyLock,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use sqlx::migrate::{Migration, MigrationType};

    use super::*;

    const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

    #[derive(Debug)]
    struct FakePgError(&'static str);

    impl std::fmt::Display for FakePgError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "simulated database error {}", self.0)
        }
    }

    impl std::error::Error for FakePgError {}

    impl sqlx::error::DatabaseError for FakePgError {
        fn message(&self) -> &str {
            self.0
        }

        fn code(&self) -> Option<Cow<'_, str>> {
            Some(Cow::Borrowed(self.0))
        }

        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    fn cached_template(key: &TemplateKey) -> Option<Arc<MigratedTemplate>> {
        let cache = MIGRATED_TEMPLATES.get()?;
        let guard = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(key)?.get().cloned()
    }

    fn registered_templates_for_key(key: &TemplateKey) -> Vec<String> {
        let Some(list) = TEMPLATES_TO_DROP.get() else {
            return Vec::new();
        };
        list.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(entry_key, _, _)| entry_key == key)
            .map(|(_, _, name)| name.clone())
            .collect()
    }

    fn guard_fallback_drops_with_prefix(prefix: &str) -> Vec<String> {
        let Some(list) = GUARD_FALLBACK_DROPS.get() else {
            return Vec::new();
        };
        list.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|name| name.starts_with(prefix))
            .cloned()
            .collect()
    }

    fn extract_failing_db_name(err: &sqlx::Error) -> String {
        let text = err.to_string();
        let marker = "simulated template migration failure in db=";
        let rest = text
            .split_once(marker)
            .unwrap_or_else(|| panic!("expected marker `{marker}` in error: {text}"))
            .1;
        let name: String = rest
            .chars()
            .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
            .collect();
        assert!(
            !name.is_empty(),
            "expected database name after `{marker}` in error: {text}"
        );
        name
    }

    async fn database_exists(admin: &PgConnectOptions, name: &str) -> bool {
        let mut connection = PgConnection::connect_with(admin).await.unwrap();
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = $1)")
                .bind(name)
                .fetch_one(&mut connection)
                .await
                .unwrap();
        connection.close().await.unwrap();
        exists
    }

    #[test]
    fn database_name_uses_the_prefix_and_fits_the_identifier_limit() {
        let first = database_name("oc_scratch");
        let second = database_name("oc_scratch");
        assert_ne!(first, second);
        for name in [&first, &second] {
            assert!(name.starts_with("oc_scratch_"), "{name}");
            assert!(name.len() <= MAX_NAME_LEN, "{name}");
            assert!(
                name.bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'),
                "{name}"
            );
        }
    }

    #[test]
    fn default_lock_timeout_is_explicit_and_non_zero() {
        assert_eq!(default_lock_timeout(), DEFAULT_TEST_LOCK_TIMEOUT);
        assert!(default_lock_timeout().as_millis() > 0);
    }

    #[test]
    #[should_panic(expected = "invalid scratch database prefix")]
    fn invalid_prefix_is_rejected() {
        let _ = database_name("bad-prefix; DROP DATABASE postgres");
    }

    #[test]
    fn template_key_distinguishes_unix_sockets() {
        let socket_a: PgConnectOptions = "postgres:///postgres?user=postgres&host=/tmp/pg-a"
            .parse()
            .unwrap();
        let socket_a_percent: PgConnectOptions = "postgres://postgres@%2Ftmp%2Fpg-a/postgres"
            .parse()
            .unwrap();
        let socket_b: PgConnectOptions = "postgres:///postgres?user=postgres&host=/tmp/pg-b"
            .parse()
            .unwrap();
        let tcp_same_host = PgConnectOptions::new()
            .host(socket_a.get_host())
            .port(socket_a.get_port())
            .username(socket_a.get_username());
        let migrator = &open_compliance_migrations::MIGRATOR;

        assert_eq!(socket_a.get_host(), socket_b.get_host());
        assert_eq!(socket_a.get_port(), socket_b.get_port());
        assert_eq!(socket_a.get_username(), socket_b.get_username());
        assert_ne!(socket_a.get_socket(), socket_b.get_socket());
        assert!(tcp_same_host.get_socket().is_none());

        let key_a = TemplateKey::from_parts(&socket_a, migrator);
        let key_a_percent = TemplateKey::from_parts(&socket_a_percent, migrator);
        let key_b = TemplateKey::from_parts(&socket_b, migrator);
        let key_tcp = TemplateKey::from_parts(&tcp_same_host, migrator);

        assert_eq!(key_a, key_a_percent);
        assert_ne!(key_a, key_b);
        assert_ne!(key_a, key_tcp);
        assert_ne!(key_b, key_tcp);
    }

    #[tokio::test]
    async fn create_database_from_template_retries_53300_on_connect_without_guarding_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);
        let closed_url = format!("postgres://postgres@127.0.0.1:{closed_port}/postgres");
        let admin: PgConnectOptions = closed_url.parse().unwrap();
        let template = MigratedTemplate {
            name: "oc_tpl_retry_unit".to_owned(),
            clone_lock: AsyncMutex::new(()),
        };

        let connect_attempts = Arc::new(AtomicUsize::new(0));
        let execute_attempts = Arc::new(AtomicUsize::new(0));
        let cleanup_attempts = Arc::new(AtomicUsize::new(0));
        let c_counter = Arc::clone(&connect_attempts);
        let e_counter = Arc::clone(&execute_attempts);
        let d_counter = Arc::clone(&cleanup_attempts);

        let (mut guard, ()) = create_database_from_template_with(
            &admin,
            "oc_scratch_retry_ok",
            &template,
            move |_opts| {
                let c_counter = Arc::clone(&c_counter);
                async move {
                    let n = c_counter.fetch_add(1, Ordering::SeqCst) + 1;
                    if n <= 2 {
                        Err(sqlx::Error::Database(Box::new(FakePgError("53300"))))
                    } else {
                        Ok(())
                    }
                }
            },
            move |(), statement| {
                let e_counter = Arc::clone(&e_counter);
                async move {
                    assert_eq!(
                        statement,
                        "CREATE DATABASE oc_scratch_retry_ok TEMPLATE oc_tpl_retry_unit"
                    );
                    let n = e_counter.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 1 {
                        (
                            (),
                            Err(sqlx::Error::Database(Box::new(FakePgError("55006")))),
                        )
                    } else {
                        ((), Ok(()))
                    }
                }
            },
            move |_opts, _name| {
                let d_counter = Arc::clone(&d_counter);
                async move {
                    d_counter.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            },
        )
        .await
        .expect("53300 during admin connect and 55006 during CREATE DATABASE must retry");
        assert!(
            guard.active,
            "guard must remain armed when CREATE DATABASE succeeds"
        );
        guard.disarm();
        assert_eq!(connect_attempts.load(Ordering::SeqCst), 4);
        assert_eq!(execute_attempts.load(Ordering::SeqCst), 2);
        assert_eq!(cleanup_attempts.load(Ordering::SeqCst), 0);
        assert!(
            guard_fallback_drops_with_prefix("oc_scratch_retry_ok").is_empty(),
            "53300 connect retries and 55006 DDL rejection must not trigger fallback drops"
        );

        let fail_connect_attempts = Arc::new(AtomicUsize::new(0));
        let fail_execute_attempts = Arc::new(AtomicUsize::new(0));
        let fail_cleanup_attempts = Arc::new(AtomicUsize::new(0));
        let fc = Arc::clone(&fail_connect_attempts);
        let fe = Arc::clone(&fail_execute_attempts);
        let fd = Arc::clone(&fail_cleanup_attempts);
        let err = create_database_from_template_with(
            &admin,
            "oc_scratch_retry_fail_connect",
            &template,
            move |_opts| {
                let fc = Arc::clone(&fc);
                async move {
                    fc.fetch_add(1, Ordering::SeqCst);
                    Err::<(), _>(sqlx::Error::Database(Box::new(FakePgError("28P01"))))
                }
            },
            move |(), _statement| {
                let fe = Arc::clone(&fe);
                async move {
                    fe.fetch_add(1, Ordering::SeqCst);
                    ((), Ok(()))
                }
            },
            move |_opts, _name| {
                let fd = Arc::clone(&fd);
                async move {
                    fd.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            },
        )
        .await
        .err()
        .expect("non-retryable connect error must fail immediately");
        assert_eq!(
            err.as_database_error()
                .and_then(|db_err| db_err.code())
                .as_deref(),
            Some("28P01")
        );
        assert_eq!(fail_connect_attempts.load(Ordering::SeqCst), 1);
        assert_eq!(fail_execute_attempts.load(Ordering::SeqCst), 0);
        assert_eq!(fail_cleanup_attempts.load(Ordering::SeqCst), 0);
        assert!(
            guard_fallback_drops_with_prefix("oc_scratch_retry_fail_connect").is_empty(),
            "failed template connect must not arm ScratchDatabaseGuard"
        );

        let blank_err = ScratchDatabase::create_with(
            &closed_url,
            "oc_scratch_no_guard_conn",
            |_options| async { unreachable!("connect failure must return before pool connect") },
        )
        .await;
        assert!(
            blank_err.is_err(),
            "blank scratch creation against closed port must fail"
        );
        assert!(
            guard_fallback_drops_with_prefix("oc_scratch_no_guard_conn_").is_empty(),
            "failed initial connect must not arm or trigger ScratchDatabaseGuard::drop"
        );
    }

    #[tokio::test]
    async fn create_database_guards_in_flight_cancel_and_io_error_without_dropping_pg_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);
        let closed_url = format!("postgres://postgres@127.0.0.1:{closed_port}/postgres");
        let admin: PgConnectOptions = closed_url.parse().unwrap();
        let template = Arc::new(MigratedTemplate {
            name: "oc_tpl_guard_unit".to_owned(),
            clone_lock: AsyncMutex::new(()),
        });

        // 1. PostgreSQL DatabaseError DDL refusals disarm without eager or fallback drop.
        let blank_pg_cleanups = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&blank_pg_cleanups);
        let blank_pg_err = create_blank_database_with(
            &admin,
            "oc_tpl_guard_pg_err_blank",
            |_opts| async { Ok(()) },
            |(), _stmt| async {
                (
                    (),
                    Err(sqlx::Error::Database(Box::new(FakePgError("42P04")))),
                )
            },
            move |_opts, _name| {
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            },
        )
        .await
        .err()
        .expect("DatabaseError from blank CREATE DATABASE must return Err");
        assert_eq!(
            blank_pg_err
                .as_database_error()
                .and_then(|db_err| db_err.code())
                .as_deref(),
            Some("42P04")
        );
        assert_eq!(blank_pg_cleanups.load(Ordering::SeqCst), 0);
        assert!(
            guard_fallback_drops_with_prefix("oc_tpl_guard_pg_err_blank").is_empty(),
            "PostgreSQL DatabaseError on blank CREATE DATABASE must not drop a nonexistent DB"
        );

        let tpl_pg_execs = Arc::new(AtomicUsize::new(0));
        let tpl_pg_cleanups = Arc::new(AtomicUsize::new(0));
        let exec_counter = Arc::clone(&tpl_pg_execs);
        let cleanup_counter = Arc::clone(&tpl_pg_cleanups);
        let tpl_pg_err = create_database_from_template_with(
            &admin,
            "oc_scratch_guard_pg_err_tpl",
            &template,
            |_opts| async { Ok(()) },
            move |(), _stmt| {
                let exec_counter = Arc::clone(&exec_counter);
                async move {
                    exec_counter.fetch_add(1, Ordering::SeqCst);
                    (
                        (),
                        Err(sqlx::Error::Database(Box::new(FakePgError("42501")))),
                    )
                }
            },
            move |_opts, _name| {
                let cleanup_counter = Arc::clone(&cleanup_counter);
                async move {
                    cleanup_counter.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            },
        )
        .await
        .err()
        .expect("non-retryable DatabaseError from template CREATE DATABASE must return Err");
        assert_eq!(
            tpl_pg_err
                .as_database_error()
                .and_then(|db_err| db_err.code())
                .as_deref(),
            Some("42501")
        );
        assert_eq!(tpl_pg_execs.load(Ordering::SeqCst), 1);
        assert_eq!(tpl_pg_cleanups.load(Ordering::SeqCst), 0);
        assert!(
            guard_fallback_drops_with_prefix("oc_scratch_guard_pg_err_tpl").is_empty(),
            "PostgreSQL DatabaseError on template CREATE DATABASE must not trigger fallback drop"
        );

        // 2. Non-DatabaseError transport failures call eager cleanup and disarm only on Ok.
        let blank_io_cleaned = Arc::new(StdMutex::new(Vec::new()));
        let cleaned = Arc::clone(&blank_io_cleaned);
        let blank_io_ok_err = create_blank_database_with(
            &admin,
            "oc_tpl_guard_io_ok_blank",
            |_opts| async { Ok(()) },
            |(), _stmt| async {
                (
                    (),
                    Err(sqlx::Error::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "simulated blank transport EOF",
                    ))),
                )
            },
            move |_opts, name| {
                let cleaned = Arc::clone(&cleaned);
                async move {
                    cleaned.lock().unwrap().push(name);
                    Ok(())
                }
            },
        )
        .await
        .err()
        .expect("transport error during blank CREATE DATABASE must return Err");
        assert!(blank_io_ok_err.as_database_error().is_none());
        assert_eq!(
            *blank_io_cleaned.lock().unwrap(),
            vec!["oc_tpl_guard_io_ok_blank".to_owned()]
        );
        assert!(
            guard_fallback_drops_with_prefix("oc_tpl_guard_io_ok_blank").is_empty(),
            "successful eager cleanup must disarm guard without redundant fallback drop"
        );

        let blank_io_fail_cleanups = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&blank_io_fail_cleanups);
        let _ = create_blank_database_with(
            &admin,
            "oc_tpl_guard_io_fail_blank",
            |_opts| async { Ok(()) },
            |(), _stmt| async {
                (
                    (),
                    Err(sqlx::Error::Protocol(
                        "simulated blank protocol error".into(),
                    )),
                )
            },
            move |_opts, _name| {
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Err(sqlx::Error::Io(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "simulated eager cleanup failure",
                    )))
                }
            },
        )
        .await
        .err()
        .expect("protocol error during blank CREATE DATABASE must return Err");
        assert_eq!(blank_io_fail_cleanups.load(Ordering::SeqCst), 1);
        assert_eq!(
            guard_fallback_drops_with_prefix("oc_tpl_guard_io_fail_blank"),
            vec!["oc_tpl_guard_io_fail_blank".to_owned()],
            "failed eager cleanup on blank CREATE DATABASE must leave guard armed for fallback drop"
        );

        let tpl_io_cleaned = Arc::new(StdMutex::new(Vec::new()));
        let cleaned = Arc::clone(&tpl_io_cleaned);
        let tpl_io_ok_err = create_database_from_template_with(
            &admin,
            "oc_scratch_guard_io_ok_tpl",
            &template,
            |_opts| async { Ok(()) },
            |(), _stmt| async {
                (
                    (),
                    Err(sqlx::Error::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "simulated template transport EOF",
                    ))),
                )
            },
            move |_opts, name| {
                let cleaned = Arc::clone(&cleaned);
                async move {
                    cleaned.lock().unwrap().push(name);
                    Ok(())
                }
            },
        )
        .await
        .err()
        .expect("transport error during template CREATE DATABASE must return Err");
        assert!(tpl_io_ok_err.as_database_error().is_none());
        assert_eq!(
            *tpl_io_cleaned.lock().unwrap(),
            vec!["oc_scratch_guard_io_ok_tpl".to_owned()]
        );
        assert!(
            guard_fallback_drops_with_prefix("oc_scratch_guard_io_ok_tpl").is_empty(),
            "successful eager cleanup on template CREATE DATABASE must disarm guard"
        );

        let tpl_io_fail_cleanups = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&tpl_io_fail_cleanups);
        let _ = create_database_from_template_with(
            &admin,
            "oc_scratch_guard_io_fail_tpl",
            &template,
            |_opts| async { Ok(()) },
            |(), _stmt| async {
                (
                    (),
                    Err(sqlx::Error::Protocol(
                        "simulated template protocol error".into(),
                    )),
                )
            },
            move |_opts, _name| {
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Err(sqlx::Error::Io(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "simulated eager cleanup failure",
                    )))
                }
            },
        )
        .await
        .err()
        .expect("protocol error during template CREATE DATABASE must return Err");
        assert_eq!(tpl_io_fail_cleanups.load(Ordering::SeqCst), 1);
        assert_eq!(
            guard_fallback_drops_with_prefix("oc_scratch_guard_io_fail_tpl"),
            vec!["oc_scratch_guard_io_fail_tpl".to_owned()],
            "failed eager cleanup on template CREATE DATABASE must leave guard armed"
        );

        // 3. Cancellation and timeout while CREATE DATABASE is in flight trigger fallback drop.
        let (blank_started_tx, blank_started_rx) = tokio::sync::oneshot::channel::<()>();
        let blank_cancel_admin = admin.clone();
        let blank_cancel_handle = tokio::spawn(async move {
            let _ = create_blank_database_with(
                &blank_cancel_admin,
                "oc_tpl_guard_cancel_blank",
                |_opts| async { Ok(()) },
                move |(), _stmt| async move {
                    let _ = blank_started_tx.send(());
                    std::future::pending::<()>().await;
                    ((), Ok(()))
                },
                |_opts, _name| async { Ok(()) },
            )
            .await;
        });
        blank_started_rx
            .await
            .expect("blank CREATE DATABASE must enter execute before abort");
        blank_cancel_handle.abort();
        let blank_join_err = blank_cancel_handle
            .await
            .expect_err("aborted blank CREATE DATABASE task must report cancellation");
        assert!(blank_join_err.is_cancelled());
        assert_eq!(
            guard_fallback_drops_with_prefix("oc_tpl_guard_cancel_blank"),
            vec!["oc_tpl_guard_cancel_blank".to_owned()],
            "cancelling in-flight blank CREATE DATABASE must trigger ScratchDatabaseGuard::drop"
        );

        let (tpl_started_tx, tpl_started_rx) = tokio::sync::oneshot::channel::<()>();
        let mut tpl_started_tx = Some(tpl_started_tx);
        let tpl_timeout = tokio::time::timeout(
            Duration::from_millis(20),
            create_database_from_template_with(
                &admin,
                "oc_scratch_guard_timeout_tpl",
                &template,
                |_opts| async { Ok(()) },
                move |(), _stmt| {
                    let tx = tpl_started_tx.take();
                    async move {
                        if let Some(tx) = tx {
                            let _ = tx.send(());
                        }
                        std::future::pending::<()>().await;
                        ((), Ok(()))
                    }
                },
                |_opts, _name| async { Ok(()) },
            ),
        )
        .await;
        assert!(
            tpl_timeout.is_err(),
            "in-flight template CREATE DATABASE must time out"
        );
        tpl_started_rx
            .await
            .expect("template CREATE DATABASE must enter execute before timeout");
        assert_eq!(
            guard_fallback_drops_with_prefix("oc_scratch_guard_timeout_tpl"),
            vec!["oc_scratch_guard_timeout_tpl".to_owned()],
            "timing out in-flight template CREATE DATABASE must trigger ScratchDatabaseGuard::drop"
        );

        // 4. Cancellation while admin connect is still pending stays unguarded.
        let (connect_started_tx, connect_started_rx) = tokio::sync::oneshot::channel::<()>();
        let mut connect_started_tx = Some(connect_started_tx);
        let connect_cancel_admin = admin.clone();
        let connect_cancel_template = Arc::clone(&template);
        let connect_cancel_handle = tokio::spawn(async move {
            let _ = create_database_from_template_with(
                &connect_cancel_admin,
                "oc_scratch_guard_cancel_connect",
                &connect_cancel_template,
                move |_opts| {
                    let tx = connect_started_tx.take();
                    async move {
                        if let Some(tx) = tx {
                            let _ = tx.send(());
                        }
                        std::future::pending::<Result<(), sqlx::Error>>().await
                    }
                },
                |(), _stmt| async { unreachable!("connect was cancelled before execute") },
                |_opts, _name| async { Ok(()) },
            )
            .await;
        });
        connect_started_rx
            .await
            .expect("admin connect must start before abort");
        connect_cancel_handle.abort();
        let connect_join_err = connect_cancel_handle
            .await
            .expect_err("aborted connect task must report cancellation");
        assert!(connect_join_err.is_cancelled());
        assert!(
            guard_fallback_drops_with_prefix("oc_scratch_guard_cancel_connect").is_empty(),
            "cancelling before admin connect succeeds must not arm ScratchDatabaseGuard"
        );

        // 5. Panic while CREATE DATABASE is in flight unwinds through the pre-armed guard.
        let blank_panic = catch_unwind(create_blank_database_with(
            &admin,
            "oc_tpl_guard_panic_blank",
            |_opts| async { Ok(()) },
            |(), _stmt| async {
                fn fail() -> ((), Result<(), sqlx::Error>) {
                    panic!("simulated panic during blank CREATE DATABASE")
                }
                fail()
            },
            |_opts, _name| async { Ok(()) },
        ))
        .await;
        assert!(
            blank_panic.is_err(),
            "panic during blank CREATE DATABASE must propagate"
        );
        assert_eq!(
            guard_fallback_drops_with_prefix("oc_tpl_guard_panic_blank"),
            vec!["oc_tpl_guard_panic_blank".to_owned()],
            "panicking during blank CREATE DATABASE must trigger ScratchDatabaseGuard::drop"
        );

        let tpl_panic = catch_unwind(create_database_from_template_with(
            &admin,
            "oc_scratch_guard_panic_tpl",
            &template,
            |_opts| async { Ok(()) },
            |(), _stmt| async {
                fn fail() -> ((), Result<(), sqlx::Error>) {
                    panic!("simulated panic during template CREATE DATABASE")
                }
                fail()
            },
            |_opts, _name| async { Ok(()) },
        ))
        .await;
        assert!(
            tpl_panic.is_err(),
            "panic during template CREATE DATABASE must propagate"
        );
        assert_eq!(
            guard_fallback_drops_with_prefix("oc_scratch_guard_panic_tpl"),
            vec!["oc_scratch_guard_panic_tpl".to_owned()],
            "panicking during template CREATE DATABASE must trigger ScratchDatabaseGuard::drop"
        );
        assert!(
            template.clone_lock.try_lock().is_ok(),
            "template clone_lock must be released when CREATE DATABASE panics"
        );
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn in_flight_create_database_cancel_and_transport_error_drop_committed_db() {
        let url = std::env::var(DATABASE).unwrap();
        let admin: PgConnectOptions = url.parse().unwrap();

        // One branch after the other, never joined: the cancelled task's guard blocks this thread
        // until its DROP DATABASE ends, and PostgreSQL holds that DROP until every backend answers
        // it. A connection the other branch had half opened on this thread could not finish signing
        // in, so its backend would never answer and the DROP would run into the guard's deadline.
        let blank_cancel_admin = admin.clone();
        let blank_cancel_branch = async move {
            let blank_cancel_name = database_name("oc_tpl");
            let task_admin = blank_cancel_admin.clone();
            let task_name = blank_cancel_name.clone();
            let (committed_tx, committed_rx) = tokio::sync::oneshot::channel::<()>();
            let handle = tokio::spawn(async move {
                let _ = create_blank_database_with(
                    &task_admin,
                    &task_name,
                    |options| async move { PgConnection::connect_with(&options).await },
                    move |mut connection, statement| async move {
                        sqlx::query(sqlx::AssertSqlSafe(&statement[..]))
                            .execute(&mut connection)
                            .await
                            .unwrap();
                        let _ = committed_tx.send(());
                        std::future::pending::<()>().await;
                        (connection, Ok(()))
                    },
                    |admin, name| async move { drop_named_database_if_exists(&admin, &name).await },
                )
                .await;
            });
            committed_rx
                .await
                .expect("blank CREATE DATABASE must commit before task cancellation");
            let existed_before_cancel =
                database_exists(&blank_cancel_admin, &blank_cancel_name).await;
            handle.abort();
            let join_err = handle
                .await
                .expect_err("aborted blank CREATE DATABASE task must report cancellation");
            let cancelled = join_err.is_cancelled();
            let still_exists = database_exists(&blank_cancel_admin, &blank_cancel_name).await;
            if still_exists {
                let _ =
                    drop_named_database_if_exists(&blank_cancel_admin, &blank_cancel_name).await;
            }
            (
                blank_cancel_name,
                existed_before_cancel,
                cancelled,
                still_exists,
            )
        };

        let tpl_io_admin = admin.clone();
        let tpl_io_branch = async move {
            // Use a private blank template so MIGRATED_TEMPLATES stays clean.
            let source_tpl_name = database_name("oc_tpl");
            let mut source_tpl_guard = create_blank_database(&tpl_io_admin, &source_tpl_name)
                .await
                .unwrap();
            let template = MigratedTemplate {
                name: source_tpl_name.clone(),
                clone_lock: AsyncMutex::new(()),
            };

            let tpl_io_name = database_name("oc_scratch");
            let tpl_io_err = create_database_from_template_with(
                &tpl_io_admin,
                &tpl_io_name,
                &template,
                |options| async move { PgConnection::connect_with(&options).await },
                |mut connection, statement| async move {
                    sqlx::query(sqlx::AssertSqlSafe(&statement[..]))
                        .execute(&mut connection)
                        .await
                        .unwrap();
                    (
                        connection,
                        Err(sqlx::Error::Io(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "simulated post-commit transport error",
                        ))),
                    )
                },
                |admin, name| async move { drop_named_database_if_exists(&admin, &name).await },
            )
            .await
            .err()
            .expect("post-commit transport error on template CREATE DATABASE must return Err");
            let is_non_db_err = tpl_io_err.as_database_error().is_none();
            let still_exists = database_exists(&tpl_io_admin, &tpl_io_name).await;
            if still_exists {
                let _ = drop_named_database_if_exists(&tpl_io_admin, &tpl_io_name).await;
            }
            if drop_named_database_if_exists(&tpl_io_admin, &source_tpl_name)
                .await
                .is_ok()
            {
                source_tpl_guard.disarm();
            }
            let source_tpl_still_exists = database_exists(&tpl_io_admin, &source_tpl_name).await;
            (
                tpl_io_name,
                is_non_db_err,
                still_exists,
                source_tpl_name,
                source_tpl_still_exists,
            )
        };

        let (
            (blank_cancel_name, blank_existed_before_cancel, blank_cancelled, blank_still_exists),
            (
                tpl_io_name,
                tpl_is_non_db_err,
                tpl_still_exists,
                source_tpl_name,
                source_tpl_still_exists,
            ),
        ) = (blank_cancel_branch.await, tpl_io_branch.await);

        assert!(
            blank_existed_before_cancel,
            "committed blank database {blank_cancel_name} must exist before cancellation"
        );
        assert!(
            blank_cancelled,
            "aborted blank CREATE DATABASE task must report cancellation"
        );
        assert!(
            tpl_is_non_db_err,
            "post-commit transport error on template CREATE DATABASE must not be a DatabaseError"
        );
        assert!(
            !source_tpl_still_exists,
            "private source template {source_tpl_name} remained after test cleanup"
        );
        assert!(
            !blank_still_exists && !tpl_still_exists,
            "committed databases leaked after in-flight failure (blank_cancel={blank_cancel_name} leaked={blank_still_exists}, template_io={tpl_io_name} leaked={tpl_still_exists})"
        );
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn scratch_database_drops_cleanly_on_async_cancellation() {
        let url = std::env::var(DATABASE).unwrap();
        let admin: PgConnectOptions = url.parse().unwrap();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<String>();
        let task_url = url.clone();
        let handle = tokio::spawn(async move {
            ScratchDatabase::run(&task_url, "oc_scratch_abort", |pool| async move {
                let current: String = sqlx::query_scalar("SELECT current_database()")
                    .fetch_one(&pool)
                    .await
                    .unwrap();
                let _ = ready_tx.send(current);
                std::future::pending::<()>().await;
            })
            .await;
        });

        let aborted_name = ready_rx
            .await
            .expect("scratch database must report its name before abort");
        assert!(
            aborted_name.starts_with("oc_scratch_abort_"),
            "{aborted_name}"
        );
        assert!(
            database_exists(&admin, &aborted_name).await,
            "scratch database {aborted_name} should exist while task is running"
        );
        handle.abort();
        let join_err = handle
            .await
            .expect_err("aborted task must report cancellation");
        assert!(
            join_err.is_cancelled(),
            "expected cancellation, got: {join_err}"
        );
        assert!(
            !database_exists(&admin, &aborted_name).await,
            "scratch database {aborted_name} leaked after async task cancellation"
        );
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn scratch_database_drops_cleanly_on_post_create_setup_failure() {
        let url = std::env::var(DATABASE).unwrap();
        let admin: PgConnectOptions = url.parse().unwrap();
        let created_name = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let recorded = created_name.clone();
        let admin_for_check = admin.clone();

        let prefix = "oc_scratch_fail";
        let result = ScratchDatabase::create_with(&url, prefix, move |options| async move {
            let name = options
                .get_database()
                .expect("scratch pool options must name the created database")
                .to_owned();
            assert!(
                database_exists(&admin_for_check, &name).await,
                "scratch database {name} must exist before pool connection fails"
            );
            *recorded.lock().unwrap() = name.clone();
            let missing = format!("{name}_missing");
            PgPoolOptions::new()
                .max_connections(1)
                .connect_with(options.database(&missing))
                .await
        })
        .await;

        assert!(
            result.is_err(),
            "pool connection failure must return an error"
        );
        let created_name = created_name.lock().unwrap().clone();
        assert!(
            created_name.starts_with("oc_scratch_fail_"),
            "{created_name}"
        );
        assert!(
            !database_exists(&admin, &created_name).await,
            "scratch database {created_name} leaked after post-CREATE DATABASE setup failure"
        );
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn scratch_database_drops_cleanly_after_run_and_on_panic() {
        let url = std::env::var(DATABASE).unwrap();
        let admin: PgConnectOptions = url.parse().unwrap();

        let created_name = ScratchDatabase::run(&url, "oc_scratch_ok", |pool| async move {
            let current: String = sqlx::query_scalar("SELECT current_database()")
                .fetch_one(&pool)
                .await
                .unwrap();
            assert!(current.starts_with("oc_scratch_ok_"), "{current}");
            current
        })
        .await;
        assert!(
            !database_exists(&admin, &created_name).await,
            "scratch database {created_name} remained after ScratchDatabase::run returned"
        );

        let panicked_name = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let recorded = panicked_name.clone();
        let outcome = catch_unwind(ScratchDatabase::run(
            &url,
            "oc_scratch_panic",
            move |pool| async move {
                let current: String = sqlx::query_scalar("SELECT current_database()")
                    .fetch_one(&pool)
                    .await
                    .unwrap();
                *recorded.lock().unwrap() = current;
                panic!("simulated test failure");
            },
        ))
        .await;
        assert!(outcome.is_err(), "panic inside body must propagate");
        let panicked_name = panicked_name.lock().unwrap().clone();
        assert!(!panicked_name.is_empty());
        assert!(
            !database_exists(&admin, &panicked_name).await,
            "scratch database {panicked_name} remained after ScratchDatabase::run panicked"
        );
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn dropping_a_scratch_database_does_not_terminate_an_open_connection() {
        let url = std::env::var(DATABASE).unwrap();
        let admin: PgConnectOptions = url.parse().unwrap();
        let db = ScratchDatabase::create(&url, "oc_scratch_open_conn").await;
        let name = db.guard.name.clone();

        // Keep an independent connection open to the scratch database while closing the pool
        // owned by ScratchDatabase, then attempt to drop it through the shared helper.
        let mut other = PgConnection::connect_with(&db.guard.admin.clone().database(&name))
            .await
            .unwrap();
        db.pool.close().await;

        let attempt = drop_named_database(&db.guard.admin, &name).await;
        let alive = sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(&mut other)
            .await;
        let _ = other.close().await;
        let cleanup = if attempt.is_ok() {
            Ok(())
        } else {
            db.close_best_effort().await
        };

        let err = attempt.expect_err(
            "dropping a scratch database while another connection is open must not succeed",
        );
        assert_eq!(
            err.as_database_error()
                .and_then(|db_err| db_err.code())
                .as_deref(),
            Some("55006"),
            "expected SQLSTATE 55006 (object_in_use), got: {err}"
        );
        assert_eq!(
            alive.unwrap(),
            1,
            "an open connection must remain usable when drop refuses to terminate it"
        );
        cleanup.unwrap();
        assert!(
            !database_exists(&admin, &name).await,
            "scratch database {name} remained after all connections closed"
        );
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn run_drops_database_when_body_panics_before_returning_future() {
        let url = std::env::var(DATABASE).unwrap();
        let admin: PgConnectOptions = url.parse().unwrap();
        let panicked_name = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let recorded = panicked_name.clone();

        let outcome = catch_unwind(ScratchDatabase::run(
            &url,
            "oc_scratch_sync_panic",
            move |pool| -> std::future::Ready<()> {
                let name = pool
                    .connect_options()
                    .get_database()
                    .expect("scratch pool must name its database")
                    .to_owned();
                *recorded.lock().unwrap() = name;
                panic!("simulated synchronous setup panic");
            },
        ))
        .await;

        assert!(
            outcome.is_err(),
            "synchronous panic before returning future must propagate"
        );
        let panicked_name = panicked_name.lock().unwrap().clone();
        assert!(
            panicked_name.starts_with("oc_scratch_sync_panic_"),
            "{panicked_name}"
        );
        assert!(
            !database_exists(&admin, &panicked_name).await,
            "scratch database {panicked_name} remained after synchronous panic in body"
        );
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn migrated_scratch_databases_clone_cleanly_in_parallel_and_drop_on_exit() {
        let url = std::env::var(DATABASE).unwrap();
        let admin: PgConnectOptions = url.parse().unwrap();
        let key = TemplateKey::from_parts(&admin, &open_compliance_migrations::MIGRATOR);
        assert!(
            cached_template(&key).is_none(),
            "template cache must start empty for key before parallel clones"
        );
        assert!(
            registered_templates_for_key(&key).is_empty(),
            "no oc_tpl_* template may be registered for key before parallel clones"
        );
        let expected_migrations = i64::try_from(
            open_compliance_migrations::MIGRATOR
                .iter()
                .filter(|migration| !migration.migration_type.is_down_migration())
                .count(),
        )
        .unwrap();

        let clone = |tag: &'static str| {
            let url = url.clone();
            async move {
                ScratchDatabase::run(
                    ScratchDatabase::migrated(&url, &open_compliance_migrations::MIGRATOR),
                    "oc_scratch_tpl",
                    move |pool| async move {
                        let current: String = sqlx::query_scalar("SELECT current_database()")
                            .fetch_one(&pool)
                            .await
                            .unwrap();
                        let applied: i64 = sqlx::query_scalar(
                            "SELECT count(*) FROM _sqlx_migrations WHERE success = true",
                        )
                        .fetch_one(&pool)
                        .await
                        .unwrap();
                        assert_eq!(applied, expected_migrations, "{tag}");
                        let lock_timeout: String = sqlx::query_scalar("SHOW lock_timeout")
                            .fetch_one(&pool)
                            .await
                            .unwrap();
                        assert_eq!(lock_timeout, "30s", "{tag}");
                        sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
                            .bind(tag)
                            .execute(&pool)
                            .await
                            .unwrap();
                        let matching: Vec<String> = sqlx::query_scalar(
                            "SELECT id FROM workspaces WHERE id LIKE 'tpl-ws-%' ORDER BY id",
                        )
                        .fetch_all(&pool)
                        .await
                        .unwrap();
                        assert_eq!(
                            matching,
                            vec![tag.to_owned()],
                            "cloned DB must be isolated ({tag})"
                        );
                        current
                    },
                )
                .await
            }
        };

        let (a, b) = tokio::join!(clone("tpl-ws-a"), clone("tpl-ws-b"));
        assert_ne!(a, b);
        for name in [&a, &b] {
            assert!(name.starts_with("oc_scratch_tpl_"), "{name}");
            assert!(
                !database_exists(&admin, name).await,
                "cloned scratch database {name} remained after run returned"
            );
        }

        let template = cached_template(&key)
            .expect("parallel callers must populate MIGRATED_TEMPLATES for key");
        assert!(template.name.starts_with("oc_tpl_"), "{}", template.name);
        assert!(
            database_exists(&admin, &template.name).await,
            "cached template {} must exist in pg_database",
            template.name
        );
        assert_eq!(
            registered_templates_for_key(&key),
            vec![template.name.clone()],
            "parallel callers must build and register exactly one oc_tpl_* template per key"
        );
        let reused = ensure_migrated_template(&admin, &open_compliance_migrations::MIGRATOR)
            .await
            .unwrap();
        assert!(
            Arc::ptr_eq(&reused, &template),
            "subsequent caller must reuse the cached MigratedTemplate instance"
        );
        assert_eq!(
            registered_templates_for_key(&key),
            vec![template.name.clone()],
            "reusing the cached template must not register another oc_tpl_* database"
        );
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn failing_template_migration_drops_partial_template_and_does_not_cache() {
        static FAILING_MIGRATOR: LazyLock<Migrator> = LazyLock::new(|| Migrator {
            migrations: Cow::Owned(vec![
                Migration::new(
                    1,
                    Cow::Borrowed("create_partial_marker"),
                    MigrationType::Simple,
                    sqlx::SqlStr::from_static(
                        "CREATE TABLE oc_tpl_partial_marker (id INT PRIMARY KEY);",
                    ),
                    false,
                ),
                Migration::new(
                    2,
                    Cow::Borrowed("fail_with_current_database"),
                    MigrationType::Simple,
                    sqlx::SqlStr::from_static(
                        "DO $$ BEGIN RAISE EXCEPTION 'simulated template migration failure in db=%', current_database(); END $$;",
                    ),
                    false,
                ),
            ]),
            ..Migrator::DEFAULT
        });

        let url = std::env::var(DATABASE).unwrap();
        let admin: PgConnectOptions = url.parse().unwrap();
        let key = TemplateKey::from_parts(&admin, &FAILING_MIGRATOR);

        let err1 = ScratchDatabase::create_with(
            ScratchDatabase::migrated(&url, &FAILING_MIGRATOR),
            "oc_scratch_fail_tpl",
            |_options| async { unreachable!("template migration must fail before pool connect") },
        )
        .await
        .err()
        .expect("failing template migration must return an error");
        let partial1 = extract_failing_db_name(&err1);
        assert!(partial1.starts_with("oc_tpl_"), "{partial1}");
        assert!(
            !database_exists(&admin, &partial1).await,
            "partial template database {partial1} leaked after migration failure"
        );
        assert!(
            registered_templates_for_key(&key).is_empty(),
            "failed template {partial1} must not be registered in TEMPLATES_TO_DROP"
        );
        assert!(
            cached_template(&key).is_none(),
            "failed template {partial1} must not be cached in MIGRATED_TEMPLATES"
        );

        let err2 = ScratchDatabase::create_with(
            ScratchDatabase::migrated(&url, &FAILING_MIGRATOR),
            "oc_scratch_fail_tpl",
            |_options| async { unreachable!("retried failing migration must fail again") },
        )
        .await
        .err()
        .expect("retrying a failing template migration must run again and fail");
        let partial2 = extract_failing_db_name(&err2);
        assert!(partial2.starts_with("oc_tpl_"), "{partial2}");
        assert_ne!(
            partial2, partial1,
            "failed template must not poison MIGRATED_TEMPLATES; retry must build a fresh DB"
        );
        assert!(
            !database_exists(&admin, &partial2).await,
            "second partial template database {partial2} leaked after migration failure"
        );
        assert!(
            registered_templates_for_key(&key).is_empty(),
            "second failed template {partial2} must not be registered in TEMPLATES_TO_DROP"
        );
        assert!(
            cached_template(&key).is_none(),
            "second failed template {partial2} must not be cached in MIGRATED_TEMPLATES"
        );
    }
}
