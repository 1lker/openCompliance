//! Shared test helpers for database migration caching and dynamic RSA test keys/certificates.
//!
//! Enabled only in unit tests and through the `test-support` feature from `[dev-dependencies]`.

use std::{
    collections::HashMap,
    io::Write,
    process::Command,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use chrono::NaiveDate;
use sqlx::{
    Connection, PgConnection, PgPool,
    migrate::{MigrateError, Migrator},
    postgres::{PgConnectOptions, PgPoolOptions},
};
use tokio::sync::OnceCell;

/// Parses a PostgreSQL connection URL and applies the bounded test `lock_timeout`.
pub fn test_connect_options(url: &str) -> PgConnectOptions {
    crate::scratch_database::with_default_lock_timeout(url.parse::<PgConnectOptions>().unwrap())
}

/// Connects a test [`PgPool`] to `url` with the bounded test `lock_timeout` applied.
pub async fn connect_test_pool(url: &str) -> PgPool {
    connect_test_pool_result(url).await.unwrap()
}

/// Fallible counterpart to [`connect_test_pool`] for best-effort cleanup paths.
pub async fn connect_test_pool_result(url: &str) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .connect_with(test_connect_options(url))
        .await
}

/// Connects a test [`PgPool`] to the database URL stored in environment variable `var` with the
/// bounded test `lock_timeout` applied, and runs `migrator` at most once per URL in this process.
pub async fn connect_and_migrate_env(var: &str, migrator: &Migrator) -> PgPool {
    let url = std::env::var(var).unwrap();
    let pool = connect_test_pool(&url).await;
    migrate_once(&url, &pool, migrator).await.unwrap();
    pool
}

/// Acquires a session-level PostgreSQL advisory lock on `url` using a dedicated connection with
/// `lock_timeout = '0'` so tests that intentionally serialize on a shared fixture workspace (such
/// as `approval-example`) wait cleanly instead of aborting with SQLSTATE `55P03` under load.
///
/// Only the returned lock-holder connection clears `lock_timeout`; query pools keep the bounded
/// default `lock_timeout`.
pub async fn acquire_serialized_test_turn(url: &str, lock_key: &str) -> PgConnection {
    let options = url
        .parse::<PgConnectOptions>()
        .unwrap()
        .options([("lock_timeout", "0")]);
    let mut connection = PgConnection::connect_with(&options).await.unwrap();
    sqlx::query("SELECT pg_advisory_lock(hashtext($1))")
        .bind(lock_key)
        .execute(&mut connection)
        .await
        .unwrap();
    connection
}

/// Runs `migrator` on a detached connection checked out from `pool` with `lock_timeout = '0'`,
/// then closes that connection so `lock_timeout = '0'` never leaks back into `pool`.
///
/// `sqlx::migrate::Migrator::run` acquires a database-wide PostgreSQL advisory lock. Clearing
/// `lock_timeout` strictly for the detached migration connection prevents cold-start or
/// custom-schema migration races from aborting with SQLSTATE `55P03` under full-suite load while
/// keeping every pooled test query bounded.
pub async fn run_migrations_without_lock_timeout(
    pool: &PgPool,
    migrator: &Migrator,
) -> Result<(), MigrateError> {
    let mut connection = pool.acquire().await?.detach();
    let result = match sqlx::query("SET lock_timeout = '0'")
        .execute(&mut connection)
        .await
    {
        Ok(_) => migrator.run(&mut connection).await,
        Err(err) => Err(err.into()),
    };
    let _ = connection.close().await;
    result
}

/// Runs `migrator` at most once per default-`public`-schema steady-state database URL in this
/// test binary process.
///
/// Callers must still create their own [`PgPool`] inside their own `#[tokio::test]` runtime —
/// pools are never cached across Tokio runtimes. Do not call this for custom-`search_path`
/// schemas, [`crate::scratch_database::ScratchDatabase`] instances, or migration-upgrade /
/// ledger-mutation tests.
pub async fn migrate_once(
    url: &str,
    pool: &PgPool,
    migrator: &Migrator,
) -> Result<(), MigrateError> {
    assert!(
        !url.contains("search_path"),
        "migrate_once must only be used on default public-schema databases"
    );
    type MigrationMap = Mutex<HashMap<String, Arc<OnceCell<()>>>>;
    static MIGRATED: OnceLock<MigrationMap> = OnceLock::new();
    let cell = {
        let map = MIGRATED.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            guard
                .entry(url.to_owned())
                .or_insert_with(|| Arc::new(OnceCell::new())),
        )
    };
    cell.get_or_try_init(|| async {
        if already_migrated(pool, migrator).await {
            return Ok(());
        }
        run_migrations_without_lock_timeout(pool, migrator).await
    })
    .await?;
    Ok(())
}

/// Whether the database behind `pool` already holds every migration of `migrator`, each applied
/// successfully with the checksum it has now.
///
/// cargo-nextest runs each test in its own process, so every database test calls [`migrate_once`]
/// for the same shared database. Reading the ledger takes no lock, while `Migrator::run` takes a
/// database-wide advisory lock that would queue every test process behind the others. Anything
/// else (a missing ledger, a pending, failed or edited migration) falls through to
/// `Migrator::run`, which applies or reports it as before.
async fn already_migrated(pool: &PgPool, migrator: &Migrator) -> bool {
    let Ok(applied) = sqlx::query_as::<_, (i64, Vec<u8>, bool)>(
        "SELECT version, checksum, success FROM _sqlx_migrations ORDER BY version",
    )
    .fetch_all(pool)
    .await
    else {
        return false;
    };
    let expected: Vec<(i64, &[u8])> = migrator
        .iter()
        .filter(|migration| !migration.migration_type.is_down_migration())
        .map(|migration| (migration.version, migration.checksum.as_ref()))
        .collect();
    applied.len() == expected.len()
        && applied.iter().zip(&expected).all(
            |((version, checksum, success), (expected_version, expected_checksum))| {
                *success && version == expected_version && checksum.as_slice() == *expected_checksum
            },
        )
}

/// How close to midnight UTC [`utc_today`] waits for the next day: longer than any test that
/// compares its answer with what the app records takes, also on a busy machine.
const DAY_CHANGE_MARGIN_SECONDS: f64 = 60.0;

/// Today's UTC date on the database clock, for a test that the app must judge on the same day.
/// When the day is about to end it waits for the next one, so a test that starts just before
/// midnight does not end on another day than it began. Call it once, at the start of the test, and
/// pass the day on: a second call can wait too, and then answers another day than the first.
pub async fn utc_today(pool: &PgPool) -> NaiveDate {
    loop {
        let (today, seconds_left): (NaiveDate, f64) = sqlx::query_as(
            "SELECT now_utc::date,
                    extract(epoch FROM now_utc::date + 1 - now_utc)::double precision
             FROM (SELECT statement_timestamp() AT TIME ZONE 'UTC') AS clock (now_utc)",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if seconds_left > DAY_CHANGE_MARGIN_SECONDS {
            return today;
        }
        // Written past the test harness, which keeps the output of a test that passes to itself.
        let _ = writeln!(
            std::io::stderr(),
            "waiting {seconds_left:.0} s for midnight UTC, so that this test sees one day"
        );
        tokio::time::sleep(Duration::from_secs_f64(seconds_left)).await;
    }
}

/// A new 2048-bit RSA PKCS#8 private key PEM, for a test that needs more than the two below.
pub fn generate_rsa_private_key_pem() -> Vec<u8> {
    let output = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .expect("openssl genpkey must be available");
    assert!(output.status.success(), "openssl genpkey failed");
    output.stdout
}

/// Process-wide dynamically generated 2048-bit RSA PKCS#8 private key PEM (never committed).
pub fn rsa_private_key_pem() -> &'static [u8] {
    static KEY: OnceLock<Vec<u8>> = OnceLock::new();
    KEY.get_or_init(generate_rsa_private_key_pem).as_slice()
}

/// A second, distinct dynamically generated 2048-bit RSA PKCS#8 private key PEM for key-rotation
/// tests that require `old != new`.
pub fn secondary_rsa_private_key_pem() -> &'static [u8] {
    static KEY: OnceLock<Vec<u8>> = OnceLock::new();
    KEY.get_or_init(generate_rsa_private_key_pem).as_slice()
}

/// Process-wide dynamically generated 2048-bit RSA private key + self-signed X.509 certificate
/// combined PEM (`/CN=open-compliance-test`, `-days 1`).
pub fn rsa_certificate_pem() -> &'static str {
    static PEM: OnceLock<String> = OnceLock::new();
    PEM.get_or_init(|| {
        let directory = tempfile::tempdir().expect("tempdir for test certificate");
        let key = directory.path().join("key.pem");
        let certificate = directory.path().join("certificate.pem");
        let generated = Command::new("openssl")
            .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout"])
            .arg(&key)
            .arg("-out")
            .arg(&certificate)
            .args(["-subj", "/CN=open-compliance-test", "-days", "1"])
            .output()
            .expect("openssl req must be available");
        assert!(generated.status.success(), "openssl req failed");
        std::fs::read_to_string(&key).unwrap() + &std::fs::read_to_string(&certificate).unwrap()
    })
    .as_str()
}
