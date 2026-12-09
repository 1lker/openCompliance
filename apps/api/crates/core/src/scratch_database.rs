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

use sqlx::{
    Connection, PgConnection, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};

use crate::access;

/// Maximum scratch database identifier length, matching the existing 48-character convention used
/// across migration tests (and within PostgreSQL's 63-byte `NAMEDATALEN - 1` limit).
const MAX_NAME_LEN: usize = 48;

/// Default PostgreSQL `lock_timeout` for test pools, matching `sqlx`'s built-in default
/// [`PgPoolOptions`] acquire timeout so a blocked lock fails loudly instead of hanging the suite.
pub fn default_lock_timeout() -> Duration {
    PgPoolOptions::new().get_acquire_timeout()
}

/// Appends PostgreSQL's `lock_timeout` session option derived from [`default_lock_timeout`].
pub fn with_default_lock_timeout(options: PgConnectOptions) -> PgConnectOptions {
    let timeout = format!("{}ms", default_lock_timeout().as_millis());
    options.options([("lock_timeout", timeout)])
}

/// A disposable per-test PostgreSQL database owned by one test run.
pub struct ScratchDatabase {
    admin: PgConnectOptions,
    name: String,
    pool: PgPool,
}

impl ScratchDatabase {
    /// Creates a fresh scratch database on the server named by `admin_url`, runs `body` with a
    /// pool connected to that database, closes the pool, and drops the database without
    /// `WITH (FORCE)` whether `body` returns normally or panics.
    pub async fn run<F, Fut, T>(admin_url: &str, prefix: &str, body: F) -> T
    where
        F: FnOnce(PgPool) -> Fut,
        Fut: Future<Output = T>,
    {
        Self::run_with_max_connections(admin_url, prefix, 10, body).await
    }

    /// Like [`ScratchDatabase::run`], configuring the pool's `max_connections`.
    pub async fn run_with_max_connections<F, Fut, T>(
        admin_url: &str,
        prefix: &str,
        max_connections: u32,
        body: F,
    ) -> T
    where
        F: FnOnce(PgPool) -> Fut,
        Fut: Future<Output = T>,
    {
        Self::run_with_options(admin_url, prefix, max_connections, |pool, _| body(pool)).await
    }

    /// Like [`ScratchDatabase::run_with_max_connections`], also handing `body` the scratch
    /// database's [`PgConnectOptions`] for tests that open a tagged secondary pool. Callers must
    /// close any secondary pool before `body` completes so plain `DROP DATABASE` succeeds.
    pub async fn run_with_options<F, Fut, T>(
        admin_url: &str,
        prefix: &str,
        max_connections: u32,
        body: F,
    ) -> T
    where
        F: FnOnce(PgPool, PgConnectOptions) -> Fut,
        Fut: Future<Output = T>,
    {
        let db = Self::create_with_max_connections(admin_url, prefix, max_connections).await;
        let pool = db.pool.clone();
        let options = with_default_lock_timeout(db.admin.clone().database(&db.name));
        match catch_unwind(body(pool, options)).await {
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
    async fn create(admin_url: &str, prefix: &str) -> Self {
        Self::create_with_max_connections(admin_url, prefix, 10).await
    }

    async fn create_with_max_connections(
        admin_url: &str,
        prefix: &str,
        max_connections: u32,
    ) -> Self {
        let name = database_name(prefix);
        let admin: PgConnectOptions = admin_url.parse().unwrap();
        let mut connection = PgConnection::connect_with(&admin).await.unwrap();
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&mut connection)
            .await
            .unwrap();
        connection.close().await.unwrap();
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .connect_with(with_default_lock_timeout(admin.clone().database(&name)))
            .await
            .unwrap();
        Self { admin, name, pool }
    }

    async fn close(self) {
        self.close_best_effort().await.unwrap();
    }

    async fn close_best_effort(self) -> Result<(), sqlx::Error> {
        self.pool.close().await;
        drop_named_database(&self.admin, &self.name).await
    }
}

async fn drop_named_database(admin: &PgConnectOptions, name: &str) -> Result<(), sqlx::Error> {
    let mut connection = PgConnection::connect_with(admin).await?;
    let result = sqlx::query(&format!("DROP DATABASE {name}"))
        .execute(&mut connection)
        .await
        .map(|_| ());
    let _ = connection.close().await;
    result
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
    use super::*;

    const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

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
    #[should_panic(expected = "invalid scratch database prefix")]
    fn invalid_prefix_is_rejected() {
        let _ = database_name("bad-prefix; DROP DATABASE postgres");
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
        let name = db.name.clone();

        // Keep an independent connection open to the scratch database while closing the pool
        // owned by ScratchDatabase, then attempt to drop it through the shared helper.
        let mut other = PgConnection::connect_with(&db.admin.clone().database(&name))
            .await
            .unwrap();
        db.pool.close().await;

        let attempt = drop_named_database(&db.admin, &name).await;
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
}
