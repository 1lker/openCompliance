//! Shared `#[cfg(test)]` helpers for `open-compliance-api` library tests.

#[allow(dead_code)] // each half of the tests uses its own part
pub(crate) mod requests;

use sqlx::{PgConnection, PgPool, migrate::Migrator, postgres::PgConnectOptions};

/// Parses a PostgreSQL connection URL and applies the bounded test `lock_timeout`.
pub(crate) fn test_connect_options(url: &str) -> PgConnectOptions {
    open_compliance_core::test_support::test_connect_options(url)
}

/// Connects a test [`PgPool`] to `url` with the bounded test `lock_timeout` applied.
pub(crate) async fn connect_test_pool(url: &str) -> PgPool {
    open_compliance_core::test_support::connect_test_pool(url).await
}

#[allow(dead_code)] // only the second half uses it
/// Fallible counterpart to [`connect_test_pool`] for best-effort cleanup paths.
pub(crate) async fn connect_test_pool_result(url: &str) -> Result<PgPool, sqlx::Error> {
    open_compliance_core::test_support::connect_test_pool_result(url).await
}

/// Acquires a session-level advisory lock on `url` with `lock_timeout = '0'` on the dedicated
/// lock-holder connection only.
pub(crate) async fn acquire_serialized_test_turn(url: &str, lock_key: &str) -> PgConnection {
    open_compliance_core::test_support::acquire_serialized_test_turn(url, lock_key).await
}

/// Runs `migrator` on a detached connection from `pool` with `lock_timeout = '0'`, keeping `pool`
/// itself bounded.
pub(crate) async fn run_migrations_without_lock_timeout(pool: &PgPool, migrator: &Migrator) {
    open_compliance_core::test_support::run_migrations_without_lock_timeout(pool, migrator)
        .await
        .unwrap();
}

/// Connects a fresh [`PgPool`] to the database URL stored in environment variable `var` with
/// [`open_compliance_core::scratch_database::with_default_lock_timeout`] applied, and ensures
/// migrations have run once for that URL in this process.
pub(crate) async fn connect_and_migrate_env(var: &str) -> PgPool {
    open_compliance_core::test_support::connect_and_migrate_env(
        var,
        &open_compliance_migrations::MIGRATOR,
    )
    .await
}

/// Process-wide dynamically generated 2048-bit RSA PKCS#8 private key PEM.
pub(crate) fn rsa_private_key_pem() -> &'static [u8] {
    open_compliance_core::test_support::rsa_private_key_pem()
}

/// A second distinct 2048-bit RSA PKCS#8 private key PEM for key-rotation tests.
pub(crate) fn secondary_rsa_private_key_pem() -> &'static [u8] {
    open_compliance_core::test_support::secondary_rsa_private_key_pem()
}

/// Process-wide dynamically generated 2048-bit RSA private key + self-signed X.509 certificate PEM.
pub(crate) fn rsa_certificate_pem() -> &'static str {
    open_compliance_core::test_support::rsa_certificate_pem()
}

/// Runs `future` as the handler of a declared route, for a test that calls a handler's
/// function directly instead of through the router.
pub(crate) async fn serving<F: std::future::Future>(
    access: &crate::access::AccessPolicy,
    method: axum::http::Method,
    path: &str,
    future: F,
) -> F::Output {
    let requirement = crate::api_routes(access)
        .declared()
        .iter()
        .find(|route| route.method == method && route.path == path)
        .map(|route| route.requirement)
        .expect("the route is declared");
    let admission = requirement
        .admission(&method)
        .expect("the route needs a session");
    crate::route_guard::ADMISSION.scope(admission, future).await
}
