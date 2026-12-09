//! Shared `#[cfg(test)]` helpers for `open-compliance-api` library tests.

pub(crate) mod ddl_isolation_tests;
pub(crate) mod mdm_races;

use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};

pub(crate) use mdm_races::{MdmRaceTarget, assert_mdm_disconnect_serializes_and_fences_runs};

/// Runs migrations at most once per steady-state default-`public`-schema database URL in this test
/// binary process. Callers still own their per-test [`PgPool`].
pub(crate) async fn migrate_once(url: &str, pool: &PgPool) {
    open_compliance_core::test_support::migrate_once(
        url,
        pool,
        &open_compliance_migrations::MIGRATOR,
    )
    .await
    .unwrap();
}

/// Connects a fresh [`PgPool`] to the database URL stored in environment variable `var` with
/// [`open_compliance_core::scratch_database::with_default_lock_timeout`] applied, and ensures
/// migrations have run once for that URL in this process.
pub(crate) async fn connect_and_migrate_env(var: &str) -> PgPool {
    let url = std::env::var(var).unwrap();
    let options = open_compliance_core::scratch_database::with_default_lock_timeout(
        url.parse::<PgConnectOptions>().unwrap(),
    );
    let pool = PgPoolOptions::new().connect_with(options).await.unwrap();
    migrate_once(&url, &pool).await;
    pool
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
