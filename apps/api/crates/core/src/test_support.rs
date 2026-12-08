//! Shared test helpers for database migration caching and dynamic RSA test keys/certificates.
//!
//! Enabled only in unit tests and through the `test-support` feature from `[dev-dependencies]`.

use std::{
    collections::HashMap,
    process::Command,
    sync::{Arc, Mutex, OnceLock},
};

use sqlx::{
    PgPool,
    migrate::{MigrateError, Migrator},
};
use tokio::sync::OnceCell;

/// Runs `migrator` at most once per default-`public`-schema steady-state database URL in the
/// current test binary process.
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
    cell.get_or_try_init(|| migrator.run(pool)).await?;
    Ok(())
}

fn generate_rsa_private_key_pem() -> Vec<u8> {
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
