//! CLI and external-PostgreSQL recovery script tests for IAN-87.
//!
//! Runs the built `open-compliance-api` binary (`instance-identity`, `confirm-instance`,
//! `verify-recovery`) and `scripts/workspace-recovery.sh` in direct external-PostgreSQL mode
//! (`--database-url-file`, plus `--evidence-dir`) against disposable PostgreSQL databases on the
//! test server without requiring Docker.

use open_compliance_core::canonical_json::hex_lower;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    panic::AssertUnwindSafe,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

use aws_lc_rs::signature::{KeyPair as _, ML_DSA_65_SIGNING, PqdsaKeyPair};
use futures_util::FutureExt;
use open_compliance_connectors::{
    connector_contract::Provider,
    saved_settings::{self, Change, Scope},
};
use open_compliance_core::{
    access,
    evidence_store::EvidenceStore,
    scratch_database::ScratchDatabase,
    server_secret::{self, EncryptionSecret, Purpose},
};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use url::Url;

const TEST_DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

struct ScratchPair {
    admin_url: String,
    src_name: String,
    src_url: String,
    dst_name: String,
    dst_url: String,
    prod_dst_name: String,
    prod_dst_url: String,
}

impl ScratchPair {
    async fn create() -> Self {
        let base_url = std::env::var(TEST_DATABASE).unwrap();
        let mut admin = Url::parse(&base_url).unwrap();
        admin.set_path("/postgres");
        let admin_url = admin.to_string();

        let suffix = &access::random_token().unwrap()[..16];
        let src_name = format!("oc_ian87_src_{suffix}");
        let dst_name = format!("oc_ian87_dst_{suffix}");
        let prod_dst_name = format!("oc_ian87_prod_{suffix}");

        let admin_pool = open_compliance_core::test_support::connect_test_pool(&admin_url).await;
        for name in [&src_name, &dst_name, &prod_dst_name] {
            sqlx::query(sqlx::AssertSqlSafe(format!(r#"CREATE DATABASE "{name}""#)))
                .execute(&admin_pool)
                .await
                .unwrap();
        }
        admin_pool.close().await;

        let mut src = Url::parse(&base_url).unwrap();
        src.set_path(&format!("/{src_name}"));
        let mut dst = Url::parse(&base_url).unwrap();
        dst.set_path(&format!("/{dst_name}"));
        let mut prod_dst = Url::parse(&base_url).unwrap();
        prod_dst.set_path(&format!("/{prod_dst_name}"));

        Self {
            admin_url,
            src_name,
            src_url: src.to_string(),
            dst_name,
            dst_url: dst.to_string(),
            prod_dst_name,
            prod_dst_url: prod_dst.to_string(),
        }
    }

    async fn drop_all(self) {
        if let Ok(admin_pool) =
            open_compliance_core::test_support::connect_test_pool_result(&self.admin_url).await
        {
            for name in [&self.src_name, &self.dst_name, &self.prod_dst_name] {
                let _ = sqlx::query(
                    "SELECT pg_terminate_backend(pid)
                     FROM pg_stat_activity
                     WHERE datname = $1 AND pid <> pg_backend_pid()",
                )
                .bind(name)
                .execute(&admin_pool)
                .await;
                let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                    r#"DROP DATABASE IF EXISTS "{name}""#
                )))
                .execute(&admin_pool)
                .await;
            }
            admin_pool.close().await;
        }
    }
}

fn recovery_script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/workspace-recovery.sh")
}

fn sha256_file(path: &Path) -> String {
    let bytes = fs::read(path).unwrap();
    hex_lower(Sha256::digest(bytes))
}

fn write_private_file(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

/// What `rotate-encryption-secret` prints when another session or a table lock is in its way.
const ROTATION_BUSY: &str = "Stop all servers and disconnect other database clients";
/// How long a test repeats a rotation refused as busy.
const ROTATION_BUSY_LIMIT: Duration = Duration::from_secs(20);
/// Pause between two such attempts.
const ROTATION_BUSY_PAUSE: Duration = Duration::from_millis(100);

fn run_api_cli(
    database_url: &str,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> (i32, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_open-compliance-api"));
    cmd.args(args).env_clear().env("DATABASE_URL", database_url);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let output = cmd.output().unwrap();
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

fn run_recovery(args: &[&str], extra_env: &[(&str, &str)]) -> (i32, String, String) {
    let path_env = std::env::var("PATH").unwrap_or_default();
    let mut cmd = Command::new("sh");
    cmd.arg(recovery_script())
        .args(args)
        .env_clear()
        .env("PATH", path_env);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let output = cmd.output().unwrap();
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

#[test]
fn confirm_instance_cli_rejects_missing_and_invalid_modes() {
    for args in [
        &["confirm-instance"][..],
        &["confirm-instance", "unconfirmed"][..],
        &["confirm-instance", "staging"][..],
        &["confirm-instance", "production", "extra"][..],
        &["instance-identity", "extra"][..],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_open-compliance-api"))
            .args(args)
            .env_clear()
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(2),
            "expected usage exit 2 for {args:?}"
        );
        assert!(
            !output.stderr.is_empty(),
            "expected stderr usage for {args:?}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL and psql/pg_dump/pg_restore"]
async fn external_postgres_recovery_manifest_secrets_pause_and_cli_confirmation() {
    let pair = ScratchPair::create().await;
    let src_url = pair.src_url.clone();
    let dst_url = pair.dst_url.clone();
    let prod_dst_url = pair.prod_dst_url.clone();

    let result = AssertUnwindSafe(async move {
        // Seed source database with migrations, a workspace, a check, an external evidence object,
        // a connector_inventory secret_reference, and a transient session that backup must exclude.
        let src_pool = open_compliance_core::test_support::connect_test_pool(&src_url).await;
        open_compliance_migrations::MIGRATOR
            .run(&src_pool)
            .await
            .unwrap();

        open_compliance_audit::workspace_export::assert_inventory(&src_pool).await;

        let temp = tempfile::tempdir().unwrap();
        let src_evidence_dir = temp.path().join("src-evidence");
        let dst_evidence_dir = temp.path().join("dst-evidence");
        let prod_evidence_dir = temp.path().join("prod-evidence");
        fs::create_dir_all(&src_evidence_dir).unwrap();
        fs::set_permissions(&src_evidence_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir_all(&dst_evidence_dir).unwrap();
        fs::set_permissions(&dst_evidence_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir_all(&prod_evidence_dir).unwrap();
        fs::set_permissions(&prod_evidence_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let store = EvidenceStore::open(src_evidence_dir.clone()).unwrap();
        let artifact_digest = store
            .write(br#"{"synthetic":"ian87-external-pg"}"#.to_vec())
            .await
            .unwrap();

        let workspace = "ian87-recovery-ws";
        sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
            .bind(workspace)
            .execute(&src_pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO workspace_members (workspace_id, member_id, role) VALUES ($1, 'admin', 'operator')",
        )
        .bind(workspace)
        .execute(&src_pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             VALUES ($1, 'chk-ian87-1', 'External PG check', 'Synthetic fixture', 'example/app', '2026-12-01T00:00:00Z', 'passed', 'github.change-approval@1')",
        )
        .bind(workspace)
        .execute(&src_pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO github_change_captures (workspace_id, check_id, record, artifact_digest)
             VALUES ($1, 'chk-ian87-1', NULL, $2)",
        )
        .bind(workspace)
        .bind(&artifact_digest)
        .execute(&src_pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO connector_inventory
                 (workspace_id, provider, resources, secret_reference, rotated_by_member_id, rotated_at, updated_by_member_id)
             VALUES ($1, 'github', ARRAY['example/app'], 'env:OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE', 'admin', statement_timestamp(), 'admin')",
        )
        .bind(workspace)
        .execute(&src_pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO sessions (digest, workspace_id, member_id)
             VALUES (decode(repeat('cd', 32), 'hex'), $1, 'admin')",
        )
        .bind(workspace)
        .execute(&src_pool)
        .await
        .unwrap();
        src_pool.close().await;

        let src_url_file = temp.path().join("src-db-url");
        let dst_url_file = temp.path().join("dst-db-url");
        let prod_dst_url_file = temp.path().join("prod-dst-db-url");
        write_private_file(&src_url_file, &src_url);
        write_private_file(&dst_url_file, &dst_url);
        write_private_file(&prod_dst_url_file, &prod_dst_url);

        let gh_key_file = temp.path().join("gh-key.pem");
        let secret_key_marker = "PRIVATE-KEY-SENTINEL-NEVER-IN-MANIFEST";
        let secret_oidc_marker = "OIDC-SECRET-SENTINEL-NEVER-IN-MANIFEST";
        write_private_file(&gh_key_file, secret_key_marker);

        // 1. Take an external-PG + separated-evidence backup using workspace-recovery.sh.
        let backup_dir = temp.path().join("backup-v3");
        let (code, stdout, stderr) = run_recovery(
            &[
                "backup",
                backup_dir.to_str().unwrap(),
                "--database-url-file",
                src_url_file.to_str().unwrap(),
                "--evidence-dir",
                src_evidence_dir.to_str().unwrap(),
            ],
            &[
                ("OPEN_COMPLIANCE_OIDC_CLIENT_SECRET", secret_oidc_marker),
                (
                    "OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE",
                    gh_key_file.to_str().unwrap(),
                ),
            ],
        );
        assert_eq!(code, 0, "backup failed.\nstdout: {stdout}\nstderr: {stderr}");

        let manifest_text = fs::read_to_string(backup_dir.join("manifest")).unwrap();
        assert!(
            !manifest_text.contains(secret_oidc_marker)
                && !manifest_text.contains(secret_key_marker),
            "manifest leaked a secret value: {manifest_text}"
        );
        let manifest: Value = serde_json::from_str(&manifest_text).unwrap();
        assert_eq!(manifest["format"], "open-compliance-postgres-v3");
        assert_eq!(manifest["storageMode"], "external");
        assert_eq!(
            manifest["databaseDigest"],
            sha256_file(&backup_dir.join("database.dump"))
        );
        assert_eq!(
            manifest["evidenceDigest"],
            sha256_file(&backup_dir.join("evidence.tar"))
        );
        let backup_taken_at = manifest["backupTakenAt"].as_str().unwrap().to_owned();
        let secret_refs = manifest["secretReferences"].as_array().unwrap();
        assert!(secret_refs.iter().any(|r| {
            r["kind"] == "env" && r["name"] == "OPEN_COMPLIANCE_OIDC_CLIENT_SECRET"
        }));
        assert!(secret_refs.iter().any(|r| {
            r["kind"] == "env" && r["name"] == "OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE"
        }));
        assert!(secret_refs.iter().any(|r| {
            r["kind"] == "connector_inventory"
                && r["provider"] == "github"
                && r["name"] == "env:OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE"
        }));

        // 2. Corrupted archive is refused and leaves target DB completely empty.
        let corrupt_dir = temp.path().join("backup-corrupt");
        fs::create_dir_all(&corrupt_dir).unwrap();
        fs::copy(backup_dir.join("manifest"), corrupt_dir.join("manifest")).unwrap();
        fs::copy(backup_dir.join("evidence.tar"), corrupt_dir.join("evidence.tar")).unwrap();
        let mut dump_bytes = fs::read(backup_dir.join("database.dump")).unwrap();
        dump_bytes.push(b'X');
        fs::write(corrupt_dir.join("database.dump"), dump_bytes).unwrap();

        let (code, _, stderr) = run_recovery(
            &[
                "restore",
                corrupt_dir.to_str().unwrap(),
                "--database-url-file",
                dst_url_file.to_str().unwrap(),
                "--evidence-dir",
                dst_evidence_dir.to_str().unwrap(),
            ],
            &[],
        );
        assert_ne!(code, 0, "corrupted dump must be refused");
        assert!(
            stderr.contains("checksum"),
            "expected checksum error on stderr, got: {stderr}"
        );

        // 2b. Checksum-valid backup whose evidence.tar omits a DB-referenced object is refused
        // and leaves the target database empty.
        let missing_obj_dir = temp.path().join("backup-missing-evidence-object");
        fs::create_dir_all(&missing_obj_dir).unwrap();
        fs::copy(
            backup_dir.join("database.dump"),
            missing_obj_dir.join("database.dump"),
        )
        .unwrap();
        let empty_tar = missing_obj_dir.join("evidence.tar");
        {
            let file = fs::File::create(&empty_tar).unwrap();
            let mut builder = tar::Builder::new(file);
            builder.finish().unwrap();
        }
        let mut missing_manifest = manifest.clone();
        missing_manifest["evidenceDigest"] = Value::String(sha256_file(&empty_tar));
        fs::write(
            missing_obj_dir.join("manifest"),
            serde_json::to_string_pretty(&missing_manifest).unwrap(),
        )
        .unwrap();
        let (code, _, stderr) = run_recovery(
            &[
                "restore",
                missing_obj_dir.to_str().unwrap(),
                "--database-url-file",
                dst_url_file.to_str().unwrap(),
                "--evidence-dir",
                dst_evidence_dir.to_str().unwrap(),
            ],
            &[],
        );
        assert_ne!(code, 0, "backup omitting a referenced evidence object must be refused");
        assert!(
            stderr.contains("missing a database-referenced object"),
            "expected missing referenced object refusal on stderr, got: {stderr}"
        );
        let dst_check_pool =
            open_compliance_core::test_support::connect_test_pool(&dst_url).await;
        let dst_empty: bool = sqlx::query_scalar(
            "SELECT NOT EXISTS (SELECT FROM pg_catalog.pg_class WHERE relnamespace = 'public'::regnamespace)",
        )
        .fetch_one(&dst_check_pool)
        .await
        .unwrap();
        dst_check_pool.close().await;
        assert!(dst_empty, "missing-evidence refusal must leave target DB untouched");

        // 3. Clean restore into empty target with secrets UNSET reports every missing secret ref
        // without printing any secret value, restores data & evidence, and marks DB paused.
        let (code, stdout, stderr) = run_recovery(
            &[
                "restore",
                backup_dir.to_str().unwrap(),
                "--database-url-file",
                dst_url_file.to_str().unwrap(),
                "--evidence-dir",
                dst_evidence_dir.to_str().unwrap(),
            ],
            &[],
        );
        assert_eq!(code, 0, "restore failed.\nstdout: {stdout}\nstderr: {stderr}");
        let combined = format!("{stdout}\n{stderr}");
        assert!(
            combined.contains("OPEN_COMPLIANCE_OIDC_CLIENT_SECRET"),
            "missing env secret reference not reported: {combined}"
        );
        assert!(
            combined.contains("OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE"),
            "missing GitHub key reference not reported: {combined}"
        );
        assert!(
            !combined.contains(secret_oidc_marker) && !combined.contains(secret_key_marker),
            "restore output leaked a secret value: {combined}"
        );

        // 4. `verify-recovery` passes with database=current, transientSignIn=absent,
        // privateEvidence=verified, encryptionSecret=not_referenced (and no warning).
        let (code, verify_out, verify_err) = run_api_cli(
            &dst_url,
            &["verify-recovery"],
            &[(
                "OPEN_COMPLIANCE_EVIDENCE_DIRECTORY",
                dst_evidence_dir.to_str().unwrap(),
            )],
        );
        assert_eq!(code, 0, "verify-recovery failed: {verify_out} / {verify_err}");
        assert!(
            verify_err.is_empty(),
            "unexpected warning when database holds no sealed secrets: {verify_err}"
        );
        let verify_json: Value = serde_json::from_str(&verify_out).unwrap();
        assert_eq!(verify_json["database"], "current");
        assert_eq!(verify_json["transientSignIn"], "absent");
        assert_eq!(verify_json["privateEvidence"], "verified");
        assert_eq!(verify_json["encryptionSecret"], "not_referenced");

        // 5. `instance-identity` (read-only) reports unconfirmed + collectionPaused=true + backup timestamp/digest.
        let (code, id_out, id_err) = run_api_cli(&dst_url, &["instance-identity"], &[]);
        assert_eq!(code, 0, "instance-identity failed: {id_err}");
        let id_json: Value = serde_json::from_str(&id_out).unwrap();
        assert_eq!(id_json["mode"], "unconfirmed");
        assert_eq!(id_json["collectionPaused"], true);
        assert_eq!(id_json["restoredFromBackupAt"], backup_taken_at);
        assert_eq!(
            id_json["sourceBackupDigest"],
            format!("sha256:{}", manifest["databaseDigest"].as_str().unwrap())
        );

        // 6. `confirm-instance drill` keeps collectionPaused=true permanently for this copy.
        let (code, drill_out, drill_err) =
            run_api_cli(&dst_url, &["confirm-instance", "drill"], &[]);
        assert_eq!(code, 0, "confirm-instance drill failed: {drill_err}");
        let drill_json: Value = serde_json::from_str(&drill_out).unwrap();
        assert_eq!(drill_json["mode"], "drill");
        assert_eq!(drill_json["collectionPaused"], true);
        assert_eq!(drill_json["confirmedBy"], "cli");

        // 7. Drill mode is final: attempting `confirm-instance production` on a drill copy is
        // refused with guidance to restore the backup again and confirm it as production.
        let (code, refuse_out, refuse_err) =
            run_api_cli(&dst_url, &["confirm-instance", "production"], &[]);
        assert_ne!(code, 0, "drill copy must refuse promotion to production");
        assert!(
            refuse_out.trim().is_empty(),
            "refused confirm-instance must not print identity JSON: {refuse_out}"
        );
        let lower_err = refuse_err.to_ascii_lowercase();
        assert!(
            lower_err.contains("restore") && lower_err.contains("production"),
            "refusal message must tell the operator to restore the backup again and confirm as production: {refuse_err}"
        );
        let (code, still_drill_out, still_drill_err) =
            run_api_cli(&dst_url, &["instance-identity"], &[]);
        assert_eq!(code, 0, "instance-identity after drill refusal failed: {still_drill_err}");
        let still_drill: Value = serde_json::from_str(&still_drill_out).unwrap();
        assert_eq!(still_drill["mode"], "drill");
        assert_eq!(still_drill["collectionPaused"], true);

        // 8. Restoring the backup again into a fresh database and confirming `production` succeeds
        // and unpauses collection.
        let (code, stdout, stderr) = run_recovery(
            &[
                "restore",
                backup_dir.to_str().unwrap(),
                "--database-url-file",
                prod_dst_url_file.to_str().unwrap(),
                "--evidence-dir",
                prod_evidence_dir.to_str().unwrap(),
            ],
            &[],
        );
        assert_eq!(
            code, 0,
            "fresh production restore failed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        let (code, prod_out, prod_err) =
            run_api_cli(&prod_dst_url, &["confirm-instance", "production"], &[]);
        assert_eq!(code, 0, "confirm-instance production failed: {prod_err}");
        let prod_json: Value = serde_json::from_str(&prod_out).unwrap();
        assert_eq!(prod_json["mode"], "production");
        assert_eq!(prod_json["collectionPaused"], false);

        // 9. Subsequent `instance-identity` confirms persisted production state.
        let (code, final_out, final_err) =
            run_api_cli(&prod_dst_url, &["instance-identity"], &[]);
        assert_eq!(code, 0, "final instance-identity failed: {final_err}");
        let final_json: Value = serde_json::from_str(&final_out).unwrap();
        assert_eq!(final_json["mode"], "production");
        assert_eq!(final_json["collectionPaused"], false);
    })
    .catch_unwind()
    .await;

    pair.drop_all().await;
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

/// Verifies `verify-recovery` warns (without leaking any secret) when a restored database holds
/// signing keys or sealed connector credentials and `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` is
/// missing, invalid, or cannot open them, and stays quiet when the matching secret is supplied
/// (IAN-631).
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn verify_recovery_warns_when_encryption_secret_is_missing_invalid_or_wrong() {
    let base_url = std::env::var(TEST_DATABASE).unwrap();
    let base_parsed = Url::parse(&base_url).unwrap();
    let mut admin = base_parsed.clone();
    admin.set_path("/postgres");
    ScratchDatabase::run_with_options(
        admin.as_str(),
        "ian631_verify",
        5,
        |pool, options| async move {
            let mut db_parsed = base_parsed;
            db_parsed.set_path(&format!("/{}", options.get_database().unwrap()));
            let db_url = db_parsed.to_string();
            open_compliance_migrations::MIGRATOR
                .run(&pool)
                .await
                .unwrap();

            let temp = tempfile::tempdir().unwrap();
            let good_secret_text = "ian631-good-encryption-secret-sentinel-0123456789abcdef";
            let wrong_secret_text = "ian631-wrong-encryption-secret-sentinel-fedcba9876543210";
            let short_secret_text = "too-short-secret-sentinel";
            let slack_token_text = "xoxp-ian631-slack-token-sentinel-must-not-leak";
            let render_ws_token_text = "rnd-ian631-render-workspace-sentinel-must-not-leak";
            let render_org_token_text = "rnd-ian631-render-org-audit-sentinel-must-not-leak";

            let good_secret_file = temp.path().join("good-secret");
            let wrong_secret_file = temp.path().join("wrong-secret");
            let short_secret_file = temp.path().join("short-secret");
            write_private_file(&good_secret_file, &format!("{good_secret_text}\n"));
            write_private_file(&wrong_secret_file, &format!("{wrong_secret_text}\n"));
            write_private_file(&short_secret_file, &format!("{short_secret_text}\n"));

            let sentinels = [
                good_secret_text,
                wrong_secret_text,
                short_secret_text,
                slack_token_text,
                render_ws_token_text,
                render_org_token_text,
            ];
            let check_verify = |secret_file: Option<&std::path::Path>,
                                expected_status: &str,
                                expect_warning: bool| {
                let mut env_vars = Vec::new();
                if let Some(path) = secret_file {
                    env_vars.push((
                        "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
                        path.to_str().unwrap(),
                    ));
                }
                let (code, stdout, stderr) = run_api_cli(&db_url, &["verify-recovery"], &env_vars);
                assert_eq!(
                    code, 0,
                    "verify-recovery ({expected_status}) failed: {stdout} / {stderr}"
                );
                if expect_warning {
                    assert!(
                        stderr.contains("WARNING:")
                            && stderr.contains("OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE"),
                        "expected warning on stderr for {expected_status}, got: {stderr}"
                    );
                } else {
                    assert!(
                        stderr.is_empty(),
                        "expected no warning on stderr for {expected_status}, got: {stderr}"
                    );
                }
                let report: Value = serde_json::from_str(&stdout).unwrap();
                assert_eq!(report["encryptionSecret"], expected_status);
                for sentinel in sentinels {
                    assert!(
                        !stdout.contains(sentinel) && !stderr.contains(sentinel),
                        "verify-recovery leaked secret material"
                    );
                }
            };

            // 1. Empty workspace with no signing keys or sealed credentials -> not_referenced.
            let workspace = "ws-ian631";
            sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
                .bind(workspace)
                .execute(&pool)
                .await
                .unwrap();
            // A disconnected connector with sealed_token = NULL does not require the secret.
            sqlx::query(
                "INSERT INTO bitbucket_connections
                 (workspace_id, bb_workspace, sealed_token, disconnected_at,
                  disconnected_by_member_id, connected_by_member_id)
                 VALUES ($1, 'disconnected-bb', NULL, now(), 'admin', 'admin')",
            )
            .bind(workspace)
            .execute(&pool)
            .await
            .unwrap();

            check_verify(None, "not_referenced", false);

            // 2. Insert an active handoff signing key sealed with good_secret_text.
            let good_secret = EncryptionSecret::from_bytes(good_secret_text.as_bytes());
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
            let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
            let public_key = pair.public_key().as_ref().to_vec();
            let mut signing_aad = workspace.as_bytes().to_vec();
            signing_aad.push(0);
            signing_aad.extend_from_slice(&public_key);
            let sealed_key = server_secret::seal(
                &good_secret.key(Purpose::HandoffSigningKey),
                &signing_aad,
                pkcs8.as_ref(),
            )
            .unwrap();
            sqlx::query(
                "INSERT INTO handoff_signing_keys
                 (workspace_id, public_key, fingerprint, sealed_private_key,
                  created_by_member_id, request_id)
                 VALUES ($1, $2, 'fp-ian631', $3, 'admin', 'req-ian631')",
            )
            .bind(workspace)
            .bind(&public_key)
            .bind(&sealed_key)
            .execute(&pool)
            .await
            .unwrap();

            check_verify(None, "secret_required", true);
            check_verify(Some(&short_secret_file), "invalid_secret", true);
            check_verify(Some(&wrong_secret_file), "unverified", true);
            check_verify(Some(&good_secret_file), "verified", false);

            // The companion ML-DSA-65 key that an export adds opens with the same secret.
            let companion = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
            let mut companion_aad = workspace.as_bytes().to_vec();
            companion_aad.push(0);
            companion_aad.extend_from_slice(companion.public_key().as_ref());
            let sealed_companion = server_secret::seal(
                &good_secret.key(Purpose::HandoffSigningKey),
                &companion_aad,
                companion.to_pkcs8v1().unwrap().as_ref(),
            )
            .unwrap();
            sqlx::query(
                "UPDATE handoff_signing_keys SET ml_dsa_public_key = $2, ml_dsa_fingerprint = 'test',
                 ml_dsa_sealed_private_key = $3 WHERE workspace_id = $1",
            )
            .bind(workspace)
            .bind(companion.public_key().as_ref())
            .bind(&sealed_companion)
            .execute(&pool)
            .await
            .unwrap();
            check_verify(Some(&wrong_secret_file), "unverified", true);
            check_verify(Some(&good_secret_file), "verified", false);

            // Recovery must also detect an unreadable companion on an otherwise valid key.
            sqlx::query(
                "UPDATE handoff_signing_keys SET ml_dsa_public_key = $2, ml_dsa_fingerprint = 'test',
                 ml_dsa_sealed_private_key = sealed_private_key WHERE workspace_id = $1",
            )
            .bind(workspace)
            .bind(vec![0_u8; 1952])
            .execute(&pool)
            .await
            .unwrap();
            check_verify(Some(&good_secret_file), "unverified", true);

            // 3. Remove the signing key and test sealed connector credentials alone (Slack + Render
            // workspace & org audit tokens).
            sqlx::query("DELETE FROM handoff_signing_keys WHERE workspace_id = $1")
                .bind(workspace)
                .execute(&pool)
                .await
                .unwrap();

            let sealed_slack = server_secret::seal(
                &good_secret.key(Purpose::SlackUserToken),
                format!("{workspace}\0T01234567").as_bytes(),
                slack_token_text.as_bytes(),
            )
            .unwrap();
            sqlx::query(
                "INSERT INTO slack_connections
                 (workspace_id, team_id, read_team_id, team_name, plan, sealed_token,
                  granted_scopes, interval_hours, enterprise_install, sso_enforces_mfa,
                  next_due_at, connected_by_member_id)
                 VALUES ($1, 'T01234567', 'T01234567', 'Northwind', 'not_enterprise', $2,
                         ARRAY['users:read'], 24, false, false, now(), 'admin')",
            )
            .bind(workspace)
            .bind(&sealed_slack)
            .execute(&pool)
            .await
            .unwrap();

            let sealed_render_ws = server_secret::seal(
                &good_secret.key(Purpose::RenderToken),
                format!("{workspace}\0tea-123\0workspace").as_bytes(),
                render_ws_token_text.as_bytes(),
            )
            .unwrap();
            let sealed_render_org = server_secret::seal(
                &good_secret.key(Purpose::RenderToken),
                format!("{workspace}\0org-456\0org_audit").as_bytes(),
                render_org_token_text.as_bytes(),
            )
            .unwrap();
            sqlx::query(
                "INSERT INTO render_connections
                 (workspace_id, target_id, target_name, plan, sealed_token, org_id,
                  sealed_org_audit_token, connected_by_member_id)
                 VALUES ($1, 'tea-123', 'Northwind Render', 'enterprise', $2, 'org-456',
                         $3, 'admin')",
            )
            .bind(workspace)
            .bind(&sealed_render_ws)
            .bind(&sealed_render_org)
            .execute(&pool)
            .await
            .unwrap();

            check_verify(None, "secret_required", true);
            check_verify(Some(&wrong_secret_file), "unverified", true);
            check_verify(Some(&good_secret_file), "verified", false);
        },
    )
    .await;
}

/// Verifies `verify-recovery` checks all three notification sealed columns
/// (`workspace_smtp_config.sealed_password`, `notification_destinations.sealed_url`, and
/// `notification_destinations.sealed_signing_secret`), passes on valid rows, detects tampering,
/// wrong AAD, or wrong purpose on each column individually, and never leaks secrets (IAN-777).
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn verify_recovery_verifies_notification_sealed_secrets_and_detects_tampering() {
    let base_url = std::env::var(TEST_DATABASE).unwrap();
    let base_parsed = Url::parse(&base_url).unwrap();
    let mut admin = base_parsed.clone();
    admin.set_path("/postgres");
    ScratchDatabase::run_with_options(
        admin.as_str(),
        "ian777_verify",
        5,
        |pool, options| async move {
            let mut db_parsed = base_parsed;
            db_parsed.set_path(&format!("/{}", options.get_database().unwrap()));
            let db_url = db_parsed.to_string();
            open_compliance_migrations::MIGRATOR
                .run(&pool)
                .await
                .unwrap();

            let temp = tempfile::tempdir().unwrap();
            let good_secret_text = "ian777-good-encryption-secret-sentinel-0123456789abcdef";
            let wrong_secret_text = "ian777-wrong-encryption-secret-sentinel-fedcba9876543210";
            let short_secret_text = "too-short-secret-sentinel";
            let smtp_password_text = "smtp-ian777-password-sentinel-must-not-leak";
            let slack_url_text = "https://hooks.slack.com/services/T000/B000/ian777-sentinel";
            let webhook_url_text = "https://hooks.example.com/compliance/ian777-sentinel";
            let webhook_secret_text = "whsec-ian777-signing-secret-sentinel-must-not-leak";
            let connector_key_text = "connector-key-ian777-sentinel-must-not-leak";

            let good_secret_file = temp.path().join("good-secret");
            let wrong_secret_file = temp.path().join("wrong-secret");
            let short_secret_file = temp.path().join("short-secret");
            write_private_file(&good_secret_file, &format!("{good_secret_text}\n"));
            write_private_file(&wrong_secret_file, &format!("{wrong_secret_text}\n"));
            write_private_file(&short_secret_file, &format!("{short_secret_text}\n"));

            let sentinels = [
                good_secret_text,
                wrong_secret_text,
                short_secret_text,
                smtp_password_text,
                slack_url_text,
                webhook_url_text,
                webhook_secret_text,
                connector_key_text,
            ];
            let check_verify = |secret_file: Option<&std::path::Path>,
                                expected_status: &str,
                                expect_warning: bool| {
                let mut env_vars = Vec::new();
                if let Some(path) = secret_file {
                    env_vars.push((
                        "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
                        path.to_str().unwrap(),
                    ));
                }
                let (code, stdout, stderr) = run_api_cli(&db_url, &["verify-recovery"], &env_vars);
                assert_eq!(
                    code, 0,
                    "verify-recovery ({expected_status}) failed: {stdout} / {stderr}"
                );
                if expect_warning {
                    assert!(
                        stderr.contains("WARNING:")
                            && stderr.contains("OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE"),
                        "expected warning on stderr for {expected_status}, got: {stderr}"
                    );
                } else {
                    assert!(
                        stderr.is_empty(),
                        "expected no warning on stderr for {expected_status}, got: {stderr}"
                    );
                }
                let report: Value = serde_json::from_str(&stdout).unwrap();
                assert_eq!(report["database"], "current");
                assert_eq!(report["transientSignIn"], "absent");
                assert_eq!(report["encryptionSecret"], expected_status);
                for sentinel in sentinels {
                    assert!(
                        !stdout.contains(sentinel) && !stderr.contains(sentinel),
                        "verify-recovery leaked secret material"
                    );
                }
            };
            let tamper_byte = |bytes: &[u8]| {
                let mut out = bytes.to_vec();
                let last = out.last_mut().unwrap();
                *last ^= 0x01;
                out
            };

            let workspace = "ws-ian777";
            sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
                .bind(workspace)
                .execute(&pool)
                .await
                .unwrap();

            // 1. SMTP config with sealed_password = NULL does not require the encryption secret.
            sqlx::query(
                "INSERT INTO workspace_smtp_config
                 (workspace_id, host, port, security, from_address, username, sealed_password,
                  updated_by_member_id)
                 VALUES ($1, 'smtp.example.com', 587, 'starttls', 'alerts@example.com', 'mailer',
                         NULL, 'admin')",
            )
            .bind(workspace)
            .execute(&pool)
            .await
            .unwrap();
            check_verify(None, "not_referenced", false);

            // 2. Populate valid sealed values across all three columns:
            //    - workspace_smtp_config.sealed_password
            //    - notification_destinations (slack: sealed_url only)
            //    - notification_destinations (webhook: sealed_url + sealed_signing_secret)
            let good_secret = EncryptionSecret::from_bytes(good_secret_text.as_bytes());
            let sealed_smtp_password = server_secret::seal(
                &good_secret.key(Purpose::NotificationSmtpPassword),
                format!("{workspace}\0smtp").as_bytes(),
                smtp_password_text.as_bytes(),
            )
            .unwrap();
            sqlx::query(
                "UPDATE workspace_smtp_config SET sealed_password = $2 WHERE workspace_id = $1",
            )
            .bind(workspace)
            .bind(&sealed_smtp_password)
            .execute(&pool)
            .await
            .unwrap();

            let slack_id: i64 = 10;
            let sealed_slack_url = server_secret::seal(
                &good_secret.key(Purpose::NotificationDestinationUrl),
                format!("{workspace}\0dest\0{slack_id}").as_bytes(),
                slack_url_text.as_bytes(),
            )
            .unwrap();
            sqlx::query(
                "INSERT INTO notification_destinations
                 (workspace_id, id, name, kind, target_hint, sealed_url, sealed_signing_secret,
                  events, created_by_member_id, updated_by_member_id)
                 VALUES ($1, $2, 'Security alerts', 'slack', 'hooks.slack.com/services/.../XXX',
                         $3, NULL, ARRAY['failed_checks'], 'admin', 'admin')",
            )
            .bind(workspace)
            .bind(slack_id)
            .bind(&sealed_slack_url)
            .execute(&pool)
            .await
            .unwrap();

            let webhook_id: i64 = 20;
            let sealed_webhook_url = server_secret::seal(
                &good_secret.key(Purpose::NotificationDestinationUrl),
                format!("{workspace}\0dest\0{webhook_id}").as_bytes(),
                webhook_url_text.as_bytes(),
            )
            .unwrap();
            let sealed_webhook_secret = server_secret::seal(
                &good_secret.key(Purpose::NotificationWebhookSecret),
                format!("{workspace}\0whsec\0{webhook_id}").as_bytes(),
                webhook_secret_text.as_bytes(),
            )
            .unwrap();
            sqlx::query(
                "INSERT INTO notification_destinations
                 (workspace_id, id, name, kind, target_hint, sealed_url, sealed_signing_secret,
                  events, created_by_member_id, updated_by_member_id)
                 VALUES ($1, $2, 'Pager bridge', 'webhook', 'hooks.example.com/compliance',
                         $3, $4, ARRAY['failed_checks', 'connector_health'], 'admin', 'admin')",
            )
            .bind(workspace)
            .bind(webhook_id)
            .bind(&sealed_webhook_url)
            .bind(&sealed_webhook_secret)
            .execute(&pool)
            .await
            .unwrap();

            // The installation and the workspace each keep a key for the same connector setting,
            // sealed differently, and the rotation at the end re-seals both.
            let connector = saved_settings::connection(Provider::Datadog).unwrap();
            for scope in [Scope::Installation, Scope::Workspace(workspace)] {
                let rows = saved_settings::validate(
                    scope,
                    connector,
                    &[(
                        "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE".into(),
                        Change::Set(connector_key_text.into()),
                    )],
                    Some(&good_secret),
                )
                .unwrap();
                let mut tx = pool.begin().await.unwrap();
                saved_settings::save(&mut tx, scope, connector, workspace, "admin", rows)
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
            }

            check_verify(None, "secret_required", true);
            check_verify(Some(&short_secret_file), "invalid_secret", true);
            check_verify(Some(&wrong_secret_file), "unverified", true);
            check_verify(Some(&good_secret_file), "verified", false);

            // A workspace's key moved to another workspace no longer opens.
            sqlx::query("INSERT INTO workspaces (id) VALUES ('ws-ian777-other')")
                .execute(&pool)
                .await
                .unwrap();
            for (from, to, status) in [
                (workspace, "ws-ian777-other", "unverified"),
                ("ws-ian777-other", workspace, "verified"),
            ] {
                sqlx::query(
                    "UPDATE connector_settings SET workspace_id = $2 WHERE workspace_id = $1",
                )
                .bind(from)
                .bind(to)
                .execute(&pool)
                .await
                .unwrap();
                check_verify(Some(&good_secret_file), status, status == "unverified");
            }

            // 3. Tamper workspace_smtp_config.sealed_password (ciphertext flip + wrong AAD).
            let tampered_smtp = tamper_byte(&sealed_smtp_password);
            sqlx::query(
                "UPDATE workspace_smtp_config SET sealed_password = $2 WHERE workspace_id = $1",
            )
            .bind(workspace)
            .bind(&tampered_smtp)
            .execute(&pool)
            .await
            .unwrap();
            check_verify(Some(&good_secret_file), "unverified", true);

            let wrong_aad_smtp = server_secret::seal(
                &good_secret.key(Purpose::NotificationSmtpPassword),
                format!("{workspace}\0wrong").as_bytes(),
                smtp_password_text.as_bytes(),
            )
            .unwrap();
            sqlx::query(
                "UPDATE workspace_smtp_config SET sealed_password = $2 WHERE workspace_id = $1",
            )
            .bind(workspace)
            .bind(&wrong_aad_smtp)
            .execute(&pool)
            .await
            .unwrap();
            check_verify(Some(&good_secret_file), "unverified", true);

            sqlx::query(
                "UPDATE workspace_smtp_config SET sealed_password = $2 WHERE workspace_id = $1",
            )
            .bind(workspace)
            .bind(&sealed_smtp_password)
            .execute(&pool)
            .await
            .unwrap();
            check_verify(Some(&good_secret_file), "verified", false);

            // 4. Tamper notification_destinations.sealed_url (ciphertext flip + wrong ID in AAD).
            let tampered_url = tamper_byte(&sealed_slack_url);
            sqlx::query(
                "UPDATE notification_destinations
                 SET sealed_url = $3
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace)
            .bind(slack_id)
            .bind(&tampered_url)
            .execute(&pool)
            .await
            .unwrap();
            check_verify(Some(&good_secret_file), "unverified", true);

            let wrong_aad_url = server_secret::seal(
                &good_secret.key(Purpose::NotificationDestinationUrl),
                format!("{workspace}\0dest\x00999").as_bytes(),
                slack_url_text.as_bytes(),
            )
            .unwrap();
            sqlx::query(
                "UPDATE notification_destinations
                 SET sealed_url = $3
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace)
            .bind(slack_id)
            .bind(&wrong_aad_url)
            .execute(&pool)
            .await
            .unwrap();
            check_verify(Some(&good_secret_file), "unverified", true);

            sqlx::query(
                "UPDATE notification_destinations
                 SET sealed_url = $3
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace)
            .bind(slack_id)
            .bind(&sealed_slack_url)
            .execute(&pool)
            .await
            .unwrap();
            check_verify(Some(&good_secret_file), "verified", false);

            // 5. Tamper notification_destinations.sealed_signing_secret (flip + wrong purpose).
            let tampered_whsec = tamper_byte(&sealed_webhook_secret);
            sqlx::query(
                "UPDATE notification_destinations
                 SET sealed_signing_secret = $3
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace)
            .bind(webhook_id)
            .bind(&tampered_whsec)
            .execute(&pool)
            .await
            .unwrap();
            check_verify(Some(&good_secret_file), "unverified", true);

            let wrong_purpose_whsec = server_secret::seal(
                &good_secret.key(Purpose::NotificationDestinationUrl),
                format!("{workspace}\0whsec\0{webhook_id}").as_bytes(),
                webhook_secret_text.as_bytes(),
            )
            .unwrap();
            sqlx::query(
                "UPDATE notification_destinations
                 SET sealed_signing_secret = $3
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace)
            .bind(webhook_id)
            .bind(&wrong_purpose_whsec)
            .execute(&pool)
            .await
            .unwrap();
            check_verify(Some(&good_secret_file), "unverified", true);

            sqlx::query(
                "UPDATE notification_destinations
                 SET sealed_signing_secret = $3
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace)
            .bind(webhook_id)
            .bind(&sealed_webhook_secret)
            .execute(&pool)
            .await
            .unwrap();
            check_verify(Some(&good_secret_file), "verified", false);
            let rotate_once = |old: &std::path::Path, new: &std::path::Path| {
                let (code, stdout, stderr) = run_api_cli(
                    &db_url,
                    &["rotate-encryption-secret"],
                    &[
                        (
                            "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
                            old.to_str().unwrap(),
                        ),
                        (
                            "OPEN_COMPLIANCE_NEW_ENCRYPTION_SECRET_FILE",
                            new.to_str().unwrap(),
                        ),
                    ],
                );
                for marker in sentinels {
                    assert!(!stdout.contains(marker) && !stderr.contains(marker));
                }
                (code, stderr)
            };
            // Autovacuum can hold one of the tables for a moment, which refuses the rotation as
            // busy. Repeat only that refusal, so each case reaches the outcome it is about.
            let rotate = |old: &std::path::Path, new: &std::path::Path, success: bool| {
                let deadline = Instant::now() + ROTATION_BUSY_LIMIT;
                let (code, stderr) = loop {
                    let (code, stderr) = rotate_once(old, new);
                    if !stderr.contains(ROTATION_BUSY) || Instant::now() >= deadline {
                        break (code, stderr);
                    }
                    std::thread::sleep(ROTATION_BUSY_PAUSE);
                };
                assert!(!stderr.contains(ROTATION_BUSY), "still busy: {stderr}");
                assert_eq!(code == 0, success, "{stderr}");
            };
            // The scratch pool itself must block rotation.
            let (code, stderr) = rotate_once(&good_secret_file, &wrong_secret_file);
            assert!(code != 0 && stderr.contains(ROTATION_BUSY), "{stderr}");
            pool.close().await;
            rotate(&wrong_secret_file, &good_secret_file, false);
            check_verify(Some(&good_secret_file), "verified", false);
            rotate(&good_secret_file, &wrong_secret_file, true);
            check_verify(Some(&wrong_secret_file), "verified", false);
            rotate(&good_secret_file, &wrong_secret_file, false);
            rotate(&wrong_secret_file, &good_secret_file, true);
            check_verify(Some(&good_secret_file), "verified", false);
        },
    )
    .await;
}
