//! CLI and external-PostgreSQL recovery script tests for IAN-87.
//!
//! Runs the built `open-compliance-api` binary (`instance-identity`, `confirm-instance`,
//! `verify-recovery`) and `scripts/workspace-recovery.sh` in direct external-PostgreSQL mode
//! (`--database-url-file`, plus `--evidence-dir`) against disposable PostgreSQL databases on the
//! test server without requiring Docker.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    panic::AssertUnwindSafe,
    path::{Path, PathBuf},
    process::Command,
};

use futures_util::FutureExt;
use open_compliance_core::{access, evidence_store::EvidenceStore};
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
            sqlx::query(&format!(r#"CREATE DATABASE "{name}""#))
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
                let _ = sqlx::query(&format!(r#"DROP DATABASE IF EXISTS "{name}""#))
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
    format!("{:x}", Sha256::digest(bytes))
}

fn write_private_file(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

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

        // 4. `verify-recovery` passes with database=current, transientSignIn=absent, privateEvidence=verified.
        let (code, verify_out, verify_err) = run_api_cli(
            &dst_url,
            &["verify-recovery"],
            &[(
                "OPEN_COMPLIANCE_EVIDENCE_DIRECTORY",
                dst_evidence_dir.to_str().unwrap(),
            )],
        );
        assert_eq!(code, 0, "verify-recovery failed: {verify_out} / {verify_err}");
        let verify_json: Value = serde_json::from_str(&verify_out).unwrap();
        assert_eq!(verify_json["database"], "current");
        assert_eq!(verify_json["transientSignIn"], "absent");
        assert_eq!(verify_json["privateEvidence"], "verified");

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
