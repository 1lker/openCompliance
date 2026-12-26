use open_compliance_core::canonical_json::hex_lower;
use std::{io::Cursor, sync::Arc};

use axum::http::Method;
use base64::Engine;
use chrono::Days;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use super::*;

use crate::{
    evidence_store::EvidenceStore,
    github_routes::Connection,
    github_transport::{AppCredentials, GitHubTransport},
    handoff_package::{
        format::{HANDOFF_FILE, MANIFEST_FILE},
        manifest::{fingerprint, sha256_hex},
        package::document_path,
        signed_app,
        signing::{KEY_CREATED, KEY_ROTATED, first_key, test_key},
        test_support::{archive, files, manifest, secret},
        verify::{command as verify_command, verify},
    },
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const KEYS: &str = "/api/handoff-signing-keys";

struct Fixture {
    app: Router,
    pool: PgPool,
    workspace: String,
    operator: String,
    auditor: String,
    engagement: String,
}

fn state_with_store(
    pool: &PgPool,
    evidence_store: Option<EvidenceStore>,
    github: Option<Arc<Connection>>,
) -> AppState {
    AppState {
        pool: pool.clone(),
        evidence_store,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: github.map(|connection| connection as Arc<dyn std::any::Any + Send + Sync>),
    }
}

fn state(pool: &PgPool, github: Option<Arc<Connection>>) -> AppState {
    state_with_store(pool, None, github)
}

/// The workspace's GitHub App connection, for installation 2. The export reads only what the
/// database recorded for it, so its source is never called.
fn github_connection(workspace: &str) -> Connection {
    let credentials = AppCredentials::new(
        NonZeroU64::MIN,
        NonZeroU64::new(2).unwrap(),
        crate::test_support::rsa_private_key_pem(),
    )
    .unwrap();
    let transport =
        GitHubTransport::with_api(url::Url::parse("http://127.0.0.1:9/").unwrap()).unwrap();
    Connection::fixture(workspace.to_owned(), credentials, transport)
}

async fn name(pool: &PgPool, workspace: &str, member: &str, display_name: &str) {
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name) VALUES ($1, $2, $3)",
    )
    .bind(workspace)
    .bind(member)
    .bind(display_name)
    .execute(pool)
    .await
    .unwrap();
}

/// An engagement released to its lead reviewer, on a server with or without signing set up.
async fn fixture(signing: bool) -> Fixture {
    fixture_with(signing, false).await
}

/// `fixture`, on a server with or without a GitHub connection for the workspace.
async fn fixture_with(signing: bool, github: bool) -> Fixture {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let github = github.then(|| Arc::new(github_connection(&workspace)));
    let app = if signing {
        signed_app(state(&pool, github), Path::new("unused"))
    } else {
        crate::app(state(&pool, github), Path::new("unused"))
    };
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let auditor = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    name(&pool, &workspace, "operator", "Priya Shah").await;
    name(&pool, &workspace, "auditor", "Daniel Okafor").await;
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'approved-change', 'Approved change', 'Fixture', 'northwind/payments-api', '2026-01-09T12:00:00Z', 'passed', 'Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let selection = check_selection(&app, &operator, "approved-change").await;
    let (status, created) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "northwind",
            "title": "Northwind SOC 2 fieldwork", "reviewerMemberId": "auditor",
            "periodFrom": "2026-01-01", "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01", "accessEndsOn": "2999-12-31",
            "selections": [selection],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let engagement = created["id"].as_str().unwrap().to_owned();
    let (status, released) = call(
        &app,
        &format!("{ENGAGEMENTS}/{engagement}/release"),
        &operator,
        Some(json!({"workspaceId": workspace, "memberId": "operator"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");
    Fixture {
        app,
        pool,
        workspace,
        operator,
        auditor,
        engagement,
    }
}

impl Fixture {
    fn binding(&self, member: &str) -> Value {
        json!({"workspaceId": self.workspace, "memberId": member})
    }

    /// The raw package and the digest header of an export.
    async fn export(&self, cookie: &str, member: &str) -> (StatusCode, Vec<u8>, Option<String>) {
        let response = send(
            &self.app,
            &format!("{ENGAGEMENTS}/{}/export", self.engagement),
            Some(cookie),
            Some(self.binding(member)),
        )
        .await;
        let status = response.status();
        let digest = response
            .headers()
            .get("x-package-digest")
            .map(|value| value.to_str().unwrap().to_owned());
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, bytes.to_vec(), digest)
    }

    async fn history(&self, cookie: &str) -> (StatusCode, Value) {
        call(
            &self.app,
            &format!("{ENGAGEMENTS}/{}/exports", self.engagement),
            cookie,
            None,
        )
        .await
    }

    async fn preview(&self, cookie: &str) -> (StatusCode, Value) {
        call(
            &self.app,
            &format!("{ENGAGEMENTS}/{}/export-preview", self.engagement),
            cookie,
            None,
        )
        .await
    }

    async fn events(&self, kind: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = $2",
        )
        .bind(&self.workspace)
        .bind(kind)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn exports_are_signed_listed_and_still_verify_after_rotation() {
    let f = fixture(true).await;
    let (status, keys) = call(&f.app, KEYS, &f.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{keys}");
    assert_eq!(
        (keys["configured"].clone(), keys["keys"].clone()),
        (json!(true), json!([]))
    );

    let (status, first, header) = f.export(&f.auditor, "auditor").await;
    assert_eq!(status, StatusCode::OK);
    let first_manifest = manifest(&first);
    let first_digest = format!("sha256:{}", hex_lower(Sha256::digest(&files(&first)[0].1)));
    assert_eq!(header.as_deref(), Some(first_digest.as_str()));
    assert_eq!(first_manifest.exported_by.member_id, "auditor");
    assert_eq!(
        first_manifest.exported_by.display_name.as_deref(),
        Some("Daniel Okafor")
    );
    assert_eq!(first_manifest.engagement.state_at_export, "open");
    assert!(
        files(&first)
            .iter()
            .any(|(name, bytes)| name == "summary.pdf" && bytes.starts_with(b"%PDF-"))
    );
    // The server created the first key for this export; no member is named as its creator.
    assert_eq!(f.events(KEY_CREATED).await, 0);

    let (status, history) = f.history(&f.auditor).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let fingerprint = history["signingFingerprint"].as_str().unwrap().to_owned();
    assert_eq!(fingerprint, first_manifest.signing_key.fingerprint);
    let ml = &first_manifest.ml_dsa_signing_key.unwrap().fingerprint;
    assert_eq!(history["mlDsaFingerprint"], *ml);
    assert_eq!(history["exports"][0]["mlDsaFingerprint"], *ml);
    assert!(verify(&mut std::io::Cursor::new(&first), Some(&fingerprint)).passed());
    assert_eq!(history["exports"][0]["packageDigest"], json!(first_digest));
    assert_eq!(
        history["exports"][0]["exportedBy"]["displayName"],
        "Daniel Okafor"
    );
    assert_eq!(history["exports"][0]["engagementState"], "open");
    assert_eq!(history["exports"][0]["packageSize"], json!(first.len()));
    let (_, keys) = call(&f.app, KEYS, &f.operator, None).await;
    assert_eq!(keys["keys"][0]["createdBy"], Value::Null);
    assert_eq!(
        keys["keys"][0]["createdForExportId"],
        history["exports"][0]["id"]
    );

    let rotate = |request: &str| json!({"workspaceId": f.workspace, "memberId": "operator", "requestId": request});
    let (status, rotated) = call(
        &f.app,
        &format!("{KEYS}/rotate"),
        &f.operator,
        Some(rotate("rotate-1")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let (status, replayed) = call(
        &f.app,
        &format!("{KEYS}/rotate"),
        &f.operator,
        Some(rotate("rotate-1")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replayed["keys"], rotated["keys"]);
    let listed = rotated["keys"].as_array().unwrap();
    assert_eq!(listed.len(), 2);
    assert!(listed[0]["retiredAt"].is_null());
    assert_eq!(listed[1]["fingerprint"], json!(fingerprint));
    assert_eq!(listed[1]["mlDsaFingerprint"], *ml);
    assert_ne!(listed[0]["mlDsaFingerprint"], *ml);
    assert!(listed[1]["retiredAt"].is_string());
    assert_eq!(f.events(KEY_ROTATED).await, 1);

    // The package signed before the rotation still verifies with the retired key's fingerprint.
    assert!(verify(&mut std::io::Cursor::new(&first), Some(&fingerprint)).passed());

    let (status, revoked) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{}/revoke", f.engagement),
        &f.operator,
        Some(f.binding("operator")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    let (status, second, _) = f.export(&f.operator, "operator").await;
    assert_eq!(status, StatusCode::OK);
    let second_manifest = manifest(&second);
    assert_eq!(second_manifest.engagement.state_at_export, "revoked");
    let new_fingerprint = listed[0]["fingerprint"].as_str().unwrap();
    assert_eq!(second_manifest.signing_key.fingerprint, new_fingerprint);
    assert_eq!(
        listed[0]["mlDsaFingerprint"],
        second_manifest.ml_dsa_signing_key.unwrap().fingerprint
    );
    assert!(verify(&mut std::io::Cursor::new(&second), Some(new_fingerprint)).passed());
    assert!(!verify(&mut std::io::Cursor::new(&second), Some(&fingerprint)).passed());

    let (status, history) = f.history(&f.operator).await;
    assert_eq!(status, StatusCode::OK);
    let exports = history["exports"].as_array().unwrap();
    assert_eq!(
        exports
            .iter()
            .map(|export| export["engagementState"].clone())
            .collect::<Vec<_>>(),
        [json!("revoked"), json!("open")]
    );
    assert_ne!(exports[0]["packageDigest"], exports[1]["packageDigest"]);
    assert_eq!(exports[1]["keyFingerprint"], json!(fingerprint));

    // No response ever carries the sealed private key.
    let sealed: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT sealed_private_key FROM handoff_signing_keys WHERE workspace_id = $1
         UNION ALL SELECT ml_dsa_sealed_private_key FROM handoff_signing_keys WHERE workspace_id = $1",
    )
    .bind(&f.workspace)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    for key in sealed {
        let encoded = base64::engine::general_purpose::STANDARD.encode(&key);
        for body in [rotated.to_string(), history.to_string()] {
            assert!(!body.contains(&encoded));
        }
        for package in [&first, &second] {
            assert!(!package.windows(key.len()).any(|window| window == key));
        }
    }
    // Simulate the active row left by the migration of an Ed25519-only workspace.
    sqlx::query(
        "UPDATE handoff_signing_keys SET ml_dsa_public_key = NULL, ml_dsa_fingerprint = NULL,
        ml_dsa_sealed_private_key = NULL WHERE workspace_id = $1 AND retired_at IS NULL",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    let (_, upgraded, _) = f.export(&f.operator, "operator").await;
    assert!(verify(&mut std::io::Cursor::new(&upgraded), Some(new_fingerprint)).passed());
    let upgraded_ml = manifest(&upgraded).ml_dsa_signing_key.unwrap().fingerprint;
    let (_, again, _) = f.export(&f.operator, "operator").await;
    assert_eq!(
        manifest(&again).ml_dsa_signing_key.unwrap().fingerprint,
        upgraded_ml
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_the_engagement_team_and_operators_reach_its_packages_and_keys() {
    let f = fixture(true).await;
    let other_workspace = access::random_token().unwrap();
    let outsider = sign_in(
        &f.app,
        &f.pool,
        &f.workspace,
        "outsider",
        Role::Reviewer,
        None,
    )
    .await;
    let tester = sign_in(&f.app, &f.pool, &f.workspace, "tester", Role::Tester, None).await;
    let participant = sign_in(
        &f.app,
        &f.pool,
        &f.workspace,
        "participant",
        Role::Participant,
        None,
    )
    .await;
    let foreign = sign_in(
        &f.app,
        &f.pool,
        &other_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    let (status, _, _) = f.export(&f.operator, "operator").await;
    assert_eq!(status, StatusCode::OK);

    for (cookie, member, refused) in [
        (&outsider, "outsider", StatusCode::NOT_FOUND),
        (&tester, "tester", StatusCode::FORBIDDEN),
        (&participant, "participant", StatusCode::FORBIDDEN),
    ] {
        let (status, _, _) = f.export(cookie, member).await;
        assert_eq!(status, refused, "{member}");
        assert_eq!(f.history(cookie).await.0, refused, "{member}");
        let (preview_status, preview_body) = f.preview(cookie).await;
        assert_eq!(preview_status, refused, "{member}: {preview_body}");
        if refused == StatusCode::FORBIDDEN {
            assert_eq!(
                preview_body["error"], "role_not_allowed",
                "{member}: {preview_body}"
            );
        }
    }
    let foreign_export = send(
        &f.app,
        &format!("{ENGAGEMENTS}/{}/export", f.engagement),
        Some(&foreign),
        Some(json!({"workspaceId": other_workspace, "memberId": "operator"})),
    )
    .await;
    assert_eq!(foreign_export.status(), StatusCode::NOT_FOUND);
    assert_eq!(f.history(&foreign).await.0, StatusCode::NOT_FOUND);
    let foreign_preview = send(
        &f.app,
        &format!("{ENGAGEMENTS}/{}/export-preview", f.engagement),
        Some(&foreign),
        None,
    )
    .await;
    assert_eq!(foreign_preview.status(), StatusCode::NOT_FOUND);
    let foreign_preview_body = to_bytes(foreign_preview.into_body(), usize::MAX)
        .await
        .unwrap();
    let missing_preview = send(
        &f.app,
        &format!("{ENGAGEMENTS}/nonexistent-engagement/export-preview"),
        Some(&foreign),
        None,
    )
    .await;
    assert_eq!(missing_preview.status(), StatusCode::NOT_FOUND);
    let missing_preview_body = to_bytes(missing_preview.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(foreign_preview_body, missing_preview_body);
    assert_eq!(
        send(
            &f.app,
            &format!("{ENGAGEMENTS}/{}/exports", f.engagement),
            None,
            None
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            &f.app,
            &format!("{ENGAGEMENTS}/{}/export-preview", f.engagement),
            None,
            None
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );

    for (cookie, member) in [
        (&f.auditor, "auditor"),
        (&tester, "tester"),
        (&participant, "participant"),
    ] {
        assert_eq!(
            call(&f.app, KEYS, cookie, None).await.0,
            StatusCode::FORBIDDEN,
            "{member}"
        );
        let request =
            json!({"workspaceId": f.workspace, "memberId": member, "requestId": "rotate"});
        assert_eq!(
            call(&f.app, &format!("{KEYS}/rotate"), cookie, Some(request))
                .await
                .0,
            StatusCode::FORBIDDEN,
            "{member}"
        );
    }
    // Another workspace's operator sees and rotates only its own keys.
    let (status, theirs) = call(&f.app, KEYS, &foreign, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(theirs["keys"], json!([]));
    let request =
        json!({"workspaceId": f.workspace, "memberId": "operator", "requestId": "rotate"});
    assert_eq!(
        call(&f.app, &format!("{KEYS}/rotate"), &foreign, Some(request))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let ours: i64 =
        sqlx::query_scalar("SELECT count(*) FROM handoff_signing_keys WHERE workspace_id = $1")
            .bind(&f.workspace)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(ours, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn without_signing_set_up_no_package_is_exported() {
    let f = fixture(false).await;
    let (status, body, _) = f.export(&f.auditor, "auditor").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"error": "handoff_signing_not_configured"})
    );
    let request =
        json!({"workspaceId": f.workspace, "memberId": "operator", "requestId": "rotate"});
    assert_eq!(
        call(
            &f.app,
            &format!("{KEYS}/rotate"),
            &f.operator,
            Some(request)
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error": "handoff_signing_not_configured"})
        )
    );
    let (status, keys) = call(&f.app, KEYS, &f.operator, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(keys["configured"], false);
    let (status, history) = f.history(&f.operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(history["signingConfigured"], false);
    assert_eq!(history["exports"], json!([]));
    // Preview still works without signing configured and writes no export or key records.
    let (status, preview) = f.preview(&f.auditor).await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["restrictedExportClasses"], json!([]));
    assert_eq!(preview["sections"]["checks"], 1);
    assert_eq!(preview["sections"]["auditTeam"], 1);
    assert_eq!(preview["blocking"]["awaitingRedaction"], 0);
    let recorded: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_handoff_exports WHERE workspace_id = $1")
            .bind(&f.workspace)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(recorded, 0);
    let keys_recorded: i64 =
        sqlx::query_scalar("SELECT count(*) FROM handoff_signing_keys WHERE workspace_id = $1")
            .bind(&f.workspace)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(keys_recorded, 0);
    assert_eq!(f.events("audit_handoff_exported").await, 0);
}

/// Waits until `sessions` database sessions are queued behind a lock one of the sessions
/// `holders` holds, directly or behind another queued session, so the requests under test wait
/// on them.
async fn wait_for_blocked(pool: &PgPool, holders: &[i32], sessions: i64) {
    for _ in 0..200 {
        let blocked: i64 = sqlx::query_scalar(
            "WITH RECURSIVE queued (pid) AS (
                 SELECT pid FROM pg_stat_activity WHERE pg_blocking_pids(pid) && $1
                 UNION
                 SELECT waiting.pid FROM pg_stat_activity waiting
                 JOIN queued ON queued.pid = ANY (pg_blocking_pids(waiting.pid))
             )
             SELECT count(*) FROM queued",
        )
        .bind(holders)
        .fetch_one(pool)
        .await
        .unwrap();
        if blocked >= sessions {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("the requests never queued behind the held lock");
}

async fn backend(holder: &mut sqlx::PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(holder)
        .await
        .unwrap()
}

/// Starts two rotations by the fixture's operator and returns their handles.
fn rotate_twice(f: &Fixture) -> [tokio::task::JoinHandle<(StatusCode, Value)>; 2] {
    ["race-1", "race-2"].map(|request| {
        let app = f.app.clone();
        let cookie = f.operator.clone();
        let body =
            json!({"workspaceId": f.workspace, "memberId": "operator", "requestId": request});
        tokio::spawn(
            async move { call(&app, &format!("{KEYS}/rotate"), &cookie, Some(body)).await },
        )
    })
}

async fn keys_created_by_operators(f: &Fixture) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM handoff_signing_keys
         WHERE workspace_id = $1 AND created_by_member_id IS NOT NULL",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn two_rotations_at_once_each_rotate_and_record_one_event_per_key() {
    let f = fixture(true).await;
    let (status, _, _) = f.export(&f.operator, "operator").await;
    assert_eq!(status, StatusCode::OK);
    // Hold the active key so both rotations queue behind it, then let them run.
    let mut holder = f.pool.begin().await.unwrap();
    sqlx::query(
        "SELECT id FROM handoff_signing_keys WHERE workspace_id = $1 AND retired_at IS NULL FOR UPDATE",
    )
    .bind(&f.workspace)
    .fetch_one(&mut *holder)
    .await
    .unwrap();
    let pid = backend(&mut holder).await;
    let rotations = rotate_twice(&f);
    wait_for_blocked(&f.pool, &[pid], 2).await;
    holder.commit().await.unwrap();
    for rotation in rotations {
        let (status, body) = rotation.await.unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let inserted = keys_created_by_operators(&f).await;
    assert_eq!(inserted, 2);
    assert_eq!(f.events(KEY_ROTATED).await, inserted);
    assert_eq!(f.events(KEY_CREATED).await, 0);
}

/// Starts an export of the fixture's engagement by `member` and returns its handle.
fn spawn_export(f: &Fixture, member: &str) -> tokio::task::JoinHandle<(StatusCode, Vec<u8>)> {
    let app = f.app.clone();
    let cookie = if member == "operator" {
        f.operator.clone()
    } else {
        f.auditor.clone()
    };
    let path = format!("{ENGAGEMENTS}/{}/export", f.engagement);
    let body = f.binding(member);
    tokio::spawn(async move {
        let response = send(&app, &path, Some(&cookie), Some(body)).await;
        let status = response.status();
        (
            status,
            to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
    })
}

/// Inserts an uncommitted first key in `holder`, so whoever inserts the first key next waits.
async fn hold_first_key(f: &Fixture, holder: &mut sqlx::PgConnection) {
    sqlx::query(
        "INSERT INTO handoff_signing_keys (workspace_id, public_key, fingerprint, sealed_private_key)
         VALUES ($1, $2, 'held', '\\x00')",
    )
    .bind(&f.workspace)
    .bind(vec![0_u8; 32])
    .execute(holder)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_rotation_racing_the_first_export_rotates_the_key_the_export_creates() {
    let f = fixture(true).await;
    // One session holds the workspace row operator writes lock, another an uncommitted first key.
    // The first export queues before the rotation.
    let mut workspace = f.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM workspaces WHERE id = $1 FOR NO KEY UPDATE")
        .bind(&f.workspace)
        .execute(&mut *workspace)
        .await
        .unwrap();
    let mut key = f.pool.begin().await.unwrap();
    hold_first_key(&f, &mut key).await;
    let holders = [backend(&mut workspace).await, backend(&mut key).await];
    let export = spawn_export(&f, "auditor");
    wait_for_blocked(&f.pool, &holders, 1).await;
    let rotation = {
        let app = f.app.clone();
        let cookie = f.operator.clone();
        let body = json!({"workspaceId": f.workspace, "memberId": "operator", "requestId": "race"});
        tokio::spawn(
            async move { call(&app, &format!("{KEYS}/rotate"), &cookie, Some(body)).await },
        )
    };
    wait_for_blocked(&f.pool, &holders, 2).await;
    workspace.commit().await.unwrap();
    wait_for_blocked(&f.pool, &holders[1..], 2).await;
    key.rollback().await.unwrap();
    let (status, bytes) = export.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    let (status, body) = rotation.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    let keys: Vec<(bool, bool, String)> = sqlx::query_as(
        "SELECT created_by_member_id IS NULL, retired_at IS NULL, fingerprint
         FROM handoff_signing_keys WHERE workspace_id = $1 ORDER BY id",
    )
    .bind(&f.workspace)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    let exported = manifest(&bytes).signing_key.fingerprint;
    assert_eq!(keys.len(), 2, "{keys:?}");
    assert_eq!(keys[0], (true, false, exported));
    assert_eq!((keys[1].0, keys[1].1), (false, true));
    assert_eq!(f.events(KEY_ROTATED).await, 1);
    assert_eq!(f.events(KEY_CREATED).await, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn two_first_exports_at_once_sign_with_one_key() {
    let f = fixture(true).await;
    let mut holder = f.pool.begin().await.unwrap();
    hold_first_key(&f, &mut holder).await;
    let pid = backend(&mut holder).await;
    // The export finds no key and waits to insert one. The other export takes its transaction
    // directly, because this process would make its request wait for the first file. It finds no key
    // either, and must sign with the one the first export makes.
    let export = spawn_export(&f, "auditor");
    wait_for_blocked(&f.pool, &[pid], 1).await;
    let other = tokio::spawn(first_key(f.pool.clone(), secret(), f.workspace.clone()));
    wait_for_blocked(&f.pool, &[pid], 2).await;
    holder.rollback().await.unwrap();
    let (status, bytes) = export.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        manifest(&bytes).signing_key.fingerprint,
        fingerprint(&other.await.unwrap())
    );
    let (keys, linked): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(created_by_export_id) FROM handoff_signing_keys WHERE workspace_id = $1",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!((keys, linked), (1, 1));
    assert_eq!(f.events(KEY_CREATED).await, 0);
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_package_carries_repository_coverage_without_membership_state() {
    let f = fixture_with(true, true).await;
    let entry: i64 = sqlx::query_scalar(
        "INSERT INTO program_scope_entries
             (workspace_id, kind, name, description, created_by_member_id, request_id)
         VALUES ($1, 'system', 'Payments platform', 'The services that move money', 'operator', 'scope-1')
         RETURNING id",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO github_repositories
             (workspace_id, installation_id, repository_id, full_name, accessible, observed_at,
              decision, scope_entry_id, decided_name, decided_by_member_id, decided_at)
         VALUES ($1, 2, 101, 'northwind/payments-api', true, statement_timestamp(),
                 'selected', $2, 'northwind/payments-api', 'operator', statement_timestamp()),
                ($1, 2, 102, 'northwind/website', true, statement_timestamp(),
                 NULL, NULL, NULL, NULL, NULL)",
    )
    .bind(&f.workspace)
    .bind(entry)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, package, _) = f.export(&f.auditor, "auditor").await;
    assert_eq!(status, StatusCode::OK);
    let (_, handoff) = files(&package)
        .into_iter()
        .find(|(name, _)| name == HANDOFF_FILE)
        .unwrap();
    let handoff: Value = serde_json::from_slice(&handoff).unwrap();
    let repositories = &handoff["githubRepositories"];
    assert_eq!(
        repositories["rollUp"],
        json!({"complete": 0, "selected": 1, "notCovered": 1})
    );
    let decided_by = &repositories["repositories"][0]["decidedBy"];
    assert_eq!(decided_by["displayName"], "Priya Shah", "{repositories}");
    assert!(decided_by.get("active").is_none(), "{decided_by}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_package_carries_active_reports_without_membership_state() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let app = signed_app(state(&pool, None), Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let auditor = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    let tester = sign_in(&app, &pool, &workspace, "tester", Role::Tester, None).await;
    name(&pool, &workspace, "operator", "Priya Shah").await;
    name(&pool, &workspace, "auditor", "Daniel Okafor").await;
    name(&pool, &workspace, "tester", "Samira Patel").await;

    let (status, finding) = call(
        &app,
        FINDINGS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "finding-1",
            "title": "Synthetic external assessment",
            "scope": "Fixture",
            "testerMemberId": "tester",
            "remediationOwnerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{finding}");
    let finding_id = finding["id"].as_str().unwrap();
    let finding_path = format!("{FINDINGS}/{finding_id}");

    let (status, report) = call(
        &app,
        &format!("{finding_path}/reports"),
        &tester,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "tester",
            "requestId": "report-1",
            "assessedOn": "2026-01-10",
            "outcome": "finding_confirmed",
            "documentReference": "fixture-1.pdf",
            "documentDigest": format!("sha256:{}", "a".repeat(64)),
            "summary": "Synthetic report",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{report}");

    let (status, created) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "northwind-report",
            "title": "Northwind report handoff",
            "reviewerMemberId": "auditor",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "selections": [{
                "kind": "report",
                "findingId": finding_id,
                "reportId": report["id"],
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let engagement = created["id"].as_str().unwrap().to_owned();
    let (status, released) = call(
        &app,
        &format!("{ENGAGEMENTS}/{engagement}/release"),
        &operator,
        Some(json!({"workspaceId": workspace, "memberId": "operator"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");

    let f = Fixture {
        app,
        pool,
        workspace,
        operator,
        auditor,
        engagement,
    };

    let expected_recorder = json!({"id": "tester", "displayName": "Samira Patel"});
    let assert_clean_package = |package: &[u8], fingerprint: &str| {
        let verified = verify(&mut std::io::Cursor::new(package), Some(fingerprint));
        assert!(verified.passed(), "{}", verified.render());
        let (_, handoff) = files(package)
            .into_iter()
            .find(|(name, _)| name == HANDOFF_FILE)
            .unwrap();
        let handoff: Value = serde_json::from_slice(&handoff).unwrap();
        let recorded_by = &handoff["reports"][0]["recordedBy"];
        assert_eq!(recorded_by, &expected_recorder, "{handoff}");
        assert!(recorded_by.get("active").is_none(), "{recorded_by}");
        assert_eq!(handoff, crate::people::without_status(&handoff));
    };

    let (status, reviewer_package, _) = f.export(&f.auditor, "auditor").await;
    assert_eq!(status, StatusCode::OK);
    let (status, history) = f.history(&f.auditor).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let fingerprint = history["signingFingerprint"].as_str().unwrap().to_owned();
    assert_clean_package(&reviewer_package, &fingerprint);

    let (status, operator_package, _) = f.export(&f.operator, "operator").await;
    assert_eq!(status, StatusCode::OK);
    assert_clean_package(&operator_package, &fingerprint);

    let removed = sqlx::query(
        "DELETE FROM workspace_members
         WHERE workspace_id = $1 AND member_id = 'tester'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    assert_eq!(removed.rows_affected(), 1);

    let (status, live) = call(&f.app, &finding_path, &f.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{live}");
    assert_eq!(live["reports"][0]["recordedBy"]["active"], false);

    let (status, after_removal, _) = f.export(&f.auditor, "auditor").await;
    assert_eq!(status, StatusCode::OK);
    assert_clean_package(&after_removal, &fingerprint);

    let (status, operator_after_removal, _) = f.export(&f.operator, "operator").await;
    assert_eq!(status, StatusCode::OK);
    assert_clean_package(&operator_after_removal, &fingerprint);
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", hex_lower(Sha256::digest(bytes)))
}

async fn send_raw(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let mut request = Request::builder()
        .method(method.clone())
        .uri(path)
        .header(header::COOKIE, cookie);
    if method != Method::GET {
        request = request.header(header::ORIGIN, ORIGIN);
    }
    if let Some(content_type) = content_type {
        request = request.header(header::CONTENT_TYPE, content_type);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

pub(super) async fn put_json(
    app: &Router,
    path: &str,
    cookie: &str,
    body: Value,
) -> (StatusCode, Value) {
    let (status, bytes) = send_raw(
        app,
        Method::PUT,
        path,
        cookie,
        Some("application/json"),
        body.to_string().into_bytes(),
    )
    .await;
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn upload_pdf_document(
    app: &Router,
    workspace: &str,
    cookie: &str,
    request_id: &str,
    title: &str,
    file_name: &str,
    bytes: &[u8],
) -> String {
    let uri = format!(
        "/api/documents?workspaceId={workspace}&memberId=operator&requestId={request_id}\
         &title={title}&classification=confidential&ownerMemberId=operator\
         &fileName={file_name}&sha256={}",
        sha256_prefixed(bytes)
    );
    let (status, body) = send_raw(
        app,
        Method::POST,
        &uri,
        cookie,
        Some("application/pdf"),
        bytes.to_vec(),
    )
    .await;
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status, StatusCode::CREATED, "{parsed}");
    parsed["document"]["id"].as_str().unwrap().to_owned()
}

async fn pin_document_version(
    app: &Router,
    workspace: &str,
    cookie: &str,
    control_id: &str,
    document_id: &str,
    evidence_on: &str,
    request_id: &str,
) -> String {
    let (status, body) = call(
        app,
        &format!("/api/controls/{control_id}/document-pins"),
        cookie,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": request_id,
            "expectedRevision": 1,
            "documentId": document_id,
            "version": 1,
            "evidenceOn": evidence_on,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["pin"]["id"].as_str().unwrap().to_owned()
}

async fn insert_check_with_observation(
    pool: &PgPool,
    workspace: &str,
    check_id: &str,
    checked_at: &str,
    observation_detail: &str,
) {
    sqlx::query(
        "INSERT INTO checks
             (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, 'Branch protection check', 'Synthetic check description',
                 'northwind/payments-api', $3::timestamptz, 'passed', 'change-approval')",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(checked_at)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO observations
             (workspace_id, id, check_id, label, detail, recorded_at, source)
         VALUES ($1, $2, $3, 'PR author', $4, $5::timestamptz,
                 'https://github.com/northwind/payments-api/pull/42')",
    )
    .bind(workspace)
    .bind(format!("obs-{check_id}"))
    .bind(check_id)
    .bind(observation_detail)
    .bind(checked_at)
    .execute(pool)
    .await
    .unwrap();
}

async fn tombstone_check(pool: &PgPool, workspace: &str, check_id: &str) {
    sqlx::query(
        "UPDATE review_evidence_receipts
         SET evidence = jsonb_build_object(
                 'tombstoned', true,
                 'originalDigest', evidence_revision_digest
             ),
             capture_digest = NULL,
             tombstoned_at = statement_timestamp()
         WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(workspace)
    .bind(check_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE checks
         SET tombstoned_at = statement_timestamp(),
             description = '[Deleted under retention]',
             repository = '[deleted]'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(check_id)
    .execute(pool)
    .await
    .unwrap();
}

async fn tombstone_document_version(pool: &PgPool, workspace: &str, document_id: &str) {
    sqlx::query(
        "UPDATE evidence_document_versions
         SET tombstoned_at = statement_timestamp(),
             file_name = '[deleted]'
         WHERE workspace_id = $1 AND document_id = $2 AND version = 1",
    )
    .bind(workspace)
    .bind(document_id.parse::<i64>().unwrap())
    .execute(pool)
    .await
    .unwrap();
}

/// Selects one incident with its restricted fields redacted, one change with a document the
/// package carries and one it leaves out, one vulnerability and one data subject request.
async fn select_operational_records(
    pool: &PgPool,
    workspace: &str,
    engagement: &str,
    carried_document: &str,
    withdrawn_document: &str,
) {
    for statement in [
        "WITH added AS (
           INSERT INTO incidents (workspace_id, reference, kind, title, description, severity,
             root_cause, detected_at, reported_at, reporter_member_id, owner_member_id,
             created_by_member_id, updated_by_member_id, request_id, request_digest)
           VALUES ($1, 'INC-1', 'security', 'Mail outage', 'Mail stopped', 'high',
             'Restricted root cause', now(), now(), 'operator', 'operator', 'operator',
             'operator', 'package-incident', decode(repeat('a', 64), 'hex'))
           RETURNING id)
         INSERT INTO audit_engagement_incidents
           (workspace_id, engagement_id, incident_id, pinned_by_member_id)
         SELECT $1, $2, id, 'operator' FROM added",
        "WITH added AS (
           INSERT INTO change_records
             (workspace_id, title, category, change_type, state, requester_member_id)
           VALUES ($1, 'Rotate mail keys', 'cloud-console-and-iam', 'standard', 'draft', 'operator')
           RETURNING id),
         linked AS (
           INSERT INTO change_record_evidence_documents
             (workspace_id, change_id, document_id, document_version, linked_by_member_id)
           SELECT $1, added.id, document.id::bigint, 1, 'operator'
           FROM added, unnest(ARRAY[$3, $4]) AS document (id))
         INSERT INTO audit_engagement_changes (workspace_id, engagement_id, change_id)
         SELECT $1, $2, id FROM added",
        "WITH added AS (
           INSERT INTO vulnerabilities (workspace_id, source, title, severity, severity_scale,
             found_at, due_date, policy_days_at_recording, owner_member_id, status,
             closed_timeliness, closed_at, closed_by_member_id, closure_evidence_document_id,
             created_by_member_id, updated_by_member_id)
           VALUES ($1, 'manual', 'Old TLS library', 'high', 'qualitative', now(),
             current_date + 30, 30, 'operator', 'fixed', 'on_time', now(), 'operator', $4::bigint,
             'operator', 'operator')
           RETURNING id),
         other AS (
           INSERT INTO audit_engagements (workspace_id, id, title, period_from, period_until,
             created_by_member_id, request_id, request_digest)
           VALUES ($1, 'other-engagement', 'Other engagement title', DATE '2026-01-01',
             DATE '2026-12-31', 'operator', 'other-engagement', decode(repeat('c', 64), 'hex'))
           RETURNING id),
         told AS (
           INSERT INTO vulnerability_history
             (workspace_id, vulnerability_id, kind, summary, actor_member_id)
           SELECT $1, added.id, line.kind, line.summary, 'operator'
           FROM added, (VALUES ('fixed', 'Marked fixed on time.'),
             ('reviewer_selected', 'Selected under ''Other engagement title''.'),
             ('reviewer_unselected', 'Removed from ''Other engagement title''.'))
             AS line (kind, summary))
         INSERT INTO vulnerability_reviewer_selections
           (workspace_id, vulnerability_id, engagement_id, selected_by_member_id)
         SELECT $1, added.id, engagement.id, 'operator'
         FROM added, (SELECT $2 AS id UNION ALL SELECT id FROM other) AS engagement",
        "WITH added AS (
           INSERT INTO data_subject_requests (workspace_id, requester_ref, received_on,
             intake_channel, processing_role, requester_type, request_types, summary,
             owner_member_id, initial_due_on, created_by_member_id, updated_by_member_id,
             request_id, request_digest)
           VALUES ($1, 'REQ-PRIVATE', current_date, 'email', 'controller', 'customer_user',
             ARRAY['erasure'], 'Private request', 'operator', current_date + 30, 'operator',
             'operator', 'package-dsr', decode(repeat('b', 64), 'hex'))
           RETURNING id)
         INSERT INTO audit_engagement_data_subject_requests
           (workspace_id, engagement_id, dsr_id, selected_by_member_id)
         SELECT $1, $2, id, 'operator' FROM added",
    ] {
        sqlx::query(statement)
            .bind(workspace)
            .bind(engagement)
            .bind(carried_document)
            .bind(withdrawn_document)
            .execute(pool)
            .await
            .unwrap();
    }
}

/// Every selected record has its file, and none holds what the audit team may not read.
fn assert_packaged_records(zip: &[u8], handoff: &Value, carried_document: &str) {
    let held = files(zip);
    let mut kinds = Vec::new();
    for record in handoff["records"].as_array().unwrap() {
        let (_, bytes) = held
            .iter()
            .find(|(name, _)| record["file"] == name.as_str())
            .unwrap();
        let text = std::str::from_utf8(bytes).unwrap();
        for withheld in [
            "contact@vendor.example",
            "Vendor contact",
            "Restricted root cause",
            "Other engagement title",
        ] {
            assert!(!text.contains(withheld), "{text}");
        }
        let kind = record["kind"].as_str().unwrap().to_owned();
        if kind == "change" {
            let record: Value = serde_json::from_slice(bytes).unwrap();
            let documents = record["evidenceDocuments"].as_array().unwrap();
            assert_eq!(documents.len(), 1, "{record}");
            assert_eq!(documents[0]["documentId"], carried_document);
        }
        if kind == "vulnerability" {
            let record: Value = serde_json::from_slice(bytes).unwrap();
            let closed = &record["vulnerability"];
            assert_eq!(closed["status"], "fixed", "{record}");
            assert_eq!(closed["closureEvidenceDocumentId"], Value::Null);
            assert_eq!(closed["closureEvidenceDocumentTitle"], Value::Null);
            assert_eq!(record["history"].as_array().unwrap().len(), 1, "{record}");
        }
        kinds.push(kind);
    }
    assert_eq!(kinds, ["vendor", "incident", "change", "vulnerability"]);
    for (name, bytes) in &held {
        assert!(
            !String::from_utf8_lossy(bytes).contains("REQ-PRIVATE"),
            "{name}"
        );
    }
}

fn assert_preview_matches_handoff(preview: &Value, handoff: &Value, expected_audit_team: usize) {
    let sections = preview["sections"].as_object().unwrap();
    assert_eq!(sections.len(), 29, "{preview}");
    let records = |kind: &str| {
        let listed = handoff["records"].as_array().unwrap().iter();
        listed.filter(|record| record["kind"] == kind).count()
    };
    let not_included = json!([{ "kind": "dataSubjectRequests", "count": 1 }]);
    assert_eq!(preview["notIncluded"], not_included, "{preview}");
    assert_eq!(handoff["notIncluded"], not_included, "{handoff}");

    let checks = handoff["checks"].as_array().unwrap();
    let active_checks = checks
        .iter()
        .filter(|check| {
            check.get("withdrawn").and_then(Value::as_bool) != Some(true)
                && check.get("tombstoned").and_then(Value::as_bool) != Some(true)
        })
        .count();
    let withdrawn_checks = checks
        .iter()
        .filter(|check| check.get("withdrawn").and_then(Value::as_bool) == Some(true))
        .count();
    let tombstoned_checks = checks
        .iter()
        .filter(|check| {
            check.get("tombstoned").and_then(Value::as_bool) == Some(true)
                && check.get("withdrawn").and_then(Value::as_bool) != Some(true)
        })
        .count();

    let reports = handoff["reports"].as_array().unwrap();
    let active_reports = reports
        .iter()
        .filter(|report| report.get("withdrawn").and_then(Value::as_bool) != Some(true))
        .count();
    let withdrawn_reports = reports
        .iter()
        .filter(|report| report.get("withdrawn").and_then(Value::as_bool) == Some(true))
        .count();
    // The title of a withdrawn report's finding stays out of the package.
    assert!(
        reports.iter().all(|report| {
            report.get("findingTitle").is_some() != (report["withdrawn"] == true)
        })
    );

    let doc_versions = handoff["documentVersions"].as_array().unwrap();
    let active_docs = doc_versions
        .iter()
        .filter(|doc| doc.get("file").is_some_and(Value::is_string))
        .count();
    let withdrawn_docs = doc_versions
        .iter()
        .filter(|doc| doc.get("withdrawnAt").is_some_and(Value::is_string))
        .count();
    let tombstoned_docs = doc_versions
        .iter()
        .filter(|doc| {
            doc.get("file").is_none()
                && doc.get("withdrawnAt").is_none_or(Value::is_null)
                && doc.get("tombstonedAt").is_some_and(Value::is_string)
        })
        .count();

    // A package without released populations leaves the list out.
    let populations = handoff
        .get("populations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let expected_sections = json!({
        "checks": active_checks,
        "reports": active_reports,
        "documentVersions": active_docs,
        "controls": handoff
            .get("controls")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        "manualEvidence": handoff["manualEvidence"].as_array().unwrap().len(),
        "prowlerEvidence": handoff["prowlerEvidence"].as_array().unwrap().len(),
        "policies": handoff["policies"].as_array().unwrap().len(),
        "policyRosters": handoff["policyRosters"].as_array().unwrap().len(),
        "risks": handoff["risks"].as_array().unwrap().len(),
        "riskSnapshots": handoff["riskSnapshots"].as_array().unwrap().len(),
        "iso27001Soa": usize::from(handoff.get("iso27001Soa").is_some_and(|v| !v.is_null())),
        "applicabilityStatement": usize::from(
            handoff
                .get("applicabilityStatement")
                .is_some_and(|v| !v.is_null())
        ),
        "githubWindowSample": usize::from(
            handoff
                .get("githubWindowSample")
                .is_some_and(|v| !v.is_null())
        ),
        "githubRepositories": handoff["githubRepositories"]["repositories"]
            .as_array()
            .unwrap()
            .len(),
        "governanceRecords": handoff["governanceRecords"].as_array().unwrap().len(),
        "internalAudits": handoff["internalAudits"].as_array().unwrap().len(),
        "managementReviews": handoff["managementReviews"].as_array().unwrap().len(),
        "nonconformities": handoff["nonconformities"].as_array().unwrap().len(),
        "scopeEntries": handoff["engagement"]["scopeEntries"]
            .as_array()
            .unwrap()
            .len(),
        "feedback": handoff["feedback"].as_array().unwrap().len(),
        "auditTeam": handoff["auditTeam"].as_array().unwrap().len(),
        "populations": populations.len(),
        "populationSamples": populations
            .iter()
            .map(|population| population["sampleCount"].as_u64().unwrap())
            .sum::<u64>(),
        "requests": handoff.get("requests").and_then(Value::as_array).map_or(0, Vec::len),
        "vendors": records("vendor"),
        "incidents": records("incident"),
        "changes": records("change"),
        "vulnerabilities": records("vulnerability"),
        "requirementsNotApplicable": handoff
            .get("requirementsNotApplicable")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
    });
    assert_eq!(preview["sections"], expected_sections, "{preview}");
    assert_eq!(preview["sections"]["auditTeam"], expected_audit_team);
    assert_eq!(
        preview["redacted"],
        handoff["redactions"].as_array().unwrap().len()
    );
    assert_eq!(
        preview["omitted"],
        json!({
            "withdrawn": withdrawn_checks + withdrawn_reports + withdrawn_docs,
            "tombstoned": tombstoned_checks + tombstoned_docs,
        })
    );
    assert_eq!(preview["blocking"], json!({ "awaitingRedaction": 0 }));
    assert_eq!(preview["restrictedExportClasses"], json!([]));
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn export_preview_matches_exported_handoff_package_and_reports_blocking_redactions() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let dir = TempDir::new().unwrap();
    let store = EvidenceStore::create(dir.path().join("evidence")).unwrap();
    let github = Some(Arc::new(github_connection(&workspace)));
    let app = signed_app(
        state_with_store(&pool, Some(store), github),
        Path::new("unused"),
    );

    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let approver = sign_in(&app, &pool, &workspace, "approver", Role::Operator, None).await;
    let auditor = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    let _removed_auditor = sign_in(
        &app,
        &pool,
        &workspace,
        "removed-auditor",
        Role::Reviewer,
        None,
    )
    .await;
    let tester = sign_in(&app, &pool, &workspace, "tester", Role::Tester, None).await;
    let _participant = sign_in(
        &app,
        &pool,
        &workspace,
        "participant",
        Role::Participant,
        None,
    )
    .await;
    for (member, display_name) in [
        ("operator", "Priya Shah"),
        ("approver", "Marcus Lee"),
        ("auditor", "Daniel Okafor"),
        ("removed-auditor", "Mina Kaya"),
        ("tester", "Samira Patel"),
        ("participant", "Alex Chen"),
    ] {
        name(&pool, &workspace, member, display_name).await;
    }

    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let period_from = today.checked_sub_days(Days::new(30)).unwrap();
    let period_until = today.checked_add_days(Days::new(2)).unwrap();
    let mid = today.checked_sub_days(Days::new(15)).unwrap();
    let mid_date = mid.to_string();
    let mid_ts = format!("{mid}T12:00:00Z");
    let window_from = format!("{mid}T00:00:00Z");
    let window_until = format!("{}T00:00:00Z", mid.checked_add_days(Days::new(1)).unwrap());
    let next_year = today.checked_add_days(Days::new(365)).unwrap().to_string();

    // 1. Program scope entry (1) and GitHub installation repositories (2: 1 selected + 1 undecided).
    let (status, scope_resp) = call(
        &app,
        "/api/program/scope",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-scope-1",
            "kind": "system",
            "name": "Payments platform",
            "description": "Core payment services",
            "inScopeFrom": period_from,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scope_resp}");
    let scope_entry_id = scope_resp["entry"]["id"].as_str().unwrap().to_owned();
    let scope_entry_num: i64 = scope_entry_id.parse().unwrap();
    sqlx::query(
        "INSERT INTO github_repositories
             (workspace_id, installation_id, repository_id, full_name, accessible, observed_at,
              decision, scope_entry_id, decided_name, decided_by_member_id, decided_at)
         VALUES ($1, 2, 101, 'northwind/payments-api', true, statement_timestamp(),
                 'selected', $2, 'northwind/payments-api', 'operator', statement_timestamp()),
                ($1, 2, 102, 'northwind/website', true, statement_timestamp(),
                 NULL, NULL, NULL, NULL, NULL)",
    )
    .bind(&workspace)
    .bind(scope_entry_num)
    .execute(&pool)
    .await
    .unwrap();

    // 2. Control, manual evidence (1), Prowler evidence (1), applicability statement (1).
    let (status, control_resp) = call(
        &app,
        "/api/controls",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-ctrl-1",
            "title": "Change approval control",
            "objective": "Ensure production changes are independently reviewed.",
            "scope": "Production",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": next_year,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control_resp}");
    let control_id = control_resp["control"]["id"].as_str().unwrap().to_owned();

    let (status, manual_resp) = call(
        &app,
        &format!("/api/controls/{control_id}/manual-evidence"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-manual-1",
            "expectedRevision": 1,
            "title": "Custodian quarterly signoff",
            "documentReference": "custodian-signoff.pdf",
            "documentDigest": sha256_prefixed(b"manual-evidence-fixture"),
            "evidenceOn": mid_date,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{manual_resp}");
    let manual_id = manual_resp["evidence"]["id"].as_str().unwrap().to_owned();

    let prowler_id: String = sqlx::query_scalar(
        "INSERT INTO control_prowler_evidence
             (workspace_id, control_id, control_revision, scanner_version, account_id, check_id,
              resource_id, observed_at, source_digest, reported_verdict, reported_coverage,
              submitted_by_member_id, request_id)
         VALUES ($1, $2, 1, '5.53.0', '111122223333', 's3_account_level_public_access_blocks',
                 'arn:aws:s3:us-east-1:111122223333:account', $3::text::timestamptz,
                 $4, 'pass', 'partial', 'operator', 'preview-prowler-1')
         RETURNING id::text",
    )
    .bind(&workspace)
    .bind(control_id.parse::<i64>().unwrap())
    .bind(&mid_ts)
    .bind(sha256_prefixed(b"prowler-source-fixture"))
    .fetch_one(&pool)
    .await
    .unwrap();

    let (status, stmt_resp) = call(
        &app,
        "/api/program/applicability-statements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-stmt-1",
            "title": "Preview Applicability Statement",
            "entries": [{ "controlId": control_id, "controlRevision": 1 }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{stmt_resp}");
    let statement_id = stmt_resp["statement"]["id"].as_str().unwrap().to_owned();

    // 3. Document versions (4): normal active, redacted+tombstoned, unredacted tombstoned, withdrawn.
    let doc_normal_bytes = format!("%PDF-1.7 normal doc {workspace}").into_bytes();
    let doc_red_orig_bytes = format!("%PDF-1.7 redacted original {workspace}").into_bytes();
    let doc_red_copy_bytes = format!("%PDF-1.7 redacted derivative {workspace}").into_bytes();
    let doc_unred_tomb_bytes = format!("%PDF-1.7 unredacted tomb {workspace}").into_bytes();
    let doc_withdrawn_bytes = format!("%PDF-1.7 withdrawn doc {workspace}").into_bytes();

    let doc_normal = upload_pdf_document(
        &app,
        &workspace,
        &operator,
        "preview-doc-1",
        "NormalDoc",
        "normal.pdf",
        &doc_normal_bytes,
    )
    .await;
    let pin_normal = pin_document_version(
        &app,
        &workspace,
        &operator,
        &control_id,
        &doc_normal,
        &mid_date,
        "preview-pin-1",
    )
    .await;

    let doc_red_tomb = upload_pdf_document(
        &app,
        &workspace,
        &operator,
        "preview-doc-2",
        "RedactedTombDoc",
        "redacted-orig.pdf",
        &doc_red_orig_bytes,
    )
    .await;
    let pin_red_tomb = pin_document_version(
        &app,
        &workspace,
        &operator,
        &control_id,
        &doc_red_tomb,
        &mid_date,
        "preview-pin-2",
    )
    .await;
    let doc_red_uri = format!(
        "/api/documents/{doc_red_tomb}/versions/1/redactions?workspaceId={workspace}\
         &memberId=operator&requestId=preview-doc-red-1&fileName=redacted-copy.pdf\
         &sha256={}&redactedFields=email&reason=Mask%20email",
        sha256_prefixed(&doc_red_copy_bytes)
    );
    let (status, doc_red_raw) = send_raw(
        &app,
        Method::POST,
        &doc_red_uri,
        &operator,
        Some("application/pdf"),
        doc_red_copy_bytes,
    )
    .await;
    let doc_red_resp: Value = serde_json::from_slice(&doc_red_raw).unwrap();
    assert_eq!(status, StatusCode::CREATED, "{doc_red_resp}");
    let doc_red_id: i64 = doc_red_resp["redaction"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let doc_unred_tomb = upload_pdf_document(
        &app,
        &workspace,
        &operator,
        "preview-doc-3",
        "UnredactedTombDoc",
        "tomb.pdf",
        &doc_unred_tomb_bytes,
    )
    .await;
    let pin_unred_tomb = pin_document_version(
        &app,
        &workspace,
        &operator,
        &control_id,
        &doc_unred_tomb,
        &mid_date,
        "preview-pin-3",
    )
    .await;

    let doc_withdrawn = upload_pdf_document(
        &app,
        &workspace,
        &operator,
        "preview-doc-4",
        "WithdrawnDoc",
        "withdrawn.pdf",
        &doc_withdrawn_bytes,
    )
    .await;
    let pin_withdrawn = pin_document_version(
        &app,
        &workspace,
        &operator,
        &control_id,
        &doc_withdrawn,
        &mid_date,
        "preview-pin-4",
    )
    .await;

    // 4. Checks (5): normal active (also GitHub window sample), redacted active,
    //    redacted+tombstoned, unredacted tombstoned, withdrawn (+tombstoned for precedence).
    let gh_check_id = capture(&pool, &workspace, 701, Some(&mid_ts)).await;
    let chk_normal_sel = check_selection(&app, &operator, &gh_check_id).await;
    sqlx::query(
        "INSERT INTO github_collection_checkpoints (workspace_id, installation_id, repository_id)
         VALUES ($1, 2, 800) ON CONFLICT DO NOTHING",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let gh_run_id: String = sqlx::query_scalar(
        "INSERT INTO github_collection_runs
             (workspace_id, installation_id, repository_id, window_from, window_until,
              captured, check_ids, failure)
         VALUES ($1, 2, 800, $2::text::timestamptz, $3::text::timestamptz, 1, $4, NULL)
         RETURNING id::text",
    )
    .bind(&workspace)
    .bind(&window_from)
    .bind(&window_until)
    .bind(std::slice::from_ref(&gh_check_id))
    .fetch_one(&pool)
    .await
    .unwrap();

    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-redacted",
        &mid_ts,
        "secret.active@example.com approved change",
    )
    .await;
    let chk_redacted_sel = check_selection(&app, &operator, "chk-redacted").await;
    let (status, chk_red_resp) = call(
        &app,
        &format!(
            "/api/checks/chk-redacted/revisions/{}/redactions",
            chk_redacted_sel["evidenceRevisionDigest"].as_str().unwrap()
        ),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-chk-red-1",
            "redactedFields": ["observations.detail", "repository"],
            "reason": "Mask author email",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{chk_red_resp}");
    let chk_red_id: i64 = chk_red_resp["redaction"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-redacted-tomb",
        &mid_ts,
        "secret.tomb@example.com approved change",
    )
    .await;
    let chk_red_tomb_sel = check_selection(&app, &operator, "chk-redacted-tomb").await;
    let (status, chk_red_tomb_resp) = call(
        &app,
        &format!(
            "/api/checks/chk-redacted-tomb/revisions/{}/redactions",
            chk_red_tomb_sel["evidenceRevisionDigest"].as_str().unwrap()
        ),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-chk-red-2",
            "redactedFields": ["observations.detail", "repository"],
            "reason": "Mask author email before retention",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{chk_red_tomb_resp}");
    let chk_red_tomb_id: i64 = chk_red_tomb_resp["redaction"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-unred-tomb",
        &mid_ts,
        "unredacted tombstoned receipt",
    )
    .await;
    let chk_unred_tomb_sel = check_selection(&app, &operator, "chk-unred-tomb").await;

    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-withdrawn",
        &mid_ts,
        "withdrawn check receipt",
    )
    .await;
    let chk_withdrawn_sel = check_selection(&app, &operator, "chk-withdrawn").await;

    // 5. External reports (2): 1 active, 1 withdrawn.
    let (status, finding_resp) = call(
        &app,
        FINDINGS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-finding-1",
            "title": "External assessment",
            "scope": "Fixture",
            "testerMemberId": "tester",
            "remediationOwnerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{finding_resp}");
    let finding_id = finding_resp["id"].as_str().unwrap().to_owned();

    let (status, rep_active) = call(
        &app,
        &format!("{FINDINGS}/{finding_id}/reports"),
        &tester,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "tester",
            "requestId": "preview-rep-1",
            "assessedOn": mid_date,
            "outcome": "finding_confirmed",
            "documentReference": "active-report.pdf",
            "documentDigest": sha256_prefixed(b"active-report"),
            "summary": "Active external report",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rep_active}");
    let rep_active_id = rep_active["id"].as_str().unwrap().to_owned();

    let (status, finding_withdrawn_resp) = call(
        &app,
        FINDINGS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-finding-2",
            "title": "Superseded external assessment",
            "scope": "Fixture",
            "testerMemberId": "tester",
            "remediationOwnerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{finding_withdrawn_resp}");
    let finding_withdrawn_id = finding_withdrawn_resp["id"].as_str().unwrap().to_owned();

    let (status, rep_withdrawn) = call(
        &app,
        &format!("{FINDINGS}/{finding_withdrawn_id}/reports"),
        &tester,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "tester",
            "requestId": "preview-rep-2",
            "assessedOn": mid_date,
            "outcome": "finding_confirmed",
            "documentReference": "withdrawn-report.pdf",
            "documentDigest": sha256_prefixed(b"withdrawn-report"),
            "summary": "Withdrawn external report",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rep_withdrawn}");
    let rep_withdrawn_id = rep_withdrawn["id"].as_str().unwrap().to_owned();

    // 6. Policy version (1) and policy roster (1).
    let (status, pol_resp) = call(
        &app,
        "/api/program/policies",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-pol-create",
            "title": "Change Management Policy",
            "content": "All production changes require review.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pol_resp}");
    let policy_id = pol_resp["revision"]["policyId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, pol_rev) = call(
        &app,
        &format!("/api/program/policies/{policy_id}/revisions/1/review"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-pol-review",
            "decision": "approved",
            "reason": "Approved for preview test.",
            "singleOperator": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pol_rev}");
    let (status, pol_pub) = call(
        &app,
        &format!("/api/program/policies/{policy_id}/revisions/1/publish"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-pol-publish",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pol_pub}");
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1",
    )
    .bind(&workspace)
    .bind(policy_id.parse::<i64>().unwrap())
    .bind(period_from)
    .execute(&pool)
    .await
    .unwrap();
    let (status, round_resp) = call(
        &app,
        &format!("/api/program/policies/{policy_id}/distribution/rounds"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-pol-round",
            "trigger": "initial",
            "memberIds": ["participant"],
            "dueDays": 14,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round_resp}");

    // 7. Risk (1), risk snapshot (1), and approved ISO 27001 SoA (1).
    let (status, risk_resp) = call(
        &app,
        "/api/program/risks",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-risk-1",
            "title": "Backup exposure",
            "riskStatement": "Unencrypted backup snapshot risk.",
            "ownerMemberId": "operator",
            "likelihood": "low",
            "impact": "medium",
            "treatment": {
                "strategy": "mitigate",
                "rationale": "Encrypt all snapshots."
            },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{risk_resp}");
    let risk_id = risk_resp["risk"]["id"].as_str().unwrap().to_owned();

    let (status, snap_resp) = call(
        &app,
        "/api/program/risks/snapshots",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-snap-1",
            "title": "Q1 Risk Snapshot",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{snap_resp}");
    let risk_snapshot_id = snap_resp["snapshot"]["id"].as_str().unwrap().to_owned();

    let (status, soa_draft) = call(
        &app,
        "/api/iso-27001/soa-versions",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-soa-1",
            "title": "ISO 27001 SoA v1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{soa_draft}");
    let soa_id = soa_draft["version"]["id"].as_str().unwrap().to_owned();
    let (status, soa_decided) = put_json(
        &app,
        &format!("/api/iso-27001/soa-versions/{soa_id}"),
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "entries": [{
                "annexACode": "A.5.1",
                "applicable": true,
                "implementationStatus": "implemented",
            }],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{soa_decided}");
    let (status, soa_approved) = call(
        &app,
        &format!("/api/iso-27001/soa-versions/{soa_id}/approve"),
        &approver,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "preview-soa-approve",
            "expectedRevision": 2,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{soa_approved}");

    // 8. Governance records: internal audit (1), management review (1), nonconformity (1).
    let (status, audit_resp) = call(
        &app,
        "/api/internal-audits",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-ia-1",
            "title": "ISO 27001 Internal Audit",
            "scope": "Change management",
            "criteria": "ISO/IEC 27001:2022",
            "frameworkCodes": ["iso-iec-27001:2022"],
            "plannedDate": mid_date,
            "auditorName": "Nadia Okafor",
            "auditorAffiliation": "Independent Assurance",
            "independenceNote": "Independent auditor.",
            "auditedControlIds": [&control_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{audit_resp}");
    let internal_audit_id = audit_resp["audit"]["id"].as_str().unwrap().to_owned();

    let (status, mr_resp) = call(
        &app,
        "/api/management-reviews",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-mr-1",
            "title": "Q1 Management Review",
            "reviewDate": mid_date,
            "attendees": [
                { "memberId": "operator", "name": "Priya Shah", "roleTitle": "ISMS Manager" }
            ],
            "inputs": [
                { "key": "prior_actions", "status": "addressed", "summary": "Closed prior actions." }
            ],
            "internalAuditIds": [&internal_audit_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mr_resp}");
    let management_review_id = mr_resp["review"]["id"].as_str().unwrap().to_owned();

    let (status, nc_resp) = call(
        &app,
        "/api/nonconformities",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-nc-1",
            "sourceKind": "review",
            "managementReviewId": &management_review_id,
            "title": "Late access review",
            "description": "Quarterly review missed target date.",
            "severity": "high",
            "ownerMemberId": "operator",
            "discoveredOn": mid_date,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{nc_resp}");
    let nonconformity_id = nc_resp["nonconformity"]["id"].as_str().unwrap().to_owned();

    // 9. Vendor (1), with a contact the package must leave out.
    let (status, vendor_resp) = call(
        &app,
        "/api/vendors",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-vendor-1",
            "name": "Courier Mail",
            "service": "Transactional email",
            "ownerMemberId": "operator",
            "dataShared": "none",
            "processingRole": "none",
            "country": "Ireland",
            "contacts": [{ "name": "Vendor contact", "email": "contact@vendor.example" }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{vendor_resp}");
    let vendor_id = vendor_resp["vendor"]["id"].as_str().unwrap().to_owned();

    let (status, obligation) = call(
        &app,
        "/api/governance",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-obligation",
            "kind": "obligation",
            "title": "Annual service review",
            "source": "Service agreement",
            "requirement": "Review service availability annually",
            "ownerMemberId": "operator",
            "linkedIds": [control_id],
            "details": {
                "status": "active",
                "obligationKind": "contractual",
                "owedTo": "Customer",
                "nextReview": today.to_string()
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{obligation}");

    // 10. Create engagement holding all sections, attach risk + GitHub window sample,
    //     invite & remove second reviewer, release, bind redactions, withdraw & tombstone, record feedback.
    let (status, created) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-eng-1",
            "governancePins": [{"id": obligation["id"], "revision": obligation["revision"]}],
            "title": "Comprehensive preview parity audit",
            "reviewerMemberId": "auditor",
            "periodFrom": period_from,
            "periodUntil": period_until,
            "accessStartsOn": period_from,
            "accessEndsOn": "2999-12-31",
            "selections": [
                chk_normal_sel,
                chk_redacted_sel,
                chk_red_tomb_sel,
                chk_unred_tomb_sel,
                chk_withdrawn_sel,
                { "kind": "report", "findingId": finding_id, "reportId": rep_active_id },
                { "kind": "report", "findingId": finding_withdrawn_id, "reportId": rep_withdrawn_id },
            ],
            "documentVersionSelections": [
                { "controlId": control_id, "pinId": pin_normal },
                { "controlId": control_id, "pinId": pin_red_tomb },
                { "controlId": control_id, "pinId": pin_unred_tomb },
                { "controlId": control_id, "pinId": pin_withdrawn },
            ],
            "manualEvidenceSelections": [
                { "controlId": control_id, "manualEvidenceId": manual_id },
            ],
            "prowlerEvidenceSelections": [
                { "controlId": control_id, "controlRevision": 1, "prowlerEvidenceId": prowler_id },
            ],
            "policyVersionSelections": [
                { "policyId": policy_id, "revision": 1 },
            ],
            "policyRosterSelections": [
                { "policyId": policy_id, "revision": 1, "asOfOn": today.to_string() },
            ],
            "riskSnapshotIds": [risk_snapshot_id],
            "iso27001SoaVersionId": soa_id,
            "applicabilityStatementId": statement_id,
            "internalAuditIds": [internal_audit_id],
            "managementReviewIds": [management_review_id],
            "nonconformityIds": [nonconformity_id],
            "scopeEntryIds": [scope_entry_id],
            "vendorIds": [vendor_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let eng_id = created["id"].as_str().unwrap().to_owned();

    let (status, added_risk) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/evidence"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "riskIds": [risk_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{added_risk}");

    let (status, pinned_window) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/github-window-sample"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "collectionRunId": gh_run_id,
            "samples": [{
                "checkId": gh_check_id,
                "evidenceRevisionDigest": chk_normal_sel["evidenceRevisionDigest"],
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pinned_window}");

    let (status, invited) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/reviewers"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-invite-second",
            "person": { "kind": "member", "memberId": "removed-auditor" },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{invited}");

    let (status, released) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/release"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");

    let (status, removed) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/reviewers/removed-auditor/remove"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{removed}");

    // Bind per-record redactions for the 2 redacted checks and 1 redacted doc version.
    for (check_id, redaction_id) in [
        ("chk-redacted", chk_red_id),
        ("chk-redacted-tomb", chk_red_tomb_id),
    ] {
        sqlx::query(
            "UPDATE audit_engagement_checks
             SET redaction_id = $4
             WHERE workspace_id = $1 AND engagement_id = $2 AND check_id = $3",
        )
        .bind(&workspace)
        .bind(&eng_id)
        .bind(check_id)
        .bind(redaction_id)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "UPDATE audit_engagement_document_versions
         SET redaction_id = $4
         WHERE workspace_id = $1 AND engagement_id = $2 AND document_id = $3",
    )
    .bind(&workspace)
    .bind(&eng_id)
    .bind(doc_red_tomb.parse::<i64>().unwrap())
    .bind(doc_red_id)
    .execute(&pool)
    .await
    .unwrap();

    // An exception on the redacted check accepts one person, whom the record names by email.
    sqlx::query(
        "INSERT INTO connector_check_records
             (workspace_id, check_id, provider, rule_id, rule_version, target_id, target_name,
              coverage, coverage_reasons, record)
         VALUES ($1, 'chk-redacted', 'okta', 'rule', '1', 'org', 'org', 'complete', '{}', $2)",
    )
    .bind(&workspace)
    .bind(json!({ "hrSource": "people_joins", "failingResources": [
        { "id": "iam-user/secret.active@example.com", "name": "secret.active@example.com" }
    ] }))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO check_exception_proposals
             (workspace_id, check_id, evidence_revision_digest, owner_member_id, reason, expires_at,
              proposed_by_member_id, request_id, accepted_resources)
         VALUES ($1, 'chk-redacted', $2, 'operator', 'Synthetic reason',
                 statement_timestamp() + interval '30 days', 'operator', 'redacted-exception',
                 ARRAY['iam-user/secret.active@example.com'])",
    )
    .bind(&workspace)
    .bind(chk_redacted_sel["evidenceRevisionDigest"].as_str().unwrap())
    .execute(&pool)
    .await
    .unwrap();

    // A resource named after a person was left out of the redacted check.
    sqlx::query(
        "WITH listed AS (
             INSERT INTO assets (workspace_id, kind, provider, source, provider_id, name, state,
                                 details, first_seen_at, last_seen_at, changed_at)
             VALUES ($1, 'system', 'aws', 'example', 'trial', 'secret-left-out-db', 'active', '{}',
                     now(), now(), now())
             RETURNING id
         ), decided AS (
             INSERT INTO asset_events (workspace_id, asset_id, at, event, after, member_id)
             SELECT $1, id, now(), 'left_out_of_tests', '{\"reason\": \"A trial.\"}', 'operator'
             FROM listed
             RETURNING asset_id, id
         )
         INSERT INTO connector_check_left_out (workspace_id, check_id, asset_id, event_id)
         SELECT $1, 'chk-redacted', asset_id, id FROM decided",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // The check was judged by a people list a member confirmed by hand.
    sqlx::query(
        "INSERT INTO people_list_confirmations
             (workspace_id, reason, confirmed_by_member_id, confirmed_at, ends_at)
         VALUES ($1, 'Checked with payroll.', 'operator', '2000-01-01', '2999-01-01')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // The check's test was marked as not applicable.
    sqlx::query(
        "INSERT INTO test_applicability_decisions
             (workspace_id, rule_id, applies, reason, decided_by_member_id)
         VALUES ($1, 'rule', false, 'The product is not in use.', 'operator')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // Withdraw 1 check, 1 report, and 1 document version via real HTTP routes.
    let (status, w_chk) = call(
        &app,
        &format!(
            "{ENGAGEMENTS}/{eng_id}/checks/chk-withdrawn/revisions/{}/withdraw",
            chk_withdrawn_sel["evidenceRevisionDigest"]
                .as_str()
                .unwrap()
        ),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-w-chk",
            "reason": "Withdrawn from audit scope",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{w_chk}");

    let (status, w_rep) = call(
        &app,
        &format!(
            "{ENGAGEMENTS}/{eng_id}/findings/{finding_withdrawn_id}/reports/{rep_withdrawn_id}/withdraw"
        ),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "preview-w-rep",
            "reason": "Report superseded",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{w_rep}");

    let (status, w_doc) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/documents/{doc_withdrawn}/versions/1/withdraw"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "reason": "Document superseded",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{w_doc}");

    // Tombstone originals: redacted+tombstoned check (stays active+redacted), unredacted
    // tombstoned records (omitted.tombstoned), and withdrawn+tombstoned records (withdrawn
    // precedence -> omitted.withdrawn). The redacted document's original is tombstoned right
    // after the verified ZIP pass below.
    tombstone_check(&pool, &workspace, "chk-redacted-tomb").await;
    tombstone_check(&pool, &workspace, "chk-unred-tomb").await;
    tombstone_check(&pool, &workspace, "chk-withdrawn").await;
    tombstone_document_version(&pool, &workspace, &doc_unred_tomb).await;
    tombstone_document_version(&pool, &workspace, &doc_withdrawn).await;

    // Record 2 feedback events (1 disposition + 1 follow-up) as the active lead reviewer.
    let (status, disp) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/feedback"),
        &auditor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "preview-fb-1",
            "action": "disposition",
            "selection": chk_normal_sel,
            "disposition": "accepted",
            "rationale": "Change approval verified.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{disp}");

    let (status, follow_up) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/feedback"),
        &auditor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "preview-fb-2",
            "action": "follow_up",
            "selection": chk_normal_sel,
            "prompt": "Confirm deployment ticket ID.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{follow_up}");

    select_operational_records(&pool, &workspace, &eng_id, &doc_normal, &doc_withdrawn).await;

    let (status, detail) = call(&app, &format!("{ENGAGEMENTS}/{eng_id}"), &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["vendorIds"], json!([vendor_id]));

    let f = Fixture {
        app,
        pool,
        workspace,
        operator,
        auditor,
        engagement: eng_id,
    };

    // The auditor's screen names the resource left out of the redacted check by its ID alone.
    let (status, redacted_check) = call(
        &f.app,
        &format!(
            "{ENGAGEMENTS}/{}/checks/chk-redacted/revisions/{}",
            f.engagement,
            chk_redacted_sel["evidenceRevisionDigest"].as_str().unwrap()
        ),
        &f.auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{redacted_check}");
    let left_out = &redacted_check["basis"]["leftOut"][0];
    assert!(left_out["assetId"].is_string(), "{redacted_check}");
    assert_eq!(left_out["name"], left_out["assetId"]);
    assert!(left_out.get("reason").is_none(), "{left_out}");

    // 11. Preview as operator and reviewer BEFORE any export; confirm read-only (zero writes).
    let (status, op_preview) = f.preview(&f.operator).await;
    assert_eq!(status, StatusCode::OK, "{op_preview}");
    let (status, rev_preview) = f.preview(&f.auditor).await;
    assert_eq!(status, StatusCode::OK, "{rev_preview}");

    let export_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_handoff_exports WHERE workspace_id = $1")
            .bind(&f.workspace)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    let key_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM handoff_signing_keys WHERE workspace_id = $1")
            .bind(&f.workspace)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(export_rows, 0);
    assert_eq!(key_rows, 0);
    assert_eq!(f.events("audit_handoff_exported").await, 0);
    assert_eq!(f.events("document_downloaded").await, 0);

    // 12. Export as operator and as reviewer, verify both signed ZIPs, and check exact parity!
    let (status, op_zip, _) = f.export(&f.operator, "operator").await;
    assert_eq!(status, StatusCode::OK);
    let (status, rev_zip, _) = f.export(&f.auditor, "auditor").await;
    assert_eq!(status, StatusCode::OK);

    let (status, history) = f.history(&f.operator).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let fingerprint = history["signingFingerprint"].as_str().unwrap().to_owned();

    for (preview, zip, expected_team) in [
        (&op_preview, &op_zip, 2usize),
        (&rev_preview, &rev_zip, 1usize),
    ] {
        let verified = verify(&mut Cursor::new(zip), Some(&fingerprint));
        assert!(verified.passed(), "{}", verified.render());
        assert!(
            verified
                .render()
                .contains("not in this package: 1 data subject request."),
            "{}",
            verified.render()
        );
        let (_, handoff_bytes) = files(zip)
            .into_iter()
            .find(|(name, _)| name == HANDOFF_FILE)
            .unwrap();
        let handoff: Value = serde_json::from_slice(&handoff_bytes).unwrap();
        assert_preview_matches_handoff(preview, &handoff, expected_team);
        assert_packaged_records(zip, &handoff, &doc_normal);
        // Beside the redacted copy the exception numbers the accepted person: the ID has the name.
        let packaged = String::from_utf8_lossy(&handoff_bytes);
        assert!(packaged.contains("Resource 1"));
        assert!(!packaged.contains("secret.active@example.com"));
        assert!(!packaged.contains("secret-left-out-db"));
        assert!(!packaged.contains("A trial."));
        // The package names who decided, without whether they still belong to the workspace.
        let decided = handoff["checks"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|check| check.get("basis"))
            .collect::<Vec<_>>();
        assert_eq!(decided.len(), 1);
        assert_eq!(
            decided[0]["leftOut"][0]["name"], decided[0]["leftOut"][0]["assetId"],
            "{}",
            decided[0]
        );
        let confirmation = &decided[0]["peopleList"]["confirmation"];
        assert_eq!(confirmation["reason"], "Checked with payroll.");
        assert_eq!(confirmation["confirmedBy"]["id"], "operator");
        assert!(confirmation["confirmedBy"].get("active").is_none());
        let decision = &decided[0]["applicability"]["decisions"][0];
        assert_eq!(decision["reason"], "The product is not in use.");
        assert_eq!(decision["decidedBy"]["id"], "operator");
        assert!(decision["decidedBy"].get("active").is_none());
        let shared = &handoff["governanceRecords"][0];
        assert_eq!(shared["id"], obligation["id"]);
        assert_eq!(shared["revision"], obligation["revision"]);
        assert_eq!(shared["links"], json!([]));
    }

    // Spot-check exact fixture expectations: 3 active checks, 1 active report, 2 active docs,
    // 3 redacted, 3 withdrawn (precedence over tombstone), 2 tombstoned, 2 feedback, 2 GitHub repos.
    assert_eq!(op_preview["sections"]["governanceRecords"], 1);
    assert_eq!(op_preview["sections"]["checks"], 3);
    assert_eq!(op_preview["sections"]["reports"], 1);
    assert_eq!(op_preview["sections"]["documentVersions"], 2);
    assert_eq!(op_preview["sections"]["githubRepositories"], 2);
    assert_eq!(op_preview["sections"]["feedback"], 2);
    assert_eq!(op_preview["redacted"], 3);
    assert_eq!(op_preview["omitted"]["withdrawn"], 3);
    assert_eq!(op_preview["omitted"]["tombstoned"], 2);
    assert_eq!(op_preview["sections"]["auditTeam"], 2);
    assert_eq!(rev_preview["sections"]["auditTeam"], 1);

    // Tombstone the redacted document's original and verify both preview parity and offline
    // verification of the exported ZIP (redacted derivative stays active and verifies offline).
    tombstone_document_version(&f.pool, &f.workspace, &doc_red_tomb).await;
    let (status, post_tomb_preview) = f.preview(&f.operator).await;
    assert_eq!(status, StatusCode::OK, "{post_tomb_preview}");
    let (status, post_tomb_zip, _) = f.export(&f.operator, "operator").await;
    assert_eq!(status, StatusCode::OK);
    let post_tomb_verified = verify(&mut Cursor::new(&post_tomb_zip), Some(&fingerprint));
    assert!(
        post_tomb_verified.passed(),
        "{}",
        post_tomb_verified.render()
    );
    let (_, post_tomb_handoff_bytes) = files(&post_tomb_zip)
        .into_iter()
        .find(|(name, _)| name == HANDOFF_FILE)
        .unwrap();
    let post_tomb_handoff: Value = serde_json::from_slice(&post_tomb_handoff_bytes).unwrap();
    assert_preview_matches_handoff(&post_tomb_preview, &post_tomb_handoff, 2);
    assert_eq!(post_tomb_preview["sections"]["documentVersions"], 2);
    assert_eq!(post_tomb_preview["redacted"], 3);
    assert_eq!(post_tomb_preview["omitted"]["tombstoned"], 2);

    // 13. Restrict check_receipts + document_versions -> normal check + normal doc await redaction!
    let (status, restricted) = put_json(
        &f.app,
        &format!("{ENGAGEMENTS}/{}/export-restrictions", f.engagement),
        &f.operator,
        json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "restrictedExportClasses": ["check_receipts", "document_versions"],
            "reason": "Require redacted copies for export",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{restricted}");

    for (cookie, expected_team) in [(&f.operator, 2), (&f.auditor, 1)] {
        let (status, blocked_preview) = f.preview(cookie).await;
        assert_eq!(status, StatusCode::OK, "{blocked_preview}");
        let classes = blocked_preview["restrictedExportClasses"]
            .as_array()
            .unwrap();
        assert_eq!(classes.len(), 2, "{blocked_preview}");
        assert!(classes.contains(&json!("check_receipts")));
        assert!(classes.contains(&json!("document_versions")));
        assert_eq!(blocked_preview["blocking"]["awaitingRedaction"], 2);
        assert_eq!(blocked_preview["sections"]["checks"], 2);
        assert_eq!(blocked_preview["sections"]["documentVersions"], 1);
        assert_eq!(blocked_preview["redacted"], 3);
        assert_eq!(blocked_preview["omitted"]["withdrawn"], 3);
        assert_eq!(blocked_preview["omitted"]["tombstoned"], 2);
        assert_eq!(blocked_preview["sections"]["auditTeam"], expected_team);
    }

    let (status, conflict_body, _) = f.export(&f.operator, "operator").await;
    assert_eq!(status, StatusCode::CONFLICT);
    let conflict_json: Value = serde_json::from_slice(&conflict_body).unwrap();
    assert_eq!(
        conflict_json["error"], "redacted_derivative_required",
        "{conflict_json}"
    );
    assert_eq!(
        conflict_json["missing"].as_array().unwrap().len(),
        2,
        "{conflict_json}"
    );
}

/// Re-signs a real exported package archive with a test key after mutating its manifest,
/// `handoff.json`, and entry list, returning the new ZIP bytes and signing key fingerprint.
fn resign_exported_package(
    exported_zip: &[u8],
    workspace: &str,
    mutate: impl FnOnce(&mut Value, &mut Value, &mut Vec<(String, Vec<u8>)>),
) -> (Vec<u8>, String) {
    let signing_secret = secret();
    let key = test_key(&signing_secret, workspace);
    let fp = fingerprint(&key.public_key);

    let mut entries = files(exported_zip);
    let manifest_pos = entries
        .iter()
        .position(|(name, _)| name == MANIFEST_FILE)
        .unwrap();
    let handoff_pos = entries
        .iter()
        .position(|(name, _)| name == HANDOFF_FILE)
        .unwrap();
    let mut manifest_json: Value = serde_json::from_slice(&entries[manifest_pos].1).unwrap();
    let mut handoff_json: Value = serde_json::from_slice(&entries[handoff_pos].1).unwrap();

    mutate(&mut manifest_json, &mut handoff_json, &mut entries);

    let new_handoff = serde_json::to_vec(&handoff_json).unwrap();
    let handoff_pos = entries
        .iter()
        .position(|(name, _)| name == HANDOFF_FILE)
        .unwrap();
    entries[handoff_pos].1 = new_handoff.clone();

    let files_array = manifest_json["files"].as_array_mut().unwrap();
    let handoff_entry = files_array
        .iter_mut()
        .find(|file| file["path"] == HANDOFF_FILE)
        .unwrap();
    handoff_entry["size"] = json!(new_handoff.len() as u64);
    handoff_entry["sha256"] = json!(sha256_hex(&new_handoff));
    manifest_json["signingKey"]["publicKey"] =
        json!(base64::engine::general_purpose::STANDARD.encode(&key.public_key));
    manifest_json["signingKey"]["fingerprint"] = json!(fp);

    manifest_json["mlDsaSigningKey"]["publicKey"] =
        json!(base64::engine::general_purpose::STANDARD.encode(&key.ml_dsa_public_key));
    manifest_json["mlDsaSigningKey"]["fingerprint"] = json!(
        open_compliance_audit::handoff_package::manifest::fingerprint(&key.ml_dsa_public_key)
    );
    let new_manifest = serde_json::to_vec_pretty(&manifest_json).unwrap();
    entries
        .iter_mut()
        .find(|(name, _)| name == "manifest.ml-dsa-65.sig")
        .unwrap()
        .1 = key
        .sign_ml_dsa(&signing_secret, workspace, &new_manifest)
        .unwrap();
    let new_signature = key.sign(&signing_secret, workspace, &new_manifest).unwrap();
    let manifest_pos = entries
        .iter()
        .position(|(name, _)| name == MANIFEST_FILE)
        .unwrap();
    let sig_pos = entries
        .iter()
        .position(|(name, _)| name == "manifest.sig")
        .unwrap();
    entries[manifest_pos].1 = new_manifest;
    entries[sig_pos].1 = new_signature;

    (archive(&entries), fp)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn tombstoned_document_redacted_copy_verifies_offline_while_original_and_withdrawn_fail() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let dir = TempDir::new().unwrap();
    let store = EvidenceStore::create(dir.path().join("evidence")).unwrap();
    let app = signed_app(
        state_with_store(&pool, Some(store.clone()), None),
        Path::new("unused"),
    );

    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let auditor = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    name(&pool, &workspace, "operator", "Priya Shah").await;
    name(&pool, &workspace, "auditor", "Daniel Okafor").await;

    let (status, control_resp) = call(
        &app,
        "/api/controls",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "tomb-red-ctrl",
            "title": "Access review control",
            "objective": "Review privileged access quarterly.",
            "scope": "Production",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": "2027-01-01",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control_resp}");
    let control_id = control_resp["control"]["id"].as_str().unwrap().to_owned();

    let original_bytes =
        format!("%PDF-1.7 original with secret.user@example.com {workspace}").into_bytes();
    let redacted_bytes = format!("%PDF-1.7 redacted copy with [REDACTED] {workspace}").into_bytes();
    let withdrawn_bytes = format!("%PDF-1.7 withdrawn document {workspace}").into_bytes();

    let doc_redacted = upload_pdf_document(
        &app,
        &workspace,
        &operator,
        "tomb-red-doc-1",
        "AccessReviewRedacted",
        "access-review-original.pdf",
        &original_bytes,
    )
    .await;
    let pin_redacted = pin_document_version(
        &app,
        &workspace,
        &operator,
        &control_id,
        &doc_redacted,
        "2026-01-15",
        "tomb-red-pin-1",
    )
    .await;

    let doc_withdrawn = upload_pdf_document(
        &app,
        &workspace,
        &operator,
        "tomb-red-doc-2",
        "AccessReviewWithdrawn",
        "access-review-withdrawn.pdf",
        &withdrawn_bytes,
    )
    .await;
    let pin_withdrawn = pin_document_version(
        &app,
        &workspace,
        &operator,
        &control_id,
        &doc_withdrawn,
        "2026-01-15",
        "tomb-red-pin-2",
    )
    .await;

    // Create an immutable redacted copy before retention tombstones the original.
    let redaction_uri = format!(
        "/api/documents/{doc_redacted}/versions/1/redactions?workspaceId={workspace}\
         &memberId=operator&requestId=tomb-red-copy-1&fileName=access-review-redacted.pdf\
         &sha256={}&redactedFields=email&reason=Mask%20reviewer%20email",
        sha256_prefixed(&redacted_bytes)
    );
    let (status, redaction_raw) = send_raw(
        &app,
        Method::POST,
        &redaction_uri,
        &operator,
        Some("application/pdf"),
        redacted_bytes.clone(),
    )
    .await;
    let redaction_resp: Value = serde_json::from_slice(&redaction_raw).unwrap();
    assert_eq!(status, StatusCode::CREATED, "{redaction_resp}");

    // Create and release a restricted engagement pinning both document versions.
    let (status, created) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "tomb-red-eng-1",
            "title": "Tombstoned redacted document handoff",
            "reviewerMemberId": "auditor",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "restrictedExportClasses": ["document_versions"],
            "selections": [],
            "documentVersionSelections": [
                { "controlId": control_id, "pinId": pin_redacted },
                { "controlId": control_id, "pinId": pin_withdrawn },
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let eng_id = created["id"].as_str().unwrap().to_owned();

    let (status, released) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/release"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");

    // Withdraw the second document version via the real route.
    let (status, withdrawn_resp) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/documents/{doc_withdrawn}/versions/1/withdraw"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "reason": "Superseded before handoff",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{withdrawn_resp}");

    // Tombstone the first document's original and remove its original blob from EvidenceStore.
    tombstone_document_version(&pool, &workspace, &doc_redacted).await;
    store.remove(&sha256_hex(&original_bytes)).await.unwrap();

    let f = Fixture {
        app,
        pool,
        workspace: workspace.clone(),
        operator,
        auditor,
        engagement: eng_id,
    };

    // Export a real signed package carrying the redacted copy of the tombstoned document.
    let (status, exported_zip, _) = f.export(&f.auditor, "auditor").await;
    assert_eq!(status, StatusCode::OK);
    let (status, history) = f.history(&f.auditor).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let real_fp = history["signingFingerprint"].as_str().unwrap().to_owned();

    let exported_files = files(&exported_zip);
    let (_, handoff_bytes) = exported_files
        .iter()
        .find(|(name, _)| name == HANDOFF_FILE)
        .unwrap();
    let handoff: Value = serde_json::from_slice(handoff_bytes).unwrap();
    let doc_versions = handoff["documentVersions"].as_array().unwrap();
    let redacted_idx = doc_versions
        .iter()
        .position(|doc| doc["documentId"] == doc_redacted)
        .unwrap();
    let withdrawn_idx = doc_versions
        .iter()
        .position(|doc| doc["documentId"] == doc_withdrawn)
        .unwrap();
    let redacted_doc_path = doc_versions[redacted_idx]["file"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(doc_versions[redacted_idx]["tombstonedAt"].is_string());
    assert_eq!(doc_versions[redacted_idx]["redacted"], json!(true));
    assert!(doc_versions[withdrawn_idx]["withdrawnAt"].is_string());
    assert!(doc_versions[withdrawn_idx].get("file").is_none());

    // 1. Passing case: real exported package with tombstoned original + redacted copy verifies
    //    both through `verify` and through the `verify-handoff` CLI entry point.
    let report = verify(&mut Cursor::new(&exported_zip), Some(&real_fp));
    assert!(report.passed(), "{}", report.render());
    assert!(
        report
            .verified
            .iter()
            .any(|line| line.contains("redaction: 1 redacted derivative(s) verified")),
        "{}",
        report.render()
    );
    let exported_path = dir.path().join("redacted-tombstone.zip");
    std::fs::write(&exported_path, &exported_zip).unwrap();
    assert_eq!(
        verify_command(&[
            exported_path.to_str().unwrap().to_owned(),
            "--fingerprint".to_owned(),
            real_fp.clone(),
        ]),
        0
    );

    // 2. Failing case: tombstoned original's file placed in the package instead of the redacted copy.
    let orig_path = document_path(&doc_redacted, 1, "access-review-original.pdf");
    let orig_hex = sha256_hex(&original_bytes);
    let orig_prefixed = sha256_prefixed(&original_bytes);
    let (tombstoned_original_zip, resigned_fp) = resign_exported_package(
        &exported_zip,
        &workspace,
        |manifest_json, handoff_json, entries| {
            let section = manifest_json["sections"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|section| section["name"] == "redaction")
                .unwrap();
            section["status"] = json!("notSelected");
            section.as_object_mut().unwrap().remove("note");

            let files_array = manifest_json["files"].as_array_mut().unwrap();
            files_array.retain(|file| file["path"] != redacted_doc_path);
            files_array.push(json!({
                "path": orig_path,
                "size": original_bytes.len() as u64,
                "sha256": orig_hex,
            }));

            entries.retain(|(name, _)| name != &redacted_doc_path);
            entries.push((orig_path.clone(), original_bytes.clone()));

            handoff_json["redactions"] = json!([]);
            let doc = handoff_json["documentVersions"][redacted_idx]
                .as_object_mut()
                .unwrap();
            doc.remove("redacted");
            doc.remove("redaction");
            doc.remove("originalDigest");
            doc.remove("redactedDigest");
            doc.remove("redactedFields");
            doc.insert("digest".to_owned(), json!(orig_prefixed));
            doc.insert("file".to_owned(), json!(orig_path));
        },
    );
    let original_report = verify(
        &mut Cursor::new(&tombstoned_original_zip),
        Some(&resigned_fp),
    );
    assert!(!original_report.passed(), "{}", original_report.render());
    assert!(
        original_report.problems.iter().any(|line| {
            line.contains(&format!("documentVersions[{redacted_idx}]"))
                && line.contains("is withdrawn or tombstoned and must not carry a file payload")
        }),
        "{}",
        original_report.render()
    );
    let original_zip_path = dir.path().join("original-tombstone.zip");
    std::fs::write(&original_zip_path, &tombstoned_original_zip).unwrap();
    assert_eq!(
        verify_command(&[
            original_zip_path.to_str().unwrap().to_owned(),
            "--fingerprint".to_owned(),
            resigned_fp,
        ]),
        1
    );

    // 3. Failing case: tombstoned original's bytes packed with a redaction entry whose
    //    redactedDigest equals originalDigest (same bytes under the redacted filename).
    let (disguised_original_zip, disguised_fp) = resign_exported_package(
        &exported_zip,
        &workspace,
        |manifest_json, handoff_json, entries| {
            let files_array = manifest_json["files"].as_array_mut().unwrap();
            let doc_entry = files_array
                .iter_mut()
                .find(|file| file["path"] == redacted_doc_path)
                .unwrap();
            doc_entry["size"] = json!(original_bytes.len() as u64);
            doc_entry["sha256"] = json!(orig_hex);

            let (_, doc_bytes) = entries
                .iter_mut()
                .find(|(name, _)| name == &redacted_doc_path)
                .unwrap();
            *doc_bytes = original_bytes.clone();

            handoff_json["redactions"][0]["redactedDigest"] = json!(orig_prefixed);
            handoff_json["documentVersions"][redacted_idx]["digest"] = json!(orig_prefixed);
            handoff_json["documentVersions"][redacted_idx]["redactedDigest"] = json!(orig_prefixed);
            handoff_json["documentVersions"][redacted_idx]["redaction"]["redactedDigest"] =
                json!(orig_prefixed);
        },
    );
    let disguised_report = verify(
        &mut Cursor::new(&disguised_original_zip),
        Some(&disguised_fp),
    );
    assert!(!disguised_report.passed(), "{}", disguised_report.render());
    assert!(
        disguised_report.problems.iter().any(|line| {
            line.contains(&format!("documentVersions[{redacted_idx}]"))
                && line.contains("is withdrawn or tombstoned and must not carry a file payload")
        }),
        "{}",
        disguised_report.render()
    );

    // 4. Failing case: withdrawn version carrying its file still fails.
    let withdrawn_path = document_path(&doc_withdrawn, 1, "access-review-withdrawn.pdf");
    let withdrawn_hex = sha256_hex(&withdrawn_bytes);
    let (withdrawn_with_file_zip, withdrawn_fp) = resign_exported_package(
        &exported_zip,
        &workspace,
        |manifest_json, handoff_json, entries| {
            manifest_json["files"].as_array_mut().unwrap().push(json!({
                "path": withdrawn_path,
                "size": withdrawn_bytes.len() as u64,
                "sha256": withdrawn_hex,
            }));
            entries.push((withdrawn_path.clone(), withdrawn_bytes.clone()));
            handoff_json["documentVersions"][withdrawn_idx]["file"] = json!(withdrawn_path);
        },
    );
    let withdrawn_report = verify(
        &mut Cursor::new(&withdrawn_with_file_zip),
        Some(&withdrawn_fp),
    );
    assert!(!withdrawn_report.passed(), "{}", withdrawn_report.render());
    assert!(
        withdrawn_report.problems.iter().any(|line| {
            line.contains(&format!("documentVersions[{withdrawn_idx}]"))
                && line.contains("is withdrawn or tombstoned and must not carry a file payload")
        }),
        "{}",
        withdrawn_report.render()
    );
}
