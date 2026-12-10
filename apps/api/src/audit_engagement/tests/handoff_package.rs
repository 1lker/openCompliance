use base64::Engine;
use sha2::{Digest, Sha256};

use super::*;
use std::sync::Arc;

use crate::{
    github_routes::Connection,
    github_transport::{AppCredentials, GitHubTransport},
    handoff_package::{
        format::HANDOFF_FILE,
        signed_app,
        signing::{KEY_CREATED, KEY_ROTATED},
        test_support::{files, manifest},
        verify::verify,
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

fn state(pool: &PgPool, github: Option<Arc<Connection>>) -> AppState {
    AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: github.map(|connection| connection as Arc<dyn std::any::Any + Send + Sync>),
    }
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
    let first_digest = format!("sha256:{:x}", Sha256::digest(&files(&first)[0].1));
    assert_eq!(header.as_deref(), Some(first_digest.as_str()));
    assert_eq!(first_manifest.exported_by.member_id, "auditor");
    assert_eq!(
        first_manifest.exported_by.display_name.as_deref(),
        Some("Daniel Okafor")
    );
    assert_eq!(first_manifest.engagement.state_at_export, "open");
    // The server created the first key for this export; no member is named as its creator.
    assert_eq!(f.events(KEY_CREATED).await, 0);

    let (status, history) = f.history(&f.auditor).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let fingerprint = history["signingFingerprint"].as_str().unwrap().to_owned();
    assert_eq!(fingerprint, first_manifest.signing_key.fingerprint);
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
        "SELECT sealed_private_key FROM handoff_signing_keys WHERE workspace_id = $1",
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
    let recorded: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_handoff_exports WHERE workspace_id = $1")
            .bind(&f.workspace)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(recorded, 0);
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
    let exports = ["operator", "auditor"].map(|member| spawn_export(&f, member));
    wait_for_blocked(&f.pool, &[pid], 2).await;
    holder.rollback().await.unwrap();
    let mut fingerprints = Vec::new();
    for export in exports {
        let (status, bytes) = export.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        fingerprints.push(manifest(&bytes).signing_key.fingerprint);
    }
    assert_eq!(fingerprints[0], fingerprints[1]);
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
