use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{DateTime, Duration, Utc};
use open_compliance_connectors::{
    connector_contract::Provider,
    device_roster::{self, Device, DevicePosture, Platform, Roster, Setting},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::Preset,
    control_register::tests::{ORIGIN, sign_in},
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const DEVICES: &str = "/api/program/devices";
const MINE: &str = "/api/devices/mine";
const STATE: &str = "/api/devices/mine/statement";
const STATEMENTS: &str = "/api/program/device-statements";
const ASK: &str = "/api/program/device-statements/asking";

struct Fixture {
    pool: PgPool,
    app: Router,
    workspace: String,
    /// Priya: compliance manager, who reads every device.
    priya: String,
    /// Sam: a participant with an encrypted Mac.
    sam: String,
    /// Lee: a participant with an unencrypted laptop.
    lee: String,
    /// Rita: an outside reviewer.
    rita: String,
}

fn router(pool: &PgPool) -> Router {
    crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    )
}

async fn member(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    id: &str,
    name: &str,
    role: Role,
    presets: &[Preset],
) -> String {
    let cookie = sign_in(pool, app, workspace, id, role).await;
    if role == Role::Operator {
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(workspace)
        .bind(id)
        .bind(presets)
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name, contact_email)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (workspace_id, member_id)
         DO UPDATE SET display_name = EXCLUDED.display_name, contact_email = EXCLUDED.contact_email",
    )
    .bind(workspace)
    .bind(id)
    .bind(name)
    .bind(format!("{id}@example.com"))
    .execute(pool)
    .await
    .unwrap();
    cookie
}

async fn fixture() -> Fixture {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let priya = member(
        &pool,
        &app,
        &workspace,
        "priya",
        "Priya Shah",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let sam = member(
        &pool,
        &app,
        &workspace,
        "sam",
        "Sam Ito",
        Role::Participant,
        &[],
    )
    .await;
    let lee = member(
        &pool,
        &app,
        &workspace,
        "lee",
        "Lee Park",
        Role::Participant,
        &[],
    )
    .await;
    let rita = member(
        &pool,
        &app,
        &workspace,
        "rita",
        "Rita Auditor",
        Role::Reviewer,
        &[],
    )
    .await;
    Fixture {
        pool,
        app,
        workspace,
        priya,
        sam,
        lee,
        rita,
    }
}

impl Fixture {
    async fn get(&self, path: &str, cookie: &str) -> (StatusCode, Value) {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .header(header::COOKIE, cookie)
                    .header(header::ORIGIN, ORIGIN)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn put(&self, path: &str, member: &str, cookie: &str, mut body: Value) -> StatusCode {
        body["workspaceId"] = json!(self.workspace);
        body["memberId"] = json!(member);
        self.app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(path)
                    .header(header::COOKIE, cookie)
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    }

    async fn record(
        &self,
        provider: Provider,
        as_of: DateTime<Utc>,
        devices: &[(&str, Option<&str>, Option<bool>)],
    ) {
        let roster = Roster {
            as_of,
            complete: true,
            devices: devices
                .iter()
                .map(|(id, _, _)| Device {
                    id: (*id).to_owned(),
                    serial_number: Some(format!("SN-{id}")),
                    hostname: Some(format!("{id}-laptop")),
                    entra_device_id: None,
                    platform: Platform::Macos,
                    source_platform: Some("macOS".to_owned()),
                })
                .collect(),
        };
        let postures: Vec<DevicePosture> = devices
            .iter()
            .map(|(id, email, encrypted)| DevicePosture {
                device_id: (*id).to_owned(),
                user_email: email.map(str::to_owned),
                disk_encrypted: *encrypted,
                screen_lock: Some(true),
                firewall: Some(true),
                antivirus: Some(true),
                reportable: vec![Setting::ScreenLock, Setting::Firewall, Setting::Antivirus],
                outdated: Vec::new(),
                needs_setup: Vec::new(),
                left_out: Vec::new(),
                os_version: Some("15.2".to_owned()),
                last_seen_at: Some(as_of),
            })
            .collect();
        let mut tx = self.pool.begin().await.unwrap();
        device_roster::record_with_postures(&mut tx, &self.workspace, provider, &roster, &postures)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
}

fn names(page: &Value) -> Vec<String> {
    page["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|device| device["name"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_participant_reads_only_their_own_devices() {
    let fixture = fixture().await;
    fixture
        .record(
            Provider::Kandji,
            Utc::now(),
            &[
                ("sam-mac", Some("sam@example.com"), Some(true)),
                ("lee-mac", Some("lee@example.com"), Some(false)),
            ],
        )
        .await;

    let (status, mine) = fixture.get(MINE, &fixture.sam).await;
    assert_eq!(status, StatusCode::OK, "{mine}");
    assert_eq!(names(&mine), ["sam-mac-laptop"]);
    assert_eq!(mine["devices"][0]["standing"], "meets");

    let (status, mine) = fixture.get(MINE, &fixture.rita).await;
    assert_eq!(status, StatusCode::OK, "{mine}");
    assert_eq!(mine["devices"], serde_json::json!([]));

    let (status, refused) = fixture.get(DEVICES, &fixture.lee).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused, serde_json::json!({ "error": "role_not_allowed" }));

    // What people state about their own computer: only once asked, never beside a managed computer,
    // read by the person and program management alone, and never as a device or a met check.
    let (summary, stated) = (
        fixture.get(DEVICES, &fixture.priya).await.1["summary"].clone(),
        json!({
            "platform": "macos", "diskEncryption": "yes", "screenLock": "yes",
            "updates": "unsure", "malwareProtection": "no",
        }),
    );
    let state = |member: &'static str, cookie: String| {
        let (fixture, stated) = (&fixture, stated.clone());
        async move { fixture.put(STATE, member, &cookie, stated).await }
    };
    fixture
        .record(
            Provider::Kandji,
            Utc::now(),
            &[("sam-mac", Some("sam@example.com"), Some(true))],
        )
        .await;
    assert_eq!(
        state("lee", fixture.lee.clone()).await,
        StatusCode::NOT_FOUND
    );
    let asking = json!({ "asking": true });
    assert_eq!(
        fixture.put(ASK, "lee", &fixture.lee, asking.clone()).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        fixture.put(ASK, "priya", &fixture.priya, asking).await,
        StatusCode::NO_CONTENT
    );
    let work = |cookie: String| {
        let fixture = &fixture;
        async move {
            let (status, work) = fixture.get("/api/my-work", &cookie).await;
            assert_eq!(status, StatusCode::OK, "{work}");
            work.to_string().contains("\"kind\":\"device_statement\"")
        }
    };
    assert!(work(fixture.lee.clone()).await);
    assert!(!work(fixture.sam.clone()).await);
    assert_eq!(
        state("lee", fixture.lee.clone()).await,
        StatusCode::NO_CONTENT
    );
    assert!(!work(fixture.lee.clone()).await);
    assert_eq!(
        state("sam", fixture.sam.clone()).await,
        StatusCode::NOT_FOUND
    );
    // A read of the device manager that failed leaves Sam managed.
    let mut tx = fixture.pool.begin().await.unwrap();
    let failed = Roster {
        as_of: Utc::now(),
        complete: false,
        devices: Vec::new(),
    };
    device_roster::record_with_postures(
        &mut tx,
        &fixture.workspace,
        Provider::Kandji,
        &failed,
        &[],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(!work(fixture.sam.clone()).await);
    assert_eq!(
        state("sam", fixture.sam.clone()).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        fixture.get(DEVICES, &fixture.priya).await.1["summary"]["meets"],
        0
    );
    fixture
        .record(
            Provider::Kandji,
            Utc::now(),
            &[("sam-mac", Some("sam@example.com"), Some(true))],
        )
        .await;
    assert_eq!(
        state("rita", fixture.rita.clone()).await,
        StatusCode::FORBIDDEN
    );
    let (_, mine) = fixture.get(MINE, &fixture.lee).await;
    assert_eq!(mine["devices"], json!([]));
    assert_eq!(
        mine["ownComputer"]["statement"]["malwareProtection"], "no",
        "{mine}"
    );
    for cookie in [&fixture.lee, &fixture.rita] {
        assert_eq!(
            fixture.get(STATEMENTS, cookie).await.0,
            StatusCode::FORBIDDEN
        );
    }
    let (_, all) = fixture.get(STATEMENTS, &fixture.priya).await;
    let listed: Vec<_> = all["people"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["person"]["displayName"].as_str().unwrap(),
                entry["statement"].is_null(),
            )
        })
        .collect();
    assert_eq!(listed, [("Lee Park", false), ("Priya Shah", true)], "{all}");
    assert_eq!(
        fixture.get(DEVICES, &fixture.priya).await.1["summary"]["meets"],
        summary["meets"]
    );
    // A new answer keeps the one before it, for the person and program management.
    assert_eq!(
        state("lee", fixture.lee.clone()).await,
        StatusCode::NO_CONTENT
    );
    let (_, mine) = fixture.get(MINE, &fixture.lee).await;
    assert_eq!(
        mine["ownComputer"]["earlier"].as_array().unwrap().len(),
        1,
        "{mine}"
    );
    assert_eq!(mine["ownComputer"]["earlier"][0]["current"], false);
    // A statement that is over is asked for again, and reads as late.
    sqlx::query(
        "WITH since AS (
             UPDATE device_statement_askable SET askable_since = now() - interval '91 days'
             WHERE workspace_id = $1)
         UPDATE device_statements SET stated_at = now() - interval '91 days', renew_on = current_date - 1
         WHERE workspace_id = $1",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();
    assert!(work(fixture.lee.clone()).await);
    let (_, all) = fixture.get(STATEMENTS, &fixture.priya).await;
    assert_eq!(all["people"][0]["overdue"], true, "{all}");
    assert_eq!(all["people"][0]["statement"]["current"], false, "{all}");
    // Nobody is late on the day they can be asked again: Sam once the device manager is gone, Lee after
    // an exclusion, however long ago the workspace began to ask.
    sqlx::query("DELETE FROM device_rosters WHERE workspace_id = $1")
        .bind(&fixture.workspace)
        .execute(&fixture.pool)
        .await
        .unwrap();
    for change in [
        "INSERT INTO policy_directory_exclusions (workspace_id, person_id, reason, excluded_by_member_id)
         SELECT workspace_id, id, 'On leave', 'priya' FROM policy_directory_people
         WHERE workspace_id = $1 AND member_id = 'lee'",
        "UPDATE policy_directory_exclusions SET ended_at = now(), ended_by_member_id = 'priya'
         WHERE workspace_id = $1",
    ] {
        sqlx::query(change)
            .bind(&fixture.workspace)
            .execute(&fixture.pool)
            .await
            .unwrap();
        crate::devices::statements::sweep_workspace(&fixture.pool, &fixture.workspace)
            .await
            .unwrap();
    }
    let (_, all) = fixture.get(STATEMENTS, &fixture.priya).await;
    let due = (Utc::now().date_naive() + Duration::days(14)).to_string();
    let mut asked_again = 0;
    for entry in all["people"].as_array().unwrap() {
        if entry["person"]["displayName"] != "Priya Shah" {
            assert_eq!(
                (&entry["overdue"], &entry["dueOn"]),
                (&json!(false), &json!(due)),
                "{all}"
            );
            asked_again += 1;
        }
    }
    assert_eq!(asked_again, 2, "{all}");
    // Stopping keeps the answers, and Activity keeps who started and who stopped.
    for _ in 0..2 {
        assert_eq!(
            fixture
                .put(ASK, "priya", &fixture.priya, json!({ "asking": false }))
                .await,
            StatusCode::NO_CONTENT
        );
    }
    let events: Vec<(String, String)> = sqlx::query_as(
        "SELECT kind, member_id FROM access_events
         WHERE workspace_id = $1 AND kind LIKE 'device_statements_%' ORDER BY id",
    )
    .bind(&fixture.workspace)
    .fetch_all(&fixture.pool)
    .await
    .unwrap();
    assert_eq!(
        events,
        ["requested", "stopped"]
            .map(|what| (format!("device_statements_{what}"), "priya".to_owned()))
    );
    let (_, all) = fixture.get(STATEMENTS, &fixture.priya).await;
    assert_eq!(all["people"].as_array().unwrap().len(), 1, "{all}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_device_of_an_incomplete_read_never_meets_its_checks() {
    let fixture = fixture().await;
    let then = Utc::now() - Duration::hours(2);
    fixture
        .record(
            Provider::Fleet,
            then,
            &[
                ("sam-mac", Some("sam@example.com"), Some(true)),
                ("lee-mac", Some("lee@example.com"), Some(false)),
            ],
        )
        .await;
    let mut tx = fixture.pool.begin().await.unwrap();
    device_roster::record_incomplete(&mut tx, &fixture.workspace, Provider::Fleet, Utc::now())
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let (status, page) = fixture.get(DEVICES, &fixture.priya).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["sources"][0]["complete"], false);
    let standings: Vec<&str> = page["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|device| device["standing"].as_str().unwrap())
        .collect();
    assert_eq!(standings, ["attention", "not_reported"]);
    assert_eq!(page["summary"]["meets"], 0);

    let (_, mine) = fixture.get(MINE, &fixture.sam).await;
    assert_eq!(mine["devices"][0]["standing"], "not_reported");
    assert_eq!(mine["devices"][0]["sourceComplete"], false);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn another_workspaces_devices_and_a_disconnected_source_are_not_listed() {
    let other = fixture().await;
    let fixture = fixture().await;
    other
        .record(
            Provider::Intune,
            Utc::now(),
            &[("sam-pc", Some("sam@example.com"), Some(true))],
        )
        .await;
    fixture
        .record(
            Provider::Intune,
            Utc::now(),
            &[("lee-pc", Some("lee@example.com"), Some(true))],
        )
        .await;
    sqlx::query(
        "INSERT INTO connector_inventory
             (workspace_id, provider, resources, disconnected_by_member_id, disconnected_at, updated_by_member_id)
         VALUES ($1, 'intune', ARRAY['contoso'], 'priya', statement_timestamp(), 'priya')",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();

    let (status, page) = fixture.get(DEVICES, &fixture.priya).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["devices"], serde_json::json!([]));
    assert_eq!(page["sources"], serde_json::json!([]));
    // Another workspace that asks its people asks nobody here.
    let asked = other
        .put(ASK, "priya", &other.priya, json!({ "asking": true }))
        .await;
    assert_eq!(asked, StatusCode::NO_CONTENT);
    let (_, here) = fixture.get(STATEMENTS, &fixture.priya).await;
    assert_eq!(
        (&here["asking"], &here["people"]),
        (&json!(false), &json!([]))
    );
    let (_, mine) = fixture.get(MINE, &fixture.sam).await;
    assert_eq!(mine["devices"], serde_json::json!([]));
}
