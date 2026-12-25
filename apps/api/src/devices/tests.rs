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
use serde_json::Value;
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
    let (_, mine) = fixture.get(MINE, &fixture.sam).await;
    assert_eq!(mine["devices"], serde_json::json!([]));
}
