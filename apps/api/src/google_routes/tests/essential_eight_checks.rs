//! End-to-end tests for the four Google Workspace Essential Eight checks through the real router
//! and PostgreSQL against synthetic Google:
//! 1. `google-workspace.chrome-browser-policies` (E8-UH: ISM-1412, ISM-1485, ISM-1486, ISM-1585)
//! 2. `google-workspace.chromeos-mobile-os-eol` (E8-PO: ISM-1501)
//! 3. `google-workspace.chrome-browser-version-extensions` (E8-PA: ISM-1704)
//! 4. `google-workspace.chromeos-mobile-os-release-currency` (E8-PO: ISM-1407)

use std::{
    io::Write,
    path::Path,
    sync::{Arc, Mutex},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use open_compliance_google_workspace::{
    CHROME_POLICY_SCOPE, CHROME_REPORTS_SCOPE, CHROMEOS_DEVICES_SCOPE, Directory,
    GROUP_MEMBER_SCOPE, MOBILE_DEVICES_SCOPE, ORGUNIT_SCOPE, POLICY_SCOPE, READ_SCOPE, ROLE_SCOPE,
    constants::{
        SCHEMA_ADS_INTRUSIVE, SCHEMA_EXTENSION_BLOCKLIST, SCHEMA_EXTENSION_FORCELIST,
        SCHEMA_SAFE_BROWSING_PROTECTION_LEVEL, SCHEMA_SITE_PER_PROCESS,
    },
    oauth::OAuth,
};
use ring::digest::SHA256_OUTPUT_LEN;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use url::Url;

use super::{
    fake_google::{self, REFRESH, User, policy},
    unattended::{BASE, Client, ORIGIN, Seen, force_due, sign_in},
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    google_routes::{Config, grant::TokenSeal},
    google_schedule,
    server_secret::EncryptionSecret,
};

const CHROME_POLICIES_RULE: &str = "google-workspace.chrome-browser-policies";
const DEVICE_EOL_RULE: &str = "google-workspace.chromeos-mobile-os-eol";
const DEVICE_CURRENCY_RULE: &str = "google-workspace.chromeos-mobile-os-release-currency";
const CHROME_VERSIONS_RULE: &str = "google-workspace.chrome-browser-version-extensions";
const ALL_USERS_RULE: &str = "google-workspace.all-users-2sv";
const AD_BLOCKER_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BAD_EXT_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

struct Setup {
    pool: PgPool,
    state: AppState,
    config: Arc<Config>,
    app: Router,
    client: Client,
    directory: fake_google::Shared,
    workspace: String,
    operator: String,
}

fn compliant_ou_policies(ou_id: &str) -> Vec<Value> {
    let target = format!("orgunits/{ou_id}");
    vec![
        json!({
            "targetKey": { "targetResource": target },
            "value": {
                "policySchema": SCHEMA_SAFE_BROWSING_PROTECTION_LEVEL,
                "value": { "safeBrowsingProtectionLevel": "ENHANCED_PROTECTION" }
            },
            "sourceKey": { "targetResource": format!("orgunits/{ou_id}") }
        }),
        json!({
            "targetKey": { "targetResource": format!("orgunits/{ou_id}") },
            "value": {
                "policySchema": SCHEMA_SITE_PER_PROCESS,
                "value": { "sitePerProcess": true }
            }
        }),
        json!({
            "targetKey": { "targetResource": format!("orgunits/{ou_id}") },
            "value": {
                "policySchema": SCHEMA_ADS_INTRUSIVE,
                "value": { "adsSettingForIntrusiveAdsSites": "BLOCK_ADS" }
            }
        }),
        json!({
            "targetKey": { "targetResource": format!("orgunits/{ou_id}") },
            "value": {
                "policySchema": SCHEMA_EXTENSION_BLOCKLIST,
                "value": { "extensionInstallBlocklist": ["*"] }
            }
        }),
        json!({
            "targetKey": { "targetResource": format!("orgunits/{ou_id}") },
            "value": {
                "policySchema": SCHEMA_EXTENSION_FORCELIST,
                "value": { "extensionInstallForcelist": [AD_BLOCKER_ID] }
            }
        }),
    ]
}

async fn setup() -> Setup {
    let pool = PgPool::connect(&std::env::var("OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let state = AppState {
        pool: pool.clone(),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        github: None,
        oidc: None,
        evidence_store: None,
    };
    let workspace = access::random_token().unwrap()[..32].to_owned();
    let future_aue = (chrono::Utc::now() + chrono::TimeDelta::days(730))
        .timestamp_millis()
        .to_string();
    let recent_sync = (chrono::Utc::now() - chrono::TimeDelta::hours(6))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    let directory = Arc::new(Mutex::new(fake_google::Directory {
        consent_scopes: fake_google::all_scopes(),
        ..Default::default()
    }));
    {
        let mut google = directory.lock().unwrap();
        google.add_admin("1001", User::default());
        google.add_admin("1002", User::default());
        google.policies = vec![policy("root", Some("2026-01-15T00:00:00Z"))];
        google.org_units = vec![json!({
            "orgUnitId": "id:03phroot",
            "orgUnitPath": "/",
            "name": "Northwind"
        })];
        google
            .chrome_policies
            .insert("03phroot".to_owned(), compliant_ou_policies("03phroot"));
        google.chromeos_devices = vec![json!({
            "deviceId": "cb-1",
            "status": "ACTIVE",
            "lastSync": recent_sync,
            "osVersion": "158.0.8127.123",
            "autoUpdateExpiration": future_aue
        })];
        google.mobile_devices = vec![json!({
            "resourceId": "mob-1",
            "deviceId": "mob-1",
            "status": "APPROVED",
            "lastSync": recent_sync,
            "os": "Android 16",
            "releaseVersion": "16",
            "type": "ANDROID"
        })];
        google.chrome_versions = vec![json!({
            "version": "159.0.7890.10",
            "channel": "STABLE",
            "count": "25",
            "system": "SYSTEM_MAC"
        })];
        google.installed_apps = vec![json!({
            "appId": AD_BLOCKER_ID,
            "appType": "EXTENSION",
            "appInstallType": "ADMIN",
            "displayName": "Approved Ad Blocker",
            "browserDeviceCount": "25",
            "osUserCount": "0"
        })];
    }

    let base = fake_google::serve(directory.clone()).await;
    let oauth = OAuth::new("fixture", &format!("{ORIGIN}{BASE}/callback"))
        .unwrap()
        .with_endpoints(&format!("{base}/token"), &format!("{base}/revoke"))
        .unwrap();
    let config = Arc::new(Config::synthetic(
        workspace.clone(),
        "/run/secrets/google_client_secret",
        oauth,
        Directory::with_endpoint(Url::parse(&format!("{base}/")).unwrap())
            .unwrap()
            .with_backoff_unit(std::time::Duration::from_millis(1)),
        Some(TokenSeal::new(&EncryptionSecret::from_bytes(
            &[7; SHA256_OUTPUT_LEN],
        ))),
    ));
    let app = crate::app(state.clone(), Path::new("unused")).layer(axum::Extension(config.clone()));
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let client = Client {
        app: app.clone(),
        seen: Seen::default(),
    };
    Setup {
        pool,
        state,
        config,
        app,
        client,
        directory,
        workspace,
        operator,
    }
}

impl Setup {
    async fn set_setting(&self, rule: &str, key: &str, body: Value) {
        let (status, response) = self
            .client
            .send(
                "PUT",
                &format!("/api/test-catalog/{rule}/settings/{key}"),
                &self.operator,
                Some(body),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{rule} {key}: {response}");
    }

    async fn latest(&self, rule: &str) -> (String, String, Value) {
        sqlx::query_as::<_, (String, String, sqlx::types::Json<Value>)>(
            "SELECT record.check_id, checks.status::text, record.record
             FROM connector_check_records record
             JOIN checks ON checks.workspace_id = record.workspace_id AND checks.id = record.check_id
             WHERE record.workspace_id = $1 AND record.rule_id = $2
             ORDER BY checks.checked_at DESC, record.check_id DESC LIMIT 1",
        )
        .bind(&self.workspace)
        .bind(rule)
        .fetch_one(&self.pool)
        .await
        .map(|(id, outcome, record)| (id, outcome, record.0))
        .unwrap()
    }

    async fn replay(&self, check: &str) -> crate::connector_contract::portable::Verification {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::post(format!("/api/checks/{check}/connector-record"))
                    .header(header::COOKIE, &self.operator)
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "workspaceId": self.workspace }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let digest = response
            .headers()
            .get("x-content-sha256")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        self.client.seen.clone().write_all(&bytes).unwrap();
        crate::connector_contract::portable::verify_judged(
            bytes.as_ref(),
            &digest,
            crate::test_catalog::replayable_rules(),
            &crate::test_catalog::replay_judges(),
        )
        .unwrap()
    }

    async fn run_scheduled(&self) {
        force_due(&self.pool, &self.workspace).await;
        assert!(
            google_schedule::run_once(&self.state, &self.config)
                .await
                .unwrap()
        );
    }

    fn assert_no_secret_leaked(&self) {
        let responses = self.client.seen.0.lock().unwrap().clone();
        assert!(!responses.is_empty());
        for secret in [
            REFRESH,
            "fixture-access",
            "consent-code",
            "fixture-client-secret",
        ] {
            assert!(
                !responses
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes()),
                "{secret} leaked into response or export"
            );
        }
    }
}

fn gap_details(record: &Value) -> String {
    record["observations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| {
            o["key"]
                .as_str()
                .unwrap_or_default()
                .starts_with("evidence-gap")
        })
        .filter_map(|o| o["detail"].as_str())
        .collect::<Vec<_>>()
        .join(" ")
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn essential_eight_checks_pass_fail_degrade_cleanly_for_legacy_scopes_and_replay_offline() {
    let setup = setup().await;

    // 1. Legacy 4-scope connection: existing directory/2SV checks pass while the 3 new Essential
    // Eight checks degrade cleanly to insufficient_evidence naming their missing read-only scopes.
    setup.directory.lock().unwrap().consent_scopes = vec![
        READ_SCOPE.to_owned(),
        ROLE_SCOPE.to_owned(),
        GROUP_MEMBER_SCOPE.to_owned(),
        POLICY_SCOPE.to_owned(),
    ];
    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(setup.latest(ALL_USERS_RULE).await.1, "passed");
    for (rule, expected_scope) in [
        (CHROME_POLICIES_RULE, CHROME_POLICY_SCOPE),
        (DEVICE_EOL_RULE, CHROMEOS_DEVICES_SCOPE),
        (DEVICE_CURRENCY_RULE, CHROMEOS_DEVICES_SCOPE),
        (CHROME_VERSIONS_RULE, CHROME_REPORTS_SCOPE),
    ] {
        let (check_id, outcome, record) = setup.latest(rule).await;
        assert_eq!(outcome, "insufficient_evidence", "{rule}");
        assert_eq!(record["coverage"]["reasons"], json!(["missing_permission"]));
        assert!(
            gap_details(&record).contains(expected_scope),
            "{rule}: {record}"
        );
        assert_eq!(
            setup.replay(&check_id).await.outcome.as_str(),
            "insufficient_evidence"
        );
    }

    // 2. Grant all 9 read-only scopes with settings still unset: all 4 wait for operator settings.
    setup.directory.lock().unwrap().consent_scopes = fake_google::all_scopes();
    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);
    for rule in [
        CHROME_POLICIES_RULE,
        DEVICE_EOL_RULE,
        DEVICE_CURRENCY_RULE,
        CHROME_VERSIONS_RULE,
    ] {
        let (check_id, outcome, record) = setup.latest(rule).await;
        assert_eq!(outcome, "insufficient_evidence", "{rule}");
        assert_eq!(record["coverage"]["state"], "partial", "{rule}");
        assert_eq!(
            record["coverage"]["reasons"],
            json!(["setting_not_set"]),
            "{rule}"
        );
        assert_eq!(
            setup.replay(&check_id).await.outcome.as_str(),
            "insufficient_evidence"
        );
    }

    // 3. Configure all operator test settings via the real test-catalog settings route and run
    // scheduled collection: all 4 checks pass and replay offline.
    setup
        .set_setting(
            CHROME_POLICIES_RULE,
            "ad_blocker_extension_ids",
            json!({ "state": "operator", "value": { "kind": "names", "names": [AD_BLOCKER_ID] } }),
        )
        .await;
    setup
        .set_setting(
            CHROME_POLICIES_RULE,
            "required_policy_schemas",
            json!({ "state": "none" }),
        )
        .await;
    setup
        .set_setting(
            DEVICE_EOL_RULE,
            "support_date_overrides",
            json!({ "state": "operator", "value": { "kind": "names", "names": ["android:16=2028-06-01"] } }),
        )
        .await;
    setup
        .set_setting(
            DEVICE_EOL_RULE,
            "max_sync_age_days",
            json!({ "state": "operator", "value": { "kind": "days", "days": 14 } }),
        )
        .await;
    setup
        .set_setting(
            DEVICE_CURRENCY_RULE,
            "max_sync_age_days",
            json!({ "state": "operator", "value": { "kind": "days", "days": 14 } }),
        )
        .await;
    setup
        .set_setting(
            CHROME_VERSIONS_RULE,
            "unsupported_extension_ids",
            json!({ "state": "operator", "value": { "kind": "names", "names": [BAD_EXT_ID] } }),
        )
        .await;

    let (code, _) = setup
        .client
        .send(
            "PUT",
            &format!("{BASE}/schedule"),
            &setup.operator,
            Some(json!({ "intervalHours": 24, "enabled": true })),
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    setup.run_scheduled().await;

    for rule in [
        CHROME_POLICIES_RULE,
        DEVICE_EOL_RULE,
        DEVICE_CURRENCY_RULE,
        CHROME_VERSIONS_RULE,
    ] {
        let (check_id, outcome, record) = setup.latest(rule).await;
        assert_eq!(outcome, "passed", "{rule}: {record}");
        assert_eq!(record["coverage"]["state"], "complete", "{rule}");
        assert_eq!(setup.replay(&check_id).await.outcome.as_str(), "passed");
    }

    // 4. Introduce failures across all 4 checks and verify failed verdicts + offline replay.
    {
        let mut google = setup.directory.lock().unwrap();
        google.chrome_policies.get_mut("03phroot").unwrap()[2]["value"]["value"]["adsSettingForIntrusiveAdsSites"] =
            json!("ALLOW_ADS");
        let past_aue = (chrono::Utc::now() - chrono::TimeDelta::days(30))
            .timestamp_millis()
            .to_string();
        google.chromeos_devices[0]["autoUpdateExpiration"] = json!(past_aue);
        google.mobile_devices[0]["os"] = json!("Android 15");
        google.mobile_devices[0]["releaseVersion"] = json!("15");
        google.installed_apps.push(json!({
            "appId": BAD_EXT_ID,
            "appType": "EXTENSION",
            "displayName": "Unsupported Extension",
            "browserDeviceCount": "4",
            "osUserCount": "0"
        }));
    }
    setup.run_scheduled().await;
    for rule in [
        CHROME_POLICIES_RULE,
        DEVICE_EOL_RULE,
        DEVICE_CURRENCY_RULE,
        CHROME_VERSIONS_RULE,
    ] {
        let (check_id, outcome, record) = setup.latest(rule).await;
        assert_eq!(outcome, "failed", "{rule}: {record}");
        assert_eq!(setup.replay(&check_id).await.outcome.as_str(), "failed");
    }

    // 5. Revoked token (invalid_grant on refresh) classifies as SourceUnavailable (Authentication),
    // never as MissingPermission.
    setup.directory.lock().unwrap().valid_refresh = None;
    setup.run_scheduled().await;
    for (rule, scope) in [
        (CHROME_POLICIES_RULE, ORGUNIT_SCOPE),
        (DEVICE_EOL_RULE, MOBILE_DEVICES_SCOPE),
        (DEVICE_CURRENCY_RULE, MOBILE_DEVICES_SCOPE),
        (CHROME_VERSIONS_RULE, CHROME_REPORTS_SCOPE),
    ] {
        let (check_id, outcome, record) = setup.latest(rule).await;
        assert_eq!(outcome, "insufficient_evidence", "{rule}");
        assert_eq!(
            record["coverage"]["reasons"],
            json!(["source_unavailable"]),
            "{rule}: {record}"
        );
        assert!(!gap_details(&record).contains(scope), "{rule}: {record}");
        assert_eq!(
            setup.replay(&check_id).await.outcome.as_str(),
            "insufficient_evidence"
        );
    }

    setup.assert_no_secret_leaked();
}

fn synthetic_extension_id(index: usize) -> String {
    let mut id = String::with_capacity(32);
    id.push_str("dddddddddddddddddddddddd");
    for shift in (0..8).rev() {
        let nibble = ((index >> (shift * 4)) & 0x0f) as u8;
        id.push((b'a' + nibble) as char);
    }
    id
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn essential_eight_multi_row_collisions_and_large_exports_persist_in_postgres_and_replay() {
    let setup = setup().await;
    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);

    setup
        .set_setting(
            CHROME_POLICIES_RULE,
            "ad_blocker_extension_ids",
            json!({ "state": "operator", "value": { "kind": "names", "names": [AD_BLOCKER_ID] } }),
        )
        .await;
    setup
        .set_setting(
            CHROME_POLICIES_RULE,
            "required_policy_schemas",
            json!({ "state": "none" }),
        )
        .await;
    setup
        .set_setting(
            DEVICE_EOL_RULE,
            "support_date_overrides",
            json!({ "state": "operator", "value": { "kind": "names", "names": ["android:12=2025-03-31", "android:13=2026-03-31"] } }),
        )
        .await;
    setup
        .set_setting(
            DEVICE_EOL_RULE,
            "max_sync_age_days",
            json!({ "state": "operator", "value": { "kind": "days", "days": 14 } }),
        )
        .await;
    setup
        .set_setting(
            DEVICE_CURRENCY_RULE,
            "max_sync_age_days",
            json!({ "state": "operator", "value": { "kind": "days", "days": 14 } }),
        )
        .await;
    setup
        .set_setting(
            CHROME_VERSIONS_RULE,
            "unsupported_extension_ids",
            json!({ "state": "operator", "value": { "kind": "names", "names": [BAD_EXT_ID] } }),
        )
        .await;

    let (code, _) = setup
        .client
        .send(
            "PUT",
            &format!("{BASE}/schedule"),
            &setup.operator,
            Some(json!({ "intervalHours": 24, "enabled": true })),
        )
        .await;
    assert_eq!(code, StatusCode::OK);

    {
        let mut google = setup.directory.lock().unwrap();
        let recent_sync = (chrono::Utc::now() - chrono::TimeDelta::hours(6))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

        // 283-25: 25 OUs x 70 mandatory policies each.
        google.org_units.clear();
        google.chrome_policies.clear();
        for ou_idx in 0..25 {
            let ou_id = format!("03phou{ou_idx:02}");
            google.org_units.push(json!({
                "orgUnitId": format!("id:{ou_id}"),
                "orgUnitPath": if ou_idx == 0 { "/".to_owned() } else { format!("/Dept{ou_idx:02}") },
                "name": format!("Dept {ou_idx:02}")
            }));
            let mut policies = compliant_ou_policies(&ou_id);
            for p in 0..65 {
                policies.push(json!({
                    "targetKey": { "targetResource": format!("orgunits/{ou_id}") },
                    "value": {
                        "policySchema": format!("chrome.users.BaselineHardeningPolicy{p:02}"),
                        "value": { "enabled": true }
                    }
                }));
            }
            google.chrome_policies.insert(ou_id, policies);
        }

        // 283-1: Two mobile records sharing deviceId with distinct resourceIds (both failing).
        google.mobile_devices = vec![
            json!({
                "resourceId": "mob-col-1",
                "deviceId": "shared-hw-1",
                "status": "APPROVED",
                "lastSync": recent_sync,
                "os": "Android 12",
                "releaseVersion": "12",
                "type": "ANDROID"
            }),
            json!({
                "resourceId": "mob-col-2",
                "deviceId": "shared-hw-1",
                "status": "APPROVED",
                "lastSync": recent_sync,
                "os": "Android 13",
                "releaseVersion": "13",
                "type": "ANDROID"
            }),
        ];

        // 283-1 + 283-14 + 283-25 + Decision 8: 1,900 active extensions PLUS multi-row flagged app
        // (ADMIN + NORMAL disabled + profileCount-only).
        google.installed_apps = (0..1900)
            .map(|i| {
                json!({
                    "appId": synthetic_extension_id(i),
                    "appType": "EXTENSION",
                    "browserDeviceCount": "1"
                })
            })
            .collect();
        google.installed_apps.extend([
            json!({
                "appId": BAD_EXT_ID,
                "appType": "EXTENSION",
                "appInstallType": "ADMIN",
                "displayName": "Flagged Multi-Row Ext",
                "browserDeviceCount": "5",
                "osUserCount": "0"
            }),
            json!({
                "appId": BAD_EXT_ID,
                "appType": "EXTENSION",
                "appInstallType": "NORMAL",
                "displayName": "Flagged Multi-Row Ext",
                "browserDeviceCount": "3",
                "osUserCount": "0",
                "disabled": true
            }),
            json!({
                "appId": BAD_EXT_ID,
                "appType": "EXTENSION",
                "appInstallType": "NORMAL",
                "displayName": "Flagged Multi-Row Ext",
                "browserDeviceCount": "0",
                "osUserCount": "0",
                "profileCount": "4"
            }),
        ]);
    }

    // Must persist all checks into PostgreSQL without 23505 rollback and pass portable::verify_judged.
    setup.run_scheduled().await;

    let (policies_id, policies_outcome, _) = setup.latest(CHROME_POLICIES_RULE).await;
    assert_eq!(policies_outcome, "passed");
    assert_eq!(setup.replay(&policies_id).await.outcome.as_str(), "passed");

    let (devices_id, devices_outcome, _) = setup.latest(DEVICE_EOL_RULE).await;
    assert_eq!(devices_outcome, "failed");
    assert_eq!(setup.replay(&devices_id).await.outcome.as_str(), "failed");

    let (currency_id, currency_outcome, _) = setup.latest(DEVICE_CURRENCY_RULE).await;
    assert_eq!(currency_outcome, "failed");
    assert_eq!(setup.replay(&currency_id).await.outcome.as_str(), "failed");

    let (reports_id, reports_outcome, reports_record) = setup.latest(CHROME_VERSIONS_RULE).await;
    assert_eq!(reports_outcome, "failed");
    let flagged_obs: Vec<&Value> = reports_record["observations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| o["key"].as_str() == Some(&format!("app-flagged-{BAD_EXT_ID}")))
        .collect();
    assert_eq!(flagged_obs.len(), 1);
    let detail = flagged_obs[0]["detail"].as_str().unwrap();
    assert!(
        detail.contains("12 active installs") && detail.contains("3 disabled"),
        "{detail}"
    );
    assert_eq!(setup.replay(&reports_id).await.outcome.as_str(), "failed");
}
