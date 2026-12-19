//! Synthetic Jamf Pro server for unit and API tests: serves OAuth2 client-credentials token
//! exchange (`POST /api/v1/oauth/token`) and paginated `GET /api/v4/computers-inventory`
//! responses from fixtures. Uses `axum::handler::Handler` directly (never `Router::` or
//! `routing::`) and never calls a live Jamf Pro server.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use axum::{
    extract::State,
    handler::Handler,
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::rules::{
    ANTIMALWARE_PARAMETERS, APPROVED_ANTIMALWARE_APPLICATIONS, AntimalwareParameters,
    EXCLUDED_COMPUTER_GROUP_IDS, FILEVAULT_PARAMETERS, FileVaultParameters,
    MAX_DAYS_SINCE_INVENTORY_REPORT,
};
use crate::test_settings::{Settings, Value as SettingValue};

/// Fixture API client ID and client secret accepted by [`FakeJamfPro`].
pub const CLIENT_ID: &str = "jamf-fixture-client";
pub const CLIENT_SECRET: &str = "jamf-fixture-secret-9e4b2a1c";
/// Sentinel values embedded in fixture responses that must never appear in receipts, logs, or API
/// responses.
pub const RECOVERY_KEY_SENTINEL: &str = "XXXX-YYYY-ZZZZ-RECOVERY-KEY-SECRET";
pub const MANAGEMENT_PASSWORD_SENTINEL: &str = "jamf-mgmt-password-hash-sentinel";

/// Fixture computer IDs covering each acceptance case.
pub const MAC_ENCRYPTED: &str = "101";
pub const MAC_UNENCRYPTED: &str = "102";
pub const MAC_ENCRYPTING: &str = "103";
pub const MAC_STALE: &str = "104";
pub const MAC_NO_ANTIMALWARE: &str = "105";
pub const MAC_EXCLUDED_GROUP: &str = "106";
pub const MAC_UNMANAGED: &str = "107";

pub const EXCLUDED_GROUP_ID: &str = "99";
pub const APPROVED_APP_NAME: &str = "CrowdStrike Falcon.app";
pub const APPROVED_APP_BUNDLE_ID: &str = "com.crowdstrike.falcon.App";

/// One canned HTTP response for a fixture path.
#[derive(Clone)]
pub struct Page {
    pub status: StatusCode,
    pub body: Value,
    pub headers: Vec<(String, String)>,
}

impl Page {
    pub fn ok(body: Value) -> Self {
        Self {
            status: StatusCode::OK,
            body,
            headers: Vec::new(),
        }
    }

    pub fn status(status: StatusCode) -> Self {
        Self {
            status,
            body: json!({"httpStatus": status.as_u16(), "errors": []}),
            headers: Vec::new(),
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }
}

struct Inner {
    expected_secret: Option<String>,
    token_status: StatusCode,
    issued_tokens: Vec<String>,
    active_token: Option<String>,
    /// Optional token expiry trigger: when `inventory_hits == expire_on_hit`, returns 401 and
    /// clears `active_token` so the client must request a fresh token.
    expire_on_inventory_hit: Option<usize>,
    always_reject_inventory_auth: bool,
    token_hits: usize,
    inventory_hits: usize,
    /// Responses indexed by page number (`0`, `1`, ...).
    pages: HashMap<u64, Vec<Page>>,
    page_hits: HashMap<u64, usize>,
    last_inventory_queries: Vec<String>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            expected_secret: None,
            token_status: StatusCode::OK,
            issued_tokens: Vec::new(),
            active_token: None,
            expire_on_inventory_hit: None,
            always_reject_inventory_auth: false,
            token_hits: 0,
            inventory_hits: 0,
            pages: HashMap::new(),
            page_hits: HashMap::new(),
            last_inventory_queries: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub struct FakeJamfPro {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

/// Fixture FileVault parameters: 7-day inventory window, group `99` excluded.
pub fn filevault_parameters() -> FileVaultParameters {
    FileVaultParameters {
        excluded_computer_group_ids: vec![EXCLUDED_GROUP_ID.to_owned()],
        max_days_since_inventory_report: Some(7),
    }
}

/// Fixture anti-malware parameters: 7-day inventory window, group `99` excluded, CrowdStrike
/// Falcon approved.
pub fn antimalware_parameters() -> AntimalwareParameters {
    AntimalwareParameters {
        excluded_computer_group_ids: vec![EXCLUDED_GROUP_ID.to_owned()],
        max_days_since_inventory_report: Some(7),
        approved_applications: Some(vec![APPROVED_APP_NAME.to_ascii_lowercase()]),
    }
}

pub fn filevault_settings_from(parameters: &FileVaultParameters) -> Settings {
    let mut settings = Settings::defaults(FILEVAULT_PARAMETERS.parameters);
    if !parameters.excluded_computer_group_ids.is_empty() {
        settings = settings.with(
            EXCLUDED_COMPUTER_GROUP_IDS.key,
            EXCLUDED_COMPUTER_GROUP_IDS.normalized(SettingValue::Names {
                names: parameters.excluded_computer_group_ids.clone(),
            }),
        );
    }
    if let Some(days) = parameters.max_days_since_inventory_report {
        settings = settings.with(
            MAX_DAYS_SINCE_INVENTORY_REPORT.key,
            SettingValue::Days {
                days: u16::try_from(days).unwrap(),
            },
        );
    }
    settings
}

pub fn antimalware_settings_from(parameters: &AntimalwareParameters) -> Settings {
    let mut settings = Settings::defaults(ANTIMALWARE_PARAMETERS.parameters);
    if !parameters.excluded_computer_group_ids.is_empty() {
        settings = settings.with(
            EXCLUDED_COMPUTER_GROUP_IDS.key,
            EXCLUDED_COMPUTER_GROUP_IDS.normalized(SettingValue::Names {
                names: parameters.excluded_computer_group_ids.clone(),
            }),
        );
    }
    if let Some(days) = parameters.max_days_since_inventory_report {
        settings = settings.with(
            MAX_DAYS_SINCE_INVENTORY_REPORT.key,
            SettingValue::Days {
                days: u16::try_from(days).unwrap(),
            },
        );
    }
    if let Some(apps) = &parameters.approved_applications {
        settings = settings.with(
            APPROVED_ANTIMALWARE_APPLICATIONS.key,
            APPROVED_ANTIMALWARE_APPLICATIONS.normalized(SettingValue::Names {
                names: apps.clone(),
            }),
        );
    }
    settings
}

pub fn filevault_test_settings() -> Settings {
    filevault_settings_from(&filevault_parameters())
}

pub fn antimalware_test_settings() -> Settings {
    antimalware_settings_from(&antimalware_parameters())
}

/// Writes [`CLIENT_SECRET`] to a temporary file.
pub fn secret_file() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("jamf-pro-client-secret");
    std::fs::write(&path, format!("{CLIENT_SECRET}\n")).unwrap();
    (directory, path)
}

/// Builds a Jamf Pro v4 computer inventory JSON record including recovery-key and password
/// sentinels that the connector must ignore.
#[allow(clippy::too_many_arguments)]
pub fn computer_json(
    id: &str,
    name: &str,
    email: &str,
    managed: bool,
    days_since_report: Option<i64>,
    filevault_state: Option<&str>,
    filevault_percent: Option<i32>,
    group_ids: &[&str],
    apps: Vec<Value>,
) -> Value {
    let now = Utc::now();
    let report_date = days_since_report.map(|days| (now - Duration::days(days)).to_rfc3339());
    let groups: Vec<Value> = group_ids
        .iter()
        .map(|gid| json!({ "groupId": gid, "groupName": format!("Group {gid}"), "smartGroup": false }))
        .collect();
    json!({
        "id": id,
        "general": {
            "name": name,
            "reportDate": report_date,
            "remoteManagement": {
                "managed": managed,
                "managementUsername": "jamf-mgmt",
                "managementPasswordSha256": MANAGEMENT_PASSWORD_SENTINEL
            }
        },
        "hardware": {
            "serialNumber": format!("C02SN{id}")
        },
        "userAndLocation": {
            "username": email,
            "email": email
        },
        "diskEncryption": {
            "bootPartitionEncryptionDetails": {
                "partitionName": "Macintosh HD",
                "partitionFileVault2State": filevault_state,
                "partitionFileVault2Percent": filevault_percent
            },
            "diskEncryptionConfigurationName": "Standard FileVault Profile",
            "individualRecoveryKey": RECOVERY_KEY_SENTINEL,
            "fileVault2RecoveryKey": RECOVERY_KEY_SENTINEL
        },
        "groupMemberships": groups,
        "applications": apps
    })
}

pub fn falcon_app() -> Value {
    json!({
        "name": APPROVED_APP_NAME,
        "path": "/Applications/Falcon.app",
        "version": "7.18.0",
        "bundleId": APPROVED_APP_BUNDLE_ID
    })
}

pub fn safari_app() -> Value {
    json!({
        "name": "Safari.app",
        "path": "/Applications/Safari.app",
        "version": "18.2",
        "bundleId": "com.apple.Safari"
    })
}

pub fn inventory_page(total_count: u64, results: Vec<Value>) -> Value {
    json!({
        "totalCount": total_count,
        "results": results
    })
}

impl FakeJamfPro {
    /// Starts a synthetic Jamf Pro server loaded with the Northwind fleet fixture (one Mac per
    /// acceptance case).
    pub async fn start() -> Self {
        let inner = Arc::new(Mutex::new(Inner::default()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let app = handle.with_state(inner.clone());
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service())
                .await
                .unwrap();
        });
        let fake = Self { inner, origin };
        fake.northwind();
        fake
    }

    pub fn set_page(&self, page: u64, responses: Vec<Page>) {
        self.inner.lock().unwrap().pages.insert(page, responses);
    }

    pub fn accept_only(&self, secret: &str) {
        self.inner.lock().unwrap().expected_secret = Some(secret.to_owned());
    }

    pub fn set_token_status(&self, status: StatusCode) {
        self.inner.lock().unwrap().token_status = status;
    }

    /// Expires the current token on the Nth inventory request (1-based) so the next request
    /// receives HTTP 401 and forces an OAuth2 token refresh.
    pub fn expire_token_on_inventory_hit(&self, hit: usize) {
        self.inner.lock().unwrap().expire_on_inventory_hit = Some(hit);
    }

    /// Causes every inventory request to return HTTP 401 even after token refresh.
    pub fn reject_all_inventory_tokens(&self) {
        self.inner.lock().unwrap().always_reject_inventory_auth = true;
    }

    pub fn token_hits(&self) -> usize {
        self.inner.lock().unwrap().token_hits
    }

    pub fn inventory_hits(&self) -> usize {
        self.inner.lock().unwrap().inventory_hits
    }

    pub fn issued_tokens(&self) -> Vec<String> {
        self.inner.lock().unwrap().issued_tokens.clone()
    }

    pub fn queries(&self) -> Vec<String> {
        self.inner.lock().unwrap().last_inventory_queries.clone()
    }

    /// Mixed fleet: encrypted+app, unencrypted+app, encrypting+app, stale+encrypted+app,
    /// encrypted+missing-app, excluded-group+unencrypted+missing-app, unmanaged+unencrypted.
    pub fn northwind(&self) {
        let computers = vec![
            computer_json(
                MAC_ENCRYPTED,
                "Ana's MacBook Pro",
                "ana@northwind.example",
                true,
                Some(1),
                Some("ENCRYPTED"),
                Some(100),
                &["1"],
                vec![falcon_app(), safari_app()],
            ),
            computer_json(
                MAC_UNENCRYPTED,
                "Ben's MacBook Air",
                "ben@northwind.example",
                true,
                Some(1),
                Some("UNENCRYPTED"),
                Some(0),
                &["1"],
                vec![falcon_app()],
            ),
            computer_json(
                MAC_ENCRYPTING,
                "Cleo's MacBook Pro",
                "cleo@northwind.example",
                true,
                Some(1),
                Some("ENCRYPTING"),
                Some(45),
                &["1"],
                vec![falcon_app()],
            ),
            computer_json(
                MAC_STALE,
                "Dev's MacBook Pro",
                "dev@northwind.example",
                true,
                Some(30),
                Some("ENCRYPTED"),
                Some(100),
                &["1"],
                vec![falcon_app()],
            ),
            computer_json(
                MAC_NO_ANTIMALWARE,
                "Ece's Mac mini",
                "ece@northwind.example",
                true,
                Some(1),
                Some("ENCRYPTED"),
                Some(100),
                &["1"],
                vec![safari_app()],
            ),
            computer_json(
                MAC_EXCLUDED_GROUP,
                "Lab Mac 1",
                "lab@northwind.example",
                true,
                Some(1),
                Some("UNENCRYPTED"),
                Some(0),
                &[EXCLUDED_GROUP_ID],
                vec![safari_app()],
            ),
            computer_json(
                MAC_UNMANAGED,
                "Retired Mac",
                "retired@northwind.example",
                false,
                Some(1),
                Some("UNENCRYPTED"),
                Some(0),
                &["1"],
                vec![],
            ),
        ];
        let total = computers.len() as u64;
        self.set_page(0, vec![Page::ok(inventory_page(total, computers))]);
    }

    /// Passing fleet: all in-scope managed Macs encrypted, fresh, with approved anti-malware,
    /// plus excluded-group and unmanaged Macs that do not affect the passing outcome.
    pub fn all_passing(&self) {
        let computers = vec![
            computer_json(
                MAC_ENCRYPTED,
                "Ana's MacBook Pro",
                "ana@northwind.example",
                true,
                Some(1),
                Some("ENCRYPTED"),
                Some(100),
                &["1"],
                vec![falcon_app(), safari_app()],
            ),
            computer_json(
                MAC_EXCLUDED_GROUP,
                "Lab Mac 1",
                "lab@northwind.example",
                true,
                Some(1),
                Some("UNENCRYPTED"),
                Some(0),
                &[EXCLUDED_GROUP_ID],
                vec![],
            ),
            computer_json(
                MAC_UNMANAGED,
                "Retired Mac",
                "retired@northwind.example",
                false,
                Some(1),
                Some("UNENCRYPTED"),
                Some(0),
                &[],
                vec![],
            ),
        ];
        let total = computers.len() as u64;
        self.set_page(0, vec![Page::ok(inventory_page(total, computers))]);
    }
}

async fn handle(
    State(inner): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: String,
) -> Response {
    let path = uri.path();
    if method == Method::POST && path == "/api/v1/oauth/token" {
        let mut inner = inner.lock().unwrap();
        inner.token_hits += 1;
        if inner.token_status != StatusCode::OK {
            return (
                inner.token_status,
                axum::Json(json!({"error": "invalid_client"})),
            )
                .into_response();
        }
        let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect();
        let valid = form.get("grant_type").map(String::as_str) == Some("client_credentials")
            && form.get("client_id").map(String::as_str) == Some(CLIENT_ID)
            && form.get("client_secret").map(String::as_str)
                == Some(inner.expected_secret.as_deref().unwrap_or(CLIENT_SECRET));
        if !valid {
            return (
                StatusCode::UNAUTHORIZED,
                axum::Json(json!({"error": "invalid_client"})),
            )
                .into_response();
        }
        let token = format!("jamf-bearer-token-fixture-{}", inner.token_hits);
        inner.issued_tokens.push(token.clone());
        inner.active_token = Some(token.clone());
        return (
            StatusCode::OK,
            axum::Json(json!({
                "access_token": token,
                "token_type": "bearer",
                "expires_in": 1200,
                "scope": "api-role:1"
            })),
        )
            .into_response();
    }

    if method == Method::GET && path == "/api/v4/computers-inventory" {
        let mut inner = inner.lock().unwrap();
        inner.inventory_hits += 1;
        let query = uri.query().unwrap_or_default().to_owned();
        inner.last_inventory_queries.push(query.clone());

        if inner.always_reject_inventory_auth {
            return (
                StatusCode::UNAUTHORIZED,
                axum::Json(json!({"httpStatus": 401, "errors": [{"code": "INVALID_TOKEN"}]})),
            )
                .into_response();
        }
        if inner.expire_on_inventory_hit == Some(inner.inventory_hits) {
            inner.active_token = None;
            return (
                StatusCode::UNAUTHORIZED,
                axum::Json(json!({"httpStatus": 401, "errors": [{"code": "TOKEN_EXPIRED"}]})),
            )
                .into_response();
        }

        let expected = inner
            .active_token
            .as_ref()
            .map(|token| format!("Bearer {token}"));
        let supplied = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok());
        if expected.as_deref() != supplied {
            return (
                StatusCode::UNAUTHORIZED,
                axum::Json(json!({"httpStatus": 401, "errors": [{"code": "UNAUTHORIZED"}]})),
            )
                .into_response();
        }

        let page_num = url::form_urlencoded::parse(query.as_bytes())
            .find_map(|(k, v)| (k == "page").then(|| v.parse::<u64>().ok()).flatten())
            .unwrap_or(0);
        let hit = {
            let entry = inner.page_hits.entry(page_num).or_default();
            *entry += 1;
            *entry
        };
        let Some(responses) = inner.pages.get(&page_num) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let page = responses[(hit - 1).min(responses.len() - 1)].clone();
        let mut response = (page.status, axum::Json(page.body)).into_response();
        for (name, value) in &page.headers {
            response.headers_mut().append(
                header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        return response;
    }

    StatusCode::NOT_FOUND.into_response()
}
