//! Synthetic Fleet server for unit and API tests: serves paginated `GET /api/v1/fleet/hosts`
//! responses from fixtures, records every request path and method, and never calls a live
//! server. Uses `axum::handler::Handler` directly so no Axum router is constructed.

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

use super::{
    client::HOSTS_PATH,
    rules::{
        ENCRYPTION_PARAMETERS, EXCLUDED_PLATFORMS, EncryptionParameters, MAX_DAYS_SINCE_LAST_SEEN,
    },
};
use crate::test_settings::{Settings, Value as SettingValue};

/// Synthetic Bearer token accepted by [`FakeFleet`].
pub const API_TOKEN: &str = "fleet-fixture-bearer-token-9e4b2a1c";

/// Sentinel placed in unknown fields of synthetic responses; must never appear in receipts,
/// logs, checks, or HTTP responses.
pub const SECRET_SENTINEL: &str = "FLEET-DISK-KEY-SENTINEL-XXXX-YYYY";

pub const MAC_ENCRYPTED: u64 = 101;
pub const MAC_UNENCRYPTED: u64 = 102;
pub const MAC_NOT_REPORTED: u64 = 103;
pub const MAC_STALE: u64 = 104;
pub const WINDOWS_ENCRYPTED: u64 = 105;
pub const LINUX_UNENCRYPTED: u64 = 106;
pub const IPHONE: u64 = 107;
pub const MAC_OLD_RECORD: u64 = 108;
pub const MAC_NEW_RECORD: u64 = 109;
pub const UNKNOWN_PLATFORM: u64 = 110;
pub const OTHER_TEAM_MAC: u64 = 111;

/// The team the fixture connection reads.
pub const TEAM: u64 = 7;

/// One canned HTTP response for a fixture page.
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
        let body = json!({"message": format!("HTTP {}", status.as_u16())});
        Self {
            status,
            body,
            headers: Vec::new(),
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }
}

struct Inner {
    expected_token: String,
    pages: HashMap<usize, Vec<Page>>,
    hits: HashMap<usize, usize>,
    requests: Vec<(String, String)>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            expected_token: API_TOKEN.to_owned(),
            pages: HashMap::new(),
            hits: HashMap::new(),
            requests: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub struct FakeFleet {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

/// Fixture parameters: 7-day last-seen window, no excluded platform.
pub fn parameters() -> EncryptionParameters {
    EncryptionParameters {
        excluded_platforms: Vec::new(),
        max_days_since_last_seen: Some(7),
    }
}

pub fn settings_from(parameters: &EncryptionParameters) -> Settings {
    let mut settings = Settings::defaults(ENCRYPTION_PARAMETERS.parameters);
    if !parameters.excluded_platforms.is_empty() {
        settings = settings.with(
            EXCLUDED_PLATFORMS.key,
            EXCLUDED_PLATFORMS.normalized(SettingValue::Names {
                names: parameters.excluded_platforms.clone(),
            }),
        );
    }
    if let Some(days) = parameters.max_days_since_last_seen {
        settings = settings.with(
            MAX_DAYS_SINCE_LAST_SEEN.key,
            SettingValue::Days {
                days: u16::try_from(days).unwrap(),
            },
        );
    }
    settings
}

pub fn test_settings() -> Settings {
    settings_from(&parameters())
}

/// Writes [`API_TOKEN`] to a temporary regular file.
pub fn token_file() -> (tempfile::TempDir, PathBuf) {
    token_file_with(API_TOKEN)
}

/// Writes `value` to a temporary regular file.
pub fn token_file_with(value: &str) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("fleet-api-token");
    std::fs::write(&path, format!("{value}\n")).unwrap();
    (directory, path)
}

/// One host as `GET /api/v1/fleet/hosts` returns it. `encrypted = None` leaves
/// `disk_encryption_enabled` out, as Fleet does when it has no report.
pub fn host_json(
    id: u64,
    platform: &str,
    serial: Option<&str>,
    team: Option<u64>,
    days_since_seen: Option<i64>,
    encrypted: Option<bool>,
) -> Value {
    let now = Utc::now();
    let seen = days_since_seen.map_or_else(
        || "0001-01-01T00:00:00Z".to_owned(),
        |days| (now - Duration::days(days) - Duration::minutes(5)).to_rfc3339(),
    );
    let mut host = json!({
        "id": id,
        "hostname": format!("host-{id}.northwind.example"),
        "computer_name": format!("Northwind {id}"),
        "display_name": format!("Northwind {id}"),
        "hardware_serial": serial.unwrap_or(""),
        "platform": platform,
        "os_version": format!("{platform} 1.0"),
        "team_id": team,
        "team_name": team.map(|team| format!("Team {team}")),
        "seen_time": seen,
        "status": "online",
        "disk_encryption_key": SECRET_SENTINEL,
        "issues": {"failing_policies_count": 0, "total_issues_count": 0}
    });
    if let Some(encrypted) = encrypted {
        host["disk_encryption_enabled"] = json!(encrypted);
    }
    host
}

pub fn hosts_page(hosts: Vec<Value>, has_next_results: Option<bool>) -> Value {
    match has_next_results {
        Some(more) => json!({
            "hosts": hosts,
            "meta": {"has_next_results": more, "has_previous_results": false}
        }),
        None => json!({ "hosts": hosts }),
    }
}

impl FakeFleet {
    /// Starts a synthetic Fleet server loaded with a mixed Northwind fixture.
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

    pub fn set_expected_token(&self, token: &str) {
        self.inner.lock().unwrap().expected_token = token.to_owned();
    }

    pub fn set_page(&self, page: usize, responses: Vec<Page>) {
        let mut inner = self.inner.lock().unwrap();
        inner.hits.remove(&page);
        inner.pages.insert(page, responses);
    }

    pub fn clear_pages(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.pages.clear();
        inner.hits.clear();
    }

    /// Returns every `(METHOD, path_and_query)` received by the synthetic server.
    pub fn requests(&self) -> Vec<(String, String)> {
        self.inner.lock().unwrap().requests.clone()
    }

    /// Mixed fixture: an encrypted Mac and Windows PC, an unencrypted Mac and Linux computer, a
    /// Mac with no report, a stale Mac, an iPhone, a Mac enrolled twice (old unencrypted record,
    /// new encrypted one), an unknown platform, and a Mac of another team.
    pub fn northwind_hosts() -> Vec<Value> {
        vec![
            host_json(
                MAC_ENCRYPTED,
                "darwin",
                Some("C02ENC001"),
                Some(TEAM),
                Some(0),
                Some(true),
            ),
            host_json(
                MAC_UNENCRYPTED,
                "darwin",
                Some("C02UNE002"),
                Some(TEAM),
                Some(1),
                Some(false),
            ),
            host_json(
                MAC_NOT_REPORTED,
                "darwin",
                Some("C02NOR003"),
                Some(TEAM),
                Some(1),
                None,
            ),
            host_json(
                MAC_STALE,
                "darwin",
                Some("C02STA004"),
                Some(TEAM),
                Some(30),
                Some(true),
            ),
            host_json(
                WINDOWS_ENCRYPTED,
                "windows",
                Some("WIN-005"),
                Some(TEAM),
                Some(0),
                Some(true),
            ),
            host_json(
                LINUX_UNENCRYPTED,
                "ubuntu",
                Some("LNX-006"),
                Some(TEAM),
                Some(0),
                Some(false),
            ),
            host_json(IPHONE, "ios", Some("IPH-007"), Some(TEAM), Some(0), None),
            host_json(
                MAC_OLD_RECORD,
                "darwin",
                Some("C02DUP008"),
                Some(TEAM),
                Some(20),
                Some(false),
            ),
            host_json(
                MAC_NEW_RECORD,
                "darwin",
                Some("c02dup008"),
                Some(TEAM),
                Some(0),
                Some(true),
            ),
            host_json(
                UNKNOWN_PLATFORM,
                "",
                Some("UNK-010"),
                Some(TEAM),
                Some(0),
                Some(true),
            ),
            host_json(
                OTHER_TEAM_MAC,
                "darwin",
                Some("C02OTH011"),
                Some(TEAM + 1),
                Some(0),
                Some(false),
            ),
        ]
    }

    pub fn northwind(&self) {
        self.clear_pages();
        self.set_page(
            0,
            vec![Page::ok(hosts_page(Self::northwind_hosts(), Some(false)))],
        );
    }

    /// Passing fixture: every computer in scope encrypted and seen recently, plus an iPhone and a
    /// Mac of another team that do not disturb the outcome.
    pub fn all_passing(&self) {
        self.clear_pages();
        let hosts = vec![
            host_json(
                MAC_ENCRYPTED,
                "darwin",
                Some("C02ENC001"),
                Some(TEAM),
                Some(0),
                Some(true),
            ),
            host_json(
                WINDOWS_ENCRYPTED,
                "windows",
                Some("WIN-005"),
                Some(TEAM),
                Some(0),
                Some(true),
            ),
            host_json(IPHONE, "ios", Some("IPH-007"), Some(TEAM), Some(0), None),
            host_json(
                OTHER_TEAM_MAC,
                "darwin",
                Some("C02OTH011"),
                Some(TEAM + 1),
                Some(0),
                Some(false),
            ),
        ];
        self.set_page(0, vec![Page::ok(hosts_page(hosts, Some(false)))]);
    }
}

async fn handle(
    State(inner): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let path = uri.path().to_owned();
    let query = uri.query().unwrap_or_default().to_owned();
    let full = if query.is_empty() {
        path.clone()
    } else {
        format!("{path}?{query}")
    };

    let mut inner = inner.lock().unwrap();
    inner.requests.push((method.as_str().to_owned(), full));

    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }

    let expected_auth = format!("Bearer {}", inner.expected_token);
    let supplied = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    if supplied != Some(expected_auth.as_str()) {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({"message": "Authentication required"})),
        )
            .into_response();
    }
    if path != HOSTS_PATH {
        return StatusCode::NOT_FOUND.into_response();
    }

    let page = url::form_urlencoded::parse(query.as_bytes())
        .find_map(|(k, v)| (k == "page").then(|| v.parse::<usize>().ok()).flatten())
        .unwrap_or(0);
    let inner = &mut *inner;
    let hit = {
        let entry = inner.hits.entry(page).or_default();
        *entry += 1;
        *entry
    };
    let Some(responses) = inner.pages.get(&page) else {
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
    response
}
