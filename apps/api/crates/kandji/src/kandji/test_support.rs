//! Synthetic Kandji (Iru) Prism server for unit and API tests: serves paginated
//! `GET /api/v1/prism/device_information` and `GET /api/v1/prism/filevault` responses from
//! fixtures, records every request path and method, and never calls a live tenant.
//! Uses `axum::handler::Handler` directly so no Axum router is constructed.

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
use open_compliance_connectors::token_account::test_support::asks_host;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::{
    client::{DEVICE_INFORMATION_PATH, FILEVAULT_PATH, FIREWALL_PATH},
    rules::{
        EXCLUDED_BLUEPRINT_IDS, FILEVAULT_PARAMETERS, FileVaultParameters,
        MAX_DAYS_SINCE_LAST_CHECKIN,
    },
};
use crate::test_settings::{Settings, Value as SettingValue};

/// Synthetic Bearer token accepted by [`FakeKandji`].
pub const API_TOKEN: &str = "kandji-fixture-bearer-token-9e4b2a1c";

/// Sentinel values placed in unknown fields of synthetic responses; must never appear in receipts,
/// logs, checks, or HTTP responses.
pub const RECOVERY_KEY_SENTINEL: &str = "KANDJI-PRK-SENTINEL-XXXX-YYYY-ZZZZ";

pub const MAC_ENCRYPTED: &str = "dev-mac-encrypted";
pub const MAC_UNENCRYPTED: &str = "dev-mac-unencrypted";
pub const MAC_KEY_NOT_ESCROWED: &str = "dev-mac-not-escrowed";
pub const MAC_MISSING_REPORT: &str = "dev-mac-no-fv-report";
pub const MAC_MISSING_FROM_ROSTER: &str = "dev-mac-orphan-fv";
pub const MAC_MISSING_SERIAL: &str = "dev-mac-missing-serial";
pub const MAC_STALE: &str = "dev-mac-stale";
pub const MAC_EXCLUDED_BLUEPRINT: &str = "dev-mac-excluded-bp";
pub const MAC_UNMANAGED: &str = "dev-mac-unmanaged";
pub const WIN_LAPTOP: &str = "dev-win-laptop";
pub const APPLE_TV: &str = "dev-apple-tv";

pub const EXCLUDED_BLUEPRINT_ID: &str = "bp-lab-excluded-99";
pub const STANDARD_BLUEPRINT_ID: &str = "bp-standard-01";

/// What Kandji answers a token of the tenant at `host`, such as `north.api.kandji.io`, when it is
/// asked there: a tenant without devices.
pub fn own_tenant(host: &str, uri: &Uri, headers: &HeaderMap) -> Option<Value> {
    let page = [DEVICE_INFORMATION_PATH, FILEVAULT_PATH].contains(&uri.path());
    (page && asks_host(headers, host)).then(|| json!({"data": [], "total": 0}))
}

/// One canned HTTP response for a fixture endpoint & offset.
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
        let body = match status {
            StatusCode::FORBIDDEN => {
                json!({"detail": "You do not have permission to perform this action."})
            }
            StatusCode::TOO_MANY_REQUESTS => json!({"message": "API rate limit exceeded"}),
            _ => json!({"detail": format!("HTTP {}", status.as_u16())}),
        };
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
    device_pages: HashMap<usize, Vec<Page>>,
    device_hits: HashMap<usize, usize>,
    filevault_pages: HashMap<usize, Vec<Page>>,
    filevault_hits: HashMap<usize, usize>,
    requests: Vec<(String, String)>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            expected_token: API_TOKEN.to_owned(),
            device_pages: HashMap::new(),
            device_hits: HashMap::new(),
            filevault_pages: HashMap::new(),
            filevault_hits: HashMap::new(),
            requests: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub struct FakeKandji {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

/// Fixture FileVault parameters: 7-day check-in window, `EXCLUDED_BLUEPRINT_ID` excluded.
pub fn filevault_parameters() -> FileVaultParameters {
    FileVaultParameters {
        excluded_blueprint_ids: vec![EXCLUDED_BLUEPRINT_ID.to_owned()],
        max_days_since_last_checkin: Some(7),
    }
}

pub fn filevault_settings_from(parameters: &FileVaultParameters) -> Settings {
    let mut settings = Settings::defaults(FILEVAULT_PARAMETERS.parameters);
    if !parameters.excluded_blueprint_ids.is_empty() {
        settings = settings.with(
            EXCLUDED_BLUEPRINT_IDS.key,
            EXCLUDED_BLUEPRINT_IDS.normalized(SettingValue::Names {
                names: parameters.excluded_blueprint_ids.clone(),
            }),
        );
    }
    if let Some(days) = parameters.max_days_since_last_checkin {
        settings = settings.with(
            MAX_DAYS_SINCE_LAST_CHECKIN.key,
            SettingValue::Days {
                days: u16::try_from(days).unwrap(),
            },
        );
    }
    settings
}

pub fn filevault_test_settings() -> Settings {
    filevault_settings_from(&filevault_parameters())
}

/// Writes [`API_TOKEN`] to a temporary regular file.
pub fn token_file() -> (tempfile::TempDir, PathBuf) {
    token_file_with(API_TOKEN)
}

/// Writes `value` to a temporary regular file.
pub fn token_file_with(value: &str) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("kandji-api-token");
    std::fs::write(&path, format!("{value}\n")).unwrap();
    (directory, path)
}

#[allow(clippy::too_many_arguments)]
pub fn device_json(
    device_id: &str,
    name: &str,
    family: Option<&str>,
    serial_number: Option<&str>,
    email: &str,
    blueprint_id: &str,
    mdm_enabled: Option<bool>,
    days_since_checkin: Option<i64>,
) -> Value {
    let now = Utc::now();
    let last_checkin = days_since_checkin.map(|days| (now - Duration::days(days)).to_rfc3339());
    json!({
        "device_id": device_id,
        "device__name": name,
        "device__family": family,
        "device__user_email": email,
        "blueprint_id": blueprint_id,
        "blueprint_name": format!("Blueprint {blueprint_id}"),
        "serial_number": serial_number,
        "os_version": "15.1.1",
        "display_os_version": "macOS 15.1.1",
        "host_name": format!("{device_id}.corp.example"),
        "local_hostname": format!("{device_id}.local"),
        "mdm_enabled": mdm_enabled,
        "last_checkin": last_checkin,
        "last_collected_at": now.to_rfc3339(),
        "filevault_recovery_key": RECOVERY_KEY_SENTINEL
    })
}

pub fn filevault_json(
    device_id: &str,
    name: &str,
    serial_number: Option<&str>,
    blueprint_id: &str,
    status: Option<bool>,
    key_escrowed: Option<bool>,
) -> Value {
    let now = Utc::now();
    json!({
        "device_id": device_id,
        "device__name": name,
        "device__family": "Mac",
        "device__user_email": format!("{device_id}@northwind.example"),
        "blueprint_id": blueprint_id,
        "blueprint_name": format!("Blueprint {blueprint_id}"),
        "serial_number": serial_number,
        "status": status,
        "key_type": "Personal Recovery Key",
        "key_escrowed": key_escrowed,
        "regeneration_needed": false,
        "last_checkin": (now - Duration::hours(2)).to_rfc3339(),
        "last_collected_at": now.to_rfc3339(),
        "recovery_key": RECOVERY_KEY_SENTINEL
    })
}

pub fn prism_page(offset: usize, limit: usize, total: Option<usize>, data: Vec<Value>) -> Value {
    json!({
        "offset": offset,
        "limit": limit,
        "total": total,
        "cursor": null,
        "data": data
    })
}

impl FakeKandji {
    /// Starts a synthetic Kandji server loaded with a mixed Northwind fleet fixture.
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

    pub fn set_device_page(&self, offset: usize, responses: Vec<Page>) {
        let mut inner = self.inner.lock().unwrap();
        inner.device_hits.remove(&offset);
        inner.device_pages.insert(offset, responses);
    }

    pub fn set_filevault_page(&self, offset: usize, responses: Vec<Page>) {
        let mut inner = self.inner.lock().unwrap();
        inner.filevault_hits.remove(&offset);
        inner.filevault_pages.insert(offset, responses);
    }

    pub fn clear_pages(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.device_pages.clear();
        inner.device_hits.clear();
        inner.filevault_pages.clear();
        inner.filevault_hits.clear();
    }

    /// Returns every `(METHOD, path_and_query)` received by the synthetic server.
    pub fn requests(&self) -> Vec<(String, String)> {
        self.inner.lock().unwrap().requests.clone()
    }

    /// Mixed fleet covering encrypted, unencrypted, key not escrowed, missing report, missing from
    /// roster, missing serial, stale check-in, excluded blueprint, unmanaged, Windows, and Apple TV.
    pub fn northwind(&self) {
        self.clear_pages();
        let devices = vec![
            device_json(
                MAC_ENCRYPTED,
                "Ana's MacBook Pro",
                Some("Mac"),
                Some("C02ENC001"),
                "ana@northwind.example",
                STANDARD_BLUEPRINT_ID,
                Some(true),
                Some(1),
            ),
            device_json(
                MAC_UNENCRYPTED,
                "Ben's MacBook Air",
                Some("Mac"),
                Some("C02UNENC02"),
                "ben@northwind.example",
                STANDARD_BLUEPRINT_ID,
                Some(true),
                Some(1),
            ),
            device_json(
                MAC_KEY_NOT_ESCROWED,
                "Cleo's MacBook Pro",
                Some("Mac"),
                Some("C02NOESC03"),
                "cleo@northwind.example",
                STANDARD_BLUEPRINT_ID,
                Some(true),
                Some(1),
            ),
            device_json(
                MAC_MISSING_REPORT,
                "Dev's Mac mini",
                Some("Mac"),
                Some("C02NOREP04"),
                "dev@northwind.example",
                STANDARD_BLUEPRINT_ID,
                Some(true),
                Some(1),
            ),
            device_json(
                MAC_MISSING_SERIAL,
                "Ece's MacBook Air",
                Some("Mac"),
                None,
                "ece@northwind.example",
                STANDARD_BLUEPRINT_ID,
                Some(true),
                Some(1),
            ),
            device_json(
                MAC_STALE,
                "Farah's MacBook Pro",
                Some("Mac"),
                Some("C02STALE06"),
                "farah@northwind.example",
                STANDARD_BLUEPRINT_ID,
                Some(true),
                Some(30),
            ),
            device_json(
                MAC_EXCLUDED_BLUEPRINT,
                "Lab Mac 1",
                Some("Mac"),
                Some("C02LAB007"),
                "lab@northwind.example",
                EXCLUDED_BLUEPRINT_ID,
                Some(true),
                Some(1),
            ),
            device_json(
                MAC_UNMANAGED,
                "Retired Mac",
                Some("Mac"),
                Some("C02RET008"),
                "retired@northwind.example",
                STANDARD_BLUEPRINT_ID,
                Some(false),
                Some(1),
            ),
            device_json(
                WIN_LAPTOP,
                "Finance Windows Laptop",
                Some("Windows"),
                Some("WIN-SER-009"),
                "fin@northwind.example",
                STANDARD_BLUEPRINT_ID,
                Some(true),
                Some(1),
            ),
            device_json(
                APPLE_TV,
                "Boardroom Apple TV",
                Some("AppleTV"),
                Some("ATV-SER-010"),
                "facilities@northwind.example",
                STANDARD_BLUEPRINT_ID,
                Some(true),
                Some(1),
            ),
        ];
        let fv = vec![
            filevault_json(
                MAC_ENCRYPTED,
                "Ana's MacBook Pro",
                Some("C02ENC001"),
                STANDARD_BLUEPRINT_ID,
                Some(true),
                Some(true),
            ),
            filevault_json(
                MAC_UNENCRYPTED,
                "Ben's MacBook Air",
                Some("C02UNENC02"),
                STANDARD_BLUEPRINT_ID,
                Some(false),
                Some(false),
            ),
            filevault_json(
                MAC_KEY_NOT_ESCROWED,
                "Cleo's MacBook Pro",
                Some("C02NOESC03"),
                STANDARD_BLUEPRINT_ID,
                Some(true),
                Some(false),
            ),
            filevault_json(
                MAC_MISSING_SERIAL,
                "Ece's MacBook Air",
                None,
                STANDARD_BLUEPRINT_ID,
                Some(true),
                Some(true),
            ),
            filevault_json(
                MAC_STALE,
                "Farah's MacBook Pro",
                Some("C02STALE06"),
                STANDARD_BLUEPRINT_ID,
                Some(true),
                Some(true),
            ),
            filevault_json(
                MAC_EXCLUDED_BLUEPRINT,
                "Lab Mac 1",
                Some("C02LAB007"),
                EXCLUDED_BLUEPRINT_ID,
                Some(false),
                Some(false),
            ),
            filevault_json(
                MAC_MISSING_FROM_ROSTER,
                "Orphan Mac",
                Some("C02ORPHAN99"),
                STANDARD_BLUEPRINT_ID,
                Some(true),
                Some(true),
            ),
        ];
        let device_total = devices.len();
        let fv_total = fv.len();
        self.set_device_page(
            0,
            vec![Page::ok(prism_page(0, 300, Some(device_total), devices))],
        );
        self.set_filevault_page(0, vec![Page::ok(prism_page(0, 300, Some(fv_total), fv))]);
    }

    /// Passing fleet: all in-scope managed Macs encrypted with escrowed keys, valid serials, and
    /// recent check-ins, plus out-of-scope Windows, Apple TV, excluded blueprint, and unmanaged
    /// devices that do not disturb the passing outcome.
    pub fn all_passing(&self) {
        self.clear_pages();
        let devices = vec![
            device_json(
                MAC_ENCRYPTED,
                "Ana's MacBook Pro",
                Some("Mac"),
                Some("C02ENC001"),
                "ana@northwind.example",
                STANDARD_BLUEPRINT_ID,
                Some(true),
                Some(1),
            ),
            device_json(
                MAC_EXCLUDED_BLUEPRINT,
                "Lab Mac 1",
                Some("Mac"),
                Some("C02LAB007"),
                "lab@northwind.example",
                EXCLUDED_BLUEPRINT_ID,
                Some(true),
                Some(1),
            ),
            device_json(
                MAC_UNMANAGED,
                "Retired Mac",
                Some("Mac"),
                Some("C02RET008"),
                "retired@northwind.example",
                STANDARD_BLUEPRINT_ID,
                Some(false),
                Some(1),
            ),
            device_json(
                WIN_LAPTOP,
                "Finance Windows Laptop",
                Some("Windows"),
                Some("WIN-SER-009"),
                "fin@northwind.example",
                STANDARD_BLUEPRINT_ID,
                Some(true),
                Some(1),
            ),
            device_json(
                APPLE_TV,
                "Boardroom Apple TV",
                Some("AppleTV"),
                Some("ATV-SER-010"),
                "facilities@northwind.example",
                STANDARD_BLUEPRINT_ID,
                Some(true),
                Some(1),
            ),
        ];
        let fv = vec![
            filevault_json(
                MAC_ENCRYPTED,
                "Ana's MacBook Pro",
                Some("C02ENC001"),
                STANDARD_BLUEPRINT_ID,
                Some(true),
                Some(true),
            ),
            filevault_json(
                MAC_EXCLUDED_BLUEPRINT,
                "Lab Mac 1",
                Some("C02LAB007"),
                EXCLUDED_BLUEPRINT_ID,
                Some(false),
                Some(false),
            ),
        ];
        let device_total = devices.len();
        let fv_total = fv.len();
        self.set_device_page(
            0,
            vec![Page::ok(prism_page(0, 300, Some(device_total), devices))],
        );
        self.set_filevault_page(0, vec![Page::ok(prism_page(0, 300, Some(fv_total), fv))]);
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
            axum::Json(json!({"detail": "Invalid token."})),
        )
            .into_response();
    }

    let offset = url::form_urlencoded::parse(query.as_bytes())
        .find_map(|(k, v)| (k == "offset").then(|| v.parse::<usize>().ok()).flatten())
        .unwrap_or(0);

    let inner = &mut *inner;
    let (pages, hits) = if path == DEVICE_INFORMATION_PATH {
        (&inner.device_pages, &mut inner.device_hits)
    } else if path == FILEVAULT_PATH {
        (&inner.filevault_pages, &mut inner.filevault_hits)
    } else if path == FIREWALL_PATH {
        let records = vec![json!({
            "device_id": MAC_ENCRYPTED,
            "status": false,
            "last_collected_at": Utc::now().to_rfc3339(),
        })];
        return axum::Json(prism_page(0, 300, Some(1), records)).into_response();
    } else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let hit = {
        let entry = hits.entry(offset).or_default();
        *entry += 1;
        *entry
    };
    let Some(responses) = pages.get(&offset) else {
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
