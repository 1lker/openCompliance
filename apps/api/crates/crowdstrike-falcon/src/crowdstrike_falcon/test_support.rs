//! Synthetic CrowdStrike Falcon tenant and fixture builders for tests: OAuth2 client-credentials
//! token issuance (`POST /oauth2/token`), Hosts, Alerts v2, Discover, Network Scan, Sensor Update
//! Policies, and Spotlight Vulnerabilities. No test calls a live CrowdStrike API.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use axum::{
    body::Bytes,
    extract::State,
    handler::Handler,
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::{
    client::{
        ALERTS_QUERY_FILTER, ALERTS_QUERY_MAX_WINDOW, ALERTS_QUERY_PAGE_LIMIT,
        DISCOVER_HOSTS_FILTER, DISCOVER_PAGE_LIMIT, NETSCAN_PAGE_LIMIT,
        SENSOR_UPDATE_POLICIES_PAGE_LIMIT, SPOTLIGHT_CLOSED_FILTER, SPOTLIGHT_CLOSED_PROBE_LIMIT,
        SPOTLIGHT_OPEN_FILTER, SPOTLIGHT_PAGE_LIMIT, SPOTLIGHT_SORT,
    },
    rules::{
        EXCLUDED_SERIAL_NUMBERS, MAX_COMPUTERS_WITHOUT_SERIAL, MAX_DAYS_SINCE_LAST_SEEN, PARAMETERS,
    },
};
use crate::{
    connector_contract::Provider,
    device_roster::{Device, Platform, Recorded, Roster},
    test_settings::{Settings, Value as SettingValue},
};

/// Default synthetic OAuth2 credentials and bearer token for `FakeFalcon`.
pub const CLIENT_ID: &str = "falcon-fixture-client-id";
pub const CLIENT_SECRET: &str = "falcon-fixture-secret-9e4b2a7d";
pub const ACCESS_TOKEN: &str = "falcon-fixture-bearer-token-3c8f1a";

/// Default hosts page path (page 1, `limit=10000`, `offset` omitted).
pub const HOSTS_FIRST_PAGE: &str = "/devices/combined/devices/v1?limit=10000";
/// Alerts v2 entity hydration POST path.
pub const ALERTS_ENTITIES_PATH: &str = "/alerts/entities/alerts/v2";

fn path_with_query(path: &str, pairs: &[(&str, String)]) -> String {
    let mut url = Url::parse("https://api.crowdstrike.com").unwrap();
    url.set_path(path);
    {
        let mut query = url.query_pairs_mut();
        for (key, value) in pairs {
            query.append_pair(key, value);
        }
    }
    match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_owned(),
    }
}

pub fn alerts_query_path(offset: Option<usize>) -> String {
    let limit = match offset {
        Some(off) => ALERTS_QUERY_PAGE_LIMIT.min(ALERTS_QUERY_MAX_WINDOW.saturating_sub(off)),
        None => ALERTS_QUERY_PAGE_LIMIT,
    };
    let mut pairs = vec![
        ("filter", ALERTS_QUERY_FILTER.to_owned()),
        ("limit", limit.to_string()),
    ];
    if let Some(offset) = offset {
        pairs.push(("offset", offset.to_string()));
    }
    path_with_query("/alerts/queries/alerts/v2", &pairs)
}

pub fn discover_hosts_path(after: Option<&str>) -> String {
    let mut pairs = vec![
        ("filter", DISCOVER_HOSTS_FILTER.to_owned()),
        ("limit", DISCOVER_PAGE_LIMIT.to_string()),
    ];
    if let Some(after) = after {
        pairs.push(("after", after.to_owned()));
    }
    path_with_query("/discover/combined/hosts/v1", &pairs)
}

pub fn netscan_scans_query_path(offset: Option<usize>) -> String {
    let mut pairs = vec![("limit", NETSCAN_PAGE_LIMIT.to_string())];
    if let Some(offset) = offset {
        pairs.push(("offset", offset.to_string()));
    }
    path_with_query("/netscan/queries/scans/v1", &pairs)
}

pub fn netscan_scans_entities_path(ids: &[&str]) -> String {
    let pairs: Vec<(&str, String)> = ids.iter().map(|id| ("ids", (*id).to_owned())).collect();
    path_with_query("/netscan/entities/scans/v1", &pairs)
}

pub fn netscan_runs_query_path(offset: Option<usize>) -> String {
    let mut pairs = vec![("limit", NETSCAN_PAGE_LIMIT.to_string())];
    if let Some(offset) = offset {
        pairs.push(("offset", offset.to_string()));
    }
    path_with_query("/netscan/queries/scan-runs/v1", &pairs)
}

pub fn netscan_runs_entities_path(ids: &[&str]) -> String {
    let pairs: Vec<(&str, String)> = ids.iter().map(|id| ("ids", (*id).to_owned())).collect();
    path_with_query("/netscan/entities/scan-runs/v1", &pairs)
}

pub fn sensor_update_policies_path(offset: Option<&str>) -> String {
    let mut pairs = vec![("limit", SENSOR_UPDATE_POLICIES_PAGE_LIMIT.to_string())];
    if let Some(offset) = offset {
        pairs.push(("offset", offset.to_owned()));
    }
    path_with_query("/policy/combined/sensor-update/v2", &pairs)
}

pub fn spotlight_vulnerabilities_path(after: Option<&str>) -> String {
    let mut pairs = vec![
        ("filter", SPOTLIGHT_OPEN_FILTER.to_owned()),
        ("facet", "host_info".to_owned()),
        ("sort", SPOTLIGHT_SORT.to_owned()),
        ("limit", SPOTLIGHT_PAGE_LIMIT.to_string()),
    ];
    if let Some(after) = after {
        pairs.push(("after", after.to_owned()));
    }
    path_with_query("/spotlight/combined/vulnerabilities/v1", &pairs)
}

pub fn spotlight_closed_probe_path() -> String {
    let pairs = [
        ("filter", SPOTLIGHT_CLOSED_FILTER.to_owned()),
        ("facet", "host_info".to_owned()),
        ("sort", SPOTLIGHT_SORT.to_owned()),
        ("limit", SPOTLIGHT_CLOSED_PROBE_LIMIT.to_string()),
    ];
    path_with_query("/spotlight/combined/vulnerabilities/v1", &pairs)
}

/// Roster computer IDs for the Northwind fixture (one per case).
pub const COVERED: &str = "dev-covered";
pub const STALE: &str = "dev-stale";
pub const UNMATCHED: &str = "dev-unmatched";
pub const NO_SERIAL: &str = "dev-no-serial";
pub const EXCLUDED: &str = "dev-excluded";
pub const PHONE: &str = "dev-phone";

/// One scripted HTTP response from [`FakeFalcon`].
#[derive(Clone)]
pub struct Page {
    pub status: StatusCode,
    pub body: PageBody,
    pub headers: Vec<(String, String)>,
}

/// Response payload: structured JSON or raw bytes (for testing malformed non-JSON responses).
#[derive(Clone)]
pub enum PageBody {
    Json(Value),
    Raw(String),
}

impl Page {
    pub fn ok(body: Value) -> Self {
        Self {
            status: StatusCode::OK,
            body: PageBody::Json(body),
            headers: Vec::new(),
        }
    }

    pub fn created(body: Value) -> Self {
        Self {
            status: StatusCode::CREATED,
            body: PageBody::Json(body),
            headers: Vec::new(),
        }
    }

    pub fn status(status: StatusCode) -> Self {
        Self {
            status,
            body: PageBody::Json(json!({
                "errors": [{"code": status.as_u16(), "message": "refused"}]
            })),
            headers: Vec::new(),
        }
    }

    pub fn json_status(status: StatusCode, body: Value) -> Self {
        Self {
            status,
            body: PageBody::Json(body),
            headers: Vec::new(),
        }
    }

    pub fn raw(status: StatusCode, body: impl Into<String>) -> Self {
        Self {
            status,
            body: PageBody::Raw(body.into()),
            headers: Vec::new(),
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    fn into_response(self) -> Response {
        let mut response = match self.body {
            PageBody::Json(value) => (self.status, axum::Json(value)).into_response(),
            PageBody::Raw(text) => (self.status, text).into_response(),
        };
        for (name, value) in &self.headers {
            response.headers_mut().append(
                header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        response
    }
}

/// Writes [`CLIENT_SECRET`] to a temporary file on disk.
pub fn secret_file() -> (tempfile::TempDir, PathBuf) {
    secret_file_with(&format!("{CLIENT_SECRET}\n"))
}

/// Writes custom `contents` to a temporary file on disk.
pub fn secret_file_with(contents: &str) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("crowdstrike-falcon-secret");
    std::fs::write(&path, contents).unwrap();
    (directory, path)
}

/// Builds a [`Settings`] with all three CrowdStrike Falcon sensor coverage parameters unset.
pub fn unset_settings() -> Settings {
    Settings::defaults(PARAMETERS.parameters)
}

/// Builds normalized [`Settings`] conforming to [`PARAMETERS`].
pub fn settings_with(
    max_days: Option<u16>,
    max_without_serial: Option<u32>,
    excluded_serials: Option<Vec<&str>>,
) -> Settings {
    let mut settings = unset_settings();
    if let Some(days) = max_days {
        settings = settings.with(MAX_DAYS_SINCE_LAST_SEEN.key, SettingValue::Days { days });
    }
    if let Some(count) = max_without_serial {
        settings = settings.with(
            MAX_COMPUTERS_WITHOUT_SERIAL.key,
            SettingValue::Count { count },
        );
    }
    if let Some(serials) = excluded_serials {
        let names = serials.into_iter().map(str::to_owned).collect();
        settings = settings.with(
            EXCLUDED_SERIAL_NUMBERS.key,
            EXCLUDED_SERIAL_NUMBERS.normalized(SettingValue::Names { names }),
        );
    }
    settings
}

/// Builds one [`Device`] for synthetic [`Roster`] fixtures.
pub fn roster_device(
    id: &str,
    serial: Option<&str>,
    hostname: Option<&str>,
    platform: Platform,
) -> Device {
    Device {
        id: id.to_owned(),
        serial_number: serial.map(str::to_owned),
        hostname: hostname.map(str::to_owned),
        entra_device_id: None,
        platform,
        source_platform: Some(format!("{platform:?}")),
    }
}

/// Builds a complete recorded device roster.
pub fn complete_roster(provider: Provider, as_of: DateTime<Utc>, devices: Vec<Device>) -> Recorded {
    Recorded::single(
        provider,
        Roster {
            as_of,
            complete: true,
            devices,
        },
    )
}

/// Builds an incomplete recorded device roster.
pub fn incomplete_roster(provider: Provider, as_of: DateTime<Utc>) -> Recorded {
    Recorded::single(
        provider,
        Roster {
            as_of,
            complete: false,
            devices: Vec::new(),
        },
    )
}

/// Northwind synthetic device roster containing one device per core case: covered, stale,
/// unmatched, missing serial (with hostname), excluded serial, and an out-of-scope iOS phone.
pub fn northwind_roster(as_of: DateTime<Utc>) -> Recorded {
    complete_roster(
        Provider::Rippling,
        as_of,
        vec![
            roster_device(
                COVERED,
                Some("SN-COVERED-01"),
                Some("covered.northwind.example"),
                Platform::Macos,
            ),
            roster_device(
                STALE,
                Some("SN-STALE-02"),
                Some("stale.northwind.example"),
                Platform::Windows,
            ),
            roster_device(
                UNMATCHED,
                Some("SN-UNMATCHED-03"),
                Some("unmatched.northwind.example"),
                Platform::Linux,
            ),
            roster_device(
                NO_SERIAL,
                None,
                Some("noserial.northwind.example"),
                Platform::Macos,
            ),
            roster_device(
                EXCLUDED,
                Some("SN-LOANER-05"),
                Some("loaner.northwind.example"),
                Platform::Macos,
            ),
            roster_device(
                PHONE,
                Some("SN-PHONE-06"),
                Some("phone.northwind.example"),
                Platform::Ios,
            ),
        ],
    )
}

/// Builds one CrowdStrike Falcon host JSON object as returned by `/devices/combined/devices/v1`.
pub fn host(
    device_id: &str,
    serial: Option<&str>,
    hostname: Option<&str>,
    last_seen: Option<DateTime<Utc>>,
) -> Value {
    json!({
        "device_id": device_id,
        "serial_number": serial,
        "hostname": hostname,
        "platform_name": "Mac",
        "os_version": "macOS 15.1",
        "agent_version": "7.18.18804.0",
        "last_seen": last_seen.map(|dt| dt.to_rfc3339()),
        "status": "normal",
        "reduced_functionality_mode": "no"
    })
}

/// Builds one CrowdStrike Falcon `/devices/combined/devices/v1` response body.
pub fn hosts_page(
    resources: Vec<Value>,
    next: Option<Value>,
    offset: Option<Value>,
    total: Option<usize>,
    errors: Vec<Value>,
) -> Value {
    let mut pagination = serde_json::Map::new();
    if let Some(next) = next {
        pagination.insert("next".to_owned(), next);
    }
    if let Some(offset) = offset {
        pagination.insert("offset".to_owned(), offset);
    }
    if let Some(total) = total {
        pagination.insert("total".to_owned(), json!(total));
    }
    json!({
        "meta": {
            "pagination": Value::Object(pagination),
        },
        "resources": resources,
        "errors": errors,
    })
}

/// Builds a cursor (`after`)-paginated CrowdStrike response body (Discover, Spotlight).
pub fn after_page(
    resources: Vec<Value>,
    after: Option<&str>,
    limit: Option<usize>,
    total: Option<usize>,
    errors: Vec<Value>,
) -> Value {
    let mut pagination = serde_json::Map::new();
    if let Some(after) = after {
        pagination.insert("after".to_owned(), json!(after));
    }
    if let Some(limit) = limit {
        pagination.insert("limit".to_owned(), json!(limit));
    }
    if let Some(total) = total {
        pagination.insert("total".to_owned(), json!(total));
    }
    json!({
        "meta": {
            "pagination": Value::Object(pagination),
        },
        "resources": resources,
        "errors": errors,
    })
}

/// Builds an offset-paginated CrowdStrike response body (Alerts v2, Netscan, Sensor Update Policy).
pub fn offset_page(
    resources: Vec<Value>,
    offset: Option<usize>,
    limit: Option<usize>,
    total: Option<usize>,
    errors: Vec<Value>,
) -> Value {
    let mut pagination = serde_json::Map::new();
    if let Some(offset) = offset {
        pagination.insert("offset".to_owned(), json!(offset));
    }
    if let Some(limit) = limit {
        pagination.insert("limit".to_owned(), json!(limit));
    }
    if let Some(total) = total {
        pagination.insert("total".to_owned(), json!(total));
    }
    json!({
        "meta": {
            "pagination": Value::Object(pagination),
        },
        "resources": resources,
        "errors": errors,
    })
}

#[derive(Default)]
struct Inner {
    token_pages: Vec<Page>,
    token_hits: usize,
    refuse_client: bool,
    pages: HashMap<String, Vec<Page>>,
    post_pages: HashMap<String, Vec<Page>>,
    hits: HashMap<String, usize>,
    post_hits: HashMap<String, usize>,
    post_bodies: HashMap<String, Vec<Value>>,
    secrets: Vec<String>,
}

/// Synthetic CrowdStrike Falcon API server bound to a loopback port.
#[derive(Clone)]
pub struct FakeFalcon {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

impl FakeFalcon {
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
        Self { inner, origin }
    }

    /// Scripts the responses for `POST /oauth2/token` in sequence (repeating the last page).
    pub fn set_token_pages(&self, pages: Vec<Page>) {
        self.inner.lock().unwrap().token_pages = pages;
    }

    /// Rejects all client credentials on `POST /oauth2/token` with HTTP 401.
    pub fn refuse_client(&self) {
        self.inner.lock().unwrap().refuse_client = true;
    }

    /// Scripts responses for `GET {path}` (including query string), repeating the last page.
    pub fn set(&self, path: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .pages
            .insert(path.to_owned(), pages);
    }

    /// Scripts responses for `POST {path}` (including query string), repeating the last page.
    pub fn set_post(&self, path: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .post_pages
            .insert(path.to_owned(), pages);
    }

    /// Scripts empty 200 OK listings for all five non-host endpoints (Alerts v2, Discover,
    /// Network Scan scans & runs, Sensor Update Policies, Spotlight) so tests focused on Hosts
    /// or sensor coverage observe clean connection health without masking unscripted errors.
    pub fn serve_extra_endpoints_empty(&self) {
        self.set(
            &alerts_query_path(None),
            vec![Page::ok(offset_page(
                Vec::new(),
                Some(0),
                Some(ALERTS_QUERY_PAGE_LIMIT),
                Some(0),
                Vec::new(),
            ))],
        );
        self.set(
            &discover_hosts_path(None),
            vec![Page::ok(after_page(
                Vec::new(),
                None,
                Some(DISCOVER_PAGE_LIMIT),
                Some(0),
                Vec::new(),
            ))],
        );
        self.set(
            &netscan_scans_query_path(None),
            vec![Page::ok(offset_page(
                Vec::new(),
                Some(0),
                Some(NETSCAN_PAGE_LIMIT),
                Some(0),
                Vec::new(),
            ))],
        );
        self.set(
            &netscan_runs_query_path(None),
            vec![Page::ok(offset_page(
                Vec::new(),
                Some(0),
                Some(NETSCAN_PAGE_LIMIT),
                Some(0),
                Vec::new(),
            ))],
        );
        self.set(
            &sensor_update_policies_path(None),
            vec![Page::ok(offset_page(
                Vec::new(),
                Some(0),
                Some(SENSOR_UPDATE_POLICIES_PAGE_LIMIT),
                Some(0),
                Vec::new(),
            ))],
        );
        self.set(
            &spotlight_vulnerabilities_path(None),
            vec![Page::ok(after_page(
                Vec::new(),
                None,
                Some(SPOTLIGHT_PAGE_LIMIT),
                Some(0),
                Vec::new(),
            ))],
        );
        self.set(
            &spotlight_closed_probe_path(),
            vec![Page::ok(after_page(
                Vec::new(),
                None,
                Some(SPOTLIGHT_CLOSED_PROBE_LIMIT),
                Some(0),
                Vec::new(),
            ))],
        );
    }

    /// Configures `GET /devices/combined/devices/v1?limit=10000` to return 403 Forbidden.
    pub fn deny_hosts_scope(&self) {
        self.set(
            HOSTS_FIRST_PAGE,
            vec![Page::json_status(
                StatusCode::FORBIDDEN,
                json!({
                    "errors": [{
                        "code": 403,
                        "message": "access denied, authorization failed (missing Hosts: READ)"
                    }]
                }),
            )],
        );
    }

    /// Serves the Northwind hosts fixture matching `COVERED` (recent), `STALE` (30 days old),
    /// `NO_SERIAL` (by hostname, recent), plus one unmatched Falcon host.
    pub fn serve_northwind(&self, as_of: DateTime<Utc>) {
        self.serve_extra_endpoints_empty();
        self.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                vec![
                    host(
                        "aid-covered-1",
                        Some("sn-covered-01"),
                        Some("covered.northwind.example"),
                        Some(as_of - Duration::hours(2)),
                    ),
                    host(
                        "aid-stale-2",
                        Some("SN-STALE-02"),
                        Some("stale.northwind.example"),
                        Some(as_of - Duration::days(30)),
                    ),
                    host(
                        "aid-noserial-4",
                        Some("SN-FALCON-ONLY-4"),
                        Some("NOSERIAL.NORTHWIND.EXAMPLE."),
                        Some(as_of - Duration::hours(1)),
                    ),
                    host(
                        "aid-extra-99",
                        Some("SN-EXTRA-99"),
                        Some("extra.northwind.example"),
                        Some(as_of - Duration::hours(1)),
                    ),
                ],
                None,
                None,
                Some(4),
                Vec::new(),
            ))],
        );
    }

    /// Serves recent Falcon hosts for every non-excluded computer in [`northwind_roster`].
    pub fn serve_all_covered(&self, as_of: DateTime<Utc>) {
        self.serve_extra_endpoints_empty();
        self.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                vec![
                    host(
                        "aid-covered-1",
                        Some("SN-COVERED-01"),
                        Some("covered.northwind.example"),
                        Some(as_of - Duration::hours(2)),
                    ),
                    host(
                        "aid-stale-2",
                        Some("SN-STALE-02"),
                        Some("stale.northwind.example"),
                        Some(as_of - Duration::hours(3)),
                    ),
                    host(
                        "aid-unmatched-3",
                        Some("SN-UNMATCHED-03"),
                        Some("unmatched.northwind.example"),
                        Some(as_of - Duration::hours(4)),
                    ),
                    host(
                        "aid-noserial-4",
                        None,
                        Some("noserial.northwind.example"),
                        Some(as_of - Duration::hours(1)),
                    ),
                ],
                None,
                None,
                Some(4),
                Vec::new(),
            ))],
        );
    }

    pub fn token_hits(&self) -> usize {
        self.inner.lock().unwrap().token_hits
    }

    pub fn hits(&self, path: &str) -> usize {
        self.inner
            .lock()
            .unwrap()
            .hits
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    pub fn post_hits(&self, path: &str) -> usize {
        self.inner
            .lock()
            .unwrap()
            .post_hits
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    pub fn posted_bodies(&self, path: &str) -> Vec<Value> {
        self.inner
            .lock()
            .unwrap()
            .post_bodies
            .get(path)
            .cloned()
            .unwrap_or_default()
    }

    /// Every client secret and issued bearer token observed by this synthetic server.
    pub fn secrets(&self) -> Vec<String> {
        self.inner.lock().unwrap().secrets.clone()
    }
}

async fn handle(
    State(inner): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut inner = inner.lock().unwrap();
    if method == Method::POST && uri.path() == "/oauth2/token" {
        inner.token_hits += 1;
        let hit = inner.token_hits;
        let form: HashMap<String, String> =
            url::form_urlencoded::parse(&body).into_owned().collect();
        if let Some(secret) = form.get("client_secret")
            && !secret.is_empty()
        {
            inner.secrets.push(secret.clone());
        }
        if !inner.token_pages.is_empty() {
            let page = inner.token_pages[(hit - 1).min(inner.token_pages.len() - 1)].clone();
            return page.into_response();
        }
        let content_ok = headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("application/x-www-form-urlencoded"));
        let valid_client = content_ok
            && !inner.refuse_client
            && form.get("client_id").map(String::as_str) == Some(CLIENT_ID)
            && form.get("client_secret").map(String::as_str) == Some(CLIENT_SECRET);
        if !valid_client {
            return Page::json_status(
                StatusCode::UNAUTHORIZED,
                json!({
                    "errors": [{
                        "code": 401,
                        "message": "access denied, authorization failed"
                    }]
                }),
            )
            .into_response();
        }
        inner.secrets.push(ACCESS_TOKEN.to_owned());
        return Page::created(json!({
            "access_token": ACCESS_TOKEN,
            "token_type": "bearer",
            "expires_in": 1800
        }))
        .into_response();
    }

    let authorized = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        == Some(format!("Bearer {ACCESS_TOKEN}").as_str());
    if !authorized {
        return Page::status(StatusCode::UNAUTHORIZED).into_response();
    }

    let key = uri
        .path_and_query()
        .map(|path| path.as_str().to_owned())
        .unwrap_or_default();
    if method == Method::POST {
        let hit = {
            let hits = inner.post_hits.entry(key.clone()).or_default();
            *hits += 1;
            *hits
        };
        if let Ok(parsed) = serde_json::from_slice::<Value>(&body) {
            inner
                .post_bodies
                .entry(key.clone())
                .or_default()
                .push(parsed);
        }
        let Some(pages) = inner.post_pages.get(&key) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let page = pages[(hit - 1).min(pages.len() - 1)].clone();
        return page.into_response();
    }

    let hit = {
        let hits = inner.hits.entry(key.clone()).or_default();
        *hits += 1;
        *hits
    };
    let Some(pages) = inner.pages.get(&key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let page = pages[(hit - 1).min(pages.len() - 1)].clone();
    page.into_response()
}

/// Every trace line written on this thread, at every level, while the guard
/// [`CapturedLogs::start`] returns lives, so a test can assert that no secret reaches the logs.
#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

#[cfg(test)]
impl CapturedLogs {
    pub(crate) fn start() -> (Self, tracing::subscriber::DefaultGuard) {
        let captured = Self::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        (captured, tracing::subscriber::set_default(subscriber))
    }

    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

#[cfg(test)]
impl std::io::Write for CapturedLogs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
