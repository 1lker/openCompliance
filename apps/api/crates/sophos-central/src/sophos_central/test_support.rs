//! Synthetic Sophos Central tenant and fixture builders for tests: OAuth2 token issuance
//! (`POST /api/v2/oauth2/token`), tenant discovery (`GET /whoami/v1`), and paginated endpoint
//! listings (`GET /endpoint/v1/endpoints`). No test calls a live Sophos API.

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

use super::rules::{
    EXCLUDED_SERIAL_NUMBERS, MAX_COMPUTERS_WITHOUT_SERIAL, MAX_DAYS_SINCE_LAST_SEEN, PARAMETERS,
};
use crate::{
    connector_contract::Provider,
    device_roster::{Device, Platform, Recorded, Roster},
    test_settings::{Settings, Value as SettingValue},
};

/// Default synthetic OAuth2 credentials, tenant ID, and bearer token for `FakeSophos`.
pub const CLIENT_ID: &str = "sophos-fixture-client-id";
pub const CLIENT_SECRET: &str = "sophos-fixture-secret-7a9c4e12";
pub const ACCESS_TOKEN: &str = "sophos-fixture-bearer-token-8f3b21";
pub const TENANT_ID: &str = "11111111-2222-3333-4444-555555555555";

/// Default endpoints first-page path (`pageSize=500&pageTotal=true`).
pub const ENDPOINTS_FIRST_PAGE: &str = "/endpoint/v1/endpoints?pageSize=500&pageTotal=true";

/// Roster computer IDs for the Northwind fixture.
pub const COVERED: &str = "dev-covered";
pub const UNHEALTHY: &str = "dev-unhealthy";
pub const STALE: &str = "dev-stale";
pub const UNMATCHED: &str = "dev-unmatched";
pub const NO_SERIAL: &str = "dev-no-serial";
pub const EXCLUDED: &str = "dev-excluded";
pub const PHONE: &str = "dev-phone";

pub fn endpoints_page_path(page_from_key: Option<&str>) -> String {
    match page_from_key {
        Some(key) => {
            let mut url =
                Url::parse("https://api-us03.central.sophos.com/endpoint/v1/endpoints").unwrap();
            url.query_pairs_mut()
                .append_pair("pageSize", "500")
                .append_pair("pageFromKey", key);
            format!("{}?{}", url.path(), url.query().unwrap())
        }
        None => ENDPOINTS_FIRST_PAGE.to_owned(),
    }
}

/// One scripted HTTP response from [`FakeSophos`].
#[derive(Clone)]
pub struct Page {
    pub status: StatusCode,
    pub body: PageBody,
    pub headers: Vec<(String, String)>,
}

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

    pub fn status(status: StatusCode) -> Self {
        Self {
            status,
            body: PageBody::Json(json!({
                "error": "refused",
                "message": "refused"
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
    let path = directory.path().join("sophos-central-secret");
    std::fs::write(&path, contents).unwrap();
    (directory, path)
}

/// Builds [`Settings`] with all three Sophos Central sensor coverage parameters unset.
pub fn unset_settings() -> Settings {
    Settings::defaults(PARAMETERS.parameters)
}

/// Builds [`Settings`] with `maxDaysSinceLastSeen`, `maxComputersWithoutSerial`, and
/// `excludedSerialNumbers` configured.
pub fn configured_settings(
    max_days: u16,
    max_without_serial: u32,
    excluded_serials: Vec<&str>,
) -> Settings {
    Settings::defaults(PARAMETERS.parameters)
        .with(
            MAX_DAYS_SINCE_LAST_SEEN.key,
            SettingValue::Days { days: max_days },
        )
        .with(
            MAX_COMPUTERS_WITHOUT_SERIAL.key,
            SettingValue::Count {
                count: max_without_serial,
            },
        )
        .with_for(
            PARAMETERS.parameters,
            EXCLUDED_SERIAL_NUMBERS.key,
            SettingValue::Names {
                names: excluded_serials.into_iter().map(str::to_owned).collect(),
            },
        )
}

pub fn endpoint(
    id: &str,
    hostname: Option<&str>,
    serial_number: Option<&str>,
    health_overall: Option<&str>,
    last_seen_at: Option<DateTime<Utc>>,
) -> Value {
    json!({
        "id": id,
        "type": "computer",
        "hostname": hostname,
        "serialNumber": serial_number,
        "os": {
            "isServer": false,
            "platform": "macOS",
            "name": "macOS 15.2"
        },
        "health": health_overall.map(|overall| json!({
            "overall": overall,
            "threats": { "status": overall },
            "services": { "status": overall }
        })),
        "lastSeenAt": last_seen_at.map(|ts| ts.to_rfc3339()),
        "tamperProtectionEnabled": true,
        "associatedPerson": {
            "id": "person-1",
            "name": "Private User",
            "viaLogin": "CORP\\puser"
        },
        "ipv4Addresses": ["192.0.2.10"],
        "macAddresses": ["00:11:22:33:44:55"]
    })
}

pub fn endpoints_page(
    items: Vec<Value>,
    current: usize,
    total_pages: usize,
    total_items: usize,
    next_key: Option<&str>,
) -> Value {
    endpoints_page_with_max_size(items, current, 500, total_pages, total_items, next_key)
}

pub fn endpoints_page_with_max_size(
    items: Vec<Value>,
    current: usize,
    max_size: usize,
    total_pages: usize,
    total_items: usize,
    next_key: Option<&str>,
) -> Value {
    json!({
        "items": items,
        "pages": {
            "current": current,
            "size": items.len(),
            "maxSize": max_size,
            "total": total_pages,
            "items": total_items,
            "nextKey": next_key
        }
    })
}

pub fn device(
    id: &str,
    serial_number: Option<&str>,
    hostname: Option<&str>,
    platform: Platform,
) -> Device {
    Device {
        id: id.to_owned(),
        serial_number: serial_number.map(str::to_owned),
        hostname: hostname.map(str::to_owned),
        entra_device_id: None,
        platform,
        source_platform: Some(format!("{platform:?}")),
    }
}

pub fn roster(provider: Provider, complete: bool, devices: Vec<Device>) -> Recorded {
    Recorded::single(
        provider,
        Roster {
            as_of: Utc::now() - Duration::minutes(5),
            complete,
            devices,
        },
    )
}

pub fn whoami_body(tenant_id: &str, data_region: &str) -> Value {
    json!({
        "id": tenant_id,
        "idType": "tenant",
        "apiHosts": {
            "global": "https://api.central.sophos.com",
            "dataRegion": data_region
        }
    })
}

#[derive(Clone)]
struct ServerState {
    origin: String,
    expected_client_id: String,
    expected_client_secret: String,
    access_token: String,
    tenant_id: String,
    token_responses: Arc<Mutex<Vec<Page>>>,
    whoami_responses: Arc<Mutex<Vec<Page>>>,
    pages: Arc<Mutex<HashMap<String, Vec<Page>>>>,
    requests: Arc<Mutex<Vec<String>>>,
}

/// Synthetic Sophos Central HTTP server for offline unit and router tests.
pub struct FakeSophos {
    origin: Url,
    state: ServerState,
    task: tokio::task::JoinHandle<()>,
}

impl FakeSophos {
    /// Starts `FakeSophos` with shared mutable state directly wired into the server handler.
    pub async fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let origin_str = format!("http://{addr}");
        let origin = Url::parse(&origin_str).unwrap();
        let state = ServerState {
            origin: origin_str,
            expected_client_id: CLIENT_ID.to_owned(),
            expected_client_secret: CLIENT_SECRET.to_owned(),
            access_token: ACCESS_TOKEN.to_owned(),
            tenant_id: TENANT_ID.to_owned(),
            token_responses: Arc::new(Mutex::new(Vec::new())),
            whoami_responses: Arc::new(Mutex::new(Vec::new())),
            pages: Arc::new(Mutex::new(HashMap::new())),
            requests: Arc::new(Mutex::new(Vec::new())),
        };
        let handler_state = state.clone();
        let task = tokio::spawn(async move {
            axum::serve(listener, handle.with_state(handler_state))
                .await
                .unwrap();
        });
        Self {
            origin,
            state,
            task,
        }
    }

    pub fn origin(&self) -> Url {
        self.origin.clone()
    }

    pub fn set_token_responses(&self, responses: Vec<Page>) {
        *self.state.token_responses.lock().unwrap() = responses;
    }

    pub fn set_whoami_responses(&self, responses: Vec<Page>) {
        *self.state.whoami_responses.lock().unwrap() = responses;
    }

    pub fn set_pages(&self, path_and_query: &str, responses: Vec<Page>) {
        self.state
            .pages
            .lock()
            .unwrap()
            .insert(path_and_query.to_owned(), responses);
    }

    pub fn requests(&self) -> Vec<String> {
        self.state.requests.lock().unwrap().clone()
    }
}

impl Drop for FakeSophos {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn pop_or_last(queue: &Mutex<Vec<Page>>) -> Option<Page> {
    let mut guard = queue.lock().unwrap();
    if guard.is_empty() {
        return None;
    }
    if guard.len() > 1 {
        Some(guard.remove(0))
    } else {
        Some(guard[0].clone())
    }
}

async fn handle(
    State(state): State<ServerState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path_and_query = uri
        .path_and_query()
        .map_or_else(|| uri.path().to_owned(), |pq| pq.as_str().to_owned());
    state
        .requests
        .lock()
        .unwrap()
        .push(format!("{method} {path_and_query}"));

    if method == Method::POST && uri.path() == "/api/v2/oauth2/token" {
        if let Some(page) = pop_or_last(&state.token_responses) {
            return page.into_response();
        }
        let pairs: HashMap<String, String> =
            url::form_urlencoded::parse(&body).into_owned().collect();
        let grant_ok = pairs.get("grant_type").map(String::as_str) == Some("client_credentials");
        let scope_ok = pairs.get("scope").map(String::as_str) == Some("token");
        let id_ok =
            pairs.get("client_id").map(String::as_str) == Some(state.expected_client_id.as_str());
        let secret_ok = pairs.get("client_secret").map(String::as_str)
            == Some(state.expected_client_secret.as_str());
        if grant_ok && scope_ok && id_ok && secret_ok {
            return Page::ok(json!({
                "access_token": state.access_token,
                "token_type": "bearer",
                "expires_in": 3600
            }))
            .into_response();
        }
        return Page::json_status(StatusCode::UNAUTHORIZED, json!({"error": "invalid_client"}))
            .into_response();
    }

    let expected_auth = format!("Bearer {}", state.access_token);
    let auth_ok = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        == Some(expected_auth.as_str());
    if !auth_ok {
        return Page::status(StatusCode::UNAUTHORIZED).into_response();
    }

    if method == Method::GET && uri.path() == "/whoami/v1" {
        if let Some(page) = pop_or_last(&state.whoami_responses) {
            return page.into_response();
        }
        return Page::ok(whoami_body(&state.tenant_id, &state.origin)).into_response();
    }

    if method == Method::GET && uri.path() == "/endpoint/v1/endpoints" {
        let tenant_header = headers.get("X-Tenant-ID").and_then(|v| v.to_str().ok());
        if tenant_header != Some(state.tenant_id.as_str()) {
            return Page::status(StatusCode::FORBIDDEN).into_response();
        }
        let pairs: Vec<(String, String)> = uri
            .query()
            .map(|q| {
                url::form_urlencoded::parse(q.as_bytes())
                    .into_owned()
                    .collect()
            })
            .unwrap_or_default();
        let page_total = pairs
            .iter()
            .any(|(key, value)| key == "pageTotal" && value == "true");
        let key_without_page_total = {
            let mut url =
                Url::parse("https://api-us03.central.sophos.com/endpoint/v1/endpoints").unwrap();
            {
                let mut out = url.query_pairs_mut();
                for (key, value) in &pairs {
                    if key != "pageTotal" {
                        out.append_pair(key, value);
                    }
                }
            }
            match url.query() {
                Some(q) => format!("{}?{q}", url.path()),
                None => url.path().to_owned(),
            }
        };
        let key_with_page_total = {
            let mut url =
                Url::parse("https://api-us03.central.sophos.com/endpoint/v1/endpoints").unwrap();
            {
                let mut out = url.query_pairs_mut();
                for (key, value) in &pairs {
                    if key != "pageTotal" {
                        out.append_pair(key, value);
                    }
                }
                out.append_pair("pageTotal", "true");
            }
            format!("{}?{}", url.path(), url.query().unwrap())
        };
        let mut map = state.pages.lock().unwrap();
        let lookup = if map.contains_key(&path_and_query) {
            Some(path_and_query)
        } else if map.contains_key(&key_without_page_total) {
            Some(key_without_page_total)
        } else if map.contains_key(&key_with_page_total) {
            Some(key_with_page_total)
        } else {
            None
        };
        if let Some(key) = lookup
            && let Some(queue) = map.get_mut(&key)
            && !queue.is_empty()
        {
            let mut page = if queue.len() > 1 {
                queue.remove(0)
            } else {
                queue[0].clone()
            };
            // Match real Sophos Endpoint API v1: omit `pages.total` and `pages.items` unless
            // the request explicitly passed `pageTotal=true`.
            if !page_total
                && let PageBody::Json(ref mut value) = page.body
                && let Some(pages) = value.get_mut("pages").and_then(Value::as_object_mut)
            {
                pages.remove("total");
                pages.remove("items");
            }
            return page.into_response();
        }
    }

    Page::status(StatusCode::NOT_FOUND).into_response()
}
