//! Synthetic PagerDuty REST API v2 and OAuth 2.0 server plus fixture builders for unit and
//! router tests. No test calls a live PagerDuty API.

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

/// Synthetic credentials and tokens for `FakePagerduty` (never real secrets).
pub const API_KEY: &str = "pd-fixture-api-key-7d2a9f4b";
pub const CLIENT_ID: &str = "pd-fixture-client-id";
pub const CLIENT_SECRET: &str = "pd-fixture-client-secret-4e8c1b";
pub const ACCESS_TOKEN: &str = "pd-fixture-oauth-bearer-9f3a2e";

/// Default first-page query paths for classic offset-paginated endpoints.
pub const SERVICES_FIRST_PAGE: &str = "/services?limit=100&offset=0&total=true";
pub const POLICIES_FIRST_PAGE: &str = "/escalation_policies?limit=100&offset=0&total=true";
pub const SCHEDULES_FIRST_PAGE: &str = "/schedules?limit=100&offset=0&total=true";
pub const ONCALLS_FIRST_PAGE: &str = "/oncalls?limit=100&offset=0&total=true";
pub const USERS_FIRST_PAGE: &str = "/users?limit=100&offset=0&total=true";

/// One scripted HTTP response from [`FakePagerduty`].
#[derive(Clone)]
pub struct Page {
    pub status: StatusCode,
    pub body: PageBody,
    pub headers: Vec<(String, String)>,
}

/// Response payload: structured JSON or raw text (for malformed non-JSON tests).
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

    pub fn json_status(status: StatusCode, body: Value) -> Self {
        Self {
            status,
            body: PageBody::Json(body),
            headers: Vec::new(),
        }
    }

    pub fn pd_error(status: StatusCode, code: i64, message: &str) -> Self {
        Self::json_status(
            status,
            json!({
                "error": {
                    "code": code,
                    "message": message,
                    "errors": [message]
                }
            }),
        )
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

/// Writes [`API_KEY`] to a temporary file on disk.
pub fn api_key_file() -> (tempfile::TempDir, PathBuf) {
    secret_file_with(&format!("{API_KEY}\n"))
}

/// Writes [`CLIENT_SECRET`] to a temporary file on disk.
pub fn client_secret_file() -> (tempfile::TempDir, PathBuf) {
    secret_file_with(&format!("{CLIENT_SECRET}\n"))
}

/// Writes custom `contents` to a temporary file on disk.
pub fn secret_file_with(contents: &str) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("pagerduty-secret");
    std::fs::write(&path, contents).unwrap();
    (directory, path)
}

/// Builds one classic offset-paginated response envelope (`{ <key>: [...], more, total }`).
pub fn classic_page(key: &str, items: Vec<Value>, more: bool, total: Option<u64>) -> Value {
    let mut map = serde_json::Map::new();
    map.insert(key.to_owned(), Value::Array(items));
    map.insert("more".to_owned(), Value::Bool(more));
    map.insert("limit".to_owned(), json!(100));
    if let Some(total) = total {
        map.insert("total".to_owned(), json!(total));
    }
    Value::Object(map)
}

/// Builds one cursor-paginated response envelope.
pub fn cursor_page(
    key: &str,
    items: Vec<Value>,
    more: Option<bool>,
    next_cursor: Option<&str>,
) -> Value {
    let mut map = serde_json::Map::new();
    map.insert(key.to_owned(), Value::Array(items));
    map.insert("limit".to_owned(), json!(100));
    if let Some(more) = more {
        map.insert("more".to_owned(), Value::Bool(more));
    }
    if let Some(next_cursor) = next_cursor {
        map.insert("next_cursor".to_owned(), json!(next_cursor));
    } else {
        map.insert("next_cursor".to_owned(), Value::Null);
    }
    Value::Object(map)
}

pub fn service_json(id: &str, name: &str, status: &str, policy_id: Option<&str>) -> Value {
    json!({
        "id": id,
        "name": name,
        "summary": name,
        "status": status,
        "escalation_policy": policy_id.map(|pid| json!({
            "id": pid,
            "type": "escalation_policy_reference",
            "summary": format!("Policy {pid}")
        }))
    })
}

pub fn policy_json(id: &str, name: &str, targets: Vec<(&str, &str, &str)>) -> Value {
    json!({
        "id": id,
        "name": name,
        "summary": name,
        "escalation_rules": [
            {
                "id": format!("rule-{id}-1"),
                "escalation_delay_in_minutes": 30,
                "targets": targets.into_iter().map(|(tid, kind, summary)| json!({
                    "id": tid,
                    "type": kind,
                    "summary": summary
                })).collect::<Vec<_>>()
            }
        ]
    })
}

pub fn schedule_json(id: &str, name: &str, user_ids: &[(&str, &str)]) -> Value {
    json!({
        "id": id,
        "name": name,
        "summary": name,
        "time_zone": "UTC",
        "users": user_ids.iter().map(|(uid, summary)| json!({
            "id": uid,
            "summary": summary
        })).collect::<Vec<_>>()
    })
}

pub fn oncall_json(
    policy_id: &str,
    level: u32,
    schedule: Option<(&str, &str, &str)>,
    user: (&str, &str),
    start: Option<DateTime<Utc>>,
    end: Option<DateTime<Utc>>,
) -> Value {
    json!({
        "escalation_policy": { "id": policy_id, "summary": format!("Policy {policy_id}") },
        "escalation_level": level,
        "schedule": schedule.map(|(sid, kind, summary)| json!({
            "id": sid,
            "type": kind,
            "summary": summary
        })),
        "user": { "id": user.0, "summary": user.1 },
        "start": start.map(|dt| dt.to_rfc3339()),
        "end": end.map(|dt| dt.to_rfc3339())
    })
}

pub fn user_json(id: &str, name: &str, email: &str, role: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "summary": name,
        "email": email,
        "role": role
    })
}

#[derive(Default)]
struct Inner {
    token_pages: Vec<Page>,
    token_hits: usize,
    token_scopes: Vec<String>,
    refuse_auth: bool,
    pages: HashMap<String, Vec<Page>>,
    hits: HashMap<String, usize>,
    secrets: Vec<String>,
}

/// Synthetic PagerDuty API & OAuth token server bound to a local loopback port.
#[derive(Clone)]
pub struct FakePagerduty {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

impl FakePagerduty {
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

    pub fn set_token_pages(&self, pages: Vec<Page>) {
        self.inner.lock().unwrap().token_pages = pages;
    }

    pub fn refuse_auth(&self) {
        self.inner.lock().unwrap().refuse_auth = true;
    }

    pub fn set(&self, path: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .pages
            .insert(path.to_owned(), pages);
    }

    /// Serves a fully covered PagerDuty account (two active services — one with a v2 schedule and
    /// one with a v3 shift-based schedule — plus one disabled service that is ignored).
    pub fn serve_all_covered(&self, now: DateTime<Utc>) {
        self.set(
            SERVICES_FIRST_PAGE,
            vec![Page::ok(classic_page(
                "services",
                vec![
                    service_json("PSVC1", "Checkout API", "active", Some("PEPOL1")),
                    service_json("PSVC2", "Payments Worker", "warning", Some("PEPOL2")),
                    service_json("PSVC3", "Legacy Decommissioned", "disabled", None),
                ],
                false,
                Some(3),
            ))],
        );
        self.set(
            POLICIES_FIRST_PAGE,
            vec![Page::ok(classic_page(
                "escalation_policies",
                vec![
                    policy_json(
                        "PEPOL1",
                        "Primary Checkout Escalation",
                        vec![("PSCHED1", "schedule_reference", "Checkout Primary")],
                    ),
                    policy_json(
                        "PEPOL2",
                        "Payments Shift Escalation",
                        vec![("PV3SCHED2", "schedule_v3_reference", "Payments Shifts v3")],
                    ),
                ],
                false,
                Some(2),
            ))],
        );
        self.set(
            SCHEDULES_FIRST_PAGE,
            vec![Page::ok(classic_page(
                "schedules",
                vec![schedule_json(
                    "PSCHED1",
                    "Checkout Primary",
                    &[("PUSER1", "Priya Nair")],
                )],
                false,
                Some(1),
            ))],
        );
        self.set(
            ONCALLS_FIRST_PAGE,
            vec![Page::ok(classic_page(
                "oncalls",
                vec![
                    oncall_json(
                        "PEPOL1",
                        1,
                        Some(("PSCHED1", "schedule_reference", "Checkout Primary")),
                        ("PUSER1", "Priya Nair"),
                        Some(now - Duration::hours(2)),
                        Some(now + Duration::hours(6)),
                    ),
                    oncall_json(
                        "PEPOL2",
                        1,
                        Some(("PV3SCHED2", "schedule_v3_reference", "Payments Shifts v3")),
                        ("PUSER2", "Samira Okafor"),
                        Some(now - Duration::hours(1)),
                        Some(now + Duration::hours(7)),
                    ),
                ],
                false,
                Some(2),
            ))],
        );
        self.set(
            USERS_FIRST_PAGE,
            vec![Page::ok(classic_page(
                "users",
                vec![
                    user_json("PUSER1", "Priya Nair", "priya@northwind.example", "admin"),
                    user_json(
                        "PUSER2",
                        "Samira Okafor",
                        "samira@northwind.example",
                        "user",
                    ),
                ],
                false,
                Some(2),
            ))],
        );
    }

    pub fn token_hits(&self) -> usize {
        self.inner.lock().unwrap().token_hits
    }

    pub fn token_scopes(&self) -> Vec<String> {
        self.inner.lock().unwrap().token_scopes.clone()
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
    if method == Method::POST && uri.path() == "/oauth/token" {
        inner.token_hits += 1;
        let hit = inner.token_hits;
        let form: HashMap<String, String> =
            url::form_urlencoded::parse(&body).into_owned().collect();
        if let Some(secret) = form.get("client_secret")
            && !secret.is_empty()
        {
            inner.secrets.push(secret.clone());
        }
        if let Some(scope) = form.get("scope") {
            inner.token_scopes.push(scope.clone());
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
            && !inner.refuse_auth
            && form.get("grant_type").map(String::as_str) == Some("client_credentials")
            && form.get("client_id").map(String::as_str) == Some(CLIENT_ID)
            && form.get("client_secret").map(String::as_str) == Some(CLIENT_SECRET)
            && form
                .get("scope")
                .is_some_and(|scope| scope.starts_with("as_account-"));
        if !valid_client {
            return Page::json_status(
                StatusCode::UNAUTHORIZED,
                json!({
                    "error": "invalid_client",
                    "error_description": "Client authentication failed"
                }),
            )
            .into_response();
        }
        inner.secrets.push(ACCESS_TOKEN.to_owned());
        return Page::ok(json!({
            "access_token": ACCESS_TOKEN,
            "scope": form.get("scope").cloned().unwrap_or_default(),
            "token_type": "bearer",
            "expires_in": 86400
        }))
        .into_response();
    }

    let accept_ok = headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        == Some("application/vnd.pagerduty+json;version=2");
    let content_ok = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        == Some("application/json");
    if !accept_ok || !content_ok {
        return Page::pd_error(
            StatusCode::BAD_REQUEST,
            2001,
            "Missing required PagerDuty v2 Accept or Content-Type header",
        )
        .into_response();
    }

    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let expected_token = format!("Token token={API_KEY}");
    let expected_bearer = format!("Bearer {ACCESS_TOKEN}");
    let authorized =
        !inner.refuse_auth && (auth_header == expected_token || auth_header == expected_bearer);
    if !authorized {
        return Page::pd_error(StatusCode::UNAUTHORIZED, 2006, "Authentication failed")
            .into_response();
    }
    if auth_header == expected_token {
        inner.secrets.push(API_KEY.to_owned());
    }

    let key = uri
        .path_and_query()
        .map(|path| path.as_str().to_owned())
        .unwrap_or_default();
    let hit = {
        let hits = inner.hits.entry(key.clone()).or_default();
        *hits += 1;
        *hits
    };
    let Some(pages) = inner.pages.get(&key) else {
        return Page::pd_error(StatusCode::NOT_FOUND, 2100, "Not Found").into_response();
    };
    let page = pages[(hit - 1).min(pages.len() - 1)].clone();
    page.into_response()
}
