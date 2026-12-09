//! Synthetic Datadog API server and fixture builders for tests: API key validation
//! (`GET /api/v1/validate`), log indexes (`GET /api/v1/logs/config/indexes`), log archives
//! (`GET /api/v2/logs/config/archives`), Cloud SIEM security monitoring rules
//! (`GET /api/v2/security_monitoring/rules`), and alerting monitors (`GET /api/v1/monitor`).
//! No test calls a live Datadog API.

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
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::rules::{MIN_LOG_RETENTION_DAYS, PARAMETERS};
use crate::test_settings::{Settings, Value as SettingValue};

/// Clearly synthetic placeholder Datadog keys used only by tests.
pub const API_KEY: &str = "datadog-fixture-api-key-9d4e2a1b";
pub const APP_KEY: &str = "datadog-fixture-app-key-7c3f8b6e";

pub const VALIDATE_PATH: &str = "/api/v1/validate";
pub const INDEXES_PATH: &str = "/api/v1/logs/config/indexes";
pub const ARCHIVES_PATH: &str = "/api/v2/logs/config/archives";
pub const SECURITY_RULES_FIRST_PAGE: &str =
    "/api/v2/security_monitoring/rules?page%5Bsize%5D=100&page%5Bnumber%5D=0";
pub const MONITORS_FIRST_PAGE: &str = "/api/v1/monitor?page=0&page_size=100";

/// One scripted HTTP response from [`FakeDatadog`].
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

/// Writes synthetic [`API_KEY`] and [`APP_KEY`] to temporary regular files on disk.
pub fn key_files() -> (tempfile::TempDir, PathBuf, PathBuf) {
    key_files_with(&format!("{API_KEY}\n"), &format!("{APP_KEY}\n"))
}

/// Writes custom API and Application key contents to temporary regular files on disk.
pub fn key_files_with(api_key: &str, app_key: &str) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let api_path = directory.path().join("datadog-api-key");
    let app_path = directory.path().join("datadog-app-key");
    std::fs::write(&api_path, api_key).unwrap();
    std::fs::write(&app_path, app_key).unwrap();
    (directory, api_path, app_path)
}

/// Builds a [`Settings`] with `min_log_retention_days` unset.
pub fn unset_settings() -> Settings {
    Settings::defaults(PARAMETERS.parameters)
}

/// Builds normalized [`Settings`] conforming to [`PARAMETERS`].
pub fn settings_with(min_log_retention_days: Option<u16>) -> Settings {
    let mut settings = unset_settings();
    if let Some(days) = min_log_retention_days {
        settings = settings.with(MIN_LOG_RETENTION_DAYS.key, SettingValue::Days { days });
    }
    settings
}

/// Builds one Datadog log index JSON object as returned by `GET /api/v1/logs/config/indexes`.
pub fn log_index(
    name: &str,
    standard_days: Option<i64>,
    flex_days: Option<i64>,
    filter_query: &str,
) -> Value {
    let mut object = serde_json::Map::new();
    object.insert("name".to_owned(), json!(name));
    object.insert("filter".to_owned(), json!({ "query": filter_query }));
    if let Some(days) = standard_days {
        object.insert("num_retention_days".to_owned(), json!(days));
    }
    if let Some(days) = flex_days {
        object.insert("num_flex_logs_retention_days".to_owned(), json!(days));
    }
    object.insert("is_rate_limited".to_owned(), json!(false));
    Value::Object(object)
}

/// Builds one Datadog log archive JSON:API object as returned by
/// `GET /api/v2/logs/config/archives`. Includes synthetic `integration` fields so tests can prove
/// they are never persisted.
pub fn log_archive(id: &str, name: &str, query: &str, state: &str) -> Value {
    json!({
        "id": id,
        "type": "archives",
        "attributes": {
            "name": name,
            "query": query,
            "state": state,
            "destination": {
                "type": "s3",
                "bucket": "northwind-logs-archive",
                "path": "/datadog",
                "storage_class": "STANDARD",
                "encryption": { "type": "SSE_KMS" },
                "integration": {
                    "account_id": "111122223333",
                    "role_name": "DatadogArchiveWriter",
                    "access_key_id": "SYNTHETIC_DROP_ME_ACCESS_KEY"
                }
            }
        }
    })
}

/// Builds one flat Cloud SIEM security monitoring rule JSON object as returned inside `data[]`
/// of `GET /api/v2/security_monitoring/rules`.
pub fn security_rule(
    id: &str,
    name: &str,
    is_enabled: bool,
    is_deleted: bool,
    rule_type: &str,
    status: &str,
) -> Value {
    json!({
        "id": id,
        "name": name,
        "isEnabled": is_enabled,
        "isDeleted": is_deleted,
        "isDefault": true,
        "type": rule_type,
        "cases": [
            { "name": "Alert", "status": status }
        ],
        "thirdPartyCases": []
    })
}

/// Builds one Datadog monitor JSON object as returned by `GET /api/v1/monitor`.
pub fn monitor(
    id: i64,
    name: &str,
    monitor_type: &str,
    priority: Option<i64>,
    silenced: Value,
) -> Value {
    json!({
        "id": id,
        "name": name,
        "type": monitor_type,
        "overall_state": "OK",
        "priority": priority,
        "deleted": null,
        "draft_status": "published",
        "options": { "silenced": silenced }
    })
}

/// Builds one `GET /api/v2/security_monitoring/rules` response page.
pub fn security_rules_page(
    rules: Vec<Value>,
    total_count: Option<i64>,
    total_filtered_count: Option<i64>,
) -> Value {
    let mut page = serde_json::Map::new();
    if let Some(total) = total_count {
        page.insert("total_count".to_owned(), json!(total));
    }
    if let Some(filtered) = total_filtered_count {
        page.insert("total_filtered_count".to_owned(), json!(filtered));
    }
    json!({
        "data": rules,
        "meta": { "page": Value::Object(page) }
    })
}

#[derive(Default)]
struct Inner {
    validate_pages: Vec<Page>,
    validate_hits: usize,
    validate_saw_app_key: bool,
    refuse_api_key: bool,
    refuse_app_key: bool,
    pages: HashMap<String, Vec<Page>>,
    hits: HashMap<String, usize>,
    secrets: Vec<String>,
}

/// Synthetic Datadog API server bound to a loopback port.
#[derive(Clone)]
pub struct FakeDatadog {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

impl FakeDatadog {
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

    pub fn set_validate_pages(&self, pages: Vec<Page>) {
        self.inner.lock().unwrap().validate_pages = pages;
    }

    pub fn refuse_api_key(&self) {
        self.inner.lock().unwrap().refuse_api_key = true;
    }

    pub fn refuse_app_key(&self) {
        self.inner.lock().unwrap().refuse_app_key = true;
    }

    /// Scripts responses for `GET {path_and_query}`, repeating the last page.
    pub fn set(&self, path: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .pages
            .insert(path.to_owned(), pages);
    }

    /// Configures a compliant Datadog organization: two indexes with 90-day retention, one
    /// working catch-all S3 archive, one enabled high-severity Cloud SIEM rule, and one active
    /// log alert monitor.
    pub fn serve_passing(&self) {
        self.set(
            INDEXES_PATH,
            vec![Page::ok(json!({
                "indexes": [
                    log_index("main", Some(90), None, "*"),
                    log_index("security", Some(30), Some(365), "source:cloudtrail")
                ]
            }))],
        );
        self.set(
            ARCHIVES_PATH,
            vec![Page::ok(json!({
                "data": [
                    log_archive("arch-1", "Production S3 Archive", "*", "WORKING")
                ]
            }))],
        );
        self.set(
            SECURITY_RULES_FIRST_PAGE,
            vec![Page::ok(security_rules_page(
                vec![security_rule(
                    "rule-iam-1",
                    "Unauthorized IAM modification",
                    true,
                    false,
                    "log_detection",
                    "high",
                )],
                Some(1),
                Some(1),
            ))],
        );
        self.set(
            MONITORS_FIRST_PAGE,
            vec![Page::ok(json!([
                monitor(
                    101,
                    "Production error spike",
                    "log alert",
                    Some(2),
                    json!({})
                ),
                monitor(102, "Host CPU alert", "metric alert", Some(3), json!({}))
            ]))],
        );
    }

    /// Serves an organization whose `main` index has 15-day retention (below a 90-day setting).
    pub fn serve_short_retention(&self) {
        self.serve_passing();
        self.set(
            INDEXES_PATH,
            vec![Page::ok(json!({
                "indexes": [
                    log_index("main", Some(15), None, "*")
                ]
            }))],
        );
    }

    /// Serves an organization whose Standard tier is 15 days but Flex Logs total retention is 360
    /// days (meets a 90-day setting).
    pub fn serve_flex_logs_retention(&self) {
        self.serve_passing();
        self.set(
            INDEXES_PATH,
            vec![Page::ok(json!({
                "indexes": [
                    log_index("main", Some(15), Some(360), "*")
                ]
            }))],
        );
    }

    /// Serves an organization with zero configured log archives.
    pub fn serve_no_archives(&self) {
        self.serve_passing();
        self.set(ARCHIVES_PATH, vec![Page::ok(json!({ "data": [] }))]);
    }

    /// Serves an organization where every configured archive is in `FAILING` state.
    pub fn serve_failing_archives(&self) {
        self.serve_passing();
        self.set(
            ARCHIVES_PATH,
            vec![Page::ok(json!({
                "data": [
                    log_archive("arch-fail-1", "Broken S3 Archive", "*", "FAILING")
                ]
            }))],
        );
    }

    /// Serves an organization with zero enabled Cloud SIEM rules and zero active log monitors.
    pub fn serve_zero_detection_rules(&self) {
        self.serve_passing();
        self.set(
            SECURITY_RULES_FIRST_PAGE,
            vec![Page::ok(security_rules_page(
                vec![security_rule(
                    "rule-disabled",
                    "Disabled rule",
                    false,
                    false,
                    "log_detection",
                    "medium",
                )],
                Some(1),
                Some(1),
            ))],
        );
        self.set(
            MONITORS_FIRST_PAGE,
            vec![Page::ok(json!([monitor(
                201,
                "Host CPU alert",
                "metric alert",
                Some(3),
                json!({})
            )]))],
        );
    }

    /// Serves 404 on Cloud SIEM security monitoring rules while all other endpoints succeed.
    pub fn serve_cloud_siem_unlicensed(&self) {
        self.serve_passing();
        self.set(
            SECURITY_RULES_FIRST_PAGE,
            vec![Page::json_status(
                StatusCode::NOT_FOUND,
                json!({ "errors": ["Security Monitoring is not enabled"] }),
            )],
        );
    }

    pub fn validate_hits(&self) -> usize {
        self.inner.lock().unwrap().validate_hits
    }

    pub fn validate_saw_app_key(&self) -> bool {
        self.inner.lock().unwrap().validate_saw_app_key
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

    /// Every API key and Application key observed by this synthetic server.
    pub fn secrets(&self) -> Vec<String> {
        self.inner.lock().unwrap().secrets.clone()
    }
}

async fn handle(
    State(inner): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let mut inner = inner.lock().unwrap();
    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let api_key = headers
        .get("DD-API-KEY")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let app_key = headers
        .get("DD-APPLICATION-KEY")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    if let Some(key) = &api_key
        && !key.is_empty()
    {
        inner.secrets.push(key.clone());
    }
    if let Some(key) = &app_key
        && !key.is_empty()
    {
        inner.secrets.push(key.clone());
    }

    if uri.path() == VALIDATE_PATH {
        inner.validate_hits += 1;
        let hit = inner.validate_hits;
        if app_key.is_some() {
            inner.validate_saw_app_key = true;
        }
        if !inner.validate_pages.is_empty() {
            let page = inner.validate_pages[(hit - 1).min(inner.validate_pages.len() - 1)].clone();
            return page.into_response();
        }
        if inner.refuse_api_key || api_key.as_deref() != Some(API_KEY) {
            return Page::json_status(
                StatusCode::FORBIDDEN,
                json!({ "errors": ["Invalid API key"] }),
            )
            .into_response();
        }
        return Page::ok(json!({ "valid": true })).into_response();
    }

    if inner.refuse_api_key || api_key.as_deref() != Some(API_KEY) {
        return Page::json_status(
            StatusCode::FORBIDDEN,
            json!({ "errors": ["Invalid API key"] }),
        )
        .into_response();
    }
    if inner.refuse_app_key || app_key.as_deref() != Some(APP_KEY) {
        return Page::json_status(
            StatusCode::FORBIDDEN,
            json!({ "errors": ["Invalid application key"] }),
        )
        .into_response();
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
        return StatusCode::NOT_FOUND.into_response();
    };
    let page = pages[(hit - 1).min(pages.len() - 1)].clone();
    page.into_response()
}
