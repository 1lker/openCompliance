//! Synthetic BambooHR server for tests: serves cursor-paged `GET /api/v1/employees` responses
//! gated by either HTTP Basic (`{API_KEY}:x`) or OAuth 2.0 Bearer (`{ACCESS_TOKEN}`).
//! No test ever calls BambooHR.

use std::{
    collections::{BTreeMap, HashMap},
    path::PathBuf,
    sync::{Arc, Mutex},
};

use axum::{
    extract::State,
    handler::Handler,
    http::{HeaderMap, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use open_compliance_connectors::token_account::test_support::asks_host;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::client::{EMPLOYEE_FIELDS, PAGE_LIMIT, encode_base64};

/// Synthetic BambooHR company subdomain used by fixtures.
pub const SUBDOMAIN: &str = "northwind";
/// Synthetic API key accepted via HTTP Basic Auth (`{API_KEY}:x`).
pub const API_KEY: &str = "bamboohr-fixture-api-key-9e4a1c";
/// Synthetic OAuth access token accepted via Bearer Auth.
pub const ACCESS_TOKEN: &str = "bamboohr-fixture-oauth-token-3d7b2f";

/// Employees of the Northwind BambooHR fixture.
pub const ANA: &str = "101";
pub const BEN: &str = "102";
pub const CLEO: &str = "103";

/// What authentication mode the synthetic BambooHR server accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpectedAuth {
    ApiKey,
    AccessToken,
}

/// One fixture response for a cursor (`None` = page 1, `Some(cursor)` = `page[after]=cursor`).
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
                "detail": "synthetic-secret-body-marker"
            })),
            headers: Vec::new(),
        }
    }

    pub fn raw(status: StatusCode, text: &str) -> Self {
        Self {
            status,
            body: PageBody::Raw(text.to_owned()),
            headers: Vec::new(),
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }
}

#[derive(Default)]
struct Inner {
    expected_auth: Option<ExpectedAuth>,
    pages: HashMap<Option<String>, Vec<Page>>,
    hits: HashMap<Option<String>, usize>,
    observed_auth_headers: Vec<String>,
    observed_queries: Vec<BTreeMap<String, String>>,
    revoked: bool,
}

#[derive(Clone)]
pub struct FakeBambooHr {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

/// Writes [`API_KEY`] to a temporary file.
pub fn api_key_file() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("bamboohr-api-key");
    std::fs::write(&path, format!("{API_KEY}\n")).unwrap();
    (directory, path)
}

/// Writes [`ACCESS_TOKEN`] to a temporary file.
pub fn access_token_file() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("bamboohr-access-token");
    std::fs::write(&path, format!("{ACCESS_TOKEN}\n")).unwrap();
    (directory, path)
}

/// Builds a synthetic BambooHR employee object (including personal PII fields that the client
/// MUST ignore and never store).
pub fn employee(
    id: &str,
    status: Option<&str>,
    hire_date: Option<&str>,
    termination_date: Option<&str>,
    work_email: Option<&str>,
) -> Value {
    json!({
        "employeeId": id,
        "status": status,
        "hireDate": hire_date,
        "terminationDate": termination_date,
        "workEmail": work_email,
        "departmentName": "Engineering",
        "jobTitleName": "Engineer",
        "reportsToId": ANA,
        "_restrictedFields": [],
        "homeEmail": "personal-never-store@example.com",
        "birthDate": "1990-01-01",
        "addressLine1": "99 Private Lane",
        "payRate": "200000",
        "ssn": "000-00-0000"
    })
}

/// What BambooHR answers a secret of the company `subdomain` when it is asked at that company's own
/// address: the one person it employs.
pub fn own_company(subdomain: &str, uri: &Uri, headers: &HeaderMap) -> Option<Value> {
    let host = format!("{subdomain}.bamboohr.com");
    (asks_host(headers, &host) && uri.path() == "/api/v1/employees").then(|| {
        let email = format!("ada@{subdomain}.example");
        let ada = employee(ANA, Some("Active"), Some("2024-01-08"), None, Some(&email));
        envelope(vec![ada], 1, None)
    })
}

/// Wraps employee rows in BambooHR's `GET /api/v1/employees` JSON envelope.
pub fn envelope(data: Vec<Value>, total: i64, next_cursor: Option<&str>) -> Value {
    json!({
        "data": data,
        "meta": {
            "total": total,
            "page": {
                "limit": 2500,
                "nextCursor": next_cursor,
                "prevCursor": null
            }
        }
    })
}

impl FakeBambooHr {
    /// Starts a synthetic BambooHR server accepting [`API_KEY`] over HTTP Basic Auth and serving
    /// a two-page Northwind fixture (two active employees and one inactive leaver).
    pub async fn start() -> Self {
        Self::start_with_auth(ExpectedAuth::ApiKey).await
    }

    /// Starts a synthetic BambooHR server configured for `expected_auth`.
    pub async fn start_with_auth(expected_auth: ExpectedAuth) -> Self {
        let inner = Arc::new(Mutex::new(Inner {
            expected_auth: Some(expected_auth),
            ..Inner::default()
        }));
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

    /// Serves `pages` in order for `cursor` (`None` = page 1, `Some("c2")` = `page[after]=c2`),
    /// repeating the last response on subsequent hits.
    pub fn set(&self, cursor: Option<&str>, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .pages
            .insert(cursor.map(str::to_owned), pages);
    }

    /// Rejects all subsequent requests with HTTP 401.
    pub fn revoke(&self) {
        self.inner.lock().unwrap().revoked = true;
    }

    pub fn hits(&self, cursor: Option<&str>) -> usize {
        self.inner
            .lock()
            .unwrap()
            .hits
            .get(&cursor.map(str::to_owned))
            .copied()
            .unwrap_or(0)
    }

    pub fn observed_auth_headers(&self) -> Vec<String> {
        self.inner.lock().unwrap().observed_auth_headers.clone()
    }

    pub fn observed_queries(&self) -> Vec<BTreeMap<String, String>> {
        self.inner.lock().unwrap().observed_queries.clone()
    }

    fn northwind(&self) {
        self.set(
            None,
            vec![Page::ok(envelope(
                vec![
                    employee(
                        ANA,
                        Some("Active"),
                        Some("2023-02-01"),
                        Some("0000-00-00"),
                        Some("ana@northwind.example"),
                    ),
                    employee(
                        BEN,
                        Some("Active"),
                        Some("2026-01-05"),
                        None,
                        Some("ben@northwind.example"),
                    ),
                ],
                3,
                Some("cursor-page-2"),
            ))],
        );
        self.set(
            Some("cursor-page-2"),
            vec![Page::ok(envelope(
                vec![employee(
                    CLEO,
                    Some("Inactive"),
                    Some("2024-06-01"),
                    Some("2026-02-27"),
                    Some("cleo@northwind.example"),
                )],
                3,
                None,
            ))],
        );
    }
}

async fn handle(State(inner): State<Arc<Mutex<Inner>>>, uri: Uri, headers: HeaderMap) -> Response {
    let mut inner = inner.lock().unwrap();
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    {
        inner.observed_auth_headers.push(auth.to_owned());
    }

    let expected = match inner.expected_auth.unwrap_or(ExpectedAuth::ApiKey) {
        ExpectedAuth::ApiKey => {
            format!("Basic {}", encode_base64(format!("{API_KEY}:x").as_bytes()))
        }
        ExpectedAuth::AccessToken => format!("Bearer {ACCESS_TOKEN}"),
    };
    let authorized = !inner.revoked
        && headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            == Some(expected.as_str());
    if !authorized {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({ "error": "unauthorized", "secretEcho": "must-never-echo-401" })),
        )
            .into_response();
    }

    if uri.path() != "/api/v1/employees" {
        return StatusCode::NOT_FOUND.into_response();
    }

    let params: BTreeMap<String, String> = uri
        .query()
        .map(|query| {
            url::form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect()
        })
        .unwrap_or_default();
    inner.observed_queries.push(params.clone());

    if params.get("fields").map(String::as_str) != Some(EMPLOYEE_FIELDS)
        || params.get("page[limit]").map(String::as_str) != Some(PAGE_LIMIT)
    {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({ "error": "unexpected query params" })),
        )
            .into_response();
    }

    let cursor = params.get("page[after]").cloned();
    let hit = {
        let count = inner.hits.entry(cursor.clone()).or_default();
        *count += 1;
        *count
    };
    let Some(pages) = inner.pages.get(&cursor) else {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(json!({ "error": "not found", "secretEcho": "must-never-echo-404" })),
        )
            .into_response();
    };
    let page = pages[(hit - 1).min(pages.len() - 1)].clone();
    let mut response = match page.body {
        PageBody::Json(value) => (page.status, axum::Json(value)).into_response(),
        PageBody::Raw(text) => (page.status, text).into_response(),
    };
    for (name, value) in &page.headers {
        response.headers_mut().append(
            header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    response
}
