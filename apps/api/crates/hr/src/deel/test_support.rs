//! Synthetic Deel server for tests: serves offset-paged `GET /rest/people?offset={offset}`
//! responses gated by an Organization API Bearer token. No test ever calls Deel.

use std::{
    collections::{BTreeMap, HashMap},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Instant,
};

use axum::{
    extract::State,
    handler::Handler,
    http::{HeaderMap, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::client::API_VERSION;

/// Synthetic Organization API token accepted via Bearer Auth.
pub const API_TOKEN: &str = "deel-fixture-org-token-7c2e9a";

/// People of the Northwind Deel fixture.
pub const ANA: &str = "deel-p-101";
pub const BEN: &str = "deel-p-102";
pub const CLEO: &str = "deel-p-103";
pub const DAN: &str = "deel-p-104";

/// One fixture response for an offset (`0`, `2`, ...).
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
            body: PageBody::Json(
                json!({ "error": "refused", "detail": "synthetic-secret-body-marker" }),
            ),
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
    pages: HashMap<usize, Vec<Page>>,
    hits: HashMap<usize, usize>,
    observed_auth_headers: Vec<String>,
    observed_version_headers: Vec<String>,
    observed_queries: Vec<BTreeMap<String, String>>,
    request_times: Vec<Instant>,
    revoked: bool,
}

#[derive(Clone)]
pub struct FakeDeel {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

/// Writes [`API_TOKEN`] to a temporary file.
pub fn token_file() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("deel-org-token");
    std::fs::write(&path, format!("{API_TOKEN}\n")).unwrap();
    (directory, path)
}

/// Builds a synthetic Deel person object (including personal PII fields that the client MUST
/// discard immediately at decode time and never persist).
pub fn person(
    id: &str,
    hiring_status: Option<&str>,
    start_date: Option<&str>,
    end_date: Option<&str>,
    work_email: Option<&str>,
) -> Value {
    let mut emails = vec![json!({
        "type": "personal",
        "value": "personal-never-store@example.com"
    })];
    if let Some(work) = work_email {
        emails.push(json!({
            "type": "work",
            "value": work
        }));
    }
    json!({
        "id": id,
        "hiring_status": hiring_status,
        "person_status": null,
        "start_date": start_date,
        "termination_last_day": end_date,
        "emails": emails,
        "employments": [],
        "direct_manager": { "id": ANA },
        "department": { "name": "Engineering" },
        "job_title": "Engineer",
        "birth_date": "1991-04-12",
        "addresses": [{ "street": "42 Private Road", "country": "US" }],
        "payment": { "rate": 195000, "currency": "USD" },
        "nationalities": ["US"],
        "additional_details": { "tax_id": "999-88-7777" }
    })
}

/// What Deel answers a token of the organization `account`: its ID and the one person it employs.
pub fn own_organization(account: &str, uri: &Uri, _: &HeaderMap) -> Option<Value> {
    match uri.path() {
        "/rest/organizations" => Some(json!({"data": [{"id": account}]})),
        "/rest/people" => {
            let email = format!("ada@{account}.example");
            let ada = person(ANA, Some("active"), Some("2024-01-08"), None, Some(&email));
            Some(envelope(vec![ada], 0, 1, 50))
        }
        _ => None,
    }
}

/// Wraps person rows in Deel's `GET /rest/people` JSON envelope.
pub fn envelope(
    data: Vec<Value>,
    offset: usize,
    total_rows: usize,
    items_per_page: usize,
) -> Value {
    json!({
        "data": data,
        "page": {
            "offset": offset,
            "total_rows": total_rows,
            "items_per_page": items_per_page
        }
    })
}

impl FakeDeel {
    /// Starts a synthetic Deel server accepting [`API_TOKEN`] over Bearer Auth and serving a
    /// two-page Northwind fixture (two active people, one not-started hire, and one leaver).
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

    /// Serves `pages` in order for `offset`, repeating the last response on subsequent hits.
    pub fn set(&self, offset: usize, pages: Vec<Page>) {
        self.inner.lock().unwrap().pages.insert(offset, pages);
    }

    /// Clears all configured pages.
    pub fn clear(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.pages.clear();
        inner.hits.clear();
    }

    /// Rejects all subsequent requests with HTTP 401.
    pub fn revoke(&self) {
        self.inner.lock().unwrap().revoked = true;
    }

    pub fn hits(&self, offset: usize) -> usize {
        self.inner
            .lock()
            .unwrap()
            .hits
            .get(&offset)
            .copied()
            .unwrap_or(0)
    }

    pub fn observed_auth_headers(&self) -> Vec<String> {
        self.inner.lock().unwrap().observed_auth_headers.clone()
    }

    pub fn observed_version_headers(&self) -> Vec<String> {
        self.inner.lock().unwrap().observed_version_headers.clone()
    }

    pub fn observed_queries(&self) -> Vec<BTreeMap<String, String>> {
        self.inner.lock().unwrap().observed_queries.clone()
    }

    pub fn request_times(&self) -> Vec<Instant> {
        self.inner.lock().unwrap().request_times.clone()
    }

    fn northwind(&self) {
        self.set(
            0,
            vec![Page::ok(envelope(
                vec![
                    person(
                        ANA,
                        Some("active"),
                        Some("2023-02-01"),
                        None,
                        Some("ana@northwind.example"),
                    ),
                    person(
                        BEN,
                        Some("onboarded"),
                        Some("2026-01-05T00:00:00Z"),
                        None,
                        Some("ben@northwind.example"),
                    ),
                ],
                0,
                4,
                2,
            ))],
        );
        self.set(
            2,
            vec![Page::ok(envelope(
                vec![
                    person(
                        CLEO,
                        Some("terminated"),
                        Some("2024-06-01"),
                        Some("2026-02-27"),
                        Some("cleo@northwind.example"),
                    ),
                    person(DAN, Some("onboarding"), Some("2026-05-01"), None, None),
                ],
                2,
                4,
                2,
            ))],
        );
    }
}

async fn handle(State(inner): State<Arc<Mutex<Inner>>>, uri: Uri, headers: HeaderMap) -> Response {
    let mut inner = inner.lock().unwrap();
    inner.request_times.push(Instant::now());
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    {
        inner.observed_auth_headers.push(auth.to_owned());
    }
    let version = headers
        .get("x-version")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    if let Some(version) = &version {
        inner.observed_version_headers.push(version.clone());
    }

    let expected = format!("Bearer {API_TOKEN}");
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

    if version.as_deref() != Some(API_VERSION) {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({ "error": "missing or invalid X-Version header" })),
        )
            .into_response();
    }

    if uri.path() != "/rest/people" {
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

    // Refuse any invented `limit` query parameter so tests prove `limit` is omitted.
    if params.contains_key("limit") {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({ "error": "unexpected limit parameter" })),
        )
            .into_response();
    }

    let Some(offset) = params
        .get("offset")
        .and_then(|value| value.parse::<usize>().ok())
    else {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({ "error": "missing offset" })),
        )
            .into_response();
    };

    let hit = {
        let count = inner.hits.entry(offset).or_default();
        *count += 1;
        *count
    };
    let Some(pages) = inner.pages.get(&offset) else {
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
