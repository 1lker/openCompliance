//! A synthetic Rippling company for tests: GET listings served from fixtures with `next_link`
//! pages, answered only for the one API token it knows. No test calls Rippling.

use std::{
    collections::HashMap,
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
use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::rules::{MAX_DAYS_SINCE_MDM_SYNC, PARAMETERS, PLATFORMS_IN_SCOPE, Parameters, Platform};
use crate::test_settings::{Settings, Value as SettingValue};

/// The only token the synthetic company accepts.
pub const TOKEN: &str = "rippling-fixture-token-7f3a9c";

/// Workers of the Northwind fixture.
pub const ANA: &str = "wkr-ana";
pub const BEN: &str = "wkr-ben";
pub const CLEO: &str = "wkr-cleo";
pub const DEV: &str = "wkr-dev";
/// Devices of the Northwind fixture, one per case.
pub const ENCRYPTED: &str = "dev-encrypted";
pub const UNENCRYPTED: &str = "dev-unencrypted";
pub const NULL_STATE: &str = "dev-null-state";
pub const STALE_SYNC: &str = "dev-stale-sync";
pub const UNMANAGED: &str = "dev-unmanaged";
pub const PHONE: &str = "dev-phone";

/// One fixture response.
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
            body: json!({"error": "refused"}),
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
    pages: HashMap<String, Vec<Page>>,
    hits: HashMap<String, usize>,
    hit_times: HashMap<String, Vec<(DateTime<Utc>, Instant)>>,
    revoked: bool,
}

#[derive(Clone)]
pub struct FakeRippling {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

/// The parameters every case of the fixture is decided under: computers on macOS and Windows,
/// synced within a week. Tests pick them; the product sets none.
pub fn parameters() -> Parameters {
    Parameters {
        platforms: Some(vec![Platform::Macos, Platform::Windows]),
        max_days_since_mdm_sync: Some(7),
    }
}

/// [`parameters`] in the shape `test_settings::resolve` returns for [`PARAMETERS`].
pub fn test_settings() -> Settings {
    settings_from(&parameters())
}

/// Converts `parameters` into the normalized [`Settings`] shape of [`PARAMETERS`].
pub fn settings_from(parameters: &Parameters) -> Settings {
    let mut settings = Settings::defaults(PARAMETERS.parameters);
    if let Some(platforms) = &parameters.platforms {
        let names = platforms
            .iter()
            .map(|platform| platform.as_str().to_owned())
            .collect();
        settings = settings.with(
            PLATFORMS_IN_SCOPE.key,
            PLATFORMS_IN_SCOPE.normalized(SettingValue::Names { names }),
        );
    }
    if let Some(days) = parameters.max_days_since_mdm_sync {
        settings = settings.with(
            MAX_DAYS_SINCE_MDM_SYNC.key,
            SettingValue::Days {
                days: u16::try_from(days).unwrap(),
            },
        );
    }
    settings
}

/// A token file holding [`TOKEN`].
pub fn token_file() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("rippling-token");
    std::fs::write(&path, format!("{TOKEN}\n")).unwrap();
    (directory, path)
}

pub fn worker(id: &str, status: &str, start: &str, end: Option<&str>, email: &str) -> Value {
    json!({
        "id": id,
        "status": status,
        "start_date": start,
        "end_date": end,
        "work_email": email,
        "personal_email": "never-read@example.com",
        "manager_id": "wkr-ana",
        "department_id": "dep-eng",
        "title": "Engineer",
        "date_of_birth": "1990-01-01"
    })
}

/// A managed, active device; `days_since_sync` counts back from now.
pub fn device(
    id: &str,
    platform: &str,
    encrypted: Option<bool>,
    days_since_sync: Option<i64>,
    worker: &str,
) -> Value {
    let now = Utc::now();
    json!({
        "id": id,
        "serial_number": format!("SN-{id}"),
        "platform": platform,
        "os_name": platform,
        "os_version": "15.1",
        "worker_id": worker,
        "mdm_provider": "RIPPLING",
        "lifecycle_state": "ACTIVE",
        "enrollment_status": "ENROLLED",
        "is_managed": true,
        "is_encrypted": encrypted,
        "last_mdm_sync_at": days_since_sync.map(|days| (now - Duration::days(days)).to_rfc3339()),
        "last_checkin_at": (now - Duration::hours(2)).to_rfc3339(),
        "recovery_key": "must-never-be-read"
    })
}

/// What Rippling answers a token of the company `account`: its ID, one worker and their computer.
pub fn own_company(account: &str, uri: &Uri, _: &HeaderMap) -> Option<Value> {
    let email = format!("ada@{account}.example");
    let results = match uri.path() {
        "/companies" => vec![json!({"id": account})],
        "/workers/" => vec![worker(ANA, "ACTIVE", "2024-01-08", None, &email)],
        "/departments/" => vec![json!({"id": "dep-eng", "name": "Engineering"})],
        "/devices/" => vec![device(ENCRYPTED, "MACOS", Some(true), Some(1), ANA)],
        _ => return None,
    };
    Some(listing(results, None))
}

pub fn listing(results: Vec<Value>, next: Option<String>) -> Value {
    json!({ "__meta": {"redacted_fields": []}, "results": results, "next_link": next })
}

impl FakeRippling {
    /// A company that serves the Northwind fixture: four workers over two pages, one department
    /// and one device per case.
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

    /// Serves `pages` in turn for `path` (path and query), the last one from then on.
    pub fn set(&self, path: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .pages
            .insert(path.to_owned(), pages);
    }

    /// The absolute address of `path` on this company, as `next_link` names it.
    pub fn link(&self, path: &str) -> String {
        self.origin.join(path).unwrap().to_string()
    }

    /// Every request is refused from now on, as for a revoked token.
    pub fn revoke(&self) {
        self.inner.lock().unwrap().revoked = true;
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

    pub fn hit_times(&self, path: &str) -> Vec<(DateTime<Utc>, Instant)> {
        self.inner
            .lock()
            .unwrap()
            .hit_times
            .get(path)
            .cloned()
            .unwrap_or_default()
    }

    fn northwind(&self) {
        self.set(
            "/workers/?limit=100",
            vec![Page::ok(listing(
                vec![
                    worker(ANA, "ACTIVE", "2023-02-01", None, "ana@northwind.example"),
                    worker(BEN, "ACTIVE", "2026-01-05", None, "ben@northwind.example"),
                ],
                Some(self.link("/workers/?limit=100&cursor=page-2")),
            ))],
        );
        self.set(
            "/workers/?limit=100&cursor=page-2",
            vec![Page::ok(listing(
                vec![
                    worker(
                        CLEO,
                        "TERMINATED",
                        "2024-06-01",
                        Some("2026-02-27"),
                        "cleo@northwind.example",
                    ),
                    worker(DEV, "HIRED", "2027-01-04", None, "dev@northwind.example"),
                ],
                None,
            ))],
        );
        self.set(
            "/departments/?limit=100",
            vec![Page::ok(listing(
                vec![json!({"id": "dep-eng", "name": "Engineering"})],
                None,
            ))],
        );
        let mut unmanaged = device(UNMANAGED, "MACOS", Some(false), Some(1), BEN);
        unmanaged["is_managed"] = json!(false);
        self.set(
            "/devices/?limit=100",
            vec![Page::ok(listing(
                vec![
                    device(ENCRYPTED, "MACOS", Some(true), Some(1), ANA),
                    device(UNENCRYPTED, "WINDOWS", Some(false), Some(1), BEN),
                    device(NULL_STATE, "MACOS", None, Some(1), BEN),
                    device(STALE_SYNC, "MACOS", Some(true), Some(30), CLEO),
                    unmanaged,
                    device(PHONE, "IOS", Some(false), Some(1), ANA),
                ],
                None,
            ))],
        );
    }

    /// Serves only the encrypted computer.
    pub fn only_encrypted(&self) {
        self.set(
            "/devices/?limit=100",
            vec![Page::ok(listing(
                vec![device(ENCRYPTED, "MACOS", Some(true), Some(1), ANA)],
                None,
            ))],
        );
    }
}

async fn handle(State(inner): State<Arc<Mutex<Inner>>>, uri: Uri, headers: HeaderMap) -> Response {
    let mut inner = inner.lock().unwrap();
    let authorized = !inner.revoked
        && headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            == Some(format!("Bearer {TOKEN}").as_str());
    if !authorized {
        return StatusCode::UNAUTHORIZED.into_response();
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
    inner
        .hit_times
        .entry(key.clone())
        .or_default()
        .push((Utc::now(), Instant::now()));
    let Some(pages) = inner.pages.get(&key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let page = pages[(hit - 1).min(pages.len() - 1)].clone();
    let mut response = (page.status, axum::Json(page.body)).into_response();
    for (name, value) in &page.headers {
        response.headers_mut().append(
            header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    response
}
