//! Synthetic KnowBe4 Reporting API server and fixture builders for tests: `GET /v1/account`,
//! `GET /v1/users`, `GET /v1/training/campaigns`, and `GET /v1/training/enrollments`. No test
//! calls a live KnowBe4 server.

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
use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::rules::{EXCLUDED_EMAILS, ONBOARDING_GRACE_DAYS, PARAMETERS, TRAINING_WINDOW_DAYS};
use crate::{
    connector_contract::Provider,
    hr_roster::{Person, Recorded, Roster, Status},
    test_settings::{Settings, Value as SettingValue},
};

/// Synthetic KnowBe4 Reporting API Bearer token for [`FakeKnowBe4`].
pub const API_KEY: &str = "kb4-fixture-reporting-token-7c2f9b";

/// Canonical first-page paths matching `client.rs` request parameters.
pub const ACCOUNT_PATH: &str = "/v1/account";
pub const USERS_FIRST_PAGE: &str = "/v1/users?cursor=0&per_page=500";
pub const CAMPAIGNS_FIRST_PAGE: &str =
    "/v1/training/campaigns?exclude_percentages=true&cursor=0&per_page=500";
pub const ENROLLMENTS_FIRST_PAGE: &str = "/v1/training/enrollments?exclude_archived_users=true&include_campaign_id=true&include_store_purchase_id=true&include_employee_number=true&cursor=0&per_page=500";

/// Roster person IDs for the Northwind synthetic fixture.
pub const ALICE: &str = "hr-alice";
pub const BOB: &str = "hr-bob";
pub const CLARA: &str = "hr-clara";
pub const DEV: &str = "hr-dev";
pub const ELENA: &str = "hr-elena";
pub const FRANK_LEAVER: &str = "hr-frank-leaver";

/// One scripted HTTP response from [`FakeKnowBe4`].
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

    pub fn status(status: StatusCode) -> Self {
        Self {
            status,
            body: PageBody::Json(json!({ "status": status.as_u16(), "message": "error" })),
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

/// Writes [`API_KEY`] to a temporary file on disk.
pub fn secret_file() -> (tempfile::TempDir, PathBuf) {
    secret_file_with(&format!("{API_KEY}\n"))
}

/// Writes custom `contents` to a temporary file on disk.
pub fn secret_file_with(contents: &str) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("knowbe4-reporting-api-key");
    std::fs::write(&path, contents).unwrap();
    (directory, path)
}

/// Builds a [`Settings`] with all three KnowBe4 parameters unset.
pub fn unset_settings() -> Settings {
    Settings::defaults(PARAMETERS.parameters)
}

/// Builds normalized [`Settings`] conforming to [`PARAMETERS`].
pub fn settings_with(
    training_window_days: Option<u16>,
    onboarding_grace_days: Option<u16>,
    excluded_emails: Option<Vec<&str>>,
) -> Settings {
    let mut settings = unset_settings();
    if let Some(days) = training_window_days {
        settings = settings.with(TRAINING_WINDOW_DAYS.key, SettingValue::Days { days });
    }
    if let Some(days) = onboarding_grace_days {
        settings = settings.with(ONBOARDING_GRACE_DAYS.key, SettingValue::Days { days });
    }
    if let Some(emails) = excluded_emails {
        let names = emails.into_iter().map(str::to_owned).collect();
        settings = settings.with(
            EXCLUDED_EMAILS.key,
            EXCLUDED_EMAILS.normalized(SettingValue::Names { names }),
        );
    }
    settings
}

/// Builds one HR [`Person`] for synthetic [`Roster`] fixtures.
pub fn hr_person(
    id: &str,
    status: Status,
    work_email: Option<&str>,
    start_date: Option<NaiveDate>,
    department: Option<&str>,
) -> Person {
    Person {
        id: id.to_owned(),
        status,
        source_status: format!("{status:?}"),
        start_date,
        end_date: None,
        work_email: work_email.map(str::to_owned),
        manager_id: None,
        department: department.map(str::to_owned),
        title: None,
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    }
}

/// Builds a complete recorded HR people roster.
pub fn complete_roster(provider: Provider, as_of: DateTime<Utc>, people: Vec<Person>) -> Recorded {
    Recorded {
        provider,
        roster: Roster {
            as_of,
            complete: true,
            people,
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    }
}

/// Builds an incomplete recorded HR people roster.
pub fn incomplete_roster(provider: Provider, as_of: DateTime<Utc>) -> Recorded {
    Recorded {
        provider,
        roster: Roster {
            as_of,
            complete: false,
            people: Vec::new(),
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    }
}

/// Synthetic Northwind HR people roster with active employees across core cases plus a leaver.
pub fn northwind_roster(as_of: DateTime<Utc>) -> Recorded {
    let today = as_of.date_naive();
    let old_start = today - Duration::days(200);
    let new_hire_start = today - Duration::days(5);
    complete_roster(
        Provider::Rippling,
        as_of,
        vec![
            hr_person(
                ALICE,
                Status::Active,
                Some("alice@northwind.example"),
                Some(old_start),
                Some("Engineering"),
            ),
            hr_person(
                BOB,
                Status::Active,
                Some("bob@northwind.example"),
                Some(old_start),
                Some("Sales"),
            ),
            hr_person(
                CLARA,
                Status::Active,
                Some("clara@northwind.example"),
                Some(new_hire_start),
                Some("Operations"),
            ),
            hr_person(
                DEV,
                Status::Active,
                Some("dev@northwind.example"),
                Some(old_start),
                Some("Finance"),
            ),
            hr_person(
                ELENA,
                Status::Active,
                Some("elena@northwind.example"),
                Some(old_start),
                Some("Legal"),
            ),
            hr_person(
                FRANK_LEAVER,
                Status::Leaver,
                Some("frank@northwind.example"),
                Some(old_start),
                Some("Support"),
            ),
        ],
    )
}

/// Builds a synthetic KnowBe4 `/v1/account` JSON object.
pub fn account_json(name: &str, subscription_level: &str, seats: u64) -> Value {
    json!({
        "name": name,
        "type": "paid",
        "domains": ["northwind.example"],
        "subscription_level": subscription_level,
        "number_of_seats": seats,
        "current_risk_score": 18.4
    })
}

/// Builds a synthetic KnowBe4 `/v1/users` JSON item.
pub fn user_json(id: i64, email: Option<&str>, status: Option<&str>, aliases: &[&str]) -> Value {
    json!({
        "id": id,
        "email": email,
        "aliases": aliases,
        "first_name": "Test",
        "last_name": "User",
        "employee_number": format!("EMP-{id}"),
        "status": status,
        "department": "Engineering",
        "joined_on": "2024-01-10T09:00:00.000Z",
        "employee_start_date": "2024-01-10T09:00:00.000Z",
        "archived_at": null,
        "last_sign_in": "2026-11-01T12:00:00.000Z"
    })
}

/// Builds a synthetic KnowBe4 `/v1/training/campaigns` JSON item.
pub fn campaign_json(campaign_id: i64, name: &str, status: &str) -> Value {
    json!({
        "campaign_id": campaign_id,
        "name": name,
        "status": status,
        "duration_type": "Relative End Date",
        "start_date": "2026-01-01T00:00:00.000Z",
        "end_date": null,
        "relative_duration": "30 days",
        "auto_enroll": true
    })
}

/// Builds a synthetic KnowBe4 `/v1/training/enrollments` JSON item.
#[allow(clippy::too_many_arguments)]
pub fn enrollment_json(
    enrollment_id: i64,
    campaign_id: Option<i64>,
    campaign_name: Option<&str>,
    module_name: &str,
    user_id: Option<i64>,
    user_email: Option<&str>,
    status: Option<&str>,
    completion_date: Option<DateTime<Utc>>,
) -> Value {
    json!({
        "enrollment_id": enrollment_id,
        "campaign_id": campaign_id,
        "campaign_name": campaign_name,
        "store_purchase_id": 77,
        "content_type": "Store Purchase",
        "module_name": module_name,
        "user": {
            "id": user_id,
            "first_name": "Test",
            "last_name": "User",
            "email": user_email,
            "employee_number": "1001"
        },
        "enrollment_date": "2026-01-05T09:00:00.000Z",
        "start_date": "2026-01-06T09:00:00.000Z",
        "completion_date": completion_date.map(|dt| dt.to_rfc3339()),
        "status": status,
        "time_spent": 1800,
        "policy_acknowledged": false
    })
}

#[derive(Default)]
struct Inner {
    expected_key: Option<String>,
    pages: HashMap<String, Vec<Page>>,
    hits: HashMap<String, usize>,
    methods: Vec<String>,
    uris: Vec<String>,
    secrets: Vec<String>,
}

/// Synthetic KnowBe4 Reporting API server bound to a loopback port.
#[derive(Clone)]
pub struct FakeKnowBe4 {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

impl FakeKnowBe4 {
    pub async fn start() -> Self {
        let inner = Arc::new(Mutex::new(Inner {
            expected_key: Some(API_KEY.to_owned()),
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
        Self { inner, origin }
    }

    /// Sets the expected Bearer token (defaults to [`API_KEY`]).
    pub fn expect_key(&self, key: &str) {
        self.inner.lock().unwrap().expected_key = Some(key.to_owned());
    }

    /// Scripts responses for `GET {path}` (including query string), repeating the last page.
    pub fn set(&self, path: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .pages
            .insert(path.to_owned(), pages);
    }

    /// Serves a passing dataset for every non-excluded person in [`northwind_roster`] (with
    /// `CLARA` within onboarding grace and `ELENA` intended to be excluded or completed).
    pub fn serve_all_completed(&self, as_of: DateTime<Utc>) {
        self.set(
            ACCOUNT_PATH,
            vec![Page::ok(account_json("Northwind Trading", "Diamond", 50))],
        );
        self.set(
            USERS_FIRST_PAGE,
            vec![Page::ok(json!([
                user_json(101, Some("alice@northwind.example"), Some("active"), &[]),
                user_json(102, Some("bob@northwind.example"), Some("active"), &[]),
                user_json(103, Some("clara@northwind.example"), Some("active"), &[]),
                user_json(104, Some("dev@northwind.example"), Some("active"), &[]),
                user_json(105, Some("elena@northwind.example"), Some("active"), &[]),
                user_json(106, Some("frank@northwind.example"), Some("archived"), &[]),
            ]))],
        );
        self.set(
            CAMPAIGNS_FIRST_PAGE,
            vec![Page::ok(json!([campaign_json(
                500,
                "Annual Security Awareness",
                "In Progress"
            ),]))],
        );
        let recent = as_of - Duration::days(15);
        self.set(
            ENROLLMENTS_FIRST_PAGE,
            vec![Page::ok(json!([
                enrollment_json(
                    1,
                    Some(500),
                    Some("Annual Security Awareness"),
                    "2026 Security Foundations",
                    Some(101),
                    Some("alice@northwind.example"),
                    Some("Completed"),
                    Some(recent),
                ),
                enrollment_json(
                    2,
                    Some(500),
                    Some("Annual Security Awareness"),
                    "2026 Security Foundations",
                    Some(102),
                    Some("bob@northwind.example"),
                    Some("Passed"),
                    Some(recent),
                ),
                enrollment_json(
                    3,
                    Some(500),
                    Some("Annual Security Awareness"),
                    "2026 Security Foundations",
                    Some(104),
                    Some("dev@northwind.example"),
                    Some("Completed"),
                    Some(recent),
                ),
            ]))],
        );
    }

    /// Serves a mixed dataset for [`northwind_roster`]: Alice completed, Bob overdue (`Past Due`),
    /// Clara within onboarding grace, Dev not enrolled, Elena excluded, plus an unmatched active
    /// KnowBe4 user for the leaver Frank.
    pub fn serve_northwind(&self, as_of: DateTime<Utc>) {
        self.set(
            ACCOUNT_PATH,
            vec![Page::ok(account_json("Northwind Trading", "Platinum", 50))],
        );
        self.set(
            USERS_FIRST_PAGE,
            vec![Page::ok(json!([
                user_json(101, Some("alice@northwind.example"), Some("active"), &[]),
                user_json(102, Some("bob@northwind.example"), Some("active"), &[]),
                user_json(103, Some("clara@northwind.example"), Some("active"), &[]),
                user_json(105, Some("elena@northwind.example"), Some("active"), &[]),
                user_json(106, Some("frank@northwind.example"), Some("active"), &[]),
            ]))],
        );
        self.set(
            CAMPAIGNS_FIRST_PAGE,
            vec![Page::ok(json!([
                campaign_json(500, "Annual Security Awareness", "In Progress"),
                campaign_json(501, "Cancelled Legacy Campaign", "Cancelled"),
            ]))],
        );
        let recent = as_of - Duration::days(20);
        self.set(
            ENROLLMENTS_FIRST_PAGE,
            vec![Page::ok(json!([
                enrollment_json(
                    1,
                    Some(500),
                    Some("Annual Security Awareness"),
                    "2026 Security Foundations",
                    Some(101),
                    Some("alice@northwind.example"),
                    Some("Completed"),
                    Some(recent),
                ),
                enrollment_json(
                    2,
                    Some(500),
                    Some("Annual Security Awareness"),
                    "2026 Security Foundations",
                    Some(102),
                    Some("bob@northwind.example"),
                    Some("Past Due"),
                    None,
                ),
                enrollment_json(
                    3,
                    Some(501),
                    Some("Cancelled Legacy Campaign"),
                    "Old Module",
                    Some(101),
                    Some("alice@northwind.example"),
                    Some("Past Due"),
                    None,
                ),
            ]))],
        );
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

    pub fn methods(&self) -> Vec<String> {
        self.inner.lock().unwrap().methods.clone()
    }

    pub fn uris(&self) -> Vec<String> {
        self.inner.lock().unwrap().uris.clone()
    }

    /// Every Bearer token observed by this synthetic server.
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
    inner.methods.push(method.as_str().to_owned());
    let key = uri
        .path_and_query()
        .map(|path| path.as_str().to_owned())
        .unwrap_or_default();
    inner.uris.push(key.clone());

    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        && let Some(token) = auth.strip_prefix("Bearer ")
        && !token.is_empty()
    {
        inner.secrets.push(token.to_owned());
    }

    let expected = inner
        .expected_key
        .as_deref()
        .map(|token| format!("Bearer {token}"));
    let authorized = expected.as_deref()
        == headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok());
    if !authorized {
        return Page::status(StatusCode::UNAUTHORIZED).into_response();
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
