//! Synthetic 1Password API server and fixture builders for tests: OAuth 2.0 client-credentials
//! token issuance (`POST /v1/oauth/token`), paginated Users API v1
//! (`GET /v1/accounts/{account}/users`), and paginated Events API v3
//! (`GET /v3/accounts/{account}/audit-events`). No test calls a live 1Password endpoint.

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
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, NaiveDate, Utc};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::rules::{
    APPROVED_UNMATCHED_ACCOUNTS, LEAVER_GRACE_DAYS, MFA_PARAMETERS, PARAMETERS, SSO_ENFORCED,
};
use crate::{
    connector_contract::Provider,
    hr_roster::{Person, Recorded, Roster, Status},
    test_settings::{Settings, Value as SettingValue},
};

/// Default synthetic 1Password Account ID (26 uppercase ASCII alphanumeric chars), OAuth client ID,
/// client secret, and bearer access token for [`FakeOnePassword`].
pub const ACCOUNT_ID: &str = "WX52YXL2MVEPBK43P3R4XMWKXI";
pub const CLIENT_ID: &str = "onepassword-fixture-client-id";
pub const CLIENT_SECRET: &str = "op-fixture-secret-7a3c9e1f2b4d";
pub const ACCESS_TOKEN: &str = "op_o_c_fixture_bearer_token_9f2a4c";

/// Default first-page Users API v1 path (`max_page_size=1000`, no `page_token`).
pub const USERS_FIRST_PAGE: &str =
    "/v1/accounts/WX52YXL2MVEPBK43P3R4XMWKXI/users?max_page_size=1000";

/// Default Events API v3 base path (first page matched by path when query has start_time/end_time).
pub const AUDIT_EVENTS_PATH: &str = "/v3/accounts/WX52YXL2MVEPBK43P3R4XMWKXI/audit-events";

/// One scripted HTTP response from [`FakeOnePassword`].
#[derive(Clone)]
pub struct Page {
    pub status: StatusCode,
    pub body: PageBody,
    pub headers: Vec<(String, String)>,
}

/// Response payload: structured JSON or raw bytes (for testing empty-body 403 or malformed JSON).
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

    pub fn empty(status: StatusCode) -> Self {
        Self::raw(status, "")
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
    let path = directory.path().join("onepassword-secret");
    std::fs::write(&path, contents).unwrap();
    (directory, path)
}

/// Builds a [`Settings`] with `leaver_grace_days` and `approved_unmatched_accounts` unset.
pub fn unset_settings() -> Settings {
    Settings::defaults(PARAMETERS.parameters)
}

/// Builds a [`Settings`] with `leaver_grace_days` set to `days` and `approved_unmatched_accounts`
/// unset.
pub fn settings_with_grace(days: u16) -> Settings {
    unset_settings().with(LEAVER_GRACE_DAYS.key, SettingValue::Days { days })
}

/// Builds a [`Settings`] with optional `leaver_grace_days` and optional
/// `approved_unmatched_accounts` (`None` = unset, `Some(&[])` = confirmed none, `Some(&[...])` =
/// operator list).
pub fn settings_with_approved(grace_days: Option<u16>, approved: Option<&[&str]>) -> Settings {
    let mut settings = unset_settings();
    if let Some(days) = grace_days {
        settings = settings.with_for(
            PARAMETERS.parameters,
            LEAVER_GRACE_DAYS.key,
            SettingValue::Days { days },
        );
    }
    if let Some(names) = approved {
        settings = settings.with_for(
            PARAMETERS.parameters,
            APPROVED_UNMATCHED_ACCOUNTS.key,
            SettingValue::Names {
                names: names.iter().map(|name| (*name).to_owned()).collect(),
            },
        );
    }
    settings
}

/// Builds a [`Settings`] for `onepassword-mfa-not-disabled` with `sso_enforced` unset.
pub fn unset_mfa_settings() -> Settings {
    Settings::defaults(MFA_PARAMETERS.parameters)
}

/// Builds a [`Settings`] for `onepassword-mfa-not-disabled` with `sso_enforced` set.
pub fn mfa_settings_with_sso(sso_enforced: bool) -> Settings {
    unset_mfa_settings().with_for(
        MFA_PARAMETERS.parameters,
        SSO_ENFORCED.key,
        SettingValue::Label {
            label: if sso_enforced { "true" } else { "false" }.to_owned(),
        },
    )
}

/// Builds one HR [`Person`] for synthetic roster fixtures.
pub fn hr_person(
    id: &str,
    status: Status,
    email: Option<&str>,
    end_date: Option<NaiveDate>,
) -> Person {
    Person {
        id: id.to_owned(),
        status,
        source_status: match status {
            Status::Active => "ACTIVE".to_owned(),
            Status::NotStarted => "ACCEPTED".to_owned(),
            Status::Leaver => "TERMINATED".to_owned(),
            Status::Other => "SABBATICAL".to_owned(),
        },
        start_date: NaiveDate::from_ymd_opt(2024, 1, 15),
        end_date,
        work_email: email.map(str::to_owned),
        manager_id: None,
        department: Some("Engineering".to_owned()),
        title: Some("Engineer".to_owned()),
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

/// Builds one 1Password user JSON object as returned by `GET /v1/accounts/{account}/users`.
pub fn op_user(id: &str, email: &str, display_name: Option<&str>, state: Option<&str>) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("id".to_owned(), json!(id));
    obj.insert("email".to_owned(), json!(email));
    if let Some(name) = display_name {
        obj.insert("display_name".to_owned(), json!(name));
    }
    if let Some(state) = state {
        obj.insert("state".to_owned(), json!(state));
    }
    obj.insert("create_time".to_owned(), json!("2024-01-15T10:30:00Z"));
    obj.insert(
        "path".to_owned(),
        json!(format!("accounts/{ACCOUNT_ID}/users/{id}")),
    );
    Value::Object(obj)
}

/// Builds a Users API v1 `ListUsersResponse` JSON body.
pub fn users_page(results: Vec<Value>, next_page_token: Option<&str>) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("results".to_owned(), Value::Array(results));
    if let Some(token) = next_page_token {
        obj.insert("next_page_token".to_owned(), json!(token));
    }
    Value::Object(obj)
}

/// Builds an Events API v3 `ListAuditEventsResponse` JSON body.
pub fn events_page(results: Vec<Value>, next_page_token: Option<&str>) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("results".to_owned(), Value::Array(results));
    if let Some(token) = next_page_token {
        obj.insert("next_page_token".to_owned(), json!(token));
    }
    Value::Object(obj)
}

/// Builds one Events API v3 sign-in event JSON object.
pub fn sign_in_event(
    id: &str,
    create_time: DateTime<Utc>,
    actor_id: Option<&str>,
    actor_email: Option<&str>,
    mfa_stage: bool,
    outcome_result: &str,
) -> Value {
    let mut actor = serde_json::Map::new();
    actor.insert("type".to_owned(), json!("user"));
    if let Some(uid) = actor_id {
        actor.insert("id".to_owned(), json!(uid));
    }
    if let Some(email) = actor_email {
        actor.insert("email".to_owned(), json!(email));
    }
    let stage = if mfa_stage { "mfa" } else { "password" };
    json!({
        "id": id,
        "create_time": create_time.to_rfc3339(),
        "category": "sign-in",
        "action": "sign-in.evaluate",
        "actor": Value::Object(actor),
        "targets": [{
            "type": "sign-in",
            "sign_in": { "stage": stage }
        }],
        "outcome": { "result": outcome_result }
    })
}

/// Builds one Events API v3 `user.mfa.*` event JSON object (e.g., admin modifying a user's MFA).
pub fn mfa_event(
    id: &str,
    create_time: DateTime<Utc>,
    action: &str,
    actor_id: Option<&str>,
    target_user_id: Option<&str>,
    target_email: Option<&str>,
) -> Value {
    let mut actor = serde_json::Map::new();
    actor.insert("type".to_owned(), json!("user"));
    if let Some(uid) = actor_id {
        actor.insert("id".to_owned(), json!(uid));
    }
    let mut targets = Vec::new();
    if target_user_id.is_some() || target_email.is_some() {
        let mut target = serde_json::Map::new();
        target.insert("type".to_owned(), json!("user"));
        if let Some(uid) = target_user_id {
            target.insert("id".to_owned(), json!(uid));
        }
        if let Some(email) = target_email {
            target.insert("user".to_owned(), json!({ "email": email }));
        }
        targets.push(Value::Object(target));
    }
    json!({
        "id": id,
        "create_time": create_time.to_rfc3339(),
        "category": "mfa",
        "action": action,
        "actor": Value::Object(actor),
        "targets": targets,
        "outcome": { "result": "success" }
    })
}

/// Recorded inbound request observed by [`FakeOnePassword`].
#[derive(Clone, Debug)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub user_agent: Option<String>,
    pub has_basic_auth: bool,
    pub body: String,
}

#[derive(Default)]
struct Inner {
    token_pages: Vec<Page>,
    token_scope: Option<String>,
    token_hits: usize,
    refuse_client: bool,
    pages: HashMap<String, Vec<Page>>,
    first_events_pages: Vec<Page>,
    hits: HashMap<String, usize>,
    first_events_hits: usize,
    requests: Vec<RecordedRequest>,
}

/// Synthetic 1Password API server bound to a loopback port.
#[derive(Clone)]
pub struct FakeOnePassword {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

impl FakeOnePassword {
    pub async fn start() -> Self {
        let inner = Arc::new(Mutex::new(Inner {
            token_scope: Some("users.view audit-events.view".to_owned()),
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

    /// Scripts the responses for `POST /v1/oauth/token` in sequence (repeating the last page).
    pub fn set_token_pages(&self, pages: Vec<Page>) {
        self.inner.lock().unwrap().token_pages = pages;
    }

    /// Overrides the `scope` string issued in the default 200 OAuth token response (`None` omits `scope`).
    pub fn set_token_scope(&self, scope: Option<&str>) {
        self.inner.lock().unwrap().token_scope = scope.map(str::to_owned);
    }

    /// Rejects all client credentials on `POST /v1/oauth/token` with HTTP 401.
    pub fn refuse_client(&self) {
        self.inner.lock().unwrap().refuse_client = true;
    }

    /// Scripts responses for `GET {path_and_query}` in sequence (repeating the last page).
    pub fn set(&self, path_and_query: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .pages
            .insert(path_and_query.to_owned(), pages);
    }

    /// Scripts responses for the first page of `GET /v3/accounts/{account}/audit-events` (which
    /// carries dynamic `start_time`/`end_time` query parameters and `max_page_size=1000`).
    pub fn set_first_events_pages(&self, pages: Vec<Page>) {
        self.inner.lock().unwrap().first_events_pages = pages;
    }

    /// Serves a passing enrolled workforce fixture (2 active users + 1 suspended leaver) and
    /// clean 120-day MFA/sign-in audit events.
    pub fn serve_enrolled_and_suspended(&self, now: DateTime<Utc>) {
        self.set(
            USERS_FIRST_PAGE,
            vec![Page::ok(users_page(
                vec![
                    op_user(
                        "OPUSER001ACTIVEAAAAAAAAAAA",
                        "ana@northwind.example",
                        Some("Ana Silva"),
                        Some("ACTIVE"),
                    ),
                    op_user(
                        "OPUSER002ACTIVEBBBBBBBBBBB",
                        "ben@northwind.example",
                        Some("Ben Patel"),
                        Some("ACTIVE"),
                    ),
                    op_user(
                        "OPUSER003SUSPENDEDCCCCCCCC",
                        "cleo@northwind.example",
                        Some("Cleo Mensah"),
                        Some("SUSPENDED"),
                    ),
                ],
                None,
            ))],
        );
        self.set_first_events_pages(vec![Page::ok(events_page(
            vec![
                sign_in_event(
                    "evt-signin-ana-1",
                    now - chrono::Duration::hours(2),
                    Some("OPUSER001ACTIVEAAAAAAAAAAA"),
                    Some("ana@northwind.example"),
                    true,
                    "success",
                ),
                sign_in_event(
                    "evt-signin-ben-1",
                    now - chrono::Duration::hours(5),
                    Some("OPUSER002ACTIVEBBBBBBBBBBB"),
                    Some("ben@northwind.example"),
                    true,
                    "success",
                ),
                mfa_event(
                    "evt-mfa-ana-1",
                    now - chrono::Duration::days(1),
                    "user.mfa.create",
                    Some("OPUSER001ACTIVEAAAAAAAAAAA"),
                    Some("OPUSER001ACTIVEAAAAAAAAAAA"),
                    Some("ana@northwind.example"),
                ),
            ],
            None,
        ))]);
    }

    pub fn token_hits(&self) -> usize {
        self.inner.lock().unwrap().token_hits
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.inner.lock().unwrap().requests.clone()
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
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body_text = String::from_utf8_lossy(&body).into_owned();
    inner.requests.push(RecordedRequest {
        method: method.to_string(),
        path: uri.path().to_owned(),
        query: uri.query().map(str::to_owned),
        user_agent,
        has_basic_auth: auth_header
            .as_deref()
            .is_some_and(|value| value.starts_with("Basic ")),
        body: body_text.clone(),
    });

    if method == Method::POST && uri.path() == "/v1/oauth/token" {
        inner.token_hits += 1;
        let hit = inner.token_hits;
        if !inner.token_pages.is_empty() {
            let page = inner.token_pages[(hit - 1).min(inner.token_pages.len() - 1)].clone();
            return page.into_response();
        }
        // Enforce 1Password's strict Basic-auth-only rule: reject dual credentials in body!
        let form: HashMap<String, String> =
            url::form_urlencoded::parse(&body).into_owned().collect();
        if form.contains_key("client_id") || form.contains_key("client_secret") {
            return Page::json_status(
                StatusCode::BAD_REQUEST,
                json!({
                    "error": "invalid_request",
                    "error_description": "client credentials must only be passed in Authorization Basic header"
                }),
            )
            .into_response();
        }
        let expected_basic = format!(
            "Basic {}",
            STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
        );
        let content_ok = headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("application/x-www-form-urlencoded"));
        let valid_client = content_ok
            && !inner.refuse_client
            && form.get("grant_type").map(String::as_str) == Some("client_credentials")
            && auth_header.as_deref() == Some(expected_basic.as_str());
        if !valid_client {
            return Page::json_status(
                StatusCode::UNAUTHORIZED,
                json!({
                    "error": "invalid_client",
                    "error_description": "invalid client credentials"
                }),
            )
            .into_response();
        }
        let mut response = json!({
            "access_token": ACCESS_TOKEN,
            "token_type": "Bearer",
            "expires_in": 900
        });
        if let Some(scope) = &inner.token_scope {
            response["scope"] = json!(scope);
        }
        return Page::ok(response).into_response();
    }

    let expected_bearer = format!("Bearer {ACCESS_TOKEN}");
    if auth_header.as_deref() != Some(expected_bearer.as_str()) {
        return Page::json_status(
            StatusCode::UNAUTHORIZED,
            json!({ "code": "unauthenticated", "message": "invalid or expired token" }),
        )
        .into_response();
    }

    let key = uri
        .path_and_query()
        .map(|path| path.as_str().to_owned())
        .unwrap_or_default();

    // Enforce Events API v3 rule: reject start_time or end_time alongside page_token, and reject
    // empty page_token=.
    if let Some(query) = uri.query() {
        let params: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        let has_page_token = params.iter().any(|(k, _)| k == "page_token");
        let empty_page_token = params
            .iter()
            .any(|(k, v)| k == "page_token" && v.is_empty());
        let has_time_window = params
            .iter()
            .any(|(k, _)| k == "start_time" || k == "end_time");
        if empty_page_token
            || (uri.path() == AUDIT_EVENTS_PATH && has_page_token && has_time_window)
        {
            return Page::json_status(
                StatusCode::BAD_REQUEST,
                json!({
                    "code": "invalid_argument",
                    "message": "page_token cannot be empty or combined with start_time/end_time"
                }),
            )
            .into_response();
        }
    }

    if let Some(pages) = inner.pages.get(&key).cloned() {
        let hit = {
            let hits = inner.hits.entry(key).or_default();
            *hits += 1;
            *hits
        };
        let page = pages[(hit - 1).min(pages.len() - 1)].clone();
        return page.into_response();
    }

    // Match first page of audit-events (whose start_time/end_time query varies with Utc::now()).
    if uri.path() == AUDIT_EVENTS_PATH
        && uri.query().is_some_and(|query| {
            query.contains("start_time=")
                && query.contains("end_time=")
                && query.contains("max_page_size=1000")
                && !query.contains("page_token=")
        })
        && !inner.first_events_pages.is_empty()
    {
        inner.first_events_hits += 1;
        let hit = inner.first_events_hits;
        let page =
            inner.first_events_pages[(hit - 1).min(inner.first_events_pages.len() - 1)].clone();
        return page.into_response();
    }

    StatusCode::NOT_FOUND.into_response()
}
