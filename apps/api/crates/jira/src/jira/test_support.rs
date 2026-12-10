//! Synthetic Jira Cloud + Jira Service Management server and fixture builders for tests.
//! Serves `GET /ex/jira/{cloudId}/rest/api/3/search/jql`, `/changelog`, `/remotelink`, and
//! `GET /ex/jira/{cloudId}/rest/servicedeskapi/request/{key}/approval`. No test calls a live
//! Atlassian API.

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
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::rules::{
    ACCESS_APPROVED_STATUSES, ACCESS_ISSUE_TYPES, ACCESS_LOOKBACK_DAYS, ACCESS_PARAMETERS,
    ACCESS_PROJECT_KEYS, APPROVED_STATUSES, EMERGENCY_LABEL, GRANTED_STATUSES,
    IMPLEMENTED_STATUSES, ISSUE_TYPES, LOOKBACK_DAYS, PARAMETERS, PROJECT_KEYS,
    RETROSPECTIVE_APPROVAL_DAYS,
};
use crate::test_settings::{Settings, Value as SettingValue};

/// Synthetic Atlassian Cloud ID, site URL, account email, and API token for fixtures.
pub const CLOUD_ID: &str = "11111111-2222-3333-4444-555555555555";
pub const SITE_URL: &str = "https://northwind.atlassian.net";
pub const ACCOUNT_EMAIL: &str = "compliance-bot@northwind.example";
pub const API_TOKEN: &str = "atlassian-fixture-scoped-token-8a4d2c9e";

/// Synthetic requester and independent approver Atlassian account IDs.
pub const REQUESTER_ID: &str = "557058:req-alice-0001";
pub const APPROVER_ID: &str = "557058:app-priya-0002";

/// One scripted HTTP response from [`FakeJira`].
#[derive(Clone)]
pub struct Page {
    pub status: StatusCode,
    pub body: PageBody,
    pub headers: Vec<(String, String)>,
}

/// Response payload: structured JSON or raw text (for malformed-body tests).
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
                "errorMessages": ["refused"],
                "errors": {}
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

/// Writes [`API_TOKEN`] to a temporary regular file on disk.
pub fn token_file() -> (tempfile::TempDir, PathBuf) {
    token_file_with(&format!("{API_TOKEN}\n"))
}

/// Writes custom `contents` to a temporary regular file on disk.
pub fn token_file_with(contents: &str) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("jira-api-token");
    std::fs::write(&path, contents).unwrap();
    (directory, path)
}

/// Builds a [`Settings`] with all four Jira parameters unset.
pub fn unset_settings() -> Settings {
    Settings::defaults(PARAMETERS.parameters)
}

/// Builds normalized [`Settings`] conforming to [`PARAMETERS`].
pub fn settings_with(
    project_keys: Option<Vec<&str>>,
    issue_types: Option<Vec<&str>>,
    implemented_statuses: Option<Vec<&str>>,
    lookback_days: Option<u16>,
) -> Settings {
    let mut settings = unset_settings();
    if let Some(keys) = project_keys {
        let names = keys.into_iter().map(str::to_owned).collect();
        settings = settings.with_for(
            PARAMETERS.parameters,
            PROJECT_KEYS.key,
            SettingValue::Names { names },
        );
    }
    if let Some(types) = issue_types {
        let names = types.into_iter().map(str::to_owned).collect();
        settings = settings.with_for(
            PARAMETERS.parameters,
            ISSUE_TYPES.key,
            SettingValue::Names { names },
        );
    }
    if let Some(statuses) = implemented_statuses {
        let names = statuses.into_iter().map(str::to_owned).collect();
        settings = settings.with_for(
            PARAMETERS.parameters,
            IMPLEMENTED_STATUSES.key,
            SettingValue::Names { names },
        );
    }
    if let Some(days) = lookback_days {
        settings = settings.with(LOOKBACK_DAYS.key, SettingValue::Days { days });
    }
    settings
}

/// Builds normalized [`Settings`] conforming to [`PARAMETERS`], including optional
/// `approved_statuses`.
pub fn settings_with_approved(
    project_keys: Option<Vec<&str>>,
    issue_types: Option<Vec<&str>>,
    approved_statuses: Option<Vec<&str>>,
    implemented_statuses: Option<Vec<&str>>,
    lookback_days: Option<u16>,
) -> Settings {
    let mut settings = settings_with(
        project_keys,
        issue_types,
        implemented_statuses,
        lookback_days,
    );
    if let Some(statuses) = approved_statuses {
        let names = statuses.into_iter().map(str::to_owned).collect();
        settings = settings.with_for(
            PARAMETERS.parameters,
            APPROVED_STATUSES.key,
            SettingValue::Names { names },
        );
    }
    settings
}

/// Applies optional `emergency_label` and `retrospective_approval_days` settings on top of
/// `settings`, normalized against [`PARAMETERS`].
pub fn with_emergency_settings(
    mut settings: Settings,
    emergency_label: Option<&str>,
    retrospective_approval_days: Option<u16>,
) -> Settings {
    if let Some(label) = emergency_label {
        settings = settings.with_for(
            PARAMETERS.parameters,
            EMERGENCY_LABEL.key,
            SettingValue::Label {
                label: label.to_owned(),
            },
        );
    }
    if let Some(days) = retrospective_approval_days {
        settings = settings.with_for(
            PARAMETERS.parameters,
            RETROSPECTIVE_APPROVAL_DAYS.key,
            SettingValue::Days { days },
        );
    }
    settings
}

/// Default valid fixture settings (`CHG`, `Change` / `Access Request`, `Done` / `Implemented`,
/// 30-day audit period).
pub fn default_settings() -> Settings {
    settings_with(
        Some(vec!["CHG"]),
        Some(vec!["Change", "Access Request"]),
        Some(vec!["Done", "Implemented"]),
        Some(30),
    )
}

/// Builds a [`Settings`] with all Jira access-request parameters unset.
pub fn unset_access_settings() -> Settings {
    Settings::defaults(ACCESS_PARAMETERS.parameters)
}

/// Builds normalized [`Settings`] conforming to [`ACCESS_PARAMETERS`].
pub fn access_settings_with(
    project_keys: Option<Vec<&str>>,
    issue_types: Option<Vec<&str>>,
    granted_statuses: Option<Vec<&str>>,
    lookback_days: Option<u16>,
) -> Settings {
    let mut settings = unset_access_settings();
    if let Some(keys) = project_keys {
        let names = keys.into_iter().map(str::to_owned).collect();
        settings = settings.with_for(
            ACCESS_PARAMETERS.parameters,
            ACCESS_PROJECT_KEYS.key,
            SettingValue::Names { names },
        );
    }
    if let Some(types) = issue_types {
        let names = types.into_iter().map(str::to_owned).collect();
        settings = settings.with_for(
            ACCESS_PARAMETERS.parameters,
            ACCESS_ISSUE_TYPES.key,
            SettingValue::Names { names },
        );
    }
    if let Some(statuses) = granted_statuses {
        let names = statuses.into_iter().map(str::to_owned).collect();
        settings = settings.with_for(
            ACCESS_PARAMETERS.parameters,
            GRANTED_STATUSES.key,
            SettingValue::Names { names },
        );
    }
    if let Some(days) = lookback_days {
        settings = settings.with_for(
            ACCESS_PARAMETERS.parameters,
            ACCESS_LOOKBACK_DAYS.key,
            SettingValue::Days { days },
        );
    }
    settings
}

/// Builds normalized [`Settings`] conforming to [`ACCESS_PARAMETERS`], including optional
/// `approved_statuses`.
pub fn access_settings_with_approved(
    project_keys: Option<Vec<&str>>,
    issue_types: Option<Vec<&str>>,
    approved_statuses: Option<Vec<&str>>,
    granted_statuses: Option<Vec<&str>>,
    lookback_days: Option<u16>,
) -> Settings {
    let mut settings = access_settings_with(
        project_keys,
        issue_types,
        granted_statuses,
        lookback_days,
    );
    if let Some(statuses) = approved_statuses {
        let names = statuses.into_iter().map(str::to_owned).collect();
        settings = settings.with_for(
            ACCESS_PARAMETERS.parameters,
            ACCESS_APPROVED_STATUSES.key,
            SettingValue::Names { names },
        );
    }
    settings
}

/// Default valid Jira access-request fixture settings (`IT`, `Access Request`, `Access Granted`,
/// 30-day audit period).
pub fn default_access_settings() -> Settings {
    access_settings_with(
        Some(vec!["IT"]),
        Some(vec!["Access Request"]),
        Some(vec!["Access Granted"]),
        Some(30),
    )
}

/// Formats a UTC timestamp in Atlassian's `+0000` (no-colon) ISO-8601 style.
pub fn atlassian_ts(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%S%.3f+0000").to_string()
}

pub fn user_json(account_id: &str, display_name: &str) -> Value {
    json!({
        "accountId": account_id,
        "displayName": display_name,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn issue_json(
    id: &str,
    key: &str,
    project_key: &str,
    issue_type: &str,
    summary: &str,
    status: &str,
    reporter: Option<Value>,
    creator: Option<Value>,
    created: DateTime<Utc>,
    updated: DateTime<Utc>,
) -> Value {
    issue_json_with_project_type(
        id,
        key,
        project_key,
        Some("service_desk"),
        issue_type,
        summary,
        status,
        reporter,
        creator,
        created,
        updated,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn issue_json_with_project_type(
    id: &str,
    key: &str,
    project_key: &str,
    project_type_key: Option<&str>,
    issue_type: &str,
    summary: &str,
    status: &str,
    reporter: Option<Value>,
    creator: Option<Value>,
    created: DateTime<Utc>,
    updated: DateTime<Utc>,
) -> Value {
    let mut project = serde_json::Map::new();
    project.insert("key".to_owned(), json!(project_key));
    if let Some(project_type) = project_type_key {
        project.insert("projectTypeKey".to_owned(), json!(project_type));
    }
    json!({
        "id": id,
        "key": key,
        "fields": {
            "summary": summary,
            "status": { "name": status },
            "issuetype": { "name": issue_type },
            "project": Value::Object(project),
            "reporter": reporter,
            "creator": creator,
            "created": atlassian_ts(created),
            "updated": atlassian_ts(updated),
        }
    })
}

/// Attaches `fields.labels` to a fixture issue JSON object.
pub fn with_issue_labels(mut issue: Value, labels: Vec<&str>) -> Value {
    if let Some(fields) = issue.get_mut("fields").and_then(Value::as_object_mut) {
        fields.insert("labels".to_owned(), json!(labels));
    }
    issue
}

pub fn search_page(
    issues: Vec<Value>,
    is_last: Option<bool>,
    next_page_token: Option<&str>,
) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("issues".to_owned(), Value::Array(issues));
    if let Some(is_last) = is_last {
        obj.insert("isLast".to_owned(), Value::Bool(is_last));
    }
    if let Some(token) = next_page_token {
        obj.insert("nextPageToken".to_owned(), Value::String(token.to_owned()));
    }
    Value::Object(obj)
}

pub fn status_change_entry(
    created: DateTime<Utc>,
    from_status: &str,
    to_status: &str,
    author: Option<Value>,
) -> Value {
    json!({
        "created": atlassian_ts(created),
        "author": author,
        "items": [{
            "field": "status",
            "fieldId": "status",
            "fieldtype": "jira",
            "fromString": from_status,
            "toString": to_status,
        }]
    })
}

pub fn changelog_page(
    values: Vec<Value>,
    start_at: usize,
    total: usize,
    is_last: Option<bool>,
) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("startAt".to_owned(), json!(start_at));
    obj.insert("maxResults".to_owned(), json!(100));
    obj.insert("total".to_owned(), json!(total));
    if let Some(is_last) = is_last {
        obj.insert("isLast".to_owned(), Value::Bool(is_last));
    }
    obj.insert("values".to_owned(), Value::Array(values));
    Value::Object(obj)
}

pub fn approver_entry(account_id: &str, display_name: &str, decision: &str) -> Value {
    json!({
        "approver": user_json(account_id, display_name),
        "approverDecision": decision,
    })
}

pub fn approval_entry(
    id: &str,
    name: &str,
    final_decision: &str,
    created: Option<DateTime<Utc>>,
    completed: Option<DateTime<Utc>>,
    approvers: Vec<Value>,
) -> Value {
    json!({
        "id": id,
        "name": name,
        "finalDecision": final_decision,
        "createdDate": created.map(|dt| json!({
            "iso8601": atlassian_ts(dt),
            "epochMillis": dt.timestamp_millis(),
        })),
        "completedDate": completed.map(|dt| json!({
            "iso8601": atlassian_ts(dt),
            "epochMillis": dt.timestamp_millis(),
        })),
        "approvers": approvers,
    })
}

pub fn approval_page(
    values: Vec<Value>,
    start: usize,
    size: usize,
    is_last_page: Option<bool>,
) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("size".to_owned(), json!(size));
    obj.insert("start".to_owned(), json!(start));
    obj.insert("limit".to_owned(), json!(50));
    if let Some(is_last_page) = is_last_page {
        obj.insert("isLastPage".to_owned(), Value::Bool(is_last_page));
    }
    obj.insert("values".to_owned(), Value::Array(values));
    Value::Object(obj)
}

pub fn remotelink_entry(url: &str, title: &str) -> Value {
    json!({
        "id": 1001,
        "object": {
            "url": url,
            "title": title,
        }
    })
}

#[derive(Default)]
struct Inner {
    expected_auth: Option<String>,
    refuse_auth: bool,
    search_pages: HashMap<String, Vec<Page>>,
    changelogs: HashMap<(String, usize), Vec<Page>>,
    approvals: HashMap<(String, usize), Vec<Page>>,
    remote_links: HashMap<String, Vec<Page>>,
    hits: HashMap<String, usize>,
    methods: Vec<Method>,
    search_queries: Vec<HashMap<String, String>>,
    observed_auth_headers: Vec<String>,
}

/// Synthetic Jira Cloud + JSM HTTP server bound to a loopback port.
#[derive(Clone)]
pub struct FakeJira {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

impl FakeJira {
    pub async fn start() -> Self {
        let inner = Inner {
            expected_auth: Some(format!("Bearer {API_TOKEN}")),
            ..Inner::default()
        };
        let inner = Arc::new(Mutex::new(inner));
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

    /// Expects HTTP Basic Auth (`email:token`) matching an Atlassian Scoped API Token.
    pub fn expect_basic_auth(&self, email: &str, token: &str) {
        let encoded = STANDARD.encode(format!("{email}:{token}").as_bytes());
        self.inner.lock().unwrap().expected_auth = Some(format!("Basic {encoded}"));
    }

    /// Expects OAuth 2.0 Bearer Auth (`Bearer <token>`).
    pub fn expect_bearer_auth(&self, token: &str) {
        self.inner.lock().unwrap().expected_auth = Some(format!("Bearer {token}"));
    }

    /// Forces HTTP 401 Unauthorized on every request.
    pub fn refuse_auth(&self) {
        self.inner.lock().unwrap().refuse_auth = true;
    }

    /// Scripts responses for `GET /rest/api/3/search/jql` keyed by `nextPageToken` (`""` for page 1).
    pub fn set_search(&self, next_page_token: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .search_pages
            .insert(next_page_token.to_owned(), pages);
    }

    /// Scripts responses for `GET /rest/api/3/issue/{key}/changelog?startAt={start}`.
    pub fn set_changelog(&self, issue_key: &str, start_at: usize, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .changelogs
            .insert((issue_key.to_owned(), start_at), pages);
    }

    /// Scripts responses for `GET /rest/servicedeskapi/request/{key}/approval?start={start}`.
    pub fn set_approvals(&self, issue_key: &str, start: usize, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .approvals
            .insert((issue_key.to_owned(), start), pages);
    }

    /// Scripts responses for `GET /rest/api/3/issue/{key}/remotelink`.
    pub fn set_remote_links(&self, issue_key: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .remote_links
            .insert(issue_key.to_owned(), pages);
    }

    /// Fixture A1-pass: one change ticket independently approved before implementation with a
    /// linked GitHub pull request.
    pub fn serve_approved(&self, as_of: DateTime<Utc>) {
        let created = as_of - Duration::hours(6);
        let approved_at = as_of - Duration::hours(4);
        let implemented_at = as_of - Duration::hours(2);
        self.set_search(
            "",
            vec![Page::ok(search_page(
                vec![issue_json(
                    "10001",
                    "CHG-101",
                    "CHG",
                    "Change",
                    "Rotate production TLS certificate",
                    "Implemented",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    created,
                    implemented_at,
                )],
                Some(true),
                None,
            ))],
        );
        self.set_changelog(
            "CHG-101",
            0,
            vec![Page::ok(changelog_page(
                vec![status_change_entry(
                    implemented_at,
                    "Approved",
                    "Implemented",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                )],
                0,
                1,
                Some(true),
            ))],
        );
        self.set_approvals(
            "CHG-101",
            0,
            vec![Page::ok(approval_page(
                vec![approval_entry(
                    "apr-1",
                    "CAB approval",
                    "approved",
                    Some(created),
                    Some(approved_at),
                    vec![approver_entry(APPROVER_ID, "Priya Shah", "approved")],
                )],
                0,
                1,
                Some(true),
            ))],
        );
        self.set_remote_links(
            "CHG-101",
            vec![Page::ok(json!([remotelink_entry(
                "https://github.com/northwind/infra/pull/412?token=secret-query#diff",
                "PR #412: Rotate TLS certificate"
            )]))],
        );
    }

    /// Fixture A1/A2-fail: one change ticket self-approved by its requester before implementation.
    pub fn serve_self_approved(&self, as_of: DateTime<Utc>) {
        let created = as_of - Duration::hours(6);
        let approved_at = as_of - Duration::hours(4);
        let implemented_at = as_of - Duration::hours(2);
        self.set_search(
            "",
            vec![Page::ok(search_page(
                vec![issue_json(
                    "10002",
                    "CHG-102",
                    "CHG",
                    "Change",
                    "Open firewall port 443",
                    "Implemented",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    created,
                    implemented_at,
                )],
                Some(true),
                None,
            ))],
        );
        self.set_changelog(
            "CHG-102",
            0,
            vec![Page::ok(changelog_page(
                vec![status_change_entry(
                    implemented_at,
                    "In Progress",
                    "Implemented",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                )],
                0,
                1,
                Some(true),
            ))],
        );
        self.set_approvals(
            "CHG-102",
            0,
            vec![Page::ok(approval_page(
                vec![approval_entry(
                    "apr-2",
                    "CAB approval",
                    "approved",
                    Some(created),
                    Some(approved_at),
                    vec![approver_entry(REQUESTER_ID, "Alice Chen", "approved")],
                )],
                0,
                1,
                Some(true),
            ))],
        );
        self.set_remote_links("CHG-102", vec![Page::ok(json!([]))]);
    }

    /// Fixture A1-fail: one change ticket implemented with zero JSM approvals recorded (`[]`).
    pub fn serve_unapproved(&self, as_of: DateTime<Utc>) {
        let created = as_of - Duration::hours(6);
        let implemented_at = as_of - Duration::hours(2);
        self.set_search(
            "",
            vec![Page::ok(search_page(
                vec![issue_json(
                    "10003",
                    "CHG-103",
                    "CHG",
                    "Access Request",
                    "Grant read-only DB role",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    created,
                    implemented_at,
                )],
                Some(true),
                None,
            ))],
        );
        self.set_changelog(
            "CHG-103",
            0,
            vec![Page::ok(changelog_page(
                vec![status_change_entry(
                    implemented_at,
                    "Open",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                )],
                0,
                1,
                Some(true),
            ))],
        );
        self.set_approvals(
            "CHG-103",
            0,
            vec![Page::ok(approval_page(Vec::new(), 0, 0, Some(true)))],
        );
        self.set_remote_links("CHG-103", vec![Page::ok(json!([]))]);
    }

    /// Fixture for a Jira Software (`projectTypeKey: "software"`) ticket approved via workflow
    /// status transition without calling JSM `/approval`.
    pub fn serve_software_approved(&self, as_of: DateTime<Utc>) {
        let created = as_of - Duration::hours(6);
        let approved_at = as_of - Duration::hours(4);
        let implemented_at = as_of - Duration::hours(2);
        self.set_search(
            "",
            vec![Page::ok(search_page(
                vec![issue_json_with_project_type(
                    "20001",
                    "ENG-101",
                    "ENG",
                    Some("software"),
                    "Change",
                    "Roll out rate limiter config",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    created,
                    implemented_at,
                )],
                Some(true),
                None,
            ))],
        );
        self.set_changelog(
            "ENG-101",
            0,
            vec![Page::ok(changelog_page(
                vec![
                    status_change_entry(
                        approved_at,
                        "In Review",
                        "Approved",
                        Some(user_json(APPROVER_ID, "Priya Shah")),
                    ),
                    status_change_entry(
                        implemented_at,
                        "Approved",
                        "Done",
                        Some(user_json(REQUESTER_ID, "Alice Chen")),
                    ),
                ],
                0,
                2,
                Some(true),
            ))],
        );
        self.set_remote_links(
            "ENG-101",
            vec![Page::ok(json!([remotelink_entry(
                "https://github.com/northwind/api/pull/91",
                "PR #91: Rate limiter config"
            )]))],
        );
    }

    /// Fixture: one pre-implementation approved ticket (`CHG-101`) plus one labeled emergency JSM
    /// ticket (`CHG-104`) independently approved two hours after implementation.
    pub fn serve_emergency_retrospective_approved(&self, as_of: DateTime<Utc>) {
        let created = as_of - Duration::hours(8);
        let pre_approved_at = as_of - Duration::hours(6);
        let pre_implemented_at = as_of - Duration::hours(5);
        let emg_implemented_at = as_of - Duration::hours(4);
        let emg_approved_at = as_of - Duration::hours(2);
        self.set_search(
            "",
            vec![Page::ok(search_page(
                vec![
                    issue_json(
                        "10001",
                        "CHG-101",
                        "CHG",
                        "Change",
                        "Rotate production TLS certificate",
                        "Implemented",
                        Some(user_json(REQUESTER_ID, "Alice Chen")),
                        Some(user_json(REQUESTER_ID, "Alice Chen")),
                        created,
                        pre_implemented_at,
                    ),
                    with_issue_labels(
                        issue_json(
                            "10004",
                            "CHG-104",
                            "CHG",
                            "Change",
                            "Emergency failover hotfix",
                            "Implemented",
                            Some(user_json(REQUESTER_ID, "Alice Chen")),
                            Some(user_json(REQUESTER_ID, "Alice Chen")),
                            created,
                            emg_approved_at,
                        ),
                        vec!["Emergency", "prod"],
                    ),
                ],
                Some(true),
                None,
            ))],
        );
        self.set_changelog(
            "CHG-101",
            0,
            vec![Page::ok(changelog_page(
                vec![status_change_entry(
                    pre_implemented_at,
                    "Approved",
                    "Implemented",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                )],
                0,
                1,
                Some(true),
            ))],
        );
        self.set_approvals(
            "CHG-101",
            0,
            vec![Page::ok(approval_page(
                vec![approval_entry(
                    "apr-1",
                    "CAB approval",
                    "approved",
                    Some(created),
                    Some(pre_approved_at),
                    vec![approver_entry(APPROVER_ID, "Priya Shah", "approved")],
                )],
                0,
                1,
                Some(true),
            ))],
        );
        self.set_remote_links("CHG-101", vec![Page::ok(json!([]))]);
        self.set_changelog(
            "CHG-104",
            0,
            vec![Page::ok(changelog_page(
                vec![status_change_entry(
                    emg_implemented_at,
                    "In Progress",
                    "Implemented",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                )],
                0,
                1,
                Some(true),
            ))],
        );
        self.set_approvals(
            "CHG-104",
            0,
            vec![Page::ok(approval_page(
                vec![approval_entry(
                    "apr-104",
                    "Emergency CAB review",
                    "approved",
                    Some(emg_implemented_at),
                    Some(emg_approved_at),
                    vec![approver_entry(APPROVER_ID, "Priya Shah", "approved")],
                )],
                0,
                1,
                Some(true),
            ))],
        );
        self.set_remote_links("CHG-104", vec![Page::ok(json!([]))]);
    }

    /// Fixture: one labeled emergency JSM ticket (`CHG-105`) implemented two hours ago with its
    /// approval gate still pending.
    pub fn serve_emergency_pending(&self, as_of: DateTime<Utc>) {
        let created = as_of - Duration::hours(4);
        let implemented_at = as_of - Duration::hours(2);
        self.set_search(
            "",
            vec![Page::ok(search_page(
                vec![with_issue_labels(
                    issue_json(
                        "10005",
                        "CHG-105",
                        "CHG",
                        "Change",
                        "Emergency DNS mitigation",
                        "Implemented",
                        Some(user_json(REQUESTER_ID, "Alice Chen")),
                        Some(user_json(REQUESTER_ID, "Alice Chen")),
                        created,
                        implemented_at,
                    ),
                    vec!["emergency"],
                )],
                Some(true),
                None,
            ))],
        );
        self.set_changelog(
            "CHG-105",
            0,
            vec![Page::ok(changelog_page(
                vec![status_change_entry(
                    implemented_at,
                    "In Progress",
                    "Implemented",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                )],
                0,
                1,
                Some(true),
            ))],
        );
        self.set_approvals(
            "CHG-105",
            0,
            vec![Page::ok(approval_page(
                vec![approval_entry(
                    "apr-105",
                    "Emergency CAB review",
                    "pending",
                    Some(implemented_at),
                    None,
                    vec![approver_entry(APPROVER_ID, "Priya Shah", "pending")],
                )],
                0,
                1,
                Some(true),
            ))],
        );
        self.set_remote_links("CHG-105", vec![Page::ok(json!([]))]);
    }

    /// Fixture A1-insufficient: unreadable ticket listing (HTTP 503).
    pub fn serve_unreadable_listing(&self) {
        self.set_search("", vec![Page::status(StatusCode::SERVICE_UNAVAILABLE)]);
    }

    /// True if every HTTP request seen by this synthetic server was a `GET`.
    pub fn only_get_requests(&self) -> bool {
        self.inner
            .lock()
            .unwrap()
            .methods
            .iter()
            .all(|method| *method == Method::GET)
    }

    /// Query parameters received by `/rest/api/3/search/jql`.
    pub fn search_queries(&self) -> Vec<HashMap<String, String>> {
        self.inner.lock().unwrap().search_queries.clone()
    }

    /// Every `Authorization` header observed by this synthetic server (for secret-leak tests).
    pub fn observed_auth_headers(&self) -> Vec<String> {
        self.inner.lock().unwrap().observed_auth_headers.clone()
    }

    /// Number of hits on a logical route key (`search:<token>`, `changelog:<key>:<start>`,
    /// `approval:<key>:<start>`, `remotelink:<key>`).
    pub fn hits(&self, key: &str) -> usize {
        self.inner
            .lock()
            .unwrap()
            .hits
            .get(key)
            .copied()
            .unwrap_or(0)
    }
}

async fn handle(
    State(inner): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let mut inner = inner.lock().unwrap();
    inner.methods.push(method.clone());

    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    if let Some(auth) = auth_header.as_ref() {
        inner.observed_auth_headers.push(auth.clone());
    }

    if inner.refuse_auth || auth_header != inner.expected_auth {
        return Page::status(StatusCode::UNAUTHORIZED).into_response();
    }
    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }

    let path = uri.path();
    let prefix = format!("/ex/jira/{CLOUD_ID}");
    let Some(rest) = path.strip_prefix(&prefix) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let query: HashMap<String, String> =
        url::form_urlencoded::parse(uri.query().unwrap_or("").as_bytes())
            .into_owned()
            .collect();

    if rest == "/rest/api/3/search/jql" {
        inner.search_queries.push(query.clone());
        let token = query.get("nextPageToken").cloned().unwrap_or_default();
        let hit_key = format!("search:{token}");
        let hit = {
            let count = inner.hits.entry(hit_key).or_default();
            *count += 1;
            *count
        };
        let Some(pages) = inner.search_pages.get(&token) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        return pages[(hit - 1).min(pages.len() - 1)]
            .clone()
            .into_response();
    }

    if let Some(tail) = rest.strip_prefix("/rest/api/3/issue/") {
        if let Some(key) = tail.strip_suffix("/changelog") {
            let start_at = query
                .get("startAt")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(0);
            let hit_key = format!("changelog:{key}:{start_at}");
            let hit = {
                let count = inner.hits.entry(hit_key).or_default();
                *count += 1;
                *count
            };
            let Some(pages) = inner.changelogs.get(&(key.to_owned(), start_at)) else {
                return StatusCode::NOT_FOUND.into_response();
            };
            return pages[(hit - 1).min(pages.len() - 1)]
                .clone()
                .into_response();
        }
        if let Some(key) = tail.strip_suffix("/remotelink") {
            let hit_key = format!("remotelink:{key}");
            let hit = {
                let count = inner.hits.entry(hit_key).or_default();
                *count += 1;
                *count
            };
            let Some(pages) = inner.remote_links.get(key) else {
                return StatusCode::NOT_FOUND.into_response();
            };
            return pages[(hit - 1).min(pages.len() - 1)]
                .clone()
                .into_response();
        }
    }

    if let Some(tail) = rest.strip_prefix("/rest/servicedeskapi/request/")
        && let Some(key) = tail.strip_suffix("/approval")
    {
        let start = query
            .get("start")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        let hit_key = format!("approval:{key}:{start}");
        let hit = {
            let count = inner.hits.entry(hit_key).or_default();
            *count += 1;
            *count
        };
        let Some(pages) = inner.approvals.get(&(key.to_owned(), start)) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        return pages[(hit - 1).min(pages.len() - 1)]
            .clone()
            .into_response();
    }

    StatusCode::NOT_FOUND.into_response()
}
