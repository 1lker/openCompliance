//! Synthetic Linear GraphQL server and fixture builders for tests.
//! Serves `POST /graphql` for `TicketingTeams`, `TicketingIssues`, `TicketingIssueLabels`,
//! `TicketingIssueDetails`, `TicketingIssueHistory`, and `TicketingIssueAttachments`. No test
//! calls a live Linear API.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use axum::{
    Json,
    extract::State,
    handler::Handler,
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::rules::{
    APPROVED_STATES, IMPLEMENTED_STATES, LOOKBACK_DAYS, PARAMETERS, TEAM_KEYS, TICKET_LABELS,
};
use crate::test_settings::{Settings, Value as SettingValue};

/// Synthetic Linear organization slug and read-only OAuth bearer token for fixtures.
pub const ORGANIZATION: &str = "northwind";
pub const OAUTH_TOKEN: &str = "linear-fixture-oauth-read-token-9b3e7a1c";

/// Synthetic creator and independent approver Linear user IDs.
pub const CREATOR_ID: &str = "usr-alice-0001";
pub const APPROVER_ID: &str = "usr-priya-0002";

/// One scripted HTTP response from [`FakeLinear`].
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

    pub fn data(data: Value) -> Self {
        Self::ok(json!({ "data": data }))
    }

    pub fn graphql_error(status: StatusCode, code: &str, message: &str) -> Self {
        Self {
            status,
            body: PageBody::Json(json!({
                "errors": [{
                    "message": message,
                    "extensions": { "code": code },
                }]
            })),
            headers: Vec::new(),
        }
    }

    pub fn status(status: StatusCode) -> Self {
        Self {
            status,
            body: PageBody::Json(json!({
                "errors": [{ "message": "refused" }]
            })),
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

/// Writes [`OAUTH_TOKEN`] to a temporary regular file on disk.
pub fn token_file() -> (tempfile::TempDir, PathBuf) {
    token_file_with(&format!("{OAUTH_TOKEN}\n"))
}

/// Writes custom `contents` to a temporary regular file on disk.
pub fn token_file_with(contents: &str) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("linear-oauth-token");
    std::fs::write(&path, contents).unwrap();
    (directory, path)
}

/// Builds a [`Settings`] with all five Linear parameters unset.
pub fn unset_settings() -> Settings {
    Settings::defaults(PARAMETERS.parameters)
}

/// Builds normalized [`Settings`] conforming to [`PARAMETERS`].
pub fn settings_with(
    team_keys: Option<Vec<&str>>,
    ticket_labels: Option<Vec<&str>>,
    approved_states: Option<Vec<&str>>,
    implemented_states: Option<Vec<&str>>,
    lookback_days: Option<u16>,
) -> Settings {
    let mut settings = unset_settings();
    if let Some(keys) = team_keys {
        let names = keys.into_iter().map(str::to_owned).collect();
        settings = settings.with_for(
            PARAMETERS.parameters,
            TEAM_KEYS.key,
            SettingValue::Names { names },
        );
    }
    if let Some(labels) = ticket_labels {
        let names = labels.into_iter().map(str::to_owned).collect();
        settings = settings.with_for(
            PARAMETERS.parameters,
            TICKET_LABELS.key,
            SettingValue::Names { names },
        );
    }
    if let Some(states) = approved_states {
        let names = states.into_iter().map(str::to_owned).collect();
        settings = settings.with_for(
            PARAMETERS.parameters,
            APPROVED_STATES.key,
            SettingValue::Names { names },
        );
    }
    if let Some(states) = implemented_states {
        let names = states.into_iter().map(str::to_owned).collect();
        settings = settings.with_for(
            PARAMETERS.parameters,
            IMPLEMENTED_STATES.key,
            SettingValue::Names { names },
        );
    }
    if let Some(days) = lookback_days {
        settings = settings.with(LOOKBACK_DAYS.key, SettingValue::Days { days });
    }
    settings
}

/// Default valid fixture settings (`ENG`, `change` / `access-request`, `Approved`, `Done` /
/// `Deployed`, 30-day audit period).
pub fn default_settings() -> Settings {
    settings_with(
        Some(vec!["ENG"]),
        Some(vec!["change", "access-request"]),
        Some(vec!["Approved"]),
        Some(vec!["Done", "Deployed"]),
        Some(30),
    )
}

/// Formats a UTC timestamp in Linear's RFC 3339 millisecond UTC style.
pub fn linear_ts(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub fn user_json(id: &str, name: &str) -> Value {
    json!({ "id": id, "name": name })
}

pub fn team_json(id: &str, key: &str, name: &str) -> Value {
    json!({ "id": id, "key": key, "name": name })
}

pub fn page_info_json(has_next_page: bool, end_cursor: Option<&str>) -> Value {
    json!({
        "hasNextPage": has_next_page,
        "endCursor": end_cursor,
    })
}

pub fn teams_data(
    org_url_key: &str,
    teams: Vec<Value>,
    has_next_page: bool,
    end_cursor: Option<&str>,
) -> Value {
    json!({
        "organization": {
            "id": "org-1",
            "urlKey": org_url_key,
            "name": "Northwind",
        },
        "teams": {
            "nodes": teams,
            "pageInfo": page_info_json(has_next_page, end_cursor),
        }
    })
}

#[allow(clippy::too_many_arguments)]
pub fn issue_json(
    id: &str,
    identifier: &str,
    team_id: &str,
    team_key: &str,
    title: &str,
    state_name: &str,
    creator: Option<Value>,
    created_at: DateTime<Utc>,
    completed_at: Option<DateTime<Utc>>,
    labels: Vec<&str>,
) -> Value {
    issue_json_with_labels_page(
        id,
        identifier,
        team_id,
        team_key,
        title,
        state_name,
        creator,
        created_at,
        completed_at,
        labels,
        false,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn issue_json_with_labels_page(
    id: &str,
    identifier: &str,
    team_id: &str,
    team_key: &str,
    title: &str,
    state_name: &str,
    creator: Option<Value>,
    created_at: DateTime<Utc>,
    completed_at: Option<DateTime<Utc>>,
    labels: Vec<&str>,
    labels_has_next: bool,
    labels_end_cursor: Option<&str>,
) -> Value {
    let label_nodes: Vec<Value> = labels
        .into_iter()
        .map(|name| json!({ "name": name }))
        .collect();
    json!({
        "id": id,
        "identifier": identifier,
        "title": title,
        "url": format!("https://linear.app/{ORGANIZATION}/issue/{identifier}"),
        "createdAt": linear_ts(created_at),
        "completedAt": completed_at.map(linear_ts),
        "team": { "id": team_id, "key": team_key, "name": "Engineering" },
        "state": { "id": format!("state-{state_name}"), "name": state_name, "type": "completed" },
        "creator": creator,
        "labels": {
            "nodes": label_nodes,
            "pageInfo": page_info_json(labels_has_next, labels_end_cursor),
        }
    })
}

/// Marks a fixture issue, label, history, or attachment JSON node as archived so [`FakeLinear`]
/// filters it out whenever the corresponding GraphQL connection omits `includeArchived: true`.
pub fn with_archived_at(mut node: Value, archived_at: DateTime<Utc>) -> Value {
    if let Some(obj) = node.as_object_mut() {
        obj.insert(
            "archivedAt".to_owned(),
            Value::String(linear_ts(archived_at)),
        );
    }
    node
}

/// Returns true when the GraphQL argument list immediately following `field` (for example
/// `"issues("`, `"labels("`, `"history("`, or `"attachments("`) contains `includeArchived: true`.
pub fn query_field_includes_archived(query: &str, field: &str) -> bool {
    let Some(start) = query.find(field) else {
        return false;
    };
    let rest = &query[start + field.len()..];
    let mut depth = 1usize;
    let mut end = None;
    for (idx, ch) in rest.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(end) = end else {
        return false;
    };
    let compact: String = rest[..end]
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect();
    compact.contains("includeArchived:true")
}

pub fn issues_data(nodes: Vec<Value>, has_next_page: bool, end_cursor: Option<&str>) -> Value {
    json!({
        "issues": {
            "nodes": nodes,
            "pageInfo": page_info_json(has_next_page, end_cursor),
        }
    })
}

pub fn state_transition_json(
    id: &str,
    created_at: DateTime<Utc>,
    from_state: Option<&str>,
    to_state: Option<&str>,
    actor: Option<Value>,
) -> Value {
    json!({
        "id": id,
        "createdAt": linear_ts(created_at),
        "fromState": from_state.map(|name| json!({ "id": format!("st-{name}"), "name": name, "type": "started" })),
        "toState": to_state.map(|name| json!({ "id": format!("st-{name}"), "name": name, "type": "started" })),
        "actor": actor,
    })
}

pub fn attachment_json(
    id: &str,
    url: &str,
    title: Option<&str>,
    source_type: Option<&str>,
) -> Value {
    json!({
        "id": id,
        "url": url,
        "title": title,
        "sourceType": source_type,
    })
}

pub fn issue_details_data(
    issue_id: &str,
    history_nodes: Vec<Value>,
    history_has_next: bool,
    history_cursor: Option<&str>,
    attachment_nodes: Vec<Value>,
    attachments_has_next: bool,
    attachments_cursor: Option<&str>,
) -> Value {
    json!({
        "issue": {
            "id": issue_id,
            "history": {
                "nodes": history_nodes,
                "pageInfo": page_info_json(history_has_next, history_cursor),
            },
            "attachments": {
                "nodes": attachment_nodes,
                "pageInfo": page_info_json(attachments_has_next, attachments_cursor),
            }
        }
    })
}

#[derive(Deserialize)]
struct GraphQlRequest {
    query: String,
    #[serde(default)]
    variables: Value,
}

#[derive(Default)]
struct Inner {
    expected_auth: Option<String>,
    refuse_auth: bool,
    teams: HashMap<String, Vec<Page>>,
    issues: HashMap<String, Vec<Page>>,
    issue_labels: HashMap<(String, String), Vec<Page>>,
    issue_details: HashMap<String, Vec<Page>>,
    issue_history: HashMap<(String, String), Vec<Page>>,
    issue_attachments: HashMap<(String, String), Vec<Page>>,
    hits: HashMap<String, usize>,
    methods: Vec<Method>,
    queries: Vec<String>,
    variables: Vec<Value>,
    observed_auth_headers: Vec<String>,
}

/// Synthetic Linear GraphQL HTTP server bound to a loopback port.
#[derive(Clone)]
pub struct FakeLinear {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

impl FakeLinear {
    pub async fn start() -> Self {
        let inner = Inner {
            expected_auth: Some(format!("Bearer {OAUTH_TOKEN}")),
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

    /// Expects a specific OAuth Bearer token.
    pub fn expect_bearer_auth(&self, token: &str) {
        self.inner.lock().unwrap().expected_auth = Some(format!("Bearer {token}"));
    }

    /// Forces HTTP 401 Unauthorized on every request.
    pub fn refuse_auth(&self) {
        self.inner.lock().unwrap().refuse_auth = true;
    }

    /// Scripts responses for `TicketingTeams` keyed by `$after` (`""` for page 1).
    pub fn set_teams(&self, after: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .teams
            .insert(after.to_owned(), pages);
    }

    /// Scripts responses for `TicketingIssues` keyed by `$after` (`""` for page 1).
    pub fn set_issues(&self, after: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .issues
            .insert(after.to_owned(), pages);
    }

    /// Scripts responses for `TicketingIssueLabels` keyed by `(issue_id, after)`.
    pub fn set_issue_labels(&self, issue_id: &str, after: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .issue_labels
            .insert((issue_id.to_owned(), after.to_owned()), pages);
    }

    /// Scripts responses for `TicketingIssueDetails` keyed by `issue_id`.
    pub fn set_issue_details(&self, issue_id: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .issue_details
            .insert(issue_id.to_owned(), pages);
    }

    /// Scripts responses for `TicketingIssueHistory` keyed by `(issue_id, after)`.
    pub fn set_issue_history(&self, issue_id: &str, after: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .issue_history
            .insert((issue_id.to_owned(), after.to_owned()), pages);
    }

    /// Scripts responses for `TicketingIssueAttachments` keyed by `(issue_id, after)`.
    pub fn set_issue_attachments(&self, issue_id: &str, after: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .issue_attachments
            .insert((issue_id.to_owned(), after.to_owned()), pages);
    }

    /// Default accessible teams (`ENG` = `team-eng-1`).
    pub fn serve_default_teams(&self) {
        self.set_teams(
            "",
            vec![Page::data(teams_data(
                ORGANIZATION,
                vec![team_json("team-eng-1", "ENG", "Engineering")],
                false,
                None,
            ))],
        );
    }

    /// Fixture A1-pass: one issue independently transitioned into `Approved` before `Deployed`,
    /// with a linked GitHub PR attachment carrying query/fragment noise to sanitize.
    pub fn serve_approved(&self, as_of: DateTime<Utc>) {
        let created = as_of - Duration::hours(6);
        let approved_at = as_of - Duration::hours(4);
        let implemented_at = as_of - Duration::hours(2);
        self.serve_default_teams();
        self.set_issues(
            "",
            vec![Page::data(issues_data(
                vec![issue_json(
                    "iss-101",
                    "ENG-101",
                    "team-eng-1",
                    "ENG",
                    "Rotate production signing key",
                    "Deployed",
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                    created,
                    Some(implemented_at),
                    vec!["change"],
                )],
                false,
                None,
            ))],
        );
        self.set_issue_details(
            "iss-101",
            vec![Page::data(issue_details_data(
                "iss-101",
                vec![
                    state_transition_json(
                        "hist-1",
                        approved_at,
                        Some("In Review"),
                        Some("Approved"),
                        Some(user_json(APPROVER_ID, "Priya Shah")),
                    ),
                    state_transition_json(
                        "hist-2",
                        implemented_at,
                        Some("Approved"),
                        Some("Deployed"),
                        Some(user_json(CREATOR_ID, "Alice Chen")),
                    ),
                ],
                false,
                None,
                vec![attachment_json(
                    "att-1",
                    "https://github.com/northwind/platform/pull/88?token=secret-query#files",
                    Some("PR #88: Rotate signing key"),
                    Some("github"),
                )],
                false,
                None,
            ))],
        );
    }

    /// Fixture A1/A2-fail: one issue self-approved by its creator before implementation.
    pub fn serve_self_approved(&self, as_of: DateTime<Utc>) {
        let created = as_of - Duration::hours(6);
        let approved_at = as_of - Duration::hours(4);
        let implemented_at = as_of - Duration::hours(2);
        self.serve_default_teams();
        self.set_issues(
            "",
            vec![Page::data(issues_data(
                vec![issue_json(
                    "iss-102",
                    "ENG-102",
                    "team-eng-1",
                    "ENG",
                    "Relax ingress allowlist",
                    "Deployed",
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                    created,
                    Some(implemented_at),
                    vec!["change"],
                )],
                false,
                None,
            ))],
        );
        self.set_issue_details(
            "iss-102",
            vec![Page::data(issue_details_data(
                "iss-102",
                vec![
                    state_transition_json(
                        "hist-3",
                        approved_at,
                        Some("In Review"),
                        Some("Approved"),
                        Some(user_json(CREATOR_ID, "Alice Chen")),
                    ),
                    state_transition_json(
                        "hist-4",
                        implemented_at,
                        Some("Approved"),
                        Some("Deployed"),
                        Some(user_json(CREATOR_ID, "Alice Chen")),
                    ),
                ],
                false,
                None,
                Vec::new(),
                false,
                None,
            ))],
        );
    }

    /// Fixture A1-fail: one issue transitioned directly to `Done` without entering `Approved`.
    pub fn serve_unapproved(&self, as_of: DateTime<Utc>) {
        let created = as_of - Duration::hours(6);
        let implemented_at = as_of - Duration::hours(2);
        self.serve_default_teams();
        self.set_issues(
            "",
            vec![Page::data(issues_data(
                vec![issue_json(
                    "iss-103",
                    "ENG-103",
                    "team-eng-1",
                    "ENG",
                    "Grant production replica role",
                    "Done",
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                    created,
                    Some(implemented_at),
                    vec!["access-request"],
                )],
                false,
                None,
            ))],
        );
        self.set_issue_details(
            "iss-103",
            vec![Page::data(issue_details_data(
                "iss-103",
                vec![state_transition_json(
                    "hist-5",
                    implemented_at,
                    Some("In Progress"),
                    Some("Done"),
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                )],
                false,
                None,
                Vec::new(),
                false,
                None,
            ))],
        );
    }

    /// Fixture A1-insufficient: unreadable issue listing (HTTP 503).
    pub fn serve_unreadable_listing(&self) {
        self.serve_default_teams();
        self.set_issues("", vec![Page::status(StatusCode::SERVICE_UNAVAILABLE)]);
    }

    /// True if every request was a read-only `POST /graphql` query with zero mutations and zero
    /// `description`, `comments`, or `email` field selections.
    pub fn only_read_only_metadata_queries(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.methods.iter().all(|method| *method == Method::POST)
            && inner.queries.iter().all(|query| {
                let trimmed = query.trim_start();
                trimmed.starts_with("query ")
                    && !trimmed.contains("mutation")
                    && !trimmed.contains("description")
                    && !trimmed.contains("comments")
                    && !trimmed.contains("email")
            })
    }

    /// Recorded GraphQL query strings.
    pub fn queries(&self) -> Vec<String> {
        self.inner.lock().unwrap().queries.clone()
    }

    /// Recorded GraphQL variables payloads.
    pub fn variables(&self) -> Vec<Value> {
        self.inner.lock().unwrap().variables.clone()
    }

    /// Every `Authorization` header observed by this synthetic server.
    pub fn observed_auth_headers(&self) -> Vec<String> {
        self.inner.lock().unwrap().observed_auth_headers.clone()
    }

    /// Number of hits on a logical operation key.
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

fn filter_archived_nodes(connection: &mut Value, include_archived: bool) {
    let Some(nodes) = connection.get_mut("nodes").and_then(Value::as_array_mut) else {
        return;
    };
    nodes.retain_mut(|node| {
        let Some(obj) = node.as_object_mut() else {
            return true;
        };
        let is_archived = obj
            .remove("archivedAt")
            .is_some_and(|value| !value.is_null());
        include_archived || !is_archived
    });
}

fn take_page(inner: &mut Inner, hit_key: String, pages: Option<&Vec<Page>>) -> Response {
    take_page_with(inner, hit_key, pages, |_| {})
}

fn take_page_with(
    inner: &mut Inner,
    hit_key: String,
    pages: Option<&Vec<Page>>,
    transform: impl FnOnce(&mut Value),
) -> Response {
    let hit = {
        let count = inner.hits.entry(hit_key).or_default();
        *count += 1;
        *count
    };
    let Some(pages) = pages else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut page = pages[(hit - 1).min(pages.len() - 1)].clone();
    if let PageBody::Json(value) = &mut page.body {
        transform(value);
    }
    page.into_response()
}

async fn handle(
    State(inner): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Json(payload): Json<GraphQlRequest>,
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
    if method != Method::POST || uri.path() != "/graphql" {
        return StatusCode::NOT_FOUND.into_response();
    }

    inner.queries.push(payload.query.clone());
    inner.variables.push(payload.variables.clone());

    let after = payload
        .variables
        .get("after")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let issue_id = payload
        .variables
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    if payload.query.contains("query TicketingTeams") {
        let pages = inner.teams.get(&after).cloned();
        return take_page(&mut inner, format!("teams:{after}"), pages.as_ref());
    }
    if payload.query.contains("query TicketingIssues") {
        let pages = inner.issues.get(&after).cloned();
        let include_issues = query_field_includes_archived(&payload.query, "issues(");
        let include_labels = query_field_includes_archived(&payload.query, "labels(");
        return take_page_with(
            &mut inner,
            format!("issues:{after}"),
            pages.as_ref(),
            |body| {
                if let Some(issues) = body.pointer_mut("/data/issues") {
                    filter_archived_nodes(issues, include_issues);
                    if let Some(nodes) = issues.get_mut("nodes").and_then(Value::as_array_mut) {
                        for node in nodes {
                            if let Some(labels) = node.get_mut("labels") {
                                filter_archived_nodes(labels, include_labels);
                            }
                        }
                    }
                }
            },
        );
    }
    if payload.query.contains("query TicketingIssueLabels") {
        let pages = inner
            .issue_labels
            .get(&(issue_id.clone(), after.clone()))
            .cloned();
        let include_labels = query_field_includes_archived(&payload.query, "labels(");
        return take_page_with(
            &mut inner,
            format!("labels:{issue_id}:{after}"),
            pages.as_ref(),
            |body| {
                if let Some(labels) = body.pointer_mut("/data/issue/labels") {
                    filter_archived_nodes(labels, include_labels);
                }
            },
        );
    }
    if payload.query.contains("query TicketingIssueDetails") {
        let pages = inner.issue_details.get(&issue_id).cloned();
        let include_history = query_field_includes_archived(&payload.query, "history(");
        let include_attachments = query_field_includes_archived(&payload.query, "attachments(");
        return take_page_with(
            &mut inner,
            format!("details:{issue_id}"),
            pages.as_ref(),
            |body| {
                if let Some(history) = body.pointer_mut("/data/issue/history") {
                    filter_archived_nodes(history, include_history);
                }
                if let Some(attachments) = body.pointer_mut("/data/issue/attachments") {
                    filter_archived_nodes(attachments, include_attachments);
                }
            },
        );
    }
    if payload.query.contains("query TicketingIssueHistory") {
        let pages = inner
            .issue_history
            .get(&(issue_id.clone(), after.clone()))
            .cloned();
        let include_history = query_field_includes_archived(&payload.query, "history(");
        return take_page_with(
            &mut inner,
            format!("history:{issue_id}:{after}"),
            pages.as_ref(),
            |body| {
                if let Some(history) = body.pointer_mut("/data/issue/history") {
                    filter_archived_nodes(history, include_history);
                }
            },
        );
    }
    if payload.query.contains("query TicketingIssueAttachments") {
        let pages = inner
            .issue_attachments
            .get(&(issue_id.clone(), after.clone()))
            .cloned();
        let include_attachments = query_field_includes_archived(&payload.query, "attachments(");
        return take_page_with(
            &mut inner,
            format!("attachments:{issue_id}:{after}"),
            pages.as_ref(),
            |body| {
                if let Some(attachments) = body.pointer_mut("/data/issue/attachments") {
                    filter_archived_nodes(attachments, include_attachments);
                }
            },
        );
    }

    StatusCode::BAD_REQUEST.into_response()
}
