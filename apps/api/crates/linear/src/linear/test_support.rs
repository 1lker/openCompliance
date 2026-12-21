//! Synthetic Linear GraphQL and OAuth 2.0 token server and fixture builders for tests.
//! Serves `POST /oauth/token` (`client_credentials`) and `POST /graphql` for `TicketingTeams`,
//! `TicketingIssues` (with each issue's first history and attachments pages nested from the
//! issue's details or history script), `TicketingIssueLabels`, `TicketingIssueHistoryBatch`, and
//! `TicketingIssueAttachments`. No test calls a live Linear API.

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
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::rules::{
    ACCESS_APPROVED_STATES, ACCESS_LOOKBACK_DAYS, ACCESS_PARAMETERS, ACCESS_TEAM_KEYS,
    ACCESS_TICKET_LABELS, APPROVED_STATES, EMERGENCY_LABEL, GRANTED_STATES, IMPLEMENTED_STATES,
    LOOKBACK_DAYS, PARAMETERS, RETROSPECTIVE_APPROVAL_DAYS, TEAM_KEYS, TICKET_LABELS,
};
use crate::test_settings::{Settings, Value as SettingValue};

/// Synthetic Linear organization slug, OAuth bearer token, and `client_credentials` app
/// credentials for fixtures.
pub const ORGANIZATION: &str = "northwind";
pub const OAUTH_TOKEN: &str = "linear-fixture-oauth-read-token-9b3e7a1c";
pub const CLIENT_ID: &str = "linear-fixture-client-id-4f8a";
pub const CLIENT_SECRET: &str = "linear-fixture-client-secret-7c2d9e1b";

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

/// Writes [`CLIENT_SECRET`] to a temporary regular file on disk.
pub fn client_secret_file() -> (tempfile::TempDir, PathBuf) {
    client_secret_file_with(&format!("{CLIENT_SECRET}\n"))
}

/// Writes custom `contents` to a temporary regular OAuth client secret file on disk.
pub fn client_secret_file_with(contents: &str) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("linear-oauth-client-secret");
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

/// Builds a [`Settings`] with all five Linear access-request parameters unset.
pub fn unset_access_settings() -> Settings {
    Settings::defaults(ACCESS_PARAMETERS.parameters)
}

/// Builds normalized [`Settings`] conforming to [`ACCESS_PARAMETERS`].
pub fn access_settings_with(
    team_keys: Option<Vec<&str>>,
    ticket_labels: Option<Vec<&str>>,
    approved_states: Option<Vec<&str>>,
    granted_states: Option<Vec<&str>>,
    lookback_days: Option<u16>,
) -> Settings {
    let mut settings = unset_access_settings();
    if let Some(keys) = team_keys {
        let names = keys.into_iter().map(str::to_owned).collect();
        settings = settings.with_for(
            ACCESS_PARAMETERS.parameters,
            ACCESS_TEAM_KEYS.key,
            SettingValue::Names { names },
        );
    }
    if let Some(labels) = ticket_labels {
        let names = labels.into_iter().map(str::to_owned).collect();
        settings = settings.with_for(
            ACCESS_PARAMETERS.parameters,
            ACCESS_TICKET_LABELS.key,
            SettingValue::Names { names },
        );
    }
    if let Some(states) = approved_states {
        let names = states.into_iter().map(str::to_owned).collect();
        settings = settings.with_for(
            ACCESS_PARAMETERS.parameters,
            ACCESS_APPROVED_STATES.key,
            SettingValue::Names { names },
        );
    }
    if let Some(states) = granted_states {
        let names = states.into_iter().map(str::to_owned).collect();
        settings = settings.with_for(
            ACCESS_PARAMETERS.parameters,
            GRANTED_STATES.key,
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

/// Default valid Linear access-request fixture settings (`IT`, `access-request`, `Approved`,
/// `Access Granted`, 30-day audit period).
pub fn default_access_settings() -> Settings {
    access_settings_with(
        Some(vec!["IT"]),
        Some(vec!["access-request"]),
        Some(vec!["Approved"]),
        Some(vec!["Access Granted"]),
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
        "updatedAt": linear_ts(completed_at.unwrap_or(created_at)),
        "completedAt": completed_at.map(linear_ts),
        "team": { "id": team_id, "key": team_key, "name": "Engineering" },
        "state": { "id": format!("state-{state_name}"), "name": state_name, "type": "completed" },
        "creator": creator,
        "assignee": null,
        "labels": {
            "nodes": label_nodes,
            "pageInfo": page_info_json(labels_has_next, labels_end_cursor),
        }
    })
}

/// Sets `updatedAt` on a fixture issue JSON node.
pub fn with_updated_at(mut node: Value, updated_at: DateTime<Utc>) -> Value {
    if let Some(obj) = node.as_object_mut() {
        obj.insert("updatedAt".to_owned(), Value::String(linear_ts(updated_at)));
    }
    node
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
        "fromAssignee": null,
        "toAssignee": null,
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

pub fn issue_history_data(
    issue_id: &str,
    history_nodes: Vec<Value>,
    history_has_next: bool,
    history_cursor: Option<&str>,
) -> Value {
    json!({
        "issue": {
            "id": issue_id,
            "history": {
                "nodes": history_nodes,
                "pageInfo": page_info_json(history_has_next, history_cursor),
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

/// One observed `POST /oauth/token` request recorded by [`FakeLinear`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OauthTokenRequest {
    pub content_type: Option<String>,
    pub grant_type: Option<String>,
    pub scope: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

#[derive(Default)]
struct Inner {
    expected_auth: Option<String>,
    refuse_auth: bool,
    refuse_graphql_auth: bool,
    expected_oauth_client: Option<(String, String)>,
    oauth_token_pages: Vec<Page>,
    oauth_issued_tokens: Vec<String>,
    oauth_expires_in: u64,
    oauth_scope_as_array: bool,
    oauth_token_requests: Vec<OauthTokenRequest>,
    graphql_hits: usize,
    expire_on_graphql_hits: Vec<(usize, bool)>,
    next_auth_failure_is_graphql_error: bool,
    graphql_first_response_delay: Option<std::time::Duration>,
    graphql_first_response_delayed: bool,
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

/// Synthetic Linear GraphQL and OAuth 2.0 HTTP server bound to a loopback port.
#[derive(Clone)]
pub struct FakeLinear {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

impl FakeLinear {
    pub async fn start() -> Self {
        let inner = Inner {
            expected_auth: Some(format!("Bearer {OAUTH_TOKEN}")),
            oauth_expires_in: 2_591_999,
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

    /// Enables `POST /oauth/token` (`grant_type=client_credentials`, `scope=read`) for
    /// `(client_id, client_secret)` and clears any static Bearer expectation until a token is
    /// minted.
    pub fn enable_oauth_client(&self, client_id: &str, client_secret: &str) {
        let mut inner = self.inner.lock().unwrap();
        inner.expected_oauth_client = Some((client_id.to_owned(), client_secret.to_owned()));
        inner.expected_auth = None;
    }

    /// Scripts the exact bearer tokens returned by successive `POST /oauth/token` exchanges.
    pub fn set_oauth_issued_tokens(&self, tokens: Vec<&str>) {
        self.inner.lock().unwrap().oauth_issued_tokens =
            tokens.into_iter().map(str::to_owned).collect();
    }

    /// Configures `expires_in` seconds returned by auto-issued `POST /oauth/token` responses.
    pub fn set_oauth_expires_in(&self, seconds: u64) {
        self.inner.lock().unwrap().oauth_expires_in = seconds;
    }

    /// Returns `scope` as a JSON array (`["read"]`, pre-Dec 2023 Linear apps) instead of a string.
    pub fn set_oauth_scope_as_array(&self, as_array: bool) {
        self.inner.lock().unwrap().oauth_scope_as_array = as_array;
    }

    /// Scripts raw responses for `POST /oauth/token` (overrides automatic token issuance).
    pub fn set_oauth_token_pages(&self, pages: Vec<Page>) {
        self.inner.lock().unwrap().oauth_token_pages = pages;
    }

    /// Invalidates the currently active bearer token so GraphQL refuses it with HTTP 401 until a
    /// fresh token is minted via `POST /oauth/token`.
    pub fn expire_current_token(&self) {
        self.inner.lock().unwrap().expected_auth = None;
    }

    /// Invalidates the current bearer token after `after_hits` successful GraphQL requests so the
    /// next GraphQL request fails with HTTP 401 (`graphql_error == false`) or HTTP 200 GraphQL
    /// `AUTHENTICATION_ERROR` (`graphql_error == true`).
    pub fn expire_after_graphql_hits(&self, after_hits: usize, graphql_error: bool) {
        self.expire_on_graphql_hits(vec![after_hits], graphql_error);
    }

    /// Invalidates the current bearer token after each successful GraphQL hit count in `hits` so
    /// the immediately following GraphQL request fails with HTTP 401 (`graphql_error == false`) or
    /// HTTP 200 GraphQL `AUTHENTICATION_ERROR` (`graphql_error == true`).
    pub fn expire_on_graphql_hits(&self, hits: Vec<usize>, graphql_error: bool) {
        let mut inner = self.inner.lock().unwrap();
        inner.graphql_hits = 0;
        inner.expire_on_graphql_hits = hits
            .into_iter()
            .map(|after_hits| (after_hits, graphql_error))
            .collect();
    }

    /// Delays the first GraphQL response by `delay` (after releasing the server mutex) so
    /// `OauthAccessToken::is_expired()` becomes true before the second query in the same run.
    pub fn set_graphql_first_response_delay(&self, delay: std::time::Duration) {
        let mut inner = self.inner.lock().unwrap();
        inner.graphql_first_response_delay = Some(delay);
        inner.graphql_first_response_delayed = false;
    }

    /// Recorded `POST /oauth/token` requests observed by this synthetic server.
    pub fn oauth_token_requests(&self) -> Vec<OauthTokenRequest> {
        self.inner.lock().unwrap().oauth_token_requests.clone()
    }

    /// Expects a specific OAuth Bearer token.
    pub fn expect_bearer_auth(&self, token: &str) {
        self.inner.lock().unwrap().expected_auth = Some(format!("Bearer {token}"));
    }

    /// Forces HTTP 401 Unauthorized on every GraphQL request.
    pub fn refuse_auth(&self) {
        self.inner.lock().unwrap().refuse_auth = true;
    }

    /// Forces HTTP 200 GraphQL `AUTHENTICATION_ERROR` on every GraphQL request.
    pub fn refuse_graphql_auth(&self) {
        self.inner.lock().unwrap().refuse_graphql_auth = true;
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

    /// Scripts an issue's first history and attachments pages, served nested in its
    /// `TicketingIssues` node, keyed by `issue_id`.
    pub fn set_issue_details(&self, issue_id: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .issue_details
            .insert(issue_id.to_owned(), pages);
    }

    /// Scripts an issue's history pages keyed by `(issue_id, after)`: the `""` page is served
    /// nested in its `TicketingIssues` node when it has no details script, later pages through
    /// `TicketingIssueHistoryBatch`.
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
        self.serve_assignment(as_of, None, None);
    }

    pub fn serve_assignment(
        &self,
        as_of: DateTime<Utc>,
        assignee: Option<Value>,
        reassignment: Option<Value>,
    ) {
        let created = as_of - Duration::hours(6);
        let approved_at = as_of - Duration::hours(4);
        let implemented_at = as_of - Duration::hours(2);
        self.serve_default_teams();
        let mut issue = issue_json(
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
        );
        let cursor = reassignment.as_ref().map(|_| "assignment");
        if let Some(change) = reassignment {
            // The self-approver is not the creator. Only the next history page reveals the move.
            issue["creator"] = user_json(APPROVER_ID, "Priya Shah");
            self.set_issue_history(
                "iss-102",
                "assignment",
                vec![Page::data(issue_history_data(
                    "iss-102",
                    vec![change],
                    false,
                    None,
                ))],
            );
        }
        issue["assignee"] = assignee.unwrap_or(Value::Null);
        self.set_issues("", vec![Page::data(issues_data(vec![issue], false, None))]);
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
                cursor.is_some(),
                cursor,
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

    /// Fixture: one pre-implementation approved issue (`ENG-101`) plus one labeled emergency issue
    /// (`ENG-104`) independently transitioned into `Approved` two hours after `Deployed`.
    pub fn serve_emergency_retrospective_approved(&self, as_of: DateTime<Utc>) {
        let created = as_of - Duration::hours(8);
        let pre_approved_at = as_of - Duration::hours(6);
        let pre_implemented_at = as_of - Duration::hours(5);
        let emg_implemented_at = as_of - Duration::hours(4);
        let emg_approved_at = as_of - Duration::hours(2);
        self.serve_default_teams();
        self.set_issues(
            "",
            vec![Page::data(issues_data(
                vec![
                    issue_json(
                        "iss-101",
                        "ENG-101",
                        "team-eng-1",
                        "ENG",
                        "Rotate production signing key",
                        "Deployed",
                        Some(user_json(CREATOR_ID, "Alice Chen")),
                        created,
                        Some(pre_implemented_at),
                        vec!["change"],
                    ),
                    issue_json(
                        "iss-104",
                        "ENG-104",
                        "team-eng-1",
                        "ENG",
                        "Emergency auth hotfix",
                        "Approved",
                        Some(user_json(CREATOR_ID, "Alice Chen")),
                        created,
                        Some(emg_implemented_at),
                        vec!["change", "Emergency"],
                    ),
                ],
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
                        pre_approved_at,
                        Some("In Review"),
                        Some("Approved"),
                        Some(user_json(APPROVER_ID, "Priya Shah")),
                    ),
                    state_transition_json(
                        "hist-2",
                        pre_implemented_at,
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
        self.set_issue_details(
            "iss-104",
            vec![Page::data(issue_details_data(
                "iss-104",
                vec![
                    state_transition_json(
                        "hist-104-1",
                        emg_implemented_at,
                        Some("In Progress"),
                        Some("Deployed"),
                        Some(user_json(CREATOR_ID, "Alice Chen")),
                    ),
                    state_transition_json(
                        "hist-104-2",
                        emg_approved_at,
                        Some("Deployed"),
                        Some("Approved"),
                        Some(user_json(APPROVER_ID, "Priya Shah")),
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

    /// Fixture: one labeled emergency issue (`ENG-105`) deployed two hours ago without any
    /// approval transition yet.
    pub fn serve_emergency_pending(&self, as_of: DateTime<Utc>) {
        let created = as_of - Duration::hours(4);
        let implemented_at = as_of - Duration::hours(2);
        self.serve_default_teams();
        self.set_issues(
            "",
            vec![Page::data(issues_data(
                vec![issue_json(
                    "iss-105",
                    "ENG-105",
                    "team-eng-1",
                    "ENG",
                    "Emergency rate-limit bypass fix",
                    "Deployed",
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                    created,
                    Some(implemented_at),
                    vec!["change", "emergency"],
                )],
                false,
                None,
            ))],
        );
        self.set_issue_details(
            "iss-105",
            vec![Page::data(issue_details_data(
                "iss-105",
                vec![state_transition_json(
                    "hist-105-1",
                    implemented_at,
                    Some("In Progress"),
                    Some("Deployed"),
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

/// Copies an issue's scripted first history and attachments pages (the `TicketingIssueDetails`
/// script, or else the first `TicketingIssueHistory` page) into its listing node, the way Linear
/// returns them nested in `TicketingIssues`, and records which script was read.
fn inline_issue_reads(
    node: &mut Value,
    details: &HashMap<String, Vec<Page>>,
    histories: &HashMap<(String, String), Vec<Page>>,
    hits: &HashMap<String, usize>,
    served: &mut Vec<String>,
) {
    let Some(id) = node.get("id").and_then(Value::as_str).map(str::to_owned) else {
        return;
    };
    let scripted = |key: String, pages: Option<&Vec<Page>>| {
        let pages = pages?;
        let hit = hits.get(&key).copied().unwrap_or(0);
        let page = pages[hit.min(pages.len() - 1)].clone();
        match page {
            Page {
                status: StatusCode::OK,
                body: PageBody::Json(body),
                ..
            } => body
                .pointer("/data/issue")
                .cloned()
                .map(|issue| (key, issue)),
            _ => Some((key, Value::Null)),
        }
    };
    let read = scripted(format!("details:{id}"), details.get(&id)).or_else(|| {
        scripted(
            format!("history:{id}:"),
            histories.get(&(id.clone(), String::new())),
        )
    });
    let Some((key, issue)) = read else {
        return;
    };
    served.push(key);
    let Some(obj) = node.as_object_mut() else {
        return;
    };
    for field in ["history", "attachments"] {
        match issue.get(field) {
            Some(value) => {
                obj.insert(field.to_owned(), value.clone());
            }
            None if field == "attachments" && !issue.is_null() => {
                obj.insert(
                    field.to_owned(),
                    json!({ "nodes": [], "pageInfo": page_info_json(false, None) }),
                );
            }
            None => {}
        }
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
    body: String,
) -> Response {
    let (response, delay) = {
        let mut inner = inner.lock().unwrap();
        handle_sync(&mut inner, method, uri, headers, body)
    };
    if let Some(wait) = delay {
        tokio::time::sleep(wait).await;
    }
    response
}

fn handle_sync(
    inner: &mut Inner,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: String,
) -> (Response, Option<std::time::Duration>) {
    if uri.path() == "/oauth/token" {
        if method != Method::POST {
            return (StatusCode::METHOD_NOT_ALLOWED.into_response(), None);
        }
        let content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect();
        let recorded = OauthTokenRequest {
            content_type: content_type.clone(),
            grant_type: form.get("grant_type").cloned(),
            scope: form.get("scope").cloned(),
            client_id: form.get("client_id").cloned(),
            client_secret: form.get("client_secret").cloned(),
        };
        inner.oauth_token_requests.push(recorded.clone());

        if !inner.oauth_token_pages.is_empty() {
            let pages = inner.oauth_token_pages.clone();
            let hit = {
                let count = inner.hits.entry("oauth_token".to_owned()).or_default();
                *count += 1;
                *count
            };
            let page = pages[(hit - 1).min(pages.len() - 1)].clone();
            if page.status.is_success()
                && let PageBody::Json(value) = &page.body
                && let Some(token) = value.get("access_token").and_then(Value::as_str)
            {
                inner.expected_auth = Some(format!("Bearer {token}"));
            }
            return (page.into_response(), None);
        }

        let Some((expected_id, expected_secret)) = inner.expected_oauth_client.clone() else {
            return (StatusCode::NOT_FOUND.into_response(), None);
        };
        let valid_ct = content_type
            .as_deref()
            .is_some_and(|ct| ct.starts_with("application/x-www-form-urlencoded"));
        let valid_grant = recorded.grant_type.as_deref() == Some("client_credentials");
        let valid_scope = recorded.scope.as_deref() == Some("read");
        let valid_creds = recorded.client_id.as_deref() == Some(expected_id.as_str())
            && recorded.client_secret.as_deref() == Some(expected_secret.as_str());
        if !valid_ct || !valid_grant {
            return (
                Page {
                    status: StatusCode::BAD_REQUEST,
                    body: PageBody::Json(json!({
                        "error": "unsupported_grant_type",
                        "error_description": "Expected grant_type=client_credentials"
                    })),
                    headers: Vec::new(),
                }
                .into_response(),
                None,
            );
        }
        if !valid_scope {
            return (
                Page {
                    status: StatusCode::BAD_REQUEST,
                    body: PageBody::Json(json!({
                        "error": "invalid_scope",
                        "error_description": "Only read scope is granted"
                    })),
                    headers: Vec::new(),
                }
                .into_response(),
                None,
            );
        }
        if !valid_creds {
            return (
                Page {
                    status: StatusCode::UNAUTHORIZED,
                    body: PageBody::Json(json!({
                        "error": "invalid_client",
                        "error_description": "Invalid client credentials"
                    })),
                    headers: Vec::new(),
                }
                .into_response(),
                None,
            );
        }

        let hit = {
            let count = inner.hits.entry("oauth_token".to_owned()).or_default();
            *count += 1;
            *count
        };
        let token = if inner.oauth_issued_tokens.is_empty() {
            format!("linear-oauth-issued-token-{hit}")
        } else {
            inner.oauth_issued_tokens[(hit - 1).min(inner.oauth_issued_tokens.len() - 1)].clone()
        };
        inner.expected_auth = Some(format!("Bearer {token}"));
        let scope_json = if inner.oauth_scope_as_array {
            json!(["read"])
        } else {
            json!("read")
        };
        return (
            Page::ok(json!({
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": inner.oauth_expires_in,
                "scope": scope_json,
            }))
            .into_response(),
            None,
        );
    }

    inner.methods.push(method.clone());

    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    if let Some(auth) = auth_header.as_ref() {
        inner.observed_auth_headers.push(auth.clone());
    }

    if inner.refuse_graphql_auth {
        return (
            Page::graphql_error(
                StatusCode::OK,
                "AUTHENTICATION_ERROR",
                "Authentication required",
            )
            .into_response(),
            None,
        );
    }

    if inner.refuse_auth || auth_header != inner.expected_auth {
        if inner.next_auth_failure_is_graphql_error {
            inner.next_auth_failure_is_graphql_error = false;
            return (
                Page::graphql_error(
                    StatusCode::OK,
                    "AUTHENTICATION_ERROR",
                    "OAuth token expired",
                )
                .into_response(),
                None,
            );
        }
        return (Page::status(StatusCode::UNAUTHORIZED).into_response(), None);
    }
    if method != Method::POST || uri.path() != "/graphql" {
        return (StatusCode::NOT_FOUND.into_response(), None);
    }

    let Ok(payload) = serde_json::from_str::<GraphQlRequest>(&body) else {
        return (StatusCode::BAD_REQUEST.into_response(), None);
    };

    inner.graphql_hits += 1;
    if let Some(pos) = inner
        .expire_on_graphql_hits
        .iter()
        .position(|(trigger_after, _)| inner.graphql_hits >= *trigger_after)
    {
        let (_, is_graphql_error) = inner.expire_on_graphql_hits.remove(pos);
        inner.expected_auth = None;
        inner.next_auth_failure_is_graphql_error = is_graphql_error;
    }

    let response_delay = if !inner.graphql_first_response_delayed {
        inner.graphql_first_response_delayed = true;
        inner.graphql_first_response_delay
    } else {
        None
    };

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

    let response = if payload.query.contains("query TicketingTeams") {
        let pages = inner.teams.get(&after).cloned();
        take_page(inner, format!("teams:{after}"), pages.as_ref())
    } else if payload.query.contains("query TicketingIssueHistoryBatch") {
        let mut data = serde_json::Map::new();
        let include_history = query_field_includes_archived(&payload.query, "history(");
        let mut index = 0usize;
        let mut failure = None;
        while let Some(id) = payload
            .variables
            .get(format!("id{index}"))
            .and_then(Value::as_str)
        {
            let after = payload
                .variables
                .get(format!("after{index}"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let key = format!("history:{id}:{after}");
            let hit = {
                let count = inner.hits.entry(key).or_default();
                *count += 1;
                *count
            };
            let page = inner
                .issue_history
                .get(&(id.to_owned(), after))
                .map(|pages| pages[(hit - 1).min(pages.len() - 1)].clone());
            match page {
                Some(Page {
                    status: StatusCode::OK,
                    body: PageBody::Json(mut body),
                    ..
                }) if body.pointer("/data/issue").is_some() => {
                    if let Some(history) = body.pointer_mut("/data/issue/history") {
                        filter_archived_nodes(history, include_history);
                    }
                    let issue = body.pointer("/data/issue").cloned().unwrap_or(Value::Null);
                    data.insert(format!("i{index}"), issue);
                }
                Some(page) => {
                    failure.get_or_insert(page);
                }
                None => {
                    data.insert(format!("i{index}"), Value::Null);
                }
            }
            index += 1;
        }
        match failure {
            Some(page) => page.into_response(),
            None => Page::data(Value::Object(data)).into_response(),
        }
    } else if payload.query.contains("query TicketingIssues") {
        let pages = inner.issues.get(&after).cloned();
        let include_issues = query_field_includes_archived(&payload.query, "issues(");
        let include_labels = query_field_includes_archived(&payload.query, "labels(");
        let include_history = query_field_includes_archived(&payload.query, "history(");
        let include_attachments = query_field_includes_archived(&payload.query, "attachments(");
        let inline = payload.query.contains("history(");
        let details = inner.issue_details.clone();
        let histories = inner.issue_history.clone();
        let hits = inner.hits.clone();
        let mut served: Vec<String> = Vec::new();
        let response = take_page_with(inner, format!("issues:{after}"), pages.as_ref(), |body| {
            if let Some(issues) = body.pointer_mut("/data/issues") {
                filter_archived_nodes(issues, include_issues);
                if let Some(nodes) = issues.get_mut("nodes").and_then(Value::as_array_mut) {
                    for node in nodes {
                        if let Some(labels) = node.get_mut("labels") {
                            filter_archived_nodes(labels, include_labels);
                        }
                        if inline {
                            inline_issue_reads(node, &details, &histories, &hits, &mut served);
                            if let Some(history) = node.get_mut("history") {
                                filter_archived_nodes(history, include_history);
                            }
                            if let Some(attachments) = node.get_mut("attachments") {
                                filter_archived_nodes(attachments, include_attachments);
                            }
                        }
                    }
                }
            }
        });
        for key in served {
            *inner.hits.entry(key).or_default() += 1;
        }
        response
    } else if payload.query.contains("query TicketingIssueLabels") {
        let pages = inner
            .issue_labels
            .get(&(issue_id.clone(), after.clone()))
            .cloned();
        let include_labels = query_field_includes_archived(&payload.query, "labels(");
        take_page_with(
            inner,
            format!("labels:{issue_id}:{after}"),
            pages.as_ref(),
            |body| {
                if let Some(labels) = body.pointer_mut("/data/issue/labels") {
                    filter_archived_nodes(labels, include_labels);
                }
            },
        )
    } else if payload.query.contains("query TicketingIssueAttachments") {
        let pages = inner
            .issue_attachments
            .get(&(issue_id.clone(), after.clone()))
            .cloned();
        let include_attachments = query_field_includes_archived(&payload.query, "attachments(");
        take_page_with(
            inner,
            format!("attachments:{issue_id}:{after}"),
            pages.as_ref(),
            |body| {
                if let Some(attachments) = body.pointer_mut("/data/issue/attachments") {
                    filter_archived_nodes(attachments, include_attachments);
                }
            },
        )
    } else {
        StatusCode::BAD_REQUEST.into_response()
    };

    (response, response_delay)
}
