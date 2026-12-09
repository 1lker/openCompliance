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
pub const REVIEWS_ACCESS_TOKEN: &str = "pd-fixture-oauth-reviews-bearer-8a2e5c";
pub const AUDIT_ACCESS_TOKEN: &str = "pd-fixture-oauth-audit-bearer-4c7d1a";

/// Default first-page query paths for classic offset-paginated and cursor-paginated endpoints.
pub const SERVICES_FIRST_PAGE: &str = "/services?limit=100&offset=0&total=true";
pub const POLICIES_FIRST_PAGE: &str = "/escalation_policies?limit=100&offset=0&total=true";
pub const SCHEDULES_FIRST_PAGE: &str = "/schedules?limit=100&offset=0&total=true";
pub const ONCALLS_FIRST_PAGE: &str = "/oncalls?limit=100&offset=0&total=true&time_zone=UTC";
pub const USERS_FIRST_PAGE: &str = "/users?limit=100&offset=0&total=true";
pub const INCIDENTS_FIRST_PAGE: &str =
    "/incidents?limit=100&offset=0&total=true&time_zone=UTC&include%5B%5D=priorities";
pub const REVIEWS_FIRST_PAGE: &str = "/incidents/reviews?limit=100";
pub const ACTION_ITEMS_FIRST_PAGE: &str = "/incidents/reviews/action_items?limit=100";
pub const AUDIT_RECORDS_FIRST_PAGE: &str = "/audit/records?limit=100";

/// Default first-page query path for one incident's overview log entries.
pub fn log_entries_first_page(incident_id: &str) -> String {
    format!(
        "/incidents/{incident_id}/log_entries?limit=100&offset=0&total=true&is_overview=true&time_zone=UTC"
    )
}

/// One scripted HTTP response from [`FakePagerduty`].
#[derive(Clone)]
pub struct Page {
    pub status: StatusCode,
    pub body: PageBody,
    pub headers: Vec<(String, String)>,
    pub delay: Option<std::time::Duration>,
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
            delay: None,
        }
    }

    pub fn json_status(status: StatusCode, body: Value) -> Self {
        Self {
            status,
            body: PageBody::Json(body),
            headers: Vec::new(),
            delay: None,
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
            delay: None,
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    pub fn with_delay(mut self, delay: std::time::Duration) -> Self {
        self.delay = Some(delay);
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

#[allow(clippy::too_many_arguments)]
pub fn incident_json(
    id: &str,
    incident_number: u64,
    title: &str,
    status: &str,
    urgency: &str,
    priority: Option<(&str, Option<&str>, Option<&str>)>,
    service: Option<(&str, &str)>,
    created_at: DateTime<Utc>,
    resolved_at: Option<DateTime<Utc>>,
    acknowledgements: Vec<(DateTime<Utc>, &str, &str)>,
) -> Value {
    json!({
        "id": id,
        "incident_number": incident_number,
        "title": title,
        "summary": format!("[#{incident_number}] {title}"),
        "status": status,
        "urgency": urgency,
        "priority": priority.map(|(pid, name, summary)| json!({
            "id": pid,
            "name": name,
            "summary": summary
        })),
        "service": service.map(|(sid, summary)| json!({
            "id": sid,
            "summary": summary
        })),
        "created_at": created_at.to_rfc3339(),
        "resolved_at": resolved_at.map(|dt| dt.to_rfc3339()),
        "last_status_change_at": resolved_at.unwrap_or(created_at).to_rfc3339(),
        "acknowledgements": acknowledgements.into_iter().map(|(at, uid, summary)| json!({
            "at": at.to_rfc3339(),
            "acknowledger": {
                "id": uid,
                "summary": summary
            }
        })).collect::<Vec<_>>()
    })
}

pub fn log_entry_json(id: &str, kind: &str, created_at: DateTime<Utc>) -> Value {
    json!({
        "id": id,
        "type": kind,
        "created_at": created_at.to_rfc3339()
    })
}

#[allow(clippy::too_many_arguments)]
pub fn incident_review_json(
    id: &str,
    incident_id: &str,
    title: &str,
    status: &str,
    created_at: DateTime<Utc>,
    completed_at: Option<DateTime<Utc>>,
    action_item_count: u32,
    completed_action_item_count: u32,
) -> Value {
    json!({
        "id": id,
        "incident_id": incident_id,
        "title": title,
        "status": status,
        "created_at": created_at.to_rfc3339(),
        "updated_at": completed_at.unwrap_or(created_at).to_rfc3339(),
        "completed_at": completed_at.map(|dt| dt.to_rfc3339()),
        "action_item_count": action_item_count,
        "completed_action_item_count": completed_action_item_count
    })
}

pub fn action_item_json(
    id: &str,
    incident_id: &str,
    name: &str,
    status: &str,
    created_at: DateTime<Utc>,
    completed_at: Option<DateTime<Utc>>,
) -> Value {
    json!({
        "id": id,
        "incident_id": incident_id,
        "name": name,
        "status": status,
        "priority": "high",
        "assignee": "Priya Nair",
        "due_at": (created_at + Duration::days(7)).to_rfc3339(),
        "completed_at": completed_at.map(|dt| dt.to_rfc3339()),
        "created_at": created_at.to_rfc3339()
    })
}

pub fn audit_record_json(
    id: &str,
    execution_time: DateTime<Utc>,
    action: &str,
    resource: Option<(&str, &str, &str)>,
) -> Value {
    json!({
        "id": id,
        "execution_time": execution_time.to_rfc3339(),
        "action": action,
        "root_resource": resource.map(|(rid, kind, summary)| json!({
            "id": rid,
            "type": kind,
            "summary": summary
        }))
    })
}

struct OncallHandoff {
    handoff: DateTime<Utc>,
    before_shift: Value,
    after_shift: Value,
}

#[derive(Default)]
struct Inner {
    token_pages: Vec<Page>,
    core_token_pages: Vec<Page>,
    reviews_token_pages: Vec<Page>,
    audit_token_pages: Vec<Page>,
    deny_reviews_scope: bool,
    deny_audit_scope: bool,
    token_hits: usize,
    core_token_hits: usize,
    reviews_token_hits: usize,
    audit_token_hits: usize,
    token_scopes: Vec<String>,
    refuse_auth: bool,
    oncall_handoff: Option<OncallHandoff>,
    pages: HashMap<String, Vec<Page>>,
    hits: HashMap<String, usize>,
    requests: Vec<(String, String)>,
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

    pub fn set_core_token_pages(&self, pages: Vec<Page>) {
        self.inner.lock().unwrap().core_token_pages = pages;
    }

    pub fn set_reviews_token_pages(&self, pages: Vec<Page>) {
        self.inner.lock().unwrap().reviews_token_pages = pages;
    }

    pub fn set_audit_token_pages(&self, pages: Vec<Page>) {
        self.inner.lock().unwrap().audit_token_pages = pages;
    }

    pub fn deny_reviews_scope(&self) {
        self.inner.lock().unwrap().deny_reviews_scope = true;
    }

    pub fn deny_audit_scope(&self) {
        self.inner.lock().unwrap().deny_audit_scope = true;
    }

    pub fn set_oncall_handoff(
        &self,
        handoff: DateTime<Utc>,
        before_shift: Value,
        after_shift: Value,
    ) {
        self.inner.lock().unwrap().oncall_handoff = Some(OncallHandoff {
            handoff,
            before_shift,
            after_shift,
        });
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

    /// Serves a fully covered PagerDuty account passing all four rules:
    /// - Two enabled services (v2 schedule + v3 shift-based schedule) and one disabled service.
    /// - One resolved high-urgency P1 incident hydrated via `acknowledge_log_entry` /
    ///   `resolve_log_entry`, plus one open acknowledged low-urgency incident.
    /// - One completed post-incident review with one completed follow-up action item.
    /// - One admin audit record.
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

        let inc1_created = now - Duration::hours(6);
        let inc1_ack = now - Duration::hours(6) + Duration::minutes(4);
        let inc1_resolved = now - Duration::hours(5);
        let inc2_created = now - Duration::hours(2);
        let inc2_ack = now - Duration::hours(2) + Duration::minutes(3);

        self.set(
            INCIDENTS_FIRST_PAGE,
            vec![Page::ok(classic_page(
                "incidents",
                vec![
                    // Resolved incident: inline `acknowledgements` is ALWAYS empty in PagerDuty;
                    // acknowledgement timestamp comes from GET /incidents/PINC1/log_entries.
                    incident_json(
                        "PINC1",
                        101,
                        "Checkout latency spike",
                        "resolved",
                        "high",
                        Some(("PPRIO1", Some("P1"), Some("P1 - Critical"))),
                        Some(("PSVC1", "Checkout API")),
                        inc1_created,
                        Some(inc1_resolved),
                        vec![],
                    ),
                    incident_json(
                        "PINC2",
                        102,
                        "Worker queue warning",
                        "acknowledged",
                        "low",
                        Some(("PPRIO3", Some("P3"), Some("P3 - Minor"))),
                        Some(("PSVC2", "Payments Worker")),
                        inc2_created,
                        None,
                        vec![(inc2_ack, "PUSER2", "Samira Okafor")],
                    ),
                ],
                false,
                Some(2),
            ))],
        );
        self.set(
            &log_entries_first_page("PINC1"),
            vec![Page::ok(classic_page(
                "log_entries",
                vec![
                    log_entry_json("PLOG1", "trigger_log_entry", inc1_created),
                    log_entry_json("PLOG2", "acknowledge_log_entry", inc1_ack),
                    log_entry_json("PLOG3", "resolve_log_entry", inc1_resolved),
                ],
                false,
                Some(3),
            ))],
        );
        self.set(
            REVIEWS_FIRST_PAGE,
            vec![Page::ok(cursor_page(
                "incident_reviews",
                vec![incident_review_json(
                    "PRVW1",
                    "PINC1",
                    "Checkout latency spike review",
                    "completed",
                    inc1_resolved + Duration::minutes(15),
                    Some(inc1_resolved + Duration::hours(2)),
                    1,
                    1,
                )],
                Some(false),
                None,
            ))],
        );
        self.set(
            ACTION_ITEMS_FIRST_PAGE,
            vec![Page::ok(cursor_page(
                "action_items",
                vec![action_item_json(
                    "PAI1",
                    "PINC1",
                    "Add connection pool circuit breaker",
                    "completed",
                    inc1_resolved + Duration::minutes(30),
                    Some(inc1_resolved + Duration::hours(1)),
                )],
                Some(false),
                None,
            ))],
        );
        self.set(
            AUDIT_RECORDS_FIRST_PAGE,
            vec![Page::ok(cursor_page(
                "records",
                vec![audit_record_json(
                    "PAUD1",
                    now - Duration::minutes(30),
                    "escalation_policy.update",
                    Some(("PEPOL1", "escalation_policy", "Primary Checkout Escalation")),
                )],
                None,
                None,
            ))],
        );
    }

    /// Serves a Free-tier account where core reads (Rules 1-2) succeed while Post-Incident Reviews
    /// and Audit Trail return plan-gating HTTP 402 / code 2014 responses.
    pub fn serve_plan_gated_free_tier(&self, now: DateTime<Utc>) {
        self.serve_all_covered(now);
        self.set(
            REVIEWS_FIRST_PAGE,
            vec![Page::pd_error(
                StatusCode::PAYMENT_REQUIRED,
                2014,
                "Missing Account Ability: Post-Incident Reviews require a higher pricing plan",
            )],
        );
        self.set(
            AUDIT_RECORDS_FIRST_PAGE,
            vec![Page::pd_error(
                StatusCode::PAYMENT_REQUIRED,
                2014,
                "Missing Account Ability: Audit trail is not included in your plan",
            )],
        );
    }

    pub fn token_hits(&self) -> usize {
        self.inner.lock().unwrap().token_hits
    }

    pub fn token_scopes(&self) -> Vec<String> {
        self.inner.lock().unwrap().token_scopes.clone()
    }

    pub fn requests(&self) -> Vec<(String, String)> {
        self.inner.lock().unwrap().requests.clone()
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

fn normalized_key(uri: &Uri) -> String {
    let path = uri.path();
    let Some(query) = uri.query() else {
        return path.to_owned();
    };
    let kept: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .filter(|(k, _)| !matches!(k.as_str(), "since" | "until" | "created_since"))
        .collect();
    if kept.is_empty() {
        return path.to_owned();
    }
    let mut encoded = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in kept {
        encoded.append_pair(&k, &v);
    }
    format!("{path}?{}", encoded.finish())
}

fn resolve_page(
    inner: &Arc<Mutex<Inner>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Page {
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
        let scope_value = form.get("scope").cloned().unwrap_or_default();
        if !scope_value.is_empty() {
            inner.token_scopes.push(scope_value.clone());
        }
        let is_reviews_request = scope_value
            .split_whitespace()
            .any(|part| part == "incident_reviews.read");
        let is_audit_request = scope_value
            .split_whitespace()
            .any(|part| part == "audit_records.read");
        if is_reviews_request {
            inner.reviews_token_hits += 1;
            let reviews_hit = inner.reviews_token_hits;
            if !inner.reviews_token_pages.is_empty() {
                let index = (reviews_hit - 1).min(inner.reviews_token_pages.len() - 1);
                return inner.reviews_token_pages[index].clone();
            }
            if inner.deny_reviews_scope {
                return Page::json_status(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "error": "invalid_scope",
                        "error_description": "incident_reviews.read not granted"
                    }),
                );
            }
        }
        if is_audit_request {
            inner.audit_token_hits += 1;
            let audit_hit = inner.audit_token_hits;
            if !inner.audit_token_pages.is_empty() {
                let index = (audit_hit - 1).min(inner.audit_token_pages.len() - 1);
                return inner.audit_token_pages[index].clone();
            }
            if inner.deny_audit_scope {
                return Page::json_status(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "error": "invalid_scope",
                        "error_description": "audit_records.read not granted"
                    }),
                );
            }
        }
        if !is_reviews_request && !is_audit_request {
            inner.core_token_hits += 1;
            let core_hit = inner.core_token_hits;
            if !inner.core_token_pages.is_empty() {
                let index = (core_hit - 1).min(inner.core_token_pages.len() - 1);
                return inner.core_token_pages[index].clone();
            }
        }
        if !inner.token_pages.is_empty() {
            return inner.token_pages[(hit - 1).min(inner.token_pages.len() - 1)].clone();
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
            && scope_value.starts_with("as_account-");
        if !valid_client {
            return Page::json_status(
                StatusCode::UNAUTHORIZED,
                json!({
                    "error": "invalid_client",
                    "error_description": "Client authentication failed"
                }),
            );
        }
        let token = if is_audit_request {
            AUDIT_ACCESS_TOKEN
        } else if is_reviews_request {
            REVIEWS_ACCESS_TOKEN
        } else {
            ACCESS_TOKEN
        };
        inner.secrets.push(token.to_owned());
        return Page::ok(json!({
            "access_token": token,
            "scope": scope_value,
            "token_type": "bearer",
            "expires_in": 86400
        }));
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
        );
    }

    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let expected_token = format!("Token token={API_KEY}");
    let expected_core_bearer = format!("Bearer {ACCESS_TOKEN}");
    let expected_reviews_bearer = format!("Bearer {REVIEWS_ACCESS_TOKEN}");
    let expected_audit_bearer = format!("Bearer {AUDIT_ACCESS_TOKEN}");
    let is_audit_path = uri.path() == "/audit/records";
    let is_reviews_path =
        uri.path() == "/incidents/reviews" || uri.path() == "/incidents/reviews/action_items";
    let authorized = !inner.refuse_auth
        && (auth_header == expected_token
            || if is_audit_path {
                auth_header == expected_audit_bearer
            } else if is_reviews_path {
                auth_header == expected_reviews_bearer
            } else {
                auth_header == expected_core_bearer
            });
    if !authorized {
        return Page::pd_error(StatusCode::UNAUTHORIZED, 2006, "Authentication failed");
    }
    if auth_header == expected_token {
        inner.secrets.push(API_KEY.to_owned());
    }

    let exact_key = uri
        .path_and_query()
        .map(|path| path.as_str().to_owned())
        .unwrap_or_default();
    let norm_key = normalized_key(&uri);
    inner.requests.push((exact_key.clone(), auth_header));

    if uri.path() == "/oncalls"
        && let Some(handoff) = inner.oncall_handoff.as_ref()
    {
        let query = uri.query().unwrap_or_default();
        let mut since: Option<String> = None;
        let mut until: Option<String> = None;
        let mut time_zone: Option<String> = None;
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()).into_owned() {
            match k.as_str() {
                "since" => since = Some(v),
                "until" => until = Some(v),
                "time_zone" => time_zone = Some(v),
                _ => {}
            }
        }
        let parsed_since = since
            .as_deref()
            .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
            .map(|dt| dt.with_timezone(&Utc));
        let parsed_until = until
            .as_deref()
            .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
            .map(|dt| dt.with_timezone(&Utc));
        let anchored_before = time_zone.as_deref() == Some("UTC")
            && parsed_since.is_some()
            && parsed_since == parsed_until
            && parsed_since.is_some_and(|at| at < handoff.handoff);
        let body = if anchored_before {
            handoff.before_shift.clone()
        } else {
            handoff.after_shift.clone()
        };
        *inner.hits.entry(exact_key).or_default() += 1;
        return Page::ok(body);
    }

    let lookup_key = if inner.pages.contains_key(&exact_key) {
        exact_key.clone()
    } else if inner.pages.contains_key(&norm_key) {
        norm_key.clone()
    } else {
        *inner.hits.entry(exact_key).or_default() += 1;
        return Page::pd_error(StatusCode::NOT_FOUND, 2100, "Not Found");
    };
    let hit = {
        let hits = inner.hits.entry(lookup_key.clone()).or_default();
        *hits += 1;
        *hits
    };
    if lookup_key != exact_key {
        *inner.hits.entry(exact_key).or_default() += 1;
    }
    let pages = inner.pages.get(&lookup_key).unwrap();
    pages[(hit - 1).min(pages.len() - 1)].clone()
}

async fn handle(
    State(inner): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let page = resolve_page(&inner, method, uri, headers, body);
    if let Some(delay) = page.delay {
        tokio::time::sleep(delay).await;
    }
    page.into_response()
}
