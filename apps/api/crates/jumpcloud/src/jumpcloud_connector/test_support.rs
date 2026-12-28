//! Synthetic JumpCloud HTTP servers for unit and router tests. Binds separate Console API
//! (`origin`) and Directory Insights (`insights_origin`) listeners, validates HTTP methods,
//! Directory Insights JSON request bodies, `x-api-key`, and `x-org-id` route rules. No test calls
//! a real JumpCloud tenant.

use std::{
    collections::{HashMap, VecDeque},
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
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{net::TcpListener, sync::Notify};
use url::Url;

pub const ORG_ID: &str = "5f1a2b3c4d5e6f7a8b9c0d1e";
pub const ORG_NAME: &str = "Northwind Labs";
pub const PROVIDER_ID: &str = "prov-northwind-001";
pub const SYS_MAC_ID: &str = "sys-mac-001";
pub const SYS_MAC_SERIAL: &str = "C02JCMAC001";
pub const SYS_WIN_ID: &str = "sys-win-002";
pub const SYS_WIN_SERIAL: &str = "WINJC002";
pub const SYS_LINUX_ID: &str = "sys-linux-003";
pub const SYS_LINUX_SERIAL: &str = "LNXJC003";
/// Synthetic API key placeholder written only to a temporary server key file in tests (never a
/// live credential, and tests assert this string never appears in logs, responses, receipts or
/// database plaintext).
pub const SYNTHETIC_API_KEY: &str = "jc-synthetic-test-key-00000000000000000001";

/// One fixture HTTP reply from [`FakeJumpCloud`].
#[derive(Clone)]
pub struct Reply {
    pub status: StatusCode,
    pub body: Value,
    pub headers: Vec<(String, String)>,
}

impl Reply {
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
            body: json!({ "message": status.canonical_reason().unwrap_or("error") }),
            headers: Vec::new(),
        }
    }

    pub fn redirect(status: StatusCode, location: &str) -> Self {
        Self::status(status).with_header("Location", location)
    }

    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }
}

/// Pauses the first matching request to [`FakeJumpCloud`] so tests can race sign-in mode changes,
/// disconnects, reconnects, or overlapping claims while JumpCloud is answering.
pub struct Hold {
    pub reached: Arc<Notify>,
    pub release: Arc<Notify>,
}

struct PendingHold {
    path_prefix: String,
    reached: Arc<Notify>,
    release: Arc<Notify>,
    triggered: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ListenerKind {
    Api,
    Insights,
}

#[derive(Clone)]
struct HandlerState {
    inner: Arc<Mutex<Inner>>,
    listener: ListenerKind,
}

struct Inner {
    expected_key: String,
    require_org_header: Option<String>,
    refuse_all_401: bool,
    replies: HashMap<String, VecDeque<Reply>>,
    seen_org_headers: Vec<Option<String>>,
    seen_org_headers_by_path: Vec<(String, Option<String>)>,
    seen_api_keys: Vec<Option<String>>,
    seen_insights_bodies: Vec<Value>,
    hits: Vec<String>,
    api_hits: Vec<String>,
    insights_hits: Vec<String>,
    hold: Option<PendingHold>,
}

#[derive(Clone)]
pub struct FakeJumpCloud {
    inner: Arc<Mutex<Inner>>,
    /// Synthetic Console API origin (`/api/...`, `/api/v2/...`). Rejects `/insights/...` paths.
    pub origin: Url,
    /// Synthetic Directory Insights origin (`/insights/directory/v1/...`). Rejects `/api/...` paths.
    pub insights_origin: Url,
}

impl FakeJumpCloud {
    /// Starts synthetic JumpCloud Console API and Directory Insights servers serving a complete
    /// Northwind fixture (org with `requireAdminMFA: true`, `directoryInsights.enabled: true`,
    /// provider admins with MFA on, active users with MFA configured, and a Directory Insights
    /// count probe returning 2 events).
    pub async fn start() -> Self {
        Self::start_inner(None).await.0
    }

    /// Starts synthetic JumpCloud servers that pause the first request whose path starts with
    /// `hold_path_prefix`, for `writer_policy_lock` and concurrent disconnect/claim tests.
    pub async fn holding(hold_path_prefix: &str) -> (Self, Hold) {
        let (fake, hold) = Self::start_inner(Some(hold_path_prefix)).await;
        (fake, hold.unwrap())
    }

    async fn start_inner(hold_path_prefix: Option<&str>) -> (Self, Option<Hold>) {
        let (pending, hold) = match hold_path_prefix {
            Some(prefix) => {
                let reached = Arc::new(Notify::new());
                let release = Arc::new(Notify::new());
                (
                    Some(PendingHold {
                        path_prefix: prefix.to_owned(),
                        reached: reached.clone(),
                        release: release.clone(),
                        triggered: false,
                    }),
                    Some(Hold { reached, release }),
                )
            }
            None => (None, None),
        };
        let inner = Arc::new(Mutex::new(Inner {
            expected_key: SYNTHETIC_API_KEY.to_owned(),
            require_org_header: None,
            refuse_all_401: false,
            replies: HashMap::new(),
            seen_org_headers: Vec::new(),
            seen_org_headers_by_path: Vec::new(),
            seen_api_keys: Vec::new(),
            seen_insights_bodies: Vec::new(),
            hits: Vec::new(),
            api_hits: Vec::new(),
            insights_hits: Vec::new(),
            hold: pending,
        }));

        let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Url::parse(&format!("http://{}", api_listener.local_addr().unwrap())).unwrap();
        let api_app = handle.with_state(HandlerState {
            inner: inner.clone(),
            listener: ListenerKind::Api,
        });
        tokio::spawn(async move {
            axum::serve(api_listener, api_app.into_make_service())
                .await
                .unwrap();
        });

        let insights_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let insights_origin = Url::parse(&format!(
            "http://{}",
            insights_listener.local_addr().unwrap()
        ))
        .unwrap();
        let insights_app = handle.with_state(HandlerState {
            inner: inner.clone(),
            listener: ListenerKind::Insights,
        });
        tokio::spawn(async move {
            axum::serve(insights_listener, insights_app.into_make_service())
                .await
                .unwrap();
        });

        let fake = Self {
            inner,
            origin,
            insights_origin,
        };
        fake.install_passing_fixture();
        (fake, hold)
    }

    /// Arms a fresh one-shot pause on the next request whose path starts with `hold_path_prefix`.
    pub fn arm_hold(&self, hold_path_prefix: &str) -> Hold {
        let reached = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        self.inner.lock().unwrap().hold = Some(PendingHold {
            path_prefix: hold_path_prefix.to_owned(),
            reached: reached.clone(),
            release: release.clone(),
            triggered: false,
        });
        Hold { reached, release }
    }

    pub fn install_passing_fixture(&self) {
        self.set(
            "/api/organizations?limit=100&skip=0&sort=_id",
            Reply::ok(json!({
                "totalCount": 1,
                "results": [{ "_id": ORG_ID, "displayName": ORG_NAME }]
            })),
        );
        self.set(
            &format!("/api/organizations/{ORG_ID}"),
            Reply::ok(json!({
                "_id": ORG_ID,
                "displayName": ORG_NAME,
                "settings": {
                    "requireAdminMFA": true,
                    "features": {
                        "directoryInsights": { "enabled": true },
                        "directoryInsightsPremium": {
                            "enabled": false,
                            "createdAt": "2026-01-10T00:00:00Z",
                            "updatedAt": "2026-06-01T00:00:00Z"
                        }
                    }
                }
            })),
        );
        self.set(
            &format!("/api/v2/providers/{PROVIDER_ID}/administrators?limit=100&skip=0&sort=id"),
            Reply::ok(json!({
                "totalCount": 2,
                "results": [
                    {
                        "id": "adm-priya",
                        "email": "priya@northwind.example",
                        "roleName": "Administrator",
                        "suspended": false,
                        "enableMultiFactor": true
                    },
                    {
                        "id": "adm-marcus",
                        "email": "marcus@northwind.example",
                        "roleName": "Read Only",
                        "suspended": false,
                        "enableMultiFactor": true
                    }
                ]
            })),
        );
        self.set(
            "/api/systemusers?limit=100&skip=0&sort=_id",
            Reply::ok(json!({
                "totalCount": 2,
                "results": [
                    {
                        "_id": "usr-priya",
                        "username": "priya",
                        "email": "priya@northwind.example",
                        "state": "ACTIVATED",
                        "activated": true,
                        "suspended": false,
                        "mfa": { "configured": true, "exclusion": false },
                        "totp_enabled": true,
                        "enable_user_portal_multifactor": true,
                        "mfaEnrollment": {
                            "totpStatus": "ENROLLED",
                            "overallStatus": "ENROLLED"
                        }
                    },
                    {
                        "_id": "usr-marcus",
                        "username": "marcus",
                        "email": "marcus@northwind.example",
                        "state": "ACTIVATED",
                        "activated": true,
                        "suspended": false,
                        "mfa": { "configured": true, "exclusion": false },
                        "totp_enabled": false,
                        "enable_user_portal_multifactor": true,
                        "mfaEnrollment": {
                            "webAuthnStatus": "ENROLLED",
                            "overallStatus": "ENROLLED"
                        }
                    }
                ]
            })),
        );
        self.set(
            "/insights/directory/v1/events/count",
            Reply::ok(json!({ "count": 2 })),
        );
        let recent = (Utc::now() - ChronoDuration::hours(1)).to_rfc3339();
        self.set(
            "/api/systems?limit=100&skip=0&sort=_id",
            Reply::ok(json!({
                "totalCount": 3,
                "results": [
                    {
                        "_id": SYS_MAC_ID,
                        "hostname": "priya-mbp.northwind.example",
                        "displayName": "Priya MacBook Pro",
                        "serialNumber": SYS_MAC_SERIAL,
                        "os": "Mac OS X",
                        "version": "15.1",
                        "osVersionDetail": { "osName": "macOS", "version": "15.1" },
                        "active": true,
                        "lastContact": recent,
                        "fde": { "active": true, "keyPresent": true }
                    },
                    {
                        "_id": SYS_WIN_ID,
                        "hostname": "marcus-win.northwind.example",
                        "displayName": "Marcus ThinkPad",
                        "serialNumber": SYS_WIN_SERIAL,
                        "os": "Windows",
                        "version": "11 Pro",
                        "osVersionDetail": { "osName": "Windows 11", "version": "24H2" },
                        "active": true,
                        "lastContact": recent,
                        "fde": { "active": true, "keyPresent": true }
                    },
                    {
                        "_id": SYS_LINUX_ID,
                        "hostname": "dev-ubuntu.northwind.example",
                        "displayName": "Dev Ubuntu Workstation",
                        "serialNumber": SYS_LINUX_SERIAL,
                        "os": "Ubuntu",
                        "version": "24.04",
                        "osVersionDetail": { "osName": "Ubuntu", "version": "24.04" },
                        "active": true,
                        "lastContact": recent
                    }
                ]
            })),
        );
        self.set(
            "/api/v2/systeminsights/disk_encryption?limit=10000&skip=0&sort=system_id,name,uuid",
            Reply::ok(json!([
                {
                    "system_id": SYS_MAC_ID,
                    "encrypted": 1,
                    "encryption_status": "encrypted",
                    "name": "/dev/disk3s5",
                    "type": "APFS Encryption",
                    "uuid": "uuid-mac-data-001",
                    "collection_time": recent
                },
                {
                    "system_id": SYS_LINUX_ID,
                    "encrypted": 1,
                    "encryption_status": "encrypted",
                    "name": "/dev/mapper/ubuntu--vg-root",
                    "type": "LUKS",
                    "uuid": "uuid-linux-root-003",
                    "collection_time": recent
                }
            ])),
        );
        self.set(
            "/api/v2/systeminsights/bitlocker_info?limit=10000&skip=0&sort=system_id,device_id,drive_letter,persistent_volume_id",
            Reply::ok(json!([
                {
                    "system_id": SYS_WIN_ID,
                    "device_id": "\\\\?\\Volume{00000000-0000-0000-0000-000000000002}\\",
                    "persistent_volume_id": "vol-win-c-002",
                    "drive_letter": "C:",
                    "protection_status": 1,
                    "conversion_status": 1,
                    "percentage_encrypted": 100,
                    "encryption_method": "XTS_AES_256",
                    "collection_time": recent
                }
            ])),
        );
        self.set(
            "/api/v2/systeminsights/alf?limit=10000&skip=0&sort=system_id",
            Reply::ok(
                json!([{ "system_id": SYS_MAC_ID, "global_state": 0, "collection_time": recent }]),
            ),
        );
        self.set(
            "/api/v2/systeminsights/windows_security_center?limit=10000&skip=0&sort=system_id",
            Reply::ok(json!([
                { "system_id": SYS_WIN_ID, "firewall": "Good", "antivirus": "Not Monitored", "collection_time": recent },
                { "system_id": SYS_WIN_ID, "firewall": "Poor", "antivirus": "Not Monitored", "collection_time": recent }
            ])),
        );
    }

    pub fn set(&self, path_and_query: &str, reply: Reply) {
        self.inner
            .lock()
            .unwrap()
            .replies
            .insert(path_and_query.to_owned(), VecDeque::from([reply]));
    }

    /// Configures a sequence of replies for `path_and_query`. Each matching hit consumes the
    /// front reply until one remains, which is then reused for subsequent hits.
    pub fn set_sequence(&self, path_and_query: &str, replies: Vec<Reply>) {
        assert!(!replies.is_empty(), "reply sequence must be non-empty");
        self.inner
            .lock()
            .unwrap()
            .replies
            .insert(path_and_query.to_owned(), VecDeque::from(replies));
    }

    pub fn reset_key(&self) {
        self.inner.lock().unwrap().refuse_all_401 = true;
    }

    pub fn set_expected_key(&self, key: &str) {
        let mut guard = self.inner.lock().unwrap();
        guard.expected_key = key.to_owned();
        guard.refuse_all_401 = false;
    }

    pub fn require_org_header(&self, org_id: &str) {
        self.inner.lock().unwrap().require_org_header = Some(org_id.to_owned());
    }

    pub fn hits(&self) -> Vec<String> {
        self.inner.lock().unwrap().hits.clone()
    }

    pub fn api_hits(&self) -> Vec<String> {
        self.inner.lock().unwrap().api_hits.clone()
    }

    pub fn insights_hits(&self) -> Vec<String> {
        self.inner.lock().unwrap().insights_hits.clone()
    }

    pub fn seen_org_headers(&self) -> Vec<Option<String>> {
        self.inner.lock().unwrap().seen_org_headers.clone()
    }

    pub fn seen_org_headers_by_path(&self) -> Vec<(String, Option<String>)> {
        self.inner.lock().unwrap().seen_org_headers_by_path.clone()
    }

    pub fn seen_api_keys(&self) -> Vec<Option<String>> {
        self.inner.lock().unwrap().seen_api_keys.clone()
    }

    pub fn seen_insights_bodies(&self) -> Vec<Value> {
        self.inner.lock().unwrap().seen_insights_bodies.clone()
    }
}

/// Writes `key` to a private file inside a temporary directory and returns `(TempDir, PathBuf)`.
pub fn write_key_file(key: &str) -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("jumpcloud-api-key");
    std::fs::write(&path, format!("{key}\n")).unwrap();
    (dir, path)
}

fn is_insights_path(path: &str) -> bool {
    path.starts_with("/insights/")
}

fn is_provider_admins_path(path: &str) -> bool {
    path.starts_with("/api/v2/providers/") && path.ends_with("/administrators")
}

fn is_org_scoped_path(path: &str) -> bool {
    path.starts_with("/api/organizations/")
        || path == "/api/systemusers"
        || path == "/api/systems"
        || path == "/api/v2/systeminsights/disk_encryption"
        || path == "/api/v2/systeminsights/bitlocker_info"
        || path == "/api/v2/systeminsights/alf"
        || path == "/api/v2/systeminsights/windows_security_center"
        || path == "/insights/directory/v1/events/count"
}

fn validate_insights_count_body(bytes: &[u8]) -> Result<Value, &'static str> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| "request body must be JSON")?;
    let object = value
        .as_object()
        .ok_or("Directory Insights request body must be a JSON object")?;
    if object.len() != 3 {
        return Err(
            "Directory Insights count query must contain only service, start_time and end_time",
        );
    }
    if object.get("service") != Some(&json!(["all"])) {
        return Err("Directory Insights count query must set service to [\"all\"]");
    }
    let start_raw = object
        .get("start_time")
        .and_then(Value::as_str)
        .ok_or("Directory Insights count query requires RFC3339 start_time")?;
    let end_raw = object
        .get("end_time")
        .and_then(Value::as_str)
        .ok_or("Directory Insights count query requires RFC3339 end_time")?;
    let start = DateTime::parse_from_rfc3339(start_raw)
        .map_err(|_| "Directory Insights start_time must be valid RFC3339")?;
    let end = DateTime::parse_from_rfc3339(end_raw)
        .map_err(|_| "Directory Insights end_time must be valid RFC3339")?;
    if start > end {
        return Err("Directory Insights start_time must not be after end_time");
    }
    Ok(value)
}

fn take_reply(replies: &mut HashMap<String, VecDeque<Reply>>, key: &str) -> Option<Reply> {
    let queue = replies.get_mut(key)?;
    if queue.len() > 1 {
        queue.pop_front()
    } else {
        queue.front().cloned()
    }
}

async fn handle(
    State(state): State<HandlerState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    let path = uri.path().to_owned();
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| path.clone());

    let hold_pair = {
        let mut guard = state.inner.lock().unwrap();
        if let Some(hold) = guard.hold.as_mut()
            && !hold.triggered
            && path_and_query.starts_with(&hold.path_prefix)
        {
            hold.triggered = true;
            Some((hold.reached.clone(), hold.release.clone()))
        } else {
            None
        }
    };
    if let Some((reached, release)) = hold_pair {
        reached.notify_one();
        release.notified().await;
    }

    let (status, body, reply_headers) = {
        let mut guard = state.inner.lock().unwrap();
        guard.hits.push(path_and_query.clone());
        match state.listener {
            ListenerKind::Api => guard.api_hits.push(path_and_query.clone()),
            ListenerKind::Insights => guard.insights_hits.push(path_and_query.clone()),
        }
        let sent_org = headers
            .get("x-org-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        guard.seen_org_headers.push(sent_org.clone());
        guard
            .seen_org_headers_by_path
            .push((path.clone(), sent_org.clone()));
        let sent_key = headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        guard.seen_api_keys.push(sent_key.clone());

        let insights_route = is_insights_path(&path);
        let wrong_origin = match state.listener {
            ListenerKind::Api => insights_route,
            ListenerKind::Insights => !insights_route,
        };
        let expected_method = if insights_route {
            Method::POST
        } else {
            Method::GET
        };

        if wrong_origin {
            (
                StatusCode::NOT_FOUND,
                json!({ "message": "wrong origin for JumpCloud endpoint" }),
                Vec::new(),
            )
        } else if method != expected_method {
            (
                StatusCode::METHOD_NOT_ALLOWED,
                json!({ "message": format!("expected {expected_method}, got {method}") }),
                Vec::new(),
            )
        } else if insights_route && path != "/insights/directory/v1/events/count" {
            (
                StatusCode::NOT_FOUND,
                json!({ "message": "unexpected Directory Insights path" }),
                Vec::new(),
            )
        } else if insights_route
            && let Err(reason) = validate_insights_count_body(&body_bytes)
                .map(|parsed| guard.seen_insights_bodies.push(parsed))
        {
            (
                StatusCode::BAD_REQUEST,
                json!({ "message": reason }),
                Vec::new(),
            )
        } else if guard.refuse_all_401
            || sent_key.as_deref().unwrap_or_default() != guard.expected_key
        {
            (
                StatusCode::UNAUTHORIZED,
                json!({ "message": "Unauthorized" }),
                Vec::new(),
            )
        } else if is_provider_admins_path(&path) && sent_org.is_some() {
            // JumpCloud v2 OpenAPI spec (Multi-Tenant Portal Headers) documents HTTP 403 when
            // x-org-id is included on an unsupported provider route.
            (
                StatusCode::FORBIDDEN,
                json!({ "message": "x-org-id header is not supported on provider routes" }),
                Vec::new(),
            )
        } else if let Some(required_org) = guard.require_org_header.clone()
            && is_org_scoped_path(&path)
            && sent_org.as_deref() != Some(required_org.as_str())
        {
            (
                StatusCode::BAD_REQUEST,
                json!({ "message": "x-org-id header required" }),
                Vec::new(),
            )
        } else if let Some(reply) = take_reply(&mut guard.replies, &path_and_query)
            .or_else(|| take_reply(&mut guard.replies, &path))
        {
            (reply.status, reply.body, reply.headers)
        } else {
            (
                StatusCode::NOT_FOUND,
                json!({ "message": "Not Found" }),
                Vec::new(),
            )
        }
    };

    let mut response = (status, axum::Json(body)).into_response();
    for (name, value) in reply_headers {
        if let (Ok(name), Ok(value)) = (
            header::HeaderName::from_bytes(name.as_bytes()),
            header::HeaderValue::from_str(&value),
        ) {
            response.headers_mut().insert(name, value);
        }
    }
    response
}
