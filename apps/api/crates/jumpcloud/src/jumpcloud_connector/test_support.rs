//! Synthetic JumpCloud HTTP server for unit and router tests. Serves v1, v2 and Directory
//! Insights endpoints from fixtures and verifies `x-api-key` and `x-org-id` headers. No test calls
//! a real JumpCloud tenant.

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
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{net::TcpListener, sync::Notify};
use url::Url;

pub const ORG_ID: &str = "5f1a2b3c4d5e6f7a8b9c0d1e";
pub const ORG_NAME: &str = "Northwind Labs";
pub const PROVIDER_ID: &str = "prov-northwind-001";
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

    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }
}

/// Pauses the first matching request to [`FakeJumpCloud`] so `writer_policy_lock` tests can switch
/// sign-in mode mid-request.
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

struct Inner {
    expected_key: String,
    require_org_header: Option<String>,
    refuse_all_401: bool,
    replies: HashMap<String, Reply>,
    seen_org_headers: Vec<Option<String>>,
    hits: Vec<String>,
    hold: Option<PendingHold>,
}

#[derive(Clone)]
pub struct FakeJumpCloud {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

impl FakeJumpCloud {
    /// Starts a synthetic JumpCloud server serving a complete Northwind fixture (org with
    /// `requireAdminMFA: true`, `directoryInsights.enabled: true`, provider admins with MFA on,
    /// active users with MFA configured, Directory Insights probe returning 42 events).
    pub async fn start() -> Self {
        Self::start_inner(None).await.0
    }

    /// Starts a synthetic JumpCloud server that pauses the first request whose path starts with
    /// `hold_path_prefix`, for `writer_policy_lock` tests.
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
            hits: Vec::new(),
            hold: pending,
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
        fake.install_passing_fixture();
        (fake, hold)
    }

    pub fn install_passing_fixture(&self) {
        self.set(
            "/api/organizations?limit=10&skip=0",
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
            &format!("/api/v2/providers/{PROVIDER_ID}/administrators?limit=10&skip=0"),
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
            "/api/systemusers?limit=10&skip=0",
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
            "/insights/directory/v1/events",
            Reply::ok(json!([
                { "id": "evt-1", "event_type": "admin_login_attempt" },
                { "id": "evt-2", "event_type": "user_login_attempt" }
            ]))
            .with_header("X-Result-Count", "2"),
        );
    }

    pub fn set(&self, path_and_query: &str, reply: Reply) {
        self.inner
            .lock()
            .unwrap()
            .replies
            .insert(path_and_query.to_owned(), reply);
    }

    pub fn reset_key(&self) {
        self.inner.lock().unwrap().refuse_all_401 = true;
    }

    pub fn require_org_header(&self, org_id: &str) {
        self.inner.lock().unwrap().require_org_header = Some(org_id.to_owned());
    }

    pub fn hits(&self) -> Vec<String> {
        self.inner.lock().unwrap().hits.clone()
    }

    pub fn seen_org_headers(&self) -> Vec<Option<String>> {
        self.inner.lock().unwrap().seen_org_headers.clone()
    }
}

/// Writes `key` to a private file inside a temporary directory and returns `(TempDir, PathBuf)`.
pub fn write_key_file(key: &str) -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("jumpcloud-api-key");
    std::fs::write(&path, format!("{key}\n")).unwrap();
    (dir, path)
}

async fn handle(
    State(inner): State<Arc<Mutex<Inner>>>,
    _method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| uri.path().to_owned());

    let hold_pair = {
        let mut guard = inner.lock().unwrap();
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
        let mut guard = inner.lock().unwrap();
        guard.hits.push(path_and_query.clone());
        let sent_org = headers
            .get("x-org-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        guard.seen_org_headers.push(sent_org.clone());
        let sent_key = headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if guard.refuse_all_401 || sent_key != guard.expected_key {
            (
                StatusCode::UNAUTHORIZED,
                json!({ "message": "Unauthorized" }),
                Vec::new(),
            )
        } else if let Some(required_org) = guard.require_org_header.clone()
            && sent_org.as_deref() != Some(required_org.as_str())
        {
            (
                StatusCode::BAD_REQUEST,
                json!({ "message": "x-org-id header required" }),
                Vec::new(),
            )
        } else if let Some(reply) = guard
            .replies
            .get(&path_and_query)
            .or_else(|| guard.replies.get(uri.path()))
            .cloned()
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
