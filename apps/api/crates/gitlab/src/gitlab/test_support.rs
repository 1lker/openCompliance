//! Synthetic GitLab HTTP, streaming, and private-CA TLS servers for unit and integration tests.
//! Models realistic GitLab REST API v4 responses (including extra vendor fields on `UserBasic`,
//! `/versions`, `/notes`, `/approvals`, `/approval_state`, `/approval_rules`, `/protected_branches`)
//! and strictly checks HTTP methods and documented query parameters.

use std::{
    collections::{HashMap, HashSet},
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    extract::State,
    handler::Handler,
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
use rustls::{
    ServerConfig,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;
use url::form_urlencoded;

/// The one branch no fake repository has.
pub const MISSING_BRANCH: &str = "no-such-branch";

/// Builds a realistic GitLab REST v4 `UserBasic` JSON object carrying the extra fields live
/// GitLab emits (`state`, `locked`, `avatar_url`, `web_url`, `public_email`).
/// (`https://docs.gitlab.com/api/merge_requests/`, `https://docs.gitlab.com/api/users/`).
pub fn user_basic(id: u64, username: &str, name: &str) -> Value {
    json!({
        "id": id,
        "username": username,
        "name": name,
        "state": "active",
        "locked": false,
        "avatar_url": format!("https://gitlab.example/uploads/-/system/user/avatar/{id}/avatar.png"),
        "web_url": format!("https://gitlab.example/{username}"),
        "public_email": ""
    })
}

/// One synthetic HTTP response served by [`FakeGitLab`].
#[derive(Clone, Debug)]
pub struct FakePage {
    pub status: StatusCode,
    pub body: Value,
    pub headers: Vec<(String, String)>,
}

impl FakePage {
    pub fn ok(body: Value) -> Self {
        Self {
            status: StatusCode::OK,
            body,
            headers: Vec::new(),
        }
    }

    pub fn status(status: StatusCode, body: Value) -> Self {
        Self {
            status,
            body,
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
    expected_token: String,
    force_status: Option<(StatusCode, Value)>,
    allowed_projects: Option<HashSet<i64>>,
    pages: HashMap<String, FakePage>,
    pause_once: HashMap<
        String,
        (
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        ),
    >,
    hits: HashMap<String, usize>,
    requests: Vec<(String, String)>,
    seen_tokens: Vec<String>,
}

/// Synthetic local GitLab REST v4 server for deterministic tests.
#[derive(Clone)]
pub struct FakeGitLab {
    inner: Arc<Mutex<Inner>>,
    pub origin: String,
}

impl FakeGitLab {
    /// Starts a synthetic GitLab server accepting `token` with realistic default `read_api`
    /// metadata and an empty `/api/v4/projects` listing.
    pub async fn start(token: &str) -> Self {
        let inner = Arc::new(Mutex::new(Inner {
            expected_token: token.to_owned(),
            ..Inner::default()
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let app = handle_fake_request.with_state(inner.clone());
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service())
                .await
                .unwrap();
        });
        let fake = Self { inner, origin };
        fake.set_token_self(
            1,
            "open-compliance-read-api",
            &["read_api"],
            Some("2099-12-31"),
            true,
            false,
        );
        fake.set("/api/v4/projects", FakePage::ok(json!([])));
        fake
    }

    pub fn accept_only(&self, token: &str) {
        self.inner.lock().unwrap().expected_token = token.to_owned();
    }

    pub fn set_token_self(
        &self,
        id: i64,
        name: &str,
        scopes: &[&str],
        expires_at: Option<&str>,
        active: bool,
        revoked: bool,
    ) {
        self.set(
            "/api/v4/personal_access_tokens/self",
            FakePage::ok(json!({
                "id": id,
                "name": name,
                "revoked": revoked,
                "created_at": "2026-01-01T00:00:00.000Z",
                "description": "Open Compliance read-only collector token",
                "scopes": scopes,
                "user_id": 42,
                "last_used_at": "2026-12-01T11:00:00.000Z",
                "active": active,
                "expires_at": expires_at,
                "last_used_ips": ["10.0.0.5"]
            })),
        );
    }

    /// Registers a response for an exact path (with or without query string).
    pub fn set(&self, path_or_path_and_query: &str, page: FakePage) {
        self.inner
            .lock()
            .unwrap()
            .pages
            .insert(path_or_path_and_query.to_owned(), page);
    }

    /// Restricts this token to only the listed project IDs; any other `/api/v4/projects/{id}`
    /// request answers `404 Project Not Found`, matching GitLab project-scoped token isolation.
    pub fn restrict_to_projects(&self, project_ids: &[i64]) {
        self.inner.lock().unwrap().allowed_projects = Some(project_ids.iter().copied().collect());
    }

    /// Pauses the next request to `path` until the returned release sender fires, signaling the
    /// returned entered receiver as soon as the request arrives at the fake server.
    pub fn pause_once_on(
        &self,
        path: &str,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        self.inner
            .lock()
            .unwrap()
            .pause_once
            .insert(path.to_owned(), (entered_tx, release_rx));
        (entered_rx, release_tx)
    }

    /// Forces every request to return `status` and `body` (e.g., 401 expired or 429 rate limited).
    pub fn force_response(&self, status: StatusCode, body: Value) {
        self.inner.lock().unwrap().force_status = Some((status, body));
    }

    pub fn clear_forced_response(&self) {
        self.inner.lock().unwrap().force_status = None;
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

    /// Returns total hit count for paths starting with `prefix`.
    pub fn hits_with_prefix(&self, prefix: &str) -> usize {
        self.inner
            .lock()
            .unwrap()
            .hits
            .iter()
            .filter(|(path, _)| path.starts_with(prefix))
            .map(|(_, count)| *count)
            .sum()
    }

    /// Clears recorded hit counters and request log (keeping registered pages).
    pub fn reset_hits(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.hits.clear();
        inner.requests.clear();
    }

    pub fn requests(&self) -> Vec<(String, String)> {
        self.inner.lock().unwrap().requests.clone()
    }

    pub fn seen_tokens(&self) -> Vec<String> {
        self.inner.lock().unwrap().seen_tokens.clone()
    }
}

/// Verifies documented GitLab REST v4 query-parameter contracts on paginated endpoints so
/// regressions in parameter naming or bounds fail tests immediately.
fn validate_gitlab_query(path: &str, query: Option<&str>) -> Result<(), &'static str> {
    let params: HashMap<String, String> = query
        .map(|q| form_urlencoded::parse(q.as_bytes()).into_owned().collect())
        .unwrap_or_default();

    let check_pagination = |params: &HashMap<String, String>| -> Result<(), &'static str> {
        let per_page = params
            .get("per_page")
            .and_then(|v| v.parse::<usize>().ok())
            .ok_or("missing or invalid per_page")?;
        if !(1..=100).contains(&per_page) {
            return Err("per_page must be in 1..=100");
        }
        let page = params
            .get("page")
            .and_then(|v| v.parse::<usize>().ok())
            .ok_or("missing or invalid page")?;
        if page == 0 {
            return Err("page must be >= 1");
        }
        Ok(())
    };

    if path == "/api/v4/projects" {
        if params.get("membership").map(String::as_str) != Some("true") {
            return Err("projects listing must pass membership=true");
        }
        return check_pagination(&params);
    }
    if path.ends_with("/merge_requests") {
        // Allow either the windowed merged-MR listing OR the single-item latest-MR feature probe
        // (`per_page=1&page=1&order_by=updated_at&sort=desc`).
        let is_latest_probe = params.get("per_page").map(String::as_str) == Some("1")
            && params.get("page").map(String::as_str) == Some("1")
            && params.get("order_by").map(String::as_str) == Some("updated_at")
            && params.get("sort").map(String::as_str) == Some("desc")
            && !params.contains_key("state")
            && !params.contains_key("target_branch")
            && !params.contains_key("updated_after");
        if is_latest_probe {
            return check_pagination(&params);
        }
        if params.get("state").map(String::as_str) != Some("merged") {
            return Err("merge_requests listing must pass state=merged");
        }
        if params
            .get("target_branch")
            .is_none_or(|b| b.trim().is_empty())
        {
            return Err("merge_requests listing must pass non-empty target_branch");
        }
        if params
            .get("updated_after")
            .is_none_or(|v| v.trim().is_empty())
        {
            return Err("merge_requests listing must pass updated_after");
        }
        // In the order of the last update, a comment made meanwhile moves an unread one away.
        if params.get("order_by").map(String::as_str) != Some("created_at")
            || params.get("sort").map(String::as_str) != Some("asc")
        {
            return Err("merge_requests listing must pass order_by=created_at&sort=asc");
        }
        return check_pagination(&params);
    }
    if path.ends_with("/notes") {
        if params.get("activity_filter").map(String::as_str) != Some("only_activity") {
            return Err("notes listing must pass activity_filter=only_activity");
        }
        return check_pagination(&params);
    }
    if path.ends_with("/versions")
        || path.ends_with("/protected_branches")
        || path.ends_with("/approval_rules")
        || path.ends_with("/members/all")
    {
        return check_pagination(&params);
    }
    Ok(())
}

async fn handle_fake_request(
    State(state): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let path_and_query = uri
        .path_and_query()
        .map_or_else(|| uri.path().to_owned(), |pq| pq.as_str().to_owned());
    let path = uri.path().to_owned();
    let pause = {
        let mut inner = state.lock().unwrap();
        inner.pause_once.remove(&path)
    };
    if let Some((entered_tx, release_rx)) = pause {
        let _ = entered_tx.send(());
        let _ = release_rx.await;
    }

    let mut inner = state.lock().unwrap();
    *inner.hits.entry(path.clone()).or_insert(0) += 1;
    inner
        .requests
        .push((method.as_str().to_owned(), path_and_query.clone()));

    // The GitLab connector is strictly read-only: reject any non-GET request.
    if method != Method::GET {
        return json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            json!({"message": "405 Method Not Allowed"}),
            &[],
        );
    }

    let presented = headers
        .get("PRIVATE-TOKEN")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    if let Some(token) = &presented {
        inner.seen_tokens.push(token.clone());
    }

    if let Some((status, body)) = inner.force_status.clone() {
        return json_response(status, body, &[]);
    }

    if presented.as_deref() != Some(inner.expected_token.as_str()) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({"message": "401 Unauthorized"}),
            &[],
        );
    }

    if let Err(reason) = validate_gitlab_query(&path, uri.query()) {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({"message": format!("400 Bad Request: {reason}")}),
            &[],
        );
    }

    if let Some(allowed) = &inner.allowed_projects
        && let Some(project_id) = extract_project_id(&path)
        && !allowed.contains(&project_id)
    {
        return json_response(
            StatusCode::NOT_FOUND,
            json!({"message": "404 Project Not Found"}),
            &[],
        );
    }

    let page = inner
        .pages
        .get(&path_and_query)
        .or_else(|| inner.pages.get(&path))
        .cloned();
    // Every branch exists, unless its name says otherwise.
    if page.is_none()
        && let Some((_, branch)) = path.split_once("/repository/branches/")
        && branch != MISSING_BRANCH
    {
        return json_response(StatusCode::OK, json!({"name": branch}), &[]);
    }
    match page {
        Some(page) => json_response(page.status, page.body, &page.headers),
        None => json_response(
            StatusCode::NOT_FOUND,
            json!({"message": "404 Not Found"}),
            &[],
        ),
    }
}

fn extract_project_id(path: &str) -> Option<i64> {
    let rest = path.strip_prefix("/api/v4/projects/")?;
    let segment = rest.split('/').next()?;
    segment.parse::<i64>().ok()
}

fn json_response(status: StatusCode, body: Value, extra_headers: &[(String, String)]) -> Response {
    let mut response = (status, body.to_string()).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    for (name, value) in extra_headers {
        if let (Ok(header_name), Ok(header_value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            response.headers_mut().insert(header_name, header_value);
        }
    }
    response
}

/// Behavior mode for [`FakeRawHttpServer`] to test streaming body caps and mid-body deadlines.
#[derive(Clone, Copy)]
pub enum RawStreamMode {
    /// Sends `200 OK` with `Transfer-Encoding: chunked` (no `Content-Length`) streaming `total_bytes`.
    ChunkedOversized { total_bytes: usize },
    /// Sends `200 OK` headers immediately, writes a tiny partial JSON prefix, then stalls for
    /// `stall_duration` before finishing so body-download deadline enforcement is verified.
    StalledBody { stall_duration: Duration },
}

/// Low-level HTTP/1.1 TCP server for streaming body-cap and body-deadline tests.
pub struct FakeRawHttpServer {
    pub origin: String,
    task: JoinHandle<()>,
}

impl Drop for FakeRawHttpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeRawHttpServer {
    pub async fn start(mode: RawStreamMode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = tcp.read(&mut buf).await;
                    match mode {
                        RawStreamMode::ChunkedOversized { total_bytes } => {
                            let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                            if tcp.write_all(head.as_bytes()).await.is_err() {
                                return;
                            }
                            let chunk = vec![b' '; 64 * 1024];
                            let mut sent = 0usize;
                            while sent < total_bytes {
                                let len = chunk.len().min(total_bytes - sent);
                                let header = format!("{len:x}\r\n");
                                if tcp.write_all(header.as_bytes()).await.is_err()
                                    || tcp.write_all(&chunk[..len]).await.is_err()
                                    || tcp.write_all(b"\r\n").await.is_err()
                                {
                                    return;
                                }
                                sent += len;
                            }
                            let _ = tcp.write_all(b"0\r\n\r\n").await;
                        }
                        RawStreamMode::StalledBody { stall_duration } => {
                            let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{\"id\":1";
                            if tcp.write_all(head.as_bytes()).await.is_err() {
                                return;
                            }
                            let _ = tcp.flush().await;
                            tokio::time::sleep(stall_duration).await;
                            let _ = tcp.write_all(&[b' '; 93]).await;
                        }
                    }
                    let _ = tcp.shutdown().await;
                });
            }
        });
        Self { origin, task }
    }
}

/// Self-managed HTTPS GitLab server signed by a freshly generated private CA certificate.
/// Used to verify that untrusted certificates fail and trusting the private CA succeeds.
pub struct FakeTlsGitLab {
    pub origin: String,
    pub ca_cert_pem: String,
    task: JoinHandle<()>,
}

impl Drop for FakeTlsGitLab {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeTlsGitLab {
    pub async fn start(expected_token: &str) -> Self {
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Open Compliance GitLab Private Test CA");
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_cert_pem = ca_cert.pem();

        let mut leaf_params = CertificateParams::new(Vec::new()).unwrap();
        leaf_params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &Issuer::from_params(&ca_params, &ca_key))
            .unwrap();

        let server_config =
            ServerConfig::builder_with_provider(open_compliance_core::tls_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![leaf_cert.der().clone()],
                    PrivateKeyDer::from(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
                )
                .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("https://{}", listener.local_addr().unwrap());
        let expected = expected_token.to_owned();

        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let expected = expected.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(tcp).await {
                        let _ = serve_tls_http(&mut tls, &expected).await;
                    }
                });
            }
        });

        Self {
            origin,
            ca_cert_pem,
            task,
        }
    }
}

async fn serve_tls_http(
    stream: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    expected_token: &str,
) -> io::Result<()> {
    let mut received = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        let read = stream.read(&mut buf).await?;
        if read == 0 {
            return Ok(());
        }
        received.extend_from_slice(&buf[..read]);
        if let Some(pos) = received.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&received[..head_end]);
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();
    let (path_only, query) = path
        .split_once('?')
        .map_or((path, None), |(p, q)| (p, Some(q)));
    let token_ok = lines.any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("private-token") && value.trim() == expected_token
        })
    });
    let (status, body) = if method != "GET" {
        (
            405,
            json!({"message": "405 Method Not Allowed"}).to_string(),
        )
    } else if !token_ok {
        (401, json!({"message": "401 Unauthorized"}).to_string())
    } else if let Err(reason) = validate_gitlab_query(path_only, query) {
        (
            400,
            json!({"message": format!("400 Bad Request: {reason}")}).to_string(),
        )
    } else if path_only == "/api/v4/personal_access_tokens/self" {
        (
            200,
            json!({
                "id": 77,
                "name": "self-managed-read-api",
                "revoked": false,
                "created_at": "2026-01-01T00:00:00.000Z",
                "scopes": ["read_api"],
                "user_id": 7,
                "active": true,
                "expires_at": "2099-12-31"
            })
            .to_string(),
        )
    } else if path_only == "/api/v4/projects" {
        (
            200,
            json!([{
                "id": 101,
                "path_with_namespace": "corp/platform-api",
                "default_branch": "main",
                "archived": false,
                "visibility": "private"
            }])
            .to_string(),
        )
    } else if path_only == "/api/v4/projects/101" {
        (
            200,
            json!({
                "id": 101,
                "path_with_namespace": "corp/platform-api",
                "default_branch": "main",
                "archived": false,
                "visibility": "private"
            })
            .to_string(),
        )
    } else if path_only == "/api/v4/projects/101/members/all" {
        (
            200,
            json!([
                user_basic(10, "alice", "Alice"),
                user_basic(20, "bob", "Bob"),
            ])
            .to_string(),
        )
    } else {
        (404, json!({"message": "404 Not Found"}).to_string())
    };
    let response = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await
}
