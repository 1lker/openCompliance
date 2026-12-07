//! Synthetic GitLab HTTP and TLS servers for unit and integration tests.
//! Uses `axum::handler::Handler` + `axum::serve` and `rcgen` + `tokio-rustls` for real
//! private-CA TLS verification tests.

use std::{
    collections::{HashMap, HashSet},
    io,
    sync::{Arc, Mutex},
};

use axum::{
    extract::State,
    handler::Handler,
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
use rustls::{
    ServerConfig,
    crypto::ring as rustls_ring,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;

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
    hits: HashMap<String, usize>,
    seen_tokens: Vec<String>,
}

/// Synthetic local GitLab REST v4 server for deterministic tests.
#[derive(Clone)]
pub struct FakeGitLab {
    inner: Arc<Mutex<Inner>>,
    pub origin: String,
}

impl FakeGitLab {
    /// Starts a synthetic GitLab server accepting `token` with default `read_api` metadata.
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
        fake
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
                "scopes": scopes,
                "active": active,
                "revoked": revoked,
                "expires_at": expires_at,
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

    pub fn seen_tokens(&self) -> Vec<String> {
        self.inner.lock().unwrap().seen_tokens.clone()
    }
}

async fn handle_fake_request(
    State(state): State<Arc<Mutex<Inner>>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let mut inner = state.lock().unwrap();
    let path_and_query = uri
        .path_and_query()
        .map_or_else(|| uri.path().to_owned(), |pq| pq.as_str().to_owned());
    let path = uri.path().to_owned();
    *inner.hits.entry(path.clone()).or_insert(0) += 1;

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
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let server_config =
            ServerConfig::builder_with_provider(Arc::new(rustls_ring::default_provider()))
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
    let path = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or_default();
    let path_only = path.split('?').next().unwrap_or_default();
    let token_ok = lines.any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("private-token") && value.trim() == expected_token
        })
    });
    let (status, body) = if !token_ok {
        (401, json!({"message": "401 Unauthorized"}).to_string())
    } else if path_only == "/api/v4/personal_access_tokens/self" {
        (
            200,
            json!({
                "id": 77,
                "name": "self-managed-read-api",
                "scopes": ["read_api"],
                "active": true,
                "revoked": false,
                "expires_at": "2099-12-31"
            })
            .to_string(),
        )
    } else if path_only == "/api/v4/projects/101" {
        (
            200,
            json!({
                "id": 101,
                "path_with_namespace": "corp/platform-api",
                "default_branch": "main",
                "archived": false
            })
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
