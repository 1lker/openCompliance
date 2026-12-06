//! Opt-in operational Prometheus metrics serving.
//!
//! By default metrics are completely disabled and unreachable from the public listener (`404`).
//! Operators can opt in through a dedicated loopback listener (`OPEN_COMPLIANCE_METRICS_BIND`),
//! optionally protected by a Bearer token file (`OPEN_COMPLIANCE_METRICS_TOKEN_FILE`), or
//! explicitly enable token-protected metrics on the public listener
//! (`OPEN_COMPLIANCE_METRICS_PUBLIC=true` with `OPEN_COMPLIANCE_METRICS_TOKEN_FILE`).
//! Binding to a non-loopback address without a token file is refused at startup.

use std::{
    convert::Infallible,
    fmt,
    future::{Future, Ready, ready},
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use axum::{
    Extension,
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    serve::IncomingStream,
};
use ring::hmac;
use tokio::{net::TcpListener, sync::oneshot, task::JoinHandle};
use tower::Service;

use crate::{
    ApiError, AppState, api_error,
    config::{Lookup, invalid, secret_file, setting},
};
use open_compliance_views::ops_metrics::{CONTENT_TYPE, collect, render};

/// Optional dedicated listener address (for example `127.0.0.1:9090`). Unset disables it.
pub const BIND_SETTING: &str = "OPEN_COMPLIANCE_METRICS_BIND";
/// Optional secret file containing a Bearer token that scrapes must present.
pub const TOKEN_FILE_SETTING: &str = "OPEN_COMPLIANCE_METRICS_TOKEN_FILE";
/// Explicit opt-in (`true`) to expose token-protected metrics at `GET /api/metrics`.
pub const PUBLIC_SETTING: &str = "OPEN_COMPLIANCE_METRICS_PUBLIC";

/// Domain-separation key for constant-time metrics token comparison via HMAC-SHA256.
const TOKEN_DIGEST_KEY: &[u8] = b"open-compliance/metrics-token/v1";

/// Expected Bearer token digest for metrics scrapes. The raw token is never stored after load.
#[derive(Clone)]
pub struct MetricsToken {
    digest: Vec<u8>,
}

impl fmt::Debug for MetricsToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MetricsToken([redacted])")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AuthFailure {
    Required,
    Invalid,
}

fn digest_key() -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, TOKEN_DIGEST_KEY)
}

impl MetricsToken {
    /// Builds a verifier from a raw token string. Rejects empty tokens and control/whitespace
    /// characters so the value is always a valid HTTP Bearer credential.
    pub fn from_secret(token: &str) -> io::Result<Self> {
        if token.is_empty()
            || token
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
        {
            return Err(invalid(TOKEN_FILE_SETTING));
        }
        let digest = hmac::sign(&digest_key(), token.as_bytes())
            .as_ref()
            .to_vec();
        Ok(Self { digest })
    }

    fn verify_headers(&self, headers: &HeaderMap) -> Result<(), AuthFailure> {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let Some(first) = values.next() else {
            return Err(AuthFailure::Required);
        };
        if values.next().is_some() {
            return Err(AuthFailure::Invalid);
        }
        let Some((scheme, credentials)) = first
            .to_str()
            .ok()
            .and_then(|value| value.split_once(' '))
        else {
            return Err(AuthFailure::Invalid);
        };
        if !scheme.eq_ignore_ascii_case("bearer")
            || credentials.is_empty()
            || credentials
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
        {
            return Err(AuthFailure::Invalid);
        }
        hmac::verify(&digest_key(), credentials.as_bytes(), &self.digest)
            .map_err(|_| AuthFailure::Invalid)
    }
}

/// Router extension enabling token-protected `GET /api/metrics` on the public listener.
/// When absent (the default), `GET /api/metrics` returns `404 not_found`.
#[derive(Clone, Debug)]
pub struct PublicMetrics {
    token: Arc<MetricsToken>,
}

impl PublicMetrics {
    pub fn new(token: Arc<MetricsToken>) -> Self {
        Self { token }
    }
}

/// Validated operational metrics configuration read at server startup.
#[derive(Clone, Debug, Default)]
pub struct Settings {
    pub bind: Option<SocketAddr>,
    pub token: Option<Arc<MetricsToken>>,
    pub public_enabled: bool,
}

impl Settings {
    pub fn public_metrics(&self) -> Option<PublicMetrics> {
        if self.public_enabled {
            self.token.clone().map(PublicMetrics::new)
        } else {
            None
        }
    }
}

/// Reads and validates operational metrics settings from the process environment.
pub fn configure(public_demo: bool) -> io::Result<Settings> {
    configure_from(&setting, public_demo)
}

/// Reads and validates operational metrics settings from `lookup`.
pub fn configure_from(lookup: Lookup<'_>, public_demo: bool) -> io::Result<Settings> {
    let bind = lookup(BIND_SETTING)
        .map(|value| {
            value
                .parse::<SocketAddr>()
                .map_err(|_| invalid(BIND_SETTING))
        })
        .transpose()?;

    let public_enabled = match lookup(PUBLIC_SETTING).as_deref() {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => return Err(invalid(PUBLIC_SETTING)),
    };

    let token = if lookup(TOKEN_FILE_SETTING).is_some() {
        let raw = secret_file(lookup, TOKEN_FILE_SETTING)?;
        Some(Arc::new(MetricsToken::from_secret(&raw)?))
    } else {
        None
    };

    if public_enabled && public_demo {
        return Err(io::Error::other(
            "OPEN_COMPLIANCE_METRICS_PUBLIC is unavailable in public demo mode",
        ));
    }
    if public_enabled && token.is_none() {
        return Err(io::Error::other(
            "OPEN_COMPLIANCE_METRICS_PUBLIC requires OPEN_COMPLIANCE_METRICS_TOKEN_FILE",
        ));
    }
    if bind.is_some_and(|address| !address.ip().is_loopback()) && token.is_none() {
        return Err(io::Error::other(
            "OPEN_COMPLIANCE_METRICS_BIND on a non-loopback address requires OPEN_COMPLIANCE_METRICS_TOKEN_FILE",
        ));
    }
    if token.is_some() && bind.is_none() && !public_enabled {
        return Err(io::Error::other(
            "OPEN_COMPLIANCE_METRICS_TOKEN_FILE requires OPEN_COMPLIANCE_METRICS_BIND or OPEN_COMPLIANCE_METRICS_PUBLIC=true",
        ));
    }

    Ok(Settings {
        bind,
        token,
        public_enabled,
    })
}

/// Bound dedicated metrics listener ready to serve `GET /metrics`.
pub struct MetricsListener {
    listener: TcpListener,
    token: Option<Arc<MetricsToken>>,
}

/// Handle to a running background metrics server task.
pub struct RunningMetricsServer {
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl RunningMetricsServer {
    pub async fn shutdown(mut self) {
        if let Some(signal) = self.shutdown.take() {
            let _ = signal.send(());
        }
        let _ = self.task.await;
    }
}

impl MetricsListener {
    /// Binds a dedicated TCP listener for Prometheus scrapes. Refuses non-loopback binds
    /// without a token verifier.
    pub async fn bind(address: SocketAddr, token: Option<Arc<MetricsToken>>) -> io::Result<Self> {
        if !address.ip().is_loopback() && token.is_none() {
            return Err(io::Error::other(
                "OPEN_COMPLIANCE_METRICS_BIND on a non-loopback address requires OPEN_COMPLIANCE_METRICS_TOKEN_FILE",
            ));
        }
        let listener = TcpListener::bind(address).await?;
        Ok(Self { listener, token })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Spawns the dedicated metrics HTTP server in the background with graceful shutdown support.
    pub fn spawn(self, state: AppState) -> RunningMetricsServer {
        let (tx, rx) = oneshot::channel::<()>();
        let service = MakeMetricsService(MetricsService {
            state,
            token: self.token,
        });
        let listener = self.listener;
        let task = tokio::spawn(async move {
            let served = axum::serve(listener, service)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
            if served.is_err() {
                tracing::warn!("Dedicated metrics listener exited with an error");
            }
        });
        RunningMetricsServer {
            shutdown: Some(tx),
            task,
        }
    }
}

/// Public-listener metrics endpoint. Returns `404 not_found` unless explicitly opted in via
/// `OPEN_COMPLIANCE_METRICS_PUBLIC=true` with a token file; when opted in, requires the
/// configured Bearer token and never accepts browser session cookies.
#[utoipa::path(
    get,
    path = "/api/metrics",
    operation_id = "getMetrics",
    responses(
        (status = 200, description = "Operational metrics in Prometheus text exposition format when explicitly enabled on the public listener with a token file", body = String, content_type = "text/plain"),
        (status = 401, description = "A valid metrics bearer token is required", body = ApiError),
        (status = 404, description = "Metrics are disabled on the public listener", body = ApiError),
        (status = 503, description = "Metrics could not be collected", body = ApiError)
    )
)]
pub async fn public_endpoint(
    State(state): State<AppState>,
    public: Option<Extension<PublicMetrics>>,
    headers: HeaderMap,
) -> Response {
    let Some(Extension(public)) = public else {
        return api_error(StatusCode::NOT_FOUND, "not_found").into_response();
    };
    if state.access.public_demo {
        return api_error(StatusCode::NOT_FOUND, "not_found").into_response();
    }
    if let Err(failure) = public.token.verify_headers(&headers) {
        return unauthorized_json(failure);
    }
    render_scrape_response(&state, true).await
}

fn unauthorized_json(failure: AuthFailure) -> Response {
    let code = match failure {
        AuthFailure::Required => "metrics_token_required",
        AuthFailure::Invalid => "metrics_token_invalid",
    };
    let mut response = api_error(StatusCode::UNAUTHORIZED, code).into_response();
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

fn plain_response(status: StatusCode, body: &'static str) -> Response {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

async fn render_scrape_response(state: &AppState, json_errors: bool) -> Response {
    match collect(state).await {
        Ok(snapshot) => {
            let body = render(&snapshot);
            let mut response = Response::new(Body::from(body));
            *response.status_mut() = StatusCode::OK;
            let headers = response.headers_mut();
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(CONTENT_TYPE));
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            headers.insert(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            );
            response
        }
        Err(_) => {
            tracing::warn!("Operational metrics collection failed");
            if json_errors {
                api_error(StatusCode::SERVICE_UNAVAILABLE, "metrics_unavailable").into_response()
            } else {
                plain_response(StatusCode::SERVICE_UNAVAILABLE, "metrics unavailable\n")
            }
        }
    }
}

async fn handle_listener_request(
    state: AppState,
    token: Option<Arc<MetricsToken>>,
    request: Request,
) -> Response {
    if request.uri().path() != "/metrics" {
        return plain_response(StatusCode::NOT_FOUND, "not found\n");
    }
    if *request.method() != Method::GET {
        let mut response = plain_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n");
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET"));
        return response;
    }
    if let Some(expected) = token
        && let Err(failure) = expected.verify_headers(request.headers())
    {
        let body = match failure {
            AuthFailure::Required => "metrics token required\n",
            AuthFailure::Invalid => "metrics token invalid\n",
        };
        let mut response = plain_response(StatusCode::UNAUTHORIZED, body);
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return response;
    }
    render_scrape_response(&state, false).await
}

#[derive(Clone)]
struct MetricsService {
    state: AppState,
    token: Option<Arc<MetricsToken>>,
}

impl Service<Request> for MetricsService {
    type Response = Response;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request) -> Self::Future {
        let state = self.state.clone();
        let token = self.token.clone();
        Box::pin(async move { Ok(handle_listener_request(state, token, request).await) })
    }
}

#[derive(Clone)]
struct MakeMetricsService(MetricsService);

impl<'a> Service<IncomingStream<'a, TcpListener>> for MakeMetricsService {
    type Response = MetricsService;
    type Error = Infallible;
    type Future = Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _target: IncomingStream<'a, TcpListener>) -> Self::Future {
        ready(Ok(self.0.clone()))
    }
}

#[cfg(test)]
mod tests;
