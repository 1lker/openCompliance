//! Synthetic Azure DevOps Services mock HTTP server (`FakeAdo`) for offline unit and
//! integration tests. Never calls real Microsoft endpoints, enforces HTTP methods and required
//! Microsoft Learn query parameters, and serves via a single axum state handler so route-guard
//! source checks remain satisfied.

#[cfg(test)]
use std::time::Duration;
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
};

use axum::{
    body::Bytes,
    extract::State,
    handler::Handler,
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
#[cfg(test)]
use tokio::time::Instant;
use tokio::{net::TcpListener, sync::Notify};
use url::Url;

use super::constants::{ADO_ENTRA_RESOURCE_ID, ADO_ENTRA_SCOPE, CONTINUATION_TOKEN_HEADER};
#[cfg(test)]
use super::{
    auth::{AuthKind, Credentials, SecretMaterial},
    client::{AdoClient, Hosts, RetryBudget},
};

/// The one branch no fake repository has.
pub const MISSING_BRANCH: &str = "no-such-branch";
pub const TEST_TENANT_ID: &str = "11111111-1111-1111-1111-111111111111";
pub const TEST_CLIENT_ID: &str = "22222222-2222-2222-2222-222222222222";
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// One scripted HTTP response returned by [`FakeAdo`].
#[derive(Clone)]
pub struct ScriptedResponse {
    pub status: StatusCode,
    pub body: Vec<u8>,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
}

impl ScriptedResponse {
    pub fn ok_json(body: Value) -> Self {
        Self {
            status: StatusCode::OK,
            body: serde_json::to_vec(&body).expect("json body serializes"),
            content_type: "application/json".to_owned(),
            headers: Vec::new(),
        }
    }

    pub fn raw_json(bytes: Vec<u8>) -> Self {
        Self {
            status: StatusCode::OK,
            body: bytes,
            content_type: "application/json".to_owned(),
            headers: Vec::new(),
        }
    }

    pub fn status_json(status: StatusCode, body: Value) -> Self {
        Self {
            status,
            body: serde_json::to_vec(&body).expect("json body serializes"),
            content_type: "application/json".to_owned(),
            headers: Vec::new(),
        }
    }

    pub fn html(status: StatusCode, html: &str) -> Self {
        Self {
            status,
            body: html.as_bytes().to_vec(),
            content_type: "text/html; charset=utf-8".to_owned(),
            headers: Vec::new(),
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    pub fn continuation(self, token: &str) -> Self {
        self.header(CONTINUATION_TOKEN_HEADER, token)
    }
}

/// One-shot synchronization gate allowing tests to pause a scripted mock request in flight
/// while another concurrent HTTP request executes against PostgreSQL.
#[derive(Clone)]
pub struct HoldGate {
    pub reached: Arc<Notify>,
    pub release: Arc<Notify>,
}

#[derive(Default)]
struct Inner {
    expected_auth: Option<String>,
    token_status: Option<StatusCode>,
    issued_token: String,
    /// Last form payload received at `/oauth2/v2.0/token`.
    last_token_form: Option<HashMap<String, String>>,
    /// Ordered response queue per exact `path?query` (popped first if non-empty).
    queued_exact: HashMap<String, VecDeque<ScriptedResponse>>,
    /// Ordered response queue per path-only (popped next if non-empty).
    queued_path: HashMap<String, VecDeque<ScriptedResponse>>,
    /// Sticky response per exact `path?query`.
    sticky_exact: HashMap<String, ScriptedResponse>,
    /// Sticky response per path-only.
    sticky_path: HashMap<String, ScriptedResponse>,
    /// One-shot hold gates keyed by exact path.
    holds: HashMap<String, HoldGate>,
    /// Request count per path (without query).
    hits_by_path: HashMap<String, usize>,
    /// Full path+query history recorded for assertions.
    requests: Vec<String>,
}

/// Loopback mock server speaking all five Azure DevOps Services REST APIs plus Microsoft Entra
/// client-credentials and IMDS managed-identity token endpoints.
#[derive(Clone)]
pub struct FakeAdo {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

impl FakeAdo {
    pub async fn start() -> Self {
        let inner = Arc::new(Mutex::new(Inner {
            issued_token: "synthetic-ado-bearer-access-token".to_owned(),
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

    #[cfg(test)]
    pub(crate) fn hosts(&self) -> Hosts {
        Hosts::from_single_base(self.origin.clone())
    }

    /// Registers a one-shot hold gate that pauses the next request matching `path` until
    /// `gate.release.notify_one()` is called.
    pub fn hold_path(&self, path: &str) -> HoldGate {
        let gate = HoldGate {
            reached: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
        };
        self.inner
            .lock()
            .unwrap()
            .holds
            .insert(path.to_owned(), gate.clone());
        gate
    }

    pub fn entra_token_url(&self) -> Url {
        self.origin.join("/oauth2/v2.0/token").unwrap()
    }

    pub fn imds_token_url(&self) -> Url {
        self.origin.join("/metadata/identity/oauth2/token").unwrap()
    }

    pub fn set_token_status(&self, status: Option<StatusCode>) {
        self.inner.lock().unwrap().token_status = status;
    }

    pub fn set_path(&self, path: &str, response: ScriptedResponse) {
        self.inner
            .lock()
            .unwrap()
            .sticky_path
            .insert(path.to_owned(), response);
    }

    pub fn enqueue_path(&self, path: &str, response: ScriptedResponse) {
        self.inner
            .lock()
            .unwrap()
            .queued_path
            .entry(path.to_owned())
            .or_default()
            .push_back(response);
    }

    pub fn hits(&self, path: &str) -> usize {
        self.inner
            .lock()
            .unwrap()
            .hits_by_path
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    pub fn recorded_requests(&self) -> Vec<String> {
        self.inner.lock().unwrap().requests.clone()
    }

    pub fn last_token_form(&self) -> Option<HashMap<String, String>> {
        self.inner.lock().unwrap().last_token_form.clone()
    }

    /// Creates a connected [`AdoClient`] pointing at this mock server using `EntraClientSecret`.
    #[cfg(test)]
    pub(crate) async fn client(&self, organization: &str) -> AdoClient {
        self.client_with_budget(
            organization,
            RetryBudget {
                max_retries: 3,
                max_retry_after: Duration::from_secs(30),
                min_backoff: Duration::from_millis(1),
            },
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn client_with_budget(
        &self,
        organization: &str,
        budget: RetryBudget,
    ) -> AdoClient {
        let creds = Credentials {
            auth_kind: AuthKind::EntraClientSecret,
            tenant_id: Some(TEST_TENANT_ID.to_owned()),
            client_id: Some(TEST_CLIENT_ID.to_owned()),
            secret: SecretMaterial::parse("synthetic-client-secret-value"),
            token_endpoint_url: Some(self.entra_token_url()),
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        AdoClient::connect(self.hosts(), organization.to_owned(), &creds, deadline)
            .await
            .expect("FakeAdo connect succeeds")
            .with_retry_budget(budget)
    }
}

fn validate_ado_query(path: &str, query: &HashMap<String, String>) -> Result<(), &'static str> {
    if query.get("api-version").is_none_or(|v| v.trim().is_empty()) {
        return Err("missing required api-version query parameter");
    }
    if path.ends_with("/pullrequests") {
        for required in [
            "searchCriteria.status",
            "searchCriteria.targetRefName",
            "searchCriteria.queryTimeRangeType",
            "searchCriteria.minTime",
            "searchCriteria.maxTime",
            "$top",
        ] {
            if !query.contains_key(required) {
                return Err("missing required pullrequests searchCriteria parameter");
            }
        }
        if query.get("searchCriteria.status").map(String::as_str) != Some("completed") {
            return Err("pullrequests must filter searchCriteria.status=completed");
        }
        if query
            .get("searchCriteria.queryTimeRangeType")
            .map(String::as_str)
            != Some("closed")
        {
            return Err("pullrequests must filter searchCriteria.queryTimeRangeType=closed");
        }
    } else if path.ends_with("/_apis/git/policy/configurations") {
        for required in ["repositoryId", "refName", "policyType"] {
            if !query.contains_key(required) {
                return Err("missing required policy configuration query parameter");
            }
        }
    } else if path.contains("/_apis/graph/memberships/") {
        if query.get("direction").map(String::as_str) != Some("down")
            || query.get("depth").map(String::as_str) != Some("1")
        {
            return Err("graph memberships must request direction=down&depth=1");
        }
    } else if path.ends_with("/alerts")
        && path.contains("/_apis/alert/repositories/")
        && (query.get("criteria.states").map(String::as_str) != Some("active")
            || !query.contains_key("criteria.alertType"))
    {
        return Err("advsec alerts must specify criteria.alertType and criteria.states=active");
    } else if path.ends_with("/_apis/audit/auditlog") {
        if query.get("api-version").map(String::as_str) != Some("7.1-preview.1") {
            return Err("auditlog must request api-version=7.1-preview.1");
        }
        if query.get("batchSize").map(String::as_str) != Some("1") {
            return Err("auditlog enablement probe must request batchSize=1");
        }
        let time = |name: &str| {
            query
                .get(name)
                .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
        };
        if !matches!((time("startTime"), time("endTime")), (Some(start), Some(end))
            if end - start == chrono::Duration::days(8))
        {
            return Err("auditlog enablement probe must ask for the last 8 days only");
        }
    } else if path.ends_with("/_apis/audit/streams")
        && query.get("api-version").map(String::as_str) != Some("7.1-preview.1")
    {
        return Err("audit streams must request api-version=7.1-preview.1");
    }
    Ok(())
}

async fn handle(
    State(state): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri.path().to_owned();
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| path.clone());

    let query: HashMap<String, String> = uri
        .query()
        .map(|q| {
            url::form_urlencoded::parse(q.as_bytes())
                .into_owned()
                .collect()
        })
        .unwrap_or_default();

    let hold_gate = {
        let mut inner = state.lock().unwrap();
        inner.holds.remove(&path)
    };
    if let Some(gate) = hold_gate {
        gate.reached.notify_one();
        gate.release.notified().await;
    }

    let mut inner = state.lock().unwrap();
    inner.requests.push(path_and_query.clone());
    *inner.hits_by_path.entry(path.clone()).or_default() += 1;

    // Microsoft Entra v2.0 client_credentials token endpoint (POST only)
    if path == "/oauth2/v2.0/token" {
        if method != Method::POST {
            return StatusCode::METHOD_NOT_ALLOWED.into_response();
        }
        if let Some(status) = inner.token_status {
            return (status, axum::Json(json!({"error": "invalid_client"}))).into_response();
        }
        let form: HashMap<String, String> =
            url::form_urlencoded::parse(&body).into_owned().collect();
        inner.last_token_form = Some(form.clone());
        let grant_ok = form.get("grant_type").map(String::as_str) == Some("client_credentials");
        let scope_ok = form.get("scope").map(String::as_str) == Some(ADO_ENTRA_SCOPE);
        let secret_ok = form.get("client_secret").is_some_and(|s| !s.is_empty());
        let assertion_ok = form.get("client_assertion").is_some_and(|s| !s.is_empty())
            && form.get("client_assertion_type").map(String::as_str) == Some(ASSERTION_TYPE);
        if !(grant_ok && scope_ok && (secret_ok || assertion_ok)) {
            return (
                StatusCode::UNAUTHORIZED,
                axum::Json(json!({"error": "invalid_client"})),
            )
                .into_response();
        }
        return axum::Json(json!({
            "token_type": "Bearer",
            "expires_in": 3600,
            "access_token": inner.issued_token,
        }))
        .into_response();
    }

    // Azure IMDS managed identity token endpoint (GET only + Metadata: true)
    if path == "/metadata/identity/oauth2/token" {
        if method != Method::GET {
            return StatusCode::METHOD_NOT_ALLOWED.into_response();
        }
        if let Some(status) = inner.token_status {
            return (status, axum::Json(json!({"error": "invalid_client"}))).into_response();
        }
        let has_metadata = headers
            .get("metadata")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let resource_ok = query.get("resource").map(String::as_str) == Some(ADO_ENTRA_RESOURCE_ID);
        let api_version_ok = query.get("api-version").map(String::as_str) == Some("2018-02-01");
        if !(has_metadata && resource_ok && api_version_ok) {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(json!({"error": "invalid_request"})),
            )
                .into_response();
        }
        return axum::Json(json!({
            "token_type": "Bearer",
            "access_token": inner.issued_token,
        }))
        .into_response();
    }

    // Every Azure DevOps REST API endpoint called by this connector is strictly read-only GET.
    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }

    // Verify required Microsoft Learn query parameters on every ADO endpoint.
    if let Err(reason) = validate_ado_query(&path, &query) {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"message": reason})),
        )
            .into_response();
    }

    // Verify Authorization header when configured.
    if let Some(ref expected) = inner.expected_auth {
        let actual = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        if actual != Some(expected.as_str()) {
            return StatusCode::UNAUTHORIZED.into_response();
        }
    }

    // Resolve response: queued exact -> queued path -> sticky exact -> sticky path -> 404
    let scripted = inner
        .queued_exact
        .get_mut(&path_and_query)
        .and_then(VecDeque::pop_front)
        .or_else(|| {
            inner
                .queued_path
                .get_mut(&path)
                .and_then(VecDeque::pop_front)
        })
        .or_else(|| inner.sticky_exact.get(&path_and_query).cloned())
        .or_else(|| inner.sticky_path.get(&path).cloned());

    // Every branch exists, unless its name says otherwise. The filter is a prefix.
    if scripted.is_none()
        && path.ends_with("/refs")
        && let Some(filter) = query.get("filter")
    {
        let name = if filter.ends_with(MISSING_BRANCH) {
            format!("refs/{filter}-2")
        } else {
            format!("refs/{filter}")
        };
        return axum::Json(json!({"count": 1, "value": [{"name": name}]})).into_response();
    }

    let Some(spec) = scripted else {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(json!({"message": "resource not found"})),
        )
            .into_response();
    };

    let mut response = Response::builder()
        .status(spec.status)
        .header(header::CONTENT_TYPE, spec.content_type)
        .body(axum::body::Body::from(spec.body))
        .unwrap();
    for (name, value) in spec.headers {
        response.headers_mut().append(
            header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    response
}
