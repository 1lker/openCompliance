//! A synthetic Okta org for tests: a token endpoint that checks the client assertion's shape and
//! grants only the scopes it is told to, and GET listings served from fixtures with `next`
//! links. No test calls a real Okta org.

use std::{
    collections::{BTreeSet, HashMap, VecDeque},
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
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::rules::{Exclusion, SCOPES};

/// One fixture response.
#[derive(Clone)]
pub struct Page {
    pub status: StatusCode,
    pub body: Value,
    /// The path and query of the next page, served from the same org.
    pub next: Option<String>,
    /// Response headers as Okta, or a proxy in front of it, sends them.
    pub headers: Vec<(String, String)>,
    /// When set, `FakeOkta` computes `x-rate-limit-reset` as
    /// `Utc::now().timestamp() + offset_secs` at the moment the response is served.
    pub rate_limit_reset_offset_secs: Option<i64>,
}

impl Page {
    pub fn ok(body: Value) -> Self {
        Self {
            status: StatusCode::OK,
            body,
            next: None,
            headers: Vec::new(),
            rate_limit_reset_offset_secs: None,
        }
    }

    pub fn status(status: StatusCode) -> Self {
        Self {
            status,
            body: json!({"errorCode": "E0000006", "errorSummary": "refused"}),
            next: None,
            headers: Vec::new(),
            rate_limit_reset_offset_secs: None,
        }
    }

    pub fn then(mut self, next: &str) -> Self {
        self.next = Some(next.to_owned());
        self
    }

    /// A response header, sent exactly as given.
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// Sets `x-rate-limit-reset` dynamically when the response is served to
    /// `Utc::now().timestamp() + offset_secs`, avoiding UTC second-boundary races across earlier
    /// requests in the same test.
    pub fn rate_limit_reset_in(mut self, offset_secs: i64) -> Self {
        self.rate_limit_reset_offset_secs = Some(offset_secs);
        self
    }
}

#[derive(Default)]
struct Inner {
    granted: BTreeSet<String>,
    refuse_client: bool,
    /// The status every token request is answered with instead of a token.
    token_status: Option<StatusCode>,
    pages: HashMap<String, Page>,
    /// Queued per-request responses popped before falling back to `pages` (for retry tests).
    queued: HashMap<String, VecDeque<Page>>,
    /// How many times each path and query was requested.
    hits: HashMap<String, usize>,
    /// Every client assertion and access token the org saw, so tests can look for them.
    secrets: Vec<String>,
}

#[derive(Clone)]
pub struct FakeOkta {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

impl FakeOkta {
    /// An org that grants every scope and serves the five-administrator fixture.
    pub async fn start() -> Self {
        let inner = Arc::new(Mutex::new(Inner {
            granted: SCOPES.iter().map(|scope| (*scope).to_owned()).collect(),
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
        let fake = Self { inner, origin };
        fake.northwind();
        fake
    }

    pub fn set(&self, path: &str, page: Page) {
        self.inner
            .lock()
            .unwrap()
            .pages
            .insert(path.to_owned(), page);
    }

    /// Serves `pages` in order on successive requests to `path`, then falls back to `set`.
    pub fn queue(&self, path: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .queued
            .insert(path.to_owned(), VecDeque::from(pages));
    }

    /// Takes a page away: the org answers 404 for it.
    pub fn remove(&self, path: &str) {
        self.inner.lock().unwrap().pages.remove(path);
    }

    /// Makes Northwind a Classic Engine org: it publishes the `v1` pipeline and has no
    /// authenticator enrollments API, so every enrollments path answers 404.
    pub fn classic(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner
            .pages
            .retain(|path, _| !path.ends_with("/authenticator-enrollments"));
        inner.pages.insert(
            ENGINE_PATH.to_owned(),
            Page::ok(json!({"id": "00onorthwind", "pipeline": "v1"})),
        );
    }

    pub fn grant_scope(&self, scope: &str) {
        self.inner.lock().unwrap().granted.insert(scope.to_owned());
    }

    pub fn revoke_scope(&self, scope: &str) {
        self.inner.lock().unwrap().granted.remove(scope);
    }

    /// The token endpoint refuses the client, as Okta does for an expired or removed key.
    pub fn refuse_client(&self) {
        self.inner.lock().unwrap().refuse_client = true;
    }

    /// The token endpoint answers every request with `status`, such as a rate limit.
    pub fn answer_token_requests(&self, status: StatusCode) {
        self.inner.lock().unwrap().token_status = Some(status);
    }

    /// How many times the org was asked for `path`, a path and query.
    pub fn hits(&self, path: &str) -> usize {
        self.inner
            .lock()
            .unwrap()
            .hits
            .get(path)
            .copied()
            .unwrap_or_default()
    }

    pub fn secrets(&self) -> Vec<String> {
        self.inner.lock().unwrap().secrets.clone()
    }

    /// Northwind's org: five administrators.
    /// - Priya Shah holds SUPER_ADMIN directly, has Okta Verify push and the Admin rule asks
    ///   for two factors: enrolled and enforced.
    /// - Marcus Lee holds ORG_ADMIN directly with a TOTP factor, but belongs to the Contractors
    ///   group whose Admin Console rule allows one factor: enrolled only.
    /// - Aiko Tanaka holds APP_ADMIN directly and has no factor: not enrolled.
    /// - Sam Carter holds HELPDESK_ADMIN directly and is deactivated.
    /// - Lena Novak holds USER_ADMIN through the Support admins group, and is outside the roster.
    fn northwind(&self) {
        let user = |id: &str, login: &str, status: &str| json!({"id": id, "status": status, "profile": {"login": login}});
        let role = |kind: &str| json!([{"id": format!("ra{kind}"), "type": kind, "label": kind, "status": "ACTIVE", "assignmentType": "USER"}]);
        let factor = |kind: &str| json!([{"id": "uft1", "factorType": kind, "provider": "OKTA", "status": "ACTIVE"}]);
        let groups = |ids: &[&str]| Value::Array(ids.iter().map(|id| json!({"id": id})).collect());
        self.set(
            ENGINE_PATH,
            Page::ok(json!({"id": "00onorthwind", "pipeline": "idx"})),
        );
        self.set(
            "/api/v1/iam/assignees/users",
            Page::ok(json!({"value": [{"id": PRIYA}, {"id": MARCUS}, {"id": AIKO}]}))
                .then("/api/v1/iam/assignees/users?after=2"),
        );
        self.set(
            "/api/v1/iam/assignees/users?after=2",
            Page::ok(json!({"value": [{"id": SAM}]})),
        );
        self.set(
            &format!("/api/v1/users/{PRIYA}/roles"),
            Page::ok(role("SUPER_ADMIN")),
        );
        self.set(
            &format!("/api/v1/users/{MARCUS}/roles"),
            Page::ok(role("ORG_ADMIN")),
        );
        self.set(
            &format!("/api/v1/users/{AIKO}/roles"),
            Page::ok(role("APP_ADMIN")),
        );
        self.set(
            &format!("/api/v1/users/{SAM}/roles"),
            Page::ok(role("HELPDESK_ADMIN")),
        );
        self.set(
            "/api/v1/groups",
            Page::ok(groups(&[EVERYONE, CONTRACTORS])).then("/api/v1/groups?after=2"),
        );
        self.set(
            "/api/v1/groups?after=2",
            Page::ok(groups(&[SUPPORT_ADMINS])),
        );
        for group in [EVERYONE, CONTRACTORS] {
            self.set(
                &format!("/api/v1/groups/{group}/roles"),
                Page::ok(json!([])),
            );
        }
        self.set(
            &format!("/api/v1/groups/{SUPPORT_ADMINS}/roles"),
            Page::ok(json!([{"id": "rag1", "type": "USER_ADMIN", "label": "Group administrator", "status": "ACTIVE", "assignmentType": "GROUP"}])),
        );
        self.set(
            &format!("/api/v1/groups/{SUPPORT_ADMINS}/users"),
            Page::ok(json!([user(
                LENA,
                "lena.novak@northwind.example",
                "ACTIVE"
            )])),
        );
        for (id, login, status) in [
            (PRIYA, "priya.shah@northwind.example", "ACTIVE"),
            (MARCUS, "marcus.lee@northwind.example", "ACTIVE"),
            (AIKO, "aiko.tanaka@northwind.example", "ACTIVE"),
            (SAM, "sam.carter@northwind.example", "DEPROVISIONED"),
            (LENA, "lena.novak@northwind.example", "ACTIVE"),
        ] {
            self.set(
                &format!("/api/v1/users/{id}"),
                Page::ok(user(id, login, status)),
            );
        }
        self.set(
            &format!("/api/v1/users/{PRIYA}/factors"),
            Page::ok(factor("push")),
        );
        self.set(
            &format!("/api/v1/users/{MARCUS}/factors"),
            Page::ok(factor("token:software:totp")),
        );
        self.set(
            &format!("/api/v1/users/{AIKO}/factors"),
            Page::ok(json!([])),
        );
        self.set(
            &format!("/api/v1/users/{AIKO}/authenticator-enrollments"),
            Page::ok(json!([])),
        );
        self.set(
            &format!("/api/v1/users/{SAM}/factors"),
            Page::ok(factor("push")),
        );
        self.set(
            &format!("/api/v1/users/{LENA}/factors"),
            Page::ok(factor("webauthn")),
        );
        self.set(
            &format!("/api/v1/users/{PRIYA}/groups"),
            Page::ok(groups(&[EVERYONE])),
        );
        self.set(
            &format!("/api/v1/users/{MARCUS}/groups"),
            Page::ok(groups(&[EVERYONE, CONTRACTORS])),
        );
        self.set(
            &format!("/api/v1/users/{AIKO}/groups"),
            Page::ok(groups(&[EVERYONE])),
        );
        self.set(
            &format!("/api/v1/users/{SAM}/groups"),
            Page::ok(groups(&[EVERYONE])),
        );
        self.set(
            &format!("/api/v1/users/{LENA}/groups"),
            Page::ok(groups(&[EVERYONE, SUPPORT_ADMINS])),
        );
        self.set(
            "/api/v1/policies?type=ACCESS_POLICY",
            Page::ok(json!([
                {"id": "rstdashboard1", "name": "Okta Dashboard", "type": "ACCESS_POLICY"},
                {"id": "rstconsole1", "name": "Okta Admin Console", "type": "ACCESS_POLICY"}
            ])),
        );
        self.set(
            "/api/v1/policies/rstdashboard1/app",
            Page::ok(
                json!([{"id": "0oadashboard", "name": "okta_enduser", "label": "Okta Dashboard"}]),
            ),
        );
        self.set(
            "/api/v1/policies/rstconsole1/app",
            Page::ok(
                json!([{"id": "0oaconsole", "name": "saasure", "label": "Okta Admin Console"}]),
            ),
        );
        self.set(
            "/api/v1/policies/rstconsole1/rules",
            Page::ok(json!([
                {
                    "id": "rulcontractors", "name": "Contractors", "status": "ACTIVE", "priority": 0,
                    "conditions": {"people": {"groups": {"include": [CONTRACTORS]}}},
                    "actions": {"appSignOn": {"access": "ALLOW", "verificationMethod": {"type": "ASSURANCE", "factorMode": "1FA"}}}
                },
                {
                    "id": "ruladmins", "name": "Administrators", "status": "ACTIVE", "priority": 1,
                    "actions": {"appSignOn": {"access": "ALLOW", "verificationMethod": {"type": "ASSURANCE", "factorMode": "2FA"}}}
                },
                {
                    "id": "rulcatchall", "name": "Catch-all Rule", "status": "ACTIVE", "priority": 99,
                    "actions": {"appSignOn": {"access": "DENY"}}
                }
            ])),
        );
    }
}

/// Where an org publishes which engine it runs; it needs no token.
pub const ENGINE_PATH: &str = "/.well-known/okta-organization";

pub const PRIYA: &str = "00upriya0shah0000001";
pub const MARCUS: &str = "00umarcus0lee0000002";
pub const AIKO: &str = "00uaiko0tanaka000003";
pub const SAM: &str = "00usam0carter0000004";
pub const LENA: &str = "00ulena0novak0000005";
pub const EVERYONE: &str = "00geveryone000000001";
pub const CONTRACTORS: &str = "00gcontractors000002";
pub const SUPPORT_ADMINS: &str = "00gsupportadmins0003";

/// The roster Northwind's operator confirmed: four of the five administrators.
pub const ROSTER: [&str; 4] = [PRIYA, MARCUS, AIKO, SAM];

/// Lena Novak's exclusion: she covers support while the team hires.
pub fn lena_excluded() -> Exclusion {
    Exclusion {
        user_id: LENA.to_owned(),
        reason: "Covers support until the new hire starts".to_owned(),
        expires_on: chrono::NaiveDate::from_ymd_opt(2999, 1, 31).unwrap(),
    }
}

/// A fresh P-256 private key in a file of its own, with its PEM.
pub fn private_key() -> (tempfile::TempDir, PathBuf, String) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pem = key.serialize_pem();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("okta-service-app.pem");
    std::fs::write(&path, &pem).unwrap();
    (directory, path, pem)
}

async fn handle(
    State(inner): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut inner = inner.lock().unwrap();
    if method == Method::POST && uri.path() == "/oauth2/v1/token" {
        let form: HashMap<String, String> =
            url::form_urlencoded::parse(&body).into_owned().collect();
        let assertion = form.get("client_assertion").cloned().unwrap_or_default();
        let shaped = form.get("grant_type").map(String::as_str) == Some("client_credentials")
            && form.get("client_assertion_type").map(String::as_str)
                == Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
            && assertion.split('.').count() == 3;
        inner.secrets.push(assertion);
        if let Some(status) = inner.token_status {
            return (
                status,
                axum::Json(json!({"error": "temporarily_unavailable"})),
            )
                .into_response();
        }
        if inner.refuse_client || !shaped {
            return (
                StatusCode::UNAUTHORIZED,
                axum::Json(json!({"error": "invalid_client"})),
            )
                .into_response();
        }
        let requested: Vec<String> = form
            .get("scope")
            .map(|scope| scope.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        if requested.iter().any(|scope| !inner.granted.contains(scope)) {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(json!({"error": "invalid_scope"})),
            )
                .into_response();
        }
        let token = format!("fake-token-{}", inner.secrets.len());
        inner.secrets.push(token.clone());
        return axum::Json(json!({
            "token_type": "Bearer",
            "expires_in": 3600,
            "access_token": token,
            "scope": requested.join(" "),
        }))
        .into_response();
    }
    let public = method == Method::GET && uri.path() == ENGINE_PATH;
    let authorized = public
        || headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .is_some_and(|token| {
                token.starts_with("fake-token-") && inner.secrets.iter().any(|seen| seen == token)
            });
    if !authorized {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let key = uri
        .path_and_query()
        .map(|path| path.as_str().to_owned())
        .unwrap_or_default();
    *inner.hits.entry(key.clone()).or_default() += 1;
    let queued = inner.queued.get_mut(&key).and_then(VecDeque::pop_front);
    let Some(page) = queued.or_else(|| inner.pages.get(&key).cloned()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut response = (page.status, axum::Json(page.body)).into_response();
    for (name, value) in &page.headers {
        response.headers_mut().append(
            header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    if let Some(offset_secs) = page.rate_limit_reset_offset_secs {
        let reset = chrono::Utc::now().timestamp().saturating_add(offset_secs);
        response.headers_mut().append(
            header::HeaderName::from_static("x-rate-limit-reset"),
            reset.to_string().parse().unwrap(),
        );
    }
    if let Some(next) = page.next {
        let host = headers
            .get(header::HOST)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        response.headers_mut().insert(
            header::LINK,
            format!("<http://{host}{next}>; rel=\"next\"")
                .parse()
                .unwrap(),
        );
    }
    response
}
