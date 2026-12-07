//! Synthetic Bitbucket Cloud REST 2.0 server and fixtures for unit and integration tests.
//!
//! Serves read-only paginated JSON envelopes (`values` + `next`), enforces scoped API token
//! authentication (Bearer or Basic), simulates 401/403 (missing scope vs non-admin)/429
//! (`X-RateLimit-*` headers), and records every HTTP method so tests can prove zero writes.

use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, Mutex},
};

use axum::{
    extract::State,
    handler::Handler,
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, NaiveDate, Utc};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::{
    client::{ApiToken, BitbucketClient},
    constants::{
        HEADER_RATELIMIT_LIMIT, HEADER_RATELIMIT_NEARLIMIT, HEADER_RATELIMIT_RESOURCE,
        REQUIRED_SCOPES, SCOPE_PULLREQUEST_READ, SCOPE_REPOSITORY_READ, SCOPE_WORKSPACE_READ,
    },
    rules::{
        ACCOUNTS_LINKED_PARAMETERS, APPROVALS_REQUIRED_PARAMETERS, APPROVALS_REQUIRED_TO_MERGE,
        APPROVED_PUBLIC_REPOSITORIES, APPROVED_SERVICE_ACCOUNTS, APPROVED_WORKSPACE_ADMINS,
        BRANCH_RESTRICTED_PARAMETERS, EMERGENCY_TITLE_MARKER, MANUAL_EVIDENCE_PERIOD_DAYS,
        MERGED_PR_PARAMETERS, ManualEvidenceRecord, PRODUCTION_BRANCH_RESTRICTED,
        REPOSITORY_VISIBILITY_PARAMETERS, RETROSPECTIVE_WINDOW_DAYS, RepositoryDecision,
        RetrospectiveApprovalRecord, RuleSettings, StoredRepositoryDecision,
        WORKSPACE_2FA_PARAMETERS, WORKSPACE_2FA_REQUIRED, WORKSPACE_ADMINS_PARAMETERS,
    },
};
use crate::{
    connector_contract::{Outcome, Provider},
    hr_roster,
    test_settings::{Parameter, Settings, Value as SettingValue},
};

pub const TEST_WORKSPACE_ID: &str = "ws-northwind";
pub const TEST_BB_WORKSPACE: &str = "northwind";
pub const TEST_TOKEN: &str = "bb-synthetic-scoped-token-do-not-leak-9f8e7d";
pub const TEST_ACCOUNT_EMAIL: &str = "compliance-bot@northwind.example";

pub const REPO_CORE_UUID: &str = "{11111111-1111-1111-1111-111111111111}";
pub const REPO_DOCS_UUID: &str = "{22222222-2222-2222-2222-222222222222}";
pub const REPO_SANDBOX_UUID: &str = "{33333333-3333-3333-3333-333333333333}";

pub const USER_ANA_UUID: &str = "{aaaa0001-0000-0000-0000-000000000001}";
pub const USER_BEN_UUID: &str = "{bbbb0002-0000-0000-0000-000000000002}";
pub const USER_CLEO_UUID: &str = "{cccc0003-0000-0000-0000-000000000003}";
pub const USER_BOT_UUID: &str = "{dddd0004-0000-0000-0000-000000000004}";

/// One synthetic HTTP response served by [`FakeBitbucket`].
#[derive(Clone)]
pub struct Page {
    pub status: StatusCode,
    pub body: Value,
    /// Relative path + query of the next page (written into JSON `"next"` with `http://{host}`).
    pub next: Option<String>,
    pub headers: Vec<(String, String)>,
}

impl Page {
    pub fn ok(body: Value) -> Self {
        Self {
            status: StatusCode::OK,
            body,
            next: None,
            headers: Vec::new(),
        }
    }

    pub fn status(status: StatusCode, body: Value) -> Self {
        Self {
            status,
            body,
            next: None,
            headers: Vec::new(),
        }
    }

    pub fn then(mut self, next: &str) -> Self {
        self.next = Some(next.to_owned());
        self
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }
}

struct Inner {
    expected_token: String,
    expected_email: Option<String>,
    refuse_token: bool,
    granted_scopes: BTreeSet<String>,
    workspace_admin: bool,
    pages: HashMap<String, Page>,
    hits: HashMap<String, usize>,
    methods: Vec<String>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            expected_token: TEST_TOKEN.to_owned(),
            expected_email: None,
            refuse_token: false,
            granted_scopes: REQUIRED_SCOPES.iter().map(|s| (*s).to_owned()).collect(),
            workspace_admin: true,
            pages: HashMap::new(),
            hits: HashMap::new(),
            methods: Vec::new(),
        }
    }
}

/// Synthetic Bitbucket Cloud REST 2.0 server bound to loopback.
#[derive(Clone)]
pub struct FakeBitbucket {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

impl FakeBitbucket {
    /// Starts a synthetic server preloaded with Northwind's baseline passing workspace fixture.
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
        let fake = Self { inner, origin };
        fake.seed_northwind();
        fake
    }

    pub fn client(&self) -> BitbucketClient {
        BitbucketClient::new(self.origin.clone()).unwrap()
    }

    pub fn token(&self) -> ApiToken {
        ApiToken::parse(TEST_TOKEN).unwrap()
    }

    pub fn set(&self, path_and_query: &str, page: Page) {
        self.inner
            .lock()
            .unwrap()
            .pages
            .insert(path_and_query.to_owned(), page);
    }

    pub fn remove(&self, path_and_query: &str) {
        self.inner.lock().unwrap().pages.remove(path_and_query);
    }

    pub fn require_basic_email(&self, email: &str) {
        self.inner.lock().unwrap().expected_email = Some(email.to_owned());
    }

    pub fn refuse_token(&self) {
        self.inner.lock().unwrap().refuse_token = true;
    }

    pub fn revoke_scope(&self, scope: &str) {
        self.inner.lock().unwrap().granted_scopes.remove(scope);
    }

    pub fn set_workspace_admin(&self, is_admin: bool) {
        self.inner.lock().unwrap().workspace_admin = is_admin;
    }

    pub fn hits(&self, path_and_query: &str) -> usize {
        self.inner
            .lock()
            .unwrap()
            .hits
            .get(path_and_query)
            .copied()
            .unwrap_or_default()
    }

    pub fn methods(&self) -> Vec<String> {
        self.inner.lock().unwrap().methods.clone()
    }

    /// Configures a 429 Too Many Requests response with Bitbucket `X-RateLimit-*` headers on `path`.
    pub fn rate_limit(
        &self,
        path_and_query: &str,
        limit: &str,
        resource: &str,
        near_limit: bool,
        retry_after_secs: u64,
    ) {
        self.set(
            path_and_query,
            Page::status(
                StatusCode::TOO_MANY_REQUESTS,
                json!({"error": {"message": "Rate limit for this resource has been exceeded"}}),
            )
            .header(HEADER_RATELIMIT_LIMIT, limit)
            .header(HEADER_RATELIMIT_RESOURCE, resource)
            .header(
                HEADER_RATELIMIT_NEARLIMIT,
                if near_limit { "true" } else { "false" },
            )
            .header("retry-after", &retry_after_secs.to_string()),
        );
    }

    /// Baseline healthy Bitbucket Cloud workspace:
    /// - Workspace `northwind` ("Northwind Engineering")
    /// - 2 paginated pages of repositories: `core-api` (private), `public-docs` (public), `sandbox` (private)
    /// - 1 passing merged PR (#101) into `main` on `core-api` (independent approval after last change)
    /// - 2 paginated pages of workspace members: Ana, Ben, and Compliance Bot (all with 2SV on)
    /// - Workspace permissions: Ana = owner, Ben = member, Bot = owner
    fn seed_northwind(&self) {
        self.set(
            "/2.0/workspaces/northwind",
            Page::ok(json!({
                "uuid": "{99999999-9999-9999-9999-999999999999}",
                "slug": "northwind",
                "name": "Northwind Engineering"
            })),
        );
        self.set(
            "/2.0/repositories/northwind?pagelen=100",
            Page::ok(json!({
                "values": [
                    {
                        "uuid": REPO_CORE_UUID,
                        "slug": "core-api",
                        "full_name": "northwind/core-api",
                        "is_private": true,
                        "mainbranch": {"name": "main"},
                        "updated_on": "2026-12-01T10:00:00Z"
                    },
                    {
                        "uuid": REPO_DOCS_UUID,
                        "slug": "public-docs",
                        "full_name": "northwind/public-docs",
                        "is_private": false,
                        "mainbranch": {"name": "main"},
                        "updated_on": "2026-12-01T10:00:00Z"
                    }
                ]
            }))
            .then("/2.0/repositories/northwind?pagelen=100&page=2"),
        );
        self.set(
            "/2.0/repositories/northwind?pagelen=100&page=2",
            Page::ok(json!({
                "values": [
                    {
                        "uuid": REPO_SANDBOX_UUID,
                        "slug": "sandbox",
                        "full_name": "northwind/sandbox",
                        "is_private": true,
                        "mainbranch": {"name": "main"},
                        "updated_on": "2026-12-01T10:00:00Z"
                    }
                ]
            })),
        );

        // Default passing PR #101 on core-api, and 0 merged PRs on public-docs.
        self.set(
            "/2.0/repositories/northwind/core-api/pullrequests?state=MERGED&pagelen=100",
            Page::ok(json!({
                "values": [
                    {
                        "id": 101,
                        "title": "Add invoice pagination",
                        "destination": {"branch": {"name": "main"}}
                    }
                ]
            })),
        );
        self.set(
            "/2.0/repositories/northwind/core-api/pullrequests/101",
            Page::ok(json!({
                "id": 101,
                "title": "Add invoice pagination",
                "state": "MERGED",
                "author": {"uuid": USER_ANA_UUID, "display_name": "Ana Silva"},
                "destination": {
                    "branch": {"name": "main"},
                    "commit": {"hash": "111111111111"}
                },
                "merge_commit": {"hash": "999999999999"},
                "closed_by": {"uuid": USER_ANA_UUID, "display_name": "Ana Silva"},
                "created_on": "2026-12-01T09:00:00Z",
                "updated_on": "2026-12-01T12:00:00Z",
                "participants": [
                    {
                        "user": {"uuid": USER_BEN_UUID, "display_name": "Ben Park"},
                        "role": "REVIEWER",
                        "approved": true,
                        "state": "approved",
                        "participated_on": "2026-12-01T11:00:00Z"
                    }
                ]
            })),
        );
        self.set(
            "/2.0/repositories/northwind/core-api/pullrequests/101/activity?pagelen=100",
            Page::ok(json!({
                "values": [
                    {
                        "update": {
                            "date": "2026-12-01T09:00:00Z",
                            "state": "OPEN",
                            "title": "Add invoice pagination",
                            "author": {"uuid": USER_ANA_UUID},
                            "source": {"commit": {"hash": "aaaa1111aaaa"}, "branch": {"name": "feat/invoices"}},
                            "destination": {"commit": {"hash": "111111111111"}, "branch": {"name": "main"}}
                        }
                    },
                    {
                        "update": {
                            "date": "2026-12-01T10:00:00Z",
                            "state": "OPEN",
                            "title": "Add invoice pagination",
                            "author": {"uuid": USER_ANA_UUID},
                            "source": {"commit": {"hash": "bbbb2222bbbb"}, "branch": {"name": "feat/invoices"}},
                            "destination": {"commit": {"hash": "111111111111"}, "branch": {"name": "main"}}
                        }
                    },
                    {
                        "approval": {
                            "date": "2026-12-01T11:00:00Z",
                            "user": {"uuid": USER_BEN_UUID, "display_name": "Ben Park"}
                        }
                    },
                    {
                        "update": {
                            "date": "2026-12-01T12:00:00Z",
                            "state": "MERGED",
                            "title": "Add invoice pagination",
                            "author": {"uuid": USER_ANA_UUID},
                            "source": {"commit": {"hash": "bbbb2222bbbb"}, "branch": {"name": "feat/invoices"}},
                            "destination": {"commit": {"hash": "111111111111"}, "branch": {"name": "main"}}
                        }
                    }
                ]
            })),
        );
        self.set(
            "/2.0/repositories/northwind/public-docs/pullrequests?state=MERGED&pagelen=100",
            Page::ok(json!({"values": []})),
        );

        // Paginated workspace members with email expansion.
        self.set(
            "/2.0/workspaces/northwind/members?pagelen=100&fields=%2Bvalues.user.email",
            Page::ok(json!({
                "values": [
                    {
                        "user": {
                            "uuid": USER_ANA_UUID,
                            "account_id": "acct-ana",
                            "display_name": "Ana Silva",
                            "email": "ana@northwind.example"
                        }
                    },
                    {
                        "user": {
                            "uuid": USER_BEN_UUID,
                            "account_id": "acct-ben",
                            "display_name": "Ben Park",
                            "email": "ben@northwind.example"
                        }
                    }
                ]
            }))
            .then(
                "/2.0/workspaces/northwind/members?pagelen=100&fields=%2Bvalues.user.email&page=2",
            ),
        );
        self.set(
            "/2.0/workspaces/northwind/members?pagelen=100&fields=%2Bvalues.user.email&page=2",
            Page::ok(json!({
                "values": [
                    {
                        "user": {
                            "uuid": USER_BOT_UUID,
                            "account_id": "acct-bot",
                            "display_name": "Compliance Bot",
                            "email": TEST_ACCOUNT_EMAIL
                        }
                    }
                ]
            })),
        );

        // Workspace permissions (owners & members).
        self.set(
            "/2.0/workspaces/northwind/permissions?pagelen=100",
            Page::ok(json!({
                "values": [
                    {
                        "user": {"uuid": USER_ANA_UUID, "display_name": "Ana Silva"},
                        "permission": "owner"
                    },
                    {
                        "user": {"uuid": USER_BEN_UUID, "display_name": "Ben Park"},
                        "permission": "member"
                    },
                    {
                        "user": {"uuid": USER_BOT_UUID, "display_name": "Compliance Bot"},
                        "permission": "owner"
                    }
                ]
            })),
        );

        // Repository permissions exposing has_2fa_enabled for every member.
        self.set(
            "/2.0/workspaces/northwind/permissions/repositories?pagelen=100",
            Page::ok(json!({
                "values": [
                    {
                        "user": {"uuid": USER_ANA_UUID, "display_name": "Ana Silva", "has_2fa_enabled": true},
                        "repository": {"full_name": "northwind/core-api"},
                        "permission": "admin"
                    },
                    {
                        "user": {"uuid": USER_BEN_UUID, "display_name": "Ben Park", "has_2fa_enabled": true},
                        "repository": {"full_name": "northwind/core-api"},
                        "permission": "write"
                    },
                    {
                        "user": {"uuid": USER_BOT_UUID, "display_name": "Compliance Bot", "has_2fa_enabled": true},
                        "repository": {"full_name": "northwind/core-api"},
                        "permission": "read"
                    }
                ]
            })),
        );
    }
}

fn required_scope_for(path: &str) -> (&'static str, bool) {
    if path.contains("/pullrequests") {
        (SCOPE_PULLREQUEST_READ, false)
    } else if path.contains("/permissions/repositories") {
        (SCOPE_REPOSITORY_READ, true)
    } else if path.starts_with("/2.0/repositories/") {
        (SCOPE_REPOSITORY_READ, false)
    } else if path.ends_with("/permissions") {
        (SCOPE_WORKSPACE_READ, true)
    } else {
        (SCOPE_WORKSPACE_READ, false)
    }
}

fn authorized(headers: &HeaderMap, inner: &Inner) -> bool {
    if inner.refuse_token {
        return false;
    }
    let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    if let Some(expected_email) = &inner.expected_email {
        let expected = format!(
            "Basic {}",
            STANDARD.encode(format!("{expected_email}:{}", inner.expected_token))
        );
        return raw == expected;
    }
    if raw == format!("Bearer {}", inner.expected_token) {
        return true;
    }
    if let Some(encoded) = raw.strip_prefix("Basic ")
        && let Ok(decoded) = STANDARD.decode(encoded)
        && let Ok(pair) = std::str::from_utf8(&decoded)
        && let Some((_, password)) = pair.split_once(':')
    {
        return password == inner.expected_token;
    }
    false
}

async fn handle(
    State(inner): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let mut guard = inner.lock().unwrap();
    guard.methods.push(method.as_str().to_owned());
    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    if !authorized(&headers, &guard) {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({"error": {"message": "Invalid or expired API token"}})),
        )
            .into_response();
    }
    let path = uri.path();
    let (needed_scope, admin_gated) = required_scope_for(path);
    if !guard.granted_scopes.contains(needed_scope) {
        let granted: Vec<String> = guard.granted_scopes.iter().cloned().collect();
        return (
            StatusCode::FORBIDDEN,
            axum::Json(json!({
                "error": {
                    "message": "Your credentials lack one or more privilege scopes.",
                    "detail": {
                        "required": [needed_scope],
                        "granted": granted
                    }
                }
            })),
        )
            .into_response();
    }
    if admin_gated && !guard.workspace_admin {
        return (
            StatusCode::FORBIDDEN,
            axum::Json(json!({
                "error": {
                    "message": "Access denied. You must be an administrator of this workspace."
                }
            })),
        )
            .into_response();
    }

    let key = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_default();
    *guard.hits.entry(key.clone()).or_default() += 1;
    let Some(page) = guard.pages.get(&key).cloned() else {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(json!({"error": {"message": "Resource not found"}})),
        )
            .into_response();
    };
    let mut body = page.body;
    if let Some(next) = page.next {
        let host = headers
            .get(header::HOST)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        if let Some(object) = body.as_object_mut() {
            let next_url = if next.starts_with("http://") || next.starts_with("https://") {
                next
            } else {
                format!("http://{host}{next}")
            };
            object.insert("next".to_owned(), Value::String(next_url));
        }
    }
    let mut response = (page.status, axum::Json(body)).into_response();
    for (name, value) in &page.headers {
        response.headers_mut().append(
            header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    response
}

/// Applies `param.normalized(value)` onto `settings` so fixture settings always satisfy
/// `Settings::conforms`.
pub fn with_param(settings: Settings, param: &Parameter, value: SettingValue) -> Settings {
    settings.with(param.key, param.normalized(value))
}

/// Fully configured Bitbucket rule settings for Northwind's passing baseline.
pub fn northwind_settings() -> RuleSettings {
    let merged_pr = with_param(
        with_param(
            Settings::defaults(MERGED_PR_PARAMETERS.parameters),
            &EMERGENCY_TITLE_MARKER,
            SettingValue::Label {
                label: "[EMERGENCY]".to_owned(),
            },
        ),
        &RETROSPECTIVE_WINDOW_DAYS,
        SettingValue::Days { days: 7 },
    );
    let branch_restricted = with_param(
        Settings::defaults(BRANCH_RESTRICTED_PARAMETERS.parameters),
        &MANUAL_EVIDENCE_PERIOD_DAYS,
        SettingValue::Days { days: 90 },
    );
    let approvals_required = with_param(
        Settings::defaults(APPROVALS_REQUIRED_PARAMETERS.parameters),
        &MANUAL_EVIDENCE_PERIOD_DAYS,
        SettingValue::Days { days: 90 },
    );
    let workspace_2fa = with_param(
        Settings::defaults(WORKSPACE_2FA_PARAMETERS.parameters),
        &MANUAL_EVIDENCE_PERIOD_DAYS,
        SettingValue::Days { days: 90 },
    );
    let workspace_admins = with_param(
        Settings::defaults(WORKSPACE_ADMINS_PARAMETERS.parameters),
        &APPROVED_WORKSPACE_ADMINS,
        SettingValue::Names {
            names: vec![USER_ANA_UUID.to_owned(), USER_BOT_UUID.to_owned()],
        },
    );
    let accounts_linked = with_param(
        Settings::defaults(ACCOUNTS_LINKED_PARAMETERS.parameters),
        &APPROVED_SERVICE_ACCOUNTS,
        SettingValue::Names {
            names: vec![USER_BOT_UUID.to_owned()],
        },
    );
    let repository_visibility = with_param(
        Settings::defaults(REPOSITORY_VISIBILITY_PARAMETERS.parameters),
        &APPROVED_PUBLIC_REPOSITORIES,
        SettingValue::Names {
            names: vec!["northwind/public-docs".to_owned()],
        },
    );
    RuleSettings {
        merged_pr,
        branch_restricted,
        approvals_required,
        workspace_2fa,
        workspace_admins,
        accounts_linked,
        repository_visibility,
    }
}

/// Stored repository selections matching Northwind's baseline (2 selected, 1 out of scope).
pub fn northwind_stored_repositories() -> Vec<StoredRepositoryDecision> {
    vec![
        StoredRepositoryDecision {
            repository_uuid: REPO_CORE_UUID.to_owned(),
            slug: "core-api".to_owned(),
            full_name: "northwind/core-api".to_owned(),
            main_branch: Some("main".to_owned()),
            production_branch: Some("main".to_owned()),
            is_private: true,
            accessible: true,
            decision: Some(RepositoryDecision::Selected),
            decided_name: Some("northwind/core-api".to_owned()),
            out_of_scope_reason: None,
        },
        StoredRepositoryDecision {
            repository_uuid: REPO_DOCS_UUID.to_owned(),
            slug: "public-docs".to_owned(),
            full_name: "northwind/public-docs".to_owned(),
            main_branch: Some("main".to_owned()),
            production_branch: Some("main".to_owned()),
            is_private: false,
            accessible: true,
            decision: Some(RepositoryDecision::Selected),
            decided_name: Some("northwind/public-docs".to_owned()),
            out_of_scope_reason: None,
        },
        StoredRepositoryDecision {
            repository_uuid: REPO_SANDBOX_UUID.to_owned(),
            slug: "sandbox".to_owned(),
            full_name: "northwind/sandbox".to_owned(),
            main_branch: Some("main".to_owned()),
            production_branch: None,
            is_private: true,
            accessible: true,
            decision: Some(RepositoryDecision::OutOfScope),
            decided_name: Some("northwind/sandbox".to_owned()),
            out_of_scope_reason: Some("Internal prototype; no production code".to_owned()),
        },
    ]
}

/// Complete HR roster containing active employees Ana and Ben, plus leaver Cleo.
pub fn northwind_hr_roster(as_of: DateTime<Utc>) -> hr_roster::Recorded {
    hr_roster::Recorded {
        provider: Provider::Rippling,
        roster: hr_roster::Roster {
            as_of,
            complete: true,
            people: vec![
                hr_roster::Person {
                    id: "emp-ana".to_owned(),
                    status: hr_roster::Status::Active,
                    source_status: "ACTIVE".to_owned(),
                    start_date: NaiveDate::from_ymd_opt(2024, 1, 10),
                    end_date: None,
                    work_email: Some("ana@northwind.example".to_owned()),
                    manager_id: None,
                    department: Some("Engineering".to_owned()),
                    title: Some("Staff Engineer".to_owned()),
                },
                hr_roster::Person {
                    id: "emp-ben".to_owned(),
                    status: hr_roster::Status::Active,
                    source_status: "ACTIVE".to_owned(),
                    start_date: NaiveDate::from_ymd_opt(2024, 6, 1),
                    end_date: None,
                    work_email: Some("ben@northwind.example".to_owned()),
                    manager_id: Some("emp-ana".to_owned()),
                    department: Some("Engineering".to_owned()),
                    title: Some("Engineer".to_owned()),
                },
                hr_roster::Person {
                    id: "emp-cleo".to_owned(),
                    status: hr_roster::Status::Leaver,
                    source_status: "TERMINATED".to_owned(),
                    start_date: NaiveDate::from_ymd_opt(2023, 3, 1),
                    end_date: NaiveDate::from_ymd_opt(2026, 10, 31),
                    work_email: Some("cleo@northwind.example".to_owned()),
                    manager_id: Some("emp-ana".to_owned()),
                    department: Some("Engineering".to_owned()),
                    title: Some("Former Engineer".to_owned()),
                },
            ],
        },
    }
}

/// Current manual evidence records covering all 3 admin-only Bitbucket tests for Northwind.
pub fn northwind_manual_evidence(
    today: NaiveDate,
    now: DateTime<Utc>,
) -> Vec<ManualEvidenceRecord> {
    vec![
        ManualEvidenceRecord {
            id: 1,
            rule_id: PRODUCTION_BRANCH_RESTRICTED.id.to_owned(),
            target_id: REPO_CORE_UUID.to_owned(),
            target_name: "northwind/core-api".to_owned(),
            production_branch: Some("main".to_owned()),
            evidence_document_id: Some(10),
            title: "core-api branch restrictions screenshot".to_owned(),
            evidence_date: today,
            custodian_ref: "doc:10".to_owned(),
            digest: "sha256:1111aaaa".to_owned(),
            outcome: Outcome::Passed,
            notes: Some("Verified main branch restriction screenshot".to_owned()),
            recorded_by_member_id: "operator-1".to_owned(),
            recorded_at: now,
        },
        ManualEvidenceRecord {
            id: 2,
            rule_id: APPROVALS_REQUIRED_TO_MERGE.id.to_owned(),
            target_id: REPO_CORE_UUID.to_owned(),
            target_name: "northwind/core-api".to_owned(),
            production_branch: Some("main".to_owned()),
            evidence_document_id: Some(11),
            title: "core-api merge checks screenshot".to_owned(),
            evidence_date: today,
            custodian_ref: "doc:11".to_owned(),
            digest: "sha256:2222bbbb".to_owned(),
            outcome: Outcome::Passed,
            notes: Some("1 minimum approval enforced on main".to_owned()),
            recorded_by_member_id: "operator-1".to_owned(),
            recorded_at: now,
        },
        ManualEvidenceRecord {
            id: 3,
            rule_id: PRODUCTION_BRANCH_RESTRICTED.id.to_owned(),
            target_id: REPO_DOCS_UUID.to_owned(),
            target_name: "northwind/public-docs".to_owned(),
            production_branch: Some("main".to_owned()),
            evidence_document_id: Some(12),
            title: "public-docs branch restrictions screenshot".to_owned(),
            evidence_date: today,
            custodian_ref: "doc:12".to_owned(),
            digest: "sha256:3333cccc".to_owned(),
            outcome: Outcome::Passed,
            notes: None,
            recorded_by_member_id: "operator-1".to_owned(),
            recorded_at: now,
        },
        ManualEvidenceRecord {
            id: 4,
            rule_id: APPROVALS_REQUIRED_TO_MERGE.id.to_owned(),
            target_id: REPO_DOCS_UUID.to_owned(),
            target_name: "northwind/public-docs".to_owned(),
            production_branch: Some("main".to_owned()),
            evidence_document_id: Some(13),
            title: "public-docs merge checks screenshot".to_owned(),
            evidence_date: today,
            custodian_ref: "doc:13".to_owned(),
            digest: "sha256:4444dddd".to_owned(),
            outcome: Outcome::Passed,
            notes: None,
            recorded_by_member_id: "operator-1".to_owned(),
            recorded_at: now,
        },
        ManualEvidenceRecord {
            id: 5,
            rule_id: WORKSPACE_2FA_REQUIRED.id.to_owned(),
            target_id: TEST_BB_WORKSPACE.to_owned(),
            target_name: TEST_BB_WORKSPACE.to_owned(),
            production_branch: None,
            evidence_document_id: Some(14),
            title: "Workspace 2SV access controls screenshot".to_owned(),
            evidence_date: today,
            custodian_ref: "doc:14".to_owned(),
            digest: "sha256:5555eeee".to_owned(),
            outcome: Outcome::Passed,
            notes: Some("Require 2SV enabled on Northwind Premium workspace".to_owned()),
            recorded_by_member_id: "operator-1".to_owned(),
            recorded_at: now,
        },
    ]
}

/// Helper to construct a synthetic retrospective approval record.
pub fn retro_approval(
    repository_uuid: &str,
    pull_request_id: u64,
    approver_member_id: &str,
    approver_bitbucket_uuid: Option<&str>,
    approved_at: DateTime<Utc>,
) -> RetrospectiveApprovalRecord {
    RetrospectiveApprovalRecord {
        repository_uuid: repository_uuid.to_owned(),
        pull_request_id,
        approver_member_id: approver_member_id.to_owned(),
        approver_bitbucket_uuid: approver_bitbucket_uuid.map(str::to_owned),
        approved_at,
        reason: "Reviewed emergency hotfix post-incident".to_owned(),
    }
}
