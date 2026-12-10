//! Synthetic Bitbucket Cloud REST 2.0 server and fixtures for unit and integration tests.
//!
//! Serves read-only paginated JSON envelopes (`values` + `next`), enforces scoped API token
//! authentication (Bearer or Basic), enforces Atlassian's documented `pagelen` limits (`<= 50` on
//! `/pullrequests` and `/pullrequests/{id}/activity`, `<= 100` elsewhere), simulates BBQL
//! `q=updated_on >= ... AND updated_on <= ...` filtering and batched `q=user.email IN (...)` +
//! `fields=+values.user.email` lookup (max 90 emails per request), simulates 401/403 (missing
//! scope vs non-admin)/429 (`X-RateLimit-*` headers), and records every HTTP method and request
//! URI so tests can prove zero writes and short-circuit behavior.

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
#[cfg(test)]
use chrono::NaiveDate;
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::Notify};
use url::Url;

use super::constants::{
    HEADER_RATELIMIT_LIMIT, HEADER_RATELIMIT_NEARLIMIT, HEADER_RATELIMIT_RESOURCE, REQUIRED_SCOPES,
    SCOPE_PULLREQUEST_READ, SCOPE_REPOSITORY_READ, SCOPE_WORKSPACE_READ,
    WORKSPACE_MEMBERS_EMAIL_BATCH_MAX,
};
#[cfg(test)]
use super::{
    client::{ApiToken, BitbucketClient},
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
#[cfg(test)]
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

/// Synthetic workspace member stored by [`FakeBitbucket`] so unfiltered `/members` omits email
/// while filtered `q=user.email IN (...)&fields=+values.user.email` returns matching emails.
#[derive(Clone, Debug)]
pub struct FakeMember {
    pub uuid: String,
    pub account_id: String,
    pub display_name: String,
    pub email: Option<String>,
}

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
    string_scope_detail: bool,
    pages: HashMap<String, Page>,
    /// Members keyed by Bitbucket workspace slug for `q=user.email IN (...)` email correlation.
    members_by_workspace: HashMap<String, Vec<FakeMember>>,
    /// Optional forced response for `q=user.email IN (...)` email correlation requests.
    email_query_override: Option<Page>,
    /// When true, `/pullrequests` returns fixture `values` unfiltered even when `q` is present
    /// (used to verify client-side defensive filtering of non-MERGED PRs).
    bypass_pr_q_filter: bool,
    /// Optional path hold `(path, reached, release)` for concurrency/disconnect tests.
    hold: Option<(String, Arc<Notify>, Arc<Notify>)>,
    hits: HashMap<String, usize>,
    requests: Vec<String>,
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
            string_scope_detail: false,
            pages: HashMap::new(),
            members_by_workspace: HashMap::new(),
            email_query_override: None,
            bypass_pr_q_filter: false,
            hold: None,
            hits: HashMap::new(),
            requests: Vec::new(),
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

    #[cfg(test)]
    pub(crate) fn client(&self) -> BitbucketClient {
        BitbucketClient::new(self.origin.clone()).unwrap()
    }

    #[cfg(test)]
    pub(crate) fn token(&self) -> ApiToken {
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

    pub fn set_members(&self, bb_workspace: &str, members: Vec<FakeMember>) {
        let mut guard = self.inner.lock().unwrap();
        let values: Vec<Value> = members
            .iter()
            .map(|member| {
                json!({
                    "user": {
                        "uuid": member.uuid,
                        "account_id": member.account_id,
                        "display_name": member.display_name
                    }
                })
            })
            .collect();
        guard.pages.insert(
            format!("/2.0/workspaces/{bb_workspace}/members?pagelen=100"),
            Page::ok(json!({ "values": values })),
        );
        guard.pages.remove(&format!(
            "/2.0/workspaces/{bb_workspace}/members?pagelen=100&page=2"
        ));
        guard
            .members_by_workspace
            .insert(bb_workspace.to_owned(), members);
    }

    pub fn set_email_query_override(&self, page: Option<Page>) {
        self.inner.lock().unwrap().email_query_override = page;
    }

    #[cfg(test)]
    pub(crate) fn bypass_pr_q_filter(&self, enabled: bool) {
        self.inner.lock().unwrap().bypass_pr_q_filter = enabled;
    }

    /// Holds the next request whose path equals `path` until the returned `release` notify fires.
    pub fn hold_path(&self, path: &str) -> (Arc<Notify>, Arc<Notify>) {
        let reached = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        self.inner.lock().unwrap().hold = Some((path.to_owned(), reached.clone(), release.clone()));
        (reached, release)
    }

    pub fn clear_hold(&self) {
        self.inner.lock().unwrap().hold = None;
    }

    pub fn set_string_scope_detail(&self, enabled: bool) {
        self.inner.lock().unwrap().string_scope_detail = enabled;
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

    pub fn requests(&self) -> Vec<String> {
        self.inner.lock().unwrap().requests.clone()
    }

    pub fn clear_requests(&self) {
        let mut guard = self.inner.lock().unwrap();
        guard.requests.clear();
        guard.hits.clear();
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

    /// Seeds an additional Bitbucket Cloud workspace (e.g. for testing target workspace switching).
    pub fn seed_workspace(&self, slug: &str, name: &str, repo_uuid: &str, repo_slug: &str) {
        let full_name = format!("{slug}/{repo_slug}");
        self.set(
            &format!("/2.0/workspaces/{slug}"),
            Page::ok(json!({
                "uuid": "{77777777-7777-7777-7777-777777777777}",
                "slug": slug,
                "name": name
            })),
        );
        self.set(
            &format!("/2.0/repositories/{slug}?pagelen=100"),
            Page::ok(json!({
                "values": [
                    {
                        "uuid": repo_uuid,
                        "slug": repo_slug,
                        "full_name": full_name,
                        "is_private": true,
                        "mainbranch": {"name": "main"},
                        "updated_on": "2024-12-01T10:00:00Z"
                    }
                ]
            })),
        );
        self.set(
            &format!("/2.0/repositories/{slug}/{repo_slug}/pullrequests?state=MERGED&pagelen=50"),
            Page::ok(json!({"values": []})),
        );
        self.set_members(
            slug,
            vec![FakeMember {
                uuid: USER_ANA_UUID.to_owned(),
                account_id: "acct-ana".to_owned(),
                display_name: "Ana Silva".to_owned(),
                email: Some("ana@northwind.example".to_owned()),
            }],
        );
        self.set(
            &format!("/2.0/workspaces/{slug}/permissions?pagelen=100"),
            Page::ok(json!({
                "values": [
                    {"user": {"uuid": USER_ANA_UUID, "account_id": "acct-ana", "display_name": "Ana Silva"}, "permission": "owner"}
                ]
            })),
        );
        self.set(
            &format!("/2.0/workspaces/{slug}/permissions/repositories?pagelen=100"),
            Page::ok(json!({
                "values": [
                    {"user": {"uuid": USER_ANA_UUID, "display_name": "Ana Silva", "has_2fa_enabled": true}, "repository": {"full_name": full_name}, "permission": "admin"}
                ]
            })),
        );
    }

    /// Baseline healthy Bitbucket Cloud workspace:
    /// - Workspace `northwind` ("Northwind Engineering")
    /// - 2 paginated pages of repositories: `core-api` (private), `public-docs` (public), `sandbox` (private)
    /// - 1 passing merged PR (#101) into `main` on `core-api` (independent approval after last change)
    /// - 2 paginated pages of unfiltered workspace members (no email returned without `q=user.email IN`)
    ///   plus full email records served on `q=user.email IN (...)&fields=+values.user.email`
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
                        "updated_on": "2024-12-01T10:00:00Z"
                    },
                    {
                        "uuid": REPO_DOCS_UUID,
                        "slug": "public-docs",
                        "full_name": "northwind/public-docs",
                        "is_private": false,
                        "mainbranch": {"name": "main"},
                        "updated_on": "2024-12-01T10:00:00Z"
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
                        "updated_on": "2024-12-01T10:00:00Z"
                    }
                ]
            })),
        );

        // Default passing PR #101 on core-api dated within the initial lookback window
        // (`INITIAL_PR_LOOKBACK_HOURS` = 168h) and before `Utc::now()`, plus 0 merged PRs on
        // public-docs.
        let now = Utc::now();
        let t_open = (now - TimeDelta::hours(6)).to_rfc3339();
        let t_push = (now - TimeDelta::hours(5)).to_rfc3339();
        let t_approve = (now - TimeDelta::hours(4)).to_rfc3339();
        let t_merge = (now - TimeDelta::hours(3)).to_rfc3339();
        self.set(
            "/2.0/repositories/northwind/core-api/pullrequests?state=MERGED&pagelen=50",
            Page::ok(json!({
                "values": [
                    {
                        "id": 101,
                        "title": "Add invoice pagination",
                        "state": "MERGED",
                        "updated_on": t_merge,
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
                "created_on": t_open,
                "updated_on": t_merge,
                "participants": [
                    {
                        "user": {"uuid": USER_BEN_UUID, "display_name": "Ben Park"},
                        "role": "REVIEWER",
                        "approved": true,
                        "state": "approved",
                        "participated_on": t_approve
                    }
                ]
            })),
        );
        self.set(
            "/2.0/repositories/northwind/core-api/pullrequests/101/activity?pagelen=50",
            Page::ok(json!({
                "values": [
                    {
                        "update": {
                            "date": t_open,
                            "state": "OPEN",
                            "title": "Add invoice pagination",
                            "author": {"uuid": USER_ANA_UUID},
                            "source": {"commit": {"hash": "aaaa1111aaaa"}, "branch": {"name": "feat/invoices"}},
                            "destination": {"commit": {"hash": "111111111111"}, "branch": {"name": "main"}}
                        }
                    },
                    {
                        "update": {
                            "date": t_push,
                            "state": "OPEN",
                            "title": "Add invoice pagination",
                            "author": {"uuid": USER_ANA_UUID},
                            "source": {"commit": {"hash": "bbbb2222bbbb"}, "branch": {"name": "feat/invoices"}},
                            "destination": {"commit": {"hash": "111111111111"}, "branch": {"name": "main"}}
                        }
                    },
                    {
                        "approval": {
                            "date": t_approve,
                            "user": {"uuid": USER_BEN_UUID, "display_name": "Ben Park"}
                        }
                    },
                    {
                        "update": {
                            "date": t_merge,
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
            "/2.0/repositories/northwind/public-docs/pullrequests?state=MERGED&pagelen=50",
            Page::ok(json!({"values": []})),
        );

        // Paginated unfiltered workspace members (no `user.email` per Bitbucket Cloud API).
        self.set(
            "/2.0/workspaces/northwind/members?pagelen=100",
            Page::ok(json!({
                "values": [
                    {
                        "user": {
                            "uuid": USER_ANA_UUID,
                            "account_id": "acct-ana",
                            "display_name": "Ana Silva"
                        }
                    },
                    {
                        "user": {
                            "uuid": USER_BEN_UUID,
                            "account_id": "acct-ben",
                            "display_name": "Ben Park"
                        }
                    }
                ]
            }))
            .then("/2.0/workspaces/northwind/members?pagelen=100&page=2"),
        );
        self.set(
            "/2.0/workspaces/northwind/members?pagelen=100&page=2",
            Page::ok(json!({
                "values": [
                    {
                        "user": {
                            "uuid": USER_BOT_UUID,
                            "account_id": "acct-bot",
                            "display_name": "Compliance Bot"
                        }
                    }
                ]
            })),
        );
        self.inner.lock().unwrap().members_by_workspace.insert(
            "northwind".to_owned(),
            vec![
                FakeMember {
                    uuid: USER_ANA_UUID.to_owned(),
                    account_id: "acct-ana".to_owned(),
                    display_name: "Ana Silva".to_owned(),
                    email: Some("ana@northwind.example".to_owned()),
                },
                FakeMember {
                    uuid: USER_BEN_UUID.to_owned(),
                    account_id: "acct-ben".to_owned(),
                    display_name: "Ben Park".to_owned(),
                    email: Some("ben@northwind.example".to_owned()),
                },
                FakeMember {
                    uuid: USER_BOT_UUID.to_owned(),
                    account_id: "acct-bot".to_owned(),
                    display_name: "Compliance Bot".to_owned(),
                    email: Some(TEST_ACCOUNT_EMAIL.to_owned()),
                },
            ],
        );

        // Workspace permissions (owners & members).
        self.set(
            "/2.0/workspaces/northwind/permissions?pagelen=100",
            Page::ok(json!({
                "values": [
                    {
                        "user": {"uuid": USER_ANA_UUID, "account_id": "acct-ana", "display_name": "Ana Silva"},
                        "permission": "owner"
                    },
                    {
                        "user": {"uuid": USER_BEN_UUID, "account_id": "acct-ben", "display_name": "Ben Park"},
                        "permission": "member"
                    },
                    {
                        "user": {"uuid": USER_BOT_UUID, "account_id": "acct-bot", "display_name": "Compliance Bot"},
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

fn required_scopes_for(path: &str, has_email_query: bool) -> (&'static [&'static str], bool) {
    if path.contains("/pullrequests") {
        (&[SCOPE_PULLREQUEST_READ], false)
    } else if path.contains("/permissions/repositories") {
        // Per Bitbucket Cloud swagger.v3.json: requires workspace read + repository read + admin.
        (&[SCOPE_WORKSPACE_READ, SCOPE_REPOSITORY_READ], true)
    } else if path.starts_with("/2.0/repositories/") {
        (&[SCOPE_REPOSITORY_READ], false)
    } else if path.ends_with("/permissions") || (path.ends_with("/members") && has_email_query) {
        (&[SCOPE_WORKSPACE_READ], true)
    } else {
        (&[SCOPE_WORKSPACE_READ], false)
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

fn query_params(uri: &Uri) -> HashMap<String, String> {
    let dummy = Url::parse(&format!(
        "http://127.0.0.1{}",
        uri.path_and_query().map_or("", |pq| pq.as_str())
    ));
    match dummy {
        Ok(url) => url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect(),
        Err(_) => HashMap::new(),
    }
}

fn parse_email_in_filter(q: &str) -> Option<Vec<String>> {
    let trimmed = q.trim();
    let rest = trimmed.strip_prefix("user.email IN (")?;
    let inner = rest.strip_suffix(')')?;
    if inner.trim().is_empty() {
        return None;
    }
    let mut emails = Vec::new();
    for part in inner.split(',') {
        let token = part.trim();
        let email = token.strip_prefix('"')?.strip_suffix('"')?;
        if email.is_empty() || email.contains('"') {
            return None;
        }
        emails.push(email.to_ascii_lowercase());
    }
    Some(emails)
}

struct PrFilter {
    state: Option<String>,
    destination_branch: Option<String>,
    from: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
}

fn parse_quoted_bbql_string(raw: &str) -> Option<String> {
    let inner = raw.trim().strip_prefix('"')?.strip_suffix('"')?;
    if inner.contains('"') || inner.contains('\\') {
        return None;
    }
    Some(inner.to_owned())
}

fn parse_pr_filter(q: &str) -> Option<PrFilter> {
    let mut filter = PrFilter {
        state: None,
        destination_branch: None,
        from: None,
        until: None,
    };
    for clause in q.split(" AND ") {
        let clause = clause.trim();
        if let Some(raw) = clause
            .strip_prefix("state=")
            .or_else(|| clause.strip_prefix("state = "))
        {
            filter.state = Some(parse_quoted_bbql_string(raw)?);
        } else if let Some(raw) = clause
            .strip_prefix("destination.branch.name=")
            .or_else(|| clause.strip_prefix("destination.branch.name = "))
        {
            filter.destination_branch = Some(parse_quoted_bbql_string(raw)?);
        } else if let Some(raw) = clause.strip_prefix("updated_on >= ") {
            if raw.starts_with('"') || raw.ends_with('"') {
                return None;
            }
            let parsed = DateTime::parse_from_rfc3339(raw.trim())
                .ok()?
                .with_timezone(&Utc);
            filter.from = Some(parsed);
        } else if let Some(raw) = clause.strip_prefix("updated_on <= ") {
            if raw.starts_with('"') || raw.ends_with('"') {
                return None;
            }
            let parsed = DateTime::parse_from_rfc3339(raw.trim())
                .ok()?
                .with_timezone(&Utc);
            filter.until = Some(parsed);
        } else {
            return None;
        }
    }
    Some(filter)
}

fn workspace_slug_from_members_path(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/2.0/workspaces/")?;
    rest.strip_suffix("/members")
}

async fn handle(
    State(inner): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let hold_notify = {
        let mut guard = inner.lock().unwrap();
        guard.methods.push(method.as_str().to_owned());
        let key = uri
            .path_and_query()
            .map(|pq| pq.as_str().to_owned())
            .unwrap_or_default();
        guard.requests.push(key.clone());
        *guard.hits.entry(key).or_default() += 1;
        let hold_matches = guard
            .hold
            .as_ref()
            .is_some_and(|(target, _, _)| target == uri.path());
        if hold_matches {
            guard
                .hold
                .take()
                .map(|(_, reached, release)| (reached, release))
        } else {
            None
        }
    };
    if let Some((reached, release)) = hold_notify {
        reached.notify_one();
        release.notified().await;
    }

    let guard = inner.lock().unwrap();
    let key = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_default();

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
    let params = query_params(&uri);

    // Enforce documented Bitbucket Cloud pagelen limits (<= 50 on PR list & PR activity, <= 100
    // on other paginated endpoints).
    if let Some(raw_pagelen) = params.get("pagelen") {
        let max_pagelen: u32 = if path.contains("/pullrequests") {
            50
        } else {
            100
        };
        let valid = raw_pagelen
            .parse::<u32>()
            .ok()
            .is_some_and(|n| (1..=max_pagelen).contains(&n));
        if !valid {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(json!({
                    "type": "error",
                    "error": {"message": "Invalid pagelen"}
                })),
            )
                .into_response();
        }
    }

    let is_email_query = path.ends_with("/members") && params.contains_key("q");
    let (needed_scopes, admin_gated) = required_scopes_for(path, is_email_query);
    let missing: Vec<&str> = needed_scopes
        .iter()
        .copied()
        .filter(|scope| !guard.granted_scopes.contains(*scope))
        .collect();
    if !missing.is_empty() {
        let granted: Vec<String> = guard.granted_scopes.iter().cloned().collect();
        let body = if guard.string_scope_detail {
            json!({
                "error": {
                    "message": "Your credentials lack one or more privilege scopes.",
                    "detail": format!("Missing required scope: {}", missing[0])
                }
            })
        } else {
            json!({
                "error": {
                    "message": "Your credentials lack one or more privilege scopes.",
                    "detail": {
                        "required": missing,
                        "granted": granted
                    }
                }
            })
        };
        return (StatusCode::FORBIDDEN, axum::Json(body)).into_response();
    }
    if let Some(page) = guard
        .pages
        .get(&key)
        .filter(|page| page.status == StatusCode::TOO_MANY_REQUESTS)
        .cloned()
    {
        return finish_response(page, &headers);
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

    // Handle batched `q=user.email IN (...)` queries on `/2.0/workspaces/{ws}/members`.
    if is_email_query {
        if let Some(override_page) = guard.email_query_override.clone() {
            return finish_response(override_page, &headers);
        }
        let Some(raw_q) = params.get("q") else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let Some(requested_emails) = parse_email_in_filter(raw_q) else {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(json!({"type": "error", "error": {"message": "Invalid query syntax"}})),
            )
                .into_response();
        };
        if requested_emails.len() > WORKSPACE_MEMBERS_EMAIL_BATCH_MAX {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(json!({
                    "type": "error",
                    "error": {"message": "Too many values in user.email IN filter"}
                })),
            )
                .into_response();
        }
        let include_email = params.get("fields").is_some_and(|fields| {
            fields
                .split(',')
                .any(|item| item.trim() == "+values.user.email")
        });
        let Some(bb_ws) = workspace_slug_from_members_path(path) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let requested_set: BTreeSet<String> = requested_emails.into_iter().collect();
        let values: Vec<Value> = guard
            .members_by_workspace
            .get(bb_ws)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|member| {
                member
                    .email
                    .as_deref()
                    .is_some_and(|email| requested_set.contains(&email.to_ascii_lowercase()))
            })
            .map(|member| {
                let mut user = json!({
                    "uuid": member.uuid,
                    "account_id": member.account_id,
                    "display_name": member.display_name
                });
                if include_email && let Some(email) = member.email {
                    user.as_object_mut()
                        .unwrap()
                        .insert("email".to_owned(), Value::String(email));
                }
                json!({ "user": user })
            })
            .collect();
        return (StatusCode::OK, axum::Json(json!({ "values": values }))).into_response();
    }

    // Exact path+query match takes precedence (lets tests override any specific URL or page).
    if let Some(page) = guard.pages.get(&key).cloned() {
        return finish_response(page, &headers);
    }

    // Dynamic BBQL filtering on `/2.0/repositories/{ws}/{repo}/pullrequests`.
    // Per Bitbucket Cloud REST 2.0 docs, the `state` query parameter is ignored whenever `q`
    // is present: callers must put `state="MERGED"` inside `q` to filter by state alongside `q`.
    if path.ends_with("/pullrequests") && !params.contains_key("page") {
        let filter = if let Some(raw_q) = params.get("q") {
            let Some(parsed) = parse_pr_filter(raw_q) else {
                return (
                    StatusCode::BAD_REQUEST,
                    axum::Json(json!({"type": "error", "error": {"message": "Invalid q filter"}})),
                )
                    .into_response();
            };
            parsed
        } else {
            PrFilter {
                state: Some(
                    params
                        .get("state")
                        .cloned()
                        .unwrap_or_else(|| "OPEN".to_owned()),
                ),
                destination_branch: None,
                from: None,
                until: None,
            }
        };
        let legacy_base_key = format!("{path}?state=MERGED&pagelen=50");
        let base_page = guard
            .pages
            .get(path)
            .or_else(|| guard.pages.get(&legacy_base_key))
            .cloned();
        if let Some(mut page) = base_page {
            if !guard.bypass_pr_q_filter
                && page.status == StatusCode::OK
                && let Some(values) = page.body.get_mut("values").and_then(Value::as_array_mut)
            {
                values.retain(|pr| {
                    if let Some(expected_state) = &filter.state {
                        let actual = pr.get("state").and_then(Value::as_str).unwrap_or("OPEN");
                        if !actual.eq_ignore_ascii_case(expected_state) {
                            return false;
                        }
                    }
                    if let Some(expected_branch) = &filter.destination_branch {
                        let actual = pr
                            .get("destination")
                            .and_then(|d| d.get("branch"))
                            .and_then(|b| b.get("name"))
                            .and_then(Value::as_str);
                        if actual != Some(expected_branch.as_str()) {
                            return false;
                        }
                    }
                    let Some(updated_raw) = pr.get("updated_on").and_then(Value::as_str) else {
                        return true;
                    };
                    let Ok(updated) =
                        DateTime::parse_from_rfc3339(updated_raw).map(|dt| dt.with_timezone(&Utc))
                    else {
                        return true;
                    };
                    let after_from = filter.from.is_none_or(|f| updated >= f);
                    let before_until = filter.until.is_none_or(|u| updated <= u);
                    after_from && before_until
                });
            }
            return finish_response(page, &headers);
        }
    }

    (
        StatusCode::NOT_FOUND,
        axum::Json(json!({"error": {"message": "Resource not found"}})),
    )
        .into_response()
}

fn finish_response(page: Page, headers: &HeaderMap) -> Response {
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
#[cfg(test)]
pub(crate) fn with_param(settings: Settings, param: &Parameter, value: SettingValue) -> Settings {
    settings.with(param.key, param.normalized(value))
}

/// Fully configured Bitbucket rule settings for Northwind's passing baseline.
#[cfg(test)]
pub(crate) fn northwind_settings() -> RuleSettings {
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
#[cfg(test)]
pub(crate) fn northwind_stored_repositories() -> Vec<StoredRepositoryDecision> {
    vec![
        StoredRepositoryDecision {
            repository_uuid: REPO_CORE_UUID.to_owned(),
            slug: "core-api".to_owned(),
            full_name: "northwind/core-api".to_owned(),
            main_branch: Some("main".to_owned()),
            production_branch: Some("main".to_owned()),
            is_private: Some(true),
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
            is_private: Some(false),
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
            is_private: Some(true),
            accessible: true,
            decision: Some(RepositoryDecision::OutOfScope),
            decided_name: Some("northwind/sandbox".to_owned()),
            out_of_scope_reason: Some("Internal prototype; no production code".to_owned()),
        },
    ]
}

/// Complete HR roster containing active employees Ana and Ben, plus leaver Cleo.
#[cfg(test)]
pub(crate) fn northwind_hr_roster(as_of: DateTime<Utc>) -> hr_roster::Recorded {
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
                    sources: Vec::new(),
                    country: None,
                    candidate_id: None,
                    screening: None,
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
                    sources: Vec::new(),
                    country: None,
                    candidate_id: None,
                    screening: None,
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
                    sources: Vec::new(),
                    country: None,
                    candidate_id: None,
                    screening: None,
                },
            ],
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    }
}

/// Current manual evidence records covering all 3 admin-only Bitbucket tests for Northwind.
#[cfg(test)]
pub(crate) fn northwind_manual_evidence(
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
            evidence_document_version: Some(1),
            title: "core-api branch restrictions screenshot".to_owned(),
            evidence_date: today,
            custodian_ref: "doc:10".to_owned(),
            digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                .to_owned(),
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
            evidence_document_version: Some(1),
            title: "core-api merge checks screenshot".to_owned(),
            evidence_date: today,
            custodian_ref: "doc:11".to_owned(),
            digest: "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                .to_owned(),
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
            evidence_document_version: Some(1),
            title: "public-docs branch restrictions screenshot".to_owned(),
            evidence_date: today,
            custodian_ref: "doc:12".to_owned(),
            digest: "sha256:3333333333333333333333333333333333333333333333333333333333333333"
                .to_owned(),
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
            evidence_document_version: Some(1),
            title: "public-docs merge checks screenshot".to_owned(),
            evidence_date: today,
            custodian_ref: "doc:13".to_owned(),
            digest: "sha256:4444444444444444444444444444444444444444444444444444444444444444"
                .to_owned(),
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
            evidence_document_version: Some(1),
            title: "Workspace 2SV access controls screenshot".to_owned(),
            evidence_date: today,
            custodian_ref: "doc:14".to_owned(),
            digest: "sha256:5555555555555555555555555555555555555555555555555555555555555555"
                .to_owned(),
            outcome: Outcome::Passed,
            notes: Some("Require 2SV enabled on Northwind Premium workspace".to_owned()),
            recorded_by_member_id: "operator-1".to_owned(),
            recorded_at: now,
        },
    ]
}

/// Helper to construct a synthetic retrospective approval record.
#[cfg(test)]
pub(crate) fn retro_approval(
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

/// Test helper exposing `store::sync_workspace_identities` to integration tests in
/// `open-compliance-api`.
pub async fn sync_workspace_identities_for_test(
    conn: &mut sqlx::PgConnection,
    workspace: &str,
    identities: &[(String, Option<String>, Option<String>)],
    complete: bool,
) -> Result<(), sqlx::Error> {
    super::store::sync_workspace_identities(conn, workspace, identities, complete).await
}

/// Test helper exposing `store::purge_target_data` to integration tests in `open-compliance-api`.
pub async fn purge_target_data_for_test(
    conn: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    super::store::purge_target_data(conn, workspace).await
}
