//! Synthetic Snyk REST API (`2024-10-15`) server and fixtures for unit and API tests.
//!
//! Serves JSON:API responses for `/rest/orgs`, `/rest/orgs/{org_id}`,
//! `/rest/orgs/{org_id}/targets`, `/rest/orgs/{org_id}/projects`, and
//! `/rest/orgs/{org_id}/issues`, validates `GET`, `Authorization: token <secret>`,
//! `Accept: application/vnd.api+json`, and `version=2024-10-15`, records every request path and
//! method, and never calls a live Snyk tenant.
//! Uses `axum::handler::Handler` directly so no Axum router is constructed.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    body::Body,
    extract::State,
    handler::Handler,
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::client::{ACCEPT_JSON_API, API_VERSION};

/// Synthetic Service Account API token accepted by [`FakeSnyk`].
pub const API_TOKEN: &str = "test-snyk-token-not-real-9a7c3e1f";

/// Sentinel value placed in unknown JSON fields of synthetic responses; must never appear in
/// parsed inputs, receipts, logs, or API responses.
pub const UNKNOWN_SECRET_SENTINEL: &str = "SNYK-UNKNOWN-FIELD-SENTINEL-DO-NOT-STORE";

pub const ORG_NORTHWIND_ID: &str = "11111111-2222-4333-8444-555555555501";
pub const ORG_PLATFORM_ID: &str = "11111111-2222-4333-8444-555555555502";
pub const GROUP_NORTHWIND_ID: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

pub const TARGET_PAYMENTS_ID: &str = "22222222-2222-4333-8444-555555555501";
pub const TARGET_WEB_ID: &str = "22222222-2222-4333-8444-555555555502";
pub const TARGET_EMPTY_ID: &str = "22222222-2222-4333-8444-555555555503";
pub const TARGET_INACTIVE_ID: &str = "22222222-2222-4333-8444-555555555504";
pub const TARGET_STALE_ID: &str = "22222222-2222-4333-8444-555555555505";
pub const TARGET_NULL_SCAN_ID: &str = "22222222-2222-4333-8444-555555555506";
pub const TARGET_PLATFORM_ID: &str = "22222222-2222-4333-8444-555555555507";

pub const PROJECT_PAYMENTS_NPM_ID: &str = "33333333-2222-4333-8444-555555555501";
pub const PROJECT_PAYMENTS_CODE_ID: &str = "33333333-2222-4333-8444-555555555502";
pub const PROJECT_WEB_NPM_ID: &str = "33333333-2222-4333-8444-555555555503";
pub const PROJECT_INACTIVE_ID: &str = "33333333-2222-4333-8444-555555555504";
pub const PROJECT_STALE_ID: &str = "33333333-2222-4333-8444-555555555505";
pub const PROJECT_NULL_SCAN_ID: &str = "33333333-2222-4333-8444-555555555506";
pub const PROJECT_PLATFORM_ID: &str = "33333333-2222-4333-8444-555555555507";

pub const ISSUE_CRIT_OVERDUE_ID: &str = "44444444-2222-4333-8444-555555555501";
pub const ISSUE_HIGH_OVERDUE_ID: &str = "44444444-2222-4333-8444-555555555502";
pub const ISSUE_CRIT_RECENT_ID: &str = "44444444-2222-4333-8444-555555555503";
pub const ISSUE_CRIT_IGNORED_ID: &str = "44444444-2222-4333-8444-555555555504";
pub const ISSUE_LOW_CLEAN_ID: &str = "44444444-2222-4333-8444-555555555505";
pub const ISSUE_INFO_ID: &str = "44444444-2222-4333-8444-555555555506";
pub const ISSUE_INACTIVE_PROJECT_ID: &str = "44444444-2222-4333-8444-555555555507";
pub const ISSUE_CLOUD_ENV_ID: &str = "44444444-2222-4333-8444-555555555508";
pub const ISSUE_RESOLVED_ID: &str = "44444444-2222-4333-8444-555555555509";
pub const IGNORE_TRAIL_ID: &str = "55555555-2222-4333-8444-555555555501";

/// Writes [`API_TOKEN`] to a temporary regular file.
pub fn token_file() -> (tempfile::TempDir, PathBuf) {
    token_file_with(API_TOKEN)
}

/// Writes `value` to a temporary regular file.
pub fn token_file_with(value: &str) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("snyk-api-token");
    std::fs::write(&path, format!("{value}\n")).unwrap();
    (directory, path)
}

/// Canned HTTP response served by [`FakeSnyk`].
#[derive(Clone)]
pub struct Page {
    pub status: StatusCode,
    pub body: PageBody,
    pub headers: Vec<(String, String)>,
    pub delay: Option<Duration>,
}

#[derive(Clone)]
pub enum PageBody {
    Json(Value),
    Raw(Vec<u8>),
}

impl Page {
    pub fn ok(body: Value) -> Self {
        Self {
            status: StatusCode::OK,
            body: PageBody::Json(body),
            headers: vec![("content-type".to_owned(), ACCEPT_JSON_API.to_owned())],
            delay: None,
        }
    }

    pub fn raw(status: StatusCode, bytes: Vec<u8>) -> Self {
        Self {
            status,
            body: PageBody::Raw(bytes),
            headers: vec![("content-type".to_owned(), ACCEPT_JSON_API.to_owned())],
            delay: None,
        }
    }

    pub fn status(status: StatusCode) -> Self {
        let title = status.canonical_reason().unwrap_or("Error");
        let detail = match status {
            StatusCode::UNAUTHORIZED => "Invalid or revoked Snyk API token.",
            StatusCode::FORBIDDEN => "Missing required permission for this Snyk resource.",
            StatusCode::NOT_FOUND => "Snyk organization or resource was not found.",
            StatusCode::TOO_MANY_REQUESTS => "Rate limit exceeded.",
            _ => "Unexpected Snyk API error.",
        };
        Self {
            status,
            body: PageBody::Json(json!({
                "jsonapi": { "version": "1.0" },
                "errors": [{
                    "status": status.as_u16().to_string(),
                    "title": title,
                    "detail": detail
                }]
            })),
            headers: vec![("content-type".to_owned(), ACCEPT_JSON_API.to_owned())],
            delay: None,
        }
    }

    pub fn redirect(location: &str) -> Self {
        Self {
            status: StatusCode::FOUND,
            body: PageBody::Raw(Vec::new()),
            headers: vec![("location".to_owned(), location.to_owned())],
            delay: None,
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    pub fn delay(mut self, delay: Duration) -> Self {
        self.delay = Some(delay);
        self
    }
}

/// JSON:API collection envelope builder.
pub fn json_api_list(data: Vec<Value>, next_link: Option<Value>) -> Value {
    let links = match next_link {
        Some(next) => json!({ "next": next }),
        None => json!({}),
    };
    json!({
        "jsonapi": { "version": "1.0" },
        "data": data,
        "links": links
    })
}

/// JSON:API single-resource envelope builder.
pub fn json_api_single(data: Value) -> Value {
    json!({
        "jsonapi": { "version": "1.0" },
        "data": data
    })
}

pub struct OrgSpec<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub slug: &'a str,
    pub group_id: Option<&'a str>,
    pub is_personal: bool,
}

pub fn org_json(spec: &OrgSpec<'_>) -> Value {
    json!({
        "id": spec.id,
        "type": "org",
        "attributes": {
            "name": spec.name,
            "slug": spec.slug,
            "group_id": spec.group_id,
            "is_personal": spec.is_personal,
            "internal_secret_sentinel": UNKNOWN_SECRET_SENTINEL
        }
    })
}

pub struct TargetSpec<'a> {
    pub id: &'a str,
    pub display_name: &'a str,
    pub url: Option<&'a str>,
    pub is_private: bool,
    pub integration_type: &'a str,
}

pub fn target_json(spec: &TargetSpec<'_>) -> Value {
    json!({
        "id": spec.id,
        "type": "target",
        "attributes": {
            "display_name": spec.display_name,
            "url": spec.url,
            "is_private": spec.is_private,
            "created_at": "2026-01-15T10:00:00Z",
            "unknown_token_sentinel": UNKNOWN_SECRET_SENTINEL
        },
        "relationships": {
            "integration": {
                "data": {
                    "id": "99999999-2222-4333-8444-555555555501",
                    "type": "integration",
                    "attributes": {
                        "integration_type": spec.integration_type
                    }
                }
            }
        }
    })
}

pub struct ProjectSpec<'a> {
    pub id: &'a str,
    pub target_id: &'a str,
    pub name: &'a str,
    pub status: &'a str,
    pub project_type: &'a str,
    pub issue_counts_updated_at: Option<DateTime<Utc>>,
    pub dependency_total_updated_at: Option<DateTime<Utc>>,
    pub cli_monitored_at: Option<DateTime<Utc>>,
}

pub fn project_json(spec: &ProjectSpec<'_>) -> Value {
    let issue_counts = spec.issue_counts_updated_at.map(|ts| {
        json!({
            "critical": 0,
            "high": 0,
            "medium": 1,
            "low": 1,
            "updated_at": ts.to_rfc3339()
        })
    });
    let dep_total = spec.dependency_total_updated_at.map(|ts| {
        json!({
            "total": 42,
            "updated_at": ts.to_rfc3339()
        })
    });
    json!({
        "id": spec.id,
        "type": "project",
        "attributes": {
            "name": spec.name,
            "status": spec.status,
            "type": spec.project_type,
            "origin": "github-cloud-app",
            "target_file": "package.json",
            "target_reference": "main",
            "created": "2026-01-15T10:05:00Z",
            "settings": {
                "recurring_tests": {
                    "frequency": "daily"
                }
            }
        },
        "relationships": {
            "target": {
                "data": {
                    "id": spec.target_id,
                    "type": "target"
                }
            }
        },
        "meta": {
            "latest_issue_counts": issue_counts,
            "latest_dependency_total": dep_total,
            "cli_monitored_at": spec.cli_monitored_at.map(|ts| ts.to_rfc3339())
        }
    })
}

pub struct IssueSpec<'a> {
    pub id: &'a str,
    pub key: &'a str,
    pub title: &'a str,
    pub severity: &'a str,
    pub status: &'a str,
    pub ignored: bool,
    pub ignore_id: Option<&'a str>,
    pub created_at: DateTime<Utc>,
    pub scan_item_id: &'a str,
    pub scan_item_type: &'a str,
    pub project_status: Option<&'a str>,
    pub cvss_score: Option<f64>,
}

pub fn issue_json(spec: &IssueSpec<'_>) -> Value {
    let ignore_rel = spec.ignore_id.map(|id| {
        json!({
            "data": {
                "id": id,
                "type": "ignore"
            }
        })
    });
    let severities = spec
        .cvss_score
        .map(|score| {
            vec![json!({
                "level": spec.severity,
                "score": score,
                "source": "Snyk",
                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "version": "3.1"
            })]
        })
        .unwrap_or_default();
    json!({
        "id": spec.id,
        "type": "issue",
        "attributes": {
            "key": spec.key,
            "title": spec.title,
            "description": format!("Synthetic Snyk finding {} for verification.", spec.key),
            "type": "package_vulnerability",
            "effective_severity_level": spec.severity,
            "status": spec.status,
            "ignored": spec.ignored,
            "created_at": spec.created_at.to_rfc3339(),
            "updated_at": Utc::now().to_rfc3339(),
            "project_status": spec.project_status,
            "problems": [
                {
                    "id": "CVE-2026-0001",
                    "source": "NVD",
                    "type": "vulnerability",
                    "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-0001"
                }
            ],
            "severities": severities,
            "coordinates": [
                {
                    "is_fixable_snyk": true,
                    "is_fixable_upstream": true,
                    "is_upgradeable": true,
                    "is_patchable": false,
                    "is_pinnable": false
                }
            ],
            "secret_sentinel": UNKNOWN_SECRET_SENTINEL
        },
        "relationships": {
            "scan_item": {
                "data": {
                    "id": spec.scan_item_id,
                    "type": spec.scan_item_type
                }
            },
            "ignore": ignore_rel
        }
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct RouteKey {
    path: String,
    cursor: Option<String>,
}

struct Inner {
    expected_token: String,
    routes: HashMap<RouteKey, Vec<Page>>,
    hits: HashMap<RouteKey, usize>,
    requests: Vec<(String, String)>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            expected_token: API_TOKEN.to_owned(),
            routes: HashMap::new(),
            hits: HashMap::new(),
            requests: Vec::new(),
        }
    }
}

/// Local synthetic Snyk REST API (`2024-10-15`) mock server bound to loopback `http://127.0.0.1:<port>/rest`.
#[derive(Clone)]
pub struct FakeSnyk {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

fn normalize_rest_path(path: &str) -> String {
    if path.starts_with("/rest/") || path == "/rest" {
        path.to_owned()
    } else if path.starts_with('/') {
        format!("/rest{path}")
    } else {
        format!("/rest/{path}")
    }
}

impl FakeSnyk {
    /// Starts a synthetic Snyk server loaded with [`Self::scanned_and_clean`].
    pub async fn start() -> Self {
        let inner = Arc::new(Mutex::new(Inner::default()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin =
            Url::parse(&format!("http://{}/rest", listener.local_addr().unwrap())).unwrap();
        let app = handle.with_state(inner.clone());
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service())
                .await
                .unwrap();
        });
        let fake = Self { inner, origin };
        fake.scanned_and_clean();
        fake
    }

    pub fn set_expected_token(&self, token: &str) {
        self.inner.lock().unwrap().expected_token = token.to_owned();
    }

    pub fn clear_routes(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.routes.clear();
        inner.hits.clear();
    }

    pub fn clear_requests(&self) {
        self.inner.lock().unwrap().requests.clear();
    }

    pub fn set_route(&self, path: &str, cursor: Option<&str>, responses: Vec<Page>) {
        let key = RouteKey {
            path: normalize_rest_path(path),
            cursor: cursor.map(str::to_owned),
        };
        let mut inner = self.inner.lock().unwrap();
        inner.hits.remove(&key);
        inner.routes.insert(key, responses);
    }

    pub fn set_orgs(&self, responses: Vec<Page>) {
        self.set_route("/rest/orgs", None, responses);
    }

    pub fn set_org(&self, org_id: &str, responses: Vec<Page>) {
        self.set_route(&format!("/rest/orgs/{org_id}"), None, responses);
    }

    pub fn set_targets(&self, org_id: &str, responses: Vec<Page>) {
        self.set_route(&format!("/rest/orgs/{org_id}/targets"), None, responses);
    }

    pub fn set_projects(&self, org_id: &str, responses: Vec<Page>) {
        self.set_route(&format!("/rest/orgs/{org_id}/projects"), None, responses);
    }

    pub fn set_issues(&self, org_id: &str, responses: Vec<Page>) {
        self.set_route(&format!("/rest/orgs/{org_id}/issues"), None, responses);
    }

    /// Returns every `(METHOD, path_and_query)` received by the synthetic server.
    pub fn requests(&self) -> Vec<(String, String)> {
        self.inner.lock().unwrap().requests.clone()
    }

    fn set_northwind_org(&self) {
        let org = org_json(&OrgSpec {
            id: ORG_NORTHWIND_ID,
            name: "Northwind Engineering",
            slug: "northwind-engineering",
            group_id: Some(GROUP_NORTHWIND_ID),
            is_personal: false,
        });
        self.set_orgs(vec![Page::ok(json_api_list(vec![org.clone()], None))]);
        self.set_org(ORG_NORTHWIND_ID, vec![Page::ok(json_api_single(org))]);
    }

    /// Scenario 1: Scanned and clean — two active repositories scanned within 1 day, zero open
    /// critical/high issues (plus one low finding).
    pub fn scanned_and_clean(&self) {
        self.clear_routes();
        let now = Utc::now();
        self.set_northwind_org();
        let targets = vec![
            target_json(&TargetSpec {
                id: TARGET_PAYMENTS_ID,
                display_name: "northwind/payments-api",
                url: Some("https://github.com/northwind/payments-api"),
                is_private: true,
                integration_type: "github-cloud-app",
            }),
            target_json(&TargetSpec {
                id: TARGET_WEB_ID,
                display_name: "northwind/web-app",
                url: Some("https://github.com/northwind/web-app"),
                is_private: true,
                integration_type: "github-cloud-app",
            }),
        ];
        let projects = vec![
            project_json(&ProjectSpec {
                id: PROJECT_PAYMENTS_NPM_ID,
                target_id: TARGET_PAYMENTS_ID,
                name: "northwind/payments-api:package.json",
                status: "active",
                project_type: "npm",
                issue_counts_updated_at: Some(now - ChronoDuration::hours(6)),
                dependency_total_updated_at: Some(now - ChronoDuration::hours(12)),
                cli_monitored_at: None,
            }),
            project_json(&ProjectSpec {
                id: PROJECT_WEB_NPM_ID,
                target_id: TARGET_WEB_ID,
                name: "northwind/web-app:package.json",
                status: "active",
                project_type: "npm",
                issue_counts_updated_at: Some(now - ChronoDuration::hours(3)),
                dependency_total_updated_at: None,
                cli_monitored_at: None,
            }),
        ];
        let issues = vec![issue_json(&IssueSpec {
            id: ISSUE_LOW_CLEAN_ID,
            key: "SNYK-JS-MINIMIST-2429795",
            title: "Low severity dependency notice",
            severity: "low",
            status: "open",
            ignored: false,
            ignore_id: None,
            created_at: now - ChronoDuration::days(10),
            scan_item_id: PROJECT_PAYMENTS_NPM_ID,
            scan_item_type: "project",
            project_status: Some("active"),
            cvss_score: Some(3.1),
        })];
        self.set_targets(
            ORG_NORTHWIND_ID,
            vec![Page::ok(json_api_list(targets, None))],
        );
        self.set_projects(
            ORG_NORTHWIND_ID,
            vec![Page::ok(json_api_list(projects, None))],
        );
        self.set_issues(
            ORG_NORTHWIND_ID,
            vec![Page::ok(json_api_list(issues, None))],
        );
    }

    /// Scenario 2: Scanned with ignored critical issue — active fresh scans, 1 critical open
    /// finding marked `ignored: true` with an ignore trail ID (informational in Snyk; counts in
    /// SLA unless accepted or marked false positive in Open Compliance).
    pub fn scanned_with_ignored_critical(&self) {
        self.scanned_and_clean();
        let now = Utc::now();
        let issues = vec![issue_json(&IssueSpec {
            id: ISSUE_CRIT_IGNORED_ID,
            key: "SNYK-JS-LODASH-590103",
            title: "Prototype Pollution (triaged in Snyk)",
            severity: "critical",
            status: "open",
            ignored: true,
            ignore_id: Some(IGNORE_TRAIL_ID),
            created_at: now - ChronoDuration::days(60),
            scan_item_id: PROJECT_PAYMENTS_NPM_ID,
            scan_item_type: "project",
            project_status: Some("active"),
            cvss_score: Some(9.8),
        })];
        self.set_issues(
            ORG_NORTHWIND_ID,
            vec![Page::ok(json_api_list(issues, None))],
        );
    }

    /// Scenario 3: Never scanned — includes an empty target with 0 projects (only visible with
    /// `exclude_empty=false`), a target with only an `inactive` project, and one healthy target.
    pub fn never_scanned(&self) {
        self.clear_routes();
        let now = Utc::now();
        self.set_northwind_org();
        let targets = vec![
            target_json(&TargetSpec {
                id: TARGET_PAYMENTS_ID,
                display_name: "northwind/payments-api",
                url: Some("https://github.com/northwind/payments-api"),
                is_private: true,
                integration_type: "github-cloud-app",
            }),
            target_json(&TargetSpec {
                id: TARGET_EMPTY_ID,
                display_name: "northwind/unscanned-service",
                url: Some("https://github.com/northwind/unscanned-service"),
                is_private: true,
                integration_type: "github-cloud-app",
            }),
            target_json(&TargetSpec {
                id: TARGET_INACTIVE_ID,
                display_name: "northwind/deactivated-service",
                url: Some("https://github.com/northwind/deactivated-service"),
                is_private: true,
                integration_type: "github-cloud-app",
            }),
        ];
        let projects = vec![
            project_json(&ProjectSpec {
                id: PROJECT_PAYMENTS_NPM_ID,
                target_id: TARGET_PAYMENTS_ID,
                name: "northwind/payments-api:package.json",
                status: "active",
                project_type: "npm",
                issue_counts_updated_at: Some(now - ChronoDuration::hours(4)),
                dependency_total_updated_at: None,
                cli_monitored_at: None,
            }),
            project_json(&ProjectSpec {
                id: PROJECT_INACTIVE_ID,
                target_id: TARGET_INACTIVE_ID,
                name: "northwind/deactivated-service:package.json",
                status: "inactive",
                project_type: "npm",
                issue_counts_updated_at: Some(now - ChronoDuration::hours(4)),
                dependency_total_updated_at: None,
                cli_monitored_at: None,
            }),
        ];
        self.set_targets(
            ORG_NORTHWIND_ID,
            vec![Page::ok(json_api_list(targets, None))],
        );
        self.set_projects(
            ORG_NORTHWIND_ID,
            vec![Page::ok(json_api_list(projects, None))],
        );
        self.set_issues(
            ORG_NORTHWIND_ID,
            vec![Page::ok(json_api_list(vec![], None))],
        );
    }

    /// Scenario 4: Stale scan — one active project scanned 30 days ago and another active project
    /// whose scan timestamps are all `null`.
    pub fn stale_scan(&self) {
        self.clear_routes();
        let now = Utc::now();
        self.set_northwind_org();
        let targets = vec![
            target_json(&TargetSpec {
                id: TARGET_STALE_ID,
                display_name: "northwind/legacy-billing",
                url: Some("https://github.com/northwind/legacy-billing"),
                is_private: true,
                integration_type: "github-cloud-app",
            }),
            target_json(&TargetSpec {
                id: TARGET_NULL_SCAN_ID,
                display_name: "northwind/new-worker",
                url: Some("https://github.com/northwind/new-worker"),
                is_private: true,
                integration_type: "github-cloud-app",
            }),
        ];
        let projects = vec![
            project_json(&ProjectSpec {
                id: PROJECT_STALE_ID,
                target_id: TARGET_STALE_ID,
                name: "northwind/legacy-billing:package.json",
                status: "active",
                project_type: "npm",
                issue_counts_updated_at: Some(now - ChronoDuration::days(30)),
                dependency_total_updated_at: Some(now - ChronoDuration::days(35)),
                cli_monitored_at: None,
            }),
            project_json(&ProjectSpec {
                id: PROJECT_NULL_SCAN_ID,
                target_id: TARGET_NULL_SCAN_ID,
                name: "northwind/new-worker:Cargo.toml",
                status: "active",
                project_type: "cargo",
                issue_counts_updated_at: None,
                dependency_total_updated_at: None,
                cli_monitored_at: None,
            }),
        ];
        self.set_targets(
            ORG_NORTHWIND_ID,
            vec![Page::ok(json_api_list(targets, None))],
        );
        self.set_projects(
            ORG_NORTHWIND_ID,
            vec![Page::ok(json_api_list(projects, None))],
        );
        self.set_issues(
            ORG_NORTHWIND_ID,
            vec![Page::ok(json_api_list(vec![], None))],
        );
    }

    /// Scenario 5: Critical and high past deadline — active fresh scans with overdue critical,
    /// overdue high, within-deadline critical, ignored critical triage trail, info severity,
    /// inactive-project finding, plus a resolved and an `environment` issue to test defensive
    /// client filtering.
    pub fn critical_and_high_past_deadline(&self) {
        self.clear_routes();
        let now = Utc::now();
        self.set_northwind_org();
        let targets = vec![
            target_json(&TargetSpec {
                id: TARGET_PAYMENTS_ID,
                display_name: "northwind/payments-api",
                url: Some("https://github.com/northwind/payments-api"),
                is_private: true,
                integration_type: "github-cloud-app",
            }),
            target_json(&TargetSpec {
                id: TARGET_INACTIVE_ID,
                display_name: "northwind/deactivated-service",
                url: Some("https://github.com/northwind/deactivated-service"),
                is_private: true,
                integration_type: "github-cloud-app",
            }),
        ];
        let projects = vec![
            project_json(&ProjectSpec {
                id: PROJECT_PAYMENTS_NPM_ID,
                target_id: TARGET_PAYMENTS_ID,
                name: "northwind/payments-api:package.json",
                status: "active",
                project_type: "npm",
                issue_counts_updated_at: Some(now - ChronoDuration::hours(2)),
                dependency_total_updated_at: Some(now - ChronoDuration::hours(5)),
                cli_monitored_at: Some(now - ChronoDuration::hours(1)),
            }),
            project_json(&ProjectSpec {
                id: PROJECT_INACTIVE_ID,
                target_id: TARGET_INACTIVE_ID,
                name: "northwind/deactivated-service:package.json",
                status: "inactive",
                project_type: "npm",
                issue_counts_updated_at: Some(now - ChronoDuration::hours(2)),
                dependency_total_updated_at: None,
                cli_monitored_at: None,
            }),
        ];
        let issues = vec![
            issue_json(&IssueSpec {
                id: ISSUE_CRIT_OVERDUE_ID,
                key: "SNYK-JS-AXIOS-999001",
                title: "Critical SSRF past remediation deadline",
                severity: "critical",
                status: "open",
                ignored: false,
                ignore_id: None,
                created_at: now - ChronoDuration::days(45),
                scan_item_id: PROJECT_PAYMENTS_NPM_ID,
                scan_item_type: "project",
                project_status: Some("active"),
                cvss_score: Some(9.8),
            }),
            issue_json(&IssueSpec {
                id: ISSUE_HIGH_OVERDUE_ID,
                key: "SNYK-JS-EXPRESS-999002",
                title: "High open redirect past remediation deadline",
                severity: "high",
                status: "open",
                ignored: false,
                ignore_id: None,
                created_at: now - ChronoDuration::days(40),
                scan_item_id: PROJECT_PAYMENTS_NPM_ID,
                scan_item_type: "project",
                project_status: Some("active"),
                cvss_score: Some(7.5),
            }),
            issue_json(&IssueSpec {
                id: ISSUE_CRIT_RECENT_ID,
                key: "SNYK-JS-CRYPTO-999003",
                title: "Recent critical issue within remediation deadline",
                severity: "critical",
                status: "open",
                ignored: false,
                ignore_id: None,
                created_at: now - ChronoDuration::days(2),
                scan_item_id: PROJECT_PAYMENTS_NPM_ID,
                scan_item_type: "project",
                project_status: Some("active"),
                cvss_score: Some(9.1),
            }),
            issue_json(&IssueSpec {
                id: ISSUE_CRIT_IGNORED_ID,
                key: "SNYK-JS-LODASH-590103",
                title: "Ignored critical issue recorded in triage trail",
                severity: "critical",
                status: "open",
                ignored: true,
                ignore_id: Some(IGNORE_TRAIL_ID),
                created_at: now - ChronoDuration::days(60),
                scan_item_id: PROJECT_PAYMENTS_NPM_ID,
                scan_item_type: "project",
                project_status: Some("active"),
                cvss_score: Some(9.8),
            }),
            issue_json(&IssueSpec {
                id: ISSUE_INFO_ID,
                key: "SNYK-CODE-INFO-999004",
                title: "Informational code note",
                severity: "info",
                status: "open",
                ignored: false,
                ignore_id: None,
                created_at: now - ChronoDuration::days(50),
                scan_item_id: PROJECT_PAYMENTS_NPM_ID,
                scan_item_type: "project",
                project_status: Some("active"),
                cvss_score: None,
            }),
            issue_json(&IssueSpec {
                id: ISSUE_INACTIVE_PROJECT_ID,
                key: "SNYK-JS-OLD-999005",
                title: "Finding on deactivated project",
                severity: "critical",
                status: "open",
                ignored: false,
                ignore_id: None,
                created_at: now - ChronoDuration::days(90),
                scan_item_id: PROJECT_INACTIVE_ID,
                scan_item_type: "project",
                project_status: Some("inactive"),
                cvss_score: Some(9.0),
            }),
            issue_json(&IssueSpec {
                id: ISSUE_CLOUD_ENV_ID,
                key: "SNYK-CLOUD-ENV-999006",
                title: "Non-project Snyk Cloud environment issue",
                severity: "critical",
                status: "open",
                ignored: false,
                ignore_id: None,
                created_at: now - ChronoDuration::days(90),
                scan_item_id: "66666666-2222-4333-8444-555555555501",
                scan_item_type: "environment",
                project_status: None,
                cvss_score: Some(9.5),
            }),
            issue_json(&IssueSpec {
                id: ISSUE_RESOLVED_ID,
                key: "SNYK-JS-FIXED-999007",
                title: "Already resolved issue defensively skipped",
                severity: "critical",
                status: "resolved",
                ignored: false,
                ignore_id: None,
                created_at: now - ChronoDuration::days(90),
                scan_item_id: PROJECT_PAYMENTS_NPM_ID,
                scan_item_type: "project",
                project_status: Some("active"),
                cvss_score: Some(9.4),
            }),
        ];
        self.set_targets(
            ORG_NORTHWIND_ID,
            vec![Page::ok(json_api_list(targets, None))],
        );
        self.set_projects(
            ORG_NORTHWIND_ID,
            vec![Page::ok(json_api_list(projects, None))],
        );
        self.set_issues(
            ORG_NORTHWIND_ID,
            vec![Page::ok(json_api_list(issues, None))],
        );
    }

    /// Scenario 6: Unreadable listing — HTTP 401 wrong region / refused token.
    pub fn unreadable_revoked_401(&self) {
        self.clear_routes();
        self.set_orgs(vec![Page::status(StatusCode::UNAUTHORIZED)]);
        self.set_org(
            ORG_NORTHWIND_ID,
            vec![Page::status(StatusCode::UNAUTHORIZED)],
        );
    }

    /// Scenario 7: Unreadable listing — HTTP 403 missing `org.project.snapshot.read` on `/issues`
    /// while `/orgs`, `/targets`, and `/projects` remain readable.
    pub fn unreadable_missing_permission_403_issues(&self) {
        self.scanned_and_clean();
        self.set_issues(ORG_NORTHWIND_ID, vec![Page::status(StatusCode::FORBIDDEN)]);
    }

    /// Scenario 8: Unreadable listing — HTTP 429 rate limit with `Retry-After` beyond run budget.
    pub fn unreadable_rate_limited_429(&self) {
        self.clear_routes();
        self.set_orgs(vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", "60"),
        ]);
    }

    /// Scenario 9: Unreadable listing — persistent HTTP 500 server error.
    pub fn unreadable_server_error_500(&self) {
        self.clear_routes();
        self.set_orgs(vec![Page::status(StatusCode::INTERNAL_SERVER_ERROR)]);
    }

    /// Scenario 10: Empty organization list (`GET /orgs` succeeds with `data: []`).
    pub fn empty_orgs(&self) {
        self.clear_routes();
        self.set_orgs(vec![Page::ok(json_api_list(vec![], None))]);
    }

    /// Scenario 11: Multi-org partial failure — Org 1 succeeds completely with an overdue critical
    /// issue, while Org 2 returns HTTP 403 on `/issues`.
    pub fn multi_org_partial_failure(&self) {
        self.clear_routes();
        let now = Utc::now();
        let org1 = org_json(&OrgSpec {
            id: ORG_NORTHWIND_ID,
            name: "Northwind Engineering",
            slug: "northwind-engineering",
            group_id: Some(GROUP_NORTHWIND_ID),
            is_personal: false,
        });
        let org2 = org_json(&OrgSpec {
            id: ORG_PLATFORM_ID,
            name: "Northwind Platform",
            slug: "northwind-platform",
            group_id: Some(GROUP_NORTHWIND_ID),
            is_personal: false,
        });
        self.set_orgs(vec![Page::ok(json_api_list(vec![org1, org2], None))]);

        self.set_targets(
            ORG_NORTHWIND_ID,
            vec![Page::ok(json_api_list(
                vec![target_json(&TargetSpec {
                    id: TARGET_PAYMENTS_ID,
                    display_name: "northwind/payments-api",
                    url: Some("https://github.com/northwind/payments-api"),
                    is_private: true,
                    integration_type: "github-cloud-app",
                })],
                None,
            ))],
        );
        self.set_projects(
            ORG_NORTHWIND_ID,
            vec![Page::ok(json_api_list(
                vec![project_json(&ProjectSpec {
                    id: PROJECT_PAYMENTS_NPM_ID,
                    target_id: TARGET_PAYMENTS_ID,
                    name: "northwind/payments-api:package.json",
                    status: "active",
                    project_type: "npm",
                    issue_counts_updated_at: Some(now - ChronoDuration::hours(2)),
                    dependency_total_updated_at: None,
                    cli_monitored_at: None,
                })],
                None,
            ))],
        );
        self.set_issues(
            ORG_NORTHWIND_ID,
            vec![Page::ok(json_api_list(
                vec![issue_json(&IssueSpec {
                    id: ISSUE_CRIT_OVERDUE_ID,
                    key: "SNYK-JS-AXIOS-999001",
                    title: "Critical SSRF past remediation deadline",
                    severity: "critical",
                    status: "open",
                    ignored: false,
                    ignore_id: None,
                    created_at: now - ChronoDuration::days(45),
                    scan_item_id: PROJECT_PAYMENTS_NPM_ID,
                    scan_item_type: "project",
                    project_status: Some("active"),
                    cvss_score: Some(9.8),
                })],
                None,
            ))],
        );

        self.set_targets(
            ORG_PLATFORM_ID,
            vec![Page::ok(json_api_list(
                vec![target_json(&TargetSpec {
                    id: TARGET_PLATFORM_ID,
                    display_name: "northwind/infra-platform",
                    url: Some("https://github.com/northwind/infra-platform"),
                    is_private: true,
                    integration_type: "github-cloud-app",
                })],
                None,
            ))],
        );
        self.set_projects(
            ORG_PLATFORM_ID,
            vec![Page::ok(json_api_list(
                vec![project_json(&ProjectSpec {
                    id: PROJECT_PLATFORM_ID,
                    target_id: TARGET_PLATFORM_ID,
                    name: "northwind/infra-platform:main.tf",
                    status: "active",
                    project_type: "terraformconfig",
                    issue_counts_updated_at: Some(now - ChronoDuration::hours(3)),
                    dependency_total_updated_at: None,
                    cli_monitored_at: None,
                })],
                None,
            ))],
        );
        self.set_issues(ORG_PLATFORM_ID, vec![Page::status(StatusCode::FORBIDDEN)]);
    }
}

async fn handle(
    State(inner): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let path = uri.path().to_owned();
    let query = uri.query().unwrap_or_default().to_owned();
    let full = if query.is_empty() {
        path.clone()
    } else {
        format!("{path}?{query}")
    };

    let selected_page = {
        let mut guard = inner.lock().unwrap();
        guard.requests.push((method.as_str().to_owned(), full));

        if method != Method::GET {
            return StatusCode::METHOD_NOT_ALLOWED.into_response();
        }

        let accept_ok = headers
            .get(header::ACCEPT)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.contains(ACCEPT_JSON_API));
        if !accept_ok {
            return (
                StatusCode::NOT_ACCEPTABLE,
                axum::Json(json!({
                    "errors": [{ "status": "406", "detail": "Accept application/vnd.api+json required" }]
                })),
            )
                .into_response();
        }

        let expected_auth = format!("token {}", guard.expected_token);
        let supplied = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok());
        if supplied != Some(expected_auth.as_str()) {
            return (
                StatusCode::UNAUTHORIZED,
                axum::Json(json!({
                    "errors": [{ "status": "401", "detail": "Invalid Snyk API token" }]
                })),
            )
                .into_response();
        }

        let mut version: Option<String> = None;
        let mut cursor: Option<String> = None;
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            if key == "version" {
                version = Some(value.into_owned());
            } else if key == "starting_after" {
                cursor = Some(value.into_owned());
            }
        }
        if version.as_deref() != Some(API_VERSION) {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(json!({
                    "errors": [{ "status": "400", "detail": "Missing or unsupported Snyk REST version" }]
                })),
            )
                .into_response();
        }

        let key = RouteKey { path, cursor };
        let hit = {
            let entry = guard.hits.entry(key.clone()).or_default();
            *entry += 1;
            *entry
        };
        guard
            .routes
            .get(&key)
            .filter(|responses| !responses.is_empty())
            .map(|responses| responses[(hit - 1).min(responses.len() - 1)].clone())
    };

    let Some(page) = selected_page else {
        return Page::status(StatusCode::NOT_FOUND).into_http_response();
    };
    if let Some(delay) = page.delay {
        tokio::time::sleep(delay).await;
    }
    page.into_http_response()
}

impl Page {
    fn into_http_response(self) -> Response {
        let mut response = match self.body {
            PageBody::Json(value) => {
                let bytes = serde_json::to_vec(&value).unwrap();
                Response::builder()
                    .status(self.status)
                    .body(Body::from(bytes))
                    .unwrap()
            }
            PageBody::Raw(bytes) => Response::builder()
                .status(self.status)
                .body(Body::from(bytes))
                .unwrap(),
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
