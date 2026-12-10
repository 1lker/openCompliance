//! A synthetic Vercel REST API for tests: GET endpoints served from fixtures, answered only for
//! the one Access Token it knows, recording every request method and URI. No test calls Vercel.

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
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::rules::{
    LEAVER_GRACE_DAYS, MIN_CERT_DAYS_REMAINING, OWNER_COUNT_RANGE, PARAMETERS,
    PUBLIC_PREVIEW_PROJECTS, RuleSettings,
};
use crate::{
    connector_contract::Provider,
    hr_roster::{Person, Recorded, Roster, Status},
    test_settings::{Settings, Value as SettingValue},
};

/// The only token the synthetic Vercel API accepts.
pub const TOKEN: &str = "vcp_fixture_vercel_token_9d4e2a";
/// The team ID served by the synthetic Vercel API.
pub const TEAM_ID: &str = "team_northwind";
/// Trap secret placed in provider env-var `value` and drain `delivery.secret` fields to prove
/// neither is ever deserialized, stored, logged or returned.
pub const TRAP_SECRET: &str = "vercel-trap-secret-value-never-persist-88c1";

pub const PROJECT_WEB: &str = "prj_web";
pub const PROJECT_API: &str = "prj_api";

/// One fixture HTTP response.
#[derive(Clone)]
pub struct Page {
    pub status: StatusCode,
    pub body: Value,
    pub headers: Vec<(String, String)>,
}

impl Page {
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
            body: json!({"error": {"code": "forbidden", "message": "refused"}}),
            headers: Vec::new(),
        }
    }

    pub fn json_status(status: StatusCode, body: Value) -> Self {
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
    pages: HashMap<String, Vec<Page>>,
    hits: HashMap<String, usize>,
    methods: Vec<String>,
    uris: Vec<String>,
    revoked: bool,
}

#[derive(Clone)]
pub struct FakeVercel {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

/// A token file holding [`TOKEN`].
pub fn token_file() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("vercel-token");
    std::fs::write(&path, format!("{TOKEN}\n")).unwrap();
    (directory, path)
}

/// Complete operator settings for all six parameterized Vercel rules (`exempt_env_keys` starts
/// empty with no invented default).
pub fn configured_settings() -> RuleSettings {
    RuleSettings {
        owner_count: Settings::defaults(PARAMETERS[0].parameters).with(
            OWNER_COUNT_RANGE.key,
            SettingValue::Range { min: 2, max: 3 },
        ),
        leavers: Settings::defaults(PARAMETERS[1].parameters)
            .with(LEAVER_GRACE_DAYS.key, SettingValue::Days { days: 1 }),
        preview_protection: Settings::defaults(PARAMETERS[2].parameters).with(
            PUBLIC_PREVIEW_PROJECTS.key,
            SettingValue::Names { names: Vec::new() },
        ),
        tls_certs: Settings::defaults(PARAMETERS[3].parameters)
            .with(MIN_CERT_DAYS_REMAINING.key, SettingValue::Days { days: 14 }),
        env_readable: Settings::defaults(PARAMETERS[4].parameters),
        prod_secrets: Settings::defaults(PARAMETERS[5].parameters),
    }
}

/// Complete HR roster where the leaver (Cleo) has already been removed from Vercel.
pub fn hr_roster_removed_leaver() -> Recorded {
    let now = Utc::now();
    let ended = (now - Duration::days(10)).date_naive();
    Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: now - Duration::hours(1),
            complete: true,
            people: vec![
                Person {
                    id: "wkr-ana".to_owned(),
                    status: Status::Active,
                    source_status: "ACTIVE".to_owned(),
                    start_date: Some("2023-01-10".parse().unwrap()),
                    end_date: None,
                    work_email: Some("ana@northwind.example".to_owned()),
                    manager_id: None,
                    department: Some("Engineering".to_owned()),
                    title: Some("CTO".to_owned()),
                    sources: Vec::new(),
                    country: None,
                    candidate_id: None,
                    screening: None,
                },
                Person {
                    id: "wkr-cleo".to_owned(),
                    status: Status::Leaver,
                    source_status: "TERMINATED".to_owned(),
                    start_date: Some("2024-02-01".parse().unwrap()),
                    end_date: Some(ended),
                    work_email: Some("cleo@northwind.example".to_owned()),
                    manager_id: Some("wkr-ana".to_owned()),
                    department: Some("Engineering".to_owned()),
                    title: Some("Engineer".to_owned()),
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

/// Complete HR roster where a leaver (Ben) is STILL an active member on the Vercel team past grace.
pub fn hr_roster_active_leaver() -> Recorded {
    let now = Utc::now();
    let ended = (now - Duration::days(10)).date_naive();
    Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: now - Duration::hours(1),
            complete: true,
            people: vec![
                Person {
                    id: "wkr-ana".to_owned(),
                    status: Status::Active,
                    source_status: "ACTIVE".to_owned(),
                    start_date: Some("2023-01-10".parse().unwrap()),
                    end_date: None,
                    work_email: Some("ana@northwind.example".to_owned()),
                    manager_id: None,
                    department: Some("Engineering".to_owned()),
                    title: Some("CTO".to_owned()),
                    sources: Vec::new(),
                    country: None,
                    candidate_id: None,
                    screening: None,
                },
                Person {
                    id: "wkr-ben".to_owned(),
                    status: Status::Leaver,
                    source_status: "TERMINATED".to_owned(),
                    start_date: Some("2023-06-01".parse().unwrap()),
                    end_date: Some(ended),
                    work_email: Some("ben@northwind.example".to_owned()),
                    manager_id: Some("wkr-ana".to_owned()),
                    department: Some("Engineering".to_owned()),
                    title: Some("Staff Engineer".to_owned()),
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

pub fn team_json(plan: &str, saml: Option<Value>) -> Value {
    json!({
        "id": TEAM_ID,
        "slug": "northwind",
        "name": "Northwind",
        "limited": false,
        "billing": { "plan": plan },
        "saml": saml,
        "defaultDeploymentProtection": {
            "ssoProtection": { "deploymentType": "all_except_custom_domains" }
        },
        "disjunctiveProductionSecretPolicy": "on",
        "sensitiveEnvironmentVariablePolicy": "on"
    })
}

pub fn active_saml_json(enforced: bool) -> Value {
    json!({
        "enforced": enforced,
        "connection": {
            "type": "okta",
            "state": "active",
            "status": "linked",
            "connectedAt": 1700000000000_i64
        }
    })
}

pub fn member_json(uid: &str, email: &str, role: &str, confirmed: bool) -> Value {
    json!({
        "uid": uid,
        "email": email,
        "username": uid,
        "name": uid,
        "role": role,
        "confirmed": confirmed,
        "membershipSource": "saml"
    })
}

pub fn project_json(
    id: &str,
    name: &str,
    git_fork_protection: Option<bool>,
    sso_deployment_type: Option<&str>,
) -> Value {
    json!({
        "id": id,
        "name": name,
        "tier": "standard",
        "link": { "type": "github", "org": "northwind", "repo": name },
        "gitForkProtection": git_fork_protection,
        "ssoProtection": sso_deployment_type.map(|t| json!({ "deploymentType": t })),
        "passwordProtection": null,
        "passport": null,
        "trustedIps": null,
        "security": { "firewallEnabled": true }
    })
}

pub fn cert_json(id: &str, cns: &[&str], expires_in_days: i64, auto_renew: bool) -> Value {
    let now = Utc::now();
    json!({
        "id": id,
        "cns": cns,
        "createdAt": (now - Duration::days(30)).timestamp_millis(),
        "expiresAt": (now + Duration::days(expires_in_days)).timestamp_millis(),
        "autoRenew": auto_renew
    })
}

pub fn env_json(
    id: &str,
    key: &str,
    env_type: &str,
    visibility: Option<&str>,
    targets: &[&str],
    issues: &[&str],
) -> Value {
    json!({
        "id": id,
        "key": key,
        "value": TRAP_SECRET,
        "type": env_type,
        "visibility": visibility,
        "target": targets,
        "system": false,
        "securityIssues": issues
    })
}

impl FakeVercel {
    /// Starts a synthetic Vercel API serving a passing Enterprise team across all ten rules.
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
        fake.enterprise_healthy();
        fake
    }

    /// Serves `pages` in turn for `path` (path and query), repeating the last page thereafter.
    pub fn set(&self, path: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .pages
            .insert(path.to_owned(), pages);
    }

    /// Refuses every request with HTTP 401, as for a revoked or expired token.
    pub fn revoke(&self) {
        self.inner.lock().unwrap().revoked = true;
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

    pub fn methods(&self) -> Vec<String> {
        self.inner.lock().unwrap().methods.clone()
    }

    pub fn uris(&self) -> Vec<String> {
        self.inner.lock().unwrap().uris.clone()
    }

    /// Configures a healthy Enterprise team where all ten checks pass under [`configured_settings`]
    /// and [`hr_roster_removed_leaver`].
    pub fn enterprise_healthy(&self) {
        self.set(
            &format!("/v2/teams/{TEAM_ID}"),
            vec![Page::ok(team_json(
                "enterprise",
                Some(active_saml_json(true)),
            ))],
        );
        self.set(
            &format!("/v3/teams/{TEAM_ID}/members?limit=100"),
            vec![Page::ok(json!({
                "members": [
                    member_json("usr_ana", "ana@northwind.example", "OWNER", true),
                    member_json("usr_ben", "ben@northwind.example", "OWNER", true),
                ],
                "emailInviteCodes": [],
                "pagination": { "hasNext": true, "next": 1700000001000_i64 }
            }))],
        );
        self.set(
            &format!("/v3/teams/{TEAM_ID}/members?limit=100&until=1700000001000"),
            vec![Page::ok(json!({
                "members": [
                    member_json("usr_dev", "dev@northwind.example", "DEVELOPER", true),
                ],
                "emailInviteCodes": [],
                "pagination": { "hasNext": false, "next": null }
            }))],
        );
        self.set(
            &format!("/v1/drains?includeDeliveryStats=true&teamId={TEAM_ID}"),
            vec![Page::ok(json!({
                "drains": [{
                    "id": "drn_audit_1",
                    "name": "SIEM Audit Stream",
                    "status": "enabled",
                    "disabledReason": null,
                    "schemas": { "audit_log": { "version": "v1" } },
                    "delivery": {
                        "type": "http",
                        "endpoint": "https://siem.northwind.example/ingest",
                        "secret": TRAP_SECRET,
                        "headers": { "Authorization": TRAP_SECRET }
                    },
                    "deliveryStats": {
                        "state": "healthy",
                        "window": "24h",
                        "attempts": 120,
                        "failures": 0
                    }
                }]
            }))],
        );
        self.set(
            &format!("/v10/projects?teamId={TEAM_ID}&limit=100"),
            vec![Page::ok(json!({
                "projects": [
                    project_json(
                        PROJECT_WEB,
                        "web-app",
                        Some(true),
                        Some("all_except_custom_domains"),
                    ),
                    project_json(PROJECT_API, "api-service", Some(true), Some("preview")),
                ],
                "pagination": { "count": 2, "next": null, "prev": null }
            }))],
        );
        for project_id in [PROJECT_WEB, PROJECT_API] {
            self.set(
                &format!(
                    "/v1/security/firewall/config/active?projectId={project_id}&teamId={TEAM_ID}"
                ),
                vec![Page::ok(json!({
                    "id": format!("fw_{project_id}"),
                    "version": 1,
                    "firewallEnabled": true,
                    "botIdEnabled": false,
                    "managedRules": {
                        "owasp": { "active": true }
                    },
                    "crs": {
                        "sqli": { "active": true, "action": "deny" },
                        "xss": { "active": true, "action": "deny" }
                    },
                    "rules": [],
                    "ips": []
                }))],
            );
            self.set(
                &format!("/v10/projects/{project_id}/env?teamId={TEAM_ID}"),
                vec![Page::ok(json!({
                    "envs": [
                        env_json(
                            "env_db_prod",
                            "DATABASE_URL",
                            "sensitive",
                            Some("secret"),
                            &["production"],
                            &[],
                        ),
                        env_json(
                            "env_db_prev",
                            "DATABASE_URL",
                            "sensitive",
                            Some("secret"),
                            &["preview"],
                            &[],
                        ),
                        env_json(
                            "env_site_url",
                            "NEXT_PUBLIC_SITE_URL",
                            "encrypted",
                            Some("config"),
                            &["production", "preview"],
                            &[],
                        ),
                    ],
                    "hiddenProductionEnvCount": 0,
                    "pagination": { "count": 3, "next": null, "prev": null }
                }))],
            );
        }
        self.set(
            &format!("/v9/projects/{PROJECT_WEB}/domains?teamId={TEAM_ID}&limit=100"),
            vec![Page::ok(json!({
                "domains": [
                    { "name": "app.northwind.example", "verified": true },
                    { "name": "web-app.vercel.app", "verified": true },
                ],
                "pagination": { "count": 2, "next": null, "prev": null }
            }))],
        );
        self.set(
            &format!("/v9/projects/{PROJECT_API}/domains?teamId={TEAM_ID}&limit=100"),
            vec![Page::ok(json!({
                "domains": [
                    { "name": "api.northwind.example", "verified": true },
                ],
                "pagination": { "count": 1, "next": null, "prev": null }
            }))],
        );
        self.set(
            &format!("/v8/certs?teamId={TEAM_ID}"),
            vec![Page::ok(json!({
                "certs": [
                    cert_json("cert_wild", &["*.northwind.example"], 60, true),
                ],
                "pagination": { "count": 1, "next": null, "prev": null }
            }))],
        );
        self.set(
            &format!("/v1/env?teamId={TEAM_ID}"),
            vec![Page::ok(json!({
                "data": [
                    env_json(
                        "senv_1",
                        "STRIPE_WEBHOOK_SECRET",
                        "sensitive",
                        None,
                        &["production"],
                        &[],
                    ),
                ],
                "pagination": { "count": 1, "next": null, "prev": null }
            }))],
        );
    }

    /// Switches the team to Pro without the SAML add-on (Enterprise Audit Log Drain becomes
    /// `OutOfLicence`).
    pub fn pro_without_saml(&self) {
        self.set(
            &format!("/v2/teams/{TEAM_ID}"),
            vec![Page::ok(team_json("pro", None))],
        );
    }

    /// Switches the team to Hobby (team RBAC, leavers, SAML and Audit Log Drain become
    /// `OutOfLicence`).
    pub fn hobby_plan(&self) {
        self.set(
            &format!("/v2/teams/{TEAM_ID}"),
            vec![Page::ok(team_json("hobby", None))],
        );
    }
}

async fn handle(
    State(inner): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let mut inner = inner.lock().unwrap();
    inner.methods.push(method.as_str().to_owned());
    let key = uri
        .path_and_query()
        .map(|path| path.as_str().to_owned())
        .unwrap_or_default();
    inner.uris.push(key.clone());
    let authorized = !inner.revoked
        && headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            == Some(format!("Bearer {TOKEN}").as_str());
    if !authorized {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let hit = {
        let hits = inner.hits.entry(key.clone()).or_default();
        *hits += 1;
        *hits
    };
    let Some(pages) = inner.pages.get(&key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let page = pages[(hit - 1).min(pages.len() - 1)].clone();
    let mut response = (page.status, axum::Json(page.body)).into_response();
    for (name, value) in &page.headers {
        response.headers_mut().append(
            header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    response
}
