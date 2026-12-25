//! A synthetic Netlify REST API v2.65.0 server for tests: serves GET endpoints from fixtures
//! with RFC 5988 `Link` pagination headers, accepts only the configured PAT, and rejects any
//! non-GET request. No test calls Netlify.

use std::{
    collections::{BTreeMap, HashMap},
    path::PathBuf,
    sync::{Arc, Mutex},
};

use axum::{
    extract::State,
    handler::Handler,
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use chrono::{Duration, NaiveDate, Utc};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::rules::{
    ACCOUNT_AUDIT_LOG_ACTIVE, APPROVED_OWNER_EMAILS, AUDIT_LOG_PARAMETERS,
    DATABASE_BACKUPS_CURRENT, DATABASE_BACKUPS_PARAMETERS, EXCLUDED_SITE_IDS, LEAVER_GRACE_DAYS,
    LEAVERS_PARAMETERS, LEAVERS_REMOVED, MAX_SILENT_DAYS, MAX_SNAPSHOT_AGE_DAYS,
    MIN_CERT_DAYS_REMAINING, OWNER_COUNT, OWNER_COUNT_PARAMETERS, OWNER_COUNT_RANGE,
    OWNER_ROSTER_APPROVED, OWNER_ROSTER_PARAMETERS, SITE_HTTPS_ENFORCED, SITE_HTTPS_PARAMETERS,
    SITE_TLS_CERTIFICATE_VALID, TLS_CERT_PARAMETERS,
};
use crate::{
    connector_contract::Provider,
    hr_roster::{Person, Recorded, Roster, Status},
    test_settings::{Settings, Value as SettingValue},
    token_account::test_support::OwnAccounts,
};

/// The only Personal Access Token the synthetic Netlify server accepts.
pub const TOKEN: &str = "nfp_fixture_netlify_token_9c4e2b8a1d7f";
/// Canary secret value embedded in mock env vars that must never appear in responses, receipts, or DB.
pub const SECRET_CANARY: &str = "SUPER-SECRET-STRIPE-KEY-NEVER-STORE-998877";
/// Canary value embedded in legacy `build_settings.env` that must never appear anywhere.
pub const LEGACY_SECRET_CANARY: &str = "LEGACY-BUILD-SETTINGS-SECRET-NEVER-STORE-665544";

pub const ACCOUNT_ID: &str = "acc-northwind-01";
pub const ACCOUNT_SLUG: &str = "northwind-web";
pub const SITE_APP_ID: &str = "site-app-01";
pub const SITE_DOCS_ID: &str = "site-docs-02";

/// One synthetic HTTP response.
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
            body: json!({"code": status.as_u16(), "message": "refused"}),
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
    non_get_hits: usize,
    revoked: bool,
    accounts: OwnAccounts,
}

/// What Netlify answers on `path` to the token of the team `slug` alone.
fn own_team(slug: &str, path: &str) -> Page {
    let team = json!({ "id": format!("id-{slug}"), "slug": slug, "name": slug });
    if path == "/api/v1/accounts" {
        Page::ok(json!([team]))
    } else if path == format!("/api/v1/accounts/id-{slug}") {
        Page::ok(team)
    } else {
        Page::status(StatusCode::NOT_FOUND)
    }
}

#[derive(Clone)]
pub struct FakeNetlify {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

/// Writes [`TOKEN`] into a temporary file on disk.
pub fn token_file() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("netlify-token");
    std::fs::write(&path, format!("{TOKEN}\n")).unwrap();
    (directory, path)
}

/// Full operator settings for all parameterized rules under which the default Pro fixture
/// passes every rule (`non_secret_key_allowlist` starts unset/empty).
pub fn full_settings() -> BTreeMap<String, Settings> {
    let mut map = BTreeMap::new();
    map.insert(
        OWNER_COUNT.id.to_owned(),
        Settings::defaults(OWNER_COUNT_PARAMETERS.parameters).with(
            OWNER_COUNT_RANGE.key,
            SettingValue::Range { min: 1, max: 5 },
        ),
    );
    map.insert(
        OWNER_ROSTER_APPROVED.id.to_owned(),
        Settings::defaults(OWNER_ROSTER_PARAMETERS.parameters).with(
            APPROVED_OWNER_EMAILS.key,
            APPROVED_OWNER_EMAILS.normalized(SettingValue::Names {
                names: vec![
                    "ana@northwind.example".to_owned(),
                    "ben@northwind.example".to_owned(),
                ],
            }),
        ),
    );
    map.insert(
        LEAVERS_REMOVED.id.to_owned(),
        Settings::defaults(LEAVERS_PARAMETERS.parameters)
            .with(LEAVER_GRACE_DAYS.key, SettingValue::Days { days: 1 }),
    );
    map.insert(
        ACCOUNT_AUDIT_LOG_ACTIVE.id.to_owned(),
        Settings::defaults(AUDIT_LOG_PARAMETERS.parameters)
            .with(MAX_SILENT_DAYS.key, SettingValue::Days { days: 7 }),
    );
    map.insert(
        SITE_HTTPS_ENFORCED.id.to_owned(),
        Settings::defaults(SITE_HTTPS_PARAMETERS.parameters)
            .with(EXCLUDED_SITE_IDS.key, SettingValue::Names { names: vec![] }),
    );
    map.insert(
        SITE_TLS_CERTIFICATE_VALID.id.to_owned(),
        Settings::defaults(TLS_CERT_PARAMETERS.parameters)
            .with(MIN_CERT_DAYS_REMAINING.key, SettingValue::Days { days: 14 }),
    );
    map.insert(
        DATABASE_BACKUPS_CURRENT.id.to_owned(),
        Settings::defaults(DATABASE_BACKUPS_PARAMETERS.parameters)
            .with(MAX_SNAPSHOT_AGE_DAYS.key, SettingValue::Days { days: 1 }),
    );
    map
}

/// A complete HR people roster with one active person (`ana`) and one departed person (`cleo`)
/// who is no longer on the Netlify team.
pub fn sample_hr_roster() -> Recorded {
    Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: Utc::now() - Duration::hours(1),
            complete: true,
            people: vec![
                Person {
                    id: "wkr-ana".to_owned(),
                    status: Status::Active,
                    source_status: "ACTIVE".to_owned(),
                    start_date: Some(NaiveDate::from_ymd_opt(2023, 2, 1).unwrap()),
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
                Person {
                    id: "wkr-cleo".to_owned(),
                    status: Status::Leaver,
                    source_status: "TERMINATED".to_owned(),
                    start_date: Some(NaiveDate::from_ymd_opt(2024, 6, 1).unwrap()),
                    end_date: Some((Utc::now() - Duration::days(10)).date_naive()),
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

pub fn user_json(id: &str, full_name: &str, email: &str) -> Value {
    json!({
        "id": id,
        "full_name": full_name,
        "email": email
    })
}

pub fn account_json(type_name: &str, type_slug: &str, owner_ids: &[&str]) -> Value {
    json!({
        "id": ACCOUNT_ID,
        "slug": ACCOUNT_SLUG,
        "name": "Northwind Web",
        "type": type_slug,
        "type_name": type_name,
        "type_slug": type_slug,
        "type_id": format!("plan-id-{type_slug}"),
        "owner_ids": owner_ids,
        "roles_allowed": ["Owner", "Developer", "Reviewer"]
    })
}

pub fn member_json(id: &str, full_name: &str, email: &str, team_role: &str) -> Value {
    json!({
        "id": id,
        "full_name": full_name,
        "email": email,
        "role": team_role
    })
}

pub fn site_json(
    id: &str,
    name: &str,
    custom_domain: Option<&str>,
    ssl: bool,
    force_ssl: bool,
    legacy_env: Option<Value>,
) -> Value {
    let mut site = json!({
        "id": id,
        "name": name,
        "state": "current",
        "custom_domain": custom_domain,
        "domain_aliases": [],
        "ssl": ssl,
        "force_ssl": force_ssl,
        "url": format!("https://{name}.netlify.app"),
        "ssl_url": format!("https://{name}.netlify.app"),
        "managed_dns": true
    });
    if let Some(env) = legacy_env {
        site["build_settings"] = json!({ "env": env });
    }
    site
}

pub fn cert_json(state: &str, domains: &[&str], expires_in_days: i64) -> Value {
    let now = Utc::now();
    json!({
        "state": state,
        "domains": domains,
        "created_at": (now - Duration::days(30)).to_rfc3339(),
        "updated_at": (now - Duration::days(1)).to_rfc3339(),
        "expires_at": (now + Duration::days(expires_in_days)).to_rfc3339()
    })
}

pub fn env_var_json(key: &str, is_secret: bool, contexts: &[(&str, &str)]) -> Value {
    let values: Vec<Value> = contexts
        .iter()
        .enumerate()
        .map(|(idx, (context, value))| {
            json!({
                "id": format!("val-{key}-{idx}"),
                "context": context,
                "value": value
            })
        })
        .collect();
    json!({
        "key": key,
        "is_secret": is_secret,
        "scopes": ["builds", "functions"],
        "values": values,
        "updated_at": Utc::now().to_rfc3339(),
        "updated_by": { "email": "ana@northwind.example" }
    })
}

pub fn snapshot_json(id: &str, age_hours: i64, retention_days: i64) -> Value {
    let created = Utc::now() - Duration::hours(age_hours);
    json!({
        "id": id,
        "source_branch_id": "br-main",
        "manual": false,
        "created_at": created.to_rfc3339(),
        "timestamp": created.to_rfc3339(),
        "expires_at": (created + Duration::days(retention_days)).to_rfc3339(),
        "status": "completed",
        "metadata": { "source": "scheduled", "branch": "main" }
    })
}

impl FakeNetlify {
    /// The accounts this server has besides its usual one.
    pub fn accounts(&self) -> OwnAccounts {
        self.inner.lock().unwrap().accounts.clone()
    }

    /// Starts a synthetic Netlify server loaded with a clean, passing Pro Credit-based team.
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
        fake.seed_pro_passing();
        fake
    }

    /// Answers `path_and_query` with `pages` from now on, one a call, the last one for good.
    pub fn set(&self, path_and_query: &str, pages: Vec<Page>) {
        let mut inner = self.inner.lock().unwrap();
        inner.hits.remove(path_and_query);
        inner.pages.insert(path_and_query.to_owned(), pages);
    }

    pub fn link(&self, path_and_query: &str) -> String {
        self.origin.join(path_and_query).unwrap().to_string()
    }

    pub fn revoke(&self) {
        self.inner.lock().unwrap().revoked = true;
    }

    pub fn hits(&self, path_and_query: &str) -> usize {
        self.inner
            .lock()
            .unwrap()
            .hits
            .get(path_and_query)
            .copied()
            .unwrap_or(0)
    }

    pub fn non_get_hits(&self) -> usize {
        self.inner.lock().unwrap().non_get_hits
    }

    /// Configures a passing Pro Credit-based workspace with 2 Owners, active audit log, 2 active
    /// sites (one with custom domain + valid TLS + current DB snapshot, one without DB), properly
    /// masked & context-isolated secrets containing [`SECRET_CANARY`], and secret scanning enabled.
    pub fn seed_pro_passing(&self) {
        let account = account_json("Pro", "pro", &["mem-ana", "mem-ben"]);
        self.set(
            "/api/v1/user",
            vec![Page::ok(user_json(
                "mem-ana",
                "Ana Lin",
                "ana@northwind.example",
            ))],
        );
        self.set(
            "/api/v1/accounts?page=1&per_page=100",
            vec![Page::ok(json!([account.clone()]))],
        );
        self.set(
            &format!("/api/v1/accounts/{ACCOUNT_ID}"),
            vec![Page::ok(account)],
        );
        self.set(
            &format!("/api/v1/{ACCOUNT_SLUG}/members?page=1&per_page=100"),
            vec![Page::ok(json!([
                member_json("mem-ana", "Ana Lin", "ana@northwind.example", "Owner"),
                member_json("mem-ben", "Ben Park", "ben@northwind.example", "Owner"),
                member_json("mem-dev", "Dev Roy", "dev@northwind.example", "Developer")
            ]))],
        );
        self.set(
            &format!("/api/v1/accounts/{ACCOUNT_ID}/audit?page=1&per_page=100"),
            vec![Page::ok(json!([{
                "id": "aud-1",
                "account_id": ACCOUNT_ID,
                "payload": {
                    "actor_id": "mem-ana",
                    "actor_name": "Ana Lin",
                    "actor_email": "ana@northwind.example",
                    "action": "updated site settings",
                    "log_type": "project",
                    "timestamp": (Utc::now() - Duration::hours(2)).to_rfc3339()
                }
            }]))],
        );
        self.set(
            &format!("/api/v1/{ACCOUNT_SLUG}/sites?page=1&per_page=100"),
            vec![Page::ok(json!([
                site_json(
                    SITE_APP_ID,
                    "northwind-app",
                    Some("app.northwind.example"),
                    true,
                    true,
                    None
                ),
                site_json(SITE_DOCS_ID, "northwind-docs", None, true, true, None)
            ]))],
        );
        self.set(
            &format!("/api/v1/sites/{SITE_APP_ID}/ssl"),
            vec![Page::ok(cert_json(
                "provisioned",
                &["app.northwind.example"],
                60,
            ))],
        );
        self.set(
            &format!("/api/v1/accounts/{ACCOUNT_ID}/env?page=1&per_page=100"),
            vec![Page::ok(json!([env_var_json(
                "PUBLIC_THEME",
                false,
                &[("all", "light")]
            )]))],
        );
        self.set(
            &format!("/api/v1/accounts/{ACCOUNT_ID}/env?site_id={SITE_APP_ID}&page=1&per_page=100"),
            vec![Page::ok(json!([
                env_var_json(
                    "STRIPE_API_SECRET",
                    true,
                    &[
                        ("production", SECRET_CANARY),
                        ("deploy-preview", "preview-dummy-val")
                    ]
                ),
                env_var_json("SECRETS_SCAN_ENABLED", false, &[("all", "true")])
            ]))],
        );
        self.set(
            &format!(
                "/api/v1/accounts/{ACCOUNT_ID}/env?site_id={SITE_DOCS_ID}&page=1&per_page=100"
            ),
            vec![Page::ok(json!([]))],
        );
        self.set(
            &format!("/api/v1/sites/{SITE_APP_ID}/database/snapshots"),
            vec![Page::ok(json!({
                "snapshots": [snapshot_json("snap-1", 4, 30)]
            }))],
        );
        self.set(
            &format!("/api/v1/sites/{SITE_DOCS_ID}/database/snapshots"),
            vec![Page::status(StatusCode::NOT_FOUND)],
        );
    }

    /// Switches the fixture team to the named plan tier (e.g. `"Free"`/`"free"`,
    /// `"Legacy Pro"`/`"legacy-pro"`).
    pub fn set_plan(&self, type_name: &str, type_slug: &str, owner_ids: &[&str]) {
        let account = account_json(type_name, type_slug, owner_ids);
        self.set(
            "/api/v1/accounts?page=1&per_page=100",
            vec![Page::ok(json!([account.clone()]))],
        );
        self.set(
            &format!("/api/v1/accounts/{ACCOUNT_ID}"),
            vec![Page::ok(account)],
        );
    }

    /// Simulates a reduced-privilege Developer token receiving HTTP 403 on Team Owner endpoints
    /// (`/members`, `/audit`, team `/env`) while site HTTPS and TLS reads still succeed.
    pub fn set_developer_403(&self) {
        self.set(
            "/api/v1/user",
            vec![Page::ok(user_json(
                "mem-dev",
                "Dev Roy",
                "dev@northwind.example",
            ))],
        );
        self.set(
            &format!("/api/v1/{ACCOUNT_SLUG}/members?page=1&per_page=100"),
            vec![Page::status(StatusCode::FORBIDDEN)],
        );
        self.set(
            &format!("/api/v1/accounts/{ACCOUNT_ID}/audit?page=1&per_page=100"),
            vec![Page::status(StatusCode::FORBIDDEN)],
        );
        self.set(
            &format!("/api/v1/accounts/{ACCOUNT_ID}/env?page=1&per_page=100"),
            vec![Page::status(StatusCode::FORBIDDEN)],
        );
    }

    /// Simulates a Developer token on a Pro team where Netlify returns HTTP `200 []` on
    /// `GET /api/v1/accounts/{account_id}/env`, silently omitting shared team env vars per
    /// `https://docs.netlify.com/api-and-cli-guides/api-guides/get-started-with-api/#get-environment-variables`.
    pub fn set_developer_200_omitted_shared_env(&self) {
        self.set(
            "/api/v1/user",
            vec![Page::ok(user_json(
                "mem-dev",
                "Dev Roy",
                "dev@northwind.example",
            ))],
        );
        self.set(
            &format!("/api/v1/accounts/{ACCOUNT_ID}/env?page=1&per_page=100"),
            vec![Page::ok(json!([]))],
        );
    }
}

async fn handle(
    State(inner): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let accounts = inner.lock().unwrap().accounts.clone();
    if let Some(own) = accounts.opened_by(&headers).await {
        let page = own_team(&own, uri.path());
        return (page.status, axum::Json(page.body)).into_response();
    }
    let mut inner = inner.lock().unwrap();
    if method != Method::GET {
        inner.non_get_hits += 1;
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let authorized = !inner.revoked
        && headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            == Some(format!("Bearer {TOKEN}").as_str());
    if !authorized {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let key = uri
        .path_and_query()
        .map(|path| path.as_str().to_owned())
        .unwrap_or_default();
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
