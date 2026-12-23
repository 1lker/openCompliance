//! A synthetic Supabase Management API for tests: strictly GET fixtures served via
//! `axum::handler::Handler::into_make_service` on a loopback listener, answered only for the one
//! Scoped PAT it knows. No test calls Supabase.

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
use chrono::{NaiveDate, Utc};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::{
    RunSettings,
    rules::{
        INTENTIONALLY_PUBLIC_BUCKETS, LEAVER_GRACE_DAYS, LEAVERS_PARAMETERS,
        STORAGE_BUCKETS_PARAMETERS,
    },
};
use crate::{
    connector_contract::Provider,
    hr_roster::{Person, Recorded, Roster, Status as HrStatus},
    test_settings::{Settings, Value as SettingValue},
    token_account::test_support::OwnAccounts,
};

/// The only Scoped PAT accepted by the synthetic Supabase API.
pub const TOKEN: &str = "sbp_fc_fixture_token_9d4e2a1c8b";
/// Default organization slug for fixtures.
pub const ORG_SLUG: &str = "northwind-org";
/// Default active production project ref.
pub const PROD_PROJECT: &str = "proj-prod-01";
/// Preview branch project ref that must be skipped by all project checks.
pub const BRANCH_PROJECT: &str = "proj-branch-99";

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
            body: json!({"message": "refused"}),
            headers: Vec::new(),
        }
    }

    pub fn status_body(status: StatusCode, body: Value) -> Self {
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
    non_get_hits: usize,
    revoked: bool,
    accounts: OwnAccounts,
}

/// What Supabase answers on `path` to the token of the organization `slug` alone.
fn own_organization(slug: &str, path: &str) -> Page {
    if path == format!("/v1/organizations/{slug}") {
        Page::ok(json!({ "id": slug, "slug": slug, "name": slug }))
    } else {
        Page::status(StatusCode::NOT_FOUND)
    }
}

#[derive(Clone)]
pub struct FakeSupabase {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

/// A temporary token file holding [`TOKEN`].
pub fn token_file() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("supabase-token");
    std::fs::write(&path, format!("{TOKEN}\n")).unwrap();
    (directory, path)
}

/// Builds `RunSettings` with optional grace days and optional approved public buckets.
pub fn run_settings(grace_days: Option<u16>, public_buckets: Option<Vec<&str>>) -> RunSettings {
    let mut leavers = Settings::defaults(LEAVERS_PARAMETERS.parameters);
    if let Some(days) = grace_days {
        leavers = leavers.with(LEAVER_GRACE_DAYS.key, SettingValue::Days { days });
    }
    let mut storage_buckets = Settings::defaults(STORAGE_BUCKETS_PARAMETERS.parameters);
    if let Some(names) = public_buckets {
        let normalized = INTENTIONALLY_PUBLIC_BUCKETS.normalized(SettingValue::Names {
            names: names.into_iter().map(str::to_owned).collect(),
        });
        storage_buckets = storage_buckets.with(INTENTIONALLY_PUBLIC_BUCKETS.key, normalized);
    }
    RunSettings {
        leavers,
        storage_buckets,
    }
}

/// Builds a complete HR roster with active workers and optional leavers.
pub fn hr_roster_recorded(people: Vec<Person>, complete: bool) -> Recorded {
    Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: Utc::now(),
            complete,
            people,
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    }
}

pub fn hr_person(
    id: &str,
    status: HrStatus,
    end_date: Option<&str>,
    work_email: Option<&str>,
) -> Person {
    Person {
        id: id.to_owned(),
        status,
        source_status: match status {
            HrStatus::Active => "ACTIVE",
            HrStatus::Leaver => "TERMINATED",
            HrStatus::NotStarted => "HIRED",
            HrStatus::Other => "OTHER",
        }
        .to_owned(),
        start_date: Some(NaiveDate::from_ymd_opt(2024, 1, 15).unwrap()),
        end_date: end_date.map(|day| day.parse().unwrap()),
        work_email: work_email.map(str::to_owned),
        manager_id: None,
        department: Some("Engineering".to_owned()),
        title: Some("Engineer".to_owned()),
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    }
}

pub fn member_v2(
    id: &str,
    email: &str,
    mfa_enabled: Option<bool>,
    is_sso_user: bool,
    role_names: &[&str],
) -> Value {
    let roles: Vec<Value> = role_names
        .iter()
        .map(|name| json!({ "name": name, "scope": "organization", "projects": [] }))
        .collect();
    member_v2_custom(id, Some(email), mfa_enabled, is_sso_user, roles)
}

/// Builds a v2 member entry with nullable `primary_email` and explicit `roles` objects
/// matching https://api.supabase.com/api/v2-json (`v2-list-organization-members`).
pub fn member_v2_custom(
    id: &str,
    email: Option<&str>,
    mfa_enabled: Option<bool>,
    is_sso_user: bool,
    roles: Vec<Value>,
) -> Value {
    let mut attributes = json!({
        "username": id,
        "primary_email": email,
        "is_sso_user": is_sso_user,
        "avatar_url": null,
        "roles": roles,
    });
    if let Some(mfa) = mfa_enabled {
        attributes["mfa_enabled"] = json!(mfa);
    }
    json!({
        "id": id,
        "type": "organization_member",
        "attributes": attributes,
    })
}

/// Builds a project entry matching `GET /v1/organizations/{slug}/projects`
/// (`v1-get-all-projects-for-organization`, https://api.supabase.com/api/v1-json).
pub fn project_entry(ref_id: &str, name: &str, status: &str, is_branch: bool) -> Value {
    json!({
        "ref": ref_id,
        "name": name,
        "cloud_provider": "AWS",
        "region": "us-east-1",
        "status": status,
        "is_branch": is_branch,
        "inserted_at": "2025-01-10T00:00:00Z",
        "databases": []
    })
}

pub fn healthy_backups(pitr_enabled: bool) -> Value {
    if pitr_enabled {
        json!({
            "region": "us-east-1",
            "walg_enabled": true,
            "pitr_enabled": true,
            "physical_backup_data": {
                "earliest_physical_backup_date_unix": 1764000000,
                "latest_physical_backup_date_unix": 1764900000
            },
            "backups": []
        })
    } else {
        json!({
            "region": "us-east-1",
            "walg_enabled": false,
            "pitr_enabled": false,
            "physical_backup_data": null,
            "backups": [
                {
                    "id": 101,
                    "is_physical_backup": false,
                    "status": "COMPLETED",
                    "inserted_at": "2026-12-06T03:00:00Z"
                },
                {
                    "id": 102,
                    "is_physical_backup": false,
                    "status": "PENDING",
                    "inserted_at": "2026-12-07T03:00:00Z"
                }
            ]
        })
    }
}

pub fn auth_config_payload(totp_enroll: bool, totp_verify: bool, max_factors: i64) -> Value {
    json!({
        "mfa_totp_enroll_enabled": totp_enroll,
        "mfa_totp_verify_enabled": totp_verify,
        "mfa_phone_enroll_enabled": false,
        "mfa_phone_verify_enabled": false,
        "mfa_web_authn_enroll_enabled": false,
        "mfa_web_authn_verify_enabled": false,
        "mfa_max_enrolled_factors": max_factors,
        "password_hibp_enabled": true,
        "password_min_length": 12,
        "mailer_autoconfirm": false,
        "refresh_token_rotation_enabled": true,
        "disable_signup": false,
        "external_email_enabled": true,
        "jwt_secret": "must-never-be-read-jwt-secret",
        "smtp_pass": "must-never-be-read-smtp-pass"
    })
}

impl FakeSupabase {
    /// The accounts this server has besides its usual one.
    pub fn accounts(&self) -> OwnAccounts {
        self.inner.lock().unwrap().accounts.clone()
    }

    /// Starts a synthetic Supabase Management API seeded with a healthy Pro organization where
    /// all 15 checks pass (when HR roster & settings are supplied).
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
        fake.seed_healthy_pro();
        fake
    }

    pub fn set(&self, path: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .pages
            .insert(path.to_owned(), pages);
    }

    pub fn remove(&self, path: &str) {
        self.inner.lock().unwrap().pages.remove(path);
    }

    pub fn link(&self, path: &str) -> String {
        self.origin.join(path).unwrap().to_string()
    }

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

    pub fn non_get_hits(&self) -> usize {
        self.inner.lock().unwrap().non_get_hits
    }

    /// Seeds a healthy Pro organization with two MFA-enabled members, one active production
    /// project and one preview branch (which must never be queried).
    pub fn seed_healthy_pro(&self) {
        self.set(
            &format!("/v1/organizations/{ORG_SLUG}"),
            vec![Page::ok(json!({
                "id": "org-uuid-1",
                "slug": ORG_SLUG,
                "name": "Northwind",
                "plan": "pro"
            }))],
        );
        self.set(
            &format!("/v2/organizations/{ORG_SLUG}/members?page%5Bsize%5D=100"),
            vec![Page::ok(json!({
                "data": [
                    member_v2("usr-ana", "ana@northwind.example", Some(true), false, &["owner"]),
                    member_v2(
                        "usr-ben",
                        "ben@northwind.example",
                        Some(true),
                        false,
                        &["developer"],
                    ),
                ],
                "links": { "next": null }
            }))],
        );
        self.set(
            &format!("/v1/organizations/{ORG_SLUG}/projects?offset=0&limit=100"),
            vec![Page::ok(json!({
                "projects": [
                    project_entry(PROD_PROJECT, "Production", "ACTIVE_HEALTHY", false),
                    project_entry(BRANCH_PROJECT, "PR Preview", "ACTIVE_HEALTHY", true)
                ],
                "pagination": { "count": 2, "limit": 100, "offset": 0 }
            }))],
        );
        self.set(
            &format!("/v1/projects/{PROD_PROJECT}/network-restrictions"),
            vec![Page::ok(json!({
                "entitlement": "allowed",
                "status": "applied",
                "config": {
                    "dbAllowedCidrs": ["203.0.113.0/24"],
                    "dbAllowedCidrsV6": []
                }
            }))],
        );
        self.set(
            &format!("/v1/projects/{PROD_PROJECT}/ssl-enforcement"),
            vec![Page::ok(json!({
                "currentConfig": { "database": true },
                "appliedSuccessfully": true
            }))],
        );
        self.set(
            &format!("/v1/projects/{PROD_PROJECT}/database/backups"),
            vec![Page::ok(healthy_backups(true))],
        );
        self.set(
            &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
            vec![Page::ok(json!({ "lints": [] }))],
        );
        self.set(
            &format!("/v1/projects/{PROD_PROJECT}/storage/buckets"),
            vec![Page::ok(json!([
                { "id": "private-docs", "name": "private-docs", "public": false }
            ]))],
        );
        self.set(
            &format!("/v1/projects/{PROD_PROJECT}/config/auth"),
            vec![Page::ok(auth_config_payload(true, true, 10))],
        );
    }

    /// Switches the organization to the Free plan with plan-gated endpoints.
    pub fn seed_free_plan(&self) {
        self.set(
            &format!("/v1/organizations/{ORG_SLUG}"),
            vec![Page::ok(json!({
                "id": "org-uuid-1",
                "slug": ORG_SLUG,
                "name": "Northwind Free",
                "plan": "free"
            }))],
        );
        self.set(
            &format!("/v1/projects/{PROD_PROJECT}/network-restrictions"),
            vec![Page::ok(json!({
                "entitlement": "disallowed",
                "status": "",
                "config": { "dbAllowedCidrs": [], "dbAllowedCidrsV6": [] }
            }))],
        );
        self.set(
            &format!("/v1/projects/{PROD_PROJECT}/ssl-enforcement"),
            vec![Page::status_body(
                StatusCode::BAD_REQUEST,
                json!({ "message": "Project is not allowed to configure SSL enforcements" }),
            )],
        );
        self.set(
            &format!("/v1/projects/{PROD_PROJECT}/database/backups"),
            vec![Page::ok(json!({
                "region": "us-east-1",
                "walg_enabled": false,
                "pitr_enabled": false,
                "physical_backup_data": null,
                "backups": []
            }))],
        );
        self.set(
            &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
            vec![Page::ok(json!({
                "lints": [
                    {
                        "name": "auth_leaked_password_protection",
                        "title": "Leaked Password Protection Disabled",
                        "level": "ERROR",
                        "categories": ["SECURITY"],
                        "detail": "Enable leaked password protection (Pro plan)."
                    },
                    {
                        "name": "pitr_not_enabled",
                        "title": "PITR Not Enabled",
                        "level": "ERROR",
                        "categories": ["SECURITY"],
                        "detail": "Enable PITR add-on."
                    }
                ]
            }))],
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
        let page = own_organization(&own, uri.path());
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
