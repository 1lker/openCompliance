//! A synthetic Cloudflare Client API v4 for tests: strictly GET fixtures served over local HTTP,
//! accepting only the one fixture Account API Token. No test calls Cloudflare.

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
use chrono::{Duration, SecondsFormat, Utc};
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::Notify};
use url::Url;

use super::rules::{
    CLOUDFLARE_MANAGED_RULESET_ID, EXCLUDED_MEMBER_EMAILS, EXEMPT_ZONES, LEAVER_GRACE_DAYS,
    PARAMETERS, REQUIRE_EVENTS_IN_DAYS, RuleSettings, SUPER_ADMIN_COUNT_RANGE,
};
use crate::test_settings::{Settings, Value as SettingValue};

/// The only Account API Token the synthetic Cloudflare API accepts.
pub const TOKEN: &str = "cfat_fixture_token_9d4e2a7c1b8f03e5";
/// The fixture Cloudflare Account ID (32-char hex).
pub const ACCOUNT_ID: &str = "0123456789abcdef0123456789abcdef";
/// Active Pro zone in the Northwind fixture.
pub const ZONE_PROD_ID: &str = "zone1111111111111111111111111111";
/// Active Free-plan zone helper ID.
pub const ZONE_FREE_ID: &str = "zone2222222222222222222222222222";

/// Members of the Northwind fixture.
pub const MEMBER_ANA: &str = "mem-ana";
pub const MEMBER_BEN: &str = "mem-ben";
pub const MEMBER_CORA: &str = "mem-cora";
pub const GROUP_ADMINS: &str = "grp-admins";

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
            body: json!({
                "success": false,
                "errors": [{"code": 10000, "message": "Request refused"}],
                "messages": [],
                "result": null
            }),
            headers: Vec::new(),
        }
    }

    pub fn cf_error(status: StatusCode, code: i64, message: &str) -> Self {
        Self {
            status,
            body: json!({
                "success": false,
                "errors": [{"code": code, "message": message}],
                "messages": [],
                "result": null
            }),
            headers: Vec::new(),
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }
}

pub fn envelope(result: Value) -> Value {
    json!({
        "success": true,
        "errors": [],
        "messages": [],
        "result": result
    })
}

/// Paginated envelope without `total_pages`, matching Cloudflare's documented `result_info`
/// schema for `/accounts/{account_id}/members`, `/iam/user_groups`, and group `/members`
/// (`https://developers.cloudflare.com/api/resources/accounts/subresources/members/methods/list/`,
/// `https://developers.cloudflare.com/api/resources/iam/subresources/user_groups/methods/list/`).
pub fn paged_envelope_without_total_pages(
    result: Vec<Value>,
    page: u32,
    per_page: u32,
    total_count: u64,
) -> Value {
    json!({
        "success": true,
        "errors": [],
        "messages": [],
        "result": result,
        "result_info": {
            "page": page,
            "per_page": per_page,
            "count": result.len(),
            "total_count": total_count
        }
    })
}

pub fn paged_envelope(
    result: Vec<Value>,
    page: u32,
    per_page: u32,
    total_count: u64,
    total_pages: u32,
) -> Value {
    json!({
        "success": true,
        "errors": [],
        "messages": [],
        "result": result,
        "result_info": {
            "page": page,
            "per_page": per_page,
            "count": result.len(),
            "total_count": total_count,
            "total_pages": total_pages
        }
    })
}

pub fn member_json(
    id: &str,
    email: &str,
    status: &str,
    two_factor: Option<bool>,
    role_names: &[&str],
) -> Value {
    let roles: Vec<Value> = role_names
        .iter()
        .enumerate()
        .map(|(index, name)| json!({"id": format!("role-{index}"), "name": name}))
        .collect();
    json!({
        "id": id,
        "status": status,
        "email": email,
        "user": {
            "id": format!("usr-{id}"),
            "email": email,
            "two_factor_authentication_enabled": two_factor
        },
        "roles": roles,
        "policies": []
    })
}

pub fn zone_json(id: &str, name: &str, legacy_plan: &str, plan_name: &str, paused: bool) -> Value {
    json!({
        "id": id,
        "name": name,
        "status": "active",
        "paused": paused,
        "type": "full",
        "plan": {
            "id": format!("plan-{legacy_plan}"),
            "legacy_id": legacy_plan,
            "name": plan_name
        }
    })
}

// Matches Cloudflare's documented `/zones/{zone_id}/entitlements` 200 payload with numeric
// `int64` `feature.id` and empty `deleted_date`
// (`https://developers.cloudflare.com/api/resources/zones/subresources/entitlements/methods/list/`).
pub fn waf_entitlement(allocated: bool) -> Value {
    json!({
        "id": "waf.managed_rulesets",
        "created_date": "2021-09-17T20:39:02.000000",
        "deleted_date": "",
        "edited_date": "2021-09-17T20:39:11.000000",
        "feature": {
            "feature_set": "waf",
            "id": 42,
            "key": "waf.managed_rulesets",
            "name": "WAF Managed Rulesets"
        },
        "allocation": {
            "type": "bool",
            "value": allocated
        }
    })
}

pub fn setting_json(id: &str, value: &str) -> Value {
    envelope(json!({
        "id": id,
        "value": value,
        "editable": true,
        "modified_on": Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
    }))
}

pub fn waf_ruleset_json_with_expression(
    ruleset_id: &str,
    enabled: bool,
    override_action: Option<&str>,
    expression: &str,
) -> Value {
    let mut action_params = json!({ "id": ruleset_id });
    if let Some(action) = override_action {
        action_params["overrides"] = json!({ "action": action });
    }
    envelope(json!({
        "id": "ep-waf-1",
        "phase": "http_request_firewall_managed",
        "version": "1",
        "last_updated": Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        "rules": [
            {
                "id": "rule-managed-1",
                "action": "execute",
                "enabled": enabled,
                "expression": expression,
                "action_parameters": action_params
            }
        ]
    }))
}

pub fn waf_ruleset_json(ruleset_id: &str, enabled: bool, override_action: Option<&str>) -> Value {
    waf_ruleset_json_with_expression(ruleset_id, enabled, override_action, "true")
}

pub fn audit_event_json(hours_ago: i64, context: &str) -> Value {
    let time = (Utc::now() - Duration::hours(hours_ago)).to_rfc3339_opts(SecondsFormat::Secs, true);
    json!({
        "id": format!("evt-{hours_ago}"),
        "action": {
            "type": "update",
            "result": "success",
            "time": time
        },
        "actor": {
            "context": context,
            "email": "ana@northwind.example"
        }
    })
}

/// A token file holding [`TOKEN`].
pub fn token_file() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("cloudflare-token");
    std::fs::write(&path, format!("{TOKEN}\n")).unwrap();
    (directory, path)
}

/// Operator settings that allow every parameterized rule to render a decisive pass/fail verdict:
/// confirmed empty exclusion lists (`none`), 2 to 4 Super Administrators, 1 leaver grace day, and
/// audit events required within 7 days.
pub fn configured_settings() -> RuleSettings {
    RuleSettings {
        all_members_2fa: Settings::defaults(PARAMETERS[0].parameters)
            .with(
                EXCLUDED_MEMBER_EMAILS.key,
                SettingValue::Names { names: Vec::new() },
            )
            .into_vec(),
        super_admin_count: Settings::defaults(PARAMETERS[1].parameters)
            .with(
                SUPER_ADMIN_COUNT_RANGE.key,
                SettingValue::Range { min: 2, max: 4 },
            )
            .into_vec(),
        leavers_removed: Settings::defaults(PARAMETERS[2].parameters)
            .with(LEAVER_GRACE_DAYS.key, SettingValue::Days { days: 1 })
            .into_vec(),
        audit_logs_active: Settings::defaults(PARAMETERS[3].parameters)
            .with(REQUIRE_EVENTS_IN_DAYS.key, SettingValue::Days { days: 7 })
            .into_vec(),
        ssl_mode_full_strict: Settings::defaults(PARAMETERS[4].parameters)
            .with(EXEMPT_ZONES.key, SettingValue::Names { names: Vec::new() })
            .into_vec(),
        always_use_https: Settings::defaults(PARAMETERS[5].parameters)
            .with(EXEMPT_ZONES.key, SettingValue::Names { names: Vec::new() })
            .into_vec(),
        min_tls_version: Settings::defaults(PARAMETERS[6].parameters)
            .with(EXEMPT_ZONES.key, SettingValue::Names { names: Vec::new() })
            .into_vec(),
    }
}

#[derive(Default)]
struct Inner {
    pages: HashMap<String, Vec<Page>>,
    hits: HashMap<String, usize>,
    requests: Vec<(String, String)>,
    expected_token: Option<String>,
    revoked: bool,
    /// Accounts of their own, by the token that opens them. See [`FakeCloudflare::add_account`].
    accounts: HashMap<String, String>,
    used_tokens: Vec<String>,
    gates: HashMap<String, (Arc<Notify>, Arc<Notify>)>,
}

/// What Cloudflare answers on `path` to the token of `account`, which has no zones.
fn own_account(account: &str, path: &str) -> Page {
    let own = format!("/client/v4/accounts/{account}");
    if path == own {
        Page::ok(envelope(json!({
            "id": account,
            "name": account,
            "type": "standard",
            "settings": { "enforce_twofactor": true }
        })))
    } else if path.starts_with("/client/v4/accounts/") && !path.starts_with(&format!("{own}/")) {
        Page::cf_error(
            StatusCode::FORBIDDEN,
            9109,
            "Unauthorized to access requested resource",
        )
    } else {
        Page::ok(paged_envelope(Vec::new(), 1, 50, 0, 1))
    }
}

/// Runs the schedule that is due, as the server's scheduler does. Returns whether it may have left
/// another one due.
pub async fn run_due_once(
    pool: &sqlx::PgPool,
    connector: &super::Connector,
) -> Result<bool, sqlx::Error> {
    super::run_due(pool, connector).await
}

#[derive(Clone)]
pub struct FakeCloudflare {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

impl FakeCloudflare {
    /// Starts a synthetic Cloudflare API seeded with a passing Northwind account (Pro zone).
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
        fake.seed_passing();
        fake
    }

    /// Registers fixture responses for `key` (exact path+query or fallback path).
    pub fn set(&self, key: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .pages
            .insert(key.to_owned(), pages);
    }

    /// Adds an account of its own, which only `token` opens.
    pub fn add_account(&self, token: &str, account: &str) {
        self.inner
            .lock()
            .unwrap()
            .accounts
            .insert(token.to_owned(), account.to_owned());
    }

    /// The tokens of the accounts of [`Self::add_account`] used since the last call.
    pub fn take_tokens(&self) -> Vec<String> {
        std::mem::take(&mut self.inner.lock().unwrap().used_tokens)
    }

    /// Holds the next request to `path`. Returns `(entered, release)`: `entered` is notified once
    /// the request is there, and it is answered after `release.notify_one()`.
    pub fn gate_path(&self, path: &str) -> (Arc<Notify>, Arc<Notify>) {
        let gate = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        self.inner
            .lock()
            .unwrap()
            .gates
            .insert(path.to_owned(), gate.clone());
        gate
    }

    pub fn accept_only(&self, value: &str) {
        self.inner.lock().unwrap().expected_token = Some(value.to_owned());
    }

    /// Refuses every request with HTTP 401 from now on (simulates a revoked/expired token).
    pub fn revoke(&self) {
        self.inner.lock().unwrap().revoked = true;
    }

    pub fn hits(&self, key: &str) -> usize {
        self.inner
            .lock()
            .unwrap()
            .hits
            .get(key)
            .copied()
            .unwrap_or(0)
    }

    /// Every `(method, path_and_query)` requested so far.
    pub fn requests(&self) -> Vec<(String, String)> {
        self.inner.lock().unwrap().requests.clone()
    }

    pub fn seed_passing(&self) {
        self.set(
            &format!("/client/v4/accounts/{ACCOUNT_ID}"),
            vec![Page::ok(envelope(json!({
                "id": ACCOUNT_ID,
                "name": "Northwind",
                "type": "standard",
                "settings": { "enforce_twofactor": true }
            })))],
        );
        self.set(
            &format!("/client/v4/accounts/{ACCOUNT_ID}/members?page=1&per_page=50"),
            vec![Page::ok(paged_envelope_without_total_pages(
                vec![
                    member_json(
                        MEMBER_ANA,
                        "ana@northwind.example",
                        "accepted",
                        Some(true),
                        &["Super Administrator - All Privileges"],
                    ),
                    member_json(
                        MEMBER_BEN,
                        "ben@northwind.example",
                        "accepted",
                        Some(true),
                        &["Administrator Read Only"],
                    ),
                    member_json(
                        MEMBER_CORA,
                        "cora@northwind.example",
                        "accepted",
                        Some(true),
                        &["Administrator"],
                    ),
                ],
                1,
                50,
                3,
            ))],
        );
        // Ben inherits Super Administrator through an IAM User Group.
        self.set(
            &format!("/client/v4/accounts/{ACCOUNT_ID}/iam/user_groups?page=1&per_page=500"),
            vec![Page::ok(paged_envelope_without_total_pages(
                vec![json!({
                    "id": GROUP_ADMINS,
                    "name": "Platform Super Admins",
                    "policies": [
                        {
                            "id": "pol-1",
                            "access": "allow",
                            "permission_groups": [
                                {"id": "pg-sa", "name": "Super Administrator - All Privileges"}
                            ]
                        }
                    ]
                })],
                1,
                500,
                1,
            ))],
        );
        self.set(
            &format!(
                "/client/v4/accounts/{ACCOUNT_ID}/iam/user_groups/{GROUP_ADMINS}/members?page=1&per_page=500"
            ),
            vec![Page::ok(paged_envelope_without_total_pages(
                vec![json!({
                    "id": MEMBER_BEN,
                    "email": "ben@northwind.example",
                    "status": "accepted"
                })],
                1,
                500,
                1,
            ))],
        );
        self.set(
            &format!("/client/v4/accounts/{ACCOUNT_ID}/logs/audit"),
            vec![Page::ok(envelope(json!([
                audit_event_json(2, "api_token"),
                audit_event_json(12, "dash")
            ])))],
        );
        self.set(
            &format!("/client/v4/zones?account.id={ACCOUNT_ID}&status=active&page=1&per_page=50"),
            vec![Page::ok(paged_envelope(
                vec![zone_json(
                    ZONE_PROD_ID,
                    "northwind.example",
                    "pro",
                    "Pro Website",
                    false,
                )],
                1,
                50,
                1,
                1,
            ))],
        );
        self.set(
            &format!("/client/v4/zones/{ZONE_PROD_ID}/entitlements"),
            vec![Page::ok(envelope(json!([waf_entitlement(true)])))],
        );
        self.set(
            &format!("/client/v4/zones/{ZONE_PROD_ID}/settings/ssl"),
            vec![Page::ok(setting_json("ssl", "strict"))],
        );
        self.set(
            &format!("/client/v4/zones/{ZONE_PROD_ID}/settings/always_use_https"),
            vec![Page::ok(setting_json("always_use_https", "on"))],
        );
        self.set(
            &format!("/client/v4/zones/{ZONE_PROD_ID}/settings/min_tls_version"),
            vec![Page::ok(setting_json("min_tls_version", "1.2"))],
        );
        self.set(
            &format!(
                "/client/v4/zones/{ZONE_PROD_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
            ),
            vec![Page::ok(waf_ruleset_json(
                CLOUDFLARE_MANAGED_RULESET_ID,
                true,
                None,
            ))],
        );
    }

    /// Replaces the zone list with a single Free-plan zone lacking paid WAF managed rulesets.
    pub fn seed_free_zone(&self) {
        self.set(
            &format!("/client/v4/zones?account.id={ACCOUNT_ID}&status=active&page=1&per_page=50"),
            vec![Page::ok(paged_envelope(
                vec![zone_json(
                    ZONE_FREE_ID,
                    "free.northwind.example",
                    "free",
                    "Free Website",
                    false,
                )],
                1,
                50,
                1,
                1,
            ))],
        );
        self.set(
            &format!("/client/v4/zones/{ZONE_FREE_ID}/entitlements"),
            vec![Page::ok(envelope(json!([waf_entitlement(false)])))],
        );
        self.set(
            &format!("/client/v4/zones/{ZONE_FREE_ID}/settings/ssl"),
            vec![Page::ok(setting_json("ssl", "strict"))],
        );
        self.set(
            &format!("/client/v4/zones/{ZONE_FREE_ID}/settings/always_use_https"),
            vec![Page::ok(setting_json("always_use_https", "on"))],
        );
        self.set(
            &format!("/client/v4/zones/{ZONE_FREE_ID}/settings/min_tls_version"),
            vec![Page::ok(setting_json("min_tls_version", "1.2"))],
        );
    }
}

async fn handle(
    State(inner): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let gate = inner.lock().unwrap().gates.remove(uri.path());
    if let Some((entered, release)) = gate {
        entered.notify_one();
        release.notified().await;
    }
    let mut inner = inner.lock().unwrap();
    let full = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_default();
    let path_only = uri.path().to_owned();
    inner
        .requests
        .push((method.as_str().to_owned(), full.clone()));

    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }

    let own = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .and_then(|token| inner.accounts.get_key_value(token))
        .map(|(token, account)| (token.clone(), account.clone()));
    if let Some((token, account)) = own {
        inner.used_tokens.push(token);
        let page = own_account(&account, &path_only);
        return (page.status, axum::Json(page.body)).into_response();
    }

    let authorized = !inner.revoked
        && headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            == Some(
                format!(
                    "Bearer {}",
                    inner.expected_token.as_deref().unwrap_or(TOKEN)
                )
                .as_str(),
            );
    if !authorized {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({
                "success": false,
                "errors": [{"code": 10000, "message": "Invalid access token"}],
                "messages": [],
                "result": null
            })),
        )
            .into_response();
    }

    let matched_key = if inner.pages.contains_key(&full) {
        full
    } else if inner.pages.contains_key(&path_only) {
        path_only
    } else {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(json!({
                "success": false,
                "errors": [{"code": 10003, "message": "Not found"}],
                "messages": [],
                "result": null
            })),
        )
            .into_response();
    };

    let hit = {
        let hits = inner.hits.entry(matched_key.clone()).or_default();
        *hits += 1;
        *hits
    };
    let pages = inner.pages.get(&matched_key).unwrap();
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
