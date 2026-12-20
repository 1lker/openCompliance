//! Synthetic Render Public API v1 server for offline tests.
//!
//! Uses `axum::handler::Handler` + `axum::serve` without building a router so every production
//! route-guard check remains clean. Never calls Render over the network.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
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
use tokio::{net::TcpListener, sync::Notify};
use url::Url;

use super::rules::Parameters;

/// Synthetic workspace-scoped API key accepted by [`FakeRender`].
pub const WORKSPACE_TOKEN: &str = "rnd_fixture_workspace_key_9a4c7e2b";
/// Synthetic Scale/Enterprise Organization Audit log API key accepted by [`FakeRender`].
pub const ORG_AUDIT_TOKEN: &str = "rnd_fixture_org_audit_key_3f8d1b6a";

pub const OWNER_ID: &str = "tea-northwind";
pub const OWNER_NAME: &str = "Northwind Cloud";
pub const ORG_ID: &str = "org-northwind";
pub const PROJECT_ID: &str = "prj-core";
pub const ENV_PROD_ID: &str = "env-prod";
pub const ENV_STAGING_ID: &str = "env-staging";
pub const SVC_WEB_ID: &str = "srv-web-prod";
pub const SVC_STATIC_ID: &str = "srv-docs-static";
pub const SVC_WORKER_ID: &str = "srv-worker-prod";
pub const PG_PRIMARY_ID: &str = "dpg-prod-primary";
pub const KV_QUEUE_ID: &str = "red-prod-queue";
pub const DISK_PROD_ID: &str = "dsk-prod-data";
pub const EVG_PROD_ID: &str = "evg-prod-app";

/// One synthetic HTTP response served by [`FakeRender`].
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

    pub fn created(body: Value) -> Self {
        Self {
            status: StatusCode::CREATED,
            body,
            headers: Vec::new(),
        }
    }

    pub fn status(status: StatusCode, body: Value) -> Self {
        Self {
            status,
            body,
            headers: Vec::new(),
        }
    }

    pub fn forbidden_scope(scope_hint: &str) -> Self {
        Self::status(
            StatusCode::FORBIDDEN,
            json!({
                "id": "err-scope",
                "code": "insufficient_token_scope",
                "message": format!("insufficient_token_scope: missing {scope_hint}")
            }),
        )
    }

    pub fn plan_gated(message: &str) -> Self {
        Self::status(
            StatusCode::FORBIDDEN,
            json!({
                "id": "err-plan",
                "message": message
            }),
        )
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
    called_paths: Vec<String>,
    accepted_keys: Option<(String, String)>,
    workspace_revoked: bool,
    org_audit_revoked: bool,
    accounts: Vec<Account>,
    sent_keys: Vec<String>,
    pause: Option<(String, Arc<Notify>, Arc<Notify>)>,
}

/// A Render workspace with no resources and the two keys that open it. See
/// [`FakeRender::add_account`].
struct Account {
    key: String,
    audit_key: String,
    owner_id: String,
    org_id: String,
}

impl Account {
    /// What Render answers to `sent`, one of this account's keys, on `path`.
    fn answer(&self, path: &str, sent: &str) -> Page {
        let owner = json!({"id": self.owner_id, "name": self.owner_id, "type": "team"});
        let own = format!("/v1/owners/{}", self.owner_id);
        let org_audit = format!("/v1/organizations/{}/audit-logs", self.org_id);
        if path.starts_with("/v1/organizations/") != (sent == self.audit_key) {
            return Page::status(StatusCode::UNAUTHORIZED, json!({"message": "unauthorized"}));
        }
        match path {
            "/v1/owners" => Page::ok(json!([{"cursor": "cur-owner", "owner": owner}])),
            _ if path == own => Page::ok(owner),
            _ if path == org_audit => Page::ok(json!([])),
            _ if path.starts_with("/v1/organizations/")
                || path.starts_with("/v1/owners/") && !path.starts_with(&format!("{own}/")) =>
            {
                Page::status(StatusCode::NOT_FOUND, json!({"message": "not found"}))
            }
            _ => Page::ok(json!([])),
        }
    }
}

/// Writes `secret` to a regular file inside `dir` for tests using server-side secret files.
pub fn write_secret_file(dir: &Path, name: &str, secret: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("{secret}\n")).expect("write Render test secret file");
    path
}

#[derive(Clone)]
pub struct FakeRender {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

/// Complete passing parameter set matching [`FakeRender`]'s default Northwind fixture.
pub fn compliant_parameters() -> Parameters {
    Parameters {
        leaver_grace_days: Some(1),
        audit_log_lookback_days: Some(30),
        org_audit_log_lookback_days: Some(30),
        min_admins: Some(1),
        max_admins: Some(3),
        approved_external_emails: Some(vec!["auditor@partner.example".to_owned()]),
        allowed_member_domains: Some(vec!["northwind.example".to_owned()]),
        approved_external_cidrs: Some(vec!["203.0.113.10/32".to_owned()]),
        min_allowed_prefix_length: Some(24),
        excluded_postgres_ids: None,
        initial_backup_grace_hours: Some(24),
        min_recovery_window_days: Some(7),
        minimum_supported_postgres_major_version: Some(15),
        protected_environment_ids: Some(vec![ENV_PROD_ID.to_owned()]),
        protected_environment_name_patterns: None,
        excluded_resource_ids: None,
        isolated_environment_ids: None,
        approved_public_service_ids: Some(vec![SVC_WEB_ID.to_owned(), SVC_STATIC_ID.to_owned()]),
        include_previews: Some(false),
        verification_grace_hours: Some(24),
        production_environment_ids: Some(vec![ENV_PROD_ID.to_owned()]),
        production_service_ids: None,
        max_snapshot_age_hours: Some(24),
        approved_global_env_group_ids: None,
        minimum_key_value_major_version: Some(8),
        restricted_service_ids: Some(vec![SVC_WEB_ID.to_owned()]),
        restricted_environment_ids: None,
        excluded_service_ids: None,
        min_hsts_max_age_seconds: Some(31_536_000),
        excluded_static_site_ids: None,
        persistent_key_value_ids: Some(vec![KV_QUEUE_ID.to_owned()]),
        required_persistence_modes: Some(vec!["journal_snapshot".to_owned()]),
        max_credential_age_days: Some(365),
        stale_credential_grace_days: Some(7),
    }
}

impl FakeRender {
    /// Starts a synthetic Render API server pre-populated with a fully compliant Scale workspace.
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
        fake.seed_compliant();
        fake
    }

    /// Serves `pages` in sequence for `path_or_path_and_query`, repeating the final page.
    pub fn set(&self, key: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .pages
            .insert(key.to_owned(), pages);
    }

    pub fn accept_only(&self, workspace: &str, audit: &str) {
        self.inner.lock().unwrap().accepted_keys = Some((workspace.to_owned(), audit.to_owned()));
    }

    /// Adds a Render workspace of its own, which only `key` opens, in the organization `org_id`,
    /// whose audit logs only `audit_key` opens.
    pub fn add_account(&self, key: &str, audit_key: &str, owner_id: &str, org_id: &str) {
        self.inner.lock().unwrap().accounts.push(Account {
            key: key.to_owned(),
            audit_key: audit_key.to_owned(),
            owner_id: owner_id.to_owned(),
            org_id: org_id.to_owned(),
        });
    }

    /// The keys of the requests since the last call.
    pub fn take_keys(&self) -> Vec<String> {
        std::mem::take(&mut self.inner.lock().unwrap().sent_keys)
    }

    pub fn revoke_workspace(&self) {
        self.inner.lock().unwrap().workspace_revoked = true;
    }

    pub fn revoke_org_audit(&self) {
        self.inner.lock().unwrap().org_audit_revoked = true;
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

    pub fn called_paths(&self) -> Vec<String> {
        self.inner.lock().unwrap().called_paths.clone()
    }

    pub fn clear_called_paths(&self) {
        self.inner.lock().unwrap().called_paths.clear();
    }

    /// Pauses the next request whose path matches `path_or_prefix` until the caller notifies the
    /// returned release handle, after notifying the returned entered handle.
    pub fn pause_once_on(&self, path_or_prefix: &str) -> (Arc<Notify>, Arc<Notify>) {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        self.inner.lock().unwrap().pause =
            Some((path_or_prefix.to_owned(), entered.clone(), release.clone()));
        (entered, release)
    }

    fn seed_compliant(&self) {
        let now = Utc::now();
        let ten_days_ago = (now - Duration::days(10)).to_rfc3339();
        let thirty_days_ago = (now - Duration::days(30)).to_rfc3339();
        let two_hours_ago = (now - Duration::hours(2)).to_rfc3339();
        let recent_event = (now - Duration::hours(1)).to_rfc3339();

        // Fixtures align with https://api-docs.render.com/openapi/render-public-api-1.json.
        self.set(
            "/v1/owners",
            vec![Page::ok(json!([{
                "cursor": "cur-owner-1",
                "owner": {
                    "id": OWNER_ID,
                    "name": OWNER_NAME,
                    "email": "ops@northwind.example",
                    "type": "team",
                    "ipAllowList": [{"cidrBlock": "203.0.113.10/32", "description": "VPN"}]
                }
            }]))],
        );
        self.set(
            &format!("/v1/owners/{OWNER_ID}"),
            vec![Page::ok(json!({
                "id": OWNER_ID,
                "name": OWNER_NAME,
                "email": "ops@northwind.example",
                "type": "team",
                "ipAllowList": [{"cidrBlock": "203.0.113.10/32", "description": "VPN"}]
            }))],
        );
        self.set(
            &format!("/v1/owners/{OWNER_ID}/members"),
            vec![Page::ok(json!([
                {
                    "userId": "usr-ana",
                    "name": "Ana Admin",
                    "email": "ana@northwind.example",
                    "role": "ADMIN",
                    "status": "active",
                    "mfaEnabled": true
                },
                {
                    "userId": "usr-ben",
                    "name": "Ben Dev",
                    "email": "ben@northwind.example",
                    "role": "DEVELOPER",
                    "status": "active",
                    "mfaEnabled": true
                }
            ]))],
        );
        self.set(
            &format!("/v1/owners/{OWNER_ID}/audit-logs"),
            vec![Page::ok(json!([{
                "cursor": "cur-ws-audit-1",
                "auditLog": {
                    "id": "aud-ws-1",
                    "timestamp": recent_event,
                    "event": "ChangeTeam2FAEnforcementEvent",
                    "status": "success",
                    "actor": {
                        "id": "usr-ana",
                        "email": "ana@northwind.example",
                        "type": "user"
                    },
                    "metadata": {}
                }
            }]))],
        );
        self.set(
            &format!("/v1/organizations/{ORG_ID}/audit-logs"),
            vec![Page::ok(json!([{
                "cursor": "cur-org-audit-1",
                "auditLog": {
                    "id": "aud-org-1",
                    "timestamp": recent_event,
                    "event": "CreateSSOConnectionEvent",
                    "status": "success",
                    "actor": {
                        "id": "usr-ana",
                        "email": "ana@northwind.example",
                        "type": "user"
                    },
                    "metadata": {}
                }
            }]))],
        );
        self.set(
            "/v1/projects",
            vec![Page::ok(json!([{
                "cursor": "cur-prj-1",
                "project": {
                    "id": PROJECT_ID,
                    "name": "Core Platform",
                    "ownerId": OWNER_ID,
                    "createdAt": thirty_days_ago,
                    "updatedAt": ten_days_ago,
                    "environmentIds": [ENV_PROD_ID, ENV_STAGING_ID]
                }
            }]))],
        );
        self.set(
            "/v1/environments",
            vec![Page::ok(json!([
                {
                    "cursor": "cur-env-1",
                    "environment": {
                        "id": ENV_PROD_ID,
                        "name": "production",
                        "projectId": PROJECT_ID,
                        "protectedStatus": "protected",
                        "networkIsolationEnabled": true,
                        "ipAllowList": [{"cidrBlock": "203.0.113.10/32", "description": "VPN"}],
                        "serviceIds": [SVC_WEB_ID, SVC_STATIC_ID, SVC_WORKER_ID],
                        "databasesIds": [PG_PRIMARY_ID],
                        "redisIds": [KV_QUEUE_ID],
                        "envGroupIds": [EVG_PROD_ID]
                    }
                },
                {
                    "cursor": "cur-env-2",
                    "environment": {
                        "id": ENV_STAGING_ID,
                        "name": "staging",
                        "projectId": PROJECT_ID,
                        "protectedStatus": "unprotected",
                        "networkIsolationEnabled": true,
                        "ipAllowList": [],
                        "serviceIds": [],
                        "databasesIds": [],
                        "redisIds": [],
                        "envGroupIds": []
                    }
                }
            ]))],
        );
        self.set(
            "/v1/services",
            vec![Page::ok(json!([
                {
                    "cursor": "cur-svc-1",
                    "service": {
                        "id": SVC_WEB_ID,
                        "name": "northwind-api",
                        "slug": "northwind-api",
                        "ownerId": OWNER_ID,
                        "type": "web_service",
                        "environmentId": ENV_PROD_ID,
                        "suspended": "not_suspended",
                        "repo": "https://github.com/northwind/api",
                        "branch": "main",
                        "autoDeploy": "yes",
                        "autoDeployTrigger": "checksPass",
                        "notifyOnFail": "default",
                        "rootDir": "",
                        "dashboardUrl": format!("https://dashboard.render.com/web/{SVC_WEB_ID}"),
                        "createdAt": thirty_days_ago,
                        "updatedAt": ten_days_ago,
                        "serviceDetails": {
                            "plan": "standard",
                            "url": "https://northwind-api.onrender.com",
                            "renderSubdomainPolicy": "disabled",
                            "ipAllowList": [{"cidrBlock": "203.0.113.10/32", "description": "VPN"}]
                        }
                    }
                },
                {
                    "cursor": "cur-svc-2",
                    "service": {
                        "id": SVC_STATIC_ID,
                        "name": "northwind-docs",
                        "slug": "northwind-docs",
                        "ownerId": OWNER_ID,
                        "type": "static_site",
                        "environmentId": ENV_PROD_ID,
                        "suspended": "not_suspended",
                        "repo": "https://github.com/northwind/docs",
                        "branch": "main",
                        "autoDeploy": "no",
                        "autoDeployTrigger": "off",
                        "notifyOnFail": "default",
                        "rootDir": "",
                        "dashboardUrl": format!("https://dashboard.render.com/static/{SVC_STATIC_ID}"),
                        "createdAt": thirty_days_ago,
                        "updatedAt": ten_days_ago,
                        "serviceDetails": {
                            "url": "https://northwind-docs.onrender.com",
                            "renderSubdomainPolicy": "disabled"
                        }
                    }
                },
                {
                    "cursor": "cur-svc-3",
                    "service": {
                        "id": SVC_WORKER_ID,
                        "name": "northwind-worker",
                        "slug": "northwind-worker",
                        "ownerId": OWNER_ID,
                        "type": "background_worker",
                        "environmentId": ENV_PROD_ID,
                        "suspended": "not_suspended",
                        "repo": "https://github.com/northwind/worker",
                        "branch": "main",
                        "autoDeploy": "yes",
                        "autoDeployTrigger": "checksPass",
                        "notifyOnFail": "default",
                        "rootDir": "",
                        "dashboardUrl": format!("https://dashboard.render.com/worker/{SVC_WORKER_ID}"),
                        "createdAt": thirty_days_ago,
                        "updatedAt": ten_days_ago,
                        "serviceDetails": {
                            "plan": "standard"
                        }
                    }
                }
            ]))],
        );
        self.set(
            &format!("/v1/services/{SVC_WEB_ID}/custom-domains"),
            vec![Page::ok(json!([{
                "cursor": "cur-dom-1",
                "customDomain": {
                    "id": "cdm-api",
                    "name": "api.northwind.example",
                    "domainType": "subdomain",
                    "publicSuffix": "example",
                    "redirectForName": "",
                    "verificationStatus": "verified",
                    "createdAt": thirty_days_ago,
                    "server": {"id": SVC_WEB_ID, "name": "northwind-api"}
                }
            }]))],
        );
        self.set(
            &format!("/v1/services/{SVC_STATIC_ID}/custom-domains"),
            vec![Page::ok(json!([{
                "cursor": "cur-dom-2",
                "customDomain": {
                    "id": "cdm-docs",
                    "name": "docs.northwind.example",
                    "domainType": "subdomain",
                    "publicSuffix": "example",
                    "redirectForName": "",
                    "verificationStatus": "verified",
                    "createdAt": thirty_days_ago,
                    "server": {"id": SVC_STATIC_ID, "name": "northwind-docs"}
                }
            }]))],
        );
        self.set(
            &format!("/v1/services/{SVC_STATIC_ID}/headers"),
            vec![Page::ok(json!([{
                "cursor": "cur-hdr-1",
                "header": {
                    "id": "hdr-hsts",
                    "path": "/*",
                    "name": "Strict-Transport-Security",
                    "value": "max-age=63072000; includeSubDomains"
                }
            }]))],
        );
        self.set(
            "/v1/postgres",
            vec![Page::ok(json!([{
                "cursor": "cur-pg-1",
                "postgres": {
                    "id": PG_PRIMARY_ID,
                    "name": "northwind-db",
                    "ownerId": OWNER_ID,
                    "databaseName": "northwind",
                    "databaseUser": "northwind_app_2026",
                    "dashboardUrl": format!("https://dashboard.render.com/d/{PG_PRIMARY_ID}"),
                    "environmentId": ENV_PROD_ID,
                    "region": "oregon",
                    "role": "primary",
                    "suspended": "not_suspended",
                    "status": "available",
                    "plan": "2c-8g",
                    "version": "16",
                    "createdAt": thirty_days_ago,
                    "updatedAt": ten_days_ago,
                    "highAvailabilityEnabled": true,
                    "diskSizeGB": 100,
                    "diskAutoscalingEnabled": true,
                    "readReplicas": [],
                    "ipAllowList": [{"cidrBlock": "203.0.113.10/32", "description": "VPN"}]
                }
            }]))],
        );
        self.set(
            &format!("/v1/postgres/{PG_PRIMARY_ID}/recovery"),
            vec![Page::ok(json!({
                "recoveryStatus": "AVAILABLE",
                "startsAt": ten_days_ago
            }))],
        );
        self.set(
            &format!("/v1/postgres/{PG_PRIMARY_ID}/credentials"),
            vec![Page::ok(json!([
                {
                    "username": "northwind_app_2026",
                    "default": true,
                    "createdAt": thirty_days_ago,
                    "openConnections": 8
                }
            ]))],
        );
        self.set(
            "/v1/key-value",
            vec![Page::ok(json!([{
                "cursor": "cur-kv-1",
                "keyValue": {
                    "id": KV_QUEUE_ID,
                    "name": "northwind-queue",
                    "ownerId": OWNER_ID,
                    "environmentId": ENV_PROD_ID,
                    "region": "oregon",
                    "status": "available",
                    "plan": "standard",
                    "version": "8.1.3",
                    "createdAt": thirty_days_ago,
                    "updatedAt": ten_days_ago,
                    "ipAllowList": [],
                    "options": {
                        "persistenceMode": "journal_snapshot",
                        "maxmemoryPolicy": "noeviction"
                    }
                }
            }]))],
        );
        self.set(
            "/v1/disks",
            vec![Page::ok(json!([{
                "cursor": "cur-dsk-1",
                "disk": {
                    "id": DISK_PROD_ID,
                    "name": "worker-cache",
                    "serviceId": SVC_WORKER_ID,
                    "mountPath": "/var/data",
                    "sizeGB": 20,
                    "createdAt": thirty_days_ago,
                    "updatedAt": ten_days_ago
                }
            }]))],
        );
        // Render OpenAPI documents HTTP 201 on GET /v1/disks/{diskId}/snapshots.
        self.set(
            &format!("/v1/disks/{DISK_PROD_ID}/snapshots"),
            vec![Page::created(json!([
                {
                    "snapshotKey": "snap-2026-12-07",
                    "instanceId": "inst-1",
                    "createdAt": two_hours_ago
                }
            ]))],
        );
        // Bare array without cursor wrapper (matching Render OpenAPI 200 schema quirk).
        self.set(
            "/v1/env-groups",
            vec![Page::ok(json!([
                {
                    "id": EVG_PROD_ID,
                    "name": "prod-app-config",
                    "ownerId": OWNER_ID,
                    "environmentId": ENV_PROD_ID,
                    "serviceLinks": [{"id": SVC_WEB_ID, "name": "northwind-api", "type": "web"}],
                    "createdAt": thirty_days_ago,
                    "updatedAt": ten_days_ago
                }
            ]))],
        );
        self.set(
            &format!("/v1/logs/streams/owner/{OWNER_ID}"),
            vec![Page::ok(json!({
                "id": "lgs-default",
                "ownerId": OWNER_ID,
                "endpoint": "logs.northwind.example:6514",
                "preview": "send"
            }))],
        );
        // Bare array without cursor wrapper (matching Render OpenAPI 200 schema quirk).
        self.set("/v1/logs/streams/resource", vec![Page::ok(json!([]))]);
    }
}

fn has_query_param(uri: &Uri, name: &str) -> bool {
    uri.query().is_some_and(|query| {
        query.split('&').any(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            k == name && !v.trim().is_empty()
        })
    })
}

async fn handle(
    State(inner): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if method != Method::GET {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            axum::Json(json!({"message": "method not allowed"})),
        )
            .into_response();
    }

    let path = uri.path().to_owned();
    let full = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| path.clone());

    let pause = {
        let mut guard = inner.lock().unwrap();
        if let Some((prefix, entered, release)) = guard.pause.take() {
            if path == prefix || full.starts_with(&prefix) {
                Some((entered, release))
            } else {
                guard.pause = Some((prefix, entered, release));
                None
            }
        } else {
            None
        }
    };
    if let Some((entered, release)) = pause {
        entered.notify_one();
        release.notified().await;
    }

    let mut inner = inner.lock().unwrap();
    inner.called_paths.push(full.clone());

    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    let sent = auth
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default();
    inner.sent_keys.push(sent.to_owned());
    if let Some(account) = inner
        .accounts
        .iter()
        .find(|account| account.key == sent || account.audit_key == sent)
    {
        return respond(account.answer(&path, sent));
    }
    let (workspace, audit) = inner
        .accepted_keys
        .as_ref()
        .map_or((WORKSPACE_TOKEN, ORG_AUDIT_TOKEN), |(w, a)| {
            (w.as_str(), a.as_str())
        });
    let workspace_auth = format!("Bearer {workspace}");
    let org_auth = format!("Bearer {audit}");

    let is_org_audit = path.starts_with("/v1/organizations/");
    let is_ws_audit = path.ends_with("/audit-logs") && !is_org_audit;
    let authorized = if is_org_audit {
        !inner.org_audit_revoked && auth == Some(org_auth.as_str())
    } else if is_ws_audit {
        (!inner.workspace_revoked && auth == Some(workspace_auth.as_str()))
            || (!inner.org_audit_revoked && auth == Some(org_auth.as_str()))
    } else {
        !inner.workspace_revoked && auth == Some(workspace_auth.as_str())
    };
    if !authorized {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({"message": "unauthorized"})),
        )
            .into_response();
    }

    // Source: https://api-docs.render.com/reference/list-environments.md
    // GET /v1/environments requires `projectId`.
    if path == "/v1/environments"
        && !inner.pages.contains_key(&full)
        && !has_query_param(&uri, "projectId")
    {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({
                "id": "err-missing-project-id",
                "message": "projectId is required"
            })),
        )
            .into_response();
    }

    let lookup_key = if inner.pages.contains_key(&full) {
        full
    } else {
        path
    };
    let hit = {
        let count = inner.hits.entry(lookup_key.clone()).or_default();
        *count = count.saturating_add(1);
        *count
    };
    let Some(pages) = inner.pages.get(&lookup_key) else {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(json!({"message": "not found"})),
        )
            .into_response();
    };
    respond(pages[(hit - 1).min(pages.len() - 1)].clone())
}

fn respond(page: Page) -> Response {
    let mut response = (page.status, axum::Json(page.body)).into_response();
    for (name, value) in &page.headers {
        response.headers_mut().append(
            header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    response
}
