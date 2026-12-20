//! Synthetic MongoDB Atlas Administration API v2 + OAuth 2.0 token server for tests.
//! Serves `POST /api/oauth/token` and `GET /api/atlas/v2/...` using
//! `axum::serve(listener, handle.with_state(inner).into_make_service())` (never `Router::`).

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use axum::{
    extract::State,
    handler::Handler,
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{Duration, NaiveDate, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::{net::TcpListener, sync::Notify};
use url::Url;

use super::rules::{Parameters, RestoreScopeLevel};
use crate::{
    connector_contract::Provider,
    hr_roster::{Person, Recorded, Roster, Status},
};

pub const ORG_ID: &str = "5f0000000000000000000001";
pub const ORG_NAME: &str = "Northwind Cloud";
pub const GROUP_ID: &str = "6f0000000000000000000010";
pub const GROUP_NAME: &str = "Production";
pub const CLUSTER_NAME: &str = "prod-cluster-01";
pub const FLEX_NAME: &str = "flex-analytics-01";
pub const CLIENT_ID: &str = "mdb_sa_id_northwind_readonly_01";
pub const CLIENT_SECRET: &str = "mdb_sa_sk_fixture_secret_never_leak_9b4e7c";
pub const ACCESS_TOKEN: &str = "eyJ_fixture_atlas_bearer_token_never_leak_8a2d5f";

/// One synthetic HTTP response served by [`FakeMongodbAtlas`].
#[derive(Clone)]
pub struct Page {
    pub status: StatusCode,
    pub body: Value,
    pub headers: Vec<(String, String)>,
    pub delay: Option<StdDuration>,
}

impl Page {
    pub fn ok(body: Value) -> Self {
        Self {
            status: StatusCode::OK,
            body,
            headers: Vec::new(),
            delay: None,
        }
    }

    pub fn status(status: StatusCode, body: Value) -> Self {
        Self {
            status,
            body,
            headers: Vec::new(),
            delay: None,
        }
    }

    pub fn forbidden(detail: &str) -> Self {
        Self::status(
            StatusCode::FORBIDDEN,
            json!({
                "error": 403,
                "errorCode": "USER_UNAUTHORIZED",
                "reason": "Forbidden",
                "detail": detail,
            }),
        )
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    pub fn with_delay(mut self, delay: StdDuration) -> Self {
        self.delay = Some(delay);
        self
    }
}

#[derive(Default)]
struct Inner {
    pages: HashMap<String, Vec<Page>>,
    path_hits: HashMap<String, usize>,
    route_hits: HashMap<String, usize>,
    accept_headers: HashMap<String, Vec<String>>,
    queries_seen: HashMap<String, Vec<String>>,
    gates: HashMap<String, (Arc<Notify>, Arc<Notify>)>,
    revoked: bool,
    token_status: Option<StatusCode>,
    token_page: Option<Page>,
    token_delay: Option<StdDuration>,
    accounts: Vec<Account>,
    sent_secrets: Vec<String>,
}

/// An Atlas organization with no projects and the Service Account that opens it. See
/// [`FakeMongodbAtlas::add_account`].
#[derive(Clone)]
struct Account {
    client_id: String,
    secret: String,
    org_id: String,
}

impl Account {
    fn basic(&self) -> String {
        let credentials = format!("{}:{}", self.client_id, self.secret);
        format!("Basic {}", STANDARD.encode(credentials))
    }

    fn access_token(&self) -> String {
        format!("token-of-{}", self.org_id)
    }

    /// What Atlas answers to this account on `path`.
    fn answer(&self, path: &str) -> Page {
        let own = format!("/api/atlas/v2/orgs/{}", self.org_id);
        if path == own {
            Page::ok(json!({ "id": self.org_id, "name": self.org_id }))
        } else if path.starts_with("/api/atlas/v2/orgs/") && !path.starts_with(&format!("{own}/")) {
            Page::forbidden("not a member of this organization")
        } else {
            Page::ok(paged(Vec::new()))
        }
    }
}

#[derive(Clone)]
pub struct FakeMongodbAtlas {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

/// Parameters under which the default Northwind fixture passes every configured rule.
pub fn compliant_parameters() -> Parameters {
    Parameters {
        min_org_owners: Some(1),
        max_org_owners: Some(3),
        approved_org_owner_usernames: Some(vec!["owner@northwind.example".to_owned()]),
        approved_owner_programmatic_ids: Some(vec![]),
        leaver_grace_days: Some(1),
        check_database_users: Some(true),
        approved_privileged_db_users: Some(vec![]),
        require_explicit_scopes: Some(true),
        allowed_email_domains: Some(vec!["northwind.example".to_owned()]),
        approved_external_usernames: Some(vec![]),
        max_user_inactivity_days: Some(90),
        max_pending_invite_days: Some(14),
        exempt_usernames: Some(vec![]),
        max_secret_validity_hours: Some(2160),
        max_secret_age_days: Some(90),
        max_unused_secret_days: Some(30),
        approved_legacy_api_key_ids: Some(vec![]),
        approved_scram_db_users: Some(vec![]),
        min_cert_days_remaining: Some(30),
        max_idle_session_timeout_seconds: Some(1800),
        max_absolute_session_timeout_seconds: Some(28800),
        require_restrict_employee_access: Some(true),
        lookback_days: Some(30),
        min_allowed_cidr_prefix_length: Some(24),
        approved_cidr_exceptions: Some(vec![]),
        minimum_tls_protocol: Some("TLS1_2".to_owned()),
        allow_custom_cipher_config: Some(false),
        approved_custom_ciphers: None,
        max_snapshot_age_hours: Some(24),
        require_private_only: Some(false),
        require_search_node_cmk: Some(true),
        min_restore_window_days: Some(7),
        min_snapshot_retention_days: Some(30),
        require_cross_region_copy: Some(true),
        required_alert_event_types: Some(vec![
            "HOST_EXPOSED".to_owned(),
            "AWS_ENCRYPTION_KEY_NEEDS_ROTATION".to_owned(),
        ]),
        max_open_alert_age_days: Some(7),
        in_scope_projects_or_tags: Some(vec!["production".to_owned()]),
        max_restore_test_age_days: Some(90),
        scope_level: Some(RestoreScopeLevel::Cluster),
        require_log_redaction: Some(true),
        require_no_table_scan: Some(false),
        approved_support_grants: Some(vec![]),
        require_gen_ai_disabled: Some(true),
        require_data_explorer_disabled: Some(true),
    }
}

/// A complete HR roster with one active person and one departed person already removed from Atlas.
pub fn compliant_hr_roster() -> Recorded {
    let now = Utc::now();
    Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: now,
            complete: true,
            people: vec![
                Person {
                    id: "emp-owner".to_owned(),
                    status: Status::Active,
                    source_status: "ACTIVE".to_owned(),
                    start_date: NaiveDate::from_ymd_opt(2023, 1, 10),
                    end_date: None,
                    work_email: Some("owner@northwind.example".to_owned()),
                    manager_id: None,
                    department: Some("Engineering".to_owned()),
                    title: Some("VP Engineering".to_owned()),
                    sources: Vec::new(),
                    country: None,
                    candidate_id: None,
                    screening: None,
                },
                Person {
                    id: "emp-leaver".to_owned(),
                    status: Status::Leaver,
                    source_status: "TERMINATED".to_owned(),
                    start_date: NaiveDate::from_ymd_opt(2023, 3, 1),
                    end_date: Some((now - Duration::days(10)).date_naive()),
                    work_email: Some("departed@northwind.example".to_owned()),
                    manager_id: Some("emp-owner".to_owned()),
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

pub fn paged(results: Vec<Value>) -> Value {
    let total = results.len();
    json!({
        "results": results,
        "links": [],
        "totalCount": total,
    })
}

/// Paginated Atlas response for endpoints whose OpenAPI v2 specification does NOT declare
/// `includeCount` (e.g., `/orgs/{orgId}/serviceAccounts`, `/groups/{groupId}/serviceAccounts`,
/// `/groups/{groupId}/mongoDBVersions`).
pub fn paged_without_count(results: Vec<Value>) -> Value {
    json!({
        "results": results,
        "links": [],
    })
}

pub fn paged_with_next(results: Vec<Value>, total_count: usize, next_href: &str) -> Value {
    json!({
        "results": results,
        "links": [{ "rel": "next", "href": next_href }],
        "totalCount": total_count,
    })
}

/// Claims a due schedule row via `store::claim_due` for DB-backed router/schedule tests.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<i64>, sqlx::Error> {
    Ok(super::store::claim_due(pool, Some(workspace))
        .await?
        .map(|claim| claim.fence))
}

/// Runs one scheduled collection cycle when due (`store::claim_due` -> `run_scheduled`).
pub async fn run_due_once(pool: &PgPool, config: &super::Config) -> Result<bool, sqlx::Error> {
    let Some(claim) = super::store::claim_due(pool, config.workspace()).await? else {
        return Ok(false);
    };
    let _ = super::run_scheduled(pool, config, &claim, super::deadline()).await;
    Ok(true)
}

impl FakeMongodbAtlas {
    /// Starts a synthetic MongoDB Atlas server preloaded with the compliant Northwind fixture.
    /// Dedicated M10+ `backup/restoreJobs` returns HTTP 403 by default (matching `ORG_READ_ONLY`).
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
        fake.load_northwind_compliant();
        fake
    }

    pub fn set(&self, route: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .pages
            .insert(route.to_owned(), pages);
    }

    pub fn set_ok(&self, route: &str, body: Value) {
        self.set(route, vec![Page::ok(body)]);
    }

    /// Adds an organization of its own, which only this Service Account opens.
    pub fn add_account(&self, client_id: &str, secret: &str, org_id: &str) {
        self.inner.lock().unwrap().accounts.push(Account {
            client_id: client_id.to_owned(),
            secret: secret.to_owned(),
            org_id: org_id.to_owned(),
        });
    }

    /// The secrets of the accounts of [`Self::add_account`] used for a token since the last call.
    pub fn take_secrets(&self) -> Vec<String> {
        std::mem::take(&mut self.inner.lock().unwrap().sent_secrets)
    }

    pub fn revoke(&self) {
        self.inner.lock().unwrap().revoked = true;
    }

    pub fn set_token_status(&self, status: Option<StatusCode>) {
        self.inner.lock().unwrap().token_status = status;
    }

    pub fn set_token_page(&self, page: Option<Page>) {
        self.inner.lock().unwrap().token_page = page;
    }

    pub fn set_token_delay(&self, delay: Option<StdDuration>) {
        self.inner.lock().unwrap().token_delay = delay;
    }

    /// Installs a deterministic one-shot pause gate on `path`. Returns `(entered, release)`:
    /// await `entered.notified()` to know the HTTP handler is inside the request, then call
    /// `release.notify_one()` to let the response finish.
    pub fn gate_path(&self, path: &str) -> (Arc<Notify>, Arc<Notify>) {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        self.inner
            .lock()
            .unwrap()
            .gates
            .insert(path.to_owned(), (entered.clone(), release.clone()));
        (entered, release)
    }

    pub fn hits(&self, path: &str) -> usize {
        self.inner
            .lock()
            .unwrap()
            .path_hits
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    pub fn accept_headers(&self, path: &str) -> Vec<String> {
        self.inner
            .lock()
            .unwrap()
            .accept_headers
            .get(path)
            .cloned()
            .unwrap_or_default()
    }

    pub fn queries(&self, path: &str) -> Vec<String> {
        self.inner
            .lock()
            .unwrap()
            .queries_seen
            .get(path)
            .cloned()
            .unwrap_or_default()
    }

    pub fn all_paths_called(&self) -> Vec<String> {
        self.inner
            .lock()
            .unwrap()
            .path_hits
            .keys()
            .cloned()
            .collect()
    }

    fn load_northwind_compliant(&self) {
        let now = Utc::now();
        let recent = (now - Duration::hours(4)).to_rfc3339();
        let older_restore = (now - Duration::days(15)).to_rfc3339();
        let future_expiry = (now + Duration::days(120)).to_rfc3339();
        let created_past = (now - Duration::days(30)).to_rfc3339();

        self.set_ok(
            &format!("/api/atlas/v2/orgs/{ORG_ID}"),
            json!({ "id": ORG_ID, "name": ORG_NAME }),
        );

        self.set_ok(
            &format!("/api/atlas/v2/orgs/{ORG_ID}/settings"),
            json!({
                "multiFactorAuthRequired": true,
                "apiAccessListRequired": true,
                "maxServiceAccountSecretValidityInHours": 720,
                "restrictEmployeeAccess": true,
                "securityContact": "security@northwind.example",
                "operationsContact": "ops@northwind.example",
                "genAIFeaturesEnabled": false,
                "customSessionTimeouts": {
                    "idleSessionTimeoutInSeconds": 900,
                    "absoluteSessionTimeoutInSeconds": 28800
                }
            }),
        );

        self.set_ok(
            &format!("/api/atlas/v2/orgs/{ORG_ID}/events?eventType=ORG_USERS_WITHOUT_MFA"),
            paged(vec![json!({
                "id": "evt-all-mfa-1",
                "created": recent,
                "eventTypeName": "ALL_ORG_USERS_HAVE_MFA"
            })]),
        );

        self.set_ok(
            &format!("/api/atlas/v2/orgs/{ORG_ID}/events"),
            paged(vec![]),
        );

        self.set_ok(
            &format!("/api/atlas/v2/orgs/{ORG_ID}/users"),
            paged(vec![
                json!({
                    "id": "usr-owner-1",
                    "username": "owner@northwind.example",
                    "orgMembershipStatus": "ACTIVE",
                    "createdAt": created_past,
                    "lastAuth": recent,
                    "roles": {
                        "orgRoles": ["ORG_OWNER"],
                        "groupRoleAssignments": []
                    }
                }),
                json!({
                    "id": "usr-dev-1",
                    "username": "engineer@northwind.example",
                    "orgMembershipStatus": "ACTIVE",
                    "createdAt": created_past,
                    "lastAuth": recent,
                    "roles": {
                        "orgRoles": ["ORG_MEMBER"],
                        "groupRoleAssignments": [
                            { "groupId": GROUP_ID, "groupRoles": ["GROUP_READ_ONLY"] }
                        ]
                    }
                }),
            ]),
        );

        self.set_ok(
            &format!("/api/atlas/v2/orgs/{ORG_ID}/apiKeys"),
            paged(vec![]),
        );

        self.set_ok(
            &format!("/api/atlas/v2/orgs/{ORG_ID}/serviceAccounts"),
            paged_without_count(vec![json!({
                "clientId": CLIENT_ID,
                "name": "open-compliance-ro",
                "createdAt": created_past,
                "roles": ["ORG_READ_ONLY"],
                "secrets": [{
                    "id": "sec-001",
                    "createdAt": created_past,
                    "expiresAt": future_expiry,
                    "lastUsedAt": recent,
                    "maskedSecretValue": "should_never_be_stored"
                }]
            })]),
        );
        self.set_ok(
            &format!("/api/atlas/v2/orgs/{ORG_ID}/serviceAccounts/{CLIENT_ID}/accessList"),
            paged(vec![json!({
                "cidrBlock": "203.0.113.10/32",
                "createdAt": created_past,
                "lastUsedAt": recent
            })]),
        );

        self.set_ok(
            &format!("/api/atlas/v2/orgs/{ORG_ID}/resourcePolicies"),
            json!([{
                "id": "rp-001",
                "name": "baseline-guardrails",
                "version": "1",
                "description": "Deny wildcard CIDRs and require TLS 1.2+"
            }]),
        );
        self.set_ok(
            &format!("/api/atlas/v2/orgs/{ORG_ID}/nonCompliantResources"),
            json!([]),
        );

        self.set_ok(
            &format!("/api/atlas/v2/orgs/{ORG_ID}/groups"),
            paged(vec![json!({ "id": GROUP_ID, "name": GROUP_NAME })]),
        );

        self.set_ok(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/users"),
            paged(vec![json!({
                "id": "usr-owner-1",
                "username": "owner@northwind.example",
                "orgMembershipStatus": "ACTIVE",
                "roles": ["GROUP_OWNER"]
            })]),
        );
        self.set_ok(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/serviceAccounts"),
            paged_without_count(vec![]),
        );
        self.set_ok(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/databaseUsers"),
            paged(vec![json!({
                "username": "CN=app-service,OU=prod",
                "databaseName": "$external",
                "x509Type": "MANAGED",
                "awsIAMType": "NONE",
                "ldapAuthType": "NONE",
                "oidcAuthType": "NONE",
                "roles": [{ "roleName": "readWrite", "databaseName": "orders" }],
                "scopes": [{ "name": CLUSTER_NAME, "type": "CLUSTER" }]
            })]),
        );
        self.set_ok(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/databaseUsers/CN=app-service,OU=prod/certs"),
            paged(vec![json!({
                "_id": 9001,
                "createdAt": created_past,
                "notAfter": future_expiry,
                "subject": "CN=app-service,OU=prod"
            })]),
        );
        self.set_ok(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/customDBRoles/roles"),
            json!([]),
        );
        self.set_ok(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/accessList"),
            paged(vec![json!({
                "cidrBlock": "198.51.100.0/24",
                "comment": "Corporate NAT"
            })]),
        );

        self.set_ok(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters"),
            paged(vec![json!({
                "id": "cls-prod-01",
                "name": CLUSTER_NAME,
                "clusterType": "REPLICASET",
                "paused": false,
                "backupEnabled": true,
                "pitEnabled": true,
                "encryptionAtRestProvider": "AWS",
                "effectiveDatabaseEdition": "CORE",
                "mongoDBMajorVersion": "8.0",
                "mongoDBVersion": "8.0.4",
                "versionReleaseSystem": "LTS",
                "terminationProtectionEnabled": true,
                "redactClientLogData": true,
                "rootCertType": "ISRGROOTX1",
                "tags": [{ "key": "env", "value": "prod" }],
                "replicationSpecs": [{
                    "regionConfigs": [{
                        "providerName": "AWS",
                        "regionName": "US_EAST_1",
                        "priority": 7,
                        "electableSpecs": { "instanceSize": "M30" }
                    }]
                }]
            })]),
        );
        self.set_ok(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters/{CLUSTER_NAME}/processArgs"),
            json!({
                "minimumEnabledTlsProtocol": "TLS1_2",
                "tlsCipherConfigMode": "DEFAULT",
                "javascriptEnabled": false,
                "noTableScan": false
            }),
        );
        self.set_ok(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters/{CLUSTER_NAME}/backup/snapshots"),
            paged(vec![json!({
                "id": "snap-001",
                "status": "completed",
                "createdAt": recent,
                "expiresAt": future_expiry,
                "frequencyType": "daily",
                "snapshotType": "scheduled"
            })]),
        );
        self.set_ok(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters/{CLUSTER_NAME}/backup/schedule"),
            json!({
                "restoreWindowDays": 14,
                "policies": [{
                    "policyItems": [{
                        "frequencyType": "daily",
                        "frequencyInterval": 1,
                        "retentionUnit": "days",
                        "retentionValue": 35
                    }]
                }],
                "copySettings": [{
                    "cloudProvider": "AWS",
                    "regionName": "US_WEST_2",
                    "shouldCopyOplogs": true
                }]
            }),
        );
        // Dedicated M10+ restoreJobs requires Project Backup Manager (HTTP 403 on ORG_READ_ONLY).
        self.set(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters/{CLUSTER_NAME}/backup/restoreJobs"),
            vec![Page::forbidden(
                "Requires Project Backup Manager (GROUP_BACKUP_MANAGER)",
            )],
        );

        // No Flex cluster in default compliant M10+ fixture so M10+-gated rules pass cleanly;
        // Flex tests add a Flex cluster explicitly.
        self.set_ok(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/flexClusters"),
            paged(vec![]),
        );
        self.set_ok(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/flexClusters/{FLEX_NAME}/backup/snapshots"),
            paged(vec![json!({
                "id": "flex-snap-001",
                "status": "COMPLETED",
                "finishTime": recent,
                "expiration": future_expiry
            })]),
        );
        self.set_ok(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/flexClusters/{FLEX_NAME}/backup/restoreJobs"),
            paged(vec![json!({
                "id": "flex-restore-001",
                "deliveryType": "RESTORE",
                "snapshotId": "flex-snap-001",
                "status": "COMPLETED",
                "restoreFinishedDate": older_restore
            })]),
        );

        // Documented Atlas OpenAPI v2 `MdbAvailableVersion` objects (with duplicate `"8.0"` across
        // providers to exercise deduplication) and no `totalCount`.
        self.set_ok(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/mongoDBVersions"),
            paged_without_count(vec![
                json!({ "version": "7.0", "default": false, "cloudProvider": "AWS" }),
                json!({ "version": "8.0", "default": true, "cloudProvider": "AWS" }),
                json!({ "version": "8.0", "default": false, "cloudProvider": "GCP" }),
                json!({ "version": "9.0", "default": false, "cloudProvider": "AWS" }),
            ]),
        );
        self.set_ok(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/privateEndpoint/AWS/endpointService"),
            json!([{
                "id": "pe-aws-001",
                "cloudProvider": "AWS",
                "regionName": "US_EAST_1",
                "status": "AVAILABLE",
                "interfaceEndpoints": ["vpce-0123456789abcdef0"]
            }]),
        );
        self.set_ok(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/peers?providerName=AWS"),
            paged(vec![]),
        );
        self.set_ok(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/encryptionAtRest"),
            json!({
                "awsKms": {
                    "enabled": true,
                    "valid": true,
                    "region": "US_EAST_1",
                    "customerMasterKeyID": "arn:aws:kms:us-east-1:111122223333:key/abcd",
                    "requirePrivateNetworking": true
                },
                "azureKeyVault": { "enabled": false },
                "googleCloudKms": { "enabled": false },
                "enabledForSearchNodes": true
            }),
        );
        self.set_ok(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/alertConfigs"),
            paged(vec![
                json!({
                    "id": "ac-1",
                    "eventTypeName": "HOST_EXPOSED",
                    "enabled": true,
                    "notifications": [{ "typeName": "SLACK" }]
                }),
                json!({
                    "id": "ac-2",
                    "eventTypeName": "AWS_ENCRYPTION_KEY_NEEDS_ROTATION",
                    "enabled": true,
                    "notifications": [{ "typeName": "EMAIL" }]
                }),
            ]),
        );
        self.set_ok(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/alerts"),
            paged(vec![]),
        );
        self.set_ok(
            &format!("/api/atlas/v2/groups/{GROUP_ID}/settings"),
            json!({
                "isDataExplorerEnabled": false,
                "isDataExplorerGenAIFeaturesEnabled": false,
                "isDataExplorerGenAISampleDocumentPassingEnabled": false,
                "isAtlasHomePageAiAssistantEnabled": false,
                "isClusterAiAssistantEnabled": false
            }),
        );
    }
}

async fn handle(
    State(inner): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: String,
) -> Response {
    let path = uri.path().to_owned();
    let query = uri.query().unwrap_or_default().to_owned();
    let full = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| path.clone());

    let gate = {
        let mut state = inner.lock().unwrap();
        *state.path_hits.entry(path.clone()).or_default() += 1;
        state
            .queries_seen
            .entry(path.clone())
            .or_default()
            .push(query.clone());
        if let Some(accept) = headers
            .get(header::ACCEPT)
            .and_then(|value| value.to_str().ok())
        {
            state
                .accept_headers
                .entry(path.clone())
                .or_default()
                .push(accept.to_owned());
        }
        state.gates.remove(&path)
    };

    if let Some((entered, release)) = gate {
        entered.notify_one();
        release.notified().await;
    }

    // OAuth 2.0 Client Credentials token endpoint (POST only).
    if path == "/api/oauth/token" {
        if method != Method::POST {
            return (
                StatusCode::METHOD_NOT_ALLOWED,
                axum::Json(json!({ "error": "method_not_allowed" })),
            )
                .into_response();
        }
        let (delay, custom_page, token_status, revoked) = {
            let state = inner.lock().unwrap();
            (
                state.token_delay,
                state.token_page.clone(),
                state.token_status,
                state.revoked,
            )
        };
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        if let Some(page) = custom_page {
            return build_page_response(page).await;
        }
        if let Some(status) = token_status {
            return (status, axum::Json(json!({ "error": "invalid_client" }))).into_response();
        }
        let sent = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok());
        let account = {
            let mut state = inner.lock().unwrap();
            let account = state
                .accounts
                .iter()
                .find(|account| Some(account.basic().as_str()) == sent)
                .cloned();
            state
                .sent_secrets
                .extend(account.iter().map(|account| account.secret.clone()));
            account
        };
        if let Some(account) = account {
            return build_page_response(Page::ok(json!({
                "access_token": account.access_token(),
                "token_type": "Bearer",
                "expires_in": 3600
            })))
            .await;
        }
        let expected_basic = format!(
            "Basic {}",
            STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
        );
        let auth_ok = !revoked
            && headers
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                == Some(expected_basic.as_str());
        let grant_ok = body.trim() == "grant_type=client_credentials";
        if !auth_ok || !grant_ok {
            return (
                StatusCode::UNAUTHORIZED,
                axum::Json(json!({ "error": "invalid_client" })),
            )
                .into_response();
        }
        return (
            StatusCode::OK,
            axum::Json(json!({
                "access_token": ACCESS_TOKEN,
                "token_type": "Bearer",
                "expires_in": 3600
            })),
        )
            .into_response();
    }

    // Strictly read-only Atlas Admin API v2 endpoints: GET only.
    if method != Method::GET {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            axum::Json(json!({ "error": 405, "reason": "Method Not Allowed" })),
        )
            .into_response();
    }

    // Reject undeclared `includeCount` on endpoints whose Atlas OpenAPI v2 spec omits it.
    if forbids_include_count(&path)
        && url::form_urlencoded::parse(query.as_bytes()).any(|(key, _)| key == "includeCount")
    {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({
                "error": 400,
                "errorCode": "UNEXPECTED_QUERY_PARAMETER",
                "reason": "Bad Request",
                "detail": format!("includeCount is not declared by Atlas Admin API v2 for {path}"),
            })),
        )
            .into_response();
    }

    let account = {
        let bearer = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        let state = inner.lock().unwrap();
        state
            .accounts
            .iter()
            .find(|account| Some(account.access_token().as_str()) == bearer)
            .cloned()
    };
    if let Some(account) = account {
        return build_page_response(account.answer(&path)).await;
    }

    // Every Admin API v2 endpoint requires valid Bearer token.
    let revoked = inner.lock().unwrap().revoked;
    let bearer_ok = !revoked
        && headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            == Some(format!("Bearer {ACCESS_TOKEN}").as_str());
    if !bearer_ok {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({ "error": 401, "reason": "Unauthorized" })),
        )
            .into_response();
    }

    let page = {
        let mut state = inner.lock().unwrap();
        let lookup_key = resolve_route_key(&state.pages, &full, &path, &query);
        let Some(route_key) = lookup_key else {
            return (
                StatusCode::NOT_FOUND,
                axum::Json(json!({ "error": 404, "detail": format!("unmocked route {full}") })),
            )
                .into_response();
        };

        let hit = {
            let count = state.route_hits.entry(route_key.clone()).or_default();
            *count += 1;
            *count
        };
        let pages = state.pages.get(&route_key).unwrap();
        pages[(hit - 1).min(pages.len() - 1)].clone()
    };

    build_page_response(page).await
}

async fn build_page_response(page: Page) -> Response {
    if let Some(delay) = page.delay {
        tokio::time::sleep(delay).await;
    }
    let mut response = (page.status, axum::Json(page.body)).into_response();
    for (name, value) in &page.headers {
        response.headers_mut().append(
            header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    response
}

/// Returns `true` for Atlas Admin API v2 endpoints whose OpenAPI v2 specification does NOT
/// declare an `includeCount` query parameter
/// (<https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json>).
fn forbids_include_count(path: &str) -> bool {
    path.ends_with("/serviceAccounts")
        || path.ends_with("/mongoDBVersions")
        || path.ends_with("/settings")
        || path.ends_with("/resourcePolicies")
        || path.ends_with("/nonCompliantResources")
        || path.ends_with("/customDBRoles/roles")
        || path.ends_with("/processArgs")
        || path.ends_with("/backup/schedule")
        || path.ends_with("/endpointService")
        || path.ends_with("/encryptionAtRest")
}

fn resolve_route_key(
    pages: &HashMap<String, Vec<Page>>,
    full: &str,
    path: &str,
    query: &str,
) -> Option<String> {
    if pages.contains_key(full) {
        return Some(full.to_owned());
    }
    let decoded_path = percent_decode_path(path);
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key == "pageNum" && value != "1" {
            let candidate = format!("{path}?pageNum={value}");
            if pages.contains_key(&candidate) {
                return Some(candidate);
            }
            let decoded_candidate = format!("{decoded_path}?pageNum={value}");
            if pages.contains_key(&decoded_candidate) {
                return Some(decoded_candidate);
            }
        }
        if key == "eventType" {
            let candidate = format!("{path}?eventType={value}");
            if pages.contains_key(&candidate) {
                return Some(candidate);
            }
        }
        if key == "providerName" {
            let candidate = format!("{path}?providerName={value}");
            if pages.contains_key(&candidate) {
                return Some(candidate);
            }
        }
    }
    if pages.contains_key(path) {
        return Some(path.to_owned());
    }
    if pages.contains_key(&decoded_path) {
        return Some(decoded_path);
    }
    None
}

fn percent_decode_path(path: &str) -> String {
    path.replace("%3D", "=").replace("%2C", ",")
}
