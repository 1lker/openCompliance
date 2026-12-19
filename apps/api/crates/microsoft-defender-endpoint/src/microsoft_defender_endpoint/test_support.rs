//! Synthetic Microsoft Entra token endpoint and Microsoft Defender for Endpoint `/api/machines`
//! server, plus test credential and device-roster helpers. No test calls live Microsoft services.

use std::{
    collections::{BTreeSet, HashMap},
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
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::{
    auth::{DEFENDER_SCOPE, GRAPH_SCOPE},
    client::{PAGE_SIZE, SCAN_HISTORY_PAGE_SIZE},
    rules::{EXCLUDED_DEVICE_NAMES, MAX_DAYS_SINCE_LAST_SEEN, PARAMETERS},
};
use crate::{
    connector_contract::Provider,
    device_roster::{Device, Platform, Recorded, Roster},
    test_settings::{Settings, Value as SettingValue},
};

pub const TENANT_ID: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";
pub const CLIENT_ID: &str = "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340";
pub const CLIENT_SECRET: &str = "northwind-defender-client-secret-sentinel-91c7e4";
pub const ACCESS_TOKEN_PREFIX: &str = "defender-fixture-bearer-token-";

/// Northwind synthetic device roster IDs (one per scenario).
pub const DEV_ONBOARDED_AAD: &str = "dev-onboarded-aad";
pub const DEV_ONBOARDED_HOST: &str = "dev-onboarded-host";
pub const DEV_NOT_ONBOARDED: &str = "dev-not-onboarded";
pub const DEV_UNSUPPORTED: &str = "dev-unsupported";
pub const DEV_STALE: &str = "dev-stale";
pub const DEV_UNMATCHED: &str = "dev-unmatched";
pub const DEV_INSUFFICIENT_INFO: &str = "dev-insufficient-info";
pub const DEV_PHONE: &str = "dev-phone";

pub const AAD_ONBOARDED: &str = "11111111-1111-4111-8111-111111111111";
pub const AAD_NOT_ONBOARDED: &str = "22222222-2222-4222-8222-222222222222";
pub const AAD_STALE: &str = "33333333-3333-4333-8333-333333333333";
pub const AAD_INSUFFICIENT_INFO: &str = "44444444-4444-4444-8444-444444444444";

pub const MDE_ONBOARDED_AAD: &str = "mde-001";
pub const MDE_ONBOARDED_HOST: &str = "mde-002";
pub const MDE_NOT_ONBOARDED: &str = "mde-003";
pub const MDE_UNSUPPORTED: &str = "mde-004";
pub const MDE_STALE: &str = "mde-005";
pub const MDE_INSUFFICIENT_INFO: &str = "mde-006";
pub const MDE_UNMATCHED_EXTRA: &str = "mde-007";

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

    pub fn json(status: StatusCode, body: Value) -> Self {
        Self {
            status,
            body,
            headers: Vec::new(),
        }
    }

    pub fn status(status: StatusCode) -> Self {
        Self {
            status,
            body: json!({
                "error": {
                    "code": "Error",
                    "message": "Synthetic Defender error response"
                }
            }),
            headers: Vec::new(),
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }
}

/// How the synthetic Entra token endpoint responds to token requests.
#[derive(Clone)]
pub enum TokenBehavior {
    Accept,
    ConsentMissing,
    InvalidClient,
    TemporarilyUnavailable,
    ServerError,
    Sequence(Vec<Page>),
}

struct Inner {
    expected_secret: Option<String>,
    token_behavior: TokenBehavior,
    graph_token_behavior: Option<TokenBehavior>,
    token_hits: usize,
    graph_token_hits: usize,
    last_token_form: Option<HashMap<String, String>>,
    token_forms: Vec<HashMap<String, String>>,
    issued_tokens: BTreeSet<String>,
    issued_graph_tokens: BTreeSet<String>,
    observed_secrets: Vec<String>,
    prefer_headers: HashMap<String, Vec<Option<String>>>,
    scan_history_requests: Vec<Value>,
    hunting_queries: Vec<String>,
    fleet: Option<Vec<Value>>,
    scan_definitions: Vec<Value>,
    scan_history: HashMap<String, Vec<Value>>,
    software_vulnerabilities: Vec<Value>,
    vulnerabilities: Vec<Value>,
    alerts: Vec<Value>,
    incidents: Vec<Value>,
    hunting_enabled: bool,
    pages: HashMap<String, Vec<Page>>,
    hits: HashMap<String, usize>,
    api_override: Option<Page>,
}

impl Default for Inner {
    fn default() -> Self {
        let recent_dt = Utc::now() - Duration::hours(12);
        let published_dt = Utc::now() - Duration::days(3);
        let recent = recent_dt.to_rfc3339();
        let published = published_dt.to_rfc3339();
        let recent_space_utc = format!("{}0", recent_dt.format("%Y-%m-%d %H:%M:%S%.6f"));
        let published_space_utc = format!("{}0", published_dt.format("%Y-%m-%d %H:%M:%S%.6f"));
        Self {
            expected_secret: None,
            token_behavior: TokenBehavior::Accept,
            graph_token_behavior: None,
            token_hits: 0,
            graph_token_hits: 0,
            last_token_form: None,
            token_forms: Vec::new(),
            issued_tokens: BTreeSet::new(),
            issued_graph_tokens: BTreeSet::new(),
            observed_secrets: Vec::new(),
            prefer_headers: HashMap::new(),
            scan_history_requests: Vec::new(),
            hunting_queries: Vec::new(),
            fleet: None,
            scan_definitions: vec![json!({
                "id": "scan-def-001",
                "scanType": "SNMPv3",
                "isActive": true,
                "intervalInHours": 168,
                "targetType": "Range",
                "scanAuthenticationParams": {
                    "authPassword": "synthetic-snmp-secret-never-stored"
                }
            })],
            scan_history: HashMap::from([(
                "scan-def-001".to_owned(),
                vec![json!({
                    "ScanDefinitionIds": "scan-def-001",
                    "LastScanned": recent,
                    "ScanStatus": "Completed"
                })],
            )]),
            software_vulnerabilities: vec![json!({
                "id": "sv-001",
                "DeviceId": MDE_ONBOARDED_AAD,
                "cveId": "CVE-2026-0001",
                "FirstSeenTimestamp": published_space_utc,
                "LastSeenTimestamp": recent_space_utc
            })],
            vulnerabilities: vec![json!({
                "id": "CVE-2026-0001",
                "publishedOn": published,
                "updatedOn": recent
            })],
            alerts: Vec::new(),
            incidents: Vec::new(),
            hunting_enabled: false,
            pages: HashMap::new(),
            hits: HashMap::new(),
            api_override: None,
        }
    }
}

#[derive(Clone)]
pub struct FakeDefender {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

impl FakeDefender {
    /// Starts a local synthetic Entra token endpoint and Defender `/api/machines` server seeded
    /// with the Northwind fixture paged by `$top` and `$skip`.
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
        fake.northwind();
        fake
    }

    /// Replaces the synthetic tenant's machine fleet served dynamically by `$top` and `$skip`
    /// on `GET /api/machines` with no `@odata.nextLink`, clearing scripted per-URL overrides.
    pub fn set_fleet(&self, machines: Vec<Value>) {
        let mut inner = self.inner.lock().unwrap();
        inner.pages.clear();
        inner.fleet = Some(machines);
    }

    /// Configures `pages` to be served in order for `path_and_query`, repeating the last page.
    pub fn set(&self, path_and_query: &str, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .pages
            .insert(path_and_query.to_owned(), pages);
    }

    pub fn remove(&self, path_and_query: &str) {
        self.inner.lock().unwrap().pages.remove(path_and_query);
    }

    pub fn accept_only(&self, value: &str) {
        self.inner.lock().unwrap().expected_secret = Some(value.to_owned());
    }

    pub fn set_token_behavior(&self, behavior: TokenBehavior) {
        let mut inner = self.inner.lock().unwrap();
        inner.token_behavior = behavior;
        inner.token_hits = 0;
    }

    pub fn set_graph_token_behavior(&self, behavior: Option<TokenBehavior>) {
        let mut inner = self.inner.lock().unwrap();
        inner.graph_token_behavior = behavior;
        inner.graph_token_hits = 0;
    }

    pub fn set_alerts(&self, alerts: Vec<Value>) {
        self.inner.lock().unwrap().alerts = alerts;
    }

    pub fn set_incidents(&self, incidents: Vec<Value>) {
        self.inner.lock().unwrap().incidents = incidents;
    }

    pub fn set_scan_definitions(
        &self,
        definitions: Vec<Value>,
        history: HashMap<String, Vec<Value>>,
    ) {
        let mut inner = self.inner.lock().unwrap();
        inner.scan_definitions = definitions;
        inner.scan_history = history;
    }

    pub fn set_software_vulnerabilities(&self, rows: Vec<Value>) {
        self.inner.lock().unwrap().software_vulnerabilities = rows;
    }

    pub fn set_vulnerabilities(&self, entries: Vec<Value>) {
        self.inner.lock().unwrap().vulnerabilities = entries;
    }

    pub fn set_hunting_enabled(&self, enabled: bool) {
        self.inner.lock().unwrap().hunting_enabled = enabled;
    }

    /// Forces every `/api/*` and `/v1.0/*` request to return `page` regardless of bearer token validity.
    pub fn set_api_override(&self, page: Option<Page>) {
        self.inner.lock().unwrap().api_override = page;
    }

    pub fn link(&self, path_and_query: &str) -> String {
        self.origin.join(path_and_query).unwrap().to_string()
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

    pub fn token_hits(&self) -> usize {
        self.inner.lock().unwrap().token_hits
    }

    pub fn last_token_form(&self) -> Option<HashMap<String, String>> {
        self.inner.lock().unwrap().last_token_form.clone()
    }

    pub fn token_form_for_scope(&self, scope: &str) -> Option<HashMap<String, String>> {
        self.inner
            .lock()
            .unwrap()
            .token_forms
            .iter()
            .rev()
            .find(|form| form.get("scope").map(String::as_str) == Some(scope))
            .cloned()
    }

    pub fn prefer_headers(&self, path_and_query: &str) -> Vec<Option<String>> {
        self.inner
            .lock()
            .unwrap()
            .prefer_headers
            .get(path_and_query)
            .cloned()
            .unwrap_or_default()
    }

    pub fn scan_history_requests(&self) -> Vec<Value> {
        self.inner.lock().unwrap().scan_history_requests.clone()
    }

    pub fn hunting_queries(&self) -> Vec<String> {
        self.inner.lock().unwrap().hunting_queries.clone()
    }

    /// Every secret, JWT assertion, and issued bearer token observed by the synthetic server.
    pub fn observed_secrets(&self) -> Vec<String> {
        self.inner.lock().unwrap().observed_secrets.clone()
    }

    /// Serves the Northwind fixture (one machine per evaluation case plus an extra unmatched
    /// Defender machine) paged by `$top` and `$skip` without `@odata.nextLink`.
    pub fn northwind(&self) {
        self.set_fleet(vec![
            machine(
                MDE_ONBOARDED_AAD,
                Some("win-aad-01.corp.example"),
                Some(AAD_ONBOARDED),
                "Windows11",
                "Onboarded",
                "Active",
                Some(1),
            ),
            machine(
                MDE_ONBOARDED_HOST,
                Some("mac-host-02.corp.example"),
                None,
                "macOS",
                "Onboarded",
                "Active",
                Some(2),
            ),
            machine(
                MDE_NOT_ONBOARDED,
                Some("win-not-onboarded.corp.example"),
                Some(AAD_NOT_ONBOARDED),
                "Windows11",
                "CanBeOnboarded",
                "NoSensorData",
                Some(1),
            ),
            machine(
                MDE_UNSUPPORTED,
                Some("linux-unsupported.corp.example"),
                None,
                "Linux",
                "Unsupported",
                "Inactive",
                Some(1),
            ),
            machine(
                MDE_STALE,
                Some("win-stale.corp.example"),
                Some(AAD_STALE),
                "Windows11",
                "Onboarded",
                "Inactive",
                Some(14),
            ),
            machine(
                MDE_INSUFFICIENT_INFO,
                Some("win-insufficient.corp.example"),
                Some(AAD_INSUFFICIENT_INFO),
                "Windows11",
                "InsufficientInfo",
                "Unknown",
                Some(1),
            ),
            machine(
                MDE_UNMATCHED_EXTRA,
                Some("lab-orphan.corp.example"),
                None,
                "Windows11",
                "Onboarded",
                "Active",
                Some(1),
            ),
        ]);
    }

    /// Configures the synthetic fleet to serve only the two healthy onboarded machines matching
    /// [`healthy_roster`], paged by `$top` and `$skip` without `@odata.nextLink`.
    pub fn all_onboarded(&self) {
        self.set_fleet(vec![
            machine(
                MDE_ONBOARDED_AAD,
                Some("win-aad-01.corp.example"),
                Some(AAD_ONBOARDED),
                "Windows11",
                "Onboarded",
                "Active",
                Some(1),
            ),
            machine(
                MDE_ONBOARDED_HOST,
                Some("mac-host-02.corp.example"),
                None,
                "macOS",
                "Onboarded",
                "Active",
                Some(2),
            ),
        ]);
    }

    /// Configures page 1 to return HTTP 404 (no machines in retention period).
    pub fn no_machines_404(&self) {
        self.set(
            "/api/machines?$top=10000",
            vec![Page::json(
                StatusCode::NOT_FOUND,
                json!({
                    "error": {
                        "code": "ResourceNotFound",
                        "message": "No machines were seen within the retention period."
                    }
                }),
            )],
        );
    }
}

pub fn machines_page(machines: Vec<Value>, next_link: Option<String>) -> Value {
    match next_link {
        Some(next) => json!({
            "@odata.context": "https://api.security.microsoft.com/api/$metadata#Machines",
            "value": machines,
            "@odata.nextLink": next,
        }),
        None => json!({
            "@odata.context": "https://api.security.microsoft.com/api/$metadata#Machines",
            "value": machines,
        }),
    }
}

pub fn machine(
    id: &str,
    computer_dns_name: Option<&str>,
    aad_device_id: Option<&str>,
    os_platform: &str,
    onboarding_status: &str,
    health_status: &str,
    days_ago: Option<i64>,
) -> Value {
    let last_seen = days_ago.map(|days| (Utc::now() - Duration::days(days)).to_rfc3339());
    json!({
        "id": id,
        "computerDnsName": computer_dns_name,
        "aadDeviceId": aad_device_id,
        "osPlatform": os_platform,
        "version": "23H2",
        "onboardingStatus": onboarding_status,
        "healthStatus": health_status,
        "lastSeen": last_seen,
    })
}

pub fn roster_device(
    id: &str,
    hostname: Option<&str>,
    serial_number: Option<&str>,
    entra_device_id: Option<&str>,
    platform: Platform,
) -> Device {
    Device {
        id: id.to_owned(),
        serial_number: serial_number.map(str::to_owned),
        hostname: hostname.map(str::to_owned),
        entra_device_id: entra_device_id.map(str::to_owned),
        platform,
        source_platform: Some(format!("{platform:?}")),
    }
}

pub fn recorded_roster(devices: Vec<Device>, complete: bool) -> Recorded {
    Recorded::single(
        Provider::Rippling,
        Roster {
            as_of: Utc::now() - Duration::minutes(5),
            complete,
            devices: if complete { devices } else { Vec::new() },
        },
    )
}

/// Complete Northwind device roster with one device per case.
pub fn northwind_roster() -> Recorded {
    recorded_roster(
        vec![
            roster_device(
                DEV_ONBOARDED_AAD,
                Some("win-aad-01.corp.example"),
                Some("SN-AAD-01"),
                Some(AAD_ONBOARDED),
                Platform::Windows,
            ),
            roster_device(
                DEV_ONBOARDED_HOST,
                Some("mac-host-02.corp.example"),
                Some("SN-HOST-02"),
                None,
                Platform::Macos,
            ),
            roster_device(
                DEV_NOT_ONBOARDED,
                Some("win-not-onboarded.corp.example"),
                Some("SN-NOT-03"),
                Some(AAD_NOT_ONBOARDED),
                Platform::Windows,
            ),
            roster_device(
                DEV_UNSUPPORTED,
                Some("linux-unsupported.corp.example"),
                Some("SN-UNSUP-04"),
                None,
                Platform::Linux,
            ),
            roster_device(
                DEV_STALE,
                Some("win-stale.corp.example"),
                Some("SN-STALE-05"),
                Some(AAD_STALE),
                Platform::Windows,
            ),
            roster_device(
                DEV_UNMATCHED,
                Some("mac-unmatched.corp.example"),
                Some("SN-UNMATCHED-06"),
                None,
                Platform::Macos,
            ),
            roster_device(
                DEV_INSUFFICIENT_INFO,
                Some("win-insufficient.corp.example"),
                Some("SN-INSUFF-07"),
                Some(AAD_INSUFFICIENT_INFO),
                Platform::Windows,
            ),
            roster_device(
                DEV_PHONE,
                Some("iphone-08"),
                Some("SN-PHONE-08"),
                None,
                Platform::Ios,
            ),
        ],
        true,
    )
}

/// Complete roster containing only the two healthy onboarded computers and one out-of-scope phone.
pub fn healthy_roster() -> Recorded {
    recorded_roster(
        vec![
            roster_device(
                DEV_ONBOARDED_AAD,
                Some("win-aad-01.corp.example"),
                Some("SN-AAD-01"),
                Some(AAD_ONBOARDED),
                Platform::Windows,
            ),
            roster_device(
                DEV_ONBOARDED_HOST,
                Some("mac-host-02.corp.example"),
                Some("SN-HOST-02"),
                None,
                Platform::Macos,
            ),
            roster_device(
                DEV_PHONE,
                Some("iphone-08"),
                Some("SN-PHONE-08"),
                None,
                Platform::Ios,
            ),
        ],
        true,
    )
}

/// A Rippling-shaped serial-number-only roster (neither `hostname` nor `entra_device_id`), which
/// Defender must evaluate as `NoMatchKey` -> `InsufficientEvidence`.
pub fn rippling_serial_only_roster() -> Recorded {
    recorded_roster(
        vec![Device {
            id: "rippling-dev-1".to_owned(),
            serial_number: Some("C02SERIAL001".to_owned()),
            hostname: None,
            entra_device_id: None,
            platform: Platform::Macos,
            source_platform: Some("MACOS".to_owned()),
        }],
        true,
    )
}

/// Default resolved settings (7-day sourced default, `excluded_device_names` unset).
pub fn default_settings() -> Settings {
    Settings::defaults(PARAMETERS.parameters)
}

/// Resolved settings with 7-day default and `excluded_device_names` confirmed empty (`State::None`).
pub fn confirmed_no_exclusions_settings() -> Settings {
    default_settings().with(
        EXCLUDED_DEVICE_NAMES.key,
        SettingValue::Names { names: Vec::new() },
    )
}

/// Resolved settings with optional custom day window and optional exclusion list (`Some(&[])` sets
/// `State::None`; `None` leaves `State::Unset`).
pub fn settings_with(max_days: Option<u16>, excluded: Option<&[&str]>) -> Settings {
    let mut settings = default_settings();
    if let Some(days) = max_days {
        settings = settings.with(MAX_DAYS_SINCE_LAST_SEEN.key, SettingValue::Days { days });
    }
    if let Some(names) = excluded {
        let value = SettingValue::Names {
            names: names.iter().map(|name| (*name).to_owned()).collect(),
        };
        settings = settings.with(
            EXCLUDED_DEVICE_NAMES.key,
            EXCLUDED_DEVICE_NAMES.normalized(value),
        );
    }
    settings
}

/// Writes [`CLIENT_SECRET`] to a temporary file.
pub fn secret_file() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("defender-client-secret");
    std::fs::write(&path, format!("{CLIENT_SECRET}\n")).unwrap();
    (directory, path)
}

/// Generates a cached 2048-bit RSA private key and self-signed X.509 certificate in one PEM string.
pub fn rsa_certificate_pem() -> String {
    static PEM: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PEM.get_or_init(|| {
        let directory = tempfile::tempdir().unwrap();
        let key = directory.path().join("key.pem");
        let certificate = directory.path().join("certificate.pem");
        let generated = std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout"])
            .arg(&key)
            .arg("-out")
            .arg(&certificate)
            .args(["-subj", "/CN=open-compliance-defender-test", "-days", "1"])
            .output()
            .unwrap();
        assert!(generated.status.success());
        std::fs::read_to_string(&key).unwrap() + &std::fs::read_to_string(&certificate).unwrap()
    })
    .clone()
}

/// Writes a fresh RSA private key and X.509 certificate PEM to a temporary file.
pub fn rsa_certificate_file() -> (tempfile::TempDir, PathBuf, String) {
    let pem = rsa_certificate_pem();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("defender-rsa-cert.pem");
    std::fs::write(&path, &pem).unwrap();
    (directory, path, pem)
}

/// Generates a fresh P-256 EC private key and self-signed certificate PEM for testing `NotRsaKey`.
pub fn ec_certificate_pem() -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    let params =
        rcgen::CertificateParams::new(vec!["open-compliance-defender-test".to_owned()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    format!("{}{}", key.serialize_pem(), cert.pem())
}

/// Writes an EC private key + certificate PEM to a temporary file for testing `NotRsaKey`.
pub fn ec_certificate_file() -> (tempfile::TempDir, PathBuf, String) {
    let pem = ec_certificate_pem();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("defender-ec-cert.pem");
    std::fs::write(&path, &pem).unwrap();
    (directory, path, pem)
}

fn build_response(page: Page) -> Response {
    let mut response = (page.status, axum::Json(page.body)).into_response();
    for (name, value) in &page.headers {
        response.headers_mut().append(
            header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    response
}

fn valid_assertion(assertion: &str) -> bool {
    if assertion.split('.').count() != 3 {
        return false;
    }
    jsonwebtoken::decode_header(assertion)
        .ok()
        .is_some_and(|header| {
            header.alg == jsonwebtoken::Algorithm::PS256 && header.x5t_s256.is_some()
        })
}

async fn handle(
    State(inner): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut inner = inner.lock().unwrap();
    if method == Method::POST && uri.path().ends_with("/oauth2/v2.0/token") {
        let form: HashMap<String, String> =
            url::form_urlencoded::parse(&body).into_owned().collect();
        let requested_scope = form.get("scope").map(String::as_str).unwrap_or("");
        let is_graph = requested_scope == GRAPH_SCOPE;
        inner.token_hits += 1;
        if is_graph {
            inner.graph_token_hits += 1;
        }
        if let Some(secret) = form.get("client_secret") {
            inner.observed_secrets.push(secret.clone());
        }
        if let Some(assertion) = form.get("client_assertion") {
            inner.observed_secrets.push(assertion.clone());
        }
        inner.last_token_form = Some(form.clone());
        inner.token_forms.push(form.clone());
        let behavior = if is_graph {
            inner
                .graph_token_behavior
                .clone()
                .unwrap_or_else(|| inner.token_behavior.clone())
        } else {
            inner.token_behavior.clone()
        };
        let hit_index = if is_graph && inner.graph_token_behavior.is_some() {
            inner.graph_token_hits
        } else {
            inner.token_hits
        };
        match behavior {
            TokenBehavior::ConsentMissing => {
                return build_response(Page::json(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "error": "invalid_grant",
                        "error_codes": [65001],
                        "error_description": "AADSTS65001: The user or administrator has not consented to use the application with Machine.Read.All."
                    }),
                ));
            }
            TokenBehavior::InvalidClient => {
                return build_response(Page::json(
                    StatusCode::UNAUTHORIZED,
                    json!({
                        "error": "invalid_client",
                        "error_codes": [7000215],
                        "error_description": "AADSTS7000215: Invalid client secret provided."
                    }),
                ));
            }
            TokenBehavior::TemporarilyUnavailable => {
                return build_response(Page::json(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "error": "temporarily_unavailable",
                        "error_description": "The token service is temporarily unavailable."
                    }),
                ));
            }
            TokenBehavior::ServerError => {
                return build_response(Page::json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({
                        "error": "server_error",
                        "error_description": "Upstream token service error."
                    }),
                ));
            }
            TokenBehavior::Sequence(pages) => {
                let page = pages[(hit_index - 1).min(pages.len() - 1)].clone();
                if page.status.is_success()
                    && let Some(token) = page.body.get("access_token").and_then(Value::as_str)
                {
                    if is_graph {
                        inner.issued_graph_tokens.insert(token.to_owned());
                    } else {
                        inner.issued_tokens.insert(token.to_owned());
                    }
                    inner.observed_secrets.push(token.to_owned());
                }
                return build_response(page);
            }
            TokenBehavior::Accept => {
                let grant_ok =
                    form.get("grant_type").map(String::as_str) == Some("client_credentials");
                let scope_ok = requested_scope == DEFENDER_SCOPE || requested_scope == GRAPH_SCOPE;
                let client_ok = form.get("client_id").map(String::as_str) == Some(CLIENT_ID);
                let secret_ok = form.get("client_secret").map(String::as_str)
                    == Some(inner.expected_secret.as_deref().unwrap_or(CLIENT_SECRET));
                let assertion_ok = form.get("client_assertion_type").map(String::as_str)
                    == Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
                    && form
                        .get("client_assertion")
                        .is_some_and(|assertion| valid_assertion(assertion));
                if !(grant_ok && scope_ok && client_ok && (secret_ok || assertion_ok)) {
                    return build_response(Page::json(
                        StatusCode::UNAUTHORIZED,
                        json!({
                            "error": "invalid_client",
                            "error_codes": [7000215],
                            "error_description": "AADSTS7000215: Invalid client credentials."
                        }),
                    ));
                }
                let token = if is_graph {
                    format!("{ACCESS_TOKEN_PREFIX}graph-{}", inner.token_hits)
                } else {
                    format!("{ACCESS_TOKEN_PREFIX}{}", inner.token_hits)
                };
                if is_graph {
                    inner.issued_graph_tokens.insert(token.clone());
                } else {
                    inner.issued_tokens.insert(token.clone());
                }
                inner.observed_secrets.push(token.clone());
                return build_response(Page::ok(json!({
                    "token_type": "Bearer",
                    "expires_in": 3599,
                    "access_token": token,
                })));
            }
        }
    }

    if let Some(override_page) = inner.api_override.clone() {
        return build_response(override_page);
    }

    let is_graph_path = uri.path().starts_with("/v1.0/");
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    let authorized = bearer.is_some_and(|token| {
        if is_graph_path {
            inner.issued_graph_tokens.contains(token)
        } else {
            inner.issued_tokens.contains(token)
        }
    });
    if !authorized {
        let wrong_audience = bearer.is_some_and(|token| {
            if is_graph_path {
                inner.issued_tokens.contains(token)
            } else {
                inner.issued_graph_tokens.contains(token)
            }
        });
        if wrong_audience {
            return build_response(Page::json(
                StatusCode::UNAUTHORIZED,
                json!({
                    "error": {
                        "code": "InvalidAudience",
                        "message": "Token audience mismatch for requested API."
                    }
                }),
            ));
        }
        return build_response(Page::json(
            StatusCode::UNAUTHORIZED,
            json!({
                "error": {
                    "code": "Unauthorized",
                    "message": "The bearer token is missing, invalid, or expired."
                }
            }),
        ));
    }

    let key = uri
        .path_and_query()
        .map(|path| path.as_str().to_owned())
        .unwrap_or_default();
    let prefer = headers
        .get("prefer")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    inner
        .prefer_headers
        .entry(key.clone())
        .or_default()
        .push(prefer);
    let hit = {
        let hits = inner.hits.entry(key.clone()).or_default();
        *hits += 1;
        *hits
    };
    if method == Method::POST
        && uri.path() == "/api/DeviceAuthenticatedScanDefinitions/GetScanHistoryByScanDefinitionId"
        && let Ok(parsed) = serde_json::from_slice::<Value>(&body)
    {
        inner.scan_history_requests.push(parsed);
    }
    if method == Method::POST
        && uri.path() == "/v1.0/security/runHuntingQuery"
        && let Ok(parsed) = serde_json::from_slice::<Value>(&body)
        && let Some(query) = parsed.get("Query").and_then(Value::as_str)
    {
        inner.hunting_queries.push(query.to_owned());
    }
    if let Some(pages) = inner.pages.get(&key) {
        let page = pages[(hit - 1).min(pages.len() - 1)].clone();
        return build_response(page);
    }
    if uri.path() == "/api/machines"
        && let Some(fleet) = inner.fleet.as_ref()
    {
        let mut top = PAGE_SIZE;
        let mut skip = 0usize;
        for (name, value) in url::form_urlencoded::parse(uri.query().unwrap_or("").as_bytes()) {
            match name.as_ref() {
                "$top" => {
                    let Ok(parsed) = value.parse::<usize>() else {
                        return build_response(Page::status(StatusCode::BAD_REQUEST));
                    };
                    if parsed == 0 || parsed > PAGE_SIZE {
                        return build_response(Page::status(StatusCode::BAD_REQUEST));
                    }
                    top = parsed;
                }
                "$skip" => {
                    let Ok(parsed) = value.parse::<usize>() else {
                        return build_response(Page::status(StatusCode::BAD_REQUEST));
                    };
                    skip = parsed;
                }
                _ => {
                    return build_response(Page::json(
                        StatusCode::NOT_FOUND,
                        json!({
                            "error": {
                                "code": "ResourceNotFound",
                                "message": "No machines found for unexpected query."
                            }
                        }),
                    ));
                }
            }
        }
        let slice: Vec<Value> = fleet.iter().skip(skip).take(top).cloned().collect();
        return build_response(Page::ok(machines_page(slice, None)));
    }
    if uri.path() == "/api/DeviceAuthenticatedScanDefinitions" {
        return build_response(Page::ok(json!({ "value": inner.scan_definitions })));
    }
    if method == Method::POST
        && uri.path() == "/api/DeviceAuthenticatedScanDefinitions/GetScanHistoryByScanDefinitionId"
    {
        let Ok(parsed) = serde_json::from_slice::<Value>(&body) else {
            return build_response(Page::status(StatusCode::BAD_REQUEST));
        };
        let Some(object) = parsed.as_object() else {
            return build_response(Page::status(StatusCode::BAD_REQUEST));
        };
        if object.contains_key("scanDefinitionId") {
            return build_response(Page::status(StatusCode::BAD_REQUEST));
        }
        let Some(raw_ids) = object.get("ScanDefinitionIds").and_then(Value::as_array) else {
            return build_response(Page::status(StatusCode::BAD_REQUEST));
        };
        if raw_ids.is_empty() {
            return build_response(Page::status(StatusCode::BAD_REQUEST));
        }
        let mut requested_ids = Vec::with_capacity(raw_ids.len());
        for raw_id in raw_ids {
            let Some(id) = raw_id.as_str().map(str::trim).filter(|id| !id.is_empty()) else {
                return build_response(Page::status(StatusCode::BAD_REQUEST));
            };
            requested_ids.push(id.to_owned());
        }
        let mut top = SCAN_HISTORY_PAGE_SIZE;
        let mut skip = 0usize;
        for (name, value) in url::form_urlencoded::parse(uri.query().unwrap_or("").as_bytes()) {
            match name.as_ref() {
                "$top" => {
                    let Ok(parsed) = value.parse::<usize>() else {
                        return build_response(Page::status(StatusCode::BAD_REQUEST));
                    };
                    if parsed == 0 || parsed > SCAN_HISTORY_PAGE_SIZE {
                        return build_response(Page::status(StatusCode::BAD_REQUEST));
                    }
                    top = parsed;
                }
                "$skip" => {
                    let Ok(parsed) = value.parse::<usize>() else {
                        return build_response(Page::status(StatusCode::BAD_REQUEST));
                    };
                    skip = parsed;
                }
                _ => {
                    return build_response(Page::status(StatusCode::BAD_REQUEST));
                }
            }
        }
        let mut matched_rows = Vec::new();
        for requested_id in &requested_ids {
            for (stored_id, rows) in &inner.scan_history {
                if stored_id.trim().eq_ignore_ascii_case(requested_id) {
                    for row in rows {
                        let mut tagged = row.clone();
                        if let Some(map) = tagged.as_object_mut() {
                            let has_id = [
                                "ScanDefinitionIds",
                                "scanDefinitionIds",
                                "ScanDefinitionId",
                                "scanDefinitionId",
                            ]
                            .iter()
                            .any(|key| map.contains_key(*key));
                            if !has_id {
                                map.insert(
                                    "ScanDefinitionIds".to_owned(),
                                    Value::String(stored_id.clone()),
                                );
                            }
                        }
                        matched_rows.push(tagged);
                    }
                }
            }
        }
        let slice: Vec<Value> = matched_rows.into_iter().skip(skip).take(top).collect();
        return build_response(Page::ok(json!({ "value": slice })));
    }
    if uri.path() == "/api/machines/SoftwareVulnerabilitiesByMachine" {
        return build_response(Page::ok(json!({ "value": inner.software_vulnerabilities })));
    }
    if uri.path() == "/api/vulnerabilities" {
        return build_response(Page::ok(json!({ "value": inner.vulnerabilities })));
    }
    if uri.path() == "/v1.0/security/alerts_v2" {
        return build_response(Page::ok(json!({ "value": inner.alerts })));
    }
    if uri.path() == "/v1.0/security/incidents" {
        return build_response(Page::ok(json!({ "value": inner.incidents })));
    }
    if method == Method::POST && uri.path() == "/v1.0/security/runHuntingQuery" {
        if !inner.hunting_enabled {
            return build_response(Page::json(
                StatusCode::FORBIDDEN,
                json!({
                    "error": {
                        "code": "Forbidden",
                        "message": "Missing optional ThreatHunting.Read.All application permission."
                    }
                }),
            ));
        }
        let query = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|value| {
                value
                    .get("Query")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_default();
        let recent = (Utc::now() - Duration::hours(6)).to_rfc3339();
        if query.contains("DeviceTvmSoftwareVulnerabilitiesKB") {
            return build_response(Page::ok(json!({
                "results": [{ "LastModifiedTime": recent }]
            })));
        }
        return build_response(Page::ok(json!({
            "results": [{
                "totalDevices": 2,
                "unmanagedDevices": 1,
                "newestTimestamp": recent
            }]
        })));
    }
    build_response(Page::json(
        StatusCode::NOT_FOUND,
        json!({
            "error": {
                "code": "ResourceNotFound",
                "message": "No machines found in retention period."
            }
        }),
    ))
}
