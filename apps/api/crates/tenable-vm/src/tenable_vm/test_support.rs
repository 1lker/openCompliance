//! Synthetic Tenable Vulnerability Management REST API server and recorded JSON fixtures for unit
//! and API tests.
//!
//! Serves `/scans`, `/assets/v2/export`, `/assets/export/{uuid}/status`,
//! `/assets/export/{uuid}/chunks/{chunk}`, `/vulns/export`, `/vulns/export/{uuid}/status`, and
//! `/vulns/export/{uuid}/chunks/{chunk}`, validates `X-ApiKeys: accessKey=...; secretKey=...`,
//! records every request method, path, and body, and never calls a live Tenable tenant.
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
    response::Response,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::client::HEADER_API_KEYS;

/// Synthetic Tenable VM access key accepted by [`FakeTenableVm`].
pub const ACCESS_KEY: &str = "test-tenable-access-key-not-real-a1b2c3d4";

/// Synthetic Tenable VM secret key accepted by [`FakeTenableVm`].
pub const SECRET_KEY: &str = "test-tenable-secret-key-not-real-e5f60718";

/// Sentinel placed in unknown JSON fields of synthetic responses; must never appear in parsed
/// inputs, receipts, logs, or API responses.
pub const UNKNOWN_SECRET_SENTINEL: &str = "TENABLE-UNKNOWN-FIELD-SENTINEL-DO-NOT-STORE";

/// Sentinel placed in raw Tenable plugin `output` fields; must never appear in receipts,
/// observations, judged payloads, or API responses.
pub const RAW_PLUGIN_OUTPUT_SENTINEL: &str = "TENABLE-RAW-PLUGIN-OUTPUT-DO-NOT-STORE";

pub const ASSETS_EXPORT_UUID: &str = "11111111-2222-4333-8444-aaaaaaaaaaa1";
pub const VULNS_EXPORT_UUID: &str = "11111111-2222-4333-8444-bbbbbbbbbbb2";

pub const ASSET_WEB_UUID: &str = "22222222-2222-4333-8444-555555555501";
pub const ASSET_API_UUID: &str = "22222222-2222-4333-8444-555555555502";
pub const ASSET_STALE_UUID: &str = "22222222-2222-4333-8444-555555555503";
pub const ASSET_NEVER_SCANNED_UUID: &str = "22222222-2222-4333-8444-555555555504";
pub const ASSET_CONTAINER_UUID: &str = "22222222-2222-4333-8444-555555555505";

pub const PLUGIN_OPENSSL_CRIT: u64 = 166999;
pub const PLUGIN_NGINX_HIGH: u64 = 171234;
pub const PLUGIN_KERNEL_CRIT_RECENT: u64 = 178456;
pub const PLUGIN_TLS_LOW: u64 = 104743;
pub const PLUGIN_INFO_SCAN: u64 = 19506;
pub const PLUGIN_FIXED_SSH: u64 = 152101;

/// Writes [`ACCESS_KEY`] and [`SECRET_KEY`] to temporary regular files.
pub fn key_files() -> (tempfile::TempDir, PathBuf, PathBuf) {
    key_files_with(ACCESS_KEY, SECRET_KEY)
}

/// Writes `access_key` and `secret_key` to temporary regular files inside one temp directory.
pub fn key_files_with(access_key: &str, secret_key: &str) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let access_path = directory.path().join("tenable-access-key");
    let secret_path = directory.path().join("tenable-secret-key");
    std::fs::write(&access_path, format!("{access_key}\n")).unwrap();
    std::fs::write(&secret_path, format!("{secret_key}\n")).unwrap();
    (directory, access_path, secret_path)
}

/// Canned HTTP response served by [`FakeTenableVm`].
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
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            delay: None,
        }
    }

    pub fn raw(status: StatusCode, bytes: Vec<u8>) -> Self {
        Self {
            status,
            body: PageBody::Raw(bytes),
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            delay: None,
        }
    }

    pub fn status(status: StatusCode) -> Self {
        let message = match status {
            StatusCode::UNAUTHORIZED => "Invalid Tenable VM API keys.",
            StatusCode::FORBIDDEN => "Insufficient permissions for requested Tenable VM resource.",
            StatusCode::NOT_FOUND => "Requested Tenable VM export or resource was not found.",
            StatusCode::TOO_MANY_REQUESTS => "API rate limit exceeded.",
            _ => "Unexpected Tenable VM error.",
        };
        Self {
            status,
            body: PageBody::Json(json!({
                "statusCode": status.as_u16(),
                "error": status.canonical_reason().unwrap_or("Error"),
                "message": message
            })),
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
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

pub struct ScanSpec<'a> {
    pub id: u64,
    pub uuid: &'a str,
    pub name: &'a str,
    pub scan_type: &'a str,
    pub status: &'a str,
    pub enabled: bool,
    pub last_modification_date: DateTime<Utc>,
    pub starttime: &'a str,
}

pub fn scan_json(spec: &ScanSpec<'_>) -> Value {
    json!({
        "id": spec.id,
        "uuid": spec.uuid,
        "name": spec.name,
        "type": spec.scan_type,
        "status": spec.status,
        "enabled": spec.enabled,
        "last_modification_date": spec.last_modification_date.timestamp(),
        "starttime": spec.starttime,
        "internal_secret_sentinel": UNKNOWN_SECRET_SENTINEL
    })
}

pub struct AssetSpec<'a> {
    pub id: &'a str,
    pub fqdns: Vec<&'a str>,
    pub hostnames: Vec<&'a str>,
    pub ipv4s: Vec<&'a str>,
    pub types: Vec<&'a str>,
    pub sources: Vec<&'a str>,
    pub operating_systems: Vec<&'a str>,
    pub has_agent: bool,
    pub last_seen: Option<DateTime<Utc>>,
    pub last_authenticated_scan_date: Option<DateTime<Utc>>,
    pub last_licensed_scan_date: Option<DateTime<Utc>>,
    pub last_scan_time: Option<DateTime<Utc>>,
}

pub fn asset_json(spec: &AssetSpec<'_>) -> Value {
    let sources: Vec<Value> = spec
        .sources
        .iter()
        .map(|name| json!({ "name": name }))
        .collect();
    json!({
        "id": spec.id,
        "fqdns": spec.fqdns,
        "hostnames": spec.hostnames,
        "ipv4s": spec.ipv4s,
        "types": spec.types,
        "sources": sources,
        "operating_systems": spec.operating_systems,
        "has_agent": spec.has_agent,
        "last_seen": spec.last_seen.map(|ts| ts.to_rfc3339()),
        "last_authenticated_scan_date": spec.last_authenticated_scan_date.map(|ts| ts.to_rfc3339()),
        "last_licensed_scan_date": spec.last_licensed_scan_date.map(|ts| ts.to_rfc3339()),
        "last_scan_time": spec.last_scan_time.map(|ts| ts.to_rfc3339()),
        "internal_secret_sentinel": UNKNOWN_SECRET_SENTINEL
    })
}

pub struct VulnSpec<'a> {
    pub asset_uuid: &'a str,
    pub asset_fqdn: &'a str,
    pub asset_hostname: &'a str,
    pub asset_ipv4: &'a str,
    pub plugin_id: u64,
    pub plugin_name: &'a str,
    pub synopsis: Option<&'a str>,
    pub cves: Vec<&'a str>,
    pub severity: &'a str,
    pub state: &'a str,
    pub first_found: Option<DateTime<Utc>>,
    pub last_found: Option<DateTime<Utc>>,
    pub last_fixed: Option<DateTime<Utc>>,
    pub port: u16,
    pub protocol: &'a str,
    pub cvss3_score: Option<f64>,
    pub cvss3_vector: Option<&'a str>,
    pub vpr_score: Option<f64>,
}

pub fn vuln_json(spec: &VulnSpec<'_>) -> Value {
    json!({
        "asset": {
            "uuid": spec.asset_uuid,
            "fqdn": spec.asset_fqdn,
            "hostname": spec.asset_hostname,
            "ipv4": spec.asset_ipv4
        },
        "plugin": {
            "id": spec.plugin_id,
            "name": spec.plugin_name,
            "synopsis": spec.synopsis,
            "cve": spec.cves,
            "cvss3_base_score": spec.cvss3_score,
            "cvss3_vector": spec.cvss3_vector.map(|raw| json!({ "raw": raw })),
            "vpr": spec.vpr_score.map(|score| json!({ "score": score }))
        },
        "port": {
            "port": spec.port,
            "protocol": spec.protocol
        },
        "severity": spec.severity,
        "state": spec.state,
        "first_found": spec.first_found.map(|ts| ts.to_rfc3339()),
        "last_found": spec.last_found.map(|ts| ts.to_rfc3339()),
        "last_fixed": spec.last_fixed.map(|ts| ts.to_rfc3339()),
        "output": RAW_PLUGIN_OUTPUT_SENTINEL,
        "internal_secret_sentinel": UNKNOWN_SECRET_SENTINEL
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct RouteKey {
    method: String,
    path: String,
}

#[derive(Clone, Debug)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub body: String,
}

struct Inner {
    expected_access_key: String,
    expected_secret_key: String,
    routes: HashMap<RouteKey, Vec<Page>>,
    hits: HashMap<RouteKey, usize>,
    requests: Vec<RecordedRequest>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            expected_access_key: ACCESS_KEY.to_owned(),
            expected_secret_key: SECRET_KEY.to_owned(),
            routes: HashMap::new(),
            hits: HashMap::new(),
            requests: Vec::new(),
        }
    }
}

/// Local synthetic Tenable VM REST API mock server bound to loopback `http://127.0.0.1:<port>`.
#[derive(Clone)]
pub struct FakeTenableVm {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

impl FakeTenableVm {
    /// Starts a synthetic Tenable VM server loaded with [`Self::scanned_and_clean`].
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
        fake.scanned_and_clean();
        fake
    }

    pub fn set_expected_keys(&self, access_key: &str, secret_key: &str) {
        let mut inner = self.inner.lock().unwrap();
        inner.expected_access_key = access_key.to_owned();
        inner.expected_secret_key = secret_key.to_owned();
    }

    pub fn clear_routes(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.routes.clear();
        inner.hits.clear();
    }

    pub fn clear_requests(&self) {
        self.inner.lock().unwrap().requests.clear();
    }

    pub fn set_route(&self, method: &str, path: &str, responses: Vec<Page>) {
        let key = RouteKey {
            method: method.to_ascii_uppercase(),
            path: path.to_owned(),
        };
        let mut inner = self.inner.lock().unwrap();
        inner.hits.remove(&key);
        inner.routes.insert(key, responses);
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.inner.lock().unwrap().requests.clone()
    }

    pub fn set_default_scans(&self, now: DateTime<Utc>) {
        let scans = vec![
            scan_json(&ScanSpec {
                id: 101,
                uuid: "scan-uuid-internal-101",
                name: "Production Internal Agent Scan",
                scan_type: "agent",
                status: "completed",
                enabled: true,
                last_modification_date: now - ChronoDuration::hours(2),
                starttime: "20261210T060000",
            }),
            scan_json(&ScanSpec {
                id: 102,
                uuid: "scan-uuid-external-102",
                name: "External Perimeter Scan",
                scan_type: "remote",
                status: "completed",
                enabled: true,
                last_modification_date: now - ChronoDuration::hours(5),
                starttime: "20261210T030000",
            }),
        ];
        self.set_route("GET", "/scans", vec![Page::ok(json!({ "scans": scans }))]);
    }

    pub fn set_assets_export(&self, uuid: &str, chunks: Vec<Vec<Value>>) {
        let chunk_ids: Vec<u64> = (1..=chunks.len() as u64).collect();
        self.set_route(
            "POST",
            "/assets/v2/export",
            vec![Page::ok(json!({ "export_uuid": uuid }))],
        );
        self.set_route(
            "GET",
            &format!("/assets/export/{uuid}/status"),
            vec![Page::ok(json!({
                "status": "FINISHED",
                "chunks_available": chunk_ids
            }))],
        );
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let chunk_id = idx + 1;
            self.set_route(
                "GET",
                &format!("/assets/export/{uuid}/chunks/{chunk_id}"),
                vec![Page::ok(Value::Array(chunk))],
            );
        }
    }

    pub fn set_vulns_export(&self, uuid: &str, chunks: Vec<Vec<Value>>) {
        let chunk_ids: Vec<u64> = (1..=chunks.len() as u64).collect();
        self.set_route(
            "POST",
            "/vulns/export",
            vec![Page::ok(json!({ "export_uuid": uuid }))],
        );
        self.set_route(
            "GET",
            &format!("/vulns/export/{uuid}/status"),
            vec![Page::ok(json!({
                "status": "FINISHED",
                "chunks_available": chunk_ids,
                "chunks_failed": [],
                "chunks_cancelled": []
            }))],
        );
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let chunk_id = idx + 1;
            self.set_route(
                "GET",
                &format!("/vulns/export/{uuid}/chunks/{chunk_id}"),
                vec![Page::ok(Value::Array(chunk))],
            );
        }
    }

    /// Fixture 1: Scanned and clean — two assets scanned within 1 day, zero overdue critical/high
    /// findings, one open low finding, one fixed finding with closure timestamp, and one info item
    /// (skipped).
    pub fn scanned_and_clean(&self) {
        self.clear_routes();
        let now = Utc::now();
        self.set_default_scans(now);
        let assets = vec![
            asset_json(&AssetSpec {
                id: ASSET_WEB_UUID,
                fqdns: vec!["prod-web-01.corp.example"],
                hostnames: vec!["prod-web-01"],
                ipv4s: vec!["10.20.1.10"],
                types: vec!["host"],
                sources: vec!["NESSUS_AGENT", "AWS"],
                operating_systems: vec!["Ubuntu 24.04 LTS"],
                has_agent: true,
                last_seen: Some(now - ChronoDuration::hours(1)),
                last_authenticated_scan_date: Some(now - ChronoDuration::hours(3)),
                last_licensed_scan_date: Some(now - ChronoDuration::hours(4)),
                last_scan_time: Some(now - ChronoDuration::hours(3)),
            }),
            asset_json(&AssetSpec {
                id: ASSET_API_UUID,
                fqdns: vec!["prod-api-01.corp.example"],
                hostnames: vec!["prod-api-01"],
                ipv4s: vec!["10.20.1.20"],
                types: vec!["host", "container"],
                sources: vec!["NESSUS_SCAN"],
                operating_systems: vec!["Alpine Linux 3.20"],
                has_agent: false,
                last_seen: Some(now - ChronoDuration::hours(2)),
                last_authenticated_scan_date: Some(now - ChronoDuration::hours(6)),
                last_licensed_scan_date: None,
                last_scan_time: Some(now - ChronoDuration::hours(5)),
            }),
        ];
        self.set_assets_export(ASSETS_EXPORT_UUID, vec![assets]);

        let vulns = vec![
            vuln_json(&VulnSpec {
                asset_uuid: ASSET_WEB_UUID,
                asset_fqdn: "prod-web-01.corp.example",
                asset_hostname: "prod-web-01",
                asset_ipv4: "10.20.1.10",
                plugin_id: PLUGIN_TLS_LOW,
                plugin_name: "TLS 1.0/1.1 Deprecated Cipher Support",
                synopsis: Some("The remote service supports a deprecated TLS cipher."),
                cves: vec![],
                severity: "low",
                state: "OPEN",
                first_found: Some(now - ChronoDuration::days(5)),
                last_found: Some(now - ChronoDuration::hours(3)),
                last_fixed: None,
                port: 443,
                protocol: "TCP",
                cvss3_score: Some(3.7),
                cvss3_vector: Some("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                vpr_score: Some(2.4),
            }),
            vuln_json(&VulnSpec {
                asset_uuid: ASSET_WEB_UUID,
                asset_fqdn: "prod-web-01.corp.example",
                asset_hostname: "prod-web-01",
                asset_ipv4: "10.20.1.10",
                plugin_id: PLUGIN_FIXED_SSH,
                plugin_name: "OpenSSH Remediated Buffer Overflow",
                synopsis: Some("Previously open OpenSSH vulnerability now fixed."),
                cves: vec!["CVE-2026-10001"],
                severity: "high",
                state: "FIXED",
                first_found: Some(now - ChronoDuration::days(20)),
                last_found: Some(now - ChronoDuration::days(4)),
                last_fixed: Some(now - ChronoDuration::days(2)),
                port: 22,
                protocol: "TCP",
                cvss3_score: Some(7.8),
                cvss3_vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
                vpr_score: Some(6.8),
            }),
            vuln_json(&VulnSpec {
                asset_uuid: ASSET_API_UUID,
                asset_fqdn: "prod-api-01.corp.example",
                asset_hostname: "prod-api-01",
                asset_ipv4: "10.20.1.20",
                plugin_id: PLUGIN_INFO_SCAN,
                plugin_name: "Nessus Scan Information",
                synopsis: Some("Informational scan metadata."),
                cves: vec![],
                severity: "info",
                state: "OPEN",
                first_found: Some(now - ChronoDuration::days(1)),
                last_found: Some(now - ChronoDuration::hours(5)),
                last_fixed: None,
                port: 0,
                protocol: "TCP",
                cvss3_score: None,
                cvss3_vector: None,
                vpr_score: None,
            }),
        ];
        self.set_vulns_export(VULNS_EXPORT_UUID, vec![vulns]);
    }

    /// Fixture 2: Scan too old (25 days) and never scanned (all scan timestamps null), zero open
    /// critical/high findings.
    pub fn scan_too_old_and_never_scanned(&self) {
        self.clear_routes();
        let now = Utc::now();
        self.set_default_scans(now);
        let assets = vec![
            asset_json(&AssetSpec {
                id: ASSET_WEB_UUID,
                fqdns: vec!["prod-web-01.corp.example"],
                hostnames: vec!["prod-web-01"],
                ipv4s: vec!["10.20.1.10"],
                types: vec!["host"],
                sources: vec!["NESSUS_AGENT"],
                operating_systems: vec!["Ubuntu 24.04 LTS"],
                has_agent: true,
                last_seen: Some(now - ChronoDuration::hours(2)),
                last_authenticated_scan_date: Some(now - ChronoDuration::hours(3)),
                last_licensed_scan_date: None,
                last_scan_time: None,
            }),
            asset_json(&AssetSpec {
                id: ASSET_STALE_UUID,
                fqdns: vec!["legacy-db-01.corp.example"],
                hostnames: vec!["legacy-db-01"],
                ipv4s: vec!["10.20.2.30"],
                types: vec!["host"],
                sources: vec!["NESSUS_SCAN"],
                operating_systems: vec!["Debian 12"],
                has_agent: false,
                last_seen: Some(now - ChronoDuration::days(1)),
                last_authenticated_scan_date: Some(now - ChronoDuration::days(25)),
                last_licensed_scan_date: Some(now - ChronoDuration::days(26)),
                last_scan_time: None,
            }),
            asset_json(&AssetSpec {
                id: ASSET_NEVER_SCANNED_UUID,
                fqdns: vec!["cloud-worker-09.corp.example"],
                hostnames: vec!["cloud-worker-09"],
                ipv4s: vec!["10.20.3.40"],
                types: vec!["cloud_resource"],
                sources: vec!["AWS"],
                operating_systems: vec!["Amazon Linux 2023"],
                has_agent: false,
                last_seen: Some(now - ChronoDuration::hours(4)),
                last_authenticated_scan_date: None,
                last_licensed_scan_date: None,
                last_scan_time: None,
            }),
        ];
        self.set_assets_export(ASSETS_EXPORT_UUID, vec![assets]);
        self.set_vulns_export(VULNS_EXPORT_UUID, vec![Vec::new()]);
    }

    /// Fixture 3: All assets recently scanned, with one overdue critical (45 days), one overdue
    /// high (60 days), and one recent critical (2 days, within deadline).
    pub fn critical_and_high_past_deadline(&self) {
        self.clear_routes();
        let now = Utc::now();
        self.set_default_scans(now);
        let assets = vec![asset_json(&AssetSpec {
            id: ASSET_WEB_UUID,
            fqdns: vec!["prod-web-01.corp.example"],
            hostnames: vec!["prod-web-01"],
            ipv4s: vec!["10.20.1.10"],
            types: vec!["host"],
            sources: vec!["NESSUS_AGENT"],
            operating_systems: vec!["Ubuntu 24.04 LTS"],
            has_agent: true,
            last_seen: Some(now - ChronoDuration::hours(1)),
            last_authenticated_scan_date: Some(now - ChronoDuration::hours(2)),
            last_licensed_scan_date: None,
            last_scan_time: None,
        })];
        self.set_assets_export(ASSETS_EXPORT_UUID, vec![assets]);

        let vulns = vec![
            vuln_json(&VulnSpec {
                asset_uuid: ASSET_WEB_UUID,
                asset_fqdn: "prod-web-01.corp.example",
                asset_hostname: "prod-web-01",
                asset_ipv4: "10.20.1.10",
                plugin_id: PLUGIN_OPENSSL_CRIT,
                plugin_name: "OpenSSL Remote Code Execution",
                synopsis: Some("The remote host runs a vulnerable OpenSSL library."),
                cves: vec!["CVE-2026-99001"],
                severity: "critical",
                state: "OPEN",
                first_found: Some(now - ChronoDuration::days(45)),
                last_found: Some(now - ChronoDuration::hours(2)),
                last_fixed: None,
                port: 443,
                protocol: "TCP",
                cvss3_score: Some(9.8),
                cvss3_vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
                vpr_score: Some(9.4),
            }),
            vuln_json(&VulnSpec {
                asset_uuid: ASSET_WEB_UUID,
                asset_fqdn: "prod-web-01.corp.example",
                asset_hostname: "prod-web-01",
                asset_ipv4: "10.20.1.10",
                plugin_id: PLUGIN_NGINX_HIGH,
                plugin_name: "NGINX HTTP/2 Request Smuggling",
                synopsis: Some("NGINX allows request smuggling over HTTP/2."),
                cves: vec!["CVE-2026-99002"],
                severity: "high",
                state: "REOPENED",
                first_found: Some(now - ChronoDuration::days(60)),
                last_found: Some(now - ChronoDuration::hours(2)),
                last_fixed: None,
                port: 443,
                protocol: "TCP",
                cvss3_score: Some(8.2),
                cvss3_vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"),
                vpr_score: Some(7.9),
            }),
            vuln_json(&VulnSpec {
                asset_uuid: ASSET_WEB_UUID,
                asset_fqdn: "prod-web-01.corp.example",
                asset_hostname: "prod-web-01",
                asset_ipv4: "10.20.1.10",
                plugin_id: PLUGIN_KERNEL_CRIT_RECENT,
                plugin_name: "Linux Kernel Privilege Escalation (Recent)",
                synopsis: Some("Recent kernel CVE within remediation deadline."),
                cves: vec!["CVE-2026-99003"],
                severity: "critical",
                state: "OPEN",
                first_found: Some(now - ChronoDuration::days(2)),
                last_found: Some(now - ChronoDuration::hours(2)),
                last_fixed: None,
                port: 0,
                protocol: "TCP",
                cvss3_score: Some(9.1),
                cvss3_vector: None,
                vpr_score: Some(8.5),
            }),
        ];
        self.set_vulns_export(VULNS_EXPORT_UUID, vec![vulns]);
    }

    /// Fixture 4: Unreadable / errored export jobs (`status: "ERROR"` on both exports).
    pub fn unreadable_export_error(&self) {
        self.clear_routes();
        let now = Utc::now();
        self.set_default_scans(now);
        self.set_route(
            "POST",
            "/assets/v2/export",
            vec![Page::ok(json!({ "export_uuid": ASSETS_EXPORT_UUID }))],
        );
        self.set_route(
            "GET",
            &format!("/assets/export/{ASSETS_EXPORT_UUID}/status"),
            vec![Page::ok(json!({
                "status": "ERROR",
                "chunks_available": []
            }))],
        );
        self.set_route(
            "POST",
            "/vulns/export",
            vec![Page::ok(json!({ "export_uuid": VULNS_EXPORT_UUID }))],
        );
        self.set_route(
            "GET",
            &format!("/vulns/export/{VULNS_EXPORT_UUID}/status"),
            vec![Page::ok(json!({
                "status": "CANCELLED",
                "chunks_available": []
            }))],
        );
    }

    /// Fixture 5: Missing permission (HTTP 403) on `/assets/v2/export` (e.g. FedRAMP `Basic [16]`)
    /// while `/vulns/export` completes cleanly with an overdue critical finding.
    pub fn permission_denied_assets_with_overdue_vuln(&self) {
        self.clear_routes();
        let now = Utc::now();
        self.set_default_scans(now);
        self.set_route(
            "POST",
            "/assets/v2/export",
            vec![Page::status(StatusCode::FORBIDDEN)],
        );
        let vulns = vec![vuln_json(&VulnSpec {
            asset_uuid: ASSET_WEB_UUID,
            asset_fqdn: "prod-web-01.corp.example",
            asset_hostname: "prod-web-01",
            asset_ipv4: "10.20.1.10",
            plugin_id: PLUGIN_OPENSSL_CRIT,
            plugin_name: "OpenSSL Remote Code Execution",
            synopsis: Some("Critical OpenSSL flaw observed during partial export."),
            cves: vec!["CVE-2026-99001"],
            severity: "critical",
            state: "OPEN",
            first_found: Some(now - ChronoDuration::days(45)),
            last_found: Some(now - ChronoDuration::hours(1)),
            last_fixed: None,
            port: 443,
            protocol: "TCP",
            cvss3_score: Some(9.8),
            cvss3_vector: None,
            vpr_score: Some(9.2),
        })];
        self.set_vulns_export(VULNS_EXPORT_UUID, vec![vulns]);
    }

    /// Fixture 6: Multi-chunk export with `QUEUED` -> `PROCESSING` -> `FINISHED` polling.
    pub fn multi_chunk_export(&self) {
        self.clear_routes();
        let now = Utc::now();
        self.set_default_scans(now);

        self.set_route(
            "POST",
            "/assets/v2/export",
            vec![Page::ok(json!({ "export_uuid": ASSETS_EXPORT_UUID }))],
        );
        self.set_route(
            "GET",
            &format!("/assets/export/{ASSETS_EXPORT_UUID}/status"),
            vec![
                Page::ok(json!({ "status": "QUEUED", "chunks_available": [] })),
                Page::ok(json!({ "status": "PROCESSING", "chunks_available": [1] })),
                Page::ok(json!({ "status": "FINISHED", "chunks_available": [2, 1] })),
            ],
        );
        self.set_route(
            "GET",
            &format!("/assets/export/{ASSETS_EXPORT_UUID}/chunks/1"),
            vec![Page::ok(json!([asset_json(&AssetSpec {
                id: ASSET_WEB_UUID,
                fqdns: vec!["prod-web-01.corp.example"],
                hostnames: vec!["prod-web-01"],
                ipv4s: vec!["10.20.1.10"],
                types: vec!["host"],
                sources: vec!["NESSUS_AGENT"],
                operating_systems: vec!["Ubuntu 24.04 LTS"],
                has_agent: true,
                last_seen: Some(now - ChronoDuration::hours(1)),
                last_authenticated_scan_date: Some(now - ChronoDuration::hours(2)),
                last_licensed_scan_date: None,
                last_scan_time: None,
            })]))],
        );
        self.set_route(
            "GET",
            &format!("/assets/export/{ASSETS_EXPORT_UUID}/chunks/2"),
            vec![Page::ok(json!([asset_json(&AssetSpec {
                id: ASSET_CONTAINER_UUID,
                fqdns: vec!["payments-worker.cluster.local"],
                hostnames: vec!["payments-worker"],
                ipv4s: vec!["10.20.9.5"],
                types: vec!["container"],
                sources: vec!["CONTAINER_SECURITY"],
                operating_systems: vec!["Debian 12"],
                has_agent: false,
                last_seen: Some(now - ChronoDuration::hours(1)),
                last_authenticated_scan_date: None,
                last_licensed_scan_date: None,
                last_scan_time: Some(now - ChronoDuration::hours(4)),
            })]))],
        );

        self.set_vulns_export(VULNS_EXPORT_UUID, vec![Vec::new()]);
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
    let method_str = method.as_str().to_owned();

    let selected_page = {
        let mut guard = inner.lock().unwrap();
        guard.requests.push(RecordedRequest {
            method: method_str.clone(),
            path: path.clone(),
            body,
        });

        let expected_auth = format!(
            "accessKey={}; secretKey={}",
            guard.expected_access_key, guard.expected_secret_key
        );
        let supplied = headers
            .get(HEADER_API_KEYS)
            .and_then(|value| value.to_str().ok());
        if supplied != Some(expected_auth.as_str()) {
            return Page::status(StatusCode::UNAUTHORIZED).into_http_response();
        }

        let key = RouteKey {
            method: method_str,
            path,
        };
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
