//! Synthetic Qualys VMDR (VM API v2) XML server and fixtures for unit and API tests.
//!
//! Serves XML responses for `/api/2.0/fo/asset/host/` and `/api/2.0/fo/asset/host/vm/detection/`,
//! validates `GET`, `Authorization: Basic <base64(username:password)>`, and
//! `X-Requested-With: Open Compliance`, records every request path and method, and never calls a
//! live Qualys subscription.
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
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use tokio::net::TcpListener;
use url::Url;

use super::client::{
    HOST_DETECTION_PATH, HOST_LIST_PATH, X_REQUESTED_WITH_HEADER, X_REQUESTED_WITH_VALUE,
};

/// Synthetic Qualys Reader API username accepted by [`FakeQualysVmdr`].
pub const USERNAME: &str = "qualys_reader_test_user";

/// Synthetic Qualys Reader API password accepted by [`FakeQualysVmdr`].
pub const PASSWORD: &str = "qualys-test-pass-not-real-7f2a9c4e";

/// Sentinel placed in `<RESULTS>` XML elements (raw scanner output blobs); must never appear in
/// parsed inputs, receipts, logs, or API responses.
pub const UNKNOWN_XML_SENTINEL: &str = "QUALYS-RAW-RESULTS-SENTINEL-DO-NOT-STORE";

pub const HOST_WEB_ID: &str = "100101";
pub const HOST_API_ID: &str = "100102";
pub const HOST_STALE_ID: &str = "100103";
pub const HOST_NEVER_ID: &str = "100104";
pub const HOST_PAGE2_ID: &str = "100105";

pub const UV_CRIT_OVERDUE: &str = "9000001";
pub const UV_HIGH_OVERDUE: &str = "9000002";
pub const UV_CRIT_RECENT: &str = "9000003";
pub const UV_CRIT_IGNORED: &str = "9000004";
pub const UV_HIGH_DISABLED: &str = "9000005";
pub const UV_LOW_CLEAN: &str = "9000006";
pub const UV_FIXED_CRIT: &str = "9000007";

/// Writes [`USERNAME`] and [`PASSWORD`] to temporary regular files.
pub fn credential_files() -> (tempfile::TempDir, PathBuf, PathBuf) {
    credential_files_with(USERNAME, PASSWORD)
}

/// Writes `username` and `password` to temporary regular files.
pub fn credential_files_with(
    username: &str,
    password: &str,
) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let user_path = directory.path().join("qualys-username");
    let pass_path = directory.path().join("qualys-password");
    std::fs::write(&user_path, format!("{username}\n")).unwrap();
    std::fs::write(&pass_path, format!("{password}\n")).unwrap();
    (directory, user_path, pass_path)
}

/// Canned HTTP response served by [`FakeQualysVmdr`].
#[derive(Clone)]
pub struct Page {
    pub status: StatusCode,
    pub body: Vec<u8>,
    pub headers: Vec<(String, String)>,
    pub delay: Option<Duration>,
}

impl Page {
    pub fn xml(xml: impl Into<String>) -> Self {
        Self {
            status: StatusCode::OK,
            body: xml.into().into_bytes(),
            headers: vec![(
                "content-type".to_owned(),
                "text/xml;charset=UTF-8".to_owned(),
            )],
            delay: None,
        }
    }

    pub fn raw(status: StatusCode, bytes: Vec<u8>) -> Self {
        Self {
            status,
            body: bytes,
            headers: vec![(
                "content-type".to_owned(),
                "text/xml;charset=UTF-8".to_owned(),
            )],
            delay: None,
        }
    }

    pub fn status(status: StatusCode) -> Self {
        let code = match status {
            StatusCode::UNAUTHORIZED => "2000",
            StatusCode::FORBIDDEN => "1901",
            StatusCode::CONFLICT => "1965",
            StatusCode::TOO_MANY_REQUESTS => "1960",
            _ => "9999",
        };
        let text = match status {
            StatusCode::UNAUTHORIZED => "Bad Login/Password",
            StatusCode::FORBIDDEN => "Permission denied",
            StatusCode::CONFLICT => {
                "This API cannot be run again until the rate limit window resets."
            }
            StatusCode::TOO_MANY_REQUESTS => "API rate limit exceeded",
            _ => "Qualys service error",
        };
        Self::raw(status, simple_return_xml(code, text).into_bytes())
    }

    pub fn redirect(location: &str) -> Self {
        Self {
            status: StatusCode::FOUND,
            body: Vec::new(),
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

pub fn simple_return_xml(code: &str, text: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" ?>
<!DOCTYPE SIMPLE_RETURN SYSTEM "https://qualysapi.qualys.com/api/2.0/simple_return.dtd">
<SIMPLE_RETURN>
  <RESPONSE>
    <DATETIME>2026-12-10T12:00:00Z</DATETIME>
    <CODE>{code}</CODE>
    <TEXT>{text}</TEXT>
  </RESPONSE>
</SIMPLE_RETURN>"#
    )
}

pub fn simple_return_with_item_xml(code: &str, text: &str, key: &str, value: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" ?>
<!DOCTYPE SIMPLE_RETURN SYSTEM "https://qualysapi.qualys.com/api/2.0/simple_return.dtd">
<SIMPLE_RETURN>
  <RESPONSE>
    <DATETIME>2026-12-10T12:00:00Z</DATETIME>
    <CODE>{code}</CODE>
    <TEXT>{text}</TEXT>
    <ITEM_LIST>
      <ITEM>
        <KEY>{key}</KEY>
        <VALUE>{value}</VALUE>
      </ITEM>
    </ITEM_LIST>
  </RESPONSE>
</SIMPLE_RETURN>"#
    )
}

pub struct HostSpec<'a> {
    pub id: &'a str,
    pub ip: &'a str,
    pub dns: Option<&'a str>,
    pub netbios: Option<&'a str>,
    pub os: Option<&'a str>,
    pub tracking_method: &'a str,
    pub last_vm_scanned: Option<DateTime<Utc>>,
    pub last_vm_auth_scanned: Option<DateTime<Utc>>,
}

pub fn host_xml(spec: &HostSpec<'_>) -> String {
    let mut out = format!(
        "<HOST><ID>{}</ID><IP>{}</IP><TRACKING_METHOD>{}</TRACKING_METHOD>",
        spec.id, spec.ip, spec.tracking_method
    );
    if let Some(dns) = spec.dns {
        out.push_str(&format!("<DNS><![CDATA[{dns}]]></DNS>"));
    }
    if let Some(netbios) = spec.netbios {
        out.push_str(&format!("<NETBIOS><![CDATA[{netbios}]]></NETBIOS>"));
    }
    if let Some(os) = spec.os {
        out.push_str(&format!("<OS><![CDATA[{os}]]></OS>"));
    }
    if let Some(ts) = spec.last_vm_scanned {
        out.push_str(&format!(
            "<LAST_VM_SCANNED_DATE>{}</LAST_VM_SCANNED_DATE>",
            ts.format("%Y-%m-%dT%H:%M:%SZ")
        ));
    }
    if let Some(ts) = spec.last_vm_auth_scanned {
        out.push_str(&format!(
            "<LAST_VM_AUTH_SCANNED_DATE>{}</LAST_VM_AUTH_SCANNED_DATE>",
            ts.format("%Y-%m-%dT%H:%M:%SZ")
        ));
    }
    out.push_str("</HOST>");
    out
}

pub fn host_list_xml(hosts: &[String], next_url: Option<&str>) -> String {
    let warning = next_url
        .map(|url| {
            let escaped = url.replace('&', "&amp;");
            format!(
                "<WARNING><CODE>1980</CODE><TEXT>1000 record limit exceeded. Use URL to get next batch of results.</TEXT><URL>{escaped}</URL></WARNING>"
            )
        })
        .unwrap_or_default();
    let list_body = hosts.join("\n");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" ?>
<!DOCTYPE HOST_LIST_OUTPUT SYSTEM "https://qualysapi.qualys.com/api/2.0/fo/asset/host/dtd/list/output.dtd">
<HOST_LIST_OUTPUT>
  <RESPONSE>
    <DATETIME>2026-12-10T12:00:00Z</DATETIME>
    <HOST_LIST>
      {list_body}
    </HOST_LIST>
    {warning}
  </RESPONSE>
</HOST_LIST_OUTPUT>"#
    )
}

pub struct DetectionSpec<'a> {
    pub unique_vuln_id: Option<&'a str>,
    pub qid: &'a str,
    pub detection_type: &'a str,
    pub severity: u8,
    pub qds: Option<u8>,
    pub status: &'a str,
    pub first_found: Option<DateTime<Utc>>,
    pub last_found: Option<DateTime<Utc>>,
    pub last_fixed: Option<DateTime<Utc>>,
    pub port: Option<u16>,
    pub protocol: Option<&'a str>,
    pub is_ignored: bool,
    pub is_disabled: bool,
}

pub fn detection_xml(spec: &DetectionSpec<'_>) -> String {
    let mut out = String::from("<DETECTION>");
    if let Some(uv) = spec.unique_vuln_id {
        out.push_str(&format!("<UNIQUE_VULN_ID>{uv}</UNIQUE_VULN_ID>"));
    }
    out.push_str(&format!(
        "<QID>{}</QID><TYPE>{}</TYPE><SEVERITY>{}</SEVERITY><STATUS>{}</STATUS>",
        spec.qid, spec.detection_type, spec.severity, spec.status
    ));
    if let Some(qds) = spec.qds {
        out.push_str(&format!(r#"<QDS severity="HIGH">{qds}</QDS>"#));
    }
    if let Some(port) = spec.port {
        out.push_str(&format!("<PORT>{port}</PORT>"));
    }
    if let Some(proto) = spec.protocol {
        out.push_str(&format!("<PROTOCOL>{proto}</PROTOCOL>"));
    }
    if let Some(ts) = spec.first_found {
        out.push_str(&format!(
            "<FIRST_FOUND_DATETIME>{}</FIRST_FOUND_DATETIME>",
            ts.format("%Y-%m-%dT%H:%M:%SZ")
        ));
    }
    if let Some(ts) = spec.last_found {
        out.push_str(&format!(
            "<LAST_FOUND_DATETIME>{}</LAST_FOUND_DATETIME>",
            ts.format("%Y-%m-%dT%H:%M:%SZ")
        ));
    }
    if let Some(ts) = spec.last_fixed {
        out.push_str(&format!(
            "<LAST_FIXED_DATETIME>{}</LAST_FIXED_DATETIME>",
            ts.format("%Y-%m-%dT%H:%M:%SZ")
        ));
    }
    out.push_str(&format!(
        "<IS_IGNORED>{}</IS_IGNORED><IS_DISABLED>{}</IS_DISABLED>",
        if spec.is_ignored { "1" } else { "0" },
        if spec.is_disabled { "1" } else { "0" }
    ));
    out.push_str(&format!(
        "<RESULTS><![CDATA[{UNKNOWN_XML_SENTINEL}]]></RESULTS>"
    ));
    out.push_str("</DETECTION>");
    out
}

pub fn detection_host_xml(
    id: &str,
    ip: &str,
    dns: Option<&str>,
    last_scan: Option<DateTime<Utc>>,
    detections: &[String],
) -> String {
    let mut out = format!("<HOST><ID>{id}</ID><IP>{ip}</IP>");
    if let Some(dns) = dns {
        out.push_str(&format!("<DNS><![CDATA[{dns}]]></DNS>"));
    }
    if let Some(ts) = last_scan {
        out.push_str(&format!(
            "<LAST_SCAN_DATETIME>{}</LAST_SCAN_DATETIME>",
            ts.format("%Y-%m-%dT%H:%M:%SZ")
        ));
    }
    out.push_str("<DETECTION_LIST>");
    out.push_str(&detections.join("\n"));
    out.push_str("</DETECTION_LIST></HOST>");
    out
}

pub fn detection_list_xml(host_blocks: &[String], next_url: Option<&str>) -> String {
    let warning = next_url
        .map(|url| {
            let escaped = url.replace('&', "&amp;");
            format!(
                "<WARNING><CODE>1980</CODE><TEXT>1000 record limit exceeded.</TEXT><URL>{escaped}</URL></WARNING>"
            )
        })
        .unwrap_or_default();
    let list_body = host_blocks.join("\n");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" ?>
<!DOCTYPE HOST_LIST_VM_DETECTION_OUTPUT SYSTEM "https://qualysapi.qualys.com/api/2.0/fo/asset/host/vm/detection/dtd/output.dtd">
<HOST_LIST_VM_DETECTION_OUTPUT>
  <RESPONSE>
    <DATETIME>2026-12-10T12:00:00Z</DATETIME>
    <HOST_LIST>
      {list_body}
    </HOST_LIST>
    {warning}
  </RESPONSE>
</HOST_LIST_VM_DETECTION_OUTPUT>"#
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct RouteKey {
    path: String,
    id_min: Option<String>,
}

struct Inner {
    expected_username: String,
    expected_password: String,
    routes: HashMap<RouteKey, Vec<Page>>,
    hits: HashMap<RouteKey, usize>,
    requests: Vec<(String, String)>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            expected_username: USERNAME.to_owned(),
            expected_password: PASSWORD.to_owned(),
            routes: HashMap::new(),
            hits: HashMap::new(),
            requests: Vec::new(),
        }
    }
}

/// Local synthetic Qualys VMDR XML server bound to loopback `http://127.0.0.1:<port>`.
#[derive(Clone)]
pub struct FakeQualysVmdr {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

impl FakeQualysVmdr {
    /// Starts a synthetic Qualys VMDR server loaded with [`Self::scanned_and_clean`].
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

    pub fn set_expected_credentials(&self, username: &str, password: &str) {
        let mut inner = self.inner.lock().unwrap();
        inner.expected_username = username.to_owned();
        inner.expected_password = password.to_owned();
    }

    pub fn clear_routes(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.routes.clear();
        inner.hits.clear();
    }

    pub fn clear_requests(&self) {
        self.inner.lock().unwrap().requests.clear();
    }

    pub fn set_route(&self, path: &str, id_min: Option<&str>, responses: Vec<Page>) {
        let key = RouteKey {
            path: path.to_owned(),
            id_min: id_min.map(str::to_owned),
        };
        let mut inner = self.inner.lock().unwrap();
        inner.hits.remove(&key);
        inner.routes.insert(key, responses);
    }

    pub fn set_hosts(&self, responses: Vec<Page>) {
        self.set_route(HOST_LIST_PATH, None, responses);
    }

    pub fn set_detections(&self, responses: Vec<Page>) {
        self.set_route(HOST_DETECTION_PATH, None, responses);
    }

    pub fn requests(&self) -> Vec<(String, String)> {
        self.inner.lock().unwrap().requests.clone()
    }

    /// Scenario 1: Scanned and clean — two hosts scanned within 1 day, one open Low finding,
    /// one Fixed critical finding with closure timestamp, plus Info and Practice detections that
    /// must be ignored by the client.
    pub fn scanned_and_clean(&self) {
        self.clear_routes();
        let now = Utc::now();
        let hosts = vec![
            host_xml(&HostSpec {
                id: HOST_WEB_ID,
                ip: "10.10.1.11",
                dns: Some("prod-web-01.corp.example"),
                netbios: Some("PROD-WEB-01"),
                os: Some("Ubuntu Linux 24.04"),
                tracking_method: "QAGENT",
                last_vm_scanned: Some(now - ChronoDuration::hours(6)),
                last_vm_auth_scanned: Some(now - ChronoDuration::hours(6)),
            }),
            host_xml(&HostSpec {
                id: HOST_API_ID,
                ip: "10.10.1.12",
                dns: Some("prod-api-01.corp.example"),
                netbios: Some("PROD-API-01"),
                os: Some("Ubuntu Linux 24.04"),
                tracking_method: "IP",
                last_vm_scanned: Some(now - ChronoDuration::hours(18)),
                last_vm_auth_scanned: None,
            }),
        ];
        let dets_web = vec![
            detection_xml(&DetectionSpec {
                unique_vuln_id: Some(UV_LOW_CLEAN),
                qid: "38173",
                detection_type: "Confirmed",
                severity: 2,
                qds: Some(25),
                status: "Active",
                first_found: Some(now - ChronoDuration::days(10)),
                last_found: Some(now - ChronoDuration::hours(6)),
                last_fixed: None,
                port: Some(443),
                protocol: Some("tcp"),
                is_ignored: false,
                is_disabled: false,
            }),
            detection_xml(&DetectionSpec {
                unique_vuln_id: Some(UV_FIXED_CRIT),
                qid: "379901",
                detection_type: "Confirmed",
                severity: 5,
                qds: Some(95),
                status: "Fixed",
                first_found: Some(now - ChronoDuration::days(20)),
                last_found: Some(now - ChronoDuration::days(5)),
                last_fixed: Some(now - ChronoDuration::days(2)),
                port: Some(443),
                protocol: Some("tcp"),
                is_ignored: false,
                is_disabled: false,
            }),
            detection_xml(&DetectionSpec {
                unique_vuln_id: Some("999001"),
                qid: "45038",
                detection_type: "Info",
                severity: 1,
                qds: None,
                status: "Active",
                first_found: Some(now - ChronoDuration::days(90)),
                last_found: Some(now - ChronoDuration::hours(6)),
                last_fixed: None,
                port: None,
                protocol: None,
                is_ignored: false,
                is_disabled: false,
            }),
            detection_xml(&DetectionSpec {
                unique_vuln_id: Some("999002"),
                qid: "45039",
                detection_type: "Practice",
                severity: 4,
                qds: Some(80),
                status: "Active",
                first_found: Some(now - ChronoDuration::days(90)),
                last_found: Some(now - ChronoDuration::hours(6)),
                last_fixed: None,
                port: None,
                protocol: None,
                is_ignored: false,
                is_disabled: false,
            }),
        ];
        let det_hosts = vec![detection_host_xml(
            HOST_WEB_ID,
            "10.10.1.11",
            Some("prod-web-01.corp.example"),
            Some(now - ChronoDuration::hours(4)),
            &dets_web,
        )];
        self.set_hosts(vec![Page::xml(host_list_xml(&hosts, None))]);
        self.set_detections(vec![Page::xml(detection_list_xml(&det_hosts, None))]);
    }

    /// Scenario 2: Scan too old — one host scanned 30 days ago, one host scanned today.
    pub fn scan_too_old(&self) {
        self.clear_routes();
        let now = Utc::now();
        let hosts = vec![
            host_xml(&HostSpec {
                id: HOST_WEB_ID,
                ip: "10.10.1.11",
                dns: Some("prod-web-01.corp.example"),
                netbios: None,
                os: Some("Ubuntu Linux 24.04"),
                tracking_method: "QAGENT",
                last_vm_scanned: Some(now - ChronoDuration::hours(4)),
                last_vm_auth_scanned: None,
            }),
            host_xml(&HostSpec {
                id: HOST_STALE_ID,
                ip: "10.10.1.99",
                dns: Some("legacy-db-01.corp.example"),
                netbios: None,
                os: Some("RHEL 8"),
                tracking_method: "IP",
                last_vm_scanned: Some(now - ChronoDuration::days(30)),
                last_vm_auth_scanned: None,
            }),
        ];
        self.set_hosts(vec![Page::xml(host_list_xml(&hosts, None))]);
        self.set_detections(vec![Page::xml(detection_list_xml(&[], None))]);
    }

    /// Scenario 3: Never scanned — one host has no scan timestamp on either endpoint.
    pub fn never_scanned(&self) {
        self.clear_routes();
        let now = Utc::now();
        let hosts = vec![
            host_xml(&HostSpec {
                id: HOST_WEB_ID,
                ip: "10.10.1.11",
                dns: Some("prod-web-01.corp.example"),
                netbios: None,
                os: Some("Ubuntu Linux 24.04"),
                tracking_method: "QAGENT",
                last_vm_scanned: Some(now - ChronoDuration::hours(4)),
                last_vm_auth_scanned: None,
            }),
            host_xml(&HostSpec {
                id: HOST_NEVER_ID,
                ip: "10.10.1.200",
                dns: Some("unscanned-node.corp.example"),
                netbios: None,
                os: None,
                tracking_method: "IP",
                last_vm_scanned: None,
                last_vm_auth_scanned: None,
            }),
        ];
        self.set_hosts(vec![Page::xml(host_list_xml(&hosts, None))]);
        self.set_detections(vec![Page::xml(detection_list_xml(&[], None))]);
    }

    /// Scenario 4: Critical and high past deadline — fresh scans, overdue QDS=95 critical,
    /// overdue SEVERITY=4 Re-Opened Potential high, and one recent critical within deadline.
    pub fn critical_and_high_past_deadline(&self) {
        self.clear_routes();
        let now = Utc::now();
        let hosts = vec![host_xml(&HostSpec {
            id: HOST_WEB_ID,
            ip: "10.10.1.11",
            dns: Some("prod-web-01.corp.example"),
            netbios: None,
            os: Some("Ubuntu Linux 24.04"),
            tracking_method: "QAGENT",
            last_vm_scanned: Some(now - ChronoDuration::hours(3)),
            last_vm_auth_scanned: None,
        })];
        let dets = vec![
            detection_xml(&DetectionSpec {
                unique_vuln_id: Some(UV_CRIT_OVERDUE),
                qid: "380100",
                detection_type: "Confirmed",
                severity: 5,
                qds: Some(95),
                status: "Active",
                first_found: Some(now - ChronoDuration::days(45)),
                last_found: Some(now - ChronoDuration::hours(3)),
                last_fixed: None,
                port: Some(443),
                protocol: Some("tcp"),
                is_ignored: false,
                is_disabled: false,
            }),
            detection_xml(&DetectionSpec {
                unique_vuln_id: Some(UV_HIGH_OVERDUE),
                qid: "380200",
                detection_type: "Potential",
                severity: 4,
                qds: None,
                status: "Re-Opened",
                first_found: Some(now - ChronoDuration::days(40)),
                last_found: Some(now - ChronoDuration::hours(3)),
                last_fixed: None,
                port: Some(8443),
                protocol: Some("tcp"),
                is_ignored: false,
                is_disabled: false,
            }),
            detection_xml(&DetectionSpec {
                unique_vuln_id: Some(UV_CRIT_RECENT),
                qid: "380300",
                detection_type: "Confirmed",
                severity: 5,
                qds: Some(92),
                status: "New",
                first_found: Some(now - ChronoDuration::days(2)),
                last_found: Some(now - ChronoDuration::hours(3)),
                last_fixed: None,
                port: None,
                protocol: None,
                is_ignored: false,
                is_disabled: false,
            }),
        ];
        let det_hosts = vec![detection_host_xml(
            HOST_WEB_ID,
            "10.10.1.11",
            Some("prod-web-01.corp.example"),
            Some(now - ChronoDuration::hours(3)),
            &dets,
        )];
        self.set_hosts(vec![Page::xml(host_list_xml(&hosts, None))]);
        self.set_detections(vec![Page::xml(detection_list_xml(&det_hosts, None))]);
    }

    /// Scenario 5: Upstream `IS_IGNORED=1` and `IS_DISABLED=1` without Open Compliance approval
    /// (must still fail SLA while recording upstream flags).
    pub fn upstream_ignored_and_disabled(&self) {
        self.clear_routes();
        let now = Utc::now();
        let hosts = vec![host_xml(&HostSpec {
            id: HOST_WEB_ID,
            ip: "10.10.1.11",
            dns: Some("prod-web-01.corp.example"),
            netbios: None,
            os: Some("Ubuntu Linux 24.04"),
            tracking_method: "QAGENT",
            last_vm_scanned: Some(now - ChronoDuration::hours(2)),
            last_vm_auth_scanned: None,
        })];
        let dets = vec![
            detection_xml(&DetectionSpec {
                unique_vuln_id: Some(UV_CRIT_IGNORED),
                qid: "380400",
                detection_type: "Confirmed",
                severity: 5,
                qds: Some(94),
                status: "Active",
                first_found: Some(now - ChronoDuration::days(60)),
                last_found: Some(now - ChronoDuration::hours(2)),
                last_fixed: None,
                port: Some(443),
                protocol: Some("tcp"),
                is_ignored: true,
                is_disabled: false,
            }),
            detection_xml(&DetectionSpec {
                unique_vuln_id: Some(UV_HIGH_DISABLED),
                qid: "380401",
                detection_type: "Confirmed",
                severity: 4,
                qds: Some(75),
                status: "Active",
                first_found: Some(now - ChronoDuration::days(50)),
                last_found: Some(now - ChronoDuration::hours(2)),
                last_fixed: None,
                port: Some(22),
                protocol: Some("tcp"),
                is_ignored: false,
                is_disabled: true,
            }),
        ];
        let det_hosts = vec![detection_host_xml(
            HOST_WEB_ID,
            "10.10.1.11",
            Some("prod-web-01.corp.example"),
            Some(now - ChronoDuration::hours(2)),
            &dets,
        )];
        self.set_hosts(vec![Page::xml(host_list_xml(&hosts, None))]);
        self.set_detections(vec![Page::xml(detection_list_xml(&det_hosts, None))]);
    }

    /// Scenario 6: Qualys `Auditor` role refusal via XML `<CODE>1901</CODE>`.
    pub fn auditor_role_xml_1901(&self) {
        self.clear_routes();
        let err_xml = simple_return_xml(
            "1901",
            "User role Auditor has no permission to view VM scanned hosts.",
        );
        self.set_hosts(vec![Page::xml(err_xml.clone())]);
        self.set_detections(vec![Page::xml(err_xml)]);
    }

    /// Scenario 7: HTTP 403 Forbidden.
    pub fn auditor_role_http_403(&self) {
        self.clear_routes();
        self.set_hosts(vec![Page::status(StatusCode::FORBIDDEN)]);
        self.set_detections(vec![Page::status(StatusCode::FORBIDDEN)]);
    }

    /// Scenario 8: HTTP 401 Unauthorized.
    pub fn auth_refused_401(&self) {
        self.clear_routes();
        self.set_hosts(vec![Page::status(StatusCode::UNAUTHORIZED)]);
        self.set_detections(vec![Page::status(StatusCode::UNAUTHORIZED)]);
    }

    /// Scenario 9: HTTP 429 rate-limited persistently.
    pub fn rate_limited_429(&self) {
        self.clear_routes();
        self.set_hosts(vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", "0"),
        ]);
        self.set_detections(vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", "0"),
        ]);
    }

    /// Scenario 9b: Documented Qualys VM API v2 HTTP 409 Conflict rate limit (`CODE 1965` +
    /// `X-RateLimit-ToWait-Sec`).
    pub fn rate_limited_409_conflict(&self, wait_seconds: u64) {
        self.clear_routes();
        let wait_text = wait_seconds.to_string();
        let body = simple_return_with_item_xml(
            "1965",
            "This API cannot be run again until the rate limit window resets.",
            "SECONDS_TO_WAIT",
            &wait_text,
        );
        self.set_hosts(vec![
            Page::raw(StatusCode::CONFLICT, body.clone().into_bytes())
                .header("X-RateLimit-Remaining", "0")
                .header("X-RateLimit-ToWait-Sec", &wait_text),
        ]);
        self.set_detections(vec![
            Page::raw(StatusCode::CONFLICT, body.into_bytes())
                .header("X-RateLimit-Remaining", "0")
                .header("X-RateLimit-ToWait-Sec", &wait_text),
        ]);
    }

    /// Scenario 9c: Documented Qualys VM API v2 HTTP 409 Conflict concurrency limit (`CODE 1960`).
    pub fn rate_limited_409_concurrency_1960(&self) {
        self.clear_routes();
        let body = simple_return_with_item_xml(
            "1960",
            "This API cannot be run again until 2 currently running API instances have finished.",
            "CALLS_TO_FINISH",
            "2",
        );
        self.set_hosts(vec![
            Page::raw(StatusCode::CONFLICT, body.clone().into_bytes())
                .header("X-Concurrency-Limit-Limit", "2")
                .header("X-Concurrency-Limit-Running", "2"),
        ]);
        self.set_detections(vec![
            Page::raw(StatusCode::CONFLICT, body.into_bytes())
                .header("X-Concurrency-Limit-Limit", "2")
                .header("X-Concurrency-Limit-Running", "2"),
        ]);
    }

    /// Scenario 10: Multi-page `<WARNING><CODE>1980</CODE><URL>...</URL></WARNING>` pagination.
    pub fn paginated_1980(&self) {
        self.clear_routes();
        let now = Utc::now();
        let next_hosts = format!(
            "{}api/2.0/fo/asset/host/?action=list&truncation_limit=1000&details=Basic&id_min={HOST_PAGE2_ID}",
            self.origin
        );
        let next_dets = format!(
            "{}api/2.0/fo/asset/host/vm/detection/?action=list&truncation_limit=1000&show_qds=1&show_results=0&status=New,Active,Re-Opened,Fixed&id_min={HOST_PAGE2_ID}",
            self.origin
        );
        self.set_route(
            HOST_LIST_PATH,
            None,
            vec![Page::xml(host_list_xml(
                &[host_xml(&HostSpec {
                    id: HOST_WEB_ID,
                    ip: "10.10.1.11",
                    dns: Some("prod-web-01.corp.example"),
                    netbios: None,
                    os: Some("Ubuntu Linux 24.04"),
                    tracking_method: "QAGENT",
                    last_vm_scanned: Some(now - ChronoDuration::hours(4)),
                    last_vm_auth_scanned: None,
                })],
                Some(&next_hosts),
            ))],
        );
        self.set_route(
            HOST_LIST_PATH,
            Some(HOST_PAGE2_ID),
            vec![Page::xml(host_list_xml(
                &[host_xml(&HostSpec {
                    id: HOST_PAGE2_ID,
                    ip: "10.10.1.15",
                    dns: Some("prod-worker-02.corp.example"),
                    netbios: None,
                    os: Some("Ubuntu Linux 24.04"),
                    tracking_method: "QAGENT",
                    last_vm_scanned: Some(now - ChronoDuration::hours(3)),
                    last_vm_auth_scanned: None,
                })],
                None,
            ))],
        );

        let det1 = detection_host_xml(
            HOST_WEB_ID,
            "10.10.1.11",
            Some("prod-web-01.corp.example"),
            Some(now - ChronoDuration::hours(4)),
            &[detection_xml(&DetectionSpec {
                unique_vuln_id: Some(UV_LOW_CLEAN),
                qid: "38173",
                detection_type: "Confirmed",
                severity: 2,
                qds: Some(20),
                status: "Active",
                first_found: Some(now - ChronoDuration::days(5)),
                last_found: Some(now - ChronoDuration::hours(4)),
                last_fixed: None,
                port: Some(443),
                protocol: Some("tcp"),
                is_ignored: false,
                is_disabled: false,
            })],
        );
        let det2 = detection_host_xml(
            HOST_PAGE2_ID,
            "10.10.1.15",
            Some("prod-worker-02.corp.example"),
            Some(now - ChronoDuration::hours(3)),
            &[detection_xml(&DetectionSpec {
                unique_vuln_id: Some("9000099"),
                qid: "38174",
                detection_type: "Confirmed",
                severity: 3,
                qds: Some(55),
                status: "Active",
                first_found: Some(now - ChronoDuration::days(5)),
                last_found: Some(now - ChronoDuration::hours(3)),
                last_fixed: None,
                port: Some(80),
                protocol: Some("tcp"),
                is_ignored: false,
                is_disabled: false,
            })],
        );
        self.set_route(
            HOST_DETECTION_PATH,
            None,
            vec![Page::xml(detection_list_xml(&[det1], Some(&next_dets)))],
        );
        self.set_route(
            HOST_DETECTION_PATH,
            Some(HOST_PAGE2_ID),
            vec![Page::xml(detection_list_xml(&[det2], None))],
        );
    }

    /// Scenario 11: Cross-origin `CODE 1980` pagination URL (must be rejected fail-closed).
    pub fn cross_origin_1980(&self) {
        self.clear_routes();
        let now = Utc::now();
        self.set_hosts(vec![Page::xml(host_list_xml(
            &[host_xml(&HostSpec {
                id: HOST_WEB_ID,
                ip: "10.10.1.11",
                dns: Some("prod-web-01.corp.example"),
                netbios: None,
                os: None,
                tracking_method: "IP",
                last_vm_scanned: Some(now - ChronoDuration::hours(4)),
                last_vm_auth_scanned: None,
            })],
            Some("https://evil.example/api/2.0/fo/asset/host/?action=list&id_min=2000"),
        ))]);
        self.set_detections(vec![Page::xml(detection_list_xml(&[], None))]);
    }

    /// Scenario 12: XXE `<!DOCTYPE` / `<!ENTITY` payload (must be rejected immediately).
    pub fn xxe_doctype_payload(&self) {
        self.clear_routes();
        let xxe = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<HOST_LIST_OUTPUT><RESPONSE><HOST_LIST/></RESPONSE></HOST_LIST_OUTPUT>"#;
        self.set_hosts(vec![Page::xml(xxe)]);
        self.set_detections(vec![Page::xml(xxe)]);
    }

    /// Scenario 13: Malformed/truncated XML payload (must fail closed).
    pub fn malformed_xml_payload(&self) {
        self.clear_routes();
        let bad = "<HOST_LIST_OUTPUT><RESPONSE><HOST_LIST><HOST><ID>1</HOST></RESPONSE>";
        self.set_hosts(vec![Page::xml(bad)]);
        self.set_detections(vec![Page::xml(bad)]);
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

        let xrw = headers
            .get(X_REQUESTED_WITH_HEADER)
            .and_then(|value| value.to_str().ok());
        if xrw != Some(X_REQUESTED_WITH_VALUE) {
            return Page::raw(
                StatusCode::BAD_REQUEST,
                simple_return_xml("1900", "Missing X-Requested-With header").into_bytes(),
            )
            .into_http_response();
        }

        let expected_basic = format!(
            "Basic {}",
            BASE64_STANDARD.encode(format!(
                "{}:{}",
                guard.expected_username, guard.expected_password
            ))
        );
        let supplied = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok());
        if supplied != Some(expected_basic.as_str()) {
            return Page::status(StatusCode::UNAUTHORIZED).into_http_response();
        }

        let mut id_min: Option<String> = None;
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            if key == "id_min" {
                id_min = Some(value.into_owned());
            }
        }

        let key = RouteKey { path, id_min };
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
        let mut response = Response::builder()
            .status(self.status)
            .body(Body::from(self.body))
            .unwrap();
        for (name, value) in &self.headers {
            response.headers_mut().append(
                header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        response
    }
}
