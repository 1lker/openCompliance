//! Read-only Qualys VMDR (VM API v2) HTTP `GET` XML client.
//!
//! Calls only:
//! - `GET /api/2.0/fo/asset/host/?action=list&truncation_limit=1000&details=Basic`
//! - `GET /api/2.0/fo/asset/host/vm/detection/?action=list&truncation_limit=1000&show_qds=1&show_results=0&status=New,Active,Re-Opened,Fixed`
//!
//! Strictly HTTP `GET` with redirects disabled (`Policy::none()`), `Authorization: Basic ...`
//! marked sensitive and wiped on drop, and mandatory `X-Requested-With: Open Compliance`.
//! Pagination follows `<WARNING><CODE>1980</CODE><URL>...</URL></WARNING>` strictly within the
//! configured origin and exact endpoint path, detects cursor cycles, caps at [`MAX_PAGES`], and
//! streams every XML body within [`MAX_RESPONSE_BODY_BYTES`].

use std::{collections::BTreeSet, fmt, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use chrono::{DateTime, NaiveDateTime, Utc};
use reqwest::{Client, StatusCode, header};
use tokio::time::Instant;
#[cfg(any(test, feature = "test-support"))]
use url::Host;
use url::Url;

use super::{
    model::{
        QualysDetection, QualysDetectionStatus, QualysDetectionType, QualysHost, QualysSeverity,
        SourceError, is_official_origin,
    },
    xml,
};
pub use crate::http_support::{MAX_PAGES, MAX_RESPONSE_BODY_BYTES};
use crate::{
    http_support::{
        self, BACKOFF_DOUBLINGS, BACKOFF_UNIT, BodyReadError, REQUEST_TIMEOUT, RedactedHeaderToken,
        backoff_delay, build_hardened_client, rate_limit_wait,
    },
    secret_file,
};

/// Mandatory Qualys VM API v2 CSRF / client header sent on every request.
pub const X_REQUESTED_WITH_HEADER: &str = "X-Requested-With";
pub const X_REQUESTED_WITH_VALUE: &str = "Open Compliance";

/// Published Qualys VM API v2 default page size (`truncation_limit=1000`).
pub(crate) const TRUNCATION_LIMIT: usize = 1000;

/// Verified read-only Qualys host inventory endpoint path.
pub(crate) const HOST_LIST_PATH: &str = "/api/2.0/fo/asset/host/";

/// Verified read-only Qualys host VM detection endpoint path.
pub(crate) const HOST_DETECTION_PATH: &str = "/api/2.0/fo/asset/host/vm/detection/";

/// Qualys HTTP Basic credentials held in memory only for one run: formatted as
/// `Basic <base64(username:password)>`, redacted in `Debug`, marked sensitive on HTTP headers,
/// and wiped on drop (with intermediate plaintext and base64 buffers wiped immediately).
pub struct BasicCredentials(RedactedHeaderToken);

impl fmt::Debug for BasicCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BasicCredentials(..)")
    }
}

impl BasicCredentials {
    /// Whether `username` can go into a `Basic` header: non-empty after trim, with no `:` and no
    /// control characters (CR/LF and NUL included).
    pub fn accepts_username(username: &str) -> bool {
        let user = username.trim();
        !user.is_empty()
            && !user.contains(':')
            && !user.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
    }

    /// Validates `username` ([`Self::accepts_username`]) and `password` (non-empty, no CR/LF or
    /// NUL), Base64-encodes `"{username}:{password}"` into a redacted `Basic` header token, and
    /// wipes intermediate buffers immediately.
    pub fn new(username: &str, password: &str) -> Option<Self> {
        if !Self::accepts_username(username) {
            return None;
        }
        let user = username.trim();
        let pass = password.trim_end_matches(['\r', '\n']);
        if pass.is_empty()
            || pass
                .bytes()
                .any(|byte| matches!(byte, b'\r' | b'\n' | b'\0'))
        {
            return None;
        }
        let mut combined = String::with_capacity(user.len() + 1 + pass.len());
        combined.push_str(user);
        combined.push(':');
        combined.push_str(pass);
        let mut encoded = BASE64_STANDARD.encode(combined.as_bytes());
        secret_file::wipe_string(&mut combined);
        let token = RedactedHeaderToken::with_scheme("Basic", &encoded);
        secret_file::wipe_string(&mut encoded);
        token.map(Self)
    }

    fn header_value(&self) -> Result<header::HeaderValue, SourceError> {
        self.0.header_value().ok_or(SourceError::Authentication)
    }
}

/// One paginated Qualys host inventory listing as far as it was read.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

/// Host-level scan timestamp metadata observed on `<HOST>` entries inside
/// `/api/2.0/fo/asset/host/vm/detection/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectionHostScan {
    pub host_id: String,
    pub ip: Option<String>,
    pub dns: Option<String>,
    pub last_vm_scanned_at: Option<DateTime<Utc>>,
    pub last_vm_auth_scanned_at: Option<DateTime<Utc>>,
    pub last_vuln_scan_at: Option<DateTime<Utc>>,
    pub last_scan_at: Option<DateTime<Utc>>,
}

/// One paginated Qualys host VM detections listing as far as it was read.
#[derive(Debug)]
pub struct DetectionsListing {
    pub detections: Vec<QualysDetection>,
    pub host_scans: Vec<DetectionHostScan>,
    pub error: Option<SourceError>,
    /// The host of each open detection whose type, status or severity this code does not know.
    pub unread_hosts: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FetchError {
    Authentication,
    PermissionDenied,
    RateLimited,
    Unavailable,
    ResponseTooLarge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum XmlErrorClass {
    Authentication,
    PermissionDenied,
    RateLimited,
    Unavailable,
}

fn classify_qualys_xml_error(code: Option<&str>, text: Option<&str>) -> XmlErrorClass {
    let code_trimmed = code.map(str::trim).unwrap_or("");
    let text_lower = text.unwrap_or("").to_ascii_lowercase();

    if matches!(code_trimmed, "2000" | "2001" | "2002" | "2010" | "2011")
        || text_lower.contains("bad login")
        || text_lower.contains("invalid login")
        || text_lower.contains("authentication failed")
    {
        return XmlErrorClass::Authentication;
    }
    if matches!(code_trimmed, "1901" | "1905" | "1906")
        || text_lower.contains("auditor")
        || text_lower.contains("permission")
        || text_lower.contains("not authorized")
        || text_lower.contains("access denied")
        || text_lower.contains("insufficient privilege")
    {
        return XmlErrorClass::PermissionDenied;
    }
    if matches!(code_trimmed, "1960" | "1965")
        || text_lower.contains("rate limit")
        || text_lower.contains("concurrency limit")
        || text_lower.contains("too many requests")
    {
        return XmlErrorClass::RateLimited;
    }
    XmlErrorClass::Unavailable
}

fn parse_qualys_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            return Some(naive.and_utc());
        }
    }
    None
}

fn parse_xml_bool_flag(raw: Option<String>) -> bool {
    raw.as_deref()
        .map(str::trim)
        .is_some_and(|val| val == "1" || val.eq_ignore_ascii_case("true"))
}

fn parse_optional_u8(raw: Option<String>) -> Option<u8> {
    raw.as_deref()?.trim().parse::<u8>().ok()
}

fn parse_optional_u16(raw: Option<String>) -> Option<u16> {
    raw.as_deref()?.trim().parse::<u16>().ok()
}

fn canonical_page_key(url: &Url) -> String {
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    pairs.sort();
    let mut canonical = url.clone();
    canonical.set_fragment(None);
    {
        let mut query = canonical.query_pairs_mut();
        query.clear();
        for (key, value) in pairs {
            query.append_pair(&key, &value);
        }
    }
    canonical.into()
}

fn has_unsafe_path_component(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
        || path
            .split('/')
            .any(|segment| segment == "." || segment == "..")
}

#[cfg(any(test, feature = "test-support"))]
fn is_loopback_test_origin(url: &Url) -> bool {
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return false;
    }
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Parses Qualys VM API v2's `X-RateLimit-ToWait-Sec` response header as a positive integer
/// number of seconds. Returns `None` when absent, zero, or invalid so callers fall through to
/// standard rate-limit headers or exponential backoff.
pub(crate) fn ratelimit_towait_sec(headers: &header::HeaderMap) -> Option<Duration> {
    let raw = headers.get("x-ratelimit-towait-sec")?.to_str().ok()?.trim();
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let secs = raw.parse::<u64>().ok()?;
    (secs > 0).then(|| Duration::from_secs(secs))
}

async fn read_xml_error_class(
    response: reqwest::Response,
    deadline: Instant,
    max_bytes: usize,
) -> Option<XmlErrorClass> {
    let body = http_support::read_bounded_body(response, deadline, max_bytes)
        .await
        .ok()?;
    let text = std::str::from_utf8(&body).ok()?;
    let (_, Some(inner)) = xml::root_element(text).ok()? else {
        return None;
    };
    let resp = xml::optional_single_direct_child(inner, "RESPONSE").ok()??;
    inspect_response_error(resp).ok()?
}

/// Checks a `<RESPONSE>` element for Qualys error `<CODE>`/`<TEXT>` before extracting data.
fn inspect_response_error(response_inner: &str) -> Result<Option<XmlErrorClass>, xml::XmlError> {
    let code = xml::direct_text(response_inner, "CODE")?;
    let text = xml::direct_text(response_inner, "TEXT")?;
    if code.is_some() {
        return Ok(Some(classify_qualys_xml_error(
            code.as_deref(),
            text.as_deref(),
        )));
    }
    Ok(None)
}

enum NextWarning {
    None,
    Url(String),
    Empty,
}

/// Inspects `<WARNING>` direct children of `<RESPONSE>` for Qualys truncation warning `CODE 1980`.
fn extract_truncation_next_url(response_inner: &str) -> Result<NextWarning, xml::XmlError> {
    let warnings = xml::direct_children(response_inner, "WARNING")?;
    for warning in warnings.into_iter().flatten() {
        let code = xml::direct_text(warning, "CODE")?;
        if code.as_deref() == Some("1980") {
            return match xml::direct_text(warning, "URL")? {
                Some(url) if !url.is_empty() => Ok(NextWarning::Url(url)),
                _ => Ok(NextWarning::Empty),
            };
        }
    }
    Ok(NextWarning::None)
}

fn parse_host_element(host_inner: &str) -> Result<Option<QualysHost>, xml::XmlError> {
    let Some(id) = xml::direct_text(host_inner, "ID")? else {
        return Ok(None);
    };
    let ip = xml::direct_text(host_inner, "IP")?;
    let mut dns = xml::direct_text(host_inner, "DNS")?;
    if dns.is_none()
        && let Some(dns_data) = xml::optional_single_direct_child(host_inner, "DNS_DATA")?
    {
        dns = xml::direct_text(dns_data, "FQDN")?.or(xml::direct_text(dns_data, "HOSTNAME")?);
    }
    let netbios = xml::direct_text(host_inner, "NETBIOS")?;
    let os = xml::direct_text(host_inner, "OS")?;
    let tracking_method = xml::direct_text(host_inner, "TRACKING_METHOD")?;
    let qg_hostid = xml::direct_text(host_inner, "QG_HOSTID")?;

    let last_vm_scanned_at = xml::direct_text(host_inner, "LAST_VM_SCANNED_DATE")?
        .as_deref()
        .and_then(parse_qualys_timestamp);
    let last_vm_auth_scanned_at = xml::direct_text(host_inner, "LAST_VM_AUTH_SCANNED_DATE")?
        .as_deref()
        .and_then(parse_qualys_timestamp);
    let last_vuln_scan_at = xml::direct_text(host_inner, "LAST_VULN_SCAN_DATETIME")?
        .as_deref()
        .and_then(parse_qualys_timestamp);
    let last_detection_scan_at = xml::direct_text(host_inner, "LAST_SCAN_DATETIME")?
        .as_deref()
        .and_then(parse_qualys_timestamp);

    let mut host = QualysHost {
        id,
        ip,
        dns,
        netbios,
        os,
        tracking_method,
        qg_hostid,
        last_vm_scanned_at,
        last_vm_auth_scanned_at,
        last_vuln_scan_at,
        last_detection_scan_at,
        last_scan_at: None,
    };
    host.recompute_last_scan_at();
    Ok(Some(host))
}

/// Detection types Qualys reports that are not vulnerabilities.
const NON_VULNERABILITY_TYPES: [&str; 3] = ["info", "information gathered", "practice"];

/// One `<DETECTION>` as far as it could be read.
enum ParsedDetection {
    Detection(Box<QualysDetection>),
    NotAVulnerability,
    /// A vulnerability whose type, status or severity is missing or unknown.
    Unreadable,
}

/// Whether an unreadable detection could be an open finding: a fixed, ignored or disabled one
/// decides nothing.
fn counts_as_open(detection_inner: &str) -> Result<bool, xml::XmlError> {
    let fixed = xml::direct_text(detection_inner, "STATUS")?
        .is_some_and(|status| status.trim().eq_ignore_ascii_case("fixed"));
    let ignored = parse_xml_bool_flag(xml::direct_text(detection_inner, "IS_IGNORED")?);
    let disabled = parse_xml_bool_flag(xml::direct_text(detection_inner, "IS_DISABLED")?);
    Ok(!fixed && !ignored && !disabled)
}

fn parse_detection_element(
    host_id: &str,
    host_ip: &Option<String>,
    host_dns: &Option<String>,
    detection_inner: &str,
) -> Result<ParsedDetection, xml::XmlError> {
    let Some(raw_type) = xml::direct_text(detection_inner, "TYPE")? else {
        return Ok(ParsedDetection::Unreadable);
    };
    let Some(detection_type) = QualysDetectionType::parse(&raw_type) else {
        return Ok(
            if NON_VULNERABILITY_TYPES
                .iter()
                .any(|known| raw_type.trim().eq_ignore_ascii_case(known))
            {
                ParsedDetection::NotAVulnerability
            } else {
                ParsedDetection::Unreadable
            },
        );
    };
    let Some(qid) = xml::direct_text(detection_inner, "QID")? else {
        return Err(xml::XmlError::Malformed);
    };
    let Some(raw_status) = xml::direct_text(detection_inner, "STATUS")? else {
        return Err(xml::XmlError::Malformed);
    };
    let Some(status) = QualysDetectionStatus::parse(&raw_status) else {
        return Ok(ParsedDetection::Unreadable);
    };
    let qds = parse_optional_u8(xml::direct_text(detection_inner, "QDS")?);
    let severity_level = parse_optional_u8(xml::direct_text(detection_inner, "SEVERITY")?);
    let Some(severity) = QualysSeverity::from_qds_or_level(qds, severity_level) else {
        return Ok(ParsedDetection::Unreadable);
    };

    let unique_vuln_id = xml::direct_text(detection_inner, "UNIQUE_VULN_ID")?;
    let title = xml::direct_text(detection_inner, "TITLE")?;
    let first_found = xml::direct_text(detection_inner, "FIRST_FOUND_DATETIME")?
        .as_deref()
        .and_then(parse_qualys_timestamp);
    let last_found = xml::direct_text(detection_inner, "LAST_FOUND_DATETIME")?
        .as_deref()
        .and_then(parse_qualys_timestamp);
    let last_fixed = xml::direct_text(detection_inner, "LAST_FIXED_DATETIME")?
        .as_deref()
        .and_then(parse_qualys_timestamp);
    let last_test = xml::direct_text(detection_inner, "LAST_TEST_DATETIME")?
        .as_deref()
        .and_then(parse_qualys_timestamp);
    let port = parse_optional_u16(xml::direct_text(detection_inner, "PORT")?);
    let protocol =
        xml::direct_text(detection_inner, "PROTOCOL")?.map(|proto| proto.to_ascii_lowercase());
    let is_ignored = parse_xml_bool_flag(xml::direct_text(detection_inner, "IS_IGNORED")?);
    let is_disabled = parse_xml_bool_flag(xml::direct_text(detection_inner, "IS_DISABLED")?);

    Ok(ParsedDetection::Detection(Box::new(QualysDetection {
        host_id: host_id.to_owned(),
        host_ip: host_ip.clone(),
        host_dns: host_dns.clone(),
        unique_vuln_id,
        qid,
        title,
        detection_type,
        severity_level,
        qds,
        severity,
        status,
        first_found,
        last_found,
        last_fixed,
        last_test,
        port,
        protocol,
        is_ignored,
        is_disabled,
    })))
}

struct ParsedHostsPage {
    hosts: Vec<QualysHost>,
    next_warning: NextWarning,
}

fn parse_hosts_page(body: &[u8]) -> Result<ParsedHostsPage, SourceError> {
    let text = std::str::from_utf8(body).map_err(|_| SourceError::Unavailable)?;
    let (root_name, root_inner) = xml::root_element(text).map_err(|_| SourceError::Unavailable)?;
    let inner = root_inner.ok_or(SourceError::Unavailable)?;
    let response = xml::optional_single_direct_child(inner, "RESPONSE")
        .map_err(|_| SourceError::Unavailable)?
        .ok_or(SourceError::Unavailable)?;

    if let Some(err_class) =
        inspect_response_error(response).map_err(|_| SourceError::Unavailable)?
    {
        return Err(match err_class {
            XmlErrorClass::Authentication => SourceError::Authentication,
            XmlErrorClass::PermissionDenied => SourceError::PermissionDenied,
            XmlErrorClass::RateLimited => SourceError::RateLimited,
            XmlErrorClass::Unavailable => SourceError::Unavailable,
        });
    }

    if root_name != "HOST_LIST_OUTPUT" {
        return Err(SourceError::Unavailable);
    }

    let next_warning =
        extract_truncation_next_url(response).map_err(|_| SourceError::Unavailable)?;

    let mut hosts = Vec::new();
    if let Some(host_list) = xml::optional_single_direct_child(response, "HOST_LIST")
        .map_err(|_| SourceError::Unavailable)?
    {
        let host_nodes =
            xml::direct_children(host_list, "HOST").map_err(|_| SourceError::Unavailable)?;
        for host_inner in host_nodes.into_iter().flatten() {
            if let Some(host) =
                parse_host_element(host_inner).map_err(|_| SourceError::Unavailable)?
            {
                hosts.push(host);
            }
        }
    }

    Ok(ParsedHostsPage {
        hosts,
        next_warning,
    })
}

pub(super) struct ParsedDetectionsPage {
    detections: Vec<QualysDetection>,
    host_scans: Vec<DetectionHostScan>,
    next_warning: NextWarning,
    pub(super) unread_hosts: Vec<String>,
}

pub(super) fn parse_detections_page(body: &[u8]) -> Result<ParsedDetectionsPage, SourceError> {
    let text = std::str::from_utf8(body).map_err(|_| SourceError::Unavailable)?;
    let (root_name, root_inner) = xml::root_element(text).map_err(|_| SourceError::Unavailable)?;
    let inner = root_inner.ok_or(SourceError::Unavailable)?;
    let response = xml::optional_single_direct_child(inner, "RESPONSE")
        .map_err(|_| SourceError::Unavailable)?
        .ok_or(SourceError::Unavailable)?;

    if let Some(err_class) =
        inspect_response_error(response).map_err(|_| SourceError::Unavailable)?
    {
        return Err(match err_class {
            XmlErrorClass::Authentication => SourceError::Authentication,
            XmlErrorClass::PermissionDenied => SourceError::PermissionDenied,
            XmlErrorClass::RateLimited => SourceError::RateLimited,
            XmlErrorClass::Unavailable => SourceError::Unavailable,
        });
    }

    if root_name != "HOST_LIST_VM_DETECTION_OUTPUT" {
        return Err(SourceError::Unavailable);
    }

    let next_warning =
        extract_truncation_next_url(response).map_err(|_| SourceError::Unavailable)?;

    let mut detections = Vec::new();
    let mut host_scans = Vec::new();
    let mut unread_hosts = Vec::new();

    if let Some(host_list) = xml::optional_single_direct_child(response, "HOST_LIST")
        .map_err(|_| SourceError::Unavailable)?
    {
        let host_nodes =
            xml::direct_children(host_list, "HOST").map_err(|_| SourceError::Unavailable)?;
        for host_inner in host_nodes.into_iter().flatten() {
            let Some(host_id) =
                xml::direct_text(host_inner, "ID").map_err(|_| SourceError::Unavailable)?
            else {
                continue;
            };
            let host_ip =
                xml::direct_text(host_inner, "IP").map_err(|_| SourceError::Unavailable)?;
            let mut host_dns =
                xml::direct_text(host_inner, "DNS").map_err(|_| SourceError::Unavailable)?;
            if host_dns.is_none()
                && let Some(dns_data) = xml::optional_single_direct_child(host_inner, "DNS_DATA")
                    .map_err(|_| SourceError::Unavailable)?
            {
                host_dns = xml::direct_text(dns_data, "FQDN")
                    .map_err(|_| SourceError::Unavailable)?
                    .or(xml::direct_text(dns_data, "HOSTNAME")
                        .map_err(|_| SourceError::Unavailable)?);
            }

            let last_vm_scanned_at = xml::direct_text(host_inner, "LAST_VM_SCANNED_DATE")
                .map_err(|_| SourceError::Unavailable)?
                .as_deref()
                .and_then(parse_qualys_timestamp);
            let last_vm_auth_scanned_at = xml::direct_text(host_inner, "LAST_VM_AUTH_SCANNED_DATE")
                .map_err(|_| SourceError::Unavailable)?
                .as_deref()
                .and_then(parse_qualys_timestamp);
            let last_vuln_scan_at = xml::direct_text(host_inner, "LAST_VULN_SCAN_DATETIME")
                .map_err(|_| SourceError::Unavailable)?
                .as_deref()
                .and_then(parse_qualys_timestamp);
            let last_scan_at = xml::direct_text(host_inner, "LAST_SCAN_DATETIME")
                .map_err(|_| SourceError::Unavailable)?
                .as_deref()
                .and_then(parse_qualys_timestamp);

            host_scans.push(DetectionHostScan {
                host_id: host_id.clone(),
                ip: host_ip.clone(),
                dns: host_dns.clone(),
                last_vm_scanned_at,
                last_vm_auth_scanned_at,
                last_vuln_scan_at,
                last_scan_at,
            });

            if let Some(det_list) = xml::optional_single_direct_child(host_inner, "DETECTION_LIST")
                .map_err(|_| SourceError::Unavailable)?
            {
                let det_nodes = xml::direct_children(det_list, "DETECTION")
                    .map_err(|_| SourceError::Unavailable)?;
                for det_inner in det_nodes.into_iter().flatten() {
                    match parse_detection_element(&host_id, &host_ip, &host_dns, det_inner)
                        .map_err(|_| SourceError::Unavailable)?
                    {
                        ParsedDetection::Detection(detection) => detections.push(*detection),
                        ParsedDetection::NotAVulnerability => {}
                        ParsedDetection::Unreadable => {
                            if counts_as_open(det_inner).map_err(|_| SourceError::Unavailable)? {
                                unread_hosts.push(host_id.clone());
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(ParsedDetectionsPage {
        detections,
        host_scans,
        next_warning,
        unread_hosts,
    })
}

/// Read-only Qualys VMDR (VM API v2) client bound to a single validated platform origin.
pub struct QualysClient {
    client: Client,
    base_url: Url,
    truncation_limit: usize,
    max_pages: usize,
    backoff_unit: Duration,
    max_response_body_bytes: usize,
}

impl fmt::Debug for QualysClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("QualysClient")
            .field("base_url", &self.base_url.as_str())
            .finish_non_exhaustive()
    }
}

impl super::Config {
    /// Best-effort account metadata only. Provider responses and credentials stay local.
    pub async fn verified_account(&self) -> Option<String> {
        self.account_for(self.active_credential().await?).await
    }

    pub(super) async fn active_credential(&self) -> Option<BasicCredentials> {
        open_compliance_connectors::saved_settings::secret_pair(
            open_compliance_connectors::connector_contract::Provider::QualysVmdr,
            (super::USERNAME_FILE, &self.username_file),
            (super::PASSWORD_FILE, &self.password_file),
            BasicCredentials::new,
        )
        .await
    }

    pub async fn accepts_replacement(
        &self,
        candidate: &open_compliance_connectors::saved_settings::Candidate<'_>,
        expected: &str,
    ) -> bool {
        let Some(value) = candidate.pair(
            super::USERNAME_FILE,
            super::PASSWORD_FILE,
            BasicCredentials::new,
        ) else {
            return false;
        };
        self.account_for(value).await.as_deref() == Some(expected)
    }

    async fn account_for(&self, credentials: BasicCredentials) -> Option<String> {
        let until = super::deadline();
        let url = self
            .qualys
            .endpoint_url(
                "/api/2.0/fo/subscription/",
                &[("action", "export"), ("export_type", "scan")],
            )
            .ok()?;
        let bytes = self.qualys.fetch_get(url, &credentials, until).await.ok()?;
        super::xml::subscription_id(std::str::from_utf8(&bytes).ok()?)
    }
}

impl QualysClient {
    /// Creates a production client strictly validated against the 13 official Qualys HTTPS
    /// platform origins.
    pub fn new(base_url: Url) -> Result<Self, SourceError> {
        if !is_official_origin(&base_url) {
            return Err(SourceError::InvalidResponse);
        }
        Self::build(base_url, true)
    }

    /// Creates a client targeting a local loopback synthetic origin (`http://127.0.0.1:<port>`)
    /// for unit and API tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn new_for_test(base_url: Url) -> Result<Self, SourceError> {
        if !is_official_origin(&base_url) && !is_loopback_test_origin(&base_url) {
            return Err(SourceError::InvalidResponse);
        }
        let https_only = base_url.scheme() == "https";
        Self::build(base_url, https_only)
    }

    fn build(mut base_url: Url, https_only: bool) -> Result<Self, SourceError> {
        base_url.set_path("/");
        base_url.set_query(None);
        base_url.set_fragment(None);
        let client = build_hardened_client(https_only, REQUEST_TIMEOUT)
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            base_url,
            truncation_limit: TRUNCATION_LIMIT,
            max_pages: MAX_PAGES,
            backoff_unit: BACKOFF_UNIT,
            max_response_body_bytes: MAX_RESPONSE_BODY_BYTES,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_max_pages(mut self, max_pages: usize) -> Self {
        assert!(max_pages > 0);
        self.max_pages = max_pages;
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_max_response_body_bytes(mut self, max_bytes: usize) -> Self {
        assert!(max_bytes > 0);
        self.max_response_body_bytes = max_bytes;
        self
    }

    fn endpoint_url(&self, path: &str, query: &[(&str, &str)]) -> Result<Url, SourceError> {
        let mut url = self.base_url.clone();
        url.set_path(path);
        url.set_fragment(None);
        {
            let mut pairs = url.query_pairs_mut();
            pairs.clear();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        Ok(url)
    }

    /// Validates a Qualys `<WARNING><CODE>1980</CODE><URL>...</URL></WARNING>` pagination URL:
    /// requires exact same scheme, host, and port as the configured origin, no userinfo, no
    /// traversal/encoded path tricks, and exact `expected_path`.
    pub(crate) fn resolve_next_url(
        &self,
        expected_path: &str,
        raw_next: &str,
    ) -> Result<Url, SourceError> {
        let raw = raw_next.trim();
        if raw.is_empty()
            || raw.starts_with("//")
            || raw
                .bytes()
                .any(|byte| byte < 0x20 || byte == 0x7f || byte == b'\\')
        {
            return Err(SourceError::InvalidResponse);
        }

        let raw_path_part = raw.split(['?', '#']).next().unwrap_or("");
        if has_unsafe_path_component(raw_path_part) {
            return Err(SourceError::InvalidResponse);
        }

        let mut resolved = if let Ok(absolute) = Url::parse(raw) {
            absolute
        } else if raw.starts_with('/') {
            self.base_url
                .join(raw)
                .map_err(|_| SourceError::InvalidResponse)?
        } else {
            return Err(SourceError::InvalidResponse);
        };

        if resolved.scheme() != self.base_url.scheme()
            || resolved.host() != self.base_url.host()
            || resolved.port_or_known_default() != self.base_url.port_or_known_default()
            || !resolved.username().is_empty()
            || resolved.password().is_some()
        {
            return Err(SourceError::InvalidResponse);
        }

        if has_unsafe_path_component(resolved.path()) || resolved.path() != expected_path {
            return Err(SourceError::InvalidResponse);
        }

        resolved.set_fragment(None);
        Ok(resolved)
    }

    fn wait_for_rate_limit(&self, headers: &header::HeaderMap, retries: u32) -> Duration {
        ratelimit_towait_sec(headers)
            .or_else(|| rate_limit_wait(headers, Utc::now()))
            .unwrap_or_else(|| backoff_delay(self.backoff_unit, retries))
    }

    async fn fetch_get(
        &self,
        url: Url,
        credentials: &BasicCredentials,
        deadline: Instant,
    ) -> Result<Vec<u8>, FetchError> {
        let mut rate_limited = false;
        let mut retries = 0u32;
        loop {
            if Instant::now() >= deadline {
                return Err(if rate_limited {
                    FetchError::RateLimited
                } else {
                    FetchError::Unavailable
                });
            }
            let auth_header = credentials
                .header_value()
                .map_err(|_| FetchError::Authentication)?;
            let request = self
                .client
                .get(url.clone())
                .header(header::AUTHORIZATION, auth_header)
                .header(X_REQUESTED_WITH_HEADER, X_REQUESTED_WITH_VALUE)
                .header(header::ACCEPT, "application/xml, text/xml");
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(err)) => {
                    let transient = err.is_timeout() || err.is_connect();
                    if transient && retries <= BACKOFF_DOUBLINGS {
                        let wait = backoff_delay(self.backoff_unit, retries);
                        if wait < deadline.saturating_duration_since(Instant::now()) {
                            tokio::time::sleep(wait).await;
                            retries += 1;
                            continue;
                        }
                    }
                    return Err(if rate_limited {
                        FetchError::RateLimited
                    } else {
                        FetchError::Unavailable
                    });
                }
                Err(_) if rate_limited => return Err(FetchError::RateLimited),
                Err(_) => return Err(FetchError::Unavailable),
            };
            match response.status() {
                StatusCode::OK => {
                    return http_support::read_bounded_body(
                        response,
                        deadline,
                        self.max_response_body_bytes,
                    )
                    .await
                    .map_err(|err| match err {
                        BodyReadError::TooLarge => FetchError::ResponseTooLarge,
                        BodyReadError::TimedOut | BodyReadError::Transport => {
                            if rate_limited {
                                FetchError::RateLimited
                            } else {
                                FetchError::Unavailable
                            }
                        }
                    });
                }
                StatusCode::UNAUTHORIZED => return Err(FetchError::Authentication),
                StatusCode::FORBIDDEN => return Err(FetchError::PermissionDenied),
                StatusCode::BAD_REQUEST => {
                    if let Some(err_class) =
                        read_xml_error_class(response, deadline, self.max_response_body_bytes).await
                    {
                        return Err(match err_class {
                            XmlErrorClass::Authentication => FetchError::Authentication,
                            XmlErrorClass::PermissionDenied => FetchError::PermissionDenied,
                            XmlErrorClass::RateLimited => FetchError::RateLimited,
                            XmlErrorClass::Unavailable => FetchError::Unavailable,
                        });
                    }
                    return Err(FetchError::Unavailable);
                }
                StatusCode::CONFLICT => {
                    let headers = response.headers().clone();
                    let towait = ratelimit_towait_sec(&headers);
                    let has_towait_header = headers.contains_key("x-ratelimit-towait-sec");
                    let xml_error =
                        read_xml_error_class(response, deadline, self.max_response_body_bytes)
                            .await;
                    match xml_error {
                        Some(XmlErrorClass::Authentication) => {
                            return Err(FetchError::Authentication);
                        }
                        Some(XmlErrorClass::PermissionDenied) => {
                            return Err(FetchError::PermissionDenied);
                        }
                        Some(XmlErrorClass::RateLimited) => {}
                        Some(XmlErrorClass::Unavailable) => {
                            if towait.is_none() {
                                return Err(if rate_limited {
                                    FetchError::RateLimited
                                } else {
                                    FetchError::Unavailable
                                });
                            }
                        }
                        None => {
                            if towait.is_none() && !has_towait_header {
                                return Err(if rate_limited {
                                    FetchError::RateLimited
                                } else {
                                    FetchError::Unavailable
                                });
                            }
                        }
                    }
                    rate_limited = true;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(FetchError::RateLimited);
                    }
                    let wait = self.wait_for_rate_limit(&headers, retries);
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(FetchError::RateLimited);
                    }
                    tokio::time::sleep(wait).await;
                    retries += 1;
                }
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(FetchError::RateLimited);
                    }
                    let wait = self.wait_for_rate_limit(response.headers(), retries);
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(FetchError::RateLimited);
                    }
                    tokio::time::sleep(wait).await;
                    retries += 1;
                }
                status if status.is_server_error() => {
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(if rate_limited {
                            FetchError::RateLimited
                        } else {
                            FetchError::Unavailable
                        });
                    }
                    let wait = backoff_delay(self.backoff_unit, retries);
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(if rate_limited {
                            FetchError::RateLimited
                        } else {
                            FetchError::Unavailable
                        });
                    }
                    tokio::time::sleep(wait).await;
                    retries += 1;
                }
                _ => return Err(FetchError::Unavailable),
            }
        }
    }

    async fn fetch_xml_page(
        &self,
        url: Url,
        credentials: &BasicCredentials,
        deadline: Instant,
        pages_fetched: usize,
    ) -> Result<Vec<u8>, SourceError> {
        self.fetch_get(url, credentials, deadline)
            .await
            .map_err(|error| match error {
                FetchError::Authentication => SourceError::Authentication,
                FetchError::PermissionDenied => SourceError::PermissionDenied,
                FetchError::RateLimited => SourceError::RateLimited,
                FetchError::ResponseTooLarge => SourceError::ResponseTooLarge,
                FetchError::Unavailable => {
                    if pages_fetched == 0 {
                        SourceError::Unavailable
                    } else {
                        SourceError::PaginationGap
                    }
                }
            })
    }

    /// Reads all hosts via
    /// `GET /api/2.0/fo/asset/host/?action=list&truncation_limit=1000&details=Basic`, following
    /// validated `<WARNING><CODE>1980</CODE><URL>...</URL></WARNING>` pagination links.
    pub async fn list_hosts(
        &self,
        credentials: &BasicCredentials,
        deadline: Instant,
    ) -> Listing<QualysHost> {
        let limit_text = self.truncation_limit.to_string();
        let mut url = match self.endpoint_url(
            HOST_LIST_PATH,
            &[
                ("action", "list"),
                ("truncation_limit", &limit_text),
                ("details", "Basic"),
            ],
        ) {
            Ok(url) => url,
            Err(error) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(error),
                };
            }
        };

        let mut items = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let mut visited_pages = BTreeSet::new();
        let mut pages_fetched = 0usize;

        loop {
            let page_key = canonical_page_key(&url);
            if !visited_pages.insert(page_key) {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            }

            let bytes = match self
                .fetch_xml_page(url.clone(), credentials, deadline, pages_fetched)
                .await
            {
                Ok(bytes) => bytes,
                Err(error) => {
                    return Listing {
                        items,
                        error: Some(error),
                    };
                }
            };

            let parsed = match parse_hosts_page(&bytes) {
                Ok(parsed) => parsed,
                Err(error) => {
                    let classified = if pages_fetched > 0 && error == SourceError::Unavailable {
                        SourceError::PaginationGap
                    } else {
                        error
                    };
                    return Listing {
                        items,
                        error: Some(classified),
                    };
                }
            };

            for host in parsed.hosts {
                if seen_ids.insert(host.id.clone()) {
                    items.push(host);
                }
            }
            pages_fetched += 1;

            match parsed.next_warning {
                NextWarning::None => return Listing { items, error: None },
                NextWarning::Empty => {
                    return Listing {
                        items,
                        error: Some(SourceError::PaginationGap),
                    };
                }
                NextWarning::Url(raw_next) => {
                    if pages_fetched >= self.max_pages {
                        return Listing {
                            items,
                            error: Some(SourceError::PaginationGap),
                        };
                    }
                    match self.resolve_next_url(HOST_LIST_PATH, &raw_next) {
                        Ok(next_url) => url = next_url,
                        Err(error) => {
                            return Listing {
                                items,
                                error: Some(error),
                            };
                        }
                    }
                }
            }
        }
    }

    /// Reads all Confirmed and Potential VM detections via
    /// `GET /api/2.0/fo/asset/host/vm/detection/?action=list&truncation_limit=1000&show_qds=1&show_results=0&status=New,Active,Re-Opened,Fixed`,
    /// following validated `<WARNING><CODE>1980</CODE><URL>...</URL></WARNING>` pagination links.
    pub async fn list_detections(
        &self,
        credentials: &BasicCredentials,
        deadline: Instant,
    ) -> DetectionsListing {
        let limit_text = self.truncation_limit.to_string();
        let mut url = match self.endpoint_url(
            HOST_DETECTION_PATH,
            &[
                ("action", "list"),
                ("truncation_limit", &limit_text),
                ("show_qds", "1"),
                ("show_results", "0"),
                ("status", "New,Active,Re-Opened,Fixed"),
            ],
        ) {
            Ok(url) => url,
            Err(error) => {
                return DetectionsListing {
                    detections: Vec::new(),
                    host_scans: Vec::new(),
                    unread_hosts: Vec::new(),
                    error: Some(error),
                };
            }
        };

        let mut detections = Vec::new();
        let mut host_scans = Vec::new();
        let mut visited_pages = BTreeSet::new();
        let mut pages_fetched = 0usize;
        let mut unread_hosts = Vec::new();

        loop {
            let page_key = canonical_page_key(&url);
            if !visited_pages.insert(page_key) {
                return DetectionsListing {
                    detections,
                    host_scans,
                    unread_hosts,
                    error: Some(SourceError::PaginationGap),
                };
            }

            let bytes = match self
                .fetch_xml_page(url.clone(), credentials, deadline, pages_fetched)
                .await
            {
                Ok(bytes) => bytes,
                Err(error) => {
                    return DetectionsListing {
                        detections,
                        host_scans,
                        unread_hosts,
                        error: Some(error),
                    };
                }
            };

            let parsed = match parse_detections_page(&bytes) {
                Ok(parsed) => parsed,
                Err(error) => {
                    let classified = if pages_fetched > 0 && error == SourceError::Unavailable {
                        SourceError::PaginationGap
                    } else {
                        error
                    };
                    return DetectionsListing {
                        detections,
                        host_scans,
                        unread_hosts,
                        error: Some(classified),
                    };
                }
            };

            unread_hosts.extend(parsed.unread_hosts);
            detections.extend(parsed.detections);
            host_scans.extend(parsed.host_scans);
            pages_fetched += 1;

            match parsed.next_warning {
                NextWarning::None => {
                    return DetectionsListing {
                        detections,
                        host_scans,
                        unread_hosts,
                        error: None,
                    };
                }
                NextWarning::Empty => {
                    return DetectionsListing {
                        detections,
                        host_scans,
                        unread_hosts,
                        error: Some(SourceError::PaginationGap),
                    };
                }
                NextWarning::Url(raw_next) => {
                    if pages_fetched >= self.max_pages {
                        return DetectionsListing {
                            detections,
                            host_scans,
                            unread_hosts,
                            error: Some(SourceError::PaginationGap),
                        };
                    }
                    match self.resolve_next_url(HOST_DETECTION_PATH, &raw_next) {
                        Ok(next_url) => url = next_url,
                        Err(error) => {
                            return DetectionsListing {
                                detections,
                                host_scans,
                                unread_hosts,
                                error: Some(error),
                            };
                        }
                    }
                }
            }
        }
    }
}
