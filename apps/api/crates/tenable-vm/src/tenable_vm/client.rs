//! Read-only Tenable Vulnerability Management REST API client.
//!
//! Calls only:
//! - `GET /scans`
//! - `POST /assets/v2/export`, `GET /assets/export/{export_uuid}/status`,
//!   `GET /assets/export/{export_uuid}/chunks/{chunk_id}`
//! - `POST /vulns/export`, `GET /vulns/export/{export_uuid}/status`,
//!   `GET /vulns/export/{export_uuid}/chunks/{chunk_id}`
//!
//! Uses `X-ApiKeys: accessKey=<access>; secretKey=<secret>` marked sensitive and wiped on drop,
//! disables HTTP redirects (`Policy::none()`), validates export UUIDs before path interpolation,
//! enforces bounded polling against the run deadline, enforces [`MAX_PAGES`] chunk ceilings, and
//! caps every response body to [`MAX_RESPONSE_BODY_BYTES`]. Raw plugin `output` blobs are never
//! deserialized or stored.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    time::Duration,
};

use chrono::{DateTime, NaiveDateTime, TimeDelta, Utc};
use reqwest::{Client, Method, StatusCode, header};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::time::Instant;
#[cfg(any(test, feature = "test-support"))]
use url::Host;
use url::Url;

use super::model::{
    SourceError, TenableAsset, TenableFinding, TenableFindingState, TenableScan, TenableSeverity,
    is_official_origin,
};
pub use crate::http_support::{MAX_PAGES, MAX_RESPONSE_BODY_BYTES};
use crate::{
    http_support::{
        self, BACKOFF_DOUBLINGS, BACKOFF_UNIT, BodyReadError, REQUEST_TIMEOUT, RedactedHeaderToken,
        backoff_delay, build_hardened_client, rate_limit_wait,
    },
    limits::TEXT_MAX,
    secret_file,
};

/// Published Tenable VM Assets Export v2 chunk size (published range 100..=10,000).
/// Source: <https://developer.tenable.com/reference/export-assets-v2.md>
pub(crate) const ASSET_EXPORT_CHUNK_SIZE: usize = 1000;

/// How far back the export of open findings reaches. Without a time filter Tenable leaves out every
/// finding not found or fixed in the last 30 days, so an open one on an asset scanned less often,
/// or not retested by a later scan, would be missing. `since` compares `last_found` of an open
/// finding.
/// Sources: <https://developer.tenable.com/reference/exports-vulnerabilities>,
/// <https://developer.tenable.com/docs/refine-vulnerability-export-requests>
const OPEN_FINDING_REACH_DAYS: i64 = 730;

/// Published Tenable VM Vulns Export `num_assets` default (published range 50..=5,000).
/// Source: <https://developer.tenable.com/reference/exports-vulns-request-export.md>
pub(crate) const VULN_EXPORT_NUM_ASSETS: usize = 500;

/// Tenable VM API key authentication header name.
pub(crate) const HEADER_API_KEYS: &str = "x-apikeys";

/// Maximum CVE references retained per finding (matches vulnerabilities register citation cap).
const MAX_CVES_PER_FINDING: usize = 30;

/// Validates one Tenable VM access or secret key: trims surrounding whitespace and requires
/// non-empty ASCII graphic bytes excluding `;` (header delimiter).
fn valid_key_part(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b';')
    {
        return None;
    }
    Some(trimmed)
}

/// Tenable VM `X-ApiKeys` credential pair held in memory only for one run; formatted as
/// `accessKey=<access>; secretKey=<secret>`, redacted in `Debug`, marked sensitive on HTTP
/// headers, and wiped with volatile writes on drop.
pub struct ApiKeys(RedactedHeaderToken);

impl fmt::Debug for ApiKeys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApiKeys(..)")
    }
}

impl ApiKeys {
    /// Validates a single key file's contents (access key or secret key) for deployment setup
    /// checks without exposing or retaining the value.
    pub fn parse_part(value: &str) -> Option<()> {
        valid_key_part(value).map(|_| ())
    }

    /// Validates both keys and formats `accessKey=<access>; secretKey=<secret>` into a
    /// [`RedactedHeaderToken`], immediately wiping intermediate formatting buffers.
    pub fn new(access_key: &str, secret_key: &str) -> Option<Self> {
        let access = valid_key_part(access_key)?;
        let secret = valid_key_part(secret_key)?;
        let mut access_part = format!("accessKey={access};");
        let mut secret_part = format!("secretKey={secret}");
        let token = RedactedHeaderToken::with_scheme(&access_part, &secret_part);
        secret_file::wipe_string(&mut access_part);
        secret_file::wipe_string(&mut secret_part);
        token.map(Self)
    }

    pub(crate) fn header_value(&self) -> Result<header::HeaderValue, SourceError> {
        self.0.header_value().ok_or(SourceError::Authentication)
    }
}

/// One exported Tenable VM collection as far as it was read.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FetchError {
    Authentication,
    PermissionDenied,
    NotFound,
    RateLimited,
    Unavailable,
    InvalidResponse,
    ResponseTooLarge,
}

impl FetchError {
    fn into_source_error(self, partial_chunk: bool) -> SourceError {
        match self {
            Self::Authentication => SourceError::Authentication,
            Self::PermissionDenied => SourceError::PermissionDenied,
            Self::RateLimited => SourceError::RateLimited,
            Self::ResponseTooLarge => SourceError::ResponseTooLarge,
            Self::InvalidResponse => {
                if partial_chunk {
                    SourceError::PaginationGap
                } else {
                    SourceError::InvalidResponse
                }
            }
            Self::NotFound | Self::Unavailable => {
                if partial_chunk {
                    SourceError::PaginationGap
                } else {
                    SourceError::Unavailable
                }
            }
        }
    }
}

/// Validates that an upstream `export_uuid` is a safe path segment (`[A-Za-z0-9-]`, non-empty,
/// bounded length) so malformed upstream IDs can never traverse or inject URL paths.
pub(crate) fn is_safe_export_uuid(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn unix_to_utc(raw: i64) -> Result<Option<DateTime<Utc>>, SourceError> {
    if raw == 0 {
        return Ok(None);
    }
    if raw < 0 {
        return Err(SourceError::InvalidResponse);
    }
    let dt = if raw >= 1_000_000_000_000 {
        DateTime::from_timestamp_millis(raw)
    } else {
        DateTime::from_timestamp(raw, 0)
    };
    dt.map(Some).ok_or(SourceError::InvalidResponse)
}

/// Parses a Tenable VM timestamp from RFC 3339 strings, Unix epoch seconds or milliseconds,
/// Tenable `/scans` compact `YYYYMMDDTHHMMSS` UTC strings, or `YYYY-MM-DD HH:MM:SS` UTC strings.
/// Absent, `null`, blank strings, and `0` return `Ok(None)`; corrupt values return
/// `Err(SourceError::InvalidResponse)`.
pub(crate) fn parse_tenable_timestamp(value: &Value) -> Result<Option<DateTime<Utc>>, SourceError> {
    match value {
        Value::Null => Ok(None),
        Value::Number(num) => {
            if let Some(signed) = num.as_i64() {
                unix_to_utc(signed)
            } else if let Some(unsigned) = num.as_u64() {
                let signed = i64::try_from(unsigned).map_err(|_| SourceError::InvalidResponse)?;
                unix_to_utc(signed)
            } else if let Some(float) = num.as_f64() {
                if !float.is_finite() || float < 0.0 || float > (i64::MAX as f64) {
                    return Err(SourceError::InvalidResponse);
                }
                unix_to_utc(float.trunc() as i64)
            } else {
                Err(SourceError::InvalidResponse)
            }
        }
        Value::String(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
                return Ok(None);
            }
            if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
                return Ok(Some(dt.with_timezone(&Utc)));
            }
            let compact = trimmed.strip_suffix('Z').unwrap_or(trimmed);
            if compact.len() == 15
                && let Ok(naive) = NaiveDateTime::parse_from_str(compact, "%Y%m%dT%H%M%S")
            {
                return Ok(Some(naive.and_utc()));
            }
            if let Ok(naive) = NaiveDateTime::parse_from_str(compact, "%Y-%m-%dT%H:%M:%S")
                .or_else(|_| NaiveDateTime::parse_from_str(compact, "%Y-%m-%d %H:%M:%S"))
                .or_else(|_| NaiveDateTime::parse_from_str(compact, "%Y-%m-%dT%H:%M:%S%.f"))
            {
                return Ok(Some(naive.and_utc()));
            }
            if trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
                let parsed = trimmed
                    .parse::<i64>()
                    .map_err(|_| SourceError::InvalidResponse)?;
                return unix_to_utc(parsed);
            }
            Err(SourceError::InvalidResponse)
        }
        Value::Bool(_) | Value::Array(_) | Value::Object(_) => Err(SourceError::InvalidResponse),
    }
}

fn parse_optional_timestamp(value: Option<&Value>) -> Result<Option<DateTime<Utc>>, SourceError> {
    match value {
        None => Ok(None),
        Some(inner) => parse_tenable_timestamp(inner),
    }
}

fn trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

fn truncate_chars(text: String, max_chars: usize) -> String {
    match text.char_indices().nth(max_chars) {
        Some((byte_idx, _)) => text[..byte_idx].to_owned(),
        None => text,
    }
}

fn score_to_tenths(score: Option<f64>) -> Option<i16> {
    let value = score?;
    if !value.is_finite() || !(0.0..=10.0).contains(&value) {
        return None;
    }
    let tenths = (value * 10.0).round() as i16;
    (0..=100).contains(&tenths).then_some(tenths)
}

fn collect_trimmed_strings(list: Option<Vec<String>>) -> Vec<String> {
    list.unwrap_or_default()
        .into_iter()
        .filter_map(|item| trimmed(Some(item)))
        .collect()
}

fn collect_string_or_vec(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(text)) => trimmed(Some(text.clone())).into_iter().collect(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str().and_then(|s| trimmed(Some(s.to_owned()))))
            .collect(),
        _ => Vec::new(),
    }
}

#[derive(Deserialize)]
struct RawScansResponse {
    #[serde(default)]
    scans: Option<Vec<RawScan>>,
}

#[derive(Deserialize)]
struct RawScan {
    #[serde(default)]
    id: Option<u64>,
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, rename = "type")]
    scan_type: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    last_modification_date: Option<Value>,
    #[serde(default)]
    starttime: Option<Value>,
}

impl RawScan {
    fn into_scan(self) -> Result<TenableScan, SourceError> {
        let id = self.id.ok_or(SourceError::InvalidResponse)?;
        let name = trimmed(self.name).ok_or(SourceError::InvalidResponse)?;
        let last_modification_date =
            parse_optional_timestamp(self.last_modification_date.as_ref())?;
        let start_time = parse_optional_timestamp(self.starttime.as_ref())?;
        Ok(TenableScan {
            id,
            uuid: trimmed(self.uuid),
            name,
            scan_type: trimmed(self.scan_type).map(|v| v.to_ascii_lowercase()),
            status: trimmed(self.status).map(|v| v.to_ascii_lowercase()),
            enabled: self.enabled.unwrap_or(false),
            last_modification_date,
            start_time,
        })
    }
}

#[derive(Deserialize)]
struct RawExportInitResponse {
    #[serde(default)]
    export_uuid: Option<String>,
}

#[derive(Deserialize)]
struct RawExportStatusResponse {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    chunks_available: Option<Vec<u64>>,
    #[serde(default)]
    chunks_failed: Option<Vec<u64>>,
    #[serde(default)]
    chunks_cancelled: Option<Vec<u64>>,
}

#[derive(Deserialize)]
struct RawAssetNetwork {
    #[serde(default)]
    fqdns: Option<Vec<String>>,
    #[serde(default)]
    hostnames: Option<Vec<String>>,
    #[serde(default)]
    ipv4s: Option<Vec<String>>,
    #[serde(default)]
    ipv6s: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct RawAssetTimestamps {
    #[serde(default)]
    last_seen: Option<Value>,
    #[serde(default)]
    last_authenticated_scan_date: Option<Value>,
    #[serde(default)]
    last_licensed_scan_date: Option<Value>,
    #[serde(default)]
    last_scan_time: Option<Value>,
}

#[derive(Deserialize)]
struct RawAsset {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    fqdns: Option<Vec<String>>,
    #[serde(default)]
    hostnames: Option<Vec<String>>,
    #[serde(default)]
    ipv4s: Option<Vec<String>>,
    #[serde(default)]
    ipv6s: Option<Vec<String>>,
    #[serde(default)]
    network: Option<RawAssetNetwork>,
    #[serde(default)]
    types: Option<Vec<String>>,
    #[serde(default)]
    sources: Option<Vec<Value>>,
    #[serde(default)]
    operating_systems: Option<Vec<String>>,
    #[serde(default)]
    has_agent: Option<bool>,
    #[serde(default)]
    agent_uuid: Option<String>,
    #[serde(default)]
    last_seen: Option<Value>,
    #[serde(default)]
    last_authenticated_scan_date: Option<Value>,
    #[serde(default)]
    last_licensed_scan_date: Option<Value>,
    #[serde(default)]
    last_scan_time: Option<Value>,
    #[serde(default)]
    timestamps: Option<RawAssetTimestamps>,
}

impl RawAsset {
    fn into_asset(self) -> Result<TenableAsset, SourceError> {
        let id = trimmed(self.id).ok_or(SourceError::InvalidResponse)?;

        let mut fqdns = collect_trimmed_strings(self.fqdns);
        let mut hostnames = collect_trimmed_strings(self.hostnames);
        let mut ipv4s = collect_trimmed_strings(self.ipv4s);
        let mut ipv6s = collect_trimmed_strings(self.ipv6s);
        if let Some(net) = self.network {
            fqdns.extend(collect_trimmed_strings(net.fqdns));
            hostnames.extend(collect_trimmed_strings(net.hostnames));
            ipv4s.extend(collect_trimmed_strings(net.ipv4s));
            ipv6s.extend(collect_trimmed_strings(net.ipv6s));
        }

        let display_name = fqdns
            .first()
            .or_else(|| hostnames.first())
            .or_else(|| ipv4s.first())
            .or_else(|| ipv6s.first())
            .cloned()
            .unwrap_or_else(|| id.clone());

        let mut ident_set: BTreeSet<String> = BTreeSet::new();
        ident_set.insert(id.to_ascii_lowercase());
        for value in fqdns
            .iter()
            .chain(hostnames.iter())
            .chain(ipv4s.iter())
            .chain(ipv6s.iter())
        {
            ident_set.insert(value.to_ascii_lowercase());
        }
        let identifiers: Vec<String> = ident_set.into_iter().collect();

        let types: Vec<String> = collect_trimmed_strings(self.types)
            .into_iter()
            .map(|t| t.to_ascii_lowercase())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let sources: Vec<String> = self
            .sources
            .unwrap_or_default()
            .into_iter()
            .filter_map(|entry| match entry {
                Value::String(s) => trimmed(Some(s)),
                Value::Object(map) => map
                    .get("name")
                    .and_then(Value::as_str)
                    .and_then(|s| trimmed(Some(s.to_owned()))),
                _ => None,
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let operating_systems: Vec<String> = collect_trimmed_strings(self.operating_systems)
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let has_agent = self.has_agent.unwrap_or(false)
            || trimmed(self.agent_uuid).is_some()
            || sources
                .iter()
                .any(|src| src.eq_ignore_ascii_case("NESSUS_AGENT"));

        let top_last_seen = parse_optional_timestamp(self.last_seen.as_ref())?;
        let top_auth_scan = parse_optional_timestamp(self.last_authenticated_scan_date.as_ref())?;
        let top_lic_scan = parse_optional_timestamp(self.last_licensed_scan_date.as_ref())?;
        let top_scan_time = parse_optional_timestamp(self.last_scan_time.as_ref())?;

        let (nested_seen, nested_auth, nested_lic, nested_scan) = match self.timestamps {
            Some(ts) => (
                parse_optional_timestamp(ts.last_seen.as_ref())?,
                parse_optional_timestamp(ts.last_authenticated_scan_date.as_ref())?,
                parse_optional_timestamp(ts.last_licensed_scan_date.as_ref())?,
                parse_optional_timestamp(ts.last_scan_time.as_ref())?,
            ),
            None => (None, None, None, None),
        };

        let last_seen = [top_last_seen, nested_seen].into_iter().flatten().max();
        let last_scan_at = [
            top_auth_scan,
            top_lic_scan,
            top_scan_time,
            nested_auth,
            nested_lic,
            nested_scan,
        ]
        .into_iter()
        .flatten()
        .max();

        Ok(TenableAsset {
            id,
            display_name,
            identifiers,
            types,
            sources,
            operating_systems,
            has_agent,
            last_seen,
            last_scan_at,
        })
    }
}

#[derive(Deserialize)]
struct RawVulnAsset {
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    fqdn: Option<Value>,
    #[serde(default)]
    hostname: Option<Value>,
    #[serde(default)]
    ipv4: Option<Value>,
    #[serde(default)]
    ipv6: Option<Value>,
}

#[derive(Deserialize)]
struct RawVpr {
    #[serde(default)]
    score: Option<f64>,
}

#[derive(Deserialize)]
struct RawVulnPlugin {
    #[serde(default)]
    id: Option<u64>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    synopsis: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    cve: Option<Vec<String>>,
    #[serde(default)]
    cvss3_base_score: Option<f64>,
    #[serde(default)]
    cvss3_vector: Option<Value>,
    #[serde(default)]
    vpr: Option<RawVpr>,
    #[serde(default)]
    vpr_score: Option<f64>,
}

#[derive(Deserialize)]
struct RawVulnPort {
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    protocol: Option<String>,
}

/// Raw Tenable VM vulnerability export item. Intentionally omits `output` so raw plugin output
/// blobs are never allocated into strings, receipts, observations, or judged payloads.
#[derive(Deserialize)]
struct RawVuln {
    #[serde(default)]
    asset: Option<RawVulnAsset>,
    #[serde(default)]
    plugin: Option<RawVulnPlugin>,
    #[serde(default)]
    port: Option<RawVulnPort>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    severity_id: Option<i64>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    first_found: Option<Value>,
    #[serde(default)]
    last_found: Option<Value>,
    #[serde(default)]
    last_fixed: Option<Value>,
}

fn extract_cvss3_vector(value: Option<Value>) -> Option<String> {
    match value {
        Some(Value::String(s)) => trimmed(Some(s)),
        Some(Value::Object(map)) => map
            .get("raw")
            .and_then(Value::as_str)
            .and_then(|s| trimmed(Some(s.to_owned()))),
        _ => None,
    }
}

impl RawVuln {
    fn into_finding(self) -> Result<Option<TenableFinding>, SourceError> {
        let asset = self.asset.ok_or(SourceError::InvalidResponse)?;
        let asset_uuid = trimmed(asset.uuid).ok_or(SourceError::InvalidResponse)?;
        let plugin = self.plugin.ok_or(SourceError::InvalidResponse)?;
        let plugin_id = plugin.id.ok_or(SourceError::InvalidResponse)?;
        let plugin_name = trimmed(plugin.name).ok_or(SourceError::InvalidResponse)?;

        let severity = match (trimmed(self.severity), self.severity_id) {
            (Some(label), _) if label.eq_ignore_ascii_case("info") || label == "0" => {
                return Ok(None);
            }
            (Some(label), _) => {
                TenableSeverity::parse(&label).ok_or(SourceError::InvalidResponse)?
            }
            (None, Some(0)) => return Ok(None),
            (None, Some(id)) => {
                TenableSeverity::from_severity_id(id).ok_or(SourceError::InvalidResponse)?
            }
            (None, None) => return Err(SourceError::InvalidResponse),
        };

        let state_raw = trimmed(self.state).ok_or(SourceError::InvalidResponse)?;
        let state = TenableFindingState::parse(&state_raw).ok_or(SourceError::InvalidResponse)?;

        let first_found = parse_optional_timestamp(self.first_found.as_ref())?;
        let last_found = parse_optional_timestamp(self.last_found.as_ref())?;
        let last_fixed = parse_optional_timestamp(self.last_fixed.as_ref())?;

        let fqdns = collect_string_or_vec(asset.fqdn.as_ref());
        let hostnames = collect_string_or_vec(asset.hostname.as_ref());
        let ipv4s = collect_string_or_vec(asset.ipv4.as_ref());
        let ipv6s = collect_string_or_vec(asset.ipv6.as_ref());
        let asset_name = fqdns
            .first()
            .or_else(|| hostnames.first())
            .or_else(|| ipv4s.first())
            .or_else(|| ipv6s.first())
            .cloned()
            .unwrap_or_else(|| asset_uuid.clone());

        let mut ident_set: BTreeSet<String> = BTreeSet::new();
        ident_set.insert(asset_uuid.to_ascii_lowercase());
        for value in fqdns
            .iter()
            .chain(hostnames.iter())
            .chain(ipv4s.iter())
            .chain(ipv6s.iter())
        {
            ident_set.insert(value.to_ascii_lowercase());
        }
        let asset_identifiers: Vec<String> = ident_set.into_iter().collect();

        let (port, protocol) = match self.port {
            Some(p) => {
                let port = p.port.filter(|&port_num| port_num > 0);
                let protocol =
                    port.and_then(|_| trimmed(p.protocol).map(|proto| proto.to_ascii_lowercase()));
                (port, protocol)
            }
            None => (None, None),
        };

        let cves: Vec<String> = collect_trimmed_strings(plugin.cve)
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .take(MAX_CVES_PER_FINDING)
            .collect();

        let synopsis = trimmed(plugin.synopsis)
            .or_else(|| trimmed(plugin.description))
            .map(|text| truncate_chars(text, TEXT_MAX));

        let cvss3_score_tenths = score_to_tenths(plugin.cvss3_base_score);
        let cvss3_vector = extract_cvss3_vector(plugin.cvss3_vector);
        // Use `vpr.score` / `vpr_score`; Tenable removed `vpr_v2_score` on 1 Oct 2026.
        let vpr_score_tenths =
            score_to_tenths(plugin.vpr.and_then(|vpr| vpr.score).or(plugin.vpr_score));

        Ok(Some(TenableFinding {
            asset_uuid,
            asset_name,
            asset_identifiers,
            plugin_id,
            plugin_name,
            synopsis,
            cves,
            severity,
            state,
            first_found,
            last_found,
            last_fixed,
            port,
            protocol,
            cvss3_score_tenths,
            cvss3_vector,
            vpr_score_tenths,
        }))
    }
}

fn merge_assets(assets: Vec<TenableAsset>) -> Vec<TenableAsset> {
    let mut by_id: BTreeMap<String, TenableAsset> = BTreeMap::new();
    for asset in assets {
        let key = asset.id.to_ascii_lowercase();
        match by_id.get_mut(&key) {
            Some(existing) => {
                let mut idents: BTreeSet<String> = existing.identifiers.iter().cloned().collect();
                idents.extend(asset.identifiers);
                existing.identifiers = idents.into_iter().collect();

                let mut types: BTreeSet<String> = existing.types.iter().cloned().collect();
                types.extend(asset.types);
                existing.types = types.into_iter().collect();

                let mut sources: BTreeSet<String> = existing.sources.iter().cloned().collect();
                sources.extend(asset.sources);
                existing.sources = sources.into_iter().collect();

                let mut os_set: BTreeSet<String> =
                    existing.operating_systems.iter().cloned().collect();
                os_set.extend(asset.operating_systems);
                existing.operating_systems = os_set.into_iter().collect();

                existing.has_agent |= asset.has_agent;
                existing.last_seen = [existing.last_seen, asset.last_seen]
                    .into_iter()
                    .flatten()
                    .max();
                existing.last_scan_at = [existing.last_scan_at, asset.last_scan_at]
                    .into_iter()
                    .flatten()
                    .max();
            }
            None => {
                by_id.insert(key, asset);
            }
        }
    }
    by_id.into_values().collect()
}

/// Deduplicates Tenable VM findings sharing `(asset_uuid, plugin_id, port, protocol, is_open)`.
/// For duplicate open (`OPEN`/`REOPENED`) findings, keeps the **earliest** `first_found`
/// (conservative for SLA) and **highest** severity (`Critical < High < Medium < Low`).
pub(crate) fn deduplicate_findings(findings: Vec<TenableFinding>) -> Vec<TenableFinding> {
    type DedupKey = (String, u64, Option<u16>, Option<String>, bool);
    let mut by_key: BTreeMap<DedupKey, TenableFinding> = BTreeMap::new();
    for finding in findings {
        let key = (
            finding.asset_uuid.to_ascii_lowercase(),
            finding.plugin_id,
            finding.port,
            finding.protocol.as_deref().map(str::to_ascii_lowercase),
            finding.state.is_open(),
        );
        match by_key.get_mut(&key) {
            Some(existing) => {
                // Highest severity wins (`Critical < High < Medium < Low`).
                if finding.severity < existing.severity {
                    existing.severity = finding.severity;
                }
                if finding.state == TenableFindingState::Reopened && existing.state.is_open() {
                    existing.state = TenableFindingState::Reopened;
                }
                // Earliest `first_found` wins (conservative for SLA).
                existing.first_found = [existing.first_found, finding.first_found]
                    .into_iter()
                    .flatten()
                    .min();
                existing.last_found = [existing.last_found, finding.last_found]
                    .into_iter()
                    .flatten()
                    .max();
                existing.last_fixed = [existing.last_fixed, finding.last_fixed]
                    .into_iter()
                    .flatten()
                    .max();
                let mut cves: BTreeSet<String> = existing.cves.iter().cloned().collect();
                cves.extend(finding.cves);
                existing.cves = cves.into_iter().take(MAX_CVES_PER_FINDING).collect();

                let mut idents: BTreeSet<String> =
                    existing.asset_identifiers.iter().cloned().collect();
                idents.extend(finding.asset_identifiers);
                existing.asset_identifiers = idents.into_iter().collect();

                existing.cvss3_score_tenths =
                    [existing.cvss3_score_tenths, finding.cvss3_score_tenths]
                        .into_iter()
                        .flatten()
                        .max();
                if existing.cvss3_vector.is_none() {
                    existing.cvss3_vector = finding.cvss3_vector;
                }
                existing.vpr_score_tenths = [existing.vpr_score_tenths, finding.vpr_score_tenths]
                    .into_iter()
                    .flatten()
                    .max();
                if existing.synopsis.is_none() {
                    existing.synopsis = finding.synopsis;
                }
            }
            None => {
                by_key.insert(key, finding);
            }
        }
    }
    by_key.into_values().collect()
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

/// Read-only Tenable Vulnerability Management REST API client bound to a single validated origin.
pub struct TenableVmClient {
    client: Client,
    base_url: Url,
    asset_chunk_size: usize,
    vuln_num_assets: usize,
    max_pages: usize,
    backoff_unit: Duration,
    max_response_body_bytes: usize,
}

impl fmt::Debug for TenableVmClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TenableVmClient")
            .field("base_url", &self.base_url.as_str())
            .finish_non_exhaustive()
    }
}

impl super::Config {
    /// Best-effort account metadata only. Provider responses and credentials stay local.
    pub async fn verified_account(&self) -> Option<String> {
        self.account_for(self.active_credential().await?).await
    }

    pub(super) async fn active_credential(&self) -> Option<ApiKeys> {
        open_compliance_connectors::saved_settings::secret_pair(
            open_compliance_connectors::connector_contract::Provider::TenableVm,
            (super::ACCESS_KEY_FILE, &self.access_key_file),
            (super::SECRET_KEY_FILE, &self.secret_key_file),
            ApiKeys::new,
        )
        .await
    }

    pub async fn accepts_replacement(
        &self,
        candidate: &open_compliance_connectors::saved_settings::Candidate<'_>,
        expected: &str,
    ) -> bool {
        let Some(value) =
            candidate.pair(super::ACCESS_KEY_FILE, super::SECRET_KEY_FILE, ApiKeys::new)
        else {
            return false;
        };
        self.account_for(value).await.as_deref() == Some(expected)
    }

    async fn account_for(&self, keys: ApiKeys) -> Option<String> {
        let until = super::deadline();
        let url = self.tenable.endpoint_url(&["users", "me"]).ok()?;
        let bytes = self
            .tenable
            .fetch_request(Method::GET, url, None, &keys, until)
            .await
            .ok()?;
        let user: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        Some(user["container_uuid"].as_str()?.to_owned())
    }
}

impl TenableVmClient {
    /// Creates a production client strictly validated against the two official Tenable VM HTTPS
    /// origins (`cloud.tenable.com` and `fedcloud.tenable.com`).
    pub fn new(base_url: Url) -> Result<Self, SourceError> {
        if !is_official_origin(&base_url) {
            return Err(SourceError::InvalidResponse);
        }
        Self::build(base_url, true)
    }

    /// Creates a client targeting a local loopback synthetic origin for unit and API tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn new_for_test(base_url: Url) -> Result<Self, SourceError> {
        if !is_official_origin(&base_url) && !is_loopback_test_origin(&base_url) {
            return Err(SourceError::InvalidResponse);
        }
        let https_only = base_url.scheme() == "https";
        Self::build(base_url, https_only)
    }

    fn build(mut base_url: Url, https_only: bool) -> Result<Self, SourceError> {
        let normalized_path = base_url.path().trim_end_matches('/').to_owned();
        base_url.set_path(&normalized_path);
        base_url.set_query(None);
        base_url.set_fragment(None);
        let client = build_hardened_client(https_only, REQUEST_TIMEOUT)
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            base_url,
            asset_chunk_size: ASSET_EXPORT_CHUNK_SIZE,
            vuln_num_assets: VULN_EXPORT_NUM_ASSETS,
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

    fn endpoint_url(&self, segments: &[&str]) -> Result<Url, SourceError> {
        let mut url = self.base_url.clone();
        url.set_query(None);
        url.set_fragment(None);
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|()| SourceError::Unavailable)?;
            path.pop_if_empty();
            for segment in segments {
                if segment.is_empty()
                    || *segment == "."
                    || *segment == ".."
                    || segment.bytes().any(|b| {
                        !b.is_ascii_graphic() || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%')
                    })
                {
                    return Err(SourceError::InvalidResponse);
                }
                path.push(segment);
            }
        }
        Ok(url)
    }

    fn wait_for_rate_limit(&self, headers: &header::HeaderMap, retries: u32) -> Duration {
        rate_limit_wait(headers, Utc::now())
            .unwrap_or_else(|| backoff_delay(self.backoff_unit, retries))
    }

    async fn fetch_request(
        &self,
        method: Method,
        url: Url,
        body: Option<&Value>,
        keys: &ApiKeys,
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
            let auth_header = keys
                .header_value()
                .map_err(|_| FetchError::Authentication)?;
            let mut request = self
                .client
                .request(method.clone(), url.clone())
                .header(header::ACCEPT, "application/json")
                .header(HEADER_API_KEYS, auth_header);
            if let Some(json_body) = body {
                request = request.json(json_body);
            }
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
                StatusCode::OK | StatusCode::ACCEPTED => {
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
                StatusCode::BAD_REQUEST => return Err(FetchError::InvalidResponse),
                StatusCode::UNAUTHORIZED => return Err(FetchError::Authentication),
                StatusCode::FORBIDDEN => return Err(FetchError::PermissionDenied),
                StatusCode::NOT_FOUND => return Err(FetchError::NotFound),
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

    async fn poll_export_chunks(
        &self,
        resource: &str,
        export_uuid: &str,
        keys: &ApiKeys,
        deadline: Instant,
    ) -> Result<Vec<u64>, SourceError> {
        let status_url = self.endpoint_url(&[resource, "export", export_uuid, "status"])?;
        let mut poll_attempt = 0u32;
        loop {
            if Instant::now() >= deadline {
                return Err(SourceError::Unavailable);
            }
            let bytes = self
                .fetch_request(Method::GET, status_url.clone(), None, keys, deadline)
                .await
                .map_err(|err| err.into_source_error(false))?;
            let status_resp: RawExportStatusResponse =
                serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
            let status = trimmed(status_resp.status)
                .map(|s| s.to_ascii_uppercase())
                .ok_or(SourceError::InvalidResponse)?;
            let has_failed_chunks = status_resp
                .chunks_failed
                .as_deref()
                .is_some_and(|chunks| !chunks.is_empty());
            let has_cancelled_chunks = status_resp
                .chunks_cancelled
                .as_deref()
                .is_some_and(|chunks| !chunks.is_empty());
            if has_failed_chunks || has_cancelled_chunks {
                return Err(SourceError::ExportFailed);
            }
            match status.as_str() {
                "FINISHED" => {
                    let chunks = status_resp
                        .chunks_available
                        .ok_or(SourceError::InvalidResponse)?;
                    let unique: BTreeSet<u64> = chunks.into_iter().collect();
                    if unique.len() > self.max_pages {
                        return Err(SourceError::PaginationGap);
                    }
                    return Ok(unique.into_iter().collect());
                }
                "QUEUED" | "PROCESSING" => {
                    let wait =
                        backoff_delay(self.backoff_unit, poll_attempt.min(BACKOFF_DOUBLINGS));
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if wait >= remaining || remaining.is_zero() {
                        return Err(SourceError::Unavailable);
                    }
                    tokio::time::sleep(wait).await;
                    poll_attempt = poll_attempt.saturating_add(1);
                }
                // "ERROR", "CANCELLED", or any unknown terminal status fails closed.
                _ => return Err(SourceError::ExportFailed),
            }
        }
    }

    /// Reads configured scan definitions and history via `GET /scans`.
    pub async fn list_scans(
        &self,
        keys: &ApiKeys,
        deadline: Instant,
    ) -> Result<Vec<TenableScan>, SourceError> {
        let url = self.endpoint_url(&["scans"])?;
        let bytes = self
            .fetch_request(Method::GET, url, None, keys, deadline)
            .await
            .map_err(|err| err.into_source_error(false))?;
        let resp: RawScansResponse =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        let mut scans = Vec::new();
        for raw in resp.scans.unwrap_or_default() {
            scans.push(raw.into_scan()?);
        }
        Ok(scans)
    }

    /// Initiates, polls, and downloads Tenable VM Assets Export v2 (`POST /assets/v2/export`).
    pub async fn export_assets(&self, keys: &ApiKeys, deadline: Instant) -> Listing<TenableAsset> {
        let init_url = match self.endpoint_url(&["assets", "v2", "export"]) {
            Ok(url) => url,
            Err(error) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(error),
                };
            }
        };
        let init_body = json!({ "chunk_size": self.asset_chunk_size });
        let init_bytes = match self
            .fetch_request(Method::POST, init_url, Some(&init_body), keys, deadline)
            .await
        {
            Ok(bytes) => bytes,
            Err(err) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(err.into_source_error(false)),
                };
            }
        };
        let export_uuid = match serde_json::from_slice::<RawExportInitResponse>(&init_bytes)
            .ok()
            .and_then(|resp| trimmed(resp.export_uuid))
            .filter(|uuid| is_safe_export_uuid(uuid))
        {
            Some(uuid) => uuid,
            None => {
                return Listing {
                    items: Vec::new(),
                    error: Some(SourceError::InvalidResponse),
                };
            }
        };

        let chunks = match self
            .poll_export_chunks("assets", &export_uuid, keys, deadline)
            .await
        {
            Ok(chunks) => chunks,
            Err(error) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(error),
                };
            }
        };

        let mut collected = Vec::new();
        for (chunk_idx, chunk_id) in chunks.into_iter().enumerate() {
            let chunk_id_str = chunk_id.to_string();
            let chunk_url = match self.endpoint_url(&[
                "assets",
                "export",
                &export_uuid,
                "chunks",
                &chunk_id_str,
            ]) {
                Ok(url) => url,
                Err(error) => {
                    return Listing {
                        items: merge_assets(collected),
                        error: Some(error),
                    };
                }
            };
            let chunk_bytes = match self
                .fetch_request(Method::GET, chunk_url, None, keys, deadline)
                .await
            {
                Ok(bytes) => bytes,
                Err(err) => {
                    return Listing {
                        items: merge_assets(collected),
                        error: Some(err.into_source_error(chunk_idx > 0)),
                    };
                }
            };
            let raw_assets: Vec<RawAsset> = match serde_json::from_slice(&chunk_bytes) {
                Ok(parsed) => parsed,
                Err(_) => {
                    return Listing {
                        items: merge_assets(collected),
                        error: Some(if chunk_idx == 0 {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                }
            };
            for raw in raw_assets {
                match raw.into_asset() {
                    Ok(asset) => collected.push(asset),
                    Err(error) => {
                        return Listing {
                            items: merge_assets(collected),
                            error: Some(if chunk_idx == 0 {
                                error
                            } else {
                                SourceError::PaginationGap
                            }),
                        };
                    }
                }
            }
        }

        Listing {
            items: merge_assets(collected),
            error: None,
        }
    }

    /// Initiates, polls, and downloads Tenable VM Vulnerability Export (`POST /vulns/export`).
    ///
    /// Open findings are read back over [`OPEN_FINDING_REACH_DAYS`]. Fixed ones keep Tenable's own
    /// 30 days: years of them would only make the export too large to read.
    pub async fn export_vulns(&self, keys: &ApiKeys, deadline: Instant) -> Listing<TenableFinding> {
        let since = (Utc::now() - TimeDelta::days(OPEN_FINDING_REACH_DAYS)).timestamp();
        let mut open = self
            .export_findings(&["OPEN", "REOPENED"], Some(since), keys, deadline)
            .await;
        if open.error.is_some() {
            return open;
        }
        let fixed = self.export_findings(&["FIXED"], None, keys, deadline).await;
        open.items.extend(fixed.items);
        Listing {
            items: deduplicate_findings(open.items),
            // The open findings were read, so what is missing is a part of the whole.
            error: fixed.error,
        }
    }

    /// One vulnerability export of the findings in `states`, reaching back to `since`.
    async fn export_findings(
        &self,
        states: &[&str],
        since: Option<i64>,
        keys: &ApiKeys,
        deadline: Instant,
    ) -> Listing<TenableFinding> {
        let init_url = match self.endpoint_url(&["vulns", "export"]) {
            Ok(url) => url,
            Err(error) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(error),
                };
            }
        };
        let mut filters = json!({
            "severity": ["critical", "high", "medium", "low"],
            "state": states
        });
        if let Some(since) = since {
            filters["since"] = json!(since);
        }
        let init_body = json!({
            "num_assets": self.vuln_num_assets,
            "include_unlicensed": true,
            "filters": filters
        });
        let init_bytes = match self
            .fetch_request(Method::POST, init_url, Some(&init_body), keys, deadline)
            .await
        {
            Ok(bytes) => bytes,
            Err(err) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(err.into_source_error(false)),
                };
            }
        };
        let export_uuid = match serde_json::from_slice::<RawExportInitResponse>(&init_bytes)
            .ok()
            .and_then(|resp| trimmed(resp.export_uuid))
            .filter(|uuid| is_safe_export_uuid(uuid))
        {
            Some(uuid) => uuid,
            None => {
                return Listing {
                    items: Vec::new(),
                    error: Some(SourceError::InvalidResponse),
                };
            }
        };

        let chunks = match self
            .poll_export_chunks("vulns", &export_uuid, keys, deadline)
            .await
        {
            Ok(chunks) => chunks,
            Err(error) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(error),
                };
            }
        };

        let mut collected = Vec::new();
        for (chunk_idx, chunk_id) in chunks.into_iter().enumerate() {
            let chunk_id_str = chunk_id.to_string();
            let chunk_url = match self.endpoint_url(&[
                "vulns",
                "export",
                &export_uuid,
                "chunks",
                &chunk_id_str,
            ]) {
                Ok(url) => url,
                Err(error) => {
                    return Listing {
                        items: deduplicate_findings(collected),
                        error: Some(error),
                    };
                }
            };
            let chunk_bytes = match self
                .fetch_request(Method::GET, chunk_url, None, keys, deadline)
                .await
            {
                Ok(bytes) => bytes,
                Err(err) => {
                    return Listing {
                        items: deduplicate_findings(collected),
                        error: Some(err.into_source_error(chunk_idx > 0)),
                    };
                }
            };
            let raw_vulns: Vec<RawVuln> = match serde_json::from_slice(&chunk_bytes) {
                Ok(parsed) => parsed,
                Err(_) => {
                    return Listing {
                        items: deduplicate_findings(collected),
                        error: Some(if chunk_idx == 0 {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                }
            };
            for raw in raw_vulns {
                match raw.into_finding() {
                    Ok(Some(finding)) => collected.push(finding),
                    Ok(None) => {}
                    Err(error) => {
                        return Listing {
                            items: deduplicate_findings(collected),
                            error: Some(if chunk_idx == 0 {
                                error
                            } else {
                                SourceError::PaginationGap
                            }),
                        };
                    }
                }
            }
        }

        Listing {
            items: deduplicate_findings(collected),
            error: None,
        }
    }
}
