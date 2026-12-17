//! Streaming Prowler JSON-OCSF parser with bounded byte hashing, strict UTF-8 checking,
//! loose allow-listed deserialization, secret hygiene, and deterministic error priority.

use open_compliance_core::canonical_json::hex_lower;
use std::{
    collections::{HashMap, HashSet},
    fmt,
    io::{self, Read},
    marker::PhantomData,
};

use chrono::{DateTime, Utc};
use serde::{
    Deserialize, Serialize,
    de::{
        DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor, value::MapAccessDeserializer,
    },
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use super::{
    catalog::{self, FrameworkTagKind},
    versions::{self, SupportedRelease},
};
use open_compliance_core::outcome::Outcome;

const STREAM_CHUNK_BYTES: usize = 8192;

/// Normalized finding verdict stored on `prowler_scan_findings.reported_verdict`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[schema(as = ProwlerReportedVerdict)]
pub enum ReportedVerdict {
    Pass,
    Fail,
    InsufficientEvidence,
}

impl ReportedVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::InsufficientEvidence => "insufficient_evidence",
        }
    }

    pub fn to_outcome(self) -> Outcome {
        match self {
            Self::Pass => Outcome::Passed,
            Self::Fail => Outcome::Failed,
            Self::InsufficientEvidence => Outcome::InsufficientEvidence,
        }
    }
}

/// Deterministic scanner-suppression explanation attached to every muted finding.
pub fn suppression_note_for(raw_status_code: &str) -> String {
    match raw_status_code {
        "PASS" => "Muted in Prowler scan (raw status_code: PASS); the underlying Prowler check passed, and scanner muting is recorded for transparency.".to_owned(),
        "MANUAL" => "Muted in Prowler scan (raw status_code: MANUAL); Prowler requires manual verification, so this finding is recorded as insufficient evidence.".to_owned(),
        _ => legacy_suppression_note_for(raw_status_code),
    }
}

/// Pre-IAN-549 scanner-suppression explanation retained for offline verification of historical
/// `open-compliance.prowler-finding.v1` receipts produced before muted `PASS`/`MANUAL` findings
/// preserved their underlying verdicts.
pub fn legacy_suppression_note_for(raw_status_code: &str) -> String {
    format!(
        "Muted in Prowler scan (raw status_code: {raw_status_code}); scanner suppression does not waive this failure without an approved Open Compliance exception."
    )
}

/// One deduplicated SOC 2, ISO 27001, or GDPR suggestion per scan requirement extracted from
/// `unmapped.compliance`, listing the distinct Prowler check IDs that tagged it in first-seen order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedFrameworkSuggestion {
    pub prowler_check_ids: Vec<String>,
    pub framework: FrameworkTagKind,
    pub source_framework_key: String,
    pub source_requirement_code: String,
    pub suggested_pack_framework: &'static str,
    pub suggested_pack_edition: &'static str,
    pub suggested_requirement_identifier: String,
}

/// One validated finding parsed from a Prowler AWS JSON-OCSF report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedFinding {
    pub finding_index: usize,
    pub finding_uid: String,
    pub prowler_check_id: String,
    pub catalog_rule_id: Option<&'static str>,
    pub catalog_rule_version: Option<&'static str>,
    pub region: String,
    pub service: String,
    pub resource_id: String,
    pub resource_type: Option<String>,
    pub check_title: String,
    pub observed_at: DateTime<Utc>,
    pub raw_status_code: String,
    pub scanner_suppressed: bool,
    pub suppression_note: Option<String>,
    pub reported_verdict: ReportedVerdict,
}

/// Complete validated result of streaming one Prowler AWS JSON-OCSF scan report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedReport {
    /// 64-character lowercase hex SHA-256 of the exact raw report bytes.
    pub source_sha256: String,
    pub source_size_bytes: usize,
    pub raw_bytes: Option<Vec<u8>>,
    pub scanner_version: &'static str,
    pub ocsf_schema_version: &'static str,
    pub account_id: String,
    pub observed_from: DateTime<Utc>,
    pub observed_at: DateTime<Utc>,
    pub passed_count: usize,
    pub failed_count: usize,
    pub muted_count: usize,
    pub insufficient_evidence_count: usize,
    pub findings: Vec<ParsedFinding>,
    pub framework_suggestions: Vec<ParsedFrameworkSuggestion>,
}

impl ParsedReport {
    /// Prefixed digest (`sha256:<64-lowercase-hex>`) used in headers, observations, and receipts.
    pub fn source_digest(&self) -> String {
        format!("sha256:{}", self.source_sha256)
    }

    pub fn finding_count(&self) -> usize {
        self.findings.len()
    }
}

/// Distinct refusal reasons produced by [`parse_stream`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseError {
    Oversized {
        max_bytes: usize,
    },
    Truncated,
    Malformed,
    Empty,
    UnsupportedVersion {
        report_version: String,
        supported_range: &'static str,
        supported_versions: Vec<&'static str>,
    },
    UnsupportedProvider {
        report_provider: String,
    },
    AccountMismatch {
        report_account: String,
        expected_account: String,
    },
    SchemaMismatch {
        detail: String,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Oversized { max_bytes } => {
                write!(
                    formatter,
                    "Prowler report exceeds maximum size of {max_bytes} bytes"
                )
            }
            Self::Truncated => {
                formatter.write_str("Prowler report ended unexpectedly before completion")
            }
            Self::Malformed => {
                formatter.write_str("Prowler report is not a valid JSON array of finding objects")
            }
            Self::Empty => formatter.write_str("Prowler report contains no findings"),
            Self::UnsupportedVersion {
                report_version,
                supported_range,
                ..
            } => write!(
                formatter,
                "Prowler version {report_version} is not supported; supported range is {supported_range}"
            ),
            Self::UnsupportedProvider { report_provider } => write!(
                formatter,
                "Prowler provider {report_provider} is not supported; only aws reports are accepted"
            ),
            Self::AccountMismatch {
                report_account,
                expected_account,
            } => write!(
                formatter,
                "Prowler report AWS account {report_account} does not match expected AWS account {expected_account}"
            ),
            Self::SchemaMismatch { detail } => {
                write!(
                    formatter,
                    "Prowler report failed OCSF schema validation: {detail}"
                )
            }
        }
    }
}

impl std::error::Error for ParseError {}

/// Validates an AWS 12-digit account ID (`^[0-9]{12}$`).
pub fn valid_account_id(account_id: &str) -> bool {
    account_id.len() == 12 && account_id.bytes().all(|byte| byte.is_ascii_digit())
}

/// Validates an AWS Region identifier matching `aws_connector::region_shape`
/// (hyphen-separated lowercase ASCII alphanumeric segments, 2-char prefix, at least 3 segments,
/// all-digit trailing segment, at most 64 bytes).
pub fn valid_aws_region(value: &str) -> bool {
    if value.is_empty() || value.len() > 64 {
        return false;
    }
    let parts: Vec<&str> = value.split('-').collect();
    parts.len() >= 3
        && parts[0].len() == 2
        && parts.iter().all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
        && parts
            .last()
            .is_some_and(|part| part.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Validates a Prowler check identifier (`^[a-z0-9_]{1,128}$`).
pub fn valid_check_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Validates an AWS service name as emitted in `resources[0].group.name` (`^[a-z0-9_-]{1,64}$`).
pub fn valid_service_name(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
}

/// Returns `true` when `value` contains any Unicode control character or Unicode bidirectional
/// control character.
pub(crate) fn contains_control_or_bidi(value: &str) -> bool {
    value
        .chars()
        .any(crate::evidence_documents::unsafe_file_name_char)
}

/// Trims, ASCII-lowercases, sorts, and deduplicates scope items for settings storage.
pub fn normalize_scope_items<I, S>(items: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut normalized: Vec<String> = items
        .into_iter()
        .map(|item| item.as_ref().trim().to_ascii_lowercase())
        .collect();
    normalized.sort();
    normalized.dedup();
    normalized
}

/// Streams a Prowler JSON-OCSF array report from `reader`, enforcing `max_bytes`,
/// computing its exact raw SHA-256 digest, validating UTF-8 and OCSF schema per supported release,
/// enforcing AWS provider and single-account invariants, and dropping untrusted/secret fields.
pub fn parse_stream<R: Read>(
    reader: R,
    max_bytes: usize,
    expected_account: Option<&str>,
    capture_raw_bytes: bool,
) -> Result<ParsedReport, ParseError> {
    let mut reader = BoundedHashingReader::new(reader, max_bytes, capture_raw_bytes);
    let mut collector = FindingCollector::new(expected_account);

    let parse_result = {
        let mut deserializer = serde_json::Deserializer::from_reader(&mut reader);
        let seq_result = (&mut collector).deserialize(&mut deserializer);
        seq_result.and_then(|()| deserializer.end())
    };

    // Priority 0: Stream-level failures (oversized MUST beat truncated/malformed).
    if let Some(failure) = reader.failure() {
        return Err(match failure {
            StreamFailure::Oversized => ParseError::Oversized { max_bytes },
            StreamFailure::TruncatedUtf8 | StreamFailure::IoError => ParseError::Truncated,
            StreamFailure::InvalidUtf8 => ParseError::Malformed,
        });
    }

    // Priority 1: JSON syntax vs. unexpected EOF.
    if let Err(err) = parse_result {
        if err.is_eof() {
            return Err(ParseError::Truncated);
        }
        return Err(ParseError::Malformed);
    }

    // Priority 2: Steps A -> B -> C -> D domain refusal captured on first invalid element.
    if let Some(err) = collector.domain_error {
        return Err(err);
    }

    // Priority 3: Empty report `[]`.
    if collector.findings.is_empty() {
        return Err(ParseError::Empty);
    }

    let Some(release) = collector.release else {
        return Err(ParseError::Empty);
    };
    let Some(account_id) = collector.account_id else {
        return Err(ParseError::Empty);
    };
    let (Some(observed_from), Some(observed_at)) = (collector.observed_from, collector.observed_at)
    else {
        return Err(ParseError::Empty);
    };

    let (source_sha256, source_size_bytes, raw_bytes) = reader.into_digest_and_bytes();
    Ok(ParsedReport {
        source_sha256,
        source_size_bytes,
        raw_bytes,
        scanner_version: release.version,
        ocsf_schema_version: release.ocsf_version,
        account_id,
        observed_from,
        observed_at,
        passed_count: collector.passed_count,
        failed_count: collector.failed_count,
        muted_count: collector.muted_count,
        insufficient_evidence_count: collector.insufficient_evidence_count,
        findings: collector.findings,
        framework_suggestions: collector.framework_suggestions,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamFailure {
    Oversized,
    TruncatedUtf8,
    InvalidUtf8,
    IoError,
}

impl StreamFailure {
    fn to_io_error(self) -> io::Error {
        match self {
            Self::Oversized => io::Error::other("prowler report exceeds maximum byte limit"),
            Self::TruncatedUtf8 => {
                io::Error::new(io::ErrorKind::UnexpectedEof, "truncated UTF-8 sequence")
            }
            Self::InvalidUtf8 => {
                io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 sequence")
            }
            Self::IoError => io::Error::new(io::ErrorKind::UnexpectedEof, "stream read failed"),
        }
    }
}

struct BoundedHashingReader<R> {
    inner: R,
    max_bytes: usize,
    bytes_read: usize,
    hasher: Sha256,
    raw_bytes: Option<Vec<u8>>,
    staging: Vec<u8>,
    staging_pos: usize,
    staging_valid_len: usize,
    utf8_tail: [u8; 4],
    utf8_tail_len: usize,
    failure: Option<StreamFailure>,
}

impl<R> BoundedHashingReader<R> {
    fn new(inner: R, max_bytes: usize, capture_raw_bytes: bool) -> Self {
        Self {
            inner,
            max_bytes,
            bytes_read: 0,
            hasher: Sha256::new(),
            raw_bytes: capture_raw_bytes.then(Vec::new),
            staging: vec![0_u8; STREAM_CHUNK_BYTES + 4],
            staging_pos: 0,
            staging_valid_len: 0,
            utf8_tail: [0_u8; 4],
            utf8_tail_len: 0,
            failure: None,
        }
    }

    fn failure(&self) -> Option<StreamFailure> {
        self.failure
    }

    fn into_digest_and_bytes(self) -> (String, usize, Option<Vec<u8>>) {
        (
            hex_lower(self.hasher.finalize()),
            self.bytes_read,
            self.raw_bytes,
        )
    }
}

impl<R: Read> Read for BoundedHashingReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if let Some(failure) = self.failure {
            return Err(failure.to_io_error());
        }
        if out.is_empty() {
            return Ok(0);
        }
        if self.staging_pos < self.staging_valid_len {
            let count = (self.staging_valid_len - self.staging_pos).min(out.len());
            out[..count].copy_from_slice(&self.staging[self.staging_pos..self.staging_pos + count]);
            self.staging_pos += count;
            if self.staging_pos == self.staging_valid_len {
                self.staging_pos = 0;
                self.staging_valid_len = 0;
            }
            return Ok(count);
        }

        loop {
            let remaining = self.max_bytes.saturating_sub(self.bytes_read);
            let tail_len = self.utf8_tail_len;
            let to_read = remaining.saturating_add(1).min(STREAM_CHUNK_BYTES);
            self.staging[..tail_len].copy_from_slice(&self.utf8_tail[..tail_len]);

            let n = loop {
                match self
                    .inner
                    .read(&mut self.staging[tail_len..tail_len + to_read])
                {
                    Ok(n) => break n,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        self.failure = Some(StreamFailure::IoError);
                        return Err(err);
                    }
                }
            };

            if n == 0 {
                if tail_len > 0 {
                    self.failure = Some(StreamFailure::TruncatedUtf8);
                    return Err(StreamFailure::TruncatedUtf8.to_io_error());
                }
                return Ok(0);
            }

            let Some(new_total) = self.bytes_read.checked_add(n) else {
                self.failure = Some(StreamFailure::Oversized);
                return Err(StreamFailure::Oversized.to_io_error());
            };
            if new_total > self.max_bytes {
                self.failure = Some(StreamFailure::Oversized);
                return Err(StreamFailure::Oversized.to_io_error());
            }
            self.bytes_read = new_total;

            let new_bytes = &self.staging[tail_len..tail_len + n];
            self.hasher.update(new_bytes);
            if let Some(raw) = &mut self.raw_bytes {
                raw.extend_from_slice(new_bytes);
            }

            let total_len = tail_len + n;
            let valid_len = match std::str::from_utf8(&self.staging[..total_len]) {
                Ok(_) => {
                    self.utf8_tail_len = 0;
                    total_len
                }
                Err(err) => {
                    if err.error_len().is_some() {
                        self.failure = Some(StreamFailure::InvalidUtf8);
                        return Err(StreamFailure::InvalidUtf8.to_io_error());
                    }
                    let valid_up_to = err.valid_up_to();
                    let incomplete = &self.staging[valid_up_to..total_len];
                    self.utf8_tail[..incomplete.len()].copy_from_slice(incomplete);
                    self.utf8_tail_len = incomplete.len();
                    valid_up_to
                }
            };

            if valid_len == 0 {
                continue;
            }

            let count = valid_len.min(out.len());
            out[..count].copy_from_slice(&self.staging[..count]);
            if count < valid_len {
                self.staging_pos = count;
                self.staging_valid_len = valid_len;
            } else {
                self.staging_pos = 0;
                self.staging_valid_len = 0;
            }
            return Ok(count);
        }
    }
}

/// Loose allow-listed JSON-OCSF finding object deserialized one element at a time.
///
/// Untrusted and secret-bearing fields (`message`, `status_detail`, `resources[].data`,
/// arbitrary `unmapped.*`, and non-SOC2/ISO27001/GDPR compliance keys) are skipped via
/// `serde::de::IgnoredAny` during streaming and never retained; `resources[1..]` are
/// shape-checked during streaming without being retained.
#[derive(Debug, Default, Deserialize)]
pub struct RawOcsfElement {
    #[serde(default)]
    pub(crate) class_uid: Option<Value>,
    #[serde(default)]
    pub(crate) type_uid: Option<Value>,
    #[serde(default)]
    pub(crate) category_uid: Option<Value>,
    #[serde(default)]
    pub(crate) activity_id: Option<Value>,
    #[serde(default)]
    pub(crate) status: Option<Value>,
    #[serde(default)]
    pub(crate) status_id: Option<Value>,
    #[serde(default)]
    pub(crate) status_code: Option<Value>,
    #[serde(default)]
    pub(crate) time: Option<Value>,
    #[serde(default)]
    pub(crate) cloud: LooseMap<RawCloud>,
    #[serde(default)]
    pub(crate) metadata: LooseMap<RawMetadata>,
    #[serde(default)]
    pub(crate) finding_info: LooseMap<RawFindingInfo>,
    #[serde(default)]
    pub(crate) resources: LooseResources,
    #[serde(default)]
    pub(crate) unmapped: LooseMap<RawUnmapped>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct RawCloud {
    #[serde(default)]
    pub(crate) provider: Option<Value>,
    #[serde(default)]
    pub(crate) region: Option<Value>,
    #[serde(default)]
    pub(crate) account: LooseMap<RawAccount>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct RawAccount {
    #[serde(default)]
    pub(crate) uid: Option<Value>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct RawMetadata {
    #[serde(default)]
    pub(crate) version: Option<Value>,
    #[serde(default)]
    pub(crate) event_code: Option<Value>,
    #[serde(default)]
    pub(crate) profiles: Option<Value>,
    #[serde(default)]
    pub(crate) product: LooseMap<RawProduct>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct RawProduct {
    #[serde(default)]
    pub(crate) uid: Option<Value>,
    #[serde(default)]
    pub(crate) version: Option<Value>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct RawFindingInfo {
    #[serde(default)]
    pub(crate) uid: Option<Value>,
    #[serde(default)]
    pub(crate) title: Option<Value>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct RawResource {
    #[serde(default)]
    pub(crate) uid: Option<Value>,
    #[serde(default)]
    pub(crate) region: Option<Value>,
    #[serde(rename = "type", default)]
    pub(crate) resource_type: Option<Value>,
    #[serde(default)]
    pub(crate) group: LooseMap<RawResourceGroup>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct RawExtraResource {
    #[serde(default)]
    pub(crate) uid: Option<Value>,
    #[serde(default)]
    pub(crate) region: Option<Value>,
    #[serde(rename = "type", default)]
    pub(crate) resource_type: Option<Value>,
    #[serde(default)]
    pub(crate) group: Option<LooseMap<RawResourceGroup>>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct RawResourceGroup {
    #[serde(default)]
    pub(crate) name: Option<Value>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct RawUnmapped {
    #[serde(default)]
    pub(crate) provider: Option<Value>,
    #[serde(default)]
    pub(crate) compliance: LooseMap<RawCompliance>,
}

#[derive(Debug, Default)]
pub struct RawCompliance {
    pub tags: Vec<catalog::NormalizedFrameworkTag>,
    pub invalid_text: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    pub tracked_key_count: usize,
}

impl<'de> Deserialize<'de> for RawCompliance {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ComplianceVisitor;

        impl<'de> Visitor<'de> for ComplianceVisitor {
            type Value = RawCompliance;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a compliance framework map")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut seen_keys = HashSet::new();
                let mut seen_targets = HashSet::new();
                let mut tags = Vec::new();
                let mut invalid_text = None;

                while let Some(key) = map.next_key::<String>()? {
                    if contains_control_or_bidi(&key) {
                        if !seen_keys.insert(key) {
                            return Err(serde::de::Error::custom(
                                "duplicate key in unmapped.compliance",
                            ));
                        }
                        if invalid_text.is_none() {
                            invalid_text = Some(
                                "framework key must not contain control or bidirectional characters"
                                    .to_owned(),
                            );
                        }
                        let _ = map.next_value::<IgnoredAny>()?;
                        continue;
                    }
                    if catalog::classify_framework_key(&key).is_some() {
                        if seen_keys.contains(&key) {
                            return Err(serde::de::Error::custom(
                                "duplicate key in unmapped.compliance",
                            ));
                        }
                        map.next_value_seed(ComplianceCodesSeed {
                            framework_key: &key,
                            seen_targets: &mut seen_targets,
                            tags: &mut tags,
                            invalid_text: &mut invalid_text,
                        })?;
                        seen_keys.insert(key);
                    } else {
                        let _ = map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(RawCompliance {
                    tags,
                    invalid_text,
                    #[cfg(any(test, feature = "test-support"))]
                    tracked_key_count: seen_keys.len(),
                })
            }
        }

        deserializer.deserialize_map(ComplianceVisitor)
    }
}

struct ComplianceCodesSeed<'a> {
    framework_key: &'a str,
    seen_targets: &'a mut HashSet<(FrameworkTagKind, String)>,
    tags: &'a mut Vec<catalog::NormalizedFrameworkTag>,
    invalid_text: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for ComplianceCodesSeed<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ComplianceCodesSeed<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(())
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut elem = ComplianceCodeElementSeed {
            framework_key: self.framework_key,
            seen_targets: self.seen_targets,
            tags: self.tags,
            invalid_text: self.invalid_text,
        };
        while seq.next_element_seed(&mut elem)?.is_some() {}
        Ok(())
    }
}

struct ComplianceCodeElementSeed<'a> {
    framework_key: &'a str,
    seen_targets: &'a mut HashSet<(FrameworkTagKind, String)>,
    tags: &'a mut Vec<catalog::NormalizedFrameworkTag>,
    invalid_text: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for &mut ComplianceCodeElementSeed<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for &mut ComplianceCodeElementSeed<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        if contains_control_or_bidi(value) {
            if self.invalid_text.is_none() {
                *self.invalid_text = Some(
                    "requirement code must not contain control or bidirectional characters"
                        .to_owned(),
                );
            }
            return Ok(());
        }
        if let Some(tag) = catalog::normalize_framework_tag(self.framework_key, value)
            && self
                .seen_targets
                .insert((tag.framework, tag.suggested_requirement_identifier.clone()))
        {
            self.tags.push(tag);
        }
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(())
    }
}

/// Deserializes an expected nested JSON object without aborting on type mismatches, so
/// Step A version validation always runs before per-version schema checks.
#[derive(Debug, Default)]
pub(crate) enum LooseMap<T> {
    #[default]
    Other,
    Value(T),
}

impl<'de, T> Deserialize<'de> for LooseMap<T>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct LooseMapVisitor<T>(PhantomData<T>);

        impl<'de, T> Visitor<'de> for LooseMapVisitor<T>
        where
            T: Deserialize<'de>,
        {
            type Value = LooseMap<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
                Ok(LooseMap::Other)
            }

            fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
                Ok(LooseMap::Other)
            }

            fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
                Ok(LooseMap::Other)
            }

            fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
                Ok(LooseMap::Other)
            }

            fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
                Ok(LooseMap::Other)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LooseMap::Other)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(LooseMap::Other)
            }

            fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let value = T::deserialize(MapAccessDeserializer::new(map))?;
                Ok(LooseMap::Value(value))
            }
        }

        deserializer.deserialize_any(LooseMapVisitor(PhantomData))
    }
}

/// Deserializes `resources` loosely, retaining only `resources[0]` (without its `data` blob)
/// while shape-checking every additional element `resources[1..]` without retaining them.
#[derive(Debug, Default)]
pub(crate) enum LooseResources {
    #[default]
    Other,
    Array {
        first: Option<LooseMap<RawResource>>,
        invalid_extra: Option<versions::SchemaViolation>,
    },
}

impl<'de> Deserialize<'de> for LooseResources {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct LooseResourcesVisitor;

        impl<'de> Visitor<'de> for LooseResourcesVisitor {
            type Value = LooseResources;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
                Ok(LooseResources::Other)
            }

            fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
                Ok(LooseResources::Other)
            }

            fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
                Ok(LooseResources::Other)
            }

            fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
                Ok(LooseResources::Other)
            }

            fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
                Ok(LooseResources::Other)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LooseResources::Other)
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(LooseResources::Other)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let Some(first) = seq.next_element::<LooseMap<RawResource>>()? else {
                    return Ok(LooseResources::Array {
                        first: None,
                        invalid_extra: None,
                    });
                };
                let mut invalid_extra = None;
                let mut index: usize = 1;
                while let Some(extra) = seq.next_element::<LooseMap<RawExtraResource>>()? {
                    if invalid_extra.is_none()
                        && let Err(violation) = versions::validate_extra_resource(index, &extra)
                    {
                        invalid_extra = Some(violation);
                    }
                    index = index.saturating_add(1);
                }
                Ok(LooseResources::Array {
                    first: Some(first),
                    invalid_extra,
                })
            }
        }

        deserializer.deserialize_any(LooseResourcesVisitor)
    }
}

#[derive(Hash, PartialEq, Eq)]
struct SuggestionKey {
    framework: FrameworkTagKind,
    suggested_requirement_identifier: String,
}

struct FindingCollector<'a> {
    expected_account: Option<&'a str>,
    release: Option<&'static SupportedRelease>,
    account_id: Option<String>,
    observed_from: Option<DateTime<Utc>>,
    observed_at: Option<DateTime<Utc>>,
    passed_count: usize,
    failed_count: usize,
    muted_count: usize,
    insufficient_evidence_count: usize,
    findings: Vec<ParsedFinding>,
    framework_suggestions: Vec<ParsedFrameworkSuggestion>,
    suggestion_index: HashMap<SuggestionKey, usize>,
    suggestion_seen_checks: Vec<HashSet<usize>>,
    check_id_intern: HashMap<String, usize>,
    domain_error: Option<ParseError>,
}

impl<'a> FindingCollector<'a> {
    fn new(expected_account: Option<&'a str>) -> Self {
        Self {
            expected_account,
            release: None,
            account_id: None,
            observed_from: None,
            observed_at: None,
            passed_count: 0,
            failed_count: 0,
            muted_count: 0,
            insufficient_evidence_count: 0,
            findings: Vec::new(),
            framework_suggestions: Vec::new(),
            suggestion_index: HashMap::new(),
            suggestion_seen_checks: Vec::new(),
            check_id_intern: HashMap::new(),
            domain_error: None,
        }
    }

    fn ingest(&mut self, element: RawOcsfElement) -> Result<(), ParseError> {
        // Step A — Scanner version check (runs before OCSF 1.5.0 schema checks).
        let report_version = match &element.metadata {
            LooseMap::Value(meta) => match &meta.product {
                LooseMap::Value(product) => product.version.as_ref().and_then(Value::as_str),
                LooseMap::Other => None,
            },
            LooseMap::Other => None,
        };
        let Some(report_version) = report_version else {
            return Err(ParseError::SchemaMismatch {
                detail: "metadata.product.version: must be a non-empty string".to_owned(),
            });
        };
        if report_version.trim().is_empty()
            || contains_control_or_bidi(report_version)
            || report_version.chars().count() > 64
        {
            return Err(ParseError::SchemaMismatch {
                detail: "metadata.product.version: must be a valid version string".to_owned(),
            });
        }
        let Some(release) = versions::find_release(report_version) else {
            return Err(ParseError::UnsupportedVersion {
                report_version: report_version.to_owned(),
                supported_range: versions::SUPPORTED_VERSION_RANGE,
                supported_versions: versions::supported_versions(),
            });
        };
        if let Some(previous) = self.release {
            if previous.version != release.version {
                return Err(ParseError::SchemaMismatch {
                    detail: format!(
                        "metadata.product.version: mixed Prowler versions in one report ({} and {})",
                        previous.version, release.version
                    ),
                });
            }
        } else {
            self.release = Some(release);
        }

        // Step B — Cloud provider check (falling back to `unmapped.provider` when `cloud.provider`
        // is absent, as in Prowler Kubernetes JSON-OCSF reports that omit `cloud`).
        let cloud_provider = match &element.cloud {
            LooseMap::Value(cloud) => match &cloud.provider {
                None | Some(Value::Null) => None,
                Some(value) => Some(value),
            },
            LooseMap::Other => None,
        };
        let report_provider = match cloud_provider {
            Some(value) => value.as_str(),
            None => match &element.unmapped {
                LooseMap::Value(unmapped) => unmapped.provider.as_ref().and_then(Value::as_str),
                LooseMap::Other => None,
            },
        };
        let Some(report_provider) = report_provider else {
            return Err(ParseError::SchemaMismatch {
                detail: "cloud.provider: must be a non-empty string".to_owned(),
            });
        };
        if report_provider.trim().is_empty()
            || contains_control_or_bidi(report_provider)
            || report_provider.chars().count() > 64
        {
            return Err(ParseError::SchemaMismatch {
                detail: "cloud.provider: must be a valid provider string".to_owned(),
            });
        }
        if report_provider != "aws" {
            return Err(ParseError::UnsupportedProvider {
                report_provider: report_provider.to_owned(),
            });
        }

        // Step C — Per-release OCSF 1.5.0 schema validation.
        (release.validate_finding)(&element).map_err(|violation| ParseError::SchemaMismatch {
            detail: violation.to_string(),
        })?;

        let region = versions::resolve_finding_region(&element)
            .map_err(|violation| ParseError::SchemaMismatch {
                detail: violation.to_string(),
            })?
            .to_owned();

        let LooseMap::Value(cloud) = &element.cloud else {
            return Err(ParseError::SchemaMismatch {
                detail: "cloud: must be an object".to_owned(),
            });
        };
        let LooseMap::Value(account) = &cloud.account else {
            return Err(ParseError::SchemaMismatch {
                detail: "cloud.account: must be an object".to_owned(),
            });
        };
        let Some(report_account) = account.uid.as_ref().and_then(Value::as_str) else {
            return Err(ParseError::SchemaMismatch {
                detail: "cloud.account.uid: must be a 12-digit AWS account ID".to_owned(),
            });
        };

        let LooseMap::Value(metadata) = &element.metadata else {
            return Err(ParseError::SchemaMismatch {
                detail: "metadata: must be an object".to_owned(),
            });
        };
        let Some(prowler_check_id) = metadata.event_code.as_ref().and_then(Value::as_str) else {
            return Err(ParseError::SchemaMismatch {
                detail: "metadata.event_code: must be a string".to_owned(),
            });
        };

        let LooseMap::Value(finding_info) = &element.finding_info else {
            return Err(ParseError::SchemaMismatch {
                detail: "finding_info: must be an object".to_owned(),
            });
        };
        let Some(finding_uid) = finding_info.uid.as_ref().and_then(Value::as_str) else {
            return Err(ParseError::SchemaMismatch {
                detail: "finding_info.uid: must be a string".to_owned(),
            });
        };
        let Some(check_title) = finding_info.title.as_ref().and_then(Value::as_str) else {
            return Err(ParseError::SchemaMismatch {
                detail: "finding_info.title: must be a string".to_owned(),
            });
        };

        let LooseResources::Array {
            first: Some(LooseMap::Value(resource)),
            ..
        } = &element.resources
        else {
            return Err(ParseError::SchemaMismatch {
                detail: "resources[0]: must be an object".to_owned(),
            });
        };
        let Some(resource_id) = resource.uid.as_ref().and_then(Value::as_str) else {
            return Err(ParseError::SchemaMismatch {
                detail: "resources[0].uid: must be a string".to_owned(),
            });
        };
        let LooseMap::Value(group) = &resource.group else {
            return Err(ParseError::SchemaMismatch {
                detail: "resources[0].group: must be an object".to_owned(),
            });
        };
        let Some(service) = group.name.as_ref().and_then(Value::as_str) else {
            return Err(ParseError::SchemaMismatch {
                detail: "resources[0].group.name: must be a string".to_owned(),
            });
        };
        let resource_type = resource
            .resource_type
            .as_ref()
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);

        // Step D — Single-account & expected-account enforcement via `cloud.account.uid`.
        // Resource ARN account segments are intentionally not checked because AWS Organizations
        // member-account scans legitimately reference organization-owned and shared resources in
        // other accounts.
        match self.expected_account {
            Some(expected) => {
                if report_account != expected {
                    return Err(ParseError::AccountMismatch {
                        report_account: report_account.to_owned(),
                        expected_account: expected.to_owned(),
                    });
                }
                if self.account_id.is_none() {
                    self.account_id = Some(expected.to_owned());
                }
            }
            None => {
                if let Some(first_account) = self.account_id.as_deref() {
                    if report_account != first_account {
                        return Err(ParseError::AccountMismatch {
                            report_account: report_account.to_owned(),
                            expected_account: first_account.to_owned(),
                        });
                    }
                } else {
                    self.account_id = Some(report_account.to_owned());
                }
            }
        }

        let Some(epoch_seconds) = element.time.as_ref().and_then(Value::as_i64) else {
            return Err(ParseError::SchemaMismatch {
                detail: "time: must be an integer Unix epoch timestamp".to_owned(),
            });
        };
        let Some(observed_at) = DateTime::from_timestamp(epoch_seconds, 0) else {
            return Err(ParseError::SchemaMismatch {
                detail: "time: invalid Unix epoch timestamp".to_owned(),
            });
        };
        let Some(status_id) = element.status_id.as_ref().and_then(Value::as_i64) else {
            return Err(ParseError::SchemaMismatch {
                detail: "status_id: must be 1 or 3".to_owned(),
            });
        };
        let Some(raw_status_code) = element.status_code.as_ref().and_then(Value::as_str) else {
            return Err(ParseError::SchemaMismatch {
                detail: "status_code: must be a string".to_owned(),
            });
        };

        let scanner_suppressed = status_id == 3;
        let reported_verdict = if scanner_suppressed {
            match raw_status_code {
                "PASS" => ReportedVerdict::Pass,
                "FAIL" | "MUTED" => ReportedVerdict::Fail,
                "MANUAL" => ReportedVerdict::InsufficientEvidence,
                _ => {
                    return Err(ParseError::SchemaMismatch {
                        detail: "status_code: unsupported suppressed status_code".to_owned(),
                    });
                }
            }
        } else {
            match raw_status_code {
                "PASS" => ReportedVerdict::Pass,
                "FAIL" => ReportedVerdict::Fail,
                "MANUAL" => ReportedVerdict::InsufficientEvidence,
                _ => {
                    return Err(ParseError::SchemaMismatch {
                        detail: "status_code: unsupported unmuted status_code".to_owned(),
                    });
                }
            }
        };
        let suppression_note = scanner_suppressed.then(|| suppression_note_for(raw_status_code));

        match reported_verdict {
            ReportedVerdict::Pass => {
                self.passed_count =
                    self.passed_count
                        .checked_add(1)
                        .ok_or_else(|| ParseError::SchemaMismatch {
                            detail: "passed finding count overflow".to_owned(),
                        })?;
            }
            ReportedVerdict::Fail => {
                self.failed_count =
                    self.failed_count
                        .checked_add(1)
                        .ok_or_else(|| ParseError::SchemaMismatch {
                            detail: "failed finding count overflow".to_owned(),
                        })?;
            }
            ReportedVerdict::InsufficientEvidence => {
                self.insufficient_evidence_count = self
                    .insufficient_evidence_count
                    .checked_add(1)
                    .ok_or_else(|| ParseError::SchemaMismatch {
                        detail: "insufficient evidence finding count overflow".to_owned(),
                    })?;
            }
        }
        if scanner_suppressed {
            self.muted_count =
                self.muted_count
                    .checked_add(1)
                    .ok_or_else(|| ParseError::SchemaMismatch {
                        detail: "muted finding count overflow".to_owned(),
                    })?;
        }

        self.observed_from = Some(match self.observed_from {
            Some(current) => current.min(observed_at),
            None => observed_at,
        });
        self.observed_at = Some(match self.observed_at {
            Some(current) => current.max(observed_at),
            None => observed_at,
        });

        let catalog_entry = catalog::find_check(prowler_check_id);
        let finding_index = self.findings.len();
        self.findings.push(ParsedFinding {
            finding_index,
            finding_uid: finding_uid.trim().to_owned(),
            prowler_check_id: prowler_check_id.to_owned(),
            catalog_rule_id: catalog_entry.and_then(|entry| entry.catalog_rule_id),
            catalog_rule_version: catalog_entry.and_then(|entry| entry.catalog_rule_version),
            region,
            service: service.to_owned(),
            resource_id: resource_id.trim().to_owned(),
            resource_type,
            check_title: check_title.trim().to_owned(),
            observed_at,
            raw_status_code: raw_status_code.to_owned(),
            scanner_suppressed,
            suppression_note,
            reported_verdict,
        });

        if let LooseMap::Value(unmapped) = element.unmapped
            && let LooseMap::Value(compliance) = unmapped.compliance
            && !compliance.tags.is_empty()
        {
            let check_intern_id = match self.check_id_intern.get(prowler_check_id) {
                Some(&id) => id,
                None => {
                    let id = self.check_id_intern.len();
                    self.check_id_intern.insert(prowler_check_id.to_owned(), id);
                    id
                }
            };
            for tag in compliance.tags {
                let key = SuggestionKey {
                    framework: tag.framework,
                    suggested_requirement_identifier: tag.suggested_requirement_identifier.clone(),
                };
                if let Some(&idx) = self.suggestion_index.get(&key) {
                    if self.suggestion_seen_checks[idx].insert(check_intern_id) {
                        self.framework_suggestions[idx]
                            .prowler_check_ids
                            .push(prowler_check_id.to_owned());
                    }
                } else {
                    let idx = self.framework_suggestions.len();
                    self.suggestion_index.insert(key, idx);
                    let mut seen_checks = HashSet::new();
                    seen_checks.insert(check_intern_id);
                    self.suggestion_seen_checks.push(seen_checks);
                    self.framework_suggestions.push(ParsedFrameworkSuggestion {
                        prowler_check_ids: vec![prowler_check_id.to_owned()],
                        framework: tag.framework,
                        source_framework_key: tag.source_framework_key,
                        source_requirement_code: tag.source_requirement_code,
                        suggested_pack_framework: tag.suggested_pack_framework,
                        suggested_pack_edition: tag.suggested_pack_edition,
                        suggested_requirement_identifier: tag.suggested_requirement_identifier,
                    });
                }
            }
        }

        Ok(())
    }
}

struct MapOnlyElement(RawOcsfElement);

impl<'de> Deserialize<'de> for MapOnlyElement {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct MapOnlyElementVisitor;

        impl<'de> Visitor<'de> for MapOnlyElementVisitor {
            type Value = MapOnlyElement;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object representing one Prowler OCSF finding")
            }

            fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let element = RawOcsfElement::deserialize(MapAccessDeserializer::new(map))?;
                Ok(MapOnlyElement(element))
            }
        }

        deserializer.deserialize_map(MapOnlyElementVisitor)
    }
}

impl<'de> DeserializeSeed<'de> for &mut FindingCollector<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for &mut FindingCollector<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON array of Prowler OCSF finding objects")
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        loop {
            if self.domain_error.is_some() {
                if seq.next_element::<IgnoredAny>()?.is_none() {
                    break;
                }
                continue;
            }
            let Some(MapOnlyElement(element)) = seq.next_element::<MapOnlyElement>()? else {
                break;
            };
            if let Err(err) = self.ingest(element) {
                self.domain_error = Some(err);
            }
        }
        Ok(())
    }
}
