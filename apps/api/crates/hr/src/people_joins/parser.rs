//! Strict zero-PII CSV and structured-record parsers for pre-employment screening and training
//! completion imports.
//!
//! Every unwhitelisted CSV column (for example `personal_email`, `full_name`, `ssn`, `dob`,
//! `home_address`, `report_url`, `report_pdf`, `criminal_history`, `notes`) is discarded
//! immediately during row decode and never retained in memory, PostgreSQL, logs, errors, or
//! receipts. Parse errors return only structural codes and 1-based row numbers — never raw cell
//! values.

use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use crate::{hr_roster::PersonScreening, limits, training_roster::TrainingStatus};

/// Supported sources for pre-employment screening imports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PeopleJoinsScreeningSourceKind)]
pub enum ScreeningSourceKind {
    ScreeningCsv,
    HrisFields,
}

impl ScreeningSourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ScreeningCsv => "screening_csv",
            Self::HrisFields => "hris_fields",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "screening_csv" => Some(Self::ScreeningCsv),
            "hris_fields" => Some(Self::HrisFields),
            _ => None,
        }
    }
}

/// Supported sources for security awareness training completion imports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PeopleJoinsTrainingSourceKind)]
pub enum TrainingSourceKind {
    Knowbe4Csv,
    HrisTrainingCsv,
    HrisFields,
}

impl TrainingSourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Knowbe4Csv => "knowbe4_csv",
            Self::HrisTrainingCsv => "hris_training_csv",
            Self::HrisFields => "hris_fields",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "knowbe4_csv" => Some(Self::Knowbe4Csv),
            "hris_training_csv" => Some(Self::HrisTrainingCsv),
            "hris_fields" => Some(Self::HrisFields),
            _ => None,
        }
    }
}

/// Normalized screening completion state. Never stores raw unrecognized text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PeopleJoinsScreeningStatus)]
pub enum ScreeningStatus {
    Completed,
    Pending,
    Unknown,
}

/// Sentinel written into scrubbed `hr_roster::PersonScreening.status` fields when an HRIS
/// screening payload fails sanitization before entering a persisted `people_joins_runs.receipt`.
pub const INVALID_HRIS_SCREENING_SENTINEL: &str = "__invalid_hris_screening__";

/// Sanitized representation of an HRIS `hr_roster::PersonScreening` payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SanitizedHrisScreening {
    pub record_id: Option<String>,
    pub status: ScreeningStatus,
    pub outcome_category: Option<String>,
    pub completed_on: Option<NaiveDate>,
}

/// One sanitized pre-employment screening record. Holds only whitelisted match keys, opaque check
/// identifier, normalized status, outcome category token, and completion calendar date.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PeopleJoinsScreeningRecord)]
pub struct ScreeningRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_id: Option<String>,
    pub status: ScreeningStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_on: Option<NaiveDate>,
}

/// Unvalidated structured screening record accepted by `POST /api/people-joins/screening-imports`.
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PeopleJoinsRawScreeningRecord)]
pub struct RawScreeningRecord {
    pub work_email: Option<String>,
    pub candidate_id: Option<String>,
    pub person_id: Option<String>,
    pub record_id: Option<String>,
    pub status: String,
    pub outcome_category: Option<String>,
    pub completed_on: Option<String>,
}

/// One sanitized training completion record imported from a manual CSV or HRIS fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PeopleJoinsTrainingRecord)]
pub struct TrainingImportRecord {
    pub work_email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_name: Option<String>,
    pub status: TrainingStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_on: Option<NaiveDate>,
}

/// Unvalidated structured training record accepted by `POST /api/people-joins/training-imports`.
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PeopleJoinsRawTrainingRecord)]
pub struct RawTrainingRecord {
    pub work_email: String,
    pub record_id: Option<String>,
    pub content_name: Option<String>,
    pub status: String,
    pub completed_on: Option<String>,
}

/// Structural parse failure. Carries only a machine-readable reason code and 1-based row number —
/// never raw cell values or CSV fragments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(tag = "reason", rename_all = "snake_case")]
#[schema(as = PeopleJoinsImportErrorReason)]
pub enum ImportParseError {
    Empty,
    PayloadTooLarge,
    InvalidUtf8,
    MalformedCsv { row: usize },
    RaggedRow { row: usize },
    MissingRequiredHeaders,
    DuplicateHeader,
    InvalidRow { row: usize },
    InvalidEmail { row: usize },
    InvalidDate { row: usize },
    InvalidRecordId { row: usize },
    ControlCharacters { row: usize },
    FieldTooLong { row: usize },
}

/// Sanitized parse output ready for storage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedImport<T> {
    pub records: Vec<T>,
    pub source_sha256: String,
}

/// Lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("{digest:x}")
}

fn normalize_header(raw: &str) -> String {
    raw.trim_start_matches('\u{feff}')
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|ch| if ch == ' ' || ch == '-' { '_' } else { ch })
        .collect()
}

fn has_control_chars(value: &str) -> bool {
    value.chars().any(char::is_control)
}

const DISALLOWED_URI_SCHEMES: &[&str] = &[
    "http:",
    "https:",
    "ftp:",
    "ftps:",
    "sftp:",
    "file:",
    "data:",
    "blob:",
    "javascript:",
    "vbscript:",
    "mailto:",
    "tel:",
    "ws:",
    "wss:",
    "ssh:",
    "git:",
    "s3:",
    "gs:",
    "gcs:",
    "az:",
    "abfs:",
    "abfss:",
    "smb:",
    "nfs:",
    "ldap:",
    "ldaps:",
    "urn:",
    "about:",
    "chrome:",
    "view-source:",
    "filesystem:",
];

fn has_disallowed_scheme_prefix(token: &str) -> bool {
    DISALLOWED_URI_SCHEMES.iter().any(|scheme| {
        token
            .strip_prefix(scheme)
            .is_some_and(|rest| !rest.is_empty())
    })
}

fn is_www_token(token: &str) -> bool {
    let host = token.split(['?', '#']).next().unwrap_or(token);
    host.strip_prefix("www.")
        .is_some_and(|rest| !rest.is_empty() && !host.contains('@'))
}

fn is_dot_separated_domain(raw: &str) -> bool {
    let host = match raw.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => raw,
    };
    if host.is_empty() || host.contains('@') {
        return false;
    }
    let mut count = 0usize;
    let mut last_label = "";
    let mut all_ipv4_octets = true;
    for label in host.split('.') {
        if !valid_hostname_label(label) {
            return false;
        }
        if label.parse::<u8>().is_err() {
            all_ipv4_octets = false;
        }
        last_label = label;
        count += 1;
    }
    count >= 2
        && (last_label.bytes().any(|byte| byte.is_ascii_alphabetic())
            || (count == 4 && all_ipv4_octets))
}

fn token_looks_like_url(token: &str) -> bool {
    if has_disallowed_scheme_prefix(token) || is_www_token(token) {
        return true;
    }
    if let Some(pos) = token.find(['?', '#'])
        && is_dot_separated_domain(&token[..pos])
    {
        return true;
    }
    let before_query = token.split(['?', '#']).next().unwrap_or(token);
    if let Some((lhs, _)) = before_query.split_once('=') {
        let rhs_with_query = &token[lhs.len() + 1..];
        if !rhs_with_query.is_empty()
            && (has_disallowed_scheme_prefix(rhs_with_query)
                || is_www_token(rhs_with_query)
                || rhs_with_query
                    .find(['?', '#'])
                    .is_some_and(|pos| is_dot_separated_domain(&rhs_with_query[..pos])))
        {
            return true;
        }
    }
    false
}

/// Returns `true` when `value` resembles a URL, storage/browser URI, or file path, while
/// preserving valid multi-HR namespaced identifiers such as `bamboohr:1`, `deel:1`, and
/// `rippling:42`, as well as ordinary labels like `"Security: Part 1"`.
pub(crate) fn looks_like_url_or_path(value: &str) -> bool {
    if value.contains('/') || value.contains('\\') {
        return true;
    }
    let lower = value.to_ascii_lowercase();
    for ws_token in lower.split_whitespace() {
        let candidate = ws_token
            .trim_start_matches(['(', '[', '{', '<', '"', '\''])
            .trim_end_matches([')', ']', '}', '>', '"', '\'']);
        if candidate.is_empty() {
            continue;
        }
        if token_looks_like_url(candidate) {
            return true;
        }
        if candidate.contains([',', ';']) {
            for piece in candidate.split([',', ';']) {
                let piece = piece
                    .trim_start_matches(['(', '[', '{', '<', '"', '\''])
                    .trim_end_matches([')', ']', '}', '>', '"', '\'']);
                if !piece.is_empty() && token_looks_like_url(piece) {
                    return true;
                }
            }
        }
    }
    false
}

fn valid_hostname_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// Strict RFC-like work email check (`<= limits::EMAIL_MAX`, no URLs, path/query/scheme
/// delimiters, whitespace, or control characters, and valid ASCII hostname labels).
pub fn valid_work_email(value: &str) -> bool {
    if has_control_chars(value) {
        return false;
    }
    let trimmed = value.trim();
    if trimmed.len() < 3 || trimmed.len() > limits::EMAIL_MAX {
        return false;
    }
    if looks_like_url_or_path(trimmed) {
        return false;
    }
    if trimmed.chars().any(|ch| {
        ch.is_control() || ch.is_whitespace() || matches!(ch, '/' | ':' | '?' | '#' | '\\')
    }) {
        return false;
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return false;
    }
    let mut label_count = 0usize;
    for label in domain.split('.') {
        if !valid_hostname_label(label) {
            return false;
        }
        label_count += 1;
    }
    label_count >= 2
}

fn normalize_optional_email(
    raw: Option<&str>,
    row: usize,
) -> Result<Option<String>, ImportParseError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if has_control_chars(raw) {
        return Err(ImportParseError::ControlCharacters { row });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !valid_work_email(trimmed) {
        return Err(ImportParseError::InvalidEmail { row });
    }
    Ok(Some(trimmed.to_ascii_lowercase()))
}

fn normalize_optional_text(
    raw: Option<&str>,
    max_len: usize,
    row: usize,
) -> Result<Option<String>, ImportParseError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if has_control_chars(raw) {
        return Err(ImportParseError::ControlCharacters { row });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > max_len {
        return Err(ImportParseError::FieldTooLong { row });
    }
    Ok(Some(trimmed.to_owned()))
}

fn normalize_optional_id(
    raw: Option<&str>,
    max_len: usize,
    row: usize,
) -> Result<Option<String>, ImportParseError> {
    let Some(value) = normalize_optional_text(raw, max_len, row)? else {
        return Ok(None);
    };
    if looks_like_url_or_path(&value) {
        return Err(ImportParseError::InvalidRow { row });
    }
    Ok(Some(value))
}

fn normalize_optional_record_id(
    raw: Option<&str>,
    row: usize,
) -> Result<Option<String>, ImportParseError> {
    let Some(value) = normalize_optional_text(raw, limits::TITLE_MAX, row)? else {
        return Ok(None);
    };
    if looks_like_url_or_path(&value) {
        return Err(ImportParseError::InvalidRecordId { row });
    }
    Ok(Some(value))
}

fn normalize_optional_outcome(
    raw: Option<&str>,
    row: usize,
) -> Result<Option<String>, ImportParseError> {
    let Some(value) = normalize_optional_id(raw, limits::ID_MAX, row)? else {
        return Ok(None);
    };
    Ok(Some(value.to_ascii_lowercase()))
}

fn parse_date(raw: Option<&str>, row: usize) -> Result<Option<NaiveDate>, ImportParseError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if has_control_chars(raw) {
        return Err(ImportParseError::ControlCharacters { row });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        let date = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d")
            .map_err(|_| ImportParseError::InvalidDate { row })?;
        if !(1900..=9999).contains(&date.year()) {
            return Err(ImportParseError::InvalidDate { row });
        }
        return Ok(Some(date));
    }
    let dt = DateTime::parse_from_rfc3339(trimmed)
        .map_err(|_| ImportParseError::InvalidDate { row })?
        .with_timezone(&Utc);
    let date = dt.date_naive();
    if !(1900..=9999).contains(&date.year()) {
        return Err(ImportParseError::InvalidDate { row });
    }
    Ok(Some(date))
}

fn normalize_screening_status(raw: &str, row: usize) -> Result<ScreeningStatus, ImportParseError> {
    if has_control_chars(raw) {
        return Err(ImportParseError::ControlCharacters { row });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ImportParseError::InvalidRow { row });
    }
    if trimmed.chars().count() > limits::ID_MAX {
        return Err(ImportParseError::FieldTooLong { row });
    }
    if looks_like_url_or_path(trimmed) {
        return Err(ImportParseError::InvalidRow { row });
    }
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "complete" | "completed" | "finished" => Ok(ScreeningStatus::Completed),
        "pending" | "in_progress" | "in progress" | "processing" | "queued" | "invited" => {
            Ok(ScreeningStatus::Pending)
        }
        _ => Ok(ScreeningStatus::Unknown),
    }
}

/// Normalizes a screening status string from HRIS `hr_roster::PersonScreening` fields.
pub fn normalize_hris_screening_status(raw: &str) -> ScreeningStatus {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "complete" | "completed" | "finished" => ScreeningStatus::Completed,
        "pending" | "in_progress" | "in progress" | "processing" | "queued" | "invited" => {
            ScreeningStatus::Pending
        }
        _ => ScreeningStatus::Unknown,
    }
}

/// Validates and sanitizes an HRIS [`PersonScreening`] payload, rejecting control characters,
/// oversized fields, URLs/file paths, out-of-range dates, and [`INVALID_HRIS_SCREENING_SENTINEL`].
pub(crate) fn sanitize_hris_screening(raw: &PersonScreening) -> Option<SanitizedHrisScreening> {
    if has_control_chars(&raw.status) {
        return None;
    }
    let status_trimmed = raw.status.trim();
    if status_trimmed.is_empty()
        || status_trimmed.chars().count() > limits::ID_MAX
        || status_trimmed.eq_ignore_ascii_case(INVALID_HRIS_SCREENING_SENTINEL)
        || looks_like_url_or_path(status_trimmed)
    {
        return None;
    }

    let record_id = match raw.record_id.as_deref() {
        None => None,
        Some(raw_id) => {
            if has_control_chars(raw_id) {
                return None;
            }
            let trimmed = raw_id.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.chars().count() > limits::TITLE_MAX
                || trimmed.eq_ignore_ascii_case(INVALID_HRIS_SCREENING_SENTINEL)
                || looks_like_url_or_path(trimmed)
            {
                return None;
            } else {
                Some(trimmed.to_owned())
            }
        }
    };

    let outcome_category = match raw.outcome_category.as_deref() {
        None => None,
        Some(raw_outcome) => {
            if has_control_chars(raw_outcome) {
                return None;
            }
            let trimmed = raw_outcome.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.chars().count() > limits::ID_MAX
                || trimmed.eq_ignore_ascii_case(INVALID_HRIS_SCREENING_SENTINEL)
                || looks_like_url_or_path(trimmed)
            {
                return None;
            } else {
                Some(trimmed.to_ascii_lowercase())
            }
        }
    };

    if let Some(date) = raw.completed_on
        && !(1900..=9999).contains(&date.year())
    {
        return None;
    }

    Some(SanitizedHrisScreening {
        record_id,
        status: normalize_hris_screening_status(status_trimmed),
        outcome_category,
        completed_on: raw.completed_on,
    })
}

fn normalize_training_status(raw: &str, row: usize) -> Result<TrainingStatus, ImportParseError> {
    if has_control_chars(raw) {
        return Err(ImportParseError::ControlCharacters { row });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ImportParseError::InvalidRow { row });
    }
    if trimmed.chars().count() > limits::ID_MAX {
        return Err(ImportParseError::FieldTooLong { row });
    }
    if looks_like_url_or_path(trimmed) {
        return Err(ImportParseError::InvalidRow { row });
    }
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "completed" | "passed" => Ok(TrainingStatus::Completed),
        "past due" | "past_due" | "overdue" => Ok(TrainingStatus::PastDue),
        "not started" | "not_started" | "in progress" | "in_progress" | "enrolled" => {
            Ok(TrainingStatus::Incomplete)
        }
        "cancelled" | "canceled" => Ok(TrainingStatus::Cancelled),
        _ => Ok(TrainingStatus::Unknown),
    }
}

fn map_csv_error(error: csv::Error, fallback_row: usize) -> ImportParseError {
    let row = error
        .position()
        .map(|pos| usize::try_from(pos.line()).unwrap_or(fallback_row))
        .unwrap_or(fallback_row);
    match error.kind() {
        csv::ErrorKind::UnequalLengths { .. } => ImportParseError::RaggedRow { row },
        csv::ErrorKind::Utf8 { .. } => ImportParseError::InvalidUtf8,
        _ => ImportParseError::MalformedCsv { row },
    }
}

fn assign_slot(slot: &mut Option<usize>, index: usize) -> Result<(), ImportParseError> {
    if slot.is_some() {
        return Err(ImportParseError::DuplicateHeader);
    }
    *slot = Some(index);
    Ok(())
}

#[derive(Default)]
struct ScreeningColumns {
    work_email: Option<usize>,
    person_id: Option<usize>,
    candidate_id: Option<usize>,
    record_id: Option<usize>,
    status: Option<usize>,
    outcome_category: Option<usize>,
    completed_on: Option<usize>,
}

/// Strictly parses a pre-employment screening CSV payload up to [`limits::BODY_LIMIT_3M`].
/// Every unwhitelisted column is discarded immediately and never stored.
pub fn parse_screening_csv(
    bytes: &[u8],
) -> Result<ParsedImport<ScreeningRecord>, ImportParseError> {
    if bytes.len() > limits::BODY_LIMIT_3M {
        return Err(ImportParseError::PayloadTooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ImportParseError::InvalidUtf8)?;
    let stripped = text.strip_prefix('\u{feff}').unwrap_or(text);
    if stripped.trim().is_empty() {
        return Err(ImportParseError::Empty);
    }
    let source_sha256 = sha256_hex(bytes);

    let mut reader = csv::ReaderBuilder::new()
        .flexible(false)
        .has_headers(true)
        .from_reader(stripped.as_bytes());

    let headers = reader
        .headers()
        .map_err(|err| map_csv_error(err, 1))?
        .clone();
    if headers.is_empty() {
        return Err(ImportParseError::Empty);
    }

    let mut columns = ScreeningColumns::default();
    for (index, raw_header) in headers.iter().enumerate() {
        match normalize_header(raw_header).as_str() {
            "work_email" | "email" => assign_slot(&mut columns.work_email, index)?,
            "person_id" | "employee_id" => assign_slot(&mut columns.person_id, index)?,
            "candidate_id" => assign_slot(&mut columns.candidate_id, index)?,
            "record_id" | "check_id" | "report_id" => assign_slot(&mut columns.record_id, index)?,
            "status" => assign_slot(&mut columns.status, index)?,
            "outcome_category" | "outcome" | "adjudication" | "result" => {
                assign_slot(&mut columns.outcome_category, index)?;
            }
            "completed_on" | "completion_date" | "completed_at" => {
                assign_slot(&mut columns.completed_on, index)?;
            }
            _ => {
                // Unwhitelisted columns (including personal PII or report links) are discarded.
            }
        }
    }

    let has_match_key = columns.work_email.is_some()
        || columns.person_id.is_some()
        || columns.candidate_id.is_some();
    let Some(status_col) = columns.status else {
        return Err(ImportParseError::MissingRequiredHeaders);
    };
    if !has_match_key {
        return Err(ImportParseError::MissingRequiredHeaders);
    }

    let mut records = Vec::new();
    for (idx, row_result) in reader.records().enumerate() {
        let row_num = idx + 2;
        let row = row_result.map_err(|err| map_csv_error(err, row_num))?;
        let work_email =
            normalize_optional_email(columns.work_email.and_then(|c| row.get(c)), row_num)?;
        let person_id = normalize_optional_id(
            columns.person_id.and_then(|c| row.get(c)),
            limits::TITLE_MAX,
            row_num,
        )?;
        let candidate_id = normalize_optional_id(
            columns.candidate_id.and_then(|c| row.get(c)),
            limits::TITLE_MAX,
            row_num,
        )?;
        if work_email.is_none() && person_id.is_none() && candidate_id.is_none() {
            return Err(ImportParseError::InvalidRow { row: row_num });
        }
        let record_id =
            normalize_optional_record_id(columns.record_id.and_then(|c| row.get(c)), row_num)?;
        let status = normalize_screening_status(row.get(status_col).unwrap_or(""), row_num)?;
        let outcome_category =
            normalize_optional_outcome(columns.outcome_category.and_then(|c| row.get(c)), row_num)?;
        let completed_on = parse_date(columns.completed_on.and_then(|c| row.get(c)), row_num)?;
        records.push(ScreeningRecord {
            work_email,
            candidate_id,
            person_id,
            record_id,
            status,
            outcome_category,
            completed_on,
        });
    }

    if records.is_empty() {
        return Err(ImportParseError::Empty);
    }
    let canonical = serde_json::to_vec(&records).map_err(|_| ImportParseError::Empty)?;
    if canonical.len() > limits::BODY_LIMIT_3M {
        return Err(ImportParseError::PayloadTooLarge);
    }

    Ok(ParsedImport {
        records,
        source_sha256,
    })
}

/// Validates and normalizes structured screening records (for example `sourceKind: "hris_fields"`).
pub fn parse_screening_records(
    raw_records: &[RawScreeningRecord],
) -> Result<ParsedImport<ScreeningRecord>, ImportParseError> {
    if raw_records.is_empty() {
        return Err(ImportParseError::Empty);
    }
    let mut records = Vec::with_capacity(raw_records.len());
    for (idx, raw) in raw_records.iter().enumerate() {
        let row_num = idx + 1;
        let work_email = normalize_optional_email(raw.work_email.as_deref(), row_num)?;
        let person_id =
            normalize_optional_id(raw.person_id.as_deref(), limits::TITLE_MAX, row_num)?;
        let candidate_id =
            normalize_optional_id(raw.candidate_id.as_deref(), limits::TITLE_MAX, row_num)?;
        if work_email.is_none() && person_id.is_none() && candidate_id.is_none() {
            return Err(ImportParseError::InvalidRow { row: row_num });
        }
        let record_id = normalize_optional_record_id(raw.record_id.as_deref(), row_num)?;
        let status = normalize_screening_status(&raw.status, row_num)?;
        let outcome_category =
            normalize_optional_outcome(raw.outcome_category.as_deref(), row_num)?;
        let completed_on = parse_date(raw.completed_on.as_deref(), row_num)?;
        records.push(ScreeningRecord {
            work_email,
            candidate_id,
            person_id,
            record_id,
            status,
            outcome_category,
            completed_on,
        });
    }
    let canonical = serde_json::to_vec(&records).map_err(|_| ImportParseError::Empty)?;
    if canonical.len() > limits::BODY_LIMIT_3M {
        return Err(ImportParseError::PayloadTooLarge);
    }
    let source_sha256 = sha256_hex(&canonical);
    Ok(ParsedImport {
        records,
        source_sha256,
    })
}

#[derive(Default)]
struct TrainingColumns {
    work_email: Option<usize>,
    record_id: Option<usize>,
    content_name: Option<usize>,
    status: Option<usize>,
    completed_on: Option<usize>,
}

/// Strictly parses a training completion CSV payload up to [`limits::BODY_LIMIT_3M`].
/// Every unwhitelisted column is discarded immediately and never stored.
pub fn parse_training_csv(
    bytes: &[u8],
) -> Result<ParsedImport<TrainingImportRecord>, ImportParseError> {
    if bytes.len() > limits::BODY_LIMIT_3M {
        return Err(ImportParseError::PayloadTooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ImportParseError::InvalidUtf8)?;
    let stripped = text.strip_prefix('\u{feff}').unwrap_or(text);
    if stripped.trim().is_empty() {
        return Err(ImportParseError::Empty);
    }
    let source_sha256 = sha256_hex(bytes);

    let mut reader = csv::ReaderBuilder::new()
        .flexible(false)
        .has_headers(true)
        .from_reader(stripped.as_bytes());

    let headers = reader
        .headers()
        .map_err(|err| map_csv_error(err, 1))?
        .clone();
    if headers.is_empty() {
        return Err(ImportParseError::Empty);
    }

    let mut columns = TrainingColumns::default();
    for (index, raw_header) in headers.iter().enumerate() {
        match normalize_header(raw_header).as_str() {
            "work_email" | "email" | "user_email" => assign_slot(&mut columns.work_email, index)?,
            "record_id" | "enrollment_id" => assign_slot(&mut columns.record_id, index)?,
            "content_name" | "campaign_name" | "course_name" | "module_name" => {
                assign_slot(&mut columns.content_name, index)?;
            }
            "status" => assign_slot(&mut columns.status, index)?,
            "completed_on" | "completion_date" | "completed_at" => {
                assign_slot(&mut columns.completed_on, index)?;
            }
            _ => {
                // Unwhitelisted columns are discarded immediately.
            }
        }
    }

    let (Some(email_col), Some(status_col)) = (columns.work_email, columns.status) else {
        return Err(ImportParseError::MissingRequiredHeaders);
    };

    let mut records = Vec::new();
    for (idx, row_result) in reader.records().enumerate() {
        let row_num = idx + 2;
        let row = row_result.map_err(|err| map_csv_error(err, row_num))?;
        let Some(work_email) = normalize_optional_email(row.get(email_col), row_num)? else {
            return Err(ImportParseError::InvalidEmail { row: row_num });
        };
        let record_id =
            normalize_optional_record_id(columns.record_id.and_then(|c| row.get(c)), row_num)?;
        let content_name = normalize_optional_id(
            columns.content_name.and_then(|c| row.get(c)),
            limits::TITLE_MAX,
            row_num,
        )?;
        let status = normalize_training_status(row.get(status_col).unwrap_or(""), row_num)?;
        let completed_on = parse_date(columns.completed_on.and_then(|c| row.get(c)), row_num)?;
        records.push(TrainingImportRecord {
            work_email,
            record_id,
            content_name,
            status,
            completed_on,
        });
    }

    if records.is_empty() {
        return Err(ImportParseError::Empty);
    }
    let canonical = serde_json::to_vec(&records).map_err(|_| ImportParseError::Empty)?;
    if canonical.len() > limits::BODY_LIMIT_3M {
        return Err(ImportParseError::PayloadTooLarge);
    }

    Ok(ParsedImport {
        records,
        source_sha256,
    })
}

/// Validates and normalizes structured training completion records.
pub fn parse_training_records(
    raw_records: &[RawTrainingRecord],
) -> Result<ParsedImport<TrainingImportRecord>, ImportParseError> {
    if raw_records.is_empty() {
        return Err(ImportParseError::Empty);
    }
    let mut records = Vec::with_capacity(raw_records.len());
    for (idx, raw) in raw_records.iter().enumerate() {
        let row_num = idx + 1;
        let Some(work_email) = normalize_optional_email(Some(&raw.work_email), row_num)? else {
            return Err(ImportParseError::InvalidEmail { row: row_num });
        };
        let record_id = normalize_optional_record_id(raw.record_id.as_deref(), row_num)?;
        let content_name =
            normalize_optional_id(raw.content_name.as_deref(), limits::TITLE_MAX, row_num)?;
        let status = normalize_training_status(&raw.status, row_num)?;
        let completed_on = parse_date(raw.completed_on.as_deref(), row_num)?;
        records.push(TrainingImportRecord {
            work_email,
            record_id,
            content_name,
            status,
            completed_on,
        });
    }
    let canonical = serde_json::to_vec(&records).map_err(|_| ImportParseError::Empty)?;
    if canonical.len() > limits::BODY_LIMIT_3M {
        return Err(ImportParseError::PayloadTooLarge);
    }
    let source_sha256 = sha256_hex(&canonical);
    Ok(ParsedImport {
        records,
        source_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn looks_like_url_or_path_rejects_urls_schemes_and_paths_while_preserving_valid_ids() {
        for rejected in [
            "/var/hr/reports/alice.pdf",
            r"\\fileserver\hr\alice.pdf",
            r"C:\hr\reports\alice.pdf",
            "www.checkr.com",
            "WWW.CHECKR.COM",
            "www.checkr.com/reports/alice-ssn.pdf",
            "checkr.com/reports/123?token=secret",
            "checkr.com?token=secret",
            "checkr.com#fragment",
            "https://vendor.invalid/report/1",
            "//vendor.invalid/report/1",
            "blob:uuid",
            "blob:null/uuid",
            "s3:bucket",
            "s3:hr-bucket/alice.pdf",
            "see http:vendor.invalid",
            "report data:text,secret",
            "report data:,secret",
            "report data:;base64,abc",
            "file:etc",
            "mailto:alice@example.test",
            "javascript:alert(1)",
            "gs:hr-bucket",
            "view-source:example.com",
            "url=http:vendor.invalid",
            "ref=www.checkr.com",
        ] {
            assert!(
                looks_like_url_or_path(rejected),
                "expected URL/path rejection for {rejected:?}"
            );
        }

        for allowed in [
            "bamboohr:1",
            "deel:1",
            "rippling:42",
            "Security: Part 1",
            "Data: Overview",
            "Annual Security 2026",
            "chk-101",
            "clear",
            "alice@northwind.example",
            "www.ops@northwind.example",
            "screening-2026-q1.csv",
            "Phase 1.2?",
            "Security #1",
        ] {
            assert!(
                !looks_like_url_or_path(allowed),
                "expected valid value to be accepted: {allowed:?}"
            );
        }
    }

    #[test]
    fn screening_status_unknown_discards_raw_text_and_valid_multi_hr_person_ids_parse() {
        let csv = b"person_id,record_id,status,outcome_category,completed_on\n\
bamboohr:1,chk-1,adverse: prior conviction 2019,clear,2026-03-01\n\
deel:1,chk-2,completed,clear,2026-03-02\n\
rippling:42,chk-3,pending,,\n";
        let parsed = parse_screening_csv(csv).expect("valid multi-HR person_ids parse cleanly");
        assert_eq!(parsed.records.len(), 3);
        assert_eq!(parsed.records[0].person_id.as_deref(), Some("bamboohr:1"));
        assert_eq!(parsed.records[0].status, ScreeningStatus::Unknown);
        assert_eq!(parsed.records[1].person_id.as_deref(), Some("deel:1"));
        assert_eq!(parsed.records[1].status, ScreeningStatus::Completed);
        assert_eq!(parsed.records[2].person_id.as_deref(), Some("rippling:42"));
        assert_eq!(parsed.records[2].status, ScreeningStatus::Pending);

        let json = serde_json::to_string(&parsed.records).unwrap();
        assert!(
            !json.contains("prior conviction"),
            "unknown screening status must never serialize raw text: {json}"
        );
        assert!(json.contains("\"status\":\"unknown\""), "{json}");
    }

    #[test]
    fn sanitize_hris_screening_rejects_unsafe_or_sentinel_values() {
        let valid = PersonScreening {
            record_id: Some(" chk-42 ".to_owned()),
            status: " Completed ".to_owned(),
            outcome_category: Some(" Clear ".to_owned()),
            completed_on: NaiveDate::from_ymd_opt(2026, 3, 1),
        };
        assert_eq!(
            sanitize_hris_screening(&valid),
            Some(SanitizedHrisScreening {
                record_id: Some("chk-42".to_owned()),
                status: ScreeningStatus::Completed,
                outcome_category: Some("clear".to_owned()),
                completed_on: NaiveDate::from_ymd_opt(2026, 3, 1),
            })
        );

        let sentinel = PersonScreening {
            record_id: None,
            status: INVALID_HRIS_SCREENING_SENTINEL.to_owned(),
            outcome_category: None,
            completed_on: None,
        };
        assert_eq!(sanitize_hris_screening(&sentinel), None);

        for bad in [
            PersonScreening {
                record_id: Some("https://token:secret@vendor.invalid/report.pdf".to_owned()),
                status: "completed".to_owned(),
                outcome_category: Some("clear".to_owned()),
                completed_on: None,
            },
            PersonScreening {
                record_id: Some("chk-1".to_owned()),
                status: "blob:uuid".to_owned(),
                outcome_category: Some("clear".to_owned()),
                completed_on: None,
            },
            PersonScreening {
                record_id: Some("chk-1".to_owned()),
                status: "completed".to_owned(),
                outcome_category: Some("www.checkr.com/r".to_owned()),
                completed_on: None,
            },
            PersonScreening {
                record_id: Some("chk-1\nnewline".to_owned()),
                status: "completed".to_owned(),
                outcome_category: Some("clear".to_owned()),
                completed_on: None,
            },
            PersonScreening {
                record_id: Some("x".repeat(limits::TITLE_MAX + 1)),
                status: "completed".to_owned(),
                outcome_category: Some("clear".to_owned()),
                completed_on: None,
            },
            PersonScreening {
                record_id: None,
                status: "completed".to_owned(),
                outcome_category: Some("x".repeat(limits::ID_MAX + 1)),
                completed_on: None,
            },
            PersonScreening {
                record_id: None,
                status: "   ".to_owned(),
                outcome_category: None,
                completed_on: None,
            },
        ] {
            assert_eq!(
                sanitize_hris_screening(&bad),
                None,
                "expected invalid HRIS screening to be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn csv_and_record_parsers_reject_schemeless_urls_schemes_and_paths() {
        for payload in [
            "www.checkr.com/reports/alice-ssn.pdf",
            "checkr.com/reports/123?token=secret",
            "checkr.com?token=secret",
            "blob:uuid",
            "s3:bucket",
            "report data:text,secret",
            "/var/hr/reports/alice.pdf",
            r"\\fileserver\hr\alice.pdf",
        ] {
            let scr_record_id = format!(
                "work_email,report_id,status,outcome_category\nalice@northwind.example,\"{payload}\",completed,clear\n"
            );
            assert_eq!(
                parse_screening_csv(scr_record_id.as_bytes()),
                Err(ImportParseError::InvalidRecordId { row: 2 }),
                "screening report_id must reject {payload:?}"
            );

            let scr_outcome = format!(
                "work_email,status,outcome_category\nalice@northwind.example,completed,\"{payload}\"\n"
            );
            assert_eq!(
                parse_screening_csv(scr_outcome.as_bytes()),
                Err(ImportParseError::InvalidRow { row: 2 }),
                "screening outcome_category must reject {payload:?}"
            );

            let scr_status = format!("work_email,status\nalice@northwind.example,\"{payload}\"\n");
            assert_eq!(
                parse_screening_csv(scr_status.as_bytes()),
                Err(ImportParseError::InvalidRow { row: 2 }),
                "screening status must reject {payload:?}"
            );

            let trn_content = format!(
                "work_email,content_name,status\nalice@northwind.example,\"{payload}\",completed\n"
            );
            assert_eq!(
                parse_training_csv(trn_content.as_bytes()),
                Err(ImportParseError::InvalidRow { row: 2 }),
                "training content_name must reject {payload:?}"
            );

            assert_eq!(
                parse_screening_records(&[RawScreeningRecord {
                    work_email: Some("alice@northwind.example".to_owned()),
                    candidate_id: Some(payload.to_owned()),
                    person_id: None,
                    record_id: None,
                    status: "completed".to_owned(),
                    outcome_category: Some("clear".to_owned()),
                    completed_on: None,
                }]),
                Err(ImportParseError::InvalidRow { row: 1 }),
                "screening structured candidate_id must reject {payload:?}"
            );

            assert_eq!(
                parse_training_records(&[RawTrainingRecord {
                    work_email: "alice@northwind.example".to_owned(),
                    record_id: Some(payload.to_owned()),
                    content_name: Some("Annual Security".to_owned()),
                    status: "completed".to_owned(),
                    completed_on: None,
                }]),
                Err(ImportParseError::InvalidRecordId { row: 1 }),
                "training structured record_id must reject {payload:?}"
            );
        }
    }
}
