use std::collections::BTreeSet;

use axum::http::{HeaderMap, StatusCode, header};
use serde_json::Value;

use super::types::{DIGEST_PREFIX, PROTECTED_CHECK_FIELDS, REDACTED_PLACEHOLDER};
use crate::{
    AppError, ErrorCode,
    errors::{self, invalid},
    evidence_documents::{FILE_NAME_LIMIT, ImportFileError},
    evidence_store,
};

pub(super) fn parse_sha256_prefixed(raw: &str) -> Result<String, AppError> {
    let hex = raw.strip_prefix(DIGEST_PREFIX).ok_or_else(invalid)?;
    evidence_store::validate_digest(hex).map_err(|_| invalid())?;
    Ok(hex.to_owned())
}

pub(super) fn declared_content_type(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::CONTENT_TYPE)?
        .to_str()
        .ok()?
        .split(';')
        .next()
        .map(|part| part.trim().to_ascii_lowercase())
        .filter(|part| !part.is_empty())
}

pub(super) fn map_import_file_error(error: ImportFileError) -> AppError {
    match error {
        ImportFileError::Empty => errors::invalid_code(ErrorCode::DocumentEmpty),
        ImportFileError::TooLarge => AppError::payload_too_large(ErrorCode::DocumentTooLarge),
        ImportFileError::UnsafeFileName => invalid(),
        ImportFileError::UnsupportedType => AppError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ErrorCode::DocumentTypeNotAllowed,
        ),
    }
}

fn non_empty_single_line(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(['\r', '\n', '\0']) {
        return None;
    }
    Some(trimmed.to_owned())
}

pub(super) fn parse_redacted_fields_csv(raw: &str) -> Result<Vec<String>, AppError> {
    let items: Vec<String> = raw.split(',').map(str::to_owned).collect();
    normalize_redacted_fields(&items)
}

pub(super) fn normalize_redacted_fields(raw: &[String]) -> Result<Vec<String>, AppError> {
    if raw.is_empty() {
        return Err(invalid());
    }
    let mut seen = BTreeSet::new();
    let mut normalized = Vec::new();
    for item in raw {
        let field = non_empty_single_line(item).ok_or_else(invalid)?;
        if seen.insert(field.clone()) {
            normalized.push(field);
        }
    }
    if normalized.is_empty() {
        return Err(invalid());
    }
    Ok(normalized)
}

pub(super) fn normalize_redact_terms(raw: &[String]) -> Result<Vec<String>, AppError> {
    if raw.is_empty() {
        return Err(invalid());
    }
    let mut seen = BTreeSet::new();
    let mut normalized = Vec::new();
    for item in raw {
        let term = non_empty_single_line(item).ok_or_else(invalid)?;
        let key = term.to_lowercase();
        if seen.insert(key) {
            normalized.push(term);
        }
    }
    if normalized.is_empty() {
        return Err(invalid());
    }
    Ok(normalized)
}

pub(super) fn redacted_text_file_name(original: &str, content_type: &str) -> String {
    let default_ext = if content_type == "text/csv" {
        "csv"
    } else {
        "txt"
    };
    let (stem, ext) = match original.rsplit_once('.') {
        Some((stem, ext))
            if !stem.is_empty()
                && (ext.eq_ignore_ascii_case("txt") || ext.eq_ignore_ascii_case("csv")) =>
        {
            (stem, ext)
        }
        _ => (original.trim(), default_ext),
    };
    let suffix = format!("-redacted.{ext}");
    let max_stem_chars = FILE_NAME_LIMIT.saturating_sub(suffix.chars().count());
    let truncated_stem: String = stem.chars().take(max_stem_chars).collect();
    if truncated_stem.is_empty() {
        format!("redacted.{ext}")
    } else {
        format!("{truncated_stem}{suffix}")
    }
}

/// Deterministically clones a check evidence JSON object, replaces every matched field selector
/// with `"[REDACTED]"` while preserving root `id`, `status`, `rule`, and `checkedAt`, and sorts
/// all object keys canonically.
///
/// Returns `(canonical_redacted_value, changed)`.
pub fn redact_check_payload(evidence: &Value, fields: &[String]) -> (Value, bool) {
    let mut redacted = evidence.clone();
    let mut changed = false;

    for field in fields {
        if field.contains('.') {
            let segments: Vec<&str> = field
                .split('.')
                .map(|seg| seg.trim().trim_end_matches("[]"))
                .filter(|seg| !seg.is_empty())
                .collect();
            if !segments.is_empty() && redact_by_path(&mut redacted, &segments, 0) {
                changed = true;
            }
        } else if redact_by_key_recursive(&mut redacted, field, 0) {
            changed = true;
        }
    }

    // A finding can repeat a name from any masked observation or target. Do not carry
    // the sample into a redacted copy, even for selectors written before findings existed.
    if changed && let Some(check) = redacted.as_object_mut() {
        check.remove("finding");
    }
    redacted.sort_all_objects();
    (redacted, changed)
}

fn is_protected_root_field(key: &str, depth: usize) -> bool {
    depth == 0 && PROTECTED_CHECK_FIELDS.contains(&key)
}

fn redact_by_path(node: &mut Value, segments: &[&str], depth: usize) -> bool {
    let Some((&first, rest)) = segments.split_first() else {
        return false;
    };
    match node {
        Value::Object(map) => {
            if rest.is_empty() {
                if is_protected_root_field(first, depth) {
                    return false;
                }
                if let Some(slot) = map.get_mut(first) {
                    let already_masked = slot
                        .as_str()
                        .is_some_and(|text| text == REDACTED_PLACEHOLDER);
                    *slot = Value::String(REDACTED_PLACEHOLDER.to_owned());
                    return !already_masked;
                }
                false
            } else if let Some(child) = map.get_mut(first) {
                redact_by_path(child, rest, depth + 1)
            } else {
                false
            }
        }
        Value::Array(items) => {
            let mut changed = false;
            for item in items {
                if redact_by_path(item, segments, depth + 1) {
                    changed = true;
                }
            }
            changed
        }
        _ => false,
    }
}

fn redact_by_key_recursive(node: &mut Value, key: &str, depth: usize) -> bool {
    match node {
        Value::Object(map) => {
            let mut changed = false;
            for (k, value) in map.iter_mut() {
                if k == key && !is_protected_root_field(k, depth) && k != "id" {
                    let already_masked = value
                        .as_str()
                        .is_some_and(|text| text == REDACTED_PLACEHOLDER);
                    *value = Value::String(REDACTED_PLACEHOLDER.to_owned());
                    if !already_masked {
                        changed = true;
                    }
                } else if redact_by_key_recursive(value, key, depth + 1) {
                    changed = true;
                }
            }
            changed
        }
        Value::Array(items) => {
            let mut changed = false;
            for item in items {
                if redact_by_key_recursive(item, key, depth + 1) {
                    changed = true;
                }
            }
            changed
        }
        _ => false,
    }
}
