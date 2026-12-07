//! Input normalization, validation, checked arithmetic, and canonical request digests for
//! incident mutations.

use axum::http::StatusCode;
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{
    ApiFailure,
    access::Member,
    api_error,
    control_register::{invalid, not_found, positive_id, text},
    valid_id,
};

use super::{
    constants::{ART33_CHECKLIST_IDS, ART34_CHECKLIST_IDS, MAX_SELECTIONS, TEXT_MAX, TITLE_MAX},
    types::{BreachCiaType, IncidentSeverity, SeverityTierSetting, UpdateSeverityTierInput},
};

/// Validates workspace binding, member binding, and canonical request ID on every write.
pub fn bind_request(
    member: &Member,
    workspace_id: &str,
    member_id: &str,
    request_id: &str,
) -> Result<(), ApiFailure> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(api_error(StatusCode::FORBIDDEN, "session_binding_mismatch"));
    }
    if !valid_id(request_id) {
        return Err(invalid());
    }
    Ok(())
}

/// Validates and trims an optional text field. Empty/whitespace-only strings become `None`.
pub fn optional_text(value: Option<&str>, max_len: usize) -> Result<Option<String>, ApiFailure> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    text(trimmed, max_len).map(Some)
}

/// Validates a calendar day is within PostgreSQL date bounds used across Open Compliance.
pub fn valid_day(day: NaiveDate) -> Result<NaiveDate, ApiFailure> {
    if (1..=9999).contains(&day.year()) {
        Ok(day)
    } else {
        Err(invalid())
    }
}

/// Validates a UTC timestamp year is in a sensible range (`1970..=9999`).
pub fn valid_timestamp(ts: DateTime<Utc>) -> Result<DateTime<Utc>, ApiFailure> {
    if (1970..=9999).contains(&ts.year()) {
        Ok(ts)
    } else {
        Err(invalid())
    }
}

/// Validates, deduplicates, and sorts a list of positive bigint IDs (max `MAX_SELECTIONS`).
pub fn normalize_ids(raw: &[String]) -> Result<Vec<i64>, ApiFailure> {
    if raw.len() > MAX_SELECTIONS {
        return Err(invalid());
    }
    let mut ids = raw
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

/// Trims, validates, deduplicates (case-preserving after trim, sorted), and bounds string tags
/// such as categories or phased update references.
pub fn normalize_string_list(
    raw: &[String],
    max_item_len: usize,
) -> Result<Vec<String>, ApiFailure> {
    if raw.len() > MAX_SELECTIONS {
        return Err(invalid());
    }
    let mut items = Vec::with_capacity(raw.len());
    for entry in raw {
        items.push(text(entry, max_item_len)?);
    }
    items.sort();
    items.dedup();
    Ok(items)
}

/// Normalizes CIA breach types into canonical sorted, deduplicated order.
pub fn normalize_breach_types(raw: &[BreachCiaType]) -> Vec<BreachCiaType> {
    let mut items = raw.to_vec();
    items.sort();
    items.dedup();
    items
}

/// Validates and normalizes checklist step IDs against the allowed canonical set.
pub fn normalize_checklist(raw: &[String], allowed: &[&str]) -> Result<Vec<String>, ApiFailure> {
    if raw.len() > allowed.len() {
        return Err(invalid());
    }
    let mut normalized = Vec::with_capacity(raw.len());
    for entry in raw {
        let trimmed = entry.trim();
        if !allowed.contains(&trimmed) {
            return Err(invalid());
        }
        normalized.push(trimmed.to_owned());
    }
    normalized.sort();
    normalized.dedup();
    Ok(normalized)
}

pub fn normalize_art33_checklist(raw: &[String]) -> Result<Vec<String>, ApiFailure> {
    normalize_checklist(raw, &ART33_CHECKLIST_IDS)
}

pub fn normalize_art34_checklist(raw: &[String]) -> Result<Vec<String>, ApiFailure> {
    normalize_checklist(raw, &ART34_CHECKLIST_IDS)
}

/// Validates a non-negative approximate count.
pub fn validate_count(value: Option<i64>) -> Result<Option<i64>, ApiFailure> {
    match value {
        None => Ok(None),
        Some(n) if n >= 0 => Ok(Some(n)),
        Some(_) => Err(invalid()),
    }
}

/// Checked addition for non-negative register counters.
pub fn checked_add_count(lhs: i64, rhs: i64) -> Result<i64, ApiFailure> {
    lhs.checked_add(rhs)
        .filter(|&sum| sum >= 0)
        .ok_or_else(|| api_error(StatusCode::INTERNAL_SERVER_ERROR, "incidents_unavailable"))
}

/// Validates and normalizes the 4 workspace severity tiers so every severity (`critical`, `high`,
/// `medium`, `low`) appears exactly once in canonical order.
pub fn normalize_severity_tiers(
    inputs: &[UpdateSeverityTierInput],
) -> Result<Vec<SeverityTierSetting>, ApiFailure> {
    if inputs.len() != IncidentSeverity::ALL.len() {
        return Err(invalid());
    }
    let mut by_severity: [Option<SeverityTierSetting>; 4] = [None, None, None, None];
    for input in inputs {
        let idx = match input.severity {
            IncidentSeverity::Critical => 0,
            IncidentSeverity::High => 1,
            IncidentSeverity::Medium => 2,
            IncidentSeverity::Low => 3,
        };
        if by_severity[idx].is_some() {
            return Err(invalid());
        }
        let label = text(&input.label, TITLE_MAX)?;
        let criteria = text(&input.criteria, TEXT_MAX)?;
        if let Some(sla) = input.initial_response_sla_minutes
            && sla < 1
        {
            return Err(invalid());
        }
        by_severity[idx] = Some(SeverityTierSetting {
            severity: input.severity,
            code: input.severity.default_code().to_owned(),
            label,
            criteria,
            initial_response_sla_minutes: input.initial_response_sla_minutes,
        });
    }
    by_severity
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or_else(invalid)
}

/// Parses a comma-separated query filter into deduplicated canonical values, rejecting empty
/// segments or unknown tokens with `400 invalid_request`.
pub fn parse_csv_filter<T: Ord>(
    raw: Option<&str>,
    parse: fn(&str) -> Option<T>,
) -> Result<Vec<T>, ApiFailure> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut values = Vec::new();
    for token in trimmed.split(',') {
        let token = token.trim();
        if token.is_empty() {
            return Err(invalid());
        }
        let parsed = parse(token).ok_or_else(invalid)?;
        values.push(parsed);
    }
    values.sort();
    values.dedup();
    Ok(values)
}

/// Computes a deterministic SHA-256 digest of a normalized request payload for idempotency checks.
pub fn request_digest<T: Serialize>(operation: &str, payload: &T) -> Result<[u8; 32], ApiFailure> {
    let bytes = serde_json::to_vec(payload)
        .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "incidents_unavailable"))?;
    let mut hasher = Sha256::new();
    hasher.update(operation.as_bytes());
    hasher.update([0]);
    hasher.update(&bytes);
    Ok(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::incidents::types::IncidentKind;

    #[test]
    fn normalize_ids_sorts_deduplicates_enforces_max_selections_and_rejects_malformed() {
        let ids = normalize_ids(&["5".into(), "2".into(), "5".into(), "10".into()])
            .ok()
            .expect("valid ids");
        assert_eq!(ids, vec![2, 5, 10]);
        let at_limit: Vec<String> = (1..=MAX_SELECTIONS).map(|i| i.to_string()).collect();
        assert_eq!(
            normalize_ids(&at_limit).ok().expect("at limit").len(),
            MAX_SELECTIONS
        );
        let over_limit: Vec<String> = (1..=(MAX_SELECTIONS + 1)).map(|i| i.to_string()).collect();
        assert!(normalize_ids(&over_limit).is_err());
        assert!(normalize_ids(&["0".into()]).is_err());
        assert!(normalize_ids(&["abc".into()]).is_err());
    }

    #[test]
    fn validate_count_enforces_non_negative() {
        assert_eq!(validate_count(None).ok(), Some(None));
        assert_eq!(validate_count(Some(0)).ok(), Some(Some(0)));
        assert_eq!(validate_count(Some(i64::MAX)).ok(), Some(Some(i64::MAX)));
        assert!(validate_count(Some(-1)).is_err());
        assert!(checked_add_count(i64::MAX, 1).is_err());
    }

    #[test]
    fn normalize_severity_tiers_uses_shared_title_and_text_bounds() {
        let make = |label: String, criteria: String, sla: Option<i32>| {
            vec![
                UpdateSeverityTierInput {
                    severity: IncidentSeverity::Critical,
                    label,
                    criteria,
                    initial_response_sla_minutes: sla,
                },
                UpdateSeverityTierInput {
                    severity: IncidentSeverity::High,
                    label: "High".into(),
                    criteria: "High criteria".into(),
                    initial_response_sla_minutes: None,
                },
                UpdateSeverityTierInput {
                    severity: IncidentSeverity::Medium,
                    label: "Medium".into(),
                    criteria: "Medium criteria".into(),
                    initial_response_sla_minutes: None,
                },
                UpdateSeverityTierInput {
                    severity: IncidentSeverity::Low,
                    label: "Low".into(),
                    criteria: "Low criteria".into(),
                    initial_response_sla_minutes: None,
                },
            ]
        };

        assert!(
            normalize_severity_tiers(&make(
                "a".repeat(TITLE_MAX),
                "b".repeat(TEXT_MAX),
                Some(100_000)
            ))
            .is_ok()
        );
        assert!(
            normalize_severity_tiers(&make("a".repeat(TITLE_MAX + 1), "ok".into(), None)).is_err()
        );
        assert!(
            normalize_severity_tiers(&make("ok".into(), "b".repeat(TEXT_MAX + 1), None)).is_err()
        );
        assert!(normalize_severity_tiers(&make("ok".into(), "ok".into(), Some(0))).is_err());
    }

    #[test]
    fn parse_csv_filter_deduplicates_and_rejects_unknown_values() {
        let parsed = parse_csv_filter(Some("both, security, both"), IncidentKind::parse)
            .ok()
            .expect("valid filter");
        assert_eq!(parsed, vec![IncidentKind::Security, IncidentKind::Both]);
        assert!(parse_csv_filter(Some("unknown"), IncidentKind::parse).is_err());
        assert!(parse_csv_filter(Some("security,"), IncidentKind::parse).is_err());
    }

    #[test]
    fn normalize_checklists_accept_only_canonical_ids() {
        let ids = normalize_art33_checklist(&[
            "art33_dpo_contact".into(),
            "art33_nature_and_counts".into(),
            "art33_dpo_contact".into(),
        ])
        .ok()
        .expect("valid checklist");
        assert_eq!(ids, vec!["art33_dpo_contact", "art33_nature_and_counts"]);
        assert!(normalize_art33_checklist(&["unknown_step".into()]).is_err());
    }
}
