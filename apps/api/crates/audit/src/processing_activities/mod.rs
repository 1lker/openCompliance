//! Records of processing activities (GDPR Article 30) with DPIA screening and records
//! (Article 35), append-only revisions, deterministic point-in-time controller and processor
//! exports, and audit-engagement export selection.

use serde::Serialize;
use sha2::{Digest, Sha256};

pub(crate) use crate::validation::optional_text;
use crate::{
    AppError, ErrorCode,
    access::Member,
    audit_engagement::MAX_SELECTIONS,
    control_register::policies::CONTENT_MAX,
    errors::{forbidden, invalid, not_found},
    limits::{BODY_LIMIT, TEXT_MAX, TITLE_MAX},
    test_settings, valid_id,
    validation::{positive_id, text},
};

pub mod approvals;
pub mod assessments;
pub mod export;
pub mod routes;
pub mod store;
pub mod types;

/// Minimum review interval in days.
pub const REVIEW_INTERVAL_MIN: i32 = 1;
/// Maximum JSON request body size for creating or revising a processing activity (fits worst-case
/// 4-byte UTF-8 text fields and tag lists plus JSON framing).
pub const ACTIVITY_BODY_LIMIT: usize =
    4 * (TITLE_MAX + 6 * TEXT_MAX + 3 * MAX_SELECTIONS * TITLE_MAX) + BODY_LIMIT;
/// Maximum JSON request body size for recording a DPIA assessment (fits worst-case 4-byte UTF-8
/// narrative fields plus JSON framing).
pub const DPIA_BODY_LIMIT: usize = 4 * (5 * CONTENT_MAX) + BODY_LIMIT;
/// Who may approve a DPIA screening override or DPIA record: the capability
/// (`program_management:workspace`) that already guards the DPIA routes.
pub(crate) const DPIA_APPROVERS: crate::route_guard::Admits = crate::route_guard::MANAGE_PROGRAM;

/// Verifies the request's workspace/member session binding and idempotency request ID.
pub(crate) fn validate_binding(
    member: &Member,
    workspace_id: &str,
    member_id: &str,
    request_id: &str,
) -> Result<(), AppError> {
    validate_actor(member, workspace_id, member_id)?;
    if !valid_id(request_id) {
        return Err(invalid());
    }
    Ok(())
}

/// Verifies the request's workspace and member session binding without a request ID.
pub(crate) fn validate_actor(
    member: &Member,
    workspace_id: &str,
    member_id: &str,
) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

/// Normalizes a required single-line name: trimmed, non-empty, printable, and bounded.
pub(crate) fn required_name(value: &str, max_chars: usize) -> Result<String, AppError> {
    let normalized = text(value, max_chars)?;
    if normalized.chars().any(char::is_control) {
        return Err(invalid());
    }
    Ok(normalized)
}

/// Normalizes a list of short text labels (data subjects, personal data categories, recipients):
/// trims each entry, rejects blank/control/overlong entries, deduplicates, and sorts canonically.
pub(crate) fn normalize_string_list(items: &[String]) -> Result<Vec<String>, AppError> {
    if items.len() > MAX_SELECTIONS {
        return Err(invalid());
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(required_name(item, TITLE_MAX)?);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Normalizes a list of positive canonical bigint IDs: rejects invalid IDs or lists over
/// [`MAX_SELECTIONS`], deduplicates, and sorts ascending.
pub(crate) fn normalize_ids(ids: &[String]) -> Result<Vec<i64>, AppError> {
    if ids.len() > MAX_SELECTIONS {
        return Err(invalid());
    }
    let mut out = ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Validates a review interval in days against [`REVIEW_INTERVAL_MIN`]..=[`test_settings::MAX_DAYS`].
pub(crate) fn validate_review_interval(days: i32) -> Result<i32, AppError> {
    if (REVIEW_INTERVAL_MIN..=i32::from(test_settings::MAX_DAYS)).contains(&days) {
        Ok(days)
    } else {
        Err(invalid())
    }
}

/// Computes a deterministic SHA-256 digest of a normalized request payload for idempotency checks.
pub(crate) fn payload_digest<T: Serialize>(value: &T) -> Result<[u8; 32], AppError> {
    let bytes = serde_json::to_vec(value).map_err(|_| invalid())?;
    Ok(Sha256::digest(bytes).into())
}
