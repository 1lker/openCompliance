//! CSV scanner and penetration-test report import (preview + idempotent apply).

use std::collections::{HashMap, HashSet};

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_connectors::vulnerability_primitives::{
    closure_timeliness, compute_checked_due_date, format_human_date,
};
use open_compliance_core::canonical_json::sha256_hex;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection};

use super::{
    constants::{
        CVSS_VECTOR_MAX, DESCRIPTION_MAX, EXTERNAL_KEY_MAX, MAX_REFERENCES, REFERENCE_MAX,
        TITLE_MAX,
    },
    policy::effective_policy,
    store::{
        EFFECTIVE_STATUS_SQL, bind_session, max_found_day, record_event, record_history,
        request_digest, today_utc,
    },
    types::{
        ApplyVulnerabilityImport, EditableVulnerabilityStatus, ImportRowAction,
        PreviewVulnerabilityImport, SeverityScale, VulnerabilityImportApplySummary,
        VulnerabilityImportMissingItem, VulnerabilityImportPreview, VulnerabilityImportPreviewRow,
        VulnerabilityImportPreviewSummary, VulnerabilityImportResult, VulnerabilityImportSource,
        VulnerabilityPolicy, VulnerabilitySeverity, normalize_cvss_score, normalize_cvss_vector,
        normalize_description, normalize_external_key, normalize_references,
        normalize_scanner_name, normalize_title, valid_day,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, invalid, invalid_code},
    route_guard::{ANY_INTERNAL_MEMBER, Admits, VULNERABILITY_OWNERS},
    valid_id,
    validation::positive_id,
};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Column {
    ExternalKey,
    Title,
    Description,
    Severity,
    SeverityScale,
    CvssScore,
    CvssVector,
    FoundAt,
    AffectedScope,
    Owner,
    References,
}

fn map_header(raw: &str) -> Option<Column> {
    let normalized = raw.trim().to_ascii_lowercase().replace(['-', ' '], "_");
    match normalized.as_str() {
        "external_key" | "external_id" | "finding_id" | "id" => Some(Column::ExternalKey),
        "title" | "name" | "summary" => Some(Column::Title),
        "description" | "details" => Some(Column::Description),
        "severity" => Some(Column::Severity),
        "severity_scale" | "scale" => Some(Column::SeverityScale),
        "cvss_score" | "cvss" => Some(Column::CvssScore),
        "cvss_vector" | "vector" => Some(Column::CvssVector),
        "found_at" | "found_on" | "found_date" | "discovered_at" | "discovered_on" => {
            Some(Column::FoundAt)
        }
        "affected_scope" | "scope" | "affected_scope_id" | "asset" => Some(Column::AffectedScope),
        "owner" | "owner_member_id" => Some(Column::Owner),
        "references" | "reference" | "cve" | "cves" | "advisories" => Some(Column::References),
        _ => None,
    }
}

/// RFC 4180 CSV parser rejecting NUL bytes, unclosed quotes, and trailing garbage after quotes.
pub(crate) fn parse_csv(input: &str) -> Result<Vec<Vec<String>>, ErrorCode> {
    let stripped = input.strip_prefix('\u{feff}').unwrap_or(input);
    if stripped.contains('\0') {
        return Err(ErrorCode::InvalidCsv);
    }
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut chars = stripped.chars().peekable();
    let mut in_quotes = false;
    let mut field_started = false;
    let mut quote_closed = false;

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                    quote_closed = true;
                }
            } else {
                field.push(ch);
            }
            continue;
        }
        if quote_closed {
            match ch {
                ',' => {
                    row.push(std::mem::take(&mut field));
                    field_started = false;
                    quote_closed = false;
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                    field_started = false;
                    quote_closed = false;
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                    field_started = false;
                    quote_closed = false;
                }
                ' ' | '\t' => {}
                _ => return Err(ErrorCode::MalformedCsv),
            }
            continue;
        }
        match ch {
            '"' if !field_started => {
                in_quotes = true;
                field_started = true;
            }
            '"' => return Err(ErrorCode::MalformedCsv),
            ',' => {
                row.push(std::mem::take(&mut field));
                field_started = false;
            }
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                if !row.is_empty() || field_started {
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                }
                field_started = false;
            }
            '\n' => {
                if !row.is_empty() || field_started {
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                }
                field_started = false;
            }
            _ => {
                field.push(ch);
                field_started = true;
            }
        }
    }

    if in_quotes {
        return Err(ErrorCode::UnclosedQuote);
    }
    if !row.is_empty() || field_started || quote_closed {
        row.push(field);
        rows.push(row);
    }

    // Drop completely empty trailing/blank lines.
    rows.retain(|cells| !cells.iter().all(|cell| cell.trim().is_empty()));
    Ok(rows)
}

fn derive_external_key(
    scanner_name: &str,
    title: &str,
    scope_id: Option<i64>,
    references: &[String],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(scanner_name.trim().to_lowercase().as_bytes());
    hasher.update([0]);
    hasher.update(title.trim().to_lowercase().as_bytes());
    hasher.update([0]);
    if let Some(id) = scope_id {
        hasher.update(id.to_string().as_bytes());
    }
    hasher.update([0]);
    for reference in references {
        hasher.update(reference.to_lowercase().as_bytes());
        hasher.update([0]);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    let mut key = String::from("auto-");
    for byte in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(key, "{byte:02x}");
    }
    key
}

#[derive(FromRow)]
struct ExistingScannerFinding {
    id: i64,
    external_key: String,
    title: String,
    description: String,
    affected_scope_id: Option<i64>,
    severity: String,
    severity_scale: String,
    cvss_score_tenths: Option<i16>,
    cvss_vector: Option<String>,
    due_date: NaiveDate,
    owner_member_id: String,
    effective_status: String,
    #[sqlx(json)]
    references_json: Vec<String>,
}

struct ParsedRow {
    row_number: i64,
    external_key: String,
    title: String,
    description: String,
    affected_scope_id: Option<i64>,
    severity: VulnerabilitySeverity,
    severity_scale: SeverityScale,
    cvss_score_tenths: Option<i16>,
    cvss_vector: Option<String>,
    found_at: NaiveDate,
    due_date: NaiveDate,
    policy_days: i32,
    owner_member_id: String,
    /// The file names the owner, rather than leaving the default or the current one.
    owner_explicit: bool,
    references: Vec<String>,
}

enum PlannedRow {
    New(ParsedRow),
    Updated { existing_id: i64, row: ParsedRow },
    Unchanged,
    Error,
}

struct ImportPlan {
    scanner_name: String,
    close_missing_policy_enabled: bool,
    planned_rows: Vec<PlannedRow>,
    preview_rows: Vec<VulnerabilityImportPreviewRow>,
    missing_from_scan: Vec<VulnerabilityImportMissingItem>,
    summary: VulnerabilityImportPreviewSummary,
    can_apply: bool,
}

fn checked_inc(counter: &mut i64) -> Result<(), AppError> {
    *counter = counter.checked_add(1).ok_or_else(invalid)?;
    Ok(())
}

async fn load_active_scope_map(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<(HashSet<i64>, HashMap<String, i64>), AppError> {
    let rows = sqlx::query_as::<_, (i64, String)>(
        "SELECT id, name FROM program_scope_current_entries
         WHERE workspace_id = $1 AND program_scope_entry_active(workspace_id, id)",
    )
    .bind(workspace_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut by_id = HashSet::with_capacity(rows.len());
    let mut by_name = HashMap::with_capacity(rows.len());
    for (id, name) in rows {
        by_id.insert(id);
        by_name.insert(name.trim().to_lowercase(), id);
    }
    Ok((by_id, by_name))
}

/// The members `admits` admits.
async fn load_member_ids(
    connection: &mut PgConnection,
    workspace_id: &str,
    admits: &Admits,
) -> Result<HashSet<String>, AppError> {
    let ids = sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(format!(
        "SELECT member.member_id FROM workspace_members member
         WHERE member.workspace_id = $1 AND {}",
        admits.member_sql("member")
    )))
    .bind(workspace_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(ids.into_iter().collect())
}

async fn load_existing_scanner_findings(
    connection: &mut PgConnection,
    workspace_id: &str,
    scanner_name: &str,
) -> Result<Vec<ExistingScannerFinding>, AppError> {
    sqlx::query_as::<_, ExistingScannerFinding>(sqlx::AssertSqlSafe(format!(
        "SELECT v.id, v.external_key, v.title, v.description, v.affected_scope_id,
                v.severity, v.severity_scale, v.cvss_score_tenths, v.cvss_vector,
                v.due_date, v.owner_member_id, {EFFECTIVE_STATUS_SQL} AS effective_status,
                v.references_json
         FROM vulnerabilities v
         WHERE v.workspace_id = $1
           AND v.scanner_name IS NOT NULL
           AND v.external_key IS NOT NULL
           AND lower(v.scanner_name) = lower($2)
         ORDER BY v.id DESC"
    )))
    .bind(workspace_id)
    .bind(scanner_name)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[allow(clippy::too_many_arguments)]
async fn build_import_plan(
    connection: &mut PgConnection,
    member: &Member,
    policy: &VulnerabilityPolicy,
    scanner_name_raw: &str,
    scan_complete: bool,
    default_owner_raw: Option<&str>,
    csv_raw: &str,
) -> Result<ImportPlan, AppError> {
    let scanner_name = normalize_scanner_name(Some(scanner_name_raw))?
        .ok_or_else(|| invalid_code(ErrorCode::ScannerNameRequired))?;

    let default_owner = match default_owner_raw
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(owner) => {
            if !valid_id(owner) {
                return Err(invalid());
            }
            access::require_owner(
                connection,
                &member.workspace_id,
                owner,
                &VULNERABILITY_OWNERS,
            )
            .await?;
            owner.to_owned()
        }
        None => member.member_id.clone(),
    };

    let raw_rows = parse_csv(csv_raw).map_err(invalid_code)?;
    if raw_rows.is_empty() {
        return Err(invalid_code(ErrorCode::EmptyCsv));
    }

    let header = &raw_rows[0];
    let mut columns: HashMap<Column, usize> = HashMap::new();
    for (index, cell) in header.iter().enumerate() {
        if let Some(column) = map_header(cell)
            && columns.insert(column, index).is_some()
        {
            return Err(invalid_code(ErrorCode::DuplicateCsvHeader));
        }
    }
    for required in [Column::Title, Column::Severity, Column::FoundAt] {
        if !columns.contains_key(&required) {
            return Err(invalid_code(ErrorCode::MissingRequiredColumns));
        }
    }

    let data_rows = &raw_rows[1..];
    let has_description = columns.contains_key(&Column::Description);
    let has_severity_scale = columns.contains_key(&Column::SeverityScale);
    let has_cvss_score = columns.contains_key(&Column::CvssScore);
    let has_cvss_vector = columns.contains_key(&Column::CvssVector);
    let has_affected_scope = columns.contains_key(&Column::AffectedScope);
    let has_references = columns.contains_key(&Column::References);
    let has_owner = columns.contains_key(&Column::Owner);

    let max_day = max_found_day(connection).await?;
    let (scope_by_id, scope_by_name) =
        load_active_scope_map(connection, &member.workspace_id).await?;
    let operators = load_member_ids(connection, &member.workspace_id, &ANY_INTERNAL_MEMBER).await?;
    let owners = load_member_ids(connection, &member.workspace_id, &VULNERABILITY_OWNERS).await?;
    let existing_list =
        load_existing_scanner_findings(connection, &member.workspace_id, &scanner_name).await?;
    let existing_by_key: HashMap<String, &ExistingScannerFinding> = existing_list
        .iter()
        .map(|item| (item.external_key.to_lowercase(), item))
        .collect();

    /// A row changes a vulnerability only while it is open or in progress.
    fn is_unresolved(existing: &ExistingScannerFinding) -> bool {
        matches!(existing.effective_status.as_str(), "open" | "in_progress")
    }

    fn cell_of<'a>(columns: &HashMap<Column, usize>, row: &'a [String], col: Column) -> &'a str {
        columns
            .get(&col)
            .and_then(|&idx| row.get(idx))
            .map(String::as_str)
            .unwrap_or("")
    }

    let mut planned_rows = Vec::with_capacity(data_rows.len());
    let mut preview_rows = Vec::with_capacity(data_rows.len());
    let mut seen_keys: HashSet<String> = HashSet::with_capacity(data_rows.len());

    let mut total_rows: i64 = 0;
    let mut valid_rows: i64 = 0;
    let mut new_count: i64 = 0;
    let mut updated_count: i64 = 0;
    let mut unchanged_count: i64 = 0;
    let mut error_count: i64 = 0;

    for (idx, row) in data_rows.iter().enumerate() {
        checked_inc(&mut total_rows)?;
        let row_number = i64::try_from(idx)
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or_else(invalid)?;
        let mut errors: Vec<String> = Vec::new();

        let title = match normalize_title(cell_of(&columns, row, Column::Title)) {
            Ok(value) => Some(value),
            Err(_) => {
                errors.push(format!(
                    "Title is required and must be 1 to {TITLE_MAX} characters."
                ));
                None
            }
        };

        let description = match normalize_description(cell_of(&columns, row, Column::Description)) {
            Ok(value) => value,
            Err(_) => {
                errors.push(format!(
                    "Description must be at most {DESCRIPTION_MAX} characters."
                ));
                String::new()
            }
        };

        let severity =
            match VulnerabilitySeverity::parse_normalized(cell_of(&columns, row, Column::Severity))
            {
                Some(value) => Some(value),
                None => {
                    errors.push("Severity must be critical, high, medium, or low.".to_owned());
                    None
                }
            };

        let raw_scale = cell_of(&columns, row, Column::SeverityScale).trim();
        let explicit_severity_scale = if !has_severity_scale || raw_scale.is_empty() {
            None
        } else {
            match SeverityScale::parse_normalized(raw_scale) {
                Some(scale) => Some(scale),
                None => {
                    errors.push(
                        "Severity scale must be cvss_v3, cvss_v4, or qualitative.".to_owned(),
                    );
                    None
                }
            }
        };

        let raw_score = cell_of(&columns, row, Column::CvssScore).trim();
        let cvss_score_tenths = if raw_score.is_empty() {
            None
        } else {
            match raw_score
                .parse::<f64>()
                .ok()
                .and_then(|value| normalize_cvss_score(Some(value)).ok())
                .flatten()
            {
                Some(tenths) => Some(tenths),
                None => {
                    errors.push("CVSS score must be a number between 0.0 and 10.0.".to_owned());
                    None
                }
            }
        };

        let cvss_vector =
            match normalize_cvss_vector(Some(cell_of(&columns, row, Column::CvssVector))) {
                Ok(value) => value,
                Err(_) => {
                    errors.push(format!(
                        "CVSS vector must be at most {CVSS_VECTOR_MAX} characters."
                    ));
                    None
                }
            };

        let raw_found = cell_of(&columns, row, Column::FoundAt).trim();
        let found_at = match NaiveDate::parse_from_str(raw_found, "%Y-%m-%d")
            .ok()
            .and_then(|day| valid_day(day).ok())
        {
            Some(day) if day <= max_day => Some(day),
            Some(_) => {
                errors.push("Found date cannot be in the future.".to_owned());
                None
            }
            None => {
                errors.push("Found date must use YYYY-MM-DD format.".to_owned());
                None
            }
        };

        let raw_scope = cell_of(&columns, row, Column::AffectedScope).trim();
        let affected_scope_id = if raw_scope.is_empty() {
            None
        } else if let Ok(id) = positive_id(raw_scope)
            && scope_by_id.contains(&id)
        {
            Some(id)
        } else if let Some(&id) = scope_by_name.get(&raw_scope.to_lowercase()) {
            Some(id)
        } else {
            errors.push(format!(
                "Affected scope '{raw_scope}' does not match an active Program scope entry."
            ));
            None
        };

        let raw_refs: Vec<String> = cell_of(&columns, row, Column::References)
            .split([';', '|', '\n'])
            .map(str::to_owned)
            .collect();
        let references = match normalize_references(&raw_refs) {
            Ok(refs) => refs,
            Err(_) => {
                errors.push(format!(
                    "References must contain at most {MAX_REFERENCES} items of up to {REFERENCE_MAX} characters each."
                ));
                Vec::new()
            }
        };

        let raw_key = cell_of(&columns, row, Column::ExternalKey);
        let explicit_key = match normalize_external_key(Some(raw_key)) {
            Ok(key) => key,
            Err(_) => {
                errors.push(format!(
                    "External key must be at most {EXTERNAL_KEY_MAX} characters."
                ));
                None
            }
        };

        let resolved_key = match (explicit_key, title.as_deref()) {
            (Some(key), _) => Some(key),
            (None, Some(title_value)) => Some(derive_external_key(
                &scanner_name,
                title_value,
                affected_scope_id,
                &references,
            )),
            (None, None) => None,
        };

        // The owner is judged once the key is known, also a derived one: a later scan may name the
        // owner the vulnerability already has, and a closed vulnerability takes no owner at all.
        let raw_owner = cell_of(&columns, row, Column::Owner).trim();
        let (owner_member_id, owner_explicit) = if !has_owner || raw_owner.is_empty() {
            (default_owner.clone(), false)
        } else if owners.contains(raw_owner)
            || (operators.contains(raw_owner)
                && resolved_key
                    .as_ref()
                    .and_then(|key| existing_by_key.get(&key.to_lowercase()))
                    .is_some_and(|existing| {
                        existing.owner_member_id == raw_owner || !is_unresolved(existing)
                    }))
        {
            (raw_owner.to_owned(), true)
        } else {
            errors.push(if operators.contains(raw_owner) {
                format!("Owner '{raw_owner}' cannot open vulnerabilities, so they cannot own one.")
            } else {
                format!("Owner '{raw_owner}' is not an active operator in this workspace.")
            });
            (default_owner.clone(), true)
        };

        if let Some(key) = &resolved_key {
            let lower = key.to_lowercase();
            if !seen_keys.insert(lower) {
                errors.push(format!("Duplicate external key '{key}' in CSV file."));
            }
        }

        if !errors.is_empty() {
            checked_inc(&mut error_count)?;
            preview_rows.push(VulnerabilityImportPreviewRow {
                row_number,
                external_key: resolved_key,
                title,
                severity,
                found_at,
                computed_due_date: None,
                action: ImportRowAction::Error,
                existing_id: None,
                errors,
            });
            planned_rows.push(PlannedRow::Error);
            continue;
        }

        let title = title.expect("validated title");
        let severity = severity.expect("validated severity");
        let found_at = found_at.expect("validated found_at");
        let external_key = resolved_key.expect("validated external_key");
        let policy_days = policy.days_for(severity);

        checked_inc(&mut valid_rows)?;

        let key_lower = external_key.to_lowercase();
        if let Some(existing) = existing_by_key.get(&key_lower) {
            if !is_unresolved(existing) {
                let existing_severity = match existing.severity.as_str() {
                    "critical" => VulnerabilitySeverity::Critical,
                    "high" => VulnerabilitySeverity::High,
                    "medium" => VulnerabilitySeverity::Medium,
                    "low" => VulnerabilitySeverity::Low,
                    _ => return Err(errors::database_unavailable(sqlx::Error::RowNotFound)),
                };
                checked_inc(&mut unchanged_count)?;
                preview_rows.push(VulnerabilityImportPreviewRow {
                    row_number,
                    external_key: Some(external_key),
                    title: Some(existing.title.clone()),
                    severity: Some(existing_severity),
                    found_at: Some(found_at),
                    computed_due_date: Some(existing.due_date),
                    action: ImportRowAction::Unchanged,
                    existing_id: Some(existing.id.to_string()),
                    errors: Vec::new(),
                });
                planned_rows.push(PlannedRow::Unchanged);
                continue;
            }

            let existing_scale = match existing.severity_scale.as_str() {
                "cvss_v3" => SeverityScale::CvssV3,
                "cvss_v4" => SeverityScale::CvssV4,
                "qualitative" => SeverityScale::Qualitative,
                _ => return Err(errors::database_unavailable(sqlx::Error::RowNotFound)),
            };
            let effective_description = if has_description {
                description
            } else {
                existing.description.clone()
            };
            let effective_scope_id = if has_affected_scope {
                affected_scope_id
            } else {
                existing.affected_scope_id
            };
            let effective_severity_scale = explicit_severity_scale.unwrap_or(existing_scale);
            let mut effective_cvss_score_tenths = if has_cvss_score {
                cvss_score_tenths
            } else {
                existing.cvss_score_tenths
            };
            let mut effective_cvss_vector = if has_cvss_vector {
                cvss_vector
            } else {
                existing.cvss_vector.clone()
            };
            if effective_severity_scale == SeverityScale::Qualitative {
                if !has_cvss_score {
                    effective_cvss_score_tenths = None;
                }
                if !has_cvss_vector {
                    effective_cvss_vector = None;
                }
            }
            let effective_owner = if owner_explicit {
                owner_member_id
            } else {
                existing.owner_member_id.clone()
            };
            let mut existing_refs = existing.references_json.clone();
            existing_refs.sort();
            existing_refs.dedup();
            let effective_references = if has_references {
                references
            } else {
                existing_refs.clone()
            };

            let changed = existing.title != title
                || existing.description != effective_description
                || existing.affected_scope_id != effective_scope_id
                || existing.severity_scale != effective_severity_scale.as_str()
                || existing.cvss_score_tenths != effective_cvss_score_tenths
                || existing.cvss_vector != effective_cvss_vector
                || existing.owner_member_id != effective_owner
                || existing_refs != effective_references;

            let action = if changed {
                checked_inc(&mut updated_count)?;
                ImportRowAction::Updated
            } else {
                checked_inc(&mut unchanged_count)?;
                ImportRowAction::Unchanged
            };
            preview_rows.push(VulnerabilityImportPreviewRow {
                row_number,
                external_key: Some(external_key.clone()),
                title: Some(title.clone()),
                severity: Some(severity),
                found_at: Some(found_at),
                // Existing findings keep their immutable recorded due date.
                computed_due_date: Some(existing.due_date),
                action,
                existing_id: Some(existing.id.to_string()),
                errors: Vec::new(),
            });
            if changed {
                let parsed = ParsedRow {
                    row_number,
                    external_key,
                    title,
                    description: effective_description,
                    affected_scope_id: effective_scope_id,
                    severity,
                    severity_scale: effective_severity_scale,
                    cvss_score_tenths: effective_cvss_score_tenths,
                    cvss_vector: effective_cvss_vector,
                    found_at,
                    due_date: existing.due_date,
                    policy_days,
                    owner_member_id: effective_owner,
                    owner_explicit,
                    references: effective_references,
                };
                planned_rows.push(PlannedRow::Updated {
                    existing_id: existing.id,
                    row: parsed,
                });
            } else {
                planned_rows.push(PlannedRow::Unchanged);
            }
        } else {
            let due_date = compute_checked_due_date(found_at, policy_days)
                .ok_or_else(|| invalid_code(ErrorCode::InvalidDueDate))?;
            let severity_scale = explicit_severity_scale.unwrap_or(policy.default_severity_scale);
            checked_inc(&mut new_count)?;
            preview_rows.push(VulnerabilityImportPreviewRow {
                row_number,
                external_key: Some(external_key.clone()),
                title: Some(title.clone()),
                severity: Some(severity),
                found_at: Some(found_at),
                computed_due_date: Some(due_date),
                action: ImportRowAction::New,
                existing_id: None,
                errors: Vec::new(),
            });
            planned_rows.push(PlannedRow::New(ParsedRow {
                row_number,
                external_key,
                title,
                description,
                affected_scope_id,
                severity,
                severity_scale,
                cvss_score_tenths,
                cvss_vector,
                found_at,
                due_date,
                policy_days,
                owner_member_id,
                owner_explicit,
                references,
            }));
        }
    }

    let will_close_missing = scan_complete && policy.close_missing_on_complete_scan;
    let mut missing_from_scan = Vec::new();
    let mut missing_from_scan_count: i64 = 0;
    let mut will_close_count: i64 = 0;

    for existing in &existing_list {
        if seen_keys.contains(&existing.external_key.to_lowercase()) {
            continue;
        }
        // Only active findings (including expired acceptances returned to open) can be missing-from-scan candidates.
        let status = match existing.effective_status.as_str() {
            "open" => EditableVulnerabilityStatus::Open,
            "in_progress" => EditableVulnerabilityStatus::InProgress,
            _ => continue,
        };
        let severity = match existing.severity.as_str() {
            "critical" => VulnerabilitySeverity::Critical,
            "high" => VulnerabilitySeverity::High,
            "medium" => VulnerabilitySeverity::Medium,
            _ => VulnerabilitySeverity::Low,
        };
        checked_inc(&mut missing_from_scan_count)?;
        if will_close_missing {
            checked_inc(&mut will_close_count)?;
        }
        missing_from_scan.push(VulnerabilityImportMissingItem {
            id: existing.id.to_string(),
            external_key: existing.external_key.clone(),
            title: existing.title.clone(),
            severity,
            status,
            due_date: existing.due_date,
            will_close_as_fixed: will_close_missing,
        });
    }

    let can_apply = error_count == 0 && (valid_rows > 0 || will_close_count > 0);
    let summary = VulnerabilityImportPreviewSummary {
        total_rows,
        valid_rows,
        new_count,
        updated_count,
        unchanged_count,
        error_count,
        missing_from_scan_count,
        will_close_count,
    };

    Ok(ImportPlan {
        scanner_name,
        close_missing_policy_enabled: policy.close_missing_on_complete_scan,
        planned_rows,
        preview_rows,
        missing_from_scan,
        summary,
        can_apply,
    })
}

#[utoipa::path(
    post, path = "/api/vulnerabilities/import/preview", operation_id = "previewVulnerabilityImport",
    request_body = PreviewVulnerabilityImport,
    responses(
        (status = 200, description = "Dry-run preview of CSV vulnerability import with row validation and missing-finding impact", body = VulnerabilityImportPreview),
        (status = 400, description = "Invalid CSV format or missing required columns", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Default owner unavailable in this scope, or one who cannot open vulnerabilities", body = ApiError),
        (status = 413, description = "The import is larger than this server accepts", body = ApiError),
        (status = 500, description = "Preview could not be generated", body = ApiError)
    )
)]
pub async fn preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<PreviewVulnerabilityImport>, JsonRejection>,
) -> Result<Json<VulnerabilityImportPreview>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(&member, &input.workspace_id, &input.member_id, None)?;
    let policy = effective_policy(&mut tx, &member.workspace_id).await?;
    let plan = build_import_plan(
        &mut tx,
        &member,
        &policy,
        &input.scanner_name,
        input.scan_complete,
        input.default_owner_member_id.as_deref(),
        &input.csv,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(VulnerabilityImportPreview {
        access: member,
        source: input.source,
        scanner_name: plan.scanner_name,
        scan_complete: input.scan_complete,
        close_missing_policy_enabled: plan.close_missing_policy_enabled,
        can_apply: plan.can_apply,
        summary: plan.summary,
        rows: plan.preview_rows,
        missing_from_scan: plan.missing_from_scan,
    }))
}

#[derive(FromRow)]
struct SavedBatchRow {
    id: i64,
    source: String,
    scanner_name: String,
    scan_complete: bool,
    close_missing_applied: bool,
    created_count: i32,
    updated_count: i32,
    unchanged_count: i32,
    closed_as_fixed_count: i32,
    imported_at: DateTime<Utc>,
    request_digest: Vec<u8>,
}

#[utoipa::path(
    post, path = "/api/vulnerabilities/import/apply", operation_id = "applyVulnerabilityImport",
    request_body = ApplyVulnerabilityImport,
    responses(
        (status = 200, description = "Original import result returned for an identical retry", body = VulnerabilityImportResult),
        (status = 201, description = "CSV vulnerability import applied idempotently", body = VulnerabilityImportResult),
        (status = 400, description = "Invalid CSV format or invalid_csv_rows", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Default owner unavailable in this scope, or one who cannot open vulnerabilities", body = ApiError),
        (status = 409, description = "Request ID already used for a different import", body = ApiError),
        (status = 413, description = "The import is larger than this server accepts", body = ApiError),
        (status = 500, description = "Import could not be applied", body = ApiError)
    )
)]
pub async fn apply(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ApplyVulnerabilityImport>, JsonRejection>,
) -> Result<(StatusCode, Json<VulnerabilityImportResult>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(
        &member,
        &input.workspace_id,
        &input.member_id,
        Some(&input.request_id),
    )?;
    let digest = request_digest("apply_vulnerability_import", &input)?;

    let replay = sqlx::query_as::<_, SavedBatchRow>(
        "SELECT id, source, scanner_name, scan_complete, close_missing_applied,
                created_count, updated_count, unchanged_count, closed_as_fixed_count,
                imported_at, request_digest
         FROM vulnerability_import_batches
         WHERE workspace_id = $1 AND imported_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    if let Some(saved) = replay {
        if saved.request_digest.as_slice() != digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let source = match saved.source.as_str() {
            "penetration_test" => VulnerabilityImportSource::PenetrationTest,
            _ => VulnerabilityImportSource::ScannerImport,
        };
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(VulnerabilityImportResult {
                access: member,
                batch_id: saved.id.to_string(),
                source,
                scanner_name: saved.scanner_name,
                scan_complete: saved.scan_complete,
                close_missing_applied: saved.close_missing_applied,
                summary: VulnerabilityImportApplySummary {
                    created_count: i64::from(saved.created_count),
                    updated_count: i64::from(saved.updated_count),
                    unchanged_count: i64::from(saved.unchanged_count),
                    closed_as_fixed_count: i64::from(saved.closed_as_fixed_count),
                },
                imported_at: saved.imported_at,
            }),
        ));
    }

    let policy = effective_policy(&mut tx, &member.workspace_id).await?;
    let plan = build_import_plan(
        &mut tx,
        &member,
        &policy,
        &input.scanner_name,
        input.scan_complete,
        input.default_owner_member_id.as_deref(),
        &input.csv,
    )
    .await?;

    if !plan.can_apply {
        return Err(invalid_code(ErrorCode::InvalidCsvRows));
    }

    let close_missing_applied = input.scan_complete && policy.close_missing_on_complete_scan;
    let csv_digest = sha256_hex(input.csv.as_bytes());

    let (batch_id, imported_at) = sqlx::query_as::<_, (i64, DateTime<Utc>)>(
        "INSERT INTO vulnerability_import_batches
             (workspace_id, source, scanner_name, scan_complete, close_missing_applied,
              csv_digest, created_count, updated_count, unchanged_count, closed_as_fixed_count,
              imported_by_member_id, request_id, request_digest)
         VALUES ($1, $2, $3, $4, $5, $6, 0, 0, 0, 0, $7, $8, $9)
         ON CONFLICT (workspace_id, imported_by_member_id, request_id) DO NOTHING
         RETURNING id, imported_at",
    )
    .bind(&member.workspace_id)
    .bind(input.source.as_str())
    .bind(&plan.scanner_name)
    .bind(input.scan_complete)
    .bind(close_missing_applied)
    .bind(&csv_digest)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(digest.as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?
    .ok_or_else(|| conflict(ErrorCode::RequestIdReused))?;

    let mut created_count: i64 = 0;
    let mut updated_count: i64 = 0;
    let mut unchanged_count: i64 = 0;
    let mut closed_as_fixed_count: i64 = 0;
    let today = today_utc(&mut tx).await?;

    for item in plan.planned_rows {
        match item {
            PlannedRow::New(row) => {
                let refs_json = serde_json::to_value(&row.references).map_err(|_| invalid())?;
                let vuln_id = sqlx::query_scalar::<_, i64>(
                    "INSERT INTO vulnerabilities
                         (workspace_id, source, title, description, affected_scope_id,
                          severity, severity_scale, cvss_score_tenths, cvss_vector,
                          found_at, due_date, policy_days_at_recording, owner_member_id,
                          status, references_json, scanner_name, external_key, import_batch_id,
                          created_by_member_id, updated_by_member_id)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
                             'open', $14, $15, $16, $17, $18, $18)
                     RETURNING id",
                )
                .bind(&member.workspace_id)
                .bind(input.source.as_str())
                .bind(&row.title)
                .bind(&row.description)
                .bind(row.affected_scope_id)
                .bind(row.severity.as_str())
                .bind(row.severity_scale.as_str())
                .bind(row.cvss_score_tenths)
                .bind(&row.cvss_vector)
                .bind(row.found_at)
                .bind(row.due_date)
                .bind(row.policy_days)
                .bind(&row.owner_member_id)
                .bind(refs_json)
                .bind(&plan.scanner_name)
                .bind(&row.external_key)
                .bind(batch_id)
                .bind(&member.member_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(errors::database_input)?;

                let summary = format!(
                    "Imported from '{}' (row {}, batch #{batch_id}); due date {} ({} days).",
                    plan.scanner_name,
                    row.row_number,
                    format_human_date(row.due_date),
                    row.policy_days
                );
                record_history(
                    &mut tx,
                    &member,
                    vuln_id,
                    "imported_created",
                    &summary,
                    None,
                    None,
                )
                .await?;
                super::tell_owner(&mut tx, &member, vuln_id).await?;
                checked_inc(&mut created_count)?;
            }
            PlannedRow::Updated { existing_id, row } => {
                let mut locked =
                    super::store::lock_vulnerability(&mut tx, &member.workspace_id, existing_id)
                        .await?;
                super::store::materialize_expired_acceptance_if_needed(
                    &mut tx,
                    &member,
                    &mut locked,
                    today,
                )
                .await?;
                if locked.status != "open" && locked.status != "in_progress" {
                    checked_inc(&mut unchanged_count)?;
                    continue;
                }
                // The preview read the owner before this lock. An owner the file leaves alone stays whoever it is
                // now, and one the file gives it is judged as a new owner if it is not theirs already.
                let owner_member_id = if row.owner_explicit {
                    row.owner_member_id
                } else {
                    locked.owner_member_id.clone()
                };
                if locked.owner_member_id != owner_member_id {
                    access::require_owner(
                        &mut tx,
                        &member.workspace_id,
                        &owner_member_id,
                        &VULNERABILITY_OWNERS,
                    )
                    .await?;
                }
                // Metadata updates NEVER move due_date, found_at, severity, or closed_timeliness.
                let refs_json = serde_json::to_value(&row.references).map_err(|_| invalid())?;
                sqlx::query(
                    "UPDATE vulnerabilities
                     SET title = $3,
                         description = $4,
                         affected_scope_id = $5,
                         severity_scale = $6,
                         cvss_score_tenths = $7,
                         cvss_vector = $8,
                         owner_member_id = $9,
                         references_json = $10,
                         import_batch_id = $11,
                         updated_at = statement_timestamp(),
                         updated_by_member_id = $12
                     WHERE workspace_id = $1 AND id = $2",
                )
                .bind(&member.workspace_id)
                .bind(existing_id)
                .bind(&row.title)
                .bind(&row.description)
                .bind(row.affected_scope_id)
                .bind(row.severity_scale.as_str())
                .bind(row.cvss_score_tenths)
                .bind(&row.cvss_vector)
                .bind(&owner_member_id)
                .bind(refs_json)
                .bind(batch_id)
                .bind(&member.member_id)
                .execute(&mut *tx)
                .await
                .map_err(errors::database_input)?;
                if locked.owner_member_id != owner_member_id {
                    super::tell_owner(&mut tx, &member, existing_id).await?;
                }

                let summary = format!(
                    "Updated metadata from '{}' import batch #{batch_id} (due date unchanged).",
                    plan.scanner_name
                );
                record_history(
                    &mut tx,
                    &member,
                    existing_id,
                    "imported_updated",
                    &summary,
                    None,
                    None,
                )
                .await?;
                checked_inc(&mut updated_count)?;
            }
            PlannedRow::Unchanged => {
                checked_inc(&mut unchanged_count)?;
            }
            PlannedRow::Error => {
                return Err(invalid_code(ErrorCode::InvalidCsvRows));
            }
        }
    }

    if close_missing_applied {
        for missing in &plan.missing_from_scan {
            let missing_id = positive_id(&missing.id)?;
            let mut locked =
                super::store::lock_vulnerability(&mut tx, &member.workspace_id, missing_id).await?;
            super::store::materialize_expired_acceptance_if_needed(
                &mut tx,
                &member,
                &mut locked,
                today,
            )
            .await?;
            if locked.status != "open" && locked.status != "in_progress" {
                continue;
            }
            let (timeliness, ever_closed_late) =
                closure_timeliness(locked.ever_closed_late, today, locked.due_date);
            let closed_timeliness = timeliness.as_str();
            let note = format!(
                "Not reported in complete scan '{}' (import #{batch_id}).",
                plan.scanner_name
            );
            sqlx::query(
                "UPDATE vulnerabilities
                 SET status = 'fixed',
                     closed_timeliness = $3,
                     ever_closed_late = $4,
                     closed_at = statement_timestamp(),
                     closed_by_member_id = $5,
                     closure_evidence_note = $6,
                     closure_evidence_reference = NULL,
                     closure_evidence_document_id = NULL,
                     closure_scan_batch_id = $7,
                     accepted_expires_on = NULL,
                     updated_at = statement_timestamp(),
                     updated_by_member_id = $5
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&member.workspace_id)
            .bind(missing_id)
            .bind(closed_timeliness)
            .bind(ever_closed_late)
            .bind(&member.member_id)
            .bind(&note)
            .bind(batch_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;

            let summary = format!(
                "Closed as fixed ({closed_timeliness}) because complete scan '{}' (batch #{batch_id}) no longer reported it.",
                plan.scanner_name
            );
            record_history(
                &mut tx,
                &member,
                missing_id,
                "imported_closed_fixed",
                &summary,
                None,
                None,
            )
            .await?;
            checked_inc(&mut closed_as_fixed_count)?;
        }
    }

    let created_i32 = i32::try_from(created_count).map_err(|_| invalid())?;
    let updated_i32 = i32::try_from(updated_count).map_err(|_| invalid())?;
    let unchanged_i32 = i32::try_from(unchanged_count).map_err(|_| invalid())?;
    let closed_i32 = i32::try_from(closed_as_fixed_count).map_err(|_| invalid())?;

    sqlx::query(
        "UPDATE vulnerability_import_batches
         SET created_count = $3,
             updated_count = $4,
             unchanged_count = $5,
             closed_as_fixed_count = $6
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(batch_id)
    .bind(created_i32)
    .bind(updated_i32)
    .bind(unchanged_i32)
    .bind(closed_i32)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    record_event(&mut tx, &member, "vulnerability_imported", None).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    Ok((
        StatusCode::CREATED,
        Json(VulnerabilityImportResult {
            access: member,
            batch_id: batch_id.to_string(),
            source: input.source,
            scanner_name: plan.scanner_name,
            scan_complete: input.scan_complete,
            close_missing_applied,
            summary: VulnerabilityImportApplySummary {
                created_count,
                updated_count,
                unchanged_count,
                closed_as_fixed_count,
            },
            imported_at,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_parser_handles_quotes_escaped_quotes_bom_and_crlf() {
        let input = "\u{feff}title,severity,found_at,description\r\n\"SQL, injection\",High,2026-01-10,\"Line 1\n\"\"quoted\"\"\"\r\n\r\n";
        let rows = parse_csv(input).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0],
            vec!["title", "severity", "found_at", "description"]
        );
        assert_eq!(
            rows[1],
            vec!["SQL, injection", "High", "2026-01-10", "Line 1\n\"quoted\""]
        );
    }
}
