use super::{
    ChangeCategory, ChangeOutcome, ChangeType, TICKET_REF_MAX, has_happened, valid_day,
    valid_timestamp,
};
use crate::{
    AppError, ErrorCode,
    errors::{invalid, invalid_code},
    limits::{TEXT_MAX, TITLE_MAX},
    register_csv,
};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_core::canonical_json::hex_lower;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub struct ParsedRow {
    pub row_number: i32,
    pub title: String,
    pub description: String,
    pub category: ChangeCategory,
    pub change_type: ChangeType,
    pub system_scope_entry_id: Option<i64>,
    pub system_name: Option<String>,
    pub planned_at: Option<DateTime<Utc>>,
    pub actual_at: Option<DateTime<Utc>>,
    pub approved_at: Option<DateTime<Utc>>,
    pub outcome: Option<ChangeOutcome>,
    pub risk_impact_note: String,
    pub testing_note: String,
    pub rollback_plan: String,
    pub linked_ticket_ref: Option<String>,
    pub external_ref: Option<String>,
    pub dedup_key: String,
}

pub enum ClassifiedRow {
    New(Box<ParsedRow>),
    Duplicate {
        row_number: i32,
        title: String,
        category: ChangeCategory,
        change_type: ChangeType,
        external_ref: Option<String>,
        system_name: Option<String>,
        existing_change_id: Option<String>,
    },
    Invalid {
        row_number: i32,
        title: Option<String>,
        category: Option<ChangeCategory>,
        change_type: Option<ChangeType>,
        external_ref: Option<String>,
        error: String,
    },
}

fn normalize_header(raw: &str) -> String {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    let mut out = String::with_capacity(trimmed.len());
    let mut last_sep = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_sep = false;
        } else if !last_sep && !out.is_empty() {
            out.push('_');
            last_sep = true;
        }
    }
    out.trim_end_matches('_').to_owned()
}

pub fn parse_category(raw: &str) -> Option<ChangeCategory> {
    let normalized = normalize_header(raw);
    match normalized.as_str() {
        "cloud_console_and_iam"
        | "cloud_console_iam"
        | "cloud_console"
        | "cloud_console_iam_kms_and_network_firewall_edits"
        | "firewall_and_network"
        | "network_or_firewall"
        | "network_and_firewall"
        | "iam" => Some(ChangeCategory::CloudConsoleAndIam),
        "idp_and_sso_policies"
        | "idp_and_sso"
        | "idp_or_sso_policy"
        | "identity_provider_and_sso"
        | "identity_provider_sso_mfa_and_session_policy_changes"
        | "sso"
        | "idp" => Some(ChangeCategory::IdpAndSsoPolicies),
        "saas_security_configuration"
        | "saas_security_config"
        | "saas_security_settings"
        | "core_saas_security_and_data_sharing_settings"
        | "saas" => Some(ChangeCategory::SaasSecurityConfiguration),
        "dns_tls_and_email_auth"
        | "dns_and_tls"
        | "dns_tls_or_email_auth"
        | "dns_tls_and_email_domain_authentication_records"
        | "dns" => Some(ChangeCategory::DnsTlsAndEmailAuth),
        "production_database_manual"
        | "database_and_backup"
        | "database"
        | "manual_production_database_schema_or_data_updates"
        | "db" => Some(ChangeCategory::ProductionDatabaseManual),
        "endpoint_mdm_and_edr_policies"
        | "mdm_or_edr_policy"
        | "mdm_and_edr"
        | "mdm_edr_and_endpoint_security_policy_changes"
        | "endpoint" => Some(ChangeCategory::EndpointMdmAndEdrPolicies),
        _ => None,
    }
}

pub fn parse_change_type(raw: &str) -> Option<ChangeType> {
    match normalize_header(raw).as_str() {
        "standard" | "standard_preapproved" | "pre_approved" => Some(ChangeType::Standard),
        "normal" => Some(ChangeType::Normal),
        "emergency" | "break_glass" => Some(ChangeType::Emergency),
        _ => None,
    }
}

pub fn parse_outcome(raw: &str) -> Option<ChangeOutcome> {
    match normalize_header(raw).as_str() {
        "successful" | "success" => Some(ChangeOutcome::Successful),
        "rolled_back" | "rollback" => Some(ChangeOutcome::RolledBack),
        "failed" | "fail" => Some(ChangeOutcome::Failed),
        _ => None,
    }
}

pub fn parse_flexible_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return valid_timestamp(dt.with_timezone(&Utc)).ok();
    }
    if let Ok(day) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        let day = valid_day(day).ok()?;
        let dt = day.and_hms_opt(0, 0, 0)?.and_utc();
        return valid_timestamp(dt).ok();
    }
    None
}

fn normalize_key_part(value: &str) -> String {
    value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Deterministic, normalized deduplication digest for CSV rows (batch7-common normalization).
#[allow(clippy::too_many_arguments)]
pub fn compute_dedup_key(
    source_name: &str,
    external_ref: Option<&str>,
    linked_ticket_ref: Option<&str>,
    title: &str,
    category: ChangeCategory,
    change_type: ChangeType,
    system_scope_entry_id: Option<i64>,
    planned_at: Option<DateTime<Utc>>,
    actual_at: Option<DateTime<Utc>>,
    description: &str,
) -> String {
    let norm_source = normalize_key_part(source_name);
    let mut hasher = Sha256::new();
    let ref_key = external_ref
        .or(linked_ticket_ref)
        .map(normalize_key_part)
        .filter(|s| !s.is_empty());
    if let Some(ref_val) = ref_key {
        hasher.update(b"ref\0");
        hasher.update(norm_source.as_bytes());
        hasher.update([0]);
        hasher.update(ref_val.as_bytes());
    } else {
        hasher.update(b"row\0");
        hasher.update(norm_source.as_bytes());
        hasher.update([0]);
        hasher.update(normalize_key_part(title).as_bytes());
        hasher.update([0]);
        hasher.update(category.as_str().as_bytes());
        hasher.update([0]);
        hasher.update(change_type.as_str().as_bytes());
        hasher.update([0]);
        if let Some(sys_id) = system_scope_entry_id {
            hasher.update(sys_id.to_string().as_bytes());
        }
        hasher.update([0]);
        if let Some(dt) = planned_at {
            hasher.update(dt.to_rfc3339().as_bytes());
        }
        hasher.update([0]);
        if let Some(dt) = actual_at {
            hasher.update(dt.to_rfc3339().as_bytes());
        }
        hasher.update([0]);
        hasher.update(normalize_key_part(description).as_bytes());
    }
    hex_lower(hasher.finalize())
}

pub struct SystemLookup {
    by_id: HashMap<i64, String>,
    by_name: HashMap<String, (i64, String)>,
}

impl SystemLookup {
    pub fn new(rows: Vec<(i64, String)>) -> Self {
        let mut by_id = HashMap::with_capacity(rows.len());
        let mut by_name = HashMap::with_capacity(rows.len());
        for (id, name) in rows {
            by_id.insert(id, name.clone());
            by_name
                .entry(normalize_key_part(&name))
                .or_insert((id, name));
        }
        Self { by_id, by_name }
    }

    fn resolve(&self, raw: &str) -> Option<(i64, String)> {
        let trimmed = raw.trim();
        if let Ok(id) = trimmed.parse::<i64>()
            && let Some(name) = self.by_id.get(&id)
        {
            return Some((id, name.clone()));
        }
        self.by_name.get(&normalize_key_part(trimmed)).cloned()
    }
}

struct ColumnMap {
    title: Option<usize>,
    description: Option<usize>,
    category: Option<usize>,
    change_type: Option<usize>,
    system: Option<usize>,
    planned_at: Option<usize>,
    actual_at: Option<usize>,
    approved_at: Option<usize>,
    outcome: Option<usize>,
    risk_impact_note: Option<usize>,
    testing_note: Option<usize>,
    rollback_plan: Option<usize>,
    linked_ticket_ref: Option<usize>,
    external_ref: Option<usize>,
}

impl ColumnMap {
    fn from_headers(headers: &csv::StringRecord) -> Result<Self, AppError> {
        let mut map = Self {
            title: None,
            description: None,
            category: None,
            change_type: None,
            system: None,
            planned_at: None,
            actual_at: None,
            approved_at: None,
            outcome: None,
            risk_impact_note: None,
            testing_note: None,
            rollback_plan: None,
            linked_ticket_ref: None,
            external_ref: None,
        };
        for (idx, raw) in headers.iter().enumerate() {
            match normalize_header(raw).as_str() {
                "title" | "summary" | "change_title" => {
                    map.title.get_or_insert(idx);
                }
                "description" | "details" => {
                    map.description.get_or_insert(idx);
                }
                "category" | "change_category" => {
                    map.category.get_or_insert(idx);
                }
                "change_type" | "type" => {
                    map.change_type.get_or_insert(idx);
                }
                "system" | "system_id" | "system_name" | "system_scope_entry_id" | "asset" => {
                    map.system.get_or_insert(idx);
                }
                "planned_at" | "planned_time" | "planned" => {
                    map.planned_at.get_or_insert(idx);
                }
                "actual_at" | "actual_time" | "implemented_at" | "executed_at" => {
                    map.actual_at.get_or_insert(idx);
                }
                "approved_at" | "approved_time" => {
                    map.approved_at.get_or_insert(idx);
                }
                "outcome" | "result" => {
                    map.outcome.get_or_insert(idx);
                }
                "risk_impact_note" | "risk_impact" | "risk_and_impact" | "impact" => {
                    map.risk_impact_note.get_or_insert(idx);
                }
                "testing_note" | "testing" | "test_note" => {
                    map.testing_note.get_or_insert(idx);
                }
                "rollback_plan" | "rollback" => {
                    map.rollback_plan.get_or_insert(idx);
                }
                "linked_ticket_ref" | "ticket_ref" | "ticket" => {
                    map.linked_ticket_ref.get_or_insert(idx);
                }
                "external_ref" | "external_id" | "id" | "ticket_id" | "change_id" => {
                    map.external_ref.get_or_insert(idx);
                }
                _ => {}
            }
        }
        if map.title.is_none() || map.category.is_none() || map.change_type.is_none() {
            return Err(invalid_code(ErrorCode::MissingRequiredColumns));
        }
        Ok(map)
    }

    fn cell<'a>(&self, record: &'a csv::StringRecord, col: Option<usize>) -> &'a str {
        col.and_then(|idx| record.get(idx)).unwrap_or("").trim()
    }
}

fn bounded_csv_text(raw: &str, max: usize, field: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.contains('\0') {
        return Err(format!("{field} contains invalid characters"));
    }
    if trimmed.chars().count() > max {
        return Err(format!("{field} exceeds {max} characters"));
    }
    Ok(trimmed.to_owned())
}

fn optional_csv_text(raw: &str, max: usize, field: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    bounded_csv_text(trimmed, max, field).map(Some)
}

/// Validate headers before the caller loads the workspace systems used to resolve rows.
pub struct ChangeCsv<'a> {
    reader: csv::Reader<&'a [u8]>,
    cols: ColumnMap,
}

pub struct ParsedBatch {
    pub rows: Vec<Result<ParsedRow, ClassifiedRow>>,
    pub candidate_keys: Vec<String>,
}

impl<'a> ChangeCsv<'a> {
    pub fn from_headers(csv_text: &'a str) -> Result<Self, AppError> {
        if csv_text.contains('\0') {
            return Err(invalid());
        }
        let delimiter = u8::try_from(register_csv::delimiter(csv_text)).unwrap_or(b',');
        let mut reader = csv::ReaderBuilder::new()
            .has_headers(true)
            .flexible(true)
            .delimiter(delimiter)
            .from_reader(csv_text.as_bytes());
        let headers = reader
            .headers()
            .map_err(|_| invalid_code(ErrorCode::InvalidCsv))?
            .clone();
        if headers.is_empty() {
            return Err(invalid_code(ErrorCode::EmptyCsv));
        }
        let cols = ColumnMap::from_headers(&headers)?;

        Ok(Self { reader, cols })
    }

    pub fn parse(self, source_name: &str, systems: &SystemLookup) -> Result<ParsedBatch, AppError> {
        let Self { mut reader, cols } = self;

        let mut raw_records = Vec::new();
        for result in reader.records() {
            let record = result.map_err(|_| invalid_code(ErrorCode::InvalidCsv))?;
            if record.iter().all(|field| field.trim().is_empty()) {
                continue;
            }
            let _ = raw_records.len().checked_add(1).ok_or_else(invalid)?;
            raw_records.push(record);
        }
        if raw_records.is_empty() {
            return Err(invalid_code(ErrorCode::EmptyCsv));
        }

        // Parse all rows first so we can batch-check deduplication keys in one SQL query.
        let mut parsed_rows: Vec<Result<ParsedRow, ClassifiedRow>> =
            Vec::with_capacity(raw_records.len());
        let mut candidate_keys: Vec<String> = Vec::new();

        for (idx, record) in raw_records.iter().enumerate() {
            // Row 1 is the header; data rows start at 2.
            let row_number =
                i32::try_from(idx.checked_add(2).ok_or_else(invalid)?).map_err(|_| invalid())?;
            let raw_title = cols.cell(record, cols.title);
            let raw_cat = cols.cell(record, cols.category);
            let raw_type = cols.cell(record, cols.change_type);
            let raw_ext = cols.cell(record, cols.external_ref);

            let title_preview = (!raw_title.is_empty()).then(|| raw_title.to_owned());
            let category = parse_category(raw_cat);
            let change_type = parse_change_type(raw_type);
            let external_ref_preview = (!raw_ext.is_empty()).then(|| raw_ext.to_owned());

            let invalid_row = |msg: String| {
                Err(ClassifiedRow::Invalid {
                    row_number,
                    title: title_preview.clone(),
                    category,
                    change_type,
                    external_ref: external_ref_preview.clone(),
                    error: msg,
                })
            };

            let title = match bounded_csv_text(raw_title, TITLE_MAX, "title") {
                Ok(val) if !val.is_empty() => val,
                Ok(_) => {
                    parsed_rows.push(invalid_row("title is required".to_owned()));
                    continue;
                }
                Err(err) => {
                    parsed_rows.push(invalid_row(err));
                    continue;
                }
            };
            let Some(category) = category else {
                parsed_rows.push(invalid_row(format!("unknown category '{raw_cat}'")));
                continue;
            };
            let Some(change_type) = change_type else {
                parsed_rows.push(invalid_row(format!("unknown change_type '{raw_type}'")));
                continue;
            };
            let description = match bounded_csv_text(
                cols.cell(record, cols.description),
                TEXT_MAX,
                "description",
            ) {
                Ok(v) => v,
                Err(err) => {
                    parsed_rows.push(invalid_row(err));
                    continue;
                }
            };
            let risk_impact_note = match bounded_csv_text(
                cols.cell(record, cols.risk_impact_note),
                TEXT_MAX,
                "risk_impact_note",
            ) {
                Ok(v) => v,
                Err(err) => {
                    parsed_rows.push(invalid_row(err));
                    continue;
                }
            };
            let testing_note = match bounded_csv_text(
                cols.cell(record, cols.testing_note),
                TEXT_MAX,
                "testing_note",
            ) {
                Ok(v) => v,
                Err(err) => {
                    parsed_rows.push(invalid_row(err));
                    continue;
                }
            };
            let rollback_plan = match bounded_csv_text(
                cols.cell(record, cols.rollback_plan),
                TEXT_MAX,
                "rollback_plan",
            ) {
                Ok(v) => v,
                Err(err) => {
                    parsed_rows.push(invalid_row(err));
                    continue;
                }
            };
            let linked_ticket_ref = match optional_csv_text(
                cols.cell(record, cols.linked_ticket_ref),
                TICKET_REF_MAX,
                "linked_ticket_ref",
            ) {
                Ok(v) => v,
                Err(err) => {
                    parsed_rows.push(invalid_row(err));
                    continue;
                }
            };
            let external_ref = match optional_csv_text(raw_ext, TICKET_REF_MAX, "external_ref") {
                Ok(v) => v,
                Err(err) => {
                    parsed_rows.push(invalid_row(err));
                    continue;
                }
            };

            let raw_system = cols.cell(record, cols.system);
            let (system_scope_entry_id, system_name) = if raw_system.is_empty() {
                (None, None)
            } else if let Some((id, name)) = systems.resolve(raw_system) {
                (Some(id), Some(name))
            } else {
                parsed_rows.push(invalid_row(format!("unknown system '{raw_system}'")));
                continue;
            };

            let raw_planned = cols.cell(record, cols.planned_at);
            let planned_at = if raw_planned.is_empty() {
                None
            } else if let Some(dt) = parse_flexible_timestamp(raw_planned) {
                Some(dt)
            } else {
                parsed_rows.push(invalid_row(format!("invalid planned_at '{raw_planned}'")));
                continue;
            };

            let raw_actual = cols.cell(record, cols.actual_at);
            let actual_at = if raw_actual.is_empty() {
                None
            } else if let Some(dt) = parse_flexible_timestamp(raw_actual) {
                if !has_happened(dt, Utc::now()) {
                    parsed_rows.push(invalid_row(format!(
                        "actual_at '{raw_actual}' is in the future"
                    )));
                    continue;
                }
                Some(dt)
            } else {
                parsed_rows.push(invalid_row(format!("invalid actual_at '{raw_actual}'")));
                continue;
            };

            let raw_approved = cols.cell(record, cols.approved_at);
            let approved_at = if raw_approved.is_empty() {
                None
            } else if let Some(dt) = parse_flexible_timestamp(raw_approved) {
                if !has_happened(dt, Utc::now()) {
                    parsed_rows.push(invalid_row(format!(
                        "approved_at '{raw_approved}' is in the future"
                    )));
                    continue;
                }
                Some(dt)
            } else {
                parsed_rows.push(invalid_row(format!("invalid approved_at '{raw_approved}'")));
                continue;
            };

            let raw_outcome = cols.cell(record, cols.outcome);
            let outcome = if raw_outcome.is_empty() {
                None
            } else if let Some(val) = parse_outcome(raw_outcome) {
                Some(val)
            } else {
                parsed_rows.push(invalid_row(format!("invalid outcome '{raw_outcome}'")));
                continue;
            };

            let dedup_key = compute_dedup_key(
                source_name,
                external_ref.as_deref(),
                linked_ticket_ref.as_deref(),
                &title,
                category,
                change_type,
                system_scope_entry_id,
                planned_at,
                actual_at,
                &description,
            );
            candidate_keys.push(dedup_key.clone());
            parsed_rows.push(Ok(ParsedRow {
                row_number,
                title,
                description,
                category,
                change_type,
                system_scope_entry_id,
                system_name,
                planned_at,
                actual_at,
                approved_at,
                outcome,
                risk_impact_note,
                testing_note,
                rollback_plan,
                linked_ticket_ref,
                external_ref,
                dedup_key,
            }));
        }

        Ok(ParsedBatch {
            rows: parsed_rows,
            candidate_keys,
        })
    }
}
