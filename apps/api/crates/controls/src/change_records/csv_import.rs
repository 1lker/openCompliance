use std::collections::{HashMap, HashSet};

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error,
    control_register::{TEXT_MAX, TITLE_MAX, invalid, text},
};

use super::{
    model::{
        CHECKLIST_LEN, ChangeCategory, ChangeHistoryAction, ChangeOutcome, ChangeState, ChangeType,
        SOURCE_NAME_MAX, TICKET_REF_MAX, conflict, emergency_due_at, valid_day, valid_timestamp,
        validate_request_id,
    },
    store::{append_history, read_emergency_window_hours, record_activity},
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CsvPreviewRowStatus {
    New,
    Duplicate,
    Invalid,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreviewCsvImportRequest {
    pub source_name: String,
    pub csv_text: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CommitCsvImportRequest {
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub source_name: String,
    pub csv_text: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CsvPreviewSummary {
    pub total_rows: i32,
    pub new_count: i32,
    pub duplicate_count: i32,
    pub invalid_count: i32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CsvPreviewRow {
    pub row_number: i32,
    pub status: CsvPreviewRowStatus,
    #[schema(required = true)]
    pub title: Option<String>,
    #[schema(required = true)]
    pub category: Option<ChangeCategory>,
    #[schema(required = true)]
    pub change_type: Option<ChangeType>,
    #[schema(required = true)]
    pub external_ref: Option<String>,
    #[schema(required = true)]
    pub system_name: Option<String>,
    #[schema(required = true)]
    pub existing_change_id: Option<String>,
    #[schema(required = true)]
    pub error: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CsvImportPreviewResponse {
    pub access: Member,
    pub source_name: String,
    pub summary: CsvPreviewSummary,
    pub rows: Vec<CsvPreviewRow>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CsvImportCommitResponse {
    pub access: Member,
    pub import_id: String,
    pub source_name: String,
    pub imported_at: DateTime<Utc>,
    pub total_rows: i32,
    pub created_count: i32,
    pub duplicate_count: i32,
    pub created_change_ids: Vec<String>,
}

pub(crate) struct ParsedRow {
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

pub(crate) enum ClassifiedRow {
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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
    hex(&hasher.finalize())
}

struct SystemLookup {
    by_id: HashMap<i64, String>,
    by_name: HashMap<String, (i64, String)>,
}

impl SystemLookup {
    async fn load(connection: &mut PgConnection, workspace_id: &str) -> Result<Self, ApiFailure> {
        let rows = sqlx::query_as::<_, (i64, String)>(
            "SELECT entry.id, entry.name
             FROM program_scope_current_entries entry
             WHERE entry.workspace_id = $1
               AND program_scope_entry_in_scope(entry.workspace_id, entry.id, program_scope_today(), 'infinity')
             ORDER BY entry.id ASC",
        )
        .bind(workspace_id)
        .fetch_all(connection)
        .await
        .map_err(access::unavailable)?;
        let mut by_id = HashMap::with_capacity(rows.len());
        let mut by_name = HashMap::with_capacity(rows.len());
        for (id, name) in rows {
            by_id.insert(id, name.clone());
            by_name
                .entry(normalize_key_part(&name))
                .or_insert((id, name));
        }
        Ok(Self { by_id, by_name })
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
    fn from_headers(headers: &csv::StringRecord) -> Result<Self, ApiFailure> {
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
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "missing_required_columns",
            ));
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

async fn analyze_csv(
    connection: &mut PgConnection,
    workspace_id: &str,
    source_name: &str,
    csv_text: &str,
) -> Result<(Vec<ClassifiedRow>, CsvPreviewSummary), ApiFailure> {
    if csv_text.contains('\0') {
        return Err(invalid());
    }
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(csv_text.as_bytes());
    let headers = reader
        .headers()
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_csv"))?
        .clone();
    if headers.is_empty() {
        return Err(api_error(StatusCode::BAD_REQUEST, "empty_csv"));
    }
    let cols = ColumnMap::from_headers(&headers)?;
    let systems = SystemLookup::load(connection, workspace_id).await?;

    let mut raw_records = Vec::new();
    for result in reader.records() {
        let record = result.map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_csv"))?;
        if record.iter().all(|field| field.trim().is_empty()) {
            continue;
        }
        let _ = raw_records.len().checked_add(1).ok_or_else(invalid)?;
        raw_records.push(record);
    }
    if raw_records.is_empty() {
        return Err(api_error(StatusCode::BAD_REQUEST, "empty_csv"));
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
        let description =
            match bounded_csv_text(cols.cell(record, cols.description), TEXT_MAX, "description") {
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
            Some(dt)
        } else {
            parsed_rows.push(invalid_row(format!("invalid actual_at '{raw_actual}'")));
            continue;
        };

        let raw_approved = cols.cell(record, cols.approved_at);
        let approved_at = if raw_approved.is_empty() {
            None
        } else if let Some(dt) = parse_flexible_timestamp(raw_approved) {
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

    let existing_rows = if candidate_keys.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as::<_, (String, i64)>(
            "SELECT import_dedup_key, id FROM change_records
             WHERE workspace_id = $1 AND import_dedup_key = ANY($2)",
        )
        .bind(workspace_id)
        .bind(&candidate_keys)
        .fetch_all(connection)
        .await
        .map_err(access::unavailable)?
    };
    let existing_by_key: HashMap<String, String> = existing_rows
        .into_iter()
        .map(|(k, id)| (k, id.to_string()))
        .collect();

    let mut seen_in_batch: HashSet<String> = HashSet::new();
    let mut classified = Vec::with_capacity(parsed_rows.len());
    let mut new_count: i32 = 0;
    let mut duplicate_count: i32 = 0;
    let mut invalid_count: i32 = 0;

    for entry in parsed_rows {
        match entry {
            Err(invalid_row) => {
                invalid_count = invalid_count.checked_add(1).ok_or_else(invalid)?;
                classified.push(invalid_row);
            }
            Ok(row) => {
                if let Some(existing_id) = existing_by_key.get(&row.dedup_key) {
                    duplicate_count = duplicate_count.checked_add(1).ok_or_else(invalid)?;
                    classified.push(ClassifiedRow::Duplicate {
                        row_number: row.row_number,
                        title: row.title,
                        category: row.category,
                        change_type: row.change_type,
                        external_ref: row.external_ref,
                        system_name: row.system_name,
                        existing_change_id: Some(existing_id.clone()),
                    });
                } else if !seen_in_batch.insert(row.dedup_key.clone()) {
                    duplicate_count = duplicate_count.checked_add(1).ok_or_else(invalid)?;
                    classified.push(ClassifiedRow::Duplicate {
                        row_number: row.row_number,
                        title: row.title,
                        category: row.category,
                        change_type: row.change_type,
                        external_ref: row.external_ref,
                        system_name: row.system_name,
                        existing_change_id: None,
                    });
                } else {
                    new_count = new_count.checked_add(1).ok_or_else(invalid)?;
                    classified.push(ClassifiedRow::New(Box::new(row)));
                }
            }
        }
    }

    let total_rows = new_count
        .checked_add(duplicate_count)
        .and_then(|n| n.checked_add(invalid_count))
        .ok_or_else(invalid)?;
    let summary = CsvPreviewSummary {
        total_rows,
        new_count,
        duplicate_count,
        invalid_count,
    };
    Ok((classified, summary))
}

#[utoipa::path(
    post, path = "/api/changes/imports/preview", operation_id = "previewChangeCsvImport",
    request_body = PreviewCsvImportRequest,
    responses(
        (status = 200, description = "Validated CSV preview classifying each row as new, duplicate or invalid without writing to the database", body = CsvImportPreviewResponse),
        (status = 400, description = "Invalid CSV, empty_csv or missing_required_columns", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 413, description = "import_too_large: request body exceeds OPEN_COMPLIANCE_CONTROL_IMPORT_MAX_BYTES (default 2 MiB)", body = ApiError),
        (status = 500, description = "CSV preview failed", body = ApiError)
    )
)]
pub async fn preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<PreviewCsvImportRequest>, JsonRejection>,
) -> Result<Json<CsvImportPreviewResponse>, ApiFailure> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let source_name = text(&input.source_name, SOURCE_NAME_MAX)?;
    let (classified, summary) =
        analyze_csv(&mut tx, &member.workspace_id, &source_name, &input.csv_text).await?;
    let rows = classified
        .into_iter()
        .map(|row| match row {
            ClassifiedRow::New(parsed) => CsvPreviewRow {
                row_number: parsed.row_number,
                status: CsvPreviewRowStatus::New,
                title: Some(parsed.title),
                category: Some(parsed.category),
                change_type: Some(parsed.change_type),
                external_ref: parsed.external_ref,
                system_name: parsed.system_name,
                existing_change_id: None,
                error: None,
            },
            ClassifiedRow::Duplicate {
                row_number,
                title,
                category,
                change_type,
                external_ref,
                system_name,
                existing_change_id,
            } => CsvPreviewRow {
                row_number,
                status: CsvPreviewRowStatus::Duplicate,
                title: Some(title),
                category: Some(category),
                change_type: Some(change_type),
                external_ref,
                system_name,
                existing_change_id,
                error: None,
            },
            ClassifiedRow::Invalid {
                row_number,
                title,
                category,
                change_type,
                external_ref,
                error,
            } => CsvPreviewRow {
                row_number,
                status: CsvPreviewRowStatus::Invalid,
                title,
                category,
                change_type,
                external_ref,
                system_name: None,
                existing_change_id: None,
                error: Some(error),
            },
        })
        .collect();
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(CsvImportPreviewResponse {
        access: member,
        source_name,
        summary,
        rows,
    }))
}

#[derive(sqlx::FromRow)]
struct SavedBatch {
    id: i64,
    source_name: String,
    csv_digest: String,
    imported_at: DateTime<Utc>,
    total_rows: i32,
    created_count: i32,
    duplicate_count: i32,
    created_change_ids: Vec<i64>,
}

async fn read_saved_batch(
    connection: &mut PgConnection,
    workspace_id: &str,
    member_id: &str,
    request_id: &str,
) -> Result<Option<SavedBatch>, ApiFailure> {
    sqlx::query_as::<_, SavedBatch>(
        "SELECT id, source_name, csv_digest, imported_at, total_rows, created_count,
                duplicate_count, created_change_ids
         FROM change_import_batches
         WHERE workspace_id = $1 AND imported_by_member_id = $2 AND request_id = $3",
    )
    .bind(workspace_id)
    .bind(member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)
}

fn replay_batch_response(
    member: Member,
    saved: SavedBatch,
    source_name: &str,
    csv_digest: &str,
) -> Result<(StatusCode, Json<CsvImportCommitResponse>), ApiFailure> {
    if saved.source_name != source_name || saved.csv_digest != csv_digest {
        return Err(conflict("request_id_reused"));
    }
    Ok((
        StatusCode::OK,
        Json(CsvImportCommitResponse {
            access: member,
            import_id: saved.id.to_string(),
            source_name: saved.source_name,
            imported_at: saved.imported_at,
            total_rows: saved.total_rows,
            created_count: saved.created_count,
            duplicate_count: saved.duplicate_count,
            created_change_ids: saved
                .created_change_ids
                .into_iter()
                .map(|id| id.to_string())
                .collect(),
        }),
    ))
}

#[utoipa::path(
    post, path = "/api/changes/imports", operation_id = "commitChangeCsvImport",
    request_body = CommitCsvImportRequest,
    responses(
        (status = 201, description = "CSV imported with source and date recorded; duplicates were skipped", body = CsvImportCommitResponse),
        (status = 200, description = "Idempotent re-import (0 new rows created) or exact requestId replay", body = CsvImportCommitResponse),
        (status = 400, description = "Invalid CSV, empty_csv, missing_required_columns or csv_has_invalid_rows", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 409, description = "request_id_reused", body = ApiError),
        (status = 413, description = "import_too_large: request body exceeds OPEN_COMPLIANCE_CONTROL_IMPORT_MAX_BYTES (default 2 MiB)", body = ApiError),
        (status = 500, description = "CSV import failed", body = ApiError)
    )
)]
pub async fn commit(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CommitCsvImportRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<CsvImportCommitResponse>), ApiFailure> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let request_id = validate_request_id(&input.request_id)?;
    let source_name = text(&input.source_name, SOURCE_NAME_MAX)?;
    let csv_digest = hex(&Sha256::digest(input.csv_text.as_bytes()));

    if let Some(saved) = read_saved_batch(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        &request_id,
    )
    .await?
    {
        let response = replay_batch_response(member, saved, &source_name, &csv_digest)?;
        tx.commit().await.map_err(access::unavailable)?;
        return Ok(response);
    }

    let (classified, summary) =
        analyze_csv(&mut tx, &member.workspace_id, &source_name, &input.csv_text).await?;
    if summary.invalid_count > 0 {
        return Err(api_error(StatusCode::BAD_REQUEST, "csv_has_invalid_rows"));
    }

    let inserted_batch = sqlx::query_as::<_, (i64, DateTime<Utc>)>(
        "INSERT INTO change_import_batches
             (workspace_id, source_name, csv_digest, total_rows, created_count, duplicate_count,
              created_change_ids, imported_by_member_id, request_id)
         VALUES ($1, $2, $3, $4, 0, $4, '{}', $5, $6)
         ON CONFLICT (workspace_id, imported_by_member_id, request_id) DO NOTHING
         RETURNING id, imported_at",
    )
    .bind(&member.workspace_id)
    .bind(&source_name)
    .bind(&csv_digest)
    .bind(summary.total_rows)
    .bind(&member.member_id)
    .bind(&request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?;

    let (batch_id, imported_at) = match inserted_batch {
        Some(batch) => batch,
        None => {
            let saved = read_saved_batch(
                &mut tx,
                &member.workspace_id,
                &member.member_id,
                &request_id,
            )
            .await?
            .ok_or_else(|| api_error(StatusCode::INTERNAL_SERVER_ERROR, "access_unavailable"))?;
            let response = replay_batch_response(member, saved, &source_name, &csv_digest)?;
            tx.commit().await.map_err(access::unavailable)?;
            return Ok(response);
        }
    };

    let window_hours = read_emergency_window_hours(&mut tx, &member.workspace_id).await?;
    let mut created_ids: Vec<i64> = Vec::new();
    let checklist = vec![false; CHECKLIST_LEN];

    for row in classified {
        let ClassifiedRow::New(parsed) = row else {
            continue;
        };
        let is_implemented = parsed.outcome.is_some() || parsed.actual_at.is_some();
        let (state, without_approval, emergency_window, emergency_due) = if is_implemented {
            match parsed.change_type {
                ChangeType::Normal => {
                    if let (Some(approved), Some(actual)) = (parsed.approved_at, parsed.actual_at)
                        && approved <= actual
                    {
                        (ChangeState::Implemented, false, None, None)
                    } else {
                        (ChangeState::ImplementedWithoutApproval, true, None, None)
                    }
                }
                ChangeType::Standard => (ChangeState::Implemented, false, None, None),
                ChangeType::Emergency => {
                    let (emg_window, emg_due) =
                        match (window_hours, parsed.actual_at, parsed.approved_at) {
                            (Some(hours), Some(actual), _) => {
                                let due = emergency_due_at(actual, hours)?;
                                (Some(hours), Some(due))
                            }
                            (Some(hours), None, None) => {
                                let due = emergency_due_at(imported_at, hours)?;
                                (Some(hours), Some(due))
                            }
                            _ => (None, None),
                        };
                    (ChangeState::Implemented, false, emg_window, emg_due)
                }
            }
        } else if parsed.approved_at.is_some() {
            (ChangeState::Approved, false, None, None)
        } else {
            (ChangeState::Draft, false, None, None)
        };

        let implemented_at = is_implemented.then_some(imported_at);
        let implemented_by = is_implemented.then_some(member.member_id.as_str());

        let inserted = sqlx::query_scalar::<_, i64>(
            "INSERT INTO change_records (
                 workspace_id, title, description, system_scope_entry_id, category, change_type,
                 state, implemented_without_approval, requester_member_id, planned_at, actual_at,
                 risk_impact_note, testing_note, rollback_plan, linked_ticket_ref, checklist_steps,
                 source, source_name, imported_at, import_batch_id, external_ref, import_dedup_key,
                 approved_at, implemented_at, implemented_by_member_id, outcome,
                 emergency_approval_window_hours, emergency_approval_due_at
             )
             VALUES (
                 $1, $2, $3, $4, $5, $6,
                 $7, $8, $9, $10, $11,
                 $12, $13, $14, $15, $16,
                 'csv_import', $17, $18, $19, $20, $21,
                 $22, $23, $24, $25,
                 $26, $27
             )
             ON CONFLICT (workspace_id, import_dedup_key) WHERE import_dedup_key IS NOT NULL
             DO NOTHING
             RETURNING id",
        )
        .bind(&member.workspace_id)
        .bind(&parsed.title)
        .bind(&parsed.description)
        .bind(parsed.system_scope_entry_id)
        .bind(parsed.category)
        .bind(parsed.change_type)
        .bind(state)
        .bind(without_approval)
        .bind(&member.member_id)
        .bind(parsed.planned_at)
        .bind(parsed.actual_at)
        .bind(&parsed.risk_impact_note)
        .bind(&parsed.testing_note)
        .bind(&parsed.rollback_plan)
        .bind(&parsed.linked_ticket_ref)
        .bind(&checklist)
        .bind(&source_name)
        .bind(imported_at)
        .bind(batch_id)
        .bind(&parsed.external_ref)
        .bind(&parsed.dedup_key)
        .bind(parsed.approved_at)
        .bind(implemented_at)
        .bind(implemented_by)
        .bind(parsed.outcome)
        .bind(emergency_window)
        .bind(emergency_due)
        .fetch_optional(&mut *tx)
        .await
        .map_err(access::unavailable)?;

        if let Some(change_id) = inserted {
            created_ids.push(change_id);
            append_history(
                &mut tx,
                &member.workspace_id,
                change_id,
                ChangeHistoryAction::Imported,
                &member.member_id,
                None,
                state,
                Some(&format!("Imported from {source_name}")),
                None,
                None,
            )
            .await?;
        }
    }

    let created_count = i32::try_from(created_ids.len()).map_err(|_| invalid())?;
    let duplicate_count = summary
        .total_rows
        .checked_sub(created_count)
        .ok_or_else(invalid)?;

    sqlx::query(
        "UPDATE change_import_batches
         SET created_count = $3,
             duplicate_count = $4,
             created_change_ids = $5
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(batch_id)
    .bind(created_count)
    .bind(duplicate_count)
    .bind(&created_ids)
    .execute(&mut *tx)
    .await
    .map_err(access::unavailable)?;

    if created_count > 0 {
        record_activity(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "change_record_imported",
        )
        .await?;
    }

    tx.commit().await.map_err(access::unavailable)?;
    let status = if created_count > 0 {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(CsvImportCommitResponse {
            access: member,
            import_id: batch_id.to_string(),
            source_name,
            imported_at,
            total_rows: summary.total_rows,
            created_count,
            duplicate_count,
            created_change_ids: created_ids.into_iter().map(|id| id.to_string()).collect(),
        }),
    ))
}
