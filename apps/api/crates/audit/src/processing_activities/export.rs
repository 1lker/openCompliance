//! Deterministic GDPR Article 30(1) controller and Article 30(2) processor register exports
//! (CSV and JSON) at an optional point-in-time cutoff (`asOf`).
//!
//! No volatile server generation timestamp is written into exported bytes, and every collection
//! is canonically ordered so identical register state produces byte-identical CSV and JSON.

use axum::http::StatusCode;
use chrono::{DateTime, Datelike, Duration, NaiveDate, TimeZone, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::{
    MAX_EXPORT_BYTES,
    types::{
        DpiaStatus, LinkedControlRef, LinkedScopeRef, LinkedVendorRef, ProcessingActivityRole,
        ProcessingExportFormat, ProcessingLegalBasis,
    },
};
use crate::{ApiFailure, api_error, control_register::invalid};

/// Parsed point-in-time cutoff for an Article 30 export.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AsOfCutoff {
    /// Canonical string echoed in export metadata (`YYYY-MM-DD` or RFC 3339 UTC timestamp).
    pub label: String,
    /// Upper bound timestamp used against `revised_at`.
    pub bound: DateTime<Utc>,
    /// True for a `YYYY-MM-DD` date cutoff (`revised_at < bound`, where `bound` is next day 00:00Z);
    /// false for an exact RFC 3339 timestamp (`revised_at <= bound`).
    pub exclusive: bool,
}

impl AsOfCutoff {
    /// Parses either a UTC calendar date (`YYYY-MM-DD`) or an RFC 3339 timestamp.
    pub fn parse(raw: &str) -> Result<Self, ApiFailure> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 64 || trimmed.chars().any(char::is_control) {
            return Err(invalid());
        }
        if trimmed.len() == 10
            && let Ok(date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d")
        {
            if !(1..=9998).contains(&date.year()) {
                return Err(invalid());
            }
            let next_day = date.succ_opt().ok_or_else(invalid)?;
            let bound = Utc.from_utc_datetime(&next_day.and_hms_opt(0, 0, 0).ok_or_else(invalid)?);
            return Ok(Self {
                label: date.format("%Y-%m-%d").to_string(),
                bound,
                exclusive: true,
            });
        }
        let parsed = DateTime::parse_from_rfc3339(trimmed)
            .map_err(|_| invalid())?
            .with_timezone(&Utc);
        if !(1..=9999).contains(&parsed.year()) {
            return Err(invalid());
        }
        // Normalize RFC 3339 UTC representation deterministically to microsecond precision.
        let normalized = parsed.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
        Ok(Self {
            label: normalized,
            bound: parsed,
            exclusive: false,
        })
    }

    /// Inclusive upper-bound timestamp suitable for `<=` queries (1 microsecond before an exclusive
    /// midnight bound).
    pub fn inclusive_bound(&self) -> DateTime<Utc> {
        if self.exclusive {
            self.bound - Duration::microseconds(1)
        } else {
            self.bound
        }
    }
}

/// Source row loaded from the database for one active activity at its revision as of `as_of`.
#[derive(Clone, Debug)]
pub struct ExportActivityRow {
    pub id: String,
    pub revision: i32,
    pub name: String,
    pub purpose: String,
    pub processing_role: ProcessingActivityRole,
    pub legal_basis: Option<ProcessingLegalBasis>,
    pub legal_basis_notes: Option<String>,
    pub controller_details: Option<String>,
    pub categories_of_data_subjects: Vec<String>,
    pub categories_of_personal_data: Vec<String>,
    pub special_categories: bool,
    pub large_scale: bool,
    pub recipients: Vec<String>,
    pub processors: Vec<LinkedVendorRef>,
    pub third_country_transfers: Option<String>,
    pub transfer_safeguard: Option<String>,
    pub retention_period: Option<String>,
    pub security_measures: Vec<LinkedControlRef>,
    pub systems: Vec<LinkedScopeRef>,
    pub owner_member_id: String,
    pub owner_display_name: String,
    pub review_interval_days: i32,
    pub last_reviewed_on: Option<NaiveDate>,
    pub dpia_status: DpiaStatus,
    pub revised_at: DateTime<Utc>,
}

/// Rendered deterministic export artifact.
#[derive(Clone, Debug)]
pub struct RenderedExport {
    pub bytes: Vec<u8>,
    pub content_digest: String,
    pub activity_count: i32,
    pub state_revised_at: Option<DateTime<Utc>>,
}

/// GDPR Article 30(1) controller export JSON envelope.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ControllerExportDocument<'a> {
    format_version: u8,
    article: &'static str,
    #[serde(rename = "role")]
    processing_role: ProcessingActivityRole,
    as_of: Option<&'a str>,
    state_revised_at: Option<DateTime<Utc>>,
    activities: Vec<ControllerExportRow>,
}

/// Fields listed under GDPR Article 30(1) for a controller.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ControllerExportRow {
    id: String,
    revision: i32,
    name: String,
    purpose: String,
    legal_basis: Option<ProcessingLegalBasis>,
    legal_basis_notes: Option<String>,
    categories_of_data_subjects: Vec<String>,
    categories_of_personal_data: Vec<String>,
    special_categories: bool,
    large_scale: bool,
    recipients: Vec<String>,
    processors: Vec<LinkedVendorRef>,
    third_country_transfers: Option<String>,
    transfer_safeguard: Option<String>,
    retention_period: Option<String>,
    security_measures: Vec<LinkedControlRef>,
    systems: Vec<LinkedScopeRef>,
    owner_member_id: String,
    owner_display_name: String,
    review_interval_days: i32,
    last_reviewed_on: Option<NaiveDate>,
    dpia_status: DpiaStatus,
    revised_at: DateTime<Utc>,
}

/// GDPR Article 30(2) processor export JSON envelope.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProcessorExportDocument<'a> {
    format_version: u8,
    article: &'static str,
    #[serde(rename = "role")]
    processing_role: ProcessingActivityRole,
    as_of: Option<&'a str>,
    state_revised_at: Option<DateTime<Utc>>,
    activities: Vec<ProcessorExportRow>,
}

/// Fields listed under GDPR Article 30(2) for a processor:
/// - (a) processor contact/owner, controllers acted for, and subprocessors
/// - (b) categories of processing carried out on behalf of each controller
/// - (c) third-country transfers and suitable safeguards
/// - (d) general description of technical and organisational security measures (Art. 32(1))
///
/// Controller-only Art. 30(1) fields (`legalBasis`, `categoriesOfDataSubjects`,
/// `categoriesOfPersonalData`, `recipients`, `retentionPeriod`) are intentionally absent.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProcessorExportRow {
    id: String,
    revision: i32,
    name: String,
    controller_details: Option<String>,
    categories_of_processing: String,
    subprocessors: Vec<LinkedVendorRef>,
    third_country_transfers: Option<String>,
    transfer_safeguard: Option<String>,
    security_measures: Vec<LinkedControlRef>,
    systems: Vec<LinkedScopeRef>,
    owner_member_id: String,
    owner_display_name: String,
    review_interval_days: i32,
    last_reviewed_on: Option<NaiveDate>,
    revised_at: DateTime<Utc>,
}

/// Renders deterministic CSV or JSON bytes for `processing_role` from `rows` (already ordered by
/// `id ASC`). Any row whose role does not match `processing_role` is excluded as defense-in-depth.
pub fn render_export(
    processing_role: ProcessingActivityRole,
    format: ProcessingExportFormat,
    as_of: Option<&str>,
    rows: Vec<ExportActivityRow>,
) -> Result<RenderedExport, ApiFailure> {
    let mut matching: Vec<ExportActivityRow> = rows
        .into_iter()
        .filter(|row| row.processing_role == processing_role)
        .collect();
    matching.sort_by_key(|row| row.id.parse::<i64>().unwrap_or(i64::MAX));
    for row in &mut matching {
        row.categories_of_data_subjects.sort();
        row.categories_of_personal_data.sort();
        row.recipients.sort();
        row.processors
            .sort_by_key(|v| v.id.parse::<i64>().unwrap_or(i64::MAX));
        row.security_measures
            .sort_by_key(|c| c.id.parse::<i64>().unwrap_or(i64::MAX));
        row.systems
            .sort_by_key(|s| s.id.parse::<i64>().unwrap_or(i64::MAX));
    }

    let state_revised_at = matching.iter().map(|row| row.revised_at).max();
    let activity_count = i32::try_from(matching.len())
        .map_err(|_| api_error(StatusCode::UNPROCESSABLE_ENTITY, "export_too_large"))?;

    let bytes = match (processing_role, format) {
        (ProcessingActivityRole::Controller, ProcessingExportFormat::Json) => {
            let doc = ControllerExportDocument {
                format_version: 1,
                article: processing_role.article_label(),
                processing_role,
                as_of,
                state_revised_at,
                activities: matching.into_iter().map(into_controller_row).collect(),
            };
            serde_json::to_vec_pretty(&doc).map_err(|_| export_unavailable())?
        }
        (ProcessingActivityRole::Processor, ProcessingExportFormat::Json) => {
            let doc = ProcessorExportDocument {
                format_version: 1,
                article: processing_role.article_label(),
                processing_role,
                as_of,
                state_revised_at,
                activities: matching.into_iter().map(into_processor_row).collect(),
            };
            serde_json::to_vec_pretty(&doc).map_err(|_| export_unavailable())?
        }
        (ProcessingActivityRole::Controller, ProcessingExportFormat::Csv) => {
            render_controller_csv(&matching).into_bytes()
        }
        (ProcessingActivityRole::Processor, ProcessingExportFormat::Csv) => {
            render_processor_csv(&matching).into_bytes()
        }
    };

    if bytes.len() > MAX_EXPORT_BYTES {
        return Err(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "export_too_large",
        ));
    }

    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(7 + 64);
    hex.push_str("sha256:");
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }

    Ok(RenderedExport {
        bytes,
        content_digest: hex,
        activity_count,
        state_revised_at,
    })
}

fn into_controller_row(row: ExportActivityRow) -> ControllerExportRow {
    ControllerExportRow {
        id: row.id,
        revision: row.revision,
        name: row.name,
        purpose: row.purpose,
        legal_basis: row.legal_basis,
        legal_basis_notes: row.legal_basis_notes,
        categories_of_data_subjects: row.categories_of_data_subjects,
        categories_of_personal_data: row.categories_of_personal_data,
        special_categories: row.special_categories,
        large_scale: row.large_scale,
        recipients: row.recipients,
        processors: row.processors,
        third_country_transfers: row.third_country_transfers,
        transfer_safeguard: row.transfer_safeguard,
        retention_period: row.retention_period,
        security_measures: row.security_measures,
        systems: row.systems,
        owner_member_id: row.owner_member_id,
        owner_display_name: row.owner_display_name,
        review_interval_days: row.review_interval_days,
        last_reviewed_on: row.last_reviewed_on,
        dpia_status: row.dpia_status,
        revised_at: row.revised_at,
    }
}

fn into_processor_row(row: ExportActivityRow) -> ProcessorExportRow {
    ProcessorExportRow {
        id: row.id,
        revision: row.revision,
        name: row.name,
        controller_details: row.controller_details,
        categories_of_processing: row.purpose,
        subprocessors: row.processors,
        third_country_transfers: row.third_country_transfers,
        transfer_safeguard: row.transfer_safeguard,
        security_measures: row.security_measures,
        systems: row.systems,
        owner_member_id: row.owner_member_id,
        owner_display_name: row.owner_display_name,
        review_interval_days: row.review_interval_days,
        last_reviewed_on: row.last_reviewed_on,
        revised_at: row.revised_at,
    }
}

fn render_controller_csv(rows: &[ExportActivityRow]) -> String {
    let mut out = String::new();
    push_csv_row(
        &mut out,
        &[
            "id",
            "revision",
            "name",
            "purpose",
            "legal_basis",
            "legal_basis_notes",
            "categories_of_data_subjects",
            "categories_of_personal_data",
            "special_categories",
            "large_scale",
            "recipients",
            "processors",
            "third_country_transfers",
            "transfer_safeguard",
            "retention_period",
            "security_measures",
            "systems",
            "owner",
            "review_interval_days",
            "last_reviewed_on",
            "dpia_status",
            "revised_at",
        ],
    );
    for row in rows {
        let rev = row.revision.to_string();
        let legal_basis = row
            .legal_basis
            .map(ProcessingLegalBasis::as_str)
            .unwrap_or("");
        let subjects = row.categories_of_data_subjects.join("; ");
        let personal_data = row.categories_of_personal_data.join("; ");
        let special = bool_str(row.special_categories);
        let large_scale = bool_str(row.large_scale);
        let recipients = row.recipients.join("; ");
        let processors = join_vendors(&row.processors);
        let security = join_controls(&row.security_measures);
        let systems = join_systems(&row.systems);
        let owner = format_owner(&row.owner_display_name, &row.owner_member_id);
        let interval = row.review_interval_days.to_string();
        let reviewed = row
            .last_reviewed_on
            .map(|d| d.format("%Y-%m-%d").to_string())
            .unwrap_or_default();
        let revised_at = row
            .revised_at
            .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
        push_csv_row(
            &mut out,
            &[
                &row.id,
                &rev,
                &row.name,
                &row.purpose,
                legal_basis,
                row.legal_basis_notes.as_deref().unwrap_or(""),
                &subjects,
                &personal_data,
                special,
                large_scale,
                &recipients,
                &processors,
                row.third_country_transfers.as_deref().unwrap_or(""),
                row.transfer_safeguard.as_deref().unwrap_or(""),
                row.retention_period.as_deref().unwrap_or(""),
                &security,
                &systems,
                &owner,
                &interval,
                &reviewed,
                row.dpia_status.as_str(),
                &revised_at,
            ],
        );
    }
    out
}

fn render_processor_csv(rows: &[ExportActivityRow]) -> String {
    let mut out = String::new();
    push_csv_row(
        &mut out,
        &[
            "id",
            "revision",
            "name",
            "controller_details",
            "categories_of_processing",
            "subprocessors",
            "third_country_transfers",
            "transfer_safeguard",
            "security_measures",
            "systems",
            "owner",
            "review_interval_days",
            "last_reviewed_on",
            "revised_at",
        ],
    );
    for row in rows {
        let rev = row.revision.to_string();
        let subprocessors = join_vendors(&row.processors);
        let security = join_controls(&row.security_measures);
        let systems = join_systems(&row.systems);
        let owner = format_owner(&row.owner_display_name, &row.owner_member_id);
        let interval = row.review_interval_days.to_string();
        let reviewed = row
            .last_reviewed_on
            .map(|d| d.format("%Y-%m-%d").to_string())
            .unwrap_or_default();
        let revised_at = row
            .revised_at
            .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
        push_csv_row(
            &mut out,
            &[
                &row.id,
                &rev,
                &row.name,
                row.controller_details.as_deref().unwrap_or(""),
                &row.purpose,
                &subprocessors,
                row.third_country_transfers.as_deref().unwrap_or(""),
                row.transfer_safeguard.as_deref().unwrap_or(""),
                &security,
                &systems,
                &owner,
                &interval,
                &reviewed,
                &revised_at,
            ],
        );
    }
    out
}

fn bool_str(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

fn join_vendors(vendors: &[LinkedVendorRef]) -> String {
    vendors
        .iter()
        .map(|v| format!("{} ({})", v.name, v.country))
        .collect::<Vec<_>>()
        .join("; ")
}

fn join_controls(controls: &[LinkedControlRef]) -> String {
    controls
        .iter()
        .map(|c| c.title.as_str())
        .collect::<Vec<_>>()
        .join("; ")
}

fn join_systems(systems: &[LinkedScopeRef]) -> String {
    systems
        .iter()
        .map(|s| format!("{} ({})", s.name, s.kind))
        .collect::<Vec<_>>()
        .join("; ")
}

fn format_owner(display_name: &str, member_id: &str) -> String {
    if display_name.is_empty() {
        member_id.to_owned()
    } else {
        format!("{display_name} ({member_id})")
    }
}

/// Appends one RFC 4180 CSV row terminated with `\n`.
fn push_csv_row(out: &mut String, fields: &[&str]) {
    for (index, field) in fields.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let needs_quotes = field.contains([',', '"', '\n', '\r']);
        if needs_quotes {
            out.push('"');
            for ch in field.chars() {
                if ch == '"' {
                    out.push('"');
                }
                out.push(ch);
            }
            out.push('"');
        } else {
            out.push_str(field);
        }
    }
    out.push('\n');
}

fn export_unavailable() -> ApiFailure {
    api_error(StatusCode::INTERNAL_SERVER_ERROR, "export_unavailable")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_row(id: &str, role: ProcessingActivityRole) -> ExportActivityRow {
        ExportActivityRow {
            id: id.to_owned(),
            revision: 1,
            name: "Customer billing".to_owned(),
            purpose: "Invoicing, payments \"net-30\"".to_owned(),
            processing_role: role,
            legal_basis: Some(ProcessingLegalBasis::Contract),
            legal_basis_notes: None,
            controller_details: Some("Acme Corp (DPO: privacy@acme.example)".to_owned()),
            categories_of_data_subjects: vec![
                "Customers".to_owned(),
                "Billing contacts".to_owned(),
            ],
            categories_of_personal_data: vec!["Email".to_owned(), "Address".to_owned()],
            special_categories: false,
            large_scale: false,
            recipients: vec!["Payment gateway".to_owned()],
            processors: vec![LinkedVendorRef {
                id: "2".to_owned(),
                name: "Stripe".to_owned(),
                country: "Ireland".to_owned(),
            }],
            third_country_transfers: Some("United States".to_owned()),
            transfer_safeguard: Some("EU Standard Contractual Clauses".to_owned()),
            retention_period: Some("7 years".to_owned()),
            security_measures: vec![LinkedControlRef {
                id: "5".to_owned(),
                title: "Encryption at rest".to_owned(),
            }],
            systems: vec![LinkedScopeRef {
                id: "9".to_owned(),
                kind: "system".to_owned(),
                name: "Billing API".to_owned(),
            }],
            owner_member_id: "priya".to_owned(),
            owner_display_name: "Priya Shah".to_owned(),
            review_interval_days: 365,
            last_reviewed_on: NaiveDate::from_ymd_opt(2026, 6, 1),
            dpia_status: DpiaStatus::NotRequired,
            revised_at: DateTime::parse_from_rfc3339("2026-06-01T10:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
        }
    }

    #[test]
    fn as_of_parses_calendar_dates_and_rfc3339_timestamps() {
        let day = AsOfCutoff::parse("2026-06-15").ok().unwrap();
        assert_eq!(day.label, "2026-06-15");
        assert!(day.exclusive);
        assert_eq!(
            day.bound,
            DateTime::parse_from_rfc3339("2026-06-16T00:00:00Z")
                .unwrap()
                .with_timezone(&Utc)
        );
        let ts = AsOfCutoff::parse("2026-06-15T12:30:00+02:00").ok().unwrap();
        assert_eq!(ts.label, "2026-06-15T10:30:00Z");
        assert!(!ts.exclusive);
        assert!(AsOfCutoff::parse("not-a-date").is_err());
        assert!(AsOfCutoff::parse("").is_err());
    }

    #[test]
    fn controller_and_processor_exports_separate_roles_and_fields() {
        let rows = vec![
            sample_row("1", ProcessingActivityRole::Controller),
            sample_row("2", ProcessingActivityRole::Processor),
        ];

        let ctrl = render_export(
            ProcessingActivityRole::Controller,
            ProcessingExportFormat::Json,
            Some("2026-06-15"),
            rows.clone(),
        )
        .ok()
        .unwrap();
        let ctrl_val: serde_json::Value = serde_json::from_slice(&ctrl.bytes).unwrap();
        assert_eq!(ctrl_val["article"], "GDPR Art. 30(1)");
        assert_eq!(ctrl_val["activities"].as_array().unwrap().len(), 1);
        assert_eq!(ctrl_val["activities"][0]["id"], "1");
        assert_eq!(ctrl_val["activities"][0]["legalBasis"], "contract");
        assert_eq!(ctrl_val["activities"][0]["retentionPeriod"], "7 years");

        let proc_json = render_export(
            ProcessingActivityRole::Processor,
            ProcessingExportFormat::Json,
            Some("2026-06-15"),
            rows.clone(),
        )
        .ok()
        .unwrap();
        let proc_val: serde_json::Value = serde_json::from_slice(&proc_json.bytes).unwrap();
        assert_eq!(proc_val["article"], "GDPR Art. 30(2)");
        assert_eq!(proc_val["activities"].as_array().unwrap().len(), 1);
        assert_eq!(proc_val["activities"][0]["id"], "2");
        assert!(proc_val["activities"][0].get("legalBasis").is_none());
        assert!(proc_val["activities"][0].get("retentionPeriod").is_none());
        assert!(proc_val["activities"][0].get("recipients").is_none());
        assert_eq!(
            proc_val["activities"][0]["controllerDetails"],
            "Acme Corp (DPO: privacy@acme.example)"
        );

        let proc_csv = render_export(
            ProcessingActivityRole::Processor,
            ProcessingExportFormat::Csv,
            Some("2026-06-15"),
            rows,
        )
        .ok()
        .unwrap();
        let csv_text = std::str::from_utf8(&proc_csv.bytes).unwrap();
        let header = csv_text.lines().next().unwrap();
        assert!(!header.contains("legal_basis"));
        assert!(!header.contains("retention_period"));
        assert!(header.contains("controller_details"));
        assert!(header.contains("categories_of_processing"));
        assert!(header.contains("subprocessors"));
        assert!(csv_text.contains("\"Invoicing, payments \"\"net-30\"\"\""));
    }

    #[test]
    fn export_bytes_are_deterministic_regardless_of_input_order() {
        let mut a = sample_row("10", ProcessingActivityRole::Controller);
        let b = sample_row("2", ProcessingActivityRole::Controller);
        a.categories_of_data_subjects.reverse();
        let first = render_export(
            ProcessingActivityRole::Controller,
            ProcessingExportFormat::Json,
            None,
            vec![a.clone(), b.clone()],
        )
        .ok()
        .unwrap();
        let second = render_export(
            ProcessingActivityRole::Controller,
            ProcessingExportFormat::Json,
            None,
            vec![b, a],
        )
        .ok()
        .unwrap();
        assert_eq!(first.bytes, second.bytes);
        assert_eq!(first.content_digest, second.content_digest);
    }
}
