//! Deterministic CSV and JSON export rendering for filtered workspace activity ranges.

use open_compliance_core::{
    AppError, ErrorCode, errors::unprocessable, evidence_store::MAX_OBJECT_BYTES,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::{
    ActivityEvent,
    filters::{ActivityExportFormat, ParsedActivityFilters, RecordIdFilter},
    labels::event_label,
};

const AUDITOR_NOTICE: &str = "Recorded workspace activity for operator and auditor review. Open Compliance does not issue a compliance or certification verdict.";

fn slice_is_empty<T>(items: &&[T]) -> bool {
    items.is_empty()
}

pub(crate) struct RenderedActivityExport {
    pub bytes: Vec<u8>,
    pub content_digest: String,
    pub filename: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportFiltersSummary<'a> {
    #[serde(skip_serializing_if = "slice_is_empty")]
    actors: &'a [String],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    record_types: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    record_id: Option<String>,
    #[serde(skip_serializing_if = "slice_is_empty")]
    kinds: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    to: Option<String>,
    reads: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    q: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ActivityExportDocument<'a> {
    format_version: u8,
    notice: &'static str,
    workspace_id: &'a str,
    filters: ExportFiltersSummary<'a>,
    event_count: usize,
    events: &'a [ActivityEvent],
}

pub(crate) fn render_export(
    workspace_id: &str,
    format: ActivityExportFormat,
    filters: &ParsedActivityFilters,
    events: &[ActivityEvent],
) -> Result<RenderedActivityExport, AppError> {
    let bytes = match format {
        ActivityExportFormat::Json => {
            let summary = ExportFiltersSummary {
                actors: &filters.actors,
                record_types: filters.record_types.iter().map(|t| t.as_str()).collect(),
                record_id: filters.record_id.as_ref().map(|(_, id)| match id {
                    RecordIdFilter::BigInt(v) => v.to_string(),
                    RecordIdFilter::Text(v) => v.clone(),
                }),
                kinds: &filters.kinds,
                from: filters
                    .from_date
                    .map(|d| d.format("%Y-%m-%d").to_string()),
                to: filters.to_date.map(|d| d.format("%Y-%m-%d").to_string()),
                reads: filters.effective_reads().as_str(),
                q: filters.search.as_deref(),
            };
            let document = ActivityExportDocument {
                format_version: 1,
                notice: AUDITOR_NOTICE,
                workspace_id,
                filters: summary,
                event_count: events.len(),
                events,
            };
            serde_json::to_vec_pretty(&document)
                .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?
        }
        ActivityExportFormat::Csv => render_csv(events)?.into_bytes(),
    };

    if bytes.len() > MAX_OBJECT_BYTES {
        return Err(unprocessable(ErrorCode::ExportTooLarge));
    }

    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(7 + 64);
    hex.push_str("sha256:");
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }

    let filename = export_filename(format, filters);
    Ok(RenderedActivityExport {
        bytes,
        content_digest: hex,
        filename,
    })
}

fn export_filename(format: ActivityExportFormat, filters: &ParsedActivityFilters) -> String {
    let range = match (filters.from_date, filters.to_date) {
        (Some(from), Some(to)) => {
            format!("-{}-to-{}", from.format("%Y-%m-%d"), to.format("%Y-%m-%d"))
        }
        (Some(from), None) => format!("-from-{}", from.format("%Y-%m-%d")),
        (None, Some(to)) => format!("-until-{}", to.format("%Y-%m-%d")),
        (None, None) => String::new(),
    };
    format!("workspace-activity{range}.{}", format.extension())
}

fn render_csv(events: &[ActivityEvent]) -> Result<String, AppError> {
    let mut out = String::new();
    push_csv_row(
        &mut out,
        &[
            "id",
            "recorded_at",
            "kind",
            "action",
            "actor_id",
            "actor_name",
            "member_id",
            "member_name",
            "record_type",
            "record_id",
            "record_title",
            "summary",
        ],
    );
    for event in events {
        let recorded_at = event
            .recorded_at
            .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
        let action = event_label(&event.kind);
        let (actor_id, actor_name) = match (&event.actor_member_id, &event.actor) {
            (Some(id), Some(person)) => (id.as_str(), person.display_name.as_str()),
            (Some(id), None) => (id.as_str(), ""),
            (None, _) => (event.member_id.as_str(), event.member.display_name.as_str()),
        };
        let (record_type, record_id, record_title) = primary_record(event);
        let summary = event_summary(event);
        push_csv_row(
            &mut out,
            &[
                &event.id,
                &recorded_at,
                &event.kind,
                action,
                actor_id,
                actor_name,
                &event.member_id,
                &event.member.display_name,
                record_type,
                &record_id,
                &record_title,
                &summary,
            ],
        );
        if out.len() > MAX_OBJECT_BYTES {
            return Err(unprocessable(ErrorCode::ExportTooLarge));
        }
    }
    Ok(out)
}

fn primary_record(event: &ActivityEvent) -> (&'static str, String, String) {
    if let Some(id) = &event.control_id {
        return (
            "control",
            id.clone(),
            event.control_title.clone().unwrap_or_default(),
        );
    }
    if let Some(id) = &event.policy_id {
        return (
            "policy",
            id.clone(),
            event.policy_title.clone().unwrap_or_default(),
        );
    }
    if let Some(id) = &event.document_id {
        return (
            "document",
            id.clone(),
            event.document_title.clone().unwrap_or_default(),
        );
    }
    if let Some(id) = &event.audit_engagement_id {
        return (
            "engagement",
            id.clone(),
            event.audit_engagement_title.clone().unwrap_or_default(),
        );
    }
    if let Some(id) = &event.check_id {
        return (
            "check",
            id.clone(),
            event.check_title.clone().unwrap_or_default(),
        );
    }
    if let Some(id) = &event.external_finding_id {
        return (
            "finding",
            id.clone(),
            event.external_finding_title.clone().unwrap_or_default(),
        );
    }
    if let Some(id) = &event.applicability_statement_id {
        return (
            "statement",
            id.clone(),
            event.statement_title.clone().unwrap_or_default(),
        );
    }
    if let Some(id) = &event.risk_id {
        return (
            "risk",
            id.clone(),
            event.risk_title.clone().unwrap_or_default(),
        );
    }
    if let Some(id) = &event.incident_id {
        return (
            "incident",
            id.clone(),
            event.incident_title.clone().unwrap_or_default(),
        );
    }
    if let Some(id) = &event.vulnerability_id {
        return (
            "vulnerability",
            id.clone(),
            event.vulnerability_title.clone().unwrap_or_default(),
        );
    }
    if let Some(name) = &event.vendor_name {
        return (
            "vendor",
            event.audit_item_id.clone().unwrap_or_default(),
            name.clone(),
        );
    }
    if let Some(ref_code) = &event.dsr_ref {
        return (
            "dsr",
            event.audit_item_id.clone().unwrap_or_default(),
            ref_code.clone(),
        );
    }
    if let Some(title) = &event.internal_audit_title {
        return (
            "internal_audit",
            event.audit_item_id.clone().unwrap_or_default(),
            title.clone(),
        );
    }
    if let Some(title) = &event.management_review_title {
        return (
            "management_review",
            event.audit_item_id.clone().unwrap_or_default(),
            title.clone(),
        );
    }
    if let Some(title) = &event.nonconformity_title {
        return (
            "nonconformity",
            event.audit_item_id.clone().unwrap_or_default(),
            title.clone(),
        );
    }
    if let Some(rule) = &event.custom_rule_title {
        return ("custom_rule", String::new(), rule.clone());
    }
    if let Some(token) = &event.api_token_name {
        return ("api_token", String::new(), token.clone());
    }
    if let Some(rule_id) = &event.test_rule_id {
        return (
            "test",
            rule_id.clone(),
            event.test_title.clone().unwrap_or_default(),
        );
    }
    if let Some(repo) = &event.github_repository_name {
        return ("connector", String::new(), repo.clone());
    }
    if let Some(drill) = &event.restore_drill {
        return ("restore_drill", drill.id.clone(), String::new());
    }
    if event.kind.starts_with("trust_center_") {
        return ("trust_center", String::new(), "Trust Center".to_owned());
    }
    ("workspace", String::new(), String::new())
}

fn event_summary(event: &ActivityEvent) -> String {
    let mut parts = Vec::new();
    if let Some(throttle) = &event.sign_in_throttle {
        let window = format_window(throttle.window_seconds);
        let attempts = if throttle.attempts == 1 {
            "1 attempt".to_owned()
        } else {
            format!("{} attempts", throttle.attempts)
        };
        if let Some(source) = &throttle.source {
            parts.push(format!("{attempts} in {window} from {source}"));
        } else {
            parts.push(format!("{attempts} in {window}"));
        }
    }
    if event.kind == "oidc_policy_invalidated" {
        parts.push("Existing sign-in sessions and access codes ended".to_owned());
    }
    if let Some(rev) = event.control_revision {
        parts.push(format!("Control revision {rev}"));
    }
    if let Some(rev) = event.policy_revision {
        parts.push(format!("Policy revision {rev}"));
    }
    if let Some(ver) = event.document_version {
        parts.push(format!("Document version {ver}"));
    }
    if let Some(reason) = &event.access_change_reason {
        parts.push(format!("Reason: {reason}"));
    }
    if let Some(reason) = &event.due_change_reason {
        parts.push(format!("Reason: {reason}"));
    }
    if let Some(refusal) = &event.api_token_refusal {
        parts.push(format!("Refusal: {refusal}"));
    }
    parts.join("; ")
}

fn format_window(seconds: i32) -> String {
    if seconds >= 3600 && seconds % 3600 == 0 {
        let hours = seconds / 3600;
        if hours == 1 {
            "1 hour".to_owned()
        } else {
            format!("{hours} hours")
        }
    } else if seconds >= 60 && seconds % 60 == 0 {
        let minutes = seconds / 60;
        if minutes == 1 {
            "1 minute".to_owned()
        } else {
            format!("{minutes} minutes")
        }
    } else if seconds == 1 {
        "1 second".to_owned()
    } else {
        format!("{seconds} seconds")
    }
}

/// Appends one RFC 4180 CSV row terminated with `\n`, neutralizing leading spreadsheet formula
/// prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).
fn push_csv_row(out: &mut String, fields: &[&str]) {
    for (index, field) in fields.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let neutralized = matches!(
            field.as_bytes().first(),
            Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')
        );
        let needs_quotes = neutralized || field.contains([',', '"', '\n', '\r']);
        if needs_quotes {
            out.push('"');
            if neutralized {
                out.push('\'');
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_neutralizes_spreadsheet_formulas_and_escapes_quotes() {
        let mut out = String::new();
        push_csv_row(
            &mut out,
            &["=CMD()", "+SUM(A1)", "safe, \"quoted\"", "plain"],
        );
        assert_eq!(
            out,
            "\"'=CMD()\",\"'+SUM(A1)\",\"safe, \"\"quoted\"\"\",plain\n"
        );
    }

    #[test]
    fn formats_throttle_windows_in_plain_units() {
        assert_eq!(format_window(60), "1 minute");
        assert_eq!(format_window(900), "15 minutes");
        assert_eq!(format_window(3600), "1 hour");
        assert_eq!(format_window(45), "45 seconds");
    }
}
