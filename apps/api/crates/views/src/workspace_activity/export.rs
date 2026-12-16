//! Deterministic CSV and JSON export rendering for filtered workspace activity ranges.

use std::{
    fmt,
    io::{self, Write},
};

use chrono::NaiveDate;
use open_compliance_audit::evidence_retention::SYSTEM_RETENTION_ACTOR;
use open_compliance_connectors::admin_roster::timed_decision_label;
use open_compliance_core::{
    AppError, ErrorCode, canonical_json::sha256_prefixed, errors::unprocessable,
};
use serde::Serialize;

use super::{
    ActivityEvent, TrustCenterDocumentChangedField,
    filters::{ActivityExportFormat, ParsedActivityFilters, RecordIdFilter},
    labels::{event_label, exception_reason_label},
};

pub(crate) const AUDITOR_NOTICE: &str = "Recorded workspace activity for operator and auditor review. Open Compliance does not issue a compliance or certification verdict.";

const CSV_HEADER: &[&str] = &[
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
    "engagement_id",
    "engagement_title",
    "summary",
];

fn slice_is_empty<T>(items: &&[T]) -> bool {
    items.is_empty()
}

pub(crate) struct RenderedActivityExport {
    pub bytes: Vec<u8>,
    pub content_digest: String,
    pub filename: String,
}

#[derive(Debug)]
struct ExportTooLarge;

impl fmt::Display for ExportTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("activity export exceeds maximum size")
    }
}

impl std::error::Error for ExportTooLarge {}

/// Bounded in-memory writer that fails immediately with [`ExportTooLarge`] instead of allocating
/// past `limit` bytes.
struct CappedWriter {
    buf: Vec<u8>,
    limit: usize,
    overflowed: bool,
}

impl CappedWriter {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
            overflowed: false,
        }
    }

    fn into_inner(self) -> Vec<u8> {
        self.buf
    }
}

impl Write for CappedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let next_len = self.buf.len().checked_add(data.len()).ok_or_else(|| {
            self.overflowed = true;
            io::Error::other(ExportTooLarge)
        })?;
        if next_len > self.limit {
            self.overflowed = true;
            return Err(io::Error::other(ExportTooLarge));
        }
        if next_len > self.buf.capacity() {
            let target = next_len
                .max(self.buf.capacity().saturating_mul(2))
                .min(self.limit);
            self.buf.reserve_exact(target - self.buf.len());
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Prefixes each pretty-printed JSON line with four spaces so individual events match
/// `serde_json::to_vec_pretty` indentation inside the top-level `"events"` array.
struct IndentingWriter<'a, W> {
    inner: &'a mut W,
    at_line_start: bool,
}

impl<'a, W> IndentingWriter<'a, W> {
    fn new(inner: &'a mut W) -> Self {
        Self {
            inner,
            at_line_start: true,
        }
    }
}

impl<W: Write> Write for IndentingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for chunk in buf.split_inclusive(|&byte| byte == b'\n') {
            if self.at_line_start {
                self.inner.write_all(b"    ")?;
            }
            self.inner.write_all(chunk)?;
            self.at_line_start = chunk.ends_with(b"\n");
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn writer_error(writer: &CappedWriter) -> AppError {
    if writer.overflowed {
        unprocessable(ErrorCode::ExportTooLarge)
    } else {
        AppError::internal(ErrorCode::ExportUnavailable)
    }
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

impl<'a> ExportFiltersSummary<'a> {
    fn from_filters(filters: &'a ParsedActivityFilters) -> Self {
        Self {
            actors: &filters.actors,
            record_types: filters.record_types.iter().map(|t| t.as_str()).collect(),
            record_id: filters.record_id.as_ref().map(|(_, id)| match id {
                RecordIdFilter::BigInt(v) => v.to_string(),
                RecordIdFilter::Text(v) => v.clone(),
            }),
            kinds: &filters.kinds,
            from: filters.from_date.map(|d| d.format("%Y-%m-%d").to_string()),
            to: filters.to_date.map(|d| d.format("%Y-%m-%d").to_string()),
            reads: filters.effective_reads().as_str(),
            q: filters.search.as_deref(),
        }
    }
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

fn serialize_json_envelope(
    workspace_id: &str,
    filters: &ParsedActivityFilters,
    event_count: usize,
) -> Result<Vec<u8>, AppError> {
    let document = ActivityExportDocument {
        format_version: 1,
        notice: AUDITOR_NOTICE,
        workspace_id,
        filters: ExportFiltersSummary::from_filters(filters),
        event_count,
        events: &[],
    };
    serde_json::to_vec_pretty(&document)
        .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))
}

/// Incrementally encodes batched activity rows into a size-capped CSV or JSON payload without
/// retaining unbounded events in memory.
pub(crate) struct ActivityExportEncoder<'a> {
    workspace_id: &'a str,
    format: ActivityExportFormat,
    filters: &'a ParsedActivityFilters,
    limit: usize,
    event_count: usize,
    writer: CappedWriter,
}

impl<'a> ActivityExportEncoder<'a> {
    pub(crate) fn new(
        workspace_id: &'a str,
        format: ActivityExportFormat,
        filters: &'a ParsedActivityFilters,
        limit: usize,
    ) -> Result<Self, AppError> {
        let writer = match format {
            ActivityExportFormat::Csv => {
                let mut writer = CappedWriter::new(limit);
                if write_csv_row(&mut writer, CSV_HEADER).is_err() {
                    return Err(writer_error(&writer));
                }
                writer
            }
            ActivityExportFormat::Json => {
                let empty_envelope = serialize_json_envelope(workspace_id, filters, 0)?;
                if empty_envelope.len() > limit {
                    return Err(unprocessable(ErrorCode::ExportTooLarge));
                }
                // A non-empty pretty JSON events array adds at least `\n` + `\n  ` (4 bytes)
                // relative to the empty `"events": []` envelope.
                let events_limit = limit.saturating_sub(empty_envelope.len().saturating_add(4));
                CappedWriter::new(events_limit)
            }
        };
        Ok(Self {
            workspace_id,
            format,
            filters,
            limit,
            event_count: 0,
            writer,
        })
    }

    pub(crate) fn push_batch(&mut self, events: &[ActivityEvent]) -> Result<(), AppError> {
        match self.format {
            ActivityExportFormat::Csv => {
                for event in events {
                    if write_csv_event(&mut self.writer, event).is_err() {
                        return Err(writer_error(&self.writer));
                    }
                    self.event_count += 1;
                }
            }
            ActivityExportFormat::Json => {
                for event in events {
                    if self.event_count > 0 && self.writer.write_all(b",\n").is_err() {
                        return Err(writer_error(&self.writer));
                    }
                    let mut indented = IndentingWriter::new(&mut self.writer);
                    if serde_json::to_writer_pretty(&mut indented, event).is_err() {
                        return Err(writer_error(&self.writer));
                    }
                    self.event_count += 1;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<RenderedActivityExport, AppError> {
        let bytes = match self.format {
            ActivityExportFormat::Csv => self.writer.into_inner(),
            ActivityExportFormat::Json => {
                if self.event_count == 0 {
                    let envelope = serialize_json_envelope(self.workspace_id, self.filters, 0)?;
                    if envelope.len() > self.limit {
                        return Err(unprocessable(ErrorCode::ExportTooLarge));
                    }
                    envelope
                } else {
                    let envelope =
                        serialize_json_envelope(self.workspace_id, self.filters, self.event_count)?;
                    let prefix = envelope
                        .strip_suffix(b"]\n}")
                        .ok_or_else(|| AppError::internal(ErrorCode::ExportUnavailable))?;
                    let events_bytes = self.writer.into_inner();
                    let mut final_writer = CappedWriter::new(self.limit);
                    let write_result = (|| -> io::Result<()> {
                        final_writer.write_all(prefix)?;
                        final_writer.write_all(b"\n")?;
                        final_writer.write_all(&events_bytes)?;
                        final_writer.write_all(b"\n  ]\n}")?;
                        Ok(())
                    })();
                    if write_result.is_err() {
                        return Err(writer_error(&final_writer));
                    }
                    final_writer.into_inner()
                }
            }
        };

        let content_digest = sha256_prefixed(&bytes);

        let filename = export_filename(self.format, self.filters);
        Ok(RenderedActivityExport {
            bytes,
            content_digest,
            filename,
        })
    }
}

#[cfg(test)]
pub(crate) fn render_export_with_limit(
    workspace_id: &str,
    format: ActivityExportFormat,
    filters: &ParsedActivityFilters,
    events: &[ActivityEvent],
    limit: usize,
) -> Result<RenderedActivityExport, AppError> {
    let mut encoder = ActivityExportEncoder::new(workspace_id, format, filters, limit)?;
    encoder.push_batch(events)?;
    encoder.finish()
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

fn csv_person_name<'a>(id: &str, display_name: &'a str) -> &'a str {
    if display_name.trim().is_empty() {
        match id {
            "system" => "System",
            SYSTEM_RETENTION_ACTOR => "Retention scheduler",
            _ => display_name,
        }
    } else {
        display_name
    }
}

/// The action an event records, as Activity and Home name it: a member's first sign-in to the
/// example workspace is an `example_role_switched` event with no previous member, and it reads
/// "Signed in" (`actionLabel` in `apps/web/src/activity/eventLabels.ts`).
fn event_action(event: &ActivityEvent) -> &'static str {
    if event.kind == "example_role_switched" && event.previous_member_id.is_none() {
        return event_label("signed_in");
    }
    event_label(&event.kind)
}

fn write_csv_event(out: &mut impl Write, event: &ActivityEvent) -> io::Result<()> {
    let recorded_at = event
        .recorded_at
        .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
    let action = event_action(event);
    let (actor_id, raw_actor_name) = match (&event.actor_member_id, &event.actor) {
        (Some(id), Some(person)) => (id.as_str(), person.display_name.as_str()),
        (Some(id), None) => (id.as_str(), ""),
        (None, _) => (event.member_id.as_str(), event.member.display_name.as_str()),
    };
    let actor_name = csv_person_name(actor_id, raw_actor_name);
    let member_name = csv_person_name(&event.member_id, &event.member.display_name);
    let (record_type, record_id, record_title) = primary_record(event);
    let engagement_id = event.audit_engagement_id.as_deref().unwrap_or("");
    let engagement_title = event.audit_engagement_title.as_deref().unwrap_or("");
    let summary = event_summary(event);
    write_csv_row(
        out,
        &[
            &event.id,
            &recorded_at,
            &event.kind,
            action,
            actor_id,
            actor_name,
            &event.member_id,
            member_name,
            record_type,
            &record_id,
            &record_title,
            engagement_id,
            engagement_title,
            &summary,
        ],
    )
}

fn primary_record(event: &ActivityEvent) -> (&'static str, String, String) {
    if let Some((kind, id)) = event.sync_record.as_deref().and_then(|s| s.split_once(' ')) {
        let record = match kind {
            "action" => "corrective_action",
            "policy" => "policy_assignment",
            _ => "ad_hoc_task",
        };
        return (record, id.to_owned(), String::new());
    }
    if let Some(commented) = &event.record_comment {
        return (
            commented.record_kind.as_str(),
            commented.record_id.clone(),
            commented.record_title.clone().unwrap_or_default(),
        );
    }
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
    if let Some(id) = &event.custom_rule_id {
        return (
            "custom_rule",
            id.clone(),
            event.custom_rule_title.clone().unwrap_or_default(),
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
    if let Some(id) = &event.scope_entry_id {
        return (
            "scope_entry",
            id.clone(),
            event.scope_entry_name.clone().unwrap_or_default(),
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
    if event.vendor_name.is_some()
        || matches!(
            event.kind.as_str(),
            "audit_vendor_read" | "audit_vendor_revisions_read" | "audit_vendor_comments_read"
        )
    {
        return (
            "vendor",
            event.audit_item_id.clone().unwrap_or_default(),
            event.vendor_name.clone().unwrap_or_default(),
        );
    }
    if event.dsr_ref.is_some() || event.kind.starts_with("dsr_") || event.kind == "audit_dsr_read" {
        return (
            "dsr",
            event.audit_item_id.clone().unwrap_or_default(),
            event.dsr_ref.clone().unwrap_or_default(),
        );
    }
    if event.internal_audit_title.is_some()
        || event.kind.starts_with("internal_audit_")
        || event.kind == "audit_internal_audit_read"
    {
        return (
            "internal_audit",
            event.audit_item_id.clone().unwrap_or_default(),
            event.internal_audit_title.clone().unwrap_or_default(),
        );
    }
    if event.management_review_title.is_some()
        || event.kind.starts_with("management_review_")
        || event.kind == "audit_management_review_read"
    {
        return (
            "management_review",
            event.audit_item_id.clone().unwrap_or_default(),
            event.management_review_title.clone().unwrap_or_default(),
        );
    }
    if event.nonconformity_title.is_some()
        || event.kind.starts_with("nonconformity_")
        || event.kind == "audit_nonconformity_read"
    {
        return (
            "nonconformity",
            event.audit_item_id.clone().unwrap_or_default(),
            event.nonconformity_title.clone().unwrap_or_default(),
        );
    }
    if let Some(title) = &event.iso27001_soa_title {
        return (
            "iso27001_soa",
            event.audit_item_id.clone().unwrap_or_default(),
            title.clone(),
        );
    }
    if let Some(title) = &event.risk_snapshot_title {
        return (
            "risk_snapshot",
            event.audit_item_id.clone().unwrap_or_default(),
            title.clone(),
        );
    }
    if let Some(title) = &event.risk_treatment_item_title {
        return (
            "risk_treatment_item",
            event.audit_item_id.clone().unwrap_or_default(),
            title.clone(),
        );
    }
    if let Some(title) = &event.isms_objective_title {
        return (
            "isms_objective",
            event.audit_item_id.clone().unwrap_or_default(),
            title.clone(),
        );
    }
    if let Some(rule) = &event.custom_rule_title {
        return ("custom_rule", String::new(), rule.clone());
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
    if let Some(admin) = event
        .okta_administrator
        .as_ref()
        .or(event.entra_administrator.as_ref())
    {
        return ("connector", String::new(), admin.clone());
    }
    if let Some(drill) = &event.restore_drill {
        return ("restore_drill", drill.id.clone(), String::new());
    }
    if event.kind.starts_with("trust_center_") {
        return ("trust_center", String::new(), "Trust Center".to_owned());
    }
    if let Some(id) = &event.audit_engagement_id {
        return (
            "engagement",
            id.clone(),
            event.audit_engagement_title.clone().unwrap_or_default(),
        );
    }
    // Last: an event that also names a record of its own, such as a change an AI assistant made,
    // exports that record, and its summary names the assistant.
    if let Some(token) = &event.api_token_name {
        return ("api_token", String::new(), token.clone());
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
    if let Some(item) = &event.audit_feedback_item_title {
        parts.push(format!("Item: {item}"));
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
    if let (Some(previous), Some(current)) = (event.previous_in_scope_from, event.in_scope_from) {
        parts.push(format!("In scope from {previous}, now {current}"));
    }
    if let Some(reason) = &event.scope_first_day_reason {
        parts.push(format!("Reason: {reason}"));
    }
    match (event.exception_reason_code, &event.exception_reason) {
        (Some(code), Some(reason)) => {
            parts.push(format!(
                "Reason: {} — {reason}",
                exception_reason_label(code)
            ));
        }
        (Some(code), None) => {
            parts.push(format!("Reason: {}", exception_reason_label(code)));
        }
        (None, Some(reason)) => {
            parts.push(format!("Reason: {reason}"));
        }
        (None, None) => {}
    }
    push_timed_roster_summary(
        &mut parts,
        event.okta_roster_decision.as_deref(),
        event.okta_roster_expires_on,
        event.okta_roster_reason.as_deref(),
    );
    push_timed_roster_summary(
        &mut parts,
        event.entra_roster_decision.as_deref(),
        event.entra_roster_expires_on,
        event.entra_roster_reason.as_deref(),
    );
    if let Some(ra) = &event.risk_acceptance {
        match event.kind.as_str() {
            "risk_acceptance_proposed" => {
                parts.push(format!(
                    "Reason: {}",
                    exception_reason_label(ra.reason_code)
                ));
                parts.push(format!("Requested review on {}", ra.review_on));
            }
            "risk_acceptance_withdrawn" => {
                parts.push(format!(
                    "Reason: {}",
                    exception_reason_label(ra.reason_code)
                ));
            }
            "risk_acceptance_approved" => {
                let proposer = csv_person_name(&ra.proposed_by.id, &ra.proposed_by.display_name);
                if !proposer.is_empty() {
                    parts.push(format!("Proposed by {proposer}"));
                }
                parts.push(
                    if ra.single_operator {
                        "No independent approver"
                    } else {
                        "Independent approver"
                    }
                    .to_owned(),
                );
                parts.push(format!("Review on {}", ra.review_on));
            }
            "risk_acceptance_rejected" => {
                let proposer = csv_person_name(&ra.proposed_by.id, &ra.proposed_by.display_name);
                if !proposer.is_empty() {
                    parts.push(format!("Proposed by {proposer}"));
                }
                parts.push("Independent approver".to_owned());
            }
            _ => {}
        }
    }
    if let Some(reason) = &event.risk_lifecycle_reason {
        parts.push(format!("Reason: {reason}"));
    }
    if event.kind == "risk_treatment_item_cancelled"
        && let Some(item_title) = &event.risk_treatment_item_title
    {
        parts.push(format!("Treatment plan item: {item_title}"));
    }
    if let Some(refusal) = &event.api_token_refusal {
        parts.push(format!("Refusal: {refusal}"));
    }
    if let Some(tool) = &event.ai_assistant_tool {
        // A change an AI assistant made names its own record; the token says which assistant.
        if let Some(token) = &event.api_token_name
            && primary_record(event).0 != "api_token"
        {
            parts.push(format!("AI assistant: {token}"));
        }
        parts.push(format!("Tool: {tool}"));
    }
    if let Some(update) = &event.trust_center_document_update {
        let fields: Vec<&str> = update
            .changed_fields
            .iter()
            .map(|field| match field {
                TrustCenterDocumentChangedField::Title => "title",
                TrustCenterDocumentChangedField::Summary => "summary",
                TrustCenterDocumentChangedField::Version => "version",
            })
            .collect();
        if let Some(prev) = update.previous_document_version {
            parts.push(format!(
                "Updated: {} (from version {prev})",
                fields.join(", ")
            ));
        } else {
            parts.push(format!("Updated: {}", fields.join(", ")));
        }
    }
    if let Some(ack) = &event.disclosure_acknowledgement {
        let confirmer = csv_person_name(&ack.confirmed_by.id, &ack.confirmed_by.display_name);
        let confirmer = if confirmer.is_empty() {
            ack.confirmed_by.id.as_str()
        } else {
            confirmer
        };
        let classification = match ack.classification {
            crate::evidence_documents::Classification::Internal => "Internal",
            crate::evidence_documents::Classification::Confidential => "Confidential",
            crate::evidence_documents::Classification::Restricted => "Restricted",
        };
        parts.push(format!(
            "Non-public disclosure confirmed by {confirmer} ({classification})"
        ));
    }
    parts.join("; ")
}

fn push_timed_roster_summary(
    parts: &mut Vec<String>,
    decision: Option<&str>,
    expires_on: Option<NaiveDate>,
    reason: Option<&str>,
) {
    if let Some(decision) = decision {
        parts.push(format!("Decision: {}", timed_decision_label(decision)));
    }
    if let Some(expires_on) = expires_on {
        parts.push(format!("Excluded until {expires_on}"));
    }
    if let Some(reason) = reason {
        parts.push(format!("Reason: {reason}"));
    }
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

/// Writes one RFC 4180 CSV row terminated with `\n`, neutralizing leading spreadsheet formula
/// prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).
fn write_csv_row(out: &mut impl Write, fields: &[&str]) -> io::Result<()> {
    for (index, field) in fields.iter().enumerate() {
        if index > 0 {
            out.write_all(b",")?;
        }
        let neutralized = matches!(
            field.as_bytes().first(),
            Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')
        );
        let needs_quotes = neutralized || field.contains([',', '"', '\n', '\r']);
        if needs_quotes {
            out.write_all(b"\"")?;
            if neutralized {
                out.write_all(b"'")?;
            }
            for (part_index, part) in field.split('"').enumerate() {
                if part_index > 0 {
                    out.write_all(b"\"\"")?;
                }
                out.write_all(part.as_bytes())?;
            }
            out.write_all(b"\"")?;
        } else {
            out.write_all(field.as_bytes())?;
        }
    }
    out.write_all(b"\n")
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use chrono::{TimeZone, Utc};
    use open_compliance_core::people::PersonRef;

    use super::super::filters::RawActivityFilterParams;
    use super::*;

    fn sample_event(id: &str, kind: &str, member_id: &str, member_name: &str) -> ActivityEvent {
        ActivityEvent {
            sync_record: None,
            id: id.to_owned(),
            recorded_at: Utc.with_ymd_and_hms(2026, 12, 4, 10, 0, 0).unwrap(),
            kind: kind.to_owned(),
            member_id: member_id.to_owned(),
            check_id: None,
            external_finding_id: None,
            audit_engagement_id: None,
            audit_item_id: None,
            control_id: None,
            control_revision: None,
            applicability_statement_id: None,
            policy_id: None,
            policy_revision: None,
            actor_member_id: None,
            previous_role: None,
            role: None,
            document_id: None,
            document_version: None,
            previous_member_id: None,
            member: PersonRef {
                id: member_id.to_owned(),
                display_name: member_name.to_owned(),
                active: Some(true),
            },
            actor: None,
            previous_member: None,
            report_file_id: None,
            audit_engagement_title: None,
            audit_feedback_item_title: None,
            reviewer: None,
            access_change_reason: None,
            access_ends_on: None,
            vendor_name: None,
            google_administrator: None,
            google_roster_decision: None,
            google_roster_reason: None,
            okta_administrator: None,
            okta_roster_decision: None,
            okta_roster_reason: None,
            okta_roster_expires_on: None,
            entra_administrator: None,
            entra_roster_decision: None,
            entra_roster_reason: None,
            entra_roster_expires_on: None,
            check_title: None,
            external_finding_title: None,
            control_title: None,
            policy_title: None,
            document_title: None,
            statement_title: None,
            github_repository_name: None,
            api_token_name: None,
            api_token_refusal: None,
            ai_assistant_tool: None,
            test_rule_id: None,
            test_title: None,
            test_setting: None,
            test_setting_label: None,
            test_setting_before: None,
            test_setting_after: None,
            custom_rule_id: None,
            custom_rule_title: None,
            previous_due_on: None,
            due_on: None,
            due_change_reason: None,
            evidence_request_prompt: None,
            exception_decision: None,
            exception_reason_code: None,
            exception_reason: None,
            risk_id: None,
            risk_title: None,
            risk_acceptance: None,
            risk_lifecycle_reason: None,
            record_comment: None,
            restore_drill: None,
            retention_due_at: None,
            lifecycle_event: None,
            sign_in_throttle: None,
            incident_id: None,
            incident_title: None,
            vulnerability_id: None,
            vulnerability_title: None,
            dsr_ref: None,
            internal_audit_title: None,
            management_review_title: None,
            nonconformity_title: None,
            iso27001_soa_title: None,
            risk_snapshot_title: None,
            risk_treatment_item_title: None,
            isms_objective_title: None,
            scope_entry_id: None,
            scope_entry_name: None,
            previous_in_scope_from: None,
            in_scope_from: None,
            scope_first_day_reason: None,
            disclosure_acknowledgement: None,
            trust_center_document_update: None,
        }
    }

    #[test]
    fn csv_neutralizes_spreadsheet_formulas_and_escapes_quotes() {
        let mut out = Vec::new();
        write_csv_row(
            &mut out,
            &["=CMD()", "+SUM(A1)", "safe, \"quoted\"", "plain"],
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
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

    #[test]
    fn capped_writer_rejects_overflow_without_allocating_past_limit() {
        let mut writer = CappedWriter::new(10);
        writer.write_all(b"123456").unwrap();
        assert!(!writer.overflowed);
        assert!(writer.buf.capacity() <= 10);
        let err = writer.write_all(b"78901").unwrap_err();
        assert!(writer.overflowed);
        assert!(err.get_ref().is_some_and(|e| e.is::<ExportTooLarge>()));
        assert_eq!(writer.buf, b"123456");
        assert!(writer.buf.capacity() <= 10);
    }

    #[test]
    fn render_export_with_limit_returns_422_export_too_large_for_csv_and_json() {
        let filters = ParsedActivityFilters::parse(RawActivityFilterParams::default()).unwrap();
        let events = vec![
            sample_event("1", "signed_in", "owner", "Priya Shah"),
            sample_event("2", "signed_out", "owner", "Priya Shah"),
        ];

        for format in [ActivityExportFormat::Csv, ActivityExportFormat::Json] {
            let full = render_export_with_limit("ws-1", format, &filters, &events, 64 * 1024)
                .expect("export within limit");
            let err = match render_export_with_limit(
                "ws-1",
                format,
                &filters,
                &events,
                full.bytes.len() - 1,
            ) {
                Ok(_) => panic!("export past limit must fail for {format:?}"),
                Err(err) => err,
            };
            assert_eq!(err.status(), StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(err.code(), ErrorCode::ExportTooLarge);

            let exact =
                render_export_with_limit("ws-1", format, &filters, &events, full.bytes.len())
                    .expect("export at exact limit");
            assert_eq!(exact.bytes, full.bytes);
        }
    }

    #[test]
    fn streaming_json_export_matches_serde_json_pretty_exactly() {
        let filters = ParsedActivityFilters::parse(RawActivityFilterParams {
            record_type: Some("custom_rule"),
            record_id: Some("backup.verified"),
            from: Some("2026-12-01"),
            to: Some("2026-12-07"),
            reads: Some(super::super::filters::ActivityReadFilter::Include),
            ..Default::default()
        })
        .unwrap();

        let mut e1 = sample_event("10", "custom_rule_created", "owner", "Priya Shah");
        e1.custom_rule_id = Some("backup.verified".to_owned());
        e1.custom_rule_title = Some("Backup verified".to_owned());
        let e2 = sample_event("9", "oidc_policy_invalidated", "system", "");

        let batches = [
            vec![],
            vec![e1],
            vec![sample_event("11", "signed_in", "owner", "Priya Shah"), e2],
        ];
        for events in batches {
            let rendered = render_export_with_limit(
                "ws-1",
                ActivityExportFormat::Json,
                &filters,
                &events,
                64 * 1024,
            )
            .unwrap();
            let expected = serde_json::to_vec_pretty(&ActivityExportDocument {
                format_version: 1,
                notice: AUDITOR_NOTICE,
                workspace_id: "ws-1",
                filters: ExportFiltersSummary::from_filters(&filters),
                event_count: events.len(),
                events: &events,
            })
            .unwrap();
            assert_eq!(
                std::str::from_utf8(&rendered.bytes).unwrap(),
                std::str::from_utf8(&expected).unwrap()
            );
            let expected_digest =
                open_compliance_core::canonical_json::sha256_prefixed(&rendered.bytes);
            assert_eq!(rendered.content_digest, expected_digest);
        }
    }

    #[test]
    fn a_change_an_assistant_made_names_its_record_and_the_assistant() {
        let mut added = sample_event("1", "record_comment_added", "owner", "Priya Shah");
        added.api_token_name = Some("Claude".to_owned());
        added.ai_assistant_tool = Some("add_comment".to_owned());
        added.record_comment = Some(super::super::ActivityRecordComment {
            record_kind: crate::record_comments::RecordKind::Test,
            record_id: "github.change-approval".to_owned(),
            record_title: Some("Change approval".to_owned()),
            control_id: None,
            comment_id: "7".to_owned(),
        });
        assert_eq!(
            primary_record(&added),
            (
                "test",
                "github.change-approval".to_owned(),
                "Change approval".to_owned()
            )
        );
        assert_eq!(
            event_summary(&added),
            "AI assistant: Claude; Tool: add_comment"
        );
        // So does a change whose event names a record the export checks later, such as a test or
        // an engagement: the token is the record only of an event that names no other.
        let mut tested = sample_event("3", "test_settings_changed", "owner", "Priya Shah");
        tested.test_rule_id = Some("github.change-approval".to_owned());
        tested.test_title = Some("Change approval".to_owned());
        let mut engaged = sample_event("4", "audit_engagement_released", "owner", "Priya Shah");
        engaged.audit_engagement_id = Some("eng-1".to_owned());
        engaged.audit_engagement_title = Some("SOC 2 Type II".to_owned());
        for (mut event, record) in [
            (
                tested,
                (
                    "test",
                    "github.change-approval".to_owned(),
                    "Change approval".to_owned(),
                ),
            ),
            (
                engaged,
                ("engagement", "eng-1".to_owned(), "SOC 2 Type II".to_owned()),
            ),
        ] {
            event.api_token_name = Some("Claude".to_owned());
            event.ai_assistant_tool = Some("add_comment".to_owned());
            assert_eq!(primary_record(&event), record);
            assert_eq!(
                event_summary(&event),
                "AI assistant: Claude; Tool: add_comment"
            );
        }
        // A change with no record of its own, and a read, name the token as their record.
        let mut task = sample_event("2", "ad_hoc_task_recorded", "owner", "Priya Shah");
        task.api_token_name = Some("Claude".to_owned());
        task.ai_assistant_tool = Some("create_task".to_owned());
        assert_eq!(
            primary_record(&task),
            ("api_token", String::new(), "Claude".to_owned())
        );
        assert_eq!(event_summary(&task), "Tool: create_task");
    }

    #[test]
    fn primary_record_prefers_viewed_record_and_custom_rule_and_handles_deleted_targets() {
        // Pushed custom rule result carries both custom_rule_id and check_id: custom_rule wins.
        let mut pushed = sample_event("1", "api_token_result_pushed", "owner", "Priya Shah");
        pushed.custom_rule_id = Some("backup.verified".to_owned());
        pushed.custom_rule_title = Some("Backup verified".to_owned());
        pushed.check_id = Some("custom-abc".to_owned());
        assert_eq!(
            primary_record(&pushed),
            (
                "custom_rule",
                "backup.verified".to_owned(),
                "Backup verified".to_owned()
            )
        );

        // Engagement-scoped vendor read with deleted vendor (vendor_name: None): vendor wins over engagement.
        let mut vendor_read = sample_event("2", "audit_vendor_read", "rev", "Reviewer");
        vendor_read.audit_engagement_id = Some("eng-1".to_owned());
        vendor_read.audit_engagement_title = Some("SOC 2 Type II".to_owned());
        vendor_read.audit_item_id = Some("7".to_owned());
        assert_eq!(
            primary_record(&vendor_read),
            ("vendor", "7".to_owned(), String::new())
        );

        // Deleted governance record retains its specific split type.
        let mut nc = sample_event("3", "nonconformity_created", "owner", "Priya Shah");
        nc.audit_item_id = Some("4".to_owned());
        assert_eq!(
            primary_record(&nc),
            ("nonconformity", "4".to_owned(), String::new())
        );

        // Engagement-only event falls back to engagement.
        let mut eng = sample_event("4", "audit_engagement_released", "owner", "Priya Shah");
        eng.audit_engagement_id = Some("eng-1".to_owned());
        eng.audit_engagement_title = Some("SOC 2 Type II".to_owned());
        assert_eq!(
            primary_record(&eng),
            ("engagement", "eng-1".to_owned(), "SOC 2 Type II".to_owned())
        );
    }

    #[test]
    fn csv_export_emits_14_columns_engagement_context_and_system_actor_name() {
        let filters = ParsedActivityFilters::parse(RawActivityFilterParams::default()).unwrap();
        let mut vendor_read = sample_event("20", "audit_vendor_read", "rev", "Alex Auditor");
        vendor_read.audit_engagement_id = Some("eng-1".to_owned());
        vendor_read.audit_engagement_title = Some("FY26 SOC 2".to_owned());
        vendor_read.audit_item_id = Some("9".to_owned());
        vendor_read.vendor_name = Some("Acme Cloud".to_owned());
        let system_event = sample_event("19", "oidc_policy_invalidated", "system", "");
        let retention_event =
            sample_event("18", "retention_run_completed", SYSTEM_RETENTION_ACTOR, "");

        let rendered = render_export_with_limit(
            "ws-1",
            ActivityExportFormat::Csv,
            &filters,
            &[vendor_read, system_event, retention_event],
            64 * 1024,
        )
        .unwrap();
        let csv = String::from_utf8(rendered.bytes).unwrap();
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 4, "{csv}");
        assert_eq!(
            lines[0],
            "id,recorded_at,kind,action,actor_id,actor_name,member_id,member_name,record_type,record_id,record_title,engagement_id,engagement_title,summary"
        );
        let row1: Vec<&str> = lines[1].split(',').collect();
        assert_eq!(row1[8], "vendor");
        assert_eq!(row1[9], "9");
        assert_eq!(row1[10], "Acme Cloud");
        assert_eq!(row1[11], "eng-1");
        assert_eq!(row1[12], "FY26 SOC 2");

        let row2: Vec<&str> = lines[2].split(',').collect();
        assert_eq!(
            row2[3],
            "Sign-in sessions ended by identity provider policy change"
        );
        assert_eq!(row2[4], "system");
        assert_eq!(row2[5], "System");
        assert_eq!(row2[6], "system");
        assert_eq!(row2[7], "System");

        let row3: Vec<&str> = lines[3].split(',').collect();
        assert_eq!(row3[4], SYSTEM_RETENTION_ACTOR);
        assert_eq!(row3[5], "Retention scheduler");
        assert_eq!(row3[6], SYSTEM_RETENTION_ACTOR);
        assert_eq!(row3[7], "Retention scheduler");
    }

    #[test]
    fn csv_export_labels_a_first_example_sign_in_as_signed_in_and_keeps_role_switches() {
        let filters = ParsedActivityFilters::parse(RawActivityFilterParams::default()).unwrap();
        let first_sign_in = sample_event("31", "example_role_switched", "priya", "Priya Shah");
        let mut role_switch = sample_event("32", "example_role_switched", "daniel", "Daniel Ortiz");
        role_switch.previous_member_id = Some("priya".to_owned());

        let rendered = render_export_with_limit(
            "ws-1",
            ActivityExportFormat::Csv,
            &filters,
            &[first_sign_in, role_switch],
            64 * 1024,
        )
        .unwrap();
        let csv = String::from_utf8(rendered.bytes).unwrap();
        let rows: Vec<Vec<&str>> = csv
            .lines()
            .skip(1)
            .map(|line| line.split(',').collect())
            .collect();
        assert_eq!(rows.len(), 2, "{csv}");
        assert_eq!(rows[0][2], "example_role_switched", "{csv}");
        assert_eq!(rows[0][3], "Signed in", "{csv}");
        assert_eq!(rows[1][2], "example_role_switched", "{csv}");
        assert_eq!(rows[1][3], "Example role switched", "{csv}");
    }

    #[test]
    fn primary_record_and_summary_cover_scope_entry_first_day_corrected() {
        let filters = ParsedActivityFilters::parse(RawActivityFilterParams::default()).unwrap();
        let mut corrected = sample_event(
            "21",
            "scope_entry_first_day_corrected",
            "owner",
            "Priya Shah",
        );
        corrected.scope_entry_id = Some("42".to_owned());
        corrected.scope_entry_name = Some("Payments API".to_owned());
        corrected.previous_in_scope_from = chrono::NaiveDate::from_ymd_opt(2026, 6, 1);
        corrected.in_scope_from = chrono::NaiveDate::from_ymd_opt(2025, 1, 1);
        corrected.scope_first_day_reason =
            Some("Recorded after FY25 audit period started.".to_owned());

        assert_eq!(
            primary_record(&corrected),
            ("scope_entry", "42".to_owned(), "Payments API".to_owned())
        );
        assert_eq!(
            event_summary(&corrected),
            "In scope from 2026-06-01, now 2025-01-01; Reason: Recorded after FY25 audit period started."
        );

        let rendered = render_export_with_limit(
            "ws-1",
            ActivityExportFormat::Csv,
            &filters,
            &[corrected],
            64 * 1024,
        )
        .unwrap();
        let csv = String::from_utf8(rendered.bytes).unwrap();
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 2, "{csv}");
        assert!(
            lines[1].contains("Scope entry first day corrected"),
            "{csv}"
        );
        assert!(
            lines[1].contains(",scope_entry,42,Payments API,,,"),
            "{csv}"
        );
        assert!(
            lines[1].contains(
                "\"In scope from 2026-06-01, now 2025-01-01; Reason: Recorded after FY25 audit period started.\""
            ),
            "{csv}"
        );
    }

    #[test]
    fn primary_record_and_summary_format_okta_and_entra_timed_roster_decisions() {
        let mut okta = sample_event("30", "okta_roster_changed", "owner", "Priya Shah");
        okta.okta_administrator = Some("lena.novak@northwind.example".to_owned());
        okta.okta_roster_decision = Some("excluded".to_owned());
        okta.okta_roster_expires_on = chrono::NaiveDate::from_ymd_opt(2027, 1, 31);
        okta.okta_roster_reason = Some("Support cover".to_owned());

        assert_eq!(
            primary_record(&okta),
            (
                "connector",
                String::new(),
                "lena.novak@northwind.example".to_owned(),
            )
        );
        assert_eq!(
            event_summary(&okta),
            "Decision: Excluded from the check; Excluded until 2027-01-31; Reason: Support cover"
        );

        let mut entra = sample_event("31", "entra_roster_changed", "owner", "Priya Shah");
        entra.entra_administrator = Some("Marcus Lee".to_owned());
        entra.entra_roster_decision = Some("expected".to_owned());
        entra.entra_roster_reason = Some("Confirmed admin".to_owned());

        assert_eq!(
            primary_record(&entra),
            ("connector", String::new(), "Marcus Lee".to_owned())
        );
        assert_eq!(
            event_summary(&entra),
            "Decision: Added to the roster; Reason: Confirmed admin"
        );
    }

    #[test]
    fn primary_record_and_summary_cover_risk_acceptance_withdrawn() {
        let filters = ParsedActivityFilters::parse(RawActivityFilterParams::default()).unwrap();
        let mut withdrawn =
            sample_event("40", "risk_acceptance_withdrawn", "proposer", "Priya Shah");
        withdrawn.risk_id = Some("29".to_owned());
        withdrawn.risk_title = Some("Legacy batch signing".to_owned());
        withdrawn.risk_acceptance = Some(super::super::ActivityRiskAcceptance {
            proposed_by: PersonRef {
                id: "proposer".to_owned(),
                display_name: "Priya Shah".to_owned(),
                active: Some(true),
            },
            reason_code: crate::control_register::program_risks::acceptances::RiskAcceptanceReason::ProportionalityCostVsImpact,
            review_on: chrono::NaiveDate::from_ymd_opt(2027, 4, 1).unwrap(),
            single_operator: false,
        });

        assert_eq!(
            primary_record(&withdrawn),
            ("risk", "29".to_owned(), "Legacy batch signing".to_owned())
        );
        assert_eq!(
            event_summary(&withdrawn),
            "Reason: Mitigation cost grossly disproportionate to low impact"
        );

        let rendered = render_export_with_limit(
            "ws-1",
            ActivityExportFormat::Csv,
            &filters,
            &[withdrawn],
            64 * 1024,
        )
        .unwrap();
        let csv = String::from_utf8(rendered.bytes).unwrap();
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 2, "{csv}");
        assert!(
            lines[1].contains(",risk_acceptance_withdrawn,Risk acceptance withdrawn,"),
            "{csv}"
        );
        assert!(
            lines[1].contains(",risk,29,Legacy batch signing,,,"),
            "{csv}"
        );
        assert!(
            lines[1].contains("Reason: Mitigation cost grossly disproportionate to low impact"),
            "{csv}"
        );
        assert!(!lines[1].contains("2027-04-01"), "{csv}");
        assert!(!lines[1].contains("Independent approver"), "{csv}");
    }

    #[test]
    fn primary_record_and_summary_cover_risk_close_reopen_and_treatment_item_cancel() {
        let mut closed = sample_event("41", "risk_closed", "operator", "Priya Shah");
        closed.risk_id = Some("29".to_owned());
        closed.risk_title = Some("Legacy VPN".to_owned());
        closed.risk_lifecycle_reason = Some("VPN retired.".to_owned());
        assert_eq!(
            primary_record(&closed),
            ("risk", "29".to_owned(), "Legacy VPN".to_owned())
        );
        assert_eq!(event_summary(&closed), "Reason: VPN retired.");

        let mut cancelled = sample_event(
            "42",
            "risk_treatment_item_cancelled",
            "operator",
            "Priya Shah",
        );
        cancelled.risk_id = Some("29".to_owned());
        cancelled.risk_title = Some("Legacy VPN".to_owned());
        cancelled.audit_item_id = Some("55".to_owned());
        cancelled.risk_treatment_item_title = Some("Rotate static keys".to_owned());
        assert_eq!(
            primary_record(&cancelled),
            ("risk", "29".to_owned(), "Legacy VPN".to_owned())
        );
        assert_eq!(
            event_summary(&cancelled),
            "Treatment plan item: Rotate static keys"
        );
    }
}
