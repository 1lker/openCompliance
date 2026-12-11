import { formatDate, parseInstant } from "../ui/format";
import type {
  FalsePositiveProposalState,
  ScopeEntryKind,
  Vulnerability,
  VulnerabilityAcceptanceState,
  VulnerabilityClosedTimeliness,
  VulnerabilityImportRowAction,
  VulnerabilitySeverity,
  VulnerabilitySeverityScale,
  VulnerabilitySource,
  VulnerabilityStatus,
  VulnerabilityTimeliness,
} from "./types";

export const VULNERABILITY_SOURCES: readonly VulnerabilitySource[] = [
  "scanner_import",
  "penetration_test",
  "manual",
];

export const VULNERABILITY_SEVERITIES: readonly VulnerabilitySeverity[] = [
  "critical",
  "high",
  "medium",
  "low",
];

export const VULNERABILITY_SEVERITY_SCALES: readonly VulnerabilitySeverityScale[] = [
  "cvss_v3",
  "cvss_v4",
  "qualitative",
];

export const VULNERABILITY_STATUSES: readonly VulnerabilityStatus[] = [
  "open",
  "in_progress",
  "fixed",
  "accepted",
  "false_positive",
];

export const VULNERABILITY_TIMELINESS_FILTERS: readonly VulnerabilityTimeliness[] = [
  "open_past_due",
  "due_soon",
  "within_deadline",
  "on_time",
  "late",
  "accepted",
  "false_positive",
];

export const sourceLabels: Record<VulnerabilitySource, string> = {
  scanner_import: "Scanner import",
  penetration_test: "Penetration test",
  manual: "Manual entry",
};

export const severityLabels: Record<VulnerabilitySeverity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};

export const severityScaleLabels: Record<VulnerabilitySeverityScale, string> = {
  cvss_v3: "CVSS v3.1",
  cvss_v4: "CVSS v4.0",
  qualitative: "Qualitative",
};

export const severityScaleDescriptions: Record<VulnerabilitySeverityScale, string> = {
  cvss_v3: "Common Vulnerability Scoring System v3.1 (0.0–10.0)",
  cvss_v4: "Common Vulnerability Scoring System v4.0 (0.0–10.0)",
  qualitative: "Severity rating without a numeric score",
};

export const statusLabels: Record<VulnerabilityStatus, string> = {
  open: "Open",
  in_progress: "In progress",
  fixed: "Fixed",
  accepted: "Accepted",
  false_positive: "False positive",
};

export const timelinessLabels: Record<VulnerabilityTimeliness, string> = {
  within_deadline: "Within deadline",
  due_soon: "Due soon",
  open_past_due: "Open past due",
  on_time: "On time",
  late: "Late",
  accepted: "Accepted",
  false_positive: "False positive",
};

export const closedTimelinessLabels: Record<VulnerabilityClosedTimeliness, string> = {
  on_time: "Fixed on time",
  late: "Fixed late",
};

export const acceptanceStateLabels: Record<VulnerabilityAcceptanceState, string> = {
  pending: "Awaiting approval",
  approved: "Accepted",
  rejected: "Rejected",
  expired: "Expired",
  lapsed: "Not decided in time",
};

export const falsePositiveStateLabels: Record<FalsePositiveProposalState, string> = {
  pending: "Awaiting second person",
  confirmed: "Confirmed false positive",
  rejected: "Rejected",
};

export const scopeKindLabels: Record<ScopeEntryKind, string> = {
  system: "System",
  entity: "Organizational entity",
  environment: "Environment",
};

export const importRowActionLabels: Record<VulnerabilityImportRowAction, string> = {
  new: "New",
  updated: "Updated",
  unchanged: "Unchanged",
  error: "Error",
};

export const historyKindLabels: Record<string, string> = {
  created: "Vulnerability recorded",
  updated: "Details updated",
  fixed: "Marked fixed",
  reopened: "Reopened",
  acceptance_proposed: "Acceptance proposed",
  acceptance_approved: "Acceptance approved",
  acceptance_rejected: "Acceptance rejected",
  acceptance_expired: "Acceptance expired",
  false_positive_proposed: "False positive proposed",
  false_positive_confirmed: "False positive confirmed",
  false_positive_rejected: "False positive rejected",
  imported_created: "Imported from scan",
  imported_updated: "Updated by scan import",
  imported_closed_fixed: "Closed as fixed by complete scan",
  upstream_ignored: "Ignored in scanner",
  upstream_unignored: "Un-ignored in scanner",
  reviewer_selected: "Shared with audit engagement",
  reviewer_unselected: "Removed from audit engagement",
};

export function historyKindLabel(kind: string): string {
  return Object.hasOwn(historyKindLabels, kind) ? historyKindLabels[kind]! : "Recorded change";
}

export function formatSeveritySummary(
  vulnerability: Pick<Vulnerability, "severity" | "severityScale" | "cvssScore">,
): string {
  const base = severityLabels[vulnerability.severity];
  if (vulnerability.cvssScore !== null) {
    return `${base} (${vulnerability.cvssScore.toFixed(1)} ${severityScaleLabels[vulnerability.severityScale]})`;
  }
  return `${base} · ${severityScaleLabels[vulnerability.severityScale]}`;
}

export function formatIsoDatesInText(text: string): string {
  return text.replace(/\b(\d{4}-\d{2}-\d{2})\b/g, (match) =>
    parseInstant(match) ? formatDate(match) : match,
  );
}

export function isHttpReference(value: string): boolean {
  try {
    const parsed = new URL(value);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}

export const vulnerabilityErrorMessages: Record<string, string> = {
  closure_evidence_required: "Add a closure note, reference, or evidence document before marking this vulnerability fixed.",
  reason_required: "Enter a reason to record this change.",
  invalid_expiry_date: "Choose an expiry date after today (UTC).",
  approver_is_proposer: "A different member with approval authority must decide this acceptance proposal.",
  second_person_required: "A second person must confirm or reject a false positive.",
  request_id_reused: "This request ID was already used with different details. Try again.",
  role_not_allowed: "Your role does not allow this vulnerability action.",
  session_binding_mismatch: "Your session changed. Reload and try again.",
  not_found: "This vulnerability could not be found.",
  invalid_severity: "Choose a valid severity level.",
  invalid_source: "Choose a valid vulnerability source.",
  invalid_cvss_score: "Enter a severity score (CVSS) between 0.0 and 10.0.",
  invalid_found_date: "Enter a valid found date (YYYY-MM-DD).",
  invalid_due_date: "The computed due date would fall after the year 9999. Shorten the workspace policy deadline or choose an earlier found date.",
  invalid_deadline_days: "Enter a positive whole number of days for each severity.",
  owner_not_found: "Choose an active member of this workspace as owner.",
  scope_not_found: "Choose an existing Program scope entry from this workspace.",
  scope_entry_not_in_scope: "Choose an active Program scope entry that is currently in scope.",
  vulnerability_not_open: "Reopen this vulnerability before making that change.",
  vulnerability_already_open: "Only a closed vulnerability can be reopened.",
  acceptance_pending: "Resolve the pending acceptance proposal before submitting another.",
  acceptance_already_decided: "This acceptance proposal has already been decided.",
  acceptance_lapsed: "This acceptance proposal passed its requested expiry date without a decision.",
  false_positive_pending: "Resolve the pending false positive proposal before submitting another.",
  false_positive_already_decided: "This false positive proposal has already been decided.",
  duplicate_external_key: "A vulnerability with that scanner name and external key already exists.",
  scanner_name_required: "Enter the scanner or report name before importing.",
  empty_csv: "The CSV file contains no data rows to import.",
  duplicate_csv_header: "Remove duplicate column headers from the CSV file.",
  missing_required_columns: "Include the required CSV columns: Title, Severity, and Found date.",
  invalid_csv_rows: "Fix the row errors shown in the preview before applying the import.",
  import_too_large: "The CSV import exceeds the server's configured size limit.",
  unclosed_quote: "Check the CSV for an unclosed quotation mark.",
  malformed_csv: "The CSV format could not be parsed. Check quoting and column delimiters.",
  invalid_csv: "The CSV content could not be validated. Check the column format and try again.",
};

export function vulnerabilityErrorMessage(code: string | undefined, fallback: string): string {
  if (code && Object.hasOwn(vulnerabilityErrorMessages, code)) {
    return vulnerabilityErrorMessages[code]!;
  }
  return fallback;
}
