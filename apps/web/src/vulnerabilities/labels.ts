import type { TimelineEntryProps } from "../ui/layout";
import { dateLabel, translate } from "../i18n/securityOperations";
import { formatNumber } from "../i18n";
import { parseInstant } from "../ui/format";
import { ownerRefusedLabel } from "../ui/Person";
import type {
  FalsePositiveProposalState,
  ScopeEntryKind,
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
  get scanner_import() { return translate("vulnerabilities.scannerImport"); },
  get penetration_test() { return translate("vulnerabilities.penTest"); },
  get manual() { return translate("vulnerabilities.manual"); },
};

export const severityLabels: Record<VulnerabilitySeverity, string> = {
  get critical() { return translate("vulnerabilities.critical"); },
  get high() { return translate("vulnerabilities.high"); },
  get medium() { return translate("vulnerabilities.medium"); },
  get low() { return translate("vulnerabilities.low"); },
};

export const severityScaleLabels: Record<VulnerabilitySeverityScale, string> = {
  get cvss_v3() { return translate("vulnerabilities.cvssV3"); },
  get cvss_v4() { return translate("vulnerabilities.cvssV4"); },
  get qualitative() { return translate("vulnerabilities.qualitative"); },
};

export const severityScaleDescriptions: Record<VulnerabilitySeverityScale, string> = {
  get cvss_v3() { return translate("vulnerabilities.cvssV3Description"); },
  get cvss_v4() { return translate("vulnerabilities.cvssV4Description"); },
  get qualitative() { return translate("vulnerabilities.qualitativeDescription"); },
};

export const statusLabels: Record<VulnerabilityStatus, string> = {
  get open() { return translate("vulnerabilities.open"); },
  get in_progress() { return translate("vulnerabilities.inProgress"); },
  get fixed() { return translate("vulnerabilities.fixed"); },
  get accepted() { return translate("vulnerabilities.accepted"); },
  get false_positive() { return translate("vulnerabilities.falsePositive"); },
};

export const timelinessLabels: Record<VulnerabilityTimeliness, string> = {
  get within_deadline() { return translate("vulnerabilities.withinDeadline"); },
  get due_soon() { return translate("vulnerabilities.dueSoon"); },
  get open_past_due() { return translate("vulnerabilities.openPastDue"); },
  get on_time() { return translate("vulnerabilities.onTime"); },
  get late() { return translate("vulnerabilities.late"); },
  get accepted() { return translate("vulnerabilities.accepted"); },
  get false_positive() { return translate("vulnerabilities.falsePositive"); },
};

export const closedTimelinessLabels: Record<VulnerabilityClosedTimeliness, string> = {
  get on_time() { return translate("vulnerabilities.fixedOnTime"); },
  get late() { return translate("vulnerabilities.fixedLate"); },
};

export const acceptanceStateLabels: Record<VulnerabilityAcceptanceState, string> = {
  get pending() { return translate("vulnerabilities.pendingApproval"); },
  get approved() { return translate("vulnerabilities.accepted"); },
  get rejected() { return translate("vulnerabilities.rejected"); },
  get expired() { return translate("vulnerabilities.expired"); },
  get lapsed() { return translate("vulnerabilities.lapsed"); },
};

export const falsePositiveStateLabels: Record<FalsePositiveProposalState, string> = {
  get pending() { return translate("vulnerabilities.awaitingConfirmation"); },
  get confirmed() { return translate("vulnerabilities.confirmedFalsePositive"); },
  get rejected() { return translate("vulnerabilities.rejected"); },
};

export const scopeKindLabels: Record<ScopeEntryKind, string> = {
  get system() { return translate("vulnerabilities.system"); },
  get entity() { return translate("vulnerabilities.entity"); },
  get environment() { return translate("vulnerabilities.environment"); },
};

export const importRowActionLabels: Record<VulnerabilityImportRowAction, string> = {
  get new() { return translate("vulnerabilities.new"); },
  get updated() { return translate("vulnerabilities.updated"); },
  get unchanged() { return translate("vulnerabilities.unchanged"); },
  get error() { return translate("vulnerabilities.error"); },
};

export const historyKindLabels: Record<string, string> = {
  get created() { return translate("vulnerabilities.recorded"); },
  get updated() { return translate("vulnerabilities.detailsUpdated"); },
  get fixed() { return translate("vulnerabilities.markedFixed"); },
  get reopened() { return translate("vulnerabilities.reopened"); },
  get acceptance_proposed() { return translate("vulnerabilities.acceptanceProposed"); },
  get acceptance_approved() { return translate("vulnerabilities.acceptanceApproved"); },
  get acceptance_rejected() { return translate("vulnerabilities.acceptanceRejected"); },
  get acceptance_expired() { return translate("vulnerabilities.acceptanceExpired"); },
  get false_positive_proposed() { return translate("vulnerabilities.falsePositiveProposed"); },
  get false_positive_confirmed() { return translate("vulnerabilities.falsePositiveConfirmed"); },
  get false_positive_rejected() { return translate("vulnerabilities.falsePositiveRejected"); },
  get imported_created() { return translate("vulnerabilities.imported"); },
  get imported_updated() { return translate("vulnerabilities.updatedByImport"); },
  get imported_closed_fixed() { return translate("vulnerabilities.closedByScan"); },
  get upstream_ignored() { return translate("vulnerabilities.ignored"); },
  get upstream_unignored() { return translate("vulnerabilities.unignored"); },
  get reviewer_selected() { return translate("vulnerabilities.shared"); },
  get reviewer_unselected() { return translate("vulnerabilities.removed"); },
};

export function historyKindLabel(kind: string): string {
  return Object.hasOwn(historyKindLabels, kind) ? historyKindLabels[kind]! : translate("vulnerabilities.recordedChange");
}

type HistorySign = Pick<TimelineEntryProps, "icon" | "tone">;

/** The sign of each event on a vulnerability's history. An accepted risk or a false positive is not a fix, so it stays grey. */
const HISTORY_KIND_SIGNS: Record<string, HistorySign> = {
  created: { icon: "oc:findings" },
  updated: { icon: "oc:draft" },
  fixed: { icon: "oc:statusOn", tone: "success" },
  reopened: { icon: "oc:withdrawn", tone: "warning" },
  acceptance_proposed: { icon: "oc:proposed" },
  acceptance_approved: { icon: "oc:approved" },
  acceptance_rejected: { icon: "oc:revoked", tone: "error" },
  acceptance_expired: { icon: "oc:factDate", tone: "warning" },
  false_positive_proposed: { icon: "oc:proposed" },
  false_positive_confirmed: { icon: "oc:approved" },
  false_positive_rejected: { icon: "oc:revoked", tone: "error" },
  imported_created: { icon: "oc:findings" },
  imported_updated: { icon: "oc:draft" },
  imported_closed_fixed: { icon: "oc:statusOn", tone: "success" },
  upstream_ignored: { icon: "oc:dismissed" },
  upstream_unignored: { icon: "oc:withdrawn" },
  reviewer_selected: { icon: "oc:personalLink" },
  reviewer_unselected: { icon: "oc:personalLink" },
};

export function historyKindSign(kind: string): HistorySign {
  return Object.hasOwn(HISTORY_KIND_SIGNS, kind) ? HISTORY_KIND_SIGNS[kind]! : { icon: "oc:active" };
}

export function formatCvssScore(value: number): string {
  return formatNumber(Number(value.toFixed(1)), { minimumFractionDigits: 1, maximumFractionDigits: 1 });
}

export function formatIsoDatesInText(text: string): string {
  return text.replace(/\b(\d{4}-\d{2}-\d{2})\b/g, (match) =>
    parseInstant(match) ? dateLabel(match) : match,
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
  get closure_evidence_required() { return translate("vulnerabilities.closureEvidenceRequired"); },
  get reason_required() { return translate("vulnerabilities.reasonRequired"); },
  get invalid_expiry_date() { return translate("vulnerabilities.invalidExpiry"); },
  get approver_is_proposer() { return translate("vulnerabilities.approverIsProposer"); },
  get second_person_required() { return translate("vulnerabilities.secondPersonRequired"); },
  get request_id_reused() { return translate("vulnerabilities.requestReused"); },
  get role_not_allowed() { return translate("vulnerabilities.roleNotAllowed"); },
  get session_binding_mismatch() { return translate("vulnerabilities.sessionChanged"); },
  get not_found() { return translate("vulnerabilities.missing"); },
  get invalid_severity() { return translate("vulnerabilities.invalidSeverity"); },
  get invalid_source() { return translate("vulnerabilities.invalidSource"); },
  get invalid_cvss_score() { return translate("vulnerabilities.invalidScore"); },
  get invalid_found_date() { return translate("vulnerabilities.invalidDate"); },
  get invalid_due_date() { return translate("vulnerabilities.invalidDueDate"); },
  get invalid_deadline_days() { return translate("vulnerabilities.invalidDeadline"); },
  get owner_not_found() { return ownerRefusedLabel(); },
  get scope_not_found() { return translate("vulnerabilities.scopeMissing"); },
  get scope_entry_not_in_scope() { return translate("vulnerabilities.scopeExcluded"); },
  get vulnerability_not_open() { return translate("vulnerabilities.closedReopen"); },
  get vulnerability_already_open() { return translate("vulnerabilities.alreadyOpen"); },
  get acceptance_pending() { return translate("vulnerabilities.acceptancePending"); },
  get acceptance_already_decided() { return translate("vulnerabilities.acceptanceDecided"); },
  get acceptance_lapsed() { return translate("vulnerabilities.acceptanceLapsed"); },
  get false_positive_pending() { return translate("vulnerabilities.falsePositivePending"); },
  get false_positive_already_decided() { return translate("vulnerabilities.falsePositiveDecided"); },
  get duplicate_external_key() { return translate("vulnerabilities.duplicateExternalKey"); },
  get scanner_name_required() { return translate("vulnerabilities.scannerRequired"); },
  get empty_csv() { return translate("vulnerabilities.emptyCsv"); },
  get duplicate_csv_header() { return translate("vulnerabilities.duplicateHeader"); },
  get missing_required_columns() { return translate("vulnerabilities.missingColumns"); },
  get invalid_csv_rows() { return translate("vulnerabilities.invalidRowsPreview"); },
  get import_too_large() { return translate("vulnerabilities.tooLarge"); },
  get unclosed_quote() { return translate("vulnerabilities.unclosedQuote"); },
  get malformed_csv() { return translate("vulnerabilities.malformedCsv"); },
  get invalid_csv() { return translate("vulnerabilities.invalidCsv"); },
};

export function vulnerabilityErrorMessage(code: string | undefined, fallback: string): string {
  if (code && Object.hasOwn(vulnerabilityErrorMessages, code)) {
    return vulnerabilityErrorMessages[code]!;
  }
  return fallback;
}
