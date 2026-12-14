import { EMAIL_MAX, EXTERNAL_CODE_MAX, SELECTION_LIST_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { formatDate } from "../ui/format";
import type {
  DataSubjectRequestDetail,
  DataSubjectRequestSummary,
  DsrArt19Status,
  DsrEventKind,
  DsrIntakeChannel,
  DsrOutcome,
  DsrProcessingRole,
  DsrQueueState,
  DsrRequesterDetails,
  DsrRequesterType,
  DsrRightType,
  DsrSystemExecutionStatus,
  DsrVerificationStatus,
} from "./types";

/** Web field limits mirroring the imported API constants (`control_register::*`, `audit_engagement::MAX_SELECTIONS`). */
export const DSR_TITLE_MAX = TITLE_MAX;
export const DSR_TEXT_MAX = TEXT_MAX;
export const DSR_REF_MAX = EXTERNAL_CODE_MAX;
export const DSR_EMAIL_MAX = EMAIL_MAX;
export const DSR_MAX_AFFECTED_SYSTEMS = SELECTION_LIST_MAX;
export const DSR_MIN_RETENTION_DAYS = 1;

export const DSR_EVENT_KINDS: readonly DsrEventKind[] = [
  "created",
  "edited",
  "owner_changed",
  "identity_updated",
  "clock_paused",
  "clock_resumed",
  "deadline_extended",
  "workflow_updated",
  "accepted",
  "system_task_closed",
  "closed",
  "anonymised",
  "engagement_selected",
  "engagement_removed",
];

export const DSR_RIGHT_TYPES: readonly DsrRightType[] = [
  "access",
  "rectification",
  "erasure",
  "restriction",
  "portability",
  "objection",
  "automated_decision_review",
];

export const DSR_INTAKE_CHANNELS: readonly DsrIntakeChannel[] = [
  "email",
  "web_form",
  "support_ticket",
  "postal",
  "verbal",
  "other",
];

export const DSR_PROCESSING_ROLES: readonly DsrProcessingRole[] = ["controller", "processor"];

export const DSR_REQUESTER_TYPES: readonly DsrRequesterType[] = [
  "customer_user",
  "employee",
  "applicant",
  "prospect",
  "other",
];

export const DSR_VERIFICATION_STATUSES: readonly DsrVerificationStatus[] = [
  "not_needed",
  "pending",
  "requested",
  "verified",
  "unable_to_verify",
];

export const DSR_QUEUE_STATES: readonly DsrQueueState[] = [
  "overdue",
  "due_soon",
  "on_track",
  "closed_on_time",
  "closed_late",
];

export const DSR_OUTCOMES: readonly DsrOutcome[] = [
  "fulfilled",
  "partially_fulfilled",
  "refused",
  "withdrawn",
];

export const DSR_ART19_STATUSES: readonly DsrArt19Status[] = [
  "not_applicable",
  "pending",
  "sent",
  "impossible_or_disproportionate",
];

export const DSR_SYSTEM_EXECUTION_STATUSES: readonly DsrSystemExecutionStatus[] = [
  "pending",
  "completed",
  "not_applicable",
];

export const RIGHT_TYPE_LABELS: Record<DsrRightType, string> = {
  access: "Access",
  rectification: "Rectification",
  erasure: "Erasure",
  restriction: "Restriction",
  portability: "Portability",
  objection: "Objection",
  automated_decision_review: "Automated decision review",
};

export const RIGHT_TYPE_ARTICLES: Record<DsrRightType, string> = {
  access: "Art. 15",
  rectification: "Art. 16",
  erasure: "Art. 17",
  restriction: "Art. 18",
  portability: "Art. 20",
  objection: "Art. 21",
  automated_decision_review: "Art. 22",
};

export const RIGHT_TYPE_HINTS: Record<DsrRightType, string> = {
  access: "Copy of their personal data",
  rectification: "Fix inaccurate or incomplete data",
  erasure: "Delete their personal data",
  restriction: "Limit how their data is processed",
  portability: "Receive data in a portable format",
  objection: "Stop specific processing",
  automated_decision_review: "Human review of an automated decision",
};

export const INTAKE_CHANNEL_LABELS: Record<DsrIntakeChannel, string> = {
  email: "Email",
  web_form: "Web form",
  support_ticket: "Support ticket",
  postal: "Postal mail",
  verbal: "Verbal",
  other: "Other",
};

export const PROCESSING_ROLE_LABELS: Record<DsrProcessingRole, string> = {
  controller: "Controller",
  processor: "Processor",
};

export const REQUESTER_TYPE_LABELS: Record<DsrRequesterType, string> = {
  customer_user: "Customer user",
  employee: "Employee",
  applicant: "Job applicant",
  prospect: "Prospect",
  other: "Other",
};

export const VERIFICATION_STATUS_LABELS: Record<DsrVerificationStatus, string> = {
  not_needed: "Not needed",
  pending: "Pending",
  requested: "Requested",
  verified: "Verified",
  unable_to_verify: "Unable to verify",
};

export const QUEUE_STATE_LABELS: Record<DsrQueueState, string> = {
  on_track: "On track",
  due_soon: "Due soon",
  overdue: "Overdue",
  closed_on_time: "Closed on time",
  closed_late: "Closed late",
};

export const OUTCOME_LABELS: Record<DsrOutcome, string> = {
  fulfilled: "Fulfilled",
  partially_fulfilled: "Partially fulfilled",
  refused: "Refused",
  withdrawn: "Withdrawn",
};

export const ART19_STATUS_LABELS: Record<DsrArt19Status, string> = {
  not_applicable: "Not applicable",
  pending: "Pending",
  sent: "Sent",
  impossible_or_disproportionate: "Impossible or disproportionate",
};

export const SYSTEM_EXECUTION_LABELS: Record<DsrSystemExecutionStatus, string> = {
  pending: "Pending",
  completed: "Completed",
  not_applicable: "Not applicable",
};

export function rightTypeLabel(right: DsrRightType): string {
  return RIGHT_TYPE_LABELS[right] ?? right;
}

export function rightTypeWithArticle(right: DsrRightType): string {
  const label = RIGHT_TYPE_LABELS[right];
  const article = RIGHT_TYPE_ARTICLES[right];
  return label && article ? `${label} (${article})` : right;
}

export function formatRightTypes(rights: readonly DsrRightType[], withArticles = false): string {
  if (rights.length === 0) return "No right recorded";
  return rights.map((right) => (withArticles ? rightTypeWithArticle(right) : rightTypeLabel(right))).join(", ");
}

export function intakeChannelLabel(channel: DsrIntakeChannel): string {
  return INTAKE_CHANNEL_LABELS[channel] ?? channel;
}

export function processingRoleLabel(role: DsrProcessingRole): string {
  return PROCESSING_ROLE_LABELS[role] ?? role;
}

export function requesterTypeLabel(kind: DsrRequesterType): string {
  return REQUESTER_TYPE_LABELS[kind] ?? kind;
}

export function verificationStatusLabel(status: DsrVerificationStatus): string {
  return VERIFICATION_STATUS_LABELS[status] ?? status;
}

export function queueStateLabel(state: DsrQueueState): string {
  return QUEUE_STATE_LABELS[state] ?? state;
}

export function outcomeLabel(outcome: DsrOutcome): string {
  return OUTCOME_LABELS[outcome] ?? outcome;
}

export function art19StatusLabel(status: DsrArt19Status): string {
  return ART19_STATUS_LABELS[status] ?? status;
}

export function systemExecutionLabel(status: DsrSystemExecutionStatus): string {
  return SYSTEM_EXECUTION_LABELS[status] ?? status;
}

export function isDsrClosed(request: Pick<DataSubjectRequestSummary, "closedAt" | "outcome">): boolean {
  return request.closedAt !== null || request.outcome !== null;
}

/** True when any identifying requester detail field holds non-blank text. */
export function hasIdentifyingValues(
  details: DsrRequesterDetails | null | undefined,
): details is DsrRequesterDetails {
  if (!details) return false;
  return Boolean(
    details.fullName?.trim()
    || details.contactEmail?.trim()
    || details.contactDetails?.trim()
    || details.identifyingNotes?.trim(),
  );
}

/** True when accepting this request opens one remediation task per affected system (IAN-483). */
export function requiresSystemTasks(requestTypes: readonly DsrRightType[]): boolean {
  return requestTypes.some((right) => right === "rectification" || right === "erasure" || right === "restriction");
}

/** True when identity verification allows accepting an erasure, rectification, or restriction request. */
export function isIdentityVerifiedForAcceptance(status: DsrVerificationStatus): boolean {
  return status === "verified" || status === "not_needed";
}

/** Number of linked affected-system remediation tasks that are still open (open or awaiting verification). */
export function openSystemTaskCount(request: Pick<DataSubjectRequestDetail, "affectedSystems">): number {
  return request.affectedSystems.filter(
    (system) => system.remediationTask != null && system.remediationTask.status !== "verified",
  ).length;
}

/** True when an open request meets every precondition to be accepted and open per-system tasks. */
export function canAcceptDsr(
  request: Pick<
    DataSubjectRequestDetail,
    "closedAt" | "outcome" | "acceptedAt" | "clockPaused" | "identityVerificationStatus" | "requestTypes" | "affectedSystems"
  >,
): boolean {
  return (
    !isDsrClosed(request)
    && !request.acceptedAt
    && requiresSystemTasks(request.requestTypes)
    && !request.clockPaused
    && isIdentityVerifiedForAcceptance(request.identityVerificationStatus)
    && request.affectedSystems.length > 0
  );
}

export type DsrPrimaryActionKind = "resume" | "identity" | "accept" | "response";

/** Next lifecycle action for an open DSR managed by the current member, or null when blocked/closed. */
export function dsrPrimaryAction(
  request: DataSubjectRequestDetail,
  canManage: boolean,
): DsrPrimaryActionKind | null {
  if (!canManage || isDsrClosed(request)) return null;
  if (request.clockPaused) return "resume";
  if (request.identityVerificationStatus === "pending" || request.identityVerificationStatus === "requested") {
    return "identity";
  }
  if (canAcceptDsr(request)) return "accept";
  if (openSystemTaskCount(request) > 0) return null;
  return "response";
}

export const DSR_PRIMARY_ACTION_LABELS: Record<DsrPrimaryActionKind, string> = {
  resume: "Resume clock",
  identity: "Verify identity",
  accept: "Accept request",
  response: "Record response",
};

/** Compact human-readable title for table cells (shortens multi-right lists to "+N"; never leaks PII). */
export function dsrDisplayTitle(request: Pick<DataSubjectRequestSummary, "requesterRef" | "requestTypes">): string {
  const firstRight = request.requestTypes[0];
  const rightPart = request.requestTypes.length > 1
    ? `${rightTypeLabel(firstRight!)} +${request.requestTypes.length - 1}`
    : firstRight
      ? rightTypeLabel(firstRight)
      : "Request";
  return `${request.requesterRef} · ${rightPart}`;
}

/** Full human-readable title listing every requested right, for record pages, peeks, and accessible names. */
export function dsrFullTitle(request: Pick<DataSubjectRequestSummary, "requesterRef" | "requestTypes">): string {
  const rightPart = request.requestTypes.length > 0
    ? formatRightTypes(request.requestTypes)
    : "Request";
  return `${request.requesterRef} · ${rightPart}`;
}

/**
 * A text with each code point lower-cased to one code point, so an index into the folded code points is the same
 * index into the text. Postgres `lower()` folds a character at a time; `toLowerCase` on a whole string turns one
 * code point into several ("İ" becomes "i" and a combining dot), which would shift every index after it.
 */
function foldedCodePoints(text: string): string[] {
  return Array.from(text, (codePoint) => Array.from(codePoint.toLowerCase())[0] ?? codePoint);
}

/**
 * The part of a request's summary that starts at the search term, for the register row to show why the search found
 * it: the term is the first thing on the line, so the row's one-line cut never hides it, and a leading ellipsis says
 * that the summary began earlier. The server matches the trimmed term anywhere in the summary regardless of case; null
 * when the summary does not hold it (the request matched by its reference).
 */
export function dsrSummaryMatch(summary: string, term: string): string | null {
  const needle = foldedCodePoints(term.trim()).join("");
  if (needle === "") return null;
  const folded = foldedCodePoints(summary).join("");
  const at = folded.indexOf(needle);
  if (at < 0) return null;
  const start = Array.from(folded.slice(0, at)).length;
  const codePoints = Array.from(summary);
  const leading = codePoints.slice(0, start).join("").trim() === "" ? "" : "…";
  return leading + codePoints.slice(start).join("").replace(/\s+/g, " ").trim();
}

/** Plain summary of deadline modifiers (extension, identity pause, late closure) for supporting lines. */
export function deadlineModifierNote(
  request: Pick<
    DataSubjectRequestSummary,
    "extensionApplied" | "extensionMonths" | "clockPaused" | "totalPausedDays" | "answeredLate" | "respondedOn"
  >,
): string | null {
  const parts: string[] = [];
  if (request.extensionApplied) {
    const months = request.extensionMonths === 1 ? "1 month" : `${request.extensionMonths} months`;
    parts.push(`Extended +${months}`);
  }
  if (request.clockPaused) {
    parts.push("Clock paused for verification");
  } else if (request.totalPausedDays > 0) {
    parts.push(request.totalPausedDays === 1 ? "Paused 1 day" : `Paused ${request.totalPausedDays} days`);
  }
  if (request.answeredLate && request.respondedOn) {
    parts.push(`Answered ${formatDate(request.respondedOn)}`);
  }
  return parts.length > 0 ? parts.join(" · ") : null;
}

export function requestCountLabel(count: number): string {
  return count === 1 ? "1 request" : `${count} requests`;
}

/** Default quarter dates in UTC (`YYYY-MM-DD`) covering the current calendar quarter for period export. */
export function currentQuarterUtc(reference = new Date()): { periodFrom: string; periodUntil: string } {
  const year = reference.getUTCFullYear();
  const quarterIndex = Math.floor(reference.getUTCMonth() / 3);
  const startMonth = quarterIndex * 3;
  const endDate = new Date(Date.UTC(year, startMonth + 3, 0));
  const pad = (value: number) => String(value).padStart(2, "0");
  return {
    periodFrom: `${year}-${pad(startMonth + 1)}-01`,
    periodUntil: `${endDate.getUTCFullYear()}-${pad(endDate.getUTCMonth() + 1)}-${pad(endDate.getUTCDate())}`,
  };
}

export function todayUtcDate(): string {
  return new Date().toISOString().slice(0, 10);
}

/** Adds `days` UTC calendar days to an ISO date (`YYYY-MM-DD`). */
export function addUtcDays(isoDate: string, days: number): string {
  const parsed = new Date(`${isoDate}T00:00:00Z`);
  if (!Number.isFinite(parsed.getTime()) || days === 0) return isoDate;
  parsed.setUTCDate(parsed.getUTCDate() + days);
  return parsed.toISOString().slice(0, 10);
}
