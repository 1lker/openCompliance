import { formatInlineCount, translate } from "../i18n/privacy";
import { EMAIL_MAX, EXTERNAL_CODE_MAX, SELECTION_LIST_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { formatDate as localizedDate, i18n } from "../i18n";
import { formatDate as englishDate, parseInstant, displayTimeZone } from "../ui/format";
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

/** Text-only dates use the same UTC and locale rules as DateText. */
export function formatDate(value: string): string {
  const date = parseInstant(value);
  if (!date) return translate("dsr.unavailable");
  return i18n.language === "tr"
    ? localizedDate(date, { day: "numeric", month: "short", year: "numeric", timeZone: displayTimeZone(value) })
    : englishDate(value);
}

export function scopeKindLabel(kind: string): string {
  switch (kind) {
    case "system": return translate("dsr.scopeSystem");
    case "entity": return translate("dsr.scopeEntity");
    case "environment": return translate("dsr.scopeEnvironment");
    default: {
      const spaced = kind.replaceAll("_", " ").trim();
      return spaced ? spaced[0]!.toUpperCase() + spaced.slice(1) : kind;
    }
  }
}

/** Web field limits mirroring the imported API constants (`control_register::*`, `audit_engagement::MAX_SELECTIONS`). */
export const DSR_TITLE_MAX = TITLE_MAX;
export const DSR_TEXT_MAX = TEXT_MAX;
export const DSR_REF_MAX = EXTERNAL_CODE_MAX;
/** What the server takes in a pseudonymous reference (`normalize_requester_ref`): no spaces and no accented letters. */
export const DSR_REF_PATTERN = /^[A-Za-z0-9_-]+$/;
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
  get access() { return translate("dsr.access"); },
  get rectification() { return translate("dsr.rectification"); },
  get erasure() { return translate("dsr.erasure"); },
  get restriction() { return translate("dsr.restriction"); },
  get portability() { return translate("dsr.portability"); },
  get objection() { return translate("dsr.objection"); },
  get automated_decision_review() { return translate("dsr.automatedReview"); },
};

export const RIGHT_TYPE_ARTICLES: Record<DsrRightType, string> = {
  get access() { return translate("dsr.art15"); },
  get rectification() { return translate("dsr.art16"); },
  get erasure() { return translate("dsr.art17"); },
  get restriction() { return translate("dsr.art18"); },
  get portability() { return translate("dsr.art20"); },
  get objection() { return translate("dsr.art21"); },
  get automated_decision_review() { return translate("dsr.art22"); },
};

export const RIGHT_TYPE_HINTS: Record<DsrRightType, string> = {
  get access() { return translate("dsr.accessHintRight"); },
  get rectification() { return translate("dsr.rectificationHint"); },
  get erasure() { return translate("dsr.erasureHint"); },
  get restriction() { return translate("dsr.restrictionHint"); },
  get portability() { return translate("dsr.portabilityHint"); },
  get objection() { return translate("dsr.objectionHint"); },
  get automated_decision_review() { return translate("dsr.automatedHint"); },
};

export const INTAKE_CHANNEL_LABELS: Record<DsrIntakeChannel, string> = {
  get email() { return translate("dsr.email"); },
  get web_form() { return translate("dsr.webForm"); },
  get support_ticket() { return translate("dsr.ticket"); },
  get postal() { return translate("dsr.postal"); },
  get verbal() { return translate("dsr.verbal"); },
  get other() { return translate("dsr.other"); },
};

export const PROCESSING_ROLE_LABELS: Record<DsrProcessingRole, string> = {
  get controller() { return translate("dsr.controller"); },
  get processor() { return translate("dsr.processor"); },
};

export const REQUESTER_TYPE_LABELS: Record<DsrRequesterType, string> = {
  get customer_user() { return translate("dsr.customerUser"); },
  get employee() { return translate("dsr.employee"); },
  get applicant() { return translate("dsr.applicant"); },
  get prospect() { return translate("dsr.prospect"); },
  get other() { return translate("dsr.other"); },
};

export const VERIFICATION_STATUS_LABELS: Record<DsrVerificationStatus, string> = {
  get not_needed() { return translate("dsr.notNeeded"); },
  get pending() { return translate("dsr.pending"); },
  get requested() { return translate("dsr.requested"); },
  get verified() { return translate("dsr.verified"); },
  get unable_to_verify() { return translate("dsr.unableToVerify"); },
};

export const QUEUE_STATE_LABELS: Record<DsrQueueState, string> = {
  get on_track() { return translate("dsr.onTrack"); },
  get due_soon() { return translate("dsr.dueSoon"); },
  get overdue() { return translate("dsr.overdue"); },
  get closed_on_time() { return translate("dsr.closedOnTime"); },
  get closed_late() { return translate("dsr.closedLate"); },
};

export const OUTCOME_LABELS: Record<DsrOutcome, string> = {
  get fulfilled() { return translate("dsr.fulfilled"); },
  get partially_fulfilled() { return translate("dsr.partiallyFulfilled"); },
  get refused() { return translate("dsr.refused"); },
  get withdrawn() { return translate("dsr.withdrawn"); },
};

export const ART19_STATUS_LABELS: Record<DsrArt19Status, string> = {
  get not_applicable() { return translate("dsr.notApplicable"); },
  get pending() { return translate("dsr.pending"); },
  get sent() { return translate("dsr.sent"); },
  get impossible_or_disproportionate() { return translate("dsr.impossible"); },
};

export const SYSTEM_EXECUTION_LABELS: Record<DsrSystemExecutionStatus, string> = {
  get pending() { return translate("dsr.pending"); },
  get completed() { return translate("dsr.completed"); },
  get not_applicable() { return translate("dsr.notApplicable"); },
};

export function rightTypeLabel(right: DsrRightType): string {
  return RIGHT_TYPE_LABELS[right] ?? right;
}

export function rightTypeWithArticle(right: DsrRightType): string {
  const label = RIGHT_TYPE_LABELS[right];
  const article = RIGHT_TYPE_ARTICLES[right];
  return label && article ? translate("dsr.rightArticle", { label, article }) : right;
}

export function formatRightTypes(rights: readonly DsrRightType[], withArticles = false): string {
  if (rights.length === 0) return translate("dsr.noRight");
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
  get resume() { return translate("dsr.resume"); },
  get identity() { return translate("dsr.verifyIdentity"); },
  get accept() { return translate("dsr.accept"); },
  get response() { return translate("dsr.recordResponse"); },
};

/** Compact human-readable title for table cells (shortens multi-right lists to "+N"; never leaks PII). */
export function dsrDisplayTitle(request: Pick<DataSubjectRequestSummary, "requesterRef" | "requestTypes">): string {
  const firstRight = request.requestTypes[0];
  const rightPart = request.requestTypes.length > 1
    ? translate("dsr.additionalRights", { right: rightTypeLabel(firstRight!), more: formatInlineCount(request.requestTypes.length - 1) })
    : firstRight
      ? rightTypeLabel(firstRight)
      : translate("dsr.request");
  return translate("dsr.displayTitle", { ref: request.requesterRef, rights: rightPart });
}

/** Full human-readable title listing every requested right, for record pages, peeks, and accessible names. */
export function dsrFullTitle(request: Pick<DataSubjectRequestSummary, "requesterRef" | "requestTypes">): string {
  const rightPart = request.requestTypes.length > 0
    ? formatRightTypes(request.requestTypes)
    : translate("dsr.request");
  return translate("dsr.displayTitle", { ref: request.requesterRef, rights: rightPart });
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
    parts.push(translate("dsr.extendedMonths", { count: request.extensionMonths, value: formatInlineCount(request.extensionMonths) }));
  }
  if (request.clockPaused) {
    parts.push(translate("dsr.clockPausedForVerification"));
  } else if (request.totalPausedDays > 0) {
    parts.push(translate("dsr.pausedDuration", { count: request.totalPausedDays, value: formatInlineCount(request.totalPausedDays) }));
  }
  if (request.answeredLate && request.respondedOn) {
    parts.push(translate("dsr.answeredOn", { date: formatDate(request.respondedOn) }));
  }
  return parts.length > 0 ? parts.join(" · ") : null;
}

export function requestCountLabel(count: number): string {
  return translate("dsr.requestCount", { count, value: formatInlineCount(count) });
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
