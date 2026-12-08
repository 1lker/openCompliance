import { ApiError, decodeSelfReported, isCheckStatus, isOptionalSelfReported, type Check, type Observation, type SelfReportedSource, type WorkspaceAccess } from "../api";
import { isProgramRecordId } from "../program-scope/transport";
import { isRevisionNumber } from "../controls/controlChoices";
import { isPersonOf, peopleOf } from "../people/personRecord";
import { hrefForViewSearch } from "../routes/paths";
import type {
  AuditEngagement,
  AuditFeedbackEvent,
  FeedbackSelection,
  ManualEvidenceSelection,
  AuditFeedbackKind,
  AuditSelection,
  PinnedSelection,
  EngagementReviewer,
  EngagementState,
  ExternalFinding,
  ExternalReport,
  Iso27001SoaHeader,
  ParsedEngagementParams,
  PeriodRecord,
  PeriodState,
  PinnedManualEvidenceSelection,
  PinnedProwlerCandidate,
  ProwlerEvidenceSelection,
  RecordPeriod,
  RecordedDisposition,
  ReportOutcome,
  RiskAssessmentSnapshotHeader,
  SelectedManualEvidence,
} from "./types";

const VALID_ID_PATTERN = /^[a-z0-9_-]{1,64}$/;
const SHA256_PATTERN = /^sha256:[0-9a-f]{64}$/;
const ISO_DATE_PATTERN = /^(\d{4})-(\d{2})-(\d{2})$/;

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

export function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

export function isRole(value: unknown): value is WorkspaceAccess["role"] {
  return value === "operator" || value === "reviewer" || value === "tester";
}

export function isMember(value: unknown): value is WorkspaceAccess {
  return isRecord(value)
    && isNonEmptyString(value.workspaceId)
    && isNonEmptyString(value.memberId)
    && isRole(value.role);
}

function isRecordedDisposition(value: unknown): value is RecordedDisposition {
  return value === "accepted" || value === "follow_up_requested" || value === "exception_noted";
}

function isFeedbackKind(value: unknown): value is AuditFeedbackKind {
  return value === "disposition" || value === "follow_up" || value === "response" || value === "resolution";
}

function isReportOutcome(value: unknown): value is ReportOutcome {
  return value === "finding_confirmed"
    || value === "resolved"
    || value === "still_open"
    || value === "inconclusive";
}

/** A selection as the engagement detail sends it: with the title people know it by. */
export function isPinnedSelection(value: unknown): value is PinnedSelection {
  if (!isAuditSelection(value)) return false;
  const { title, revisionNumber, selfReported } = value as Record<string, unknown>;
  if (value.kind === "check") return isNonEmptyString(title) && isOptionalSelfReported(selfReported);
  return isNonEmptyString(title) && Number.isInteger(revisionNumber) && Number(revisionNumber) > 0;
}

export function isAuditSelection(value: unknown): value is AuditSelection {
  if (!isRecord(value)) return false;
  if (value.kind === "check") {
    return isNonEmptyString(value.checkId) && isNonEmptyString(value.evidenceRevisionDigest);
  }
  if (value.kind === "report") {
    return isNonEmptyString(value.findingId) && isNonEmptyString(value.reportId);
  }
  return false;
}

const PERIOD_STATUSES = ["in_period", "outside_period", "unavailable"];
const GOVERNING_DATE_KINDS = [
  "pull_request_merged", "checked", "assessed", "evidence_dated", "observed", "in_force",
];
const PERIOD_RECORD_KINDS = ["check", "report", "manual_evidence", "prowler", "document_version", "policy"];

/** Shape check for one per-record period answer returned by the API. */
export function isRecordPeriod(value: unknown): value is RecordPeriod {
  if (!isRecord(value) || !isRecord(value.record)) return false;
  if (typeof value.status !== "string" || !PERIOD_STATUSES.includes(value.status)) return false;
  if (typeof value.record.kind !== "string" || !PERIOD_RECORD_KINDS.includes(value.record.kind)) return false;
  if (value.status === "unavailable") return value.governingDate === undefined;
  return isValidIsoDate(value.governingDate)
    && typeof value.governingDateKind === "string"
    && GOVERNING_DATE_KINDS.includes(value.governingDateKind);
}

/** Identity of a record in period answers; check records with a digest are identified by revision. */
export function periodKey(record: PeriodRecord): string {
  switch (record.kind) {
    case "check":
      return record.evidenceRevisionDigest
        ? `check:${record.checkId}:${record.evidenceRevisionDigest}` : `check:${record.checkId}`;
    case "report":
      return `report:${record.findingId}:${record.reportId}`;
    case "manual_evidence":
      return `manual:${record.controlId}:${record.manualEvidenceId}`;
    case "prowler":
      return `prowler:${record.controlId}:${record.controlRevision}:${record.prowlerEvidenceId}`;
    case "document_version":
      return `document:${record.controlId}:${record.pinId}`;
    case "policy":
      return `policy:${record.policyId}`;
  }
}

/** The record a selected check revision or external report puts to the period check. */
export function selectionRecord(selection: AuditSelection): PeriodRecord {
  return selection.kind === "check"
    ? { kind: "check", checkId: selection.checkId, evidenceRevisionDigest: selection.evidenceRevisionDigest }
    : { kind: "report", findingId: selection.findingId, reportId: selection.reportId };
}

export function manualRecord({ selection }: SelectedManualEvidence): PeriodRecord {
  return { kind: "manual_evidence", controlId: selection.controlId, manualEvidenceId: selection.manualEvidenceId };
}

export function prowlerRecord({ selection }: PinnedProwlerCandidate): PeriodRecord {
  return {
    kind: "prowler",
    controlId: selection.controlId,
    controlRevision: selection.controlRevision,
    prowlerEvidenceId: selection.prowlerEvidenceId,
  };
}

const PERIOD_STATES: ReadonlySet<unknown> = new Set<PeriodState>(["not_started", "in_progress", "ended"]);
const ENGAGEMENT_STATES: ReadonlySet<unknown> = new Set<EngagementState>([
  "draft", "access_scheduled", "released", "in_review", "completed", "access_ended", "reviewer_removed",
]);

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isOptionalTimestamp(value: unknown): value is string | null {
  return value === null || isTimestamp(value);
}

function isOptionalText(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

export function isEngagementReviewer(value: unknown): value is EngagementReviewer {
  return isRecord(value)
    && isNonEmptyString(value.memberId)
    && isOptionalText(value.displayName)
    && typeof value.lead === "boolean"
    && isTimestamp(value.invitedAt)
    && (value.invitedByMemberId === null || isNonEmptyString(value.invitedByMemberId))
    && isOptionalText(value.invitedByDisplayName)
    && isOptionalTimestamp(value.removedAt)
    && isOptionalText(value.removedByDisplayName)
    && typeof value.signedIn === "boolean";
}

export function isAuditEngagement(value: unknown): value is AuditEngagement {
  return isRecord(value)
    && PERIOD_STATES.has(value.periodState)
    && isNonEmptyString(value.id)
    && isNonEmptyString(value.workspaceId)
    && isNonEmptyString(value.title)
    && ENGAGEMENT_STATES.has(value.state)
    && isValidIsoDate(value.periodFrom)
    && isValidIsoDate(value.periodUntil)
    && isNonEmptyString(value.createdByMemberId)
    && isTimestamp(value.createdAt)
    && (value.revokedAt === undefined || value.revokedAt === null || isTimestamp(value.revokedAt))
    && (value.revokedByMemberId === undefined
      || value.revokedByMemberId === null
      || isNonEmptyString(value.revokedByMemberId))
    && (value.accessStartsOn === null || isValidIsoDate(value.accessStartsOn))
    && (value.accessEndsOn === null || isValidIsoDate(value.accessEndsOn))
    && isOptionalTimestamp(value.releasedAt)
    && isOptionalTimestamp(value.completedAt)
    && isCount(value.activeReviewers)
    && isCount(value.removedReviewers)
    && isCount(value.reviewItems)
    && isCount(value.itemsToReview)
    && isOptionalText(value.invitedByDisplayName)
    && (value.createdByDisplayName === undefined || isOptionalText(value.createdByDisplayName))
    && (value.revokedByDisplayName === undefined || isOptionalText(value.revokedByDisplayName))
    && peopleOf(value, { createdBy: "createdByMemberId", revokedBy: "revokedByMemberId" }) !== undefined;
}

export function isFeedbackSelection(value: unknown): value is FeedbackSelection {
  if (isAuditSelection(value)) return true;
  if (!isRecord(value)) return false;
  if (value.kind === "manual_evidence") {
    return isProgramRecordId(value.controlId)
      && isProgramRecordId(value.manualEvidenceId)
      && isRevisionNumber(value.controlRevision)
      && typeof value.documentDigest === "string"
      && isValidSha256(value.documentDigest);
  }
  if (value.kind === "iso27001_soa") {
    return isProgramRecordId(value.soaVersionId);
  }
  if (value.kind === "risk_snapshot") {
    return isProgramRecordId(value.snapshotId);
  }
  return false;
}

export function isAuditFeedbackEvent(value: unknown): value is AuditFeedbackEvent {
  return isRecord(value)
    && isNonEmptyString(value.id)
    && isFeedbackKind(value.kind)
    && isFeedbackSelection(value.selection)
    && (value.followUpId === undefined || value.followUpId === null || isNonEmptyString(value.followUpId))
    && (value.disposition === undefined || value.disposition === null || isRecordedDisposition(value.disposition))
    && (value.message === undefined || value.message === null || typeof value.message === "string")
    && isNonEmptyString(value.authorMemberId)
    && (value.author === undefined || isPersonOf(value.author, value.authorMemberId))
    && (value.authorDisplayName === undefined || isOptionalText(value.authorDisplayName))
    && isRole(value.authorRole)
    && isTimestamp(value.recordedAt);
}

export function isExternalReport(value: unknown): value is ExternalReport {
  return isRecord(value)
    && isNonEmptyString(value.id)
    && isNonEmptyString(value.findingId)
    && typeof value.revisionNumber === "number"
    && Number.isInteger(value.revisionNumber)
    && isNonEmptyString(value.recordedByMemberId)
    && (value.recordedBy === undefined || isPersonOf(value.recordedBy, value.recordedByMemberId))
    && isValidIsoDate(value.assessedOn)
    && isTimestamp(value.recordedAt)
    && (isNonEmptyString(value.documentReference) || (isRecord(value.file) && isNonEmptyString(value.file.fileName)))
    && isNonEmptyString(value.documentDigest)
    && typeof value.summary === "string"
    && isReportOutcome(value.outcome);
}

export function isExternalFinding(value: unknown): value is ExternalFinding {
  return isRecord(value)
    && isNonEmptyString(value.id)
    && isNonEmptyString(value.workspaceId)
    && isNonEmptyString(value.title)
    && typeof value.scope === "string"
    && isNonEmptyString(value.createdByMemberId)
    && isNonEmptyString(value.testerMemberId)
    && isNonEmptyString(value.remediationOwnerMemberId)
    && isTimestamp(value.createdAt);
}

function isObservation(value: unknown): value is Observation {
  return isRecord(value)
    && isNonEmptyString(value.id)
    && typeof value.label === "string"
    && typeof value.detail === "string"
    && isTimestamp(value.recordedAt)
    && typeof value.source === "string";
}

/** Validates whether an opaque `Receipt.evidence` payload matches the standard `Check` shape. */
export function parsePinnedCheckEvidence(evidence: unknown): Check | undefined {
  if (!isRecord(evidence)) return undefined;
  if (!isNonEmptyString(evidence.id)
    || typeof evidence.title !== "string"
    || typeof evidence.description !== "string"
    || typeof evidence.repository !== "string"
    || !isTimestamp(evidence.checkedAt)
    || !isCheckStatus(evidence.status)
    || typeof evidence.rule !== "string"
    || !Array.isArray(evidence.observations)
    || !evidence.observations.every(isObservation)) {
    return undefined;
  }
  let selfReported: SelfReportedSource | undefined;
  try {
    selfReported = evidence.selfReported == null ? undefined : decodeSelfReported(evidence.selfReported);
  } catch {
    return undefined;
  }
  return {
    id: evidence.id,
    title: evidence.title,
    description: evidence.description,
    repository: evidence.repository,
    checkedAt: evidence.checkedAt,
    status: evidence.status,
    rule: evidence.rule,
    bundleAvailable: typeof evidence.bundleAvailable === "boolean" ? evidence.bundleAvailable : null,
    observations: evidence.observations,
    ...(selfReported ? { selfReported } : {}),
  };
}

export function sameAccess(a: WorkspaceAccess, b: WorkspaceAccess): boolean {
  return a.workspaceId === b.workspaceId && a.memberId === b.memberId && a.role === b.role;
}

export function isValidId(value: string): boolean {
  return VALID_ID_PATTERN.test(value);
}

export function isValidSha256(value: string): boolean {
  return SHA256_PATTERN.test(value);
}

export function isValidIsoDate(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const match = ISO_DATE_PATTERN.exec(value);
  if (!match) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  if (year < 1 || year > 9999 || month < 1 || month > 12 || day < 1 || day > 31) return false;
  const date = new Date(Date.UTC(year, month - 1, day));
  return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}

export function isValidTitle(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return false;
  const chars = [...trimmed];
  if (chars.length > 160) return false;
  return !chars.some((char) => {
    const code = char.codePointAt(0) ?? 0;
    return code < 0x20 || (code >= 0x7f && code <= 0x9f);
  });
}

export function isValidFeedbackText(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return false;
  const chars = [...trimmed];
  if (chars.length > 2000) return false;
  return !chars.some((char) => {
    const code = char.codePointAt(0) ?? 0;
    if (char === "\n" || char === "\r" || char === "\t") return false;
    return code < 0x20 || (code >= 0x7f && code <= 0x9f);
  });
}

export function selectionKey(selection: AuditSelection): string {
  return selection.kind === "check"
    ? `check:${selection.checkId}:${selection.evidenceRevisionDigest}`
    : `report:${selection.findingId}:${selection.reportId}`;
}

export function selectionMatches(a: AuditSelection, b: AuditSelection): boolean {
  return selectionKey(a) === selectionKey(b);
}

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Deduplicates and sorts selections canonically to match backend request hashing. */
export function canonicalizeSelections(selections: AuditSelection[]): AuditSelection[] {
  const unique = new Map<string, AuditSelection>();
  for (const selection of selections) {
    unique.set(selectionKey(selection), selection);
  }
  return [...unique.values()].sort((left, right) => {
    if (left.kind !== right.kind) {
      return left.kind === "check" ? -1 : 1;
    }
    if (left.kind === "check" && right.kind === "check") {
      return compareStrings(left.checkId, right.checkId)
        || compareStrings(left.evidenceRevisionDigest, right.evidenceRevisionDigest);
    }
    if (left.kind === "report" && right.kind === "report") {
      return compareStrings(left.findingId, right.findingId)
        || compareStrings(left.reportId, right.reportId);
    }
    return 0;
  });
}

export function prowlerRecordKey(controlId: string, prowlerEvidenceId: string): string {
  return `${controlId}:${prowlerEvidenceId}`;
}

export function prowlerSelectionKey(selection: ProwlerEvidenceSelection): string {
  return `${selection.controlId}:${selection.controlRevision}:${selection.prowlerEvidenceId}`;
}

/** Deduplicates and sorts Prowler selections canonically to match backend request hashing. */
export function canonicalizeProwlerSelections(
  selections: readonly ProwlerEvidenceSelection[],
): ProwlerEvidenceSelection[] {
  const unique = new Map<string, ProwlerEvidenceSelection>();
  for (const { controlId, controlRevision, prowlerEvidenceId } of selections) {
    unique.set(prowlerRecordKey(controlId, prowlerEvidenceId), {
      controlId,
      controlRevision,
      prowlerEvidenceId,
    });
  }
  return [...unique.values()].sort((left, right) =>
    compareStrings(left.controlId, right.controlId)
    || (left.controlRevision - right.controlRevision)
    || compareStrings(left.prowlerEvidenceId, right.prowlerEvidenceId),
  );
}

/** Generates a `valid_id`-compliant request token (`1..64` chars in `[a-z0-9_-]`). */
export function createRequestId(prefix: string): string {
  const safePrefix = prefix.toLowerCase().replace(/[^a-z0-9_-]/g, "-").slice(0, 16) || "req";
  const token = typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
    ? crypto.randomUUID().toLowerCase()
    : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`;
  return `${safePrefix}-${token}`.slice(0, 64);
}

export function parseEngagementParams(search: string): ParsedEngagementParams {
  const params = new URLSearchParams(search);
  const engagementId = params.get("engagement") || undefined;
  const peekId = engagementId ? undefined : params.get("peek") || undefined;
  const rawAfter = engagementId ? null : params.get("after");
  const after = rawAfter && !rawAfter.includes("\0") ? rawAfter : undefined;
  const followUpId = params.get("followUp") || undefined;
  const itemKind = params.get("item");
  let item: ParsedEngagementParams["item"];
  if (itemKind === "check") {
    const checkId = params.get("check");
    const revision = params.get("revision");
    item = checkId && revision
      ? { kind: "check", checkId, evidenceRevisionDigest: revision }
      : "invalid";
  } else if (itemKind === "report") {
    const findingId = params.get("finding");
    const reportId = params.get("report");
    item = findingId && reportId
      ? { kind: "report", findingId, reportId }
      : "invalid";
  } else if (itemKind !== null) {
    item = "invalid";
  }
  return { engagementId, peekId, after, item, followUpId };
}

export function buildEngagementsSearch({
  engagementId,
  peekId,
  after,
  item,
  followUpId,
}: {
  engagementId?: string;
  peekId?: string;
  after?: string;
  item?: AuditSelection;
  followUpId?: string;
}): string {
  const params = new URLSearchParams({ view: "engagements" });
  if (engagementId) params.set("engagement", engagementId);
  else {
    if (after) params.set("after", after);
    if (peekId) params.set("peek", peekId);
  }
  if (item) {
    if (item.kind === "check") {
      params.set("item", "check");
      params.set("check", item.checkId);
      params.set("revision", item.evidenceRevisionDigest);
    } else {
      params.set("item", "report");
      params.set("finding", item.findingId);
      params.set("report", item.reportId);
    }
  }
  if (followUpId) params.set("followUp", followUpId);
  return `?${params.toString()}`;
}

/** Path URL for an audit engagement view, peek, record page or pinned item. */
export function engagementHref(params: {
  engagementId?: string;
  peekId?: string;
  after?: string;
  item?: AuditSelection;
  followUpId?: string;
} = {}): string {
  return hrefForViewSearch(buildEngagementsSearch(params));
}

export function isAuthError(error: unknown): error is ApiError {
  return error instanceof ApiError && (error.status === 401 || error.status === 403);
}

export function isNotFoundError(error: unknown): boolean {
  return error instanceof ApiError && error.status === 404;
}

/** Selection titles by `selectionKey`, as the engagement detail or the candidate lists name them. */
export type SelectionTitles = ReadonlyMap<string, string>;

/** Pinned manual evidence by its title, the control it was recorded for and that control's revision. */
export function pinnedManualEvidenceLabel(item: PinnedManualEvidenceSelection): string {
  return `Manual evidence · ${item.title}, control ${item.controlTitle}, revision ${item.controlRevision}`;
}

/** The key of manual evidence in `SelectionTitles`. */
export function manualSelectionKey({ controlId, manualEvidenceId }: ManualEvidenceSelection): string {
  return `manual_evidence:${controlId}:${manualEvidenceId}`;
}

/** The key of an ISO 27001 Statement of Applicability selection in `SelectionTitles`. */
export function isoSoaSelectionKey(soaVersionId: string): string {
  return `iso27001_soa:${soaVersionId}`;
}

/** The key of a frozen Risk Assessment Snapshot selection in `SelectionTitles`. */
export function riskSnapshotSelectionKey(snapshotId: string): string {
  return `risk_snapshot:${snapshotId}`;
}

/** Stable identity string for any `FeedbackSelection` target (check, report, manual evidence, ISO SoA or risk snapshot). */
export function feedbackSelectionKey(selection: FeedbackSelection): string {
  switch (selection.kind) {
    case "check":
    case "report":
      return selectionKey(selection);
    case "manual_evidence":
      return manualSelectionKey(selection);
    case "iso27001_soa":
      return isoSoaSelectionKey(selection.soaVersionId);
    case "risk_snapshot":
      return riskSnapshotSelectionKey(selection.snapshotId);
  }
}

/** Pinned ISO 27001 Statement of Applicability label by version number and title. */
export function pinnedIsoSoaLabel(soa: Pick<Iso27001SoaHeader, "versionNumber" | "title">): string {
  return `ISO 27001 Statement of Applicability · Version ${soa.versionNumber} · ${soa.title}`;
}

/** Pinned frozen Risk Assessment Snapshot label by title. */
export function pinnedRiskSnapshotLabel(snapshot: Pick<RiskAssessmentSnapshotHeader, "title">): string {
  return `Risk assessment snapshot · ${snapshot.title}`;
}

/** A pinned check by its title, an external report by its finding's title and revision. */
export function pinnedSelectionLabel(selection: PinnedSelection): string {
  return selection.kind === "check"
    ? selection.title
    : `External report · ${selection.title}, revision ${selection.revisionNumber}`;
}

export function selectionTitles(
  selections: readonly PinnedSelection[],
  manualEvidence: readonly PinnedManualEvidenceSelection[] = [],
  iso27001Soa?: Iso27001SoaHeader | null,
  riskSnapshots: readonly RiskAssessmentSnapshotHeader[] = [],
): SelectionTitles {
  const entries: [string, string][] = [
    ...selections.map((selection): [string, string] => [selectionKey(selection), pinnedSelectionLabel(selection)]),
    ...manualEvidence.map((item): [string, string] => [manualSelectionKey(item), pinnedManualEvidenceLabel(item)]),
  ];
  if (iso27001Soa) {
    entries.push([isoSoaSelectionKey(iso27001Soa.id), pinnedIsoSoaLabel(iso27001Soa)]);
  }
  for (const snapshot of riskSnapshots) {
    entries.push([riskSnapshotSelectionKey(snapshot.id), pinnedRiskSnapshotLabel(snapshot)]);
  }
  return new Map(entries);
}

/** Names a selected item in words; an item whose title is not known is named by its kind, never by its ID. */
export function formatSelectionLabel(selection: FeedbackSelection, titles: SelectionTitles = new Map()): string {
  if (selection.kind === "manual_evidence") return titles.get(manualSelectionKey(selection)) ?? "Manual evidence";
  if (selection.kind === "iso27001_soa") {
    return titles.get(isoSoaSelectionKey(selection.soaVersionId)) ?? "ISO 27001 Statement of Applicability";
  }
  if (selection.kind === "risk_snapshot") {
    return titles.get(riskSnapshotSelectionKey(selection.snapshotId)) ?? "Risk assessment snapshot";
  }
  return titles.get(selectionKey(selection)) ?? (selection.kind === "check" ? "Check" : "External report");
}

export function roleLabel(role: WorkspaceAccess["role"]): string {
  if (role === "operator") return "Operator";
  if (role === "reviewer") return "Reviewer";
  return "Tester";
}
