import { ApiError, decodeSelfReported, isCheckStatus, isOptionalSelfReported, type Check, type Observation, type SelfReportedSource, type WorkspaceAccess } from "../api";
import { isProgramRecordId } from "../program-scope/transport";
import { isRevisionNumber } from "../controls/controlChoices";
import { isPersonOf, peopleOf } from "../people/personRecord";
import { hrefForViewSearch } from "../routes/paths";
import { formatDate } from "../ui/format";
import {
  EngagementApiError,
  type AuditEngagement,
  type AuditFeedbackEvent,
  type AuditFeedbackKind,
  type AuditSelection,
  type EngagementReviewer,
  type EngagementState,
  type ExternalFinding,
  type ExternalReport,
  type FeedbackSelection,
  type ManualEvidenceSelection,
  type ParsedEngagementParams,
  type PeriodRecord,
  type PeriodState,
  type PinnedManualEvidenceSelection,
  type PinnedProwlerCandidate,
  type PinnedSelection,
  type PolicyFeedbackTarget,
  type PolicyRosterSelection,
  type PolicyVersionSelection,
  type ProwlerEvidenceSelection,
  type RecordPeriod,
  type RecordedDisposition,
  type ReportOutcome,
  type SelectedManualEvidence,
  type SelectedPolicy,
  type SelectedPolicyRosterSummary,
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
const PERIOD_RECORD_KINDS = [
  "check", "report", "manual_evidence", "prowler", "document_version", "policy", "policy_version", "policy_roster",
];

/** Shape check for one per-record period answer returned by the API. */
export function isRecordPeriod(value: unknown): value is RecordPeriod {
  if (!isRecord(value) || !isRecord(value.record)) return false;
  if (typeof value.status !== "string" || !PERIOD_STATUSES.includes(value.status)) return false;
  if (typeof value.record.kind !== "string" || !PERIOD_RECORD_KINDS.includes(value.record.kind)) return false;
  if (value.record.kind === "policy_version"
    && (!isProgramRecordId(value.record.policyId) || !isRevisionNumber(value.record.revision))) {
    return false;
  }
  if (value.record.kind === "policy_roster"
    && (!isProgramRecordId(value.record.policyId)
      || !isRevisionNumber(value.record.revision)
      || !isValidIsoDate(value.record.asOfOn))) {
    return false;
  }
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
    case "policy_version":
      return `policy_version:${record.policyId}:${record.revision}`;
    case "policy_roster":
      return `policy_roster:${record.policyId}:${record.revision}:${record.asOfOn}`;
  }
}

export function policyVersionRecord({ policyId, revision }: PolicyVersionSelection): PeriodRecord {
  return { kind: "policy_version", policyId, revision };
}

export function policyRosterRecord({ policyId, revision, asOfOn, roundId }: PolicyRosterSelection): PeriodRecord {
  return {
    kind: "policy_roster",
    policyId,
    revision,
    asOfOn,
    ...(roundId ? { roundId } : {}),
  };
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

export function isPolicyFeedbackTarget(value: unknown): value is PolicyFeedbackTarget {
  if (!isRecord(value)) return false;
  if (value.kind === "policy_version") {
    return isProgramRecordId(value.policyId) && isRevisionNumber(value.revision);
  }
  if (value.kind === "policy_roster") {
    return isProgramRecordId(value.policyRosterId);
  }
  return false;
}

function isFeedbackSelection(value: unknown): value is FeedbackSelection {
  return isAuditSelection(value)
    || isPolicyFeedbackTarget(value)
    || (isRecord(value) && value.kind === "manual_evidence"
      && isProgramRecordId(value.controlId) && isProgramRecordId(value.manualEvidenceId)
      && isRevisionNumber(value.controlRevision) && typeof value.documentDigest === "string" && isValidSha256(value.documentDigest));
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

export function policyVersionSelectionKey({ policyId, revision }: Pick<PolicyVersionSelection, "policyId" | "revision">): string {
  return `policy_version:${policyId}:${revision}`;
}

export function policyRosterSelectionKey(
  { policyId, revision, asOfOn }: Pick<PolicyRosterSelection, "policyId" | "revision" | "asOfOn">,
): string {
  return `policy_roster:${policyId}:${revision}:${asOfOn}`;
}

export function policyRosterTargetKey(policyRosterId: string): string {
  return `policy_roster:${policyRosterId}`;
}

export function feedbackSelectionKey(selection: FeedbackSelection): string {
  switch (selection.kind) {
    case "check":
    case "report":
      return selectionKey(selection);
    case "manual_evidence":
      return manualSelectionKey(selection);
    case "policy_version":
      return policyVersionSelectionKey(selection);
    case "policy_roster":
      return policyRosterTargetKey(selection.policyRosterId);
  }
}

/** Deduplicates and sorts explicit policy version selections canonically. */
export function canonicalizePolicyVersionSelections(
  selections: readonly PolicyVersionSelection[],
): PolicyVersionSelection[] {
  const unique = new Map<string, PolicyVersionSelection>();
  for (const { policyId, revision } of selections) {
    unique.set(policyVersionSelectionKey({ policyId, revision }), { policyId, revision });
  }
  return [...unique.values()].sort((left, right) =>
    compareStrings(left.policyId, right.policyId) || (left.revision - right.revision),
  );
}

/** Deduplicates and sorts dated policy roster selections canonically by `(policyId, revision, asOfOn)`. */
export function canonicalizePolicyRosterSelections(
  selections: readonly PolicyRosterSelection[],
): PolicyRosterSelection[] {
  const unique = new Map<string, PolicyRosterSelection>();
  for (const { policyId, revision, asOfOn, roundId } of selections) {
    unique.set(policyRosterSelectionKey({ policyId, revision, asOfOn }), {
      policyId,
      revision,
      asOfOn,
      ...(roundId ? { roundId } : {}),
    });
  }
  return [...unique.values()].sort((left, right) =>
    compareStrings(left.policyId, right.policyId)
    || (left.revision - right.revision)
    || compareStrings(left.asOfOn, right.asOfOn),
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

export function isPolicyAccessDeniedError(error: unknown): boolean {
  return error instanceof EngagementApiError && error.status === 403 && error.code === "policy_access_denied";
}

export function isAuthError(error: unknown): error is ApiError {
  return error instanceof ApiError && (error.status === 401 || error.status === 403);
}

export function isNotFoundError(error: unknown): boolean {
  return error instanceof ApiError && error.status === 404;
}

/** Selection titles by `feedbackSelectionKey`, as the engagement detail or the candidate lists name them. */
export type SelectionTitles = ReadonlyMap<string, string>;

/** Pinned manual evidence by its title, the control it was recorded for and that control's revision. */
export function pinnedManualEvidenceLabel(item: PinnedManualEvidenceSelection): string {
  return `Manual evidence · ${item.title}, control ${item.controlTitle}, revision ${item.controlRevision}`;
}

/** The key of manual evidence in `SelectionTitles`. */
export function manualSelectionKey({ controlId, manualEvidenceId }: ManualEvidenceSelection): string {
  return `manual_evidence:${controlId}:${manualEvidenceId}`;
}

/** A pinned policy version by its title and version number. */
export function pinnedPolicyLabel(policy: Pick<SelectedPolicy, "title" | "revision">): string {
  return `Policy · ${policy.title}, version ${policy.revision}`;
}

/** A pinned dated policy acknowledgement roster by its policy title, version and UTC as-of date. */
export function pinnedPolicyRosterLabel(
  roster: Pick<SelectedPolicyRosterSummary, "policyTitle" | "revision" | "asOfOn">,
): string {
  return `Policy roster · ${roster.policyTitle}, version ${roster.revision} (${formatDate(roster.asOfOn)})`;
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
  policies: readonly SelectedPolicy[] = [],
  policyRosters: readonly SelectedPolicyRosterSummary[] = [],
): SelectionTitles {
  return new Map([
    ...selections.map((selection): [string, string] => [selectionKey(selection), pinnedSelectionLabel(selection)]),
    ...manualEvidence.map((item): [string, string] => [manualSelectionKey(item), pinnedManualEvidenceLabel(item)]),
    ...policies.map((policy): [string, string] => [policyVersionSelectionKey(policy), pinnedPolicyLabel(policy)]),
    ...policyRosters.map((roster): [string, string] => [policyRosterTargetKey(roster.id), pinnedPolicyRosterLabel(roster)]),
  ]);
}

/** Names a selected item in words; an item whose title is not known is named by its kind, never by its ID. */
export function formatSelectionLabel(selection: FeedbackSelection, titles: SelectionTitles = new Map()): string {
  switch (selection.kind) {
    case "manual_evidence":
      return titles.get(manualSelectionKey(selection)) ?? "Manual evidence";
    case "policy_version":
      return titles.get(policyVersionSelectionKey(selection)) ?? `Policy version ${selection.revision}`;
    case "policy_roster":
      return titles.get(policyRosterTargetKey(selection.policyRosterId)) ?? "Policy acknowledgement roster";
    case "check":
    case "report":
      return titles.get(selectionKey(selection)) ?? (selection.kind === "check" ? "Check" : "External report");
  }
}

export type TargetDispositionSummary = {
  disposition: RecordedDisposition;
  reviewerName: string | null;
  rationale: string | null;
  recordedAt: string;
};

export type TargetFollowUpSummary = {
  id: string;
  prompt: string | null;
  authorName: string | null;
  recordedAt: string;
  resolved: boolean;
  replyCount: number;
};

function feedbackAuthorName(entry: AuditFeedbackEvent): string | null {
  return entry.author?.displayName?.trim() || entry.authorDisplayName?.trim() || null;
}

/** Latest recorded disposition per feedback target key (`entries` arrive newest-first). */
export function latestDispositionsByTarget(
  entries: readonly AuditFeedbackEvent[],
): Map<string, TargetDispositionSummary> {
  const byTarget = new Map<string, TargetDispositionSummary>();
  for (const entry of entries) {
    if (entry.kind !== "disposition" || !entry.disposition) continue;
    const key = feedbackSelectionKey(entry.selection);
    const existing = byTarget.get(key);
    if (existing && Date.parse(existing.recordedAt) >= Date.parse(entry.recordedAt)) continue;
    byTarget.set(key, {
      disposition: entry.disposition,
      reviewerName: feedbackAuthorName(entry),
      rationale: entry.message ?? null,
      recordedAt: entry.recordedAt,
    });
  }
  return byTarget;
}

/** Follow-up threads recorded on `target` from loaded ledger entries, newest first. */
export function followUpsForTarget(
  entries: readonly AuditFeedbackEvent[],
  target: FeedbackSelection,
): TargetFollowUpSummary[] {
  const targetKey = feedbackSelectionKey(target);
  const resolvedIds = new Set<string>();
  const replyCounts = new Map<string, number>();
  for (const entry of entries) {
    if (!entry.followUpId) continue;
    if (entry.kind === "resolution") resolvedIds.add(entry.followUpId);
    if (entry.kind === "response") replyCounts.set(entry.followUpId, (replyCounts.get(entry.followUpId) ?? 0) + 1);
  }
  return entries
    .filter((entry) => entry.kind === "follow_up" && feedbackSelectionKey(entry.selection) === targetKey)
    .map((entry) => ({
      id: entry.id,
      prompt: entry.message ?? null,
      authorName: feedbackAuthorName(entry),
      recordedAt: entry.recordedAt,
      resolved: resolvedIds.has(entry.id),
      replyCount: replyCounts.get(entry.id) ?? 0,
    }));
}

export function roleLabel(role: WorkspaceAccess["role"]): string {
  if (role === "operator") return "Operator";
  if (role === "reviewer") return "Reviewer";
  return "Tester";
}
