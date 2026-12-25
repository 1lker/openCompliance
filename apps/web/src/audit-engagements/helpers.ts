import { translate, inlineCount } from "../i18n/auditEngagements";
import { testTitle } from "../i18n/testTitles";
import { decodeSelfReported, isCheckStatus, isOptionalSelfReported, type Check, type Observation, type SelfReportedSource, type WorkspaceAccess } from "../api";
import { isProgramRecordId } from "../program-scope/transport";
import { isRevisionNumber } from "../controls/controlChoices";
import { isPersonOf, peopleOf, personOf } from "../people/personRecord";
import { hrefForViewSearch } from "../routes/paths";
import {
  isNonEmptyString,
  isNonNegativeSafeInteger,
  isNullableString,
  isNullableTimestamp,
  isPositiveSafeInteger,
  isRecord,
  isStringArray,
  isTimestamp,
} from "../shared/decoders";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { formatDate } from "../ui/format";
import type { PersonRecord } from "../ui/Person";
import { personName } from "../ui/personName";
import {
  EngagementApiError,
  type AuditEngagement,
  type AuditEngagementDetail,
  type AuditFeedbackEvent,
  type AuditFeedbackKind,
  type AuditSelection,
  type EngagementList,
  type EngagementListParams,
  type EngagementReviewer,
  type EngagementState,
  type EvidenceKindFeedbackTarget,
  type ExternalReport,
  type FeedbackDocumentAttachment,
  type FeedbackSelection,
  type FollowUpTurnState,
  type Iso27001SoaHeader,
  type ManualEvidenceSelection,
  type ParsedEngagementParams,
  type PeriodRecord,
  type PeriodState,
  type PinnedManualEvidenceSelection,
  type PinnedSelection,
  type PolicyFeedbackTarget,
  type PolicyRosterSelection,
  type PolicyVersionSelection,
  type ProwlerEvidenceSelection,
  type RecordPeriod,
  type RecordedDisposition,
  type RedactionSummary,
  type ReportOutcome,
  type RestrictedExportClass,
  type RiskAssessmentSnapshotHeader,
  type SelectedControl,
  type SelectedDocumentVersion,
  type SelectedPolicy,
  type SelectedPolicyRosterSummary,
  type SelectedProwlerEvidence,
  type SelectedRisk,
} from "./types";

const SHA256_PATTERN = /^sha256:[0-9a-f]{64}$/;
const ISO_DATE_PATTERN = /^(\d{4})-(\d{2})-(\d{2})$/;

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

export function isReportOutcome(value: unknown): value is ReportOutcome {
  return value === "finding_confirmed"
    || value === "resolved"
    || value === "still_open"
    || value === "inconclusive";
}

export function isRestrictedExportClass(value: unknown): value is RestrictedExportClass {
  return value === "document_versions" || value === "check_receipts";
}

export function restrictedExportClassLabel(value: RestrictedExportClass): string {
  return value === "document_versions" ? translate("uploadedDocuments") : translate("connectorCheckReceipts");
}

export function isRedactionSummary(value: unknown): value is RedactionSummary {
  return isRecord(value)
    && isNonEmptyString(value.id)
    && typeof value.originalDigest === "string" && isValidSha256(value.originalDigest)
    && typeof value.redactedDigest === "string" && isValidSha256(value.redactedDigest)
    && isStringArray(value.redactedFields)
    && typeof value.reason === "string"
    && isTimestamp(value.createdAt);
}

export function isOptionalWithdrawalFields(record: Record<string, unknown>): boolean {
  return (record.withdrawnAt === undefined || record.withdrawnAt === null || isTimestamp(record.withdrawnAt))
    && (record.withdrawnByMemberId === undefined
      || record.withdrawnByMemberId === null
      || isNonEmptyString(record.withdrawnByMemberId))
    && (record.withdrawnByName === undefined || record.withdrawnByName === null || typeof record.withdrawnByName === "string")
    && personOf(
      record.withdrawnBy,
      typeof record.withdrawnByMemberId === "string" ? record.withdrawnByMemberId : null,
    ) !== undefined
    && (record.withdrawnReason === undefined || record.withdrawnReason === null || typeof record.withdrawnReason === "string");
}

export function withdrawnByPerson(item: {
  withdrawnBy?: PersonRecord | null;
  withdrawnByMemberId?: string | null;
  withdrawnByName?: string | null;
}): PersonRecord | null {
  if (item.withdrawnBy) return item.withdrawnBy;
  if (!item.withdrawnByMemberId) return null;
  return { id: item.withdrawnByMemberId, displayName: item.withdrawnByName ?? "" };
}

/** A selection as the engagement detail sends it: with the title people know it by. */
export function isPinnedSelection(value: unknown): value is PinnedSelection {
  if (!isAuditSelection(value)) return false;
  const record = value as Record<string, unknown>;
  const { title, revisionNumber, selfReported } = record;
  if (!isOptionalWithdrawalFields(record)) return false;
  if (value.kind === "check") {
    return isNonEmptyString(title)
      && (record.status === undefined || record.status === null || isCheckStatus(record.status))
      && (record.repository === undefined || record.repository === null || typeof record.repository === "string")
      && (record.checkedAt === undefined || record.checkedAt === null || isTimestamp(record.checkedAt))
      && isOptionalSelfReported(selfReported)
      && (record.redacted === undefined || typeof record.redacted === "boolean")
      && (record.redactionMissing === undefined || typeof record.redactionMissing === "boolean")
      && (record.originalDigest === undefined || record.originalDigest === null || (typeof record.originalDigest === "string" && isValidSha256(record.originalDigest)))
      && (record.redaction === undefined || record.redaction === null || isRedactionSummary(record.redaction))
      && (record.tombstonedAt === undefined || record.tombstonedAt === null || isTimestamp(record.tombstonedAt));
  }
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
  "check", "report", "manual_evidence", "prowler", "document_version", "evidence_request_upload",
  "policy", "policy_version", "policy_roster",
];

/** Shape check for one per-record period answer returned by the API. */
export function isRecordPeriod(value: unknown): value is RecordPeriod {
  if (!isRecord(value) || !isRecord(value.record)) return false;
  if (typeof value.status !== "string" || !PERIOD_STATUSES.includes(value.status)) return false;
  if (typeof value.record.kind !== "string" || !PERIOD_RECORD_KINDS.includes(value.record.kind)) return false;
  if (value.record.kind === "evidence_request_upload"
    && (!isProgramRecordId(value.record.controlId)
      || !isProgramRecordId(value.record.evidenceRequestId)
      || !isPositiveSafeInteger(value.record.attempt))) {
    return false;
  }
  if (value.record.kind === "policy_version"
    && (!isProgramRecordId(value.record.policyId) || !isRevisionNumber(value.record.revision))) {
    return false;
  }
  if (value.record.kind === "policy_roster"
    && (!isProgramRecordId(value.record.policyId)
      || !isRevisionNumber(value.record.revision)
      || !isValidIsoDate(value.record.asOfOn)
      || (value.record.roundId !== undefined && value.record.roundId !== null && !isProgramRecordId(value.record.roundId)))) {
    return false;
  }
  if (value.status === "unavailable") return value.governingDate === undefined;
  if (value.policyRevisions !== undefined && value.policyRevisions !== null
    && (!Array.isArray(value.policyRevisions) || !value.policyRevisions.every(isRevisionNumber))) {
    return false;
  }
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
    case "evidence_request_upload":
      return `evidence_request_upload:${record.controlId}:${record.evidenceRequestId}:${record.attempt}`;
    case "policy":
      return `policy:${record.policyId}`;
    case "policy_version":
      return `policy_version:${record.policyId}:${record.revision}`;
    case "policy_roster":
      return `policy_roster:${record.policyId}:${record.revision}:${record.asOfOn}:${record.roundId ?? ""}`;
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

const PERIOD_STATES: ReadonlySet<unknown> = new Set<PeriodState>(["not_started", "in_progress", "ended"]);
const ENGAGEMENT_STATES: ReadonlySet<unknown> = new Set<EngagementState>([
  "draft", "access_scheduled", "released", "in_review", "completed", "access_ended", "reviewer_removed",
]);

export function isEngagementReviewer(value: unknown): value is EngagementReviewer {
  return isRecord(value)
    && isNonEmptyString(value.memberId)
    && isNullableString(value.displayName)
    && typeof value.lead === "boolean"
    && isTimestamp(value.invitedAt)
    && (value.invitedByMemberId === null || isNonEmptyString(value.invitedByMemberId))
    && isNullableString(value.invitedByDisplayName)
    && isNullableTimestamp(value.removedAt)
    && isNullableString(value.removedByDisplayName)
    && typeof value.signedIn === "boolean";
}

/** Whether a sign-in link was ever issued to the reviewer; only an operator's read says that none was. */
export function wasInvited(reviewer: EngagementReviewer): boolean {
  return reviewer.invitationIssued !== false;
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
    && isNullableTimestamp(value.releasedAt)
    && isNullableTimestamp(value.completedAt)
    && isNonNegativeSafeInteger(value.activeReviewers)
    && isNonNegativeSafeInteger(value.removedReviewers)
    && isNonNegativeSafeInteger(value.reviewItems)
    && isNonNegativeSafeInteger(value.itemsToReview)
    && (value.openFollowUps === undefined || value.openFollowUps === null || isNonNegativeSafeInteger(value.openFollowUps))
    && (value.answeredFollowUps === undefined || value.answeredFollowUps === null || isNonNegativeSafeInteger(value.answeredFollowUps))
    && (value.reviewedItems === undefined || value.reviewedItems === null || isNonNegativeSafeInteger(value.reviewedItems))
    && (value.flaggedItems === undefined || value.flaggedItems === null || isNonNegativeSafeInteger(value.flaggedItems))
    && isNullableString(value.invitedByDisplayName)
    && (value.createdByDisplayName === undefined || isNullableString(value.createdByDisplayName))
    && (value.revokedByDisplayName === undefined || isNullableString(value.revokedByDisplayName))
    && (value.restrictedExportClasses === undefined
      || (Array.isArray(value.restrictedExportClasses) && value.restrictedExportClasses.every(isRestrictedExportClass)))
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

export function isEvidenceKindFeedbackTarget(value: unknown): value is EvidenceKindFeedbackTarget {
  if (!isRecord(value)) return false;
  if (value.kind === "document_version") {
    return isProgramRecordId(value.documentId) && isPositiveSafeInteger(value.version);
  }
  if (value.kind === "control") {
    return isProgramRecordId(value.controlId) && isRevisionNumber(value.revision);
  }
  if (value.kind === "risk") {
    return isProgramRecordId(value.riskId) && isRevisionNumber(value.revision);
  }
  if (value.kind === "applicability_statement") {
    return isProgramRecordId(value.statementId);
  }
  if (value.kind === "prowler_evidence") {
    return isProgramRecordId(value.controlId)
      && isProgramRecordId(value.prowlerEvidenceId)
      && isRevisionNumber(value.controlRevision);
  }
  return false;
}

export function isFeedbackSelection(value: unknown): value is FeedbackSelection {
  if (isAuditSelection(value) || isPolicyFeedbackTarget(value) || isEvidenceKindFeedbackTarget(value)) return true;
  if (!isRecord(value)) return false;
  if (value.kind === "manual_evidence") {
    return isProgramRecordId(value.controlId)
      && isProgramRecordId(value.manualEvidenceId)
      && isRevisionNumber(value.controlRevision)
      && (value.documentDigest === null || value.documentDigest === undefined
        || (typeof value.documentDigest === "string" && isValidSha256(value.documentDigest)));
  }
  if (value.kind === "iso27001_soa") {
    return isProgramRecordId(value.soaVersionId);
  }
  if (value.kind === "risk_snapshot") {
    return isProgramRecordId(value.snapshotId);
  }
  return false;
}

export function isFollowUpTurnState(value: unknown): value is FollowUpTurnState {
  return value === "waiting_on_operator" || value === "waiting_on_reviewer" || value === "resolved";
}

export function isFeedbackDocumentAttachment(value: unknown): value is FeedbackDocumentAttachment {
  return isRecord(value)
    && isNonEmptyString(value.documentId)
    && isPositiveSafeInteger(value.version)
    && typeof value.title === "string"
    && typeof value.fileName === "string"
    && typeof value.contentType === "string"
    && isNonNegativeSafeInteger(value.sizeBytes)
    && (value.digest === undefined || value.digest === null || typeof value.digest === "string")
    && (value.originalDigest === undefined || value.originalDigest === null || typeof value.originalDigest === "string")
    && (value.redactedDigest === undefined || value.redactedDigest === null || typeof value.redactedDigest === "string")
    && (value.redactedFields === undefined || isStringArray(value.redactedFields))
    && (value.redaction === undefined || value.redaction === null || isRedactionSummary(value.redaction))
    && (value.redacted === undefined || typeof value.redacted === "boolean")
    && (value.redactionMissing === undefined || typeof value.redactionMissing === "boolean")
    && (value.withdrawn === undefined || typeof value.withdrawn === "boolean")
    && (value.withheld === undefined || typeof value.withheld === "boolean")
    && (value.withheldReason === undefined || value.withheldReason === null || typeof value.withheldReason === "string")
    && (value.file === undefined || value.file === null || typeof value.file === "string")
    && (value.tombstonedAt === undefined || value.tombstonedAt === null || isTimestamp(value.tombstonedAt));
}

export function isAuditFeedbackEvent(value: unknown): value is AuditFeedbackEvent {
  return isRecord(value)
    && isNonEmptyString(value.id)
    && isFeedbackKind(value.kind)
    && isFeedbackSelection(value.selection)
    && (value.followUpId === undefined || value.followUpId === null || isNonEmptyString(value.followUpId))
    && (value.disposition === undefined || value.disposition === null || isRecordedDisposition(value.disposition))
    && (value.message === undefined || value.message === null || typeof value.message === "string")
    && (value.sourceReference === undefined || value.sourceReference === null || typeof value.sourceReference === "string")
    && (value.attachment === undefined || value.attachment === null || isFeedbackDocumentAttachment(value.attachment))
    && isNonEmptyString(value.authorMemberId)
    && (value.author === undefined || isPersonOf(value.author, value.authorMemberId))
    && (value.authorDisplayName === undefined || isNullableString(value.authorDisplayName))
    && isRole(value.authorRole)
    && isTimestamp(value.recordedAt);
}

/** Download URL for an evidence document attached to an engagement follow-up response. */
export function auditFeedbackAttachmentHref(engagementId: string, feedbackId: string): string {
  return `/api/audit-engagements/${encodeURIComponent(engagementId)}/feedback/${encodeURIComponent(feedbackId)}/attachment`;
}

/** The UTC day before an ISO date, converting an exclusive `periodUntil` to the last included calendar day. */
export function dayBefore(date: string): string {
  if (!isValidIsoDate(date)) return date;
  const [y, m, d] = date.split("-").map(Number) as [number, number, number];
  return new Date(Date.UTC(y, m - 1, d - 1)).toISOString().slice(0, 10);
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
  if (chars.length > TITLE_MAX) return false;
  return !chars.some((char) => {
    const code = char.codePointAt(0) ?? 0;
    return code < 0x20 || (code >= 0x7f && code <= 0x9f);
  });
}

export function isValidFeedbackText(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return false;
  const chars = [...trimmed];
  if (chars.length > TEXT_MAX) return false;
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

/** True when a reviewer can inspect a pinned check or external report (not withdrawn or awaiting redaction). */
export function isReviewerInspectableSelection(selection: PinnedSelection): boolean {
  return !selection.withdrawnAt && !(selection.kind === "check" && Boolean(selection.redactionMissing));
}

/** True when a pinned check's original receipt was tombstoned under retention with no redacted copy. */
export function isTombstonedUnredactedCheck(selection: PinnedSelection): boolean {
  return selection.kind === "check" && Boolean(selection.tombstonedAt) && !selection.redacted;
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
  { policyId, revision, asOfOn, roundId }: Pick<PolicyRosterSelection, "policyId" | "revision" | "asOfOn" | "roundId">,
): string {
  return `policy_roster:${policyId}:${revision}:${asOfOn}:${roundId ?? ""}`;
}

export function policyRosterTargetKey(policyRosterId: string): string {
  return `policy_roster:${policyRosterId}`;
}

export function documentVersionSelectionKey({ documentId, version }: { documentId: string; version: number }): string {
  return `document_version:${documentId}:${version}`;
}

export function controlSelectionKey({ controlId, revision }: { controlId: string; revision: number }): string {
  return `control:${controlId}:${revision}`;
}

export function riskSelectionKey({ riskId, revision }: { riskId: string; revision: number }): string {
  return `risk:${riskId}:${revision}`;
}

export function applicabilityStatementSelectionKey(statementId: string): string {
  return `applicability_statement:${statementId}`;
}

export function prowlerFeedbackSelectionKey(
  { controlId, prowlerEvidenceId, controlRevision }: { controlId: string; prowlerEvidenceId: string; controlRevision: number },
): string {
  return `prowler_evidence:${controlId}:${prowlerEvidenceId}:${controlRevision}`;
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
    case "iso27001_soa":
      return isoSoaSelectionKey(selection.soaVersionId);
    case "risk_snapshot":
      return riskSnapshotSelectionKey(selection.snapshotId);
    case "document_version":
      return documentVersionSelectionKey(selection);
    case "control":
      return controlSelectionKey(selection);
    case "risk":
      return riskSelectionKey(selection);
    case "applicability_statement":
      return applicabilityStatementSelectionKey(selection.statementId);
    case "prowler_evidence":
      return prowlerFeedbackSelectionKey(selection);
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

/** Deduplicates and sorts dated policy roster selections canonically by `(policyId, revision, asOfOn, roundId)`. */
export function canonicalizePolicyRosterSelections(
  selections: readonly PolicyRosterSelection[],
): PolicyRosterSelection[] {
  const unique = new Map<string, PolicyRosterSelection>();
  for (const { policyId, revision, asOfOn, roundId } of selections) {
    unique.set(policyRosterSelectionKey({ policyId, revision, asOfOn, roundId }), {
      policyId,
      revision,
      asOfOn,
      ...(roundId ? { roundId } : {}),
    });
  }
  return [...unique.values()].sort((left, right) =>
    compareStrings(left.policyId, right.policyId)
    || (left.revision - right.revision)
    || compareStrings(left.asOfOn, right.asOfOn)
    || compareStrings(left.roundId ?? "", right.roundId ?? ""),
  );
}
/** The states of the Open list, in the order the Status filter offers them. */
export const OPEN_ENGAGEMENT_STATES: readonly EngagementState[] = ["draft", "released", "access_scheduled", "in_review", "reviewer_removed"];
/** The states of the Closed list: completed, or access ended. */
export const CLOSED_ENGAGEMENT_STATES: readonly EngagementState[] = ["completed", "access_ended"];

/** The list an engagement in this state belongs to. */
export function engagementListOf(state: EngagementState): EngagementList {
  return CLOSED_ENGAGEMENT_STATES.includes(state) ? "closed" : "open";
}

function parseEngagementState(raw: string | null): EngagementState | undefined {
  return OPEN_ENGAGEMENT_STATES.find((state) => state === raw) ?? CLOSED_ENGAGEMENT_STATES.find((state) => state === raw);
}

/** Longest search the engagements list sends; the API refuses longer. */
export const ENGAGEMENT_SEARCH_MAX = 200;

function parseListParams(params: URLSearchParams): EngagementListParams {
  const list: EngagementList = params.get("list") === "closed" ? "closed" : "open";
  const rawQ = params.get("q")?.trim() ?? "";
  const q = rawQ.includes("\0") ? "" : rawQ.slice(0, ENGAGEMENT_SEARCH_MAX);
  const state = parseEngagementState(params.get("state"));
  return { list, q, ...(state && engagementListOf(state) === list ? { state } : {}) };
}

export function parseEngagementParams(search: string): ParsedEngagementParams {
  const params = new URLSearchParams(search);
  const listParams = parseListParams(params);
  const engagementId = params.get("engagement") || undefined;
  const peekId = engagementId ? undefined : params.get("peek") || undefined;
  const rawAfter = params.get("after");
  const after = rawAfter && !rawAfter.includes("\0") ? rawAfter : undefined;
  const followUpId = params.get("followUp") || undefined;
  const requestId = params.get("request") || undefined;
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
  return { ...listParams, engagementId, peekId, after, item, followUpId, requestId };
}

export const ENGAGEMENT_SECTIONS = [
  "overview",
  "team",
  "evidence",
  "governance",
  "records",
  "samples",
  "requests",
  "feedback",
  "details",
] as const;

export type EngagementSectionId = (typeof ENGAGEMENT_SECTIONS)[number];

export function parseEngagementSection(raw: string | null): EngagementSectionId | null {
  if (!raw) return null;
  return (ENGAGEMENT_SECTIONS as readonly string[]).includes(raw) ? (raw as EngagementSectionId) : null;
}

/**
 * Counts only the items rendered inside an engagement's `Selected evidence` section (checks,
 * external reports, manual evidence, Prowler results, document versions, and controls), never
 * policies, rosters, risks, or scope records that live under `Policies & scope`.
 */
export function countSelectedEvidence(
  detail: Pick<
    AuditEngagementDetail,
    "selections" | "manualEvidenceSelections" | "prowlerEvidence" | "documentVersions" | "controls"
  >,
  canReadPinned: boolean,
): number {
  return detail.selections.length
    + (canReadPinned ? (detail.manualEvidenceSelections?.length ?? 0) : 0)
    + (canReadPinned ? (detail.prowlerEvidence?.length ?? 0) : 0)
    + (canReadPinned ? (detail.documentVersions?.length ?? 0) : 0)
    + (canReadPinned ? (detail.controls?.length ?? 0) : 0);
}

export function buildEngagementsSearch({
  engagementId,
  section,
  peekId,
  after,
  item,
  followUpId,
  requestId,
  list,
  q,
  state,
}: {
  engagementId?: string;
  section?: EngagementSectionId;
  peekId?: string;
  after?: string;
  item?: AuditSelection;
  followUpId?: string;
  /** The audit request opened in the Requests section. */
  requestId?: string;
} & Partial<EngagementListParams>): string {
  const params = new URLSearchParams({ view: "engagements" });
  if (engagementId) {
    params.set("engagement", engagementId);
    if (section && section !== "overview") params.set("section", section);
  }
  if (list === "closed") params.set("list", list);
  if (q?.trim()) params.set("q", q.trim());
  if (state) params.set("state", state);
  if (after) params.set("after", after);
  if (!engagementId && peekId) params.set("peek", peekId);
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
  if (engagementId && requestId) params.set("request", requestId);
  return `?${params.toString()}`;
}

/** Path URL for an audit engagement view, peek, record page, section or pinned item. */
export function engagementHref(params: {
  engagementId?: string;
  section?: EngagementSectionId;
  peekId?: string;
  after?: string;
  item?: AuditSelection;
  followUpId?: string;
  /** The audit request opened in the Requests section. */
  requestId?: string;
} & Partial<EngagementListParams> = {}): string {
  return hrefForViewSearch(buildEngagementsSearch(params));
}

export function isPolicyAccessDeniedError(error: unknown): boolean {
  return error instanceof EngagementApiError && error.status === 403 && error.code === "policy_access_denied";
}

/** Selection titles by `feedbackSelectionKey`, as the engagement detail or the candidate lists name them. */
export type SelectionTitles = ReadonlyMap<string, string>;

/** Pinned manual evidence by its title, the control it was recorded for and that control's revision. */
export function pinnedManualEvidenceLabel(item: PinnedManualEvidenceSelection): string {
  return translate("manualEvidenceTitleControlControlTitleRevisionControlRevision", { title: item.title, controlTitle: item.controlTitle, controlRevision: item.controlRevision });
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

/** Pinned ISO 27001 Statement of Applicability label by version number and title. */
export function pinnedIsoSoaLabel(soa: Pick<Iso27001SoaHeader, "versionNumber" | "title">): string {
  return translate("iso27001StatementOfApplicabilityVersionVersionNumberTitle", { versionNumber: inlineCount(soa.versionNumber), title: soa.title });
}

/** Pinned frozen Risk Assessment Snapshot label by title. */
export function pinnedRiskSnapshotLabel(snapshot: Pick<RiskAssessmentSnapshotHeader, "title">): string {
  return translate("riskAssessmentSnapshotTitle", { title: snapshot.title });
}

/** A pinned policy version by its title and version number. */
export function pinnedPolicyLabel(policy: Pick<SelectedPolicy, "title" | "revision">): string {
  return translate("policyTitleVersionRevision", { title: policy.title, revision: inlineCount(policy.revision) });
}

/** A pinned dated policy acknowledgement roster by its policy title, version and UTC as-of date. */
export function pinnedPolicyRosterLabel(
  roster: Pick<SelectedPolicyRosterSummary, "policyTitle" | "revision" | "asOfOn">,
): string {
  return translate("policyRosterPolicyTitleVersionRevisionAsOfOn", { policyTitle: roster.policyTitle, revision: inlineCount(roster.revision), asOfOn: formatDate(roster.asOfOn) });
}

/** A pinned control record by its title and revision. */
export function pinnedControlLabel(control: Pick<SelectedControl, "title" | "revision">): string {
  return translate("controlTitleRevisionRevision", { title: control.title, revision: inlineCount(control.revision) });
}

/** A pinned document version or evidence-request upload by its title and version. */
export function pinnedDocumentVersionLabel(
  doc: Pick<SelectedDocumentVersion, "documentTitle" | "version" | "evidenceRequestId">,
): string {
  const prefix = doc.evidenceRequestId ? translate("evidenceUpload") : translate("document");
  return translate("prefixDocumentTitleVersionVersion", { prefix, documentTitle: doc.documentTitle, version: inlineCount(doc.version) });
}

/** A pinned risk register revision by its title and revision. */
export function pinnedRiskLabel(risk: Pick<SelectedRisk, "title" | "revision">): string {
  return translate("riskTitleRevisionRevision", { title: risk.title, revision: inlineCount(risk.revision) });
}

/** A pinned applicability statement by its title. */
export function pinnedStatementLabel(statement: { title: string }): string {
  return translate("applicabilityStatementTitle", { title: statement.title });
}

/** A pinned check by its title, an external report by its finding's title and revision. */
export function pinnedSelectionLabel(selection: PinnedSelection): string {
  return selection.kind === "check"
    ? testTitle(selection.title)
    : translate("externalReportTitleRevisionRevisionNumber", { title: selection.title, revisionNumber: inlineCount(selection.revisionNumber) });
}

export function selectionTitles(
  selections: readonly PinnedSelection[],
  manualEvidence: readonly PinnedManualEvidenceSelection[] = [],
  policies: readonly SelectedPolicy[] = [],
  policyRosters: readonly SelectedPolicyRosterSummary[] = [],
  iso27001Soa?: Iso27001SoaHeader | null,
  riskSnapshots: readonly RiskAssessmentSnapshotHeader[] = [],
  documentVersions: readonly SelectedDocumentVersion[] = [],
  controls: readonly SelectedControl[] = [],
  risks: readonly SelectedRisk[] = [],
  applicabilityStatement?: { id: string; title: string } | null,
  prowlerEvidence: readonly SelectedProwlerEvidence[] = [],
): SelectionTitles {
  const entries: [string, string][] = [
    ...selections.map((selection): [string, string] => [selectionKey(selection), pinnedSelectionLabel(selection)]),
    ...manualEvidence.map((item): [string, string] => [manualSelectionKey(item), pinnedManualEvidenceLabel(item)]),
    ...policies.map((policy): [string, string] => [policyVersionSelectionKey(policy), pinnedPolicyLabel(policy)]),
    ...policyRosters.map((roster): [string, string] => [policyRosterTargetKey(roster.id), pinnedPolicyRosterLabel(roster)]),
    ...documentVersions.map((doc): [string, string] => [
      documentVersionSelectionKey(doc),
      pinnedDocumentVersionLabel(doc),
    ]),
    ...controls.map((control): [string, string] => [
      controlSelectionKey(control),
      pinnedControlLabel(control),
    ]),
    ...risks.map((risk): [string, string] => [
      riskSelectionKey({ riskId: risk.id, revision: risk.revision }),
      pinnedRiskLabel(risk),
    ]),
    ...prowlerEvidence.map(({ controlId, evidence }): [string, string] => [
      prowlerFeedbackSelectionKey({
        controlId,
        prowlerEvidenceId: evidence.id,
        controlRevision: evidence.controlRevision,
      }),
      `Prowler · ${evidence.checkId}`,
    ]),
  ];
  if (iso27001Soa) {
    entries.push([isoSoaSelectionKey(iso27001Soa.id), pinnedIsoSoaLabel(iso27001Soa)]);
  }
  for (const snapshot of riskSnapshots) {
    entries.push([riskSnapshotSelectionKey(snapshot.id), pinnedRiskSnapshotLabel(snapshot)]);
  }
  if (applicabilityStatement) {
    entries.push([
      applicabilityStatementSelectionKey(applicabilityStatement.id),
      pinnedStatementLabel(applicabilityStatement),
    ]);
  }
  return new Map(entries);
}

/** Human titles keyed by `<targetKind>:<recordId>` for handoff missing-redaction banners. */
export function buildHandoffRecordTitles(
  selections: readonly PinnedSelection[],
  documentVersions: readonly SelectedDocumentVersion[] = [],
): ReadonlyMap<string, string> {
  const titles = new Map<string, string>();
  for (const selection of selections) {
    if (
      selection.kind === "check"
      && selection.title !== "[Withdrawn]"
      && selection.title !== "[Redacted]"
    ) {
      titles.set(`check_receipt:${selection.checkId}`, pinnedSelectionLabel(selection));
    }
  }
  for (const doc of documentVersions) {
    titles.set(
      `document_version:${doc.documentId}:v${doc.version}`,
      translate("documentVersionShort", { title: doc.documentTitle, version: inlineCount(doc.version) }),
    );
  }
  return titles;
}

/** Names a selected item in words; an item whose title is not known is named by its kind, never by its ID. */
export function formatSelectionLabel(selection: FeedbackSelection, titles: SelectionTitles = new Map()): string {
  switch (selection.kind) {
    case "manual_evidence":
      return titles.get(manualSelectionKey(selection)) ?? translate("manualEvidence");
    case "policy_version":
      return titles.get(policyVersionSelectionKey(selection)) ?? translate("policyVersionRevision", { revision: inlineCount(selection.revision) });
    case "policy_roster":
      return titles.get(policyRosterTargetKey(selection.policyRosterId)) ?? translate("policyAcknowledgementRoster");
    case "iso27001_soa":
      return titles.get(isoSoaSelectionKey(selection.soaVersionId)) ?? translate("iso27001StatementOfApplicability");
    case "risk_snapshot":
      return titles.get(riskSnapshotSelectionKey(selection.snapshotId)) ?? translate("riskAssessmentSnapshot");
    case "document_version":
      return titles.get(documentVersionSelectionKey(selection)) ?? translate("documentVersionVersion", { version: inlineCount(selection.version) });
    case "control":
      return titles.get(controlSelectionKey(selection)) ?? translate("controlRevisionRevision", { revision: inlineCount(selection.revision) });
    case "risk":
      return titles.get(riskSelectionKey(selection)) ?? translate("riskRevisionRevision", { revision: inlineCount(selection.revision) });
    case "applicability_statement":
      return titles.get(applicabilityStatementSelectionKey(selection.statementId)) ?? translate("applicabilityStatement");
    case "prowler_evidence":
      return titles.get(prowlerFeedbackSelectionKey(selection)) ?? translate("prowlerResult");
    case "check":
    case "report":
      return titles.get(selectionKey(selection)) ?? (selection.kind === "check" ? translate("check") : translate("externalReport"));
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
  if (role === "operator") return translate("operator");
  if (role === "reviewer") return translate("reviewer");
  return translate("tester");
}

export function reviewerDisplayName(entry: AuditFeedbackEvent): string | null {
  if (entry.author) return personName(entry.author);
  return entry.authorDisplayName?.trim() || null;
}
