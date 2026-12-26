import { decodePin } from "../governance/api";
import { decodeCheckBasis } from "../test-catalog/applicability";
import type { WorkspaceAccess } from "../api";
import { decodeStatement, decodeStatementControlPage, type Statement } from "../applicability-statements/transport";
import { decodeCoveringException, decodeException } from "../check-exceptions/transport";
import { decodeProwlerEvidence } from "../controls/prowlerEvidenceTransport";
import { isProgramRecordId } from "../program-scope/transport";
import { isManualEvidence } from "../controls/manualEvidenceTransport";
import { ControlScopeError } from "../controls/transport";
import {
  decodeSelectedInternalAudit,
  decodeSelectedManagementReview,
  decodeSelectedNonconformity,
} from "../internal-audits/transport";
import { decodeRiskSnapshotHeader, decodeSoaHeader } from "../iso27001-isms/transport";
import { isPersonOf, isPersonRecord, optionalPersonOf, personOf } from "../people/personRecord";
import { isOptionalSecondText } from "../policies/transport";
import { isPolicyLanguage } from "../policies/secondText";
import { sameAccess, sameMemberScope } from "../shared/access";
import {
  isNonEmptyString,
  isNonNegativeSafeInteger,
  isNullableString,
  isNullableTimestamp,
  isPositiveSafeInteger,
  isRecord,
  isTimestamp,
} from "../shared/decoders";
import { ENGAGEMENT_RECORDS_MAX } from "../shared/limits";
import { decodeSavedWindowSample } from "./githubWindowTransport";
import { fetchJson, parseErrorResponse } from "./http";
import { decodeSelectedRisks } from "./riskTransport";
import type {
  AuditedPolicyException,
  PolicyApprovalRecord,
  PolicyRosterCounts,
  PolicyRosterResponse,
  PolicyRosterRow,
  PolicyTimelineResponse,
  PolicyTimelineVersion,
  SelectedPolicy,
  SelectedPolicyDetail,
  SelectedPolicyRosterDetail,
  SelectedPolicyRosterSummary,
} from "./assurance";
import {
  isAuditEngagement,
  isAuditFeedbackEvent,
  isFollowUpTurnState,
  isOptionalWithdrawalFields,
  isPinnedSelection,
  isEngagementReviewer,
  isExternalReport,
  isMember,
  isRedactionSummary,
  isRestrictedExportClass,
  isRole,
  isValidIsoDate,
  isValidSha256,
  prowlerRecordKey,
} from "./helpers";
import {
  type AuditCheckEvidence,
  type AuditEngagement,
  type AuditEngagementDetail,
  type AuditEngagementListFilters,
  type AuditEngagementPage,
  type AuditEngagementPolicyResponse,
  type AuditEngagementPolicyRosterResponse,
  type AuditManualEvidence,
  type AuditFeedbackEvent,
  type RecordFeedback,
  type AuditFeedbackPage,
  type AuditFeedbackThread,
  type AuditReportEvidence,
  type CreateAuditEngagement,
  type EngagementActor,
  type EngagementListCounts,
  type EngagementExportRestrictionsResponse,
  type EngagementFrameworkReadiness,
  type FollowUpTurnState,
  type ManualEvidenceSelection,
  type PinnedManualEvidenceSelection,
  type RedactionSummary,
  type RestrictedExportClass,
  type ReviewEvidenceKind,
  type ReviewKindSummary,
  type SelectedControl,
  type SelectedDocumentVersion,
  type ReviewResponse,
  type AuditedLevel,
  type NotApplicableRequirement,
  type ReviewSummary,
  type WithdrawnCheckResponse,
  type WithdrawnReportResponse,
  type WriteAuditFeedback,
} from "./types";

const REVIEW_EVIDENCE_KINDS: ReadonlySet<string> = new Set<ReviewEvidenceKind>([
  "check",
  "report",
  "policy",
  "policy_roster",
  "document_version",
  "evidence_request_upload",
  "control",
  "manual_evidence",
  "prowler_evidence",
  "applicability_statement",
  "iso27001_soa",
  "risk",
  "risk_snapshot",
]);

function isReviewKindSummary(value: unknown): value is ReviewKindSummary {
  return isRecord(value)
    && typeof value.kind === "string" && REVIEW_EVIDENCE_KINDS.has(value.kind)
    && isNonNegativeSafeInteger(value.total)
    && isNonNegativeSafeInteger(value.accepted)
    && isNonNegativeSafeInteger(value.waitingForReview)
    && isNonNegativeSafeInteger(value.flagged)
    && isNonNegativeSafeInteger(value.notProvided);
}

function decodeReviewSummary(value: unknown): ReviewSummary {
  if (
    !isRecord(value)
    || !isNonNegativeSafeInteger(value.accepted)
    || !isNonNegativeSafeInteger(value.flagged)
    || !isNonNegativeSafeInteger(value.waitingForReview)
  ) {
    throw new Error("Invalid audit engagement detail");
  }
  const notProvided = value.notProvided === undefined ? 0 : value.notProvided;
  if (!isNonNegativeSafeInteger(notProvided)) {
    throw new Error("Invalid audit engagement detail");
  }
  const byKind = value.byKind === undefined ? [] : value.byKind;
  if (!Array.isArray(byKind) || !byKind.every(isReviewKindSummary)) {
    throw new Error("Invalid audit engagement detail");
  }
  return {
    accepted: value.accepted,
    flagged: value.flagged,
    waitingForReview: value.waitingForReview,
    notProvided,
    byKind,
  };
}

function isSelectedControl(value: unknown): value is SelectedControl {
  return isRecord(value)
    && isProgramRecordId(value.controlId)
    && isPositiveSafeInteger(value.revision)
    && isNonEmptyString(value.title)
    && typeof value.objective === "string"
    && typeof value.scope === "string"
    && isNonEmptyString(value.ownerMemberId)
    && isPersonOf(value.owner, value.ownerMemberId)
    && (value.applicability === "applicable" || value.applicability === "excluded")
    && isNullableString(value.applicabilityRationale)
    && isValidIsoDate(value.nextReviewOn)
    && isTimestamp(value.revisedAt)
    && isTimestamp(value.selectedAt)
    && typeof value.revisionDigest === "string" && isValidSha256(value.revisionDigest);
}

function isAuditedLevel(value: unknown): value is AuditedLevel {
  return isRecord(value)
    && isNonEmptyString(value.level)
    && isNonEmptyString(value.name)
    && (value.withPrivacy === undefined || typeof value.withPrivacy === "boolean")
    && isNonNegativeSafeInteger(value.outsideLevel)
    && isTimestamp(value.chosenAt)
    && isPersonRecord(value.chosenBy);
}

function isNotApplicableRequirement(value: unknown): value is NotApplicableRequirement {
  return isRecord(value)
    && isNonEmptyString(value.framework)
    && isNonEmptyString(value.identifier)
    && isNonEmptyString(value.title)
    && isNullableString(value.reason)
    && isTimestamp(value.decidedAt)
    && isPersonRecord(value.decidedBy);
}

function isEngagementFrameworkReadiness(value: unknown): value is EngagementFrameworkReadiness {
  if (!isRecord(value) || !isValidIsoDate(value.judgedOn) || typeof value.resultsDeleted !== "boolean" || typeof value.wasActive !== "boolean" || !isRecord(value.figure)) return false;
  const { figure } = value;
  return isNonNegativeSafeInteger(figure.met)
    && isNonNegativeSafeInteger(figure.applicable)
    && isNonNegativeSafeInteger(figure.dueSoon)
    && isNonNegativeSafeInteger(figure.notMet)
    && isNonNegativeSafeInteger(figure.notApplicable)
    && (figure.percent === null || isNonNegativeSafeInteger(figure.percent));
}

function isSelectedDocumentVersion(value: unknown): value is SelectedDocumentVersion {
  const id = /^[1-9][0-9]*$/;
  if (!isRecord(value)) return false;
  const hasPin = typeof value.pinId === "string" && id.test(value.pinId);
  const hasUpload = typeof value.evidenceRequestId === "string" && id.test(value.evidenceRequestId)
    && isPositiveSafeInteger(value.submissionAttempt);
  const validPin = value.pinId === undefined || value.pinId === null || hasPin;
  const validUpload = (value.evidenceRequestId === undefined || value.evidenceRequestId === null)
    ? (value.submissionAttempt === undefined || value.submissionAttempt === null)
    : hasUpload;
  return validPin && validUpload && (hasPin !== hasUpload)
    && typeof value.documentId === "string" && id.test(value.documentId)
    && typeof value.controlId === "string" && id.test(value.controlId)
    && isPositiveSafeInteger(value.version)
    && typeof value.documentTitle === "string" && typeof value.fileName === "string"
    && (value.digest === null || (typeof value.digest === "string" && isValidSha256(value.digest)))
    && typeof value.evidenceOn === "string" && typeof value.uploadedAt === "string"
    && (value.uploadedThrough === undefined || (typeof value.uploadedThrough === "string" && value.uploadedThrough.trim() !== ""))
    && (value.withdrawnAt === null || typeof value.withdrawnAt === "string")
    && isOptionalWithdrawalFields(value)
    && (value.redacted === undefined || typeof value.redacted === "boolean")
    && (value.redactionMissing === undefined || typeof value.redactionMissing === "boolean")
    && (value.originalDigest === undefined || value.originalDigest === null || (typeof value.originalDigest === "string" && isValidSha256(value.originalDigest)))
    && (value.redaction === undefined || value.redaction === null || isRedactionSummary(value.redaction))
    && (value.tombstonedAt === undefined || value.tombstonedAt === null || isTimestamp(value.tombstonedAt));
}

function decodeSelectedGovernanceList<T extends { id: string }>(
  value: unknown,
  decode: (item: unknown) => T,
): T[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) throw new Error("Invalid audit engagement detail");
  try {
    const items = value.map(decode);
    if (new Set(items.map(({ id }) => id)).size !== items.length) {
      throw new Error("Invalid audit engagement detail");
    }
    return items;
  } catch {
    throw new Error("Invalid audit engagement detail");
  }
}

const POLICY_LIFECYCLE_STATES = new Set([
  "draft", "in_review", "changes_requested", "approved", "in_force", "superseded", "retired",
]);
const POLICY_RECIPIENT_STATES = new Set([
  "pending", "acknowledged", "overdue", "excluded", "not_required",
]);

function isPolicyApprovalRecord(value: unknown): value is PolicyApprovalRecord {
  return isRecord(value)
    && (value.decision === "approved" || value.decision === "changes_requested")
    && typeof value.reason === "string"
    && isTimestamp(value.reviewedAt)
    && isNonEmptyString(value.reviewedByMemberId)
    && isPersonOf(value.reviewedBy, value.reviewedByMemberId)
    && typeof value.singleOperator === "boolean"
    && isNullableTimestamp(value.publishedAt)
    && (value.publishedByMemberId === null || isNonEmptyString(value.publishedByMemberId))
    && optionalPersonOf(
      value.publishedBy,
      typeof value.publishedByMemberId === "string" ? value.publishedByMemberId : null,
    ) !== undefined
    && typeof value.approvalRecorded === "boolean";
}

function isSelectedPolicy(value: unknown): value is SelectedPolicy {
  return isRecord(value)
    && typeof value.policyId === "string" && /^[1-9][0-9]*$/.test(value.policyId)
    && isPositiveSafeInteger(value.revision)
    && isNonEmptyString(value.title)
    && isValidIsoDate(value.effectiveFrom)
    && (value.supersededOn === undefined || value.supersededOn === null || isValidIsoDate(value.supersededOn))
    && (value.revisionDigest === undefined || (typeof value.revisionDigest === "string" && isValidSha256(value.revisionDigest)))
    && (value.approval === undefined || isPolicyApprovalRecord(value.approval))
    && (value.frozen === undefined || typeof value.frozen === "boolean")
    && (value.exceptionCount === undefined || isNonNegativeSafeInteger(value.exceptionCount))
    && (value.content === undefined || isNullableString(value.content));
}

function isAuditedPolicyException(value: unknown): value is AuditedPolicyException {
  return isRecord(value)
    && isNonEmptyString(value.id)
    && typeof value.exemptsPerson === "boolean"
    && isNullableString(value.exempt)
    && isNullableString(value.reason)
    && isTimestamp(value.proposedAt)
    && isPersonRecord(value.proposedBy)
    && isTimestamp(value.approvedAt)
    && isPersonRecord(value.approvedBy)
    && isNullableString(value.approvalReason)
    && typeof value.singleOperator === "boolean"
    && isValidIsoDate(value.expiresOn)
    && isValidIsoDate(value.inForceUntil)
    && (value.end === null
      || (isRecord(value.end) && isTimestamp(value.end.endedAt) && isPersonRecord(value.end.endedBy)));
}

function isSelectedPolicyDetail(value: unknown): value is SelectedPolicyDetail {
  return isRecord(value)
    && isProgramRecordId(value.policyId)
    && isPositiveSafeInteger(value.revision)
    && isNonEmptyString(value.title)
    && typeof value.content === "string"
    && isOptionalSecondText(value.secondText)
    && isValidIsoDate(value.effectiveFrom)
    && (value.supersededOn === null || isValidIsoDate(value.supersededOn))
    && typeof value.revisionDigest === "string" && isValidSha256(value.revisionDigest)
    && isPolicyApprovalRecord(value.approval)
    && typeof value.frozen === "boolean"
    && Array.isArray(value.exceptions) && value.exceptions.every(isAuditedPolicyException);
}

function isPolicyRosterCounts(value: unknown): value is PolicyRosterCounts {
  return isRecord(value)
    && isNonNegativeSafeInteger(value.total)
    && isNonNegativeSafeInteger(value.requiredTotal)
    && isNonNegativeSafeInteger(value.acknowledged)
    && isNonNegativeSafeInteger(value.pending)
    && isNonNegativeSafeInteger(value.overdue)
    && isNonNegativeSafeInteger(value.excluded)
    && isNonNegativeSafeInteger(value.notRequired);
}

function isPolicyRosterRow(value: unknown): value is PolicyRosterRow {
  return isRecord(value)
    && isNonEmptyString(value.personId)
    && (value.memberId === null || isNonEmptyString(value.memberId))
    && isNonEmptyString(value.displayName)
    && isNullableString(value.email)
    && (value.sourceKind === "group" || value.sourceKind === "direct")
    && isNullableString(value.sourceGroupName)
    && isTimestamp(value.addedAt)
    && (value.dueOn === null || isValidIsoDate(value.dueOn))
    && typeof value.state === "string" && POLICY_RECIPIENT_STATES.has(value.state)
    && isNullableTimestamp(value.acknowledgedAt)
    && (value.acknowledgedLanguage === undefined || value.acknowledgedLanguage === null || isPolicyLanguage(value.acknowledgedLanguage))
    && (value.revisionDigest === null || (typeof value.revisionDigest === "string" && isValidSha256(value.revisionDigest)))
    && isNullableString(value.reason);
}

function isSelectedPolicyRosterSummary(value: unknown): value is SelectedPolicyRosterSummary {
  return isRecord(value)
    && isProgramRecordId(value.id)
    && isProgramRecordId(value.policyId)
    && isNonEmptyString(value.policyTitle)
    && isPositiveSafeInteger(value.revision)
    && (value.roundNumber === null || isPositiveSafeInteger(value.roundNumber))
    && isValidIsoDate(value.asOfOn)
    && typeof value.revisionDigest === "string" && isValidSha256(value.revisionDigest)
    && typeof value.rosterDigest === "string" && isValidSha256(value.rosterDigest)
    && isPolicyRosterCounts(value.counts)
    && isTimestamp(value.selectedAt);
}

function isSelectedPolicyRosterDetail(value: unknown): value is SelectedPolicyRosterDetail {
  if (!isRecord(value)) return false;
  const { roundId, rows } = value;
  return isSelectedPolicyRosterSummary(value)
    && (roundId === null || isProgramRecordId(roundId))
    && Array.isArray(rows)
    && rows.every(isPolicyRosterRow);
}

function isPolicyTimelineVersion(value: unknown): value is PolicyTimelineVersion {
  return isRecord(value)
    && isPositiveSafeInteger(value.revision)
    && isNonEmptyString(value.title)
    && typeof value.state === "string" && POLICY_LIFECYCLE_STATES.has(value.state)
    && (value.change === null || (isRecord(value.change)
      && (value.change.class === "material" || value.change.class === "minor")
      && isNullableString(value.change.reason)))
    && typeof value.revisionDigest === "string" && isValidSha256(value.revisionDigest)
    && (value.effectiveFrom === null || isValidIsoDate(value.effectiveFrom))
    && (value.supersededOn === null || isValidIsoDate(value.supersededOn))
    && typeof value.inForceForQuery === "boolean"
    && (value.approval === null || isPolicyApprovalRecord(value.approval));
}

export function auditDocumentDownloadHref(engagementId: string, { documentId, version }: SelectedDocumentVersion): string {
  return `/api/audit-engagements/${encodeURIComponent(engagementId)}/documents/${encodeURIComponent(documentId)}/versions/${version}/download`;
}

export async function withdrawAuditDocumentVersion(
  engagementId: string,
  { documentId, version }: SelectedDocumentVersion,
  actor: EngagementActor & { reason?: string },
  signal?: AbortSignal,
): Promise<SelectedDocumentVersion> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/documents/${encodeURIComponent(documentId)}/versions/${version}/withdraw`;
  const body = {
    workspaceId: actor.workspaceId,
    memberId: actor.memberId,
    ...(actor.reason !== undefined ? { reason: actor.reason } : {}),
  };
  const payload = await fetchJson(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!isRecord(payload) || !isSelectedDocumentVersion(payload.selection) || payload.selection.withdrawnAt === null) {
    throw new Error("Invalid withdrawn document version");
  }
  return payload.selection;
}

export async function updateAuditEngagementExportRestrictions(
  engagementId: string,
  actor: EngagementActor,
  /** The restrictions as they were read: the server refuses with `revision_changed` when they are others by now. */
  expectedExportClasses: readonly RestrictedExportClass[],
  restrictedExportClasses: readonly RestrictedExportClass[],
  reason: string,
  signal?: AbortSignal,
): Promise<EngagementExportRestrictionsResponse> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/export-restrictions`;
  const payload = await fetchJson(path, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      workspaceId: actor.workspaceId,
      memberId: actor.memberId,
      restrictedExportClasses: [...restrictedExportClasses],
      expectedExportClasses: [...expectedExportClasses],
      reason,
    }),
    signal,
  });
  if (
    !isRecord(payload)
    || !isMember(payload.access)
    || payload.engagementId !== engagementId
    || !Array.isArray(payload.restrictedExportClasses)
    || !payload.restrictedExportClasses.every(isRestrictedExportClass)
  ) {
    throw new Error("Invalid export restrictions response");
  }
  return payload as EngagementExportRestrictionsResponse;
}

export async function withdrawAuditCheckRevision(
  engagementId: string,
  checkId: string,
  digest: string,
  actor: EngagementActor,
  reason: string,
  requestId: string,
  signal?: AbortSignal,
): Promise<WithdrawnCheckResponse> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/checks/${encodeURIComponent(checkId)}/revisions/${encodeURIComponent(digest)}/withdraw`;
  const payload = await fetchJson(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      workspaceId: actor.workspaceId,
      memberId: actor.memberId,
      requestId,
      reason,
    }),
    signal,
  });
  if (
    !isRecord(payload)
    || !isMember(payload.access)
    || payload.checkId !== checkId
    || payload.digest !== digest
    || !isTimestamp(payload.withdrawnAt)
    || !isNonEmptyString(payload.withdrawnByMemberId)
    || personOf(payload.withdrawnBy, payload.withdrawnByMemberId) === undefined
  ) {
    throw new Error("Invalid withdrawn check response");
  }
  return payload as WithdrawnCheckResponse;
}

export async function withdrawAuditExternalReport(
  engagementId: string,
  findingId: string,
  reportId: string,
  actor: EngagementActor,
  reason: string,
  requestId: string,
  signal?: AbortSignal,
): Promise<WithdrawnReportResponse> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/findings/${encodeURIComponent(findingId)}/reports/${encodeURIComponent(reportId)}/withdraw`;
  const payload = await fetchJson(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      workspaceId: actor.workspaceId,
      memberId: actor.memberId,
      requestId,
      reason,
    }),
    signal,
  });
  if (
    !isRecord(payload)
    || !isMember(payload.access)
    || payload.findingId !== findingId
    || payload.reportId !== reportId
    || !isTimestamp(payload.withdrawnAt)
    || !isNonEmptyString(payload.withdrawnByMemberId)
    || personOf(payload.withdrawnBy, payload.withdrawnByMemberId) === undefined
  ) {
    throw new Error("Invalid withdrawn report response");
  }
  return payload as WithdrawnReportResponse;
}

function isPinnedManualEvidence(value: unknown): value is PinnedManualEvidenceSelection {
  const id = /^[1-9][0-9]*$/;
  return isRecord(value)
    && typeof value.controlId === "string" && id.test(value.controlId)
    && typeof value.manualEvidenceId === "string" && id.test(value.manualEvidenceId)
    && typeof value.title === "string" && typeof value.controlTitle === "string"
    && isPositiveSafeInteger(value.controlRevision);
}

export { fetchJson, parseErrorResponse } from "./http";

function isListCounts(value: unknown): value is EngagementListCounts {
  return isRecord(value) && isNonNegativeSafeInteger(value.open) && isNonNegativeSafeInteger(value.closed);
}

export async function listAuditEngagements(
  after?: string,
  signal?: AbortSignal,
  filters?: AuditEngagementListFilters,
): Promise<AuditEngagementPage> {
  const params = new URLSearchParams();
  if (after) params.set("after", after);
  if (filters?.q?.trim()) params.set("q", filters.q.trim());
  if (filters?.state) params.set("state", filters.state);
  if (filters?.list) params.set("list", filters.list);
  const query = params.toString();
  const path = query ? `/api/audit-engagements?${query}` : "/api/audit-engagements";
  const payload = await fetchJson(path, { method: "GET", signal });
  if (!isRecord(payload)
    || !isMember(payload.access)
    || !Array.isArray(payload.engagements)
    || !payload.engagements.every(isAuditEngagement)
    || (payload.nextAfter !== undefined && payload.nextAfter !== null && !isNonEmptyString(payload.nextAfter))
    || (payload.counts !== undefined && !isListCounts(payload.counts))) {
    throw new Error("Invalid audit engagements page");
  }
  return {
    access: payload.access,
    engagements: payload.engagements,
    nextAfter: payload.nextAfter ?? null,
    ...(payload.counts !== undefined ? { counts: payload.counts } : {}),
  };
}

export async function createAuditEngagement(
  input: CreateAuditEngagement,
  signal?: AbortSignal,
): Promise<AuditEngagement> {
  const payload = await fetchJson("/api/audit-engagements", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
    signal,
  });
  if (!isAuditEngagement(payload)) {
    throw new Error("Invalid created audit engagement");
  }
  const datesMatch = input.asOfOn != null
    ? payload.asOfOn === input.asOfOn
    : payload.periodFrom === input.periodFrom && payload.periodUntil === input.periodUntil;
  if (payload.workspaceId !== input.workspaceId || payload.createdByMemberId !== input.memberId
    || payload.title !== input.title || !datesMatch) {
    throw new ControlScopeError();
  }
  return payload;
}

export async function getAuditEngagement(
  id: string,
  signal?: AbortSignal,
): Promise<AuditEngagementDetail> {
  const payload = await fetchJson(`/api/audit-engagements/${encodeURIComponent(id)}`, {
    method: "GET",
    signal,
  });
  if (!isRecord(payload)
    || !isMember(payload.access)
    || !isAuditEngagement(payload.engagement)
    || payload.engagement.id !== id
    || payload.engagement.workspaceId !== payload.access.workspaceId
    || !Array.isArray(payload.selections)
    || !payload.selections.every(isPinnedSelection)
    || (payload.manualEvidenceSelections !== undefined
      && (!Array.isArray(payload.manualEvidenceSelections)
        || payload.selections.length + payload.manualEvidenceSelections.length > ENGAGEMENT_RECORDS_MAX
        || !payload.manualEvidenceSelections.every(isPinnedManualEvidence)))
    || (payload.reviewers !== undefined
      && (!Array.isArray(payload.reviewers) || !payload.reviewers.every(isEngagementReviewer)))) {
    throw new Error("Invalid audit engagement detail");
  }
  const githubWindowSample = payload.githubWindowSample == null ? undefined : decodeSavedWindowSample(
    payload.githubWindowSample, payload.selections,
    payload.engagement.asOfOn ? undefined : payload.engagement.periodFrom, payload.engagement.periodUntil,
  );
  const documentVersions = payload.documentVersions;
  if (documentVersions !== undefined
    && (!Array.isArray(documentVersions) || !documentVersions.every(isSelectedDocumentVersion))) throw new ControlScopeError();
  const policies = payload.policies;
  if (policies !== undefined && (!Array.isArray(policies) || !policies.every(isSelectedPolicy))) {
    throw new Error("Invalid audit engagement detail");
  }
  const policyRosters = payload.policyRosters;
  if (policyRosters !== undefined && (!Array.isArray(policyRosters) || !policyRosters.every(isSelectedPolicyRosterSummary))) {
    throw new Error("Invalid audit engagement detail");
  }
  const vendorIds = payload.vendorIds;
  if (vendorIds !== undefined && (!Array.isArray(vendorIds) || !vendorIds.every(isProgramRecordId))) {
    throw new Error("Invalid audit engagement detail");
  }
  const risks = decodeSelectedRisks(payload.risks);
  const governanceRecords = decodeSelectedGovernanceList(payload.governanceRecords, decodePin);
  const internalAudits = decodeSelectedGovernanceList(payload.internalAudits, decodeSelectedInternalAudit);
  const managementReviews = decodeSelectedGovernanceList(payload.managementReviews, decodeSelectedManagementReview);
  const nonconformities = decodeSelectedGovernanceList(payload.nonconformities, decodeSelectedNonconformity);
  const iso27001Soa = payload.iso27001Soa == null ? undefined : decodeSoaHeader(payload.iso27001Soa);
  const riskSnapshots = decodeSelectedGovernanceList(payload.riskSnapshots, decodeRiskSnapshotHeader);
  const controls = payload.controls;
  if (controls !== undefined && (!Array.isArray(controls) || !controls.every(isSelectedControl))) {
    throw new ControlScopeError();
  }
  const frameworkReadiness = payload.frameworkReadiness;
  if (frameworkReadiness !== undefined && frameworkReadiness !== null && !isEngagementFrameworkReadiness(frameworkReadiness)) {
    throw new Error("Invalid audit engagement detail");
  }
  const frameworkLevel = payload.frameworkLevel;
  if (frameworkLevel !== undefined && !isAuditedLevel(frameworkLevel)) throw new Error("Invalid audit engagement detail");
  const featuresNotInMenu = payload.featuresNotInMenu;
  if (featuresNotInMenu !== undefined && (!Array.isArray(featuresNotInMenu)
    || !featuresNotInMenu.every((feature) => isRecord(feature) && typeof feature.area === "string" && typeof feature.name === "string"))) {
    throw new Error("Invalid audit engagement detail");
  }
  const requirementsNotApplicable = payload.requirementsNotApplicable;
  if (requirementsNotApplicable !== undefined
    && (!Array.isArray(requirementsNotApplicable) || !requirementsNotApplicable.every(isNotApplicableRequirement))) {
    throw new Error("Invalid audit engagement detail");
  }
  const requirementsExcludedInStatement = payload.requirementsExcludedInStatement;
  if (requirementsExcludedInStatement !== undefined && !isNonNegativeSafeInteger(requirementsExcludedInStatement)) {
    throw new Error("Invalid audit engagement detail");
  }
  if (payload.hasFeedback !== undefined && typeof payload.hasFeedback !== "boolean") {
    throw new ControlScopeError();
  }
  const hasFeedback = payload.hasFeedback === true;
  const feedbackCount = payload.feedbackCount;
  if (feedbackCount !== undefined && !isNonNegativeSafeInteger(feedbackCount)) {
    throw new ControlScopeError();
  }
  const reviewSummary = payload.reviewSummary === undefined ? undefined : decodeReviewSummary(payload.reviewSummary);
  const recordFeedback = payload.recordFeedback === undefined ? undefined : decodeRecordFeedback(payload.recordFeedback);
  const selectedProwler = payload.prowlerEvidence;
  if (selectedProwler !== undefined && !Array.isArray(selectedProwler)) throw new ControlScopeError();
  if (payload.selections.length + (payload.manualEvidenceSelections?.length ?? 0) + (selectedProwler?.length ?? 0)
    + Number(payload.applicabilityStatement != null) + Number(Boolean(githubWindowSample))
    + Number(iso27001Soa !== undefined) + riskSnapshots.length
    + (documentVersions?.length ?? 0) + (controls?.length ?? 0) > ENGAGEMENT_RECORDS_MAX) throw new ControlScopeError();
  const seenProwler = new Set<string>();
  const prowlerEvidence = selectedProwler?.map((item: unknown) => {
    if (!isRecord(item) || !isProgramRecordId(item.controlId)) throw new ControlScopeError();
    const evidence = decodeProwlerEvidence(item.evidence);
    const key = prowlerRecordKey(item.controlId, evidence.id);
    if (seenProwler.has(key)) throw new ControlScopeError();
    seenProwler.add(key);
    return { controlId: item.controlId, evidence };
  });
  return {
    access: payload.access,
    engagement: payload.engagement,
    selections: payload.selections,
    reviewers: payload.reviewers ?? [],
    manualEvidenceSelections: payload.manualEvidenceSelections,
    ...(prowlerEvidence && { prowlerEvidence }),
    ...(payload.applicabilityStatement == null ? {} : { applicabilityStatement: decodeStatement(payload.applicabilityStatement) }),
    ...(githubWindowSample && { githubWindowSample }),
    ...(iso27001Soa ? { iso27001Soa } : {}),
    ...(riskSnapshots.length ? { riskSnapshots } : {}),
    ...(payload.responsibilitiesShared === true ? { responsibilitiesShared: true } : {}),
    ...(documentVersions?.length ? { documentVersions } : {}),
    ...(controls?.length ? { controls } : {}),
    ...(policies?.length ? { policies } : {}),
    ...(policyRosters?.length ? { policyRosters } : {}),
    ...(vendorIds?.length ? { vendorIds } : {}),
    ...(risks.length ? { risks } : {}),
    ...(governanceRecords.length ? { governanceRecords } : {}),
    ...(internalAudits.length ? { internalAudits } : {}),
    ...(managementReviews.length ? { managementReviews } : {}),
    ...(nonconformities.length ? { nonconformities } : {}),
    ...(frameworkReadiness != null ? { frameworkReadiness } : {}),
    ...(frameworkLevel ? { frameworkLevel } : {}),
    ...(requirementsNotApplicable?.length ? { requirementsNotApplicable } : {}),
    ...(featuresNotInMenu?.length ? { featuresNotInMenu } : {}),
    ...(requirementsExcludedInStatement ? { requirementsExcludedInStatement } : {}),
    ...(hasFeedback ? { hasFeedback: true } : {}),
    ...(feedbackCount !== undefined ? { feedbackCount } : {}),
    ...(reviewSummary && { reviewSummary }),
    ...(recordFeedback && { recordFeedback }),
  };
}

export async function readAuditStatement(
  access: WorkspaceAccess, engagementId: string, statement: Statement, before: string | null, acceptedBefore: number, signal: AbortSignal,
) {
  const query = before === null ? "" : `?${new URLSearchParams({ before })}`;
  const response = await fetch(`/api/audit-engagements/${encodeURIComponent(engagementId)}/applicability-statement${query}`, {
    cache: "no-store", credentials: "same-origin", mode: "same-origin", redirect: "error", signal,
  });
  if (!response.ok) throw await parseErrorResponse(response);
  const text = await response.text();
  let payload: unknown;
  try {
    payload = JSON.parse(text);
  } catch {
    throw new ControlScopeError();
  }
  if (response.status !== 200 || !isRecord(payload) || !isMember(payload.access) || !sameMemberScope(payload.access, access)) {
    throw new ControlScopeError();
  }
  return decodeStatementControlPage(payload, statement, before, acceptedBefore);
}

export async function readAuditManualEvidence(
  engagementId: string,
  { controlId, manualEvidenceId }: ManualEvidenceSelection,
  signal: AbortSignal,
): Promise<AuditManualEvidence> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/controls/${encodeURIComponent(controlId)}/manual-evidence/${encodeURIComponent(manualEvidenceId)}`;
  const payload = await fetchJson(path, { method: "GET", signal });
  if (!isRecord(payload) || !isMember(payload.access) || !isManualEvidence(payload.evidence)
    || payload.evidence.id !== manualEvidenceId) {
    throw new Error("Invalid pinned manual evidence");
  }
  return { access: payload.access, evidence: payload.evidence };
}

export async function revokeAuditEngagement(
  id: string,
  actor: EngagementActor,
  signal?: AbortSignal,
): Promise<AuditEngagement> {
  const payload = await fetchJson(`/api/audit-engagements/${encodeURIComponent(id)}/revoke`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(actor),
    signal,
  });
  if (!isAuditEngagement(payload)) {
    throw new Error("Invalid revoked audit engagement");
  }
  return payload;
}

export async function readAuditCheckRevision(
  engagementId: string,
  checkId: string,
  digest: string,
  signal?: AbortSignal,
): Promise<AuditCheckEvidence> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/checks/${encodeURIComponent(checkId)}/revisions/${encodeURIComponent(digest)}`;
  const payload = await fetchJson(path, { method: "GET", signal });
  if (!isRecord(payload)
    || !isMember(payload.access)
    || typeof payload.evidenceRevisionDigest !== "string"
    || !isRecord(payload.evidence) || payload.evidence.id !== checkId
    || (payload.captureDigest !== undefined && payload.captureDigest !== null && typeof payload.captureDigest !== "string")
    || (payload.redacted !== undefined && typeof payload.redacted !== "boolean")
    || (payload.redaction !== undefined && payload.redaction !== null && !isRedactionSummary(payload.redaction))
    || payload.exception === undefined || payload.basis === undefined || payload.coveredBy === undefined) {
    throw new Error("Invalid pinned check evidence");
  }
  const redacted = payload.redacted === true;
  const redaction: RedactionSummary | null = isRedactionSummary(payload.redaction) ? payload.redaction : null;
  const digestMatches = redacted
    ? (redaction !== null && redaction.originalDigest === digest && payload.evidenceRevisionDigest === redaction.redactedDigest)
    : payload.evidenceRevisionDigest === digest;
  if (!digestMatches) {
    throw new Error("Invalid pinned check evidence");
  }
  let exception: AuditCheckEvidence["exception"];
  let coveredBy: AuditCheckEvidence["coveredBy"];
  let basis: AuditCheckEvidence["basis"];
  try {
    exception = decodeException(payload.exception);
    coveredBy = decodeCoveringException(payload.coveredBy);
    basis = decodeCheckBasis(payload.basis);
  } catch {
    throw new Error("Invalid pinned check evidence");
  }
  return {
    access: payload.access,
    evidenceRevisionDigest: payload.evidenceRevisionDigest,
    captureDigest: payload.captureDigest ?? null,
    evidence: payload.evidence,
    exception,
    coveredBy,
    basis,
    ...(redacted ? { redacted: true } : {}),
    ...(redaction ? { redaction } : {}),
  };
}

export async function readAuditExternalReport(
  engagementId: string,
  findingId: string,
  reportId: string,
  signal?: AbortSignal,
): Promise<AuditReportEvidence> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/findings/${encodeURIComponent(findingId)}/reports/${encodeURIComponent(reportId)}`;
  const payload = await fetchJson(path, { method: "GET", signal });
  if (!isRecord(payload) || !isMember(payload.access) || !isExternalReport(payload.report)) {
    throw new Error("Invalid pinned external report");
  }
  return {
    access: payload.access,
    report: payload.report,
  };
}

function decodeFollowUpStates(value: unknown): Record<string, FollowUpTurnState> {
  if (!isRecord(value)) throw new Error("Invalid audit engagement feedback page");
  const decoded: Record<string, FollowUpTurnState> = {};
  for (const [id, state] of Object.entries(value)) {
    if (!isNonEmptyString(id) || !isFollowUpTurnState(state)) {
      throw new Error("Invalid audit engagement feedback page");
    }
    decoded[id] = state;
  }
  return decoded;
}

function decodeRecordFeedback(value: unknown): RecordFeedback {
  if (!isRecord(value) || !Array.isArray(value.entries) || !value.entries.every(isAuditFeedbackEvent)) {
    throw new ControlScopeError();
  }
  return { entries: value.entries, followUpStates: decodeFollowUpStates(value.followUpStates) };
}

export async function listAuditEngagementFeedback(
  engagementId: string,
  before?: string,
  signal?: AbortSignal,
): Promise<AuditFeedbackPage> {
  const base = `/api/audit-engagements/${encodeURIComponent(engagementId)}/feedback`;
  const path = before ? `${base}?${new URLSearchParams({ before })}` : base;
  const payload = await fetchJson(path, { method: "GET", signal });
  if (!isRecord(payload)
    || !isMember(payload.access)
    || !Array.isArray(payload.entries)
    || !payload.entries.every(isAuditFeedbackEvent)
    || (payload.nextBefore !== undefined && payload.nextBefore !== null && !isNonEmptyString(payload.nextBefore))) {
    throw new Error("Invalid audit engagement feedback page");
  }
  let followUpStates: Record<string, FollowUpTurnState> | undefined;
  if (payload.followUpStates !== undefined) {
    followUpStates = decodeFollowUpStates(payload.followUpStates);
  }
  return {
    access: payload.access,
    entries: payload.entries,
    nextBefore: payload.nextBefore ?? null,
    ...(followUpStates ? { followUpStates } : {}),
  };
}

export async function getAuditEngagementFollowUp(
  engagementId: string,
  followUpId: string,
  before?: string,
  signal?: AbortSignal,
): Promise<AuditFeedbackThread> {
  const base = `/api/audit-engagements/${encodeURIComponent(engagementId)}/feedback/${encodeURIComponent(followUpId)}`;
  const path = before ? `${base}?${new URLSearchParams({ before })}` : base;
  const payload = await fetchJson(path, { method: "GET", signal });
  if (!isRecord(payload)
    || !isMember(payload.access)
    || !isAuditFeedbackEvent(payload.followUp)
    || typeof payload.resolved !== "boolean"
    || (payload.answered !== undefined && typeof payload.answered !== "boolean")
    || (payload.turnState !== undefined && !isFollowUpTurnState(payload.turnState))
    || !Array.isArray(payload.entries)
    || !payload.entries.every(isAuditFeedbackEvent)
    || (payload.nextBefore !== undefined && payload.nextBefore !== null && !isNonEmptyString(payload.nextBefore))) {
    throw new Error("Invalid audit engagement follow-up thread");
  }
  const answered = payload.answered ?? payload.entries.some((entry) => entry.kind === "response");
  const turnState: FollowUpTurnState = payload.turnState
    ?? (payload.resolved ? "resolved" : answered ? "waiting_on_reviewer" : "waiting_on_operator");
  return {
    access: payload.access,
    followUp: payload.followUp,
    resolved: payload.resolved,
    answered,
    turnState,
    entries: payload.entries,
    nextBefore: payload.nextBefore ?? null,
  };
}

export async function recordAuditEngagementFeedback(
  engagementId: string,
  input: WriteAuditFeedback,
  signal?: AbortSignal,
): Promise<AuditFeedbackEvent> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/feedback`;
  const payload = await fetchJson(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
    signal,
  });
  if (!isAuditFeedbackEvent(payload)) {
    throw new Error("Invalid audit feedback event");
  }
  return payload;
}

/** Operator-only: resolves a workspace check's current `evidenceRevisionDigest`. */
export async function loadOperatorCheckReview(
  checkId: string,
  signal?: AbortSignal,
): Promise<ReviewResponse> {
  const payload = await fetchJson(`/api/checks/${encodeURIComponent(checkId)}/review`, {
    method: "GET",
    signal,
  });
  if (!isRecord(payload)
    || !isNonEmptyString(payload.workspaceId)
    || !isNonEmptyString(payload.memberId)
    || !isRole(payload.role)
    || payload.checkId !== checkId
    || typeof payload.evidenceRevisionDigest !== "string" || !isValidSha256(payload.evidenceRevisionDigest)) {
    throw new Error("Invalid check review response");
  }
  return payload as ReviewResponse;
}

/** Reads a pinned policy revision attached to an engagement, including full approved text, digest and approval record. */
export async function fetchEngagementPolicy(
  access: WorkspaceAccess,
  engagementId: string,
  policyId: string,
  revision: number,
  signal?: AbortSignal,
): Promise<AuditEngagementPolicyResponse> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/policies/${encodeURIComponent(policyId)}/revisions/${revision}`;
  const payload = await fetchJson(path, { method: "GET", signal });
  if (!isRecord(payload) || !isMember(payload.access)) {
    throw new Error("Invalid pinned policy detail");
  }
  if (!sameAccess(payload.access, access)) {
    throw new ControlScopeError();
  }
  if (!isSelectedPolicyDetail(payload.policy)
    || payload.policy.policyId !== policyId
    || payload.policy.revision !== revision) {
    throw new Error("Invalid pinned policy detail");
  }
  return { access: payload.access, policy: payload.policy };
}

/** Reads a frozen dated policy acknowledgement roster attached to an engagement. */
export async function fetchEngagementPolicyRoster(
  access: WorkspaceAccess,
  engagementId: string,
  rosterId: string,
  signal?: AbortSignal,
): Promise<AuditEngagementPolicyRosterResponse> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/policy-rosters/${encodeURIComponent(rosterId)}`;
  const payload = await fetchJson(path, { method: "GET", signal });
  if (!isRecord(payload) || !isMember(payload.access)) {
    throw new Error("Invalid pinned policy roster");
  }
  if (!sameAccess(payload.access, access)) {
    throw new ControlScopeError();
  }
  if (!isSelectedPolicyRosterDetail(payload.roster) || payload.roster.id !== rosterId) {
    throw new Error("Invalid pinned policy roster");
  }
  return { access: payload.access, roster: payload.roster };
}

function attachmentFilename(header: string | null, fallback: string): string {
  if (!header) return fallback;
  const match = /filename="([^"]+)"/i.exec(header);
  return match?.[1]?.trim() || fallback;
}

/** Downloads a deterministic CSV or JSON export of a frozen engagement policy acknowledgement roster. */
export async function exportEngagementPolicyRoster(
  engagementId: string,
  rosterId: string,
  format: "csv" | "json",
  signal?: AbortSignal,
): Promise<{ blob: Blob; filename: string }> {
  const query = new URLSearchParams({ format });
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/policy-rosters/${encodeURIComponent(rosterId)}/export?${query}`;
  const response = await fetch(path, { method: "GET", cache: "no-store", signal });
  if (!response.ok) {
    throw await parseErrorResponse(response);
  }
  const fallback = `policy-roster-${rosterId}.${format}`;
  const filename = attachmentFilename(response.headers.get("content-disposition"), fallback);
  return { blob: await response.blob(), filename };
}

/** Operator-only: reads a policy's timeline for an as-of date or inclusive UTC period when selecting frozen versions. */
export async function fetchPolicyTimeline(
  access: WorkspaceAccess,
  policyId: string,
  query: { asOf?: string; from?: string; to?: string },
  signal?: AbortSignal,
): Promise<PolicyTimelineResponse> {
  const params = new URLSearchParams();
  if (query.asOf) {
    params.set("asOf", query.asOf);
  } else if (query.from && query.to) {
    params.set("from", query.from);
    params.set("to", query.to);
  }
  const suffix = params.toString() ? `?${params}` : "";
  const path = `/api/program/policies/${encodeURIComponent(policyId)}/timeline${suffix}`;
  const payload = await fetchJson(path, { method: "GET", signal });
  if (!isRecord(payload) || !isMember(payload.access)) {
    throw new Error("Invalid policy timeline");
  }
  if (!sameAccess(payload.access, access)) {
    throw new ControlScopeError();
  }
  const { policyId: rawPolicyId, query: rawQuery, inForceRevisions, versions } = payload;
  if (rawPolicyId !== policyId || !isRecord(rawQuery)) {
    throw new Error("Invalid policy timeline");
  }
  const { asOf, from, to } = rawQuery;
  if ((asOf !== null && !isValidIsoDate(asOf))
    || (from !== null && !isValidIsoDate(from))
    || (to !== null && !isValidIsoDate(to))
    || !Array.isArray(inForceRevisions)
    || !inForceRevisions.every(isPositiveSafeInteger)
    || !Array.isArray(versions)
    || !versions.every(isPolicyTimelineVersion)) {
    throw new Error("Invalid policy timeline");
  }
  return {
    access: payload.access,
    policyId: rawPolicyId,
    query: { asOf, from, to },
    inForceRevisions,
    versions,
  };
}

/** Operator-only: previews a point-in-time acknowledgement roster for a published policy revision before freezing it. */
export async function fetchPolicyRosterPreview(
  access: WorkspaceAccess,
  policyId: string,
  revision: number,
  asOf: string,
  signal?: AbortSignal,
): Promise<PolicyRosterResponse> {
  const params = new URLSearchParams({ asOf });
  const path = `/api/program/policies/${encodeURIComponent(policyId)}/revisions/${revision}/roster?${params}`;
  const payload = await fetchJson(path, { method: "GET", signal });
  if (!isRecord(payload) || !isMember(payload.access)) {
    throw new Error("Invalid policy roster preview");
  }
  if (!sameAccess(payload.access, access)) {
    throw new ControlScopeError();
  }
  const {
    policyId: rawPolicyId,
    policyTitle,
    revision: rawRevision,
    revisionDigest,
    effectiveFrom,
    supersededOn,
    asOfOn,
    roundId,
    roundNumber,
    rosterDigest,
    counts,
    rows,
  } = payload;
  if (rawPolicyId !== policyId
    || !isNonEmptyString(policyTitle)
    || rawRevision !== revision
    || typeof revisionDigest !== "string" || !isValidSha256(revisionDigest)
    || !isValidIsoDate(effectiveFrom)
    || (supersededOn !== null && !isValidIsoDate(supersededOn))
    || !isValidIsoDate(asOfOn)
    || (roundId !== null && !isProgramRecordId(roundId))
    || (roundNumber !== null && !isPositiveSafeInteger(roundNumber))
    || typeof rosterDigest !== "string" || !isValidSha256(rosterDigest)
    || !isPolicyRosterCounts(counts)
    || !Array.isArray(rows) || !rows.every(isPolicyRosterRow)) {
    throw new Error("Invalid policy roster preview");
  }
  return {
    access: payload.access,
    policyId: rawPolicyId,
    policyTitle,
    revision: rawRevision,
    revisionDigest,
    effectiveFrom,
    supersededOn,
    asOfOn,
    roundId,
    roundNumber,
    rosterDigest,
    counts,
    rows,
  };
}
