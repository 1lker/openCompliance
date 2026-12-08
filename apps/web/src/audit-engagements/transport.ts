import { isNonNegativeSafeInteger, type WorkspaceAccess } from "../api";
import { decodeStatement, decodeStatementControlPage, type Statement } from "../applicability-statements/transport";
import { decodeCoveringException, decodeException } from "../check-exceptions/transport";
import { decodeProwlerEvidence } from "../controls/prowlerEvidenceTransport";
import { isProgramRecordId, isScopeDay } from "../program-scope/transport";
import { isManualEvidence } from "../controls/manualEvidenceTransport";
import { ControlScopeError } from "../controls/transport";
import {
  decodeSelectedInternalAudit,
  decodeSelectedManagementReview,
  decodeSelectedNonconformity,
} from "../internal-audits/transport";
import { decodeSavedWindowSample } from "./githubWindowTransport";
import {
  decodeIso27001SoaHeader,
  decodeRiskSnapshotHeader,
} from "./iso27001Transport";
import { decodeSelectedRisks } from "./riskTransport";
import type { EngagementScopeEntry, SelectedPolicy } from "./assurance";
import {
  isAuditEngagement,
  isAuditFeedbackEvent,
  isPinnedSelection,
  isEngagementReviewer,
  isExternalFinding,
  isExternalReport,
  isMember,
  isNonEmptyString,
  isRecord,
  isRecordPeriod,
  isRole,
  isValidSha256,
  prowlerRecordKey,
  sameAccess,
} from "./helpers";
import {
  EngagementApiError,
  type AuditCheckEvidence,
  type AuditEngagement,
  type AuditEngagementDetail,
  type AuditEngagementPage,
  type AuditManualEvidence,
  type AuditFeedbackEvent,
  type AuditFeedbackPage,
  type AuditFeedbackThread,
  type AuditReportEvidence,
  type CreateAuditEngagement,
  type EngagementActor,
  type ExternalFindingDetails,
  type ExternalFindingPage,
  type ManualEvidenceSelection,
  type PinnedManualEvidenceSelection,
  type RecordPeriod,
  type SelectedDocumentVersion,
  type ReviewResponse,
  type ReviewSummary,
  type WriteAuditFeedback,
} from "./types";

function isSelectedDocumentVersion(value: unknown): value is SelectedDocumentVersion {
  const id = /^[1-9][0-9]*$/;
  return isRecord(value)
    && typeof value.documentId === "string" && id.test(value.documentId)
    && typeof value.controlId === "string" && id.test(value.controlId)
    && typeof value.pinId === "string" && id.test(value.pinId)
    && typeof value.version === "number" && Number.isSafeInteger(value.version) && value.version > 0
    && typeof value.documentTitle === "string" && typeof value.fileName === "string"
    && typeof value.digest === "string" && isValidSha256(value.digest)
    && typeof value.evidenceOn === "string" && typeof value.uploadedAt === "string"
    && (value.uploadedThrough === undefined || (typeof value.uploadedThrough === "string" && value.uploadedThrough.trim() !== ""))
    && (value.withdrawnAt === null || typeof value.withdrawnAt === "string");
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

function isSelectedPolicy(value: unknown): value is SelectedPolicy {
  return isRecord(value)
    && typeof value.policyId === "string" && /^[1-9][0-9]*$/.test(value.policyId)
    && typeof value.revision === "number" && Number.isSafeInteger(value.revision) && value.revision > 0
    && isNonEmptyString(value.title) && typeof value.effectiveFrom === "string";
}

export function auditDocumentDownloadHref(engagementId: string, { documentId, version }: SelectedDocumentVersion): string {
  return `/api/audit-engagements/${encodeURIComponent(engagementId)}/documents/${encodeURIComponent(documentId)}/versions/${version}/download`;
}

export async function withdrawAuditDocumentVersion(
  engagementId: string,
  { documentId, version }: SelectedDocumentVersion,
  actor: EngagementActor,
  signal?: AbortSignal,
): Promise<SelectedDocumentVersion> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/documents/${encodeURIComponent(documentId)}/versions/${version}/withdraw`;
  const payload = await fetchJson(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(actor),
    signal,
  });
  if (!isRecord(payload) || !isSelectedDocumentVersion(payload.selection) || payload.selection.withdrawnAt === null) {
    throw new Error("Invalid withdrawn document version");
  }
  return payload.selection;
}

function isPinnedManualEvidence(value: unknown): value is PinnedManualEvidenceSelection {
  const id = /^[1-9][0-9]*$/;
  return isRecord(value)
    && typeof value.controlId === "string" && id.test(value.controlId)
    && typeof value.manualEvidenceId === "string" && id.test(value.manualEvidenceId)
    && typeof value.title === "string" && typeof value.controlTitle === "string"
    && typeof value.controlRevision === "number" && Number.isSafeInteger(value.controlRevision) && value.controlRevision > 0;
}

type InScopeDates = NonNullable<EngagementScopeEntry["inScope"]>[number];

function isInScopeDates(value: unknown): value is InScopeDates {
  return isRecord(value) && isScopeDay(value.inScopeFrom) && (value.retiredOn === null || isScopeDay(value.retiredOn));
}

/** A refused scope entry: its ID, name and every stretch of days it is in scope. */
function isRefusedScopeEntry(value: unknown): value is EngagementScopeEntry {
  return isRecord(value) && isProgramRecordId(value.id) && typeof value.kind === "string"
    && typeof value.name === "string" && value.name.length > 0
    && (value.inScope === undefined || (Array.isArray(value.inScope) && value.inScope.every(isInScopeDates)));
}

export async function parseErrorResponse(response: Response): Promise<EngagementApiError> {
  let code: string | undefined;
  let refused: RecordPeriod[] = [];
  let refusedScopeEntries: EngagementScopeEntry[] = [];
  try {
    const body: unknown = await response.json();
    if (isRecord(body) && typeof body.error === "string") {
      code = body.error;
    }
    if (isRecord(body) && Array.isArray(body.refused)) {
      refused = body.refused.filter(isRecordPeriod);
    }
    if (isRecord(body) && Array.isArray(body.scopeEntries)) {
      refusedScopeEntries = body.scopeEntries.filter(isRefusedScopeEntry);
    }
  } catch {
    // Response may have no JSON body.
  }
  return new EngagementApiError(response.status, code, refused, refusedScopeEntries);
}

export async function fetchJson(path: string, init: RequestInit): Promise<unknown> {
  const response = await fetch(path, { ...init, cache: "no-store" });
  if (!response.ok) {
    throw await parseErrorResponse(response);
  }
  return response.json();
}

export async function listAuditEngagements(
  after?: string,
  signal?: AbortSignal,
): Promise<AuditEngagementPage> {
  const path = after
    ? `/api/audit-engagements?${new URLSearchParams({ after })}`
    : "/api/audit-engagements";
  const payload = await fetchJson(path, { method: "GET", signal });
  if (!isRecord(payload)
    || !isMember(payload.access)
    || !Array.isArray(payload.engagements)
    || !payload.engagements.every(isAuditEngagement)
    || (payload.nextAfter !== undefined && payload.nextAfter !== null && !isNonEmptyString(payload.nextAfter))) {
    throw new Error("Invalid audit engagements page");
  }
  return {
    access: payload.access,
    engagements: payload.engagements,
    nextAfter: payload.nextAfter ?? null,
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
        || payload.selections.length + payload.manualEvidenceSelections.length > 50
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
  const vendorIds = payload.vendorIds;
  if (vendorIds !== undefined && (!Array.isArray(vendorIds) || !vendorIds.every(isProgramRecordId))) {
    throw new Error("Invalid audit engagement detail");
  }
  const risks = decodeSelectedRisks(payload.risks);
  const internalAudits = decodeSelectedGovernanceList(payload.internalAudits, decodeSelectedInternalAudit);
  const managementReviews = decodeSelectedGovernanceList(payload.managementReviews, decodeSelectedManagementReview);
  const nonconformities = decodeSelectedGovernanceList(payload.nonconformities, decodeSelectedNonconformity);
  const iso27001Soa = payload.iso27001Soa == null ? undefined : decodeIso27001SoaHeader(payload.iso27001Soa);
  const riskSnapshots = decodeSelectedGovernanceList(payload.riskSnapshots, decodeRiskSnapshotHeader);
  const reviewSummary = payload.reviewSummary;
  if (reviewSummary !== undefined && (!isRecord(reviewSummary)
    || ![reviewSummary.accepted, reviewSummary.flagged, reviewSummary.waitingForReview].every(isNonNegativeSafeInteger))) {
    throw new Error("Invalid audit engagement detail");
  }
  const selectedProwler = payload.prowlerEvidence;
  if (selectedProwler !== undefined && !Array.isArray(selectedProwler)) throw new ControlScopeError();
  if (payload.selections.length + (payload.manualEvidenceSelections?.length ?? 0) + (selectedProwler?.length ?? 0)
    + Number(payload.applicabilityStatement != null) + Number(Boolean(githubWindowSample))
    + Number(iso27001Soa !== undefined) + riskSnapshots.length
    + (documentVersions?.length ?? 0) > 50) throw new ControlScopeError();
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
    ...(documentVersions?.length ? { documentVersions } : {}),
    ...(policies?.length ? { policies } : {}),
    ...(vendorIds?.length ? { vendorIds } : {}),
    ...(risks.length ? { risks } : {}),
    ...(internalAudits.length ? { internalAudits } : {}),
    ...(managementReviews.length ? { managementReviews } : {}),
    ...(nonconformities.length ? { nonconformities } : {}),
    ...(reviewSummary && { reviewSummary: reviewSummary as ReviewSummary }),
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
  if (response.status !== 200 || !isRecord(payload) || !isMember(payload.access) || !sameAccess(payload.access, access)) {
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
    || payload.evidenceRevisionDigest !== digest
    || !isRecord(payload.evidence) || payload.evidence.id !== checkId
    || (payload.captureDigest !== undefined && payload.captureDigest !== null && typeof payload.captureDigest !== "string")
    || payload.exception === undefined || payload.coveredBy === undefined) {
    throw new Error("Invalid pinned check evidence");
  }
  let exception: AuditCheckEvidence["exception"];
  let coveredBy: AuditCheckEvidence["coveredBy"];
  try {
    exception = decodeException(payload.exception);
    coveredBy = decodeCoveringException(payload.coveredBy);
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
  return {
    access: payload.access,
    entries: payload.entries,
    nextBefore: payload.nextBefore ?? null,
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
    || !Array.isArray(payload.entries)
    || !payload.entries.every(isAuditFeedbackEvent)
    || (payload.nextBefore !== undefined && payload.nextBefore !== null && !isNonEmptyString(payload.nextBefore))) {
    throw new Error("Invalid audit engagement follow-up thread");
  }
  return {
    access: payload.access,
    followUp: payload.followUp,
    resolved: payload.resolved,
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

/** Operator-only: lists external findings for engagement selection. */
export async function listOperatorExternalFindings(
  after?: string,
  signal?: AbortSignal,
): Promise<ExternalFindingPage> {
  const path = after
    ? `/api/external-findings?${new URLSearchParams({ after })}`
    : "/api/external-findings";
  const payload = await fetchJson(path, { method: "GET", signal });
  if (!isRecord(payload)
    || !Array.isArray(payload.findings)
    || !payload.findings.every(isExternalFinding)
    || (payload.nextAfter !== undefined && payload.nextAfter !== null && !isNonEmptyString(payload.nextAfter))) {
    throw new Error("Invalid external findings page");
  }
  return {
    findings: payload.findings,
    nextAfter: payload.nextAfter ?? null,
  };
}

/** Operator-only: loads a finding and its dated reports for engagement selection. */
export async function getOperatorExternalFinding(
  findingId: string,
  beforeRevision?: number,
  signal?: AbortSignal,
): Promise<ExternalFindingDetails> {
  const base = `/api/external-findings/${encodeURIComponent(findingId)}`;
  const path = beforeRevision !== undefined
    ? `${base}?${new URLSearchParams({ beforeRevision: String(beforeRevision) })}`
    : base;
  const payload = await fetchJson(path, { method: "GET", signal });
  if (!isExternalFinding(payload)
    || !isRecord(payload)
    || !("reports" in payload)
    || !Array.isArray(payload.reports)
    || !payload.reports.every(isExternalReport)
    || ("nextBeforeRevision" in payload
      && payload.nextBeforeRevision !== undefined
      && payload.nextBeforeRevision !== null
      && typeof payload.nextBeforeRevision !== "number")) {
    throw new Error("Invalid external finding details");
  }
  const nextBeforeRevision = "nextBeforeRevision" in payload && typeof payload.nextBeforeRevision === "number"
    ? payload.nextBeforeRevision
    : null;
  return {
    ...payload,
    reports: payload.reports,
    nextBeforeRevision,
    reportFileLimits: null,
  };
}

export {
  getAuditEngagementIso27001Soa,
  getAuditEngagementRiskSnapshot,
  listApprovedIso27001SoaVersions,
  listRiskAssessmentSnapshots,
  removeEngagementIso27001Soa,
  removeEngagementRiskSnapshot,
  selectEngagementIso27001Soa,
  selectEngagementRiskSnapshot,
} from "./iso27001Transport";
