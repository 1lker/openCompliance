import { ApiError, type Check, type Observation, type WorkspaceAccess } from "./api";
import type { components, paths } from "./generated/schema";

export type AuditEngagement = components["schemas"]["AuditEngagement"];
export type AuditEngagementPage =
  paths["/api/audit-engagements"]["get"]["responses"][200]["content"]["application/json"];
export type AuditEngagementDetail =
  paths["/api/audit-engagements/{id}"]["get"]["responses"][200]["content"]["application/json"];
export type AuditSelection = components["schemas"]["AuditSelection"];
export type CreateAuditEngagement =
  paths["/api/audit-engagements"]["post"]["requestBody"]["content"]["application/json"];
export type EngagementActor = components["schemas"]["EngagementActor"];
export type AuditCheckEvidence =
  paths["/api/audit-engagements/{id}/checks/{check_id}/revisions/{digest}"]["get"]["responses"][200]["content"]["application/json"];
export type AuditReportEvidence =
  paths["/api/audit-engagements/{id}/findings/{finding_id}/reports/{report_id}"]["get"]["responses"][200]["content"]["application/json"];
export type AuditFeedbackEvent = components["schemas"]["AuditFeedbackEvent"];
export type AuditFeedbackKind = components["schemas"]["AuditFeedbackKind"];
export type AuditFeedbackPage =
  paths["/api/audit-engagements/{id}/feedback"]["get"]["responses"][200]["content"]["application/json"];
export type AuditFeedbackThread =
  paths["/api/audit-engagements/{id}/feedback/{follow_up_id}"]["get"]["responses"][200]["content"]["application/json"];
export type WriteAuditFeedback =
  paths["/api/audit-engagements/{id}/feedback"]["post"]["requestBody"]["content"]["application/json"];
export type AuditFeedbackAction = components["schemas"]["AuditFeedbackAction"];
export type RecordedDisposition = components["schemas"]["RecordedDisposition"];
export type ExternalFinding = components["schemas"]["Finding"];
export type ExternalFindingPage =
  paths["/api/external-findings"]["get"]["responses"][200]["content"]["application/json"];
export type ExternalFindingDetails =
  paths["/api/external-findings/{id}"]["get"]["responses"][200]["content"]["application/json"];
export type ExternalReport = components["schemas"]["Report"];
export type ReportOutcome = components["schemas"]["ReportOutcome"];
export type ReviewResponse =
  paths["/api/checks/{id}/review"]["get"]["responses"][200]["content"]["application/json"];

const VALID_ID_PATTERN = /^[a-z0-9_-]{1,64}$/;
const SHA256_PATTERN = /^sha256:[0-9a-f]{64}$/;
const ISO_DATE_PATTERN = /^(\d{4})-(\d{2})-(\d{2})$/;

/** API failure preserving HTTP status and optional server error code. */
export class EngagementApiError extends ApiError {
  constructor(status: number, readonly code?: string) {
    super(status);
    this.name = "EngagementApiError";
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isRole(value: unknown): value is WorkspaceAccess["role"] {
  return value === "operator" || value === "reviewer" || value === "tester";
}

function isMember(value: unknown): value is WorkspaceAccess {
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

function isAuditSelection(value: unknown): value is AuditSelection {
  if (!isRecord(value)) return false;
  if (value.kind === "check") {
    return isNonEmptyString(value.checkId) && isNonEmptyString(value.evidenceRevisionDigest);
  }
  if (value.kind === "report") {
    return isNonEmptyString(value.findingId) && isNonEmptyString(value.reportId);
  }
  return false;
}

function isAuditEngagement(value: unknown): value is AuditEngagement {
  return isRecord(value)
    && isNonEmptyString(value.id)
    && isNonEmptyString(value.workspaceId)
    && isNonEmptyString(value.title)
    && isNonEmptyString(value.reviewerMemberId)
    && isValidIsoDate(value.periodFrom)
    && isValidIsoDate(value.periodUntil)
    && isNonEmptyString(value.createdByMemberId)
    && isTimestamp(value.createdAt)
    && (value.revokedAt === undefined || value.revokedAt === null || isTimestamp(value.revokedAt))
    && (value.revokedByMemberId === undefined
      || value.revokedByMemberId === null
      || isNonEmptyString(value.revokedByMemberId));
}

function isAuditFeedbackEvent(value: unknown): value is AuditFeedbackEvent {
  return isRecord(value)
    && isNonEmptyString(value.id)
    && isFeedbackKind(value.kind)
    && isAuditSelection(value.selection)
    && (value.followUpId === undefined || value.followUpId === null || isNonEmptyString(value.followUpId))
    && (value.disposition === undefined || value.disposition === null || isRecordedDisposition(value.disposition))
    && (value.message === undefined || value.message === null || typeof value.message === "string")
    && isNonEmptyString(value.authorMemberId)
    && isRole(value.authorRole)
    && isTimestamp(value.recordedAt);
}

function isExternalReport(value: unknown): value is ExternalReport {
  return isRecord(value)
    && isNonEmptyString(value.id)
    && isNonEmptyString(value.findingId)
    && typeof value.revisionNumber === "number"
    && Number.isInteger(value.revisionNumber)
    && isNonEmptyString(value.recordedByMemberId)
    && isValidIsoDate(value.assessedOn)
    && isTimestamp(value.recordedAt)
    && isNonEmptyString(value.documentReference)
    && isNonEmptyString(value.documentDigest)
    && typeof value.summary === "string"
    && isReportOutcome(value.outcome);
}

function isExternalFinding(value: unknown): value is ExternalFinding {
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

function isCheckStatus(value: unknown): value is Check["status"] {
  return value === "passed" || value === "failed" || value === "insufficient_evidence";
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

/** Generates a `valid_id`-compliant request token (`1..64` chars in `[a-z0-9_-]`). */
export function createRequestId(prefix: string): string {
  const safePrefix = prefix.toLowerCase().replace(/[^a-z0-9_-]/g, "-").slice(0, 16) || "req";
  const token = typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
    ? crypto.randomUUID().toLowerCase()
    : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`;
  return `${safePrefix}-${token}`.slice(0, 64);
}

async function parseErrorResponse(response: Response): Promise<EngagementApiError> {
  let code: string | undefined;
  try {
    const body: unknown = await response.json();
    if (isRecord(body) && typeof body.error === "string") {
      code = body.error;
    }
  } catch {
    // Response may have no JSON body.
  }
  return new EngagementApiError(response.status, code);
}

async function fetchJson(path: string, init: RequestInit): Promise<unknown> {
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
    || !Array.isArray(payload.selections)
    || !payload.selections.every(isAuditSelection)) {
    throw new Error("Invalid audit engagement detail");
  }
  return {
    access: payload.access,
    engagement: payload.engagement,
    selections: payload.selections,
  };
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
    || !isNonEmptyString(payload.evidenceRevisionDigest)
    || !("evidence" in payload)
    || (payload.captureDigest !== undefined && payload.captureDigest !== null && typeof payload.captureDigest !== "string")) {
    throw new Error("Invalid pinned check evidence");
  }
  return {
    access: payload.access,
    evidenceRevisionDigest: payload.evidenceRevisionDigest,
    captureDigest: payload.captureDigest ?? null,
    evidence: payload.evidence,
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

export async function exportAuditHandoff(
  engagementId: string,
  actor: EngagementActor,
  signal?: AbortSignal,
): Promise<Blob> {
  const response = await fetch(`/api/audit-engagements/${encodeURIComponent(engagementId)}/export`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(actor),
    cache: "no-store",
    signal,
  });
  if (!response.ok) {
    throw await parseErrorResponse(response);
  }
  return response.blob();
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
    || !isNonEmptyString(payload.checkId)
    || !isNonEmptyString(payload.evidenceRevisionDigest)) {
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
  };
}
