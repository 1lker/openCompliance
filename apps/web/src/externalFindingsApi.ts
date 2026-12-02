import { ApiError } from "./api";
import type { components } from "./generated/schema";

export type Finding = components["schemas"]["Finding"];
export type FindingDetails = components["schemas"]["FindingDetails"];
export type FindingPage = components["schemas"]["FindingPage"];
export type CreateFinding = components["schemas"]["CreateFinding"];
export type RecordReport = components["schemas"]["RecordReport"];
export type Report = components["schemas"]["Report"];
export type ReportOutcome = components["schemas"]["ReportOutcome"];

export type RetestOutcome = Exclude<ReportOutcome, "finding_confirmed">;

export class ExternalFindingApiError extends ApiError {
  readonly reason?: string;

  constructor(status: number, reason?: string) {
    super(status);
    this.name = "ExternalFindingApiError";
    this.reason = reason;
  }
}

const VALID_ID_PATTERN = /^[a-z0-9_-]{1,64}$/;
const DOCUMENT_REFERENCE_PATTERN = /^[A-Za-z0-9._-]{1,160}$/;
const DOCUMENT_DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/;
const ISO_DATE_PATTERN = /^(\d{4})-(\d{2})-(\d{2})$/;

export function isValidId(value: string): boolean {
  return VALID_ID_PATTERN.test(value);
}

export function isValidDocumentReference(value: string): boolean {
  return DOCUMENT_REFERENCE_PATTERN.test(value);
}

export function isValidDocumentDigest(value: string): boolean {
  return DOCUMENT_DIGEST_PATTERN.test(value);
}

export function isValidIsoDate(value: string): boolean {
  const match = ISO_DATE_PATTERN.exec(value);
  if (!match) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  if (year < 1 || year > 9999 || month < 1 || month > 12 || day < 1 || day > 31) {
    return false;
  }
  const check = new Date(Date.UTC(year, month - 1, day));
  check.setUTCFullYear(year);
  return check.getUTCFullYear() === year
    && check.getUTCMonth() === month - 1
    && check.getUTCDate() === day;
}

export function codePointLength(value: string): number {
  return [...value].length;
}

export function createRequestId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return `req-${crypto.randomUUID().toLowerCase()}`;
  }
  const randomPart = Math.random().toString(36).slice(2, 12);
  return `req-${Date.now().toString(36)}-${randomPart}`.replace(/[^a-z0-9_-]/g, "");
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

export function isReportOutcome(value: unknown): value is ReportOutcome {
  return value === "finding_confirmed"
    || value === "resolved"
    || value === "still_open"
    || value === "inconclusive";
}

function isFinding(value: unknown): value is Finding {
  return isRecord(value)
    && isNonEmptyString(value.id)
    && isNonEmptyString(value.workspaceId)
    && isNonEmptyString(value.title)
    && isNonEmptyString(value.scope)
    && isNonEmptyString(value.createdByMemberId)
    && isNonEmptyString(value.testerMemberId)
    && isNonEmptyString(value.remediationOwnerMemberId)
    && isTimestamp(value.createdAt);
}

function isReport(value: unknown): value is Report {
  return isRecord(value)
    && isNonEmptyString(value.id)
    && isNonEmptyString(value.findingId)
    && typeof value.revisionNumber === "number"
    && Number.isInteger(value.revisionNumber)
    && value.revisionNumber >= 1
    && isNonEmptyString(value.recordedByMemberId)
    && typeof value.assessedOn === "string"
    && isValidIsoDate(value.assessedOn)
    && isTimestamp(value.recordedAt)
    && isNonEmptyString(value.documentReference)
    && isNonEmptyString(value.documentDigest)
    && isNonEmptyString(value.summary)
    && isReportOutcome(value.outcome);
}

function isFindingPage(value: unknown): value is FindingPage {
  return isRecord(value)
    && Array.isArray(value.findings)
    && value.findings.every(isFinding)
    && (value.nextAfter == null || isNonEmptyString(value.nextAfter));
}

function hasFindingDetailsFields(value: Record<string, unknown>): boolean {
  return Array.isArray(value.reports)
    && value.reports.every(isReport)
    && (value.nextBeforeRevision == null
      || (typeof value.nextBeforeRevision === "number"
        && Number.isInteger(value.nextBeforeRevision)
        && value.nextBeforeRevision >= 1));
}

function isFindingDetails(value: unknown): value is FindingDetails {
  return isFinding(value) && hasFindingDetailsFields(value as Record<string, unknown>);
}

async function readErrorReason(response: Response): Promise<string | undefined> {
  try {
    const body: unknown = await response.json();
    if (isRecord(body) && typeof body.error === "string" && body.error.length > 0) {
      return body.error;
    }
  } catch {
    // Non-JSON or empty error responses fall back to HTTP status handling.
  }
  return undefined;
}

export async function listExternalFindings(after?: string, signal?: AbortSignal): Promise<FindingPage> {
  const path = after
    ? `/api/external-findings?${new URLSearchParams({ after })}`
    : "/api/external-findings";
  const response = await fetch(path, { signal, cache: "no-store" });
  if (!response.ok) {
    throw new ExternalFindingApiError(response.status, await readErrorReason(response));
  }
  const payload: unknown = await response.json();
  if (!isFindingPage(payload)) {
    throw new Error("Invalid external findings page response");
  }
  return payload;
}

export async function createExternalFinding(input: CreateFinding, signal?: AbortSignal): Promise<Finding> {
  const response = await fetch("/api/external-findings", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    body: JSON.stringify(input),
    signal,
  });
  if (!response.ok) {
    throw new ExternalFindingApiError(response.status, await readErrorReason(response));
  }
  const payload: unknown = await response.json();
  if (!isFinding(payload)) {
    throw new Error("Invalid external finding response");
  }
  return payload;
}

export async function getExternalFinding(
  id: string,
  beforeRevision?: number,
  signal?: AbortSignal,
): Promise<FindingDetails> {
  const query = beforeRevision !== undefined
    ? `?${new URLSearchParams({ beforeRevision: String(beforeRevision) })}`
    : "";
  const response = await fetch(`/api/external-findings/${encodeURIComponent(id)}${query}`, {
    signal,
    cache: "no-store",
  });
  if (!response.ok) {
    throw new ExternalFindingApiError(response.status, await readErrorReason(response));
  }
  const payload: unknown = await response.json();
  if (!isFindingDetails(payload)) {
    throw new Error("Invalid external finding details response");
  }
  return payload;
}

export async function recordExternalFindingReport(
  findingId: string,
  input: RecordReport,
  signal?: AbortSignal,
): Promise<Report> {
  const response = await fetch(`/api/external-findings/${encodeURIComponent(findingId)}/reports`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    body: JSON.stringify(input),
    signal,
  });
  if (!response.ok) {
    throw new ExternalFindingApiError(response.status, await readErrorReason(response));
  }
  const payload: unknown = await response.json();
  if (!isReport(payload)) {
    throw new Error("Invalid external finding report response");
  }
  return payload;
}
