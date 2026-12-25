import type { WorkspaceAccess } from "../api";
import { declaredContentType } from "../evidence-documents/transport";
import type { components } from "../generated/schema";
import { isPersonOf, peopleOf, type OptionalPeople } from "../people/personRecord";
import { readApiError } from "../shared/apiError";
import { isNonEmptyString, isPositiveSafeInteger, isRecord, isTimestamp } from "../shared/decoders";

export type Finding = OptionalPeople<components["schemas"]["Finding"], "createdBy" | "tester" | "remediationOwner"> & {
  /** Latest recorded report outcome; null/absent while awaiting the original report. */
  latestOutcome?: ReportOutcome | null;
};

export type FindingDetails = Finding & Omit<components["schemas"]["FindingDetails"], keyof components["schemas"]["Finding"] | "reports">
  & { reports: Report[] };
export type FindingPage = Omit<components["schemas"]["FindingPage"], "findings" | "total"> & {
  findings: Finding[];
  total?: number;
};
export type CreateFinding = components["schemas"]["CreateFinding"];
export type UpdateFinding = components["schemas"]["UpdateFinding"];
export type RecordReport = components["schemas"]["RecordReport"];
/** `recordedBy` is absent from older releases, which send only the member ID. */
export type Report = OptionalPeople<components["schemas"]["Report"], "recordedBy">;
export type ReportFile = components["schemas"]["ReportFile"];
export type ReportOutcome = components["schemas"]["ReportOutcome"];
export type RetestOutcome = Exclude<ReportOutcome, "finding_confirmed">;
export type FindingStatusFilter = "awaiting_report" | ReportOutcome;

export interface ListExternalFindingsParams {
  after?: string;
  q?: string;
  status?: readonly FindingStatusFilter[];
}

const ISO_DATE_PATTERN = /^(\d{4})-(\d{2})-(\d{2})$/;

/** Validate an ISO calendar date string (YYYY-MM-DD, years 0001..9999). */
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

function isReportOutcome(value: unknown): value is ReportOutcome {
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
    && isTimestamp(value.createdAt)
    && (value.latestOutcome === undefined || value.latestOutcome === null || isReportOutcome(value.latestOutcome))
    && peopleOf(value, {
      createdBy: "createdByMemberId", tester: "testerMemberId", remediationOwner: "remediationOwnerMemberId",
    }) !== undefined;
}

function isReportFile(value: unknown): value is ReportFile {
  return isRecord(value)
    && isNonEmptyString(value.id)
    && isNonEmptyString(value.fileName)
    && typeof value.sizeBytes === "number"
    && isNonEmptyString(value.contentType)
    && isNonEmptyString(value.digest)
    && isTimestamp(value.uploadedAt);
}

function isReport(value: unknown): value is Report {
  return isRecord(value)
    && isNonEmptyString(value.id)
    && isNonEmptyString(value.findingId)
    && isPositiveSafeInteger(value.revisionNumber)
    && isNonEmptyString(value.recordedByMemberId)
    && (value.recordedBy === undefined || isPersonOf(value.recordedBy, value.recordedByMemberId))
    && typeof value.assessedOn === "string"
    && isValidIsoDate(value.assessedOn)
    && isTimestamp(value.recordedAt)
    && (value.file == null ? isNonEmptyString(value.documentReference) : isReportFile(value.file))
    && isNonEmptyString(value.documentDigest)
    && isNonEmptyString(value.summary)
    && isReportOutcome(value.outcome);
}

function isFindingPage(value: unknown): value is FindingPage {
  return isRecord(value)
    && Array.isArray(value.findings)
    && value.findings.every(isFinding)
    && (value.total === undefined || (typeof value.total === "number" && Number.isSafeInteger(value.total) && value.total >= 0))
    && (value.nextAfter == null || isNonEmptyString(value.nextAfter));
}

function hasFindingDetailsFields(value: Record<string, unknown>): boolean {
  return (value.reportFileLimits === null || isRecord(value.reportFileLimits))
    && (value.recurrences === undefined || (Array.isArray(value.recurrences)
      && value.recurrences.every((link) => isRecord(link) && isNonEmptyString(link.id)
        && isNonEmptyString(link.title) && typeof link.earlier === "boolean" && isTimestamp(link.recordedAt))))
    && typeof value.waitsForRetest === "boolean"
    && Array.isArray(value.reports)
    && value.reports.every(isReport)
    && (value.nextBeforeRevision == null || isPositiveSafeInteger(value.nextBeforeRevision));
}

function isFindingDetails(value: unknown): value is FindingDetails {
  return isFinding(value) && hasFindingDetailsFields(value as Record<string, unknown>);
}

/** Fetch a cursor-paginated, server-filtered page of scoped external findings. */
export async function listExternalFindings(
  params?: ListExternalFindingsParams,
  signal?: AbortSignal,
): Promise<FindingPage> {
  const query = new URLSearchParams();
  if (params?.after) query.set("after", params.after);
  const trimmedQ = params?.q?.trim();
  if (trimmedQ) query.set("q", trimmedQ);
  if (params?.status && params.status.length > 0) {
    query.set("status", params.status.join(","));
  }
  const path = query.size > 0
    ? `/api/external-findings?${query}`
    : "/api/external-findings";
  const response = await fetch(path, { signal, cache: "no-store" });
  if (!response.ok) {
    throw await readApiError(response);
  }
  const payload: unknown = await response.json();
  if (!isFindingPage(payload)) {
    throw new Error("Invalid external findings page response");
  }
  return payload;
}

/** Create and assign a scoped external finding (operator only). */
export async function createExternalFinding(input: CreateFinding, signal?: AbortSignal): Promise<Finding> {
  const response = await fetch("/api/external-findings", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    body: JSON.stringify(input),
    signal,
  });
  if (!response.ok) {
    throw await readApiError(response);
  }
  const payload: unknown = await response.json();
  if (!isFinding(payload)) {
    throw new Error("Invalid external finding response");
  }
  return payload;
}

/**
 * Edits a finding (members who manage the program): only the fields sent change. Title and scope are refused with
 * 409 `original_report_already_recorded` once a report is recorded; the tester and remediation owner change at any
 * time. A retry with the same request ID returns the finding without editing it twice.
 */
export async function updateExternalFinding(id: string, input: UpdateFinding, signal?: AbortSignal): Promise<Finding> {
  const response = await fetch(`/api/external-findings/${encodeURIComponent(id)}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    body: JSON.stringify(input),
    signal,
  });
  if (!response.ok) {
    throw await readApiError(response);
  }
  const payload: unknown = await response.json();
  if (!isFinding(payload)) {
    throw new Error("Invalid external finding response");
  }
  return payload;
}

/** Fetch an external finding and its cursor-paginated dated reports (newest revision first). */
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
    throw await readApiError(response);
  }
  const payload: unknown = await response.json();
  if (!isFindingDetails(payload)) {
    throw new Error("Invalid external finding details response");
  }
  return payload;
}

/**
 * Stores the original report file for a finding (assigned tester only). The server checks it
 * like a document upload and computes its SHA-256; the client sends no digest. No client timeout:
 * the transfer time grows with the file. A retry passes the same request ID and gets the stored file.
 */
export async function uploadReportFile(
  access: Pick<WorkspaceAccess, "workspaceId" | "memberId">,
  findingId: string,
  file: File,
  requestId: string,
  signal?: AbortSignal,
): Promise<ReportFile> {
  const params = new URLSearchParams({
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    fileName: file.name,
  });
  const response = await fetch(`/api/external-findings/${encodeURIComponent(findingId)}/report-files?${params}`, {
    method: "POST",
    headers: { "Content-Type": declaredContentType(file) || "application/octet-stream" },
    cache: "no-store",
    body: await file.arrayBuffer(),
    signal,
  });
  if (!response.ok) {
    throw await readApiError(response);
  }
  const payload: unknown = await response.json();
  if (!isReportFile(payload)) {
    throw new Error("Invalid report file response");
  }
  return payload;
}

export function reportFileHref(findingId: string, reportId: string): string {
  return `/api/external-findings/${encodeURIComponent(findingId)}/reports/${encodeURIComponent(reportId)}/file`;
}

/** Append an original report or dated retest to an external finding (tester only). */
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
    throw await readApiError(response);
  }
  const payload: unknown = await response.json();
  if (!isReport(payload)) {
    throw new Error("Invalid external finding report response");
  }
  return payload;
}

/** Findings and report revisions the server returns on one page (`PAGE_SIZE` in `external_findings.rs`). */
export const EXTERNAL_FINDINGS_PAGE_SIZE = 50;
