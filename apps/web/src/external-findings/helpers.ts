import type { IconName } from "@astryxdesign/core/Icon";
import type { WorkspaceAccess } from "../api";
import { allowedTypesText } from "../evidence-documents/DocumentUploadDrawer";
import { declaredContentType, formatBytes, type DocumentLimits } from "../evidence-documents/transport";
import { formatDate } from "../ui/format";
import {
  ExternalFindingApiError,
  isValidIsoDate,
  type Finding,
  type FindingDetails,
  type Report,
  type ReportOutcome,
  type RetestOutcome,
} from "./transport";

export type ListState =
  | { kind: "loading" }
  | { kind: "error" }
  | { kind: "unavailable" }
  | {
      kind: "ready";
      findings: Finding[];
      nextAfter: string | null;
      loadedAt: string;
      stale?: boolean;
    };

export type DetailState =
  | { kind: "idle" }
  | { kind: "loading"; findingId: string }
  | { kind: "unavailable"; findingId: string }
  | { kind: "error"; findingId: string }
  | {
      kind: "ready";
      details: FindingDetails;
      loadedAt: string;
      stale?: boolean;
    };

export type RequestCache = {
  key: string;
  requestId: string;
};

export type OutcomeDisplay = {
  label: string;
  icon: IconName;
  variant: "orange" | "teal" | "error" | "warning";
  toneClass: string;
};

export const OUTCOME_DISPLAY: Record<ReportOutcome, OutcomeDisplay> = {
  finding_confirmed: {
    label: "Finding confirmed",
    icon: "warning",
    variant: "orange",
    toneClass: "finding-outcome-confirmed",
  },
  resolved: {
    label: "Resolved",
    icon: "checkDouble",
    variant: "teal",
    toneClass: "finding-outcome-resolved",
  },
  still_open: {
    label: "Still open",
    icon: "error",
    variant: "error",
    toneClass: "finding-outcome-still-open",
  },
  inconclusive: {
    label: "Inconclusive",
    icon: "warning",
    variant: "warning",
    toneClass: "finding-outcome-inconclusive",
  },
};

export const RETEST_OUTCOMES: ReadonlyArray<{
  value: RetestOutcome;
  label: string;
  description: string;
}> = [
  {
    value: "resolved",
    label: "Resolved",
    description: "The issue has been remediated and verified.",
  },
  {
    value: "still_open",
    label: "Still open",
    description: "The issue remains reproducible during retest.",
  },
  {
    value: "inconclusive",
    label: "Inconclusive",
    description: "Retest evidence did not confirm or rule out resolution.",
  },
];

const VALID_ID_PATTERN = /^[a-z0-9_-]{1,64}$/;
const DOCUMENT_REFERENCE_PATTERN = /^[A-Za-z0-9._-]{1,160}$/;
const DOCUMENT_DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/;

export function isValidId(value: string): boolean {
  return VALID_ID_PATTERN.test(value);
}

export function isValidDocumentReference(value: string): boolean {
  return DOCUMENT_REFERENCE_PATTERN.test(value);
}

export function isValidDocumentDigest(value: string): boolean {
  return DOCUMENT_DIGEST_PATTERN.test(value);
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

export function resolveRequestId(cacheRef: { current: RequestCache | null }, key: string): string {
  if (cacheRef.current && cacheRef.current.key === key) {
    return cacheRef.current.requestId;
  }
  const requestId = createRequestId();
  cacheRef.current = { key, requestId };
  return requestId;
}

export function sameAccess(current: WorkspaceAccess, next: WorkspaceAccess): boolean {
  return current.workspaceId === next.workspaceId
    && current.memberId === next.memberId
    && current.role === next.role;
}

export function parseFindingParam(search: string): string | null {
  const value = new URLSearchParams(search).get("finding");
  return value && value.length > 0 ? value : null;
}

export function buildFindingsSearch(findingId?: string): string {
  const params = new URLSearchParams({ view: "findings" });
  if (findingId) {
    params.set("finding", findingId);
  }
  return `?${params.toString()}`;
}

export function isWideViewport(): boolean {
  return typeof window !== "undefined"
    && window.matchMedia("(min-width: 48rem)").matches;
}

export function focusNarrowDetail(heading: HTMLHeadingElement | null) {
  if (!isWideViewport()) {
    heading?.focus();
  }
}

export function mergeUniqueFindings(existing: Finding[], incoming: Finding[]): Finding[] {
  const seen = new Set(existing.map((entry) => entry.id));
  const merged = [...existing];
  for (const entry of incoming) {
    if (!seen.has(entry.id)) {
      seen.add(entry.id);
      merged.push(entry);
    }
  }
  return merged;
}

export function mergeUniqueReports(existing: Report[], incoming: Report[]): Report[] {
  const byId = new Map<string, Report>();
  for (const report of existing) {
    byId.set(report.id, report);
  }
  for (const report of incoming) {
    byId.set(report.id, report);
  }
  return Array.from(byId.values()).sort((a, b) => b.revisionNumber - a.revisionNumber);
}

export function createErrorMessage(failure: unknown): string {
  if (failure instanceof ExternalFindingApiError) {
    if (failure.status === 400) {
      return "Check the finding title, scope, and member IDs, then try again.";
    }
    if (failure.status === 404) {
      return "The tester or remediation owner ID was not found with the required role in this workspace.";
    }
    if (failure.status === 409 && failure.reason === "request_id_reused") {
      return "This request ID was already used for different finding inputs. Review and submit again.";
    }
  }
  return "Could not create finding. Try again.";
}

export function reportErrorMessage(failure: unknown): string {
  if (failure instanceof ExternalFindingApiError) {
    if (failure.status === 409) {
      switch (failure.reason) {
        case "original_report_required":
          return "An original report must be recorded before adding a retest. Refreshing report history.";
        case "original_report_already_recorded":
          return "The original report was already recorded. Refreshing report history so you can submit a retest.";
        case "retest_precedes_prior_assessment":
          return "The retest assessment date cannot precede the latest recorded report. Refreshing report history.";
        case "report_limit_reached":
          return "This finding has reached the maximum number of report revisions.";
        case "request_id_reused":
          return "This request ID was already used for different report inputs. Review and submit again.";
        default:
          return "Could not record report due to a state conflict. Refreshing finding details.";
      }
    }
    if (failure.status === 400 && failure.reason === "report_file_unavailable") {
      return "The attached file is no longer available for this finding. Choose it again.";
    }
    if (failure.status === 400) {
      return "Check the assessment date, report document, and summary, then try again.";
    }
  }
  return "Could not record report. Try again.";
}

export interface CreateFindingValidation {
  normalizedTitle: string;
  normalizedScope: string;
  normalizedTesterId: string;
  normalizedOwnerId: string;
  titleError?: string;
  scopeError?: string;
  testerError?: string;
  ownerError?: string;
  isValid: boolean;
}

/** Normalize and validate fields for CreateFinding. */
export function validateCreateFinding(
  title: string,
  scope: string,
  testerId: string,
  ownerId: string,
  returnedTesterIds?: ReadonlySet<string>,
  returnedOwnerIds?: ReadonlySet<string>,
): CreateFindingValidation {
  const normalizedTitle = title.trim();
  const normalizedScope = scope.trim();
  const normalizedTesterId = testerId.trim();
  const normalizedOwnerId = ownerId.trim();

  const titleError = normalizedTitle.length === 0 || normalizedTitle.includes("\0")
    ? "Enter a finding title."
    : codePointLength(normalizedTitle) > 160
      ? "Title must be 160 characters or fewer."
      : undefined;
  const scopeError = normalizedScope.length === 0 || normalizedScope.includes("\0")
    ? "Enter the finding scope."
    : codePointLength(normalizedScope) > 2000
      ? "Scope must be 2,000 characters or fewer."
      : undefined;
  const testerError = !isValidId(normalizedTesterId)
    || (returnedTesterIds !== undefined && !returnedTesterIds.has(normalizedTesterId))
    ? "Select a provisioned tester from the workspace members list."
    : undefined;
  const ownerError = !isValidId(normalizedOwnerId)
    || (returnedOwnerIds !== undefined && !returnedOwnerIds.has(normalizedOwnerId))
    ? "Select a provisioned remediation owner from the workspace members list."
    : undefined;

  return {
    normalizedTitle,
    normalizedScope,
    normalizedTesterId,
    normalizedOwnerId,
    titleError,
    scopeError,
    testerError,
    ownerError,
    isValid: !titleError && !scopeError && !testerError && !ownerError,
  };
}

/** Where the original report's bytes go: stored by the server, or kept by the custodian. */
export type ReportDocumentMode = "file" | "custodian";

export interface RecordReportValidation {
  normalizedAssessedOn: string;
  normalizedDocRef: string;
  normalizedDocDigest: string;
  normalizedSummary: string;
  assessedOnError?: string;
  fileError?: string;
  docRefError?: string;
  docDigestError?: string;
  summaryError?: string;
  isValid: boolean;
}

export interface ReportDocumentInput {
  mode: ReportDocumentMode;
  file: File | null;
  /** Null when private storage is not configured; the server checks size and type either way. */
  limits: DocumentLimits | null;
  documentReference: string;
  documentDigest: string;
}

function reportFileError(file: File | null, limits: DocumentLimits | null): string | undefined {
  if (file === null) return "Choose the report file.";
  if (file.size === 0) return "This file is empty.";
  if (limits !== null && file.size > limits.maxBytes) {
    return `This file is ${formatBytes(file.size)}; the limit is ${formatBytes(limits.maxBytes)}.`;
  }
  if (limits !== null && !limits.contentTypes.includes(declaredContentType(file))) {
    return `Attach ${allowedTypesText(limits)}.`;
  }
  return undefined;
}

/** Normalize and validate fields for RecordReport. */
export function validateRecordReport(
  assessedOn: string,
  document: ReportDocumentInput,
  summary: string,
  isRetest: boolean,
  latestAssessedOn?: string,
): RecordReportValidation {
  const { mode, documentReference, documentDigest } = document;
  const normalizedAssessedOn = assessedOn.trim();
  const normalizedDocRef = documentReference.trim();
  const normalizedDocDigest = documentDigest.trim();
  const normalizedSummary = summary.trim();

  const assessedOnError = !isValidIsoDate(normalizedAssessedOn)
    ? "Enter a valid UTC assessment date (YYYY-MM-DD)."
    : isRetest && latestAssessedOn && normalizedAssessedOn < latestAssessedOn
      ? `Retest date must be on or after ${formatDate(latestAssessedOn)}.`
      : undefined;
  const fileError = mode === "file" ? reportFileError(document.file, document.limits) : undefined;
  const docRefError = mode === "custodian" && !isValidDocumentReference(normalizedDocRef)
    ? "Use 1 to 160 characters from A-Z, a-z, 0-9, period, underscore, or hyphen."
    : undefined;
  const docDigestError = mode === "custodian" && !isValidDocumentDigest(normalizedDocDigest)
    ? "Enter sha256: followed by 64 lowercase hexadecimal characters."
    : undefined;
  const summaryError = normalizedSummary.length === 0 || normalizedSummary.includes("\0")
    ? "Enter a report summary."
    : codePointLength(normalizedSummary) > 2000
      ? "Summary must be 2,000 characters or fewer."
      : undefined;

  return {
    normalizedAssessedOn,
    normalizedDocRef,
    normalizedDocDigest,
    normalizedSummary,
    assessedOnError,
    fileError,
    docRefError,
    docDigestError,
    summaryError,
    isValid: !assessedOnError && !fileError && !docRefError && !docDigestError && !summaryError,
  };
}
