import { translate } from "../i18n/incidents-actions-registers";
import { translate } from "../i18n/incidents-actions-registers";
import { allowedTypesText } from "../evidence-documents/DocumentUploadDrawer";
import { declaredContentType, formatBytes, type DocumentLimits } from "../evidence-documents/transport";
import { ApiError } from "../shared/apiError";
import { codePointLength, isValidId } from "../shared/decoders";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { formatDate } from "../ui/format";
import { LIFECYCLES, type LifecycleState } from "../ui/status/LifecycleText";
import {
  isValidIsoDate,
  type Finding,
  type FindingDetails,
  type Report,
  type RetestOutcome,
} from "./transport";

export type FindingStatus = LifecycleState<"finding">;

export const FINDING_STATUSES: readonly FindingStatus[] = [
  "awaiting_report",
  "finding_confirmed",
  "still_open",
  "inconclusive",
  "resolved",
];

export const FINDING_STATUS_OPTIONS: ReadonlyArray<{ value: FindingStatus; label: string }> = FINDING_STATUSES.map(
  (value) => ({ value, label: LIFECYCLES.finding[value].label }),
);

export type FindingsTab = "reports" | "remediation" | "details";

export interface FindingsRoute {
  findingId: string | null;
  peekId: string | null;
  tab: FindingsTab;
  q: string;
  status: FindingStatus[];
  after: string | null;
}

/** The current lifecycle status of a finding from its latest outcome (or newest loaded report). */
export function findingStatus(finding: Pick<Finding, "latestOutcome">, reports?: readonly Report[]): FindingStatus {
  if (finding.latestOutcome) return finding.latestOutcome;
  if (reports && reports.length > 0) return reports[0]!.outcome;
  return "awaiting_report";
}

function isFindingStatus(value: string): value is FindingStatus {
  return (FINDING_STATUSES as readonly string[]).includes(value);
}

function parseTab(value: string | null): FindingsTab {
  if (value === "remediation" || value === "details") return value;
  return "reports";
}

export const UNFILTERED_FINDINGS_KEY = "\0";

/** Strip NUL characters and cap search text at the API's `TITLE_MAX` code-point bound. */
export function normalizeFindingsSearch(value: string): string {
  const withoutNul = value.replaceAll("\0", "");
  const chars = [...withoutNul];
  return chars.length <= TITLE_MAX ? withoutNul : chars.slice(0, TITLE_MAX).join("");
}

/** Canonical key for the active server-side search and status filters. */
export function findingsFilterKey(q: string, statuses: readonly FindingStatus[]): string {
  return `${q.trim()}\0${statuses.join(",")}`;
}

/** Parse External Findings URL search params into a typed route state. */
export function parseFindingsRoute(search: string): FindingsRoute {
  const params = new URLSearchParams(search);
  const findingRaw = params.get("finding");
  const findingId = findingRaw && findingRaw.length > 0 ? findingRaw : null;
  const peekRaw = params.get("peek");
  const peekId = !findingId && peekRaw && peekRaw.length > 0 ? peekRaw : null;
  const tab = parseTab(params.get("tab"));
  const q = normalizeFindingsSearch(params.get("q") ?? "");
  const status = [...new Set(params.getAll("status").filter(isFindingStatus))];
  const afterRaw = params.get("after");
  const after = afterRaw && afterRaw.length > 0 ? afterRaw : null;
  return { findingId, peekId, tab, q, status, after };
}

/** Build a `?view=findings&...` search string preserving list filters and navigation state. */
export function buildFindingsRouteSearch(route: Partial<FindingsRoute>): string {
  const params = new URLSearchParams({ view: "findings" });
  if (route.findingId) {
    params.set("finding", route.findingId);
    if (route.tab && route.tab !== "reports") {
      params.set("tab", route.tab);
    }
  } else if (route.peekId) {
    params.set("peek", route.peekId);
  }
  const normalizedQ = route.q ? normalizeFindingsSearch(route.q) : "";
  if (normalizedQ.length > 0) {
    params.set("q", normalizedQ);
  }
  for (const state of route.status ?? []) {
    if (isFindingStatus(state)) {
      params.append("status", state);
    }
  }
  if (route.after) {
    params.set("after", route.after);
  }
  return `?${params.toString()}`;
}

/** Match findings against active search and status filters (e.g. newly created rows). */
export function filterFindings(
  findings: readonly Finding[],
  q: string,
  statuses: readonly FindingStatus[],
): Finding[] {
  const needle = q.trim().toLowerCase();
  const statusSet = statuses.length > 0 ? new Set<FindingStatus>(statuses) : null;
  return findings.filter((finding) => {
    if (statusSet && !statusSet.has(findingStatus(finding))) return false;
    if (needle.length > 0) {
      const hay = `${finding.title}\n${finding.scope}`.toLowerCase();
      if (!hay.includes(needle)) return false;
    }
    return true;
  });
}

export type ListState =
  | { kind: "loading" }
  | { kind: "error" }
  | { kind: "unavailable" }
  | {
      kind: "ready";
      findings: Finding[];
      /** Total matching findings reported by the server across all pages, or null if omitted. */
      total: number | null;
      nextAfter: string | null;
      loadedAfter: string | null;
      /** Filter key that produced this settled list response. */
      loadedFilterKey: string;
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
      latestReport?: Report;
      loadedAt: string;
      stale?: boolean;
    };

export type RequestCache = {
  key: string;
  requestId: string;
};

export const RETEST_OUTCOMES: ReadonlyArray<{
  value: RetestOutcome;
  label: string;
  description: string;
}> = [
  {
    value: "resolved",
    get label() { return translate("resolved"); },
    get description() { return translate("reportTheIssueHasBeenRemediatedAnd"); },
  },
  {
    value: "still_open",
    get label() { return translate("finding_still_open"); },
    get description() { return translate("reportTheIssueRemainsReproducibleDuringRetest"); },
  },
  {
    value: "inconclusive",
    get label() { return translate("finding_inconclusive"); },
    get description() { return translate("reportRetestEvidenceDidNotConfirmOr"); },
  },
];

const DOCUMENT_REFERENCE_PATTERN = new RegExp(`^[A-Za-z0-9._-]{1,${TITLE_MAX}}$`);
const DOCUMENT_DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/;

export function isValidDocumentReference(value: string): boolean {
  return DOCUMENT_REFERENCE_PATTERN.test(value);
}

export function isValidDocumentDigest(value: string): boolean {
  return DOCUMENT_DIGEST_PATTERN.test(value);
}

export function resolveRequestId(cacheRef: { current: RequestCache | null }, key: string): string {
  if (cacheRef.current && cacheRef.current.key === key) {
    return cacheRef.current.requestId;
  }
  const requestId = createRequestId("req");
  cacheRef.current = { key, requestId };
  return requestId;
}

export function buildFindingsSearch(findingId?: string, tab?: FindingsTab): string {
  return buildFindingsRouteSearch({ findingId: findingId ?? null, tab });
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
  if (failure instanceof ApiError) {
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
  if (failure instanceof ApiError) {
    if (failure.status === 409) {
      switch (failure.reason) {
        case "original_report_required":
          return translate("reportAnOriginalReportMustBeRecorded");
        case "original_report_already_recorded":
          return translate("reportTheOriginalReportWasAlreadyRecorded");
        case "retest_precedes_prior_assessment":
          return translate("reportTheRetestAssessmentDateCannotPrecede");
        case "report_limit_reached":
          return translate("reportThisFindingHasReachedTheMaximum");
        case "request_id_reused":
          return translate("reportThisRequestIdWasAlreadyUsed");
        default:
          return translate("reportCouldNotRecordReportDueTo");
      }
    }
    if (failure.status === 400 && failure.reason === "report_file_unavailable") {
      return translate("reportTheAttachedFileIsNoLonger");
    }
    if (failure.status === 400) {
      return translate("reportCheckTheAssessmentDateReportDocument");
    }
  }
  return translate("reportCouldNotRecordReportTryAgain");
}

export interface CreateFindingValidation {
  normalizedTitle: string;
  normalizedScope: string;
  normalizedTesterId: string;
  normalizedOwnerId: string;
  /** The first answer not yet given, for the drawer's footer reason line; it keeps the primary from submitting. */
  missing?: string;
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

  const titleError = findingTitleError(normalizedTitle);
  const scopeError = findingScopeError(normalizedScope);
  const testerError = normalizedTesterId !== "" && (!isValidId(normalizedTesterId)
    || (returnedTesterIds !== undefined && !returnedTesterIds.has(normalizedTesterId)))
    ? "Choose a tester."
    : undefined;
  const ownerError = normalizedOwnerId !== "" && (!isValidId(normalizedOwnerId)
    || (returnedOwnerIds !== undefined && !returnedOwnerIds.has(normalizedOwnerId)))
    ? "Choose a remediation owner."
    : undefined;
  const missing = normalizedTitle === ""
    ? "Enter a title."
    : normalizedScope === ""
      ? "Enter the scope."
      : normalizedTesterId === ""
        ? "Choose a tester."
        : normalizedOwnerId === ""
          ? "Choose a remediation owner."
          : undefined;

  return {
    normalizedTitle,
    normalizedScope,
    normalizedTesterId,
    normalizedOwnerId,
    missing,
    titleError,
    scopeError,
    testerError,
    ownerError,
    isValid: !missing && !titleError && !scopeError && !testerError && !ownerError,
  };
}

/** What is wrong with a finding title that is given; an empty one is missing, not wrong. */
export function findingTitleError(normalizedTitle: string): string | undefined {
  return normalizedTitle.includes("\0")
    ? "Remove the null character from the title."
    : codePointLength(normalizedTitle) > TITLE_MAX
      ? "Title must be 160 characters or fewer."
      : undefined;
}

/** What is wrong with a finding scope that is given; an empty one is missing, not wrong. */
export function findingScopeError(normalizedScope: string): string | undefined {
  return normalizedScope.includes("\0")
    ? "Remove the null character from the scope."
    : codePointLength(normalizedScope) > TEXT_MAX
      ? "Scope must be 2,000 characters or fewer."
      : undefined;
}

/** Where the original report's bytes go: stored by the server, or kept by the custodian. */
export type ReportDocumentMode = "file" | "custodian";

export interface RecordReportValidation {
  normalizedAssessedOn: string;
  normalizedDocRef: string;
  normalizedDocDigest: string;
  normalizedSummary: string;
  /** The first answer not yet given, for the drawer's footer reason line; it keeps the primary from submitting. */
  missing?: string;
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

/** What is wrong with a chosen document; no file is missing, not wrong. Shared by the report and fix drawers. */
export function chosenFileError(file: File | null, limits: DocumentLimits | null): string | undefined {
  if (file === null) return undefined;
  if (file.size === 0) return translate("reportThisFileIsEmpty");
  if (limits !== null && file.size > limits.maxBytes) {
    return translate("fileLimit", { size: formatBytes(file.size), limit: formatBytes(limits.maxBytes) });
  }
  if (limits !== null && !limits.contentTypes.includes(declaredContentType(file))) {
    return translate("attachFileType", { types: allowedTypesText(limits) });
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
  retestOutcome: RetestOutcome | null = null,
): RecordReportValidation {
  const { mode, documentReference, documentDigest } = document;
  const normalizedAssessedOn = assessedOn.trim();
  const normalizedDocRef = documentReference.trim();
  const normalizedDocDigest = documentDigest.trim();
  const normalizedSummary = summary.trim();

  const assessedOnError = normalizedAssessedOn !== "" && !isValidIsoDate(normalizedAssessedOn)
    ? translate("reportChooseTheAssessmentDate")
    : isRetest && latestAssessedOn && normalizedAssessedOn !== "" && normalizedAssessedOn < latestAssessedOn
      ? translate("retestDate", { date: formatDate(latestAssessedOn) })
      : undefined;
  const fileError = mode === "file" ? chosenFileError(document.file, document.limits) : undefined;
  const docRefError = mode === "custodian" && normalizedDocRef !== "" && !isValidDocumentReference(normalizedDocRef)
    ? translate("reportUseUpToLettersDigitsDots")
    : undefined;
  const docDigestError = mode === "custodian" && normalizedDocDigest !== "" && !isValidDocumentDigest(normalizedDocDigest)
    ? translate("reportUseTheFullShaFingerprintStarting")
    : undefined;
  const summaryError = normalizedSummary.includes("\0")
    ? translate("reportRemoveTheNullCharacterFromThe")
    : codePointLength(normalizedSummary) > TEXT_MAX
      ? translate("reportSummaryMustBeCharactersOrFewer")
      : undefined;
  const missing = isRetest && retestOutcome === null
    ? translate("reportChooseTheRetestOutcome")
    : normalizedAssessedOn === ""
      ? translate("reportChooseTheAssessmentDate")
      : mode === "file" && document.file === null
        ? translate("reportChooseTheReportFile")
        : mode === "custodian" && normalizedDocRef === ""
          ? translate("reportEnterTheDocumentReference")
          : mode === "custodian" && normalizedDocDigest === ""
            ? translate("reportEnterTheRevisionFingerprint")
            : normalizedSummary === ""
              ? translate("reportEnterAReportSummary")
              : undefined;

  return {
    normalizedAssessedOn,
    normalizedDocRef,
    normalizedDocDigest,
    normalizedSummary,
    missing,
    assessedOnError,
    fileError,
    docRefError,
    docDigestError,
    summaryError,
    isValid: !missing && !assessedOnError && !fileError && !docRefError && !docDigestError && !summaryError,
  };
}
