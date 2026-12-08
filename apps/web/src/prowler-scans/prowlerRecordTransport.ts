import { ApiError, decodeWorkspaceAccess, isNonNegativeSafeInteger, isRecord, type WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import type { components } from "../generated/schema";
import { meets } from "../workspace-session/capabilities";

export type ProwlerAccountSource = components["schemas"]["ProwlerAccountSource"];
export type ProwlerAssessmentState = components["schemas"]["ProwlerAssessmentState"];
export type ProwlerCatalogCheckView = components["schemas"]["ProwlerCatalogCheckView"];
export type ProwlerCatalogMatchedControl = components["schemas"]["ProwlerCatalogMatchedControl"];
export type ProwlerCatalogResponse = components["schemas"]["ProwlerCatalogResponse"];
export type ProwlerCheckScope = components["schemas"]["ProwlerCheckScope"];
export type ProwlerEffectiveVerdict = components["schemas"]["ProwlerEffectiveVerdict"];
export type ProwlerFindingView = components["schemas"]["ProwlerFindingView"];
export type ProwlerFindingsPage = components["schemas"]["ProwlerFindingsPage"];
export type ProwlerFrameworkSuggestionCounts = components["schemas"]["ProwlerFrameworkSuggestionCounts"];
export type ProwlerReportedVerdict = components["schemas"]["ProwlerReportedVerdict"];
export type ProwlerScanImportDetailResponse = components["schemas"]["ProwlerScanImportDetailResponse"];
export type ProwlerScanImportSummary = components["schemas"]["ProwlerScanImportSummary"];
export type ProwlerScopeAssessmentView = components["schemas"]["ProwlerScopeAssessmentView"];
export type ProwlerScopeItemKind = components["schemas"]["ProwlerScopeItemKind"];
export type ProwlerScopeVerdict = components["schemas"]["ProwlerScopeVerdict"];
export type ProwlerSupportedRelease = components["schemas"]["ProwlerSupportedRelease"];
export type FindingVerificationReceipt = components["schemas"]["FindingVerificationReceipt"];
export type FindingVerificationTarget = components["schemas"]["FindingVerificationTarget"];

export const REQUEST_TIMEOUT_MS = 15_000;

/**
 * Capability requirement matching `route_guard::READ_PROWLER_IMPORTS` in `apps/api/crates/core/src/route_guard.rs`
 * for reading full Prowler scan records, findings, verification receipts, catalog, and source downloads.
 */
export const READ_PROWLER_IMPORTS_REQUIRES =
  "workspace_administration:workspace | program_management:workspace | contribution:own_controls";

/** Whether the signed-in member is admitted by `READ_PROWLER_IMPORTS`. */
export function canReadProwlerImports(access: WorkspaceAccess): boolean {
  return access.role === "operator"
    && access.workspaceId !== "demo"
    && meets(access, READ_PROWLER_IMPORTS_REQUIRES);
}

/** API error carrying the server's structured error code when present. */
export class ProwlerRecordApiError extends ApiError {
  constructor(status: number, readonly code?: string, readonly detail?: string) {
    super(status);
    this.name = "ProwlerRecordApiError";
  }
}

export type ProwlerFindingsFilters = {
  checkId: string | null;
  region: string | null;
  service: string | null;
  verdict: ProwlerReportedVerdict | null;
  suppressed: boolean | null;
  controlId: string | null;
};

export const EMPTY_FINDINGS_FILTERS: ProwlerFindingsFilters = {
  checkId: null,
  region: null,
  service: null,
  verdict: null,
  suppressed: null,
  controlId: null,
};

export type ScanRecordSearchState = {
  filters: ProwlerFindingsFilters;
  after: string | null;
  findingId: string | null;
  from: string | null;
};

export type DownloadedProwlerSource = {
  blob: Blob;
  fileName: string;
  size: number;
  serverDigest: string | null;
  computedDigest: string | null;
  digestMatched: boolean | null;
  downloadedAt: string;
};

const VALID_ACCOUNT_SOURCES = new Set<string>(["aws_connector", "prowler_settings", "unconfigured"]);
const VALID_SCOPE_ITEM_KINDS = new Set<string>(["check", "region", "service", "check_region"]);
const VALID_ASSESSMENT_STATES = new Set<string>(["assessed", "not_assessed"]);
const VALID_SCOPE_VERDICTS = new Set<string>(["passed", "failed", "insufficient_evidence"]);
const VALID_EFFECTIVE_VERDICTS = new Set<string>(["passed", "failed", "excepted", "insufficient_evidence"]);
const VALID_REPORTED_VERDICTS = new Set<string>(["pass", "fail", "insufficient_evidence"]);
const VALID_CHECK_SCOPES = new Set<string>(["global", "regional"]);

function isString(value: unknown): value is string {
  return typeof value === "string";
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(isString);
}

function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function timedSignal(signal: AbortSignal): AbortSignal {
  return AbortSignal.any([signal, AbortSignal.timeout(REQUEST_TIMEOUT_MS)]);
}

async function readApiFailure(response: Response): Promise<ProwlerRecordApiError> {
  try {
    const body: unknown = await response.json();
    if (isRecord(body)) {
      const code = typeof body.error === "string" ? body.error : undefined;
      const detail = typeof body.detail === "string" ? body.detail : undefined;
      return new ProwlerRecordApiError(response.status, code, detail);
    }
  } catch {
    // Non-JSON error body; keep status alone.
  }
  return new ProwlerRecordApiError(response.status);
}

function decodeScanImportSummary(raw: unknown): ProwlerScanImportSummary {
  if (
    !isRecord(raw)
    || !isNonEmptyString(raw.id)
    || !isNonEmptyString(raw.sourceDigest)
    || !isNonNegativeSafeInteger(raw.sourceSizeBytes)
    || !isNonEmptyString(raw.fileName)
    || !isNonEmptyString(raw.scannerVersion)
    || !isNonEmptyString(raw.ocsfSchemaVersion)
    || !isNonEmptyString(raw.accountId)
    || !isString(raw.accountSource)
    || !VALID_ACCOUNT_SOURCES.has(raw.accountSource)
    || !isTimestamp(raw.observedFrom)
    || !isTimestamp(raw.observedAt)
    || !isNonNegativeSafeInteger(raw.findingCount)
    || !isNonNegativeSafeInteger(raw.passedCount)
    || !isNonNegativeSafeInteger(raw.failedCount)
    || !isNonNegativeSafeInteger(raw.mutedCount)
    || !isNonNegativeSafeInteger(raw.insufficientEvidenceCount)
    || !isStringArray(raw.expectedChecks)
    || !isStringArray(raw.expectedRegions)
    || !isStringArray(raw.expectedServices)
    || !isNonEmptyString(raw.importedByMemberId)
    || !isTimestamp(raw.importedAt)
    || typeof raw.isLatestByObservationTime !== "boolean"
    || !isNullableString(raw.supersededByScanId)
  ) {
    throw new Error("Invalid Prowler scan import summary payload");
  }

  return {
    id: raw.id,
    sourceDigest: raw.sourceDigest,
    sourceSizeBytes: raw.sourceSizeBytes,
    fileName: raw.fileName,
    scannerVersion: raw.scannerVersion,
    ocsfSchemaVersion: raw.ocsfSchemaVersion,
    accountId: raw.accountId,
    accountSource: raw.accountSource as ProwlerAccountSource,
    observedFrom: raw.observedFrom,
    observedAt: raw.observedAt,
    findingCount: raw.findingCount,
    passedCount: raw.passedCount,
    failedCount: raw.failedCount,
    mutedCount: raw.mutedCount,
    insufficientEvidenceCount: raw.insufficientEvidenceCount,
    expectedChecks: [...raw.expectedChecks],
    expectedRegions: [...raw.expectedRegions],
    expectedServices: [...raw.expectedServices],
    importedByMemberId: raw.importedByMemberId,
    importedAt: raw.importedAt,
    isLatestByObservationTime: raw.isLatestByObservationTime,
    supersededByScanId: raw.supersededByScanId,
  };
}

function decodeScopeAssessment(raw: unknown): ProwlerScopeAssessmentView {
  if (
    !isRecord(raw)
    || !isString(raw.itemKind)
    || !VALID_SCOPE_ITEM_KINDS.has(raw.itemKind)
    || !isNonEmptyString(raw.itemKey)
    || !isNullableString(raw.catalogRuleId)
    || !isString(raw.assessmentState)
    || !VALID_ASSESSMENT_STATES.has(raw.assessmentState)
    || (raw.verdict !== null && (!isString(raw.verdict) || !VALID_SCOPE_VERDICTS.has(raw.verdict)))
    || (raw.effectiveVerdict !== null && (!isString(raw.effectiveVerdict) || !VALID_EFFECTIVE_VERDICTS.has(raw.effectiveVerdict)))
    || !isNonNegativeSafeInteger(raw.findingCount)
    || !isNonNegativeSafeInteger(raw.passedCount)
    || !isNonNegativeSafeInteger(raw.failedCount)
    || !isNonNegativeSafeInteger(raw.mutedCount)
    || !isNonNegativeSafeInteger(raw.exceptedCount)
    || !isNonNegativeSafeInteger(raw.insufficientEvidenceCount)
  ) {
    throw new Error("Invalid Prowler scope assessment payload");
  }

  return {
    itemKind: raw.itemKind as ProwlerScopeItemKind,
    itemKey: raw.itemKey,
    catalogRuleId: raw.catalogRuleId,
    assessmentState: raw.assessmentState as ProwlerAssessmentState,
    verdict: raw.verdict as ProwlerScopeVerdict | null,
    effectiveVerdict: raw.effectiveVerdict as ProwlerEffectiveVerdict | null,
    findingCount: raw.findingCount,
    passedCount: raw.passedCount,
    failedCount: raw.failedCount,
    mutedCount: raw.mutedCount,
    exceptedCount: raw.exceptedCount,
    insufficientEvidenceCount: raw.insufficientEvidenceCount,
  };
}

function decodeSuggestionCounts(raw: unknown): ProwlerFrameworkSuggestionCounts {
  if (
    !isRecord(raw)
    || !isNonNegativeSafeInteger(raw.total)
    || !isNonNegativeSafeInteger(raw.pending)
    || !isNonNegativeSafeInteger(raw.confirmed)
    || !isNonNegativeSafeInteger(raw.dismissed)
  ) {
    throw new Error("Invalid Prowler framework suggestion counts payload");
  }

  return {
    total: raw.total,
    pending: raw.pending,
    confirmed: raw.confirmed,
    dismissed: raw.dismissed,
  };
}

export function decodeProwlerScanImportDetailResponse(raw: unknown): ProwlerScanImportDetailResponse {
  if (!isRecord(raw) || !Array.isArray(raw.scopeAssessments)) {
    throw new Error("Invalid Prowler scan import detail payload");
  }

  return {
    access: decodeWorkspaceAccess(raw.access),
    import: decodeScanImportSummary(raw.import),
    scopeAssessments: raw.scopeAssessments.map(decodeScopeAssessment),
    frameworkSuggestions: decodeSuggestionCounts(raw.frameworkSuggestions),
  };
}

function decodeFinding(raw: unknown): ProwlerFindingView {
  if (
    !isRecord(raw)
    || !isNonEmptyString(raw.id)
    || !isNonEmptyString(raw.scanId)
    || !isNonNegativeSafeInteger(raw.findingIndex)
    || !isNonEmptyString(raw.findingUid)
    || !isNonEmptyString(raw.prowlerCheckId)
    || !isNullableString(raw.catalogRuleId)
    || !isNullableString(raw.catalogRuleVersion)
    || !isNonEmptyString(raw.region)
    || !isNonEmptyString(raw.service)
    || !isNonEmptyString(raw.resourceId)
    || !isNullableString(raw.resourceType)
    || !isNonEmptyString(raw.checkTitle)
    || !isTimestamp(raw.observedAt)
    || !isString(raw.rawStatusCode)
    || typeof raw.scannerSuppressed !== "boolean"
    || !isNullableString(raw.suppressionNote)
    || !isString(raw.reportedVerdict)
    || !VALID_REPORTED_VERDICTS.has(raw.reportedVerdict)
    || typeof raw.exceptionActive !== "boolean"
    || !isString(raw.effectiveVerdict)
    || !VALID_EFFECTIVE_VERDICTS.has(raw.effectiveVerdict)
    || typeof raw.countsAsFailure !== "boolean"
    || typeof raw.superseded !== "boolean"
    || !isNullableString(raw.supersededByScanId)
    || !isNonEmptyString(raw.checkId)
  ) {
    throw new Error("Invalid Prowler finding payload");
  }

  return {
    id: raw.id,
    scanId: raw.scanId,
    findingIndex: raw.findingIndex,
    findingUid: raw.findingUid,
    prowlerCheckId: raw.prowlerCheckId,
    catalogRuleId: raw.catalogRuleId,
    catalogRuleVersion: raw.catalogRuleVersion,
    region: raw.region,
    service: raw.service,
    resourceId: raw.resourceId,
    resourceType: raw.resourceType,
    checkTitle: raw.checkTitle,
    observedAt: raw.observedAt,
    rawStatusCode: raw.rawStatusCode,
    scannerSuppressed: raw.scannerSuppressed,
    suppressionNote: raw.suppressionNote,
    reportedVerdict: raw.reportedVerdict as ProwlerReportedVerdict,
    exceptionActive: raw.exceptionActive,
    effectiveVerdict: raw.effectiveVerdict as ProwlerEffectiveVerdict,
    countsAsFailure: raw.countsAsFailure,
    superseded: raw.superseded,
    supersededByScanId: raw.supersededByScanId,
    checkId: raw.checkId,
  };
}

export function decodeProwlerFindingsPage(raw: unknown): ProwlerFindingsPage {
  if (
    !isRecord(raw)
    || !Array.isArray(raw.findings)
    || !isNullableString(raw.nextAfter)
  ) {
    throw new Error("Invalid Prowler findings page payload");
  }

  return {
    access: decodeWorkspaceAccess(raw.access),
    findings: raw.findings.map(decodeFinding),
    nextAfter: raw.nextAfter,
  };
}

export function decodeFindingVerificationReceipt(raw: unknown): FindingVerificationReceipt {
  if (!isRecord(raw) || !isNonEmptyString(raw.format) || !isRecord(raw.finding)) {
    throw new Error("Invalid Prowler finding verification receipt payload");
  }
  const f = raw.finding;
  if (
    !isNonEmptyString(f.sourceDigest)
    || !isNonNegativeSafeInteger(f.findingIndex)
    || !isNonEmptyString(f.findingUid)
    || !isNonEmptyString(f.scannerVersion)
    || !isNonEmptyString(f.ocsfSchemaVersion)
    || !isNonEmptyString(f.accountId)
    || !isNonEmptyString(f.prowlerCheckId)
    || !isNonEmptyString(f.region)
    || !isNonEmptyString(f.service)
    || !isNonEmptyString(f.resourceId)
    || !isTimestamp(f.observedAt)
    || !isString(f.rawStatusCode)
    || typeof f.scannerSuppressed !== "boolean"
    || !isString(f.reportedVerdict)
    || !VALID_REPORTED_VERDICTS.has(f.reportedVerdict)
    || !isNonEmptyString(f.checkId)
  ) {
    throw new Error("Invalid Prowler finding verification target payload");
  }

  return {
    format: raw.format,
    finding: {
      sourceDigest: f.sourceDigest,
      findingIndex: f.findingIndex,
      findingUid: f.findingUid,
      scannerVersion: f.scannerVersion,
      ocsfSchemaVersion: f.ocsfSchemaVersion,
      accountId: f.accountId,
      prowlerCheckId: f.prowlerCheckId,
      region: f.region,
      service: f.service,
      resourceId: f.resourceId,
      observedAt: f.observedAt,
      rawStatusCode: f.rawStatusCode,
      scannerSuppressed: f.scannerSuppressed,
      reportedVerdict: f.reportedVerdict as ProwlerReportedVerdict,
      checkId: f.checkId,
    },
  };
}

function decodeSupportedRelease(raw: unknown): ProwlerSupportedRelease {
  if (
    !isRecord(raw)
    || !isNonEmptyString(raw.version)
    || !isNonEmptyString(raw.releaseDate)
    || !isNonEmptyString(raw.ocsfVersion)
    || !isNonEmptyString(raw.releaseNotesUrl)
    || !isNonEmptyString(raw.reportingDocsUrl)
    || !isNonEmptyString(raw.mutelistDocsUrl)
    || !isNonEmptyString(raw.ocsfSchemaUrl)
  ) {
    throw new Error("Invalid Prowler supported release payload");
  }

  return {
    version: raw.version,
    releaseDate: raw.releaseDate,
    ocsfVersion: raw.ocsfVersion,
    releaseNotesUrl: raw.releaseNotesUrl,
    reportingDocsUrl: raw.reportingDocsUrl,
    mutelistDocsUrl: raw.mutelistDocsUrl,
    ocsfSchemaUrl: raw.ocsfSchemaUrl,
  };
}

function decodeCatalogCheck(raw: unknown): ProwlerCatalogCheckView {
  if (
    !isRecord(raw)
    || !isNonEmptyString(raw.prowlerCheckId)
    || !isNonEmptyString(raw.service)
    || !isString(raw.scopeKind)
    || !VALID_CHECK_SCOPES.has(raw.scopeKind)
    || !isNonEmptyString(raw.minProwlerVersion)
    || !isNonEmptyString(raw.catalogRuleId)
    || !isNonEmptyString(raw.catalogRuleVersion)
    || !Array.isArray(raw.matchedControls)
  ) {
    throw new Error("Invalid Prowler catalog check payload");
  }

  const matchedControls: ProwlerCatalogMatchedControl[] = raw.matchedControls.map((item) => {
    if (!isRecord(item) || !isNonEmptyString(item.controlId) || !isNonEmptyString(item.title)) {
      throw new Error("Invalid Prowler catalog matched control payload");
    }
    return { controlId: item.controlId, title: item.title };
  });

  return {
    prowlerCheckId: raw.prowlerCheckId,
    service: raw.service,
    scopeKind: raw.scopeKind as ProwlerCheckScope,
    minProwlerVersion: raw.minProwlerVersion,
    catalogRuleId: raw.catalogRuleId,
    catalogRuleVersion: raw.catalogRuleVersion,
    matchedControls,
  };
}

export function decodeProwlerCatalogResponse(raw: unknown): ProwlerCatalogResponse {
  if (
    !isRecord(raw)
    || !isNonEmptyString(raw.version)
    || !isNonEmptyString(raw.supportedVersionRange)
    || !Array.isArray(raw.supportedReleases)
    || !Array.isArray(raw.checks)
    || !isStringArray(raw.services)
  ) {
    throw new Error("Invalid Prowler catalog response payload");
  }

  return {
    access: decodeWorkspaceAccess(raw.access),
    version: raw.version,
    supportedVersionRange: raw.supportedVersionRange,
    supportedReleases: raw.supportedReleases.map(decodeSupportedRelease),
    checks: raw.checks.map(decodeCatalogCheck),
    services: [...raw.services],
  };
}

export const prowlerRecordKeys = {
  detail: (access: WorkspaceAccess, scanId: string) =>
    ["prowler-scans", "detail", ...sessionScopeKey(access), scanId] as const,
  findings: (
    access: WorkspaceAccess,
    scanId: string,
    filters: ProwlerFindingsFilters,
    after: string | null,
  ) =>
    [
      "prowler-scans",
      "findings",
      ...sessionScopeKey(access),
      scanId,
      filters.checkId ?? "",
      filters.region ?? "",
      filters.service ?? "",
      filters.verdict ?? "",
      filters.suppressed === null ? "" : String(filters.suppressed),
      filters.controlId ?? "",
      after ?? "",
    ] as const,
  verification: (access: WorkspaceAccess, scanId: string, findingId: string) =>
    ["prowler-scans", "verification", ...sessionScopeKey(access), scanId, findingId] as const,
  catalog: (access: WorkspaceAccess, version: string | null) =>
    ["prowler-scans", "catalog", ...sessionScopeKey(access), version ?? ""] as const,
};

export async function readProwlerScanImport(
  scanId: string,
  signal: AbortSignal,
): Promise<ProwlerScanImportDetailResponse> {
  const response = await fetch(`/api/prowler-imports/${encodeURIComponent(scanId)}`, {
    cache: "no-store",
    signal: timedSignal(signal),
  });
  if (!response.ok) throw await readApiFailure(response);
  return decodeProwlerScanImportDetailResponse(await response.json());
}

export function buildFindingsQueryParams(
  filters: ProwlerFindingsFilters,
  after: string | null,
): URLSearchParams {
  const params = new URLSearchParams();
  if (filters.checkId) params.set("checkId", filters.checkId);
  if (filters.region) params.set("region", filters.region);
  if (filters.service) params.set("service", filters.service);
  if (filters.verdict) params.set("verdict", filters.verdict);
  if (filters.suppressed !== null) params.set("suppressed", String(filters.suppressed));
  if (filters.controlId) params.set("controlId", filters.controlId);
  if (after) params.set("after", after);
  return params;
}

export async function listProwlerScanFindings(
  scanId: string,
  filters: ProwlerFindingsFilters,
  after: string | null,
  signal: AbortSignal,
): Promise<ProwlerFindingsPage> {
  const params = buildFindingsQueryParams(filters, after);
  const query = params.size > 0 ? `?${params}` : "";
  const response = await fetch(`/api/prowler-imports/${encodeURIComponent(scanId)}/findings${query}`, {
    cache: "no-store",
    signal: timedSignal(signal),
  });
  if (!response.ok) throw await readApiFailure(response);
  return decodeProwlerFindingsPage(await response.json());
}

export async function getProwlerFindingVerification(
  scanId: string,
  findingId: string,
  signal: AbortSignal,
): Promise<FindingVerificationReceipt> {
  const response = await fetch(
    `/api/prowler-imports/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}/verification`,
    {
      cache: "no-store",
      signal: timedSignal(signal),
    },
  );
  if (!response.ok) throw await readApiFailure(response);
  return decodeFindingVerificationReceipt(await response.json());
}

export async function listProwlerCatalog(
  version: string | null,
  signal: AbortSignal,
): Promise<ProwlerCatalogResponse> {
  const query = version ? `?${new URLSearchParams({ version })}` : "";
  const response = await fetch(`/api/prowler-imports/catalog${query}`, {
    cache: "no-store",
    signal: timedSignal(signal),
  });
  if (!response.ok) throw await readApiFailure(response);
  return decodeProwlerCatalogResponse(await response.json());
}

export function parseFileNameFromContentDisposition(
  headerValue: string | null,
  fallback: string,
): string {
  if (!headerValue) return fallback;
  const utf8Match = /filename\*=UTF-8''([^;\r\n]+)/i.exec(headerValue);
  if (utf8Match?.[1]) {
    try {
      const decoded = decodeURIComponent(utf8Match[1].trim());
      if (decoded.length > 0) return decoded;
    } catch {
      // Fall through to quoted/plain filename parsing.
    }
  }
  const quotedMatch = /filename="([^"]+)"/i.exec(headerValue);
  if (quotedMatch?.[1]) return quotedMatch[1];
  const bareMatch = /filename=([^;\s]+)/i.exec(headerValue);
  if (bareMatch?.[1]) return bareMatch[1];
  return fallback;
}

async function computeSha256(bytes: ArrayBuffer): Promise<string | null> {
  if (typeof crypto === "undefined" || !crypto.subtle) return null;
  try {
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    const hex = [...new Uint8Array(digest)]
      .map((byte) => byte.toString(16).padStart(2, "0"))
      .join("");
    return `sha256:${hex}`;
  } catch {
    return null;
  }
}

export async function downloadProwlerScanSource(
  scanId: string,
  expectedDigest: string,
  fallbackFileName: string,
  signal: AbortSignal,
): Promise<DownloadedProwlerSource> {
  const response = await fetch(`/api/prowler-imports/${encodeURIComponent(scanId)}/source`, {
    cache: "no-store",
    signal,
  });
  if (!response.ok) throw await readApiFailure(response);

  const bytes = await response.arrayBuffer();
  const serverDigest = response.headers.get("x-content-sha256")?.trim() || null;
  const fileName = parseFileNameFromContentDisposition(
    response.headers.get("content-disposition"),
    fallbackFileName,
  );
  const computedDigest = await computeSha256(bytes);

  let digestMatched: boolean | null = null;
  if (computedDigest !== null) {
    const matchesExpected = computedDigest.toLowerCase() === expectedDigest.toLowerCase();
    const matchesHeader = serverDigest === null
      || computedDigest.toLowerCase() === serverDigest.toLowerCase();
    digestMatched = matchesExpected && matchesHeader;
  } else if (serverDigest !== null) {
    digestMatched = serverDigest.toLowerCase() === expectedDigest.toLowerCase();
  }

  return {
    blob: new Blob([bytes], { type: "application/json" }),
    fileName,
    size: bytes.byteLength,
    serverDigest,
    computedDigest,
    digestMatched,
    downloadedAt: new Date().toISOString(),
  };
}

export function parseScanRecordSearch(search: string): ScanRecordSearchState {
  const params = new URLSearchParams(search);
  const rawVerdict = params.get("verdict");
  const verdict: ProwlerReportedVerdict | null =
    rawVerdict && VALID_REPORTED_VERDICTS.has(rawVerdict)
      ? (rawVerdict as ProwlerReportedVerdict)
      : null;

  const rawSuppressed = params.get("suppressed");
  const suppressed: boolean | null =
    rawSuppressed === "true" ? true : rawSuppressed === "false" ? false : null;

  const trimmed = (key: string): string | null => {
    const value = params.get(key)?.trim();
    return value ? value : null;
  };

  return {
    filters: {
      checkId: trimmed("checkId"),
      region: trimmed("region"),
      service: trimmed("service"),
      verdict,
      suppressed,
      controlId: trimmed("controlId"),
    },
    after: trimmed("after"),
    findingId: trimmed("finding"),
    from: trimmed("from"),
  };
}

export function buildScanRecordSearch(
  scanId: string,
  currentSearch: string,
  patch: {
    filters?: ProwlerFindingsFilters;
    after?: string | null;
    findingId?: string | null;
  },
): string {
  const params = new URLSearchParams(currentSearch);
  params.set("view", "prowler-scans");
  params.set("scan", scanId);
  if (patch.filters !== undefined) {
    const entries: [string, string | null][] = [
      ["checkId", patch.filters.checkId],
      ["region", patch.filters.region],
      ["service", patch.filters.service],
      ["verdict", patch.filters.verdict],
      ["suppressed", patch.filters.suppressed === null ? null : String(patch.filters.suppressed)],
      ["controlId", patch.filters.controlId],
    ];
    for (const [key, value] of entries) {
      if (value) params.set(key, value);
      else params.delete(key);
    }
  }
  if (patch.after !== undefined) {
    if (patch.after) params.set("after", patch.after);
    else params.delete("after");
  }
  if (patch.findingId !== undefined) {
    if (patch.findingId) params.set("finding", patch.findingId);
    else params.delete("finding");
  }
  return `?${params}`;
}

export function hasActiveFindingsFilters(filters: ProwlerFindingsFilters): boolean {
  return Boolean(
    filters.checkId
    || filters.region
    || filters.service
    || filters.verdict
    || filters.suppressed !== null
    || filters.controlId,
  );
}

export function accountSourceLabel(source: ProwlerAccountSource): string {
  switch (source) {
    case "aws_connector":
      return "AWS connector";
    case "prowler_settings":
      return "Import settings";
    case "unconfigured":
      return "Unconfigured";
  }
}

export function scopeItemKindLabel(kind: ProwlerScopeItemKind): string {
  switch (kind) {
    case "check":
      return "Check";
    case "region":
      return "Region";
    case "service":
      return "Service";
    case "check_region":
      return "Check × region";
  }
}

export function reportedVerdictLabel(verdict: ProwlerReportedVerdict): string {
  switch (verdict) {
    case "pass":
      return "Passed";
    case "fail":
      return "Failed";
    case "insufficient_evidence":
      return "Insufficient evidence";
  }
}

export function prowlerScanPath(scanId: string, search = ""): string {
  const base = `/prowler-scans/${encodeURIComponent(scanId)}`;
  return search ? `${base}${search.startsWith("?") ? search : `?${search}`}` : base;
}

export function prowlerScansRegisterHref(from: string | null): string {
  if (!from) return "/prowler-scans";
  const cleaned = from.startsWith("?") ? from.slice(1) : from;
  return cleaned ? `/prowler-scans?${cleaned}` : "/prowler-scans";
}
