import type { Check, WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import type { components, paths } from "../generated/schema";
import { peopleOf } from "../people/personRecord";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isBoundedText, isNonNegativeSafeInteger, isRecord, isTimestamp, isValidId } from "../shared/decoders";
import { CUSTOM_RULE_ID_MAX, ID_MAX, PROWLER_MAX_REPORT_BYTES, REGISTER_PAGE_SIZE } from "../shared/limits";
import { ControlScopeError, requestControlResponse } from "./transport";

export { PROWLER_MAX_REPORT_BYTES } from "../shared/limits";
export { createRequestId as createProwlerRequestId } from "../shared/requestId";

type ProwlerEndpoint = paths["/api/controls/{id}/prowler-evidence"];
type ControlFindingsEndpoint = paths["/api/controls/{id}/prowler-findings"];
type ProwlerScansEndpoint = paths["/api/prowler-imports"];
type ProwlerScanFindingsEndpoint = paths["/api/prowler-imports/{id}/findings"];

export type AttachProwlerEvidenceRequest =
  ProwlerEndpoint["post"]["requestBody"]["content"]["application/json"];
export type ProwlerEvidencePage =
  ProwlerEndpoint["get"]["responses"][200]["content"]["application/json"];
export type ProwlerEvidence = components["schemas"]["ProwlerEvidence"];
export type ReportedVerdict = components["schemas"]["ReportedVerdict"];
export type ReportedCoverage = components["schemas"]["ReportedCoverage"];
export type FreshnessAtImport = components["schemas"]["FreshnessAtImport"];

export type ProwlerAccountSource = components["schemas"]["ProwlerAccountSource"];
export type ProwlerAssessmentState = components["schemas"]["ProwlerAssessmentState"];
export type ProwlerScopeItemKind = components["schemas"]["ProwlerScopeItemKind"];
export type ProwlerScopeVerdict = components["schemas"]["ProwlerScopeVerdict"];
export type ProwlerEffectiveVerdict = components["schemas"]["ProwlerEffectiveVerdict"];
export type ProwlerReportedVerdict = components["schemas"]["ProwlerReportedVerdict"];
export type ProwlerScopeAssessmentView = components["schemas"]["ProwlerScopeAssessmentView"];
export type ProwlerFindingView = components["schemas"]["ProwlerFindingView"];
export type ProwlerControlFindingsSummary = components["schemas"]["ProwlerControlFindingsSummary"];
export type ProwlerControlFindingsResponse =
  ControlFindingsEndpoint["get"]["responses"][200]["content"]["application/json"];
export type ProwlerScanImportSummary = components["schemas"]["ProwlerScanImportSummary"];
export type ProwlerScanImportPage =
  ProwlerScansEndpoint["get"]["responses"][200]["content"]["application/json"];
export type ProwlerFindingsPage =
  ProwlerScanFindingsEndpoint["get"]["responses"][200]["content"]["application/json"];
export type FindingVerificationReceipt = components["schemas"]["FindingVerificationReceipt"];
export type FindingVerificationTarget = components["schemas"]["FindingVerificationTarget"];

export const PROWLER_SCANNER_VERSION_RANGE = "5.51.0–5.54.0";
export const PROWLER_CHECK_ID = "s3_account_level_public_access_blocks";
export const PROWLER_VERIFICATION_FORMAT_V1 = "open-compliance.prowler-finding.v1";

const MAX_INT64 = 9223372036854775807n;
const MAX_INT32 = 2147483647;
const RECORD_ID_PATTERN = /^[1-9][0-9]{0,18}$/;
const AWS_ACCOUNT_ID_PATTERN = /^[0-9]{12}$/;
const SOURCE_DIGEST_PATTERN = /^sha256:[a-f0-9]{64}$/;
const CHECK_ID_PATTERN = new RegExp(`^[A-Za-z0-9._-]{1,${CUSTOM_RULE_ID_MAX}}$`);
const WIRE_IDENTIFIER_MAX = 256;
const WIRE_DETAIL_MAX = 512;
const WIRE_NOTE_MAX = 1024;

export type DecodedProwlerReportBytes =
  | { ok: true; byteLength: number; report: string }
  | { ok: false; reason: "empty" | "too_large" | "invalid_utf8"; message: string };

export type PreparedProwlerReportFile =
  | { ok: true; fileName: string; byteLength: number; report: string }
  | { ok: false; reason: "empty" | "too_large" | "invalid_utf8" | "read_failed"; message: string };

export type ProwlerAttachError =
  | { kind: "revision_changed" }
  | { kind: "scope_disabled" }
  | { kind: "request_id_reused"; message: string }
  | { kind: "already_attached"; message: string }
  | { kind: "rejected"; code?: string; message: string }
  | { kind: "transient"; message: string };

export function isRecordId(value: unknown): value is string {
  return typeof value === "string" && RECORD_ID_PATTERN.test(value) && BigInt(value) <= MAX_INT64;
}

export function isValidAwsAccountId(value: unknown): value is string {
  return typeof value === "string" && AWS_ACCOUNT_ID_PATTERN.test(value);
}

function isPositiveInt32(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= MAX_INT32;
}

function isNonNegativeInt32(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= MAX_INT32;
}

function isReportedVerdict(value: unknown): value is ReportedVerdict {
  return value === "pass" || value === "fail";
}

function isProwlerReportedVerdict(value: unknown): value is ProwlerReportedVerdict {
  return value === "pass" || value === "fail" || value === "insufficient_evidence";
}

function isProwlerEffectiveVerdict(value: unknown): value is ProwlerEffectiveVerdict {
  return value === "passed" || value === "failed" || value === "excepted" || value === "insufficient_evidence";
}

function isProwlerScopeVerdict(value: unknown): value is ProwlerScopeVerdict {
  return value === "passed" || value === "failed" || value === "insufficient_evidence";
}

function isProwlerScopeItemKind(value: unknown): value is ProwlerScopeItemKind {
  return value === "check" || value === "region" || value === "service" || value === "check_region";
}

function isProwlerAssessmentState(value: unknown): value is ProwlerAssessmentState {
  return value === "assessed" || value === "not_assessed";
}

function isProwlerAccountSource(value: unknown): value is ProwlerAccountSource {
  return value === "aws_connector" || value === "prowler_settings" || value === "unconfigured";
}

function isReportedCoverage(value: unknown): value is ReportedCoverage {
  return value === "complete" || value === "partial" || value === "unknown";
}

function isFreshnessAtImport(value: unknown): value is FreshnessAtImport {
  return value === "recent" || value === "stale";
}

function isStringList(value: unknown, maxLength: number): value is string[] {
  return Array.isArray(value) && value.every((item) => isBoundedText(item, maxLength));
}

/**
 * Decodes raw file bytes strictly as UTF-8 while preserving every original byte
 * (including any leading UTF-8 BOM, whitespace, and line endings) so the server
 * computes the SHA-256 digest over the exact original file bytes.
 */
export function decodeProwlerReportBytes(bytes: Uint8Array): DecodedProwlerReportBytes {
  if (bytes.byteLength === 0) {
    return {
      ok: false,
      reason: "empty",
      message: "Selected file is empty. Choose an original UTF-8 Prowler JSON-OCSF report up to 256 KiB.",
    };
  }
  if (bytes.byteLength > PROWLER_MAX_REPORT_BYTES) {
    return {
      ok: false,
      reason: "too_large",
      message: `Selected file is ${bytes.byteLength.toLocaleString("en-US")} bytes, which exceeds the 256 KiB (262,144-byte) limit.`,
    };
  }
  try {
    const report = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    return { ok: true, byteLength: bytes.byteLength, report };
  } catch {
    return {
      ok: false,
      reason: "invalid_utf8",
      message: "Selected file is not valid UTF-8. Export the original UTF-8 JSON-OCSF report from Prowler.",
    };
  }
}

export async function readProwlerReportFile(file: File): Promise<PreparedProwlerReportFile> {
  if (file.size === 0) {
    return {
      ok: false,
      reason: "empty",
      message: "Selected file is empty. Choose an original UTF-8 Prowler JSON-OCSF report up to 256 KiB.",
    };
  }
  if (file.size > PROWLER_MAX_REPORT_BYTES) {
    return {
      ok: false,
      reason: "too_large",
      message: `Selected file is ${file.size.toLocaleString("en-US")} bytes, which exceeds the 256 KiB (262,144-byte) limit.`,
    };
  }
  let buffer: ArrayBuffer;
  try {
    buffer = await file.arrayBuffer();
  } catch {
    return {
      ok: false,
      reason: "read_failed",
      message: "Could not read the selected file. Choose the file again.",
    };
  }
  const decoded = decodeProwlerReportBytes(new Uint8Array(buffer));
  if (!decoded.ok) return decoded;
  return { ok: true, fileName: file.name, byteLength: decoded.byteLength, report: decoded.report };
}

export function coverageToCollectionComplete(coverage: ReportedCoverage): boolean | undefined {
  if (coverage === "complete") return true;
  if (coverage === "partial") return false;
  return undefined;
}

export function prowlerRetryKey(
  controlId: string,
  expectedRevision: number,
  coverage: ReportedCoverage,
  report: string,
): string {
  return `${controlId}:${expectedRevision}:${coverage}:${report}`;
}

export function decodeProwlerEvidence(value: unknown): ProwlerEvidence {
  if (!isRecord(value)) {
    throw new ControlScopeError();
  }
  const {
    id,
    controlRevision,
    scannerVersion,
    accountId,
    checkId,
    resourceId,
    observedAt,
    sourceDigest,
    reportedVerdict,
    reportedCoverage,
    freshnessAtImport,
    submittedByMemberId,
    recordedAt,
  } = value;

  if (
    !isRecordId(id)
    || !isPositiveInt32(controlRevision)
    || !isBoundedText(scannerVersion, ID_MAX)
    || !isValidAwsAccountId(accountId)
    || typeof checkId !== "string"
    || !CHECK_ID_PATTERN.test(checkId)
    || !isBoundedText(resourceId, WIRE_IDENTIFIER_MAX)
    || !isTimestamp(observedAt)
    || typeof sourceDigest !== "string"
    || !SOURCE_DIGEST_PATTERN.test(sourceDigest)
    || !isReportedVerdict(reportedVerdict)
    || !isReportedCoverage(reportedCoverage)
    || !isFreshnessAtImport(freshnessAtImport)
    || !isValidMemberId(submittedByMemberId)
    || !isTimestamp(recordedAt)
  ) {
    throw new ControlScopeError();
  }
  const people = peopleOf(value, { submittedBy: "submittedByMemberId" });
  if (!people) throw new ControlScopeError();

  return {
    id,
    controlRevision,
    scannerVersion,
    accountId,
    checkId,
    resourceId,
    observedAt,
    sourceDigest,
    reportedVerdict,
    reportedCoverage,
    freshnessAtImport,
    submittedByMemberId,
    ...people,
    recordedAt,
  };
}

export function decodeProwlerEvidencePage(
  payload: Record<string, unknown>,
  access: WorkspaceAccess,
  before: string | null,
): ProwlerEvidencePage {
  const { evidence, configuredAccountId, nextBefore } = payload;
  if (
    (configuredAccountId !== null && !isValidAwsAccountId(configuredAccountId))
    || !Array.isArray(evidence)
    || evidence.length > REGISTER_PAGE_SIZE
  ) {
    throw new ControlScopeError();
  }

  const records = evidence.map(decodeProwlerEvidence);
  let upperBound = before === null ? null : BigInt(before);
  for (const record of records) {
    const recordId = BigInt(record.id);
    if (upperBound !== null && recordId >= upperBound) {
      throw new ControlScopeError();
    }
    upperBound = recordId;
  }

  if (nextBefore !== null && (!isRecordId(nextBefore) || nextBefore !== records.at(-1)?.id)) {
    throw new ControlScopeError();
  }

  return {
    access,
    configuredAccountId,
    evidence: records,
    nextBefore,
  };
}

export function mergeProwlerEvidence(
  existing: ProwlerEvidence[],
  incoming: ProwlerEvidence[],
): ProwlerEvidence[] {
  const byId = new Map<string, ProwlerEvidence>();
  for (const item of existing) byId.set(item.id, item);
  for (const item of incoming) byId.set(item.id, item);
  return [...byId.values()].sort((left, right) => {
    const leftId = BigInt(left.id);
    const rightId = BigInt(right.id);
    return leftId === rightId ? 0 : rightId > leftId ? 1 : -1;
  });
}

export function decodeProwlerScopeAssessment(value: unknown): ProwlerScopeAssessmentView {
  if (!isRecord(value)) throw new ControlScopeError();
  const {
    itemKind,
    itemKey,
    catalogRuleId,
    assessmentState,
    verdict,
    effectiveVerdict,
    findingCount,
    passedCount,
    failedCount,
    mutedCount,
    exceptedCount,
    insufficientEvidenceCount,
  } = value;

  if (
    !isProwlerScopeItemKind(itemKind)
    || !isBoundedText(itemKey, WIRE_IDENTIFIER_MAX)
    || (catalogRuleId !== null && !isBoundedText(catalogRuleId, WIRE_IDENTIFIER_MAX))
    || !isProwlerAssessmentState(assessmentState)
    || (verdict !== null && !isProwlerScopeVerdict(verdict))
    || (effectiveVerdict !== null && !isProwlerEffectiveVerdict(effectiveVerdict))
    || (assessmentState === "not_assessed" && (verdict !== null || effectiveVerdict !== null))
    || !isNonNegativeInt32(findingCount)
    || !isNonNegativeInt32(passedCount)
    || !isNonNegativeInt32(failedCount)
    || !isNonNegativeInt32(mutedCount)
    || !isNonNegativeInt32(exceptedCount)
    || !isNonNegativeInt32(insufficientEvidenceCount)
  ) {
    throw new ControlScopeError();
  }

  return {
    itemKind,
    itemKey,
    catalogRuleId,
    assessmentState,
    verdict,
    effectiveVerdict,
    findingCount,
    passedCount,
    failedCount,
    mutedCount,
    exceptedCount,
    insufficientEvidenceCount,
  };
}

export function decodeProwlerFinding(value: unknown): ProwlerFindingView {
  if (!isRecord(value)) throw new ControlScopeError();
  const {
    id,
    scanId,
    findingIndex,
    findingUid,
    prowlerCheckId,
    catalogRuleId,
    catalogRuleVersion,
    region,
    service,
    resourceId,
    resourceType,
    checkTitle,
    observedAt,
    rawStatusCode,
    scannerSuppressed,
    suppressionNote,
    reportedVerdict,
    exceptionActive,
    effectiveVerdict,
    countsAsFailure,
    superseded,
    supersededByScanId,
    checkId,
  } = value;

  if (
    !isRecordId(id)
    || !isRecordId(scanId)
    || !isNonNegativeInt32(findingIndex)
    || !isBoundedText(findingUid, WIRE_DETAIL_MAX)
    || typeof prowlerCheckId !== "string"
    || !CHECK_ID_PATTERN.test(prowlerCheckId)
    || (catalogRuleId !== null && !isBoundedText(catalogRuleId, WIRE_IDENTIFIER_MAX))
    || (catalogRuleVersion !== null && !isBoundedText(catalogRuleVersion, WIRE_IDENTIFIER_MAX))
    || !isBoundedText(region, ID_MAX)
    || !isBoundedText(service, CUSTOM_RULE_ID_MAX)
    || !isBoundedText(resourceId, WIRE_DETAIL_MAX)
    || (resourceType !== null && !isBoundedText(resourceType, WIRE_IDENTIFIER_MAX))
    || !isBoundedText(checkTitle, WIRE_DETAIL_MAX)
    || !isTimestamp(observedAt)
    || !isBoundedText(rawStatusCode, ID_MAX)
    || typeof scannerSuppressed !== "boolean"
    || (suppressionNote !== null && !isBoundedText(suppressionNote, WIRE_NOTE_MAX))
    || !isProwlerReportedVerdict(reportedVerdict)
    || typeof exceptionActive !== "boolean"
    || !isProwlerEffectiveVerdict(effectiveVerdict)
    || typeof countsAsFailure !== "boolean"
    || typeof superseded !== "boolean"
    || (supersededByScanId !== null && !isRecordId(supersededByScanId))
    || !isBoundedText(checkId, WIRE_IDENTIFIER_MAX)
  ) {
    throw new ControlScopeError();
  }

  return {
    id,
    scanId,
    findingIndex,
    findingUid,
    prowlerCheckId,
    catalogRuleId,
    catalogRuleVersion,
    region,
    service,
    resourceId,
    resourceType,
    checkTitle,
    observedAt,
    rawStatusCode,
    scannerSuppressed,
    suppressionNote,
    reportedVerdict,
    exceptionActive,
    effectiveVerdict,
    countsAsFailure,
    superseded,
    supersededByScanId,
    checkId,
  };
}

export function decodeControlProwlerFindings(
  payload: Record<string, unknown>,
  access: WorkspaceAccess,
  expectedControlId: string,
): ProwlerControlFindingsResponse {
  const { controlId, catalogRuleIds, summary, scopeAssessments, findings, nextAfter } = payload;
  if (
    controlId !== expectedControlId
    || !isStringList(catalogRuleIds, WIRE_IDENTIFIER_MAX)
    || !isRecord(summary)
    || !isNonNegativeSafeInteger(summary.passingCount)
    || !isNonNegativeSafeInteger(summary.failingCount)
    || !isNonNegativeSafeInteger(summary.exceptedCount)
    || !isNonNegativeSafeInteger(summary.insufficientEvidenceCount)
    || !isNonNegativeSafeInteger(summary.notAssessedCount)
    || typeof summary.hasPassingEvidence !== "boolean"
    || !Array.isArray(scopeAssessments)
    || !Array.isArray(findings)
    || (nextAfter !== null && (!isRecordId(nextAfter) || findings.length === 0))
  ) {
    throw new ControlScopeError();
  }

  return {
    access,
    controlId,
    catalogRuleIds: [...catalogRuleIds],
    summary: {
      passingCount: summary.passingCount,
      failingCount: summary.failingCount,
      exceptedCount: summary.exceptedCount,
      insufficientEvidenceCount: summary.insufficientEvidenceCount,
      notAssessedCount: summary.notAssessedCount,
      hasPassingEvidence: summary.hasPassingEvidence,
    },
    scopeAssessments: scopeAssessments.map(decodeProwlerScopeAssessment),
    findings: findings.map(decodeProwlerFinding),
    nextAfter,
  };
}

export function decodeProwlerScanSummary(value: unknown): ProwlerScanImportSummary {
  if (!isRecord(value)) throw new ControlScopeError();
  const {
    id,
    sourceDigest,
    sourceSizeBytes,
    fileName,
    scannerVersion,
    ocsfSchemaVersion,
    accountId,
    accountSource,
    observedFrom,
    observedAt,
    findingCount,
    passedCount,
    failedCount,
    mutedCount,
    insufficientEvidenceCount,
    expectedChecks,
    expectedRegions,
    expectedServices,
    importedByMemberId,
    importedAt,
    isLatestByObservationTime,
    supersededByScanId,
  } = value;

  if (
    !isRecordId(id)
    || typeof sourceDigest !== "string"
    || !SOURCE_DIGEST_PATTERN.test(sourceDigest)
    || !isNonNegativeInt32(sourceSizeBytes)
    || !isBoundedText(fileName, WIRE_IDENTIFIER_MAX)
    || !isBoundedText(scannerVersion, ID_MAX)
    || !isBoundedText(ocsfSchemaVersion, ID_MAX)
    || !isValidAwsAccountId(accountId)
    || !isProwlerAccountSource(accountSource)
    || !isTimestamp(observedFrom)
    || !isTimestamp(observedAt)
    || !isNonNegativeInt32(findingCount)
    || !isNonNegativeInt32(passedCount)
    || !isNonNegativeInt32(failedCount)
    || !isNonNegativeInt32(mutedCount)
    || !isNonNegativeInt32(insufficientEvidenceCount)
    || !isStringList(expectedChecks, WIRE_IDENTIFIER_MAX)
    || !isStringList(expectedRegions, ID_MAX)
    || !isStringList(expectedServices, CUSTOM_RULE_ID_MAX)
    || !isValidMemberId(importedByMemberId)
    || !isTimestamp(importedAt)
    || typeof isLatestByObservationTime !== "boolean"
    || (supersededByScanId !== null && !isRecordId(supersededByScanId))
  ) {
    throw new ControlScopeError();
  }

  return {
    id,
    sourceDigest,
    sourceSizeBytes,
    fileName,
    scannerVersion,
    ocsfSchemaVersion,
    accountId,
    accountSource,
    observedFrom,
    observedAt,
    findingCount,
    passedCount,
    failedCount,
    mutedCount,
    insufficientEvidenceCount,
    expectedChecks: [...expectedChecks],
    expectedRegions: [...expectedRegions],
    expectedServices: [...expectedServices],
    importedByMemberId,
    importedAt,
    isLatestByObservationTime,
    supersededByScanId,
  };
}

export function decodeProwlerScanImportPage(
  payload: Record<string, unknown>,
  access: WorkspaceAccess,
): ProwlerScanImportPage {
  const { imports, nextAfter } = payload;
  if (!Array.isArray(imports) || (nextAfter !== null && (!isRecordId(nextAfter) || imports.length === 0))) {
    throw new ControlScopeError();
  }
  return {
    access,
    imports: imports.map(decodeProwlerScanSummary),
    nextAfter,
  };
}

export function decodeProwlerFindingsPage(
  payload: Record<string, unknown>,
  access: WorkspaceAccess,
): ProwlerFindingsPage {
  const { findings, nextAfter } = payload;
  if (!Array.isArray(findings) || (nextAfter !== null && (!isRecordId(nextAfter) || findings.length === 0))) {
    throw new ControlScopeError();
  }
  return {
    access,
    findings: findings.map(decodeProwlerFinding),
    nextAfter,
  };
}

export function decodeFindingVerificationReceipt(value: unknown): FindingVerificationReceipt {
  if (!isRecord(value) || value.format !== PROWLER_VERIFICATION_FORMAT_V1 || !isRecord(value.finding)) {
    throw new ControlScopeError();
  }
  const target = value.finding;
  const {
    sourceDigest,
    findingIndex,
    findingUid,
    scannerVersion,
    ocsfSchemaVersion,
    accountId,
    prowlerCheckId,
    region,
    service,
    resourceId,
    observedAt,
    rawStatusCode,
    scannerSuppressed,
    reportedVerdict,
    checkId,
  } = target;

  if (
    typeof sourceDigest !== "string"
    || !SOURCE_DIGEST_PATTERN.test(sourceDigest)
    || !isNonNegativeInt32(findingIndex)
    || !isBoundedText(findingUid, WIRE_DETAIL_MAX)
    || !isBoundedText(scannerVersion, ID_MAX)
    || !isBoundedText(ocsfSchemaVersion, ID_MAX)
    || !isValidAwsAccountId(accountId)
    || typeof prowlerCheckId !== "string"
    || !CHECK_ID_PATTERN.test(prowlerCheckId)
    || !isBoundedText(region, ID_MAX)
    || !isBoundedText(service, CUSTOM_RULE_ID_MAX)
    || !isBoundedText(resourceId, WIRE_DETAIL_MAX)
    || !isTimestamp(observedAt)
    || !isBoundedText(rawStatusCode, ID_MAX)
    || typeof scannerSuppressed !== "boolean"
    || !isProwlerReportedVerdict(reportedVerdict)
    || !isBoundedText(checkId, WIRE_IDENTIFIER_MAX)
  ) {
    throw new ControlScopeError();
  }

  return {
    format: value.format,
    finding: {
      sourceDigest,
      findingIndex,
      findingUid,
      scannerVersion,
      ocsfSchemaVersion,
      accountId,
      prowlerCheckId,
      region,
      service,
      resourceId,
      observedAt,
      rawStatusCode,
      scannerSuppressed,
      reportedVerdict,
      checkId,
    },
  };
}

export function mergeProwlerFindings(
  existing: readonly ProwlerFindingView[],
  incoming: readonly ProwlerFindingView[],
): ProwlerFindingView[] {
  const byId = new Map<string, ProwlerFindingView>();
  for (const item of existing) byId.set(item.id, item);
  for (const item of incoming) byId.set(item.id, item);
  return [...byId.values()];
}

export type ParsedPinnedProwlerCheck = {
  title: string;
  status: Check["status"];
  checkedAt: string;
  scannerVersion?: string;
  sourceDigest?: string;
  findingIndex?: number;
  findingUid?: string;
  prowlerCheckId?: string;
  accountId?: string;
  region?: string;
  service?: string;
  resourceId: string;
  rawStatusCode?: string;
  scannerSuppressed: boolean;
  suppressionNote?: string;
};

const PINNED_SOURCE_PATTERN = /^Prowler\s+([^\s]+)\s+JSON-OCSF\s+\((sha256:[a-f0-9]{64})\)$/;
const PINNED_FINDING_DETAIL_PATTERN =
  /^Finding #(\d+)\s+\(([^)]+)\):\s+check\s+([^\s]+)\s+on\s+(.+)\s+\(([^,]+),\s+([^)]+)\)\s+reported\s+(.+)$/;

/** Extracts structured Prowler finding fields from a frozen IAN-82 check revision. */
export function parsePinnedProwlerCheck(check: Check): ParsedPinnedProwlerCheck {
  const parts = check.repository.split(" · ");
  let accountId = parts.length >= 4 && AWS_ACCOUNT_ID_PATTERN.test(parts[0] ?? "") ? parts[0] : undefined;
  let region = parts.length >= 4 ? parts[1] : undefined;
  let service = parts.length >= 4 ? parts[2] : undefined;
  let resourceId = parts.length >= 4 ? parts.slice(3).join(" · ") : check.repository;

  let scannerVersion: string | undefined;
  let sourceDigest: string | undefined;
  let findingIndex: number | undefined;
  let findingUid: string | undefined;
  let prowlerCheckId: string | undefined;
  let rawStatusCode: string | undefined;
  let scannerSuppressed = false;
  let suppressionNote: string | undefined;

  for (const obs of check.observations) {
    if (obs.label === "Prowler finding") {
      const sourceMatch = PINNED_SOURCE_PATTERN.exec(obs.source);
      if (sourceMatch) {
        scannerVersion = sourceMatch[1];
        sourceDigest = sourceMatch[2];
      }
      const detailMatch = PINNED_FINDING_DETAIL_PATTERN.exec(obs.detail);
      if (detailMatch) {
        findingIndex = Number(detailMatch[1]);
        findingUid = detailMatch[2];
        prowlerCheckId = detailMatch[3];
        resourceId = detailMatch[4] ?? resourceId;
        region = detailMatch[5] ?? region;
        service = detailMatch[6] ?? service;
        rawStatusCode = detailMatch[7];
      }
    } else if (obs.label === "Scanner suppression (muted)") {
      scannerSuppressed = true;
      suppressionNote = obs.detail;
    }
  }

  if (!accountId && check.source?.targetName) {
    const targetParts = check.source.targetName.split(" · ");
    if (targetParts.length >= 4 && AWS_ACCOUNT_ID_PATTERN.test(targetParts[0] ?? "")) {
      accountId = targetParts[0];
    }
  }

  return {
    title: check.title,
    status: check.status,
    checkedAt: check.checkedAt,
    scannerVersion,
    sourceDigest,
    findingIndex,
    findingUid,
    prowlerCheckId,
    accountId,
    region,
    service,
    resourceId,
    rawStatusCode,
    scannerSuppressed,
    suppressionNote,
  };
}

function prowlerEvidencePath(controlId: string): string {
  return `/api/controls/${encodeURIComponent(controlId)}/prowler-evidence`;
}

function prowlerFindingsPath(controlId: string): string {
  return `/api/controls/${encodeURIComponent(controlId)}/prowler-findings`;
}

export async function listControlProwlerFindings(
  access: WorkspaceAccess,
  controlId: string,
  options: { includeSuperseded?: boolean; after?: string | null },
  signal: AbortSignal,
): Promise<ProwlerControlFindingsResponse> {
  if (access.role !== "operator" || access.workspaceId === "demo") {
    throw new ControlScopeError();
  }
  const after = options.after ?? null;
  if (after !== null && !isRecordId(after)) {
    throw new ControlScopeError();
  }
  const params = new URLSearchParams();
  if (options.includeSuperseded) params.set("includeSuperseded", "true");
  if (after !== null) params.set("after", after);
  const query = params.size > 0 ? `?${params}` : "";
  const { payload, status } = await requestControlResponse(
    prowlerFindingsPath(controlId) + query,
    access,
    { signal },
  );
  if (status !== 200) throw new ControlScopeError();
  return decodeControlProwlerFindings(payload, access, controlId);
}

export async function listProwlerScanImports(
  access: WorkspaceAccess,
  after: string | null,
  signal: AbortSignal,
): Promise<ProwlerScanImportPage> {
  if (access.role !== "operator" || access.workspaceId === "demo") {
    throw new ControlScopeError();
  }
  if (after !== null && !isRecordId(after)) {
    throw new ControlScopeError();
  }
  const query = after === null ? "" : `?${new URLSearchParams({ after })}`;
  const { payload, status } = await requestControlResponse(`/api/prowler-imports${query}`, access, {
    signal,
  });
  if (status !== 200) throw new ControlScopeError();
  return decodeProwlerScanImportPage(payload, access);
}

export async function listProwlerScanFindings(
  access: WorkspaceAccess,
  scanId: string,
  options: { controlId?: string; after?: string | null },
  signal: AbortSignal,
): Promise<ProwlerFindingsPage> {
  if (access.role !== "operator" || access.workspaceId === "demo" || !isRecordId(scanId)) {
    throw new ControlScopeError();
  }
  const after = options.after ?? null;
  if (after !== null && !isRecordId(after)) {
    throw new ControlScopeError();
  }
  const params = new URLSearchParams();
  if (options.controlId) params.set("controlId", options.controlId);
  if (after !== null) params.set("after", after);
  const query = params.size > 0 ? `?${params}` : "";
  const { payload, status } = await requestControlResponse(
    `/api/prowler-imports/${encodeURIComponent(scanId)}/findings${query}`,
    access,
    { signal },
  );
  if (status !== 200) throw new ControlScopeError();
  return decodeProwlerFindingsPage(payload, access);
}

export async function readProwlerFindingVerification(
  access: WorkspaceAccess,
  scanId: string,
  findingId: string,
  signal: AbortSignal,
): Promise<FindingVerificationReceipt> {
  if (
    access.role !== "operator"
    || access.workspaceId === "demo"
    || !isRecordId(scanId)
    || !isRecordId(findingId)
  ) {
    throw new ControlScopeError();
  }
  const response = await fetch(
    `/api/prowler-imports/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}/verification`,
    { cache: "no-store", credentials: "same-origin", mode: "same-origin", redirect: "error", signal },
  );
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  }
  if (response.status !== 200) throw new ControlScopeError();
  return decodeFindingVerificationReceipt(payload);
}

export async function listProwlerEvidence(
  access: WorkspaceAccess,
  controlId: string,
  before: string | null,
  signal: AbortSignal,
): Promise<ProwlerEvidencePage> {
  if (access.role !== "operator" || access.workspaceId === "demo") {
    throw new ControlScopeError();
  }
  if (before !== null && !isRecordId(before)) {
    throw new ControlScopeError();
  }
  const query = before === null ? "" : `?${new URLSearchParams({ before })}`;
  const { payload, status } = await requestControlResponse(
    prowlerEvidencePath(controlId) + query,
    access,
    { signal },
  );
  if (status !== 200) throw new ControlScopeError();
  return decodeProwlerEvidencePage(payload, access, before);
}

export async function attachProwlerEvidence(
  access: WorkspaceAccess,
  controlId: string,
  expectedRevision: number,
  input: { report: string; coverage: ReportedCoverage },
  requestId: string,
  signal: AbortSignal,
  expectedAccountId: string | null = null,
): Promise<{ status: 200 | 201; evidence: ProwlerEvidence }> {
  if (
    access.role !== "operator"
    || access.workspaceId === "demo"
    || !isPositiveInt32(expectedRevision)
    || !isValidId(requestId)
  ) {
    throw new ControlScopeError();
  }
  const byteLength = new TextEncoder().encode(input.report).byteLength;
  if (byteLength === 0 || byteLength > PROWLER_MAX_REPORT_BYTES) {
    throw new ControlScopeError();
  }
  const collectionComplete = coverageToCollectionComplete(input.coverage);
  const body: AttachProwlerEvidenceRequest = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    expectedRevision,
    report: input.report,
    ...(collectionComplete !== undefined ? { collectionComplete } : {}),
  };
  const { payload, status } = await requestControlResponse(prowlerEvidencePath(controlId), access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  const evidence = decodeProwlerEvidence(payload.evidence);
  if (
    evidence.controlRevision !== expectedRevision
    || evidence.submittedByMemberId !== access.memberId
    || evidence.reportedCoverage !== input.coverage
    || (status === 201 && expectedAccountId !== null && evidence.accountId !== expectedAccountId)
  ) {
    throw new ControlScopeError();
  }
  return { status, evidence };
}

export function mapProwlerAttachError(
  failure: unknown,
  configuredAccountId: string | null,
  expectedRevision: number,
): ProwlerAttachError {
  if (failure instanceof ApiError) {
    if (failure.status === 409) {
      if (failure.code === "revision_changed") {
        return { kind: "revision_changed" };
      }
      if (failure.code === "request_id_reused") {
        return {
          kind: "request_id_reused",
          message: "This request ID conflicts with an earlier scanner attachment. Retry now to submit with a new request ID, or select a different file.",
        };
      }
      if (failure.code === "prowler_report_already_attached") {
        return {
          kind: "already_attached",
          message: `This exact Prowler report file is already attached to control revision ${expectedRevision}.`,
        };
      }
    }

    if (failure.status === 404) {
      return { kind: "scope_disabled" };
    }

    if (failure.status === 413) {
      return {
        kind: "rejected",
        code: failure.code ?? "payload_too_large",
        message:
          "The JSON-encoded report request exceeds the server payload size limit. Export a smaller unmodified Prowler JSON-OCSF report.",
      };
    }

    if (failure.status === 400) {
      switch (failure.code) {
        case "invalid_prowler_report":
          return {
            kind: "rejected",
            code: failure.code,
            message: "The file could not be parsed as a valid Prowler JSON-OCSF report within the 256 KiB limit.",
          };
        case "unsupported_prowler_report":
          return {
            kind: "rejected",
            code: failure.code,
            message: `Only Prowler ${PROWLER_SCANNER_VERSION_RANGE} AWS ${PROWLER_CHECK_ID} OCSF findings (class 2004, status New, PASS or FAIL) are supported.`,
          };
        case "prowler_finding_missing":
          return {
            kind: "rejected",
            code: failure.code,
            message: "The report does not contain a finding and resource entry for this check.",
          };
        case "prowler_report_ambiguous":
          return {
            kind: "rejected",
            code: failure.code,
            message: "The report contains multiple findings or resources. Export a report with exactly one finding for this check.",
          };
        case "prowler_scope_mismatch":
          return {
            kind: "rejected",
            code: failure.code,
            message: configuredAccountId
              ? `The report AWS account or resource ARN does not match configured account ${configuredAccountId}.`
              : "The report AWS account or resource ARN does not match the configured import scope.",
          };
        case "prowler_finding_suppressed":
          return {
            kind: "rejected",
            code: failure.code,
            message: "Suppressed Prowler findings cannot be attached as control evidence.",
          };
        case "prowler_observation_in_future":
          return {
            kind: "rejected",
            code: failure.code,
            message: "The report observation time is in the future and was rejected.",
          };
        default:
          return {
            kind: "rejected",
            code: failure.code,
            message: "The Prowler report was rejected. Verify that it is an unmodified JSON-OCSF export for the configured AWS account.",
          };
      }
    }
  }

  return {
    kind: "transient",
    message: "Could not attach the Prowler report right now. Retry with the same file to keep this request idempotent.",
  };
}
