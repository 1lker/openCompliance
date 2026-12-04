import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import type { components, paths } from "../generated/schema";
import { peopleOf } from "../people/personRecord";
import { ControlApiError, ControlScopeError, requestControlResponse } from "./transport";

type ProwlerEndpoint = paths["/api/controls/{id}/prowler-evidence"];
export type AttachProwlerEvidenceRequest =
  ProwlerEndpoint["post"]["requestBody"]["content"]["application/json"];
export type ProwlerEvidencePage =
  ProwlerEndpoint["get"]["responses"][200]["content"]["application/json"];
export type ProwlerEvidence = components["schemas"]["ProwlerEvidence"];
export type ReportedVerdict = components["schemas"]["ReportedVerdict"];
export type ReportedCoverage = components["schemas"]["ReportedCoverage"];
export type FreshnessAtImport = components["schemas"]["FreshnessAtImport"];

/** Matches `MAX_REPORT_BYTES` in `apps/api/src/control_register/prowler/report.rs`. */
export const PROWLER_MAX_REPORT_BYTES = 256 * 1024;
export const PROWLER_SCANNER_VERSION = "5.53.0";
export const PROWLER_CHECK_ID = "s3_account_level_public_access_blocks";

const MAX_INT64 = 9223372036854775807n;
const MAX_INT32 = 2147483647;
const PAGE_SIZE = 30;
const RECORD_ID_PATTERN = /^[1-9][0-9]{0,18}$/;
const AWS_ACCOUNT_ID_PATTERN = /^[0-9]{12}$/;
const SOURCE_DIGEST_PATTERN = /^sha256:[a-f0-9]{64}$/;
const CHECK_ID_PATTERN = /^[A-Za-z0-9._-]{1,128}$/;
const REQUEST_ID_PATTERN = /^[a-z0-9_-]{1,64}$/;
const CONTROL_CHAR_PATTERN = /[\u0000-\u001f\u007f]/;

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

function isValidTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isPositiveInt32(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= MAX_INT32;
}

function isReportedVerdict(value: unknown): value is ReportedVerdict {
  return value === "pass" || value === "fail";
}

function isReportedCoverage(value: unknown): value is ReportedCoverage {
  return value === "complete" || value === "partial" || value === "unknown";
}

function isFreshnessAtImport(value: unknown): value is FreshnessAtImport {
  return value === "recent" || value === "stale";
}

function isBoundedText(value: unknown, maxLength: number): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= maxLength && !CONTROL_CHAR_PATTERN.test(value);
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

export function createProwlerRequestId(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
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
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new ControlScopeError();
  }
  const raw = value as Record<string, unknown>;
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
  } = raw;

  if (
    !isRecordId(id)
    || !isPositiveInt32(controlRevision)
    || !isBoundedText(scannerVersion, 64)
    || !isValidAwsAccountId(accountId)
    || typeof checkId !== "string"
    || !CHECK_ID_PATTERN.test(checkId)
    || !isBoundedText(resourceId, 256)
    || !isValidTimestamp(observedAt)
    || typeof sourceDigest !== "string"
    || !SOURCE_DIGEST_PATTERN.test(sourceDigest)
    || !isReportedVerdict(reportedVerdict)
    || !isReportedCoverage(reportedCoverage)
    || !isFreshnessAtImport(freshnessAtImport)
    || !isValidMemberId(submittedByMemberId)
    || !isValidTimestamp(recordedAt)
  ) {
    throw new ControlScopeError();
  }
  const people = peopleOf(raw, { submittedBy: "submittedByMemberId" });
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
    || evidence.length > PAGE_SIZE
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

function prowlerEvidencePath(controlId: string): string {
  return `/api/controls/${encodeURIComponent(controlId)}/prowler-evidence`;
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
    || !REQUEST_ID_PATTERN.test(requestId)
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
  if (failure instanceof ControlApiError) {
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
            message: `Only Prowler ${PROWLER_SCANNER_VERSION} AWS ${PROWLER_CHECK_ID} OCSF findings (class 2004, status New, PASS or FAIL) are supported.`,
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
