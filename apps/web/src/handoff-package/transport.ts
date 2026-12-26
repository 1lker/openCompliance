import type { WorkspaceAccess } from "../api";
import { isMember, isRestrictedExportClass } from "../audit-engagements/helpers";
import { fetchJson, parseErrorResponse } from "../audit-engagements/transport";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";
import { isNonNegativeSafeInteger, isRecord, isTimestamp } from "../shared/decoders";

export type HandoffExport = components["schemas"]["HandoffExport"];
export type HandoffExports = Pick<components["schemas"]["HandoffExports"], "signingConfigured" | "signingFingerprint" | "mlDsaFingerprint" | "exports" | "nextAfter">;
export type HandoffPreviewSections = components["schemas"]["HandoffPreviewSections"];
export type HandoffPreviewOmitted = components["schemas"]["HandoffPreviewOmitted"];
export type HandoffPreviewBlocking = components["schemas"]["HandoffPreviewBlocking"];
export type HandoffNotIncluded = components["schemas"]["NotIncluded"];
export type HandoffPreviewResponse = components["schemas"]["HandoffPreview"];
export type HandoffPreview = Pick<
  HandoffPreviewResponse,
  "restrictedExportClasses" | "sections" | "redacted" | "omitted" | "blocking" | "notIncluded"
>;
export type SigningKey = components["schemas"]["SigningKey"];
export type SigningKeys = Pick<components["schemas"]["SigningKeys"], "configured" | "keys" | "nextAfter">;
export type EngagementStateAtExport = "completed" | "revoked" | "open";

export const SIGNING_KEYS_PATH = "/api/handoff-signing-keys";
export const PACKAGE_FILE_NAME = "open-compliance-audit-handoff.zip";

const notIncludedKinds: readonly string[] = [
  "dataSubjectRequests",
  "processingRecords",
  "impactAssessments",
  "transferAssessments",
  "responsibilityRegister",
] satisfies HandoffNotIncluded["kind"][];

const states: readonly string[] = ["completed", "revoked", "open"];

function isExport(value: unknown): value is HandoffExport {
  return isRecord(value) && typeof value.id === "string" && isTimestamp(value.exportedAt)
    && isRecord(value.exportedBy) && isPersonOf(value.exportedBy, typeof value.exportedBy.id === "string" ? value.exportedBy.id : null)
    && typeof value.packageDigest === "string" && Number.isSafeInteger(value.packageSize) && typeof value.keyFingerprint === "string"
    && (value.mlDsaFingerprint === null || typeof value.mlDsaFingerprint === "string")
    && typeof value.engagementState === "string" && states.includes(value.engagementState);
}

function isKey(value: unknown): value is SigningKey {
  return isRecord(value) && typeof value.id === "string" && typeof value.publicKey === "string" && typeof value.fingerprint === "string"
    && ((value.mlDsaFingerprint === null && value.mlDsaPublicKey === null)
      || (typeof value.mlDsaFingerprint === "string" && typeof value.mlDsaPublicKey === "string"))
    && isTimestamp(value.activatedAt) && (value.retiredAt === null || isTimestamp(value.retiredAt))
    && (value.createdBy === null
      ? typeof value.createdForExportId === "string"
      : isRecord(value.createdBy) && isPersonOf(value.createdBy, typeof value.createdBy.id === "string" ? value.createdBy.id : null)
        && value.createdForExportId === null);
}

const exportsPath = (engagementId: string) => `/api/audit-engagements/${encodeURIComponent(engagementId)}/exports`;
const exportPreviewPath = (engagementId: string) => `/api/audit-engagements/${encodeURIComponent(engagementId)}/export-preview`;

function decodePreviewSections(value: unknown): HandoffPreviewSections | null {
  if (!isRecord(value)) return null;
  const controls = value.controls === undefined ? 0 : value.controls;
  const populations = value.populations === undefined ? 0 : value.populations;
  const populationSamples = value.populationSamples === undefined ? 0 : value.populationSamples;
  const requests = value.requests === undefined ? 0 : value.requests;
  // An older server sends no counts for these, because its packages do not carry them.
  const { vendors = 0, incidents = 0, changes = 0, vulnerabilities = 0, requirementsNotApplicable = 0 } = value;
  if (
    !isNonNegativeSafeInteger(value.checks)
    || !isNonNegativeSafeInteger(value.reports)
    || !isNonNegativeSafeInteger(value.documentVersions)
    || !isNonNegativeSafeInteger(controls)
    || !isNonNegativeSafeInteger(value.manualEvidence)
    || !isNonNegativeSafeInteger(value.prowlerEvidence)
    || !isNonNegativeSafeInteger(value.policies)
    || !isNonNegativeSafeInteger(value.policyRosters)
    || !isNonNegativeSafeInteger(value.risks)
    || !isNonNegativeSafeInteger(value.riskSnapshots)
    || !isNonNegativeSafeInteger(value.iso27001Soa)
    || !isNonNegativeSafeInteger(value.applicabilityStatement)
    || !isNonNegativeSafeInteger(value.githubWindowSample)
    || !isNonNegativeSafeInteger(value.githubRepositories)
    || !isNonNegativeSafeInteger(value.governanceRecords ?? 0)
    || !isNonNegativeSafeInteger(value.internalAudits)
    || !isNonNegativeSafeInteger(value.managementReviews)
    || !isNonNegativeSafeInteger(value.nonconformities)
    || !isNonNegativeSafeInteger(value.scopeEntries)
    || !isNonNegativeSafeInteger(value.feedback)
    || !isNonNegativeSafeInteger(value.auditTeam)
    || !isNonNegativeSafeInteger(populations)
    || !isNonNegativeSafeInteger(populationSamples)
    || !isNonNegativeSafeInteger(requests)
    || !isNonNegativeSafeInteger(vendors)
    || !isNonNegativeSafeInteger(incidents)
    || !isNonNegativeSafeInteger(changes)
    || !isNonNegativeSafeInteger(vulnerabilities)
    || !isNonNegativeSafeInteger(requirementsNotApplicable)
  ) {
    return null;
  }
  return {
    checks: value.checks,
    reports: value.reports,
    documentVersions: value.documentVersions,
    controls,
    manualEvidence: value.manualEvidence,
    prowlerEvidence: value.prowlerEvidence,
    policies: value.policies,
    policyRosters: value.policyRosters,
    risks: value.risks,
    riskSnapshots: value.riskSnapshots,
    iso27001Soa: value.iso27001Soa,
    applicabilityStatement: value.applicabilityStatement,
    githubWindowSample: value.githubWindowSample,
    githubRepositories: value.githubRepositories,
    governanceRecords: isNonNegativeSafeInteger(value.governanceRecords) ? value.governanceRecords : 0,
    internalAudits: value.internalAudits,
    managementReviews: value.managementReviews,
    nonconformities: value.nonconformities,
    scopeEntries: value.scopeEntries,
    feedback: value.feedback,
    auditTeam: value.auditTeam,
    populations,
    populationSamples,
    requests,
    vendors,
    incidents,
    changes,
    vulnerabilities,
    requirementsNotApplicable,
  };
}

function decodePreviewOmitted(value: unknown): HandoffPreviewOmitted | null {
  if (
    !isRecord(value)
    || !isNonNegativeSafeInteger(value.withdrawn)
    || !isNonNegativeSafeInteger(value.tombstoned)
  ) {
    return null;
  }
  return {
    withdrawn: value.withdrawn,
    tombstoned: value.tombstoned,
  };
}

function decodePreviewBlocking(value: unknown): HandoffPreviewBlocking | null {
  if (!isRecord(value) || !isNonNegativeSafeInteger(value.awaitingRedaction)) {
    return null;
  }
  return { awaitingRedaction: value.awaitingRedaction };
}

function isNotIncluded(value: unknown): value is HandoffNotIncluded {
  return isRecord(value) && typeof value.kind === "string" && notIncludedKinds.includes(value.kind)
    && isNonNegativeSafeInteger(value.count);
}

/** Read-only preview of what `POST /api/audit-engagements/{id}/export` includes, omits, or blocks on. */
export async function loadHandoffPreview(
  engagementId: string,
  signal: AbortSignal,
): Promise<HandoffPreviewResponse> {
  const payload = await fetchJson(exportPreviewPath(engagementId), { method: "GET", signal });
  if (!isRecord(payload) || !isMember(payload.access)) {
    throw new Error("Invalid export preview");
  }
  const sections = decodePreviewSections(payload.sections);
  const omitted = decodePreviewOmitted(payload.omitted);
  const blocking = decodePreviewBlocking(payload.blocking);
  const restrictedExportClasses = payload.restrictedExportClasses;
  if (
    !sections
    || !omitted
    || !blocking
    || !isNonNegativeSafeInteger(payload.redacted)
    || !Array.isArray(restrictedExportClasses)
    || !restrictedExportClasses.every(isRestrictedExportClass)
    || !Array.isArray(payload.notIncluded)
    || !payload.notIncluded.every(isNotIncluded)
  ) {
    throw new Error("Invalid export preview");
  }
  return {
    access: payload.access,
    restrictedExportClasses,
    sections,
    redacted: payload.redacted,
    omitted,
    blocking,
    notIncluded: payload.notIncluded,
  };
}

/** One page of the packages exported for an engagement, newest first, and the key that signs the next one; `after` is the previous page's `nextAfter`. */
export async function loadHandoffExports(engagementId: string, signal: AbortSignal, after?: string): Promise<HandoffExports> {
  const path = after ? `${exportsPath(engagementId)}?${new URLSearchParams({ after })}` : exportsPath(engagementId);
  const payload = await fetchJson(path, { method: "GET", signal });
  if (!isRecord(payload) || typeof payload.signingConfigured !== "boolean"
    || (payload.mlDsaFingerprint !== null && typeof payload.mlDsaFingerprint !== "string")
    || (payload.signingFingerprint !== null && typeof payload.signingFingerprint !== "string")
    || !Array.isArray(payload.exports) || !payload.exports.every(isExport)
    || (payload.nextAfter !== null && typeof payload.nextAfter !== "string")) {
    throw new Error("Invalid export history");
  }
  return {
    signingConfigured: payload.signingConfigured,
    signingFingerprint: payload.signingFingerprint,
    mlDsaFingerprint: payload.mlDsaFingerprint,
    exports: payload.exports,
    nextAfter: payload.nextAfter,
  };
}

/** Exports a new signed package; the server records it before the download starts. */
export async function exportHandoffPackage(
  engagementId: string,
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<Blob> {
  const response = await fetch(`/api/audit-engagements/${encodeURIComponent(engagementId)}/export`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId }),
    cache: "no-store",
    signal,
  });
  if (!response.ok) throw await parseErrorResponse(response);
  return response.blob();
}

function decodeKeys(payload: Record<string, unknown>): SigningKeys {
  if (typeof payload.configured !== "boolean" || !Array.isArray(payload.keys) || !payload.keys.every(isKey)
    || (payload.nextAfter !== null && typeof payload.nextAfter !== "string")) {
    throw new Error("Invalid signing keys");
  }
  return { configured: payload.configured, keys: payload.keys, nextAfter: payload.nextAfter };
}

/** One page of keys, newest first; `after` is the previous page's `nextAfter`. */
export async function loadSigningKeys(access: WorkspaceAccess, signal: AbortSignal, after?: string): Promise<SigningKeys> {
  const path = after ? `${SIGNING_KEYS_PATH}?${new URLSearchParams({ after })}` : SIGNING_KEYS_PATH;
  return decodeKeys(await requestControlPayload(path, access, { signal }));
}

export async function rotateSigningKey(access: WorkspaceAccess, requestId: string): Promise<SigningKeys> {
  return decodeKeys(await requestControlPayload(`${SIGNING_KEYS_PATH}/rotate`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId }),
  }));
}
