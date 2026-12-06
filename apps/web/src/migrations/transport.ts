import { ApiError, type WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { ControlScopeError, isControlDate } from "../controls/transport";
import type { Classification } from "../evidence-documents/transport";
import { personOf } from "../people/personRecord";
import type { PersonRecord } from "../ui/Person";

export type SourcePlatform = "ciso_assistant";

export type ObservationPeriod =
  | { kind: "period"; periodFrom: string; periodUntil: string }
  | { kind: "as_of"; asOfOn: string };

export type MigrationFindingCategory =
  | "missing_link"
  | "unsupported_field"
  | "unsupported_entity"
  | "outside_period"
  | "validation_rejected"
  | "no_inferred_pass";

export interface MigrationCounts {
  controlsCreated: number;
  controlsReused: number;
  evidenceDocumentsCreated: number;
  evidenceDocumentsReused: number;
  evidenceVersionsCreated: number;
  evidenceVersionsReused: number;
  controlDocumentPinsCreated: number;
  controlDocumentPinsReused: number;
  policiesCreated: number;
  policiesReused: number;
  requirementMappingsCreated: number;
  requirementMappingsReused: number;
  policyControlLinksCreated: number;
  policyControlLinksReused: number;
  missingLinks: number;
  unsupportedItems: number;
  outsidePeriodEvidence: number;
  provenanceOnlyItems: number;
}

export interface MigrationImportSummary {
  id: string;
  sourcePlatform: SourcePlatform;
  sourceWorkspaceId: string;
  sourceWorkspaceName: string | null;
  archiveFileName: string | null;
  archiveDigest: string;
  observationPeriod: ObservationPeriod | null;
  includeOutsidePeriodEvidence: boolean;
  defaultClassification: Classification;
  defaultNextReviewOn: string;
  status: "completed";
  importedAt: string;
  importedByMemberId: string;
  importedBy: PersonRecord | null;
  counts: MigrationCounts;
}

export interface MigrationListPage {
  access: WorkspaceAccess;
  documentStorageAvailable: boolean;
  maxArchiveBytes: number;
  maxEvidenceFileBytes: number;
  allowedEvidenceTypes: string[];
  imports: MigrationImportSummary[];
  nextBefore: string | null;
}

export interface MigrationPreviewPreservedItem {
  sourceEntityType: string;
  sourceId: string;
  sourceVersion: string | null;
  sourceCode: string | null;
  label: string;
  targetEntityType: string;
  action: "create" | "reuse";
  existingTargetId: string | null;
  governingDate: string | null;
  contentDigest: string | null;
  detail: string | null;
}

export interface MigrationFindingItem {
  sourceEntityType: string;
  sourceId: string;
  sourceLabel: string | null;
  category: MigrationFindingCategory;
  reasonCode: string;
  detail: string;
  governingDate: string | null;
}

export interface MigrationPreviewResponse {
  access: WorkspaceAccess;
  sourcePlatform: SourcePlatform;
  sourceWorkspaceId: string;
  sourceWorkspaceName: string | null;
  archiveFileName: string | null;
  archiveDigest: string;
  alreadyImported: boolean;
  existingImportId: string | null;
  observationPeriod: ObservationPeriod | null;
  includeOutsidePeriodEvidence: boolean;
  defaultClassification: Classification;
  defaultNextReviewOn: string;
  counts: MigrationCounts;
  preservedRecords: MigrationPreviewPreservedItem[];
  missingLinks: MigrationFindingItem[];
  unsupportedItems: MigrationFindingItem[];
  outsidePeriodEvidence: MigrationFindingItem[];
  provenanceOnlyItems: MigrationFindingItem[];
}

export interface MigrationSourceLink {
  id: string;
  sourceEntityType: string;
  sourceId: string;
  sourceVersion: string | null;
  sourceCode: string | null;
  sourceLabel: string | null;
  targetEntityType: string;
  targetId: string;
  targetVersionOrRevision: string | null;
  contentDigest: string | null;
  disposition: "created" | "reused";
}

export interface MigrationUnresolvedItem {
  id: string;
  sourceEntityType: string;
  sourceId: string;
  sourceLabel: string | null;
  category: MigrationFindingCategory;
  reasonCode: string;
  detail: string;
  governingDate: string | null;
}

export interface MigrationReportResponse {
  access: WorkspaceAccess;
  alreadyImported: boolean;
  import: MigrationImportSummary;
  sourceLinks: MigrationSourceLink[];
  nextAfterLinkId: string | null;
  unresolvedItems: MigrationUnresolvedItem[];
  nextAfterUnresolvedId: string | null;
}

export interface MigrationOptions {
  sourcePlatform: SourcePlatform;
  periodMode: "none" | "period" | "as_of";
  periodFrom: string | null;
  periodUntil: string | null;
  asOfOn: string | null;
  defaultClassification: Classification;
  defaultNextReviewOn: string;
  includeOutsidePeriodEvidence: boolean;
}

export class MigrationApiError extends ApiError {
  constructor(status: number, readonly code?: string) {
    super(status);
    this.name = "MigrationApiError";
  }
}

const MIGRATIONS_PATH = "/api/migrations";
const READ_TIMEOUT_MS = 10_000;
const POSITIVE_ID = /^[1-9][0-9]*$/;
const CLASSIFICATIONS: ReadonlySet<string> = new Set(["internal", "confidential", "restricted"]);
const FINDING_CATEGORIES: ReadonlySet<string> = new Set([
  "missing_link",
  "unsupported_field",
  "unsupported_entity",
  "outside_period",
  "validation_rejected",
  "no_inferred_pass",
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isId(value: unknown): value is string {
  return typeof value === "string" && POSITIVE_ID.test(value);
}

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isClassification(value: unknown): value is Classification {
  return typeof value === "string" && CLASSIFICATIONS.has(value);
}

function isFindingCategory(value: unknown): value is MigrationFindingCategory {
  return typeof value === "string" && FINDING_CATEGORIES.has(value);
}

function optionalString(value: unknown): string | null | undefined {
  if (value === undefined || value === null) return null;
  return typeof value === "string" ? value : undefined;
}

function optionalDate(value: unknown): string | null | undefined {
  if (value === undefined || value === null) return null;
  return isControlDate(value) ? value : undefined;
}

function decodeObservationPeriod(value: unknown): ObservationPeriod | null | undefined {
  if (value === undefined || value === null) return null;
  if (!isRecord(value)) return undefined;
  if (value.kind === "period" && isControlDate(value.periodFrom) && isControlDate(value.periodUntil)) {
    return { kind: "period", periodFrom: value.periodFrom, periodUntil: value.periodUntil };
  }
  if (value.kind === "as_of" && isControlDate(value.asOfOn)) {
    return { kind: "as_of", asOfOn: value.asOfOn };
  }
  return undefined;
}

function decodeCounts(value: unknown): MigrationCounts | undefined {
  if (!isRecord(value)) return undefined;
  const keys = [
    "controlsCreated",
    "controlsReused",
    "evidenceDocumentsCreated",
    "evidenceDocumentsReused",
    "evidenceVersionsCreated",
    "evidenceVersionsReused",
    "controlDocumentPinsCreated",
    "controlDocumentPinsReused",
    "policiesCreated",
    "policiesReused",
    "requirementMappingsCreated",
    "requirementMappingsReused",
    "policyControlLinksCreated",
    "policyControlLinksReused",
    "missingLinks",
    "unsupportedItems",
    "outsidePeriodEvidence",
    "provenanceOnlyItems",
  ] as const;
  for (const key of keys) {
    if (!isCount(value[key])) return undefined;
  }
  return {
    controlsCreated: value.controlsCreated as number,
    controlsReused: value.controlsReused as number,
    evidenceDocumentsCreated: value.evidenceDocumentsCreated as number,
    evidenceDocumentsReused: value.evidenceDocumentsReused as number,
    evidenceVersionsCreated: value.evidenceVersionsCreated as number,
    evidenceVersionsReused: value.evidenceVersionsReused as number,
    controlDocumentPinsCreated: value.controlDocumentPinsCreated as number,
    controlDocumentPinsReused: value.controlDocumentPinsReused as number,
    policiesCreated: value.policiesCreated as number,
    policiesReused: value.policiesReused as number,
    requirementMappingsCreated: value.requirementMappingsCreated as number,
    requirementMappingsReused: value.requirementMappingsReused as number,
    policyControlLinksCreated: value.policyControlLinksCreated as number,
    policyControlLinksReused: value.policyControlLinksReused as number,
    missingLinks: value.missingLinks as number,
    unsupportedItems: value.unsupportedItems as number,
    outsidePeriodEvidence: value.outsidePeriodEvidence as number,
    provenanceOnlyItems: value.provenanceOnlyItems as number,
  };
}

function decodeImportSummary(value: unknown): MigrationImportSummary | undefined {
  if (!isRecord(value)) return undefined;
  if (
    !isId(value.id)
    || value.sourcePlatform !== "ciso_assistant"
    || typeof value.sourceWorkspaceId !== "string"
    || typeof value.archiveDigest !== "string"
    || typeof value.includeOutsidePeriodEvidence !== "boolean"
    || !isClassification(value.defaultClassification)
    || !isControlDate(value.defaultNextReviewOn)
    || value.status !== "completed"
    || typeof value.importedAt !== "string"
    || !Number.isFinite(Date.parse(value.importedAt))
    || !isValidMemberId(value.importedByMemberId)
  ) {
    return undefined;
  }
  const sourceWorkspaceName = optionalString(value.sourceWorkspaceName);
  const archiveFileName = optionalString(value.archiveFileName);
  const observationPeriod = decodeObservationPeriod(value.observationPeriod);
  const importedBy = personOf(value.importedBy, value.importedByMemberId);
  const counts = decodeCounts(value.counts);
  if (
    sourceWorkspaceName === undefined
    || archiveFileName === undefined
    || observationPeriod === undefined
    || importedBy === undefined
    || !counts
  ) {
    return undefined;
  }
  return {
    id: value.id,
    sourcePlatform: value.sourcePlatform,
    sourceWorkspaceId: value.sourceWorkspaceId,
    sourceWorkspaceName,
    archiveFileName,
    archiveDigest: value.archiveDigest,
    observationPeriod,
    includeOutsidePeriodEvidence: value.includeOutsidePeriodEvidence,
    defaultClassification: value.defaultClassification,
    defaultNextReviewOn: value.defaultNextReviewOn,
    status: "completed",
    importedAt: value.importedAt,
    importedByMemberId: value.importedByMemberId,
    importedBy,
    counts,
  };
}

function decodePreservedItem(value: unknown): MigrationPreviewPreservedItem | undefined {
  if (!isRecord(value)) return undefined;
  if (
    typeof value.sourceEntityType !== "string"
    || typeof value.sourceId !== "string"
    || typeof value.label !== "string"
    || typeof value.targetEntityType !== "string"
    || (value.action !== "create" && value.action !== "reuse")
  ) {
    return undefined;
  }
  const sourceVersion = optionalString(value.sourceVersion);
  const sourceCode = optionalString(value.sourceCode);
  const existingTargetId = optionalString(value.existingTargetId);
  const governingDate = optionalDate(value.governingDate);
  const contentDigest = optionalString(value.contentDigest);
  const detail = optionalString(value.detail);
  if (
    sourceVersion === undefined
    || sourceCode === undefined
    || existingTargetId === undefined
    || governingDate === undefined
    || contentDigest === undefined
    || detail === undefined
  ) {
    return undefined;
  }
  return {
    sourceEntityType: value.sourceEntityType,
    sourceId: value.sourceId,
    sourceVersion,
    sourceCode,
    label: value.label,
    targetEntityType: value.targetEntityType,
    action: value.action,
    existingTargetId,
    governingDate,
    contentDigest,
    detail,
  };
}

function decodeFindingItem(value: unknown): MigrationFindingItem | undefined {
  if (!isRecord(value)) return undefined;
  if (
    typeof value.sourceEntityType !== "string"
    || typeof value.sourceId !== "string"
    || !isFindingCategory(value.category)
    || typeof value.reasonCode !== "string"
    || typeof value.detail !== "string"
  ) {
    return undefined;
  }
  const sourceLabel = optionalString(value.sourceLabel);
  const governingDate = optionalDate(value.governingDate);
  if (sourceLabel === undefined || governingDate === undefined) return undefined;
  return {
    sourceEntityType: value.sourceEntityType,
    sourceId: value.sourceId,
    sourceLabel,
    category: value.category,
    reasonCode: value.reasonCode,
    detail: value.detail,
    governingDate,
  };
}

function decodeSourceLink(value: unknown): MigrationSourceLink | undefined {
  if (!isRecord(value)) return undefined;
  if (
    !isId(value.id)
    || typeof value.sourceEntityType !== "string"
    || typeof value.sourceId !== "string"
    || typeof value.targetEntityType !== "string"
    || typeof value.targetId !== "string"
    || (value.disposition !== "created" && value.disposition !== "reused")
  ) {
    return undefined;
  }
  const sourceVersion = optionalString(value.sourceVersion);
  const sourceCode = optionalString(value.sourceCode);
  const sourceLabel = optionalString(value.sourceLabel);
  const targetVersionOrRevision = optionalString(value.targetVersionOrRevision);
  const contentDigest = optionalString(value.contentDigest);
  if (
    sourceVersion === undefined
    || sourceCode === undefined
    || sourceLabel === undefined
    || targetVersionOrRevision === undefined
    || contentDigest === undefined
  ) {
    return undefined;
  }
  return {
    id: value.id,
    sourceEntityType: value.sourceEntityType,
    sourceId: value.sourceId,
    sourceVersion,
    sourceCode,
    sourceLabel,
    targetEntityType: value.targetEntityType,
    targetId: value.targetId,
    targetVersionOrRevision,
    contentDigest,
    disposition: value.disposition,
  };
}

function decodeUnresolvedItem(value: unknown): MigrationUnresolvedItem | undefined {
  if (!isRecord(value)) return undefined;
  if (!isId(value.id)) return undefined;
  const finding = decodeFindingItem(value);
  if (!finding) return undefined;
  return { id: value.id, ...finding };
}

function decodeArray<T>(value: unknown, decode: (item: unknown) => T | undefined): T[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const items: T[] = [];
  for (const entry of value) {
    const decoded = decode(entry);
    if (decoded === undefined) return undefined;
    items.push(decoded);
  }
  return items;
}

function requireOperatorScope(payload: unknown, access: WorkspaceAccess): asserts payload is Record<string, unknown> {
  if (
    access.role !== "operator"
    || !isRecord(payload)
    || !isRecord(payload.access)
    || payload.access.workspaceId !== access.workspaceId
    || payload.access.memberId !== access.memberId
    || payload.access.role !== "operator"
  ) {
    throw new ControlScopeError();
  }
}

async function requestJson(path: string, options: RequestInit): Promise<{ payload: unknown; status: number }> {
  const response = await fetch(path, { ...options, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    const code = isRecord(payload) && typeof payload.error === "string" ? payload.error : undefined;
    throw new MigrationApiError(response.status, code);
  }
  return { payload, status: response.status };
}

function readTimed(signal: AbortSignal): AbortSignal {
  return AbortSignal.any([signal, AbortSignal.timeout(READ_TIMEOUT_MS)]);
}

function appendMigrationParams(params: URLSearchParams, options: MigrationOptions, fileName?: string) {
  params.set("sourcePlatform", options.sourcePlatform);
  if (fileName) params.set("fileName", fileName);
  if (options.periodMode === "period" && options.periodFrom && options.periodUntil) {
    params.set("periodFrom", options.periodFrom);
    params.set("periodUntil", options.periodUntil);
  } else if (options.periodMode === "as_of" && options.asOfOn) {
    params.set("asOfOn", options.asOfOn);
  }
  params.set("defaultClassification", options.defaultClassification);
  if (options.defaultNextReviewOn) params.set("defaultNextReviewOn", options.defaultNextReviewOn);
  params.set("includeOutsidePeriodEvidence", options.includeOutsidePeriodEvidence ? "true" : "false");
}

function decodeReportResponse(payload: unknown, access: WorkspaceAccess): MigrationReportResponse {
  requireOperatorScope(payload, access);
  const summary = decodeImportSummary(payload.import);
  const sourceLinks = decodeArray(payload.sourceLinks, decodeSourceLink);
  const unresolvedItems = decodeArray(payload.unresolvedItems, decodeUnresolvedItem);
  const nextAfterLinkId = payload.nextAfterLinkId === null || payload.nextAfterLinkId === undefined
    ? null
    : isId(payload.nextAfterLinkId) ? payload.nextAfterLinkId : undefined;
  const nextAfterUnresolvedId = payload.nextAfterUnresolvedId === null || payload.nextAfterUnresolvedId === undefined
    ? null
    : isId(payload.nextAfterUnresolvedId) ? payload.nextAfterUnresolvedId : undefined;
  if (
    typeof payload.alreadyImported !== "boolean"
    || !summary
    || !sourceLinks
    || !unresolvedItems
    || nextAfterLinkId === undefined
    || nextAfterUnresolvedId === undefined
  ) {
    throw new Error("Invalid migration report");
  }
  return {
    access,
    alreadyImported: payload.alreadyImported,
    import: summary,
    sourceLinks,
    nextAfterLinkId,
    unresolvedItems,
    nextAfterUnresolvedId,
  };
}

/** Generates a 32-hex client request ID accepted by `valid_id` on write retries. */
export function newMigrationRequestId(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** Lists past platform migrations for the workspace, newest first. */
export async function listMigrations(
  access: WorkspaceAccess,
  before: string | null,
  signal: AbortSignal,
): Promise<MigrationListPage> {
  if (access.role !== "operator") throw new ControlScopeError();
  const params = new URLSearchParams();
  if (before) params.set("before", before);
  const path = params.size > 0 ? `${MIGRATIONS_PATH}?${params}` : MIGRATIONS_PATH;
  const { payload } = await requestJson(path, { signal: readTimed(signal) });
  requireOperatorScope(payload, access);
  const imports = decodeArray(payload.imports, decodeImportSummary);
  const nextBefore = payload.nextBefore === null || payload.nextBefore === undefined
    ? null
    : isId(payload.nextBefore) ? payload.nextBefore : undefined;
  const allowedEvidenceTypes = Array.isArray(payload.allowedEvidenceTypes)
    && payload.allowedEvidenceTypes.every((item): item is string => typeof item === "string")
    ? payload.allowedEvidenceTypes
    : undefined;
  if (
    typeof payload.documentStorageAvailable !== "boolean"
    || !isCount(payload.maxArchiveBytes)
    || !isCount(payload.maxEvidenceFileBytes)
    || !allowedEvidenceTypes
    || !imports
    || nextBefore === undefined
  ) {
    throw new Error("Invalid migrations list");
  }
  return {
    access,
    documentStorageAvailable: payload.documentStorageAvailable,
    maxArchiveBytes: payload.maxArchiveBytes,
    maxEvidenceFileBytes: payload.maxEvidenceFileBytes,
    allowedEvidenceTypes,
    imports,
    nextBefore,
  };
}

/** Dry-run rehearsal: uploads raw `.tar.gz` bytes and previews what survives without mutating workspace records. */
export async function previewMigration(
  access: WorkspaceAccess,
  file: File,
  options: MigrationOptions,
  signal: AbortSignal,
): Promise<MigrationPreviewResponse> {
  if (access.role !== "operator") throw new ControlScopeError();
  const bytes = await file.arrayBuffer();
  const params = new URLSearchParams();
  appendMigrationParams(params, options, file.name);
  const { payload } = await requestJson(`${MIGRATIONS_PATH}/preview?${params}`, {
    method: "POST",
    headers: { "Content-Type": "application/gzip" },
    body: bytes,
    signal,
  });
  requireOperatorScope(payload, access);
  const sourceWorkspaceName = optionalString(payload.sourceWorkspaceName);
  const archiveFileName = optionalString(payload.archiveFileName);
  const existingImportId = payload.existingImportId === null || payload.existingImportId === undefined
    ? null
    : isId(payload.existingImportId) ? payload.existingImportId : undefined;
  const observationPeriod = decodeObservationPeriod(payload.observationPeriod);
  const counts = decodeCounts(payload.counts);
  const preservedRecords = decodeArray(payload.preservedRecords, decodePreservedItem);
  const missingLinks = decodeArray(payload.missingLinks, decodeFindingItem);
  const unsupportedItems = decodeArray(payload.unsupportedItems, decodeFindingItem);
  const outsidePeriodEvidence = decodeArray(payload.outsidePeriodEvidence, decodeFindingItem);
  const provenanceOnlyItems = decodeArray(payload.provenanceOnlyItems, decodeFindingItem);
  if (
    payload.sourcePlatform !== "ciso_assistant"
    || typeof payload.sourceWorkspaceId !== "string"
    || sourceWorkspaceName === undefined
    || archiveFileName === undefined
    || typeof payload.archiveDigest !== "string"
    || typeof payload.alreadyImported !== "boolean"
    || existingImportId === undefined
    || observationPeriod === undefined
    || typeof payload.includeOutsidePeriodEvidence !== "boolean"
    || !isClassification(payload.defaultClassification)
    || !isControlDate(payload.defaultNextReviewOn)
    || !counts
    || !preservedRecords
    || !missingLinks
    || !unsupportedItems
    || !outsidePeriodEvidence
    || !provenanceOnlyItems
  ) {
    throw new Error("Invalid migration preview");
  }
  return {
    access,
    sourcePlatform: payload.sourcePlatform,
    sourceWorkspaceId: payload.sourceWorkspaceId,
    sourceWorkspaceName,
    archiveFileName,
    archiveDigest: payload.archiveDigest,
    alreadyImported: payload.alreadyImported,
    existingImportId,
    observationPeriod,
    includeOutsidePeriodEvidence: payload.includeOutsidePeriodEvidence,
    defaultClassification: payload.defaultClassification,
    defaultNextReviewOn: payload.defaultNextReviewOn,
    counts,
    preservedRecords,
    missingLinks,
    unsupportedItems,
    outsidePeriodEvidence,
    provenanceOnlyItems,
  };
}

/** Confirms and runs the migration, persisting migrated records, source links, and unresolved items. */
export async function runMigration(
  access: WorkspaceAccess,
  file: File,
  options: MigrationOptions,
  expectedArchiveDigest: string,
  requestId: string,
  signal: AbortSignal,
): Promise<{ status: 200 | 201; report: MigrationReportResponse }> {
  if (access.role !== "operator") throw new ControlScopeError();
  const bytes = await file.arrayBuffer();
  const params = new URLSearchParams({
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    expectedArchiveDigest,
  });
  appendMigrationParams(params, options, file.name);
  const { payload, status } = await requestJson(`${MIGRATIONS_PATH}?${params}`, {
    method: "POST",
    headers: { "Content-Type": "application/gzip" },
    body: bytes,
    signal,
  });
  if (status !== 200 && status !== 201) throw new Error("Unexpected migration status");
  return { status, report: decodeReportResponse(payload, access) };
}

/** Reads a persisted post-import migration report with optional cursors for older links and unresolved items. */
export async function getMigrationReport(
  access: WorkspaceAccess,
  importId: string,
  cursors: { afterLinkId?: string | null; afterUnresolvedId?: string | null },
  signal: AbortSignal,
): Promise<MigrationReportResponse> {
  if (access.role !== "operator") throw new ControlScopeError();
  const params = new URLSearchParams();
  if (cursors.afterLinkId) params.set("afterLinkId", cursors.afterLinkId);
  if (cursors.afterUnresolvedId) params.set("afterUnresolvedId", cursors.afterUnresolvedId);
  const query = params.size > 0 ? `?${params}` : "";
  const { payload } = await requestJson(`${MIGRATIONS_PATH}/${encodeURIComponent(importId)}${query}`, {
    signal: readTimed(signal),
  });
  const report = decodeReportResponse(payload, access);
  if (report.import.id !== importId) throw new ControlScopeError();
  return report;
}
