import { isNonNegativeSafeInteger, type WorkspaceAccess } from "../api";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import { isPersonOf, optionalPersonOf } from "../people/personRecord";
import { isProgramRecordId, type ScopePage } from "../program-scope/transport";
import { isMember, isNonEmptyString, isRecord, isTimestamp, isValidIsoDate, sameAccess } from "./helpers";
import {
  EngagementApiError,
  type EngagementActor,
  type FrozenRiskEntry,
  type Iso27001SoaDetail,
  type Iso27001SoaEntry,
  type Iso27001SoaHeader,
  type RiskAssessmentMethod,
  type RiskAssessmentSnapshot,
  type RiskAssessmentSnapshotHeader,
} from "./types";

async function parseIsoError(response: Response): Promise<EngagementApiError> {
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

async function fetchJsonChecked(path: string, init: RequestInit): Promise<unknown> {
  const response = await fetch(path, { ...init, cache: "no-store" });
  if (!response.ok) throw await parseIsoError(response);
  return response.json();
}

function isPositiveInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function isOptionalString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isImplementationStatus(value: unknown): value is Iso27001SoaEntry["implementationStatus"] {
  return value === null || value === "not_implemented" || value === "in_progress" || value === "implemented";
}

export function decodeIso27001SoaHeader(value: unknown): Iso27001SoaHeader {
  if (!isRecord(value)) throw new Error("Invalid ISO 27001 SoA header");
  const {
    id, versionNumber, status, title, edition, revision,
    applicableCount, excludedCount, missingJustificationCount,
    implementedCount, inProgressCount, notImplementedCount, unlinkedApplicableCount,
    createdAt, createdByMemberId, createdBy, updatedAt, updatedByMemberId, updatedBy,
    approvedAt, approvedByMemberId, approvedBy, singleOperator, approvalNote, contentDigest, seededFromAdopted,
  } = value;
  if (!isProgramRecordId(id)
    || !isPositiveInt(versionNumber)
    || (status !== "draft" && status !== "approved")
    || !isNonEmptyString(title)
    || !isNonEmptyString(edition)
    || !isPositiveInt(revision)
    || ![
      applicableCount, excludedCount, missingJustificationCount,
      implementedCount, inProgressCount, notImplementedCount, unlinkedApplicableCount,
    ].every(isNonNegativeSafeInteger)
    || !isTimestamp(createdAt)
    || !isNonEmptyString(createdByMemberId)
    || !isPersonOf(createdBy, createdByMemberId)
    || !isTimestamp(updatedAt)
    || !isNonEmptyString(updatedByMemberId)
    || !isPersonOf(updatedBy, updatedByMemberId)
    || (approvedAt !== null && !isTimestamp(approvedAt))
    || (approvedByMemberId !== null && !isNonEmptyString(approvedByMemberId))
    || optionalPersonOf(approvedBy, typeof approvedByMemberId === "string" ? approvedByMemberId : null) === undefined
    || typeof singleOperator !== "boolean"
    || !isOptionalString(approvalNote)
    || !isOptionalString(contentDigest)
    || typeof seededFromAdopted !== "boolean") {
    throw new Error("Invalid ISO 27001 SoA header");
  }
  return value as unknown as Iso27001SoaHeader;
}

function decodeSoaEntry(value: unknown): Iso27001SoaEntry {
  if (!isRecord(value)) throw new Error("Invalid ISO 27001 SoA entry");
  const {
    annexACode, annexATitle, domain, position, applicable,
    justification, implementationStatus, linkedControls, suggestedExclusion,
  } = value;
  if (!isNonEmptyString(annexACode)
    || !isNonEmptyString(annexATitle)
    || !isNonEmptyString(domain)
    || !isPositiveInt(position)
    || typeof applicable !== "boolean"
    || !isOptionalString(justification)
    || !isImplementationStatus(implementationStatus)
    || !Array.isArray(linkedControls)
    || !linkedControls.every((ctrl) =>
      isRecord(ctrl) && isProgramRecordId(ctrl.controlId) && isPositiveInt(ctrl.controlRevision)
      && isNonEmptyString(ctrl.controlTitle))
    || (suggestedExclusion !== null && suggestedExclusion !== undefined && !isRecord(suggestedExclusion))) {
    throw new Error("Invalid ISO 27001 SoA entry");
  }
  return value as unknown as Iso27001SoaEntry;
}

export function decodeRiskSnapshotHeader(value: unknown): RiskAssessmentSnapshotHeader {
  if (!isRecord(value)) throw new Error("Invalid risk assessment snapshot header");
  const {
    id, title, notes, capturedAt, capturedOn, capturedByMemberId, capturedBy, riskCount, hasMethod, contentDigest,
  } = value;
  if (!isProgramRecordId(id)
    || !isNonEmptyString(title)
    || !isOptionalString(notes)
    || !isTimestamp(capturedAt)
    || !isValidIsoDate(capturedOn)
    || !isNonEmptyString(capturedByMemberId)
    || !isPersonOf(capturedBy, capturedByMemberId)
    || !isNonNegativeSafeInteger(riskCount)
    || typeof hasMethod !== "boolean"
    || !isNonEmptyString(contentDigest)) {
    throw new Error("Invalid risk assessment snapshot header");
  }
  return value as unknown as RiskAssessmentSnapshotHeader;
}

function decodeRiskMethod(value: unknown): RiskAssessmentMethod | null {
  if (value === null || value === undefined) return null;
  if (!isRecord(value)) throw new Error("Invalid risk assessment method");
  const {
    title, revision, likelihoodCriteria, impactCriteria, ratingMatrixNote,
    acceptanceCriteria, reviewCadenceNote, updatedAt, updatedByMemberId, updatedBy,
  } = value;
  const isScale = (scale: unknown) =>
    isRecord(scale) && typeof scale.low === "string" && typeof scale.medium === "string" && typeof scale.high === "string";
  if (!isNonEmptyString(title)
    || !isPositiveInt(revision)
    || !isScale(likelihoodCriteria)
    || !isScale(impactCriteria)
    || typeof ratingMatrixNote !== "string"
    || typeof acceptanceCriteria !== "string"
    || typeof reviewCadenceNote !== "string"
    || !isTimestamp(updatedAt)
    || !isNonEmptyString(updatedByMemberId)
    || !isPersonOf(updatedBy, updatedByMemberId)) {
    throw new Error("Invalid risk assessment method");
  }
  return value as unknown as RiskAssessmentMethod;
}

function decodeFrozenRiskEntry(value: unknown): FrozenRiskEntry {
  if (!isRecord(value)) throw new Error("Invalid frozen risk entry");
  if (!isProgramRecordId(value.riskId)
    || !isPositiveInt(value.riskRevision)
    || !isNonEmptyString(value.title)
    || typeof value.riskStatement !== "string"
    || !isNonEmptyString(value.ownerMemberId)
    || !isPersonOf(value.owner, value.ownerMemberId)
    || !Array.isArray(value.annexACodes)
    || !Array.isArray(value.linkedControls)
    || !Array.isArray(value.treatmentItems)
    || !Array.isArray(value.scopeEntries)) {
    throw new Error("Invalid frozen risk entry");
  }
  return value as unknown as FrozenRiskEntry;
}

function decodeRiskSnapshot(value: unknown): RiskAssessmentSnapshot {
  const header = decodeRiskSnapshotHeader(value);
  const raw = value as Record<string, unknown>;
  const method = decodeRiskMethod(raw.method);
  if (!Array.isArray(raw.risks)) throw new Error("Invalid risk assessment snapshot");
  const risks = raw.risks.map(decodeFrozenRiskEntry);
  return { ...header, method, risks };
}

/** Selects or replaces an approved ISO 27001 SoA version for an open engagement (operator only). */
export async function selectEngagementIso27001Soa(
  engagementId: string,
  actor: EngagementActor,
  soaVersionId: string,
  signal?: AbortSignal,
): Promise<Iso27001SoaHeader> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/iso-27001-soa`;
  const payload = await fetchJsonChecked(path, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...actor, soaVersionId }),
    signal,
  });
  if (!isRecord(payload) || !isMember(payload.access)) {
    throw new Error("Invalid selected ISO 27001 SoA response");
  }
  const soa = decodeIso27001SoaHeader(payload.iso27001Soa);
  if (soa.id !== soaVersionId || soa.status !== "approved") {
    throw new Error("Invalid selected ISO 27001 SoA response");
  }
  return soa;
}

/** Removes the selected ISO 27001 SoA version from an open engagement (operator only; NO request body). */
export async function removeEngagementIso27001Soa(
  engagementId: string,
  signal?: AbortSignal,
): Promise<void> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/iso-27001-soa`;
  const response = await fetch(path, { method: "DELETE", cache: "no-store", signal });
  if (!response.ok) throw await parseIsoError(response);
}

/** Reads the frozen approved ISO 27001 SoA version selected in this engagement (operator or assigned reviewer). */
export async function getAuditEngagementIso27001Soa(
  access: WorkspaceAccess,
  engagementId: string,
  signal?: AbortSignal,
): Promise<Iso27001SoaDetail> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/iso-27001-soa`;
  const payload = await fetchJsonChecked(path, { method: "GET", signal });
  if (!isRecord(payload) || !isMember(payload.access) || !Array.isArray(payload.entries)) {
    throw new Error("Invalid engagement ISO 27001 SoA detail");
  }
  if (!sameAccess(payload.access, access)) throw new ControlScopeError();
  const version = decodeIso27001SoaHeader(payload.version);
  const entries = payload.entries.map(decodeSoaEntry);
  return { access: payload.access, version, entries };
}

/** Selects a frozen Risk Assessment Snapshot for an open engagement (operator only). */
export async function selectEngagementRiskSnapshot(
  engagementId: string,
  actor: EngagementActor,
  snapshotId: string,
  signal?: AbortSignal,
): Promise<RiskAssessmentSnapshotHeader> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/risk-snapshots`;
  const payload = await fetchJsonChecked(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...actor, snapshotId }),
    signal,
  });
  if (!isRecord(payload) || !isMember(payload.access)) {
    throw new Error("Invalid selected risk snapshot response");
  }
  const snapshot = decodeRiskSnapshotHeader(payload.snapshot);
  if (snapshot.id !== snapshotId) {
    throw new Error("Invalid selected risk snapshot response");
  }
  return snapshot;
}

/** Unselects a frozen Risk Assessment Snapshot from an open engagement (operator only; NO request body). */
export async function removeEngagementRiskSnapshot(
  engagementId: string,
  snapshotId: string,
  signal?: AbortSignal,
): Promise<void> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/risk-snapshots/${encodeURIComponent(snapshotId)}`;
  const response = await fetch(path, { method: "DELETE", cache: "no-store", signal });
  if (!response.ok) throw await parseIsoError(response);
}

/** Reads a frozen Risk Assessment Snapshot selected in this engagement (operator or assigned reviewer). */
export async function getAuditEngagementRiskSnapshot(
  access: WorkspaceAccess,
  engagementId: string,
  snapshotId: string,
  signal?: AbortSignal,
): Promise<RiskAssessmentSnapshot> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/risk-snapshots/${encodeURIComponent(snapshotId)}`;
  const payload = await fetchJsonChecked(path, { method: "GET", signal });
  if (!isRecord(payload) || !isMember(payload.access)) {
    throw new Error("Invalid engagement risk assessment snapshot");
  }
  if (!sameAccess(payload.access, access)) throw new ControlScopeError();
  const snapshot = decodeRiskSnapshot(payload.snapshot);
  if (snapshot.id !== snapshotId) {
    throw new Error("Invalid engagement risk assessment snapshot");
  }
  return snapshot;
}

/** Operator-only picker fetcher: lists approved ISO 27001 SoA versions. Reviewers must NEVER call this. */
export async function listApprovedIso27001SoaVersions(
  access: WorkspaceAccess,
  before: string | null,
  signal: AbortSignal,
): Promise<ScopePage<Iso27001SoaHeader>> {
  if (access.role !== "operator") throw new ControlScopeError();
  const query = before === null ? "" : `?${new URLSearchParams({ before })}`;
  const { payload, status } = await requestControlResponse(`/api/iso-27001/soa-versions${query}`, access, { signal });
  const { versions, nextBefore } = payload;
  if (status !== 200 || !Array.isArray(versions)
    || (nextBefore !== null && (typeof nextBefore !== "string" || nextBefore.length === 0))) {
    throw new ControlScopeError();
  }
  const items = versions.map(decodeIso27001SoaHeader).filter((version) => version.status === "approved");
  return { items, nextBefore };
}

/** Operator-only picker fetcher: lists frozen Risk Assessment Snapshots. Reviewers must NEVER call this. */
export async function listRiskAssessmentSnapshots(
  access: WorkspaceAccess,
  before: string | null,
  signal: AbortSignal,
): Promise<ScopePage<RiskAssessmentSnapshotHeader>> {
  if (access.role !== "operator") throw new ControlScopeError();
  const query = before === null ? "" : `?${new URLSearchParams({ before })}`;
  const { payload, status } = await requestControlResponse(`/api/program/risks/snapshots${query}`, access, { signal });
  const { snapshots, nextBefore } = payload;
  if (status !== 200 || !Array.isArray(snapshots)
    || (nextBefore !== null && (typeof nextBefore !== "string" || nextBefore.length === 0))) {
    throw new ControlScopeError();
  }
  const items = snapshots.map(decodeRiskSnapshotHeader);
  return { items, nextBefore };
}
