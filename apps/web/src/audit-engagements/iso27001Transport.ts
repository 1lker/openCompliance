import type { WorkspaceAccess } from "../api";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import {
  decodeRiskSnapshot,
  decodeRiskSnapshotHeader,
  decodeSoaDetail,
  decodeSoaHeader,
} from "../iso27001-isms/transport";
import { isProgramRecordId, type ScopePage } from "../program-scope/transport";
import { sameMemberScope } from "../shared/access";
import { isRecord } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { isMember } from "./helpers";
import { fetchJson, parseErrorResponse } from "./http";
import type {
  Iso27001SoaDetail,
  Iso27001SoaHeader,
  RiskAssessmentSnapshot,
  RiskAssessmentSnapshotHeader,
} from "./types";

/** Selects or replaces an approved ISO 27001 SoA version for an open engagement (operator only). */
export async function selectEngagementIso27001Soa(
  engagementId: string,
  access: WorkspaceAccess,
  soaVersionId: string,
  signal?: AbortSignal,
): Promise<Iso27001SoaHeader> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/iso-27001-soa`;
  const payload = await fetchJson(path, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, soaVersionId }),
    signal: withRequestTimeout(signal),
  });
  if (!isRecord(payload) || !isMember(payload.access)) {
    throw new Error("Invalid selected ISO 27001 SoA response");
  }
  if (!sameMemberScope(payload.access, access)) throw new ControlScopeError();
  const soa = decodeSoaHeader(payload.iso27001Soa);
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
  const response = await fetch(path, { method: "DELETE", cache: "no-store", signal: withRequestTimeout(signal) });
  if (!response.ok) throw await parseErrorResponse(response);
}

/** Reads the frozen approved ISO 27001 SoA version selected in this engagement (operator or assigned reviewer). */
export async function getAuditEngagementIso27001Soa(
  access: WorkspaceAccess,
  engagementId: string,
  signal?: AbortSignal,
): Promise<Iso27001SoaDetail> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/iso-27001-soa`;
  const payload = await fetchJson(path, { method: "GET", signal: withRequestTimeout(signal) });
  if (!isRecord(payload) || !isMember(payload.access)) {
    throw new Error("Invalid engagement ISO 27001 SoA detail");
  }
  if (!sameMemberScope(payload.access, access)) throw new ControlScopeError();
  return decodeSoaDetail(payload, payload.access);
}

/** Selects a frozen Risk Assessment Snapshot for an open engagement (operator only). */
export async function selectEngagementRiskSnapshot(
  engagementId: string,
  access: WorkspaceAccess,
  snapshotId: string,
  signal?: AbortSignal,
): Promise<RiskAssessmentSnapshotHeader> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/risk-snapshots`;
  const payload = await fetchJson(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, snapshotId }),
    signal: withRequestTimeout(signal),
  });
  if (!isRecord(payload) || !isMember(payload.access)) {
    throw new Error("Invalid selected risk snapshot response");
  }
  if (!sameMemberScope(payload.access, access)) throw new ControlScopeError();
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
  const response = await fetch(path, { method: "DELETE", cache: "no-store", signal: withRequestTimeout(signal) });
  if (!response.ok) throw await parseErrorResponse(response);
}

/** Reads a frozen Risk Assessment Snapshot selected in this engagement (operator or assigned reviewer). */
export async function getAuditEngagementRiskSnapshot(
  access: WorkspaceAccess,
  engagementId: string,
  snapshotId: string,
  signal?: AbortSignal,
): Promise<RiskAssessmentSnapshot> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/risk-snapshots/${encodeURIComponent(snapshotId)}`;
  const payload = await fetchJson(path, { method: "GET", signal: withRequestTimeout(signal) });
  if (!isRecord(payload) || !isMember(payload.access)) {
    throw new Error("Invalid engagement risk assessment snapshot");
  }
  if (!sameMemberScope(payload.access, access)) throw new ControlScopeError();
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
  const { payload, status } = await requestControlResponse(`/api/iso-27001/soa-versions${query}`, access, {
    signal: withRequestTimeout(signal),
  });
  const { versions, nextBefore } = payload;
  if (status !== 200 || !Array.isArray(versions)
    || (nextBefore !== null && !isProgramRecordId(nextBefore))) {
    throw new ControlScopeError();
  }
  const items = versions.map(decodeSoaHeader).filter((version) => version.status === "approved");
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
  const { payload, status } = await requestControlResponse(`/api/program/risks/snapshots${query}`, access, {
    signal: withRequestTimeout(signal),
  });
  const { snapshots, nextBefore } = payload;
  if (status !== 200 || !Array.isArray(snapshots)
    || (nextBefore !== null && !isProgramRecordId(nextBefore))) {
    throw new ControlScopeError();
  }
  const items = snapshots.map(decodeRiskSnapshotHeader);
  return { items, nextBefore };
}
