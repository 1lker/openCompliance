import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { ControlScopeError, listControlRevisions, listControls, requestControlResponse, type Control } from "../controls/transport";
import type { paths } from "../generated/schema";
import { isProgramRecordId, listProgramRecords } from "../program-scope/transport";
import type { Risk } from "./transport";

type Route = paths["/api/program/risks/{id}/treatment-controls"];
type LinkRequest = Route["post"]["requestBody"]["content"]["application/json"];
type TreatmentLink = Route["get"]["responses"][200]["content"]["application/json"]["links"][number];

function revisionNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value > 0 && value <= 2147483647;
}

function decodeTreatmentLink(payload: unknown): TreatmentLink {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) throw new ControlScopeError();
  const { id, riskRevision, controlId, controlRevision, controlTitle, linkedAt, linkedByMemberId } = payload as Record<string, unknown>;
  if (!isProgramRecordId(id) || !isProgramRecordId(controlId) || !revisionNumber(riskRevision) || !revisionNumber(controlRevision)
    || typeof controlTitle !== "string" || !controlTitle.trim() || [...controlTitle].length > 160 || controlTitle.includes("\0")
    || typeof linkedAt !== "string" || !Number.isFinite(Date.parse(linkedAt)) || !isValidMemberId(linkedByMemberId)) {
    throw new ControlScopeError();
  }
  return { id, riskRevision, controlId, controlRevision, controlTitle, linkedAt, linkedByMemberId };
}

function treatmentPath(riskId: string) {
  return `/api/program/risks/${encodeURIComponent(riskId)}/treatment-controls`;
}

export function listTreatmentControls(access: WorkspaceAccess, riskId: string, before: string | null, signal: AbortSignal) {
  return listProgramRecords(treatmentPath(riskId), "links", decodeTreatmentLink, access, before, signal);
}

export async function attachTreatmentControl(access: WorkspaceAccess, risk: Risk, control: Control, signal: AbortSignal) {
  const body: LinkRequest = {
    workspaceId: access.workspaceId, memberId: access.memberId, expectedRiskRevision: risk.revision,
    controlId: control.id, controlRevision: control.revision,
  };
  const { payload, status } = await requestControlResponse(treatmentPath(risk.id), access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  const link = decodeTreatmentLink(payload.link);
  if ((status !== 200 && status !== 201) || link.riskRevision !== risk.revision
    || link.controlId !== control.id || link.controlRevision !== control.revision || link.controlTitle !== control.title
    || (status === 201 && link.linkedByMemberId !== access.memberId)) throw new ControlScopeError();
  return { link, status };
}

function validatePage<T extends { id: string }>(items: T[], before: string | null, nextBefore: string | null) {
  if (items.length > 30 || (nextBefore !== null && nextBefore !== items.at(-1)?.id)) throw new ControlScopeError();
  let bound = before === null ? null : BigInt(before);
  for (const item of items) {
    if (!isProgramRecordId(item.id)) throw new ControlScopeError();
    const key = BigInt(item.id);
    if (bound !== null && key >= bound) throw new ControlScopeError();
    bound = key;
  }
  return { items, nextBefore };
}

export async function listTreatmentControlChoices(access: WorkspaceAccess, before: string | null, signal: AbortSignal) {
  const { controls, nextBefore } = await listControls(access, before, signal);
  if (controls.some(({ revision }) => !revisionNumber(revision))) throw new ControlScopeError();
  return validatePage(controls, before, nextBefore);
}

export async function listOlderTreatmentControlRevisions(
  access: WorkspaceAccess, control: Control, before: string | null, signal: AbortSignal,
) {
  const boundary = before ?? String(control.revision);
  const { revisions, nextBefore } = await listControlRevisions(access, control.id, boundary, signal);
  if (revisions.some((snapshot) => !revisionNumber(snapshot.revision)
    || snapshot.createdAt !== control.createdAt || snapshot.createdByMemberId !== control.createdByMemberId)) {
    throw new ControlScopeError();
  }
  return validatePage(revisions.map((snapshot) => ({ id: String(snapshot.revision), snapshot })), boundary, nextBefore);
}
