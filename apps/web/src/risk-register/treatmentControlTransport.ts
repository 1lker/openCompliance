import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { isRevisionNumber } from "../controls/controlChoices";
import { ControlScopeError, requestControlResponse, type Control } from "../controls/transport";
import type { paths } from "../generated/schema";
import { isPersonOf, personOf } from "../people/personRecord";
import { isProgramRecordId, listProgramRecords } from "../program-scope/transport";
import type { PersonRecord } from "../ui/Person";
import type { Risk } from "./transport";

type Route = paths["/api/program/risks/{id}/treatment-controls"];
type UnlinkRoute = paths["/api/program/risks/{id}/treatment-controls/{link_id}/unlink"];
type LinkRequest = Route["post"]["requestBody"]["content"]["application/json"];
type UnlinkRequest = UnlinkRoute["post"]["requestBody"]["content"]["application/json"];
type SchemaLink = Route["get"]["responses"][200]["content"]["application/json"]["links"][number];

export type TreatmentLink = Omit<SchemaLink, "unlinkedAt" | "unlinkedByMemberId" | "unlinkedBy"> & {
  unlinkedAt: string | null;
  unlinkedByMemberId: string | null;
  unlinkedBy?: PersonRecord | null;
};

function decodeTreatmentLink(payload: unknown): TreatmentLink {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) throw new ControlScopeError();
  const raw = payload as Record<string, unknown>;
  const { id, riskRevision, controlId, controlRevision, controlTitle, linkedAt, linkedByMemberId, linkedBy } = raw;
  if (!isProgramRecordId(id) || !isProgramRecordId(controlId) || !isRevisionNumber(riskRevision) || !isRevisionNumber(controlRevision)
    || typeof controlTitle !== "string" || !controlTitle.trim() || [...controlTitle].length > 160 || controlTitle.includes("\0")
    || typeof linkedAt !== "string" || !Number.isFinite(Date.parse(linkedAt)) || !isValidMemberId(linkedByMemberId)
    || !isPersonOf(linkedBy, linkedByMemberId)) {
    throw new ControlScopeError();
  }
  const unlinkedAt = raw.unlinkedAt === undefined || raw.unlinkedAt === null ? null : raw.unlinkedAt;
  const unlinkedByMemberId = raw.unlinkedByMemberId === undefined || raw.unlinkedByMemberId === null
    ? null : raw.unlinkedByMemberId;
  if ((unlinkedAt === null) !== (unlinkedByMemberId === null)) throw new ControlScopeError();
  if (unlinkedAt === null) {
    if (raw.unlinkedBy !== undefined && raw.unlinkedBy !== null) throw new ControlScopeError();
    return {
      id, riskRevision, controlId, controlRevision, controlTitle, linkedAt, linkedByMemberId, linkedBy,
      unlinkedAt: null, unlinkedByMemberId: null, unlinkedBy: null,
    };
  }
  if (typeof unlinkedAt !== "string" || !Number.isFinite(Date.parse(unlinkedAt))
    || Date.parse(unlinkedAt) < Date.parse(linkedAt)
    || typeof unlinkedByMemberId !== "string" || !isValidMemberId(unlinkedByMemberId)) {
    throw new ControlScopeError();
  }
  const unlinkedBy = personOf(raw.unlinkedBy, unlinkedByMemberId);
  if (unlinkedBy === undefined) throw new ControlScopeError();
  return {
    id, riskRevision, controlId, controlRevision, controlTitle, linkedAt, linkedByMemberId, linkedBy,
    unlinkedAt, unlinkedByMemberId, unlinkedBy,
  };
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
    || (status === 201 && link.linkedByMemberId !== access.memberId) || link.unlinkedAt !== null) {
    throw new ControlScopeError();
  }
  return { link, status };
}

export async function unlinkTreatmentControl(
  access: WorkspaceAccess, riskId: string, link: TreatmentLink, requestId: string, signal: AbortSignal,
) {
  const path = `${treatmentPath(riskId)}/${encodeURIComponent(link.id)}/unlink`;
  const body: UnlinkRequest = { workspaceId: access.workspaceId, memberId: access.memberId, requestId };
  const { payload, status } = await requestControlResponse(path, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  if (status !== 200) throw new ControlScopeError();
  const ended = decodeTreatmentLink(payload.link);
  if (ended.id !== link.id || ended.controlId !== link.controlId || ended.unlinkedAt === null
    || ended.unlinkedByMemberId !== access.memberId) {
    throw new ControlScopeError();
  }
  return { link: ended };
}
