import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { isRevisionNumber } from "../controls/controlChoices";
import { ControlScopeError, requestControlResponse, type Control } from "../controls/transport";
import type { paths } from "../generated/schema";
import { isPersonOf, personOf } from "../people/personRecord";
import { isProgramRecordId, listProgramRecords } from "../program-scope/transport";
import { codePointLength, isRecord, isTimestamp } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import type { Risk } from "./transport";

type Route = paths["/api/program/risks/{id}/treatment-controls"];
type UnlinkRoute = paths["/api/program/risks/{id}/treatment-controls/{link_id}/unlink"];
type LinkRequest = Route["post"]["requestBody"]["content"]["application/json"];
type UnlinkRequest = UnlinkRoute["post"]["requestBody"]["content"]["application/json"];
export type TreatmentLink = Route["get"]["responses"][200]["content"]["application/json"]["links"][number];

function decodeTreatmentLink(payload: unknown): TreatmentLink {
  if (!isRecord(payload)) throw new ControlScopeError();
  const { id, riskRevision, controlId, controlRevision, controlTitle, linkedAt, linkedByMemberId, linkedBy } = payload;
  if (!isProgramRecordId(id) || !isProgramRecordId(controlId) || !isRevisionNumber(riskRevision) || !isRevisionNumber(controlRevision)
    || typeof controlTitle !== "string" || !controlTitle.trim() || codePointLength(controlTitle) > TITLE_MAX || controlTitle.includes("\0")
    || !isTimestamp(linkedAt) || !isValidMemberId(linkedByMemberId)
    || !isPersonOf(linkedBy, linkedByMemberId)) {
    throw new ControlScopeError();
  }
  const unlinkedAt = payload.unlinkedAt === undefined || payload.unlinkedAt === null ? null : payload.unlinkedAt;
  const unlinkedByMemberId = payload.unlinkedByMemberId === undefined || payload.unlinkedByMemberId === null
    ? null : payload.unlinkedByMemberId;
  if ((unlinkedAt === null) !== (unlinkedByMemberId === null)) throw new ControlScopeError();
  if (unlinkedAt === null) {
    if (payload.unlinkedBy !== undefined && payload.unlinkedBy !== null) throw new ControlScopeError();
    return {
      id, riskRevision, controlId, controlRevision, controlTitle, linkedAt, linkedByMemberId, linkedBy,
      unlinkedAt: null, unlinkedByMemberId: null, unlinkedBy: null,
    };
  }
  if (!isTimestamp(unlinkedAt)
    || Date.parse(unlinkedAt) < Date.parse(linkedAt)
    || typeof unlinkedByMemberId !== "string" || !isValidMemberId(unlinkedByMemberId)) {
    throw new ControlScopeError();
  }
  const unlinkedBy = personOf(payload.unlinkedBy, unlinkedByMemberId);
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
