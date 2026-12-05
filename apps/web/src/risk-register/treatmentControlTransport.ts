import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { isRevisionNumber } from "../controls/controlChoices";
import { isPersonOf } from "../people/personRecord";
import { ControlScopeError, requestControlResponse, type Control } from "../controls/transport";
import type { paths } from "../generated/schema";
import { isProgramRecordId, listProgramRecords } from "../program-scope/transport";
import type { Risk } from "./transport";

type Route = paths["/api/program/risks/{id}/treatment-controls"];
type LinkRequest = Route["post"]["requestBody"]["content"]["application/json"];
type TreatmentLink = Route["get"]["responses"][200]["content"]["application/json"]["links"][number];

function decodeTreatmentLink(payload: unknown): TreatmentLink {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) throw new ControlScopeError();
  const { id, riskRevision, controlId, controlRevision, controlTitle, linkedAt, linkedByMemberId, linkedBy } = payload as Record<string, unknown>;
  if (!isProgramRecordId(id) || !isProgramRecordId(controlId) || !isRevisionNumber(riskRevision) || !isRevisionNumber(controlRevision)
    || typeof controlTitle !== "string" || !controlTitle.trim() || [...controlTitle].length > 160 || controlTitle.includes("\0")
    || typeof linkedAt !== "string" || !Number.isFinite(Date.parse(linkedAt)) || !isValidMemberId(linkedByMemberId)
    || !isPersonOf(linkedBy, linkedByMemberId)) {
    throw new ControlScopeError();
  }
  return { id, riskRevision, controlId, controlRevision, controlTitle, linkedAt, linkedByMemberId, linkedBy };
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
