import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { ControlScopeError, isControlDate, requestControlPayload } from "./transport";

export type EvidencePeriod = components["schemas"]["EvidencePeriod"];
export type EvidencePeriodPage = components["schemas"]["EvidencePeriodPage"];
export type EvidenceCadence = components["schemas"]["EvidenceCadence"];
export type EvidenceInterval = components["schemas"]["EvidenceInterval"];

const periodStates = new Set<EvidencePeriod["state"]>(["covered", "gap", "open"]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isPeriod(value: unknown): value is EvidencePeriod {
  return isRecord(value) && isControlDate(value.start) && isControlDate(value.end)
    && periodStates.has(value.state as EvidencePeriod["state"])
    && typeof value.evidenceCount === "number" && Number.isSafeInteger(value.evidenceCount)
    && (value.request === null || (isRecord(value.request) && isRecord(value.request.assignee)
      && isControlDate(value.request.dueOn) && typeof value.request.submitted === "boolean"
      && typeof value.request.overdue === "boolean"));
}

/** Calendar periods of the control's evidence schedule, newest first. */
export async function listEvidencePeriods(
  access: WorkspaceAccess,
  controlId: string,
  before: string | null,
  signal: AbortSignal,
): Promise<EvidencePeriodPage> {
  const query = before ? `?${new URLSearchParams({ before })}` : "";
  const payload = await requestControlPayload(
    `/api/controls/${encodeURIComponent(controlId)}/evidence-periods${query}`,
    access,
    { signal },
  );
  if (!Array.isArray(payload.periods) || !payload.periods.every(isPeriod)
    || !(payload.nextBefore === null || isControlDate(payload.nextBefore))) {
    throw new ControlScopeError();
  }
  return payload as unknown as EvidencePeriodPage;
}
