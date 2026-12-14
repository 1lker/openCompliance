import type { WorkspaceAccess } from "../api";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";
import { isRecord } from "../shared/decoders";

export type StarterRiskLibrary = components["schemas"]["StarterRiskLibrary"];
export type OfferedRisk = components["schemas"]["OfferedRisk"];
export type RiskAdoption = components["schemas"]["RiskAdoption"];

const libraryPath = "/api/starter-risks";

function isAdoption(value: unknown): value is RiskAdoption {
  return isRecord(value) && typeof value.id === "string" && Array.isArray(value.created);
}

/** The starter risk library with each entry's adoption state and the state of the controls it names. */
export async function readStarterRisks(access: WorkspaceAccess, signal: AbortSignal): Promise<StarterRiskLibrary> {
  const { payload, status } = await requestControlResponse(libraryPath, access, { signal });
  if (status !== 200 || typeof payload.version !== "number" || !Array.isArray(payload.categories) || !Array.isArray(payload.entries)) {
    throw new ControlScopeError();
  }
  return payload as unknown as StarterRiskLibrary;
}

/** Creates a draft risk from each selected entry, linked to the controls in the register that the entry names. */
export async function adoptStarterRisks(access: WorkspaceAccess, input: {
  libraryVersion: number; entryIds: string[]; ownerMemberId: string; requestId: string;
}, signal: AbortSignal): Promise<RiskAdoption> {
  const { payload } = await requestControlResponse(`${libraryPath}/adoptions`, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, signal,
    body: JSON.stringify({
      workspaceId: access.workspaceId, memberId: access.memberId, requestId: input.requestId,
      libraryVersion: input.libraryVersion, entryIds: input.entryIds, ownerMemberId: input.ownerMemberId,
    }),
  });
  if (!isAdoption(payload.adoption)) throw new ControlScopeError();
  return payload.adoption;
}
