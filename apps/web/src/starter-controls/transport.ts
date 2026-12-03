import { isRecord, type WorkspaceAccess } from "../api";
import { ControlApiError, ControlScopeError, requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";

export type StarterLibrary = components["schemas"]["StarterLibrary"];
export type OfferedEntry = components["schemas"]["OfferedEntry"];
export type LibraryPack = components["schemas"]["LibraryPack"];
export type Adoption = components["schemas"]["Adoption"];
export type ControlListProblem = components["schemas"]["PackProblem"];
export type ControlListFormat = "csv" | "json";

const libraryPath = "/api/starter-controls";

function isAdoption(value: unknown): value is Adoption {
  return isRecord(value) && typeof value.id === "string" && Array.isArray(value.created) && Array.isArray(value.notAdopted);
}

export async function readLibrary(access: WorkspaceAccess, signal: AbortSignal): Promise<StarterLibrary> {
  const { payload, status } = await requestControlResponse(libraryPath, access, { signal });
  if (status !== 200 || typeof payload.version !== "number" || !Array.isArray(payload.packs) || !Array.isArray(payload.entries)) {
    throw new ControlScopeError();
  }
  return payload as unknown as StarterLibrary;
}

/** Entries offered for the chosen packs: not adopted yet and mapped to at least one of them. */
export function offeredEntries(library: StarterLibrary, packs: readonly string[]) {
  return library.entries.filter((entry) => entry.status !== "adopted"
    && entry.mappings.some((mapping) => packs.includes(libraryPackKey(mapping))));
}

export function libraryPackKey(pack: { framework: string; edition: string }) {
  return `${pack.framework}/${pack.edition}`;
}

export async function adopt(access: WorkspaceAccess, input: {
  libraryVersion: number; packs: string[]; entryIds: string[]; ownerMemberId: string; requestId: string;
}, signal: AbortSignal): Promise<Adoption> {
  const packs = input.packs.map((key) => {
    const [framework, edition] = key.split("/");
    return { framework, edition };
  });
  const { payload } = await requestControlResponse(`${libraryPath}/adoptions`, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, signal,
    body: JSON.stringify({
      workspaceId: access.workspaceId, memberId: access.memberId, requestId: input.requestId,
      libraryVersion: input.libraryVersion, packs, entryIds: input.entryIds, ownerMemberId: input.ownerMemberId,
    }),
  });
  if (!isAdoption(payload.adoption)) throw new ControlScopeError();
  return payload.adoption;
}

export type ImportResult = { adoption: Adoption } | { problems: ControlListProblem[] };

/** Imports a control list. Validation problems come back as rows, never as an error. */
export async function importControlList(access: WorkspaceAccess, input: {
  format: ControlListFormat; content: string; ownerMemberId: string; requestId: string;
}, signal: AbortSignal): Promise<ImportResult> {
  const response = await fetch(`${libraryPath}/imports`, {
    method: "POST", headers: { "Content-Type": "application/json" }, signal, cache: "no-store",
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...input }),
  });
  const payload: unknown = await response.json().catch(() => undefined);
  if (response.status === 422 && isRecord(payload) && Array.isArray(payload.problems)) {
    return { problems: payload.problems as ControlListProblem[] };
  }
  if (!response.ok) {
    throw new ControlApiError(response.status, isRecord(payload) && typeof payload.error === "string" ? payload.error : undefined);
  }
  if (!isRecord(payload) || !isRecord(payload.access) || payload.access.workspaceId !== access.workspaceId
    || payload.access.memberId !== access.memberId || !isAdoption(payload.adoption)) {
    throw new ControlScopeError();
  }
  return { adoption: payload.adoption };
}
