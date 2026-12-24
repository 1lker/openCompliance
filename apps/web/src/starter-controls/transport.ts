import type { WorkspaceAccess } from "../api";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";
import { ApiError } from "../shared/apiError";
import { isRecord } from "../shared/decoders";

export type StarterLibrary = components["schemas"]["StarterLibrary"];
export type OfferedEntry = components["schemas"]["OfferedEntry"];
export type Adoption = components["schemas"]["Adoption"];
export type ControlListProblem = components["schemas"]["PackProblem"];
export type ControlListFormat = "csv" | "json";
export type MappingUpdate = components["schemas"]["MappingUpdate"];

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

/** Whether a control the team wrote itself is already mapped to everything the entry maps to in the chosen packs. */
export function coveredByOwnControl(library: StarterLibrary, entry: OfferedEntry, packs: readonly string[]): boolean {
  const covered = new Set(library.ownCoverage.map((requirement) => `${libraryPackKey(requirement)}/${requirement.identifier}`));
  return entry.mappings.filter((mapping) => packs.includes(libraryPackKey(mapping)))
    .every((mapping) => mapping.requirements.every((identifier) => covered.has(`${libraryPackKey(mapping)}/${identifier}`)));
}

/** The entries that start selected: a choice not to adopt one is kept, and one that would double the team's own control waits for a choice. */
export function initiallySelected(library: StarterLibrary, offered: readonly OfferedEntry[], packs: readonly string[]): string[] {
  return offered.filter((entry) => entry.status !== "not_adopted" && !coveredByOwnControl(library, entry, packs))
    .map((entry) => entry.id);
}

export function libraryPackKey(pack: { framework: string; edition: string }) {
  return `${pack.framework}/${pack.edition}`;
}

/**
 * Adopts the selected entries. `shownEntryIds` names the entries the person was shown when that is fewer than every
 * entry offered for the packs; only those that are not selected are recorded as not adopted. Left out, every offered
 * entry that is not selected is.
 */
export async function adopt(access: WorkspaceAccess, input: {
  libraryVersion: number; packs: string[]; entryIds: string[]; shownEntryIds?: string[]; ownerMemberId: string; requestId: string;
}, signal: AbortSignal): Promise<Adoption> {
  const packs = input.packs.map((key) => {
    const [framework, edition] = key.split("/");
    return { framework, edition };
  });
  const { payload } = await requestControlResponse(`${libraryPath}/adoptions`, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, signal,
    body: JSON.stringify({
      workspaceId: access.workspaceId, memberId: access.memberId, requestId: input.requestId,
      libraryVersion: input.libraryVersion, packs, entryIds: input.entryIds, shownEntryIds: input.shownEntryIds,
      ownerMemberId: input.ownerMemberId,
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
  try {
    const { payload } = await requestControlResponse(`${libraryPath}/imports`, access, {
      method: "POST", headers: { "Content-Type": "application/json" }, signal,
      body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...input }),
    });
    if (!isAdoption(payload.adoption)) throw new ControlScopeError();
    return { adoption: payload.adoption };
  } catch (failure) {
    if (failure instanceof ApiError && failure.status === 422
      && isRecord(failure.payload) && Array.isArray(failure.payload.problems)) {
      return { problems: failure.payload.problems as ControlListProblem[] };
    }
    throw failure;
  }
}

/** Maps an adopted control to the requirements the library offers for frameworks activated after adoption, as a new revision. */
export async function applyMappingUpdate(access: WorkspaceAccess, update: MappingUpdate, input: {
  libraryVersion: number; requirements: MappingUpdate["requirements"]; requestId: string;
}, signal: AbortSignal): Promise<void> {
  const { payload } = await requestControlResponse(`${libraryPath}/controls/${encodeURIComponent(update.controlId)}/library-update`, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, signal,
    body: JSON.stringify({
      workspaceId: access.workspaceId, memberId: access.memberId, requestId: input.requestId,
      expectedRevision: update.currentRevision, libraryVersion: input.libraryVersion, fields: [], requirements: input.requirements,
    }),
  });
  if (payload.controlId !== update.controlId || typeof payload.revision !== "number") throw new ControlScopeError();
}
