import type { WorkspaceAccess } from "../api";
import { requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";
import { sessionScopeKey } from "../shared/access";
import { isNonNegativeSafeInteger, isRecord, isTimestamp } from "../shared/decoders";

export type ResponsibilityKey = components["schemas"]["ResponsibilityKey"];
export type ProgramResponsibility = components["schemas"]["ProgramResponsibility"];
export type ResponsibilityChange = components["schemas"]["ResponsibilityChange"];
export type ResponsibilityOpenItem = components["schemas"]["ResponsibilityOpenItem"];
export type Responsibilities = { responsibilities: ProgramResponsibility[]; history: ResponsibilityChange[] };
type UpdateBody = components["schemas"]["UpdateProgramResponsibility"];

const PATH = "/api/program/responsibilities";
const KEYS: readonly string[] = [
  "program", "information_security", "infrastructure", "people_operations", "privacy",
] satisfies readonly ResponsibilityKey[];

export const responsibilityKeys = {
  list: (access: WorkspaceAccess) => ["responsibilities", ...sessionScopeKey(access)] as const,
};

function isKey(value: unknown): value is ResponsibilityKey {
  return typeof value === "string" && KEYS.includes(value);
}

function isPersonOrNull(value: unknown) {
  return value === null || (isRecord(value) && typeof value.id === "string" && typeof value.displayName === "string");
}

function isResponsibility(value: unknown): value is ProgramResponsibility {
  return isRecord(value) && isKey(value.key) && typeof value.name === "string" && typeof value.description === "string"
    && isNonNegativeSafeInteger(value.revision) && isNonNegativeSafeInteger(value.controls)
    && (value.holderMemberId === null || typeof value.holderMemberId === "string")
    && isPersonOrNull(value.holder)
    && (value.heldSince === null || isTimestamp(value.heldSince));
}

function isChange(value: unknown): value is ResponsibilityChange {
  return isRecord(value) && isKey(value.key) && isNonNegativeSafeInteger(value.revision) && typeof value.name === "string"
    && (value.holderMemberId === null || typeof value.holderMemberId === "string") && isPersonOrNull(value.holder)
    && (value.previousHolderMemberId === null || typeof value.previousHolderMemberId === "string")
    && isPersonOrNull(value.previousHolder) && typeof value.holderChanged === "boolean"
    && isTimestamp(value.changedAt) && typeof value.changedByMemberId === "string" && isPersonOrNull(value.changedBy);
}

function decodeHistory(value: unknown): ResponsibilityChange[] {
  if (!Array.isArray(value) || !value.every(isChange)) throw new Error("Invalid responsibility history");
  return value;
}

/** Every program responsibility with its holder, and every change newest first. */
export async function readResponsibilities(access: WorkspaceAccess, signal: AbortSignal): Promise<Responsibilities> {
  const { payload } = await requestControlResponse(PATH, access, { signal });
  if (!Array.isArray(payload.responsibilities) || !payload.responsibilities.every(isResponsibility)) {
    throw new Error("Invalid responsibilities");
  }
  return { responsibilities: payload.responsibilities, history: decodeHistory(payload.history) };
}

/** Changes a responsibility's holder, name or description; answers it with its own history. */
export async function updateResponsibility(
  access: WorkspaceAccess,
  responsibility: ProgramResponsibility,
  change: { name: string; description: string; holderMemberId: string | null },
  requestId: string,
  signal: AbortSignal,
): Promise<{ responsibility: ProgramResponsibility; history: ResponsibilityChange[] }> {
  const body: UpdateBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    expectedRevision: responsibility.revision,
    ...change,
  };
  const { payload } = await requestControlResponse(`${PATH}/${encodeURIComponent(responsibility.key)}`, access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!isResponsibility(payload.responsibility)) throw new Error("Invalid responsibility");
  return { responsibility: payload.responsibility, history: decodeHistory(payload.history) };
}

function isOpenItem(value: unknown): value is ResponsibilityOpenItem {
  return isRecord(value) && (value.kind === "control" || value.kind === "evidence_request") && typeof value.id === "string"
    && (value.parentId === null || typeof value.parentId === "string") && typeof value.title === "string";
}

/** The controls a member owns in a responsibility, and those controls' evidence requests waiting for them. */
export async function readOpenItems(
  access: WorkspaceAccess,
  key: ResponsibilityKey,
  memberId: string,
  signal: AbortSignal,
): Promise<ResponsibilityOpenItem[]> {
  const params = new URLSearchParams({ member: memberId });
  const { payload } = await requestControlResponse(
    `${PATH}/${encodeURIComponent(key)}/open-items?${params.toString()}`,
    access,
    { signal },
  );
  if (!Array.isArray(payload.items) || !payload.items.every(isOpenItem)) throw new Error("Invalid open items");
  return payload.items;
}
