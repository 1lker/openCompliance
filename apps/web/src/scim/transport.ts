import type { WorkspaceAccess } from "../api";
import { isApiTokenRow, isExpiryChoice } from "../api-tokens/transport";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isPresetList, memberPresets, presetOrder, type MemberPreset } from "../members/transport";
import { isPersonOf } from "../people/personRecord";
import { isNullableString, isRecord, isTimestamp } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";

export type Group = components["schemas"]["ScimGroup"];
export type SyncEvent = components["schemas"]["ScimEvent"];
type Settings = Omit<components["schemas"]["ScimSettings"], "access">;
const path = "/api/workspace/scim";

function isPreset(value: unknown): value is MemberPreset {
  return typeof value === "string" && value !== "administrator" && Object.hasOwn(memberPresets, value);
}

function isGroup(value: unknown): value is Group {
  return isRecord(value) && typeof value.id === "string" && /^[1-9][0-9]*$/.test(value.id)
    && typeof value.displayName === "string" && (value.preset === null || isPreset(value.preset));
}

function isPerson(value: unknown) {
  return isRecord(value) && typeof value.id === "string" && isPersonOf(value, value.id);
}

function isEvent(value: unknown): value is SyncEvent {
  return isRecord(value) && typeof value.action === "string" && isTimestamp(value.at)
    && isNullableString(value.token) && isPerson(value.actor)
    && isNullableString(value.groupName) && (value.person === null || isPerson(value.person))
    && [value.previousPresets, value.presets].every(list => list === null || (Array.isArray(list) && list.every(isPreset)));
}

async function settings(access: WorkspaceAccess, options: RequestInit): Promise<Settings> {
  const { tokens, groups, events, expiry, givablePresets } = await requestControlPayload(path, access, options);
  if (!Array.isArray(tokens) || !tokens.every(isApiTokenRow) || !tokens.every(t => t.scopes.includes("scim"))
    || !Array.isArray(groups) || !groups.every(isGroup)
    || !Array.isArray(events) || !events.every(isEvent) || !isExpiryChoice(expiry) || !isPresetList(givablePresets)) {
    throw new Error("Invalid provisioning settings");
  }
  return { tokens, events, expiry, groups, givablePresets: givablePresets ?? presetOrder };
}

export function readSettings(access: WorkspaceAccess, signal: AbortSignal) {
  return settings(access, { signal: withRequestTimeout(signal) });
}

export function mapGroup(access: WorkspaceAccess, groupId: string, preset: MemberPreset | null, requestId: string) {
  const { workspaceId, memberId } = access;
  return settings(access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId, memberId, groupId, preset, requestId } satisfies components["schemas"]["ScimMapping"]),
    signal: withRequestTimeout(),
  });
}
