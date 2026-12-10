import type { WorkspaceAccess } from "../api";
import { isControlDate, requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";
import { isNullableString, isOneOf, isRecord, isTimestamp } from "../shared/decoders";
import { ENTRA_CONNECTION_PATH, isConnection, type EntraConnection } from "./transport";

type Schemas = components["schemas"];

export type EntraRosterEntry = Schemas["EntraRosterEntry"];
export type EntraRosterDecision = Schemas["EntraRosterDecision"];
export type EntraRosterChange = Schemas["EntraRosterChange"];
export type EntraRosterRequest = Schemas["EntraRosterRequest"];
export type EntraRosterExclusion = Schemas["EntraRosterExclusion"];
export type EntraRosterDifference = Schemas["EntraEvidence"]["differences"][number];

const ENTRA_GUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ROSTER_DECISIONS: readonly EntraRosterDecision[] = ["expected", "excluded"];
const DIFFERENCE_KINDS = ["unexpected", "removed"] as const;

/** Whether `value` is a Microsoft Entra ID object ID (canonical hyphenated GUID). */
export function isValidEntraObjectId(value: string): boolean {
  return ENTRA_GUID_PATTERN.test(value);
}

function isNullablePersonRef(value: unknown): value is Schemas["PersonRef"] | null {
  if (value === null) return true;
  return isRecord(value) && typeof value.id === "string" && value.id.length > 0 && isPersonOf(value, value.id);
}

export function isRosterExclusion(value: unknown): value is EntraRosterExclusion {
  return isRecord(value)
    && typeof value.objectId === "string"
    && value.objectId.length > 0
    && typeof value.reason === "string"
    && value.reason.trim().length > 0
    && isControlDate(value.expiresOn);
}

export function isRosterEntry(value: unknown): value is EntraRosterEntry {
  if (!isRecord(value)) return false;
  if (typeof value.objectId !== "string" || value.objectId.length === 0) return false;
  if (!isNullableString(value.displayName) || !isNullableString(value.userPrincipalName)) return false;
  if (!isOneOf(ROSTER_DECISIONS, value.decision)) return false;
  if (!isNullableString(value.reason)) return false;
  const hasExpiry = value.expiresOn !== null;
  if (hasExpiry && !isControlDate(value.expiresOn)) return false;
  if ((value.decision === "excluded") !== hasExpiry) return false;
  if (value.decision === "excluded" && (value.reason === null || value.reason.trim().length === 0)) return false;
  if (!isNullablePersonRef(value.decidedBy)) return false;
  return isTimestamp(value.decidedAt);
}

export function isDifference(value: unknown): value is EntraRosterDifference {
  return isRecord(value)
    && typeof value.userId === "string"
    && value.userId.length > 0
    && isOneOf(DIFFERENCE_KINDS, value.kind);
}

/** Records one administrator roster decision and returns the updated Microsoft Entra ID connection. */
export async function decideEntraRoster(
  access: WorkspaceAccess,
  objectId: string,
  request: EntraRosterRequest,
  signal: AbortSignal,
): Promise<EntraConnection> {
  const normalizedId = objectId.trim().toLowerCase();
  if (!isValidEntraObjectId(normalizedId)) {
    throw new Error("Invalid Microsoft Entra ID object ID");
  }
  const body: EntraRosterRequest = {
    change: request.change,
    ...(request.reason !== undefined && request.reason !== null ? { reason: request.reason } : {}),
    ...(request.expiresOn !== undefined && request.expiresOn !== null ? { expiresOn: request.expiresOn } : {}),
  };
  const payload = await requestControlPayload(
    `${ENTRA_CONNECTION_PATH}/roster/${encodeURIComponent(normalizedId)}`,
    access,
    {
      method: "POST",
      signal,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    },
  );
  if (!isConnection(payload)) throw new Error("Invalid Microsoft Entra ID connection");
  return payload;
}
