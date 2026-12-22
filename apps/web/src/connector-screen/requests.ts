import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import { isNullableBoolean, isPositiveSafeInteger, isRecord } from "../shared/decoders";

/** Sends an operator's action on a connector, with the workspace and member the server checks it against. */
export function postConnectorAction(access: WorkspaceAccess, path: string, body: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
  });
}

/** A connector's schedule as every provider sends it, or null when none was saved. */
export function isConnectorSchedule<Schedule>(value: unknown): value is Schedule | null {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && isPositiveSafeInteger(value.intervalHours)
  );
}

/** One permission a connector asks for, why, and whether the provider granted it (null: not known). */
export function isConnectorScope<Scope>(value: unknown): value is Scope {
  return isRecord(value)
    && typeof value.scope === "string"
    && typeof value.purpose === "string"
    && isNullableBoolean(value.granted);
}

/** The member a connector's reply names. */
export function isPersonRef(value: unknown): boolean {
  return isRecord(value)
    && typeof value.id === "string" && value.id.length > 0
    && typeof value.displayName === "string"
    && (value.active === undefined || typeof value.active === "boolean");
}
