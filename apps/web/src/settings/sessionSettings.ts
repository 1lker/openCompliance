import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";

/** How long a session of the workspace lasts, in minutes: without use, and at the longest. */
export type SessionSettings = { idleMinutes: number; maxMinutes: number };

const HOUR = 60;
const DAY = 24 * HOUR;
/** The idle limits and the longest sessions the pickers offer. The server accepts any value in its range. */
export const IDLE_CHOICES = [HOUR, 8 * HOUR, DAY, 7 * DAY];
export const MAX_CHOICES = [DAY, 7 * DAY, 30 * DAY];

function decode(value: unknown): SessionSettings {
  if (!isRecord(value) || typeof value.idleMinutes !== "number" || typeof value.maxMinutes !== "number") {
    throw new Error("Invalid session settings");
  }
  return { idleMinutes: value.idleMinutes, maxMinutes: value.maxMinutes };
}

async function send(init: RequestInit): Promise<SessionSettings> {
  const response = await fetch("/api/workspace/session-settings", { ...init, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload, response.headers.get("x-request-id") ?? undefined);
  }
  return decode(payload);
}

export const sessionSettingsKeys = {
  read: (access: WorkspaceAccess) => ["session-settings", ...sessionScopeKey(access)] as const,
};

export function sessionSettingsQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: sessionSettingsKeys.read(access),
    queryFn: ({ signal }) => send({ signal: withRequestTimeout(signal) }),
  });
}

export function saveSessionSettings(settings: SessionSettings) {
  return send({
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(settings),
    signal: withRequestTimeout(),
  });
}
