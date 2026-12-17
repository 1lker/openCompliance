import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";

/** Saves the signed-in member's own display name and returns it as saved. */
export async function setMyName(access: WorkspaceAccess, name: string, signal: AbortSignal): Promise<string> {
  const payload = await requestControlPayload("/api/me/name", access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ displayName: name.trim() }),
    signal,
  });
  if (typeof payload.displayName !== "string" || payload.displayName.length === 0) {
    throw new Error("Invalid member name");
  }
  return payload.displayName;
}
