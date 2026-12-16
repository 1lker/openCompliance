import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import { TITLE_MAX } from "../shared/limits";

/** Why a name cannot be saved, or null when it can: one line of 1 to 160 characters, as the API checks. */
export function workspaceNameProblem(name: string) {
  const trimmed = name.trim();
  if (!trimmed) return "settings.nameRequired";
  if ([...trimmed].length > TITLE_MAX || /[\u0000-\u001f\u007f-\u009f]/.test(trimmed)) {
    return "settings.invalidName";
  }
  return null;
}

export function nameProblemText(key: string) {
  return translate(key, { limit: formatInlineCount(TITLE_MAX) });
}

/** Names the workspace and returns the name as saved. */
export async function renameWorkspace(access: WorkspaceAccess, name: string, signal: AbortSignal): Promise<string> {
  const payload = await requestControlPayload("/api/workspace/name", access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ displayName: name.trim() }),
    signal,
  });
  if (typeof payload.displayName !== "string" || payload.displayName.length === 0) {
    throw new Error("Invalid workspace name");
  }
  return payload.displayName;
}
