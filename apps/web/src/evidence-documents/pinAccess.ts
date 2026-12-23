import type { WorkspaceAccess } from "../api";
import { CHANGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";

export function canPinDocumentToControl(access?: WorkspaceAccess): boolean {
  return Boolean(access && access.workspaceId !== "demo" && meets(access, CHANGE_CONTROL_REQUIRES));
}
