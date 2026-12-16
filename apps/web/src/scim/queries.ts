import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { readSettings } from "./transport";

export const scimKeys = {
  settings: (access: WorkspaceAccess) => ["scim", ...sessionScopeKey(access)] as const,
};

export function scimQuery(access: WorkspaceAccess) {
  return {
    queryKey: scimKeys.settings(access),
    queryFn: ({ signal }: { signal: AbortSignal }) => readSettings(access, signal),
  };
}
