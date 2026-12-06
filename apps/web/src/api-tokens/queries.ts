import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";

export type UploadTargetKind = "evidence-requests" | "controls";

/** Query keys of the workspace's API tokens, one server page at a time, scoped to the signed-in session. */
export const apiTokenKeys = {
  all: (access: WorkspaceAccess) => ["api-tokens", ...sessionScopeKey(access)] as const,
  page: (access: WorkspaceAccess, after: string | null) => [...apiTokenKeys.all(access), after] as const,
};

/** Query keys of the upload targets the token creation form reads, scoped to the signed-in session. */
export const apiTokenUploadTargetKeys = {
  list: (name: UploadTargetKind, access: WorkspaceAccess) =>
    ["api-token-upload-targets", name, ...sessionScopeKey(access)] as const,
};
