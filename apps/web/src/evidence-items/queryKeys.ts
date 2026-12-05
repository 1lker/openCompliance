import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";

/** Query keys of evidence items, scoped to the signed-in session. */
export const evidenceItemKeys = {
  control: (access: WorkspaceAccess, controlId: string) =>
    ["evidence-items", ...sessionScopeKey(access), "control", controlId] as const,
  libraryChanges: (access: WorkspaceAccess, controlId: string) =>
    ["evidence-items", ...sessionScopeKey(access), "library-changes", controlId] as const,
  /** The revisions of one item, or without an item ID of every item of the control. */
  history: (access: WorkspaceAccess, controlId: string, itemId?: string) =>
    ["evidence-items", ...sessionScopeKey(access), "history", controlId, ...(itemId ? [itemId] : [])] as const,
};
