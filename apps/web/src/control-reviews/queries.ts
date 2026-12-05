import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";

/** Query keys of control reviews, all scoped to the signed-in session. */
export const controlReviewKeys = {
  all: (access: WorkspaceAccess) => ["control-reviews", ...sessionScopeKey(access)] as const,
  control: (access: WorkspaceAccess, controlId: string) => [...controlReviewKeys.all(access), controlId] as const,
};
