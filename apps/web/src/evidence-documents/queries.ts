import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import type { DocumentFilters } from "./transport";

/** Query keys of the documents register, all scoped to the signed-in session. */
export const evidenceDocumentKeys = {
  all: (access: WorkspaceAccess) => ["evidence-documents", ...sessionScopeKey(access)] as const,
  lists: (access: WorkspaceAccess) => [...evidenceDocumentKeys.all(access), "list"] as const,
  list: (access: WorkspaceAccess, filters: DocumentFilters) =>
    [...evidenceDocumentKeys.lists(access), filters.search, filters.classification ?? ""] as const,
};
