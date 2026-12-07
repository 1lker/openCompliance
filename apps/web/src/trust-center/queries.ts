import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";

/** Query keys for the operator Trust Center screen, scoped to the signed-in session. */
export const trustCenterKeys = {
  all: (access: WorkspaceAccess) => ["trust-center", ...sessionScopeKey(access)] as const,
  overview: (access: WorkspaceAccess) => [...trustCenterKeys.all(access), "overview"] as const,
  evidenceDocuments: (access: WorkspaceAccess, search: string) =>
    [...trustCenterKeys.all(access), "evidence-documents", search] as const,
  evidenceDocumentVersions: (access: WorkspaceAccess, documentId: string) =>
    [...trustCenterKeys.all(access), "evidence-document-versions", documentId] as const,
};
