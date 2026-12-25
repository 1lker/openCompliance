import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";

/** Query keys for the operator Trust Center screen, scoped to the signed-in session. */
export const trustCenterKeys = {
  all: (access: WorkspaceAccess) => ["trust-center", ...sessionScopeKey(access)] as const,
  overview: (access: WorkspaceAccess) => [...trustCenterKeys.all(access), "overview"] as const,
  updates: (access: WorkspaceAccess) => [...trustCenterKeys.all(access), "updates"] as const,
  policies: (access: WorkspaceAccess) => [...trustCenterKeys.all(access), "policies"] as const,
  accessRequests: (access: WorkspaceAccess) => [...trustCenterKeys.all(access), "access-requests"] as const,
  evidenceDocuments: (access: WorkspaceAccess, search: string) =>
    [...trustCenterKeys.all(access), "evidence-documents", search] as const,
  evidenceDocumentVersions: (access: WorkspaceAccess, documentId: string) =>
    [...trustCenterKeys.all(access), "evidence-document-versions", documentId] as const,
};
