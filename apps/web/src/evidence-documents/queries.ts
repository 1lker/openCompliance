import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import type { DocumentFilters } from "./transport";

/** Query keys of the documents register, all scoped to the signed-in session. */
export const evidenceDocumentKeys = {
  all: (access: WorkspaceAccess) => ["evidence-documents", ...sessionScopeKey(access)] as const,
  lists: (access: WorkspaceAccess) => [...evidenceDocumentKeys.all(access), "list"] as const,
  list: (access: WorkspaceAccess, filters: DocumentFilters) =>
    [...evidenceDocumentKeys.lists(access), filters.search, filters.classification ?? ""] as const,
  /** The documents evidence items ask for, with which are missing. */
  required: (access: WorkspaceAccess) => [...evidenceDocumentKeys.lists(access), "required"] as const,
  /** One document's own page: its versions and what it is evidence for. */
  record: (access: WorkspaceAccess, id: string) => [...evidenceDocumentKeys.all(access), "record", id] as const,
  versions: (access: WorkspaceAccess, id: string) => [...evidenceDocumentKeys.record(access, id), "versions"] as const,
  uses: (access: WorkspaceAccess, id: string) => [...evidenceDocumentKeys.record(access, id), "uses"] as const,
};

/**
 * Query keys of a document version's stored bytes, read for its preview. A version never changes once stored, so the
 * bytes stay fresh for as long as the session holds them; the panel and the full-screen preview share one read.
 */
export const documentPreviewKeys = {
  version: (access: WorkspaceAccess, documentId: string, version: number) =>
    ["evidence-document-preview", ...sessionScopeKey(access), documentId, version] as const,
};
