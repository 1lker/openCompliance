import type { WorkspaceAccess } from "../api";
import { hrefForViewSearch } from "../routes/paths";
import { reachesSection } from "../workspace-session/capabilities";

export const documentsSearch = "?view=evidence&section=documents";

/** The section of a document's own page; `documents` is the list, with a document in its side panel. */
const DOCUMENT_RECORD_SECTION = "document";

export function isEvidenceDocumentsRoute(search: string): boolean {
  const params = new URLSearchParams(search);
  return params.get("view") === "evidence" && ["documents", DOCUMENT_RECORD_SECTION].includes(params.get("section") ?? "");
}

export function documentSearch(documentId: string | null): string {
  return documentId === null ? documentsSearch : `${documentsSearch}&document=${documentId}`;
}

/** The document whose own page the address names, or null for the list. */
export function documentRecordId(search: string): string | null {
  const params = new URLSearchParams(search);
  return params.get("section") === DOCUMENT_RECORD_SECTION ? params.get("document") ?? "" : null;
}

export function documentRecordHref(documentId: string): string {
  return hrefForViewSearch(`?${new URLSearchParams({ view: "evidence", section: DOCUMENT_RECORD_SECTION, document: documentId })}`);
}

/** Whether the member may open a document's own page: whoever reads the private documents. */
export function opensDocumentRecord(access: WorkspaceAccess): boolean {
  return access.role === "operator" && access.workspaceId !== "demo" && reachesSection(access, "evidenceDocuments");
}
