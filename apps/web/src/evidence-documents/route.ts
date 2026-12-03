export const documentsSearch = "?view=evidence&section=documents";

export function isEvidenceDocumentsRoute(search: string): boolean {
  const params = new URLSearchParams(search);
  return params.get("view") === "evidence" && params.get("section") === "documents";
}

/** The document selected in the URL, when it is a well-formed record ID. */
export function selectedDocumentId(search: string): string | null {
  const value = new URLSearchParams(search).get("document");
  return value !== null && /^[1-9][0-9]{0,18}$/.test(value) ? value : null;
}

export function documentSearch(documentId: string | null): string {
  return documentId === null ? documentsSearch : `${documentsSearch}&document=${documentId}`;
}
