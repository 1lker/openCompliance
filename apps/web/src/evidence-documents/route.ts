export const documentsSearch = "?view=evidence&section=documents";

export function isEvidenceDocumentsRoute(search: string): boolean {
  const params = new URLSearchParams(search);
  return params.get("view") === "evidence" && params.get("section") === "documents";
}

export function documentSearch(documentId: string | null): string {
  return documentId === null ? documentsSearch : `${documentsSearch}&document=${documentId}`;
}
