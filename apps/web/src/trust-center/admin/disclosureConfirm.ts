import {
  classificationLabels,
  loadDocument,
  type Classification,
  type DocumentDetail,
  type DocumentVersion,
} from "../../evidence-documents/transport";

/** Whether publishing or updating to a new version of this document requires explicit operator disclosure confirmation. */
export function requiresDisclosureConfirm(classification: Classification | string): boolean {
  return classification === "internal"
    || classification === "confidential"
    || classification === "restricted";
}

/**
 * Builds the non-public disclosure confirmation description, always naming the underlying internal
 * evidence document title, version, and filename (and the public title when it differs) so the
 * safety gate never obscures which internal file is about to become publicly downloadable.
 */
export function disclosureConfirmDescription({
  documentTitle,
  classification,
  version,
  fileName,
  publicTitle,
}: {
  documentTitle: string;
  classification: Classification;
  version: number;
  fileName: string;
  publicTitle?: string;
}): string {
  const classificationLabel = classificationLabels[classification];
  const trimmedPublicTitle = publicTitle?.trim();
  const renamed = trimmedPublicTitle && trimmedPublicTitle !== documentTitle
    ? ` and will be published as "${trimmedPublicTitle}"`
    : "";
  return `"${documentTitle}" (Version ${version}, ${fileName}) is classified ${classificationLabel}${renamed}. Anyone with the Trust Center link can download it. You can withdraw it later.`;
}

/** Loads all versions of an evidence document by following the server's cursor without a "Load older" button. */
export async function loadAllDocumentVersions(
  documentId: string,
  signal: AbortSignal,
): Promise<{ detail: DocumentDetail; versions: DocumentVersion[] }> {
  const first = await loadDocument(documentId, null, signal);
  const versions: DocumentVersion[] = [...first.versions];
  let cursor = first.nextBefore;
  const seen = new Set<string>();
  while (cursor && !seen.has(cursor)) {
    seen.add(cursor);
    const page = await loadDocument(documentId, cursor, signal);
    versions.push(...page.versions);
    cursor = page.nextBefore;
  }
  return { detail: first, versions };
}
