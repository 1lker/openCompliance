import { i18n } from "../../i18n";
import { formatCount } from "../../ui/format";
import { loadSession, type WorkspaceAccess } from "../../api";
import {
  classificationLabels,
  loadDocument,
  type Classification,
  type DocumentDetail,
  type DocumentVersion,
} from "../../evidence-documents/transport";
import { sameAccess, sameMemberScope } from "../../shared/access";
import { isAuthError, isNotFoundError } from "../../shared/apiError";
import { SESSION_TIMEOUT_MS, withRequestTimeout } from "../../shared/timeouts";
import { TrustCenterScopeError } from "../transport";
import type { TrustCenterDocumentAccess } from "../types";

/** Whether publishing or updating to a new version of this document requires explicit operator disclosure confirmation. */
export function requiresDisclosureConfirm(classification: Classification | string): boolean {
  return classification === "internal"
    || classification === "confidential"
    || classification === "restricted";
}

/**
 * Builds the non-public disclosure confirmation description, always naming the underlying internal
 * evidence document title, version, and filename (and the public title when it differs) so the
 * safety gate never obscures which internal file is about to leave the workspace. It says who can
 * download it: anyone with the link, or only people whose request an operator approves.
 */
export function disclosureConfirmDescription({
  documentTitle,
  classification,
  version,
  fileName,
  publicTitle,
  access,
}: {
  documentTitle: string;
  classification: Classification;
  version: number;
  fileName: string;
  publicTitle?: string;
  access: TrustCenterDocumentAccess;
}): string {
  const classificationLabel = classificationLabels[classification];
  const trimmedPublicTitle = publicTitle?.trim();
  const renamed = trimmedPublicTitle && trimmedPublicTitle !== documentTitle;
  return i18n.t(access === "on_request"
    ? renamed ? "trust-center:publish.onRequest.renamed" : "trust-center:publish.onRequest.disclosure"
    : renamed ? "trust-center:publish.renamed" : "trust-center:publish.disclosure", {
    documentTitle, version: formatCount(version), fileName, classificationLabel, publicTitle: trimmedPublicTitle,
  });
}

/**
 * Re-checks `/api/session` when a document read answers `404`. Because another workspace's record
 * or a demo-scope read answers with the same `404` as a missing document, a changed session
 * surfaces as `TrustCenterScopeError` (or `401`/`403`) so the caller re-verifies access, while an
 * unchanged session keeps the original `404` so the drawer shows its failure banner with Retry.
 */
export async function recheckDocumentNotFoundScope(
  access: WorkspaceAccess,
  failure: unknown,
  signal: AbortSignal,
): Promise<never> {
  if (signal.aborted || !isNotFoundError(failure)) throw failure;
  let session: WorkspaceAccess;
  try {
    session = await loadSession(withRequestTimeout(signal, SESSION_TIMEOUT_MS));
  } catch (sessionError: unknown) {
    if (signal.aborted) throw failure;
    if (isAuthError(sessionError)) throw sessionError;
    throw failure;
  }
  if (!sameAccess(session, access)) {
    throw new TrustCenterScopeError();
  }
  throw failure;
}

/** Loads all versions of an evidence document by following the server's cursor without a "Load older" button. */
export async function loadAllDocumentVersions(
  access: WorkspaceAccess,
  documentId: string,
  signal: AbortSignal,
): Promise<{ detail: DocumentDetail; versions: DocumentVersion[] }> {
  try {
    const first = await loadDocument(documentId, null, signal);
    if (!sameMemberScope(first.access, access)) {
      throw new TrustCenterScopeError();
    }
    const versions: DocumentVersion[] = [...first.versions];
    let cursor = first.nextBefore;
    const seen = new Set<string>();
    while (cursor && !seen.has(cursor)) {
      seen.add(cursor);
      const page = await loadDocument(documentId, cursor, signal);
      if (!sameMemberScope(page.access, access)) {
        throw new TrustCenterScopeError();
      }
      versions.push(...page.versions);
      cursor = page.nextBefore;
    }
    return { detail: first, versions };
  } catch (failure: unknown) {
    return recheckDocumentNotFoundScope(access, failure, signal);
  }
}
