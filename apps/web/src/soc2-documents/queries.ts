import { queryOptions, type QueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { listAuditEngagements } from "../audit-engagements/transport";
import type { AuditEngagement } from "../audit-engagements/types";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { readSoc2Document, type Soc2Document } from "./transport";

/** Query keys of the SOC 2 documents, all scoped to the signed-in session. */
export const soc2DocumentKeys = {
  all: (access: WorkspaceAccess) => ["soc2-documents", ...sessionScopeKey(access)] as const,
  list: (access: WorkspaceAccess) => [...soc2DocumentKeys.all(access), "list"] as const,
  detail: (access: WorkspaceAccess, id: string) => [...soc2DocumentKeys.all(access), "detail", id] as const,
  /** `null` is the newest revision, whichever that is. */
  revision: (access: WorkspaceAccess, id: string, revision: number | null) =>
    [...soc2DocumentKeys.detail(access, id), revision] as const,
  audits: (access: WorkspaceAccess) => [...soc2DocumentKeys.all(access), "audits"] as const,
};

export function soc2DocumentQuery(access: WorkspaceAccess, id: string, revision: number | null) {
  return queryOptions({
    queryKey: soc2DocumentKeys.revision(access, id, revision),
    queryFn: ({ signal }) => readSoc2Document(access, id, revision, withRequestTimeout(signal)),
  });
}

/** Pages of audits the audit field reads at most; older audits stay out of a new document's choices. */
const AUDIT_PAGES_MAX = 5;

/** The workspace's SOC 2 audits, open and closed: a bridge letter follows a closed one. */
export function soc2AuditsQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: soc2DocumentKeys.audits(access),
    queryFn: async ({ signal }) => {
      const found: AuditEngagement[] = [];
      let after: string | undefined;
      for (let page = 0; page < AUDIT_PAGES_MAX; page += 1) {
        const { engagements, nextAfter } = await listAuditEngagements(after, withRequestTimeout(signal));
        found.push(...engagements.filter(({ assuranceType }) => assuranceType === "soc2_type1" || assuranceType === "soc2_type2"));
        if (!nextAfter) break;
        after = nextAfter;
      }
      return found;
    },
  });
}

/** Writes a document the server returned after a change into its record key; the list and older revisions read again. */
export function rememberSoc2Document(queryClient: QueryClient, access: WorkspaceAccess, document: Soc2Document) {
  const newest = soc2DocumentKeys.revision(access, document.id, null);
  queryClient.setQueryData(newest, document);
  queryClient.removeQueries({
    queryKey: soc2DocumentKeys.detail(access, document.id),
    predicate: ({ queryKey }) => queryKey[queryKey.length - 1] !== null,
  });
  void queryClient.invalidateQueries({ queryKey: soc2DocumentKeys.list(access), exact: true });
}
