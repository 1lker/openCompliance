import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { testCatalogKey } from "../test-catalog/queries";
import { readCatalog } from "../test-catalog/transport";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { loadDeelConnection } from "./transport";
import { withRequestTimeout } from "../shared/timeouts";
import { REVALIDATE_INTERVAL_MS } from "../shared/queryTiming";

/** Query keys of the Deel connection, all scoped to the signed-in session. */
export const deelConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["deel-connection", ...sessionScopeKey(access)] as const,
  tests: (access: WorkspaceAccess) => testCatalogKey(access),
  /** A period's joiners and leavers, from the roster read at `asOf`: a newer roster is a new read. */
  joinersAndLeavers: (access: WorkspaceAccess, asOf: string, from: string, to: string) =>
    ["deel-joiners-and-leavers", ...sessionScopeKey(access), asOf, from, to] as const,
};

/** The Deel connection, polled while a run holds the schedule lease so results appear when it ends. */
export function deelConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: deelConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadDeelConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}

/**
 * The workspace test catalog, used to resolve rule titles, history, and downstream offboarding test links.
 * An administrator-only session is answered 403, which `isCatalogForbidden` tells apart from a failed read,
 * so the Deel connection page keeps showing its own check result cleanly without triggering a view refusal.
 */
export function deelTestsQuery(access: WorkspaceAccess, enabled: boolean) {
  const canReadCatalog = !lacksViewCapability(access, "tests");
  return queryOptions({
    queryKey: deelConnectionKeys.tests(access),
    queryFn: ({ signal }) => readCatalog(access, withRequestTimeout(signal)),
    enabled: enabled && canReadCatalog,
    retry: false,
  });
}

export const isCatalogForbidden = (error: unknown) => error instanceof ApiError && error.status === 403;
