import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { sessionScopeKey } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { readCatalog, type TestCatalogEntry } from "../test-catalog/transport";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { loadDeelConnection } from "./transport";

export type TestsCatalogResult =
  | { status: "ready"; entries: TestCatalogEntry[] }
  | { status: "forbidden" };

/** Query keys of the Deel connection, all scoped to the signed-in session. */
export const deelConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["deel-connection", ...sessionScopeKey(access)] as const,
  tests: (access: WorkspaceAccess) => ["deel-tests", ...sessionScopeKey(access)] as const,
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
 * Returns `{ status: "forbidden" }` when `/api/test-catalog` answers 403 for an administrator-only session
 * so the Deel connection page keeps showing its own check result cleanly without triggering a view refusal.
 */
export function deelTestsQuery(access: WorkspaceAccess, enabled: boolean) {
  const canReadCatalog = !lacksViewCapability(access, "tests");
  return queryOptions({
    queryKey: deelConnectionKeys.tests(access),
    queryFn: async ({ signal }): Promise<TestsCatalogResult> => {
      try {
        const catalog = await readCatalog(access, signal);
        return { status: "ready", entries: catalog.entries };
      } catch (error) {
        if (error instanceof ApiError && error.status === 403) {
          return { status: "forbidden" };
        }
        throw error;
      }
    },
    enabled: enabled && canReadCatalog,
    retry: false,
  });
}
