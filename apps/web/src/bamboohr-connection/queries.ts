import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { sessionScopeKey } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { readCatalog, type TestCatalogEntry } from "../test-catalog/transport";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { loadBamboohrConnection } from "./transport";

export type TestsCatalogResult =
  | { status: "ready"; entries: TestCatalogEntry[] }
  | { status: "forbidden" };

/** Query keys of the BambooHR connection, all scoped to the signed-in session. */
export const bamboohrConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["bamboohr-connection", ...sessionScopeKey(access)] as const,
  tests: (access: WorkspaceAccess) => ["bamboohr-tests", ...sessionScopeKey(access)] as const,
  /** A period's joiners and leavers, from the roster read at `asOf`: a newer roster is a new read. */
  joinersAndLeavers: (access: WorkspaceAccess, asOf: string, from: string, to: string) =>
    ["bamboohr-joiners-and-leavers", ...sessionScopeKey(access), asOf, from, to] as const,
};

/** The BambooHR connection, polled while a run holds the schedule lease so results appear when it ends. */
export function bamboohrConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: bamboohrConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadBamboohrConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}

/**
 * The workspace test catalog, used to resolve rule titles, history, and downstream offboarding test links.
 * Returns `{ status: "forbidden" }` when `/api/test-catalog` answers 403 for an administrator-only session
 * so the BambooHR connection page keeps showing its own check result cleanly without triggering a view refusal.
 */
export function bamboohrTestsQuery(access: WorkspaceAccess, enabled: boolean) {
  const canReadCatalog = !lacksViewCapability(access, "tests");
  return queryOptions({
    queryKey: bamboohrConnectionKeys.tests(access),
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
