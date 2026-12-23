import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { isWaitingForSignIn } from "../data/queryClient";
import { sessionScopeKey } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { testCatalogKey } from "../test-catalog/queries";
import { readCatalog } from "../test-catalog/transport";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { loadBamboohrConnection } from "./transport";
import { withRequestTimeout } from "../shared/timeouts";
import { REVALIDATE_INTERVAL_MS } from "../shared/queryTiming";

/** Query keys of the BambooHR connection, all scoped to the signed-in session. */
export const bamboohrConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["bamboohr-connection", ...sessionScopeKey(access)] as const,
  tests: (access: WorkspaceAccess) => testCatalogKey(access),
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
 * An administrator-only session is answered 403, which `isCatalogForbidden` tells apart from a failed read,
 * so the BambooHR connection page keeps showing its own check result cleanly without triggering a view refusal.
 */
export function bamboohrTestsQuery(access: WorkspaceAccess, enabled: boolean) {
  const canReadCatalog = !lacksViewCapability(access, "tests");
  return queryOptions({
    queryKey: bamboohrConnectionKeys.tests(access),
    queryFn: ({ signal }) => readCatalog(access, withRequestTimeout(signal)),
    enabled: enabled && canReadCatalog,
    retry: (_count, error) => isWaitingForSignIn(error),
  });
}

export const isCatalogForbidden = (error: unknown) => error instanceof ApiError && error.status === 403;
