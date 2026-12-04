import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey, shouldRetry } from "../data/queryClient";
import { bounded, isScopeFailure } from "../program-scope/useScopeRecords";
import { listPacks } from "./transport";

/** Query keys of the framework packs, all scoped to the signed-in session. */
export const packKeys = {
  all: (access: WorkspaceAccess) => ["framework-packs", ...sessionScopeKey(access)] as const,
  list: (access: WorkspaceAccess) => [...packKeys.all(access), "list"] as const,
};

/** Every pack the workspace can activate, with its activation and how many of its requirements have a control. */
export function packsQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: packKeys.list(access),
    queryFn: ({ signal }) => listPacks(access, bounded(signal)),
    retry: (failureCount, failure) => !isScopeFailure(failure) && shouldRetry(failureCount, failure),
  });
}
