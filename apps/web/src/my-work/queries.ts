import { queryOptions, type QueryFilters } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { loadMyWork, type WorkKind, type WorkScope } from "./transport";

function normalizedKinds(kinds?: readonly WorkKind[]): readonly WorkKind[] {
  if (!kinds || kinds.length === 0) return [];
  return [...new Set(kinds)].sort();
}

/** Query keys for the My work queue, scoped to the current session. */
export const myWorkKeys = {
  all: (access: WorkspaceAccess) => ["my-work", ...sessionScopeKey(access)] as const,
  queue: (access: WorkspaceAccess, scope: WorkScope = "mine", kinds?: readonly WorkKind[]) => {
    const sorted = normalizedKinds(kinds);
    return scope === "mine" && sorted.length === 0
      ? ([...myWorkKeys.all(access), "queue"] as const)
      : ([...myWorkKeys.all(access), "queue", scope, ...sorted] as const);
  },
};

/**
 * The session's My work queues that can list work of one of `kinds`: every scope, unfiltered or with a kind filter that
 * names one of them. Invalidate these when a change moves or renames such work, and no other queue.
 */
export function myWorkQueuesListing(access: WorkspaceAccess, kinds: readonly WorkKind[]): QueryFilters {
  const queue = myWorkKeys.queue(access);
  return {
    queryKey: queue,
    predicate: ({ queryKey }) => {
      const filter = queryKey.slice(queue.length + 1);
      return filter.length === 0 || filter.some((kind) => kinds.includes(kind as WorkKind));
    },
  };
}

export function myWorkQuery(
  access: WorkspaceAccess,
  scope: WorkScope = "mine",
  kinds?: readonly WorkKind[],
) {
  const sorted = normalizedKinds(kinds);
  return queryOptions({
    queryKey: myWorkKeys.queue(access, scope, sorted),
    queryFn: ({ signal }) => loadMyWork(access, withRequestTimeout(signal), { scope, kinds: sorted }),
    retry: false,
  });
}
