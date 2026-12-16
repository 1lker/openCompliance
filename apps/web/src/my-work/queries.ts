import { queryOptions, type QueryFilters } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import type { Assignment } from "../policy-acknowledgements/transport";
import type { ScopePage } from "../program-scope/transport";
import { loadMyWork, type WorkKind, type WorkScope } from "./transport";

function normalizedKinds(kinds?: readonly WorkKind[]): readonly WorkKind[] {
  if (!kinds || kinds.length === 0) return [];
  return [...new Set(kinds)].sort();
}

/** Query keys for the My work queue, scoped to the current session. */
export const myWorkKeys = {
  all: (access: WorkspaceAccess) => ["my-work", ...sessionScopeKey(access)] as const,
  queue: (access: WorkspaceAccess, scope: WorkScope = "mine", kinds?: readonly WorkKind[], q = "") => {
    const sorted = normalizedKinds(kinds);
    if (q) return [...myWorkKeys.all(access), "queue", { scope, q }, ...sorted] as const;
    return scope === "mine" && sorted.length === 0
      ? ([...myWorkKeys.all(access), "queue"] as const)
      : ([...myWorkKeys.all(access), "queue", scope, ...sorted] as const);
  },
};

/** The cache key of one free-form task, scoped to the session like every My work key. */
export function adHocTaskKey(access: WorkspaceAccess, id: string) {
  return [...myWorkKeys.all(access), "ad-hoc-task", id] as const;
}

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

/**
 * How many of the policies assigned to the signed-in member they have accepted: every page of their live
 * assignments, read in order.
 */
export function assignedPolicyProgressQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: [...myWorkKeys.all(access), "assigned-policy-progress"] as const,
    queryFn: async ({ signal }) => {
      const { listAssignedPolicies } = await import("../policy-acknowledgements/transport");
      const pending: Assignment[] = [];
      let total = 0;
      let before: string | null = null;
      do {
        const page: ScopePage<Assignment> = await listAssignedPolicies(access, before, withRequestTimeout(signal));
        pending.push(...page.items.filter((assignment) => assignment.acknowledgedAt === null));
        total += page.items.length;
        before = page.nextBefore;
      } while (before !== null);
      return { done: total - pending.length, total, pending };
    },
    retry: false,
    meta: { shellBackground: true },
  });
}

export function myWorkQuery(
  access: WorkspaceAccess,
  scope: WorkScope = "mine",
  kinds?: readonly WorkKind[],
  q = "",
) {
  const sorted = normalizedKinds(kinds);
  return queryOptions({
    queryKey: myWorkKeys.queue(access, scope, sorted, q),
    queryFn: ({ signal }) => loadMyWork(access, withRequestTimeout(signal), { scope, kinds: sorted, q }),
    retry: false,
  });
}
