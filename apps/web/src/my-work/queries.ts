import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { loadMyWork, loadMyWorkPage, type WorkGroupKey, type WorkKind, type WorkScope } from "./transport";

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
  groupPage: (
    access: WorkspaceAccess,
    scope: WorkScope,
    kinds: readonly WorkKind[],
    group: WorkGroupKey,
    cursor: string | null,
  ) => [...myWorkKeys.queue(access, scope, kinds), "group", group, cursor] as const,
};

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

export function myWorkGroupPageQuery(
  access: WorkspaceAccess,
  scope: WorkScope,
  kinds: readonly WorkKind[],
  group: WorkGroupKey,
  cursor: string,
) {
  const sorted = normalizedKinds(kinds);
  return queryOptions({
    queryKey: myWorkKeys.groupPage(access, scope, sorted, group, cursor),
    queryFn: ({ signal }) => loadMyWorkPage(access, group, cursor, withRequestTimeout(signal), { scope, kinds: sorted }),
    retry: false,
  });
}
