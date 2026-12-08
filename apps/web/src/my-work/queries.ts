import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { withRequestTimeout } from "../shared/timeouts";
import { loadMyWork } from "./transport";

/** Query keys for the signed-in member's My work queue, scoped to the current session. */
export const myWorkKeys = {
  all: (access: WorkspaceAccess) => ["my-work", ...sessionScopeKey(access)] as const,
  queue: (access: WorkspaceAccess) => [...myWorkKeys.all(access), "queue"] as const,
};

export function myWorkQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: myWorkKeys.queue(access),
    queryFn: ({ signal }) => loadMyWork(access, withRequestTimeout(signal)),
    retry: false,
  });
}
