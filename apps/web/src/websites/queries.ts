import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { sessionScopeKey } from "../shared/access";
import { isAuthError } from "../shared/apiError";
import { REVALIDATE_INTERVAL_MS } from "../shared/queryTiming";
import { withRequestTimeout } from "../shared/timeouts";
import { loadWebsites } from "./transport";

/** Query keys of the websites, all scoped to the signed-in session. */
export const websiteKeys = {
  all: (access: WorkspaceAccess) => ["websites", ...sessionScopeKey(access)] as const,
  list: (access: WorkspaceAccess) => [...websiteKeys.all(access), "list"] as const,
};

/** A failure that means the caller may not read the websites: never retried, the list is withdrawn. */
export function isAccessFailure(failure: unknown) {
  return failure instanceof ControlScopeError || isAuthError(failure);
}

/** The listed websites with their latest results and the schedule, read again while a run is in progress. */
export function websitesQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: websiteKeys.list(access),
    queryFn: ({ signal }) => loadWebsites(access, withRequestTimeout(signal)),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}
