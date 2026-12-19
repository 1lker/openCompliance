import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { loadPagerDutyConnection } from "./transport";
import { REVALIDATE_INTERVAL_MS } from "../shared/queryTiming";

/** Query keys of the PagerDuty connection, scoped to the signed-in session. */
export const pagerDutyConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["pagerduty-connection", ...sessionScopeKey(access)] as const,
};

/** The PagerDuty connection, polled while a run holds the schedule lease so results appear when it ends. */
export function pagerDutyConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: pagerDutyConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadPagerDutyConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}
