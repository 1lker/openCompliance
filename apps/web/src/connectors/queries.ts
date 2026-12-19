import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { STALE_TIME } from "../shared/queryTiming";
import { withRequestTimeout } from "../shared/timeouts";
import { loadInventoryRead } from "./transport";

/** The list and connection headers share one scoped inventory, including refused settings. */
export function connectionInventoryQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: ["connector-inventory", ...sessionScopeKey(access)] as const,
    queryFn: ({ signal }) => loadInventoryRead(access, withRequestTimeout(signal)),
    enabled: access.workspaceId !== "demo",
    staleTime: STALE_TIME.standard,
  });
}
