import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { loadPeopleJoinsStatus } from "./transport";

/** Query keys of People joins, all scoped to the signed-in session. */
export const peopleJoinsKeys = {
  all: (access: WorkspaceAccess) => ["people-joins", ...sessionScopeKey(access)] as const,
  status: (access: WorkspaceAccess) => [...peopleJoinsKeys.all(access), "status"] as const,
};

/** Workspace people-joins status: active HR roster sources, latest screening/training imports and latest run. */
export function peopleJoinsQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: peopleJoinsKeys.status(access),
    queryFn: ({ signal }) => loadPeopleJoinsStatus(access, withRequestTimeout(signal)),
  });
}
