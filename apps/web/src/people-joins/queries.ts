import { queryOptions, skipToken } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { loadPeopleJoinsStatus, type PeopleJoinsRunResult } from "./transport";
import { STALE_TIME } from "../shared/queryTiming";

/** Query keys of People joins, all scoped to the signed-in session. */
export const peopleJoinsKeys = {
  all: (access: WorkspaceAccess) => ["people-joins", ...sessionScopeKey(access)] as const,
  status: (access: WorkspaceAccess) => [...peopleJoinsKeys.all(access), "status"] as const,
  /** What the last run started in this session answered per check, which the status does not carry. */
  lastRun: (access: WorkspaceAccess) => [...peopleJoinsKeys.all(access), "last-run"] as const,
};

/** Workspace people-joins status: active HR roster sources, latest screening/training imports and latest run. */
export function peopleJoinsQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: peopleJoinsKeys.status(access),
    queryFn: ({ signal }) => loadPeopleJoinsStatus(access, withRequestTimeout(signal)),
  });
}

/**
 * The answer of the last run started on this page: each check with its coverage and why it was partial. Only the
 * run writes it and the server is never asked, so a page loaded fresh has none and shows the status's outcomes.
 */
export function peopleJoinsLastRunQuery(access: WorkspaceAccess) {
  return queryOptions<PeopleJoinsRunResult>({
    queryKey: peopleJoinsKeys.lastRun(access),
    queryFn: skipToken,
    staleTime: STALE_TIME.never,
  });
}
