import type { WorkspaceAccess } from "../api";
import { useCursorPagedQuery } from "../data/useCursorPagedQuery";
import { sessionScopeKey } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { ActivityScopeError, listActivity, type ActivityEvent } from "./transport";

export type ActivityPageData = {
  events: ActivityEvent[];
  nextBefore: string | null;
};

/** Query keys of the workspace activity log, scoped to the signed-in session. */
export const activityKeys = {
  all: (access: WorkspaceAccess) => ["workspace-activity", ...sessionScopeKey(access)] as const,
  page: (access: WorkspaceAccess, before: string | null) => [...activityKeys.all(access), before] as const,
};

function isActivityScopeFailure(error: unknown): boolean {
  return error instanceof ActivityScopeError
    || (error instanceof ApiError && [401, 403, 404].includes(error.status));
}

/**
 * Workspace activity, one server page at a time (newest first). Page n reads before the cursor that ended
 * page n - 1, keeping the previous cursors so the user can move back and forward with Pagination. While
 * another page loads, and after a page fails, the last read page stays shown under the error Banner so
 * Retry and Pagination stay in reach. A scope failure (session mismatch, unreadable reply, 401/403/404)
 * withdraws every page of the session at once.
 */
export function useWorkspaceActivity(
  access: WorkspaceAccess,
  _onAccessChange?: (error?: ApiError) => void,
) {
  const paged = useCursorPagedQuery<ActivityPageData>({
    family: activityKeys.all(access),
    pageKey: (before) => activityKeys.page(access, before),
    read: (before, signal) => listActivity(access, before, signal),
    getNextCursor: (page) => page.nextBefore,
    isOutOfScope: isActivityScopeFailure,
  });

  return {
    data: paged.data,
    loadedAt: paged.loadedAt,
    page: paged.page,
    hasMore: paged.hasMore,
    settled: paged.settled,
    isFetching: paged.isFetching,
    failure: paged.failure,
    unavailable: paged.unavailable,
    goTo: paged.goTo,
    retry: paged.retry,
  };
}
