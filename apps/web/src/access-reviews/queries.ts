import { queryOptions, type QueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { listAccessReviewSchedules, readAccessReview, type AccessReviewDetail, type AccessReviewStatus } from "./transport";

/** Query keys of access reviews, all scoped to the signed-in session. */
export const accessReviewKeys = {
  all: (access: WorkspaceAccess) => ["access-reviews", ...sessionScopeKey(access)] as const,
  lists: (access: WorkspaceAccess) => [...accessReviewKeys.all(access), "list"] as const,
  list: (access: WorkspaceAccess, status: AccessReviewStatus) => [...accessReviewKeys.lists(access), status] as const,
  detail: (access: WorkspaceAccess, id: string) => [...accessReviewKeys.all(access), "detail", id] as const,
  schedules: (access: WorkspaceAccess) => [...accessReviewKeys.all(access), "schedules"] as const,
};

export function accessReviewSchedulesQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: accessReviewKeys.schedules(access),
    queryFn: ({ signal }) => listAccessReviewSchedules(access, withRequestTimeout(signal)),
  });
}

export function accessReviewQuery(access: WorkspaceAccess, id: string) {
  return queryOptions({
    queryKey: accessReviewKeys.detail(access, id),
    queryFn: ({ signal }) => readAccessReview(access, id, withRequestTimeout(signal)),
  });
}

/**
 * Writes a review the server returned after a change into its record key, and refreshes the two
 * lists whose rows it may enter or leave (the counts on a row and the open or completed status).
 */
export function rememberAccessReview(queryClient: QueryClient, access: WorkspaceAccess, detail: AccessReviewDetail) {
  queryClient.setQueryData(accessReviewKeys.detail(access, detail.review.id), detail);
  void queryClient.invalidateQueries({ queryKey: accessReviewKeys.list(access, "in_review"), exact: true });
  void queryClient.invalidateQueries({ queryKey: accessReviewKeys.list(access, "completed"), exact: true });
}
