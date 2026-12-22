import { workspaceHref } from "../routes/paths";
import { parsePageParam } from "../shared/pageParam";
import type { AccessReviewStatus } from "./transport";

/** The register's tabs: open and signed-off reviews, and the reviews that repeat. */
export type AccessReviewTab = AccessReviewStatus | "repeating";

/** `page` is the register's page, from 1. */
export type AccessReviewRoute = { reviewId: string | null; status: AccessReviewTab; q: string; page: number };

export function parseAccessReviewRoute(search: string): AccessReviewRoute {
  const params = new URLSearchParams(search);
  const review = params.get("review");
  const status = params.get("status");
  return {
    reviewId: review && /^[1-9][0-9]{0,18}$/.test(review) ? review : null,
    status: status === "completed" || status === "repeating" ? status : "in_review",
    q: params.get("q") ?? "",
    page: parsePageParam(params.get("page")),
  };
}

function params(next: Partial<AccessReviewRoute>): Record<string, string> {
  const result: Record<string, string> = {};
  if (next.status && next.status !== "in_review") result.status = next.status;
  if (next.reviewId) result.review = next.reviewId;
  if (next.q) result.q = next.q;
  if (next.page && next.page > 1) result.page = String(next.page);
  return result;
}

/** A `?view=access-reviews` search for in-place navigation. */
export function accessReviewsSearch(next: Partial<AccessReviewRoute>): string {
  return `?${new URLSearchParams({ view: "access-reviews", ...params(next) })}`;
}

/** A linkable `/audits/access-reviews` path for `<a href>`. */
export function accessReviewsHref(next: Partial<AccessReviewRoute> = {}): string {
  return workspaceHref("access-reviews", params(next));
}
