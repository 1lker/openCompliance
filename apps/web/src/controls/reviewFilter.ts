import { isValidMemberId } from "../assignment-members/transport";
import type { paths } from "../generated/schema";
import { workspaceHref } from "../routes/paths";

/** A control's next review as the register filters it: the time state My work groups reviews by. */
export type ReviewState = NonNullable<NonNullable<paths["/api/controls"]["get"]["parameters"]["query"]>["review"]>;

/** The register filtered to one owner's controls whose next review is in one time state. */
export type ReviewFilter = { owner: string; review: ReviewState };

const OWNER_PARAM = "owner";
const REVIEW_PARAM = "review";
export const REVIEW_STATES: readonly ReviewState[] = ["overdue", "due_soon", "upcoming"];

/** What the register shows under the filter, after "Your controls with". */
export const reviewStateLabels: Record<ReviewState, string> = {
  overdue: "an overdue review",
  due_soon: "a review due soon",
  upcoming: "an upcoming review",
};

/** Option labels for the review filter dropdown in the register bar. */
export const REVIEW_FILTER_OPTIONS: { value: ReviewState; label: string }[] = [
  { value: "overdue", label: "Overdue" },
  { value: "due_soon", label: "Due soon" },
  { value: "upcoming", label: "Upcoming" },
];

export function isReviewState(value: string | null | undefined): value is ReviewState {
  return value != null && REVIEW_STATES.includes(value as ReviewState);
}

/**
 * The review filter in the URL; it applies only with both a member ID the server accepts and a
 * known time state. Anything else is treated as no filter.
 */
export function parseReviewFilter(search: string): ReviewFilter | undefined {
  const params = new URLSearchParams(search);
  const owner = params.get(OWNER_PARAM);
  const review = params.get(REVIEW_PARAM);
  return isValidMemberId(owner) && isReviewState(review) ? { owner, review } : undefined;
}

/** Adds the review filter, when there is one, to the register's search parameters. */
export function withReviewFilter(params: URLSearchParams, filter: ReviewFilter | undefined): URLSearchParams {
  if (filter) {
    params.set(OWNER_PARAM, filter.owner);
    params.set(REVIEW_PARAM, filter.review);
  }
  return params;
}

/** Link to the register filtered to `owner`'s controls whose review is in `review`. */
export function reviewFilterHref(owner: string, review: ReviewState): string {
  return workspaceHref("controls", { [OWNER_PARAM]: owner, [REVIEW_PARAM]: review });
}
