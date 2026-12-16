import { translate } from "../i18n/controlsFrameworks";
import type { paths } from "../generated/schema";
import { workspaceHref } from "../routes/paths";

/** A control's next review as the register filters it: the time state My work groups reviews by. */
export type ReviewState = NonNullable<NonNullable<paths["/api/controls"]["get"]["parameters"]["query"]>["review"]>;

/** The register filtered to one owner's controls whose next review is in one time state. */
export type ReviewFilter = { owner: string; review: ReviewState };

const OWNER_PARAM = "owner";
const REVIEW_PARAM = "review";
export const REVIEW_STATES: readonly ReviewState[] = ["overdue", "due_today", "due_soon", "upcoming"];

/** Option labels for the review filter dropdown in the register bar. */
export const REVIEW_FILTER_OPTIONS: { value: ReviewState; label: string }[] = [
  { value: "overdue", get label() { return translate("overdueText"); } },
  { value: "due_today", get label() { return translate("dueToday"); } },
  { value: "due_soon", get label() { return translate("dueSoon"); } },
  { value: "upcoming", get label() { return translate("upcoming"); } },
];

export function isReviewState(value: string | null | undefined): value is ReviewState {
  return value != null && REVIEW_STATES.includes(value as ReviewState);
}

/** Link to the register filtered to `owner`'s controls whose review is in `review`. */
export function reviewFilterHref(owner: string, review: ReviewState): string {
  return workspaceHref("controls", { [OWNER_PARAM]: owner, [REVIEW_PARAM]: review });
}
