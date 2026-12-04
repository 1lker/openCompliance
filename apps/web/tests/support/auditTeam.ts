/**
 * The audit-team fields every engagement carries: a released engagement with one reviewer and no access
 * window, which is how engagements recorded before access windows read.
 */
export const releasedTeam = {
  state: "released" as const,
  accessStartsOn: null,
  accessEndsOn: null,
  releasedAt: "2026-04-01T09:00:00Z",
  completedAt: null,
  completedByMemberId: null,
  activeReviewers: 1,
  removedReviewers: 0,
  reviewItems: 0,
  itemsToReview: 0,
  invitedByDisplayName: null,
  createdByDisplayName: null,
  revokedByDisplayName: null,
};
