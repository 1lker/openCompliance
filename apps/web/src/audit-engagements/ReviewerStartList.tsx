import { Pagination } from "@astryxdesign/core/Pagination";
import { CalendarDate } from "../WorkspaceOverview";
import { ContentStack, EmptyState, InlineFacts, ListRow, Rows } from "../ui/layout";
import { AccessEndText } from "./EngagementList";
import { dayBefore, engagementHref } from "./helpers";
import type { AuditEngagement } from "./types";

/** What still needs the reviewer, or what the closed audit ended with, as facts for the row's meta line. */
export function itemsToReviewFacts(engagement: AuditEngagement): string[] {
  const { itemsToReview, reviewItems, openFollowUps, answeredFollowUps } = engagement;
  const closed = Boolean(
    engagement.revokedAt
    || engagement.completedAt
    || engagement.state === "completed"
    || engagement.state === "access_ended",
  );
  if (closed) {
    if (reviewItems === 0) return ["No review items"];
    if (itemsToReview === 0) {
      return [reviewItems === 1 ? "1 item dispositioned" : `All ${reviewItems} items dispositioned`];
    }
    return [`${Math.max(0, reviewItems - itemsToReview)} of ${reviewItems} dispositioned`];
  }
  const openCount = openFollowUps ?? 0;
  const answeredCount = Math.min(openCount, answeredFollowUps ?? 0);
  const awaitingOperatorCount = Math.max(0, openCount - answeredCount);
  const remaining: string[] = [];
  if (itemsToReview > 0) {
    remaining.push(`${itemsToReview} ${itemsToReview === 1 ? "item" : "items"} to review`);
  }
  if (answeredCount > 0) {
    remaining.push(`${answeredCount} answered ${answeredCount === 1 ? "follow-up" : "follow-ups"}`);
  }
  if (awaitingOperatorCount > 0) {
    remaining.push(`${awaitingOperatorCount} open ${awaitingOperatorCount === 1 ? "follow-up" : "follow-ups"} awaiting operator`);
  }
  if (remaining.length > 0) return remaining;
  if (reviewItems === 0) return ["Nothing to review yet"];
  return [reviewItems === 1 ? "1 item dispositioned" : `All ${reviewItems} items dispositioned`];
}

/** A reviewer's start list under Audits: real links showing period and what needs them. */
export function ReviewerStartList({
  engagements,
  page,
  hasMore,
  loadingPage,
  onPageChange,
}: {
  engagements: readonly AuditEngagement[];
  page: number;
  hasMore: boolean;
  loadingPage: boolean;
  onPageChange: (target: number) => void;
}) {
  return (
    <ContentStack as="section" aria-label="Your engagements">
      {engagements.length === 0 ? (
        <EmptyState variant="no-results">No engagements on this page.</EmptyState>
      ) : (
        <Rows aria-label="Your engagements">
          {engagements.map((engagement) => (
            <ListRow
              key={engagement.id}
              title={engagement.title}
              href={engagementHref({ engagementId: engagement.id })}
              meta={(
                <InlineFacts
                  items={[
                    ...itemsToReviewFacts(engagement),
                    engagement.asOfOn
                      ? <>As of <CalendarDate value={engagement.asOfOn} /></>
                      : <><CalendarDate value={engagement.periodFrom} /> – <CalendarDate value={dayBefore(engagement.periodUntil)} /></>,
                    <AccessEndText engagement={engagement} />,
                    engagement.invitedByDisplayName && `Invited by ${engagement.invitedByDisplayName}`,
                  ]}
                />
              )}
            />
          ))}
        </Rows>
      )}
      {(page > 1 || hasMore) && (
        <Pagination
          variant="none"
          label="Your engagement pages"
          page={page}
          hasMore={hasMore}
          onChange={onPageChange}
          isDisabled={loadingPage}
        />
      )}
    </ContentStack>
  );
}
