import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { CalendarDate } from "../WorkspaceOverview";
import { useIsNarrow } from "../ui/breakpoints";
import { ContentStack, InlineFacts, Rows, TightStack } from "../ui/layout";
import { accessEndFacts } from "./EngagementList";
import { dayBefore, engagementHref } from "./helpers";
import type { AuditEngagement } from "./types";
import { AUDIT_ENGAGEMENT_PAGE_SIZE } from "../shared/limits";
import { Pager } from "../ui/states";

export function itemsToReviewText(engagement: AuditEngagement): string {
  const { itemsToReview, reviewItems, openFollowUps, answeredFollowUps } = engagement;
  const closed = Boolean(
    engagement.revokedAt
    || engagement.completedAt
    || engagement.state === "completed"
    || engagement.state === "access_ended",
  );
  if (closed) {
    if (reviewItems === 0) return "No review items";
    if (itemsToReview === 0) {
      return reviewItems === 1 ? "1 item dispositioned" : `All ${reviewItems} items dispositioned`;
    }
    return `${Math.max(0, reviewItems - itemsToReview)} of ${reviewItems} dispositioned`;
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
  if (remaining.length > 0) return remaining.join(" · ");
  if (reviewItems === 0) return "Nothing to review yet";
  return reviewItems === 1 ? "1 item dispositioned" : `All ${reviewItems} items dispositioned`;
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
  const narrow = useIsNarrow();

  return (
    <ContentStack as="section" aria-label="Your engagements">
      {engagements.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={2}
          title="No engagements on this page"
          description="The engagements changed since this page was read. Go back to the previous page."
        />
      ) : (
        <Rows aria-label="Your engagements">
          {engagements.map((engagement) => {
            const summaryLine = (
              <InlineFacts
                items={[
                  engagement.asOfOn
                    ? <>As of <CalendarDate value={engagement.asOfOn} /></>
                    : <><CalendarDate value={engagement.periodFrom} /> – <CalendarDate value={dayBefore(engagement.periodUntil)} /></>,
                  ...accessEndFacts(engagement),
                  engagement.invitedByDisplayName && `Invited by ${engagement.invitedByDisplayName}`,
                ]}
              />
            );
            return (
              <ListItem
                key={engagement.id}
                align="first-line"
                label={(
                  <Link href={engagementHref({ engagementId: engagement.id })}>
                    {engagement.title}
                  </Link>
                )}
                description={narrow ? (
                  <TightStack as="span">
                    {summaryLine}
                    <Text hasTabularNumbers>{itemsToReviewText(engagement)}</Text>
                  </TightStack>
                ) : summaryLine}
                endContent={narrow ? undefined : (
                  <Text hasTabularNumbers>{itemsToReviewText(engagement)}</Text>
                )}
              />
            );
          })}
        </Rows>
      )}
      {(page > 1 || hasMore) && (
        <Pager
          label="Your engagement pages"
          page={page}
          pageSize={AUDIT_ENGAGEMENT_PAGE_SIZE}
          itemCount={engagements.length}
          hasMore={hasMore}
          onChange={onPageChange}
          isDisabled={loadingPage}
        />
      )}
    </ContentStack>
  );
}
