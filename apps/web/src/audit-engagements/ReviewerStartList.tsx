import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { CalendarDate } from "../WorkspaceOverview";
import { Fact } from "../ui/Fact";
import { Region } from "../ui/Region";
import { AccessEndText } from "./EngagementList";
import { engagementHref } from "./helpers";
import type { AuditEngagement } from "./types";

export function itemsToReviewText({ itemsToReview, reviewItems }: AuditEngagement): string {
  if (reviewItems === 0) return "Nothing to review yet";
  if (itemsToReview === 0) return `Reviewed all ${reviewItems} items`;
  return `${itemsToReview} ${itemsToReview === 1 ? "item" : "items"} to review`;
}

/** A reviewer's start screen when they are on more than one engagement: real links showing period and what needs them. */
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
    <Region title="Your engagements" headingId="reviewer-engagements-heading" level={2}>
      <VStack gap={3}>
        {engagements.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No engagements on this page"
            description="The engagements changed since this page was read. Go back to the previous page."
          />
        ) : (
          <List hasDividers edge="flush" aria-labelledby="reviewer-engagements-heading">
            {engagements.map((engagement) => {
              const summaryLine = (
                <Text type="supporting" color="secondary" className="oc-facts-line" hasTabularNumbers>
                  <Fact>
                    {engagement.asOfOn
                      ? <>As of <CalendarDate value={engagement.asOfOn} /></>
                      : <><CalendarDate value={engagement.periodFrom} /> – <CalendarDate value={engagement.periodUntil} /></>}
                  </Fact>
                  <Fact><AccessEndText engagement={engagement} /></Fact>
                  {engagement.invitedByDisplayName && (
                    <Fact>Invited by {engagement.invitedByDisplayName}</Fact>
                  )}
                </Text>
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
                    <VStack as="span" gap={1}>
                      {summaryLine}
                      <Text type="body" hasTabularNumbers>{itemsToReviewText(engagement)}</Text>
                    </VStack>
                  ) : summaryLine}
                  endContent={narrow ? undefined : (
                    <Text type="body" hasTabularNumbers>{itemsToReviewText(engagement)}</Text>
                  )}
                />
              );
            })}
          </List>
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
      </VStack>
    </Region>
  );
}
