import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Text } from "@astryxdesign/core/Text";
import { CalendarDate } from "../WorkspaceOverview";
import { useIsNarrow } from "../ui/breakpoints";
import { ContentStack, InlineFacts, Rows, TightStack } from "../ui/layout";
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
      <ContentStack>
        {engagements.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No engagements on this page"
            description="The engagements changed since this page was read. Go back to the previous page."
          />
        ) : (
          <Rows aria-labelledby="reviewer-engagements-heading">
            {engagements.map((engagement) => {
              const summaryLine = (
                <InlineFacts
                  items={[
                    engagement.asOfOn
                      ? <>As of <CalendarDate value={engagement.asOfOn} /></>
                      : <><CalendarDate value={engagement.periodFrom} /> – <CalendarDate value={engagement.periodUntil} /></>,
                    <AccessEndText engagement={engagement} />,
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
    </Region>
  );
}
