import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { CalendarDate } from "../WorkspaceOverview";
import { AccessEndText } from "./EngagementList";
import type { AuditEngagement } from "./types";

export function itemsToReviewText({ itemsToReview, reviewItems }: AuditEngagement): string {
  if (reviewItems === 0) return "Nothing to review yet";
  if (itemsToReview === 0) return `Reviewed all ${reviewItems} items`;
  return `${itemsToReview} ${itemsToReview === 1 ? "item" : "items"} to review`;
}

/** A reviewer's start screen when they are on more than one engagement: what needs them, in each. */
export function ReviewerStartList({ engagements, nextAfter, loadingMore, onOpen, onLoadMore }: {
  engagements: readonly AuditEngagement[];
  nextAfter: string | null;
  loadingMore: boolean;
  onOpen: (engagement: AuditEngagement) => void;
  onLoadMore: () => void;
}) {
  return (
    <VStack as="section" gap={0} aria-labelledby="reviewer-engagements-heading" className="engagements-panel">
      <div className="engagements-panel-header">
        <Heading level={2} id="reviewer-engagements-heading">Your engagements</Heading>
      </div>
      <List density="balanced" hasDividers aria-labelledby="reviewer-engagements-heading">
        {engagements.map((engagement) => (
          <ListItem
            key={engagement.id}
            align="first-line"
            label={<Text type="label" weight="semibold">{engagement.title}</Text>}
            description={(
              <VStack as="span" gap={0.5}>
                <Text type="supporting" color="secondary">
                  {engagement.asOfOn
                    ? <>As of <CalendarDate value={engagement.asOfOn} /></>
                    : <>Period <CalendarDate value={engagement.periodFrom} /> to <CalendarDate value={engagement.periodUntil} /></>}
                  {" · "}<AccessEndText engagement={engagement} />
                </Text>
                {engagement.invitedByDisplayName && (
                  <Text type="supporting" color="secondary">Invited by {engagement.invitedByDisplayName}</Text>
                )}
              </VStack>
            )}
            endContent={<Text type="body" hasTabularNumbers>{itemsToReviewText(engagement)}</Text>}
            onClick={() => onOpen(engagement)}
          />
        ))}
      </List>
      {nextAfter && (
        <div className="engagements-panel-footer">
          <Button label="Load more engagements" variant="secondary" size="sm" width="100%"
            className="engagements-touch-action" isLoading={loadingMore} onClick={onLoadMore} />
        </div>
      )}
    </VStack>
  );
}
