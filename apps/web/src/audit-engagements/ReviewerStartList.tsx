import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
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
      <ul className="engagements-start-list" aria-labelledby="reviewer-engagements-heading">
        {engagements.map((engagement) => (
          <li key={engagement.id} className="engagements-start-row">
            <VStack gap={0.5}>
              <Button
                label={engagement.title}
                variant="ghost"
                className="engagements-trigger engagements-start-title"
                onClick={() => onOpen(engagement)}
              >
                <Text type="label" weight="semibold" color="accent">{engagement.title}</Text>
              </Button>
              <Text type="supporting" color="secondary">
                Period <CalendarDate value={engagement.periodFrom} /> to <CalendarDate value={engagement.periodUntil} />
                {" · "}<AccessEndText engagement={engagement} />
              </Text>
              {engagement.invitedByDisplayName && (
                <Text type="supporting" color="secondary">Invited by {engagement.invitedByDisplayName}</Text>
              )}
            </VStack>
            <Text type="body" hasTabularNumbers className="engagements-start-count">{itemsToReviewText(engagement)}</Text>
          </li>
        ))}
      </ul>
      {nextAfter && (
        <div className="engagements-panel-footer">
          <Button label="Load more engagements" variant="secondary" size="sm" width="100%"
            className="engagements-touch-action" isLoading={loadingMore} onClick={onLoadMore} />
        </div>
      )}
    </VStack>
  );
}
