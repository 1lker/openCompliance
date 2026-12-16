import { translate, inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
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
    if (reviewItems === 0) return translate("noReviewItems");
    if (itemsToReview === 0) {
      return translate("counts.itemDispositioned", { count: reviewItems, value: inlineCount(reviewItems) });
    }
    return translate("valueOfReviewItemsDispositioned", { value: Math.max(0, reviewItems - itemsToReview), reviewItems: inlineCount(reviewItems) });
  }
  const openCount = openFollowUps ?? 0;
  const answeredCount = Math.min(openCount, answeredFollowUps ?? 0);
  const awaitingOperatorCount = Math.max(0, openCount - answeredCount);
  const remaining: string[] = [];
  if (itemsToReview > 0) {
    remaining.push(translate("quantityToReview", { quantity: translate("counts.item", { count: itemsToReview, value: inlineCount(itemsToReview) }) }));
  }
  if (answeredCount > 0) {
    remaining.push(translate("counts.answeredFollowUp", { count: answeredCount, value: inlineCount(answeredCount) }));
  }
  if (awaitingOperatorCount > 0) {
    remaining.push(translate("counts.openFollowUpAwaitingOperator", { count: awaitingOperatorCount, value: inlineCount(awaitingOperatorCount) }));
  }
  if (remaining.length > 0) return remaining.join(" · ");
  if (reviewItems === 0) return translate("nothingToReviewYet");
  return translate("counts.itemDispositioned", { count: reviewItems, value: inlineCount(reviewItems) });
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
  const { t: auditT } = useTranslation("audit-engagements");
  const narrow = useIsNarrow();

  return (
    <ContentStack as="section" aria-label={auditT("yourEngagements")}>
      {engagements.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={2}
          title={auditT("noEngagementsOnThisPage")}
          description={auditT("theEngagementsChangedSinceThisPageWasReadGo")}
        />
      ) : (
        <Rows aria-label={auditT("yourEngagements")}>
          {engagements.map((engagement) => {
            const summaryLine = (
              <InlineFacts
                items={[
                  engagement.asOfOn
                    ? <>{auditT("asOf")} <CalendarDate value={engagement.asOfOn} /></>
                    : <><CalendarDate value={engagement.periodFrom} /> – <CalendarDate value={dayBefore(engagement.periodUntil)} /></>,
                  ...accessEndFacts(engagement),
                  engagement.invitedByDisplayName && auditT("invitedByInvitedByDisplayName", { invitedByDisplayName: engagement.invitedByDisplayName }),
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
          label={auditT("yourEngagementPages")}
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
