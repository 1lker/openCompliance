import { Link } from "@astryxdesign/core/Link";
import { Pagination } from "@astryxdesign/core/Pagination";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { CalendarDate } from "../WorkspaceOverview";
import { DateText } from "../ui/DateText";
import { isOpenEnded, NO_END_DATE } from "../ui/format";
import { ContentStack, EmptyState, InlineFacts, InlineRow, ItemLines, RegisterTable, TightStack } from "../ui/layout";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { assuranceLabel, isAuditTypeStated } from "./assurance";
import { EngagementLifecycleState } from "./EngagementStates";
import { dayBefore, engagementHref } from "./helpers";
import type { AuditEngagement } from "./types";

/** The audit team as people counts, with removals kept visible: `2 reviewers`, then `1 removed`. */
export function teamFacts({ activeReviewers, removedReviewers }: AuditEngagement): string[] {
  const current = activeReviewers === 0
    ? "No reviewers"
    : `${activeReviewers} ${activeReviewers === 1 ? "reviewer" : "reviewers"}`;
  return removedReviewers > 0 ? [current, `${removedReviewers} removed`] : [current];
}

/** When the audit team's access ends, that it is closed, or that the engagement has no access window. */
export function AccessEndText({ engagement }: { engagement: AuditEngagement }) {
  if (engagement.revokedAt) return <>Access closed · revoked <DateText value={engagement.revokedAt} /></>;
  if (engagement.completedAt) return <>Access closed · completed <DateText value={engagement.completedAt} /></>;
  if (engagement.state === "completed") return <>Access closed</>;
  if (engagement.state === "access_ended") {
    return engagement.accessEndsOn && !isOpenEnded(engagement.accessEndsOn)
      ? <>Access closed · ended <DateText value={engagement.accessEndsOn} /></>
      : <>Access closed</>;
  }
  if (!engagement.accessEndsOn) return <>No access end date</>;
  if (isOpenEnded(engagement.accessEndsOn)) return <>{NO_END_DATE}</>;
  return <>Access ends <DateText value={engagement.accessEndsOn} /></>;
}

/** The engagement's access window as one concise line, or its closed access state. */
export function AccessWindowText({ engagement }: { engagement: AuditEngagement }) {
  if (engagement.revokedAt) return <>Closed · revoked <DateText value={engagement.revokedAt} /></>;
  if (engagement.completedAt) return <>Closed · completed <DateText value={engagement.completedAt} /></>;
  if (engagement.state === "completed") return <>Closed</>;
  if (engagement.state === "access_ended") {
    return engagement.accessEndsOn && !isOpenEnded(engagement.accessEndsOn)
      ? <>Closed · ended <DateText value={engagement.accessEndsOn} /></>
      : <>Closed</>;
  }
  if (!engagement.accessStartsOn || !engagement.accessEndsOn) return <>No access window</>;
  if (isOpenEnded(engagement.accessEndsOn)) {
    return <>From <DateText value={engagement.accessStartsOn} /> · {NO_END_DATE}</>;
  }
  return <><DateText value={engagement.accessStartsOn} /> – <DateText value={engagement.accessEndsOn} /></>;
}

function EngagementPeriodText({ engagement }: { engagement: AuditEngagement }) {
  return engagement.asOfOn
    ? <>As of <CalendarDate value={engagement.asOfOn} /></>
    : <><CalendarDate value={engagement.periodFrom} /> – <CalendarDate value={dayBefore(engagement.periodUntil)} /></>;
}

/** How far the review has come: `3 of 3 reviewed`, then `2 flagged` when any are. */
export function reviewProgressFacts(engagement: AuditEngagement): string[] {
  if (engagement.reviewItems === 0) return ["No items"];
  const reviewed = engagement.reviewedItems ?? Math.max(0, engagement.reviewItems - engagement.itemsToReview);
  const total = engagement.reviewedItems !== undefined
    ? reviewed + engagement.itemsToReview
    : engagement.reviewItems;
  const flagged = engagement.flaggedItems ?? 0;
  return flagged > 0 ? [`${reviewed} of ${total} reviewed`, `${flagged} flagged`] : [`${reviewed} of ${total} reviewed`];
}

/** Follow-ups still open, split by whose turn it is. */
export function followUpFacts(engagement: AuditEngagement): string[] {
  const open = engagement.openFollowUps ?? 0;
  if (open <= 0) return [];
  const answered = Math.min(open, engagement.answeredFollowUps ?? 0);
  const unanswered = Math.max(0, open - answered);
  const facts: string[] = [];
  if (unanswered > 0) {
    facts.push(`${unanswered} ${unanswered === 1 ? "follow-up" : "follow-ups"} awaiting operator`);
  }
  if (answered > 0) {
    facts.push(`${answered} answered`, "awaiting reviewer");
  }
  return facts;
}

/** Everything a register row says about an engagement besides its title, as facts for one meta line. */
function engagementFacts(engagement: AuditEngagement, operator: boolean): ReactNode[] {
  return [
    isAuditTypeStated(engagement.assuranceType) && assuranceLabel(engagement.assuranceType),
    <EngagementPeriodText engagement={engagement} />,
    ...(operator ? teamFacts(engagement) : []),
    ...reviewProgressFacts(engagement),
    ...followUpFacts(engagement),
  ];
}

/** The audit engagements register: a title link opens a peek on wide screens and the record page below 640 px. */
export function EngagementList({
  access,
  engagements,
  activePeekId,
  after,
  page,
  hasMore,
  loadingPage,
  onPeekEngagement,
  onPageChange,
}: {
  access: WorkspaceAccess;
  engagements: AuditEngagement[];
  activePeekId?: string;
  after?: string;
  page: number;
  hasMore: boolean;
  loadingPage: boolean;
  onPeekEngagement: (engagement: AuditEngagement) => void;
  onPageChange: (target: number) => void;
}) {
  const operator = access.role === "operator";

  const narrowColumns: TableColumn<AuditEngagement>[] = [
    {
      key: "engagement",
      header: "Engagement",
      width: proportional(1),
      renderCell: (engagement) => {
        const selected = engagement.id === activePeekId;
        return (
          <TightStack>
            <Link href={engagementHref({ engagementId: engagement.id })} aria-current={selected ? "true" : undefined}>
              {engagement.title}
            </Link>
            <InlineFacts items={engagementFacts(engagement, operator)} />
            <InlineRow>
              <EngagementLifecycleState engagement={engagement} />
              <Text type="supporting" color="secondary"><AccessEndText engagement={engagement} /></Text>
            </InlineRow>
          </TightStack>
        );
      },
    },
  ];

  const columns: TableColumn<AuditEngagement>[] = [
    {
      key: "engagement",
      header: "Engagement",
      width: proportional(4),
      renderCell: (engagement) => (
        <ItemLines
          lead={(
            <Link
              href={engagementHref({ after, peekId: engagement.id })}
              aria-current={engagement.id === activePeekId ? "true" : undefined}
              onClick={(event) => {
                if (!isPlainLinkClick(event)) return;
                event.preventDefault();
                onPeekEngagement(engagement);
              }}
            >
              {engagement.title}
            </Link>
          )}
          supporting={<InlineFacts items={engagementFacts(engagement, operator)} />}
        />
      ),
    },
    {
      key: "status",
      header: "Status",
      width: proportional(2.25),
      renderCell: (engagement) => <EngagementLifecycleState engagement={engagement} />,
    },
    {
      key: "access",
      header: "Access",
      width: proportional(2),
      renderCell: (engagement) => (
        <Text color="secondary"><AccessEndText engagement={engagement} /></Text>
      ),
    },
  ];

  const pagination = (page > 1 || hasMore) ? (
    <Pagination
      variant="none"
      label="Audit engagement pages"
      page={page}
      hasMore={hasMore}
      onChange={onPageChange}
      isDisabled={loadingPage}
    />
  ) : undefined;

  if (engagements.length === 0) {
    return (
      <ContentStack>
        <EmptyState variant="no-results">No engagements on this page.</EmptyState>
        {pagination}
      </ContentStack>
    );
  }

  return (
    <RegisterTable
      kind="records"
      aria-label="Engagements"
      data={engagements}
      idKey="id"
      verticalAlign="middle"
      columns={columns}
      narrowColumns={narrowColumns}
      pagination={pagination}
    />
  );
}
