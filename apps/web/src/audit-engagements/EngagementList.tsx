import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { MouseEvent, ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { CalendarDate } from "../WorkspaceOverview";
import { DateText } from "../ui/DateText";
import { isOpenEnded, NO_END_DATE } from "../ui/format";
import { ContentStack, InlineFacts, InlineRow, RegisterTable, TightStack } from "../ui/layout";
import { assuranceLabel, isAuditTypeStated } from "./assurance";
import { EngagementLifecycleState } from "./EngagementStates";
import { dayBefore, engagementHref } from "./helpers";
import type { AuditEngagement, EngagementListParams } from "./types";
import { AUDIT_ENGAGEMENT_PAGE_SIZE } from "../shared/limits";
import { Pager } from "../ui/states";
import { StatusMark } from "../ui/status/StatusMark";

/** The audit team as people counts, with removals kept visible as their own fact: `2 reviewers`, `1 removed`. */
export function teamFacts({ activeReviewers, removedReviewers }: AuditEngagement): string[] {
  const current = activeReviewers === 0
    ? "No reviewers"
    : `${activeReviewers} ${activeReviewers === 1 ? "reviewer" : "reviewers"}`;
  return removedReviewers > 0 ? [current, `${removedReviewers} removed`] : [current];
}

/**
 * When the audit team's access ends, that it is closed, or that the engagement has no access window, as facts for a
 * line: a closed access and how it closed are two facts (`Access closed`, `revoked 3 Dec 2026`).
 */
export function accessEndFacts(engagement: AuditEngagement): ReactNode[] {
  if (engagement.revokedAt) return ["Access closed", <>revoked <DateText value={engagement.revokedAt} /></>];
  if (engagement.completedAt) return ["Access closed", <>completed <DateText value={engagement.completedAt} /></>];
  if (engagement.state === "completed") return ["Access closed"];
  if (engagement.state === "access_ended") {
    return engagement.accessEndsOn && !isOpenEnded(engagement.accessEndsOn)
      ? ["Access closed", <>ended <DateText value={engagement.accessEndsOn} /></>]
      : ["Access closed"];
  }
  if (!engagement.accessEndsOn) return ["No access end date"];
  if (isOpenEnded(engagement.accessEndsOn)) return [NO_END_DATE];
  return [<>Access ends <DateText value={engagement.accessEndsOn} /></>];
}

/** The engagement's access window as one concise line, or its closed access state. */
export function AccessWindowText({ engagement }: { engagement: AuditEngagement }) {
  // Two parts are `InlineFacts`, so a line that wraps never starts or ends with the "·".
  const closed = (when: ReactNode) => <InlineFacts tone="body" items={["Closed", when]} />;
  if (engagement.revokedAt) return closed(<>revoked <DateText value={engagement.revokedAt} /></>);
  if (engagement.completedAt) return closed(<>completed <DateText value={engagement.completedAt} /></>);
  if (engagement.state === "completed") return <>Closed</>;
  if (engagement.state === "access_ended") {
    return engagement.accessEndsOn && !isOpenEnded(engagement.accessEndsOn)
      ? closed(<>ended <DateText value={engagement.accessEndsOn} /></>)
      : <>Closed</>;
  }
  if (!engagement.accessStartsOn || !engagement.accessEndsOn) return <>No access window</>;
  if (isOpenEnded(engagement.accessEndsOn)) {
    return <InlineFacts tone="body" items={[<>From <DateText value={engagement.accessStartsOn} /></>, NO_END_DATE]} />;
  }
  return <><DateText value={engagement.accessStartsOn} /> – <DateText value={engagement.accessEndsOn} /></>;
}

function EngagementPeriodText({ engagement }: { engagement: AuditEngagement }) {
  return engagement.asOfOn
    ? <>As of <CalendarDate value={engagement.asOfOn} /></>
    : <><CalendarDate value={engagement.periodFrom} /> – <CalendarDate value={dayBefore(engagement.periodUntil)} /></>;
}

function reviewProgressPrimary(engagement: AuditEngagement): string {
  if (engagement.reviewItems === 0) return "No items";
  const reviewed = engagement.reviewedItems ?? Math.max(0, engagement.reviewItems - engagement.itemsToReview);
  const total = engagement.reviewedItems !== undefined
    ? reviewed + engagement.itemsToReview
    : engagement.reviewItems;
  return `${reviewed} of ${total} reviewed`;
}

function reviewProgressFlagged(engagement: AuditEngagement): string | null {
  if (engagement.reviewItems === 0) return null;
  const flagged = engagement.flaggedItems ?? 0;
  return flagged > 0 ? `${flagged} flagged` : null;
}

function reviewProgressFollowUps(engagement: AuditEngagement): string[] {
  const open = engagement.openFollowUps ?? 0;
  if (open <= 0) return [];
  const answered = Math.min(open, engagement.answeredFollowUps ?? 0);
  const unanswered = Math.max(0, open - answered);
  const parts: string[] = [];
  if (unanswered > 0) {
    parts.push(`${unanswered} ${unanswered === 1 ? "follow-up" : "follow-ups"} awaiting operator`);
  }
  if (answered > 0) {
    parts.push(`${answered} answered, awaiting reviewer`);
  }
  return parts;
}

/** What waits on someone in the review: flagged items as an attention mark, with the open follow-ups beside it. */
function ReviewWaiting({ engagement }: { engagement: AuditEngagement }) {
  const flagged = reviewProgressFlagged(engagement);
  const followUps = reviewProgressFollowUps(engagement);
  if (flagged) return <StatusMark form="attention" label={flagged} detail={followUps} size="supporting" />;
  return <InlineFacts items={followUps} />;
}

function isPlainClick(event: MouseEvent) {
  return event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey;
}

/** Full-width audit engagements register: a title link opens a peek on wide screens and the record page below 640 px. */
export function EngagementList({
  access,
  engagements,
  activePeekId,
  after,
  listParams,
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
  /** The list, search and status the peek links keep. */
  listParams?: EngagementListParams;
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
            <InlineFacts
              items={[
                isAuditTypeStated(engagement.assuranceType) && assuranceLabel(engagement.assuranceType),
                <EngagementPeriodText engagement={engagement} />,
                ...(operator ? teamFacts(engagement) : []),
                reviewProgressPrimary(engagement),
              ]}
            />
            <ReviewWaiting engagement={engagement} />
            <InlineRow>
              <EngagementLifecycleState engagement={engagement} />
              <InlineFacts items={accessEndFacts(engagement)} />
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
      width: proportional(1.8),
      renderCell: (engagement) => {
        const selected = engagement.id === activePeekId;
        return (
          <TightStack>
            <Link
              href={engagementHref({ ...listParams, after, peekId: engagement.id })}
              aria-current={selected ? "true" : undefined}
              onClick={(event) => {
                if (!isPlainClick(event)) return;
                event.preventDefault();
                onPeekEngagement(engagement);
              }}
            >
              {engagement.title}
            </Link>
            {isAuditTypeStated(engagement.assuranceType) && (
              <Text type="supporting" color="secondary">{assuranceLabel(engagement.assuranceType)}</Text>
            )}
          </TightStack>
        );
      },
    },
    {
      key: "period",
      header: "Period",
      width: proportional(1.3),
      renderCell: (engagement) => (
        <Text hasTabularNumbers><EngagementPeriodText engagement={engagement} /></Text>
      ),
    },
    ...(operator ? [{
      key: "team",
      header: "Audit team",
      width: proportional(1),
      renderCell: (engagement: AuditEngagement) => (
        <InlineFacts tone="body" items={teamFacts(engagement)} />
      ),
    }] : []),
    {
      key: "progress",
      header: "Review progress",
      width: proportional(1.4),
      renderCell: (engagement: AuditEngagement) => (
        <TightStack>
          <Text hasTabularNumbers>{reviewProgressPrimary(engagement)}</Text>
          <ReviewWaiting engagement={engagement} />
        </TightStack>
      ),
    },
    {
      key: "status",
      header: "Status",
      width: proportional(1.5),
      renderCell: (engagement) => (
        <TightStack>
          <EngagementLifecycleState engagement={engagement} />
          <InlineFacts items={accessEndFacts(engagement)} />
        </TightStack>
      ),
    },
  ];

  const pagination = (page > 1 || hasMore) ? (
    <Pager
      label="Audit engagement pages"
      page={page}
      pageSize={AUDIT_ENGAGEMENT_PAGE_SIZE}
      itemCount={engagements.length}
      hasMore={hasMore}
      onChange={onPageChange}
      isDisabled={loadingPage}
    />
  ) : undefined;

  if (engagements.length === 0) {
    return (
      <ContentStack>
        <EmptyState
          isCompact
          headingLevel={2}
          title="No engagements on this page"
          description="The engagements changed since this page was read. Go back to the previous page."
        />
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
