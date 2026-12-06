import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Pagination } from "@astryxdesign/core/Pagination";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { MouseEvent } from "react";
import type { WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { CalendarDate } from "../WorkspaceOverview";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { isOpenEnded, NO_END_DATE } from "../ui/format";
import { assuranceLabel, isAuditTypeStated } from "./assurance";
import { EngagementLifecycleState } from "./EngagementStates";
import { engagementHref } from "./helpers";
import type { AuditEngagement } from "./types";

/** The audit team as people counts, with removals kept visible: `2 reviewers · 1 removed`. */
export function teamSummary({ activeReviewers, removedReviewers }: AuditEngagement): string {
  const current = activeReviewers === 0
    ? "No reviewers"
    : `${activeReviewers} ${activeReviewers === 1 ? "reviewer" : "reviewers"}`;
  return removedReviewers > 0 ? `${current} · ${removedReviewers} removed` : current;
}

/** When the audit team's access ends, or that the engagement has no access window. */
export function AccessEndText({ engagement }: { engagement: AuditEngagement }) {
  if (!engagement.accessEndsOn) return <>No access end date</>;
  if (isOpenEnded(engagement.accessEndsOn)) return <>{NO_END_DATE}</>;
  return <>Access ends <DateText value={engagement.accessEndsOn} /></>;
}

/** The engagement's access window as one concise line. */
export function AccessWindowText({ engagement }: { engagement: AuditEngagement }) {
  if (!engagement.accessStartsOn || !engagement.accessEndsOn) return <>No access window</>;
  if (isOpenEnded(engagement.accessEndsOn)) {
    return <>From <DateText value={engagement.accessStartsOn} /> · {NO_END_DATE}</>;
  }
  return <><DateText value={engagement.accessStartsOn} /> – <DateText value={engagement.accessEndsOn} /></>;
}

function EngagementPeriodText({ engagement }: { engagement: AuditEngagement }) {
  return engagement.asOfOn
    ? <>As of <CalendarDate value={engagement.asOfOn} /></>
    : <><CalendarDate value={engagement.periodFrom} /> – <CalendarDate value={engagement.periodUntil} /></>;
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
  const narrow = useIsNarrow();
  const operator = access.role === "operator";

  const titleLink = (engagement: AuditEngagement) => {
    const selected = engagement.id === activePeekId;
    if (narrow) {
      return (
        <Link href={engagementHref({ engagementId: engagement.id })} aria-current={selected ? "true" : undefined}>
          {engagement.title}
        </Link>
      );
    }
    return (
      <Link
        href={engagementHref({ after, peekId: engagement.id })}
        aria-current={selected ? "true" : undefined}
        onClick={(event) => {
          if (!isPlainClick(event)) return;
          event.preventDefault();
          onPeekEngagement(engagement);
        }}
      >
        {engagement.title}
      </Link>
    );
  };

  const columns: TableColumn<AuditEngagement>[] = narrow
    ? [
      {
        key: "engagement",
        header: "Engagement",
        width: proportional(1),
        renderCell: (engagement) => (
          <VStack gap={1}>
            {titleLink(engagement)}
            <Text type="supporting" color="secondary" className="oc-facts-line" hasTabularNumbers>
              {isAuditTypeStated(engagement.assuranceType) && <Fact>{assuranceLabel(engagement.assuranceType)}</Fact>}
              <Fact><EngagementPeriodText engagement={engagement} /></Fact>
              {operator && <Fact>{teamSummary(engagement)}</Fact>}
            </Text>
            <HStack gap={3} vAlign="center" wrap="wrap">
              <EngagementLifecycleState engagement={engagement} />
              <Text type="supporting" color="secondary"><AccessEndText engagement={engagement} /></Text>
            </HStack>
          </VStack>
        ),
      },
    ]
    : [
      {
        key: "engagement",
        header: "Engagement",
        width: proportional(2),
        renderCell: (engagement) => (
          <VStack gap={0.5}>
            {titleLink(engagement)}
            {isAuditTypeStated(engagement.assuranceType) && (
              <Text type="supporting" color="secondary">{assuranceLabel(engagement.assuranceType)}</Text>
            )}
          </VStack>
        ),
      },
      {
        key: "period",
        header: "Period",
        width: proportional(1.3),
        renderCell: (engagement) => (
          <Text type="body" hasTabularNumbers><EngagementPeriodText engagement={engagement} /></Text>
        ),
      },
      ...(operator ? [{
        key: "team",
        header: "Audit team",
        width: proportional(1),
        renderCell: (engagement: AuditEngagement) => (
          <Text type="body" hasTabularNumbers>{teamSummary(engagement)}</Text>
        ),
      }] : []),
      {
        key: "status",
        header: "Status",
        width: proportional(1.3),
        renderCell: (engagement) => (
          <VStack gap={0.5}>
            <EngagementLifecycleState engagement={engagement} />
            <Text type="supporting" color="secondary"><AccessEndText engagement={engagement} /></Text>
          </VStack>
        ),
      },
    ];

  return (
    <VStack gap={3}>
      {engagements.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={2}
          title="No engagements on this page"
          description="The engagements changed since this page was read. Go back to the previous page."
        />
      ) : (
        <Table
          aria-label="Engagements"
          data={engagements}
          idKey="id"
          density="compact"
          dividers="rows"
          hasHover
          verticalAlign="middle"
          columns={columns}
        />
      )}
      {(page > 1 || hasMore) && (
        <Pagination
          variant="none"
          label="Audit engagement pages"
          page={page}
          hasMore={hasMore}
          onChange={onPageChange}
          isDisabled={loadingPage}
        />
      )}
    </VStack>
  );
}
