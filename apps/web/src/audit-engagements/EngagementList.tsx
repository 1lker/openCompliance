import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { CalendarDate } from "../WorkspaceOverview";
import { DateText } from "../ui/DateText";
import { formatDate, isOpenEnded, NO_END_DATE } from "../ui/format";
import { assuranceLabel, isAuditTypeStated } from "./assurance";
import { EngagementLifecycleState, engagementStateText } from "./EngagementStates";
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

export function EngagementList({
  access,
  engagements,
  activeEngagementId,
  creating,
  nextAfter,
  loadingMore,
  selectedRowButtonRef,
  onSelectEngagement,
  onLoadMore,
}: {
  access: WorkspaceAccess;
  engagements: AuditEngagement[];
  activeEngagementId?: string;
  creating: boolean;
  nextAfter: string | null;
  loadingMore: boolean;
  selectedRowButtonRef: RefObject<HTMLButtonElement | null>;
  onSelectEngagement: (engagement: AuditEngagement) => void;
  onLoadMore: () => void;
}) {
  return (
    <VStack as="section" gap={0} aria-labelledby="engagements-list-heading" className="engagements-panel">
      <div className="engagements-panel-header">
        <Heading level={2} id="engagements-list-heading">Engagements</Heading>
      </div>

      {engagements.length > 0 ? (
        <div className="engagements-table-scroll">
          <Table
            aria-labelledby="engagements-list-heading"
            data={engagements}
            idKey="id"
            density="compact"
            columns={[
              {
                key: "title",
                header: "Engagement",
                width: proportional(1, { minWidth: 140 }),
                renderCell: (engagement) => {
                  const selected = !creating && engagement.id === activeEngagementId;
                  return (
                    <Button
                      ref={selected ? selectedRowButtonRef : undefined}
                      aria-current={selected ? "true" : undefined}
                      aria-controls="engagement-detail"
                      label={[
                        engagement.title,
                        datesText(engagement),
                        access.role === "operator" && teamSummary(engagement),
                        engagementStateText(engagement),
                      ].filter(Boolean).join(", ")}
                      variant={selected ? "secondary" : "ghost"}
                      width="100%"
                      className="engagements-trigger"
                      onClick={() => onSelectEngagement(engagement)}
                    >
                      <VStack gap={0.5}>
                        <Text
                          type="label"
                          weight="semibold"
                          color={selected ? "accent" : "primary"}
                          display="block"
                        >
                          {engagement.title}
                        </Text>{" "}
                        <Text type="supporting" color={selected ? "primary" : "secondary"} display="block">
                          {isAuditTypeStated(engagement.assuranceType) && <>{assuranceLabel(engagement.assuranceType)} · </>}
                          {engagement.asOfOn
                            ? <>as of <CalendarDate value={engagement.asOfOn} /></>
                            : <><CalendarDate value={engagement.periodFrom} /> to <CalendarDate value={engagement.periodUntil} /></>}
                        </Text>{" "}
                        {access.role === "operator" && (
                          <Text type="supporting" color={selected ? "primary" : "secondary"} display="block">
                            {teamSummary(engagement)}
                          </Text>
                        )}
                      </VStack>
                    </Button>
                  );
                },
              },
              {
                key: "status",
                header: "Status",
                width: pixel(168),
                renderCell: (engagement) => (
                  <VStack gap={1}>
                    <EngagementLifecycleState engagement={engagement} />
                    <Text type="supporting" color="secondary"><AccessEndText engagement={engagement} /></Text>
                  </VStack>
                ),
              },
            ]}
          />
        </div>
      ) : (
        <div className="engagements-panel-footer">
          <Text as="p" color="secondary">
            {access.role === "operator"
              ? "No audit engagements created yet."
              : "No active engagements assigned."}
          </Text>
        </div>
      )}

      {nextAfter && (
        <div className="engagements-panel-footer">
          <Button
            label="Load more engagements"
            variant="secondary"
            size="sm"
            width="100%"
            className="engagements-touch-action"
            isLoading={loadingMore}
            onClick={onLoadMore}
          />
        </div>
      )}
    </VStack>
  );
}

/** The type and dates of an engagement as words, for its row's accessible name. */
function datesText(engagement: AuditEngagement) {
  const dates = engagement.asOfOn
    ? `as of ${formatDate(engagement.asOfOn)}`
    : `${formatDate(engagement.periodFrom)} to ${formatDate(engagement.periodUntil)}`;
  return isAuditTypeStated(engagement.assuranceType) ? `${assuranceLabel(engagement.assuranceType)}, ${dates}` : dates;
}
