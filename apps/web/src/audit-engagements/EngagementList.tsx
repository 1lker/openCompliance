import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { EngagementAccessState, EngagementPeriodState } from "./EngagementStates";
import type { AuditEngagement } from "./types";

export function EngagementList({
  access,
  engagements,
  activeEngagementId,
  creating,
  nextAfter,
  loadingMore,
  newButtonRef,
  selectedRowButtonRef,
  onStartCreate,
  onSelectEngagement,
  onLoadMore,
}: {
  access: WorkspaceAccess;
  engagements: AuditEngagement[];
  activeEngagementId?: string;
  creating: boolean;
  nextAfter: string | null;
  loadingMore: boolean;
  newButtonRef: RefObject<HTMLButtonElement | null>;
  selectedRowButtonRef: RefObject<HTMLButtonElement | null>;
  onStartCreate: () => void;
  onSelectEngagement: (engagement: AuditEngagement) => void;
  onLoadMore: () => void;
}) {
  return (
    <VStack as="section" gap={0} aria-labelledby="engagements-list-heading" className="engagements-panel">
      <div className="engagements-panel-header">
        <Heading level={2} id="engagements-list-heading">Engagements</Heading>
        {access.role === "operator" && (
          <Button
            ref={newButtonRef}
            label="New engagement"
            variant="primary"
            size="sm"
            className="engagements-touch-action"
            onClick={onStartCreate}
          />
        )}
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
                      label={`${engagement.title} ${engagement.periodFrom} to ${engagement.periodUntil} ${engagement.reviewerMemberId}`}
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
                          <time dateTime={engagement.periodFrom}>{engagement.periodFrom}</time> to{" "}
                          <time dateTime={engagement.periodUntil}>{engagement.periodUntil}</time>
                        </Text>{" "}
                        <Code color={selected ? "primary" : "secondary"} className="engagements-code">
                          <bdi>{engagement.reviewerMemberId}</bdi>
                        </Code>
                      </VStack>
                    </Button>
                  );
                },
              },
              {
                key: "status",
                header: "Status",
                width: pixel(152),
                renderCell: (engagement) => (
                  <VStack gap={1}>
                    <EngagementAccessState revoked={Boolean(engagement.revokedAt)} />
                    <EngagementPeriodState state={engagement.periodState} />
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
