import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ApiError, WorkspaceAccess } from "../api";
import CalendarDate from "../CalendarDate";
import { views } from "../workspace-nav";
import { CheckTimestamp } from "../WorkspaceOverview";
import { WorkspacePending } from "../WorkspaceFeedback";
import {
  workGroupKeys,
  workItemHref,
  workTotal,
  type WorkAction,
  type WorkGroup,
  type WorkGroupKey,
  type WorkItem,
  type WorkKind,
} from "./transport";
import { useIsNarrow } from "./useIsNarrow";
import { useMyWork } from "./useMyWork";
import "./my-work.css";

const groupTitles: Record<WorkGroupKey, string> = {
  overdue: "Overdue",
  dueSoon: "Due soon",
  upcoming: "Upcoming",
  noDate: "No due date",
};

const kindLabels: Record<WorkKind, string> = {
  control_review: "Control review",
  evidence_request: "Evidence request",
  remediation_task: "Remediation",
  exception_decision: "Exception decision",
  policy_acknowledgement: "Policy acknowledgement",
  finding: "External finding",
  engagement: "Audit engagement",
};

const actionLabels: Record<WorkAction, string> = {
  review_control: "Review control",
  upload_evidence: "Upload evidence",
  open_check: "Open check",
  decide_exception: "Decide",
  acknowledge_policy: "Acknowledge",
  record_report: "Record report",
  review_audit: "Review",
};

const dateLabels: Record<WorkKind, string> = {
  control_review: "Review due",
  evidence_request: "Due",
  remediation_task: "Due",
  exception_decision: "Decide by",
  policy_acknowledgement: "Due",
  finding: "Due",
  engagement: "Due",
};

const emptyDescriptions: Record<WorkspaceAccess["role"], string> = {
  operator: "Control reviews, evidence requests and remediation tasks assigned to you appear here.",
  reviewer: "Audit engagements and exception decisions waiting for you appear here.",
  tester: "Findings assigned to you appear here.",
  participant: "Policies assigned to you for acknowledgement appear here.",
};

type QueueRow = WorkItem & { rowKey: string };

function DueState({ item, group }: { item: WorkItem; group: WorkGroupKey }) {
  if (!item.dueOn) return <Text type="body" color="secondary">No due date</Text>;
  const date = (
    <Text type="supporting" color="secondary" hasTabularNumbers>
      {dateLabels[item.kind]} <CalendarDate value={item.dueOn} />
    </Text>
  );
  if (item.daysLate !== null) {
    return (
      <VStack gap={0.5} className="my-work-due">
        <HStack gap={1.5} vAlign="center">
          <Icon icon="warning" size="sm" color="warning" />
          <Text type="body" hasTabularNumbers>
            Overdue · {item.daysLate} {item.daysLate === 1 ? "day" : "days"} late
          </Text>
        </HStack>
        {date}
      </VStack>
    );
  }
  return group === "dueSoon" ? (
    <HStack gap={1.5} vAlign="center" className="my-work-due">
      <Icon icon="clock" size="sm" color="secondary" />
      {date}
    </HStack>
  ) : (
    <VStack className="my-work-due">{date}</VStack>
  );
}

function ItemTitle({ item, showOwner = false }: { item: WorkItem; showOwner?: boolean }) {
  return (
    <VStack gap={0.5} className="my-work-item">
      <Link href={workItemHref(item)} className="my-work-title">{item.title}</Link>
      <Text type="supporting" color="secondary">{kindLabels[item.kind]}{showOwner && " · You"}</Text>
      {item.detail && <Text type="supporting" color="secondary" maxLines={2}>{item.detail}</Text>}
    </VStack>
  );
}

function ActionButton({ item, width }: { item: WorkItem; width?: string }) {
  return (
    <Button
      label={actionLabels[item.primaryAction]}
      href={workItemHref(item)}
      variant="secondary"
      size="sm"
      width={width}
      className="my-work-action"
    />
  );
}

function WorkTable({ group, groupKey, headingId }: { group: WorkGroup; groupKey: WorkGroupKey; headingId: string }) {
  const narrow = useIsNarrow();
  const rows: QueueRow[] = group.items.map((item) => ({ ...item, rowKey: `${item.kind}:${item.id}` }));
  return (
    <Table
      aria-labelledby={headingId}
      data={rows}
      idKey="rowKey"
      density="balanced"
      className="my-work-table"
      columns={narrow ? [
        {
          key: "item",
          header: "Item",
          width: proportional(1),
          renderCell: (item: QueueRow) => (
            <VStack gap={1.5}>
              <ItemTitle item={item} showOwner />
              <DueState item={item} group={groupKey} />
              <ActionButton item={item} width="100%" />
            </VStack>
          ),
        },
      ] : [
        { key: "item", header: "Item", width: proportional(2, { minWidth: 200 }), renderCell: (item: QueueRow) => <ItemTitle item={item} /> },
        { key: "why", header: "Why", width: proportional(1.4, { minWidth: 180 }), renderCell: (item: QueueRow) => <DueState item={item} group={groupKey} /> },
        { key: "owner", header: "Owner", width: proportional(0.6, { minWidth: 90 }), renderCell: () => <Text type="body">You</Text> },
        { key: "action", header: "Action", width: pixel(168), align: "end", renderCell: (item: QueueRow) => <ActionButton item={item} /> },
      ]}
    />
  );
}

function WorkGroupSection({ groupKey, group, dueSoonDays }: {
  groupKey: WorkGroupKey;
  group: WorkGroup;
  dueSoonDays: number | null;
}) {
  const headingId = `my-work-${groupKey}`;
  return (
    <VStack as="section" gap={1} aria-labelledby={headingId} className="my-work-group">
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <Heading level={2} id={headingId}>{groupTitles[groupKey]}</Heading>
        <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
          {group.partial
            ? `Showing ${group.items.length} of ${group.total}`
            : `${group.total} ${group.total === 1 ? "item" : "items"}`}
        </Text>
      </HStack>
      {groupKey === "dueSoon" && dueSoonDays !== null && (
        <Text type="supporting" color="secondary">
          Due within {dueSoonDays} {dueSoonDays === 1 ? "day" : "days"}
        </Text>
      )}
      <WorkTable group={group} groupKey={groupKey} headingId={headingId} />
    </VStack>
  );
}

export default function MyWork({
  access,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { data, loadedAt, status, retry } = useMyWork({ access, onAccessChange });
  const programOverview = (access.role === "operator" || access.role === "reviewer") && (
    <Link href={views.overview.href} hasUnderline>Program overview</Link>
  );

  if (status === "unavailable") {
    return <Banner status="warning" role="alert" title="My work is not available in this workspace" />;
  }
  if (!data) {
    return status === "error" ? (
      <Banner
        status="error"
        role="alert"
        title="Could not load your work"
        endContent={<Button label="Retry" onClick={retry} />}
      />
    ) : (
      <WorkspacePending view="my-work" />
    );
  }

  return (
    <VStack gap={5} className="my-work">
      <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
        <Text color="secondary">
          Everything assigned to you, most urgent first. As of <CheckTimestamp value={data.asOf} compact />
        </Text>
        {programOverview}
      </HStack>
      {status === "error" && loadedAt && (
        <Banner
          status="warning"
          role="status"
          title="Your work could not be refreshed"
          description={<>Showing results loaded at <CheckTimestamp value={loadedAt} compact />.</>}
          endContent={<Button label="Retry" onClick={retry} />}
        />
      )}
      {workTotal(data.groups) === 0 ? (
        <EmptyState
          title="Nothing is assigned to you"
          description={emptyDescriptions[access.role]}
          headingLevel={2}
        />
      ) : (
        workGroupKeys
          .filter((key) => data.groups[key].total > 0)
          .map((key) => (
            <WorkGroupSection key={key} groupKey={key} group={data.groups[key]} dueSoonDays={data.dueSoonDays} />
          ))
      )}
    </VStack>
  );
}
