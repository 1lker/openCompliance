import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import RequestSubmissionDrawer from "../controls/RequestSubmissionDrawer";
import { useActionToast } from "../ui/feedback";
import { DateText } from "../ui/DateText";
import { DueText } from "../ui/status/DueText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import {
  workGroupKeys,
  workItemHref,
  workItemKey,
  workTotal,
  type WorkAction,
  type WorkGroup,
  type WorkGroupKey,
  type WorkItem,
  type WorkKind,
} from "./transport";
import { useIsNarrow } from "./useIsNarrow";
import { useMyWork, workTitleId, type MoreStatus } from "./useMyWork";
import "./my-work.css";

/** The one line under the page title, shared by every shell that hosts this view. */
export const MY_WORK_DESCRIPTION = "Everything assigned to you, most urgent first.";

const groupTitles: Record<WorkGroupKey, string> = {
  overdue: "Overdue",
  dueSoon: "Due soon",
  upcoming: "Upcoming",
  waiting: "Waiting for you",
  noDate: "No due date",
};

const kindLabels: Record<WorkKind, string> = {
  control_review: "Control review",
  evidence_request: "Evidence request",
  remediation_task: "Remediation",
  exception_decision: "Exception decision",
  expired_exception: "Expired exception",
  policy_acknowledgement: "Policy acknowledgement",
  finding: "External finding",
  engagement: "Audit engagement",
  vendor_review: "Vendor review",
  vendor_certificate: "Vendor certificate",
};

const actionLabels: Record<WorkAction, string> = {
  review_control: "Review control",
  upload_evidence: "Upload evidence",
  open_check: "Open check",
  decide_exception: "Decide",
  acknowledge_policy: "Acknowledge",
  record_report: "Record report",
  review_audit: "Review",
  record_vendor_review: "Record review",
};

/** What arrives in an empty queue, and who sends it. */
const emptyDescriptions: Record<WorkspaceAccess["role"], string> = {
  operator: "Control reviews, evidence requests, remediation tasks, expired exceptions and reviews of vendors you own appear here.",
  reviewer: "Audit engagements you are invited to and exception decisions waiting for you appear here. An operator of this workspace invites you to an audit.",
  tester: "Findings assigned to you appear here. An operator of this workspace assigns them to you.",
  participant: "Policies to acknowledge and evidence requests assigned to you appear here. Your compliance team assigns them.",
};

/** The next step an empty queue offers: the list that holds this role's work. */
const emptyNextSteps: Partial<Record<WorkspaceAccess["role"], { view: "engagements" | "findings" | "assigned-policies"; label: string }>> = {
  reviewer: { view: "engagements", label: "Open audit engagements" },
  tester: { view: "findings", label: "Open external findings" },
  participant: { view: "assigned-policies", label: "Open assigned policies" },
};

type QueueRow = WorkItem & { rowKey: string };

/** The governing date of a row with its state. The server decided which group the row is in. */
function Why({ item, group, asOf }: { item: WorkItem; group: WorkGroupKey; asOf: string }) {
  switch (group) {
    case "overdue":
      return <DueText date={item.dueOn} state="overdue" asOf={asOf} />;
    case "dueSoon":
      return <DueText date={item.dueOn} state="due_soon" />;
    case "upcoming":
      return <DueText date={item.dueOn} state="none" prefix="Due" />;
    case "waiting":
      return <DueText date={item.waitingSince} state="waiting" />;
    case "noDate":
      return null;
  }
}

/** An evidence request is answered in a drawer over the queue, so any assignee can submit without leaving it. */
type OpenItem = (item: WorkItem) => void;

function opensInPlace(item: WorkItem) {
  return item.kind === "evidence_request" && Boolean(item.parentId);
}

function ItemTitle({ item, rowKey, onOpen }: { item: WorkItem; rowKey: string; onOpen: OpenItem }) {
  return (
    <VStack gap={0.5} className="my-work-item">
      <Link href={workItemHref(item)} id={workTitleId(rowKey)} className="my-work-title"
        onClick={opensInPlace(item) ? (event) => { event.preventDefault(); onOpen(item); } : undefined}>{item.title}</Link>
      <Text type="supporting" color="secondary">{kindLabels[item.kind]}</Text>
      {item.detail && <Text type="supporting" color="secondary" maxLines={2}>{item.detail}</Text>}
    </VStack>
  );
}

function ActionButton({ item, width, onOpen }: { item: WorkItem; width?: string; onOpen: OpenItem }) {
  const inPlace = opensInPlace(item);
  return (
    <Button
      label={actionLabels[item.primaryAction]}
      href={inPlace ? undefined : workItemHref(item)}
      onClick={inPlace ? () => onOpen(item) : undefined}
      variant="secondary"
      size="sm"
      width={width}
      className="my-work-action"
    />
  );
}

function WorkTable({ group, groupKey, headingId, asOf, onOpen }: {
  group: WorkGroup;
  groupKey: WorkGroupKey;
  headingId: string;
  asOf: string;
  onOpen: OpenItem;
}) {
  const narrow = useIsNarrow();
  const rows: QueueRow[] = group.items.map((item) => ({ ...item, rowKey: workItemKey(item) }));
  const dated = groupKey !== "noDate";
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
              <ItemTitle item={item} rowKey={item.rowKey} onOpen={onOpen} />
              {dated && <Why item={item} group={groupKey} asOf={asOf} />}
              <ActionButton item={item} width="100%" onOpen={onOpen} />
            </VStack>
          ),
        },
      ] : [
        {
          key: "item",
          header: "Item",
          width: proportional(2, { minWidth: 200 }),
          renderCell: (item: QueueRow) => <ItemTitle item={item} rowKey={item.rowKey} onOpen={onOpen} />,
        },
        ...(dated ? [{
          key: "why",
          header: "Why",
          width: proportional(1.4, { minWidth: 200 }),
          renderCell: (item: QueueRow) => <Why item={item} group={groupKey} asOf={asOf} />,
        }] : []),
        {
          key: "action",
          header: "Action",
          width: pixel(168),
          align: "end" as const,
          renderCell: (item: QueueRow) => <ActionButton item={item} onOpen={onOpen} />,
        },
      ]}
    />
  );
}

function WorkGroupSection({ groupKey, group, dueSoonDays, asOf, more, onMore, onOpen }: {
  groupKey: WorkGroupKey;
  group: WorkGroup;
  dueSoonDays: number | null;
  asOf: string;
  more: MoreStatus[WorkGroupKey];
  onMore: (key: WorkGroupKey, cursor: string) => void;
  onOpen: OpenItem;
}) {
  const headingId = `my-work-${groupKey}`;
  const cursor = group.nextCursor;
  return (
    <VStack as="section" gap={1} aria-labelledby={headingId} className="my-work-group">
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <Heading level={2} id={headingId}>{groupTitles[groupKey]}</Heading>
        <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
          {group.items.length < group.total
            ? `Showing ${group.items.length} of ${group.total}`
            : `${group.total} ${group.total === 1 ? "item" : "items"}`}
        </Text>
      </HStack>
      {groupKey === "dueSoon" && dueSoonDays !== null && (
        <Text type="supporting" color="secondary">
          Due within {dueSoonDays} {dueSoonDays === 1 ? "day" : "days"}
        </Text>
      )}
      <WorkTable group={group} groupKey={groupKey} headingId={headingId} asOf={asOf} onOpen={onOpen} />
      {more === "error" && (
        <Banner
          status="warning"
          role="status"
          title="More items could not be loaded"
          endContent={cursor && <Button label="Retry" onClick={() => onMore(groupKey, cursor)} />}
        />
      )}
      {cursor && more !== "error" && (
        <HStack>
          <Button
            label="Show more"
            variant="secondary"
            isLoading={more === "loading"}
            onClick={() => onMore(groupKey, cursor)}
          />
        </HStack>
      )}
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
  const { data, loadedAt, status, more, loadMore, retry } = useMyWork({ access, onAccessChange });
  const [opened, setOpened] = useState<WorkItem>();
  const toast = useActionToast();
  const onAccessError = useCallback((failure: unknown) => {
    setOpened(undefined);
    onAccessChange(failure instanceof ApiError ? failure : undefined);
  }, [onAccessChange]);
  const open = useCallback((item: WorkItem) => { toast.clearFailures(); setOpened(item); }, [toast]);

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

  const total = workTotal(data.groups);
  const nextStep = emptyNextSteps[access.role];
  return (
    <VStack gap={5} className="my-work">
      {status === "error" && loadedAt && (
        <Banner
          status="warning"
          role="status"
          title="Your work could not be refreshed"
          description={<>Showing results loaded at <DateText value={loadedAt} withTime />.</>}
          endContent={<Button label="Retry" onClick={retry} />}
        />
      )}
      {total === 0 ? (
        <EmptyState
          title="Nothing is assigned to you"
          description={emptyDescriptions[access.role]}
          headingLevel={2}
          actions={nextStep && <Link href={views[nextStep.view].href} hasUnderline>{nextStep.label}</Link>}
        />
      ) : (
        <>
          <Text type="supporting" color="secondary" hasTabularNumbers>
            {total} {total === 1 ? "item" : "items"} · As of <DateText value={data.asOf} withTime />
          </Text>
          {workGroupKeys
            .filter((key) => data.groups[key].total > 0)
            .map((key) => (
              <WorkGroupSection
                key={key}
                groupKey={key}
                group={data.groups[key]}
                dueSoonDays={data.dueSoonDays}
                asOf={data.asOf}
                more={more[key]}
                onMore={loadMore}
                onOpen={open}
              />
            ))}
        </>
      )}
      {opened?.parentId && (
        <RequestSubmissionDrawer access={access} controlId={opened.parentId} requestId={opened.id}
          onClose={() => setOpened(undefined)} onAccessError={onAccessError}
          onSubmitted={(message) => { setOpened(undefined); toast.done(message); retry(); }} />
      )}
    </VStack>
  );
}
