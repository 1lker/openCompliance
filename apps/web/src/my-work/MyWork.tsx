import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import RequestSubmissionDrawer from "../controls/RequestSubmissionDrawer";
import { checkSubjectText } from "../evidence/CheckSourceFacts";
import RemediationTaskDrawer from "../remediation/RemediationTaskDrawer";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { useActionToast } from "../ui/feedback";
import { DateText } from "../ui/DateText";
import {
  Actions,
  InlineFacts,
  InlineRow,
  ItemLines,
  Page,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { DueText } from "../ui/status/DueText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import {
  isGroupedRow,
  workGroupKeys,
  workItemKey,
  workRowHref,
  workTotal,
  type WorkAction,
  type WorkGroup,
  type WorkGroupKey,
  type WorkItem,
  type WorkKind,
} from "./transport";
import { useMyWork, workTitleId, type MoreStatus } from "./useMyWork";

export const kindLabels: Record<WorkKind, string> = {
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
  failed_check: "Check",
  insufficient_evidence: "Check",
  policy_approval: "Policy approval",
  control_owner: "Control",
  risk_owner: "Risk",
  connector_attention: "Connection",
  risk_acceptance_decision: "Risk acceptance",
  risk_acceptance_review: "Risk acceptance review",
  risk_owner_acceptance: "Residual risk acceptance",
  management_review: "Management review",
  internal_audit: "Internal audit",
  corrective_action: "Corrective action",
  review_follow_up: "Auditor follow-up",
  setup_evidence: "Required evidence",
  setup_policy: "Required policy",
  setup_step: "Setup step",
  processing_activity: "Processing activity",
  data_subject_request: "Data subject request",
  vulnerability: "Vulnerability",
  change_record: "Change record",
  security_incident: "Security incident",
  incident_follow_up: "Incident follow-up",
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
  review_policy: "Review policy",
  assign_owner: "Assign owner",
  open_connection: "Open connection",
  verify_fix: "Verify fix",
  decide_risk_acceptance: "Decide",
  review_risk_acceptance: "Review risk",
  accept_residual_risk: "Accept residual risk",
  open_management_review: "Open review",
  open_internal_audit: "Open audit",
  open_corrective_action: "Open action",
  respond: "Respond",
  collect_evidence: "Collect evidence",
  publish_policy: "Publish policy",
  complete_setup: "Open step",
  open_processing_activity: "Open activity",
  open_data_subject_request: "Open request",
  open_vulnerability: "Open vulnerability",
  open_change_record: "Open change",
  open_incident: "Open incident",
  open_incident_follow_up: "Open follow-up",
};

/** The next step an empty queue offers: the list that holds this role's work. */
const emptyNextSteps: Partial<Record<WorkspaceAccess["role"], { view: "engagements" | "findings" | "assigned-policies"; label: string }>> = {
  reviewer: { view: "engagements", label: "Open audit engagements" },
  tester: { view: "findings", label: "Open external findings" },
  participant: { view: "assigned-policies", label: "Open assigned policies" },
};

/** A row that stands for every item of its kind in its group, by the kinds the server groups. */
const groupedTitles: Partial<Record<WorkKind, (count: number) => string>> = {
  control_review: (count) => `Review ${count} controls`,
};

const groupedActionLabels: Partial<Record<WorkKind, string>> = {
  control_review: "Review controls",
};

/** One row of a queue, with the group the server placed it in. */
export type QueueRow = WorkItem & { rowKey: string; group: WorkGroupKey };

export function queueRows(items: readonly WorkItem[], group: WorkGroupKey): QueueRow[] {
  return items.map((item) => ({ ...item, rowKey: workItemKey(item), group }));
}

function workTitleTextId(rowKey: string): string {
  return `${workTitleId(rowKey)}-text`;
}

function rowTitle(item: WorkItem): string {
  return isGroupedRow(item) ? (groupedTitles[item.kind]?.(item.count) ?? item.title) : item.title;
}

/** Action button label for a workspace setup step, chosen strictly from its stable machine `(id, parentId)` tokens. */
function setupStepActionLabel(item: Pick<WorkItem, "id" | "parentId">): string {
  switch (item.id) {
    case "frameworks_active":
      return "Activate a framework";
    case "scope_recorded":
      return "Record program scope";
    case "applicability_recorded":
      return "Record applicability";
    case "requirements_mapped":
      return item.parentId === "starter" ? "Add starter controls" : "Map controls";
    case "reviews_scheduled":
      return "Schedule reviews";
    case "policies_in_force":
      return item.parentId === "link" ? "Link a policy" : "Publish policies";
    case "evidence_collected":
      return "Add evidence items";
    case "policies_acknowledged":
      return "Assign policies";
    case "connectors_working":
      return item.parentId === "none" ? "Connect a source" : "Check connectors";
    case "vendors_tiered":
      return item.parentId === "none" ? "Add vendors" : "Tier vendors";
    case "risks_assessed":
      return "Assess risks";
    case "auditor_invited":
      return item.parentId === "none" ? "Create an engagement" : "Invite an auditor";
    default:
      return actionLabels.complete_setup;
  }
}

/** A remediation item opened from a record rather than a check opens that record. */
function recordItemLabel(item: WorkItem): string | undefined {
  return item.kind === "remediation_task" && !item.checkId && item.parentId ? "Open item" : undefined;
}

function actionLabel(item: WorkItem, access: WorkspaceAccess): string {
  if (item.primaryAction === "verify_fix") return actionLabels.verify_fix;
  if (opensTaskInPlace(item, access)) return "Open task";
  if (item.kind === "setup_step" && !isGroupedRow(item)) return setupStepActionLabel(item);
  return isGroupedRow(item)
    ? (groupedActionLabels[item.kind] ?? actionLabels[item.primaryAction])
    : recordItemLabel(item) ?? actionLabels[item.primaryAction];
}

/** A check's result with the day it was checked: "Failed · checked 3 Dec 2026". */
function CheckWhy({ item }: { item: WorkItem }) {
  return (
    <InlineRow>
      <CheckResultBadge result={item.kind === "failed_check" ? "failed" : "insufficient_evidence"} />
      <Text color="secondary">checked <DateText value={item.waitingSince ?? ""} /></Text>
    </InlineRow>
  );
}

/** Why a row needs the member: its result, health or owner, else its governing date in the group the server chose. */
export function Why({ item, asOf }: { item: QueueRow; asOf: string }) {
  switch (item.kind) {
    case "failed_check":
    case "insufficient_evidence":
      return <CheckWhy item={item} />;
    case "connector_attention":
      return <ConnectorHealthText state="degraded" reason={<>since <DateText value={item.waitingSince ?? ""} /></>} />;
    case "control_owner":
    case "risk_owner":
      return <Person person={null} />;
    default:
      break;
  }
  // A record whose owner can no longer act is waiting for an owner, whatever its date.
  if (item.primaryAction === "assign_owner") return <Person person={null} />;
  switch (item.group) {
    case "overdue":
      return <DueText date={item.dueOn} state="overdue" asOf={asOf} />;
    case "dueSoon":
      return <DueText date={item.dueOn} state="due_soon" />;
    case "upcoming":
      return <DueText date={item.dueOn} state="none" prefix="Due" />;
    case "waiting":
      return <DueText date={item.waitingSince} state="waiting" />;
    case "noDate":
      return <DueText date={null} state="none" />;
  }
}

/** Whether a row needs the member for a reason other than its date: its result, health or owner. */
function hasReason(item: WorkItem) {
  return item.kind === "failed_check" || item.kind === "insufficient_evidence" || item.kind === "connector_attention"
    || item.kind === "control_owner" || item.kind === "risk_owner" || item.primaryAction === "assign_owner";
}

/** An evidence request is answered in a drawer over the queue, so any assignee can submit without leaving it. */
export type OpenItem = (item: WorkItem) => void;

/** The view a remediation task's record opens in: its check's, its DSR's, its control's (a control review names a revision), its vendor's or a finding's. */
function taskRecordView(item: WorkItem): "evidence" | "controls" | "vendors" | "findings" | "data-subject-requests" {
  if (item.checkId) return "evidence";
  if (!item.parentId) return "findings";
  if (item.parentId.startsWith("dsr:")) return "data-subject-requests";
  return item.revision !== null ? "controls" : "vendors";
}

/**
 * The member's own task on a check, external finding, or vendor finding, or a recorded fix on one
 * that waits for their verification, is done in a drawer over the queue: it shows the check or
 * links to the finding or vendor, takes the assignee's fix (or replacement), and takes program
 * management's verification or send-back. A task without an owner opens its record view, where it
 * is reassigned. Any other task (such as a control review, which carries a non-null revision) opens
 * its record, unless the member cannot open it.
 */
function opensTaskInPlace(item: WorkItem, access: WorkspaceAccess) {
  if (item.kind !== "remediation_task" || isGroupedRow(item)) return false;
  const opensForFixFlow = Boolean(item.checkId) || !item.parentId || item.revision === null;
  if (opensForFixFlow && (item.primaryAction === "open_check" || item.primaryAction === "verify_fix")) return true;
  return lacksViewCapability(access, taskRecordView(item));
}

function opensInPlace(item: WorkItem, access: WorkspaceAccess) {
  return (item.kind === "evidence_request" && item.primaryAction === "upload_evidence" && Boolean(item.parentId)
    && !isGroupedRow(item)) || opensTaskInPlace(item, access);
}

/**
 * Kinds whose detail is a sentence a person wrote: the request's prompt, the follow-up, the exception's
 * reason. The row names the kind and the record shows the sentence, so a row stays two layers at any width.
 */
const WRITTEN_DETAIL_KINDS: ReadonlySet<WorkKind> = new Set<WorkKind>(["evidence_request", "review_follow_up", "exception_decision"]);

function ItemTitle({ item, access, onOpen, asLink }: {
  item: QueueRow;
  access: WorkspaceAccess;
  onOpen: OpenItem;
  /** Below 640 px the row's one action is its button, so the title is text. */
  asLink: boolean;
}) {
  const title = rowTitle(item);
  const label = asLink ? (
    <Link
      href={workRowHref(item, item.group, access)}
      id={workTitleId(item.rowKey)}
      onClick={opensInPlace(item, access) ? (event) => { event.preventDefault(); onOpen(item); } : undefined}
    >
      {title}
    </Link>
  ) : (
    <Text id={workTitleTextId(item.rowKey)}>{title}</Text>
  );
  const detailText = item.detail && !isGroupedRow(item) && !WRITTEN_DETAIL_KINDS.has(item.kind)
    ? checkSubjectText({ repository: item.detail, selfReported: item.selfReported })
    : null;
  const kind = <Text as="span" type="supporting" color="secondary">{kindLabels[item.kind]}</Text>;
  return (
    <ItemLines
      lead={item.kind === "connector_attention" ? <Mark kind="connector" id={item.id}>{label}</Mark> : label}
      supporting={detailText ? (
        <InlineFacts
          items={[
            kind,
            <Text key="detail" as="span" type="supporting" color="secondary" maxLines={2}>{detailText}</Text>,
          ]}
        />
      ) : kind}
    />
  );
}

function ActionButton({ item, access, onOpen, id, describedBy }: {
  item: QueueRow;
  access: WorkspaceAccess;
  onOpen: OpenItem;
  id?: string;
  /** The row's title, when the button is the row's only control and its label alone does not name the record. */
  describedBy?: string;
}) {
  const inPlace = opensInPlace(item, access);
  return (
    <Button
      id={id}
      aria-describedby={describedBy}
      label={actionLabel(item, access)}
      href={inPlace ? undefined : workRowHref(item, item.group, access)}
      onClick={inPlace ? () => onOpen(item) : undefined}
      variant="secondary"
    />
  );
}

/**
 * The rows of a work queue. At 640 px and wider each row has its title link, why it needs the
 * member, and its action; below that each row stacks its title, why and one action at full width.
 */
export function WorkTable({ rows, headingId, asOf, access, onOpen, showWhy = true }: {
  rows: QueueRow[];
  headingId: string;
  asOf: string;
  access: WorkspaceAccess;
  onOpen: OpenItem;
  showWhy?: boolean;
}) {
  const columns: TableColumn<QueueRow>[] = [
    {
      key: "item",
      header: "Item",
      width: proportional(2, { minWidth: 180 }),
      renderCell: (item: QueueRow) => <ItemTitle item={item} access={access} onOpen={onOpen} asLink />,
    },
    ...(showWhy ? [{
      key: "why",
      header: "Why",
      width: proportional(1.4, { minWidth: 180 }),
      renderCell: (item: QueueRow) => <Why item={item} asOf={asOf} />,
    }] : []),
    {
      key: "action",
      header: "Action",
      width: pixel(216),
      align: "end" as const,
      renderCell: (item: QueueRow) => <ActionButton item={item} access={access} onOpen={onOpen} />,
    },
  ];
  const narrowColumns: TableColumn<QueueRow>[] = [
    {
      key: "item",
      header: "Item",
      width: proportional(1),
      renderCell: (item: QueueRow) => (
        <TightStack>
          <ItemTitle item={item} access={access} onOpen={onOpen} asLink={false} />
          {showWhy && <Why item={item} asOf={asOf} />}
          <Actions stretchBelow="narrow">
            <ActionButton
              item={item}
              access={access}
              onOpen={onOpen}
              id={workTitleId(item.rowKey)}
              describedBy={workTitleTextId(item.rowKey)}
            />
          </Actions>
        </TightStack>
      ),
    },
  ];
  return (
    <RegisterTable
      kind="records"
      aria-labelledby={headingId}
      data={rows}
      idKey="rowKey"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/** The one line under the page title, shared by every shell that hosts this view. */
export const MY_WORK_DESCRIPTION = "Everything assigned to you, most urgent first.";

const groupTitles: Record<WorkGroupKey, string> = {
  overdue: "Overdue",
  dueSoon: "Due soon",
  upcoming: "Upcoming",
  waiting: "Waiting for you",
  noDate: "No due date",
};

/** How an empty queue names each kind of work its member can be asked for. */
const askedPhrases: Record<WorkKind, string> = {
  control_review: "control reviews",
  evidence_request: "evidence requests",
  remediation_task: "remediation tasks",
  exception_decision: "exception decisions",
  expired_exception: "expired exceptions",
  policy_acknowledgement: "policies to acknowledge",
  finding: "findings assigned to you",
  engagement: "audit engagements",
  vendor_review: "reviews of vendors you own",
  vendor_certificate: "reviews of vendors you own",
  failed_check: "failed checks",
  insufficient_evidence: "checks with insufficient evidence",
  policy_approval: "policy approvals",
  control_owner: "records without an owner",
  risk_owner: "records without an owner",
  connector_attention: "connections that need attention",
  risk_acceptance_decision: "risk acceptances to decide",
  risk_acceptance_review: "risk acceptances due for review",
  risk_owner_acceptance: "residual risks to accept",
  management_review: "management reviews",
  internal_audit: "internal audits",
  corrective_action: "corrective actions",
  review_follow_up: "auditor follow-ups",
  setup_evidence: "required evidence",
  setup_policy: "required policies",
  setup_step: "setup steps",
  processing_activity: "processing activities",
  data_subject_request: "data subject requests",
  vulnerability: "vulnerabilities",
  change_record: "change records",
  security_incident: "security incidents",
  incident_follow_up: "incident follow-ups",
};

/** Who sends an external member their work, said after what arrives in an empty queue. */
const askedBy: Partial<Record<WorkspaceAccess["role"], string>> = {
  reviewer: "An operator of this workspace invites you to an audit.",
  tester: "An operator of this workspace assigns them to you.",
  participant: "Your compliance team assigns them.",
};

const askedList = new Intl.ListFormat("en-GB", { type: "conjunction" });

/** What an empty queue says will appear in it: the kinds of work the API asks this member for, and who sends it. */
export function askedDescription(asked: readonly WorkKind[], role: WorkspaceAccess["role"]): string | undefined {
  const phrases = [...new Set(asked.map((kind) => askedPhrases[kind]))];
  if (phrases.length === 0) return undefined;
  const list = askedList.format(phrases);
  const sender = askedBy[role];
  return `${list.charAt(0).toUpperCase()}${list.slice(1)} appear here.${sender ? ` ${sender}` : ""}`;
}

function WorkGroupSection({ groupKey, group, dueSoonDays, asOf, access, more, onMore, onOpen }: {
  groupKey: WorkGroupKey;
  group: WorkGroup;
  dueSoonDays: number | null;
  asOf: string;
  access: WorkspaceAccess;
  more: MoreStatus[WorkGroupKey];
  onMore: (key: WorkGroupKey, cursor: string) => void;
  onOpen: OpenItem;
}) {
  const headingId = `my-work-${groupKey}`;
  const cursor = group.nextCursor;
  const rows = queueRows(group.items, groupKey);
  return (
    <Region
      title={groupTitles[groupKey]}
      headingId={headingId}
      meta={group.items.length < group.total
        ? `Showing ${group.items.length} of ${group.total}`
        : `${group.total} ${group.total === 1 ? "item" : "items"}`}
      description={groupKey === "dueSoon" && dueSoonDays !== null
        ? `Due within ${dueSoonDays} ${dueSoonDays === 1 ? "day" : "days"}`
        : undefined}
      actions={cursor && more !== "error" && (
        <Button
          label="Show more"
          variant="secondary"
          isLoading={more === "loading"}
          onClick={() => onMore(groupKey, cursor)}
        />
      )}
    >
      <WorkTable rows={rows} headingId={headingId} asOf={asOf} access={access} onOpen={onOpen} showWhy={groupKey !== "noDate" || rows.some(hasReason)} />
      {more === "error" && (
        <Banner
          status="warning"
          role="status"
          title="More items could not be loaded"
          endContent={cursor && <Button label="Retry" onClick={() => onMore(groupKey, cursor)} />}
        />
      )}
    </Region>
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
    return (
      <Page type="overview">
        <Banner status="warning" role="alert" title="My work is not available in this workspace" />
      </Page>
    );
  }
  if (!data) {
    return status === "error" ? (
      <Page type="overview">
        <Banner
          status="error"
          role="alert"
          title="Could not load your work"
          endContent={<Button label="Retry" onClick={retry} />}
        />
      </Page>
    ) : (
      <WorkspacePending view="my-work" />
    );
  }

  const total = workTotal(data.groups);
  const nextStep = emptyNextSteps[access.role];
  const refreshBanner = status === "error" && loadedAt ? (
    <Banner
      status="warning"
      role="status"
      title="Your work could not be refreshed"
      description={<>Showing results loaded at <DateText value={loadedAt} withTime />.</>}
      endContent={<Button label="Retry" onClick={retry} />}
    />
  ) : null;
  const summaryLine = total > 0 ? (
    <Text type="supporting" color="secondary" hasTabularNumbers>
      {total} {total === 1 ? "item" : "items"} · As of <DateText value={data.asOf} withTime />
    </Text>
  ) : null;
  const notice = refreshBanner || summaryLine ? (
    <>
      {refreshBanner}
      {summaryLine}
    </>
  ) : undefined;
  const overlays = (
    <>
      <OverlayPresence value={opened?.kind === "remediation_task" ? opened : null}>
        {(activeItem) => (
          <RemediationTaskDrawer
            access={access}
            taskId={activeItem.id}
            onClose={() => setOpened(undefined)}
            onAccessError={onAccessError}
            onFixed={(message) => { setOpened(undefined); toast.done(message); retry(); }}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={opened?.kind === "evidence_request" && opened.parentId ? { id: opened.id, parentId: opened.parentId } : null}>
        {(activeItem) => (
          <RequestSubmissionDrawer
            access={access}
            controlId={activeItem.parentId}
            requestId={activeItem.id}
            onClose={() => setOpened(undefined)}
            onAccessError={onAccessError}
            onSubmitted={(message) => { setOpened(undefined); toast.done(message); retry(); }}
          />
        )}
      </OverlayPresence>
    </>
  );
  return (
    <Page type="overview" notice={notice} overlays={overlays}>
      {total === 0 ? (
        <EmptyState
          title="Nothing is assigned to you"
          description={askedDescription(data.asked, access.role)}
          headingLevel={2}
          actions={nextStep && <Link href={views[nextStep.view].href} hasUnderline>{nextStep.label}</Link>}
        />
      ) : (
        workGroupKeys
          .filter((key) => data.groups[key].total > 0)
          .map((key) => (
            <WorkGroupSection
              key={key}
              groupKey={key}
              group={data.groups[key]}
              dueSoonDays={data.dueSoonDays}
              asOf={data.asOf}
              access={access}
              more={more[key]}
              onMore={loadMore}
              onOpen={open}
            />
          ))
      )}
    </Page>
  );
}
