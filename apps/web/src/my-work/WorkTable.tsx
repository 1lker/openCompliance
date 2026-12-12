import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import {
  pixel,
  proportional,
  useTableSelection,
  useTableSelectionState,
  type TableColumn,
} from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useMemo, type ReactNode, type Ref } from "react";
import type { WorkspaceAccess } from "../api";
import { checkSubjectText } from "../evidence/CheckSourceFacts";
import { DateText } from "../ui/DateText";
import {
  Actions,
  InlineFacts,
  ItemLines,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { Person } from "../ui/Person";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { DueText } from "../ui/status/DueText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import {
  isBulkSelectable,
  isGroupedRow,
  workItemKey,
  workRowHref,
  type WorkAction,
  type WorkGroupKey,
  type WorkItem,
  type WorkKind,
} from "./transport";
import { workTitleId } from "./useMyWork";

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
  record_retest: "Record retest",
  assign_remediation: "Assign remediation",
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

/** A row that stands for every item of its kind in its group, by the kinds the server groups. */
const groupedTitles: Partial<Record<WorkKind, (count: number) => string>> = {
  control_review: (count) => `Review ${count} controls`,
};

const groupedActionLabels: Partial<Record<WorkKind, string>> = {
  control_review: "Review controls",
};

/** One row of a queue, with the group the server placed it in. */
export type QueueRow = WorkItem & { rowKey: string; group: WorkGroupKey };

/** How a queue row opens: read-only record peek over the list, or direct transient form drawer. */
export type OpenMode = "peek" | "action";

/** Opens a queue row in place — either in a read-only peek (`"peek"`) or its direct form drawer (`"action"`). */
export type OpenItem = (item: WorkItem, mode?: OpenMode) => void;

export function queueRows(items: readonly WorkItem[], group: WorkGroupKey): QueueRow[] {
  return items.map((item) => ({ ...item, rowKey: workItemKey(item), group }));
}

export function rowTitle(item: WorkItem): string {
  return isGroupedRow(item) ? (groupedTitles[item.kind]?.(item.count) ?? item.title) : item.title;
}

function workTitleTextId(rowKey: string): string {
  return `${workTitleId(rowKey)}-text`;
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

/** The view a remediation task's record opens in: its check's, its DSR's, its control's (a control review names a revision), its vendor's or a finding's. */
function taskRecordView(item: WorkItem): "evidence" | "controls" | "vendors" | "findings" | "data-subject-requests" {
  if (item.checkId) return "evidence";
  if (!item.parentId) return "findings";
  if (item.parentId.startsWith("dsr:")) return "data-subject-requests";
  return item.revision !== null ? "controls" : "vendors";
}

/**
 * The member's own task on a check, external finding, or vendor finding, or a recorded fix on one
 * that waits for their verification, is done in a drawer over the queue. A task without an owner
 * opens its record view, where it is reassigned. Any other task opens its record, unless the
 * member cannot open it.
 */
export function opensTaskInPlace(item: WorkItem, access: WorkspaceAccess): boolean {
  if (item.kind !== "remediation_task" || isGroupedRow(item)) return false;
  const opensForFixFlow = Boolean(item.checkId) || !item.parentId || item.revision === null;
  if (opensForFixFlow && (item.primaryAction === "open_check" || item.primaryAction === "verify_fix")) return true;
  return lacksViewCapability(access, taskRecordView(item));
}

/**
 * True when a work-list row has a full record peek (`ControlPeek`, `CheckPeek`, or
 * `EvidenceRequestPeek`) that opens over the list via `?peek=`. All other rows open directly on
 * their target record instead of a sparse summary peek.
 */
export function hasWorkItemPeek(item: WorkItem): boolean {
  if (item.kind === "control_review" || item.kind === "control_owner") return true;
  if (item.kind === "setup_evidence" || item.kind === "evidence_request") return Boolean(item.parentId);
  return (
    (item.kind === "failed_check"
      || item.kind === "insufficient_evidence"
      || item.kind === "exception_decision"
      || item.kind === "expired_exception"
      || item.kind === "review_follow_up")
    && Boolean(item.checkId)
  );
}

/**
 * True when a work-list row represents one record that opens in a read-only side peek (`?peek=`)
 * over the list. Grouped rows, setup steps, remediation tasks handled directly in the transient
 * `RemediationTaskDrawer` form, and kinds without a full record peek are excluded.
 */
export function isPeekableWorkItem(item: WorkItem, access: WorkspaceAccess): boolean {
  return !isGroupedRow(item) && !opensTaskInPlace(item, access) && hasWorkItemPeek(item);
}

export function opensInPlace(item: WorkItem, access: WorkspaceAccess): boolean {
  const ownEvidenceRequest =
    item.kind === "evidence_request"
    && item.primaryAction === "upload_evidence"
    && Boolean(item.parentId)
    && !isGroupedRow(item)
    && (item.owner === undefined || item.owner === null || item.owner.id === access.memberId);
  return ownEvidenceRequest || opensTaskInPlace(item, access);
}

function actionLabel(item: WorkItem, access: WorkspaceAccess): string {
  if (item.primaryAction === "verify_fix") return actionLabels.verify_fix;
  if (opensTaskInPlace(item, access)) return "Open task";
  if (item.kind === "setup_step" && !isGroupedRow(item)) return setupStepActionLabel(item);
  if (!isGroupedRow(item)) {
    if (
      item.kind === "policy_acknowledgement"
      && (isRoleRestricted(access, "assigned-policies")
        || (item.owner != null && item.owner.id !== access.memberId))
    ) {
      return "Open policy";
    }
    if (
      item.kind === "evidence_request"
      && item.primaryAction === "upload_evidence"
      && item.owner != null
      && item.owner.id !== access.memberId
    ) {
      return "Open request";
    }
    if (
      item.kind === "finding"
      && (item.primaryAction === "record_report" || item.primaryAction === "record_retest")
      && item.owner != null
      && item.owner.id !== access.memberId
    ) {
      return "Open finding";
    }
  }
  return isGroupedRow(item)
    ? (groupedActionLabels[item.kind] ?? actionLabels[item.primaryAction])
    : recordItemLabel(item) ?? actionLabels[item.primaryAction];
}

/** A check's result with the day it was checked: "Failed · checked 3 Dec 2026". */
function CheckWhy({ item }: { item: WorkItem }) {
  return (
    <InlineFacts
      tone="body"
      items={[
        <CheckResultBadge key="result" result={item.kind === "failed_check" ? "failed" : "insufficient_evidence"} />,
        <Text key="checked" color="secondary">checked <DateText value={item.waitingSince ?? ""} /></Text>,
      ]}
    />
  );
}

/**
 * Why a row needs attention: its result, health, or missing owner (when no Owner column is shown),
 * else its governing date in the group the server chose.
 */
export function Why({ item, asOf, showOwner = false }: {
  item: QueueRow;
  asOf: string;
  showOwner?: boolean;
}) {
  switch (item.kind) {
    case "failed_check":
    case "insufficient_evidence":
      return <CheckWhy item={item} />;
    case "connector_attention":
      return <ConnectorHealthText state="degraded" reason={<>since <DateText value={item.waitingSince ?? ""} /></>} />;
    case "control_owner":
    case "risk_owner":
      if (!showOwner) return <Person person={null} />;
      break;
    default:
      break;
  }
  // When no Owner column is present, a record whose owner can no longer act shows "No owner" here.
  if (!showOwner && item.primaryAction === "assign_owner") return <Person person={null} />;
  // A finding whose remediation owner may not open its task waits on the members who may, naming that owner.
  if (!showOwner && namesOtherOwner(item)) return <Person person={item.owner ?? null} secondary="Owner" />;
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

/** Whether a row needs attention for a reason other than its date (result, health, or owner when no Owner column is shown). */
export function hasReason(item: WorkItem, showOwner = false): boolean {
  if (item.kind === "failed_check" || item.kind === "insufficient_evidence" || item.kind === "connector_attention") {
    return true;
  }
  if (showOwner) return false;
  return item.kind === "control_owner" || item.kind === "risk_owner" || item.primaryAction === "assign_owner"
    || namesOtherOwner(item);
}

/** A remediation to assign that waits on this member because its owner may not open the task. */
function namesOtherOwner(item: WorkItem): boolean {
  return item.primaryAction === "assign_remediation" && item.ownerActive === false;
}

/** Owner cell shown in "everyone" and "no owner" scopes; workspace-wide triage items carry no owner slot. */
function OwnerCell({ item, inline = false, size = "body" }: {
  item: WorkItem;
  inline?: boolean;
  size?: "body" | "supporting";
}) {
  if (item.owner !== undefined && item.owner !== null) {
    return <Person person={item.owner} operator={item.ownerActive ?? undefined} inline={inline} size={size} />;
  }
  if (item.ownerActive === false) {
    return <Person person={null} inline={inline} size={size} />;
  }
  return (
    <Text type={size === "supporting" ? "supporting" : undefined} color="secondary">
      Workspace
    </Text>
  );
}

/**
 * Kinds whose detail is a sentence a person wrote: the request's prompt, the follow-up, the exception's
 * reason. The row names the kind and the record shows the sentence, so a row stays two layers at any width.
 */
const WRITTEN_DETAIL_KINDS: ReadonlySet<WorkKind> = new Set<WorkKind>([
  "evidence_request",
  "review_follow_up",
  "exception_decision",
]);

function ItemTitle({ item, access, onOpen, asLink, isCurrent, notSelectableReason }: {
  item: QueueRow;
  access: WorkspaceAccess;
  onOpen: OpenItem;
  /** Below 640 px the row's one action is its button, so the title is text. */
  asLink: boolean;
  isCurrent: boolean;
  notSelectableReason?: string;
}) {
  const title = rowTitle(item);
  const opensDirectTask = opensTaskInPlace(item, access);
  const peekable = isPeekableWorkItem(item, access);
  const label = asLink ? (
    <Link
      href={workRowHref(item, item.group, access)}
      id={workTitleId(item.rowKey)}
      aria-current={isCurrent ? "true" : undefined}
      onClick={opensDirectTask || peekable ? (event) => {
        if (!isPlainLinkClick(event)) return;
        event.preventDefault();
        onOpen(item, opensDirectTask ? "action" : "peek");
      } : undefined}
    >
      {title}
    </Link>
  ) : (
    <Text id={workTitleTextId(item.rowKey)}>{title}</Text>
  );
  const detailText = item.detail && !isGroupedRow(item) && !WRITTEN_DETAIL_KINDS.has(item.kind)
    ? checkSubjectText({ repository: item.detail, selfReported: item.selfReported })
    : null;
  const kindNode = <Text key="kind" as="span" type="supporting" color="secondary">{kindLabels[item.kind]}</Text>;
  const extraFacts: ReactNode[] = [];
  if (notSelectableReason) {
    extraFacts.push(
      <Text key="not-selectable" as="span" type="supporting" color="secondary">{notSelectableReason}</Text>,
    );
  }
  if (detailText) {
    extraFacts.push(
      <Text key="detail" as="span" type="supporting" color="secondary" maxLines={2}>{detailText}</Text>,
    );
  }
  return (
    <ItemLines
      lead={item.kind === "connector_attention" ? <Mark kind="connector" id={item.id}>{label}</Mark> : label}
      supporting={extraFacts.length > 0 ? <InlineFacts items={[kindNode, ...extraFacts]} /> : kindNode}
    />
  );
}

function ActionButton({ item, access, onOpen, id, describedBy, isCurrent }: {
  item: QueueRow;
  access: WorkspaceAccess;
  onOpen: OpenItem;
  id?: string;
  /** The row's title, when the button is the row's only control and its label alone does not name the record. */
  describedBy?: string;
  isCurrent?: boolean;
}) {
  const inPlace = opensInPlace(item, access);
  return (
    <Button
      id={id}
      aria-describedby={describedBy}
      aria-current={isCurrent ? "true" : undefined}
      label={actionLabel(item, access)}
      href={inPlace ? undefined : workRowHref(item, item.group, access)}
      onClick={inPlace ? () => onOpen(item, "action") : undefined}
      variant="secondary"
    />
  );
}

const EMPTY_SELECTION = new Set<string>();

/**
 * The rows of a work queue. At 640 px and wider each row has its title link, optional owner, why it
 * needs attention, and its action; below that each row stacks its title, owner, why and one action
 * at full width.
 */
export function WorkTable({
  rows,
  headingId,
  asOf,
  access,
  onOpen,
  activePeekKey = null,
  showWhy = true,
  showOwner = false,
  selectedKeys,
  onSelectedKeysChange,
  pagination,
  tableRef,
  isBusy,
}: {
  rows: QueueRow[];
  headingId: string;
  asOf: string;
  access: WorkspaceAccess;
  onOpen: OpenItem;
  activePeekKey?: string | null;
  showWhy?: boolean;
  showOwner?: boolean;
  selectedKeys?: Set<string>;
  onSelectedKeysChange?: (updater: Set<string> | ((previous: Set<string>) => Set<string>)) => void;
  pagination?: ReactNode;
  tableRef?: Ref<HTMLTableElement>;
  isBusy?: boolean;
}) {
  const hasSelectableRows = Boolean(onSelectedKeysChange) && rows.some(isBulkSelectable);
  const groupRowKeys = useMemo(() => new Set(rows.map((row) => row.rowKey)), [rows]);
  const groupSelectedKeys = useMemo(() => {
    if (!selectedKeys || selectedKeys.size === 0) return EMPTY_SELECTION;
    const subset = new Set<string>();
    for (const key of selectedKeys) {
      if (groupRowKeys.has(key)) subset.add(key);
    }
    return subset;
  }, [selectedKeys, groupRowKeys]);

  const setGroupSelectedKeys = useCallback(
    (updater: Set<string> | ((previous: Set<string>) => Set<string>)) => {
      if (!onSelectedKeysChange) return;
      onSelectedKeysChange((previous) => {
        const previousSubset = new Set<string>();
        for (const key of previous) {
          if (groupRowKeys.has(key)) previousSubset.add(key);
        }
        const nextSubset = typeof updater === "function" ? updater(previousSubset) : updater;
        const merged = new Set<string>();
        for (const key of previous) {
          if (!groupRowKeys.has(key)) merged.add(key);
        }
        for (const key of nextSubset) {
          merged.add(key);
        }
        return merged;
      });
    },
    [groupRowKeys, onSelectedKeysChange],
  );

  const { selectionConfig } = useTableSelectionState({
    data: rows,
    idKey: "rowKey",
    getIsItemSelectable: isBulkSelectable,
    selectedKeys: groupSelectedKeys,
    setSelectedKeys: setGroupSelectedKeys,
  });
  const selection = useTableSelection({
    ...selectionConfig,
    getRowLabel: (item) => rowTitle(item),
    hasRowHighlight: false,
  });
  const plugins = useMemo(
    () => (hasSelectableRows ? { selection } : undefined),
    [hasSelectableRows, selection],
  );

  const columns: TableColumn<QueueRow>[] = [
    {
      key: "item",
      header: "Item",
      width: showOwner ? proportional(2, { minWidth: 150 }) : proportional(2, { minWidth: 180 }),
      renderCell: (item: QueueRow) => (
        <ItemTitle
          item={item}
          access={access}
          onOpen={onOpen}
          asLink
          isCurrent={activePeekKey !== null && item.rowKey === activePeekKey}
          notSelectableReason={hasSelectableRows && !isBulkSelectable(item) ? "Update on record" : undefined}
        />
      ),
    },
    ...(showOwner ? [{
      key: "owner",
      header: "Owner",
      width: proportional(1.1, { minWidth: 120 }),
      renderCell: (item: QueueRow) => <OwnerCell item={item} />,
    }] : []),
    ...(showWhy ? [{
      key: "why",
      header: "Why",
      width: showOwner
        ? proportional(1.7, { minWidth: CHECK_RESULT_COLUMN_WIDTH })
        : proportional(1.4, { minWidth: CHECK_RESULT_COLUMN_WIDTH }),
      renderCell: (item: QueueRow) => <Why item={item} asOf={asOf} showOwner={showOwner} />,
    }] : []),
    {
      key: "action",
      header: "Action",
      width: pixel(CHECK_RESULT_COLUMN_WIDTH),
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
          <ItemTitle
            item={item}
            access={access}
            onOpen={onOpen}
            asLink={false}
            isCurrent={false}
            notSelectableReason={hasSelectableRows && !isBulkSelectable(item) ? "Update on record" : undefined}
          />
          {showOwner && <OwnerCell item={item} inline size="supporting" />}
          {showWhy && <Why item={item} asOf={asOf} showOwner={showOwner} />}
          <Actions stretchBelow="narrow">
            <ActionButton
              item={item}
              access={access}
              onOpen={onOpen}
              isCurrent={activePeekKey !== null && item.rowKey === activePeekKey}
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
      aria-busy={isBusy}
      tableRef={tableRef}
      data={rows}
      idKey="rowKey"
      columns={columns}
      narrowColumns={narrowColumns}
      plugins={plugins}
      pagination={pagination}
    />
  );
}
