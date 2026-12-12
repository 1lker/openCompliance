import { Link } from "@astryxdesign/core/Link";
import {
  proportional,
  useTableSelection,
  useTableSelectionState,
  type TableColumn,
  type TablePlugin,
} from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useCallback, useMemo, type ReactNode, type Ref } from "react";
import type { WorkspaceAccess } from "../api";
import { checkSubjectText } from "../evidence/CheckSourceFacts";
import { DateText } from "../ui/DateText";
import {
  InlineFacts,
  ItemLines,
  RegisterTable,
} from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { Person } from "../ui/Person";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { DueText } from "../ui/status/DueText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import {
  isBulkSelectable,
  isGroupedRow,
  workItemKey,
  workRowHref,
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

/** A row that stands for every item of its kind in its group, by the kinds the server groups. */
const groupedTitles: Partial<Record<WorkKind, (count: number) => string>> = {
  control_review: (count) => `Review ${count} controls`,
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

/**
 * The nouns of a row's reason, one fact each, for the supporting line. The status mark (a check's result,
 * a connector's health, an overdue or due soon date) leads the line so it starts at one x down a group; the
 * facts that follow the kind are a missing owner or the governing date.
 */
function whyFacts({ item, asOf, showOwner, showDate }: {
  item: QueueRow;
  asOf: string;
  showOwner: boolean;
  showDate: boolean;
}): { status: ReactNode[]; rest: ReactNode[] } {
  switch (item.kind) {
    case "failed_check":
    case "insufficient_evidence":
      return {
        status: [<CheckResultBadge key="result" result={item.kind === "failed_check" ? "failed" : "insufficient_evidence"} />],
        rest: [<Text key="checked" type="supporting" color="secondary">checked <DateText value={item.waitingSince ?? ""} /></Text>],
      };
    case "connector_attention":
      return {
        status: [
          <ConnectorHealthText
            key="health"
            state="degraded"
            size="supporting"
            reason={<>since <DateText value={item.waitingSince ?? ""} /></>}
          />,
        ],
        rest: [],
      };
    case "control_owner":
    case "risk_owner":
      if (!showOwner) return { status: [], rest: [<Person key="owner" person={null} size="supporting" />] };
      break;
    default:
      break;
  }
  // When no owner is named beside the row, a record whose owner can no longer act shows "No owner" here.
  if (!showOwner && item.primaryAction === "assign_owner") {
    return { status: [], rest: [<Person key="owner" person={null} size="supporting" />] };
  }
  // A finding whose remediation owner may not open its task waits on the members who may, naming that owner.
  if (!showOwner && namesOtherOwner(item)) {
    return { status: [], rest: [<Person key="owner" person={item.owner ?? null} secondary="Owner" size="supporting" />] };
  }
  if (!showDate) return { status: [], rest: [] };
  switch (item.group) {
    case "overdue":
      return { status: [<DueText key="due" date={item.dueOn} state="overdue" asOf={asOf} size="supporting" />], rest: [] };
    case "dueSoon":
      return { status: [<DueText key="due" date={item.dueOn} state="due_soon" size="supporting" />], rest: [] };
    case "upcoming":
      return {
        status: [],
        rest: [<DueText key="due" date={item.dueOn} state="none" prefix={isGroupedRow(item) ? "Next due" : "Due"} size="supporting" />],
      };
    case "waiting":
      return { status: [], rest: [<DueText key="due" date={item.waitingSince} state="waiting" size="supporting" />] };
    case "noDate":
      return { status: [], rest: [<DueText key="due" date={null} state="none" size="supporting" />] };
  }
}

/** A remediation to assign that waits on this member because its owner may not open the task. */
function namesOtherOwner(item: WorkItem): boolean {
  return item.primaryAction === "assign_remediation" && item.ownerActive === false;
}

/** Owner of a row in the "everyone" and "no owner" scopes; workspace-wide triage items carry no owner slot. */
function OwnerCell({ item }: { item: WorkItem }) {
  return (
    <>
      <VisuallyHidden>Owner </VisuallyHidden>
      {item.owner !== undefined && item.owner !== null ? (
        <Person person={item.owner} operator={item.ownerActive ?? undefined} inline size="supporting" />
      ) : item.ownerActive === false ? (
        <Person person={null} inline size="supporting" />
      ) : (
        <Text type="supporting" color="secondary">Workspace</Text>
      )}
    </>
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

function ItemTitle({ item, access, onOpen, isCurrent, asOf, showOwner, showDate }: {
  item: QueueRow;
  access: WorkspaceAccess;
  onOpen: OpenItem;
  isCurrent: boolean;
  asOf: string;
  showOwner: boolean;
  showDate: boolean;
}) {
  const title = rowTitle(item);
  const opensDirectTask = opensTaskInPlace(item, access);
  const peekable = isPeekableWorkItem(item, access);
  const label = (
    <Link
      href={workRowHref(item, item.group, access)}
      id={workTitleId(item.rowKey)}
      color="inherit"
      aria-current={isCurrent ? "true" : undefined}
      onClick={opensDirectTask || peekable ? (event) => {
        if (!isPlainLinkClick(event)) return;
        event.preventDefault();
        onOpen(item, opensDirectTask ? "action" : "peek");
      } : undefined}
    >
      {title}
    </Link>
  );
  const detailText = item.detail && !isGroupedRow(item) && !WRITTEN_DETAIL_KINDS.has(item.kind)
    ? checkSubjectText({ repository: item.detail, selfReported: item.selfReported })
    : null;
  // One meta line: the status when the row has one, then what it is, when it is due, whose it is, and the subject it concerns.
  const why = whyFacts({ item, asOf, showOwner, showDate });
  const facts: ReactNode[] = [
    ...why.status,
    <Text key="kind" as="span" type="supporting" color="secondary">{kindLabels[item.kind]}</Text>,
    ...why.rest,
    showOwner ? <OwnerCell key="owner" item={item} /> : null,
    detailText
      ? <Text key="detail" as="span" type="supporting" color="secondary" maxLines={2}>{detailText}</Text>
      : null,
  ];
  return (
    <ItemLines
      lead={item.kind === "connector_attention" ? <Mark kind="connector" id={item.id}>{label}</Mark> : label}
      supporting={<InlineFacts items={facts} />}
    />
  );
}

const EMPTY_SELECTION = new Set<string>();

const ITEM_COLUMN_KEY = "item";

/**
 * A group with nothing to select keeps the selection column, so its items start where the items of the
 * other groups do, but its header offers no select-all that would select nothing.
 */
const withoutSelectAll: TablePlugin<QueueRow> = {
  rowModel: "flat",
  transformColumns: (columns) => columns.map((column) => (
    column.key === ITEM_COLUMN_KEY ? column : { ...column, header: <VisuallyHidden>Selection</VisuallyHidden> }
  )),
};

/**
 * The rows of a work queue. Clicking a row opens its peek (whose footer holds `Open full record`
 * and `Upload evidence`) or direct record/drawer; modified clicks on the row title or whitespace
 * open the record in a new tab/window. Below 640 px each row stacks its title, owner, and why.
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
  hasSelectionColumn,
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
  /** Whether the table carries the selection column. A queue that lists several groups sets it for all of them, so each item column starts at the same place; by default a table has it when one of its rows can be selected. */
  hasSelectionColumn?: boolean;
  pagination?: ReactNode;
  tableRef?: Ref<HTMLTableElement>;
  isBusy?: boolean;
}) {
  const hasSelectableRows = Boolean(onSelectedKeysChange) && (hasSelectionColumn ?? rows.some(isBulkSelectable));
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
  const hasSelectableItems = rows.some(isBulkSelectable);
  const plugins = useMemo(
    () => (hasSelectableRows ? { selection, ...(hasSelectableItems ? {} : { withoutSelectAll }) } : undefined),
    [hasSelectableRows, hasSelectableItems, selection],
  );

  const columns: TableColumn<QueueRow>[] = [
    {
      key: ITEM_COLUMN_KEY,
      header: "Item",
      width: proportional(1),
      renderCell: (item: QueueRow) => (
        <ItemTitle
          item={item}
          access={access}
          onOpen={onOpen}
          isCurrent={activePeekKey !== null && item.rowKey === activePeekKey}
          asOf={asOf}
          showOwner={showOwner}
          showDate={showWhy}
        />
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
      plugins={plugins}
      pagination={pagination}
    />
  );
}
