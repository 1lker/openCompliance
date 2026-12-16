import { Text } from "@astryxdesign/core/Text";
import { useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { checkSubjectText } from "../evidence/CheckSourceFacts";
import { i18n } from "../i18n";
import { DateText } from "../ui/DateText";
import { InlineFacts, ListRow, Rows, UrgencyText } from "../ui/layout";
import { formatLateness } from "../ui/format";
import { Mark } from "../ui/marks/Mark";
import { NO_OWNER_LABEL, Person, personFact } from "../ui/Person";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { DueText } from "../ui/status/DueText";
import { WorkList, WorkListRow } from "../ui/MyWorkLayout";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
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
import { providerDisplay } from "../connectors/providerDisplay";
import { isRoleRestricted } from "../workspace-session/selectors";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { FailedChecksPeek } from "./FailedChecksPeek";
import { useCheckAccounts, workTitleId } from "./useMyWork";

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
  get vendor_agreement_renewal() { return i18n.t("myWork.vendorAgreementRenewal"); },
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
  policy_acknowledgements_overdue: "Overdue acknowledgements",
  policy_acknowledgement_renewal: "Acknowledgement renewal",
  training: "Training",
  mention: "Mention",
  ad_hoc_task: "Task",
};

const participantSteps: Partial<Record<WorkAction, string>> = {
  acknowledge_policy: "Read and acknowledge",
  complete_training: "Complete training",
  complete_task: "Complete task",
  upload_evidence: "Upload evidence",
};

/**
 * The step an external finding asks for, named as the finding's own button names it: its kind alone does not say
 * whether the tester owes the original report or a retest, or the program a remediation task.
 */
const FINDING_STEPS: Partial<Record<WorkAction, string>> = {
  record_report: "Record original report",
  record_retest: "Record retest",
  assign_remediation: "Assign remediation",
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
  if (opensFindingAssignment(item, access)) return true;
  if (item.kind !== "remediation_task" || isGroupedRow(item)) return false;
  const opensForFixFlow = Boolean(item.checkId) || !item.parentId || item.revision === null;
  if (opensForFixFlow && (item.primaryAction === "open_check" || item.primaryAction === "verify_fix")) return true;
  return lacksViewCapability(access, taskRecordView(item));
}

/**
 * A confirmed external finding that waits for its remediation task opens the Assign remediation drawer over the
 * queue, for a member who may assign one; anyone else opens the finding.
 */
export function opensFindingAssignment(item: WorkItem, access: WorkspaceAccess): boolean {
  return item.kind === "finding"
    && item.primaryAction === "assign_remediation"
    && access.role === "operator"
    && reachesSection(access, "assignRemediation");
}

/**
 * True when a work-list row has a full record peek (`ControlPeek`, `CheckPeek`, or
 * `EvidenceRequestPeek`) that opens over the list via `?peek=`. All other rows open directly on
 * their target record instead of a sparse summary peek.
 */
export function hasWorkItemPeek(item: WorkItem): boolean {
  if (item.kind === "control_review" || item.kind === "control_owner") return true;
  if (item.kind === "setup_evidence" || item.kind === "evidence_request") return Boolean(item.parentId);
  if (item.kind === "training" || item.kind === "ad_hoc_task") return true;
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
export function isPeekableWorkItem(item: WorkItem, access: WorkspaceAccess, inMyWork = false): boolean {
  if (item.kind === "data_subject_request" || item.kind === "management_review") {
    const view = item.kind === "data_subject_request" ? "data-subject-requests" : "internal-audits";
    return inMyWork && !isGroupedRow(item) && !isRoleRestricted(access, view);
  }
  return !isGroupedRow(item) && !opensTaskInPlace(item, access) && hasWorkItemPeek(item);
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
    default:
      break;
  }
  // When no Owner column is present, a record whose owner can no longer act shows "No owner" here.
  if (!showOwner && needsOwner(item)) return <Person person={null} />;
  // A finding whose remediation owner may not open its task waits on the members who may, naming that owner.
  if (!showOwner && namesOtherOwner(item)) return <Person person={item.owner ?? null} markers="Owner" />;
  switch (item.group) {
    case "overdue":
      return <DueText date={item.dueOn} state="overdue" asOf={asOf} />;
    case "dueToday":
      return <DueText date={item.dueOn} state="due_today" />;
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
  return needsOwner(item) || namesOtherOwner(item);
}

function needsOwner(item: WorkItem): boolean {
  return item.kind === "control_owner" || item.kind === "risk_owner" || item.primaryAction === "assign_owner";
}

/** A remediation to assign that waits on this member because its owner may not open the task. */
function namesOtherOwner(item: WorkItem): boolean {
  return item.primaryAction === "assign_remediation" && item.ownerActive === false;
}

/** The owner as one plain fact on the meta line, with the status `Person` would show ("left the workspace"). */
function ownerFact(item: WorkItem): string {
  if (item.owner !== undefined && item.owner !== null) return personFact(item.owner, [], item.ownerActive ?? undefined);
  return item.ownerActive === false ? NO_OWNER_LABEL : "Workspace";
}

/**
 * Kinds whose detail is a sentence a person wrote: the request's prompt, the follow-up, the exception's
 * reason, the finding's scope. The row names the kind and the record shows the sentence, so a row stays two layers at any width.
 */
const WRITTEN_DETAIL_KINDS: ReadonlySet<WorkKind> = new Set<WorkKind>([
  "evidence_request",
  "review_follow_up",
  "exception_decision",
  "finding",
]);

/**
 * The end of a row on Home, where the group's heading already says why the row is there: one short phrase of how late
 * or near it is ("10 days late" in the danger ink, "Today"), or since when it has waited, and no badge that repeats the
 * group's name. A state that names a person (no owner) stays, since the group does not say it.
 */
function homeRowEnd(item: QueueRow, asOf: string, showOwner: boolean): { status?: ReactNode; date?: ReactNode } {
  // A check's or a connection's date is its latest run or health event, so it reads as when it was checked.
  if (item.kind === "failed_check" || item.kind === "insufficient_evidence" || item.kind === "connector_attention") {
    return item.waitingSince ? { status: <UrgencyText>Checked <DateText value={item.waitingSince} /></UrgencyText> } : {};
  }
  // A state that names a person (no owner) keeps the date its group sorts by, as My work shows it.
  if (hasReason(item, showOwner)) return { status: <Why item={item} asOf={asOf} showOwner={showOwner} />, date: groupDate(item, asOf) };
  const due = item.dueOn ? <>Due <DateText value={item.dueOn} /></> : undefined;
  switch (item.group) {
    case "overdue": {
      const late = item.dueOn ? formatLateness(item.dueOn, asOf) : null;
      return { status: <UrgencyText tone="danger">{late ?? "Overdue"}</UrgencyText>, date: due };
    }
    case "dueToday":
      return { status: <UrgencyText tone="attention">Today</UrgencyText>, date: due };
    case "dueSoon":
    case "upcoming":
      return due ? { status: <UrgencyText>{due}</UrgencyText> } : {};
    case "waiting":
      return item.waitingSince ? { status: <UrgencyText>Waiting since <DateText value={item.waitingSince} /></UrgencyText> } : {};
    case "noDate":
      return {};
  }
}

/** The date a row's group is sorted by, as the row's meta line shows it. */
function groupDate(item: QueueRow, asOf: string): ReactNode {
  switch (item.group) {
    case "overdue":
      return item.dueOn
        ? <InlineFacts items={[<>Due <DateText value={item.dueOn} /></>, formatLateness(item.dueOn, asOf)]} />
        : undefined;
    case "dueToday":
      return <DueText date={item.dueOn} state="due_today" />;
    case "dueSoon":
    case "upcoming":
      return item.dueOn ? <>Due <DateText value={item.dueOn} /></> : undefined;
    case "waiting":
      return item.waitingSince ? <>Waiting since <DateText value={item.waitingSince} /></> : undefined;
    case "noDate":
      return undefined;
  }
}

/** Some sources return a machine identifier in the display-name field too. */
function accountLabel(account: NonNullable<WorkItem["checkAccount"]>): string {
  const name = account.targetName.trim();
  const machineName = /^(?:[0-9]+|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})$/i;
  if (name && !machineName.test(name) && !name.startsWith("example:")) return name;
  if (account.targetId.startsWith("example:")) return "Example account";
  return `Account ending in ${(name || account.targetId).slice(-4)}`;
}

/** The selection a queue offers a member who may act on many items at once. */
export type WorkRowSelection = {
  selectedKeys: ReadonlySet<string>;
  onSelectedChange: (row: QueueRow, isSelected: boolean) => void;
};

/** Home keeps its summary rows. My work adds aligned fields and task actions. */
export function WorkRows({
  rows,
  headingId,
  asOf,
  access,
  onOpen,
  activePeekKey = null,
  showOwner = false,
  selection,
  isBusy,
  isHome = false,
}: {
  rows: QueueRow[];
  headingId: string;
  asOf: string;
  access: WorkspaceAccess;
  onOpen: OpenItem;
  activePeekKey?: string | null;
  /** Team scopes name each item's owner on its meta line. */
  showOwner?: boolean;
  selection?: WorkRowSelection;
  isBusy?: boolean;
  /** Home's rows: the group heading says why, so the end shows only how late or near (`homeRowEnd`). */
  isHome?: boolean;
}) {
  const { view, search, onNavigateSearch } = useWorkspaceRoute();
  const accounts = useCheckAccounts(access, headingId === "my-work-waiting"
    ? rows : undefined);
  const [openKey, setOpenKey] = useState<string | null>(null);
  const opened = openKey && !activePeekKey ? accounts.get(openKey) : undefined;
  if (openKey && !accounts.has(openKey)) setOpenKey(null);
  const List = isHome ? Rows : WorkList;
  const list = (
    <List aria-labelledby={headingId} aria-busy={isBusy}>
      {rows.map((item) => {
        const account = accounts.get(item.rowKey);
        if (account && account.checks.length > 1) {
          if (account.checks[0] !== item) return null;
          const connector = providerDisplay[account.provider].label;
          return (
            <WorkListRow
              key={item.rowKey}
              titleId={workTitleId(item.rowKey)}
              title={`${account.checks.length} checks · ${connector} · ${accountLabel(account)}`}
              mark={account.provider}
              kind={<CheckResultBadge result="failed" />}
              ownerLabel="Workspace"
              isCurrent={account === opened || account.checks.some((row) => row.rowKey === activePeekKey)}
              onActivate={() => {
                if (activePeekKey) {
                  const params = new URLSearchParams(search);
                  params.delete("peek");
                  onNavigateSearch(`?${params}`, { unwindPeek: true, settled: true });
                }
                setOpenKey(item.rowKey);
              }}
            />
          );
        }
        const title = rowTitle(item);
        const opensDirectTask = opensTaskInPlace(item, access);
        const peekable = isPeekableWorkItem(item, access, view === "my-work");
        // Home lists each check on its own, so it names the check's source from the item itself.
        const source = (item.kind === "failed_check" || item.kind === "insufficient_evidence")
          ? account ?? (isHome ? item.checkAccount ?? undefined : undefined) : undefined;
        const detailText = source ? accountLabel(source) : item.detail && !isGroupedRow(item) && !WRITTEN_DETAIL_KINDS.has(item.kind)
          ? checkSubjectText({ repository: item.detail, selfReported: item.selfReported })
          : null;
        const href = workRowHref(item, item.group, access);
        const onActivate = opensDirectTask || peekable ? () => onOpen(item, opensDirectTask ? "action" : "peek") : undefined;
        const isCurrent = item.rowKey === activePeekKey;
        const step = item.kind === "finding" ? FINDING_STEPS[item.primaryAction] : undefined;
        if (!isHome) {
          const canComplete = (item.primaryAction === "complete_task" || item.primaryAction === "complete_training")
            && item.owner?.id === access.memberId && item.ownerActive !== false && !isGroupedRow(item);
          const selectable = selection && isBulkSelectable(item);
          const selected = selection?.selectedKeys.has(item.rowKey) ?? false;
          const kind = item.kind === "failed_check" || item.kind === "insufficient_evidence"
            ? <CheckResultBadge result={item.kind === "failed_check" ? "failed" : "insufficient_evidence"} />
            : item.kind === "connector_attention" ? <ConnectorHealthText state="degraded" />
            : step ?? kindLabels[item.kind];
          return (
            <WorkListRow
              key={item.rowKey}
              titleId={workTitleId(item.rowKey)}
              title={title}
              detail={detailText}
              mark={source?.provider ?? (item.kind === "connector_attention" ? item.id : undefined)}
              href={href}
              onActivate={onActivate}
              isCurrent={isCurrent}
              kind={kind}
              due={item.dueOn}
              since={item.group === "waiting" ? item.waitingSince : null}
              late={item.group === "overdue"}
              needsOwner={needsOwner(item)}
              ownerLabel={isGroupedRow(item) ? "Multiple records" : ownerFact(item)}
              owner={isGroupedRow(item) ? null : item.owner}
              onComplete={canComplete ? onActivate : undefined}
              onSelect={selectable ? () => selection.onSelectedChange(item, !selected) : undefined}
              selected={selected}
              bulk={Boolean(selection?.selectedKeys.size)}
            />
          );
        }
        const { status, date } = homeRowEnd(item, asOf, showOwner);
        const participantStep = access.role === "participant" ? participantSteps[item.primaryAction] : undefined;
        const kindLabel = source ? providerDisplay[source.provider].label : participantStep ?? kindLabels[item.kind];
        // Home's group already names a connection, and a check or a connection belongs to the workspace, not a person.
        const isIssue = item.kind === "failed_check" || item.kind === "insufficient_evidence" || item.kind === "connector_attention";
        const namesKind = item.kind !== "connector_attention";
        const metaFacts: ReactNode[] = namesKind ? [kindLabel] : [];
        const metaText: string[] = namesKind ? [kindLabel] : [];
        if (showOwner && !(isIssue && !item.owner && item.ownerActive !== false)) {
          metaFacts.push(ownerFact(item));
          metaText.push(ownerFact(item));
        }
        if (detailText) {
          metaFacts.push(detailText);
          metaText.push(detailText);
        }
        if (step) {
          metaFacts.push(step);
          metaText.push(step);
        }
        return (
          <ListRow
            key={item.rowKey}
            titleId={workTitleId(item.rowKey)}
            title={source ? <Mark inline kind="connector" id={source.provider}>{title}</Mark>
              : item.kind === "connector_attention" ? <Mark kind="connector" id={item.id}>{title}</Mark> : title}
            status={status}
            date={date}
            meta={metaFacts.length > 0 ? <InlineFacts items={metaFacts} /> : undefined}
            metaTitle={metaFacts.length > 0 ? metaText.join(" · ") : undefined}
            href={href}
            onActivate={onActivate}
            isCurrent={isCurrent}
          />
        );
      })}
    </List>
  );
  return (
    <>
      {list}
      {opened && opened.checks.length > 1 && (
        <FailedChecksPeek
          key={openKey}
          group={opened}
          access={access}
          onOpen={onOpen}
          onClose={() => setOpenKey(null)}
        />
      )}
    </>
  );
}
