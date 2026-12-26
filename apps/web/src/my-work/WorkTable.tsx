import { Trans, useTranslation } from "react-i18next";
import { testTitle } from "../i18n/testTitles";
import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { Text } from "@astryxdesign/core/Text";
import { useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { checkSubjectText } from "../evidence/CheckSourceFacts";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText, DaysAgo } from "../ui/DateText";
import { InlineFacts, ListRow, Rows, UrgencyText } from "../ui/layout";
import { formatLateness } from "../ui/format";
import { HomeFailedCheckRow, HomeLeadAction } from "../ui/layout/HomeCards";
import { Mark } from "../ui/marks/Mark";
import { Person } from "../ui/Person";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { DueText } from "../ui/status/DueText";
import { useIsNarrow } from "../ui/breakpoints";
import { WorkGlyph, WorkList, WorkListRow } from "../ui/MyWorkLayout";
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
  type WorkScope,
  opensOwnAction,
  taskRecordView,
} from "./transport";
import { providerDisplay } from "../connectors/providerDisplay";
import { useConnectionReasons } from "../connectors/useConnectionReasons";
import { isRoleRestricted } from "../workspace-session/selectors";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { FailedChecksPeek } from "./FailedChecksPeek";
import { generatedDetail, setupTitle, workKindFilterLabel } from "./workLabels";
import { useCheckAccounts, workTitleId } from "./useMyWork";

/** The row uses a single label for checks. The filter distinguishes their results. */
export function workKindLabel(kind: WorkKind): string {
  return kind === "failed_check" || kind === "insufficient_evidence"
    ? translate("myWork.check")
    : workKindFilterLabel(kind);
}

const participantSteps = new Set<WorkAction>([
  "acknowledge_policy", "complete_training", "state_own_computer", "complete_task", "upload_evidence",
]);

/** The actions a row names, since its kind alone does not say what to do: report or retest a finding, carry a change out. */
const namedSteps = new Set<WorkAction>(["record_report", "record_retest", "assign_remediation", "implement_change"]);

/** The actions with words of their own on the button of Home's first row; any other reads `Open`. */
const leadSteps = new Set<WorkAction>([
  "acknowledge_policy", "complete_training", "state_own_computer", "complete_task", "upload_evidence", "record_report", "record_retest",
  "assign_remediation", "review_control", "open_check", "review_audit", "record_vendor_review", "review_policy",
  "assign_owner", "open_connection", "verify_fix", "open_corrective_action", "respond", "send_reminders", "review_access",
  "implement_change",
]);

/** The verb of a row's own next step ("Upload evidence"). A row of many records opens their list. */
function leadLabel(item: WorkItem): string {
  return translate(!isGroupedRow(item) && leadSteps.has(item.primaryAction)
    ? `myWork.step.${item.primaryAction}` : "myWork.row.open");
}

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
  if (isGroupedRow(item) && item.kind === "control_review") {
    return translate("myWork.reviewControls", { count: item.count, value: formatInlineCount(item.count) });
  }
  if (isGroupedRow(item) && item.primaryAction === "implement_change") {
    return translate("myWork.recordChanges", { count: item.count, value: formatInlineCount(item.count) });
  }
  if (item.id === "cadence" && (item.kind === "management_review" || item.kind === "internal_audit")) {
    return translate(`myWork.scheduled.${item.kind}`);
  }
  if (item.kind === "setup_step") return setupTitle(item);
  if (item.kind === "device_statement") return translate("myWork.stateComputer");
  return item.checkId ? testTitle(item.title) : item.title;
}

/**
 * The member's own task on a check, external finding, or vendor finding, or a recorded fix on one
 * that waits for their verification, is done in a drawer over the queue. A task without an owner
 * opens its record view, where it is reassigned. Any other task opens its record, unless the
 * member cannot open it.
 */
export function opensTaskInPlace(item: WorkItem, access: WorkspaceAccess): boolean {
  if (opensFindingAssignment(item, access) || opensOwnAction(item, access)) return true;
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
  if (item.kind === "training" || item.kind === "device_statement" || item.kind === "ad_hoc_task") return true;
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

function WorkDate({ message, value }: {
  message: "checked" | "checkedOn" | "dueOn" | "waiting" | "since";
  value: string;
}) {
  return <Trans ns="workspace-admin" i18nKey={`myWork.date.${message}`} components={{ date: <DateText value={value} /> }} />;
}

/** A check's result with the day it was checked: "Failed · checked 3 Dec 2026". */
function CheckWhy({ item }: { item: WorkItem }) {
  return (
    <InlineFacts
      tone="body"
      items={[
        <CheckResultBadge key="result" result={item.kind === "failed_check" ? "failed" : "insufficient_evidence"} />,
        <Text key="checked" color="secondary"><WorkDate message="checked" value={item.waitingSince ?? ""} /></Text>,
      ]}
    />
  );
}

/**
 * Why a row needs attention: its result, health, or missing owner (when no Owner column is shown),
 * else its governing date in the group the server chose.
 */
export function Why({ item, asOf, showOwner = false, memberId }: {
  item: QueueRow;
  asOf: string;
  showOwner?: boolean;
  memberId?: string;
}) {
  const { t } = useTranslation("workspace-admin");
  switch (item.kind) {
    case "failed_check":
    case "insufficient_evidence":
      return <CheckWhy item={item} />;
    case "connector_attention":
      return <ConnectorHealthText state="degraded" reason={<WorkDate message="since" value={item.waitingSince ?? ""} />} />;
    default:
      break;
  }
  // When no Owner column is present, a record whose owner can no longer act shows "No owner" here.
  if (!showOwner && needsOwner(item)) return <Person person={null} emptyLabel={t("myWork.scope.no_owner")} />;
  // A finding whose remediation owner may not open its task waits on the members who may, naming that owner.
  if (!showOwner && namesOtherOwner(item, memberId)) {
    return (
      <Person person={item.owner ?? null} markers={t("myWork.owner")} emptyLabel={t("myWork.scope.no_owner")}
        nameContent={item.owner && !item.owner.displayName.trim() ? t("members.unnamed") : undefined} />
    );
  }
  switch (item.group) {
    case "overdue":
      return <DueText date={item.dueOn} state="overdue" asOf={asOf} />;
    case "dueToday":
      return <DueText date={item.dueOn} state="due_today" />;
    case "dueSoon":
      return <DueText date={item.dueOn} state="due_soon" />;
    case "upcoming":
      return <DueText date={item.dueOn} state="none" prefix={t("myWork.date.due")} />;
    case "waiting":
      return <DueText date={item.waitingSince} state="waiting" />;
    case "noDate":
      return <DueText date={null} state="none" />;
  }
}

/** Whether a row needs attention for a reason other than its date (result, health, or owner when no Owner column is shown). */
export function hasReason(item: WorkItem, showOwner: boolean, memberId: string): boolean {
  if (item.kind === "failed_check" || item.kind === "insufficient_evidence" || item.kind === "connector_attention") {
    return true;
  }
  if (showOwner) return false;
  return needsOwner(item) || namesOtherOwner(item, memberId);
}

function needsOwner(item: WorkItem): boolean {
  return item.kind === "control_owner" || item.kind === "risk_owner" || item.primaryAction === "assign_owner";
}

/** A remediation to assign that waits on this member because its owner may not open the task. */
function namesOtherOwner(item: WorkItem, memberId: string | undefined): boolean {
  return item.primaryAction === "assign_remediation" && item.owner?.id !== memberId;
}

/** The owner as one plain fact on the meta line, with the status `Person` would show ("left the workspace"). */
function ownerFact(item: WorkItem): string {
  if (item.owner !== undefined && item.owner !== null) return personInSentence(item.owner, item.ownerActive ?? undefined);
  return item.ownerActive === false ? translate("myWork.scope.no_owner") : translate("myWork.workspace");
}

/**
 * Kinds whose detail is a sentence a person wrote: the request's prompt, the follow-up, the exception's
 * reason, the finding's scope. The row names the kind and the record shows the sentence, so a row stays two layers at any width.
 */
const WRITTEN_DETAIL_KINDS: ReadonlySet<WorkKind> = new Set<WorkKind>([
  "evidence_request",
  "evidence_review",
  "review_follow_up",
  "exception_decision",
  "policy_exception_decision",
  "policy_exception_ending",
  "finding",
]);

/** The titles two rows of one kind share, such as two evidence requests on one control. Only these rows show their written detail. */
function sharedTitles(rows: readonly QueueRow[]): ReadonlySet<string> {
  const seen = new Set<string>();
  const shared = new Set<string>();
  for (const row of rows) {
    if (!WRITTEN_DETAIL_KINDS.has(row.kind)) continue;
    const key = `${row.kind}:${row.title}`;
    if (seen.has(key)) shared.add(key);
    seen.add(key);
  }
  return shared;
}

/**
 * The end of a row on Home, where the group's heading already says why the row is there: one short phrase of how late
 * or near it is ("10 days late" in the danger ink, "Today"), or since when it has waited, and no badge that repeats the
 * group's name. A state that names a person (no owner) stays, since the group does not say it.
 */
function homeRowEnd(item: QueueRow, asOf: string, showOwner: boolean, memberId: string): { status?: ReactNode; date?: ReactNode } {
  // A check's or a connection's date is its latest run or health event, so it reads as when it was checked.
  if (item.kind === "failed_check" || item.kind === "insufficient_evidence" || item.kind === "connector_attention") {
    // The row counts whole days ("Today", "2 d ago") and keeps the date as the element's title.
    return item.waitingSince ? { status: <UrgencyText><DaysAgo value={item.waitingSince} asOf={asOf} /></UrgencyText> } : {};
  }
  // A state that names a person (no owner) keeps the date its group sorts by, as My work shows it.
  if (hasReason(item, showOwner, memberId)) return { status: <Why item={item} asOf={asOf} showOwner={showOwner} memberId={memberId} />, date: groupDate(item, asOf) };
  const due = item.dueOn ? <WorkDate message="dueOn" value={item.dueOn} /> : undefined;
  // How late or near is the one phrase at the end; the due date itself is in the peek, so a row never says it twice.
  switch (item.group) {
    case "overdue": {
      const late = item.dueOn ? formatLateness(item.dueOn, asOf) : null;
      return { status: <UrgencyText tone="danger">{late ?? translate("myWork.group.overdue")}</UrgencyText> };
    }
    case "dueToday":
      return { status: <UrgencyText tone="attention">{translate("myWork.date.today")}</UrgencyText> };
    case "dueSoon":
    case "upcoming":
      return due ? { status: <UrgencyText>{due}</UrgencyText> } : {};
    case "waiting":
      return item.waitingSince ? { status: <UrgencyText><WorkDate message="waiting" value={item.waitingSince} /></UrgencyText> } : {};
    case "noDate":
      return {};
  }
}

/** Home's phrase for how late or near a row is, for another short list of the same work. */
export function WorkUrgency({ item, asOf, memberId }: { item: QueueRow; asOf: string; memberId: string }) {
  return homeRowEnd(item, asOf, false, memberId).status;
}

/** The date a row's group is sorted by, as the row's meta line shows it. */
function groupDate(item: QueueRow, asOf: string): ReactNode {
  switch (item.group) {
    case "overdue":
      return item.dueOn
        ? <InlineFacts items={[<WorkDate message="dueOn" value={item.dueOn} />, formatLateness(item.dueOn, asOf)]} />
        : undefined;
    case "dueToday":
      return <DueText date={item.dueOn} state="due_today" />;
    case "dueSoon":
    case "upcoming":
      return item.dueOn ? <WorkDate message="dueOn" value={item.dueOn} /> : undefined;
    case "waiting":
      return item.waitingSince ? <WorkDate message="waiting" value={item.waitingSince} /> : undefined;
    case "noDate":
      return undefined;
  }
}

/** Some sources return a machine identifier in the display-name field too. */
function accountLabel(account: NonNullable<WorkItem["checkAccount"]>): string {
  const name = account.targetName.trim();
  const machineName = /^(?:[0-9]+|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})$/i;
  if (name && !machineName.test(name) && !name.startsWith("example:")) return name;
  if (account.targetId.startsWith("example:")) return translate("myWork.checks.example");
  return translate("myWork.checks.ending", { suffix: (name || account.targetId).slice(-4) });
}

/**
 * A check's source line as the row shows it. Where the source ends in an ARN after its account, Region and service
 * ("210987654321 · eu-central-1 · rds · arn:aws:rds:…:db:example-replica"), the row names the resource alone
 * ("example-replica") and its tooltip keeps the whole line. Any other line is an account's name and stays whole.
 * Where another resource on the list has the same name (`alike`), its account and Region follow the name.
 */
function resourceName(detail: string, alike: ReadonlySet<string>): string {
  const parts = detail.split(" · ");
  const last = parts.at(-1)!.trim();
  if (parts.length < 2 || !last.startsWith("arn:")) return detail;
  const name = last.split(/[:/]/).filter(Boolean).at(-1) ?? detail;
  return alike.has(name) ? [name, ...parts.slice(0, -1)].join(" · ") : name;
}

/** The short names that stand for more than one resource among these source lines. */
function alikeResources(details: Iterable<string>): ReadonlySet<string> {
  const seen = new Set<string>();
  const alike = new Set<string>();
  for (const detail of new Set(details)) {
    const name = resourceName(detail, alike);
    if (seen.has(name)) alike.add(name);
    seen.add(name);
  }
  return alike;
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
  scope,
  isHome = false,
  leadKey,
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
  /** The queue the rows come from, which the register of a grouped row opens with. */
  scope?: WorkScope;
  /** Home's rows: the group heading says why, so the end shows only how late or near (`homeRowEnd`). */
  isHome?: boolean;
  /** Home's row to start with: it shows its action as a button and says how late it is beside its kind. */
  leadKey?: string;
}) {
  const { t } = useTranslation("workspace-admin");
  const { view, search, onNavigateSearch } = useWorkspaceRoute();
  const accounts = useCheckAccounts(access, headingId === "my-work-waiting"
    ? rows : undefined);
  const [openKey, setOpenKey] = useState<string | null>(null);
  const opened = openKey && !activePeekKey ? accounts.get(openKey) : undefined;
  if (openKey && !accounts.has(openKey)) setOpenKey(null);
  const reasons = useConnectionReasons(access, isHome && rows.some((row) => row.kind === "connector_attention"));
  const narrow = useIsNarrow();
  const shared = sharedTitles(rows);
  const isCheckRow = (item: QueueRow) => item.kind === "failed_check" || item.kind === "insufficient_evidence";
  // Home lists each check on its own, so it names the check's source from the item itself.
  const sourceOf = (item: QueueRow) => isCheckRow(item)
    ? accounts.get(item.rowKey) ?? (isHome ? item.checkAccount ?? undefined : undefined) : undefined;
  const detailOf = (item: QueueRow) => {
    const source = sourceOf(item);
    if (source) return accountLabel(source);
    return item.detail && !isGroupedRow(item)
      && (!WRITTEN_DETAIL_KINDS.has(item.kind) || shared.has(`${item.kind}:${item.title}`))
      ? checkSubjectText({ repository: generatedDetail(item, item.detail), selfReported: item.selfReported })
      : null;
  };
  const alike = alikeResources(rows.filter(isCheckRow).map((item) => detailOf(item) ?? ""));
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
              title={connector}
              detail={accountLabel(account)}
              tally={t("myWork.checks.tally", { count: account.checks.length, value: formatInlineCount(account.checks.length) })}
              mark={account.provider}
              kind={<CheckResultBadge result="failed" />}
              ownerLabel={t("myWork.workspace")}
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
        const source = sourceOf(item);
        const detailText = detailOf(item);
        const href = workRowHref(item, item.group, access, scope);
        const onActivate = opensDirectTask || peekable ? () => onOpen(item, opensDirectTask ? "action" : "peek") : undefined;
        const isCurrent = item.rowKey === activePeekKey;
        const step = namedSteps.has(item.primaryAction)
          ? t(`myWork.step.${item.primaryAction}`) : undefined;
        if (!isHome) {
          const canComplete = (item.primaryAction === "complete_task" || item.primaryAction === "complete_training"
            || opensOwnAction(item, access))
            && item.owner?.id === access.memberId && item.ownerActive !== false && !isGroupedRow(item);
          const selectable = selection && isBulkSelectable(item);
          const selected = selection?.selectedKeys.has(item.rowKey) ?? false;
          const isCheck = isCheckRow(item);
          const kind = isCheck
            ? <CheckResultBadge result={item.kind === "failed_check" ? "failed" : "insufficient_evidence"} />
            : item.kind === "connector_attention" ? <ConnectorHealthText state="degraded" />
            : step ?? workKindLabel(item.kind);
          return (
            <WorkListRow
              key={item.rowKey}
              titleId={workTitleId(item.rowKey)}
              title={title}
              detail={detailText && isCheck ? resourceName(detailText, alike) : detailText}
              detailHint={detailText}
              mark={source?.provider ?? (item.kind === "connector_attention" ? item.id : undefined)}
              glyph={item.kind}
              lateness={item.group === "overdue" && item.dueOn ? formatLateness(item.dueOn, asOf) : null}
              href={href}
              onActivate={onActivate}
              isCurrent={isCurrent}
              kind={kind}
              due={item.dueOn}
              since={item.group === "waiting" ? item.waitingSince : null}
              late={item.group === "overdue"}
              needsOwner={needsOwner(item)}
              ownerLabel={isGroupedRow(item) ? t("myWork.multiple") : ownerFact(item)}
              owner={isGroupedRow(item) ? null : item.owner}
              onComplete={canComplete ? onActivate : undefined}
              onSelect={selectable ? () => selection.onSelectedChange(item, !selected) : undefined}
              selected={selected}
              bulk={Boolean(selection?.selectedKeys.size)}
            />
          );
        }
        const { status, date } = homeRowEnd(item, asOf, showOwner, access.memberId);
        const participantStep = access.role === "participant" && participantSteps.has(item.primaryAction)
          ? t(`myWork.step.${item.primaryAction}`) : undefined;
        const kindLabel = source ? providerDisplay[source.provider].label : participantStep ?? workKindLabel(item.kind);
        // Home's group already names a connection, and a check or a connection belongs to the workspace, not a person.
        const isIssue = item.kind === "failed_check" || item.kind === "insufficient_evidence" || item.kind === "connector_attention";
        const detail = source && detailText ? resourceName(detailText, alike) : detailText;
        // Keep the account name whole when it already names the provider (e.g. "AWS account …").
        const namesProvider = source && (detail === kindLabel || detail?.startsWith(`${kindLabel} `));
        const namesKind = item.kind !== "connector_attention" && !namesProvider;
        const metaFacts: ReactNode[] = namesKind ? [kindLabel] : [];
        const metaText: string[] = namesKind ? [kindLabel] : [];
        if (showOwner && !(isIssue && !item.owner && item.ownerActive !== false)) {
          metaFacts.push(ownerFact(item));
          metaText.push(ownerFact(item));
        }
        if (detailText) {
          // A check's source names its resource at the end of a path; the row shows that name and its tooltip the whole path.
          metaFacts.push(detail);
          metaText.push(detailText);
        }
        if (step) {
          metaFacts.push(step);
          metaText.push(step);
        }
        const isLead = item.rowKey === leadKey;
        const reason = item.kind === "connector_attention" ? reasons.get(item.id) : undefined;
        if (reason?.detail && (reason.state === "failing" || reason.state === "degraded")) {
          metaFacts.push(reason.detail);
          metaText.push(reason.detail);
        }
        if (item.kind === "failed_check" && !isLead) {
          return (
            <HomeFailedCheckRow
              key={item.rowKey}
              titleId={workTitleId(item.rowKey)}
              title={title}
              provider={source?.provider}
              source={metaText.join(" · ")}
              status={status}
              href={href}
              onActivate={onActivate}
              isCurrent={isCurrent}
            />
          );
        }
        // On a phone a plain deadline can share the owner line. Never replace a separate date or a reason.
        const inlineDue = isLead ? Boolean(status) : narrow && !isIssue && !date && !hasReason(item, showOwner, access.memberId) && Boolean(status);
        if (inlineDue) metaFacts.push(status);
        const leadAction = isLead && <HomeLeadAction label={leadLabel(item)} title={title} href={href} onClick={onActivate} />;
        return (
          <ListRow
            key={item.rowKey}
            titleId={workTitleId(item.rowKey)}
            leading={!isIssue && <WorkGlyph kind={item.kind} />}
            wrapMeta
            title={source ? <Mark inline kind="connector" id={source.provider}>{title}</Mark>
              : item.kind === "connector_attention" ? <Mark kind="connector" id={item.id}>{title}</Mark> : title}
            status={leadAction ? !narrow && leadAction : inlineDue ? undefined : status}
            body={leadAction && narrow ? leadAction : undefined}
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
