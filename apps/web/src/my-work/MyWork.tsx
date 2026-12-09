import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Pagination } from "@astryxdesign/core/Pagination";
import { TableSelectionToolbar, useTableSelectionState } from "@astryxdesign/core/Table";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type Ref } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import RequestSubmissionDrawer from "../controls/RequestSubmissionDrawer";
import RemediationTaskDrawer from "../remediation/RemediationTaskDrawer";
import { isAuthError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  Page,
  Region,
  SelectionToolbarFrame,
  SelectionToolbarSlot,
} from "../ui/layout";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import { meets } from "../workspace-session/capabilities";
import BulkAssignOwnerDialog from "./BulkAssignOwnerDialog";
import BulkDueDateDialog from "./BulkDueDateDialog";
import { availableKindOptions, groupTitle, MyWorkFilterBar, UrgencySummary } from "./MyWorkFilters";
import { myWorkKeys } from "./queries";
import {
  bulkAssignWorkOwner,
  bulkMoveWorkDueDate,
  bulkWorkItemKey,
  isBulkSelectable,
  MyWorkScopeError,
  workGroupKeys,
  workItemKey,
  workTotal,
  type BulkWorkSkipReason,
  type WorkGroupKey,
  type WorkItem,
  type WorkKind,
  type WorkScope,
} from "./transport";
import { useMyWork, type GroupPageView } from "./useMyWork";
import {
  hasReason,
  kindLabels,
  queueRows,
  rowTitle,
  Why,
  WorkTable,
  type OpenItem,
  type QueueRow,
} from "./WorkTable";

export { kindLabels, queueRows, Why, WorkTable, type OpenItem, type QueueRow };

/** The one line under the page title, shared by every shell that hosts this view. */
export const MY_WORK_DESCRIPTION = "Everything assigned to you, most urgent first.";

/** The next step an empty queue offers: the list that holds this role's work. */
const emptyNextSteps: Partial<Record<WorkspaceAccess["role"], { view: "engagements" | "findings" | "assigned-policies"; label: string }>> = {
  reviewer: { view: "engagements", label: "Open audit engagements" },
  tester: { view: "findings", label: "Open external findings" },
  participant: { view: "assigned-policies", label: "Open assigned policies" },
};

const TEAM_QUEUE_REQUIRES = "program_management:workspace";

const SKIP_REASONS: Record<BulkWorkSkipReason, string> = {
  not_open: "It is no longer open.",
  unchanged: "It already had that value.",
  not_movable: "Its due date is set by a review schedule.",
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
  management_review: "management reviews",
  internal_audit: "internal audits",
  corrective_action: "corrective actions",
  review_follow_up: "auditor follow-ups",
  setup_evidence: "required evidence",
  setup_policy: "required policies",
  setup_step: "setup steps",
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

type BulkDialogState =
  | { kind: "assign"; items: QueueRow[]; totalSelectedCount: number }
  | { kind: "due"; items: QueueRow[]; totalSelectedCount: number }
  | null;

type BulkInput =
  | { kind: "assign"; ownerMemberId: string; reason?: string }
  | { kind: "due"; dueOn: string; reason: string };

type SkippedNotice = {
  updatedCount: number;
  skipped: Array<{ title: string; reason: BulkWorkSkipReason }>;
};

function itemCount(count: number): string {
  return `${count} ${count === 1 ? "item" : "items"}`;
}

function groupCountLabel(view: GroupPageView): string {
  const { page, startIndex, group } = view;
  const shown = group.items.length;
  if (page === 1 && group.nextCursor === null && shown === group.total) {
    return itemCount(group.total);
  }
  if (shown === 0) {
    return `0 of ${group.total}`;
  }
  const endIndex = startIndex + shown - 1;
  return startIndex === endIndex
    ? `Showing ${startIndex} of ${group.total}`
    : `Showing ${startIndex}–${endIndex} of ${group.total}`;
}

function bulkFailureMessage(failure: unknown): string {
  if (failure instanceof ApiError) {
    if (failure.code === "invalid_due_date") return "Choose today or a later UTC date.";
    if (failure.code === "evidence_request_assignee_role_not_allowed") {
      return "That member may not be asked for evidence.";
    }
    if (failure.code === "invalid_remediation_owner" || failure.status === 422) {
      return "That member cannot own all of the selected items.";
    }
    if (failure.status === 404) {
      return "The selected owner or one of the items is no longer available. Reload and try again.";
    }
    if (failure.status === 409 && failure.code === "request_id_reused") {
      return "This request ID was already used for another update. Close and try again.";
    }
    if (failure.status === 400) {
      return `Select up to ${REGISTER_PAGE_SIZE} eligible items and check the fields before trying again.`;
    }
  }
  return "The change could not be saved. Nothing was changed; try again.";
}

function WorkGroupSection({
  groupKey,
  scope,
  view,
  dueSoonDays,
  asOf,
  access,
  showOwner,
  selectedKeys,
  onSelectedKeysChange,
  onPageChange,
  onRetryPage,
  onOpen,
  tableRef,
  isBusy,
}: {
  groupKey: WorkGroupKey;
  scope: WorkScope;
  view: GroupPageView;
  dueSoonDays: number | null;
  asOf: string;
  access: WorkspaceAccess;
  showOwner: boolean;
  selectedKeys?: Set<string>;
  onSelectedKeysChange?: (updater: Set<string> | ((previous: Set<string>) => Set<string>)) => void;
  onPageChange: (key: WorkGroupKey, page: number) => void;
  onRetryPage: (key: WorkGroupKey) => void;
  onOpen: OpenItem;
  tableRef?: Ref<HTMLTableElement>;
  isBusy?: boolean;
}) {
  const headingId = `my-work-${groupKey}`;
  const title = groupTitle(groupKey, scope);
  const rows = useMemo(() => queueRows(view.group.items, groupKey), [view.group.items, groupKey]);
  const showPagination = view.page > 1 || view.group.nextCursor !== null;
  const pagination = showPagination ? (
    <Pagination
      variant="none"
      label={`${title} pages`}
      page={view.page}
      hasMore={view.group.nextCursor !== null}
      isDisabled={view.status === "loading"}
      onChange={(target) => onPageChange(groupKey, target)}
    />
  ) : undefined;

  return (
    <Region
      title={title}
      headingId={headingId}
      meta={groupCountLabel(view)}
      description={groupKey === "dueSoon" && dueSoonDays !== null
        ? `Due within ${dueSoonDays} ${dueSoonDays === 1 ? "day" : "days"}`
        : undefined}
    >
      {rows.length === 0 && view.page > 1 ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title="No items on this page"
          description="The queue changed since this page was read; it starts again on the first page."
          actions={<Button label="Go to the first page" variant="secondary" onClick={() => onPageChange(groupKey, 1)} />}
        />
      ) : (
        <WorkTable
          rows={rows}
          headingId={headingId}
          asOf={asOf}
          access={access}
          onOpen={onOpen}
          showWhy={groupKey !== "noDate" || rows.some((row) => hasReason(row, showOwner))}
          showOwner={showOwner}
          selectedKeys={selectedKeys}
          onSelectedKeysChange={onSelectedKeysChange}
          pagination={pagination}
          tableRef={tableRef}
          isBusy={isBusy || view.status === "loading"}
        />
      )}
      {view.status === "error" && (
        <Banner
          status="warning"
          role="status"
          title="More items could not be loaded"
          endContent={<Button label="Retry" variant="secondary" onClick={() => onRetryPage(groupKey)} />}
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
  const narrow = useIsNarrow();
  const queryClient = useQueryClient();
  const canManageTeam = meets(access, TEAM_QUEUE_REQUIRES);
  const [scope, setScope] = useState<WorkScope>("mine");
  const activeScope: WorkScope = canManageTeam ? scope : "mine";
  const [selectedKinds, setSelectedKinds] = useState<WorkKind[]>([]);
  const [selectedUrgencies, setSelectedUrgencies] = useState<WorkGroupKey[]>([]);
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(() => new Set());
  const [dialog, setDialog] = useState<BulkDialogState>(null);
  const [bulkError, setBulkError] = useState("");
  const [skippedNotice, setSkippedNotice] = useState<SkippedNotice | null>(null);
  const [opened, setOpened] = useState<WorkItem>();

  const firstTableRef = useRef<HTMLTableElement>(null);
  const pendingTableFocus = useRef(false);
  const requestIdRef = useRef<{ key: string; id: string } | null>(null);
  const inflightRef = useRef<AbortController | null>(null);
  useEffect(() => () => inflightRef.current?.abort(), []);

  const {
    data,
    loadedAt,
    status,
    isFetching,
    groupView,
    goToGroupPage,
    retryGroupPage,
    retry,
  } = useMyWork({
    access,
    onAccessChange,
    scope: activeScope,
    kinds: selectedKinds,
  });

  const toast = useActionToast();
  const onAccessError = useCallback((failure: unknown) => {
    setOpened(undefined);
    setDialog(null);
    onAccessChange(failure instanceof ApiError ? failure : undefined);
  }, [onAccessChange]);
  const open = useCallback((item: WorkItem) => { toast.clearFailures(); setOpened(item); }, [toast]);

  const nonEmptyGroupKeys = useMemo(
    () => (data ? workGroupKeys.filter((key) => data.groups[key].total > 0) : []),
    [data],
  );
  const visibleGroupKeys = useMemo(
    () => (selectedUrgencies.length > 0
      ? nonEmptyGroupKeys.filter((key) => selectedUrgencies.includes(key))
      : nonEmptyGroupKeys),
    [nonEmptyGroupKeys, selectedUrgencies],
  );
  const visibleViews = useMemo(() => {
    const entries: Array<{ key: WorkGroupKey; view: GroupPageView }> = [];
    for (const key of visibleGroupKeys) {
      const view = groupView(key);
      if (view) entries.push({ key, view });
    }
    return entries;
  }, [visibleGroupKeys, groupView]);

  const allVisibleRows = useMemo(
    () => visibleViews.flatMap(({ key, view }) => queueRows(view.group.items, key)),
    [visibleViews],
  );

  // Prune selection when visible rows change (for example after paging or refreshing).
  useEffect(() => {
    setSelectedKeys((previous) => {
      if (previous.size === 0) return previous;
      const selectable = new Set(allVisibleRows.filter(isBulkSelectable).map((row) => row.rowKey));
      let changed = false;
      const next = new Set<string>();
      for (const key of previous) {
        if (selectable.has(key)) next.add(key);
        else changed = true;
      }
      return changed ? next : previous;
    });
  }, [allVisibleRows]);

  useEffect(() => {
    if (!pendingTableFocus.current || dialog !== null) return;
    const table = firstTableRef.current;
    if (table) {
      pendingTableFocus.current = false;
      table.focus({ preventScroll: true });
    }
  }, [dialog, allVisibleRows]);

  const { selectionState: toolbarSelectionState } = useTableSelectionState({
    data: allVisibleRows,
    idKey: "rowKey",
    getIsItemSelectable: isBulkSelectable,
    selectedKeys,
    setSelectedKeys,
  });

  const chosen = useMemo(
    () => allVisibleRows.filter((row) => selectedKeys.has(row.rowKey)),
    [allVisibleRows, selectedKeys],
  );
  const assignableChosen = useMemo(() => chosen.filter((row) => row.canAssignOwner === true), [chosen]);
  const movableChosen = useMemo(() => chosen.filter((row) => row.canMoveDueDate === true), [chosen]);

  const bulkMutation = useMutation({
    mutationFn: ({ input, items, signal }: { input: BulkInput; items: QueueRow[]; signal: AbortSignal }) => {
      const keys = items.map(bulkWorkItemKey);
      const idempotencyKey = JSON.stringify([keys, input]);
      if (requestIdRef.current?.key !== idempotencyKey) {
        requestIdRef.current = { key: idempotencyKey, id: createRequestId() };
      }
      return input.kind === "assign"
        ? bulkAssignWorkOwner(access, keys, input.ownerMemberId, input.reason, requestIdRef.current.id, signal)
        : bulkMoveWorkDueDate(access, keys, input.dueOn, input.reason, requestIdRef.current.id, signal);
    },
    onSuccess: (outcome, { input, items }) => {
      requestIdRef.current = null;
      pendingTableFocus.current = true;
      setDialog(null);
      setBulkError("");
      setSelectedKeys(new Set());
      const titleByKey = new Map(items.map((item) => [item.rowKey, rowTitle(item)]));
      const skipped = outcome.skipped.map((entry) => ({
        title: titleByKey.get(workItemKey(entry)) ?? kindLabels[entry.kind],
        reason: entry.reason,
      }));
      setSkippedNotice(skipped.length > 0 ? { updatedCount: outcome.updated.length, skipped } : null);
      if (outcome.updated.length > 0) {
        toast.done(
          input.kind === "assign"
            ? `${itemCount(outcome.updated.length)} assigned.`
            : `${itemCount(outcome.updated.length)} given a new due date.`,
        );
      }
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access), refetchType: "none" });
      retry();
    },
    onError: (failure) => {
      if (isAuthError(failure)) {
        setDialog(null);
        onAccessChange(failure);
        return;
      }
      if (failure instanceof MyWorkScopeError) {
        setDialog(null);
        onAccessChange();
        return;
      }
      setBulkError(bulkFailureMessage(failure));
    },
  });

  function clearInteractionState() {
    setSelectedKeys(new Set());
    setDialog(null);
    setBulkError("");
    setSkippedNotice(null);
    requestIdRef.current = null;
  }

  function changeScope(next: WorkScope) {
    if (next === activeScope) return;
    clearInteractionState();
    setScope(next);
  }

  function changeKinds(next: WorkKind[]) {
    clearInteractionState();
    setSelectedKinds(next);
  }

  function changeUrgencies(next: WorkGroupKey[]) {
    setSelectedKeys(new Set());
    setSelectedUrgencies(next);
  }

  function clearFilters() {
    clearInteractionState();
    setSelectedKinds([]);
    setSelectedUrgencies([]);
  }

  function handleGroupPageChange(key: WorkGroupKey, page: number) {
    setSelectedKeys(new Set());
    goToGroupPage(key, page);
  }

  function openBulk(kind: "assign" | "due") {
    const items = kind === "assign" ? assignableChosen : movableChosen;
    if (items.length === 0) return;
    setBulkError("");
    setDialog({ kind, items, totalSelectedCount: chosen.length });
  }

  function submitBulk(input: BulkInput) {
    if (!dialog || dialog.items.length === 0) return;
    inflightRef.current?.abort();
    const controller = new AbortController();
    inflightRef.current = controller;
    bulkMutation.mutate({
      input,
      items: dialog.items,
      signal: withRequestTimeout(controller.signal),
    });
  }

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
  const visibleTotal = visibleGroupKeys.reduce((sum, key) => sum + data.groups[key].total, 0);
  const hasFilters = selectedKinds.length > 0 || selectedUrgencies.length > 0;
  const showOwner = activeScope !== "mine";
  const presentKinds = allVisibleRows.map((row) => row.kind);
  const kindOptions = availableKindOptions(activeScope, data.asked, presentKinds, selectedKinds);
  const showFilterBar = canManageTeam || total > 0 || hasFilters;
  const nextStep = activeScope === "mine" ? emptyNextSteps[access.role] : undefined;

  const refreshBanner = status === "error" && loadedAt ? (
    <Banner
      status="warning"
      role="status"
      title="Your work could not be refreshed"
      description={<>Showing results loaded at <DateText value={loadedAt} withTime />.</>}
      endContent={<Button label="Retry" variant="secondary" onClick={retry} />}
    />
  ) : null;

  const skippedBanner = skippedNotice ? (
    <Banner
      status="warning"
      role="status"
      title={skippedNotice.updatedCount > 0
        ? `${itemCount(skippedNotice.updatedCount)} updated, ${itemCount(skippedNotice.skipped.length)} skipped`
        : `${itemCount(skippedNotice.skipped.length)} left as they were`}
      description={skippedNotice.skipped.map(({ title, reason }) => `${title}: ${SKIP_REASONS[reason]}`).join(" ")}
      isDismissable
      onDismiss={() => setSkippedNotice(null)}
    />
  ) : null;

  const notice = refreshBanner && skippedBanner ? (
    <ContentStack>
      {refreshBanner}
      {skippedBanner}
    </ContentStack>
  ) : (refreshBanner ?? skippedBanner ?? undefined);

  const selectionToolbar = canManageTeam && toolbarSelectionState.hasSelection ? (
    <SelectionToolbarFrame aria-label="Bulk work item actions">
      <TableSelectionToolbar
        selection={toolbarSelectionState}
        label="Selected work items"
        clearLabel="Unselect all"
        renderSelectionLabel={(count) => `${count} selected`}
        startContent={narrow ? (
          assignableChosen.length > 0 && movableChosen.length > 0 ? (
            <>
              <Button label="Assign owner" variant="secondary" onClick={() => openBulk("assign")} />
              <MoreMenu
                label="More actions for the selected items"
                items={[{ label: "Move due date", onClick: () => openBulk("due") }]}
              />
            </>
          ) : assignableChosen.length > 0 ? (
            <Button label="Assign owner" variant="secondary" onClick={() => openBulk("assign")} />
          ) : movableChosen.length > 0 ? (
            <Button label="Move due date" variant="secondary" onClick={() => openBulk("due")} />
          ) : undefined
        ) : (
          <>
            <Button
              label="Assign owner"
              variant="secondary"
              isDisabled={assignableChosen.length === 0}
              onClick={() => openBulk("assign")}
            />
            <Button
              label="Move due date"
              variant="secondary"
              isDisabled={movableChosen.length === 0}
              onClick={() => openBulk("due")}
            />
          </>
        )}
      />
    </SelectionToolbarFrame>
  ) : undefined;

  const filterBarNode = showFilterBar ? (
    <SelectionToolbarSlot
      filterBar={(
        <MyWorkFilterBar
          canManageTeam={canManageTeam}
          scope={activeScope}
          onScopeChange={changeScope}
          kindOptions={kindOptions}
          selectedKinds={selectedKinds}
          onKindsChange={changeKinds}
          dueSoonDays={data.dueSoonDays}
          groups={data.groups}
          selectedUrgencies={selectedUrgencies}
          onUrgenciesChange={changeUrgencies}
          onClearFilters={clearFilters}
          visibleTotal={visibleTotal}
          asOf={data.asOf}
          hasFilters={hasFilters}
        />
      )}
      selectionToolbar={!narrow ? selectionToolbar : undefined}
    />
  ) : null;

  const urgencySummary = total > 0 ? <UrgencySummary groups={data.groups} scope={activeScope} /> : null;

  const controlsBand = filterBarNode || urgencySummary ? (
    <ContentStack>
      {filterBarNode}
      {urgencySummary}
    </ContentStack>
  ) : null;

  const emptyState = hasFilters ? (
    <EmptyState
      title="No items match"
      description="Change or clear the filters to see more work."
      headingLevel={2}
      actions={<Button label="Clear filters" variant="secondary" onClick={clearFilters} />}
    />
  ) : activeScope === "no_owner" ? (
    <EmptyState
      title="Everything has an owner"
      description="Open items missing an owner or assigned to someone who left the workspace appear here."
      headingLevel={2}
    />
  ) : activeScope === "everyone" ? (
    <EmptyState
      title="No open work in this workspace"
      description="Open items across every member of this workspace appear here."
      headingLevel={2}
    />
  ) : (
    <EmptyState
      title="Nothing is assigned to you"
      description={askedDescription(data.asked, access.role)}
      headingLevel={2}
      actions={nextStep && <Link href={views[nextStep.view].href} hasUnderline>{nextStep.label}</Link>}
    />
  );

  const overlays = (
    <>
      {opened?.kind === "remediation_task" && (
        <RemediationTaskDrawer
          access={access}
          taskId={opened.id}
          onClose={() => setOpened(undefined)}
          onAccessError={onAccessError}
          onFixed={(message) => { setOpened(undefined); toast.done(message); retry(); }}
        />
      )}
      {opened?.kind === "evidence_request" && opened.parentId && (
        <RequestSubmissionDrawer
          access={access}
          controlId={opened.parentId}
          requestId={opened.id}
          onClose={() => setOpened(undefined)}
          onAccessError={onAccessError}
          onSubmitted={(message) => { setOpened(undefined); toast.done(message); retry(); }}
        />
      )}
      {dialog?.kind === "assign" && (
        <BulkAssignOwnerDialog
          access={access}
          items={dialog.items}
          totalSelectedCount={dialog.totalSelectedCount}
          busy={bulkMutation.isPending}
          error={bulkError}
          onCancel={() => { setDialog(null); setBulkError(""); }}
          onConfirm={({ ownerMemberId, reason }) => submitBulk({ kind: "assign", ownerMemberId, reason })}
          onAuthFailure={onAccessError}
        />
      )}
      {dialog?.kind === "due" && (
        <BulkDueDateDialog
          items={dialog.items}
          totalSelectedCount={dialog.totalSelectedCount}
          busy={bulkMutation.isPending}
          error={bulkError}
          onCancel={() => { setDialog(null); setBulkError(""); }}
          onConfirm={({ dueOn, reason }) => submitBulk({ kind: "due", dueOn, reason })}
        />
      )}
    </>
  );

  const renderSection = ({ key, view }: { key: WorkGroupKey; view: GroupPageView }, index: number) => (
    <WorkGroupSection
      key={key}
      groupKey={key}
      scope={activeScope}
      view={view}
      dueSoonDays={data.dueSoonDays}
      asOf={data.asOf}
      access={access}
      showOwner={showOwner}
      selectedKeys={canManageTeam ? selectedKeys : undefined}
      onSelectedKeysChange={canManageTeam ? setSelectedKeys : undefined}
      onPageChange={handleGroupPageChange}
      onRetryPage={retryGroupPage}
      onOpen={open}
      tableRef={index === 0 ? firstTableRef : undefined}
      isBusy={isFetching}
    />
  );

  return (
    <Page type="overview" notice={notice} overlays={overlays} isBusy={isFetching}>
      {controlsBand}
      {visibleViews.length === 0 ? (
        emptyState
      ) : narrow && selectionToolbar ? (
        <ContentStack>
          {visibleViews.map((entry, index) => (
            <Fragment key={entry.key}>
              {index > 0 && <Divider />}
              {renderSection(entry, index)}
            </Fragment>
          ))}
          {selectionToolbar}
        </ContentStack>
      ) : (
        visibleViews.map((entry, index) => renderSection(entry, index))
      )}
    </Page>
  );
}
