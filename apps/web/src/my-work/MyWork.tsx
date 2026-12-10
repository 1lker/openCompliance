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
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import { meets } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import BulkAssignOwnerDialog from "./BulkAssignOwnerDialog";
import BulkDueDateDialog from "./BulkDueDateDialog";
import { availableKindOptions, groupTitle, MyWorkFilterBar } from "./MyWorkFilters";
import { myWorkKeys } from "./queries";
import {
  allWorkKinds,
  bulkAssignWorkOwner,
  bulkMoveWorkDueDate,
  bulkWorkItemKey,
  isBulkSelectable,
  MyWorkScopeError,
  workGroupKeys,
  workItemKey,
  workTotal,
  type BulkWorkSkipReason,
  type MyWork as MyWorkData,
  type WorkGroupKey,
  type WorkItem,
  type WorkKind,
  type WorkScope,
  type WorkState,
} from "./transport";
import { useMyWork, type GroupPageView } from "./useMyWork";
import WorkItemPeek, { workItemPeekKey, workPeekSearch } from "./WorkItemPeek";
import {
  hasReason,
  kindLabels,
  opensTaskInPlace,
  queueRows,
  rowTitle,
  Why,
  WorkTable,
  type OpenItem,
  type OpenMode,
  type QueueRow,
} from "./WorkTable";

export { kindLabels, queueRows, Why, WorkTable, type OpenItem, type OpenMode, type QueueRow };

/** The one line under the page title, shared by every shell that hosts this view. */
export const MY_WORK_DESCRIPTION = "Everything assigned to you, most urgent first.";

const SCOPE_DESCRIPTIONS: Record<WorkScope, string> = {
  mine: MY_WORK_DESCRIPTION,
  everyone: "Open work across the workspace, most urgent first.",
  no_owner: "Open work without an owner, most urgent first.",
};

const WORK_KIND_SET: ReadonlySet<string> = new Set(allWorkKinds);

const URGENCY_PARAM_BY_KEY: Record<WorkGroupKey, WorkState> = {
  overdue: "overdue",
  waiting: "waiting",
  dueSoon: "due_soon",
  upcoming: "upcoming",
  noDate: "no_date",
};

const URGENCY_KEY_BY_TOKEN: ReadonlyMap<string, WorkGroupKey> = new Map<string, WorkGroupKey>([
  ["overdue", "overdue"],
  ["waiting", "waiting"],
  ["due_soon", "dueSoon"],
  ["dueSoon", "dueSoon"],
  ["upcoming", "upcoming"],
  ["no_date", "noDate"],
  ["noDate", "noDate"],
]);

type ParsedMyWorkSearch = {
  scope: WorkScope;
  kinds: WorkKind[];
  urgencies: WorkGroupKey[];
  needsScopeNormalization: boolean;
};

function readSearchTokens(params: URLSearchParams, key: string): string[] {
  const tokens: string[] = [];
  for (const entry of params.getAll(key)) {
    for (const part of entry.split(",")) {
      const trimmed = part.trim();
      if (trimmed) tokens.push(trimmed);
    }
  }
  return tokens;
}

function parseMyWorkSearch(search: string, canManageTeam: boolean): ParsedMyWorkSearch {
  const params = new URLSearchParams(search);
  const rawScope = params.getAll("scope").at(-1)?.trim();
  const parsedScope: WorkScope =
    rawScope === "everyone" || rawScope === "no_owner" || rawScope === "mine"
      ? rawScope
      : "mine";
  const scope: WorkScope = canManageTeam ? parsedScope : "mine";
  const needsScopeNormalization = !canManageTeam && params.has("scope");

  const kindSet = new Set<WorkKind>();
  for (const token of readSearchTokens(params, "kind")) {
    if (WORK_KIND_SET.has(token)) {
      kindSet.add(token as WorkKind);
    }
  }
  const kinds = [...kindSet].sort();

  const urgencySet = new Set<WorkGroupKey>();
  for (const token of readSearchTokens(params, "urgency")) {
    const key = URGENCY_KEY_BY_TOKEN.get(token);
    if (key) urgencySet.add(key);
  }
  const urgencies = [...urgencySet].sort((a, b) =>
    URGENCY_PARAM_BY_KEY[a].localeCompare(URGENCY_PARAM_BY_KEY[b]),
  );

  return { scope, kinds, urgencies, needsScopeNormalization };
}

function buildMyWorkViewSearch({
  scope,
  kinds,
  urgencies,
  peek,
}: {
  scope: WorkScope;
  kinds: readonly WorkKind[];
  urgencies: readonly WorkGroupKey[];
  peek?: string | null;
}): string {
  const params = new URLSearchParams({ view: "my-work" });
  if (scope !== "mine") {
    params.set("scope", scope);
  }
  const sortedKinds = [...new Set(kinds)].sort();
  if (sortedKinds.length > 0) {
    params.set("kind", sortedKinds.join(","));
  }
  const sortedUrgencies = [...new Set(urgencies)]
    .map((key) => URGENCY_PARAM_BY_KEY[key])
    .sort();
  if (sortedUrgencies.length > 0) {
    params.set("urgency", sortedUrgencies.join(","));
  }
  if (peek) {
    params.set("peek", peek);
  }
  return `?${params.toString()}`;
}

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
      return "This update conflicts with an earlier one. Close and try again.";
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
  activePeekKey,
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
  activePeekKey: string | null;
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
      isDisabled={Boolean(isBusy) || view.status === "loading"}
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
          activePeekKey={activePeekKey}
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
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search?: string;
  onNavigateSearch?: (search: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const queryClient = useQueryClient();
  const canManageTeam = meets(access, TEAM_QUEUE_REQUIRES);
  const [localSearch, setLocalSearch] = useState("");
  const activeSearch = search ?? localSearch;
  const parsed = useMemo(() => parseMyWorkSearch(activeSearch, canManageTeam), [activeSearch, canManageTeam]);
  const {
    scope: activeScope,
    kinds: selectedKinds,
    urgencies: selectedUrgencies,
    needsScopeNormalization,
  } = parsed;
  const queryFilterKey = `${activeScope}|${selectedKinds.join(",")}`;
  const urgencyFilterKey = selectedUrgencies.join(",");
  const scopeDescription = SCOPE_DESCRIPTIONS[activeScope];
  const peekKey = new URLSearchParams(activeSearch).get("peek") || null;

  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(() => new Set());
  const [dialog, setDialog] = useState<BulkDialogState>(null);
  const [bulkError, setBulkError] = useState("");
  const [skippedNotice, setSkippedNotice] = useState<SkippedNotice | null>(null);
  const [actionItem, setActionItem] = useState<WorkItem>();
  const [bulkRefreshToken, setBulkRefreshToken] = useState(0);

  const headingRef = useRef<HTMLHeadingElement>(null);
  const firstTableRef = useRef<HTMLTableElement>(null);
  const nextBulkRefreshToken = useRef(0);
  const bulkFocusTarget = useRef<number | null>(null);
  const requestIdRef = useRef<{ key: string; id: string } | null>(null);
  const inflightRef = useRef<AbortController | null>(null);
  const onNavigateSearchRef = useRef(onNavigateSearch);
  onNavigateSearchRef.current = onNavigateSearch;
  useEffect(() => () => inflightRef.current?.abort(), []);

  const navigateSearch = useCallback((nextSearch: string, options?: NavigateSearchOptions) => {
    if (onNavigateSearchRef.current) {
      onNavigateSearchRef.current(nextSearch, options);
    } else {
      setLocalSearch(nextSearch);
    }
  }, []);

  const sessionHash = useMemo(() => JSON.stringify(myWorkKeys.all(access)), [access]);
  const lastSessionAsked = useRef<{ session: string; asked: readonly WorkKind[] } | null>(null);
  if (lastSessionAsked.current !== null && lastSessionAsked.current.session !== sessionHash) {
    lastSessionAsked.current = null;
  }

  const clearInteractionState = useCallback(() => {
    setSelectedKeys(new Set());
    setActionItem(undefined);
    setDialog(null);
    setBulkError("");
    setSkippedNotice(null);
    requestIdRef.current = null;
    bulkFocusTarget.current = null;
  }, []);

  useEffect(() => {
    if (!needsScopeNormalization) return;
    const normalized = buildMyWorkViewSearch({
      scope: "mine",
      kinds: selectedKinds,
      urgencies: selectedUrgencies,
      peek: peekKey,
    });
    navigateSearch(normalized, { replace: true, settled: true });
  }, [needsScopeNormalization, selectedKinds, selectedUrgencies, peekKey, navigateSearch]);

  const prevFilterKeysRef = useRef<{ query: string; urgency: string } | null>(null);
  useEffect(() => {
    const previous = prevFilterKeysRef.current;
    prevFilterKeysRef.current = { query: queryFilterKey, urgency: urgencyFilterKey };
    if (previous === null) return;
    if (previous.query !== queryFilterKey) {
      clearInteractionState();
    } else if (previous.urgency !== urgencyFilterKey) {
      setSelectedKeys(new Set());
    }
  }, [queryFilterKey, urgencyFilterKey, clearInteractionState]);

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

  if (data) {
    lastSessionAsked.current = { session: sessionHash, asked: data.asked };
  }
  const hasLoaded = lastSessionAsked.current !== null;

  const toast = useActionToast();
  const activePeekKey = actionItem || dialog !== null ? null : peekKey;
  const onAccessError = useCallback((failure: unknown) => {
    requestIdRef.current = null;
    setActionItem(undefined);
    setDialog(null);
    onAccessChange(failure instanceof ApiError ? failure : undefined);
  }, [onAccessChange]);
  const open = useCallback((item: WorkItem, mode: OpenMode = "peek") => {
    toast.clearFailures();
    if (mode === "action" || opensTaskInPlace(item, access)) {
      if (peekKey !== null) {
        navigateSearch(workPeekSearch(activeSearch, null), { unwindPeek: true, settled: true });
      }
      setActionItem(item);
      return;
    }
    setActionItem(undefined);
    navigateSearch(workPeekSearch(activeSearch, workItemPeekKey(item)), {
      replace: peekKey !== null,
      settled: true,
    });
  }, [access, activeSearch, navigateSearch, peekKey, toast]);
  const stepPeek = useCallback((nextKey: string) => {
    navigateSearch(workPeekSearch(activeSearch, nextKey), { replace: true, settled: true });
  }, [activeSearch, navigateSearch]);
  const closePeek = useCallback(() => {
    navigateSearch(workPeekSearch(activeSearch, null), { unwindPeek: true, settled: true });
  }, [activeSearch, navigateSearch]);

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
    if (
      bulkFocusTarget.current === null
      || bulkRefreshToken < bulkFocusTarget.current
      || dialog !== null
      || isFetching
    ) {
      return;
    }
    bulkFocusTarget.current = null;
    (firstTableRef.current ?? headingRef.current)?.focus({ preventScroll: true });
  }, [dialog, bulkRefreshToken, isFetching]);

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
      const token = ++nextBulkRefreshToken.current;
      bulkFocusTarget.current = token;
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
      void retry().finally(() => {
        setBulkRefreshToken(token);
      });
    },
    onError: (failure) => {
      if (isAuthError(failure)) {
        requestIdRef.current = null;
        setDialog(null);
        onAccessChange(failure);
        return;
      }
      if (failure instanceof MyWorkScopeError) {
        requestIdRef.current = null;
        setDialog(null);
        onAccessChange();
        return;
      }
      if (failure instanceof ApiError && failure.status === 409 && failure.code === "request_id_reused") {
        requestIdRef.current = null;
      }
      setBulkError(bulkFailureMessage(failure));
    },
  });

  function commitSearch(next: {
    scope: WorkScope;
    kinds: readonly WorkKind[];
    urgencies: readonly WorkGroupKey[];
  }) {
    const nextSearch = buildMyWorkViewSearch({
      scope: canManageTeam ? next.scope : "mine",
      kinds: next.kinds,
      urgencies: next.urgencies,
    });
    navigateSearch(nextSearch, { replace: true, settled: true });
  }

  function changeScope(next: WorkScope) {
    if (!canManageTeam || next === activeScope) return;
    clearInteractionState();
    commitSearch({ scope: next, kinds: selectedKinds, urgencies: selectedUrgencies });
  }

  function changeKinds(next: WorkKind[]) {
    clearInteractionState();
    commitSearch({ scope: activeScope, kinds: next, urgencies: selectedUrgencies });
  }

  function changeUrgencies(next: WorkGroupKey[]) {
    setSelectedKeys(new Set());
    commitSearch({ scope: activeScope, kinds: selectedKinds, urgencies: next });
  }

  function clearFilters() {
    clearInteractionState();
    commitSearch({ scope: activeScope, kinds: [], urgencies: [] });
  }

  function handleGroupPageChange(key: WorkGroupKey, page: number) {
    setSelectedKeys(new Set());
    if (peekKey !== null) {
      navigateSearch(workPeekSearch(activeSearch, null), { unwindPeek: true, settled: true });
    }
    goToGroupPage(key, page);
  }

  function openBulk(kind: "assign" | "due") {
    const items = kind === "assign" ? assignableChosen : movableChosen;
    if (items.length === 0) return;
    if (peekKey !== null) {
      navigateSearch(workPeekSearch(activeSearch, null), { unwindPeek: true, settled: true });
    }
    setActionItem(undefined);
    setBulkError("");
    setDialog({ kind, items, totalSelectedCount: chosen.length });
  }

  function closeBulkDialog() {
    requestIdRef.current = null;
    setDialog(null);
    setBulkError("");
  }

  function submitBulk(input: BulkInput) {
    if (!dialog || dialog.items.length === 0) return;
    inflightRef.current?.abort();
    const controller = new AbortController();
    inflightRef.current = controller;
    setBulkError("");
    bulkMutation.mutate({
      input,
      items: dialog.items,
      signal: withRequestTimeout(controller.signal),
    });
  }

  const hasFilters = selectedKinds.length > 0 || selectedUrgencies.length > 0;

  if (status === "unavailable") {
    return (
      <Page type="overview" description={scopeDescription} headingRef={headingRef}>
        <Banner status="warning" role="alert" title="My work is not available in this workspace" />
      </Page>
    );
  }
  if (!data && !hasLoaded && status === "loading") {
    return <WorkspacePending view="my-work" />;
  }
  if (!data && !hasLoaded && status === "error" && !canManageTeam && !hasFilters) {
    return (
      <Page type="overview" description={scopeDescription} headingRef={headingRef}>
        <Banner
          status="error"
          role="alert"
          title="Could not load your work"
          endContent={<Button label="Retry" onClick={() => { void retry(); }} />}
        />
      </Page>
    );
  }

  const total = data ? workTotal(data.groups) : 0;
  const visibleTotal = data ? visibleGroupKeys.reduce((sum, key) => sum + data.groups[key].total, 0) : 0;
  const showOwner = activeScope !== "mine";
  const presentKinds = allVisibleRows.map((row) => row.kind);
  const asked = data?.asked ?? (activeScope === "mine" ? (lastSessionAsked.current?.asked ?? []) : []);
  const kindOptions = availableKindOptions(activeScope, asked, presentKinds, selectedKinds);
  const showFilterBar = canManageTeam || total > 0 || hasFilters || (!data && kindOptions.length > 1);
  const nextStep = activeScope === "mine" ? emptyNextSteps[access.role] : undefined;

  const refreshBanner = data && status === "error" && loadedAt ? (
    <Banner
      status="warning"
      role="status"
      title="Your work could not be refreshed"
      description={<>Showing results loaded at <DateText value={loadedAt} withTime />.</>}
      endContent={<Button label="Retry" variant="secondary" onClick={() => { void retry(); }} />}
    />
  ) : null;

  const skippedBanner = skippedNotice ? (
    <Banner
      status="warning"
      role="status"
      title={skippedNotice.updatedCount > 0
        ? `${itemCount(skippedNotice.updatedCount)} updated, ${itemCount(skippedNotice.skipped.length)} skipped`
        : skippedNotice.skipped.length === 1
          ? "1 item left as it was"
          : `${skippedNotice.skipped.length} items left as they were`}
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
          groups={data?.groups}
          selectedUrgencies={selectedUrgencies}
          onUrgenciesChange={changeUrgencies}
          onClearFilters={clearFilters}
          total={total}
          visibleTotal={visibleTotal}
          asOf={data?.asOf}
          isLoaded={Boolean(data)}
          hasFilters={hasFilters}
        />
      )}
      selectionToolbar={!narrow ? selectionToolbar : undefined}
    />
  ) : undefined;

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
      description="Control reviews, evidence requests, remediations, checks, policies and vendor reviews appear here."
      headingLevel={2}
    />
  ) : (
    <EmptyState
      title="Nothing is assigned to you"
      description={askedDescription(data?.asked ?? [], access.role)}
      headingLevel={2}
      actions={nextStep && <Link href={views[nextStep.view].href} hasUnderline>{nextStep.label}</Link>}
    />
  );

  const assignDialog = dialog?.kind === "assign" ? dialog : null;
  const dueDialog = dialog?.kind === "due" ? dialog : null;
  const overlays = (
    <>
      <WorkItemPeek
        access={access}
        rows={allVisibleRows}
        asOf={data?.asOf ?? ""}
        ready={Boolean(data)}
        peekKey={dialog !== null ? null : peekKey}
        actionItem={actionItem}
        originLabel="My work"
        onStepPeek={stepPeek}
        onClosePeek={closePeek}
        onStartAction={(item) => open(item, "action")}
        onCloseAction={() => setActionItem(undefined)}
        onAccessError={onAccessError}
        onMutated={(message) => {
          toast.done(message);
          void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access), refetchType: "none" });
          void retry();
        }}
      />
      <OverlayPresence value={assignDialog}>
        {(activeDialog) => (
          <BulkAssignOwnerDialog
            access={access}
            items={activeDialog.items}
            totalSelectedCount={activeDialog.totalSelectedCount}
            busy={bulkMutation.isPending}
            error={bulkError}
            returnFocusFallbackRef={headingRef}
            onCancel={closeBulkDialog}
            onConfirm={({ ownerMemberId, reason }) => submitBulk({ kind: "assign", ownerMemberId, reason })}
            onAuthFailure={onAccessError}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={dueDialog}>
        {(activeDialog) => (
          <BulkDueDateDialog
            items={activeDialog.items}
            totalSelectedCount={activeDialog.totalSelectedCount}
            asOf={data?.asOf ?? ""}
            busy={bulkMutation.isPending}
            error={bulkError}
            returnFocusFallbackRef={headingRef}
            onCancel={closeBulkDialog}
            onConfirm={({ dueOn, reason }) => submitBulk({ kind: "due", dueOn, reason })}
          />
        )}
      </OverlayPresence>
    </>
  );

  const renderSection = (
    { key, view }: { key: WorkGroupKey; view: GroupPageView },
    index: number,
    loaded: MyWorkData,
  ) => (
    <WorkGroupSection
      key={key}
      groupKey={key}
      scope={activeScope}
      view={view}
      dueSoonDays={loaded.dueSoonDays}
      asOf={loaded.asOf}
      access={access}
      showOwner={showOwner}
      selectedKeys={canManageTeam ? selectedKeys : undefined}
      onSelectedKeysChange={canManageTeam ? setSelectedKeys : undefined}
      onPageChange={handleGroupPageChange}
      onRetryPage={retryGroupPage}
      onOpen={open}
      activePeekKey={activePeekKey}
      tableRef={index === 0 ? firstTableRef : undefined}
      isBusy={isFetching}
    />
  );

  return (
    <Page
      type="overview"
      description={scopeDescription}
      headingRef={headingRef}
      toolbar={filterBarNode}
      notice={notice}
      overlays={overlays}
      isBusy={isFetching}
    >
      {!data ? (
        status === "error" ? (
          <Banner
            status="error"
            role="alert"
            title="Could not load your work"
            endContent={<Button label="Retry" onClick={() => { void retry(); }} />}
          />
        ) : (
          <RegionSkeleton label="Loading work queue" rows={5} />
        )
      ) : visibleViews.length === 0 ? (
        emptyState
      ) : narrow && selectionToolbar ? (
        <ContentStack>
          {visibleViews.map((entry, index) => (
            <Fragment key={entry.key}>
              {index > 0 && <Divider />}
              {renderSection(entry, index, data)}
            </Fragment>
          ))}
          {selectionToolbar}
        </ContentStack>
      ) : (
        visibleViews.map((entry, index) => renderSection(entry, index, data))
      )}
    </Page>
  );
}
