import { usePageGroups } from "../ui/layout/GroupedRegister";
import { SignatureRequests } from "../policies/SignatureRequests";
import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { useTableSelectionState } from "@astryxdesign/core/Table";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import type { Assignment } from "../policy-acknowledgements/transport";
import { invalidateControlData } from "../controls/useControlRegister";
import { isAuthError } from "../shared/apiError";
import { refuseUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useIsAutoHeightViewport, useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatCount } from "../ui/format";
import {
  ContentStack,
  EmptyState,
  HomeCard,
  HomeFocus,
  HomePanel,
  HomeStack,
  Page,
  PageFailure,
  SelectionToolbarFrame,
  SelectionToolbarSlot,
} from "../ui/layout";
import { WorkGroup, WorkGroups } from "../ui/MyWorkLayout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Pager } from "../ui/states";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WorkspacePending } from "../WorkspaceFeedback";
import { OwnComputerCard } from "../people-register/OwnComputerCard";
import { myDevicesQuery } from "../people-register/queries";
import { workspaceHref } from "../routes/paths";
import { views } from "../workspace-nav";
import { meets, TEAM_QUEUE_REQUIRES } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { AdHocTaskForm } from "./AdHocTaskForm";
import { notConfirmedMessage, useLostAnswers } from "../data/useLostAnswers";
import BulkAssignOwnerDialog from "./BulkAssignOwnerDialog";
import BulkDueDateDialog from "./BulkDueDateDialog";
import { availableKindOptions, groupTitle, MyWorkFilterBar } from "./MyWorkFilters";
import { ParticipantPolicy } from "./ParticipantPolicy";
import { TesterStart } from "./TesterStart";
import { ReviewerStart } from "./ReviewerStart";
import { startViews } from "./startWork";
import { ParticipantProgress, useParticipantProgress } from "./ParticipantProgress";
import { myWorkKeys } from "./queries";
import {
  allWorkKinds,
  bulkAssignWorkOwner,
  bulkMoveWorkDueDate,
  bulkWorkItemKey,
  groupRecords,
  isBulkSelectable,
  MyWorkScopeError,
  workGroupKeys,
  workItemKey,
  workRecordTotal,
  type BulkWorkSkipReason,
  type MyWork as MyWorkData,
  type WorkGroupKey,
  type WorkItem,
  type WorkKind,
  type WorkScope,
  type WorkState,
} from "./transport";
import { useMyWork, workTitleId, type GroupPages, type GroupPageView } from "./useMyWork";
import WorkItemPeek, { workItemPeekKey, workPeekSearch } from "./WorkItemPeek";
import {
  workKindLabel,
  opensTaskInPlace,
  queueRows,
  rowTitle,
  WorkRows,
  type OpenItem,
  type OpenMode,
  type QueueRow,
  type WorkRowSelection,
} from "./WorkTable";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { ActionLink } from "../ui/layout/ActionLink";

export { workKindLabel, queueRows, WorkRows, type OpenMode, type QueueRow };

const WORK_KIND_SET: ReadonlySet<string> = new Set(allWorkKinds);

const URGENCY_PARAM_BY_KEY: Record<WorkGroupKey, WorkState> = {
  overdue: "overdue",
  waiting: "waiting",
  dueToday: "due_today",
  dueSoon: "due_soon",
  upcoming: "upcoming",
  noDate: "no_date",
};

const URGENCY_KEY_BY_TOKEN: ReadonlyMap<string, WorkGroupKey> = new Map<string, WorkGroupKey>([
  ["overdue", "overdue"],
  ["waiting", "waiting"],
  ["due_today", "dueToday"],
  ["dueToday", "dueToday"],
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
  /** The later pages of long groups, so Back, reload and a shared link return to the page that was open. */
  pages: GroupPages;
  needsScopeNormalization: boolean;
};

const PAGES_PARAM = "pages";

/** Reads the `pages` parameter; anything that is not a list of cursors starts that group on its first page. */
function parseGroupPages(raw: string | null): GroupPages {
  if (!raw) return {};
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return {};
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) return {};
  const pages: GroupPages = {};
  for (const [token, entries] of Object.entries(value)) {
    const key = URGENCY_KEY_BY_TOKEN.get(token);
    if (!key || !Array.isArray(entries)) continue;
    const chain: { startIndex: number; cursor: string }[] = [];
    for (const entry of entries) {
      if (!Array.isArray(entry) || entry.length !== 2) {
        chain.length = 0;
        break;
      }
      const [startIndex, cursor] = entry as unknown[];
      if (typeof startIndex !== "number" || !Number.isSafeInteger(startIndex) || startIndex < 2
        || typeof cursor !== "string" || cursor.length === 0) {
        chain.length = 0;
        break;
      }
      chain.push({ startIndex, cursor });
    }
    if (chain.length > 0) pages[key] = chain;
  }
  return pages;
}

function encodeGroupPages(pages: GroupPages): string | null {
  const encoded: Record<string, [number, string][]> = {};
  for (const key of workGroupKeys) {
    const chain = pages[key];
    if (chain && chain.length > 0) encoded[URGENCY_PARAM_BY_KEY[key]] = chain.map((entry) => [entry.startIndex, entry.cursor]);
  }
  return Object.keys(encoded).length > 0 ? JSON.stringify(encoded) : null;
}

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

  const pages = parseGroupPages(params.get(PAGES_PARAM));

  return { scope, kinds, urgencies, pages, needsScopeNormalization };
}

function buildMyWorkViewSearch({
  scope,
  kinds,
  urgencies,
  pages,
  q,
  peek,
}: {
  scope: WorkScope;
  kinds: readonly WorkKind[];
  urgencies: readonly WorkGroupKey[];
  pages?: GroupPages;
  q: string;
  peek?: string | null;
}): string {
  const params = new URLSearchParams({ view: "my-work" });
  if (q) params.set("q", q);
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
  const encodedPages = pages ? encodeGroupPages(pages) : null;
  if (encodedPages) {
    params.set(PAGES_PARAM, encodedPages);
  }
  if (peek) {
    params.set("peek", peek);
  }
  return `?${params.toString()}`;
}

/** The next step an empty queue offers: the list that holds this role's work. */
const emptyNextSteps: Partial<Record<WorkspaceAccess["role"], "engagements" | "findings" | "assigned-policies">> = {
  reviewer: "engagements",
  tester: "findings",
  participant: "assigned-policies",
};


type BulkDialogState =
  | { kind: "assign"; items: QueueRow[]; skippedItems: QueueRow[] }
  | { kind: "due"; items: QueueRow[]; skippedItems: QueueRow[] }
  | null;

type BulkInput =
  | { kind: "assign"; ownerMemberId: string; reason?: string }
  | { kind: "due"; dueOn: string; reason: string };

type SkippedNotice = {
  updatedCount: number;
  skipped: Array<{ item?: WorkItem; kind: WorkKind; reason: BulkWorkSkipReason }>;
};

function itemCount(count: number): string {
  return translate("myWork.items", { count, value: formatInlineCount(count) });
}

/** The group's count, in records as Home and the queue's total count them; the pager under the rows says which page is shown. */
function groupCountLabel(view: GroupPageView): string {
  return formatCount(groupRecords(view.group));
}

/** In place of a key of this screen's texts: the shared text of a change whose answer never arrived. */
const NOT_CONFIRMED = "not-confirmed";

function bulkFailureKey(failure: unknown, unconfirmed: boolean): string {
  if (failure instanceof ApiError) {
    if (failure.code === "invalid_due_date") return "myWork.date.tooEarly";
    if (failure.code === "evidence_request_assignee_role_not_allowed") {
      return "myWork.bulk.notEligible";
    }
    if (failure.code === "invalid_remediation_owner" || failure.status === 422) {
      return "myWork.bulk.notOwner";
    }
    if (failure.status === 404) {
      return "myWork.bulk.notAvailable";
    }
    if (failure.status === 409 && failure.code === "request_id_reused") {
      return "myWork.bulk.conflict";
    }
    if (failure.status === 400) {
      return "myWork.bulk.invalid";
    }
  }
  return unconfirmed ? NOT_CONFIRMED : "myWork.bulk.failed";
}

/** A group's select-all box: checked when every selectable row of the group is, mixed when some are. */
function groupSelectionValue(rows: readonly QueueRow[], selectedKeys: ReadonlySet<string>): boolean | "indeterminate" {
  const selectable = rows.filter(isBulkSelectable);
  const selectedCount = selectable.filter((row) => selectedKeys.has(row.rowKey)).length;
  if (selectedCount === 0) return false;
  return selectedCount === selectable.length ? true : "indeterminate";
}

function WorkGroupSection({
  isStart,
  startAnswers,
  isAlone,
  leadingPolicies,
  groupKey,
  scope,
  view,
  dueSoonDays,
  asOf,
  access,
  showOwner,
  selectedKeys,
  onSelectedKeysChange,
  hasSelectionColumn,
  onPageChange,
  onRetryPage,
  onOpen,
  activePeekKey,
  isBusy,
  isOpen,
  onOpenChange,
}: {
  /** The outside roles' leading group: its first engagement or finding opens as the start card, not as a row. */
  isStart: boolean;
  /** The answers sent to the auditor in the start card's engagement, which the card lists. */
  startAnswers: WorkItem[];
  /** That one item is all the page has, so its card opens the page with a sentence. */
  isAlone: boolean;
  leadingPolicies?: Assignment[];
  groupKey: WorkGroupKey;
  scope: WorkScope;
  view: GroupPageView;
  dueSoonDays: number | null;
  asOf: string;
  access: WorkspaceAccess;
  showOwner: boolean;
  selectedKeys?: Set<string>;
  onSelectedKeysChange?: (updater: Set<string> | ((previous: Set<string>) => Set<string>)) => void;
  /** Whether the rows carry the selection slot. A queue that lists several groups sets it for all of them, so every title starts at one place. */
  hasSelectionColumn: boolean;
  onPageChange: (key: WorkGroupKey, page: number) => void;
  onRetryPage: (key: WorkGroupKey) => void;
  onOpen: OpenItem;
  activePeekKey: string | null;
  isBusy?: boolean;
  isOpen: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const headingId = `my-work-${groupKey}`;
  const title = groupTitle(groupKey, scope);
  const rows = useMemo(() => queueRows(view.group.items, groupKey), [view.group.items, groupKey]);
  const showPagination = !view.isRestoring && (view.page > 1 || view.group.nextCursor !== null);
  const pagination = showPagination ? (
    <Pager
      label={t("myWork.range.pages", { title })}
      page={view.page}
      pageSize={REGISTER_PAGE_SIZE}
      itemCount={rows.length}
      hasMore={view.group.nextCursor !== null}
      isDisabled={Boolean(isBusy) || view.status === "loading"}
      onChange={(target) => onPageChange(groupKey, target)}
    />
  ) : undefined;

  const offersSelection = hasSelectionColumn && Boolean(selectedKeys && onSelectedKeysChange);
  const selection: WorkRowSelection | undefined = offersSelection && selectedKeys && onSelectedKeysChange ? {
    selectedKeys,
    onSelectedChange: (row, isSelected) => onSelectedKeysChange((previous) => {
      const next = new Set(previous);
      if (isSelected) next.add(row.rowKey);
      else next.delete(row.rowKey);
      return next;
    }),
  } : undefined;
  const groupHasSelectableRows = rows.some(isBulkSelectable);
  const selectAll = offersSelection && selectedKeys && onSelectedKeysChange ? (
    groupHasSelectableRows && !view.isRestoring ? (
      <CheckboxInput
        label={t("myWork.range.selectAll", { title })}
        isLabelHidden
        value={groupSelectionValue(rows, selectedKeys)}
        onChange={(checked) => onSelectedKeysChange((previous) => {
          const next = new Set(previous);
          for (const row of rows) {
            if (!isBulkSelectable(row)) continue;
            if (checked) next.add(row.rowKey);
            else next.delete(row.rowKey);
          }
          return next;
        })}
      />
    ) : null
  ) : undefined;
  const countLabel = view.isRestoring ? undefined : groupCountLabel(view);
  const withinDays = groupKey === "dueSoon" && dueSoonDays !== null
    ? t("myWork.within", { count: dueSoonDays, value: formatInlineCount(dueSoonDays) })
    : undefined;

  // Keep paginated groups intact so their range, keyboard focus and cursor still describe the same rows.
  const first = rows[0];
  const assignment = first?.kind === "policy_acknowledgement" && !showPagination && !view.isRestoring
    ? leadingPolicies?.find((entry) => entry.id === first.id && entry.policyId === first.parentId
      && entry.revision === first.revision && entry.title === first.title)
    : undefined;
  const policyCard = first && assignment
    ? <ParticipantPolicy access={access} item={first} assignment={assignment} asOf={asOf} />
    : null;
  const startCard = !first || !isStart || showPagination || view.isRestoring ? null
    : first.kind === "engagement" ? <ReviewerStart access={access} item={first} answers={startAnswers} isAlone={isAlone} />
    : first.kind === "finding" ? <TesterStart access={access} item={first} isAlone={isAlone} />
    : null;
  const leadCard = policyCard ?? startCard;
  if (leadCard && rows.length === 1) return leadCard;

  const body = (
    <>
      {view.isRestoring ? (
        <RegionSkeleton label={t("myWork.range.loading", { title })} rows={5} />
      ) : rows.length === 0 && view.page > 1 ? (
        <EmptyState
          variant="no-results"
          placement="region"
          action={<Button label={t("myWork.range.first")} variant="secondary" onClick={() => onPageChange(groupKey, 1)} />}
        >
          {t("myWork.range.noItems")}
        </EmptyState>
      ) : (
        <WorkRows
          rows={leadCard ? rows.slice(1) : rows}
          headingId={headingId}
          asOf={asOf}
          access={access}
          onOpen={onOpen}
          activePeekKey={activePeekKey}
          showOwner={showOwner}
          selection={selection}
          isBusy={isBusy || view.status === "loading"}
          scope={scope}
        />
      )}
      {pagination}
      {view.status === "error" && (
        <PageFailure
          kind="refresh"
          title={t("myWork.range.failed")}
          onRetry={() => onRetryPage(groupKey)}
        />
      )}
    </>
  );
  if (access.role === "participant" && scope === "mine") {
    return (
      <>
        {policyCard}
        <HomeCard title={title} headingId={headingId} level={3} meta={showPagination ? countLabel : withinDays}>
          {body}
        </HomeCard>
      </>
    );
  }
  const group = (
    <WorkGroup
      title={title}
      headingId={headingId}
      tone={groupKey === "overdue" ? "danger" : groupKey === "dueToday" ? "attention" : "neutral"}
      count={startCard ? formatCount(groupRecords(view.group) - 1) : countLabel}
      meta={withinDays}
      selection={selectAll}
      isOpen={isOpen || rows.some((row) => workItemPeekKey(row) === activePeekKey)}
      onOpenChange={onOpenChange}
    >
      {body}
    </WorkGroup>
  );
  return startCard ? <>{startCard}{group}</> : group;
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
  const { t } = useTranslation("workspace-admin");
  const narrow = useIsNarrow();
  const isAutoHeight = useIsAutoHeightViewport();
  const queryClient = useQueryClient();
  const canManageTeam = meets(access, TEAM_QUEUE_REQUIRES);
  const [creatingTask, setCreatingTask] = useState(false);
  const [localSearch, setLocalSearch] = useState("");
  const activeSearch = search ?? localSearch;
  const parsed = useMemo(() => parseMyWorkSearch(activeSearch, canManageTeam), [activeSearch, canManageTeam]);
  const {
    scope: activeScope,
    kinds: selectedKinds,
    urgencies: selectedUrgencies,
    pages: groupPages,
    needsScopeNormalization,
  } = parsed;
  const q = (new URLSearchParams(activeSearch).get("q") ?? "").trim();
  const queryFilterKey = `${activeScope}|${selectedKinds.join(",")}|${q}`;
  const urgencyFilterKey = selectedUrgencies.join(",");
  const { groupOpen, toggle: toggleGroup } = usePageGroups(access, `my-work:${activeScope}`);
  const showsProgress = access.role === "participant" && activeScope === "mine";
  const progress = useParticipantProgress(access, showsProgress);
  const hasProgress = progress.policy !== null || progress.training !== null || progress.devices.length > 0;
  const ownComputer = useQuery({
    ...myDevicesQuery(access),
    // Outside reviewers and testers are never asked about a computer.
    enabled: activeScope === "mine" && (access.role === "participant" || access.role === "operator"),
    refetchOnWindowFocus: false,
    meta: { shellBackground: true },
    select: (mine) => mine.ownComputer,
  }).data;
  const peekKey = new URLSearchParams(activeSearch).get("peek") || null;

  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(() => new Set());
  const [dialog, setDialog] = useState<BulkDialogState>(null);
  const [bulkErrorKey, setBulkError] = useState("");
  const bulkError = bulkErrorKey === NOT_CONFIRMED ? notConfirmedMessage() : bulkErrorKey ? t(bulkErrorKey, { limit: formatInlineCount(REGISTER_PAGE_SIZE) }) : "";
  const [skippedNotice, setSkippedNotice] = useState<SkippedNotice | null>(null);
  const [actionItem, setActionItem] = useState<WorkItem>();
  const [bulkRefreshToken, setBulkRefreshToken] = useState(0);

  const headingRef = useRef<HTMLHeadingElement>(null);
  const nextBulkRefreshToken = useRef(0);
  const bulkFocusTarget = useRef<number | null>(null);
  const requestIdRef = useRef<{ key: string; id: string } | null>(null);
  const { noteFailure, hasLost, forget: forgetLostAnswers } = useLostAnswers();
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
    forgetLostAnswers();
    bulkFocusTarget.current = null;
  }, [forgetLostAnswers]);

  useEffect(() => {
    if (!needsScopeNormalization) return;
    const normalized = buildMyWorkViewSearch({
      scope: "mine",
      kinds: selectedKinds,
      urgencies: selectedUrgencies,
      q,
      pages: groupPages,
      peek: peekKey,
    });
    navigateSearch(normalized, { replace: true, settled: true });
  }, [needsScopeNormalization, q, selectedKinds, selectedUrgencies, groupPages, peekKey, navigateSearch]);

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

  /** The pages of long groups live in the address, so Back, reload and a refresh keep the one that was open. */
  const changePages = useCallback((next: GroupPages) => {
    navigateSearch(
      buildMyWorkViewSearch({ q, scope: activeScope, kinds: selectedKinds, urgencies: selectedUrgencies, pages: next }),
      { replace: true, settled: true },
    );
  }, [activeScope, navigateSearch, q, selectedKinds, selectedUrgencies]);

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
    pages: groupPages,
    q,
    onPagesChange: changePages,
  });

  if (data) {
    lastSessionAsked.current = { session: sessionHash, asked: data.asked };
  }
  const hasLoaded = lastSessionAsked.current !== null;

  const toast = useActionToast();
  const activePeekKey = actionItem || dialog !== null ? null : peekKey;
  const onAccessError = useCallback((failure: unknown) => {
    const close = () => {
      requestIdRef.current = null;
      forgetLostAnswers();
      setActionItem(undefined);
      setDialog(null);
    };
    // A refused save stays in its drawer with what was entered while the drawer holds the refusal.
    if (isAuthError(failure)) refuseUnlessDeferred(onAccessChange, failure, close);
    else {
      close();
      onAccessChange(failure instanceof ApiError ? failure : undefined);
    }
  }, [onAccessChange, forgetLostAnswers]);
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

  const hasFilters = Boolean(q) || selectedKinds.length > 0 || selectedUrgencies.length > 0;
  const opensWithStart = (access.role === "reviewer" || access.role === "tester") && !hasFilters;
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
  const { views: visibleViews, answers: startAnswers } = useMemo(() => {
    const entries: Array<{ key: WorkGroupKey; view: GroupPageView }> = [];
    for (const key of visibleGroupKeys) {
      const view = groupView(key);
      if (view) entries.push({ key, view });
    }
    return opensWithStart ? startViews(entries) : { views: entries, answers: [] };
  }, [visibleGroupKeys, groupView, opensWithStart]);

  const allVisibleRows = useMemo(
    () => visibleViews.flatMap(({ key, view }) => queueRows(view.group.items, key)),
    [visibleViews],
  );

  /** The first row on screen, which takes focus once a bulk change has been read back. */
  const firstVisibleRowKey = useRef<string | null>(null);
  firstVisibleRowKey.current = allVisibleRows[0]?.rowKey ?? null;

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
    const firstRow = firstVisibleRowKey.current;
    const firstTitle = firstRow ? document.getElementById(workTitleId(firstRow)) : null;
    (firstTitle ?? headingRef.current)?.focus({ preventScroll: true });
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
      forgetLostAnswers();
      const token = ++nextBulkRefreshToken.current;
      bulkFocusTarget.current = token;
      setDialog(null);
      setBulkError("");
      setSelectedKeys(new Set());
      const itemByKey = new Map(items.map((item) => [item.rowKey, item]));
      const skipped = outcome.skipped.map((entry) => ({
        item: itemByKey.get(workItemKey(entry)),
        kind: entry.kind,
        reason: entry.reason,
      }));
      setSkippedNotice(skipped.length > 0 ? { updatedCount: outcome.updated.length, skipped } : null);
      if (outcome.updated.length > 0) {
        toast.done(
          input.kind === "assign"
            ? t("myWork.bulk.assigned", { count: outcome.updated.length, value: formatInlineCount(outcome.updated.length) })
            : t("myWork.bulk.moved", { count: outcome.updated.length, value: formatInlineCount(outcome.updated.length) }),
        );
      }
      if (items.some((item) => item.kind === "control_owner" || item.kind === "control_review")) {
        invalidateControlData(queryClient, access);
      }
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access), refetchType: "none" });
      void retry().finally(() => {
        setBulkRefreshToken(token);
      });
    },
    onError: (failure) => {
      if (isAuthError(failure)) {
        refuseUnlessDeferred(onAccessChange, failure, () => {
          requestIdRef.current = null;
          forgetLostAnswers();
          setDialog(null);
        });
        return;
      }
      if (failure instanceof MyWorkScopeError) {
        requestIdRef.current = null;
        forgetLostAnswers();
        setDialog(null);
        onAccessChange();
        return;
      }
      const unconfirmed = requestIdRef.current !== null && noteFailure(failure, requestIdRef.current.id);
      if (failure instanceof ApiError && failure.status === 409 && failure.code === "request_id_reused") {
        requestIdRef.current = null;
      }
      setBulkError(bulkFailureKey(failure, unconfirmed));
    },
  });

  const searchBox = useDebouncedSearch(q, (value) => {
    commitSearch({ scope: activeScope, kinds: selectedKinds, urgencies: selectedUrgencies, q: value });
  }, { discardOn: activeSearch });

  function commitSearch(next: {
    scope: WorkScope;
    kinds: readonly WorkKind[];
    urgencies: readonly WorkGroupKey[];
    q?: string;
  }, history: "replace" | "push" = "replace") {
    const nextSearch = buildMyWorkViewSearch({
      q: next.q ?? searchBox.takeCommittedDraft(),
      scope: canManageTeam ? next.scope : "mine",
      kinds: next.kinds,
      urgencies: next.urgencies,
    });
    navigateSearch(nextSearch, { replace: history === "replace", settled: true });
  }

  /** A tab switches the scope as a new history entry, so Back returns to the scope before. */
  function changeScope(next: WorkScope) {
    if (!canManageTeam || next === activeScope) return;
    clearInteractionState();
    commitSearch({ scope: next, kinds: selectedKinds, urgencies: selectedUrgencies }, "push");
  }

  /** The queue in another scope as a link, with the kind and urgency filters kept. */
  function scopeHref(next: WorkScope): string {
    const params = new URLSearchParams(buildMyWorkViewSearch({ q, scope: next, kinds: selectedKinds, urgencies: selectedUrgencies }));
    params.delete("view");
    return workspaceHref("my-work", params);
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
    searchBox.reset();
    commitSearch({ scope: activeScope, kinds: [], urgencies: [], q: "" });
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
    const skippedItems = chosen.filter((row) =>
      kind === "assign" ? row.canAssignOwner !== true : row.canMoveDueDate !== true,
    );
    if (peekKey !== null) {
      navigateSearch(workPeekSearch(activeSearch, null), { unwindPeek: true, settled: true });
    }
    setActionItem(undefined);
    setBulkError("");
    setDialog({ kind, items, skippedItems });
  }

  function closeBulkDialog() {
    if (hasLost()) {
      // A change whose answer never arrived may have been saved, so the queue is read again.
      forgetLostAnswers();
      if (dialog?.items.some((item) => item.kind === "control_owner" || item.kind === "control_review")) {
        invalidateControlData(queryClient, access);
      }
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access), refetchType: "none" });
      void retry();
    }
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

  if (!data && !hasLoaded && status === "loading") {
    return <WorkspacePending view="my-work" />;
  }
  if (!data && !hasLoaded && status === "error" && !canManageTeam && !hasFilters) {
    return (
      <Page type="overview" headingRef={headingRef}>
        <PageFailure
          kind="load"
          title={t("myWork.loadFailed")}
          onRetry={() => { void retry(); }}
        />
      </Page>
    );
  }

  // The answers on an auditor's start card are part of that card, not items of their own.
  const total = data ? workRecordTotal(data.groups) - startAnswers.length : 0;
  const showOwner = activeScope !== "mine";
  const presentKinds = allVisibleRows.map((row) => row.kind);
  const asked = data?.asked ?? (activeScope === "mine" ? (lastSessionAsked.current?.asked ?? []) : []);
  const kindOptions = availableKindOptions(activeScope, asked, presentKinds, selectedKinds);
  const showFilterBar = showsProgress || access.role === "reviewer" || access.role === "tester"
    ? total > 1 || hasFilters
    : canManageTeam || total > 0 || hasFilters || (!data && kindOptions.length > 1);
  const nextStep = activeScope === "mine" ? emptyNextSteps[access.role] : undefined;
  // One group with something to select gives every group the selection column, so the item columns of all groups line up.
  const hasSelectionColumn = allVisibleRows.some(isBulkSelectable);

  const refreshBanner = data && status === "error" && loadedAt ? (
    <PageFailure
      kind="refresh"
      title={t("myWork.refreshFailed")}
      description={<Trans ns="workspace-admin" i18nKey="myWork.lastLoaded" components={{ date: <DateText value={loadedAt} withTime /> }} />}
      onRetry={() => { void retry(); }}
    />
  ) : null;

  const skippedBanner = skippedNotice ? (
    <Banner
      status="warning"
      role="status"
      title={skippedNotice.updatedCount > 0
        ? t("myWork.bulk.updated", {
          updated: itemCount(skippedNotice.updatedCount),
          skipped: itemCount(skippedNotice.skipped.length),
        })
        : t("myWork.bulk.unchanged", {
          count: skippedNotice.skipped.length,
          value: formatInlineCount(skippedNotice.skipped.length),
        })}
      description={skippedNotice.skipped.map(({ item, kind, reason }) =>
        t("myWork.bulk.skippedDetails", {
          title: item ? rowTitle(item) : workKindLabel(kind),
          reason: t(`myWork.bulk.skip.${reason}`),
        }),
      ).join(" ")}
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
    <SelectionToolbarFrame
      aria-label={t("myWork.bulk.actions")}
      selection={toolbarSelectionState}
      label={t("myWork.bulk.selection")}
      clearLabel={t("myWork.bulk.unselect")}
      renderSelectionLabel={(count) => t("myWork.bulk.count", { value: formatInlineCount(count) })}
      startContent={narrow ? (
        assignableChosen.length > 0 && movableChosen.length > 0 ? (
          <>
            <Button label={t("myWork.bulk.assignOwner")} variant="secondary" onClick={() => openBulk("assign")} />
            <MoreMenu
              label={t("myWork.bulk.more")}
              items={[{ label: t("myWork.bulk.moveDueDate"), onClick: () => openBulk("due") }]}
            />
          </>
        ) : assignableChosen.length > 0 ? (
          <Button label={t("myWork.bulk.assignOwner")} variant="secondary" onClick={() => openBulk("assign")} />
        ) : movableChosen.length > 0 ? (
          <Button label={t("myWork.bulk.moveDueDate")} variant="secondary" onClick={() => openBulk("due")} />
        ) : undefined
      ) : (
        <>
          <Button
            label={t("myWork.bulk.assignOwner")}
            variant="secondary"
            isDisabled={assignableChosen.length === 0}
            onClick={() => openBulk("assign")}
          />
          <Button
            label={t("myWork.bulk.moveDueDate")}
            variant="secondary"
            isDisabled={movableChosen.length === 0}
            onClick={() => openBulk("due")}
          />
        </>
      )}
    />
  ) : undefined;

  const filterBarNode = showFilterBar ? (
    <SelectionToolbarSlot
      filterBar={(
        <MyWorkFilterBar
          search={searchBox}
          canManageTeam={canManageTeam}
          scope={activeScope}
          scopeHref={scopeHref}
          onScopeChange={changeScope}
          kindOptions={kindOptions}
          selectedKinds={selectedKinds}
          onKindsChange={changeKinds}
          groups={data?.groups}
          selectedUrgencies={selectedUrgencies}
          onUrgenciesChange={changeUrgencies}
          onClearFilters={clearFilters}
          total={total}
          isLoaded={Boolean(data)}
          hasFilters={hasFilters}
        />
      )}
      selectionToolbar={!isAutoHeight ? selectionToolbar : undefined}
    />
  ) : undefined;

  const emptyState = hasFilters ? (
    <EmptyState
      variant="no-results"
      action={<Button label={t("myWork.filters.clear")} variant="secondary" onClick={clearFilters} />}
    >
      {t("myWork.empty.noMatch")}
    </EmptyState>
  ) : activeScope === "no_owner" ? (
    <EmptyState variant="first-use">{t("myWork.empty.assigned")}</EmptyState>
  ) : activeScope === "everyone" ? (
    <EmptyState variant="first-use">{t("myWork.empty.noOpen")}</EmptyState>
  ) : (
    <EmptyState
      variant="first-use"
      action={nextStep && !progress.policy && <ActionLink href={views[nextStep].href} label={t(`myWork.empty.${access.role}`)} />}
    >
      {hasProgress ? t("myWork.empty.nothingWaiting") : t("myWork.empty.noneAssigned")}
    </EmptyState>
  );

  const assignDialog = dialog?.kind === "assign" ? dialog : null;
  const dueDialog = dialog?.kind === "due" ? dialog : null;
  const overlays = (
    <>
      <OverlayPresence value={creatingTask && canManageTeam}>
        <AdHocTaskForm
          access={access}
          today={data?.asOf && /^\d{4}-\d{2}-\d{2}/.test(data.asOf) ? data.asOf.slice(0, 10) : null}
          onClose={() => setCreatingTask(false)}
          onSaved={(_task, message) => {
            setCreatingTask(false);
            toast.done(message);
            void retry();
          }}
          onAccessError={onAccessError}
        />
      </OverlayPresence>
      <WorkItemPeek
        access={access}
        rows={allVisibleRows}
        ready={Boolean(data) && !visibleViews.some(({ view }) => view.isRestoring)}
        peekKey={dialog !== null ? null : peekKey}
        actionItem={actionItem}
        originLabel={t("myWork.title")}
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
            skippedItems={activeDialog.skippedItems}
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
            skippedItems={activeDialog.skippedItems}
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

  if (status === "unavailable") {
    // The overlays stay: an action drawer that holds a refused save keeps what was entered.
    return (
      <Page type="overview" headingRef={headingRef} overlays={overlays}>
        <PageUnavailable />
      </Page>
    );
  }

  const renderSection = (
    { key, view }: { key: WorkGroupKey; view: GroupPageView },
    loaded: MyWorkData,
  ) => {
    // Work with no due date waits behind dated work unless a filter narrows the list.
    const startsFolded = key === "noDate" && !hasFilters
      && visibleGroupKeys.some((other) => other !== "noDate" && other !== "waiting");
    return (
    <WorkGroupSection
      key={key}
      groupKey={key}
      isStart={opensWithStart && key === visibleViews[0]?.key}
      startAnswers={startAnswers}
      isAlone={total === 1}
      leadingPolicies={showsProgress && !hasFilters && key === visibleGroupKeys[0] ? progress.policy?.pending : undefined}
      scope={activeScope}
      view={view}
      dueSoonDays={loaded.dueSoonDays}
      asOf={loaded.asOf}
      access={access}
      showOwner={showOwner}
      selectedKeys={canManageTeam ? selectedKeys : undefined}
      onSelectedKeysChange={canManageTeam ? setSelectedKeys : undefined}
      hasSelectionColumn={hasSelectionColumn}
      onPageChange={handleGroupPageChange}
      onRetryPage={retryGroupPage}
      onOpen={open}
      activePeekKey={activePeekKey}
      isBusy={isFetching}
      isOpen={groupOpen(key, !startsFolded)}
      onOpenChange={(open) => toggleGroup(key, open)}
    />
    );
  };

  const ownComputerCard = activeScope === "mine" && !hasFilters && ownComputer?.statement ? (
    <OwnComputerCard
      access={access}
      own={ownComputer}
      isRequested={allVisibleRows.some((row) => row.kind === "device_statement")}
      onSaved={(message) => toast.done(message)}
      onAccessError={onAccessError}
    />
  ) : null;
  const signatures = activeScope === "mine" && !hasFilters && <SignatureRequests access={access} personal />;
  if (showsProgress && data && progress.isSettled) {
    const work = (
      <HomeStack title={t("myWork.toDo")} meta={!hasFilters && total > 0 ? itemCount(total) : undefined}>
        {visibleViews.length === 0 && <HomePanel>{emptyState}</HomePanel>}
        {visibleViews.map((entry) => renderSection(entry, data))}
      </HomeStack>
    );
    return (
      <Page type="overview" headingRef={headingRef} toolbar={filterBarNode} notice={notice} overlays={overlays} isBusy={isFetching}>
        {signatures}
        {hasProgress || ownComputerCard ? (
          <HomeFocus main={work} coverageLabel={t("myWork.progress.title")} coverage={<><ParticipantProgress progress={progress} />{ownComputerCard}</>} />
        ) : work}
      </Page>
    );
  }

  return (
    <Page
      type="overview"
      headingRef={headingRef}
      toolbar={filterBarNode}
      notice={notice}
      primaryAction={canManageTeam ? (
        <Button data-create-action="true" data-command-id="create-task" label={t("myWork.task.new")} variant="primary" icon={<Icon icon="oc:add" />} isDisabled={creatingTask} onClick={() => setCreatingTask(true)} />
      ) : undefined}
      overlays={overlays}
      isBusy={isFetching}
    >
      {signatures}
      {!data || !progress.isSettled ? (
        status === "error" ? (
          <PageFailure
            kind="load"
            title={t("myWork.loadFailed")}
            onRetry={() => { void retry(); }}
          />
        ) : (
          <RegionSkeleton label={t("myWork.loading")} rows={5} />
        )
      ) : visibleViews.length === 0 ? (
        emptyState
      ) : isAutoHeight && selectionToolbar ? (
        <ContentStack>
          <WorkGroups>{visibleViews.map((entry) => renderSection(entry, data))}</WorkGroups>
          {selectionToolbar}
        </ContentStack>
      ) : (
        <WorkGroups>{visibleViews.map((entry) => renderSection(entry, data))}</WorkGroups>
      )}
      {data && ownComputerCard}
    </Page>
  );
}
