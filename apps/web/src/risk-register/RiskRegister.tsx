import { personOption } from "../ui/people/personOption";
import { sortHeader } from "../ui/layout/RegisterSort";
import { usePageGroups } from "../ui/layout/GroupedRegister";
import { translate, formatInlineCount } from "../i18n/policiesRisksChecks";
import { useTranslation } from "react-i18next";
import { HistoricalRatings, RatingsDateDialog } from "./HistoricalRatings";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { Heading } from "@astryxdesign/core/Heading";
import { Selector } from "@astryxdesign/core/Selector";
import { useTableSelection, useTableSelectionState } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQuery, useQueryClient, type InfiniteData } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useCommentCounts } from "../comments/queries";
import { OwnerBatchDialog, type OwnerBatchRegister } from "../controls/BulkReassignOwnerDialog";
import { skippedNoticeDescription, skippedNoticeTitle, type SkippedOwnerItem, type SkippedOwnerNotice } from "../controls/ownerBatch";
import { ControlScopeError, isControlDate } from "../controls/transport";
import { sessionScopeKey } from "../data/queryClient";
import { ApiError, isAuthError } from "../shared/apiError";
import { BULK_SELECTION_MAX, REGISTER_PAGE_SIZE, TITLE_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { useIsAutoHeightViewport, useIsNarrow } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  bulkCountLabel,
  ContentStack,
  EmptyState,
  FilterBar,
  FilterFooter,
  NarrowFilters,
  Page,
  PageFailure,
  RecordPages,
  SelectionToolbarFrame,
  SelectionToolbarSlot,
  ViewTabs,
} from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { visibleProperties } from "../ui/listDisplay";
import { SortMenu } from "../ui/SortMenu";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { personName } from "../ui/personName";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WorkspacePending } from "../WorkspaceFeedback";
import { reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { invalidateIso27001Readiness, riskRegisterKeys, useWholeRiskList } from "./queries";
import RiskClosureDialog, { type RiskClosureMode } from "./RiskClosureDialog";
import RiskControlPeek from "./RiskControlPeek";
import StarterRisksDrawer from "../starter-risks/StarterRisksDrawer";
import { PageHeaderActions, PageHeaderMenu } from "../ui/PageHeader";
import { useRegisterCsv } from "../register-export/useRegisterCsv";
import { RegisterImportDrawer } from "../register-import/RegisterImportDrawer";
import RiskForm from "./RiskForm";
import RiskMatrix, { riskRating, readMatrixCell, riskCells, withMatrix, type MatrixCell } from "./RiskMatrix";
import RiskPeek from "./RiskPeek";
import RiskRecordPage from "./RiskRecordPage";
import RiskReviewDialog from "./RiskReviewDialog";
import { isReviewedByAcceptance } from "./RiskReviewDate";
import { ArrowUpRight, CalendarCheck, CalendarDays, CircleCheck, Pencil, RotateCcw } from "lucide-react";
import { RegisterRowMenu } from "../ui/layout/RegisterRowMenu";
import RiskRegisterTable from "./RiskRegisterTable";
import {
  buildRiskSearch,
  parseRatingFilter,
  parseRiskRoute,
  DEFAULT_RISK_SORT,
  parseSortOrder,
  parseStatusFilter,
  parseTreatmentFilter,
  riskListHref,
  type OpenRiskStatusFilter,
  type RiskFacets,
  type RiskList,
  type RiskTab,
} from "./route";
import {
  readRisk,
  reassignRiskOwners,
  type BulkRiskOwnerOutcome,
  type Risk,
  type RiskLevel,
  riskListParams,
  type RiskListFilters,
  type RiskListPage,
  type RiskRatingFilter,
  type RiskReviewKind,
  type RiskSort,
  type RiskTreatmentFilter,
} from "./transport";
import type { AcceptanceHost } from "./useRiskAcceptance";
import { useRiskRegister } from "./useRiskRegister";
import { PageUnavailable } from "../routes/ViewUnavailable";

type BulkTarget = { id: string; title: string };

const EMPTY_RISKS: Risk[] = [];
const RISK_NOUN = {
  get one() { return translate("risks.riskNoun"); },
  get many() { return translate("risks.risksNoun"); },
};
const riskOwnerBatch: OwnerBatchRegister<BulkRiskOwnerOutcome> = {
  noun: RISK_NOUN,
  requestPrefix: "risk-owner",
  describe: (count) => translate("risks.chooseOwner", { count, value: formatInlineCount(count) }),
  reassign: reassignRiskOwners,
};

type RegisterProps = {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
};

function showRatings(day: string) {
  return `?view=risk-register&asOf=${day}`;
}

export default function RiskRegister(props: RegisterProps) {
  const day = new URLSearchParams(props.search).get("asOf");
  if (day !== null) {
    if (!reachesSection(props.access, "riskHistory") || !isControlDate(day)) return <PageUnavailable />;
    return <HistoricalRatings key={day} access={props.access} asOf={day} onWithdraw={props.onAccessChange}
      onPick={(next) => props.onNavigateSearch(showRatings(next))}
      onExit={() => props.onNavigateSearch(buildRiskSearch({}))} />;
  }
  return <CurrentRegister {...props} />;
}

function CurrentRegister({ access, search, onNavigateSearch: navigate, onAccessChange }: RegisterProps) {
  const { t } = useTranslation("policies-risks-checks");
  const queryClient = useQueryClient();
  const [choosingDate, setChoosingDate] = useState(false);
  const commentCounts = useCommentCounts(access, "risk").data;
  const route = useMemo(() => parseRiskRoute(search), [search]);
  const matrix = readMatrixCell(search);
  const onNavigateSearch = useCallback((next: string, options?: NavigateSearchOptions) => {
    navigate(withMatrix(next, matrix), options);
  }, [matrix, navigate]);
  const routeQuery = route.q;
  const [activeQuery, setActiveQuery] = useState(() => routeQuery.trim());
  const prevRouteQuery = useRef(routeQuery);

  useEffect(() => {
    if (prevRouteQuery.current === routeQuery) return;
    prevRouteQuery.current = routeQuery;
    setActiveQuery(routeQuery.trim());
  }, [routeQuery]);

  const scopeKey = sessionScopeKey(access).join("\0");
  // The owner, treatment, status, rating and order live in the URL beside the page, so a reload, Back or a copied link
  // shows the same list. Every state the Status filter offers (acceptance states and Draft) is a state of an open risk, so the filter
  // belongs to the Open list and the Closed list reads without it.
  const list = route.list;
  const facets = route.facets;
  const { owner: ownerFilter, treatment: treatmentFilter, status: statusFilter, rating: ratingFilter, sort: sortOrder } = facets;

  const searchBox = useDebouncedSearch(
    activeQuery,
    (committed) => {
      setActiveQuery(committed);
      onNavigateSearch(buildRiskSearch({ q: committed, list, facets }), { replace: true, settled: true });
    },
    { maxLength: TITLE_MAX },
  );

  const listFilters = useMemo<RiskListFilters>(() => ({
    q: activeQuery,
    ...(ownerFilter ? { owner: ownerFilter } : {}),
    ...(treatmentFilter ? { treatment: treatmentFilter } : {}),
    status: list === "closed" ? "closed" : (statusFilter ?? "open"),
    ...(ratingFilter ? { rating: ratingFilter } : {}),
    sort: sortOrder ?? DEFAULT_RISK_SORT,
  }), [activeQuery, list, ownerFilter, ratingFilter, sortOrder, statusFilter, treatmentFilter]);

  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(
    route.riskId
      ? `record:${route.riskId}`
      : JSON.stringify([list, matrix, activeQuery, ownerFilter ?? null, treatmentFilter ?? null, statusFilter ?? null, ratingFilter ?? null, sortOrder ?? null]),
  );

  // A facet narrows or orders the list in place, so it starts again on page 1 and keeps the open peek (DESIGN.md 1.4).
  function changeFacets(next: RiskFacets) {
    clearSaved();
    const q = searchBox.takeCommittedDraft();
    setActiveQuery(q);
    onNavigateSearch(buildRiskSearch({ peekId: route.peekId, q, list, facets: { ...facets, ...next } }), { replace: true, settled: true });
  }

  // A page the list corrects keeps the open peek.
  const toPage = useCallback((page: number) => {
    onNavigateSearch(buildRiskSearch({ peekId: route.peekId, q: activeQuery, list, page, facets }), { replace: true, settled: true });
  }, [activeQuery, facets, list, onNavigateSearch, route.peekId]);

  const openerId = useRef<string | undefined>(undefined);
  const vm = useRiskRegister(access, onAccessChange, (riskId, created) => {
    if (route.riskId === null) {
      markSaved(riskId);
      if (created) {
        openerId.current = undefined;
        // A new risk is open, so its peek opens over the Open list even when the risk was added from the Closed one.
        onNavigateSearch(buildRiskSearch({ peekId: riskId, q: activeQuery, list: "open", facets }), { replace: false, settled: true });
      }
    }
  }, listFilters, { page: route.page, onPageChange: toPage });
  const { records } = vm;
  const canManage = reachesSection(access, "manageRisks");
  const canBulkReassign = reachesSection(access, "reassignRiskOwners");
  const canDecideAcceptance = reachesSection(access, "decideRiskAcceptance");
  const narrow = useIsNarrow();
  const isAutoHeight = useIsAutoHeightViewport();
  const toast = useActionToast();
  const [starterOpen, setStarterOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const previouslyOpen = useRef(false);
  const savedHeading = useRef<HTMLHeadingElement>(null);
  const risksTableRef = useRef<HTMLTableElement>(null);
  const pendingSortFocus = useRef(false);
  const pendingTableFocus = useRef(false);
  const wasReceipt = useRef(false);
  const loadedScopeRef = useRef<string | null>(null);
  if (records.page !== undefined) loadedScopeRef.current = scopeKey;
  const hasLoadedOnce = loadedScopeRef.current === scopeKey;
  const formOpen = canManage && vm.form !== undefined;
  const receiving = vm.receipt !== undefined;
  const [staleTreatmentPins, setStaleTreatmentPins] = useState<Set<string>>(() => new Set());
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(() => new Set());
  const [bulkTargets, setBulkTargets] = useState<BulkTarget[] | null>(null);
  const bulkTargetIds = useMemo(() => bulkTargets?.map((target) => target.id) ?? null, [bulkTargets]);
  const [skippedNotice, setSkippedNotice] = useState<SkippedOwnerNotice | null>(null);
  const [closureAction, setClosureAction] = useState<{ risk: Risk; mode: RiskClosureMode } | null>(null);
  const [reviewAction, setReviewAction] = useState<{ risk: Risk; kind: RiskReviewKind } | null>(null);
  const [peekControlRevision, setPeekControlRevision] = useState<{ controlId: string; revision?: number } | null>(null);
  const loading = records.status === "loading";
  // Use the same scoped, ordered pages as the register. Never report partial counts as totals.
  const cache = queryClient.getQueryState<InfiniteData<RiskListPage>>(riskRegisterKeys.risks(access, listFilters));
  const pages = records.page ? cache?.data?.pages : undefined;
  const [requestedMatrix, setRequestedMatrix] = useState(false);
  const loadMatrix = !route.riskId && Boolean(matrix || requestedMatrix || records.page?.counts);
  const holdsAll = pages?.at(-1)?.hasMore === false;
  const wholeList = useWholeRiskList(access, listFilters, loadMatrix && pages !== undefined && !holdsAll);
  // A failed re-read leaves the figures from before a save, so the matrix offers Retry instead of showing them.
  const allPages = holdsAll ? pages : pages && !wholeList.isError && wholeList.data?.pages;
  const morePages = pages && !allPages;

  const allRisks = useMemo(() => {
    if (!allPages) return EMPTY_RISKS;
    return [...new Map(allPages.flatMap((page) => page.items.map((risk) => [risk.id, risk] as const))).values()];
  }, [allPages]);
  const matches = useMemo(() => matrix ? allRisks.filter((risk) => riskCells(risk).includes(matrix)) : null, [allRisks, matrix]);
  const offset = (records.pageNumber - 1) * REGISTER_PAGE_SIZE;
  const items = useMemo(() => matches
    ? matches.slice(offset, offset + REGISTER_PAGE_SIZE)
    : records.page?.items ?? EMPTY_RISKS, [matches, offset, records.page]);
  // The matrix cell narrows the list here, so the file takes it beside the filters the server applied.
  const csvParams = riskListParams(listFilters);
  if (matrix) csvParams.set("matrix", matrix);
  const csv = useRegisterCsv("risks", items.length > 0 ? csvParams : null, onAccessChange,
    matches?.length ?? (allPages ? allRisks.length : undefined));
  const groups = usePageGroups(access, "risks", {
    rows: items, keyOf: facets.grouped ? ratingGroup : undefined, peekId: route.peekId,
  });
  const hasMore = matches ? offset + REGISTER_PAGE_SIZE < matches.length : records.page?.hasMore ?? false;
  useEffect(() => {
    if (matches && !morePages && records.page && offset > 0 && offset >= matches.length) {
      toPage(Math.max(1, Math.ceil(matches.length / REGISTER_PAGE_SIZE)));
    }
  }, [matches, morePages, offset, records.page, toPage]);

  const knownOwnersRef = useRef(new Map<string, string>());
  for (const owner of records.page?.owners ?? []) {
    knownOwnersRef.current.set(owner.id, personName(owner));
  }
  const ownerOptions = useMemo(() => {
    const options = (records.page?.owners ?? []).map((owner) => personOption(owner.id, personName(owner)));
    if (ownerFilter && !options.some((option) => option.value === ownerFilter)) {
      options.push({
        value: ownerFilter,
        label: knownOwnersRef.current.get(ownerFilter) ?? t("risks.selectedOwner"),
      });
    }
    return options;
  }, [ownerFilter, records.page?.owners, t]);

  const selectionScopeKey = JSON.stringify([
    access.workspaceId,
    access.memberId,
    access.role,
    canBulkReassign,
    matrix,
    list,
    activeQuery,
    ownerFilter ?? null,
    treatmentFilter ?? null,
    statusFilter ?? null,
    ratingFilter ?? null,
    sortOrder ?? null,
  ]);
  const [shownSelectionScope, setShownSelectionScope] = useState(selectionScopeKey);
  if (shownSelectionScope !== selectionScopeKey) {
    setShownSelectionScope(selectionScopeKey);
    setSelectedKeys(new Set());
    setBulkTargets(null);
    setSkippedNotice(null);
  }

  useEffect(() => {
    if (!records.page) return;
    setSelectedKeys((previous) => {
      if (previous.size === 0) return previous;
      const visible = new Set(items.map((item) => item.id));
      let changed = false;
      const next = new Set<string>();
      for (const key of previous) {
        if (visible.has(key)) next.add(key);
        else changed = true;
      }
      return changed ? next : previous;
    });
  }, [records.page, items]);

  useLayoutEffect(() => {
    if (!pendingTableFocus.current || bulkTargets !== null) return;
    const table = risksTableRef.current;
    if (table) {
      pendingTableFocus.current = false;
      table.focus({ preventScroll: true });
    }
  }, [bulkTargets]);

  // Sorting can replace the whole risk table with a skeleton. Return keyboard focus only
  // if the user hasn't moved on while the ordered page was loading.
  useLayoutEffect(() => {
    if (!pendingSortFocus.current || loading) return;
    pendingSortFocus.current = false;
    if (document.activeElement === document.body) {
      risksTableRef.current?.querySelector<HTMLButtonElement>("th[aria-sort] button")?.focus();
    }
  }, [loading, sortOrder]);

  const { selectionConfig, selectionState } = useTableSelectionState({
    data: groups.visible,
    idKey: "id",
    selectedKeys,
    setSelectedKeys,
  });
  const selection = useTableSelection({
    ...selectionConfig,
    getRowLabel: (risk) => risk.title,
    hasRowHighlight: false,
  });
  const tablePlugins = useMemo(
    () => (canBulkReassign && !narrow ? { selection } : undefined),
    [canBulkReassign, narrow, selection],
  );
  const acceptanceHost: AcceptanceHost = {
    mutationSignal: records.mutationSignal,
    withdrawScope: records.withdrawScope,
    rejectScope: records.rejectScope,
    remember: vm.remember,
    forget: vm.forget,
    invalidateLists: vm.invalidateLists,
    reloadRisk: vm.reloadRisk,
  };

  const activeId = route.riskId ?? route.peekId;
  const listed = activeId ? records.page?.items.find((item) => item.id === activeId) : undefined;
  const needsDetailRead = Boolean(activeId && records.page && !listed && records.status !== "unavailable");
  const detailQuery = useQuery({
    queryKey: riskRegisterKeys.detail(access, activeId ?? ""),
    queryFn: ({ signal }) => readRisk(access, activeId!, withRequestTimeout(signal)),
    enabled: needsDetailRead,
  });

  const detailError = detailQuery.error;
  const { withdrawRead } = records;
  useEffect(() => {
    if (!detailError) return;
    if (detailError instanceof ControlScopeError || isAuthError(detailError)) {
      withdrawRead(detailError);
    }
  }, [detailError, withdrawRead]);

  const detailMissing = detailError instanceof ApiError && detailError.status === 404;
  const detailData = detailQuery.data?.id === activeId ? detailQuery.data : undefined;
  const activeRisk = detailMissing
    ? undefined
    : (listed && detailData
      ? (detailQuery.dataUpdatedAt >= (records.loadedAt ?? 0) ? detailData : listed)
      : (listed ?? detailData));
  const detailStatus: "loading" | "ready" | "missing" | "error" = activeRisk
    ? "ready"
    : detailMissing
      ? "missing"
      : detailQuery.isError || (!records.page && records.status === "error")
        ? "error"
        : "loading";
  const recordRefreshFailure = activeRisk
    ? (needsDetailRead && detailQuery.isError && !isAuthError(detailError) && !(detailError instanceof ControlScopeError) && !detailMissing
      ? {
        loadedAt: detailQuery.dataUpdatedAt > 0 ? detailQuery.dataUpdatedAt : undefined,
        onRetry: () => void detailQuery.refetch(),
        isRetrying: detailQuery.isRefetching,
      }
      : !needsDetailRead && records.status === "error"
        ? {
          loadedAt: records.loadedAt,
          onRetry: () => records.load(null),
          isRetrying: records.busy,
        }
        : undefined)
    : undefined;

  useLayoutEffect(() => {
    const shouldFocusOpener = (previouslyOpen.current && !formOpen && !receiving) || (wasReceipt.current && !receiving);
    const shouldFocusSaved = !wasReceipt.current && receiving;
    previouslyOpen.current = formOpen;
    wasReceipt.current = receiving;
    if (shouldFocusSaved) {
      return focusAfterClosingModals(() => savedHeading.current);
    }
    if (shouldFocusOpener) {
      const targetId = openerId.current;
      if (targetId) {
        return focusAfterClosingModals(() => document.getElementById(targetId));
      }
    }
  }, [formOpen, receiving]);

  function edit(risk: "new" | RiskLevel | Risk, id: string) {
    openerId.current = id;
    vm.openForm(risk);
  }

  function openPeek(riskId: string) {
    onNavigateSearch(buildRiskSearch({ peekId: riskId, q: activeQuery, list, page: route.page, facets }), { replace: route.peekId !== null, settled: true });
  }

  function stepPeek(riskId: string) {
    onNavigateSearch(buildRiskSearch({ peekId: riskId, q: activeQuery, list, page: route.page, facets }), { replace: true, settled: true });
  }

  function closePeek() {
    onNavigateSearch(buildRiskSearch({ q: activeQuery, list, page: route.page, facets }), { unwindPeek: true, settled: true });
  }

  function openControlPeek(controlId: string, revision?: number) {
    if (!route.riskId) return;
    setPeekControlRevision({ controlId, revision });
    onNavigateSearch(
      buildRiskSearch({ riskId: route.riskId, tab: route.tab, q: activeQuery, list, peekControlId: controlId }),
      { replace: route.peekControlId !== null, settled: true },
    );
  }

  function closeControlPeek() {
    if (!route.riskId) return;
    setPeekControlRevision(null);
    onNavigateSearch(
      buildRiskSearch({ riskId: route.riskId, tab: route.tab, q: activeQuery, list }),
      { unwindPeek: true, settled: true },
    );
  }

  function handleQueryChange(next: string) {
    if (next.trim() !== activeQuery) clearSaved();
    searchBox.onChange(next);
  }

  function changeMatrix(cell: MatrixCell | null) {
    clearSaved();
    const q = searchBox.takeCommittedDraft();
    setActiveQuery(q);
    navigate(withMatrix(buildRiskSearch({ q, list, facets, peekId: route.peekId }), cell), { replace: true, settled: true });
  }

  function handleClearFilters() {
    searchBox.reset("");
    setActiveQuery("");
    clearSaved();
    navigate(buildRiskSearch({ list, facets: { grouped: facets.grouped, hidden: facets.hidden } }), { replace: true, settled: true });
  }

  function selectList(next: RiskList) {
    if (next === list) return;
    clearSaved();
    onNavigateSearch(buildRiskSearch({ q: activeQuery, list: next, facets: { ...facets, status: undefined } }), { replace: true, settled: true });
  }

  function openBulkReassign() {
    const chosen = items
      .filter((risk) => selectedKeys.has(risk.id))
      .map(({ id, title }) => ({ id, title }));
    if (chosen.length === 0) return;
    setBulkTargets(chosen);
  }

  function handleBulkReassignSuccess(outcome: BulkRiskOwnerOutcome) {
    const titleById = new Map<string, string>();
    for (const risk of items) titleById.set(risk.id, risk.title);
    for (const target of bulkTargets ?? []) titleById.set(target.id, target.title);
    const skipped: SkippedOwnerItem[] = outcome.skipped.map((item) => ({
      id: item.id,
      title: titleById.get(item.id) ?? t("risks.fallbackRisk"),
      reason: item.reason,
    }));
    pendingTableFocus.current = true;
    setSelectedKeys(new Set());
    setBulkTargets(null);
    setSkippedNotice(
      skipped.length > 0
        ? { updatedCount: outcome.updated.length, skipped }
        : null,
    );
    if (outcome.updated.length === 1) {
      markSaved(outcome.updated[0]!.id);
    }
    if (outcome.updated.length > 0) {
      const count = outcome.updated.length;
      toast.done(t("risks.reassigned", { count, value: formatInlineCount(count) }));
    }
    vm.refreshAfterBulk(outcome.updated.map((item) => item.id));
  }

  function selectTab(tab: RiskTab) {
    if (!route.riskId) return;
    setPeekControlRevision(null);
    onNavigateSearch(buildRiskSearch({ riskId: route.riskId, tab, q: activeQuery, list }), { replace: true });
  }

  if (records.status === "unavailable") {
    return (
      <Page type="register">
        <PageUnavailable />
      </Page>
    );
  }

  if (vm.receipt) {
    const failed = vm.receipt.state === "error";
    return (
      <Page type="register">
        <Banner
          status={failed ? "warning" : "info"}
          role={failed ? "alert" : "status"}
          title={<Heading level={2} ref={savedHeading} tabIndex={-1}>{t("risks.savedRevision", { revision: formatInlineCount(vm.receipt.risk.revision) })}</Heading>}
          description={failed ? t("risks.currentRevisionFailed") : t("risks.loadingCurrent")}
          endContent={failed ? <Button label={t("risks.retry")} onClick={vm.retryReceipt} /> : undefined}
        />
      </Page>
    );
  }

  const formDrawer = (
    <OverlayPresence value={formOpen ? { initial: vm.initial, rating: vm.initialRating } : null}>
      {(active) => (
        <RiskForm
          key={active.initial?.id ?? "new"}
          access={access}
          initial={active.initial}
          initialRating={active.rating}
          busy={vm.busy}
          error={vm.error}
          onOwnerAccessError={(failure) => records.rejectScope(failure ?? new ControlScopeError())}
          onScopeAccessError={records.rejectScope}
          save={(input) => void vm.save(input)}
          cancel={vm.closeForm}
        />
      )}
    </OverlayPresence>
  );

  const closureDialog = (
    <OverlayPresence value={canManage ? closureAction : null}>
      {(active) => (
        <RiskClosureDialog
          key={`${active.mode}:${active.risk.id}:${active.risk.revision}`}
          access={access}
          risk={active.risk}
          mode={active.mode}
          isOpen
          onUpdated={vm.remember}
          onScopeFailure={records.rejectScope}
          onClose={() => setClosureAction(null)}
        />
      )}
    </OverlayPresence>
  );

  const reviewDialog = (
    <OverlayPresence value={canManage ? reviewAction : null}>
      {(active) => (
        <RiskReviewDialog
          key={`${active.kind}:${active.risk.id}:${active.risk.revision}`}
          access={access}
          risk={active.risk}
          kind={active.kind}
          onUpdated={vm.remember}
          onScopeFailure={records.rejectScope}
          onClose={() => setReviewAction(null)}
        />
      )}
    </OverlayPresence>
  );
  const openReview = (risk: Risk, kind: RiskReviewKind) => setReviewAction({ risk, kind });

  if (route.riskId !== null) {
    const controlPeekOverlay = (
      <OverlayPresence value={route.peekControlId !== null && !formOpen && !closureAction && !reviewAction ? {
        controlId: route.peekControlId,
        revision: peekControlRevision?.controlId === route.peekControlId ? peekControlRevision.revision : undefined,
        originLabel: activeRisk?.title,
      } : null}>
        {(active) => (
          <RiskControlPeek
            access={access}
            controlId={active.controlId}
            revision={active.revision}
            originLabel={active.originLabel}
            onAccessError={records.rejectScope}
            onClose={closeControlPeek}
          />
        )}
      </OverlayPresence>
    );

    return (
      <RiskRecordPage
        access={access}
        risk={activeRisk}
        status={detailStatus}
        refreshFailure={recordRefreshFailure}
        tab={route.tab}
        searchQuery={activeQuery}
        list={list}
        formOpen={formOpen || closureAction !== null || reviewAction !== null}
        loading={loading}
        staleTreatmentPins={staleTreatmentPins}
        acceptanceHost={acceptanceHost}
        overlays={(
          <>
            {controlPeekOverlay}
            {closureDialog}
            {reviewDialog}
            {formDrawer}
          </>
        )}
        onTab={selectTab}
        onRetry={() => {
          if (!records.page) records.load(null);
          else void detailQuery.refetch();
        }}
        onReassess={(risk, id) => edit(risk, id)}
        onCloseRisk={(risk) => setClosureAction({ risk, mode: "close" })}
        onReopenRisk={(risk) => setClosureAction({ risk, mode: "reopen" })}
        onReview={openReview}
        onPeekControl={openControlPeek}
        onAccessError={records.rejectScope}
        onStaleTreatmentPin={(pin) => setStaleTreatmentPins((previous) => new Set([...previous, pin]))}
        onReloadRisk={vm.reloadRisk}
      />
    );
  }

  const hasFacetFilters = Boolean(ownerFilter || treatmentFilter || statusFilter || ratingFilter);
  const isFiltered = activeQuery.length > 0 || hasFacetFilters || matrix !== null;
  const hasNonDefaultSort = Boolean(sortOrder);
  const secondaryFilterCount = (ownerFilter ? 1 : 0)
    + (treatmentFilter ? 1 : 0)
    + (statusFilter ? 1 : 0)
    + (ratingFilter ? 1 : 0);

  const searching = loading && !records.page && (hasLoadedOnce || isFiltered || hasNonDefaultSort);
  if (!records.page && loading && !searching) return <WorkspacePending view="risk-register" />;

  const pageActions = records.status === "error" ? (
    <PageFailure kind="load" headingLevel={!records.page ? 2 : undefined} title={t("risks.risksFailed")}
      action={<Button type="button" label={t("risks.retry")} variant="secondary"
        isDisabled={formOpen} onClick={() => void records.load(null)} />} />
  ) : loading ? <RegionSkeleton label={t("risks.loadingRisks")} rows={2} /> : null;
  // Previous and Next replace the address (DESIGN.md 1.4) inside the verified register, so the list stays mounted and
  // only the asked page is read; they leave an open peek, as another page holds other risks.
  const pager = (
    <RecordPages label={t("risks.pages")} page={records.pageNumber} hasMore={hasMore} isDisabled={records.busy}
      pageSize={REGISTER_PAGE_SIZE} itemCount={items.length}
      onChange={(target) => onNavigateSearch(buildRiskSearch({ q: activeQuery, list, page: target, facets }), { replace: true, settled: true })}
      failure={records.pageFailed
        ? { title: t("risks.pageFailed"), onRetry: records.retryPage, isRetrying: records.busy }
        : undefined} />
  );

  const showFilterBar = hasLoadedOnce
    && (items.length > 0 || isFiltered || hasNonDefaultSort || searchBox.draft.trim().length > 0 || searching);
  // Each tab carries its list's count under the search and filters, so the row's own count is for screen readers. An
  // older server sends no counts, and the row shows what the page holds.
  const listCounts = records.page?.counts;
  const hasHistory = isFiltered || allRisks.length > 0 || Boolean(listCounts?.open || listCounts?.closed);
  const riskCount = matches && !morePages ? matches.length : (listCounts?.[list] ?? items.length);
  const countText = records.page ? t("risks.count", { count: riskCount, value: formatInlineCount(riskCount) }) : undefined;

  const treatmentOptions: { value: RiskTreatmentFilter; label: string }[] = [
    { value: "mitigate", label: t("risks.mitigate") },
    { value: "transfer", label: t("risks.transfer") },
    { value: "avoid", label: t("risks.avoid") },
    { value: "accept", label: t("risks.accept") },
    { value: "not_set", label: t("risks.notSet") },
  ];

  const statusOptions: { value: OpenRiskStatusFilter; label: string }[] = [
    { value: "accepted", label: t("risks.accepted") },
    { value: "pending_acceptance", label: t("risks.awaitingApproval") },
    { value: "review_due", label: t("risks.reviewDue") },
    { value: "needs_acceptance", label: t("risks.needsAcceptance") },
    { value: "draft", label: t("risks.draft") },
  ];

  const ratingOptions: { value: RiskRatingFilter; label: string }[] = [
    { value: "high", label: t("risks.high") },
    { value: "medium", label: t("risks.medium") },
    { value: "low", label: t("risks.low") },
    { value: "not_assessed", label: t("risks.notAssessed") },
  ];

  const sortOptions: { value: RiskSort; label: string }[] = [
    { value: "rating_desc", label: t("risks.highestRating") },
    { value: "rating_asc", label: t("risks.lowestRating") },
    { value: "newest", label: t("risks.newest") },
    { value: "title_asc", label: t("risks.titleAsc") },
    { value: "title_desc", label: t("risks.titleDesc") },
  ];

  const secondaryFilterControls = (
    <>
      <Selector
        label={t("risks.owner")}
        isLabelHidden
        options={ownerOptions}
        value={ownerFilter ?? null}
        placeholder={t("risks.owner")}
        hasClear
        isOptional
        onChange={(value) => changeFacets({ owner: value ?? undefined })}
      />
      <Selector
        label={t("risks.treatment")}
        isLabelHidden
        options={treatmentOptions}
        value={treatmentFilter ?? null}
        placeholder={t("risks.treatment")}
        hasClear
        isOptional
        onChange={(value) => changeFacets({ treatment: parseTreatmentFilter(value) })}
      />
      {list === "open" && (
        <Selector
          label={t("risks.status")}
          isLabelHidden
          options={statusOptions}
          value={statusFilter ?? null}
          placeholder={t("risks.status")}
          hasClear
          isOptional
          onChange={(value) => changeFacets({ status: parseStatusFilter(value) })}
        />
      )}
      <Selector
        label={t("risks.rating")}
        isLabelHidden
        options={ratingOptions}
        value={ratingFilter ?? null}
        placeholder={t("risks.rating")}
        hasClear
        isOptional
        onChange={(value) => changeFacets({ rating: parseRatingFilter(value) })}
      />
    </>
  );

  const currentSort = sortOrder ?? DEFAULT_RISK_SORT;
  const shown = visibleProperties(facets);
  const changeSort = (sort: RiskSort) => changeFacets({ sort: parseSortOrder(sort) });
  const sortFromHeader = (sort: RiskSort) => {
    pendingSortFocus.current = true;
    changeSort(sort);
  };
  const sortHeaders = {
    title: sortHeader(currentSort, sortFromHeader, t("risks.risk"), "title_asc", "title_desc"),
    facts: shown("rating") ? [{
      key: "rating",
      ...sortHeader(currentSort, sortFromHeader, t("risks.rating"), "rating_asc", "rating_desc"),
    }] : [],
  };
  const hasReviewDates = list === "open" && items.some((risk) => risk.review?.dueOn);
  const factHeaders = ([
    { key: "rating", label: t("risks.rating") },
    { key: "treatment", label: t("risks.treatment") },
    { key: "owner", label: t("risks.owner") },
    { key: "review", label: t("risks.nextReview") },
  ] as const).filter(({ key }) => shown(key) && (key !== "review" || hasReviewDates));
  const sortControl = (
    <SortMenu
      settings={{
        display: facets,
        groupLabel: t("risks.rating"),
        pageOnly: true,
        properties: {
          owner: t("risks.owner"),
          rating: t("risks.rating"),
          treatment: t("risks.treatment"),
          review: t("risks.nextReview"),
          threads: t("threadProperty"),
        },
        onDisplayChange: (display) => onNavigateSearch(
          buildRiskSearch({ q: activeQuery, list, page: route.page, peekId: route.peekId, facets: { ...facets, ...display } }),
          { replace: true, settled: true },
        ),
      }}
      options={sortOptions}
      value={currentSort}
      onChange={changeSort}
    />
  );

  // Only a matrix cell filters the complete set locally. Other facets already narrowed the server pages.
  const matrixOnly = matches && morePages === false && !activeQuery && !hasFacetFilters && matches.length < allRisks.length;
  const filterBar = showFilterBar ? (
    <FilterBar
      label={t("risks.filter")}
      committedSearch={activeQuery}
      extraFilters={matrix ? [{
        key: "matrix", facet: t("risks.matrix"),
        value: matrix === "unassessed" ? t("risks.matrixUnassessed") : t("risks.matrixFilter", {
          name: matrix.startsWith("inherent") ? t("risks.inherent") : t("risks.residual"),
          likelihood: matrix.split("-")[1], impact: matrix.split("-")[2],
        }),
        clear: () => changeMatrix(null),
      }] : undefined}
      count={(narrow || listCounts) && countText ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : countText}
      endContent={sortControl}
    >
      <TextInput
        label={t("risks.search")}
        isLabelHidden
        type="search"
        enterKeyHint="search"
        startIcon="search"
        placeholder={t("risks.search")}
        hasClear
        value={searchBox.draft}
        onChange={handleQueryChange}
        onKeyDown={searchBox.onKeyDown}
      />
      {narrow ? (
        <NarrowFilters activeCount={secondaryFilterCount}>
{secondaryFilterControls}
</NarrowFilters>
      ) : secondaryFilterControls}
      {!matrixOnly && isFiltered && items.length > 0 && (
        <Button label={t("risks.clearFilters")} variant="ghost" icon={<Icon icon="close" />} onClick={handleClearFilters} />
      )}
    </FilterBar>
  ) : undefined;

  const selectionToolbar = canBulkReassign && selectionState.hasSelection ? (
    <SelectionToolbarFrame
      aria-label={t("risks.bulkActions")}
      selection={selectionState}
      label={t("risks.selectedRisks")}
      clearLabel={t("risks.unselectAll")}
      renderSelectionLabel={(count) => bulkCountLabel(count, BULK_SELECTION_MAX)}
      startContent={(
        <Button
          label={t("risks.reassignOwner")}
          variant="secondary"
          onClick={openBulkReassign}
        />
      )}
    />
  ) : undefined;

  // Open and Closed are the tabs row, with the search, filters, sort and count at its right end (tabs.md, toolbar.md).
  // The tabs stay once the register has loaded, even over an empty list, so closed risks stay one click away. Each tab
  // carries how many risks its list holds under the search and filters.
  const tabCount = (id: RiskList) => (listCounts
    ? <Text type="supporting" color="secondary" hasTabularNumbers>{formatInlineCount(listCounts[id])}</Text>
    : undefined);
  const listTabs = hasLoadedOnce ? (
    <ViewTabs
      label={t("risks.lists")}
      tabs={[
        { id: "open", label: t("risks.open"), href: withMatrix(riskListHref(activeQuery, "open", { ...facets, status: undefined }), matrix), endContent: tabCount("open") },
        { id: "closed", label: t("risks.closed"), href: withMatrix(riskListHref(activeQuery, "closed", facets), matrix), endContent: tabCount("closed") },
      ]}
      currentId={list}
      onSelect={(id) => selectList(id === "closed" ? "closed" : "open")}
      end={filterBar}
    />
  ) : undefined;

  const toolbar = listTabs || (!isAutoHeight && selectionToolbar) ? (
    <SelectionToolbarSlot
      filterBar={listTabs}
      selectionToolbar={!isAutoHeight ? selectionToolbar : undefined}
    />
  ) : undefined;

  const skippedBanner = skippedNotice ? (
    <Banner
      status="info"
      role="status"
      title={skippedNoticeTitle(skippedNotice, RISK_NOUN)}
      description={skippedNoticeDescription(skippedNotice.skipped, RISK_NOUN)}
      isDismissable
      onDismiss={() => setSkippedNotice(null)}
    />
  ) : undefined;

  const peekIndex = route.peekId !== null ? groups.visible.findIndex((item) => item.id === route.peekId) : -1;
  const previousRisk = peekIndex > 0 ? groups.visible[peekIndex - 1] : undefined;
  const nextRisk = peekIndex >= 0 && peekIndex < groups.visible.length - 1 ? groups.visible[peekIndex + 1] : undefined;

  const matrixView = morePages
    ? !loadMatrix
      ? <Button label={t("risks.showMatrix")} variant="secondary" onClick={() => setRequestedMatrix(true)} />
      : wholeList.isError
        ? <Button label={t("risks.retryMatrix")} variant="secondary" onClick={() => void wholeList.refetch()} />
        : <RegionSkeleton label={t("risks.loadingMatrix")} rows={3} />
    : (allRisks.length || (matrix && records.page))
      ? <RiskMatrix risks={allRisks} selected={matrix} onChange={changeMatrix} isOpen={groups.groupOpen(MATRIX_GROUP, false)}
          onOpenChange={(open) => groups.toggle(MATRIX_GROUP, open)} />
      : null;

  const overlays = (
    <>
      {choosingDate && <RatingsDateDialog onClose={() => setChoosingDate(false)}
        onPick={(day) => navigate(showRatings(day))} />}
      <OverlayPresence value={canBulkReassign ? bulkTargetIds : null}>
        {(activeTargetIds) => (
          <OwnerBatchDialog
            register={riskOwnerBatch}
            isOpen
            access={access}
            selectedIds={activeTargetIds}
            onClose={() => setBulkTargets(null)}
            onSuccess={handleBulkReassignSuccess}
            onUnconfirmed={() => vm.refreshAfterBulk(activeTargetIds)}
            onAccessChange={onAccessChange}
            returnFocusFallbackRef={risksTableRef}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={route.peekId !== null && !formOpen && !closureAction && !reviewAction ? {
        risk: activeRisk,
        status: detailStatus,
        peekId: route.peekId,
        previousId: previousRisk?.id,
        nextId: nextRisk?.id,
        hasNavigation: peekIndex >= 0 && groups.visible.length > 1,
      } : null}>
        {(active) => (
          <RiskPeek
            risk={active.risk}
            status={active.status}
            isOpen
            disabled={loading}
            canManage={canManage}
            searchQuery={activeQuery}
            list={list}
            focusKey={active.peekId}
            onClose={closePeek}
            onPrevious={active.previousId ? () => stepPeek(active.previousId!) : undefined}
            onNext={active.nextId ? () => stepPeek(active.nextId!) : undefined}
            hasNavigation={active.hasNavigation}
            onRetry={() => {
              if (!records.page) void records.load(null);
              else void detailQuery.refetch();
            }}
            onReassess={(risk) => edit(risk, `peek-reassess-${risk.id}`)}
            onCloseRisk={(risk) => setClosureAction({ risk, mode: "close" })}
            onReopenRisk={(risk) => setClosureAction({ risk, mode: "reopen" })}
            onReview={openReview}
          />
        )}
      </OverlayPresence>
      {closureDialog}
      {reviewDialog}
      {formDrawer}
      {canManage && (
        <StarterRisksDrawer
          access={access}
          isOpen={starterOpen}
          onClose={() => setStarterOpen(false)}
          onAccessChange={onAccessChange}
          onAdded={() => {
            if (list !== "open") selectList("open");
          }}
        />
      )}
      {canManage && (
        <RegisterImportDrawer
          access={access}
          register="risks"
          isOpen={importOpen}
          onClose={() => setImportOpen(false)}
          onAccessChange={onAccessChange}
          onChanged={() => {
            void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.riskLists(access) });
            void invalidateIso27001Readiness(queryClient, access);
          }}
          onImported={() => {
            if (list !== "open") selectList("open");
          }}
        />
      )}
    </>
  );

  return (
    <Page
      type="register"
      toolbar={toolbar}
      notice={skippedBanner}
      primaryAction={canManage && (records.page || hasLoadedOnce) ? (
        <Button id="add-risk" data-create-action="true" data-command-id="create-risk" label={t("risks.add")} variant="primary" isDisabled={loading || formOpen}
          onClick={() => edit("new", "add-risk")} />
      ) : undefined}
      overlays={overlays}
    >
      {hasLoadedOnce && (canManage || csv.length > 0) && (
        <PageHeaderActions>
          {canManage && hasHistory && <Button label={t("translation:riskHistory.past")} variant="secondary" onClick={() => setChoosingDate(true)} />}
          <PageHeaderMenu
            label={t("risks.registerActions")}
            items={[
              ...(canManage ? [
                { label: t("risks.addCommon"), onClick: () => setStarterOpen(true) },
                { label: t("register-import:open"), onClick: () => setImportOpen(true) },
              ] : []),
              ...csv,
            ]}
          />
        </PageHeaderActions>
      )}
      {searching ? (
        <RegionSkeleton label={t("risks.searching")} rows={2} />
      ) : matrix && morePages ? (
        matrixView
      ) : items.length ? (
        <ContentStack>
          {matrixView}
          <RiskRegisterTable
            factHeaders={factHeaders}
            hasReviewDates={hasReviewDates}
            sortHeaders={sortHeaders}
            commentCounts={commentCounts}
            matrix={matrix}
            risks={items}
            groups={groups}
            onAddRating={canManage && list === "open" && !loading && !formOpen ? edit : undefined}
            selectAll={tablePlugins ? {
              value: selectionConfig.getIsIndeterminate?.() ? "indeterminate" : selectionConfig.getIsAllSelected(),
              isDisabled: false,
              toggle: () => selectionConfig.onSelectAll({ isAllSelected: !selectionConfig.getIsAllSelected() }),
            } : undefined}
            rowMenu={(risk) => (
              <RegisterRowMenu
                label={t("risks.actionsFor", { title: risk.title })}
                isDisabled={loading}
                items={[
                  {
                    label: t("risks.openFullRecord"),
                    icon: <ArrowUpRight size={16} />,
                    onClick: () => onNavigateSearch(buildRiskSearch({ riskId: risk.id, q: activeQuery, list })),
                  },
                  ...(canManage && !risk.closure ? [
                    { label: t("risks.reassess"), icon: <Pencil size={16} />, onClick: () => edit(risk, `risk-row-${risk.id}`) },
                    ...(risk.review && !isReviewedByAcceptance(risk) ? [
                      { label: t("risks.markReviewed"), icon: <CalendarCheck size={16} />, onClick: () => openReview(risk, "reviewed") },
                      { label: t("risks.changeReviewDate"), icon: <CalendarDays size={16} />, onClick: () => openReview(risk, "scheduled") },
                    ] : []),
                    {
                      label: t("risks.closeRisk"), icon: <CircleCheck size={16} />, variant: "destructive" as const,
                      onClick: () => setClosureAction({ risk, mode: "close" }),
                    },
                  ] : []),
                  ...(canManage && risk.closure ? [{
                    label: t("risks.reopenRisk"), icon: <RotateCcw size={16} />,
                    onClick: () => setClosureAction({ risk, mode: "reopen" }),
                  }] : []),
                ]}
              />
            )}
            currentId={route.peekId}
            onOpenPeek={openPeek}
            pagination={<>{pageActions}{pager}</>}
            recentlySavedRowId={recentlySavedRowId}
            onRecentlySavedEnd={clearSaved}
            plugins={tablePlugins}
            tableRef={risksTableRef}
            ariaBusy={searching}
            searchQuery={activeQuery}
            list={list}
            page={route.page}
            facets={facets}
          />
          {isAutoHeight && selectionToolbar}
        </ContentStack>
      ) : (
        <ContentStack>
          {matrixView}
          {records.page && (
            isFiltered ? (
              <EmptyState
                headingLevel={2}
                variant="no-results"
                action={<Button label={t("risks.clearFilters")} variant="secondary" onClick={handleClearFilters} />}
              >
                {t("risks.noMatches")}
              </EmptyState>
            ) : list === "closed" ? (
              <EmptyState
                headingLevel={2}
                variant="first-use"
                hint={t("risks.closedHint")}
              >
                {t("risks.noClosed")}
              </EmptyState>
            ) : (
              <EmptyState
                headingLevel={2}
                variant="first-use"
                hint={canManage
                  ? t("risks.startHint")
                  : canDecideAcceptance
                    ? t("risks.approverHint")
                    : t("risks.ownerHint")}
                action={canManage
                  ? <Button label={t("risks.addCommon")} variant="secondary" onClick={(event) => { event.currentTarget.focus(); setStarterOpen(true); }} />
                  : undefined}
              >
                {canManage ? t("risks.noOpen") : canDecideAcceptance ? t("risks.nothingWaiting") : t("risks.noAssigned")}
              </EmptyState>
            )
          )}
          {pageActions}
        </ContentStack>
      )}
      {matrixOnly && (
        <FilterFooter total={allRisks.length} matching={matches.length} onClear={matches.length ? handleClearFilters : undefined} />
      )}
    </Page>
  );
}

/** The matrix's place among the register's remembered open and closed parts. */
const MATRIX_GROUP = "matrix";

function ratingGroup(risk: Risk) {
  return riskRating(risk) ?? "unassessed";
}
