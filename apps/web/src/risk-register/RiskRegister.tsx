import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { TableSelectionToolbar, useTableSelection, useTableSelectionState } from "@astryxdesign/core/Table";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { sessionScopeKey } from "../data/queryClient";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { ApiError, isAuthError } from "../shared/apiError";
import { SEARCH_DEBOUNCE_MS } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { useIsAutoHeightViewport } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { ContentStack, FilterBar, Page, SelectionToolbarFrame, SelectionToolbarSlot } from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WorkspacePending } from "../WorkspaceFeedback";
import { reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import BulkReassignRiskOwnerDialog from "./BulkReassignRiskOwnerDialog";
import { riskRegisterKeys } from "./queries";
import RiskForm from "./RiskForm";
import RiskPeek from "./RiskPeek";
import RiskRecordPage from "./RiskRecordPage";
import RiskRegisterTable from "./RiskRegisterTable";
import { buildRiskSearch, capRiskSearchQuery, parseRiskRoute, type RiskTab } from "./route";
import { readRisk, type BulkRiskOwnerOutcome, type Risk } from "./transport";
import type { AcceptanceHost } from "./useRiskAcceptance";
import { useRiskRegister } from "./useRiskRegister";

type BulkTarget = { id: string; title: string };
type SkippedNotice = { updatedCount: number; skipped: BulkTarget[] };

/** Matches existing 5-item inline preview cap (`ControlRegister.tsx:85`). */
const NAMED_SKIPPED_LIMIT = 5;
const EMPTY_RISKS: Risk[] = [];

function skippedNoticeTitle({ updatedCount, skipped }: SkippedNotice): string {
  const count = skipped.length;
  if (updatedCount === 0) {
    return count === 1
      ? "1 risk already has that owner"
      : `All ${count} selected risks already have that owner`;
  }
  return `${count} ${count === 1 ? "risk" : "risks"} left unchanged`;
}

function skippedNoticeDescription(skipped: readonly BulkTarget[]): string {
  const shown = skipped.slice(0, NAMED_SKIPPED_LIMIT).map((item) => item.title);
  const remaining = skipped.length - shown.length;
  const list = remaining > 0 ? `${shown.join(", ")}, and ${remaining} more` : shown.join(", ");
  return `Already had that owner: ${list}.`;
}

export default function RiskRegister({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const route = useMemo(() => parseRiskRoute(search), [search]);
  const routeQuery = route.riskId === null ? route.q : "";
  const [searchInput, setSearchInput] = useState(routeQuery);
  const [activeQuery, setActiveQuery] = useState(() => routeQuery.trim());
  const prevRouteQuery = useRef(routeQuery);
  const debounceTimer = useRef<number | null>(null);

  useEffect(() => {
    if (prevRouteQuery.current === routeQuery) return;
    prevRouteQuery.current = routeQuery;
    if (debounceTimer.current !== null) {
      window.clearTimeout(debounceTimer.current);
      debounceTimer.current = null;
    }
    setSearchInput(routeQuery);
    setActiveQuery(routeQuery.trim());
  }, [routeQuery]);

  useEffect(() => () => {
    if (debounceTimer.current !== null) {
      window.clearTimeout(debounceTimer.current);
      debounceTimer.current = null;
    }
  }, []);

  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(
    route.riskId ? `record:${route.riskId}` : `list:${activeQuery}`,
  );
  const vm = useRiskRegister(access, onAccessChange, (riskId) => {
    if (route.riskId === null) markSaved(riskId);
  }, activeQuery);
  const { records } = vm;
  const canManage = reachesSection(access, "manageRisks");
  const canBulkReassign = reachesSection(access, "reassignRiskOwners");
  const canDecideAcceptance = reachesSection(access, "decideRiskAcceptance");
  const canReadHistory = reachesSection(access, "riskHistory");
  const isAutoHeight = useIsAutoHeightViewport();
  const toast = useActionToast();
  const openerId = useRef<string | undefined>(undefined);
  const previouslyOpen = useRef(false);
  const savedHeading = useRef<HTMLHeadingElement>(null);
  const risksTableRef = useRef<HTMLTableElement>(null);
  const pendingTableFocus = useRef(false);
  const wasReceipt = useRef(false);
  const scopeKey = sessionScopeKey(access).join("\0");
  const loadedScopeRef = useRef<string | null>(null);
  if (records.page !== undefined) loadedScopeRef.current = scopeKey;
  const hasLoadedOnce = loadedScopeRef.current === scopeKey;
  const formOpen = canManage && vm.form !== undefined;
  const receiving = vm.receipt !== undefined;
  const [staleTreatmentPins, setStaleTreatmentPins] = useState<Set<string>>(() => new Set());
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(() => new Set());
  const [bulkTargets, setBulkTargets] = useState<BulkTarget[] | null>(null);
  const bulkTargetIds = useMemo(() => bulkTargets?.map((target) => target.id) ?? null, [bulkTargets]);
  const [skippedNotice, setSkippedNotice] = useState<SkippedNotice | null>(null);
  const loading = records.status === "loading";
  const cursor = records.page?.nextBefore ?? null;
  const items = records.page?.items ?? EMPTY_RISKS;

  const selectionScopeKey = JSON.stringify([
    access.workspaceId,
    access.memberId,
    access.role,
    canBulkReassign,
    activeQuery,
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

  const { selectionConfig, selectionState } = useTableSelectionState({
    data: items,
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
    () => (canBulkReassign ? { selection } : undefined),
    [canBulkReassign, selection],
  );
  const acceptanceHost: AcceptanceHost = {
    mutationSignal: records.mutationSignal,
    withdrawScope: records.withdrawScope,
    rejectScope: records.rejectScope,
    remember: vm.remember,
    forget: vm.forget,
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
  const { withdrawScope } = records;
  useEffect(() => {
    if (!detailError) return;
    if (detailError instanceof ControlScopeError || isAuthError(detailError)) {
      withdrawScope(detailError);
    }
  }, [detailError, withdrawScope]);

  const detailMissing = detailError instanceof ApiError && detailError.status === 404;
  const activeRisk = detailMissing ? undefined : (listed ?? (detailQuery.data?.id === activeId ? detailQuery.data : undefined));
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

  function edit(risk: "new" | Risk, id: string) {
    openerId.current = id;
    vm.openForm(risk);
  }

  function openPeek(riskId: string) {
    onNavigateSearch(buildRiskSearch({ peekId: riskId, q: activeQuery }), { replace: route.peekId !== null, settled: true });
  }

  function stepPeek(riskId: string) {
    onNavigateSearch(buildRiskSearch({ peekId: riskId, q: activeQuery }), { replace: true, settled: true });
  }

  function closePeek() {
    onNavigateSearch(buildRiskSearch({ q: activeQuery }), { unwindPeek: true, settled: true });
  }

  function handleQueryChange(next: string) {
    const capped = capRiskSearchQuery(next);
    if (capped.trim() !== activeQuery) clearSaved();
    setSearchInput(capped);
    if (debounceTimer.current !== null) window.clearTimeout(debounceTimer.current);
    debounceTimer.current = window.setTimeout(() => {
      debounceTimer.current = null;
      const trimmed = capped.trim();
      setActiveQuery(trimmed);
      onNavigateSearch(buildRiskSearch({ q: trimmed }), { replace: true, settled: true });
    }, SEARCH_DEBOUNCE_MS);
  }

  function handleClearQuery() {
    if (debounceTimer.current !== null) {
      window.clearTimeout(debounceTimer.current);
      debounceTimer.current = null;
    }
    setSearchInput("");
    setActiveQuery("");
    onNavigateSearch(buildRiskSearch({}), { replace: true, settled: true });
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
    const skipped: BulkTarget[] = outcome.skipped.map((item) => ({
      id: item.id,
      title: titleById.get(item.id) ?? "A risk",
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
      toast.done(
        outcome.updated.length === 1
          ? "1 risk reassigned."
          : `${outcome.updated.length} risks reassigned.`,
      );
    }
    vm.refreshAfterBulk(outcome.updated.map((item) => item.id));
  }

  function selectTab(tab: RiskTab) {
    if (!route.riskId) return;
    onNavigateSearch(buildRiskSearch({ riskId: route.riskId, tab }), { replace: true });
  }

  if (records.status === "unavailable") {
    return (
      <Page type="register">
        <EmptyState title="Risk register unavailable" headingLevel={2}
          description="Recheck access to reload, or ask a workspace administrator to confirm your access."
          actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />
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
          title={<Heading level={2} ref={savedHeading} tabIndex={-1}>{`Risk revision ${vm.receipt.risk.revision} was saved`}</Heading>}
          description={failed ? "Could not load the current revision. Retry to continue." : "Loading the current revision."}
          endContent={failed ? <Button label="Retry" onClick={vm.retryReceipt} /> : undefined}
        />
      </Page>
    );
  }

  const formDrawer = (
    <OverlayPresence value={formOpen ? { initial: vm.initial } : null}>
      {(active) => (
        <RiskForm
          key={active.initial ? `${active.initial.id}:${active.initial.revision}` : "new"}
          access={access}
          initial={active.initial}
          busy={vm.busy}
          conflict={vm.conflict}
          error={vm.error}
          onOwnerAccessError={(failure) => records.rejectScope(failure ?? new ControlScopeError())}
          onScopeAccessError={records.rejectScope}
          save={(input) => void vm.save(input)}
          reload={() => void vm.reload()}
          cancel={vm.closeForm}
        />
      )}
    </OverlayPresence>
  );

  if (route.riskId !== null) {
    return (
      <RiskRecordPage
        access={access}
        risk={activeRisk}
        status={detailStatus}
        refreshFailure={recordRefreshFailure}
        tab={route.tab}
        formOpen={formOpen}
        loading={loading}
        staleTreatmentPins={staleTreatmentPins}
        acceptanceHost={acceptanceHost}
        overlays={formDrawer}
        onTab={selectTab}
        onRetry={() => {
          if (!records.page) records.load(null);
          else void detailQuery.refetch();
        }}
        onReassess={(risk, id) => edit(risk, id)}
        onAccessError={records.rejectScope}
        onStaleTreatmentPin={(pin) => setStaleTreatmentPins((previous) => new Set([...previous, pin]))}
        onReloadRisk={vm.reloadRisk}
      />
    );
  }

  const searching = loading && !records.page && (hasLoadedOnce || activeQuery !== "");
  if (!records.page && loading && !searching) return <WorkspacePending view="risk-register" />;

  const pageActions = (
    <ScopePageActions
      label="risks"
      status={records.status}
      hasOlder={cursor !== null}
      disabled={formOpen}
      headingLevel={!records.page ? 2 : 3}
      load={() => void records.load(cursor)}
    />
  );

  const isFiltered = activeQuery.length > 0;
  const showFilterBar = hasLoadedOnce && (items.length > 0 || isFiltered || searchInput.trim().length > 0 || searching);
  const countText = !records.page
    ? undefined
    : cursor !== null
      ? `Showing ${items.length} risks`
      : `${items.length} ${items.length === 1 ? "risk" : "risks"}`;
  const filterBar = showFilterBar ? (
    <FilterBar label="Filter risks" count={countText}>
      <TextInput
        label="Search risks"
        isLabelHidden
        type="search"
        enterKeyHint="search"
        startIcon="search"
        placeholder="Search risks"
        hasClear
        value={searchInput}
        onChange={handleQueryChange}
      />
    </FilterBar>
  ) : undefined;

  const selectionToolbar = canBulkReassign && selectionState.hasSelection ? (
    <SelectionToolbarFrame aria-label="Bulk risk actions">
      <TableSelectionToolbar
        selection={selectionState}
        label="Selected risks"
        clearLabel="Unselect all"
        renderSelectionLabel={(count) => `${count} selected`}
        startContent={(
          <Button
            label="Reassign owner"
            variant="secondary"
            onClick={openBulkReassign}
          />
        )}
      />
    </SelectionToolbarFrame>
  ) : undefined;

  const toolbar = filterBar || (!isAutoHeight && selectionToolbar) ? (
    <SelectionToolbarSlot
      filterBar={filterBar}
      selectionToolbar={!isAutoHeight ? selectionToolbar : undefined}
    />
  ) : undefined;

  const skippedBanner = skippedNotice ? (
    <Banner
      status="info"
      role="status"
      title={skippedNoticeTitle(skippedNotice)}
      description={skippedNoticeDescription(skippedNotice.skipped)}
      isDismissable
      onDismiss={() => setSkippedNotice(null)}
    />
  ) : undefined;

  const peekIndex = route.peekId !== null ? items.findIndex((item) => item.id === route.peekId) : -1;
  const previousRisk = peekIndex > 0 ? items[peekIndex - 1] : undefined;
  const nextRisk = peekIndex >= 0 && peekIndex < items.length - 1 ? items[peekIndex + 1] : undefined;

  const overlays = (
    <>
      <OverlayPresence value={canBulkReassign ? bulkTargetIds : null}>
        {(activeTargetIds) => (
          <BulkReassignRiskOwnerDialog
            isOpen
            access={access}
            selectedIds={activeTargetIds}
            onClose={() => setBulkTargets(null)}
            onSuccess={handleBulkReassignSuccess}
            onAccessChange={onAccessChange}
            returnFocusFallbackRef={risksTableRef}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={route.peekId !== null && !formOpen ? {
        risk: activeRisk,
        status: detailStatus,
        peekId: route.peekId,
        previousId: previousRisk?.id,
        nextId: nextRisk?.id,
        hasNavigation: peekIndex >= 0 && items.length > 1,
      } : null}>
        {(active) => (
          <RiskPeek
            risk={active.risk}
            status={active.status}
            isOpen
            disabled={loading}
            canManage={canManage}
            canReadHistory={canReadHistory}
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
          />
        )}
      </OverlayPresence>
      {formDrawer}
    </>
  );

  return (
    <Page
      type="register"
      toolbar={toolbar}
      notice={skippedBanner}
      primaryAction={canManage && (records.page || hasLoadedOnce) ? (
        <Button id="add-risk" label="Add risk" variant="primary" isDisabled={loading || formOpen}
          onClick={() => edit("new", "add-risk")} />
      ) : undefined}
      overlays={overlays}
    >
      {searching ? (
        <RegionSkeleton label="Searching risks" rows={2} />
      ) : records.page?.items.length ? (
        <ContentStack>
          <RiskRegisterTable
            risks={records.page.items}
            currentId={route.peekId}
            onOpenPeek={openPeek}
            pagination={pageActions}
            recentlySavedRowId={recentlySavedRowId}
            onRecentlySavedEnd={clearSaved}
            plugins={tablePlugins}
            tableRef={risksTableRef}
            ariaBusy={searching}
            searchQuery={activeQuery}
          />
          {isAutoHeight && selectionToolbar}
        </ContentStack>
      ) : (
        <ContentStack>
          {records.page && (
            isFiltered ? (
              <EmptyState
                title="No risks match"
                headingLevel={2}
                description="Change the search to see more risks."
                actions={<Button label="Clear search" variant="secondary" onClick={handleClearQuery} />}
              />
            ) : (
              <EmptyState
                title={canManage ? "No risks yet" : canDecideAcceptance ? "No risks waiting for you" : "No risks assigned to you"}
                headingLevel={2}
                description={canManage
                  ? "Add a risk with its owner, likelihood, impact and how it is treated."
                  : canDecideAcceptance
                    ? "Risks with acceptance proposals or where you are named as the risk owner appear here."
                    : "Risks where you are named as the risk owner appear here."}
              />
            )
          )}
          {pageActions}
        </ContentStack>
      )}
    </Page>
  );
}
