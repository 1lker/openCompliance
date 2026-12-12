import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { keepPreviousData, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { myWorkKeys } from "../my-work/queries";
import { useIsCompact } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  Facts,
  FilterBar,
  InlineFact,
  InlineFacts,
  InlineRow,
  ItemLines,
  Page,
  PageFailure,
  RegisterTable,
} from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { OwnerField } from "../ui/people/OwnerField";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { dsrKeys, hasPrivacyAccess, listDataSubjectRequests } from "./api";
import {
  DsrSettingsDialog,
  RecordOutcomeDialog,
  ResumeClockDialog,
  RunRetentionDialog,
  VerifyIdentityDialog,
} from "./DsrActionDialogs";
import { DsrExportDialog } from "./DsrExportDialog";
import { DsrFormDrawer } from "./DsrFormDrawer";
import { DsrPeekDrawer } from "./DsrPeekDrawer";
import { AcceptRequestDialog } from "./DsrTaskDialogs";
import {
  DSR_OUTCOMES,
  DSR_QUEUE_STATES,
  DSR_RIGHT_TYPES,
  DSR_VERIFICATION_STATUSES,
  DSR_VIEW_DESCRIPTION,
  dsrDisplayTitle,
  dsrFullTitle,
  intakeChannelLabel,
  isDsrClosed,
  outcomeLabel,
  processingRoleLabel,
  queueStateLabel,
  requestCountLabel,
  rightTypeLabel,
  verificationStatusLabel,
  type DsrPrimaryActionKind,
} from "./format";
import { useDsrOwnerSave } from "./ownerSave";
import {
  buildDsrSearch,
  dsrApiQuery,
  dsrDetailHref,
  dsrListHref,
  dsrPeekHref,
  EMPTY_DSR_FILTERS,
  hasActiveDsrFilters,
  parseDsrRoute,
} from "./route";
import { DsrDeadlineText, DsrQueueStateText, DsrVerificationText } from "./DsrStatus";
import type {
  DataSubjectRequestDetail,
  DataSubjectRequestDetailResponse,
  DataSubjectRequestPage,
  DataSubjectRequestSummary,
  DsrCounts,
  DsrListFilters,
  DsrOutcome,
  DsrQueueState,
  DsrRightType,
  DsrRoute,
  DsrVerificationStatus,
} from "./types";

const QUEUE_FILTER_OPTIONS = DSR_QUEUE_STATES.map((state) => ({
  value: state,
  label: queueStateLabel(state),
}));

const RIGHT_FILTER_OPTIONS = DSR_RIGHT_TYPES.map((right) => ({
  value: right,
  label: rightTypeLabel(right),
}));

const VERIFICATION_FILTER_OPTIONS = DSR_VERIFICATION_STATUSES.map((status) => ({
  value: status,
  label: verificationStatusLabel(status),
}));

const OUTCOME_FILTER_OPTIONS = DSR_OUTCOMES.map((outcome) => ({
  value: outcome,
  label: outcomeLabel(outcome),
}));

function latestCachedDsrPage(
  queryClient: QueryClient,
  access: WorkspaceAccess,
): { page: DataSubjectRequestPage; loadedAt: string } | null {
  let newest: { page: DataSubjectRequestPage; updatedAt: number } | null = null;
  for (const entry of queryClient.getQueryCache().findAll({ queryKey: dsrKeys.lists(access) })) {
    const data = entry.state.data as DataSubjectRequestPage | undefined;
    if (!data) continue;
    if (!newest || entry.state.dataUpdatedAt > newest.updatedAt) {
      newest = { page: data, updatedAt: entry.state.dataUpdatedAt };
    }
  }
  if (!newest) return null;
  return {
    page: newest.page,
    loadedAt: newest.updatedAt > 0 ? new Date(newest.updatedAt).toISOString() : new Date().toISOString(),
  };
}

/** Unframed multi-column facts strip (<= 5 items) aligned on the left content line per Astryx `table-page`. */
function DsrFactsStrip({
  counts,
  filters,
  hasDueSoonWindow,
  onSelectQueueState,
}: {
  counts: DsrCounts;
  filters: DsrListFilters;
  hasDueSoonWindow: boolean;
  onSelectQueueState: (state: DsrQueueState) => void;
}) {
  const items: Array<{ state: DsrQueueState; label: string; count: number }> = [
    { state: "overdue", label: "Overdue", count: counts.overdue },
    ...(hasDueSoonWindow ? [{ state: "due_soon" as const, label: "Due soon", count: counts.dueSoon }] : []),
    { state: "on_track", label: "On track", count: counts.onTrack },
    { state: "closed_on_time", label: "Closed on time", count: counts.closedOnTime },
    { state: "closed_late", label: "Closed late", count: counts.closedLate },
  ];

  return (
    <Facts placement="page" aria-label="Request deadline summary">
      {items.map(({ state, label, count }) => {
        const active = filters.queueState === state;
        return (
          <MetadataListItem key={state} label={label}>
            <Link
              href={dsrListHref({ ...filters, queueState: active ? "" : state })}
              aria-label={`${label}: ${requestCountLabel(count)}`}
              aria-current={active ? "true" : undefined}
              hasUnderline={!active}
              color={active ? "primary" : undefined}
              weight={active ? "semibold" : undefined}
              onClick={(event) => {
                if (!isPlainLinkClick(event)) return;
                event.preventDefault();
                onSelectQueueState(state);
              }}
            >
              <Text as="span" color="inherit" hasTabularNumbers weight={active ? "semibold" : undefined}>
                {count}
              </Text>
            </Link>
          </MetadataListItem>
        );
      })}
    </Facts>
  );
}

/**
 * DESIGN.md Pattern 1 (Register list and record detail):
 * Data subject requests register with URL-persisted filters, cursor paging, `PeekPanel` peek,
 * period export dialog (Pattern 13), and privacy-scoped controls.
 */
export function DataSubjectRequestsPage({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const wide = !useIsCompact();
  const queryClient = useQueryClient();
  const toast = useActionToast();

  const route = useMemo(() => parseDsrRoute(search), [search]);
  const filters: DsrListFilters = useMemo(
    () => ({
      search: route.search,
      queueState: route.queueState,
      requestType: route.requestType,
      verificationStatus: route.verificationStatus,
      outcome: route.outcome,
    }),
    [route.outcome, route.queueState, route.requestType, route.search, route.verificationStatus],
  );

  const filterKey = useMemo(() => dsrApiQuery(filters, null).toString(), [filters]);
  const queryKey = useMemo(() => dsrApiQuery(filters, route.before).toString(), [filters, route.before]);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(queryKey);

  // Track visited page cursors for the current filter combination so Previous returns to the prior cursor cleanly.
  const [cursorTrail, setCursorTrail] = useState<{ key: string; cursors: Array<string | null> }>({
    key: filterKey,
    cursors: [null],
  });
  if (cursorTrail.key !== filterKey) {
    setCursorTrail({ key: filterKey, cursors: route.before ? [null, route.before] : [null] });
  } else if (route.before === null && cursorTrail.cursors.length > 1) {
    setCursorTrail({ key: filterKey, cursors: [null] });
  } else if (route.before !== null && cursorTrail.cursors[cursorTrail.cursors.length - 1] !== route.before) {
    const existingIndex = cursorTrail.cursors.indexOf(route.before);
    setCursorTrail({
      key: filterKey,
      cursors: existingIndex >= 0
        ? cursorTrail.cursors.slice(0, existingIndex + 1)
        : [...cursorTrail.cursors, route.before],
    });
  }

  const [createOpen, setCreateOpen] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [retentionOpen, setRetentionOpen] = useState(false);
  const [peekAction, setPeekAction] = useState<{
    kind: DsrPrimaryActionKind | null;
    request: DataSubjectRequestDetail;
  } | null>(null);

  // DESIGN.md §1.4: `?new=1` opens the create drawer on arrival and removes itself with replace.
  useEffect(() => {
    if (!route.openNew) return;
    if (hasPrivacyAccess(access)) setCreateOpen(true);
    onNavigateSearch(buildDsrSearch({ ...route, openNew: false }), { replace: true });
  }, [access, onNavigateSearch, route]);

  const listQuery = useQuery({
    queryKey: dsrKeys.list(access, queryKey),
    queryFn: ({ signal }) => listDataSubjectRequests(filters, route.before, signal),
    placeholderData: keepPreviousData,
  });

  const failure = listQuery.error;
  const scopeError = failure instanceof ApiError && (failure.status === 401 || failure.status === 403);
  useEffect(() => {
    if (scopeError) {
      queryClient.removeQueries({ queryKey: dsrKeys.lists(access) });
    }
  }, [access, queryClient, scopeError]);

  const cachedFallback = !scopeError && !listQuery.data ? latestCachedDsrPage(queryClient, access) : null;
  const page = scopeError ? undefined : (listQuery.data ?? cachedFallback?.page);
  const lastLoadedAt = listQuery.data && listQuery.dataUpdatedAt > 0
    ? new Date(listQuery.dataUpdatedAt).toISOString()
    : cachedFallback?.loadedAt;
  const requests = page?.requests ?? [];
  const canManage = page ? page.canManage : hasPrivacyAccess(access);
  const canReadRequesterDetails = page ? page.canReadRequesterDetails : hasPrivacyAccess(access);
  const ownerSave = useDsrOwnerSave(access);
  // The owner of an open request changes where the record's own "Change owner" would: managers, before closing.
  const ownerField = (row: DataSubjectRequestSummary, size?: "supporting") => (
    <OwnerField
      access={access}
      owner={row.owner}
      canChange={canManage && !isDsrClosed(row)}
      onSave={(memberId) => ownerSave.save(row.id, memberId)}
      onReload={() => ownerSave.reload(row.id)}
      size={size}
      onAuthFailure={onAccessChange}
    />
  );
  const filtered = hasActiveDsrFilters(filters);

  const navigateRoute = useCallback(
    (patch: Partial<DsrRoute>, options?: boolean | NavigateSearchOptions) => {
      const navOptions: NavigateSearchOptions = typeof options === "boolean" ? { replace: options } : (options ?? {});
      onNavigateSearch(buildDsrSearch({ ...route, ...patch, openNew: false }), navOptions);
    },
    [onNavigateSearch, route],
  );

  const updateFilter = useCallback(
    <K extends keyof DsrListFilters>(key: K, value: DsrListFilters[K]) => {
      navigateRoute({ [key]: value, before: null, peekId: null }, true);
    },
    [navigateRoute],
  );

  const clearFilters = useCallback(() => {
    navigateRoute({ ...EMPTY_DSR_FILTERS, before: null, peekId: null }, true);
  }, [navigateRoute]);

  const openPeek = useCallback(
    (id: string) => {
      navigateRoute({ peekId: id, requestId: null }, { replace: route.peekId !== null, settled: true });
    },
    [navigateRoute, route.peekId],
  );

  const stepPeek = useCallback(
    (id: string) => {
      navigateRoute({ peekId: id, requestId: null }, { replace: true, settled: true });
    },
    [navigateRoute],
  );

  const openDetail = useCallback(
    (id: string) => {
      navigateRoute({ requestId: id, peekId: null, tab: "overview" }, false);
    },
    [navigateRoute],
  );

  const closePeek = useCallback(() => {
    navigateRoute({ peekId: null }, { unwindPeek: true, settled: true });
  }, [navigateRoute]);

  const peekIndex = route.peekId ? requests.findIndex((item) => item.id === route.peekId) : -1;
  const peekSummary = peekIndex >= 0 ? requests[peekIndex]! : null;
  const previousRequest = peekIndex > 0 ? requests[peekIndex - 1]! : null;
  const nextRequest = peekIndex >= 0 && peekIndex < requests.length - 1 ? requests[peekIndex + 1]! : null;

  const pageNumber = cursorTrail.cursors.length;
  const previousCursor = pageNumber > 1 ? cursorTrail.cursors[pageNumber - 2] ?? null : null;
  const nextBefore = page?.nextBefore ?? null;

  const roleScopeDescription = page && access.role !== "reviewer" && !canReadRequesterDetails
    ? "Showing counts, deadlines, and pseudonymous references. Identifying requester details require privacy access."
    : undefined;

  const countMeta = page
    ? `${requests.length === page.total ? requestCountLabel(page.total) : `${requests.length} of ${requestCountLabel(page.total)}`} · newest first`
    : undefined;

  const hasDueSoonWindow = page ? page.settings.dueSoonDays !== null : false;
  const retentionConfigured = page ? page.settings.retentionDays !== null : false;

  const queueFilterOptions = useMemo(() => {
    if (hasDueSoonWindow || filters.queueState === "due_soon") return QUEUE_FILTER_OPTIONS;
    return QUEUE_FILTER_OPTIONS.filter((option) => option.value !== "due_soon");
  }, [filters.queueState, hasDueSoonWindow]);

  const headerMenuItems = canManage && page
    ? [
      { label: "Retention settings", onClick: () => setSettingsOpen(true) },
      ...(retentionConfigured
        ? [
          { type: "divider" as const },
          {
            label: "Run retention anonymization",
            variant: "destructive" as const,
            onClick: () => setRetentionOpen(true),
          },
        ]
        : []),
    ]
    : [];

  const narrowColumns: TableColumn<DataSubjectRequestSummary>[] = [
    {
      key: "request",
      header: "Request",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (row) => (
        <ItemLines>
          <Link
            href={dsrDetailHref(row.id, route)}
            label={row.requestTypes.length > 1 ? dsrFullTitle(row) : undefined}
            aria-current={route.peekId === row.id ? "true" : undefined}
            hasUnderline
            onClick={(event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              openDetail(row.id);
            }}
          >
            {dsrDisplayTitle(row)}
          </Link>
          <InlineRow>
            {ownerField(row, "supporting")}
            <InlineFacts>
              <InlineFact>Due <DateText value={row.effectiveDueOn} /></InlineFact>
              <InlineFact>{verificationStatusLabel(row.identityVerificationStatus)}</InlineFact>
            </InlineFacts>
          </InlineRow>
          <DsrQueueStateText state={row.queueState} clockPaused={row.clockPaused} />
        </ItemLines>
      ),
    },
  ];

  const desktopColumns: TableColumn<DataSubjectRequestSummary>[] = [
    {
      key: "request",
      header: "Request",
      width: proportional(2.6, { minWidth: 260 }),
      renderCell: (row) => (
        <ItemLines>
          <Link
            href={dsrPeekHref(row.id, route)}
            label={row.requestTypes.length > 1 ? dsrFullTitle(row) : undefined}
            aria-current={route.peekId === row.id ? "true" : undefined}
            hasUnderline
            onClick={(event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              openPeek(row.id);
            }}
          >
            {dsrDisplayTitle(row)}
          </Link>
          <InlineFacts>
            <InlineFact>{processingRoleLabel(row.processingRole)}</InlineFact>
            <InlineFact>{intakeChannelLabel(row.intakeChannel)}</InlineFact>
            <InlineFact>Received <DateText value={row.receivedOn} /></InlineFact>
            {!wide && (
              <InlineFact>Verification: {verificationStatusLabel(row.identityVerificationStatus)}</InlineFact>
            )}
          </InlineFacts>
          {row.summary && (
            <Text color="secondary">{row.summary}</Text>
          )}
        </ItemLines>
      ),
    },
    {
      key: "owner",
      header: "Owner",
      width: proportional(1.1, { minWidth: 140 }),
      renderCell: (row) => ownerField(row),
    },
    {
      key: "queueState",
      header: "Status",
      width: proportional(1.0, { minWidth: 145 }),
      renderCell: (row) => <DsrQueueStateText state={row.queueState} clockPaused={row.clockPaused} />,
    },
    {
      key: "deadline",
      header: "Statutory deadline",
      width: proportional(1.1, { minWidth: 155 }),
      renderCell: (row) => <DsrDeadlineText request={row} />,
    },
    ...(wide
      ? [{
        key: "verification",
        header: "Verification",
        width: proportional(1.0, { minWidth: 145 }),
        renderCell: (row: DataSubjectRequestSummary) => (
          <DsrVerificationText status={row.identityVerificationStatus} />
        ),
      }]
      : []),
  ];

  const notice = listQuery.isError && !scopeError ? (
    page ? (
      <PageFailure
        kind="refresh"
        headingLevel={2}
        title="Could not refresh data subject requests"
        description={lastLoadedAt ? undefined : "Showing the last loaded list."}
        loadedAt={lastLoadedAt || undefined}
        onRetry={() => void listQuery.refetch()}
      />
    ) : (
      <PageFailure
        kind="load"
        headingLevel={2}
        title="Could not load data subject requests"
        description="Try loading data subject requests again."
        onRetry={() => void listQuery.refetch()}
      />
    )
  ) : undefined;

  const facts = page ? (
    <DsrFactsStrip
      counts={page.counts}
      filters={filters}
      hasDueSoonWindow={hasDueSoonWindow}
      onSelectQueueState={(state) =>
        updateFilter("queueState", filters.queueState === state ? "" : state)
      }
    />
  ) : undefined;

  const closePeekAction = useCallback(() => {
    setPeekAction((current) => (current ? { ...current, kind: null } : null));
  }, []);

  const handlePeekActionSaved = useCallback(
    (updated: DataSubjectRequestDetail, message: string) => {
      closePeekAction();
      markSaved(updated.id);
      queryClient.setQueryData<DataSubjectRequestDetailResponse>(
        dsrKeys.detail(access, updated.id),
        (current) => (current ? { ...current, request: updated } : undefined),
      );
      void queryClient.invalidateQueries({ queryKey: dsrKeys.lists(access) });
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.queue(access) });
      toast.done(message);
    },
    [access, closePeekAction, markSaved, queryClient, toast],
  );

  const activePeek = route.peekId !== null && !createOpen && peekAction?.kind == null
    ? {
      requestId: route.peekId,
      summary: peekSummary,
      detailHref: dsrDetailHref(route.peekId, route),
      hasNavigation: previousRequest !== null || nextRequest !== null,
      previousId: previousRequest?.id ?? null,
      nextId: nextRequest?.id ?? null,
    }
    : null;

  const toolbar = page ? (
    <FilterBar
      label="Filter data subject requests"
      count={countMeta}
      endContent={filtered && requests.length > 0 ? (
        <Button label="Clear filters" variant="secondary" onClick={clearFilters} />
      ) : undefined}
    >
      <TextInput
        label="Search requests"
        isLabelHidden
        placeholder="Search requests"
        type="search"
        startIcon="search"
        hasClear
        value={filters.search}
        onChange={(value) => updateFilter("search", value)}
      />
      <Selector
        label="Queue state"
        isLabelHidden
        placeholder="State"
        hasClear
        value={filters.queueState || null}
        options={queueFilterOptions}
        onChange={(value) => updateFilter("queueState", (value ?? "") as DsrQueueState | "")}
      />
      <Selector
        label="Right type"
        isLabelHidden
        placeholder="Right"
        hasClear
        value={filters.requestType || null}
        options={RIGHT_FILTER_OPTIONS}
        onChange={(value) => updateFilter("requestType", (value ?? "") as DsrRightType | "")}
      />
      <Selector
        label="Identity verification"
        isLabelHidden
        placeholder="Verification"
        hasClear
        value={filters.verificationStatus || null}
        options={VERIFICATION_FILTER_OPTIONS}
        onChange={(value) =>
          updateFilter("verificationStatus", (value ?? "") as DsrVerificationStatus | "")
        }
      />
      <Selector
        label="Outcome"
        isLabelHidden
        placeholder="Outcome"
        hasClear
        value={filters.outcome || null}
        options={OUTCOME_FILTER_OPTIONS}
        onChange={(value) => updateFilter("outcome", (value ?? "") as DsrOutcome | "")}
      />
    </FilterBar>
  ) : undefined;

  const overlays = (
    <>
      <OverlayPresence value={activePeek}>
        {(active) => {
          const { previousId, nextId } = active;
          return (
            <DsrPeekDrawer
              access={access}
              requestId={active.requestId}
              summary={active.summary}
              detailHref={active.detailHref}
              hasNavigation={active.hasNavigation}
              onPrevious={previousId ? () => stepPeek(previousId) : undefined}
              onNext={nextId ? () => stepPeek(nextId) : undefined}
              onClose={closePeek}
              onPrimaryAction={(kind, detail) => setPeekAction({ kind, request: detail })}
              onAccessChange={onAccessChange}
            />
          );
        }}
      </OverlayPresence>

      {peekAction && (
        <>
          <VerifyIdentityDialog
            access={access}
            request={peekAction.request}
            isOpen={peekAction.kind === "identity"}
            onClose={closePeekAction}
            onSaved={handlePeekActionSaved}
            onAccessChange={onAccessChange}
          />
          <ResumeClockDialog
            access={access}
            request={peekAction.request}
            isOpen={peekAction.kind === "resume"}
            onClose={closePeekAction}
            onSaved={handlePeekActionSaved}
            onAccessChange={onAccessChange}
          />
          <AcceptRequestDialog
            access={access}
            request={peekAction.request}
            isOpen={peekAction.kind === "accept"}
            onClose={closePeekAction}
            onSaved={handlePeekActionSaved}
            onAccessChange={onAccessChange}
          />
          <RecordOutcomeDialog
            access={access}
            request={peekAction.request}
            isOpen={peekAction.kind === "response"}
            onClose={closePeekAction}
            onSaved={handlePeekActionSaved}
            onAccessChange={onAccessChange}
          />
        </>
      )}

      <DsrFormDrawer
        access={access}
        request={null}
        canReadRequesterDetails={canReadRequesterDetails}
        isOpen={createOpen}
        onClose={() => setCreateOpen(false)}
        onSaved={(detail, message) => {
          setCreateOpen(false);
          markSaved(detail.id);
          toast.done(message);
          void queryClient.invalidateQueries({ queryKey: dsrKeys.lists(access) });
          openPeek(detail.id);
        }}
        onAccessChange={onAccessChange}
      />

      <DsrExportDialog
        access={access}
        dueSoonConfigured={hasDueSoonWindow}
        isOpen={exportOpen}
        onClose={() => setExportOpen(false)}
        onAccessChange={onAccessChange}
      />

      {canManage && page && (
        <DsrSettingsDialog
          access={access}
          settings={page.settings}
          isOpen={settingsOpen}
          onClose={() => setSettingsOpen(false)}
          onSaved={(_settings, message) => {
            setSettingsOpen(false);
            toast.done(message);
            void queryClient.invalidateQueries({ queryKey: dsrKeys.all(access) });
          }}
          onAccessChange={onAccessChange}
        />
      )}

      {canManage && page && page.settings.retentionDays !== null && (
        <RunRetentionDialog
          access={access}
          eligibleCount={page.counts.eligibleForRetention}
          retentionDays={page.settings.retentionDays}
          isOpen={retentionOpen}
          onClose={() => setRetentionOpen(false)}
          onCompleted={(_result, message) => {
            setRetentionOpen(false);
            toast.done(message);
            void queryClient.invalidateQueries({ queryKey: dsrKeys.all(access) });
          }}
          onAccessChange={onAccessChange}
        />
      )}
    </>
  );

  return (
    <Page
      type="register"
      title="Data subject requests"
      description={
        access.role === "reviewer"
          ? "Pseudonymized data subject requests selected for your open audit engagements."
          : canManage
            ? DSR_VIEW_DESCRIPTION
            : "Track statutory deadlines and export pseudonymized proof for GDPR rights requests."
      }
      primaryAction={
        canManage ? (
          <Button
            id="log-dsr-request"
            label="Log request"
            variant="primary"
            onClick={() => setCreateOpen(true)}
          />
        ) : undefined
      }
      secondaryActions={(
        <>
          <Button label="Export" variant="secondary" onClick={() => setExportOpen(true)} />
          {headerMenuItems.length > 0 && (
            <MoreMenu
              label="More data subject request actions"
              alignment="end"
              items={headerMenuItems}
            />
          )}
        </>
      )}
      toolbar={toolbar}
      notice={notice}
      facts={facts}
      overlays={overlays}
    >
      {!page && listQuery.isPending ? (
        <PageSkeleton kind="register" label="Loading data subject requests" />
      ) : page ? (
        <ContentStack>
          {roleScopeDescription && (
            <Text color="secondary">{roleScopeDescription}</Text>
          )}

          {requests.length > 0 ? (
            <RegisterTable
              kind="records"
              aria-label="Data subject requests"
              aria-busy={listQuery.isFetching}
              data={requests}
              idKey="id"
              verticalAlign="middle"
              textOverflow="wrap"
              columns={desktopColumns}
              narrowColumns={narrowColumns}
              recentlySavedRowId={recentlySavedRowId}
              onRecentlySavedEnd={clearSaved}
              pagination={(route.before !== null || nextBefore !== null) ? (
                <Pagination
                  variant="none"
                  label="Data subject request pages"
                  page={pageNumber}
                  hasMore={nextBefore !== null}
                  onChange={() => undefined}
                  getPageHref={(target) =>
                    dsrListHref(filters, target < pageNumber ? previousCursor : nextBefore)
                  }
                />
              ) : undefined}
            />
          ) : route.before !== null && page.total > 0 ? (
            <EmptyState
              headingLevel={2}
              isCompact
              title="No requests on this page"
              description="The list changed since this page was loaded. Return to the first page to continue."
              actions={
                <Button
                  label="Go to first page"
                  variant="secondary"
                  onClick={() => navigateRoute({ before: null, peekId: null }, true)}
                />
              }
            />
          ) : filtered ? (
            <EmptyState
              headingLevel={2}
              isCompact
              title="No requests match"
              description="Change or clear the active filters to see more data subject requests."
              actions={<Button label="Clear filters" variant="secondary" onClick={clearFilters} />}
            />
          ) : (
            <EmptyState
              headingLevel={2}
              isCompact
              title="No data subject requests yet"
              description={
                canManage
                  ? "Log a request to compute the one-month statutory deadline and build your audit trail."
                  : access.role === "reviewer"
                    ? "Pseudonymized requests selected for your active audit engagements appear here."
                    : "Requests logged by privacy operators appear here with their deadline status."
              }
              actions={
                canManage ? (
                  <Button label="Log request" variant="secondary" onClick={() => setCreateOpen(true)} />
                ) : undefined
              }
            />
          )}
        </ContentStack>
      ) : null}
    </Page>
  );
}
