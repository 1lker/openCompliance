import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { keepPreviousData, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/privacy";
import { LastLoaded, RetryButton } from "../privacy/PrivacyFeedback";
import { ApiError, type WorkspaceAccess } from "../api";
import { myWorkKeys } from "../my-work/queries";
import { PrivacyListTabs } from "../privacy/PrivacyShell";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  FilterBar,
  FilterFooter,
  InlineFact,
  InlineFacts,
  NarrowFilters,
  Page,
  PageFailure,
  RegisterTable,
  RowSummary,
} from "../ui/layout";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { personFact, PersonFact } from "../ui/Person";
import { PersonCell } from "../ui/layout/RowFacts";
import { Pager, EmptyState as OcEmptyState } from "../ui/states";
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
  dsrDisplayTitle,
  dsrFullTitle,
  dsrSummaryMatch,
  isDsrClosed,
  isIdentityVerifiedForAcceptance,
  outcomeLabel,
  queueStateLabel,
  requestCountLabel,
  rightTypeLabel,
  verificationStatusLabel,
  type DsrPrimaryActionKind,
} from "./format";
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
import { DsrDeadlineFact, DsrQueueStateText, DsrVerificationFact } from "./DsrStatus";
import type {
  DataSubjectRequestDetail,
  DataSubjectRequestDetailResponse,
  DataSubjectRequestPage,
  DataSubjectRequestSummary,
  DsrListFilters,
  DsrOutcome,
  DsrQueueState,
  DsrRightType,
  DsrRoute,
  DsrVerificationStatus,
} from "./types";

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
  const { t } = useTranslation("privacy");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const narrow = useIsNarrow();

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
  const showVerification = requests.some((row) => !isIdentityVerifiedForAcceptance(row.identityVerificationStatus));
  const canManage = page ? page.canManage : hasPrivacyAccess(access);
  const canReadRequesterDetails = page ? page.canReadRequesterDetails : hasPrivacyAccess(access);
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
    ? t("dsr.restrictedView")
    : undefined;

  // The count is a plain number; "of" appears only when this page holds part of what matches. Overdue requests are
  // counted across every page, in ink, when there is one.
  const countText = page
    ? requests.length === page.total ? requestCountLabel(page.total) : t("dsr.requestPageCount", { shown: formatInlineCount(requests.length), total: requestCountLabel(page.total) })
    : undefined;
  const countFacts = countText && page && page.counts.overdue > 0
    ? (
      <Text type="supporting" color="secondary" role="status" hasTabularNumbers>
        <InlineFacts
          items={[
            countText,
            <Text key="overdue" type="supporting" color="primary">{t("dsr.overdueCount", { value: formatInlineCount(page.counts.overdue) })}</Text>,
          ]}
        />
      </Text>
    )
    : countText;

  const hasDueSoonWindow = page ? page.settings.dueSoonDays !== null : false;
  const retentionConfigured = page ? page.settings.retentionDays !== null : false;

  const queueOptions = DSR_QUEUE_STATES.map((state) => ({
    value: state,
    label: queueStateLabel(state),
  }));

  const rightOptions = DSR_RIGHT_TYPES.map((right) => ({
    value: right,
    label: rightTypeLabel(right),
  }));

  const verificationOptions = DSR_VERIFICATION_STATUSES.map((status) => ({
    value: status,
    label: verificationStatusLabel(status),
  }));

  const outcomeOptions = DSR_OUTCOMES.map((outcome) => ({
    value: outcome,
    label: outcomeLabel(outcome),
  }));

  const counts = page?.counts;
  const countFor: Record<DsrQueueState, number | null> = {
    overdue: counts?.overdue ?? null,
    due_soon: counts?.dueSoon ?? null,
    on_track: counts?.onTrack ?? null,
    closed_on_time: counts?.closedOnTime ?? null,
    closed_late: counts?.closedLate ?? null,
  };
  const visible = hasDueSoonWindow || filters.queueState === "due_soon"
    ? queueOptions
    : queueOptions.filter((option) => option.value !== "due_soon");
  const queueFilterOptions = visible.map((option) => {
    const count = countFor[option.value];
    return count === null ? option : { ...option, label: t("dsr.optionCount", { label: option.label, value: formatInlineCount(count) }) };
  });

  const headerMenuItems = canManage && page
    ? [
      { label: t("dsr.retentionSettings"), onClick: () => setSettingsOpen(true) },
      ...(retentionConfigured
        ? [
          { type: "divider" as const },
          {
            label: t("dsr.runAnonymization"),
            variant: "destructive" as const,
            onClick: () => setRetentionOpen(true),
          },
        ]
        : []),
    ]
    : [];

  // Wide: the title opens the peek in place; narrow: it opens the record, as before.
  const titleLink = (row: DataSubjectRequestSummary) => {
    const isPeeked = route.peekId === row.id;
    const label = row.requestTypes.length > 1 ? dsrFullTitle(row) : undefined;
    return (
      <Link
        href={narrow ? dsrDetailHref(row.id, route) : dsrPeekHref(row.id, route)}
        label={label}
        aria-current={isPeeked ? "true" : undefined}
        color="inherit"
        onClick={(event) => {
          if (!isPlainLinkClick(event)) return;
          event.preventDefault();
          if (narrow) openDetail(row.id);
          else openPeek(row.id);
        }}
      >
        {dsrDisplayTitle(row)}
      </Link>
    );
  };

  // One column of two-line rows at every width (list-row spec): the title with its queue state at the end of the
  // title line, over owner, a verification that still blocks acceptance (before the date, so a short line keeps it)
  // and the received date, with the statutory deadline at the end of that line, under the status. While the search
  // term is in a request's summary, a third muted line starts at that term.
  const factHeaders = [
    { key: "owner", label: t("dsr.owner") },
    ...(showVerification ? [{ key: "verification", label: t("dsr.identityVerification") }] : []),
    { key: "received", label: t("dsr.received") },
    { key: "deadline", label: t("dsr.statutoryDeadline") },
    { key: "status", label: t("dsr.status") },
  ];
  const columns: TableColumn<DataSubjectRequestSummary>[] = [{
    key: "request",
    header: t("dsr.request"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (row) => (
      <RowSummary
        title={titleLink(row)}
        status={<DsrQueueStateText state={row.queueState} clockPaused={row.clockPaused} />}
        meta={(
          <InlineFacts
            items={[
              <PersonFact key="owner" person={row.owner} />,
              isIdentityVerifiedForAcceptance(row.identityVerificationStatus)
                ? null
                : <DsrVerificationFact key="verification" status={row.identityVerificationStatus} closed={isDsrClosed(row)} />,
              <InlineFact key="received"><Trans ns="privacy" i18nKey="dsr.receivedDate" components={{ date: <DateText value={row.receivedOn} /> }} /></InlineFact>,
            ]}
          />
        )}
        date={<DsrDeadlineFact request={row} />}
        note={dsrSummaryMatch(row.summary, filters.search) ?? undefined}
        columns={[
          { key: "owner", size: "person", content: row.owner ? <PersonCell person={row.owner} label={personFact(row.owner)} /> : <PersonFact person={row.owner} /> },
          ...(showVerification ? [{
            key: "verification",
            size: "text" as const,
            content: isIdentityVerifiedForAcceptance(row.identityVerificationStatus) ? undefined : <DsrVerificationFact status={row.identityVerificationStatus} closed={isDsrClosed(row)} />,
          }] : []),
          { key: "received", size: "date", content: <DateText value={row.receivedOn} /> },
          { key: "deadline", size: "date", content: <DsrDeadlineFact request={row} inColumn /> },
        ]}
      />
    ),
  }];

  const notice = listQuery.isError && !scopeError ? (
    page ? (
      <PageFailure
        kind="refresh"
        headingLevel={2}
        title={t("dsr.listRefreshFailed")}
        description={lastLoadedAt ? <LastLoaded value={lastLoadedAt} /> : t("dsr.lastList")}
        action={<RetryButton onClick={() => void listQuery.refetch()} />}
      />
    ) : (
      <PageFailure
        kind="load"
        headingLevel={2}
        title={t("dsr.listLoadFailed")}
        description={t("dsr.retryList")}
        action={<RetryButton onClick={() => void listQuery.refetch()} />}
      />
    )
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

  const searchInput = (
    <TextInput
      label={t("dsr.search")}
      isLabelHidden
      placeholder={t("dsr.search")}
      type="search"
      startIcon="search"
      hasClear
      value={filters.search}
      onChange={(value) => updateFilter("search", value)}
    />
  );

  const facetSelectors = (
    <>
      <Selector
        label={t("dsr.queueState")}
        isLabelHidden
        placeholder={t("dsr.state")}
        hasClear
        value={filters.queueState || null}
        options={queueFilterOptions}
        onChange={(value) => updateFilter("queueState", (value ?? "") as DsrQueueState | "")}
      />
      <Selector
        label={t("dsr.requestType")}
        isLabelHidden
        placeholder={t("dsr.requestType")}
        hasClear
        value={filters.requestType || null}
        options={rightOptions}
        onChange={(value) => updateFilter("requestType", (value ?? "") as DsrRightType | "")}
      />
      <Selector
        label={t("dsr.identityVerification")}
        isLabelHidden
        placeholder={t("dsr.verification")}
        hasClear
        value={filters.verificationStatus || null}
        options={verificationOptions}
        onChange={(value) =>
          updateFilter("verificationStatus", (value ?? "") as DsrVerificationStatus | "")
        }
      />
      <Selector
        label={t("dsr.outcome")}
        isLabelHidden
        placeholder={t("dsr.outcome")}
        hasClear
        value={filters.outcome || null}
        options={outcomeOptions}
        onChange={(value) => updateFilter("outcome", (value ?? "") as DsrOutcome | "")}
      />
    </>
  );

  const activeFacetCount = [filters.queueState, filters.requestType, filters.verificationStatus, filters.outcome]
    .filter(Boolean).length;
  // The list's search, filters and count sit at the right end of the Privacy sections row (tabs.md, toolbar.md).
  const showFooter = filtered && listQuery.data && !listQuery.isPlaceholderData && listQuery.data.total < listQuery.data.counts.total;
  const filterBar = page ? (
    <FilterBar
      label={t("dsr.filter")}
      count={narrow && countText ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : countFacts}
      endContent={filtered && !showFooter && requests.length > 0 ? (
        <Button label={t("dsr.clearFilters")} variant="secondary" onClick={clearFilters} />
      ) : undefined}
    >
      {searchInput}
      {narrow ? (
        <NarrowFilters activeCount={activeFacetCount}>
{facetSelectors}
</NarrowFilters>
      ) : facetSelectors}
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
    <PageHostProvider areaTabs={<PrivacyListTabs view="data-subject-requests" end={filterBar} />}>
      <Page
        type="register"
        title={t("dsr.requests")}
        primaryAction={
          canManage ? (
            <Button
              id="log-dsr-request"
              data-create-action="true" data-command-id="create-data-subject-request"
              label={t("dsr.log")}
              variant="primary"
              onClick={() => setCreateOpen(true)}
            />
          ) : undefined
        }
        secondaryActions={(
          <>
            <Button label={t("dsr.export")} variant="secondary" onClick={() => setExportOpen(true)} />
            {headerMenuItems.length > 0 && (
              <MoreMenu
                label={t("dsr.moreRequestActions")}
                alignment="end"
                items={headerMenuItems}
              />
            )}
          </>
        )}
        notice={notice}
        overlays={overlays}
      >
        {!page && listQuery.isPending ? (
          <PageSkeleton kind="register" label={t("dsr.loadingRequests")} />
        ) : page ? (
          <ContentStack>
            {roleScopeDescription && (
              <Text color="secondary">{roleScopeDescription}</Text>
            )}

            {requests.length > 0 ? (
              <RegisterTable
                kind="records"
                aria-label={t("dsr.requests")}
                aria-busy={listQuery.isFetching}
                data={requests}
                idKey="id"
                verticalAlign="middle"
                textOverflow="wrap"
                columns={columns}
                factHeaders={factHeaders}
                isOneColumnList
                recentlySavedRowId={recentlySavedRowId}
                onRecentlySavedEnd={clearSaved}
                pagination={(route.before !== null || nextBefore !== null) ? (
                  <Pager
                    label={t("dsr.pages")}
                    page={pageNumber}
                    pageSize={REGISTER_PAGE_SIZE}
                    itemCount={requests.length}
                    hasMore={nextBefore !== null}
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
                title={t("dsr.emptyPage")}
                description={t("dsr.listChanged")}
                actions={
                  <Button
                    label={t("dsr.firstPage")}
                    variant="secondary"
                    onClick={() => navigateRoute({ before: null, peekId: null }, true)}
                  />
                }
              />
            ) : filtered ? (
              <EmptyState
                headingLevel={2}
                isCompact
                title={t("dsr.noMatches")}
                description={t("dsr.filtersHint")}
                actions={<Button label={t("dsr.clearFilters")} variant="secondary" onClick={clearFilters} />}
              />
            ) : (
              <OcEmptyState variant="first-use" headingLevel={2}
                hint={
                  canManage
                    ? t("dsr.emptyHint")
                    : access.role === "reviewer"
                      ? t("dsr.emptyReviewer")
                      : t("dsr.emptyOperator")
                }
                action={
                  canManage ? (
                    <Button data-create-action="true" data-command-id="create-data-subject-request" label={t("dsr.log")} variant="secondary" onClick={() => setCreateOpen(true)} />
                  ) : undefined
                }>
                {t("dsr.empty")}
              </OcEmptyState>
            )}
            {showFooter && <FilterFooter total={page.counts.total} matching={page.total} onClear={page.total ? clearFilters : undefined} />}
          </ContentStack>
        ) : null}
      </Page>
    </PageHostProvider>
  );
}
