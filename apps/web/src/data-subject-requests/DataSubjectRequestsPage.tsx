import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Selector } from "@astryxdesign/core/Selector";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { keepPreviousData, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { useActionToast } from "../ui/feedback";
import { PageHeader } from "../ui/PageHeader";
import { NO_OWNER_LABEL, Person, personName } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { Region } from "../ui/Region";
import { dsrKeys, hasPrivacyAccess, listDataSubjectRequests } from "./api";
import { DsrSettingsDialog, RunRetentionDialog } from "./DsrActionDialogs";
import { DsrExportDialog } from "./DsrExportDialog";
import { DsrFormDrawer } from "./DsrFormDrawer";
import { DsrPeekDrawer } from "./DsrPeekDrawer";
import {
  DSR_OUTCOMES,
  DSR_QUEUE_STATES,
  DSR_RIGHT_TYPES,
  DSR_VERIFICATION_STATUSES,
  DSR_VIEW_DESCRIPTION,
  dsrDisplayTitle,
  intakeChannelLabel,
  outcomeLabel,
  processingRoleLabel,
  queueStateLabel,
  requestCountLabel,
  rightTypeLabel,
  verificationStatusLabel,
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
import { DsrDeadlineText, DsrQueueStateText, DsrVerificationText } from "./DsrStatus";
import type {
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

/** DESIGN.md 4.8: stacked register rows below 640 px, full columns at 1024 px and up. */
const STACKED_QUERY = "(width < 40rem)";
const WIDE_QUERY = "(width >= 64rem)";

const QUEUE_FILTER_OPTIONS = [
  { value: "", label: "All states" },
  ...DSR_QUEUE_STATES.map((state) => ({ value: state, label: queueStateLabel(state) })),
];

const RIGHT_FILTER_OPTIONS = [
  { value: "", label: "All rights" },
  ...DSR_RIGHT_TYPES.map((right) => ({ value: right, label: rightTypeLabel(right) })),
];

const VERIFICATION_FILTER_OPTIONS = [
  { value: "", label: "All verification" },
  ...DSR_VERIFICATION_STATUSES.map((status) => ({ value: status, label: verificationStatusLabel(status) })),
];

const OUTCOME_FILTER_OPTIONS = [
  { value: "", label: "All outcomes" },
  ...DSR_OUTCOMES.map((outcome) => ({ value: outcome, label: outcomeLabel(outcome) })),
];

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

function DsrRegisterSkeleton() {
  return (
    <VStack gap={4} role="status" aria-busy="true" aria-label="Loading data subject requests">
      <Skeleton width="100%" height="var(--spacing-12)" />
      <VStack gap={2}>
        {[0, 1, 2, 3, 4].map((row) => (
          <Skeleton key={row} width="100%" height="var(--spacing-10)" />
        ))}
      </VStack>
    </VStack>
  );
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
    <MetadataList
      columns="multi"
      orientation="vertical"
      label={{ position: "top" }}
      aria-label="Request deadline summary"
    >
      {items.map(({ state, label, count }) => (
        <MetadataListItem key={state} label={label}>
          <Link
            href={dsrListHref({ ...filters, queueState: state })}
            aria-label={`${label}: ${requestCountLabel(count)}`}
            aria-current={filters.queueState === state ? "true" : undefined}
            onClick={(event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              onSelectQueueState(state);
            }}
          >
            <Text as="span" hasTabularNumbers>{count}</Text>
          </Link>
        </MetadataListItem>
      ))}
    </MetadataList>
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
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const stacked = useMediaQuery(STACKED_QUERY);
  const wide = useMediaQuery(WIDE_QUERY);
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
      onAccessChange(failure);
    }
  }, [access, failure, onAccessChange, queryClient, scopeError]);

  const cachedFallback = !scopeError && !listQuery.data ? latestCachedDsrPage(queryClient, access) : null;
  const page = scopeError ? undefined : (listQuery.data ?? cachedFallback?.page);
  const lastLoadedAt = listQuery.data && listQuery.dataUpdatedAt > 0
    ? new Date(listQuery.dataUpdatedAt).toISOString()
    : cachedFallback?.loadedAt;
  const requests = page?.requests ?? [];
  const canManage = page ? page.canManage : hasPrivacyAccess(access);
  const canReadRequesterDetails = page ? page.canReadRequesterDetails : hasPrivacyAccess(access);
  const filtered = hasActiveDsrFilters(filters);

  const navigateRoute = useCallback(
    (patch: Partial<DsrRoute>, replace = false) => {
      onNavigateSearch(buildDsrSearch({ ...route, ...patch, openNew: false }), { replace });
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
    (id: string, replace = false) => {
      navigateRoute({ peekId: id, requestId: null }, replace);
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
    navigateRoute({ peekId: null }, false);
  }, [navigateRoute]);

  const peekIndex = route.peekId ? requests.findIndex((item) => item.id === route.peekId) : -1;
  const peekSummary = peekIndex >= 0 ? requests[peekIndex]! : null;
  const previousRequest = peekIndex > 0 ? requests[peekIndex - 1]! : null;
  const nextRequest = peekIndex >= 0 && peekIndex < requests.length - 1 ? requests[peekIndex + 1]! : null;

  const pageNumber = cursorTrail.cursors.length;
  const previousCursor = pageNumber > 1 ? cursorTrail.cursors[pageNumber - 2] ?? null : null;
  const nextBefore = page?.nextBefore ?? null;

  const roleScopeDescription = page
    ? access.role === "reviewer"
      ? "Showing pseudonymised requests selected for your open audit engagements."
      : !canReadRequesterDetails
        ? "Showing counts, deadlines, and pseudonymous references. Identifying requester details require privacy access."
        : undefined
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
            label: "Run retention anonymisation",
            variant: "destructive" as const,
            onClick: () => setRetentionOpen(true),
          },
        ]
        : []),
    ]
    : [];

  const columns: TableColumn<DataSubjectRequestSummary>[] = stacked
    ? [
      {
        key: "request",
        header: "Request",
        width: proportional(1),
        renderCell: (row) => (
          <VStack gap={1}>
            <Link
              href={dsrDetailHref(row.id, route)}
              hasUnderline
              onClick={(event) => {
                if (!isPlainLinkClick(event)) return;
                event.preventDefault();
                openDetail(row.id);
              }}
            >
              {dsrDisplayTitle(row)}
            </Link>
            <Text type="supporting" color="secondary" className="oc-facts-line">
              <Fact>{row.owner ? personName(row.owner) : NO_OWNER_LABEL}</Fact>
              <Fact>Due <DateText value={row.effectiveDueOn} /></Fact>
              <Fact>{verificationStatusLabel(row.identityVerificationStatus)}</Fact>
            </Text>
            <DsrQueueStateText state={row.queueState} clockPaused={row.clockPaused} />
          </VStack>
        ),
      },
    ]
    : [
      {
        key: "request",
        header: "Request",
        width: proportional(3.2),
        renderCell: (row) => (
          <VStack gap={1}>
            <Link
              href={dsrPeekHref(row.id, route)}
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
            <Text type="supporting" color="secondary" className="oc-facts-line">
              <Fact>{processingRoleLabel(row.processingRole)}</Fact>
              <Fact>{intakeChannelLabel(row.intakeChannel)}</Fact>
              <Fact>Received <DateText value={row.receivedOn} /></Fact>
            </Text>
            {row.summary && (
              <Text color="secondary">{row.summary}</Text>
            )}
          </VStack>
        ),
      },
      {
        key: "owner",
        header: "Owner",
        width: proportional(1.5),
        renderCell: (row) => <Person person={row.owner} />,
      },
      {
        key: "queueState",
        header: "Status",
        width: proportional(1.25),
        renderCell: (row) => <DsrQueueStateText state={row.queueState} clockPaused={row.clockPaused} />,
      },
      {
        key: "deadline",
        header: "Statutory deadline",
        width: proportional(1.35),
        renderCell: (row) => <DsrDeadlineText request={row} />,
      },
      ...(wide
        ? [{
          key: "verification",
          header: "Verification",
          width: proportional(1.2),
          renderCell: (row: DataSubjectRequestSummary) => (
            <DsrVerificationText status={row.identityVerificationStatus} />
          ),
        }]
        : []),
      {
        key: "actions",
        header: "Actions",
        width: proportional(0.65),
        renderCell: (row) => (
          <MoreMenu
            label={`Actions for ${row.requesterRef}`}
            alignment="end"
            items={[
              { label: "Quick peek", onClick: () => openPeek(row.id) },
              { label: "Open full record", onClick: () => openDetail(row.id) },
            ]}
          />
        ),
      },
    ];

  return (
    <VStack gap={6}>
      <PageHeader
        title="Data subject requests"
        description={DSR_VIEW_DESCRIPTION}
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
      />

      {listQuery.isError && !scopeError && (
        <Banner
          status={page ? "warning" : "error"}
          role={page ? "status" : "alert"}
          title={
            <Heading level={2}>
              {page ? "Could not refresh data subject requests" : "Could not load data subject requests"}
            </Heading>
          }
          description={
            page && lastLoadedAt ? (
              <>Showing results loaded at <DateText value={lastLoadedAt} withTime />.</>
            ) : page ? (
              "Showing the last loaded list."
            ) : (
              "Try loading data subject requests again."
            )
          }
          endContent={<Button label="Retry" variant="secondary" onClick={() => void listQuery.refetch()} />}
        />
      )}

      {!page && listQuery.isPending ? (
        <DsrRegisterSkeleton />
      ) : page ? (
        <>
          <DsrFactsStrip
            counts={page.counts}
            filters={filters}
            hasDueSoonWindow={hasDueSoonWindow}
            onSelectQueueState={(state) =>
              updateFilter("queueState", filters.queueState === state ? "" : state)
            }
          />

          <Divider />

          <Region
            title="Requests"
            meta={countMeta}
            actions={filtered ? (
              <Button label="Clear filters" variant="secondary" onClick={clearFilters} />
            ) : undefined}
          >
            <VStack gap={4}>
              {roleScopeDescription && (
                <Text color="secondary">{roleScopeDescription}</Text>
              )}
              <HStack gap={3} wrap="wrap" vAlign="center">
                <TextInput
                  label="Search requests"
                  isLabelHidden
                  placeholder="Search reference or summary"
                  type="search"
                  value={filters.search}
                  onChange={(value) => updateFilter("search", value)}
                  width={stacked ? "100%" : undefined}
                />
                <Selector
                  label="Queue state"
                  isLabelHidden
                  value={filters.queueState}
                  options={queueFilterOptions}
                  onChange={(value) => updateFilter("queueState", (value ?? "") as DsrQueueState | "")}
                />
                <Selector
                  label="Right type"
                  isLabelHidden
                  value={filters.requestType}
                  options={RIGHT_FILTER_OPTIONS}
                  onChange={(value) => updateFilter("requestType", (value ?? "") as DsrRightType | "")}
                />
                <Selector
                  label="Identity verification"
                  isLabelHidden
                  value={filters.verificationStatus}
                  options={VERIFICATION_FILTER_OPTIONS}
                  onChange={(value) =>
                    updateFilter("verificationStatus", (value ?? "") as DsrVerificationStatus | "")
                  }
                />
                <Selector
                  label="Outcome"
                  isLabelHidden
                  value={filters.outcome}
                  options={OUTCOME_FILTER_OPTIONS}
                  onChange={(value) => updateFilter("outcome", (value ?? "") as DsrOutcome | "")}
                />
              </HStack>

              {requests.length > 0 ? (
                <VStack gap={3} className="oc-whole-times">
                  <Table
                    aria-label="Data subject requests"
                    aria-busy={listQuery.isFetching}
                    data={requests}
                    idKey="id"
                    density="balanced"
                    dividers="rows"
                    hasHover
                    verticalAlign="middle"
                    columns={columns}
                  />
                  {(route.before !== null || nextBefore !== null) && (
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
                  )}
                </VStack>
              ) : route.before !== null && page.total > 0 ? (
                <EmptyState
                  headingLevel={3}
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
                  headingLevel={3}
                  isCompact
                  title="No requests match"
                  description="Change or clear the active filters to see more data subject requests."
                  actions={<Button label="Clear filters" variant="secondary" onClick={clearFilters} />}
                />
              ) : (
                <EmptyState
                  headingLevel={3}
                  isCompact
                  title="No data subject requests yet"
                  description={
                    canManage
                      ? "Log a request to compute the one-month statutory deadline and build your audit trail."
                      : access.role === "reviewer"
                        ? "Pseudonymised requests selected for your active audit engagements appear here."
                        : "Requests logged by privacy operators appear here with their deadline status."
                  }
                  actions={
                    canManage ? (
                      <Button label="Log request" variant="secondary" onClick={() => setCreateOpen(true)} />
                    ) : undefined
                  }
                />
              )}
            </VStack>
          </Region>
        </>
      ) : null}

      {route.peekId !== null && (
        <DsrPeekDrawer
          access={access}
          requestId={route.peekId}
          summary={peekSummary}
          detailHref={dsrDetailHref(route.peekId, route)}
          hasNavigation={previousRequest !== null || nextRequest !== null}
          onPrevious={previousRequest ? () => openPeek(previousRequest.id, true) : undefined}
          onNext={nextRequest ? () => openPeek(nextRequest.id, true) : undefined}
          onClose={closePeek}
          onAccessChange={onAccessChange}
        />
      )}

      {createOpen && (
        <DsrFormDrawer
          access={access}
          request={null}
          canReadRequesterDetails={canReadRequesterDetails}
          isOpen
          onClose={() => setCreateOpen(false)}
          onSaved={(detail, message) => {
            setCreateOpen(false);
            toast.done(message);
            void queryClient.invalidateQueries({ queryKey: dsrKeys.lists(access) });
            openPeek(detail.id);
          }}
          onAccessChange={onAccessChange}
        />
      )}

      {exportOpen && (
        <DsrExportDialog
          access={access}
          dueSoonConfigured={hasDueSoonWindow}
          isOpen
          onClose={() => setExportOpen(false)}
          onAccessChange={onAccessChange}
        />
      )}

      {canManage && page && settingsOpen && (
        <DsrSettingsDialog
          access={access}
          settings={page.settings}
          isOpen
          onClose={() => setSettingsOpen(false)}
          onSaved={(_settings, message) => {
            setSettingsOpen(false);
            toast.done(message);
            void queryClient.invalidateQueries({ queryKey: dsrKeys.all(access) });
          }}
          onAccessChange={onAccessChange}
        />
      )}

      {canManage && page && page.settings.retentionDays !== null && retentionOpen && (
        <RunRetentionDialog
          access={access}
          eligibleCount={page.counts.eligibleForRetention}
          retentionDays={page.settings.retentionDays}
          isOpen
          onClose={() => setRetentionOpen(false)}
          onCompleted={(_result, message) => {
            setRetentionOpen(false);
            toast.done(message);
            void queryClient.invalidateQueries({ queryKey: dsrKeys.all(access) });
          }}
          onAccessChange={onAccessChange}
        />
      )}
    </VStack>
  );
}
