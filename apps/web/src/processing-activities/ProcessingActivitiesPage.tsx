import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { createRequestId } from "../shared/requestId";
import { useIsCompact } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  FilterBar,
  InlineFacts,
  InlineRow,
  ItemLines,
  Page,
  PageFailure,
  RegisterTable,
} from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { NO_OWNER_LABEL, Person } from "../ui/Person";
import { personName } from "../ui/personName";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import {
  ChangeOwnerDialog,
  ChangeReviewIntervalDialog,
  MarkReviewedDialog,
} from "./ActivityReviewDialog";
import DpiaRecordDrawer from "./DpiaRecordDrawer";
import DpiaScreeningDrawer from "./DpiaScreeningDrawer";
import ProcessingActivityExportDialog from "./ProcessingActivityExportDialog";
import ProcessingActivityFormDrawer from "./ProcessingActivityFormDrawer";
import ProcessingActivityPeek, { type PeekAction } from "./ProcessingActivityPeek";
import {
  ActivityReviewText,
  DpiaStatusText,
  MissingLegalBasisText,
} from "./ProcessingActivityStatus";
import {
  useChangeActivityStatusMutation,
  useHasRetiredProcessingActivitiesQuery,
  useProcessingActivitiesQuery,
} from "./queries";
import {
  buildProcessingActivitiesSearch,
  buildRecordHref,
  filtersFromRoute,
  hasActiveFilters,
  parseProcessingActivitiesRoute,
  processingActivitiesHref,
  serializeRegisterReturnQuery,
  type ProcessingActivitiesRoute,
} from "./route";
import {
  DPIA_STATUSES,
  REVIEW_STATES,
  dpiaStatusLabels,
  legalBasisLabels,
  matchingCurrentDpia,
  processingActivityErrorMessage,
  processingRoleLabels,
  reviewStateLabels,
  type DpiaStatus,
  type ProcessingActivity,
  type ProcessingActivityDetail,
  type ProcessingActivityStatusFilter,
  type ProcessingActivitySummary,
  type ProcessingRole,
  type ReviewState,
} from "./types";

type ActiveOverlay =
  | { kind: "create" }
  | { kind: "edit"; activity: ProcessingActivity }
  | { kind: "screen"; activity: ProcessingActivity; detail?: ProcessingActivityDetail }
  | { kind: "dpia"; activity: ProcessingActivity; detail?: ProcessingActivityDetail }
  | { kind: "review"; activity: ProcessingActivity }
  | { kind: "owner"; activity: ProcessingActivity }
  | { kind: "interval"; activity: ProcessingActivity }
  | { kind: "retire"; activity: ProcessingActivity }
  | { kind: "reactivate"; activity: ProcessingActivity }
  | null;

function isDrawerOverlay(overlay: ActiveOverlay): boolean {
  return (
    overlay?.kind === "create"
    || overlay?.kind === "edit"
    || overlay?.kind === "screen"
    || overlay?.kind === "dpia"
  );
}

function activityCountText(
  count: number,
  summary: ProcessingActivitySummary | null,
  filtered: boolean,
): string {
  const noun = count === 1 ? "activity" : "activities";
  if (filtered) {
    return `Showing ${count} ${noun} · newest first`;
  }
  const base =
    summary && summary.totalActive > count
      ? `Showing ${count} of ${summary.totalActive} activities`
      : `Showing ${count} ${noun}`;
  if (summary && summary.overdueReview > 0) {
    return `${base} · ${summary.overdueReview} overdue · newest first`;
  }
  return `${base} · newest first`;
}

function activitySupportingFacts(activity: ProcessingActivity, includeRoleAndOwner: boolean): ReactNode[] {
  const parts: ReactNode[] = [];
  if (includeRoleAndOwner) {
    parts.push(processingRoleLabels[activity.role]);
    parts.push(activity.ownerActive ? personName(activity.owner) : NO_OWNER_LABEL);
  }
  if (activity.legalBasis) parts.push(legalBasisLabels[activity.legalBasis]);
  else if (activity.role === "controller") {
    parts.push(<MissingLegalBasisText key="missing-legal-basis" size="supporting" />);
  }
  if (activity.specialCategories) parts.push("Sensitive data");
  if (activity.largeScale) parts.push("Large scale");
  if (activity.status === "retired") parts.push("Retired");
  return parts;
}

/**
 * Pattern 1 register screen for GDPR Article 30 records of processing activities.
 * Filters (`q`, `role`, `reviewState`, `dpiaStatus`, `status`), page cursor, and open peek
 * (`?peek=processing-activity:<id>`) live in the URL.
 */
export default function ProcessingActivitiesPage({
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
  const compact = useIsCompact();
  const toast = useActionToast();
  const route = useMemo(() => parseProcessingActivitiesRoute(search), [search]);
  const filters = useMemo(() => filtersFromRoute(route), [route]);
  const returnQuery = useMemo(() => serializeRegisterReturnQuery(route), [route]);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(returnQuery);

  const [overlay, setOverlay] = useState<ActiveOverlay>(null);
  const [exportOpen, setExportOpen] = useState(false);
  const [statusError, setStatusError] = useState("");

  const query = useProcessingActivitiesQuery(access, filters, route.before, onAccessChange);
  const statusMutation = useChangeActivityStatusMutation(access);

  const navigateRoute = (
    patch: Partial<ProcessingActivitiesRoute>,
    options: NavigateSearchOptions = { replace: true, settled: true },
  ) => {
    onNavigateSearch(buildProcessingActivitiesSearch({ ...route, ...patch }), options);
  };

  const searchBox = useDebouncedSearch(route.q, (committed) => {
    navigateRoute({ q: committed, before: null, page: 1 });
  });
  const { discardPending } = searchBox;
  const prevBeforeRef = useRef(route.before);
  useEffect(() => {
    if (prevBeforeRef.current !== route.before) {
      prevBeforeRef.current = route.before;
      discardPending();
    }
  }, [discardPending, route.before]);

  function updateFilters(patch: Partial<ProcessingActivitiesRoute>) {
    const q = "q" in patch ? (patch.q ?? "") : searchBox.takeCommittedDraft();
    if ("q" in patch) searchBox.reset(q);
    navigateRoute({ ...patch, q, before: null, page: 1 });
  }

  // Support arrival link `?new=processing-activity` (DESIGN.md 1.4), then clear `new` from the URL.
  useEffect(() => {
    if (!route.createOpen) return;
    setOverlay({ kind: "create" });
    onNavigateSearch(buildProcessingActivitiesSearch({ ...route, createOpen: false }), {
      replace: true,
      settled: true,
    });
  }, [onNavigateSearch, route]);

  const activities = query.activities ?? [];
  const hasLoaded = query.activities !== undefined;
  const isFiltered = hasActiveFilters(route);

  const peekIndex = route.peekId ? activities.findIndex((item) => item.id === route.peekId) : -1;
  const listedPeekActivity = peekIndex >= 0 ? activities[peekIndex] : undefined;
  const previousActivity = peekIndex > 0 ? activities[peekIndex - 1] : undefined;
  const nextActivity = peekIndex >= 0 && peekIndex < activities.length - 1 ? activities[peekIndex + 1] : undefined;

  function openPeek(activityId: string, replace = route.peekId !== null) {
    searchBox.discardPending();
    navigateRoute({ peekId: activityId }, { replace, settled: true });
  }

  function closePeek() {
    navigateRoute({ peekId: null }, { unwindPeek: true, settled: true });
  }

  function handleAction(action: PeekAction, activity: ProcessingActivity, detail?: ProcessingActivityDetail) {
    setStatusError("");
    switch (action) {
      case "edit":
        setOverlay({ kind: "edit", activity });
        break;
      case "screen":
        setOverlay({ kind: "screen", activity, detail });
        break;
      case "dpia":
        setOverlay({ kind: "dpia", activity, detail });
        break;
      case "review":
        setOverlay({ kind: "review", activity });
        break;
      case "owner":
        setOverlay({ kind: "owner", activity });
        break;
      case "interval":
        setOverlay({ kind: "interval", activity });
        break;
      case "retire":
        setOverlay({ kind: "retire", activity });
        break;
      case "reactivate":
        setOverlay({ kind: "reactivate", activity });
        break;
    }
  }

  async function confirmStatusChange(target: ProcessingActivity, nextStatus: "active" | "retired") {
    setStatusError("");
    try {
      await statusMutation.mutateAsync({
        activityId: target.id,
        input: { expectedRevision: target.revision, status: nextStatus },
        requestId: createRequestId(),
      });
      setOverlay(null);
      if (route.status === "all" || route.status === nextStatus) {
        markSaved(target.id);
      }
      toast.done(nextStatus === "retired" ? "Processing activity retired." : "Processing activity reactivated.");
    } catch (failure) {
      setStatusError(
        processingActivityErrorMessage(
          failure,
          nextStatus === "retired"
            ? "Could not retire the processing activity. Try again."
            : "Could not reactivate the processing activity. Try again.",
        ),
      );
    }
  }

  function clearFilters() {
    searchBox.reset("");
    navigateRoute({
      q: "",
      role: undefined,
      status: "active",
      reviewState: undefined,
      dpiaStatus: undefined,
      missingLegalBasis: false,
      missingRetention: false,
      before: null,
      page: 1,
      peekId: null,
    });
  }

  function rowMenuItems(activity: ProcessingActivity): MoreMenuProps["items"] {
    if (activity.status !== "active") {
      return [{ label: "Reactivate activity", onClick: () => handleAction("reactivate", activity) }];
    }
    return [
      { label: "Edit activity", onClick: () => handleAction("edit", activity) },
      { label: "Mark reviewed", onClick: () => handleAction("review", activity) },
      { label: "Change owner", onClick: () => handleAction("owner", activity) },
      { label: "Change review interval", onClick: () => handleAction("interval", activity) },
      { label: "Screen for DPIA", onClick: () => handleAction("screen", activity) },
      ...(activity.dpiaStatus === "required" || activity.dpiaStatus === "completed"
        ? [{
            label: activity.dpiaStatus === "completed" ? "Update DPIA" : "Record DPIA",
            onClick: () => handleAction("dpia", activity),
          }]
        : []),
      { type: "divider" as const },
      { label: "Retire activity", variant: "destructive" as const, onClick: () => handleAction("retire", activity) },
    ];
  }

  const narrowColumns: TableColumn<ProcessingActivity>[] = [
    {
      key: "activity",
      header: "Activity",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (activity) => (
        <ItemLines>
          <Link
            href={buildRecordHref(activity.id, { from: returnQuery || undefined })}
            aria-current={route.peekId === activity.id ? "true" : undefined}
          >
            {activity.name}
          </Link>
          <InlineFacts
            items={[
              processingRoleLabels[activity.role],
              activity.ownerActive ? personName(activity.owner) : NO_OWNER_LABEL,
              activity.legalBasis
                ? legalBasisLabels[activity.legalBasis]
                : activity.role === "controller"
                  ? <MissingLegalBasisText key="missing-legal-basis" size="supporting" />
                  : null,
              activity.status === "retired" ? "Retired" : null,
            ]}
          />
          <InlineRow>
            <DpiaStatusText status={activity.dpiaStatus} stale={activity.dpiaScreeningStale} />
            <ActivityReviewText activity={activity} />
          </InlineRow>
        </ItemLines>
      ),
    },
  ];

  const desktopColumns: TableColumn<ProcessingActivity>[] = [
    {
      key: "activity",
      header: "Activity",
      width: proportional(compact ? 2.6 : 2.65, { minWidth: 220 }),
      renderCell: (activity) => {
        const href = processingActivitiesHref({ ...route, peekId: activity.id });
        const supporting = activitySupportingFacts(activity, compact);
        return (
          <ItemLines>
            <Link
              href={href}
              aria-current={route.peekId === activity.id ? "true" : undefined}
              onClick={(event) => {
                if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
                event.preventDefault();
                openPeek(activity.id, route.peekId !== null);
              }}
            >
              {activity.name}
            </Link>
            {supporting.length > 0 && <InlineFacts items={supporting} />}
          </ItemLines>
        );
      },
    },
    ...(!compact
      ? [
          {
            key: "role",
            header: "Role",
            width: proportional(1.15, { minWidth: 110 }),
            renderCell: (activity: ProcessingActivity) => <Text>{processingRoleLabels[activity.role]}</Text>,
          },
          {
            key: "owner",
            header: "Owner",
            width: proportional(1.4, { minWidth: 135 }),
            renderCell: (activity: ProcessingActivity) => <Person person={activity.ownerActive ? activity.owner : null} />,
          },
        ]
      : []),
    {
      key: "dpia",
      header: "DPIA",
      width: proportional(compact ? 1.3 : 1.5, { minWidth: 165 }),
      renderCell: (activity) => (
        <DpiaStatusText status={activity.dpiaStatus} stale={activity.dpiaScreeningStale} />
      ),
    },
    {
      key: "review",
      header: "Next review",
      width: proportional(compact ? 1.5 : 1.7, { minWidth: 170 }),
      renderCell: (activity) => <ActivityReviewText activity={activity} />,
    },
    {
      key: "actions",
      header: <VisuallyHidden>Actions</VisuallyHidden>,
      width: pixel(96),
      renderCell: (activity) => (
        <MoreMenu
          label={`More actions for ${activity.name}`}
          alignment="end"
          items={rowMenuItems(activity)}
        />
      ),
    },
  ];

  const needsRetiredCheck =
    hasLoaded
    && query.status === "ready"
    && !query.busy
    && !isFiltered
    && !route.before
    && activities.length === 0
    && (query.summary?.totalActive ?? 0) === 0;
  const retiredCheck = useHasRetiredProcessingActivitiesQuery(
    access,
    needsRetiredCheck,
    onAccessChange,
  );
  const checkingEmptyRegister = needsRetiredCheck && retiredCheck.isLoading;
  const retiredCheckFailed = needsRetiredCheck && retiredCheck.isError;
  const isEmptyRegister =
    hasLoaded
    && !isFiltered
    && !route.before
    && activities.length === 0
    && (query.summary?.totalActive ?? 0) === 0
    && !checkingEmptyRegister
    && !retiredCheckFailed
    && retiredCheck.hasRetired === false;
  const showToolbar =
    isFiltered
    || Boolean(route.before)
    || (hasLoaded && !checkingEmptyRegister && !isEmptyRegister);

  const showPeek = route.peekId !== null && !isDrawerOverlay(overlay);
  const activePeek = useMemo(
    () => (showPeek && route.peekId
      ? {
        activityId: route.peekId,
        listedActivity: listedPeekActivity,
        hasNavigation: Boolean(previousActivity || nextActivity),
        previousId: previousActivity?.id ?? null,
        nextId: nextActivity?.id ?? null,
      }
      : null),
    [listedPeekActivity, nextActivity?.id, previousActivity?.id, route.peekId, showPeek],
  );
  const countStatus = hasLoaded
    ? activityCountText(activities.length, query.summary, isFiltered)
    : query.status === "error"
      ? "Processing activities unavailable"
      : "Loading processing activities";

  const missingDetailValues = useMemo(() => {
    const selected: string[] = [];
    if (route.missingLegalBasis) selected.push("legal_basis");
    if (route.missingRetention) selected.push("retention");
    return selected;
  }, [route.missingLegalBasis, route.missingRetention]);

  const showFilteredEmptyState =
    hasLoaded && !route.before && isFiltered && activities.length === 0;

  const toolbar = (
    <FilterBar
      label="Filter processing activities"
      count={countStatus}
      endContent={isFiltered && !showFilteredEmptyState ? (
        <Button label="Clear filters" variant="ghost" onClick={clearFilters} />
      ) : undefined}
    >
      <TextInput
        label="Search processing activities"
        isLabelHidden
        placeholder="Search activities"
        type="search"
        enterKeyHint="search"
        startIcon="search"
        hasClear
        value={searchBox.draft}
        onChange={searchBox.onChange}
        onKeyDown={searchBox.onKeyDown}
      />

      <SegmentedControl
        label="Role"
        value={route.role ?? "all"}
        onChange={(value) => {
          const nextRole: ProcessingRole | undefined =
            value === "controller" || value === "processor" ? value : undefined;
          updateFilters({ role: nextRole });
        }}
      >
        <SegmentedControlItem value="all" label="All" />
        <SegmentedControlItem value="controller" label="Controller" />
        <SegmentedControlItem value="processor" label="Processor" />
      </SegmentedControl>

      <Selector
        label="Review status"
        isLabelHidden
        placeholder="Review state"
        hasClear
        value={route.reviewState ?? null}
        options={REVIEW_STATES.map((state) => ({ value: state, label: reviewStateLabels[state] }))}
        onChange={(value) =>
          updateFilters({
            reviewState: value ? (value as ReviewState) : undefined,
          })}
      />

      <Selector
        label="DPIA status"
        isLabelHidden
        placeholder="DPIA status"
        hasClear
        value={route.dpiaStatus ?? null}
        options={DPIA_STATUSES.map((status) => ({ value: status, label: dpiaStatusLabels[status] }))}
        onChange={(value) =>
          updateFilters({
            dpiaStatus: value ? (value as DpiaStatus) : undefined,
          })}
      />

      <MultiSelector
        label="Missing details"
        isLabelHidden
        placeholder="Missing details"
        triggerDisplay="labels"
        formatValue={(items) =>
          items.length === 1
            ? items[0]!.label
            : `Missing ${items.map((item) => item.label.replace(/^Missing\s+/i, "")).join(", ")}`
        }
        hasClear
        value={missingDetailValues}
        options={[
          { value: "legal_basis", label: "Missing legal basis" },
          { value: "retention", label: "Missing retention" },
        ]}
        onChange={(values) =>
          updateFilters({
            missingLegalBasis: values.includes("legal_basis"),
            missingRetention: values.includes("retention"),
          })}
      />

      <Selector
        label="Lifecycle status"
        isLabelHidden
        value={route.status}
        options={[
          { value: "active", label: "Active" },
          { value: "retired", label: "Retired" },
          { value: "all", label: "All statuses" },
        ]}
        onChange={(value) =>
          updateFilters({
            status: (value as ProcessingActivityStatusFilter | null) ?? "active",
          })}
      />
    </FilterBar>
  );

  const overlays = (
    <>
      <OverlayPresence value={activePeek}>
        {(active) => {
          const { previousId, nextId } = active;
          return (
            <ProcessingActivityPeek
              access={access}
              activityId={active.activityId}
              listedActivity={active.listedActivity}
              returnQuery={returnQuery}
              hasNavigation={active.hasNavigation}
              onPrevious={previousId ? () => openPeek(previousId, true) : undefined}
              onNext={nextId ? () => openPeek(nextId, true) : undefined}
              onClose={closePeek}
              onAction={handleAction}
            />
          );
        }}
      </OverlayPresence>

      <OverlayPresence value={overlay?.kind === "create" ? "create" : overlay?.kind === "edit" ? overlay.activity : null}>
        {(active) => {
          const activeActivity = typeof active === "string" ? null : active;
          const isCreate = activeActivity === null;
          return (
            <ProcessingActivityFormDrawer
              access={access}
              activity={activeActivity}
              onClose={() => setOverlay(null)}
              onSaved={(saved) => {
                setOverlay(null);
                markSaved(saved.id);
                if (isCreate) {
                  openPeek(saved.id, route.peekId !== null);
                }
              }}
              onAccessChange={onAccessChange}
            />
          );
        }}
      </OverlayPresence>

      <OverlayPresence value={overlay?.kind === "screen" ? overlay : null}>
        {(active) => (
          <DpiaScreeningDrawer
            access={access}
            activity={active.detail?.activity ?? active.activity}
            latestScreening={active.detail ? active.detail.latestScreening : undefined}
            onClose={() => setOverlay(null)}
            onSaved={() => {
              setOverlay(null);
              markSaved(active.activity.id);
            }}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={overlay?.kind === "dpia" ? overlay : null}>
        {(active) => (
          <DpiaRecordDrawer
            access={access}
            activity={active.detail?.activity ?? active.activity}
            latestDpia={
              active.detail
                ? matchingCurrentDpia(active.detail.latestScreening, active.detail.latestDpia)
                : undefined
            }
            onClose={() => setOverlay(null)}
            onSaved={() => {
              setOverlay(null);
              markSaved(active.activity.id);
            }}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={overlay?.kind === "review" ? overlay.activity : null}>
        {(activeActivity) => (
          <MarkReviewedDialog
            access={access}
            activity={activeActivity}
            onClose={() => setOverlay(null)}
            onSaved={() => {
              setOverlay(null);
              markSaved(activeActivity.id);
            }}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={overlay?.kind === "owner" ? overlay.activity : null}>
        {(activeActivity) => (
          <ChangeOwnerDialog
            access={access}
            activity={activeActivity}
            onClose={() => setOverlay(null)}
            onSaved={() => {
              setOverlay(null);
              markSaved(activeActivity.id);
            }}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={overlay?.kind === "interval" ? overlay.activity : null}>
        {(activeActivity) => (
          <ChangeReviewIntervalDialog
            access={access}
            activity={activeActivity}
            onClose={() => setOverlay(null)}
            onSaved={() => {
              setOverlay(null);
              markSaved(activeActivity.id);
            }}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={overlay?.kind === "retire" ? overlay.activity : null}>
        {(activeActivity) => (
          <ConfirmDialog
            onClose={() => setOverlay(null)}
            title={`Retire ${activeActivity.name}?`}
            description="The activity moves to Retired status. All earlier revisions and DPIA history stay readable and included in historical as-of exports."
            error={statusError || undefined}
            actionLabel="Retire activity"
            cancelLabel="Cancel"
            isBusy={statusMutation.isPending}
            onConfirm={() => void confirmStatusChange(activeActivity, "retired")}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={overlay?.kind === "reactivate" ? overlay.activity : null}>
        {(activeActivity) => (
          <ConfirmDialog
            onClose={() => setOverlay(null)}
            title={`Reactivate ${activeActivity.name}?`}
            description="The activity returns to Active status and is included in current Article 30 exports."
            error={statusError || undefined}
            actionLabel="Reactivate activity"
            cancelLabel="Cancel"
            isBusy={statusMutation.isPending}
            onConfirm={() => void confirmStatusChange(activeActivity, "active")}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={exportOpen}>
        <ProcessingActivityExportDialog
          access={access}
          initialRole={route.role ?? "controller"}
          onClose={() => setExportOpen(false)}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>
    </>
  );

  return (
    <Page
      type="register"
      primaryAction={(
        <Button
          label="New processing activity"
          variant="primary"
          onClick={() => setOverlay({ kind: "create" })}
        />
      )}
      secondaryActions={showToolbar ? (
        <Button label="Export register" variant="secondary" onClick={() => setExportOpen(true)} />
      ) : undefined}
      toolbar={showToolbar ? toolbar : undefined}
      notice={query.status === "error" ? (
        <PageFailure
          kind={hasLoaded ? "refresh" : "load"}
          announcement="alert"
          title={hasLoaded
            ? "Processing activities could not be refreshed."
            : "Processing activities could not be loaded."}
          description={hasLoaded ? "Showing the last loaded list." : undefined}
          onRetry={() => query.reload()}
        />
      ) : retiredCheckFailed ? (
        <PageFailure
          kind="refresh"
          title="Could not check for retired processing activities."
          onRetry={() => retiredCheck.refetch()}
          isRetrying={retiredCheck.isFetching}
        />
      ) : undefined}
      overlays={overlays}
    >
      {(!hasLoaded && query.status === "loading") || checkingEmptyRegister ? (
        <PageSkeleton kind="register" label="Loading processing activities" />
      ) : hasLoaded && activities.length > 0 ? (
        <RegisterTable
          kind="records"
          aria-label="Processing activities"
          aria-busy={query.busy}
          data={activities}
          idKey="id"
          columns={desktopColumns}
          narrowColumns={narrowColumns}
          verticalAlign="middle"
          recentlySavedRowId={recentlySavedRowId}
          onRecentlySavedEnd={clearSaved}
          pagination={(route.before || query.nextBefore) ? (
            <Pagination
              variant="none"
              label="Processing activity pages"
              page={route.page}
              hasMore={query.nextBefore !== null}
              onChange={() => undefined}
              getPageHref={(target) =>
                processingActivitiesHref({
                  ...route,
                  peekId: null,
                  before: target < route.page || !query.nextBefore ? null : query.nextBefore,
                  page: target < route.page ? 1 : target,
                })}
            />
          ) : undefined}
        />
      ) : hasLoaded && route.before ? (
        <EmptyState
          headingLevel={2}
          title="No processing activities on this page"
          description="The register changed since this page was loaded. Start again from the first page."
          actions={(
            <Link href={processingActivitiesHref({ ...route, before: null, page: 1, peekId: null })}>
              Go to the first page
            </Link>
          )}
        />
      ) : hasLoaded && isFiltered ? (
        <EmptyState
          headingLevel={2}
          title="No processing activities match"
          description="Change or clear the filters to see more processing activities."
          actions={<Button label="Clear filters" variant="secondary" onClick={clearFilters} />}
        />
      ) : isEmptyRegister ? (
        <EmptyState
          headingLevel={2}
          title="No processing activities yet"
          description="Add your first processing activity to start the GDPR Article 30 register."
          actions={(
            <Button
              label="New processing activity"
              variant="secondary"
              onClick={() => setOverlay({ kind: "create" })}
            />
          )}
        />
      ) : hasLoaded ? (
        <EmptyState
          headingLevel={2}
          title="No active processing activities"
          description="Switch Lifecycle status to Retired or All statuses to view retired activities."
        />
      ) : null}
    </Page>
  );
}
