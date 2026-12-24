import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/privacy";
import { RetryButton } from "../privacy/PrivacyFeedback";
import type { ApiError, WorkspaceAccess } from "../api";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { PrivacyListTabs } from "../privacy/PrivacyShell";
import { useIsNarrow } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  FilterBar,
  FilterFooter,
  FilterSelector,
  InlineFacts,
  NarrowFilters,
  Page,
  PageFailure,
  RegisterTable,
  RowSummary,
} from "../ui/layout";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PageHeaderMenu } from "../ui/PageHeader";
import { personFact, PersonFact } from "../ui/Person";
import { PersonCell } from "../ui/layout/RowFacts";
import { Pager } from "../ui/states";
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
import SavedProcessingExportsDrawer from "./SavedProcessingExportsDrawer";
import ProcessingActivityFormDrawer from "./ProcessingActivityFormDrawer";
import ProcessingActivityPeek, { type PeekAction } from "./ProcessingActivityPeek";
import {
  ActivityLifecycleText,
  ActivityReviewFact,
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
  PROCESSING_ROLES,
  REVIEW_STATES,
  dpiaStatusKeys,
  legalBasisKeys,
  processingActivityErrorKey,
  processingActivityStatusKeys,
  processingRoleKeys,
  reviewStateKeys,
  type DpiaStatus,
  type ProcessingActivity,
  type ProcessingActivityDetail,
  type ProcessingActivityStatusFilter,
  type ProcessingActivitySummary,
  type ProcessingRole,
  type ReviewState,
  editableDpia,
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

/**
 * The list's count as a plain number ("5 activities", "3 of 12 activities" when this page holds part of the active
 * register), and the active register's overdue reviews in ink after it when there are any and no filter is set.
 */
function activityCountText(count: number, summary: ProcessingActivitySummary | null, filtered: boolean): string {
  const number = formatInlineCount(count);
  if (!filtered && summary && summary.totalActive > count) {
    return translate("processing.countOf", { number, total: formatInlineCount(summary.totalActive) });
  }
  return translate("processing.activityCount", { count, number });
}

/** The legal basis, or an attention mark where a controller has not named one. */
function legalBasisFact(activity: ProcessingActivity): ReactNode {
  if (activity.legalBasis) return translate(legalBasisKeys[activity.legalBasis]);
  return activity.role === "controller" ? <MissingLegalBasisText key="missing-legal-basis" size="supporting" /> : null;
}

function ownerFact(activity: ProcessingActivity): ReactNode {
  return <PersonFact key="owner" person={activity.ownerActive ? activity.owner : null} open={activity.status === "active"} />;
}

/** A row's meta line: role, owner and legal basis (max 3 facts). */
function activityMeta(activity: ProcessingActivity): ReactNode[] {
  return [translate(processingRoleKeys[activity.role]), ownerFact(activity), legalBasisFact(activity)];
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
  const { t } = useTranslation("privacy");
  const narrow = useIsNarrow();
  const toast = useActionToast();
  const route = useMemo(() => parseProcessingActivitiesRoute(search), [search]);
  const filters = useMemo(() => filtersFromRoute(route), [route]);
  const returnQuery = useMemo(() => serializeRegisterReturnQuery(route), [route]);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(returnQuery);

  const [overlay, setOverlay] = useState<ActiveOverlay>(null);
  const [exportOpen, setExportOpen] = useState(false);
  const [savedExportsOpen, setSavedExportsOpen] = useState(false);
  const [statusError, setStatusError] = useState("");

  // The cursor of each page opened under these filters, so Previous steps back one page through a cursor-paged list.
  const trailKey = JSON.stringify(filters);
  const [trail, setTrail] = useState<{ key: string; cursors: Record<number, string> }>({ key: trailKey, cursors: {} });
  if (trail.key !== trailKey || (route.before !== null && trail.cursors[route.page] !== route.before)) {
    setTrail({
      key: trailKey,
      cursors: { ...(trail.key === trailKey ? trail.cursors : {}), ...(route.before === null ? {} : { [route.page]: route.before }) },
    });
  }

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
  }, { discardOn: `${route.before}|${route.peekId}` });

  function updateFilters(patch: Partial<Omit<ProcessingActivitiesRoute, "q">>) {
    navigateRoute({ ...patch, q: searchBox.takeCommittedDraft(), before: null, page: 1 });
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
      toast.done(nextStatus === "retired" ? t("processing.retiredSuccess") : t("processing.reactivatedSuccess"));
    } catch (failure) {
      setStatusError(
        processingActivityErrorKey(
          failure,
          nextStatus === "retired"
            ? "processing.retireFailed"
            : "processing.reactivateFailed",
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
      return [{ label: t("processing.reactivate"), onClick: () => handleAction("reactivate", activity) }];
    }
    return [
      { label: t("processing.edit"), onClick: () => handleAction("edit", activity) },
      { label: t("processing.markReviewed"), onClick: () => handleAction("review", activity) },
      { label: t("processing.changeOwner"), onClick: () => handleAction("owner", activity) },
      { label: t("processing.changeInterval"), onClick: () => handleAction("interval", activity) },
      { label: t("processing.screen"), onClick: () => handleAction("screen", activity) },
      ...(activity.dpiaStatus === "required" || activity.dpiaStatus === "completed"
        ? [{
            label: activity.dpiaStatus === "completed" ? t("processing.updateDpia") : t("processing.recordDpia"),
            onClick: () => handleAction("dpia", activity),
          }]
        : []),
      { type: "divider" as const },
      { label: t("processing.retire"), variant: "destructive" as const, onClick: () => handleAction("retire", activity) },
    ];
  }

  // Wide: the title opens the peek in place; narrow: it opens the record, as before.
  const titleLink = (activity: ProcessingActivity) => {
    const isPeeked = route.peekId === activity.id;
    if (narrow) {
      return (
        <Link
          href={buildRecordHref(activity.id, { from: returnQuery || undefined })}
          aria-current={isPeeked ? "true" : undefined}
        >
          {activity.name}
        </Link>
      );
    }
    return (
      <Link
        href={processingActivitiesHref({ ...route, peekId: activity.id })}
        aria-current={isPeeked ? "true" : undefined}
        onClick={(event) => {
          if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
          event.preventDefault();
          openPeek(activity.id, route.peekId !== null);
        }}
      >
        {activity.name}
      </Link>
    );
  };

  // One column of two-line rows at every width (list-row spec): the name with its DPIA status (or Retired) at the end
  // of the title line, over role, owner and legal basis, with the next review at the end of that line, under the
  // status, and the row's actions in its "…".
  const factHeaders = [
    { key: "role", label: t("processing.role") },
    { key: "owner", label: t("processing.owner") },
    { key: "legalBasis", label: t("processing.legalBasis") },
    { key: "review", label: t("processing.nextReview") },
    // A retired activity shows its lifecycle there instead, so the column has one name only while every row is active.
    ...(activities.some((activity) => activity.status === "retired") ? [] : [{ key: "status", label: t("processing.dpia") }]),
  ];
  const columns: TableColumn<ProcessingActivity>[] = [{
    key: "activity",
    header: t("processing.activity"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (activity) => (
      <RowSummary
        title={titleLink(activity)}
        status={activity.status === "retired"
          ? <ActivityLifecycleText status="retired" />
          : <DpiaStatusText status={activity.dpiaStatus} stale={activity.dpiaScreeningStale} />}
        statusSize="long"
        columns={[
          { key: "role", size: "short", content: translate(processingRoleKeys[activity.role]) },
          {
            key: "owner",
            size: "person",
            content: activity.ownerActive && activity.owner
              ? <PersonCell person={activity.owner} label={personFact(activity.owner)} />
              : ownerFact(activity),
          },
          { key: "legalBasis", size: "text", content: legalBasisFact(activity) },
          { key: "review", size: "time", content: <ActivityReviewFact activity={activity} inColumn /> },
        ]}
        meta={<InlineFacts items={activityMeta(activity)} />}
        date={<ActivityReviewFact activity={activity} />}
        menu={(
          <MoreMenu
            label={t("processing.moreActions", { name: activity.name })}
            alignment="end"
            items={rowMenuItems(activity)}
          />
        )}
      />
    ),
  }];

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
  const countText = hasLoaded ? activityCountText(activities.length, query.summary, isFiltered) : undefined;
  const overdueReviews = !isFiltered ? (query.summary?.overdueReview ?? 0) : 0;
  const countFacts = countText && overdueReviews > 0
    ? (
      <Text type="supporting" color="secondary" role="status" hasTabularNumbers>
        <InlineFacts
          items={[
            countText,
            <Text key="overdue" type="supporting" color="primary">
              {t("processing.overdueCount", { count: overdueReviews, number: formatInlineCount(overdueReviews) })}
            </Text>,
          ]}
        />
      </Text>
    )
    : countText;
  const countStatus = countText
    ?? (query.status === "error" ? t("processing.unavailable") : t("processing.loading"));

  const missingDetailValues = useMemo(() => {
    const selected: string[] = [];
    if (route.missingLegalBasis) selected.push("legal_basis");
    if (route.missingRetention) selected.push("retention");
    return selected;
  }, [route.missingLegalBasis, route.missingRetention]);

  const showFilteredEmptyState =
    hasLoaded && !route.before && isFiltered && activities.length === 0;

  const searchInput = (
    <TextInput
      label={t("processing.searchLabel")}
      isLabelHidden
      placeholder={t("processing.search")}
      type="search"
      enterKeyHint="search"
      startIcon="search"
      hasClear
      value={searchBox.draft}
      onChange={searchBox.onChange}
      onKeyDown={searchBox.onKeyDown}
    />
  );

  const facetSelectors = (
    <>
      <Selector
        label={t("processing.role")}
        isLabelHidden
        placeholder={t("processing.role")}
        hasClear
        value={route.role ?? null}
        options={PROCESSING_ROLES.map((role) => ({ value: role, label: t(processingRoleKeys[role]) }))}
        onChange={(value) =>
          updateFilters({
            role: value === "controller" || value === "processor" ? (value as ProcessingRole) : undefined,
          })}
      />

      <Selector
        label={t("processing.reviewStatus")}
        isLabelHidden
        placeholder={t("processing.reviewState")}
        hasClear
        value={route.reviewState ?? null}
        options={REVIEW_STATES.map((state) => ({ value: state, label: t(reviewStateKeys[state]) }))}
        onChange={(value) =>
          updateFilters({
            reviewState: value ? (value as ReviewState) : undefined,
          })}
      />

      <Selector
        label={t("processing.dpiaStatus")}
        isLabelHidden
        placeholder={t("processing.dpiaStatus")}
        hasClear
        value={route.dpiaStatus ?? null}
        options={DPIA_STATUSES.map((status) => ({ value: status, label: t(dpiaStatusKeys[status]) }))}
        onChange={(value) =>
          updateFilters({
            dpiaStatus: value ? (value as DpiaStatus) : undefined,
          })}
      />

      <MultiSelector
        label={t("processing.missingDetails")}
        isLabelHidden
        placeholder={t("processing.missingDetails")}
        triggerDisplay="labels"
        formatValue={(items) => items.length === 1
          ? items[0]!.label
          : t(items[0]?.value === "retention" ? "processing.missingRetentionFirst" : "processing.missingBoth")}
        hasClear
        value={missingDetailValues}
        options={[
          { value: "legal_basis", label: t("processing.missingBasis") },
          { value: "retention", label: t("processing.missingRetention") },
        ]}
        onChange={(values) =>
          updateFilters({
            missingLegalBasis: values.includes("legal_basis"),
            missingRetention: values.includes("retention"),
          })}
      />

      <FilterSelector
        label={t("processing.lifecycleStatus")}
        isLabelHidden
        value={route.status}
        defaultValue="active"
        isViewSwitch
        options={[
          { value: "active", label: t(processingActivityStatusKeys.active) },
          { value: "retired", label: t(processingActivityStatusKeys.retired) },
          { value: "all", label: t("processing.allStatuses") },
        ]}
        onChange={(value) =>
          updateFilters({
            status: (value as ProcessingActivityStatusFilter | null) ?? "active",
          })}
      />
    </>
  );

  const activeFacetCount = [route.role, route.reviewState, route.dpiaStatus].filter(Boolean).length
    + missingDetailValues.length
    + (route.status !== "active" ? 1 : 0);
  // The list's search, filters and count sit at the right end of the Privacy sections row (tabs.md, toolbar.md).
  // The summary covers active records only. A cursor on either side leaves the matching total unknown.
  const showFooter = isFiltered && route.status === "active" && query.status === "ready" && !query.busy
    && !route.before && !query.nextBefore && query.summary && query.summary.totalActive > activities.length;
  const toolbar = (
    <FilterBar
      committedSearch={route.q}
      label={t("processing.filter")}
      count={narrow ? <VisuallyHidden role="status">{countStatus}</VisuallyHidden> : (countFacts ?? countStatus)}
      endContent={isFiltered && !showFooter && !showFilteredEmptyState ? (
        <Button label={t("processing.clearFilters")} variant="ghost" icon={<Icon icon="close" />} onClick={clearFilters} />
      ) : undefined}
    >
      {searchInput}
      {narrow ? (
        <NarrowFilters activeCount={activeFacetCount}>
{facetSelectors}
</NarrowFilters>
      ) : facetSelectors}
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
            latestScreening={active.detail ? active.detail.waitingScreening ?? active.detail.latestScreening : undefined}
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
                ? editableDpia(active.detail)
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
            title={t("processing.retireTitle", { name: activeActivity.name })}
            description={t("processing.retireHint")}
            error={statusError ? t(statusError) : undefined}
            actionLabel={t("processing.retire")}
            cancelLabel={t("actions.cancel")}
            isBusy={statusMutation.isPending}
            onConfirm={() => void confirmStatusChange(activeActivity, "retired")}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={overlay?.kind === "reactivate" ? overlay.activity : null}>
        {(activeActivity) => (
          <ConfirmDialog
            onClose={() => setOverlay(null)}
            title={t("processing.reactivateTitle", { name: activeActivity.name })}
            description={t("processing.reactivateHint")}
            error={statusError ? t(statusError) : undefined}
            actionLabel={t("processing.reactivate")}
            actionVariant="primary"
            cancelLabel={t("actions.cancel")}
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

      <OverlayPresence value={savedExportsOpen}>
        <SavedProcessingExportsDrawer
          access={access}
          onClose={() => setSavedExportsOpen(false)}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>
    </>
  );

  return (
    <PageHostProvider
      areaTabs={<PrivacyListTabs view="processing-activities" end={showToolbar ? toolbar : undefined} />}
    >
      <Page
        type="register"
        primaryAction={(
          <Button data-create-action="true"
            label={t("processing.newActivity")}
            variant="primary"
            onClick={() => setOverlay({ kind: "create" })}
          />
        )}
        secondaryActions={showToolbar ? (
          <>
            <Button label={t("processing.exportRegister")} variant="secondary" onClick={() => setExportOpen(true)} />
            <PageHeaderMenu
              label={t("processing.registerMore")}
              items={[{ label: t("processing.savedExports"), onClick: () => setSavedExportsOpen(true) }]}
            />
          </>
        ) : undefined}
        notice={query.status === "error" ? (
          <PageFailure
            kind={hasLoaded ? "refresh" : "load"}
            announcement="alert"
            title={hasLoaded
              ? t("processing.refreshFailed")
              : t("processing.loadFailed")}
            description={hasLoaded ? t("processing.lastList") : undefined}
            action={<RetryButton onClick={() => query.reload()} />}
          />
        ) : retiredCheckFailed ? (
          <PageFailure
            kind="refresh"
            title={t("processing.retiredCheckFailed")}
            action={<RetryButton isLoading={retiredCheck.isFetching} onClick={() => retiredCheck.refetch()} />}
          />
        ) : undefined}
        overlays={overlays}
      >
        {(!hasLoaded && query.status === "loading") || checkingEmptyRegister ? (
          <PageSkeleton kind="register" label={t("processing.loading")} />
        ) : hasLoaded && activities.length > 0 ? (
          <RegisterTable
            kind="records"
            aria-label={t("processing.activities")}
            aria-busy={query.busy}
            data={activities}
            idKey="id"
            columns={columns}
            factHeaders={factHeaders}
            isOneColumnList
            recentlySavedRowId={recentlySavedRowId}
            onRecentlySavedEnd={clearSaved}
            pagination={(route.before || query.nextBefore) ? (
              <Pager
                label={t("processing.pages")}
                page={route.page}
                pageSize={REGISTER_PAGE_SIZE}
                itemCount={activities.length}
                hasMore={query.nextBefore !== null}
                getPageHref={(target) => {
                  const before = (target > route.page ? query.nextBefore : trail.cursors[target]) ?? null;
                  return processingActivitiesHref({ ...route, peekId: null, before, page: before === null ? 1 : target });
                }}
              />
            ) : undefined}
          />
        ) : hasLoaded && route.before ? (
          <EmptyState
            headingLevel={2}
            title={t("processing.emptyPage")}
            description={t("processing.emptyPageHint")}
            actions={(
              <Link href={processingActivitiesHref({ ...route, before: null, page: 1, peekId: null })}>
                {t("processing.firstPage")}
              </Link>
            )}
          />
        ) : hasLoaded && isFiltered ? (
          <EmptyState
            headingLevel={2}
            title={t("processing.noMatch")}
            description={t("processing.noMatchHint")}
            actions={<Button label={t("processing.clearFilters")} variant="secondary" onClick={clearFilters} />}
          />
        ) : isEmptyRegister ? (
          <EmptyState
            headingLevel={2}
            title={t("processing.empty")}
            description={t("processing.emptyHint")}
          />
        ) : hasLoaded ? (
          <EmptyState
            headingLevel={2}
            title={t("processing.noActive")}
            description={t("processing.noActiveHint")}
          />
        ) : null}
        {showFooter && query.summary && (
          <FilterFooter total={query.summary.totalActive} matching={activities.length}
            onClear={activities.length ? clearFilters : undefined} />
        )}
      </Page>
    </PageHostProvider>
  );
}
