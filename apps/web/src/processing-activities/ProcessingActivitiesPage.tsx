import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Pagination } from "@astryxdesign/core/Pagination";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector } from "@astryxdesign/core/Selector";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useMemo, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { useActionToast } from "../ui/feedback";
import { PageHeaderActions } from "../ui/PageHeader";
import { NO_OWNER_LABEL, Person } from "../ui/Person";
import { personName } from "../ui/personName";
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
import { ActivityReviewText, DpiaStatusText } from "./ProcessingActivityStatus";
import { useChangeActivityStatusMutation, useProcessingActivitiesQuery } from "./queries";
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

function activitySupportingLine(activity: ProcessingActivity): string {
  const parts: string[] = [];
  if (activity.legalBasis) parts.push(legalBasisLabels[activity.legalBasis]);
  else if (activity.role === "controller") parts.push("No legal basis");
  if (activity.specialCategories) parts.push("Special category");
  if (activity.largeScale) parts.push("Large scale");
  if (activity.status === "retired") parts.push("Retired");
  return parts.join(" · ");
}

function RegisterSkeleton() {
  return (
    <VStack gap={3} role="status" aria-busy="true" aria-label="Loading processing activities">
      {[0, 1, 2, 3].map((row) => (
        <Skeleton key={row} width="100%" height="var(--spacing-10)" />
      ))}
    </VStack>
  );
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
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean; settled?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const toast = useActionToast();
  const route = useMemo(() => parseProcessingActivitiesRoute(search), [search]);
  const filters = useMemo(() => filtersFromRoute(route), [route]);
  const returnQuery = useMemo(() => serializeRegisterReturnQuery(route), [route]);

  const [overlay, setOverlay] = useState<ActiveOverlay>(null);
  const [exportOpen, setExportOpen] = useState(false);
  const [statusError, setStatusError] = useState("");

  const query = useProcessingActivitiesQuery(access, filters, route.before, onAccessChange);
  const statusMutation = useChangeActivityStatusMutation(access, onAccessChange);

  const navigateRoute = (
    patch: Partial<ProcessingActivitiesRoute>,
    options: { replace?: boolean; settled?: boolean } = { replace: true, settled: true },
  ) => {
    onNavigateSearch(buildProcessingActivitiesSearch({ ...route, ...patch }), options);
  };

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
  const hasPrevious = peekIndex > 0;
  const hasNext = peekIndex >= 0 && peekIndex < activities.length - 1;

  function openPeek(activityId: string, replace = false) {
    navigateRoute({ peekId: activityId }, { replace, settled: true });
  }

  function closePeek() {
    navigateRoute({ peekId: null }, { replace: true, settled: true });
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
        requestId: crypto.randomUUID(),
      });
      setOverlay(null);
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

  const columns: TableColumn<ProcessingActivity>[] = narrow
    ? [
        {
          key: "activity",
          header: "Activity",
          width: proportional(1, { minWidth: 0 }),
          renderCell: (activity) => (
            <VStack gap={1}>
              <Link href={buildRecordHref(activity.id, { from: returnQuery || undefined })}>
                {activity.name}
              </Link>
              <Text type="supporting" color="secondary">
                {[
                  processingRoleLabels[activity.role],
                  activity.ownerActive ? personName(activity.owner) : NO_OWNER_LABEL,
                  ...(activity.status === "retired" ? ["Retired"] : []),
                ].join(" · ")}
              </Text>
              <HStack gap={3} wrap="wrap" vAlign="center">
                <DpiaStatusText status={activity.dpiaStatus} stale={activity.dpiaScreeningStale} />
                <ActivityReviewText activity={activity} />
              </HStack>
            </VStack>
          ),
        },
      ]
    : [
        {
          key: "activity",
          header: "Activity",
          width: proportional(2.8, { minWidth: 0 }),
          renderCell: (activity) => {
            const href = processingActivitiesHref({ ...route, peekId: activity.id });
            const supporting = activitySupportingLine(activity);
            return (
              <VStack gap={0.5}>
                <Link
                  href={href}
                  aria-current={route.peekId === activity.id ? "true" : undefined}
                  onClick={(event) => {
                    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
                    event.preventDefault();
                    openPeek(activity.id, false);
                  }}
                >
                  {activity.name}
                </Link>
                {supporting && (
                  <Text type="supporting" color="secondary">
                    {supporting}
                  </Text>
                )}
              </VStack>
            );
          },
        },
        {
          key: "role",
          header: "Role",
          width: proportional(1, { minWidth: 0 }),
          renderCell: (activity) => <Text>{processingRoleLabels[activity.role]}</Text>,
        },
        {
          key: "owner",
          header: "Owner",
          width: proportional(1.4, { minWidth: 0 }),
          renderCell: (activity) => <Person person={activity.ownerActive ? activity.owner : null} />,
        },
        {
          key: "dpia",
          header: "DPIA",
          width: proportional(1.5, { minWidth: 0 }),
          renderCell: (activity) => (
            <DpiaStatusText status={activity.dpiaStatus} stale={activity.dpiaScreeningStale} />
          ),
        },
        {
          key: "review",
          header: "Next review",
          width: proportional(1.7, { minWidth: 0 }),
          renderCell: (activity) => <ActivityReviewText activity={activity} />,
        },
        {
          key: "actions",
          header: "",
          width: pixel(48),
          renderCell: (activity) => (
            <MoreMenu
              label={`More actions for ${activity.name}`}
              size="sm"
              alignment="end"
              items={rowMenuItems(activity)}
            />
          ),
        },
      ];

  const showPeek = route.peekId !== null && !isDrawerOverlay(overlay);

  return (
    <VStack gap={4}>
      <PageHeaderActions>
        <Button label="Export register" variant="secondary" onClick={() => setExportOpen(true)} />
        <Button
          label="New processing activity"
          variant="primary"
          onClick={() => setOverlay({ kind: "create" })}
        />
      </PageHeaderActions>

      <HStack gap={3} wrap="wrap" vAlign="center" justify="between">
        <HStack gap={2} wrap="wrap" vAlign="center">
          <TextInput
            label="Search processing activities"
            isLabelHidden
            placeholder="Search activities"
            type="search"
            startIcon="search"
            hasClear
            value={route.q}
            onChange={(value) => navigateRoute({ q: value, before: null, page: 1 })}
          />

          <SegmentedControl
            label="Role"
            value={route.role ?? "all"}
            onChange={(value) => {
              const nextRole: ProcessingRole | undefined =
                value === "controller" || value === "processor" ? value : undefined;
              navigateRoute({ role: nextRole, before: null, page: 1 });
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
              navigateRoute({
                reviewState: value ? (value as ReviewState) : undefined,
                before: null,
                page: 1,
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
              navigateRoute({
                dpiaStatus: value ? (value as DpiaStatus) : undefined,
                before: null,
                page: 1,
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
              navigateRoute({
                status: (value as ProcessingActivityStatusFilter | null) ?? "active",
                before: null,
                page: 1,
              })}
          />
        </HStack>

        <Text type="supporting" color="secondary" role="status" hasTabularNumbers>
          {hasLoaded
            ? activityCountText(activities.length, query.summary, isFiltered)
            : query.status === "error"
              ? "Processing activities unavailable"
              : "Loading processing activities"}
        </Text>
      </HStack>

      {query.status === "error" && (
        <Banner
          status="error"
          role="alert"
          collapsible={false}
          title={hasLoaded ? "Processing activities could not be refreshed." : "Processing activities could not be loaded."}
          description={hasLoaded ? "Showing the last loaded list." : undefined}
          endContent={<Button label="Retry" variant="secondary" onClick={query.reload} />}
        />
      )}

      {!hasLoaded && query.status === "loading" ? (
        <RegisterSkeleton />
      ) : hasLoaded && activities.length > 0 ? (
        <VStack gap={3} className="oc-whole-times">
          <Table
            aria-label="Processing activities"
            aria-busy={query.busy}
            data={activities}
            idKey="id"
            columns={columns}
            density="compact"
            dividers="rows"
            hasHover
            verticalAlign="middle"
          />

          {(route.before || query.nextBefore) && (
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
          )}
        </VStack>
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
      ) : hasLoaded ? (
        <EmptyState
          headingLevel={2}
          title="No processing activities yet"
          description="Add the first processing activity to start your GDPR Article 30 register."
          actions={(
            <Button
              label="New processing activity"
              variant="secondary"
              onClick={() => setOverlay({ kind: "create" })}
            />
          )}
        />
      ) : null}

      {showPeek && route.peekId && (
        <ProcessingActivityPeek
          access={access}
          activityId={route.peekId}
          listedActivity={listedPeekActivity}
          returnQuery={returnQuery}
          hasPrevious={hasPrevious}
          hasNext={hasNext}
          shortcutsEnabled={!exportOpen && overlay === null}
          onPrevious={() => {
            const prev = activities[peekIndex - 1];
            if (prev) openPeek(prev.id, true);
          }}
          onNext={() => {
            const next = activities[peekIndex + 1];
            if (next) openPeek(next.id, true);
          }}
          onClose={closePeek}
          onAction={handleAction}
          onAccessChange={onAccessChange}
        />
      )}

      {(overlay?.kind === "create" || overlay?.kind === "edit") && (
        <ProcessingActivityFormDrawer
          access={access}
          activity={overlay.kind === "edit" ? overlay.activity : null}
          onClose={() => setOverlay(null)}
          onSaved={(saved) => {
            const wasCreate = overlay.kind === "create";
            setOverlay(null);
            if (wasCreate) {
              openPeek(saved.id, false);
            }
          }}
          onAccessChange={onAccessChange}
        />
      )}

      {overlay?.kind === "screen" && (
        <DpiaScreeningDrawer
          access={access}
          activity={overlay.detail?.activity ?? overlay.activity}
          latestScreening={overlay.detail ? overlay.detail.latestScreening : undefined}
          onClose={() => setOverlay(null)}
          onSaved={() => setOverlay(null)}
          onAccessChange={onAccessChange}
        />
      )}

      {overlay?.kind === "dpia" && (
        <DpiaRecordDrawer
          access={access}
          activity={overlay.detail?.activity ?? overlay.activity}
          latestDpia={
            overlay.detail
              ? matchingCurrentDpia(overlay.detail.latestScreening, overlay.detail.latestDpia)
              : undefined
          }
          onClose={() => setOverlay(null)}
          onSaved={() => setOverlay(null)}
          onAccessChange={onAccessChange}
        />
      )}

      {overlay?.kind === "review" && (
        <MarkReviewedDialog
          access={access}
          activity={overlay.activity}
          onClose={() => setOverlay(null)}
          onSaved={() => setOverlay(null)}
          onAccessChange={onAccessChange}
        />
      )}

      {overlay?.kind === "owner" && (
        <ChangeOwnerDialog
          access={access}
          activity={overlay.activity}
          onClose={() => setOverlay(null)}
          onSaved={() => setOverlay(null)}
          onAccessChange={onAccessChange}
        />
      )}

      {overlay?.kind === "interval" && (
        <ChangeReviewIntervalDialog
          access={access}
          activity={overlay.activity}
          onClose={() => setOverlay(null)}
          onSaved={() => setOverlay(null)}
          onAccessChange={onAccessChange}
        />
      )}

      {overlay?.kind === "retire" && (
        <AlertDialog
          isOpen
          onOpenChange={(open) => { if (!open && !statusMutation.isPending) setOverlay(null); }}
          title={`Retire ${overlay.activity.name}?`}
          description={statusError || "The activity moves to Retired status. All earlier revisions and DPIA history stay readable and included in historical as-of exports."}
          actionLabel="Retire activity"
          cancelLabel="Cancel"
          actionVariant="destructive"
          isActionLoading={statusMutation.isPending}
          onAction={() => void confirmStatusChange(overlay.activity, "retired")}
        />
      )}

      {overlay?.kind === "reactivate" && (
        <AlertDialog
          isOpen
          onOpenChange={(open) => { if (!open && !statusMutation.isPending) setOverlay(null); }}
          title={`Reactivate ${overlay.activity.name}?`}
          description={statusError || "The activity returns to Active status and is included in current Article 30 exports."}
          actionLabel="Reactivate activity"
          cancelLabel="Cancel"
          isActionLoading={statusMutation.isPending}
          onAction={() => void confirmStatusChange(overlay.activity, "active")}
        />
      )}

      {exportOpen && (
        <ProcessingActivityExportDialog
          access={access}
          initialRole={route.role ?? "controller"}
          onClose={() => setExportOpen(false)}
          onAccessChange={onAccessChange}
        />
      )}
    </VStack>
  );
}
