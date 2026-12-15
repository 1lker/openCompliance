import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import type { OwnerBatchRegister } from "../controls/BulkReassignOwnerDialog";
import type { OwnerBatchOutcome } from "../controls/ownerBatchTransport";
import { useOwnerBatchSelection } from "../controls/useOwnerBatchSelection";
import { myWorkKeys } from "../my-work/queries";
import { useIsAutoHeightViewport, useIsNarrow } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  ContentStack,
  FilterBar,
  InlineFacts,
  MachineText,
  Page,
  PageFailure,
  PageHeaderMenu,
  RegisterTable,
  RowSummary,
  SelectionToolbarSlot,
  ViewTabs,
  NarrowFilters,
} from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { personFact } from "../ui/Person";
import { SortMenu } from "../ui/SortMenu";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WorkspacePending } from "../WorkspaceFeedback";
import { MANAGE_INCIDENTS_REQUIRES, meets, reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import {
  BreachClockFact,
  INCIDENT_KIND_LABELS,
  INCIDENT_STATE_LABELS,
  IncidentSeverityFact,
  IncidentStateText,
  severityLabel,
} from "./display";
import {
  BreachAssessmentDrawer,
  CloseIncidentDrawer,
  IncidentFormDrawer,
  IncidentSettingsDrawer,
  SingleFactDialogs,
  TimelineEntryDrawer,
  type SingleFactAction,
} from "./forms";
import IncidentPeek from "./IncidentPeek";
import { incidentKeys, useIncidentCacheSync, useIncidentDetail, useIncidentsPage } from "./queries";
import { reassignIncidentOwners } from "./transport";
import {
  buildIncidentDetailSearch,
  buildIncidentsRegisterSearch,
  hasActiveIncidentFilters,
  INCIDENT_SORT_OPTIONS,
  incidentDetailHref,
  incidentPeekHref,
  incidentsRegisterHref,
  parseIncidentsRegisterRoute,
  registerReturnQuery,
  type IncidentsListMode,
  type IncidentsRegisterRoute,
} from "./route";
import {
  INCIDENT_KINDS,
  INCIDENT_SEVERITIES,
  INCIDENT_STATES,
  isBreachKind,
  type IncidentDetail,
  type IncidentKind,
  type IncidentListQuery,
  type IncidentSeverity,
  type IncidentState,
  type IncidentSummary,
} from "./types";

type ActiveDrawer =
  | { kind: "create"; defaultExercise: boolean }
  | { kind: "settings" }
  | { kind: "edit"; incident: IncidentDetail }
  | { kind: "timeline"; incident: IncidentDetail }
  | { kind: "breach"; incident: IncidentDetail }
  | { kind: "close"; incidentId: string; incident: IncidentDetail | null };

/** Bulk Reassign owner on the Incidents list; closed incidents keep their owner. */
const incidentOwnerBatch: OwnerBatchRegister<OwnerBatchOutcome<"unchanged" | "closed">> = {
  noun: { one: "incident", many: "incidents" },
  requestPrefix: "incident-owner",
  describe: (count) => count === 1
    ? "Choose a new owner for 1 selected incident. If this member already owns it or it is closed, it will be left unchanged."
    : `Choose a new owner for ${count} selected incidents. Incidents already owned by this member or closed are left unchanged.`,
  reassign: reassignIncidentOwners,
};

export default function IncidentsRegister({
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
  const route = useMemo(() => parseIncidentsRegisterRoute(search), [search]);
  const narrow = useIsNarrow();
  const toast = useActionToast();
  const canManage = meets(access, MANAGE_INCIDENTS_REQUIRES);
  const { syncSavedIncident, syncAfterTimelineAppend } = useIncidentCacheSync(access);

  // Track cursor stack for backward pagination within the active filter set.
  const sorted = route.sort !== "newest";
  const filterKey = JSON.stringify([route.search.trim(), route.kinds, route.severities, route.states, route.mode, route.sort]);
  const savedRowScopeKey = JSON.stringify([
    route.search.trim(),
    route.kinds,
    route.severities,
    route.states,
    route.mode,
    route.sort,
    route.before,
    route.page,
  ]);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(savedRowScopeKey);
  const [cursorTrail, setCursorTrail] = useState<{ key: string; cursors: string[] }>({ key: filterKey, cursors: [] });
  if (cursorTrail.key !== filterKey) {
    setCursorTrail({ key: filterKey, cursors: route.before ? [route.before] : [] });
  }

  const [drawer, setDrawer] = useState<ActiveDrawer | null>(null);
  const [singleFact, setSingleFact] = useState<{ action: SingleFactAction; incident: IncidentSummary | IncidentDetail } | null>(null);

  // Arrival param `?new=incident` opens the create drawer once and clears itself from the URL (DESIGN.md 1.4).
  useEffect(() => {
    if (!route.openCreate || !canManage) return;
    setDrawer({ kind: "create", defaultExercise: route.mode === "exercises" });
    onNavigateSearch(
      buildIncidentsRegisterSearch({ ...route, openCreate: false }),
      { replace: true, settled: true },
    );
  }, [canManage, onNavigateSearch, route]);

  const listQuery = useMemo<IncidentListQuery>(() => ({
    before: route.before,
    search: route.search.trim() || undefined,
    kinds: route.kinds,
    severities: route.severities,
    states: route.states,
    exercises: route.mode === "exercises" ? "only" : "exclude",
    sort: route.sort,
    page: route.page,
  }), [route.before, route.kinds, route.mode, route.page, route.search, route.severities, route.sort, route.states]);

  const list = useIncidentsPage(access, listQuery, onAccessChange);
  const page = list.data;
  const incidents = page?.incidents ?? [];
  const queryClient = useQueryClient();
  const isAutoHeight = useIsAutoHeightViewport();
  const tableRef = useRef<HTMLTableElement>(null);
  const ownerBatch = useOwnerBatchSelection<IncidentSummary>({
    access,
    rows: incidents,
    getLabel: (incident) => incident.title,
    canReassign: reachesSection(access, "reassignIncidentOwners"),
    register: incidentOwnerBatch,
    toolbarLabel: "Bulk incident actions",
    scopeKey: savedRowScopeKey,
    tableRef,
    onAccessChange,
    onReassigned: (updatedIds) => {
      if (updatedIds.length === 1) markSaved(updatedIds[0]!);
      void queryClient.invalidateQueries({ queryKey: incidentKeys.all(access) });
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
    },
  });
  const returnQuery = useMemo(() => registerReturnQuery(route), [route]);

  // Detail read powers both the open peek and any row-invoked close drawer that needs full breach fields.
  const activeDetailId = drawer?.kind === "close" && !drawer.incident
    ? drawer.incidentId
    : route.peekId;
  const detailQuery = useIncidentDetail(access, activeDetailId, onAccessChange);
  const loadedDetail = detailQuery.data?.incident ?? null;
  const effectiveSettings = detailQuery.data?.settings ?? page?.settings;

  const peekSummary = useMemo(
    () => (route.peekId ? incidents.find((item) => item.id === route.peekId) ?? null : null),
    [incidents, route.peekId],
  );
  const peekDetail = loadedDetail && loadedDetail.id === route.peekId ? loadedDetail : null;
  const peekIndex = route.peekId ? incidents.findIndex((item) => item.id === route.peekId) : -1;
  const previousIncident = peekIndex > 0 ? incidents[peekIndex - 1] : undefined;
  const nextIncident = peekIndex >= 0 && peekIndex < incidents.length - 1 ? incidents[peekIndex + 1] : undefined;

  function updateRoute(patch: Partial<IncidentsRegisterRoute>, options?: NavigateSearchOptions) {
    const next: IncidentsRegisterRoute = { ...route, ...patch, openCreate: false };
    onNavigateSearch(buildIncidentsRegisterSearch(next), options);
  }

  const searchBox = useDebouncedSearch(route.search, (committed) => {
    setCursorTrail({ key: filterKey, cursors: [] });
    updateRoute({ search: committed, before: null, page: 1 }, { replace: true, settled: true });
  }, { discardOn: `${route.before}|${route.page}|${route.peekId}` });

  function updateFilters(patch: Partial<Omit<IncidentsRegisterRoute, "search">>) {
    const nextSearch = searchBox.takeCommittedDraft();
    setCursorTrail({ key: filterKey, cursors: [] });
    updateRoute({ ...patch, search: nextSearch, before: null, page: 1 }, { replace: true, settled: true });
  }

  function clearFilters() {
    searchBox.reset("");
    setCursorTrail({ key: filterKey, cursors: [] });
    updateRoute({ search: "", kinds: [], severities: [], states: [], before: null, page: 1 }, { replace: true, settled: true });
  }

  function openPeek(id: string, replace = route.peekId !== null) {
    setDrawer(null);
    updateRoute({ peekId: id }, { replace, settled: true });
  }

  function closePeek() {
    updateRoute({ peekId: null }, { unwindPeek: true, settled: true });
  }

  function goToPage(targetPage: number) {
    if (sorted) {
      updateRoute({ before: null, page: Math.max(targetPage, 1) }, { replace: true, settled: true });
      return;
    }
    const currentDepth = route.before ? Math.max(cursorTrail.cursors.length, 1) : 0;
    const currentPage = currentDepth + 1;
    if (targetPage > currentPage && page?.nextBefore) {
      const nextCursors = [...cursorTrail.cursors, page.nextBefore];
      setCursorTrail({ key: filterKey, cursors: nextCursors });
      updateRoute({ before: page.nextBefore }, { replace: true, settled: true });
    } else if (targetPage < currentPage) {
      const nextCursors = cursorTrail.cursors.slice(0, Math.max(targetPage - 1, 0));
      setCursorTrail({ key: filterKey, cursors: nextCursors });
      updateRoute({ before: nextCursors.at(-1) ?? null }, { replace: true, settled: true });
    }
  }

  function pageHrefFor(targetPage: number): string {
    if (sorted) return incidentsRegisterHref({ ...route, before: null, page: Math.max(targetPage, 1), openCreate: false });
    const currentDepth = route.before ? Math.max(cursorTrail.cursors.length, 1) : 0;
    const currentPage = currentDepth + 1;
    if (targetPage > currentPage && page?.nextBefore) {
      return incidentsRegisterHref({ ...route, before: page.nextBefore, openCreate: false });
    }
    const targetCursor = targetPage <= 1 ? null : (cursorTrail.cursors[targetPage - 2] ?? null);
    return incidentsRegisterHref({ ...route, before: targetCursor, openCreate: false });
  }

  function handleSavedIncident(saved: IncidentDetail, message: string) {
    const wasCreate = drawer?.kind === "create";
    setDrawer(null);
    setSingleFact(null);
    syncSavedIncident(saved);
    toast.done(message);
    // DESIGN.md 1.6: after create, open the saved record in the peek (switching mode if needed).
    if (wasCreate) {
      const nextMode: IncidentsListMode = saved.isExercise ? "exercises" : "incidents";
      const expectedScopeKey = JSON.stringify([
        route.search.trim(),
        route.kinds,
        route.severities,
        route.states,
        nextMode,
        route.sort,
        null,
        1,
      ]);
      markSaved(saved.id, expectedScopeKey);
      updateRoute({ mode: nextMode, before: null, page: 1, peekId: saved.id }, { replace: route.peekId !== null, settled: true });
    } else {
      markSaved(saved.id);
    }
  }

  function rowMenuItems(incident: IncidentSummary): MoreMenuProps["items"] {
    const items: MoreMenuProps["items"] = [
      {
        id: "open",
        label: "Open full record",
        onClick: () => {
          onNavigateSearch(buildIncidentDetailSearch(incident.id, "timeline", returnQuery), { replace: false });
        },
      },
    ];
    if (!canManage) return items;
    if (incident.state !== "closed") {
      items.push(
        { id: "owner", label: "Change owner", onClick: () => setSingleFact({ action: "owner", incident }) },
        { id: "severity", label: "Change severity", onClick: () => setSingleFact({ action: "severity", incident }) },
      );
    }
    items.push(
      {
        id: "state",
        label: incident.state === "closed" ? "Reopen incident" : "Change status",
        onClick: () => setSingleFact({ action: "state", incident }),
      },
      { id: "engagement", label: "Pin to engagement", onClick: () => setSingleFact({ action: "engagement", incident }) },
    );
    if (incident.state !== "closed") {
      items.push(
        { type: "divider" },
        {
          id: "close",
          label: "Close incident",
          onClick: () => setDrawer({
            kind: "close",
            incidentId: incident.id,
            incident: loadedDetail?.id === incident.id ? loadedDetail : null,
          }),
        },
      );
    }
    return items;
  }

  const isExercises = route.mode === "exercises";

  // Wide: the title opens the peek in place; narrow: it opens the record, as before.
  const titleLink = (incident: IncidentSummary) => {
    const isPeeked = route.peekId === incident.id;
    if (narrow) {
      return (
        <Link href={incidentDetailHref(incident.id, { from: returnQuery })} aria-current={isPeeked ? "true" : undefined}>
          {incident.title}
        </Link>
      );
    }
    return (
      <Link
        href={incidentPeekHref(route, incident.id)}
        aria-current={isPeeked ? "true" : undefined}
        onClick={(event) => {
          if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
          event.preventDefault();
          openPeek(incident.id, route.peekId !== null);
        }}
      >
        {incident.title}
      </Link>
    );
  };

  // One column of two-line rows at every width (list-row spec): the title with its status at the end of the title
  // line, over reference, owner and severity, with the breach notification clock at the end of that line, under the
  // status, and the row's actions in its "…".
  const columns: TableColumn<IncidentSummary>[] = [{
    key: "incident",
    header: isExercises ? "Exercise" : "Incident",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (incident) => (
      <RowSummary
        title={titleLink(incident)}
        status={<IncidentStateText state={incident.state} />}
        meta={(
          <InlineFacts
            items={[
              <MachineText key="reference" as="span" type="supporting">{incident.reference}</MachineText>,
              personFact(incident.owner, [], incident.ownerActive ? undefined : false),
              <IncidentSeverityFact key="severity" severity={incident.severity} settings={page?.settings} />,
            ]}
          />
        )}
        date={isBreachKind(incident.kind)
          ? (incident.breach ? <BreachClockFact breach={incident.breach} /> : "Not a breach")
          : undefined}
        menu={(
          <MoreMenu
            label={`More actions for ${incident.title}`}
            alignment="end"
            items={rowMenuItems(incident)}
          />
        )}
      />
    ),
  }];

  const noun = isExercises ? "exercises" : "incidents";
  const currentPageNumber = sorted ? route.page : route.before ? Math.max(cursorTrail.cursors.length, 1) + 1 : 1;
  const pastFirstPage = sorted ? route.page > 1 : route.before !== null;
  const hasMore = sorted ? (page?.hasMore ?? false) : (page?.nextBefore ?? null) !== null;
  const filtered = hasActiveIncidentFilters(route);
  const pastDeadlineCount = page && !isExercises && !filtered ? page.summary.breachesPastDeadline : 0;
  // The count is a plain number; "of" appears only when this page holds part of what matches. A breach past its
  // 72-hour deadline is counted across every page, in ink, when there is one.
  const countNoun = page && page.total === 1 ? (isExercises ? "exercise" : "incident") : noun;
  const countText = page
    ? page.total > incidents.length
      ? `${incidents.length} of ${page.total} ${countNoun}`
      : `${page.total} ${countNoun}`
    : undefined;
  const countFacts = countText && pastDeadlineCount > 0
    ? (
      <Text type="supporting" color="secondary" role="status" hasTabularNumbers>
        <InlineFacts
          items={[
            countText,
            <Text key="past-deadline" type="supporting" color="primary">{`${pastDeadlineCount} past the 72-hour deadline`}</Text>,
          ]}
        />
      </Text>
    )
    : countText;
  const modeTotal = page
    ? (isExercises ? page.summary.exerciseCount : page.summary.totalIncidents)
    : 0;
  const showFilters = Boolean(page && (filtered || sorted || pastFirstPage || modeTotal > 0 || incidents.length > 0));
  const searchLabel = isExercises ? "Search exercises" : "Search incidents";

  const kindOptions = INCIDENT_KINDS.map((value) => ({ value, label: INCIDENT_KIND_LABELS[value] }));
  const severityOptions = INCIDENT_SEVERITIES.map((value) => ({
    value,
    label: severityLabel(value, page?.settings),
  }));
  const stateOptions = INCIDENT_STATES.map((value) => ({ value, label: INCIDENT_STATE_LABELS[value] }));

  const closeIncidentTarget = drawer?.kind === "close"
    ? (drawer.incident ?? (loadedDetail?.id === drawer.incidentId ? loadedDetail : null))
    : null;

  if (!page && list.isLoading) return <WorkspacePending view="incidents" />;

  const overlays = (
    <>
      {ownerBatch.dialog}
      {/* DESIGN.md 1.6: two drawers are never visible at once — opening a form drawer hides the peek. */}
      <IncidentPeek
        isOpen={Boolean(route.peekId) && drawer === null}
        incidentId={route.peekId}
        summary={peekSummary}
        detail={peekDetail}
        settings={effectiveSettings}
        isLoading={detailQuery.isLoading}
        isError={detailQuery.isError}
        notFound={detailQuery.notFound}
        canManage={canManage}
        returnQuery={returnQuery}
        hasNavigation={Boolean(previousIncident || nextIncident)}
        onPrevious={previousIncident ? () => openPeek(previousIncident.id, true) : undefined}
        onNext={nextIncident ? () => openPeek(nextIncident.id, true) : undefined}
        onClose={closePeek}
        onRetry={detailQuery.retry}
        onEdit={(incident) => setDrawer({ kind: "edit", incident })}
        onAddTimeline={(incident) => setDrawer({ kind: "timeline", incident })}
        onEditBreach={(incident) => setDrawer({ kind: "breach", incident })}
        onCloseIncident={(incident) => setDrawer({ kind: "close", incidentId: incident.id, incident })}
        onSingleFact={(action, incident) => setSingleFact({ action, incident })}
      />

      <OverlayPresence value={canManage && drawer?.kind === "create" ? drawer : null}>
        {(createDrawer) => (
          <IncidentFormDrawer
            access={access}
            isOpen
            incident={null}
            defaultExercise={createDrawer.defaultExercise}
            settings={effectiveSettings}
            onClose={() => setDrawer(null)}
            onSaved={handleSavedIncident}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={canManage && drawer?.kind === "settings"}>
        <IncidentSettingsDrawer
          access={access}
          isOpen
          initialSettings={effectiveSettings}
          onClose={() => setDrawer(null)}
          onSaved={(_, message) => {
            setDrawer(null);
            toast.done(message);
          }}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={canManage && drawer?.kind === "edit" ? drawer.incident : null}>
        {(activeIncident) => (
          <IncidentFormDrawer
            access={access}
            isOpen
            incident={activeIncident}
            settings={effectiveSettings}
            onClose={() => setDrawer(null)}
            onSaved={handleSavedIncident}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={canManage && drawer?.kind === "timeline" ? drawer.incident : null}>
        {(activeIncident) => (
          <TimelineEntryDrawer
            access={access}
            isOpen
            incident={activeIncident}
            entries={activeIncident.timeline}
            onClose={() => setDrawer(null)}
            onSaved={(_, message) => {
              const targetId = activeIncident.id;
              setDrawer(null);
              markSaved(targetId);
              syncAfterTimelineAppend(targetId);
              toast.done(message);
            }}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={canManage && drawer?.kind === "breach" ? drawer.incident : null}>
        {(activeIncident) => (
          <BreachAssessmentDrawer
            access={access}
            isOpen
            incident={activeIncident}
            settings={effectiveSettings}
            onClose={() => setDrawer(null)}
            onSaved={handleSavedIncident}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={canManage && drawer?.kind === "close" ? closeIncidentTarget : null}>
        {(activeIncident) => (
          <CloseIncidentDrawer
            access={access}
            isOpen
            incident={activeIncident}
            onClose={() => setDrawer(null)}
            onSaved={handleSavedIncident}
            onOpenBreachAssessment={() => setDrawer({ kind: "breach", incident: activeIncident })}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={canManage && drawer?.kind === "close" && !closeIncidentTarget}>
        <InfoDrawer title="Close incident" isOpen onClose={() => setDrawer(null)}>
          {detailQuery.notFound ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title="Incident not found"
              description="It may not exist, or it may not be shared with you."
            />
          ) : detailQuery.isError ? (
            <PageFailure
              kind="load"
              title="Could not load incident."
              onRetry={detailQuery.retry}
            />
          ) : (
            <PeekSkeleton label="Loading incident" />
          )}
        </InfoDrawer>
      </OverlayPresence>

      {canManage && (
        <SingleFactDialogs
          access={access}
          action={singleFact?.action ?? null}
          incident={singleFact?.incident ?? null}
          settings={effectiveSettings}
          onClose={() => setSingleFact(null)}
          onSaved={handleSavedIncident}
          onAccessChange={onAccessChange}
        />
      )}
    </>
  );

  // The overlays stay when the register withdraws: a drawer that holds a refused save keeps what was entered.
  if (list.unavailable) {
    return (
      <Page type="register" overlays={drawer !== null ? overlays : undefined}>
        <EmptyState
          title="Incidents unavailable"
          headingLevel={2}
          description="Your workspace access changed while loading incidents."
          actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }
  const searchInput = (
    <TextInput
      label={searchLabel}
      isLabelHidden
      placeholder={searchLabel}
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
      <MultiSelector
        label="Kind"
        isLabelHidden
        placeholder="Kind"
        hasClear
        value={route.kinds}
        options={kindOptions}
        onChange={(values) => updateFilters({ kinds: values as IncidentKind[] })}
      />
      <MultiSelector
        label="Severity"
        isLabelHidden
        placeholder="Severity"
        hasClear
        value={route.severities}
        options={severityOptions}
        onChange={(values) => updateFilters({ severities: values as IncidentSeverity[] })}
      />
      <MultiSelector
        label="Status"
        isLabelHidden
        placeholder="Status"
        hasClear
        value={route.states}
        options={stateOptions}
        onChange={(values) => updateFilters({ states: values as IncidentState[] })}
      />
    </>
  );

  const activeFacetCount = route.kinds.length + route.severities.length + route.states.length;
  const filterBarLabel = isExercises ? "Filter exercises" : "Filter incidents";
  const sortControl = (
    <SortMenu
      options={INCIDENT_SORT_OPTIONS}
      value={route.sort}
      onChange={(sort) => updateFilters({ sort })}
    />
  );
  const filterBar = showFilters ? (
    <FilterBar
      label={filterBarLabel}
      count={narrow && countText ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : countFacts}
      endContent={sortControl}
    >
      {searchInput}
      {narrow ? (
        <NarrowFilters activeCount={activeFacetCount}>
{facetSelectors}
</NarrowFilters>
      ) : facetSelectors}
    </FilterBar>
  ) : undefined;

  // Live incidents and exercises are the tabs row; the list's search, filters and count sit at its right end
  // (tabs.md, toolbar.md).
  const selectMode = (value: string) => {
    updateFilters({ mode: value === "exercises" ? "exercises" : "incidents", peekId: null });
  };
  const listTabs = page ? (
    <ViewTabs
      label="Incident lists"
      tabs={[
        {
          id: "incidents",
          label: "Incidents",
          href: incidentsRegisterHref({ ...route, mode: "incidents", before: null, page: 1, peekId: null, openCreate: false }),
        },
        {
          id: "exercises",
          label: "Exercises",
          href: incidentsRegisterHref({ ...route, mode: "exercises", before: null, page: 1, peekId: null, openCreate: false }),
        },
      ]}
      currentId={route.mode}
      onSelect={selectMode}
      end={filterBar}
    />
  ) : undefined;
  // While incidents are selected, their toolbar takes the place of the lists row (DESIGN.md 4.3, bulk actions).
  const registerToolbar = listTabs || (!isAutoHeight && ownerBatch.selectionToolbar) ? (
    <SelectionToolbarSlot filterBar={listTabs} selectionToolbar={!isAutoHeight ? ownerBatch.selectionToolbar : undefined} />
  ) : undefined;

  return (
    <Page
      type="register"
      primaryAction={canManage ? (
        <Button
          id="record-incident"
          label={isExercises ? "Record exercise" : "Record incident"}
          variant="primary"
          onClick={() => setDrawer({ kind: "create", defaultExercise: isExercises })}
        />
      ) : undefined}
      secondaryActions={canManage ? (
        <PageHeaderMenu
          label="More incident actions"
          items={[
            {
              id: isExercises ? "record-incident" : "record-exercise",
              label: isExercises ? "Record incident" : "Record exercise",
              onClick: () => setDrawer({ kind: "create", defaultExercise: !isExercises }),
            },
            {
              id: "settings",
              label: "Incident settings",
              onClick: () => setDrawer({ kind: "settings" }),
            },
          ]}
        />
      ) : undefined}
      toolbar={registerToolbar}
      notice={ownerBatch.notice}
      overlays={overlays}
    >
      <ContentStack>
        {list.isError && (
          page ? (
            <PageFailure
              kind="refresh"
              announcement="alert"
              title="Incidents could not be refreshed."
              description={list.loadedAt ? undefined : "Showing the last loaded list."}
              loadedAt={list.loadedAt || undefined}
              onRetry={list.retry}
            />
          ) : (
            <PageFailure
              kind="load"
              title="Incidents could not be loaded."
              onRetry={list.retry}
            />
          )
        )}

        {page && incidents.length > 0 ? (
          <>
          <RegisterTable
            kind="records"
            tableRef={tableRef}
            aria-label={isExercises ? "Exercises" : "Incidents"}
            aria-busy={list.isFetching}
            data={incidents}
            idKey="id"
            columns={columns}
            isOneColumnList
            plugins={ownerBatch.plugins}
            recentlySavedRowId={recentlySavedRowId}
            onRecentlySavedEnd={clearSaved}
            pagination={(pastFirstPage || hasMore) ? (
              <Pagination
                variant="none"
                label="Incident pages"
                page={currentPageNumber}
                hasMore={hasMore}
                isDisabled={list.isFetching}
                onChange={goToPage}
                getPageHref={pageHrefFor}
              />
            ) : undefined}
          />
          {isAutoHeight && ownerBatch.selectionToolbar}
          </>
        ) : page && pastFirstPage && page.total > 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title={`No ${noun} on this page`}
            description="The list changed since this page was opened."
            actions={
              <Button
                label="Go to the first page"
                variant="secondary"
                onClick={() => updateRoute({ before: null, page: 1 }, { replace: true, settled: true })}
              />
            }
          />
        ) : page && filtered ? (
          <EmptyState
            isCompact
            headingLevel={2}
            title={`No ${noun} match`}
            description="Change or clear the filters to see more records."
            actions={<Button label="Clear filters" variant="secondary" onClick={clearFilters} />}
          />
        ) : page && (
          <EmptyState
            isCompact
            headingLevel={2}
            title={isExercises ? "No exercises recorded yet" : "No incidents recorded yet"}
            description={isExercises
              ? (canManage
                ? "Record a tabletop drill or recovery exercise separately from live incidents."
                : "Exercises shared through your audit engagements appear here.")
              : (canManage
                ? "Start a record to log response timelines, breach clocks, and follow-up actions."
                : "Incidents shared through your audit engagements appear here.")}
          />
        )}
      </ContentStack>
    </Page>
  );
}
