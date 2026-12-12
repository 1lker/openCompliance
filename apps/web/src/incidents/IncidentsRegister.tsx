import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useEffect, useMemo, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useIsCompact } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  ContentStack,
  Facts,
  FilterBar,
  InlineFact,
  InlineFacts,
  InlineRow,
  ItemLines,
  MachineText,
  Page,
  PageFailure,
  PageHeaderMenu,
  Region,
  RegisterTable,
} from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import { WorkspacePending } from "../WorkspaceFeedback";
import { MANAGE_INCIDENTS_REQUIRES, meets } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import {
  BreachClockText,
  INCIDENT_KIND_LABELS,
  INCIDENT_STATE_LABELS,
  IncidentSeverityText,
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
import { useIncidentCacheSync, useIncidentDetail, useIncidentsPage } from "./queries";
import {
  buildIncidentDetailSearch,
  buildIncidentsRegisterSearch,
  hasActiveIncidentFilters,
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
  type IncidentRegisterSummary,
  type IncidentSeverity,
  type IncidentState,
  type IncidentSummary,
} from "./types";

type ActiveDrawer =
  | { kind: "create" }
  | { kind: "settings" }
  | { kind: "edit"; incident: IncidentDetail }
  | { kind: "timeline"; incident: IncidentDetail }
  | { kind: "breach"; incident: IncidentDetail }
  | { kind: "close"; incidentId: string; incident: IncidentDetail | null };

/**
 * Real-incident summary strip built on the shared `Facts` pattern (no Panel frame).
 * Exercise records are strictly excluded from these totals per IAN-98 Acceptance #4.
 */
function SummaryFacts({ summary }: { summary: IncidentRegisterSummary }) {
  return (
    <Facts
      placement="page"
      items={[
        { label: "Incidents", value: <Text hasTabularNumbers>{summary.totalIncidents}</Text> },
        { label: "Open", value: <Text hasTabularNumbers>{summary.openIncidents}</Text> },
        { label: "Open breaches", value: <Text hasTabularNumbers>{summary.openBreaches}</Text> },
        {
          label: "Past 72-hour deadline",
          value: summary.breachesPastDeadline > 0
            ? <StatusMark form="attention" label={String(summary.breachesPastDeadline)} />
            : <Text hasTabularNumbers>{summary.breachesPastDeadline}</Text>,
        },
      ]}
    />
  );
}

/** Exercise-mode summary strip showing exercise counters only, never real-incident totals. */
function ExerciseSummaryFacts({ summary }: { summary: IncidentRegisterSummary }) {
  return (
    <Facts
      placement="page"
      items={[
        { label: "Exercises", value: <Text hasTabularNumbers>{summary.exerciseCount}</Text> },
      ]}
    />
  );
}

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
  const belowWide = useIsCompact();
  const toast = useActionToast();
  const canManage = meets(access, MANAGE_INCIDENTS_REQUIRES);
  const { syncSavedIncident, syncAfterTimelineAppend } = useIncidentCacheSync(access);

  // Track cursor stack for backward pagination within the active filter set.
  const filterKey = JSON.stringify([route.search.trim(), route.kinds, route.severities, route.states, route.mode]);
  const savedRowScopeKey = JSON.stringify([
    route.search.trim(),
    route.kinds,
    route.severities,
    route.states,
    route.mode,
    route.before,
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
    setDrawer({ kind: "create" });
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
  }), [route.before, route.kinds, route.mode, route.search, route.severities, route.states]);

  const list = useIncidentsPage(access, listQuery, onAccessChange);
  const page = list.data;
  const incidents = page?.incidents ?? [];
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
    updateRoute({ search: committed, before: null }, { replace: true, settled: true });
  });

  function updateFilters(patch: Partial<IncidentsRegisterRoute>) {
    const nextSearch = "search" in patch ? (patch.search ?? "") : searchBox.takeCommittedDraft();
    if ("search" in patch) searchBox.reset(nextSearch);
    setCursorTrail({ key: filterKey, cursors: [] });
    updateRoute({ ...patch, search: nextSearch, before: null }, { replace: true, settled: true });
  }

  function clearFilters() {
    searchBox.reset("");
    setCursorTrail({ key: filterKey, cursors: [] });
    updateRoute({ search: "", kinds: [], severities: [], states: [], before: null }, { replace: true, settled: true });
  }

  function openPeek(id: string, replace = route.peekId !== null) {
    searchBox.discardPending();
    setDrawer(null);
    updateRoute({ peekId: id }, { replace, settled: true });
  }

  function closePeek() {
    updateRoute({ peekId: null }, { unwindPeek: true, settled: true });
  }

  function goToPage(targetPage: number) {
    searchBox.discardPending();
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
        null,
      ]);
      markSaved(saved.id, expectedScopeKey);
      updateRoute({ mode: nextMode, before: null, peekId: saved.id }, { replace: route.peekId !== null, settled: true });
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

  const titleCell = (incident: IncidentSummary) => {
    const isPeeked = route.peekId === incident.id;
    const href = incidentPeekHref(route, incident.id);
    return (
      <ItemLines>
        <Link
          href={href}
          aria-current={isPeeked ? "true" : undefined}
          onClick={(event) => {
            if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
            event.preventDefault();
            openPeek(incident.id, route.peekId !== null);
          }}
        >
          {incident.title}
        </Link>
        <InlineFacts>
          <InlineFact><MachineText as="span" type="supporting">{incident.reference}</MachineText></InlineFact>
          <InlineFact>{INCIDENT_KIND_LABELS[incident.kind]}</InlineFact>
          {belowWide && <InlineFact>{severityLabel(incident.severity, page?.settings)}</InlineFact>}
          {incident.isExercise && <InlineFact>Exercise</InlineFact>}
        </InlineFacts>
      </ItemLines>
    );
  };

  const narrowColumns: TableColumn<IncidentSummary>[] = [{
    key: "incident",
    header: "Incident",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (incident) => {
      const detailHref = incidentDetailHref(incident.id, { from: returnQuery });
      return (
        <ItemLines>
          <InlineRow justify="between" vAlign="start">
            <Link href={detailHref} aria-current={route.peekId === incident.id ? "true" : undefined}>
              {incident.title}
            </Link>
            <MoreMenu
              label={`More actions for ${incident.title}`}
              alignment="end"
              items={rowMenuItems(incident)}
            />
          </InlineRow>
          <InlineRow>
            <InlineFacts>
              <InlineFact><MachineText as="span" type="supporting">{incident.reference}</MachineText></InlineFact>
              <InlineFact>{severityLabel(incident.severity, page?.settings)}</InlineFact>
              {incident.isExercise && <InlineFact>Exercise</InlineFact>}
            </InlineFacts>
            <Person person={incident.owner} operator={incident.ownerActive ? undefined : false} inline />
          </InlineRow>
          <InlineRow>
            <IncidentStateText state={incident.state} />
            {isBreachKind(incident.kind) && <BreachClockText breach={incident.breach} />}
          </InlineRow>
        </ItemLines>
      );
    },
  }];

  const desktopColumns: TableColumn<IncidentSummary>[] = [
    {
      key: "title",
      header: "Incident",
      width: proportional(belowWide ? 2.2 : 2.6, { minWidth: 0 }),
      renderCell: titleCell,
    },
    {
      key: "owner",
      header: "Owner",
      width: proportional(1.2, { minWidth: 0 }),
      renderCell: (incident) => <Person person={incident.owner} operator={incident.ownerActive ? undefined : false} />,
    },
    {
      key: "state",
      header: "Status",
      width: proportional(belowWide ? 1.35 : 1.05, { minWidth: 0 }),
      renderCell: (incident) => <IncidentStateText state={incident.state} />,
    },
    ...(!belowWide
      ? [{
        key: "severity",
        header: "Severity",
        width: proportional(0.95, { minWidth: 0 }),
        renderCell: (incident: IncidentSummary) => (
          <IncidentSeverityText severity={incident.severity} settings={page?.settings} />
        ),
      }]
      : []),
    {
      key: "clock",
      header: "Notification clock",
      width: proportional(1.9, { minWidth: 0 }),
      renderCell: (incident) => (
        isBreachKind(incident.kind)
          ? <BreachClockText breach={incident.breach} />
          : <Text color="secondary">Not a breach</Text>
      ),
    },
    {
      key: "actions",
      header: <VisuallyHidden>Actions</VisuallyHidden>,
      width: pixel(96),
      renderCell: (incident) => (
        <MoreMenu
          label={`More actions for ${incident.title}`}
          alignment="end"
          items={rowMenuItems(incident)}
        />
      ),
    },
  ];

  const isExercises = route.mode === "exercises";
  const noun = isExercises ? "exercises" : "incidents";
  const currentPageNumber = route.before ? Math.max(cursorTrail.cursors.length, 1) + 1 : 1;
  const countText = page
    ? `Showing ${incidents.length} of ${page.total} ${noun} · newest first`
    : undefined;
  const filtered = hasActiveIncidentFilters(route);
  const modeTotal = page
    ? (isExercises ? page.summary.exerciseCount : page.summary.totalIncidents)
    : 0;
  const hasAnyRecords = Boolean(page && (page.summary.totalIncidents > 0 || page.summary.exerciseCount > 0));
  const isEmptyMode = Boolean(page && !filtered && route.before === null && modeTotal === 0 && incidents.length === 0);
  const showFilters = Boolean(page && (filtered || route.before !== null || modeTotal > 0 || incidents.length > 0));
  const showModeToggle = Boolean(page && (hasAnyRecords || isExercises || filtered));
  const showCounters = Boolean(page && modeTotal > 0);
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

  if (list.unavailable) {
    return (
      <Page type="register">
        <EmptyState
          title="Incidents unavailable"
          headingLevel={2}
          description="Your workspace access changed while loading incidents."
          actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }
  if (!page && list.isLoading) return <WorkspacePending view="incidents" />;

  const overlays = (
    <>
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

      <OverlayPresence value={canManage && drawer?.kind === "create"}>
        <IncidentFormDrawer
          access={access}
          isOpen
          incident={null}
          defaultExercise={route.mode === "exercises"}
          settings={effectiveSettings}
          onClose={() => setDrawer(null)}
          onSaved={handleSavedIncident}
          onAccessChange={onAccessChange}
        />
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
              headingLevel={2}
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

  return (
    <Page
      type="register"
      primaryAction={canManage ? (
        <Button
          id="record-incident"
          label={isExercises ? "Record exercise" : "Record incident"}
          variant="primary"
          onClick={() => setDrawer({ kind: "create" })}
        />
      ) : undefined}
      secondaryActions={canManage ? (
        <PageHeaderMenu
          label="More incident actions"
          items={[
            {
              id: "settings",
              label: "Incident settings",
              onClick: () => setDrawer({ kind: "settings" }),
            },
          ]}
        />
      ) : undefined}
      facts={showCounters && page
        ? (isExercises ? <ExerciseSummaryFacts summary={page.summary} /> : <SummaryFacts summary={page.summary} />)
        : undefined}
      overlays={overlays}
    >
      {isEmptyMode && !showModeToggle && !list.isError ? (
        <EmptyState
          headingLevel={2}
          title="No incidents recorded yet"
          description={canManage
            ? "Record a security incident or personal data breach to track its timeline and deadlines."
            : "Incidents shared through your audit engagements appear here."}
        />
      ) : (
        <Region
          title={isExercises ? "Exercises" : "Recorded incidents"}
          meta={showFilters ? countText : undefined}
          description={isExercises
            ? "Drills and tabletop exercises. Exercise records stay out of real incident totals."
            : undefined}
        >
          <ContentStack>
            {(showModeToggle || showFilters) && (
              <FilterBar label={showFilters ? (isExercises ? "Filter exercises" : "Filter incidents") : undefined}>
                {showModeToggle && (
                  <SegmentedControl
                    label="Record mode"
                    value={route.mode}
                    onChange={(value) => updateFilters({ mode: value === "exercises" ? "exercises" : "incidents", peekId: null })}
                  >
                    <SegmentedControlItem value="incidents" label="Incidents" />
                    <SegmentedControlItem
                      value="exercises"
                      label={page ? `Exercises (${page.summary.exerciseCount})` : "Exercises"}
                    />
                  </SegmentedControl>
                )}
                {showFilters && (
                  <>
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
                    <MultiSelector
                      label="Kind"
                      isLabelHidden
                      placeholder="Any kind"
                      hasClear
                      value={route.kinds}
                      options={kindOptions}
                      onChange={(values) => updateFilters({ kinds: values as IncidentKind[] })}
                    />
                    <MultiSelector
                      label="Severity"
                      isLabelHidden
                      placeholder="Any severity"
                      hasClear
                      value={route.severities}
                      options={severityOptions}
                      onChange={(values) => updateFilters({ severities: values as IncidentSeverity[] })}
                    />
                    <MultiSelector
                      label="Status"
                      isLabelHidden
                      placeholder="Any status"
                      hasClear
                      value={route.states}
                      options={stateOptions}
                      onChange={(values) => updateFilters({ states: values as IncidentState[] })}
                    />
                  </>
                )}
              </FilterBar>
            )}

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
              <RegisterTable
                kind="records"
                aria-label={isExercises ? "Exercises" : "Incidents"}
                aria-busy={list.isFetching}
                data={incidents}
                idKey="id"
                columns={desktopColumns}
                narrowColumns={narrowColumns}
                verticalAlign="middle"
                recentlySavedRowId={recentlySavedRowId}
                onRecentlySavedEnd={clearSaved}
                pagination={(route.before !== null || page.nextBefore !== null) ? (
                  <Pagination
                    variant="none"
                    label="Incident pages"
                    page={currentPageNumber}
                    hasMore={page.nextBefore !== null}
                    isDisabled={list.isFetching}
                    onChange={goToPage}
                    getPageHref={pageHrefFor}
                  />
                ) : undefined}
              />
            ) : page && route.before !== null && page.total > 0 ? (
              <EmptyState
                isCompact
                headingLevel={3}
                title={`No ${noun} on this page`}
                description="The list changed since this page was opened."
                actions={
                  <Button
                    label="Go to the first page"
                    variant="secondary"
                    onClick={() => {
                      searchBox.discardPending();
                      updateRoute({ before: null }, { replace: true, settled: true });
                    }}
                  />
                }
              />
            ) : page && filtered ? (
              <EmptyState
                isCompact
                headingLevel={3}
                title={`No ${noun} match`}
                description="Change or clear the filters to see more records."
                actions={<Button label="Clear filters" variant="secondary" onClick={clearFilters} />}
              />
            ) : page && (
              <EmptyState
                isCompact
                headingLevel={3}
                title={isExercises ? "No exercises recorded yet" : "No incidents recorded yet"}
                description={isExercises
                  ? (canManage
                    ? "Record an incident response drill as an exercise."
                    : "Exercises shared through your audit engagements appear here.")
                  : (canManage
                    ? "Record a security incident or personal data breach to track its timeline and deadlines."
                    : "Incidents shared through your audit engagements appear here.")}
              />
            )}
          </ContentStack>
        </Region>
      )}
    </Page>
  );
}
