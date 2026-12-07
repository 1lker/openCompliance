import { useMediaQuery } from "@astryxdesign/core/hooks";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useMemo, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { useActionToast } from "../ui/feedback";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PageHeaderActions, PageHeaderMenu } from "../ui/PageHeader";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { StatusMark } from "../ui/status/StatusMark";
import { MANAGE_INCIDENTS_REQUIRES, meets } from "../workspace-session/capabilities";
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

const SKELETON_ROWS = [0, 1, 2, 3, 4] as const;

function RegisterSkeleton() {
  return (
    <VStack gap={3} aria-busy="true" aria-label="Loading incidents">
      <Skeleton width="100%" height="var(--spacing-12)" />
      <VStack gap={2}>
        {SKELETON_ROWS.map((row) => (
          <Skeleton key={row} width="100%" height="var(--spacing-10)" />
        ))}
      </VStack>
    </VStack>
  );
}

/**
 * Real-incident summary strip built on the Astryx table-page facts pattern (no Panel frame).
 * Exercise records are strictly excluded from these totals per IAN-98 Acceptance #4.
 */
function SummaryFacts({ summary, narrow }: { summary: IncidentRegisterSummary; narrow: boolean }) {
  return (
    <MetadataList columns={narrow ? "single" : 4} orientation="vertical" label={{ position: "top" }}>
      <MetadataListItem label="Incidents">
        <Text hasTabularNumbers>{summary.totalIncidents}</Text>
      </MetadataListItem>
      <MetadataListItem label="Open">
        <Text hasTabularNumbers>{summary.openIncidents}</Text>
      </MetadataListItem>
      <MetadataListItem label="Open breaches">
        <Text hasTabularNumbers>{summary.openBreaches}</Text>
      </MetadataListItem>
      <MetadataListItem label="Past 72-hour deadline">
        {summary.breachesPastDeadline > 0
          ? <StatusMark form="attention" label={String(summary.breachesPastDeadline)} />
          : <Text hasTabularNumbers>{summary.breachesPastDeadline}</Text>}
      </MetadataListItem>
    </MetadataList>
  );
}

const WIDE_QUERY = "(width >= 64rem)";

export default function IncidentsRegister({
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
  const route = useMemo(() => parseIncidentsRegisterRoute(search), [search]);
  const narrow = useIsNarrow();
  const belowWide = !useMediaQuery(WIDE_QUERY);
  const toast = useActionToast();
  const canManage = meets(access, MANAGE_INCIDENTS_REQUIRES);
  const { syncSavedIncident, syncAfterTimelineAppend } = useIncidentCacheSync(access);

  // Track cursor stack for backward pagination within the active filter set.
  const filterKey = JSON.stringify([route.search.trim(), route.kinds, route.severities, route.states, route.mode]);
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
  const hasPrevious = peekIndex > 0;
  const hasNext = peekIndex >= 0 && peekIndex < incidents.length - 1;

  function updateRoute(patch: Partial<IncidentsRegisterRoute>, options?: { replace?: boolean }) {
    const next: IncidentsRegisterRoute = { ...route, ...patch, openCreate: false };
    onNavigateSearch(buildIncidentsRegisterSearch(next), options);
  }

  function updateFilters(patch: Partial<IncidentsRegisterRoute>) {
    setCursorTrail({ key: filterKey, cursors: [] });
    updateRoute({ ...patch, before: null }, { replace: true });
  }

  function clearFilters() {
    setCursorTrail({ key: filterKey, cursors: [] });
    updateRoute({ search: "", kinds: [], severities: [], states: [], before: null }, { replace: true });
  }

  function openPeek(id: string, replace = false) {
    setDrawer(null);
    updateRoute({ peekId: id }, { replace });
  }

  function closePeek() {
    updateRoute({ peekId: null }, { replace: false });
  }

  function goToPage(targetPage: number) {
    const currentDepth = route.before ? Math.max(cursorTrail.cursors.length, 1) : 0;
    const currentPage = currentDepth + 1;
    if (targetPage > currentPage && page?.nextBefore) {
      const nextCursors = [...cursorTrail.cursors, page.nextBefore];
      setCursorTrail({ key: filterKey, cursors: nextCursors });
      updateRoute({ before: page.nextBefore }, { replace: true });
    } else if (targetPage < currentPage) {
      const nextCursors = cursorTrail.cursors.slice(0, Math.max(targetPage - 1, 0));
      setCursorTrail({ key: filterKey, cursors: nextCursors });
      updateRoute({ before: nextCursors.at(-1) ?? null }, { replace: true });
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
      updateRoute({ mode: nextMode, before: null, peekId: saved.id }, { replace: false });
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
      <VStack gap={0.5}>
        <Link
          href={href}
          aria-current={isPeeked ? "true" : undefined}
          onClick={(event) => {
            if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
            event.preventDefault();
            openPeek(incident.id, false);
          }}
        >
          {incident.title}
        </Link>
        <Text type="supporting" color="secondary" className="oc-facts-line">
          <Fact><Text as="span" type="supporting" className="oc-machine-text">{incident.reference}</Text></Fact>
          <Fact>{INCIDENT_KIND_LABELS[incident.kind]}</Fact>
          {belowWide && <Fact>{severityLabel(incident.severity, page?.settings)}</Fact>}
          {incident.isExercise && <Fact>Exercise</Fact>}
        </Text>
      </VStack>
    );
  };

  const columns: TableColumn<IncidentSummary>[] = narrow
    ? [{
      key: "incident",
      header: "Incident",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (incident) => {
        const detailHref = incidentDetailHref(incident.id, { from: returnQuery });
        return (
          <VStack gap={1}>
            <HStack gap={2} justify="between" vAlign="start">
              <Link href={detailHref}>{incident.title}</Link>
              <MoreMenu
                label={`More actions for ${incident.title}`}
                alignment="end"
                size="sm"
                items={rowMenuItems(incident)}
              />
            </HStack>
            <HStack gap={2} wrap="wrap" vAlign="center">
              <Text type="supporting" color="secondary" className="oc-facts-line">
                <Fact><Text as="span" type="supporting" className="oc-machine-text">{incident.reference}</Text></Fact>
                <Fact>{severityLabel(incident.severity, page?.settings)}</Fact>
                {incident.isExercise && <Fact>Exercise</Fact>}
              </Text>
              <Person person={incident.owner} operator={incident.ownerActive ? undefined : false} inline />
            </HStack>
            <HStack gap={3} wrap="wrap" vAlign="center">
              <IncidentStateText state={incident.state} />
              {isBreachKind(incident.kind) && <BreachClockText breach={incident.breach} />}
            </HStack>
          </VStack>
        );
      },
    }]
    : [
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
        header: "",
        width: proportional(0.4, { minWidth: 0 }),
        renderCell: (incident) => (
          <MoreMenu
            label={`More actions for ${incident.title}`}
            alignment="end"
            size="sm"
            items={rowMenuItems(incident)}
          />
        ),
      },
    ];

  const noun = route.mode === "exercises" ? "exercises" : "incidents";
  const currentPageNumber = route.before ? Math.max(cursorTrail.cursors.length, 1) + 1 : 1;
  const countText = page
    ? `Showing ${incidents.length} of ${page.total} ${noun} · newest first`
    : undefined;
  const filtered = hasActiveIncidentFilters(route);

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
      <EmptyState
        title="Incidents unavailable"
        headingLevel={2}
        description="Your workspace access changed while loading incidents."
        actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
      />
    );
  }

  return (
    <VStack gap={6}>
      {canManage && (
        <PageHeaderActions>
          <Button
            id="record-incident"
            label="Record incident"
            variant="primary"
            onClick={() => setDrawer({ kind: "create" })}
          />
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
        </PageHeaderActions>
      )}

      {page && (
        <>
          <SummaryFacts summary={page.summary} narrow={narrow} />
          <Divider />
        </>
      )}

      <Region
        title={route.mode === "exercises" ? "Exercises" : "Recorded incidents"}
        meta={countText}
        description={route.mode === "exercises"
          ? "Drills and tabletop exercises. Exercise records stay out of real incident totals."
          : undefined}
      >
        <VStack gap={4}>
          <HStack gap={3} wrap="wrap" vAlign="center">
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
            <TextInput
              label="Search incidents"
              isLabelHidden
              placeholder="Search incidents"
              type="search"
              startIcon="search"
              hasClear
              value={route.search}
              onChange={(value) => updateFilters({ search: value })}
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
          </HStack>

          {list.isError && (
            <Banner
              status={page ? "warning" : "error"}
              role="alert"
              title={page ? "Incidents could not be refreshed." : "Incidents could not be loaded."}
              description={page
                ? (list.loadedAt
                  ? <>Showing results loaded at <DateText value={new Date(list.loadedAt).toISOString()} withTime />.</>
                  : "Showing the last loaded list.")
                : undefined}
              endContent={<Button label="Retry" variant="secondary" onClick={list.retry} />}
            />
          )}

          {!page && list.isLoading ? (
            <RegisterSkeleton />
          ) : page && incidents.length > 0 ? (
            <VStack gap={3} className="oc-whole-times">
              <Table
                aria-label={route.mode === "exercises" ? "Exercises" : "Incidents"}
                aria-busy={list.isFetching}
                data={incidents}
                idKey="id"
                columns={columns}
                density="compact"
                dividers="rows"
                hasHover
                verticalAlign="middle"
              />
              {(route.before !== null || page.nextBefore !== null) && (
                <Pagination
                  variant="none"
                  label="Incident pages"
                  page={currentPageNumber}
                  hasMore={page.nextBefore !== null}
                  isDisabled={list.isFetching}
                  onChange={goToPage}
                  getPageHref={pageHrefFor}
                />
              )}
            </VStack>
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
                  onClick={() => updateRoute({ before: null }, { replace: true })}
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
              title={route.mode === "exercises" ? "No exercises recorded yet" : "No incidents recorded yet"}
              description={route.mode === "exercises"
                ? (canManage
                  ? "Record an incident response drill as an exercise; drills never mix into real incident totals."
                  : "Exercises shared through your audit engagements appear here.")
                : (canManage
                  ? "Record a security incident or personal data breach to track its timeline and deadlines."
                  : "Incidents shared through your audit engagements appear here.")}
              actions={canManage ? (
                <Button
                  label={route.mode === "exercises" ? "Record exercise" : "Record incident"}
                  variant="secondary"
                  onClick={() => setDrawer({ kind: "create" })}
                />
              ) : undefined}
            />
          )}
        </VStack>
      </Region>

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
        hasPrevious={hasPrevious}
        hasNext={hasNext}
        onPrevious={() => {
          if (hasPrevious) {
            const target = incidents[peekIndex - 1];
            if (target) openPeek(target.id, true);
          }
        }}
        onNext={() => {
          if (hasNext) {
            const target = incidents[peekIndex + 1];
            if (target) openPeek(target.id, true);
          }
        }}
        onClose={closePeek}
        onRetry={detailQuery.retry}
        onEdit={(incident) => setDrawer({ kind: "edit", incident })}
        onAddTimeline={(incident) => setDrawer({ kind: "timeline", incident })}
        onEditBreach={(incident) => setDrawer({ kind: "breach", incident })}
        onCloseIncident={(incident) => setDrawer({ kind: "close", incidentId: incident.id, incident })}
        onSingleFact={(action, incident) => setSingleFact({ action, incident })}
      />

      {canManage && drawer?.kind === "create" && (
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
      )}

      {canManage && drawer?.kind === "settings" && (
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
      )}

      {canManage && drawer?.kind === "edit" && (
        <IncidentFormDrawer
          access={access}
          isOpen
          incident={drawer.incident}
          settings={effectiveSettings}
          onClose={() => setDrawer(null)}
          onSaved={handleSavedIncident}
          onAccessChange={onAccessChange}
        />
      )}

      {canManage && drawer?.kind === "timeline" && (
        <TimelineEntryDrawer
          access={access}
          isOpen
          incident={drawer.incident}
          entries={drawer.incident.timeline}
          onClose={() => setDrawer(null)}
          onSaved={(_, message) => {
            const targetId = drawer.incident.id;
            setDrawer(null);
            syncAfterTimelineAppend(targetId);
            toast.done(message);
          }}
          onAccessChange={onAccessChange}
        />
      )}

      {canManage && drawer?.kind === "breach" && (
        <BreachAssessmentDrawer
          access={access}
          isOpen
          incident={drawer.incident}
          settings={effectiveSettings}
          onClose={() => setDrawer(null)}
          onSaved={handleSavedIncident}
          onAccessChange={onAccessChange}
        />
      )}

      {canManage && drawer?.kind === "close" && closeIncidentTarget && (
        <CloseIncidentDrawer
          access={access}
          isOpen
          incident={closeIncidentTarget}
          onClose={() => setDrawer(null)}
          onSaved={handleSavedIncident}
          onOpenBreachAssessment={() => setDrawer({ kind: "breach", incident: closeIncidentTarget })}
          onAccessChange={onAccessChange}
        />
      )}

      {canManage && drawer?.kind === "close" && !closeIncidentTarget && (
        <InfoDrawer title="Close incident" isOpen onClose={() => setDrawer(null)}>
          {detailQuery.notFound ? (
            <EmptyState
              isCompact
              headingLevel={2}
              title="Incident not found"
              description="It may not exist, or it may not be shared with you."
            />
          ) : detailQuery.isError ? (
            <Banner
              status="error"
              role="alert"
              title="Could not load incident."
              endContent={<Button label="Retry" variant="secondary" onClick={detailQuery.retry} />}
            />
          ) : (
            <VStack gap={3} aria-busy="true" aria-label="Loading incident">
              <Skeleton width="65%" height="var(--spacing-5)" />
              <Skeleton width="100%" height="var(--spacing-10)" />
              <Skeleton width="100%" height="var(--spacing-10)" />
            </VStack>
          )}
        </InfoDrawer>
      )}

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
    </VStack>
  );
}
