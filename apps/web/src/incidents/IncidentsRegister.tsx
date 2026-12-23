import { PersonCell } from "../ui/layout/RowFacts";
import { sortHeader } from "../ui/layout/RegisterSort";
import { visibleProperties } from "../ui/listDisplay";
import { GroupedRegister, usePageGroups } from "../ui/layout/GroupedRegister";
import { withRegisterLocale } from "../i18n/RegisterLocale";
import { Icon } from "@astryxdesign/core/Icon";
import { overflowLabels, formatCount, translate } from "../i18n/incidents-actions-registers";
import { Trans, useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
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
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { useIsAutoHeightViewport, useIsNarrow } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  ContentStack,
  StatTile,
  TileGrid,
  FilterBar,
  FilterFooter,
  InlineFacts,
  MachineText,
  NarrowFilters,
  Page,
  PageFailure,
  PageHeaderMenu,
  RowSummary,
  TightStack,
  type RowColumn,
  SelectionToolbarSlot,
  ViewTabs,
} from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { personFact } from "../ui/Person";
import { SortMenu } from "../ui/SortMenu";
import { Pager, PeekNotFound, EmptyState as OcEmptyState } from "../ui/states";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WorkspacePending } from "../WorkspaceFeedback";
import { MANAGE_INCIDENTS_REQUIRES, meets, reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import {
  BreachClockFact,
  INCIDENT_KIND_LABELS,
  INCIDENT_STATE_LABELS,
  IncidentSeverityMark,
  IncidentStateText,
  severityLabel,
} from "./display";
import { EXERCISE_TYPE_LABELS, SCHEDULE_STATE_LABELS } from "./exercise";
import {
  BreachAssessmentDrawer,
  CloseIncidentDrawer,
  IncidentFormDrawer,
  IncidentSettingsDrawer,
  SingleFactDialogs,
  TimelineEntryDrawer,
  type SingleFactAction,
} from "./forms";
import { NextReportFact } from "./reporting/ReportClock";
import { reportIsDueFirst } from "./reporting/words";
import IncidentFollowUps from "./IncidentFollowUps";
import IncidentPeek from "./IncidentPeek";
import { incidentListTabs, isListMode, listTabRoute } from "./listTabs";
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
  type IncidentSort,
} from "./types";
import { PageUnavailable } from "../routes/ViewUnavailable";

type ActiveDrawer =
  | { kind: "create"; defaultExercise: boolean }
  | { kind: "settings" }
  | { kind: "edit"; incident: IncidentDetail }
  | { kind: "timeline"; incident: IncidentDetail }
  | { kind: "breach"; incident: IncidentDetail }
  | { kind: "close"; incidentId: string; incident: IncidentDetail | null };

/** Bulk Reassign owner on the Incidents list; closed incidents keep their owner. */
const incidentOwnerBatch: OwnerBatchRegister<OwnerBatchOutcome<"unchanged" | "closed">> = {
  noun: { get one() { return translate("incidentNoun"); }, get many() { return translate("incidentsNoun"); } },
  requestPrefix: "incident-owner",
  describe: (count) => translate("chooseIncidentOwner", { count, total: formatCount(count) }),
  reassign: reassignIncidentOwners,
};

type IncidentsRegisterProps = {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
};

/** Incidents: the lists of live incidents and exercises, and the follow-up items of every closing review. */
export default function IncidentsRegister(props: IncidentsRegisterProps) {
  const showsFollowUps = parseIncidentsRegisterRoute(props.search).mode === "follow-ups"
    && meets(props.access, MANAGE_INCIDENTS_REQUIRES);
  return showsFollowUps ? <IncidentFollowUps {...props} /> : <IncidentsList {...props} />;
}

function IncidentsList({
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
  const { t } = useTranslation("incidents-actions-registers");
  // The Follow-ups list of a member who may not read it falls back to the incidents.
  const route = useMemo(() => {
    const parsed = parseIncidentsRegisterRoute(search);
    return parsed.mode === "follow-ups" ? { ...parsed, mode: "incidents" as const } : parsed;
  }, [search]);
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
  const groups = usePageGroups(access, "incidents", {
    rows: incidents, keyOf: route.grouped ? (row) => row.severity : undefined, peekId: route.peekId,
  });
  const shown = visibleProperties(route, route.grouped ? "severity" : undefined);
  const queryClient = useQueryClient();
  const isAutoHeight = useIsAutoHeightViewport();
  const tableRef = useRef<HTMLTableElement>(null);
  const ownerBatch = useOwnerBatchSelection<IncidentSummary>({
    access,
    rows: groups.visible,
    getLabel: (incident) => incident.title,
    canReassign: reachesSection(access, "reassignIncidentOwners"),
    register: incidentOwnerBatch,
    toolbarLabel: t("bulkIncidentActions"),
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
  const peekIndex = route.peekId ? groups.visible.findIndex((item) => item.id === route.peekId) : -1;
  const previousIncident = peekIndex > 0 ? groups.visible[peekIndex - 1] : undefined;
  const nextIncident = peekIndex >= 0 && peekIndex < groups.visible.length - 1 ? groups.visible[peekIndex + 1] : undefined;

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
        label: t("openFullRecord"),
        onClick: () => {
          onNavigateSearch(buildIncidentDetailSearch(incident.id, "timeline", returnQuery), { replace: false });
        },
      },
    ];
    if (!canManage) return items;
    if (incident.state !== "closed") {
      items.push(
        { id: "owner", label: t("changeOwner"), onClick: () => setSingleFact({ action: "owner", incident }) },
        { id: "severity", label: t("changeSeverity"), onClick: () => setSingleFact({ action: "severity", incident }) },
      );
    }
    items.push(
      {
        id: "state",
        label: incident.state === "closed" ? t("reopenIncident") : t("changeStatus"),
        onClick: () => setSingleFact({ action: "state", incident }),
      },
      { id: "engagement", label: t("pinToEngagement"), onClick: () => setSingleFact({ action: "engagement", incident }) },
    );
    if (incident.state !== "closed") {
      items.push(
        { type: "divider" },
        {
          id: "close",
          label: t("closeIncident"),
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
  const scheduled = (page?.exerciseSchedule ?? []).filter((item) => item.state !== "not_scheduled");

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
  // What the end slot says: the next report to an authority and a breach's clock, the one due first on top, or whether a closed exercise is approved.
  const endFact = (incident: IncidentSummary) => {
    const breach = isBreachKind(incident.kind)
      ? (incident.breach ? <BreachClockFact breach={incident.breach} /> : t("notABreach"))
      : undefined;
    if (incident.nextReport) {
      const report = <NextReportFact next={incident.nextReport} />;
      if (!incident.breach) return report;
      return reportIsDueFirst(incident.nextReport, incident.breach) ? <TightStack>{report}{breach}</TightStack> : <TightStack>{breach}{report}</TightStack>;
    }
    if (breach) return breach;
    if (!incident.isExercise || incident.state !== "closed") return undefined;
    return incident.exerciseApproved ? t("approvedStatus") : t("waitingForApproval");
  };

  const endLabel = isExercises ? t("endProperty") : t("reporting.tab");
  const hasEndFact = incidents.some((incident) => Boolean(endFact(incident)));

  const columns: TableColumn<IncidentSummary>[] = [{
    key: "incident",
    header: isExercises ? t("exercise") : t("incident"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (incident) => (
      <RowSummary
        title={titleLink(incident)}
        status={<IncidentStateText state={incident.state} />}
        meta={(
          <InlineFacts
            items={[
              shown("reference") && <MachineText key="reference" as="span" type="supporting">{incident.reference}</MachineText>,
              shown("type") && incident.exerciseType ? EXERCISE_TYPE_LABELS[incident.exerciseType] : false,
              shown("owner") && personFact(incident.owner, [], incident.ownerActive ? undefined : false),
              shown("severity") && <IncidentSeverityMark key="severity" severity={incident.severity} settings={page?.settings} />,
            ]}
          />
        )}
        date={shown("end") && endFact(incident)}
        columns={([
          { key: "reference", size: "short", content: <MachineText as="span" type="supporting">{incident.reference}</MachineText> },
          ...(isExercises
            ? [{ key: "type", size: "text" as const, content: incident.exerciseType ? EXERCISE_TYPE_LABELS[incident.exerciseType] : undefined }]
            : []),
          { key: "severity", size: "rating", content: <IncidentSeverityMark severity={incident.severity} settings={page?.settings} /> },
          { key: "owner", size: "person", content: <PersonCell person={incident.owner} label={personFact(incident.owner, [], incident.ownerActive ? undefined : false)} /> },
          // A place for the end fact only while a row of the list has one, so the title keeps the room.
          ...(hasEndFact ? [{ key: "end", size: "deadline" as const, content: endFact(incident) }] : []),
        ] satisfies RowColumn[]).filter(({ key }) => shown(key))}
        menu={(
          <MoreMenu
            label={t("moreActionsForRecord", { title: incident.title })}
            alignment="end"
            items={rowMenuItems(incident)}
          />
        )}
      />
    ),
  }];

  const currentPageNumber = sorted ? route.page : route.before ? Math.max(cursorTrail.cursors.length, 1) + 1 : 1;
  const pastFirstPage = sorted ? route.page > 1 : route.before !== null;
  const hasMore = sorted ? (page?.hasMore ?? false) : (page?.nextBefore ?? null) !== null;
  const filtered = hasActiveIncidentFilters(route);
  const pastDeadlineCount = page && !isExercises && !filtered ? page.summary.breachesPastDeadline : 0;
  // The count is a plain number; "of" appears only when this page holds part of what matches. A breach past its
  // 72-hour deadline is counted across every page, in ink, when there is one.
  const countText = page
    ? page.total > incidents.length
      ? (isExercises ? t("ofExercise", { count: page.total, length: formatCount(incidents.length), total: formatCount(page.total) }) : t("ofIncident", { count: page.total, length: formatCount(incidents.length), total: formatCount(page.total) }))
      : (isExercises ? t("exerciseCount", { count: page.total, total: formatCount(page.total) }) : t("incidentCount", { count: page.total, total: formatCount(page.total) }))
    : undefined;
  const countFacts = countText && pastDeadlineCount > 0
    ? (
      <Text type="supporting" color="secondary" role="status" hasTabularNumbers>
        <InlineFacts
          items={[
            countText,
            <Text key="past-deadline" type="supporting" color="primary">{t("pastThe72HourDeadline", { pastDeadlineCount: formatCount(pastDeadlineCount) })}</Text>,
          ]}
        />
      </Text>
    )
    : countText;
  const modeTotal = page
    ? (isExercises ? page.summary.exerciseCount : page.summary.totalIncidents)
    : 0;
  const showFilters = Boolean(page && (filtered || sorted || pastFirstPage || modeTotal > 0 || incidents.length > 0));
  const searchLabel = isExercises ? t("searchExercises") : t("searchIncidents");

  const kindOptions = INCIDENT_KINDS.map((value) => ({ value, get label() { return INCIDENT_KIND_LABELS[value]; } }));
  const severityOptions = INCIDENT_SEVERITIES.map((value) => ({
    value,
    label: severityLabel(value, page?.settings),
  }));
  const stateOptions = INCIDENT_STATES.map((value) => ({ value, get label() { return INCIDENT_STATE_LABELS[value]; } }));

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
        <InfoDrawer title={t("closeIncident")} isOpen onClose={() => setDrawer(null)}>
          {detailQuery.notFound ? (
            <PeekNotFound title={t("incidentNotFound")} description={t("itMayNotExistOrItMay")} />
          ) : detailQuery.isError ? (
            <PageFailure
              kind="load"
              title={t("couldNotLoadIncident")}
              onRetry={detailQuery.retry}
            />
          ) : (
            <PeekSkeleton label={t("loadingIncident")} />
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
    return withRegisterLocale(
      <Page type="register" title={t("incidents")} overlays={drawer !== null ? overlays : undefined}>
        <PageUnavailable />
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
        label={t("kind")}
        isLabelHidden
        placeholder={t("kind")}
        hasClear
        value={route.kinds}
        options={kindOptions}
        onChange={(values) => updateFilters({ kinds: values as IncidentKind[] })}
      />
      <MultiSelector
        label={t("severity")}
        isLabelHidden
        placeholder={t("severity")}
        hasClear
        value={route.severities}
        options={severityOptions}
        onChange={(values) => updateFilters({ severities: values as IncidentSeverity[] })}
      />
      <MultiSelector
        label={t("status")}
        isLabelHidden
        placeholder={t("status")}
        hasClear
        value={route.states}
        options={stateOptions}
        onChange={(values) => updateFilters({ states: values as IncidentState[] })}
      />
    </>
  );

  const activeFacetCount = route.kinds.length + route.severities.length + route.states.length;
  const filterBarLabel = isExercises ? t("filterExercises") : t("filterIncidents");
  const changeSort = (sort: IncidentSort) => updateFilters({ sort });
  const sortHeaders = {
    facts: shown("severity") ? [{
      key: "severity",
      ...sortHeader(route.sort, changeSort, t("severity"), "severity_asc", "severity_desc"),
    }] : [],
  };
  const factHeaders = [...([
    { key: "reference", label: t("reference") },
    ...(isExercises ? [{ key: "type" as const, label: t("exerciseProperty") }] : []),
    { key: "severity", label: t("severity") },
    { key: "owner", label: t("owner") },
    ...(hasEndFact ? [{ key: "end" as const, label: endLabel }] : []),
  ] as const).filter(({ key }) => shown(key)), { key: "status", label: t("status") }];
  const sortControl = (
    <SortMenu
      settings={{
        display: route,
        groupLabel: t("severity"),
        pageOnly: true,
        properties: {
          reference: t("reference"),
          owner: t("owner"),
          ...(!route.grouped ? { severity: t("severity") } : {}),
          ...(isExercises ? { type: t("exerciseProperty") } : {}),
          end: endLabel,
        },
        onDisplayChange: (display) => updateRoute(display, { replace: true, settled: true }),
      }}
      options={INCIDENT_SORT_OPTIONS}
      value={route.sort}
      onChange={changeSort}
    />
  );
  const filterBar = showFilters ? (
    <FilterBar committedSearch={route.search} overflowLabels={overflowLabels}
      label={filterBarLabel}
      count={narrow && countText ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : countFacts}
      endContent={sortControl}
    >
      {searchInput}
      {narrow ? (
        <NarrowFilters activeCount={activeFacetCount} label={overflowLabels.more} triggerLabel={activeFacetCount ? overflowLabels.trigger(activeFacetCount) : t("filterButton")}>
          {facetSelectors}
        </NarrowFilters>
      ) : facetSelectors}
    </FilterBar>
  ) : undefined;

  // Live incidents and exercises are the tabs row; the list's search, filters and count sit at its right end
  // (tabs.md, toolbar.md).
  const selectMode = (value: string) => {
    if (!isListMode(value)) return;
    if (value === "follow-ups") {
      onNavigateSearch(buildIncidentsRegisterSearch(listTabRoute(route, value)), { replace: true, settled: true });
      return;
    }
    updateFilters({ mode: value, peekId: null });
  };
  const listTabs = page ? (
    <ViewTabs
      label={t("incidentLists")}
      tabs={incidentListTabs(route, canManage)}
      currentId={route.mode}
      onSelect={selectMode}
      end={filterBar}
    />
  ) : undefined;
  // While incidents are selected, their toolbar takes the place of the lists row (DESIGN.md 4.3, bulk actions).
  const registerToolbar = listTabs || (!isAutoHeight && ownerBatch.selectionToolbar) ? (
    <SelectionToolbarSlot filterBar={listTabs} selectionToolbar={!isAutoHeight ? ownerBatch.selectionToolbar : undefined} />
  ) : undefined;

  return withRegisterLocale(
    <Page
      type="register"
      title={t("incidents")}
      primaryAction={canManage ? (
        <Button
          data-create-action="true" data-command-id="create-incident"
          id="record-incident"
          icon={<Icon icon="oc:add" />}
          label={isExercises ? t("recordExercise") : t("recordIncident")}
          variant="primary"
          onClick={() => setDrawer({ kind: "create", defaultExercise: isExercises })}
        />
      ) : undefined}
      secondaryActions={canManage ? (
        <PageHeaderMenu
          label={t("moreIncidentActions")}
          items={[
            {
              id: isExercises ? "record-incident" : "record-exercise",
              label: isExercises ? t("recordIncident") : t("recordExercise"),
              onClick: () => setDrawer({ kind: "create", defaultExercise: !isExercises }),
            },
            {
              id: "settings",
              label: t("incidentSettings"),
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
              title={t("incidentsCouldNotBeRefreshed")}
              description={list.loadedAt ? undefined : t("showingTheLastLoadedList")}
              loadedAt={list.loadedAt || undefined}
              onRetry={list.retry}
            />
          ) : (
            <PageFailure
              kind="load"
              title={t("incidentsCouldNotBeLoaded")}
              onRetry={list.retry}
            />
          )
        )}

        {isExercises && scheduled.length > 0 && (
          <TileGrid maxColumns={3} aria-label={t("exerciseSchedule")}>
            {scheduled.map((item) => (
              <StatTile
                key={item.exerciseType}
                label={EXERCISE_TYPE_LABELS[item.exerciseType]}
                value={SCHEDULE_STATE_LABELS[item.state]}
                facts={[
                  item.dueOn
                    ? <Trans key="due" ns="incidents-actions-registers" i18nKey="nextDueOn" components={{ date: <DateText value={item.dueOn} /> }} />
                    : t("noClosedExerciseYet"),
                  t("everyMonths", { count: item.intervalMonths ?? 0, total: formatCount(item.intervalMonths ?? 0) }),
                ]}
              />
            ))}
          </TileGrid>
        )}

        {page && incidents.length > 0 ? (
          <>
          <GroupedRegister
            groups={groups}
            groupLabel={(row) => severityLabel(row.severity, page.settings)}
            selectAll={ownerBatch.selectAll}
            kind="records"
            tableRef={tableRef}
            aria-label={isExercises ? t("exercises") : t("incidents")}
            aria-busy={list.isFetching}
            data={incidents}
            idKey="id"
            columns={columns}
            factHeaders={factHeaders}
            sortHeaders={sortHeaders}
            isOneColumnList
            plugins={ownerBatch.plugins}
            recentlySavedRowId={recentlySavedRowId}
            onRecentlySavedEnd={clearSaved}
            pagination={(pastFirstPage || hasMore) ? (
              <Pager
                label={t("incidentPages")}
                page={currentPageNumber}
                pageSize={REGISTER_PAGE_SIZE}
                itemCount={incidents.length}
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
            title={isExercises ? t("noExercisesOnThisPage") : t("noIncidentsOnThisPage")}
            description={t("theListChangedSinceThisPageWas")}
            actions={
              <Button
                label={t("goToTheFirstPage")}
                variant="secondary"
                onClick={() => updateRoute({ before: null, page: 1 }, { replace: true, settled: true })}
              />
            }
          />
        ) : page && filtered ? (
          <EmptyState
            isCompact
            headingLevel={2}
            title={isExercises ? t("noExercisesMatch") : t("noIncidentsMatch")}
            description={t("changeOrClearTheFiltersToSee")}
            actions={<Button label={t("clearFilters")} variant="secondary" onClick={clearFilters} />}
          />
        ) : page && (
          <OcEmptyState variant="first-use" headingLevel={2}
            hint={isExercises
              ? (canManage
                ? t("recordATabletopDrillOrRecoveryExercise")
                : t("exercisesSharedThroughYourAuditEngagementsAppear"))
              : (canManage
                ? t("startARecordToLogResponseTimelines")
                : t("incidentsSharedThroughYourAuditEngagementsAppear"))}
            action={canManage ? (
              <Button
                data-create-action="true" data-command-id="create-incident"
                label={isExercises ? t("recordExercise") : t("recordIncident")}
                variant="secondary"
                onClick={() => setDrawer({ kind: "create", defaultExercise: isExercises })}
              />
            ) : undefined}>
            {isExercises ? t("noExercisesRecordedYet") : t("noIncidentsRecordedYet")}
          </OcEmptyState>
        )}
        {page && filtered && !list.isFetching && !list.isError && (
          <FilterFooter total={modeTotal} matching={page.total} onClear={page.total ? clearFilters : undefined} />
        )}
      </ContentStack>
    </Page>
  );
}
