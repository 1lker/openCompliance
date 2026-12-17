import { Trans, useTranslation } from "react-i18next";
import { type DateInputProps } from "@astryxdesign/core/DateInput";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useMemberPeople } from "../people/useMemberPeople";
import type { ApiError } from "../shared/apiError";
import { SEARCH_DEBOUNCE_MS, TITLE_MAX } from "../shared/limits";
import { useIsNarrow } from "../ui/breakpoints";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { protoVariant } from "../ui/proto";
import { formatCount, formatDate, translate } from "../i18n/incidents-actions-registers";
import { viewerDay } from "../ui/format";
import {
  ContentStack,
  CursorPagination,
  FilterBar,
  InlineRow,
  ItemLines,
  NarrowFilters,
  Page,
  PageFailure,
  Region,
  RegisterTable,
} from "../ui/layout";
import { Person, type PersonRecord } from "../ui/Person";
import { WorkspacePending } from "../WorkspaceFeedback";
import { CheckTimestamp } from "../WorkspaceOverview";
import { ActivityEventPeek } from "./ActivityEventPeek";
import { ActivityExportDialog } from "./ActivityExportDialog";
import { ActivityRecordDetails, type InlinePersonRenderer } from "./ActivityRecordCell";
import { ActivityRecordFilter, useActivityRecordFilter } from "./ActivityRecordFilter";
import {
  actionLabel,
  activityEventTypeOptions,
  ALL_ACTIVITY_EVENT_KINDS,
  eventActor,
  eventKindLabel,
  isSystemActor,
  systemActorLabel,
} from "./eventLabels";
import {
  ACTIVITY_RECORD_TYPES,
  activityFilterScopeKey,
  activityHref,
  buildActivityViewSearch,
  countSecondaryActivityFilters,
  DEFAULT_ACTIVITY_FILTERS,
  hasActiveActivityFilters,
  isActivityRecordType,
  isActivityUtcDate,
  parseActivitySearch,
  recordTypeSupportsRecordPicker,
  type ActivityFilters,
  type ActivityQueryFilters,
  type ActivityReadFilter,
} from "./filters";
import type { ActivityEvent } from "./transport";
import { canReadRecordChoices, useActivityActors, useWorkspaceActivity } from "./useWorkspaceActivity";
import { PageUnavailable } from "../routes/ViewUnavailable";

type NavigateOptions = {
  replace?: boolean;
  settled?: boolean;
  back?: boolean;
  unwindPeek?: boolean;
};

function toDateFieldValue(iso: string | null): DateInputProps["value"] {
  return iso && isActivityUtcDate(iso) ? (iso as DateInputProps["value"]) : undefined;
}

function fromDateFieldValue(value: DateInputProps["value"]): string | null {
  return typeof value === "string" && isActivityUtcDate(value) ? value : null;
}

type DayGroup = {
  isoDay: string;
  label: string;
  events: ActivityEvent[];
};

function groupEventsByDay(events: readonly ActivityEvent[]): DayGroup[] {
  const groups: DayGroup[] = [];
  for (const event of events) {
    const isoDay = viewerDay(event.recordedAt);
    const current = groups.at(-1);
    if (current && current.isoDay === isoDay) {
      current.events.push(event);
    } else {
      groups.push({ isoDay, label: formatDate(event.recordedAt), events: [event] });
    }
  }
  return groups;
}

function countEventsText(count: number): string {
  return translate("activityCount", { count, total: formatCount(count) });
}

function renderActivityActor(
  event: ActivityEvent,
  renderPerson: InlinePersonRenderer,
) {
  const actor = eventActor(event);
  if (isSystemActor(actor)) {
    return <Text color="secondary">{translate("system")}</Text>;
  }
  return renderPerson(actor);
}

/** The event's action, in the row's ink with no underline; the whole row opens the same peek. */
function ActivityActionLink({
  event,
  href,
  isSelected,
  onOpenPeek,
}: {
  event: ActivityEvent;
  href: string;
  isSelected: boolean;
  onOpenPeek: () => void;
}) {
  return (
    <Link
      href={href}
      color="inherit"
      aria-current={isSelected ? "true" : undefined}
      onClick={(ev) => {
        if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey || ev.button !== 0) return;
        ev.preventDefault();
        onOpenPeek();
      }}
    >
      {actionLabel(event)}
    </Link>
  );
}

/** Who did it and when, as one muted line: at the row's end, or under the action in a stacked row. The full timestamp stays on hover. */
function ActivityWhoAndWhen({
  event,
  renderPerson,
  atRowEnd = false,
}: {
  event: ActivityEvent;
  renderPerson: InlinePersonRenderer;
  atRowEnd?: boolean;
}) {
  return (
    <InlineRow justify={atRowEnd ? "end" : "start"}>
      {renderActivityActor(event, renderPerson)}
      <Text type="supporting" color="secondary" hasTabularNumbers>
        <DateText value={event.recordedAt} timeOnly showsRecordedValue />
        </Text>
    </InlineRow>
  );
}

function NarrowActivityRow({
  event,
  peekHref,
  isSelected,
  onOpenPeek,
  renderPerson,
  selfMemberId,
}: {
  event: ActivityEvent;
  peekHref: string;
  isSelected: boolean;
  onOpenPeek: () => void;
  renderPerson: InlinePersonRenderer;
  selfMemberId: string;
}) {
  return (
    <ItemLines>
      <ActivityActionLink
        event={event}
        href={peekHref}
        isSelected={isSelected}
        onOpenPeek={onOpenPeek}
      />
      <ActivityWhoAndWhen event={event} renderPerson={renderPerson} />
      <ActivityRecordDetails
        event={event}
        renderPerson={renderPerson}
        selfMemberId={selfMemberId}
        compact
      />
    </ItemLines>
  );
}

/**
 * DESIGN.md pattern 17 (Activity log): newest-first server-paged register of workspace events
 * grouped by the viewer's day. Each event is one row with no header row over it: the action, which opens the
 * event peek, over the record it concerns (links to records or shows when removed), and who did it
 * and when at the row's end, with the full timestamp on hover. Rows stack below 640 px. URL-synced
 * filters (reads hidden by default), and filtered CSV/JSON export.
 */
export default function WorkspaceActivity({
  access,
  search = "",
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search?: string;
  onNavigateSearch?: (search: string, options?: NavigateOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t, i18n } = useTranslation("incidents-actions-registers");
  const narrow = useIsNarrow();
  const [exportOpen, setExportOpen] = useState(false);
  const [actorMenuOpen, setActorMenuOpen] = useState(false);
  const [eventTypeMenuOpen, setEventTypeMenuOpen] = useState(false);
  const [localSearch, setLocalSearch] = useState<string | null>(null);
  const activeSearch = onNavigateSearch ? search : (localSearch ?? search);
  const parsed = useMemo(() => parseActivitySearch(activeSearch, ALL_ACTIVITY_EVENT_KINDS), [activeSearch]);
  const queryFilters = useMemo<ActivityQueryFilters>(() => ({
    q: parsed.q,
    actors: parsed.actors,
    recordType: parsed.recordType,
    recordId: parsed.recordId,
    kinds: parsed.kinds,
    from: parsed.from,
    to: parsed.to,
    reads: parsed.reads,
  }), [parsed.actors, parsed.from, parsed.kinds, parsed.q, parsed.reads, parsed.recordId, parsed.recordType, parsed.to]);

  const filterScope = useMemo(() => activityFilterScopeKey(queryFilters), [queryFilters]);
  const [cursorTrail, setCursorTrail] = useState<{ scope: string; trail: Array<string | null> }>(() => ({
    scope: filterScope,
    trail: parsed.before ? [null, parsed.before] : [null],
  }));
  const effectiveTrail = useMemo<Array<string | null>>(() => {
    if (parsed.before === null) return [null];
    if (cursorTrail.scope === filterScope && cursorTrail.trail.includes(parsed.before)) {
      return cursorTrail.trail;
    }
    return [null, parsed.before];
  }, [cursorTrail, filterScope, parsed.before]);
  const page = parsed.before === null ? 1 : effectiveTrail.indexOf(parsed.before) + 1;

  const [searchDraft, setSearchDraft] = useState(parsed.q);
  const lastCommittedQRef = useRef(parsed.q.trim());
  const debounceTimerRef = useRef<number | null>(null);
  const parsedRef = useRef(parsed);
  parsedRef.current = parsed;
  const onNavigateSearchRef = useRef(onNavigateSearch);
  onNavigateSearchRef.current = onNavigateSearch;

  const cancelPendingSearch = useCallback(() => {
    if (debounceTimerRef.current !== null) {
      window.clearTimeout(debounceTimerRef.current);
      debounceTimerRef.current = null;
    }
  }, []);

  useEffect(() => () => {
    cancelPendingSearch();
  }, [cancelPendingSearch]);

  useEffect(() => {
    const trimmed = parsed.q.trim();
    if (trimmed !== lastCommittedQRef.current) {
      cancelPendingSearch();
      lastCommittedQRef.current = trimmed;
      setSearchDraft(parsed.q);
    }
  }, [cancelPendingSearch, parsed.q]);

  const commitFilters = useCallback((next: ActivityFilters, options: NavigateOptions = { replace: true, settled: true }) => {
    const nextSearch = buildActivityViewSearch(next);
    if (onNavigateSearchRef.current) {
      onNavigateSearchRef.current(nextSearch, options);
    } else {
      setLocalSearch(nextSearch);
    }
  }, []);

  const commitSearch = useCallback((draft: string) => {
    const trimmed = draft.replace(/\0/g, "").trim().slice(0, TITLE_MAX);
    lastCommittedQRef.current = trimmed;
    const current = parsedRef.current;
    if (trimmed === current.q.trim()) return;
    commitFilters({ ...current, q: trimmed, before: null, peekId: null }, { replace: true, settled: true });
  }, [commitFilters]);

  const handleSearchChange = useCallback((value: string) => {
    const next = value.replace(/\0/g, "").slice(0, TITLE_MAX);
    setSearchDraft(next);
    cancelPendingSearch();
    if (next.trim() === "") {
      commitSearch(next);
      return;
    }
    debounceTimerRef.current = window.setTimeout(() => {
      debounceTimerRef.current = null;
      commitSearch(next);
    }, SEARCH_DEBOUNCE_MS);
  }, [cancelPendingSearch, commitSearch]);

  const activity = useWorkspaceActivity(access, queryFilters, parsed.before);
  const people = useMemberPeople(access);
  // Keep roster lookup for ID-only events and localize the signed-in member marker.
  const renderPerson: InlinePersonRenderer = (member: PersonRecord | string, relationship = "") =>
    typeof member !== "string" && member.id === access.memberId
      ? <Person person={member} markers={[relationship, t("you")]} inline />
      : people(member, relationship);

  const events = useMemo(() => activity.data?.events ?? [], [activity.data]);
  const actorChoices = useActivityActors(access, events, parsed.actors, Boolean(activity.data));
  const actorLabelMap = useMemo(
    () => new Map(actorChoices.map((choice) => [choice.value, choice.label])),
    [actorChoices],
  );
  const recordFilter = useActivityRecordFilter({
    access,
    recordType: parsed.recordType,
    recordId: parsed.recordId,
    events,
    enabled: Boolean(activity.data),
    onAccessChange,
  });
  const visibleActorOptions = useMemo(
    () => (actorMenuOpen
      ? actorChoices
      : actorChoices.filter((choice) => parsed.actors.includes(choice.value))),
    [actorChoices, actorMenuOpen, parsed.actors],
  );
  const eventTypes = useMemo(() => activityEventTypeOptions(i18n.language), [i18n.language]);
  const visibleEventTypeOptions = useMemo(
    () => eventTypeMenuOpen ? eventTypes : eventTypes.filter((option) => parsed.kinds.includes(option.value)),
    [eventTypeMenuOpen, eventTypes, parsed.kinds],
  );

  function updateFilters(
    patch: Partial<ActivityFilters>,
    options: NavigateOptions = { replace: true, settled: true },
  ) {
    cancelPendingSearch();
    const merged: ActivityFilters = {
      ...parsed,
      ...patch,
      before: "before" in patch ? (patch.before ?? null) : null,
      peekId: "peekId" in patch ? (patch.peekId ?? null) : null,
    };
    if (!("q" in patch)) {
      const trimmedDraft = searchDraft.replace(/\0/g, "").trim().slice(0, TITLE_MAX);
      if (trimmedDraft !== parsed.q.trim()) {
        merged.q = trimmedDraft;
        lastCommittedQRef.current = trimmedDraft;
      }
    } else {
      lastCommittedQRef.current = merged.q.replace(/\0/g, "").trim().slice(0, TITLE_MAX);
    }
    if ("recordType" in patch && patch.recordType !== parsed.recordType && !("recordId" in patch)) {
      merged.recordId = null;
    }
    if (merged.from && merged.to && merged.from > merged.to) {
      if ("from" in patch) merged.to = merged.from;
      else if ("to" in patch) merged.from = merged.to;
    }
    commitFilters(merged, options);
  }

  function clearFilters() {
    cancelPendingSearch();
    lastCommittedQRef.current = "";
    setSearchDraft("");
    setCursorTrail({ scope: "", trail: [null] });
    commitFilters({ ...DEFAULT_ACTIVITY_FILTERS }, { replace: true, settled: true });
  }

  function goToPage(targetPage: number) {
    if (!activity.settled || targetPage < 1 || targetPage === page) return;
    cancelPendingSearch();
    if (targetPage > page) {
      if (activity.failure !== null || activity.nextBefore === null) return;
      const nextTrail = [...effectiveTrail.slice(0, page), activity.nextBefore];
      setCursorTrail({ scope: filterScope, trail: nextTrail });
      // Each page is its own history entry, so Back returns to the page before.
      commitFilters({ ...parsed, before: activity.nextBefore, peekId: null }, { replace: false, settled: true });
      return;
    }
    const targetCursor = effectiveTrail[targetPage - 1] ?? null;
    setCursorTrail({ scope: filterScope, trail: effectiveTrail.slice(0, targetPage) });
    commitFilters({ ...parsed, before: targetCursor, peekId: null }, { replace: false, settled: true });
  }

  if (activity.unavailable) {
    return (
      <Page type="register">
        <PageUnavailable
          onRecheck={() => {
            if (parsed.before !== null || parsed.peekId !== null) {
              commitFilters({ ...parsed, before: null, peekId: null }, { replace: true, settled: true });
            }
          }}
        />
      </Page>
    );
  }

  if (!activity.data && !activity.failure) {
    return <WorkspacePending view="activity" />;
  }

  const filtered = hasActiveActivityFilters(queryFilters);
  // On a phone the read-events switch sits inside the Filters disclosure, so a changed switch counts as an active filter.
  const narrowFilterCount = countSecondaryActivityFilters(queryFilters) + (parsed.reads === "exclude" ? 0 : 1);
  const showRecordPicker = parsed.recordType !== null
    && recordTypeSupportsRecordPicker(parsed.recordType)
    && canReadRecordChoices(access, parsed.recordType);
  const recordFilterFailure = showRecordPicker ? recordFilter.failure : null;

  const dateRangeControls = (
    <>
      <DateField
        label={t("activityFrom")}
        isLabelHidden
        placeholder={t("activityFrom")}
        hasClear
        value={toDateFieldValue(parsed.from)}
        onChange={(value) => updateFilters({ from: fromDateFieldValue(value), peekId: null })}
      />
      <DateField
        label={t("activityTo")}
        isLabelHidden
        placeholder={t("activityTo")}
        hasClear
        value={toDateFieldValue(parsed.to)}
        onChange={(value) => updateFilters({ to: fromDateFieldValue(value), peekId: null })}
      />
    </>
  );

  const secondaryFilterControls = (
    <>
      <MultiSelector
        label={t("actor")}
        isLabelHidden
        placeholder={t("actor")}
        hasClear
        hasSearch
        searchPlaceholder={t("searchActors")}
        value={parsed.actors}
        options={visibleActorOptions}
        onOpenChange={setActorMenuOpen}
        onChange={(values) => updateFilters({ actors: values, peekId: null })}
      />
      <Selector
        label={t("activityRecordType")}
        isLabelHidden
        placeholder={t("record")}
        hasClear
        isOptional
        value={parsed.recordType}
        options={ACTIVITY_RECORD_TYPES.map((entry) => ({ value: entry.value, label: t(`activityRecords.${entry.value}.label`) }))}
        onChange={(value) => updateFilters({
          recordType: value && isActivityRecordType(value) ? value : null,
          recordId: null,
          peekId: null,
        })}
      />
      {showRecordPicker && parsed.recordType !== null && (
        <ActivityRecordFilter
          isLabelHidden
          recordType={parsed.recordType}
          filter={recordFilter}
          onChange={(recordId) => updateFilters({ recordId, peekId: null })}
        />
      )}
      <MultiSelector
        label={t("activityEventType")}
        isLabelHidden
        placeholder={t("allEventTypes")}
        hasClear
        hasSearch
        searchPlaceholder={t("searchEventTypes")}
        value={parsed.kinds}
        options={visibleEventTypeOptions}
        onOpenChange={setEventTypeMenuOpen}
        onChange={(values) => updateFilters({ kinds: values, peekId: null })}
      />
      {narrow ? dateRangeControls : <InlineRow>{dateRangeControls}</InlineRow>}
    </>
  );

  const readsControl = (
    <SegmentedControl
      label={t("activityReads")}
      value={parsed.reads}
      onChange={(value) => {
        const next: ActivityReadFilter = value === "include" || value === "only" ? value : "exclude";
        updateFilters({ reads: next, peekId: null });
      }}
    >
      <SegmentedControlItem value="exclude" label={t("activityChanges")} />
      <SegmentedControlItem value="include" label={t("all")} />
      <SegmentedControlItem value="only" label={t("activityViewed")} />
    </SegmentedControl>
  );

  const searchInput = (
    <TextInput
      label={t("searchActivity")}
      isLabelHidden
      type="search"
      enterKeyHint="search"
      startIcon="search"
      placeholder={t("searchActivity")}
      hasClear
      value={searchDraft}
      onChange={handleSearchChange}
      onKeyDown={(ev) => {
        if (ev.key === "Enter") {
          ev.preventDefault();
          cancelPendingSearch();
          commitSearch(searchDraft);
        }
      }}
    />
  );

  const showFilteredEmpty = Boolean(
    activity.data && filtered && events.length === 0 && page === 1 && !activity.failure,
  );

  const toolbar = (
    <FilterBar
      label={t("filterActivity")}
      count={activity.data ? countEventsText(events.length) : undefined}
    >
      {searchInput}
      {narrow ? (
        <NarrowFilters activeCount={narrowFilterCount}>
{readsControl}
            {secondaryFilterControls}
</NarrowFilters>
      ) : (
        <>
          {secondaryFilterControls}
          {readsControl}
        </>
      )}
      {filtered && !showFilteredEmpty && (
        <Button label={t("clearFilters")} variant="ghost" icon={<Icon icon="close" />} onClick={clearFilters} />
      )}
    </FilterBar>
  );

  const exportDisabledReason = !activity.data
    ? t("loadForExport")
    : !activity.failure && activity.settled && page === 1 && events.length === 0
      ? t("noEventsForExport")
      : undefined;

  const exportButton = (
    <Button
      label={t("exportAction")}
      variant="secondary"
      isDisabled={Boolean(exportDisabledReason)}
      tooltip={exportDisabledReason}
      onClick={() => {
        if (debounceTimerRef.current !== null) {
          cancelPendingSearch();
          commitSearch(searchDraft);
        }
        setExportOpen(true);
      }}
    />
  );

  const peekIndex = parsed.peekId ? events.findIndex((item) => item.id === parsed.peekId) : -1;
  const peekEvent = peekIndex >= 0 ? (events[peekIndex] ?? null) : null;
  const previousPeekEvent = peekIndex > 0 ? events[peekIndex - 1] : undefined;
  const nextPeekEvent = peekIndex >= 0 && peekIndex < events.length - 1 ? events[peekIndex + 1] : undefined;

  const openPeek = (eventId: string, replace = parsed.peekId !== null) => {
    cancelPendingSearch();
    commitFilters({ ...parsed, peekId: eventId }, { replace, settled: true });
  };

  // One sentence row per event: the action over the record it concerns, with who did it and when at the row's end.
  const proto = protoVariant("oc-proto-activity");
  const columns: TableColumn<ActivityEvent>[] = proto === "a" || proto === "b" ? [
    ...(proto === "b" ? [{
      key: "time",
      header: t("activityWhoWhen"),
      width: pixel(72),
      renderCell: (event: ActivityEvent) => <Text type="supporting" color="secondary" hasTabularNumbers><DateText value={event.recordedAt} timeOnly showsRecordedValue /></Text>,
    }] : []),
    {
      key: "event",
      header: t("activity"),
      width: proportional(5, { minWidth: 0 }),
      renderCell: (event: ActivityEvent) => (
        <InlineRow>
          <ActivityActionLink
            event={event}
            href={activityHref({ ...parsed, peekId: event.id })}
            isSelected={parsed.peekId === event.id}
            onOpenPeek={() => openPeek(event.id)}
          />
          <ActivityRecordDetails event={event} renderPerson={renderPerson} empty={null} />
        </InlineRow>
      ),
    },
    {
      key: "actor",
      header: t("activityWhoWhen"),
      width: proportional(2, { minWidth: 0 }),
      align: "end" as const,
      renderCell: (event: ActivityEvent) => proto === "b"
        ? <InlineRow justify="end">{renderActivityActor(event, renderPerson)}</InlineRow>
        : <ActivityWhoAndWhen event={event} renderPerson={renderPerson} atRowEnd />,
    },
  ] : [
    {
      key: "event",
      header: t("activity"),
      width: proportional(5, { minWidth: 0 }),
      renderCell: (event) => (
        <ItemLines
          lead={(
            <ActivityActionLink
              event={event}
              href={activityHref({ ...parsed, peekId: event.id })}
              isSelected={parsed.peekId === event.id}
              onOpenPeek={() => openPeek(event.id)}
            />
          )}
        >
          <ActivityRecordDetails event={event} renderPerson={renderPerson} empty={<Text color="secondary">{t("activityWorkspace")}</Text>} />
        </ItemLines>
      ),
    },
    {
      key: "actor",
      header: t("activityWhoWhen"),
      width: proportional(2, { minWidth: 0 }),
      align: "end",
      renderCell: (event) => <ActivityWhoAndWhen event={event} renderPerson={renderPerson} atRowEnd />,
    },
  ];

  const narrowColumns: TableColumn<ActivityEvent>[] = [
    {
      key: "event",
      header: t("activity"),
      width: proportional(1),
      renderCell: (event) => (
        <NarrowActivityRow
          event={event}
          peekHref={activityHref({ ...parsed, peekId: event.id })}
          isSelected={parsed.peekId === event.id}
          onOpenPeek={() => openPeek(event.id)}
          renderPerson={renderPerson}
          selfMemberId={access.memberId}
        />
      ),
    },
  ];

  // Next is already disabled on error because `activity.hasMore` comes solely from settled non-error data;
  // keeping Pagination enabled once settled lets users step back to earlier pages after a page-2+ error.
  const pagingDisabled = !activity.settled;
  const showPagination = page > 1 || activity.hasMore;
  const pagination = showPagination ? (
    <CursorPagination
      page={page}
      hasMore={activity.hasMore}
      onChange={goToPage}
      isDisabled={pagingDisabled}
      label={t("activityPages")}
    />
  ) : undefined;

  const notice = activity.failure ? (
    <PageFailure
      kind="load"
      headingLevel={2}
      title={activity.data && page > 1 ? t("activityOlderFailure") : t("activityLoadFailure")}
      description={!activity.data
        ? t("activityRetry")
        : activity.loadedAt
          ? <Trans ns="incidents-actions-registers" i18nKey="activityLoadedAt" components={{ time: <CheckTimestamp value={new Date(activity.loadedAt).toISOString()} /> }} />
          : t("activityLastPage")}
      isRetrying={activity.isFetching && activity.failure !== null}
      onRetry={activity.retry}
    />
  ) : recordFilterFailure !== null && parsed.recordType !== null ? (
    <PageFailure
      kind="refresh"
      title={recordFilterFailure === "list"
        ? t("activityRecordListFailure", { records: t(`activityRecords.${parsed.recordType}.plural`) })
        : t("activityRecordNameFailure", { record: t(`activityRecords.${parsed.recordType}.singular`) })}
      description={recordFilterFailure === "list"
        ? t("activityRecordUnavailable")
        : t("activityRecordStillFiltered")}
      isRetrying={recordFilter.isRetrying}
      onRetry={recordFilter.retry}
    />
  ) : undefined;

  const activeFilterSummaryParts: string[] = [];
  if (parsed.reads === "only") activeFilterSummaryParts.push(t("activityViewedOnly"));
  if (parsed.reads === "include") activeFilterSummaryParts.push(t("activityAllEvents"));
  if (parsed.actors.length > 0) {
    activeFilterSummaryParts.push(
      t("activityActorSummary", { actors: parsed.actors.map((id) => actorLabelMap.get(id) ?? systemActorLabel(id) ?? t("unknownMember")).join(", ") }),
    );
  }
  if (parsed.recordType) {
    activeFilterSummaryParts.push(
      parsed.recordId
        ? t("activityRecordValue", { record: t(`activityRecords.${parsed.recordType}.singular`), name: recordFilter.selectedLabel ?? parsed.recordId })
        : t("activityRecordSummary", { type: t(`activityRecords.${parsed.recordType}.label`) }),
    );
  }
  if (parsed.kinds.length > 0) {
    activeFilterSummaryParts.push(t("activityEventSummary", { types: parsed.kinds.map(eventKindLabel).join(", ") }));
  }
  if (parsed.from && parsed.to) {
    activeFilterSummaryParts.push(t("activityRange", { start: formatDate(parsed.from), end: formatDate(parsed.to) }));
  } else if (parsed.from) {
    activeFilterSummaryParts.push(t("activityStart", { date: formatDate(parsed.from) }));
  } else if (parsed.to) {
    activeFilterSummaryParts.push(t("activityEnd", { date: formatDate(parsed.to) }));
  }
  const trimmedSearch = parsed.q.trim();
  if (trimmedSearch !== "") activeFilterSummaryParts.push(t("activityQuery", { query: trimmedSearch }));

  const dayGroups = groupEventsByDay(events);

  const overlays = (
    <>
      <ActivityEventPeek
        peekId={parsed.peekId}
        event={peekEvent}
        isSettled={activity.settled && Boolean(activity.data) && activity.failure === null}
        onClose={() => {
          cancelPendingSearch();
          commitFilters({ ...parsed, peekId: null }, { unwindPeek: true, settled: true });
        }}
        onPrevious={previousPeekEvent ? () => openPeek(previousPeekEvent.id, true) : undefined}
        onNext={nextPeekEvent ? () => openPeek(nextPeekEvent.id, true) : undefined}
        renderPerson={renderPerson}
        onFilterActor={(actorId) => updateFilters(
          { actors: [actorId], before: null, peekId: null },
          { unwindPeek: true, settled: true },
        )}
        onFilterRecord={(recordType, recordId) => updateFilters(
          { recordType, recordId, before: null, peekId: null },
          { unwindPeek: true, settled: true },
        )}
      />
      <ActivityExportDialog
        isOpen={exportOpen}
        filters={queryFilters}
        actorLabels={actorLabelMap}
        recordLabel={recordFilter.selectedLabel}
        disabledReason={exportDisabledReason}
        onClose={() => setExportOpen(false)}
        onAccessChange={onAccessChange}
      />
    </>
  );

  return (
    <Page
      type="register"
      secondaryActions={exportButton}
      toolbar={toolbar}
      notice={notice}
      overlays={overlays}
      isBusy={!activity.settled}
    >
      {activity.data && (
        events.length === 0 && page === 1 && !activity.failure ? (
          <EmptyState
            title={filtered ? t("activityNoMatches") : t("activityNone")}
            description={filtered
              ? trimmedSearch !== "" && activeFilterSummaryParts.length === 1
                ? t("activityNoQueryResults", { query: trimmedSearch })
                : t("activityNoFilterResults", { filters: activeFilterSummaryParts.join(" · ") })
              : t("activityEmptyHint")}
            headingLevel={2}
            actions={filtered ? <Button label={t("clearFilters")} variant="secondary" onClick={clearFilters} /> : undefined}
          />
        ) : (
          <ContentStack as="section" aria-label={t("activityRecorded")}>
            {events.length === 0 ? (
              <>
                <EmptyState
                  isCompact
                  title={page === 1 ? t("activityNoMatches") : t("activityNoOlder")}
                  description={page === 1
                    ? t("activityAdjustFilters")
                    : t("activityPreviousPage")}
                  headingLevel={2}
                />
                {pagination}
              </>
            ) : (
              <>
                {dayGroups.map((group, index) => (
                  <Region
                    key={`${group.isoDay}-${index}`}
                    level={2}
                    title={group.label}
                    meta={dayGroups.length > 1
                      ? t("activityDayCount", { count: group.events.length, total: formatCount(group.events.length) })
                      : undefined}
                  >
                    <RegisterTable
                      kind="log"
                      aria-label={dayGroups.length === 1 ? t("activityEvents") : t("activityEventsOn", { date: group.label })}
                      aria-busy={!activity.settled}
                      data={group.events}
                      idKey="id"
                      columns={columns}
                      narrowColumns={narrowColumns}
                      isOneColumnList
                      verticalAlign="top"
                      pagination={index === dayGroups.length - 1 ? pagination : undefined}
                    />
                  </Region>
                ))}
              </>
            )}
          </ContentStack>
        )
      )}
    </Page>
  );
}
