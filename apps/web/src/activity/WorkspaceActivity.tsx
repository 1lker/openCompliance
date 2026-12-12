import { type DateInputProps } from "@astryxdesign/core/DateInput";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useMemberPeople } from "../people/useMemberPeople";
import { isAuthError, type ApiError } from "../shared/apiError";
import { SEARCH_DEBOUNCE_MS, TITLE_MAX } from "../shared/limits";
import { useIsNarrow } from "../ui/breakpoints";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import {
  ContentStack,
  FilterBar,
  InlineRow,
  ItemLines,
  Page,
  PageFailure,
  Region,
  RegisterTable,
} from "../ui/layout";
import { UNKNOWN_MEMBER_LABEL, type PersonRecord } from "../ui/Person";
import { WorkspacePending } from "../WorkspaceFeedback";
import { CheckTimestamp } from "../WorkspaceOverview";
import { ActivityEventPeek } from "./ActivityEventPeek";
import { ActivityExportDialog } from "./ActivityExportDialog";
import { ActivityRecordDetails, type InlinePersonRenderer } from "./ActivityRecordCell";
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
  activityRecordTypeLabel,
  activityRecordTypePlural,
  activityRecordTypeSingular,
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
import { ActivityScopeError, type ActivityEvent } from "./transport";
import {
  canReadRecordChoices,
  useActivityActors,
  useActivityRecordChoices,
  useWorkspaceActivity,
} from "./useWorkspaceActivity";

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

function groupEventsByUtcDay(events: readonly ActivityEvent[]): DayGroup[] {
  const groups: DayGroup[] = [];
  for (const event of events) {
    const isoDay = event.recordedAt.slice(0, 10);
    const current = groups.at(-1);
    if (current && current.isoDay === isoDay) {
      current.events.push(event);
    } else {
      groups.push({ isoDay, label: formatDate(event.recordedAt), events: [event] });
    }
  }
  return groups;
}

function countEventsText(count: number, hasMore: boolean): string {
  if (count === 0) return "0 events";
  const noun = count === 1 ? "event" : "events";
  return hasMore ? `Showing ${count} ${noun} · newest first` : `${count} ${noun} · newest first`;
}

function renderActivityActor(
  event: ActivityEvent,
  renderPerson: InlinePersonRenderer,
) {
  const actor = eventActor(event);
  if (isSystemActor(actor)) {
    return <Text color="secondary">System</Text>;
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

/** Who did it and when, as one muted line under the action. The full timestamp stays on hover. */
function ActivityWhoAndWhen({
  event,
  renderPerson,
}: {
  event: ActivityEvent;
  renderPerson: InlinePersonRenderer;
}) {
  return (
    <InlineRow>
      {renderActivityActor(event, renderPerson)}
      <Tooltip content={event.recordedAt}>
        <Text type="supporting" color="secondary" hasTabularNumbers>
          <DateText value={event.recordedAt} timeOnly />
        </Text>
      </Tooltip>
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
 * grouped by UTC day, with Time (full timestamp on hover), Actor, Action (opens event peek),
 * and Record (links to records or shows when removed) columns at 768 px and 1440 px, stacked rows
 * below 640 px, URL-synced filters (reads hidden by default), and filtered CSV/JSON export.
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
  // Passing a defined (empty) relationship keeps Person inline so avatar, name and "You" sit on one line.
  const renderPerson: InlinePersonRenderer = (member: PersonRecord | string, relationship = "") =>
    people(member, relationship);

  const events = useMemo(() => activity.data?.events ?? [], [activity.data]);
  const actorChoices = useActivityActors(access, events, parsed.actors, Boolean(activity.data));
  const actorLabelMap = useMemo(
    () => new Map(actorChoices.map((choice) => [choice.value, choice.label])),
    [actorChoices],
  );
  const recordChoices = useActivityRecordChoices(
    access,
    parsed.recordType,
    parsed.recordId,
    events,
    actorChoices,
    Boolean(activity.data),
  );
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;
  useLayoutEffect(() => {
    if (recordChoices.isScopeError) {
      onAccessChangeRef.current();
    }
  }, [recordChoices.isScopeError]);
  const visibleActorOptions = useMemo(
    () => (actorMenuOpen
      ? actorChoices
      : actorChoices.filter((choice) => parsed.actors.includes(choice.value))),
    [actorChoices, actorMenuOpen, parsed.actors],
  );
  const visibleEventTypeOptions = useMemo(
    () => (eventTypeMenuOpen
      ? activityEventTypeOptions.map((option) => ({ value: option.value, label: option.label }))
      : activityEventTypeOptions
          .filter((option) => parsed.kinds.includes(option.value))
          .map((option) => ({ value: option.value, label: option.label }))),
    [eventTypeMenuOpen, parsed.kinds],
  );
  const selectedRecordLabel = useMemo(() => {
    if (!parsed.recordId) return null;
    const matched = recordChoices.choices.find((choice) => choice.value === parsed.recordId)?.label;
    if (matched) return matched;
    if (parsed.recordType === "member") {
      return parsed.recordId === "system" ? "System" : UNKNOWN_MEMBER_LABEL;
    }
    return parsed.recordId;
  }, [parsed.recordId, parsed.recordType, recordChoices.choices]);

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
      commitFilters({ ...parsed, before: activity.nextBefore, peekId: null }, { replace: true, settled: true });
      return;
    }
    const targetCursor = effectiveTrail[targetPage - 1] ?? null;
    setCursorTrail({ scope: filterScope, trail: effectiveTrail.slice(0, targetPage) });
    commitFilters({ ...parsed, before: targetCursor, peekId: null }, { replace: true, settled: true });
  }

  if (activity.unavailable) {
    return (
      <Page type="register">
        <PageFailure
          kind="denied"
          headingLevel={2}
          title="Activity unavailable"
          description="Could not confirm access to activity in this workspace."
          action={(
            <Button
              label="Recheck access"
              variant="secondary"
              onClick={() => {
                if (parsed.before !== null || parsed.peekId !== null) {
                  commitFilters({ ...parsed, before: null, peekId: null }, { replace: true, settled: true });
                }
                onAccessChange();
              }}
            />
          )}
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
  const recordChoicesFailure = showRecordPicker
    && recordChoices.isError
    && !recordChoices.isScopeError
    && !(recordChoices.error instanceof ActivityScopeError)
    && !isAuthError(recordChoices.error);

  const dateRangeControls = (
    <>
      <DateField
        label="From (UTC)"
        isLabelHidden
        placeholder="From (UTC)"
        hasClear
        value={toDateFieldValue(parsed.from)}
        onChange={(value) => updateFilters({ from: fromDateFieldValue(value), peekId: null })}
      />
      <DateField
        label="To (UTC)"
        isLabelHidden
        placeholder="To (UTC)"
        hasClear
        value={toDateFieldValue(parsed.to)}
        onChange={(value) => updateFilters({ to: fromDateFieldValue(value), peekId: null })}
      />
    </>
  );

  const secondaryFilterControls = (
    <>
      <MultiSelector
        label="Actor"
        isLabelHidden
        placeholder="All actors"
        hasClear
        hasSearch
        searchPlaceholder="Search actors"
        value={parsed.actors}
        options={visibleActorOptions}
        onOpenChange={setActorMenuOpen}
        onChange={(values) => updateFilters({ actors: values, peekId: null })}
      />
      <Selector
        label="Record type"
        isLabelHidden
        placeholder="All records"
        hasClear
        isOptional
        value={parsed.recordType}
        options={ACTIVITY_RECORD_TYPES.map((entry) => ({ value: entry.value, label: entry.label }))}
        onChange={(value) => updateFilters({
          recordType: value && isActivityRecordType(value) ? value : null,
          recordId: null,
          peekId: null,
        })}
      />
      {showRecordPicker && parsed.recordType !== null && (
        <Selector
          label="Record"
          isLabelHidden
          placeholder={recordChoices.isLoading
            ? "Loading records"
            : `All ${activityRecordTypePlural(parsed.recordType)}`}
          hasClear
          isOptional
          value={parsed.recordId}
          options={recordChoices.choices}
          status={recordChoicesFailure
            ? { type: "error", message: `Could not load ${activityRecordTypePlural(parsed.recordType)}.` }
            : undefined}
          onChange={(value) => updateFilters({ recordId: value ?? null, peekId: null })}
        />
      )}
      <MultiSelector
        label="Event type"
        isLabelHidden
        placeholder="All event types"
        hasClear
        hasSearch
        searchPlaceholder="Search event types"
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
      label="Read events"
      value={parsed.reads}
      onChange={(value) => {
        const next: ActivityReadFilter = value === "include" || value === "only" ? value : "exclude";
        updateFilters({ reads: next, peekId: null });
      }}
    >
      <SegmentedControlItem value="exclude" label="Changes" />
      <SegmentedControlItem value="include" label="All" />
      <SegmentedControlItem value="only" label="Viewed" />
    </SegmentedControl>
  );

  const searchInput = (
    <TextInput
      label="Search activity"
      isLabelHidden
      type="search"
      enterKeyHint="search"
      startIcon="search"
      placeholder="Search activity"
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
      label="Filter activity"
      count={activity.data ? countEventsText(events.length, activity.hasMore) : undefined}
    >
      {searchInput}
      {narrow ? (
        <Collapsible
          defaultIsOpen={false}
          trigger={(
            <Text as="span" type="label">
              {narrowFilterCount > 0 ? `Filters (${narrowFilterCount})` : "Filters"}
            </Text>
          )}
        >
          <FilterBar>
            {readsControl}
            {secondaryFilterControls}
          </FilterBar>
        </Collapsible>
      ) : (
        <>
          {secondaryFilterControls}
          {readsControl}
        </>
      )}
      {filtered && !showFilteredEmpty && (
        <Button label="Clear filters" variant="ghost" onClick={clearFilters} />
      )}
    </FilterBar>
  );

  const exportDisabledReason = !activity.data
    ? "Activity must load before exporting."
    : !activity.failure && activity.settled && page === 1 && events.length === 0
      ? "No matching events to export."
      : undefined;

  const requestExport = () => {
    if (debounceTimerRef.current !== null) {
      cancelPendingSearch();
      commitSearch(searchDraft);
    }
    setExportOpen(true);
  };

  const exportAction = narrow ? (
    <MoreMenu
      label="More actions"
      alignment="end"
      items={[{ label: "Export", isDisabled: Boolean(exportDisabledReason), onClick: requestExport }]}
    />
  ) : (
    <Button
      label="Export"
      variant="secondary"
      isDisabled={Boolean(exportDisabledReason)}
      tooltip={exportDisabledReason}
      onClick={requestExport}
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

  const columns: TableColumn<ActivityEvent>[] = [
    {
      key: "event",
      header: "Activity",
      width: proportional(2, { minWidth: 0 }),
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
          supporting={<ActivityWhoAndWhen event={event} renderPerson={renderPerson} />}
        />
      ),
    },
    {
      key: "record",
      header: "Record",
      width: proportional(3, { minWidth: 0 }),
      renderCell: (event) => (
        <ActivityRecordDetails
          event={event}
          renderPerson={renderPerson}
          empty={<Text color="secondary">Workspace</Text>}
        />
      ),
    },
  ];

  const narrowColumns: TableColumn<ActivityEvent>[] = [
    {
      key: "event",
      header: "Activity",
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
    <Pagination
      variant="none"
      page={page}
      hasMore={activity.hasMore}
      onChange={goToPage}
      isDisabled={pagingDisabled}
      label="Activity pages"
    />
  ) : undefined;

  const notice = activity.failure ? (
    <PageFailure
      kind="load"
      headingLevel={2}
      title={activity.data && page > 1 ? "Could not load older activity" : "Could not load activity"}
      description={!activity.data
        ? "Recorded workspace activity could not be loaded. Try again."
        : activity.loadedAt
          ? <>Showing events loaded <CheckTimestamp value={new Date(activity.loadedAt).toISOString()} />.</>
          : "Showing the last loaded page."}
      isRetrying={activity.isFetching && activity.failure !== null}
      onRetry={activity.retry}
    />
  ) : recordChoicesFailure && parsed.recordType !== null ? (
    <PageFailure
      kind="refresh"
      title={`Could not load all ${activityRecordTypePlural(parsed.recordType)}`}
      description="Showing only records seen on this page. Try loading the full list again."
      isRetrying={recordChoices.isFetching}
      onRetry={recordChoices.retry}
    />
  ) : undefined;

  const activeFilterSummaryParts: string[] = [];
  if (parsed.reads === "only") activeFilterSummaryParts.push("viewed events only");
  if (parsed.reads === "include") activeFilterSummaryParts.push("all events including views");
  if (parsed.actors.length > 0) {
    activeFilterSummaryParts.push(
      `actor: ${parsed.actors.map((id) => actorLabelMap.get(id) ?? systemActorLabel(id) ?? UNKNOWN_MEMBER_LABEL).join(", ")}`,
    );
  }
  if (parsed.recordType) {
    activeFilterSummaryParts.push(
      parsed.recordId
        ? `${activityRecordTypeSingular(parsed.recordType)}: ${selectedRecordLabel ?? parsed.recordId}`
        : `record type: ${activityRecordTypeLabel(parsed.recordType)}`,
    );
  }
  if (parsed.kinds.length > 0) {
    activeFilterSummaryParts.push(`event type: ${parsed.kinds.map(eventKindLabel).join(", ")}`);
  }
  if (parsed.from && parsed.to) {
    activeFilterSummaryParts.push(`${formatDate(parsed.from)} to ${formatDate(parsed.to)} UTC`);
  } else if (parsed.from) {
    activeFilterSummaryParts.push(`from ${formatDate(parsed.from)} UTC`);
  } else if (parsed.to) {
    activeFilterSummaryParts.push(`until ${formatDate(parsed.to)} UTC`);
  }
  const trimmedSearch = parsed.q.trim();
  if (trimmedSearch !== "") activeFilterSummaryParts.push(`search "${trimmedSearch}"`);

  const dayGroups = groupEventsByUtcDay(events);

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
        recordLabel={selectedRecordLabel}
        disabledReason={exportDisabledReason}
        onClose={() => setExportOpen(false)}
        onAccessChange={onAccessChange}
      />
    </>
  );

  return (
    <Page
      type="register"
      secondaryActions={exportAction}
      toolbar={toolbar}
      notice={notice}
      overlays={overlays}
      isBusy={!activity.settled}
    >
      {activity.data && (
        events.length === 0 && page === 1 && !activity.failure ? (
          <EmptyState
            title={filtered ? "No matching activity" : "No activity yet"}
            description={filtered
              ? trimmedSearch !== "" && activeFilterSummaryParts.length === 1
                ? `No recorded events match "${trimmedSearch}".`
                : `No recorded events match these filters (${activeFilterSummaryParts.join(" · ")}).`
              : "Recorded workspace changes will appear here. Switch to Viewed or All to inspect read events."}
            headingLevel={2}
            actions={filtered ? <Button label="Clear filters" variant="secondary" onClick={clearFilters} /> : undefined}
          />
        ) : (
          <ContentStack as="section" aria-label="Recorded workspace activity">
            {events.length === 0 ? (
              <>
                <EmptyState
                  isCompact
                  title={page === 1 ? "No matching activity" : "No older activity on this page"}
                  description={page === 1
                    ? "Clear or adjust your filters to see recorded events."
                    : "Return to the previous page to see newer events."}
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
                      ? group.events.length === 1 ? "1 event" : `${group.events.length} events`
                      : undefined}
                  >
                    <RegisterTable
                      kind="log"
                      aria-label={dayGroups.length === 1 ? "Activity events" : `Activity events on ${group.label}`}
                      aria-busy={!activity.settled}
                      data={group.events}
                      idKey="id"
                      columns={columns}
                      narrowColumns={narrowColumns}
                      verticalAlign="middle"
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
