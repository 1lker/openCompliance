import { type DateInputProps } from "@astryxdesign/core/DateInput";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { useMemo, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useMemberPeople } from "../people/useMemberPeople";
import { useIsNarrow } from "../ui/breakpoints";
import { DateField } from "../ui/DateField";
import { formatDate } from "../ui/format";
import {
  ContentStack,
  FilterBar,
  InlineRow,
  ItemLines,
  Page,
  Region,
  RegisterTable,
} from "../ui/layout";
import type { PersonRecord } from "../ui/Person";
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
} from "./eventLabels";
import {
  ACTIVITY_RECORD_TYPES,
  activityHref,
  activityRecordTypeLabel,
  buildActivityViewSearch,
  countSecondaryActivityFilters,
  DEFAULT_ACTIVITY_FILTERS,
  hasActiveActivityFilters,
  isActivityRecordType,
  parseActivitySearch,
  recordTypeSupportsRecordId,
  type ActivityFilters,
  type ActivityReadFilter,
} from "./filters";
import type { ActivityEvent } from "./transport";
import {
  useActivityActors,
  useActivityRecordChoices,
  useWorkspaceActivity,
} from "./useWorkspaceActivity";

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

function toDateFieldValue(iso: string | null): DateInputProps["value"] {
  return iso && ISO_DATE.test(iso) ? (iso as DateInputProps["value"]) : undefined;
}

function fromDateFieldValue(value: DateInputProps["value"]): string | null {
  return typeof value === "string" && ISO_DATE.test(value) ? value : null;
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
      <Link
        href={peekHref}
        aria-current={isSelected ? "true" : undefined}
        onClick={(ev) => {
          if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey || ev.button !== 0) return;
          ev.preventDefault();
          onOpenPeek();
        }}
      >
        <Text weight="semibold">{actionLabel(event)}</Text>
      </Link>
      <InlineRow>
        {renderActivityActor(event, renderPerson)}
        <Tooltip content={event.recordedAt}>
          <Text type="supporting" color="secondary" hasTabularNumbers>
            <CheckTimestamp value={event.recordedAt} />
          </Text>
        </Tooltip>
      </InlineRow>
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
  onNavigateSearch?: (search: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const [exportOpen, setExportOpen] = useState(false);
  const [actorMenuOpen, setActorMenuOpen] = useState(false);
  const [eventTypeMenuOpen, setEventTypeMenuOpen] = useState(false);
  const [localSearch, setLocalSearch] = useState<string | null>(null);
  const activeSearch = onNavigateSearch ? search : (localSearch ?? search);
  const parsed = useMemo(() => parseActivitySearch(activeSearch, ALL_ACTIVITY_EVENT_KINDS), [activeSearch]);
  const queryFilters = useMemo<Omit<ActivityFilters, "peekId">>(() => ({
    q: parsed.q,
    actors: parsed.actors,
    recordType: parsed.recordType,
    recordId: parsed.recordId,
    kinds: parsed.kinds,
    from: parsed.from,
    to: parsed.to,
    reads: parsed.reads,
  }), [parsed.actors, parsed.from, parsed.kinds, parsed.q, parsed.reads, parsed.recordId, parsed.recordType, parsed.to]);

  const activity = useWorkspaceActivity(access, queryFilters, onAccessChange);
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
  const recordChoices = useActivityRecordChoices(access, parsed.recordType, parsed.recordId, events);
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
  const selectedRecordLabel = useMemo(
    () => (parsed.recordId
      ? (recordChoices.choices.find((choice) => choice.value === parsed.recordId)?.label ?? parsed.recordId)
      : null),
    [parsed.recordId, recordChoices.choices],
  );

  function commitFilters(next: ActivityFilters, replace = true) {
    const nextSearch = buildActivityViewSearch(next);
    if (onNavigateSearch) {
      onNavigateSearch(nextSearch, { replace });
    } else {
      setLocalSearch(nextSearch);
    }
  }

  function updateFilters(patch: Partial<ActivityFilters>, replace = true) {
    const merged: ActivityFilters = { ...parsed, ...patch };
    if ("recordType" in patch && patch.recordType !== parsed.recordType && !("recordId" in patch)) {
      merged.recordId = null;
    }
    if (merged.from && merged.to && merged.from > merged.to) {
      if ("from" in patch) merged.to = merged.from;
      else if ("to" in patch) merged.from = merged.to;
    }
    commitFilters(merged, replace);
  }

  function clearFilters() {
    commitFilters({ ...DEFAULT_ACTIVITY_FILTERS }, true);
  }

  if (activity.unavailable) {
    return (
      <Page type="register">
        <Banner
          status="warning"
          role="alert"
          title={<Heading level={2}>Activity unavailable</Heading>}
          description="Could not confirm access to activity in this workspace."
          endContent={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }

  const retryButton = (
    <Button
      label="Retry"
      variant="secondary"
      isLoading={activity.isFetching && activity.failure !== null}
      onClick={activity.retry}
    />
  );

  if (!activity.data) {
    return activity.failure ? (
      <Page type="register">
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load activity</Heading>}
          endContent={retryButton}
        />
      </Page>
    ) : (
      <WorkspacePending view="activity" />
    );
  }

  const filtered = hasActiveActivityFilters(queryFilters);
  const secondaryCount = countSecondaryActivityFilters(queryFilters);
  const showRecordPicker = recordTypeSupportsRecordId(parsed.recordType);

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
      {showRecordPicker && (
        <Selector
          label="Record"
          isLabelHidden
          placeholder={recordChoices.isLoading ? "Loading records" : `All ${activityRecordTypeLabel(parsed.recordType!).toLowerCase()}s`}
          hasClear
          isOptional
          value={parsed.recordId}
          options={recordChoices.choices}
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
      <DateField
        label="From (UTC)"
        isLabelHidden
        placeholder="From (UTC)"
        value={toDateFieldValue(parsed.from)}
        onChange={(value) => updateFilters({ from: fromDateFieldValue(value), peekId: null })}
      />
      <DateField
        label="To (UTC)"
        isLabelHidden
        placeholder="To (UTC)"
        value={toDateFieldValue(parsed.to)}
        onChange={(value) => updateFilters({ to: fromDateFieldValue(value), peekId: null })}
      />
      {filtered && (
        <Button label="Clear filters" variant="ghost" onClick={clearFilters} />
      )}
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
      value={parsed.q}
      onChange={(value) => updateFilters({ q: value.slice(0, 160), peekId: null })}
    />
  );

  const toolbar = (
    <FilterBar
      label="Filter activity"
      count={countEventsText(events.length, activity.hasMore)}
    >
      {readsControl}
      {searchInput}
      {narrow ? (
        <Collapsible
          defaultIsOpen={secondaryCount > 0}
          trigger={(
            <Text as="span" type="label">
              {secondaryCount > 0 ? `Filters (${secondaryCount})` : "Filters"}
            </Text>
          )}
        >
          <FilterBar>
            {secondaryFilterControls}
          </FilterBar>
        </Collapsible>
      ) : secondaryFilterControls}
    </FilterBar>
  );

  const exportButton = (
    <Button
      label="Export"
      variant="secondary"
      onClick={() => setExportOpen(true)}
    />
  );

  const peekIndex = parsed.peekId ? events.findIndex((item) => item.id === parsed.peekId) : -1;
  const peekEvent = peekIndex >= 0 ? events[peekIndex]! : null;

  const openPeek = (eventId: string, replace = false) => {
    commitFilters({ ...parsed, peekId: eventId }, replace);
  };

  const columns: TableColumn<ActivityEvent>[] = [
    {
      key: "time",
      header: "Time",
      width: proportional(2),
      renderCell: (event) => (
        <Tooltip content={event.recordedAt}>
          <Text hasTabularNumbers>
            <CheckTimestamp value={event.recordedAt} />
          </Text>
        </Tooltip>
      ),
    },
    {
      key: "actor",
      header: "Actor",
      width: proportional(3),
      renderCell: (event) => renderActivityActor(event, renderPerson),
    },
    {
      key: "action",
      header: "Action",
      width: proportional(3),
      renderCell: (event) => (
        <Link
          href={activityHref({ ...parsed, peekId: event.id })}
          aria-current={parsed.peekId === event.id ? "true" : undefined}
          onClick={(ev) => {
            if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey || ev.button !== 0) return;
            ev.preventDefault();
            openPeek(event.id, false);
          }}
        >
          <Text weight="semibold">{actionLabel(event)}</Text>
        </Link>
      ),
    },
    {
      key: "record",
      header: "Record",
      width: proportional(4),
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
          onOpenPeek={() => openPeek(event.id, false)}
          renderPerson={renderPerson}
          selfMemberId={access.memberId}
        />
      ),
    },
  ];

  const pagingDisabled = !activity.settled || (activity.failure !== null && activity.isFetching);
  const showPagination = activity.page > 1 || activity.hasMore;
  const pagination = showPagination ? (
    <Pagination
      variant="none"
      page={activity.page}
      hasMore={activity.hasMore}
      onChange={activity.goTo}
      isDisabled={pagingDisabled}
      label="Activity pages"
    />
  ) : undefined;

  const notice = activity.failure ? (
    <Banner
      status="error"
      role="alert"
      title={(
        <Heading level={2}>
          {activity.page > 1 ? "Could not load older activity" : "Could not refresh activity"}
        </Heading>
      )}
      description={activity.loadedAt
        ? <>Showing events loaded <CheckTimestamp value={new Date(activity.loadedAt).toISOString()} />.</>
        : "Showing the last loaded page."}
      endContent={retryButton}
    />
  ) : undefined;

  const activeFilterSummaryParts: string[] = [];
  if (parsed.reads === "only") activeFilterSummaryParts.push("viewed events only");
  if (parsed.reads === "include") activeFilterSummaryParts.push("all events including views");
  if (parsed.actors.length > 0) {
    activeFilterSummaryParts.push(`actor: ${parsed.actors.map((id) => actorLabelMap.get(id) ?? id).join(", ")}`);
  }
  if (parsed.recordType) {
    activeFilterSummaryParts.push(
      parsed.recordId
        ? `${activityRecordTypeLabel(parsed.recordType).toLowerCase()}: ${selectedRecordLabel ?? parsed.recordId}`
        : `record type: ${activityRecordTypeLabel(parsed.recordType)}`,
    );
  }
  if (parsed.kinds.length > 0) {
    activeFilterSummaryParts.push(`event type: ${parsed.kinds.map(eventKindLabel).join(", ")}`);
  }
  if (parsed.from || parsed.to) {
    activeFilterSummaryParts.push(
      parsed.from && parsed.to
        ? `${parsed.from} to ${parsed.to} UTC`
        : parsed.from
          ? `from ${parsed.from} UTC`
          : `until ${parsed.to} UTC`,
    );
  }
  if (parsed.q.trim() !== "") activeFilterSummaryParts.push(`matching "${parsed.q.trim()}"`);

  const dayGroups = groupEventsByUtcDay(events);

  const overlays = (
    <>
      <ActivityEventPeek
        event={peekEvent}
        onClose={() => commitFilters({ ...parsed, peekId: null }, true)}
        onPrevious={peekIndex > 0 ? () => openPeek(events[peekIndex - 1]!.id, true) : undefined}
        onNext={peekIndex >= 0 && peekIndex < events.length - 1 ? () => openPeek(events[peekIndex + 1]!.id, true) : undefined}
        renderPerson={renderPerson}
        onFilterActor={(actorId) => updateFilters({ actors: [actorId], peekId: null })}
        onFilterRecord={(recordType, recordId) => updateFilters({ recordType, recordId, peekId: null })}
      />
      <ActivityExportDialog
        isOpen={exportOpen}
        filters={queryFilters}
        actorLabels={actorLabelMap}
        recordLabel={selectedRecordLabel}
        onClose={() => setExportOpen(false)}
        onAccessChange={onAccessChange}
      />
    </>
  );

  if (events.length === 0 && activity.page === 1 && !activity.failure) {
    return (
      <Page type="register" secondaryActions={exportButton} toolbar={toolbar} overlays={overlays}>
        <EmptyState
          title={filtered ? "No matching activity" : "No activity yet"}
          description={filtered
            ? `No recorded events match ${activeFilterSummaryParts.join(" · ")}.`
            : "Recorded workspace changes will appear here. Switch to Viewed or All to inspect read events."}
          headingLevel={2}
          actions={filtered ? <Button label="Clear filters" variant="secondary" onClick={clearFilters} /> : undefined}
        />
      </Page>
    );
  }

  return (
    <Page type="register" secondaryActions={exportButton} toolbar={toolbar} notice={notice} overlays={overlays}>
      <ContentStack as="section" aria-label="Recorded workspace activity">
        {events.length === 0 ? (
          <>
            <EmptyState
              isCompact
              title={activity.page === 1 ? "No matching activity" : "No older activity on this page"}
              description={activity.page === 1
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
                key={group.isoDay}
                level={2}
                title={group.label}
                meta={group.events.length === 1 ? "1 event" : `${group.events.length} events`}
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
    </Page>
  );
}
