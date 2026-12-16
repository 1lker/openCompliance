import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { useState } from "react";
import { Person } from "../ui/Person";
import ManagerDialog from "./ManagerDialog";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  ContentStack,
  EmptyState,
  Facts,
  FilterBar,
  FilterSelector,
  FoldedRows,
  InlineFacts,
  NarrowFilters,
  PageFailure,
  RecordPages,
  RegisterTable,
  RowSummary,
  TokenList,
} from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { StatusMark } from "../ui/status/StatusMark";
import { Token } from "@astryxdesign/core/Token";
import { DeviceStandingMark, deviceName, osText } from "./DeviceList";
import { deviceKey } from "./devicesTransport";
import { devicesPageQuery, peoplePageQuery } from "./queries";
import { isPeopleStatus, peopleHref, type PeopleRoute } from "./route";
import { PEOPLE_SECTIONS, type PeopleSection, type PersonTaskCounts, type RegisterPerson } from "./transport";
import { ActionLink } from "../ui/layout/ActionLink";

const FIRST_PAGE = { page: 1, peek: null } as const;

const STATUS_OPTIONS = [
  { value: "active", label: "Active" },
  { value: "left", label: "Left" },
  { value: "all", label: "Active and left" },
];

const SHOW_OPTIONS = [
  { value: "everyone", label: "Everyone" },
  { value: "overdue", label: "Something overdue" },
];

/** Each section's name, and whether it opens on arrival: what needs a decision is open, the rest folded. */
const SECTIONS: Record<PeopleSection, { label: string; open: boolean }> = {
  overdue: { label: "Overdue", open: true },
  inProgress: { label: "In progress", open: true },
  complete: { label: "Complete", open: false },
  nothingAssigned: { label: "Nothing assigned", open: false },
  excluded: { label: "Excluded", open: false },
  left: { label: "Left", open: false },
};

export const sourceLabels: Record<RegisterPerson["source"], string> = {
  member: "Workspace member",
  hr_roster: "HR roster",
  manual: "Added by hand",
};

const roleLabels: Record<NonNullable<RegisterPerson["memberRole"]>, string> = {
  operator: "Operator",
  reviewer: "Auditor",
  tester: "Tester",
  participant: "Participant",
};

/** `3 of 4 policies`, or null when nothing was asked of them. */
function countsText(counts: PersonTaskCounts, noun: "policy" | "training"): string | null {
  if (counts.assigned === 0) return null;
  const plural = noun === "policy" ? "policies" : "trainings";
  return `${counts.done} of ${counts.assigned} ${counts.assigned === 1 ? noun : plural}`;
}

/** A row's end fact for one kind of task: what is overdue when anything is (`1 training overdue`), else the progress. */
function askedText(counts: PersonTaskCounts, noun: "policy" | "training"): string | null {
  if (counts.overdue === 0) return countsText(counts, noun);
  const plural = noun === "policy" ? "policies" : "trainings";
  return `${counts.overdue} ${counts.overdue === 1 ? noun : plural} overdue`;
}

/** The state worth noticing at the end of a person's title line, for a list without section headings to say it. */
function PersonState({ person }: { person: RegisterPerson }) {
  if (!person.active) return <LifecycleText kind="directory_person" state="left" />;
  if (person.excludedReason) return <LifecycleText kind="directory_person" state="excluded" />;
  const overdue = person.policies.overdue + person.trainings.overdue;
  if (overdue > 0) return <StatusMark form="attention" label={`${overdue} overdue`} />;
  return null;
}

function TaskFact({ counts, noun }: { counts: PersonTaskCounts; noun: "policy" | "training" }) {
  const text = countsText(counts, noun);
  if (!text) return <Text color="secondary">None assigned</Text>;
  return counts.overdue > 0
    ? <StatusMark form="attention" label={text} detail={`${counts.overdue} overdue`} />
    : counts.done === counts.assigned
      ? <StatusMark form="done" label={text} />
      : <StatusMark form="progress" label={text} />;
}

/**
 * The People tab: the directory as one-column list rows (name and state, then email, department and what was asked of
 * them) in sections by what they owe (overdue and in progress open, the rest folded behind their count), search and
 * filters in the URL, and a person's peek over the list.
 */
export default function PeopleList({
  access,
  route,
  onNavigate,
  onOpenDirectory,
  onScopeError,
}: {
  access: WorkspaceAccess;
  route: PeopleRoute;
  onNavigate: (next: Partial<PeopleRoute>, options?: { replace?: boolean; settled?: boolean }) => void;
  onOpenDirectory: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const narrow = useIsNarrow();
  const [toggled, setToggled] = useState<Partial<Record<PeopleSection, boolean>>>({});
  const query = useQuery(peoplePageQuery(access, {
    q: route.q, status: route.status, overdue: route.overdue, group: route.group, page: route.page,
  }));
  const data = query.data;
  const people = data?.people ?? [];
  const searchBox = useDebouncedSearch(route.q, (committed) => onNavigate({ q: committed, ...FIRST_PAGE }), {
    discardOn: String(route.page),
  });

  const hasFilters = Boolean(route.q.trim()) || route.status !== "active" || route.overdue || Boolean(route.group);
  const peeked = route.peek ? people.find((person) => person.id === route.peek) : undefined;
  const peekIndex = peeked ? people.indexOf(peeked) : -1;
  const open = (id: string | null) => onNavigate({ peek: id }, { replace: route.peek !== null, settled: true });
  const hasMore = data ? data.page * data.pageSize < data.total : false;
  const countText = data
    ? data.total > people.length
      ? `${people.length} of ${data.total} people`
      : `${data.total} ${data.total === 1 ? "person" : "people"}`
    : undefined;

  const present = PEOPLE_SECTIONS
    .map((section) => ({ section, rows: people.filter((person) => person.section === section) }))
    .filter(({ rows }) => rows.length > 0);
  const firstOpen = present.find(({ section }) => SECTIONS[section].open) ?? present[0];
  // A section opens on arrival by its rule, stays as the person last left it, and opens when the peeked row is in it.
  const sections = present.map((entry) => ({
    ...entry,
    isOpen: entry.rows.some((person) => person.id === route.peek)
      || (toggled[entry.section] ?? (SECTIONS[entry.section].open || entry === firstOpen)),
  }));
  const narrowedBy = (route.status !== "active" ? 1 : 0) + (route.overdue ? 1 : 0);
  const filters = (
    <>
      <FilterSelector
        label="Status"
        isLabelHidden
        options={STATUS_OPTIONS}
        value={route.status}
        defaultValue="active"
        onChange={(value) => onNavigate({ status: isPeopleStatus(value) ? value : "active", ...FIRST_PAGE })}
      />
      <FilterSelector
        label="Show"
        isLabelHidden
        options={SHOW_OPTIONS}
        value={route.overdue ? "overdue" : "everyone"}
        defaultValue="everyone"
        onChange={(value) => onNavigate({ overdue: value === "overdue", ...FIRST_PAGE })}
      />
    </>
  );
  const pages = (
    <RecordPages label="People pages" page={route.page} hasMore={hasMore} isDisabled={query.isFetching}
      pageSize={data?.pageSize} itemCount={people.length}
      onChange={(page) => onNavigate({ page, peek: null }, { settled: true })} />
  );

  // Headings whenever the result spans more than one section, also on a page that falls inside one.
  const sectioned = data ? PEOPLE_SECTIONS.filter((section) => data.sections[section] > 0).length > 1 : false;
  const columns: TableColumn<RegisterPerson>[] = [{
    key: "person",
    header: "Person",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (person) => {
      const asked = [askedText(person.policies, "policy"), askedText(person.trainings, "training")]
        .filter((part): part is string => part !== null);
      return (
        <RowSummary
          title={(
            <Link
              href={peopleHref({ ...route, peek: person.id })}
              aria-current={route.peek === person.id ? "true" : undefined}
              onClick={(event) => {
                if (!isPlainLinkClick(event)) return;
                event.preventDefault();
                open(person.id);
              }}
            >
              <bdi>{person.displayName}</bdi>
            </Link>
          )}
          status={sectioned ? undefined : <PersonState person={person} />}
          meta={<InlineFacts items={[
            person.department ?? person.email,
            person.memberRole ? roleLabels[person.memberRole] : null,
            sourceLabels[person.source],
          ]} />}
          metaTitle={[person.email, person.department].filter(Boolean).join(" · ")}
          date={asked.length > 0 ? <InlineFacts items={asked} /> : undefined}
        />
      );
    },
  }];

  return (
    <ContentStack>
      <FilterBar
        label="Filter people"
        count={narrow && countText ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : countText}
      >
        <TextInput
          label="Search people"
          isLabelHidden
          placeholder="Search people"
          type="search"
          enterKeyHint="search"
          value={searchBox.draft}
          onChange={searchBox.onChange}
          onKeyDown={searchBox.onKeyDown}
        />
        {narrow ? <NarrowFilters activeCount={narrowedBy}>{filters}</NarrowFilters> : filters}
      </FilterBar>

      {query.isPending ? (
        <RegionSkeleton label="Loading people" rows={6} />
      ) : query.isError && !data ? (
        <PageFailure kind="load" title="Could not load people." isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()} />
      ) : people.length === 0 ? (
        hasFilters ? (
          <EmptyState
            variant="no-results"
            action={<Button label="Clear filters" variant="ghost"
              onClick={() => onNavigate({ q: "", status: "active", overdue: false, group: null, ...FIRST_PAGE })} />}
          >
            No people match the filters.
          </EmptyState>
        ) : (
          <EmptyState variant="first-use"
            action={<Button label="Groups & exclusions" variant="secondary" onClick={onOpenDirectory} />}>
            Members of this workspace appear here as they join. Sync an HR system on Connectors, or add people by hand.
          </EmptyState>
        )
      ) : (
        <>
          {query.isError && (
            <PageFailure kind="refresh" title="Could not refresh people." loadedAt={query.dataUpdatedAt || undefined}
              isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />
          )}
          {!sectioned ? (
            <RegisterTable kind="records" aria-label="People" data={people} idKey="id" columns={columns} isOneColumnList
              pagination={pages} />
          ) : (
            <>
              {sections.map(({ section, rows, isOpen }) => (
                <FoldedRows key={section} label={`${SECTIONS[section].label} ${data?.sections[section] ?? rows.length}`}
                  isOpen={isOpen} onOpenChange={(open) => setToggled((current) => ({ ...current, [section]: open }))}>
                  <RegisterTable kind="records" aria-label={SECTIONS[section].label} data={rows} idKey="id"
                    columns={columns} isOneColumnList />
                </FoldedRows>
              ))}
              {pages}
            </>
          )}
        </>
      )}

      <OverlayPresence value={route.peek}>
        {() => (
          <PersonPeek
            key={peeked?.id}
            access={access}
            onScopeError={onScopeError}
            person={peeked}
            loading={query.isPending}
            onClose={() => open(null)}
            onPrevious={peekIndex > 0 ? () => open(people[peekIndex - 1]?.id ?? null) : undefined}
            onNext={peekIndex >= 0 && peekIndex < people.length - 1 ? () => open(people[peekIndex + 1]?.id ?? null) : undefined}
            hasNavigation={peekIndex >= 0 && people.length > 1}
            trainingsHref={peopleHref({ tab: "trainings" })}
          />
        )}
      </OverlayPresence>
    </ContentStack>
  );
}

function PersonPeek({
  access,
  onScopeError,
  person,
  loading,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
  trainingsHref,
}: {
  access: WorkspaceAccess;
  onScopeError: (failure: unknown) => void;
  person: RegisterPerson | undefined;
  loading: boolean;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation: boolean;
  trainingsHref: string;
}) {
  const [editing, setEditing] = useState(false);
  return (
    <PeekPanel
      title={person?.displayName ?? "Person"}
      subtitle={person ? [person.email, person.department].filter(Boolean).join(" · ") || sourceLabels[person.source] : undefined}
      isOpen
      wholeTimes
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={person?.id}
      headerEndContent={person?.active && (
        <MoreMenu label="Person actions" alignment="end"
          items={[{ label: "Change manager", onClick: () => setEditing(true) }]} />
      )}
    >
      {loading ? (
        <RegionSkeleton label="Loading person" rows={4} />
      ) : !person ? (
        <PageFailure kind="denied" title="This person is not on this page of the list."
          description="Search for them, or clear the filters." />
      ) : (
        <>
          <ContentStack>
            <Facts placement="peek">
              <MetadataListItem label="Status">
                {person.active
                  ? <LifecycleText kind="directory_person" state="active" detail={<>since <DateText value={person.joinedOn} /></>} />
                  : <LifecycleText kind="directory_person" state="left" detail={person.leftOn ? <DateText value={person.leftOn} /> : undefined} />}
              </MetadataListItem>
              <MetadataListItem label="Source">
                <Text>{sourceLabels[person.source]}{person.memberRole ? ` · ${roleLabels[person.memberRole]}` : ""}</Text>
              </MetadataListItem>
              <MetadataListItem label="Policies">
                <TaskFact counts={person.policies} noun="policy" />
              </MetadataListItem>
              <MetadataListItem label="Trainings">
                <TaskFact counts={person.trainings} noun="training" />
              </MetadataListItem>
              <MetadataListItem label="Screening">
                {person.screening === "completed" && person.screeningCompletedOn
                  ? <LifecycleText kind="screening" state="completed" detail={<DateText value={person.screeningCompletedOn} />} />
                  : <LifecycleText kind="screening" state={person.screening} />}
              </MetadataListItem>
            </Facts>
          </ContentStack>
          {person.active && (
            <PeekBlock title="Manager">
              {person.manager ? <Person person={person.manager} secondary={person.manager.email} /> : <Text>Unassigned</Text>}
              <OverlayPresence value={editing}>
                {() => <ManagerDialog access={access} person={person} onClose={() => setEditing(false)} onScopeError={onScopeError} />}
              </OverlayPresence>
            </PeekBlock>
          )}
          {person.active && <PersonDevices access={access} personId={person.id} />}
          {person.groups.length > 0 && (
            <PeekBlock title="Groups">
              <TokenList>
                {person.groups.map((group) => <Token key={group.id} label={group.name} />)}
              </TokenList>
            </PeekBlock>
          )}
          {person.excludedReason && (
            <PeekBlock title="Excluded from policies and trainings">
              <Text>{person.excludedReason}</Text>
            </PeekBlock>
          )}
          {person.trainings.overdue > 0 && (
            <PeekBlock>
              <ActionLink isFlush href={trainingsHref} label="See trainings and record completions" />
            </PeekBlock>
          )}
        </>
      )}
    </PeekPanel>
  );
}

/** A person's managed devices in their peek, each linking to its own peek on the Devices tab; nothing when they have none. */
function PersonDevices({ access, personId }: { access: WorkspaceAccess; personId: string }) {
  const query = useQuery(devicesPageQuery(access, { q: "", standing: "all", person: personId, page: 1 }));
  const devices = query.data?.devices ?? [];
  if (devices.length === 0) return null;
  return (
    <PeekBlock title="Devices">
      <ContentStack>
        {devices.map((device) => (
          <RowSummary
            key={deviceKey(device)}
            title={<Link href={peopleHref({ tab: "devices", peek: deviceKey(device) })}><bdi>{deviceName(device)}</bdi></Link>}
            status={<DeviceStandingMark device={device} />}
            meta={<InlineFacts items={[osText(device), device.source]} />}
          />
        ))}
      </ContentStack>
    </PeekBlock>
  );
}
