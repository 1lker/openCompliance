import { PersonTitle } from "../ui/layout/RowFacts";
import { usePageGroups } from "../ui/layout/GroupedRegister";
import { useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { useEffect, useRef, useState } from "react";
import { Person } from "../ui/Person";
import { PersonActionDialogs, personActionItems, type PersonAction } from "./PersonActions";
import { roleLabels, sourceLabels } from "./personLabels";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { useIsNarrow } from "../ui/breakpoints";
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
} from "../ui/layout";
import { listAudienceGroupsPage, type PolicyDirectoryPerson } from "../policy-acknowledgements/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { useActionToast } from "../ui/feedback";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { PageSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { PeopleStatus } from "./PeopleStatus";
import { StatusMark } from "../ui/status/StatusMark";
import { contactLine, PersonComputerStatement, PersonDevices, PersonScreening, PersonStanding, PersonTrainingRecords } from "./PersonParts";
import MarkLeftDialog from "./MarkLeftDialog";
import { peopleKeys, peoplePageQuery, personRecordQuery } from "./queries";
import { isPeopleStatus, peopleHref, personRecordHref, type PeopleRoute } from "./route";
import { PEOPLE_SECTIONS, type PeopleSection, type PersonTaskCounts, type RegisterPerson } from "./transport";
import { ActionLink } from "../ui/layout/ActionLink";
import { STALE_TIME } from "../shared/queryTiming";

const FIRST_PAGE = { page: 1, peek: null } as const;
const ANY_GROUP = "any";

const STATUS_OPTIONS = [
  { value: "active", get label() { return translate("peopleList.active"); } },
  { value: "left", get label() { return translate("peopleList.left"); } },
  { value: "all", get label() { return translate("peopleList.activeAndLeft"); } },
];

const SHOW_OPTIONS = [
  { value: "everyone", get label() { return translate("peopleList.everyone"); } },
  { value: "overdue", get label() { return translate("peopleList.somethingOverdue"); } },
];

/** Each section's name, and whether it opens on arrival: what needs a decision is open, the rest folded. */
const SECTIONS: Record<PeopleSection, { label: string; open: boolean }> = {
  overdue: { get label() { return translate("peopleList.overdue"); }, open: true },
  inProgress: { get label() { return translate("peopleList.inProgress"); }, open: true },
  complete: { get label() { return translate("peopleList.complete"); }, open: false },
  nothingAssigned: { get label() { return translate("peopleList.nothingAssigned"); }, open: false },
  excluded: { get label() { return translate("peopleList.excluded"); }, open: false },
  left: { get label() { return translate("peopleList.left"); }, open: false },
};

/** `3 of 4 policies`, or null when nothing was asked of them. */
function countsText(counts: PersonTaskCounts, noun: "policy" | "training"): string | null {
  if (counts.assigned === 0) return null;
  return translate(noun === "policy" ? "peopleList.policyProgress" : "peopleList.trainingProgress", { count: counts.assigned, done: inlineCount(counts.done), value: inlineCount(counts.assigned) });
}

/** A row's end fact for one kind of task: what is overdue when anything is (`1 training overdue`), else the progress. */
function askedText(counts: PersonTaskCounts, noun: "policy" | "training"): string | null {
  if (counts.overdue === 0) return countsText(counts, noun);
  return translate(noun === "policy" ? "peopleList.policyOverdue" : "peopleList.trainingOverdue", { count: counts.overdue, value: inlineCount(counts.overdue) });
}

/** The state worth noticing at the end of a person's title line, for a list without section headings to say it. */
function PersonState({ person }: { person: RegisterPerson }) {
  const { t } = useTranslation("people");
  if (!person.active) return <PeopleStatus kind="directory_person" state="left" />;
  if (person.excludedReason) return <PeopleStatus kind="directory_person" state="excluded" />;
  const overdue = person.policies.overdue + person.trainings.overdue;
  if (overdue > 0) return <StatusMark form="attention" label={t("peopleList.overdueCount", { value: inlineCount(overdue) })} />;
  return null;
}

function TaskFact({ counts, noun }: { counts: PersonTaskCounts; noun: "policy" | "training" }) {
  const { t } = useTranslation("people");
  const text = countsText(counts, noun);
  if (!text) return <Text color="secondary">{t("peopleList.noneAssigned")}</Text>;
  return counts.overdue > 0
    ? <StatusMark form="attention" label={text} detail={t("peopleList.overdueCount", { value: inlineCount(counts.overdue) })} />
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
  hrActiveLeavers,
  onNavigate,
  onOpenDirectory,
  onScopeError,
}: {
  access: WorkspaceAccess;
  route: PeopleRoute;
  /** How many leavers the HR system lists as active. */
  hrActiveLeavers: number;
  onNavigate: (next: Partial<PeopleRoute>, options?: { replace?: boolean; settled?: boolean }) => void;
  onOpenDirectory: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("people");
  const narrow = useIsNarrow();
  const { groupOpen, toggle: toggleGroup } = usePageGroups(access, "people");
  const query = useQuery(peoplePageQuery(access, {
    q: route.q, status: route.status, overdue: route.overdue, hrActive: route.hrActive, group: route.group, page: route.page,
  }));
  const data = query.data;
  const people = data?.people ?? [];
  const searchBox = useDebouncedSearch(route.q, (committed) => onNavigate({ q: committed, ...FIRST_PAGE }), {
    discardOn: String(route.page),
  });

  // The directory's groups for the filter: the newest page of them, and the chosen one even when it is older.
  const groupsQuery = useQuery({
    queryKey: [...peopleKeys.all(access), "filter-groups"],
    queryFn: ({ signal }) => listAudienceGroupsPage(access, {}, signal),
    staleTime: STALE_TIME.standard,
  });
  const listedGroups = (groupsQuery.data?.groups ?? []).map((group) => ({ value: group.id, label: group.name }));
  const chosenGroup = route.group && !listedGroups.some((group) => group.value === route.group)
    ? [{
      value: route.group,
      label: people.flatMap((person) => person.groups).find((group) => group.id === route.group)?.name ?? t("peopleList.group"),
    }]
    : [];
  const groupOptions = [{ value: ANY_GROUP, label: t("peopleList.anyGroup") }, ...chosenGroup, ...listedGroups]
    .sort((a, b) => (a.value === ANY_GROUP ? -1 : b.value === ANY_GROUP ? 1 : a.label.localeCompare(b.label)));

  const hasFilters = Boolean(route.q.trim()) || route.status !== "active" || route.overdue || route.hrActive || Boolean(route.group);
  const peeked = route.peek ? people.find((person) => person.id === route.peek) : undefined;
  const peekIndex = peeked ? people.indexOf(peeked) : -1;
  const open = (id: string | null) => onNavigate({ peek: id }, { replace: route.peek !== null, settled: true });
  const hasMore = data ? data.page * data.pageSize < data.total : false;
  const countText = data
    ? data.total > people.length
      ? t("peopleList.shown", { total: inlineCount(data.total), shown: inlineCount(people.length) })
      : t("peopleList.total", { count: data.total, value: inlineCount(data.total) })
    : undefined;

  const present = PEOPLE_SECTIONS
    .map((section) => ({ section, rows: people.filter((person) => person.section === section) }))
    .filter(({ rows }) => rows.length > 0);
  // A section opens on arrival by its rule, stays as the person last left it, and opens when the peeked row is in it.
  const sections = present.map((entry) => ({
    ...entry,
    isOpen: entry.rows.some((person) => person.id === route.peek)
      || groupOpen(entry.section, SECTIONS[entry.section].open),
  }));
  const narrowedBy = (route.status !== "active" ? 1 : 0) + (route.overdue || route.hrActive ? 1 : 0) + (route.group ? 1 : 0);
  const filters = (
    <>
      <FilterSelector
        label={t("peopleList.status")}
        isLabelHidden
        options={STATUS_OPTIONS}
        value={route.status}
        defaultValue="active"
        isViewSwitch
        onChange={(value) => onNavigate({ status: isPeopleStatus(value) ? value : "active", ...(value === "active" && { hrActive: false }), ...FIRST_PAGE })}
      />
      <FilterSelector
        label={t("peopleList.show")}
        isLabelHidden
        showsRestingOption
        options={hrActiveLeavers > 0 || route.hrActive ? [...SHOW_OPTIONS, { value: "hr_active", label: t("hrActive.filter") }] : SHOW_OPTIONS}
        value={route.hrActive ? "hr_active" : route.overdue ? "overdue" : "everyone"}
        defaultValue="everyone"
        onChange={(value) => onNavigate({ overdue: value === "overdue", hrActive: value === "hr_active", ...(value === "hr_active" ? { status: "left" } : {}), ...FIRST_PAGE })}
      />
      {groupOptions.length > 1 && (
        <FilterSelector
          label={t("peopleList.group")}
          isLabelHidden
          options={groupOptions}
          value={route.group ?? ANY_GROUP}
          defaultValue={ANY_GROUP}
          onChange={(value) => onNavigate({ group: value === ANY_GROUP ? null : value, ...FIRST_PAGE })}
        />
      )}
    </>
  );
  const pages = (
    <RecordPages label={t("peopleList.peoplePages")} page={route.page} hasMore={hasMore} isDisabled={query.isFetching}
      pageSize={data?.pageSize} itemCount={people.length}
      onChange={(page) => onNavigate({ page, peek: null }, { settled: true })} />
  );

  // Headings whenever the result spans more than one section, also on a page that falls inside one.
  const sectioned = data ? PEOPLE_SECTIONS.filter((section) => data.sections[section] > 0).length > 1 : false;
  const showRole = people.some((person) => person.memberRole);
  const showAsked = people.some((person) => askedText(person.policies, "policy") || askedText(person.trainings, "training"));
  // A row names where a person comes from only when it is not the plain case: a member's role already says they are a
  // member, and most people are added by hand. The peek names every source.
  const rowSource = (person: RegisterPerson) => (person.source === "member" || person.source === "manual" ? null : sourceLabels[person.source]);
  const showSource = people.some((person) => rowSource(person) !== null);
  const factHeaders = [
    { key: "department", label: t("peopleList.departmentOrEmail") },
    ...(showRole ? [{ key: "role", label: t("peopleList.accessRole") }] : []),
    ...(showSource ? [{ key: "source", label: t("peopleList.source") }] : []),
    ...(showAsked ? [{ key: "asked", label: t("peopleList.assignments") }] : []),
  ];
  const columns: TableColumn<RegisterPerson>[] = [{
    key: "person",
    header: t("peopleList.person"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (person) => {
      const asked = [askedText(person.policies, "policy"), askedText(person.trainings, "training")]
        .filter((part): part is string => part !== null);
      const askedFact = asked.length > 0 ? <InlineFacts items={asked} /> : undefined;
      return (
        <RowSummary
          wrapFacts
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
              <PersonTitle name={person.displayName} />
            </Link>
          )}
          status={sectioned ? undefined : <PersonState person={person} />}
          columns={[
            { key: "department", size: "text", content: person.department ?? person.email },
            ...(showRole ? [{ key: "role", size: "short" as const, content: person.memberRole ? roleLabels[person.memberRole] : null }] : []),
            ...(showSource ? [{ key: "source", size: "text" as const, content: rowSource(person) }] : []),
            ...(showAsked ? [{ key: "asked", size: "text" as const, content: askedFact }] : []),
          ]}
          meta={<InlineFacts items={[
            person.department ?? person.email,
            person.memberRole ? roleLabels[person.memberRole] : null,
            rowSource(person),
          ]} />}
          metaTitle={[person.email, person.department].filter(Boolean).join(" · ")}
          date={askedFact}
        />
      );
    },
  }];

  return (
    <ContentStack>
      <FilterBar
        label={t("peopleList.filterPeople")}
        count={narrow && countText ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : countText}
      >
        <TextInput
          label={t("peopleList.searchPeople")}
          isLabelHidden
          placeholder={t("peopleList.searchPeople")}
          type="search"
          enterKeyHint="search"
          startIcon="search"
          value={searchBox.draft}
          onChange={searchBox.onChange}
          onKeyDown={searchBox.onKeyDown}
        />
        {narrow ? <NarrowFilters activeCount={narrowedBy}>{filters}</NarrowFilters> : filters}
      </FilterBar>

      {query.isPending ? (
        <PageSkeleton kind="register" label={t("peopleList.loadingPeople")} />
      ) : query.isError && !data ? (
        <PageFailure kind="load" title={t("peopleList.couldNotLoadPeople")} isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()} />
      ) : people.length === 0 ? (
        hasFilters ? (
          <EmptyState
            variant="no-results"
            action={<Button label={t("peopleList.clearFilters")} variant="secondary"
              onClick={() => onNavigate({ q: "", status: "active", overdue: false, hrActive: false, group: null, ...FIRST_PAGE })} />}
          >
            {t("peopleList.noPeopleMatchTheFilters")}
          </EmptyState>
        ) : (
          <EmptyState variant="first-use"
            action={<Button label={t("peopleList.groupsExclusions")} variant="secondary" onClick={onOpenDirectory} />}>
            {t("peopleList.emptyDirectory")}
          </EmptyState>
        )
      ) : (
        <>
          {query.isError && (
            <PageFailure kind="refresh" title={t("peopleList.couldNotRefreshPeople")} loadedAt={query.dataUpdatedAt || undefined}
              isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />
          )}
          {!sectioned ? (
            <RegisterTable kind="records" aria-label={t("peopleList.people")} data={people} idKey="id" columns={columns} isOneColumnList
              factHeaders={factHeaders} pagination={pages} />
          ) : (
            <>
              {sections.map(({ section, rows, isOpen }) => (
                <FoldedRows key={section} label={t("peopleList.sectionCount", { label: SECTIONS[section].label, value: inlineCount(data?.sections[section] ?? rows.length) })}
                  isOpen={isOpen} onOpenChange={(open) => toggleGroup(section, open)}>
                  <RegisterTable kind="records" aria-label={SECTIONS[section].label} data={rows} idKey="id"
                    factHeaders={factHeaders} columns={columns} isOneColumnList />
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
  const { t } = useTranslation("people");
  const { t: policyText } = useTranslation("policies-risks-checks");
  const client = useQueryClient();
  const toast = useActionToast();
  const [editing, setEditing] = useState<PersonAction | null>(null);
  const [leaver, setLeaver] = useState<PolicyDirectoryPerson | null>(null);
  const [isReading, setIsReading] = useState(false);
  /** The read whose form may still open: none once the panel closed or another form opened. */
  const reading = useRef<symbol | null>(null);
  useEffect(() => () => { reading.current = null; }, []);

  function edit(action: PersonAction) {
    reading.current = null;
    setIsReading(false);
    setEditing(action);
  }

  /** The form needs the person's app membership, which only their full record holds. */
  async function markLeft(id: string) {
    const read = Symbol(id);
    reading.current = read;
    setIsReading(true);
    toast.clearFailures();
    try {
      const record = await client.fetchQuery({ ...personRecordQuery(access, id), staleTime: 0 });
      if (reading.current !== read) return;
      setIsReading(false);
      setLeaver(record.directoryPerson);
    } catch (failure) {
      if (reading.current !== read) return;
      setIsReading(false);
      if (isScopeFailure(failure)) onScopeError(failure);
      else toast.failed(t("personRecord.couldNotLoad"), { retry: () => void markLeft(id) });
    }
  }

  const actions = person ? [
    ...personActionItems(person, edit),
    ...(person.active
      ? [{ label: policyText("ack.markLeft"), variant: "destructive" as const, isDisabled: isReading,
        onClick: () => void markLeft(person.id) }]
      : []),
  ] : [];
  return (
    <PeekPanel
      title={person?.displayName ?? t("peopleList.person")}
      subtitle={person ? contactLine(person) ?? sourceLabels[person.source] : undefined}
      isOpen
      wholeTimes
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={person?.id}
      headerEndContent={actions.length > 0 && (
        <MoreMenu label={t("peopleList.personActions")} alignment="end" items={actions} />
      )}
      footer={!loading && person && (
        <Button label={t("personRecord.openFullRecord")} variant="secondary" href={personRecordHref(person.id)} />
      )}
    >
      {loading ? (
        <RegionSkeleton label={t("peopleList.loadingPerson")} rows={4} />
      ) : !person ? (
        <PageFailure kind="denied" title={t("peopleList.personMissing")}
          description={t("peopleList.searchForThemOrClearTheFilters")} />
      ) : (
        <>
          <ContentStack>
            <Facts placement="peek">
              <MetadataListItem label={t("peopleList.status")}>
                <PersonStanding person={person} />
              </MetadataListItem>
              <MetadataListItem label={t("peopleList.source")}>
                <Text>{sourceLabels[person.source]}{person.memberRole ? t("peopleList.roleSuffix", { role: roleLabels[person.memberRole] }) : ""}</Text>
              </MetadataListItem>
              <MetadataListItem label={t("peopleList.policies")}>
                <TaskFact counts={person.policies} noun="policy" />
              </MetadataListItem>
              <MetadataListItem label={t("peopleList.trainings")}>
                <TaskFact counts={person.trainings} noun="training" />
              </MetadataListItem>
              <MetadataListItem label={t("peopleList.screening")}>
                <PersonScreening person={person} />
              </MetadataListItem>
            </Facts>
          </ContentStack>
          {person.active && (
            <PeekBlock title={t("peopleList.manager")}>
              {person.manager ? <Person person={person.manager} secondary={person.manager.email} /> : <Text>{t("peopleList.unassigned")}</Text>}
            </PeekBlock>
          )}
          {person.active && <PersonDevices access={access} personId={person.id} />}
          {person.active && <PersonComputerStatement access={access} personId={person.id} />}
          {person.groups.length > 0 && (
            <PeekBlock title={t("peopleList.groups")}>
              <Text>{person.groups.map((group) => group.name).join(", ")}</Text>
            </PeekBlock>
          )}
          {person.excludedReason && (
            <PeekBlock title={t("peopleList.excludedFromPoliciesAndTrainings")}>
              <Text>{person.excludedReason}</Text>
            </PeekBlock>
          )}
          {person.trainings.overdue > 0 && (
            <PeekBlock>
              <ActionLink isFlush href={trainingsHref} label={t("peopleList.seeTrainingsAndRecordCompletions")} />
            </PeekBlock>
          )}
          <PersonTrainingRecords access={access} personId={person.id} hasEmail={person.email !== null} />
          <PersonActionDialogs access={access} person={person} action={editing} onClose={() => setEditing(null)} onScopeError={onScopeError} />
          <OverlayPresence value={leaver}>
            {(leaving) => (
              <MarkLeftDialog access={access} person={leaving} onClose={() => { reading.current = null; setIsReading(false); setLeaver(null); }} onMarked={onClose}
                onStale={() => void markLeft(leaving.id)} onScopeError={onScopeError} />
            )}
          </OverlayPresence>
        </>
      )}
    </PeekPanel>
  );
}
