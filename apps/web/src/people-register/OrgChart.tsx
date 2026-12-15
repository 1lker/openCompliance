import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import type { WorkspaceAccess } from "../api";
import { useScopeWithdrawal } from "../data/useScopeWithdrawal";
import { TITLE_MAX } from "../shared/limits";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { ContentStack, EmptyState, FilterBar, PageFailure, TightStack } from "../ui/layout";
import { Person, PersonNameText, personName } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { chartTeams, orgChartQuery, type ChartPerson } from "./orgChartData";
import { peopleHref, type PeopleRoute } from "./route";

function PersonLink({ person }: { person: ChartPerson }) {
  return (
    <Person
      person={person}
      secondary={person.email}
      nameContent={(
        <Link href={peopleHref({ page: person.page, peek: person.id })}>
          <bdi><PersonNameText name={personName(person)} /></bdi>
        </Link>
      )}
    />
  );
}

export default function OrgChart({ access, route, onNavigate, onScopeError }: {
  access: WorkspaceAccess;
  route: PeopleRoute;
  onNavigate: (next: Partial<PeopleRoute>) => void;
  onScopeError: (failure: unknown) => void;
}) {
  const options = orgChartQuery(access);
  const { withdrawn, readByHand } = useScopeWithdrawal({
    queryKey: options.queryKey,
    scope: JSON.stringify(options.queryKey),
    onWithdraw: onScopeError,
  });
  const query = useQuery({ ...options, enabled: !withdrawn });
  const people = withdrawn ? undefined : query.data;
  const search = useDebouncedSearch(route.q, (q) => onNavigate({ q }), { maxLength: TITLE_MAX });
  const { groups, count } = useMemo(() => chartTeams(people ?? [], route.q), [people, route.q]);
  const retry = () => readByHand(() => query.refetch());

  if (withdrawn) return null;
  if (query.isPending) return <RegionSkeleton label="Loading organisation chart" rows={6} />;
  if (!people) {
    return <PageFailure kind="load" title="Could not load the organisation chart."
      isRetrying={query.isRefetching} onRetry={retry} />;
  }

  return (
    <ContentStack>
      <FilterBar label="Filter organisation chart" count={`${count} of ${people.length} active ${people.length === 1 ? "person" : "people"}`}>
        <TextInput label="Search organisation chart" isLabelHidden type="search" enterKeyHint="search"
          placeholder="Search by person, email, manager or department"
          value={search.draft} onChange={search.onChange} onKeyDown={search.onKeyDown} />
      </FilterBar>
      {query.isError && (
        <PageFailure kind="refresh" title="Could not refresh the organisation chart."
          loadedAt={query.dataUpdatedAt} isRetrying={query.isRefetching} onRetry={retry} />
      )}
      {people.length === 0 ? (
        <EmptyState variant="first-use">
          No active people yet. Sync an HR system or add people to the directory.
        </EmptyState>
      ) : count === 0 ? (
        <EmptyState variant="no-results" action={(
          <Button label="Clear search" variant="ghost" onClick={() => search.onChange("")} />
        )}>
          No people match your search.
        </EmptyState>
      ) : (
        <ContentStack key={route.q}>
          {groups.map(({ manager, departments, count: size }) => (
            <Collapsible key={manager?.id ?? "unassigned"} defaultIsOpen trigger={(
              <Text as="span">
                {manager ? <>Reports to <Person person={manager} inline /></> : "Unassigned"} ({size})
              </Text>
            )}>
              <ContentStack>
                {manager && <PersonLink person={manager} />}
                {Array.from(departments).sort(([a], [b]) => (a ?? "").localeCompare(b ?? "")).map(([name, reports]) => (
                  <Collapsible key={name ?? ""} defaultIsOpen
                    trigger={<Text as="span"><bdi>{name ?? "No department"}</bdi> ({reports.length})</Text>}>
                    <TightStack>
                      {reports.map((person) => <PersonLink key={person.id} person={person} />)}
                    </TightStack>
                  </Collapsible>
                ))}
              </ContentStack>
            </Collapsible>
          ))}
        </ContentStack>
      )}
    </ContentStack>
  );
}
