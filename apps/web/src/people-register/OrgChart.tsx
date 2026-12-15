import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { useScopeWithdrawal } from "../data/useScopeWithdrawal";
import { TITLE_MAX } from "../shared/limits";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { ContentStack, EmptyState, FilterBar, IndentedRow, ListRow, PageFailure, RecordPages, Rows } from "../ui/layout";
import { Person, personName } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { orgChartQuery } from "./orgChartData";
import { peopleHref, type PeopleRoute } from "./route";

export default function OrgChart({ access, route, onNavigate, onScopeError }: {
  access: WorkspaceAccess;
  route: PeopleRoute;
  onNavigate: (next: Partial<PeopleRoute>) => void;
  onScopeError: (failure: unknown) => void;
}) {
  const options = orgChartQuery(access, route.q, route.page);
  const { withdrawn, readByHand } = useScopeWithdrawal({
    queryKey: options.queryKey,
    family: options.queryKey.slice(0, -2),
    scope: JSON.stringify(options.queryKey),
    onWithdraw: onScopeError,
  });
  const query = useQuery({ ...options, enabled: !withdrawn });
  const data = withdrawn ? undefined : query.data;
  const search = useDebouncedSearch(route.q, (q) => onNavigate({ q, page: 1 }), { maxLength: TITLE_MAX, discardOn: String(route.page) });
  const retry = () => readByHand(() => query.refetch());

  if (withdrawn) return null;
  return (
    <ContentStack>
      <FilterBar label="Filter organisation chart" count={data ? `${data.count} ${data.count === 1 ? "person" : "people"} on this page` : undefined}>
        <TextInput label="Search organisation chart" isLabelHidden type="search" enterKeyHint="search"
          placeholder="Search people"
          value={search.draft} onChange={search.onChange} onKeyDown={search.onKeyDown} />
      </FilterBar>
      {query.isError && data && (
        <PageFailure kind="refresh" title="Could not refresh the organisation chart."
          loadedAt={query.dataUpdatedAt} isRetrying={query.isRefetching} onRetry={retry} />
      )}
      {query.isPending ? (
        <RegionSkeleton label="Loading organisation chart" rows={6} />
      ) : !data ? (
        <PageFailure kind="load" title="Could not load the organisation chart."
          isRetrying={query.isRefetching} onRetry={retry} />
      ) : !data.count && route.page > 1 ? (
        <EmptyState variant="no-results" action={(
          <Button label="First page" variant="ghost" onClick={() => onNavigate({ page: 1 })} />
        )}>No people on this page.</EmptyState>
      ) : !data.count && !route.q ? (
        <EmptyState variant="first-use">
          No active people yet. Sync an HR system or add people to the directory.
        </EmptyState>
      ) : !data.count ? (
        <EmptyState variant="no-results" action={(
          <Button label="Clear search" variant="ghost" onClick={() => search.onChange("")} />
        )}>
          No people match your search.
        </EmptyState>
      ) : (
        <ContentStack key={JSON.stringify([route.q, route.page])}>
          {data.groups.map(({ manager, departments, count: size }) => (
            <Collapsible key={manager?.id ?? "unassigned"} defaultIsOpen trigger={(
              manager ? (
                <Person person={manager} markers={`${size} direct ${size === 1 ? "report" : "reports"}`}
                  secondary={manager.email !== manager.displayName ? manager.email : null} />
              ) : <Text as="span">No active manager ({size})</Text>
            )}>
              <IndentedRow>
                {Array.from(departments).map(([name, reports]) => (
                  <Collapsible key={name ?? ""} defaultIsOpen
                    trigger={<Text as="span"><bdi>{name ?? "No department"}</bdi> ({reports.length})</Text>}>
                    <IndentedRow><Rows>
                      {reports.map((person) => (
                        <ListRow key={person.id} href={peopleHref({ page: person.page, peek: person.id })}
                          title={<Person person={person} inline />} activateLabel={personName(person)}
                          meta={person.email !== person.displayName ? person.email : null} metaTitle={person.email ?? undefined} />
                      ))}
                    </Rows></IndentedRow>
                  </Collapsible>
                ))}
              </IndentedRow>
            </Collapsible>
          ))}
          <RecordPages label="Organisation chart pages" page={route.page} hasMore={data.hasMore}
            isDisabled={query.isFetching} onChange={(page) => onNavigate({ page })} />
        </ContentStack>
      )}
    </ContentStack>
  );
}
