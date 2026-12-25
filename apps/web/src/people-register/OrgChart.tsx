import { useState } from "react";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import OrganisationTree from "./OrganisationTree";
import { useTranslation } from "react-i18next";
import { inlineCount } from "../i18n/people";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { useScopeWithdrawal } from "../data/useScopeWithdrawal";
import { TITLE_MAX } from "../shared/limits";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { ContentStack, EmptyState, FilterBar, IndentedRow, InlineRow, ListRow, PageFailure, RecordPages, Rows } from "../ui/layout";
import { Person, personName } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { orgChartQuery } from "./orgChartData";
import { peopleHref, type PeopleRoute } from "./route";

type ChartProps = {
  access: WorkspaceAccess;
  route: PeopleRoute;
  onNavigate: (next: Partial<PeopleRoute>) => void;
  onScopeError: (failure: unknown) => void;
};

export default function OrgChart(props: ChartProps) {
  const { t } = useTranslation("people");
  const [grouped, setGrouped] = useState(props.route.page > 1);
  const switcher = (
    <SegmentedControl label={t("orgChart.view")} value={grouped ? "groups" : "tree"}
      onChange={(mode) => {
        setGrouped(mode === "groups");
        if (props.route.page !== 1) props.onNavigate({ page: 1 });
      }}>
      <SegmentedControlItem value="tree" label={t("orgChart.tree")} />
      <SegmentedControlItem value="groups" label={t("orgChart.groups")} />
    </SegmentedControl>
  );
  return grouped
    ? <GroupedChart {...props} switcher={switcher} />
    : <OrganisationTree {...props} switcher={switcher} />;
}

function GroupedChart({ access, route, onNavigate, onScopeError, switcher }: ChartProps & { switcher: React.ReactNode }) {
  const { t } = useTranslation("people");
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
      <FilterBar label={t("orgChart.filterOrganisationChart")} count={data ? t("orgChart.onPage", { count: data.count, value: inlineCount(data.count) }) : undefined}>
        <TextInput label={t("orgChart.searchOrganisationChart")} isLabelHidden type="search" startIcon="search" enterKeyHint="search"
          placeholder={t("orgChart.searchPeople")}
          value={search.draft} onChange={search.onChange} onKeyDown={search.onKeyDown} />
        {switcher}
      </FilterBar>
      {query.isError && data && (
        <PageFailure kind="refresh" title={t("orgChart.couldNotRefreshTheOrganisationChart")}
          loadedAt={query.dataUpdatedAt} isRetrying={query.isRefetching} onRetry={retry} />
      )}
      {query.isPending ? (
        <RegionSkeleton label={t("orgChart.loadingOrganisationChart")} rows={6} />
      ) : !data ? (
        <PageFailure kind="load" title={t("orgChart.couldNotLoadTheOrganisationChart")}
          isRetrying={query.isRefetching} onRetry={retry} />
      ) : !data.count && route.page > 1 ? (
        <EmptyState variant="no-results" action={(
          <Button label={t("orgChart.firstPage")} variant="secondary" onClick={() => onNavigate({ page: 1 })} />
        )}>{t("orgChart.noPeopleOnThisPage")}</EmptyState>
      ) : !data.count && !route.q ? (
        <EmptyState variant="first-use" hint={t("orgChart.emptyDirectoryHint")}>
          {t("orgChart.emptyDirectory")}
        </EmptyState>
      ) : !data.count ? (
        <EmptyState variant="no-results" action={(
          <Button label={t("orgChart.clearSearch")} variant="secondary" onClick={() => search.onChange("")} />
        )}>
          {t("orgChart.noPeopleMatchYourSearch")}
        </EmptyState>
      ) : (
        <ContentStack key={JSON.stringify([route.q, route.page])}>
          {data.groups.map(({ manager, departments, count: size }) => (
            <Collapsible key={manager?.id ?? "unassigned"} defaultIsOpen trigger={(
              manager ? (
                <Person person={manager} markers={t("orgChart.reports", { count: size, value: inlineCount(size) })}
                  secondary={manager.email !== manager.displayName ? manager.email : null} />
              ) : <InlineRow as="span"><Text as="span">{t("orgChart.noManager")}</Text><Text type="supporting" color="secondary" hasTabularNumbers>{inlineCount(size)}</Text></InlineRow>
            )}>
              <IndentedRow>
                {Array.from(departments).map(([name, reports]) => (
                  <Collapsible key={name ?? ""} defaultIsOpen
                    trigger={<InlineRow as="span"><Text as="span"><bdi>{name ?? t("orgChart.noDepartment")}</bdi></Text><Text type="supporting" color="secondary" hasTabularNumbers>{inlineCount(reports.length)}</Text></InlineRow>}>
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
          <RecordPages label={t("orgChart.organisationChartPages")} page={route.page} hasMore={data.hasMore}
            isDisabled={query.isFetching} onChange={(page) => onNavigate({ page })} />
        </ContentStack>
      )}
    </ContentStack>
  );
}
