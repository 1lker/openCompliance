import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import { useMemo, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { useScopeWithdrawal } from "../data/useScopeWithdrawal";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { TITLE_MAX } from "../shared/limits";
import { formatCount } from "../ui/format";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { ContentStack, EmptyState, FilterBar, PageFailure } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { ReportingTree } from "../ui/people/ReportingTree";
import { personName } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import ManagerDialog from "./ManagerDialog";
import { organisationQuery, reportingLines, type TreePerson } from "./orgChartData";
import { peopleKeys } from "./queries";
import { peopleHref, type PeopleRoute } from "./route";

export default function OrganisationTree({ access, route, onNavigate, onScopeError, switcher }: {
  access: WorkspaceAccess;
  route: PeopleRoute;
  onNavigate: (next: Partial<PeopleRoute>) => void;
  onScopeError: (failure: unknown) => void;
  switcher: ReactNode;
}) {
  const { t } = useTranslation("people");
  const { isExampleWorkspace } = useExampleIdentity(access);
  const options = organisationQuery(access);
  const { withdrawn, readByHand } = useScopeWithdrawal({
    queryKey: options.queryKey,
    family: peopleKeys.chart(access),
    scope: JSON.stringify(options.queryKey),
    onWithdraw: onScopeError,
  });
  const query = useQuery({ ...options, enabled: !withdrawn });
  const retry = () => readByHand(() => query.refetch());
  const [editing, edit] = useState<TreePerson | null>(null);
  const [index, setIndex] = useState(0);
  const search = useDebouncedSearch(route.q, q => onNavigate({ q, page: 1 }), { maxLength: TITLE_MAX });
  const data = query.data;
  const tree = useMemo(() => reportingLines(data ?? []), [data]);
  const term = search.draft.trim().toLowerCase();
  const matches = useMemo(() => {
    if (!term || !data) return [];
    // A manager's own card comes before people found through their manager.
    const direct: TreePerson[] = [];
    const related: TreePerson[] = [];
    const includes = (value?: string | null) => value?.toLowerCase().includes(term);
    for (const person of data) {
      if (includes(person.displayName) || includes(person.email)) direct.push(person);
      else if (includes(person.department) || includes(person.manager?.displayName) || includes(person.manager?.email)) related.push(person);
    }
    return direct.concat(related);
  }, [data, term]);
  const current = index % (matches.length || 1);
  const next = () => setIndex(value => (value + 1) % matches.length);

  function role(person: TreePerson) {
    if (person.memberRole) return t(`peopleList.${person.memberRole === "reviewer" ? "auditor" : person.memberRole}`);
    if (isExampleWorkspace && person.department === "Executive") return t("orgChart.executive");
    if (tree.reports.has(person.id)) return t("orgChart.manager");
    return person.manager ? t("orgChart.teamMember") : t("orgChart.contact");
  }

  if (withdrawn) return null;
  const filters = (
    <FilterBar label={t("orgChart.filterOrganisationChart")}
      count={data ? t("orgChart.count", { count: data.length, value: formatCount(data.length) }) : undefined}>
      <TextInput label={t("orgChart.searchOrganisationChart")} isLabelHidden type="search" startIcon="search"
        placeholder={t("orgChart.searchPeople")} value={search.draft}
        onChange={(value) => { setIndex(0); search.onChange(value); }}
        onKeyDown={(event) => {
          search.onKeyDown(event);
          if (event.key === "Enter" && matches.length > 1) next();
        }} />
      {switcher}
    </FilterBar>
  );
  return (
    <ContentStack>
      {!data?.length && filters}
      {query.isError && (
        <PageFailure kind={data ? "refresh" : "load"}
          title={data ? t("orgChart.couldNotRefreshTheOrganisationChart") : t("orgChart.couldNotLoadTheOrganisationChart")}
          loadedAt={query.dataUpdatedAt || undefined} isRetrying={query.isRefetching} onRetry={retry} />
      )}
      {query.isPending ? <RegionSkeleton label={t("orgChart.loadingOrganisationChart")} rows={6} />
        : !data ? null : !data.length ? (
          <EmptyState variant="first-use" hint={t("orgChart.emptyDirectoryHint")}>{t("orgChart.emptyDirectory")}</EmptyState>
        ) : (
          <ReportingTree {...tree} filters={filters}
            selected={matches[current]?.id}
            search={term}
            matchCount={matches.length}
            matchIndex={current}
            onNext={next}
            roleLabel={role}
            href={person => peopleHref({ page: person.page, peek: person.id })}
            menu={person => (
              <MoreMenu label={t("orgChart.actions", { name: personName(person) })} alignment="end"
                items={[{ label: t("peopleList.changeManager"), onClick: () => edit(person) }]} />
            )}
          />
        )}
      <OverlayPresence value={editing}>
        {person => <ManagerDialog access={access} person={person} onClose={() => edit(null)} onScopeError={onScopeError} />}
      </OverlayPresence>
    </ContentStack>
  );
}
