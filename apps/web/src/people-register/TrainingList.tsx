import { Text } from "@astryxdesign/core/Text";
import { Icon } from "@astryxdesign/core/Icon";
import { ProgressBar } from "@astryxdesign/core/ProgressBar";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { TITLE_MAX } from "../shared/limits";
import { useIsNarrow } from "../ui/breakpoints";
import { UnmatchedAccounts } from "./UnmatchedAccounts";
import { useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { ContentStack, EmptyState, FilterBar, FilterSelector, InlineFacts, InlineRow, NarrowFilters, PageFailure, RegisterTable, RowSection, RowSections, RowSummary, useRowColumns } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import { materialLabels, renewalText } from "./MyTrainingPeek";
import { trainingsQuery } from "./queries";
import { peopleHref, type PeopleRoute } from "./route";
import TrainingPeek from "./TrainingPeek";
import type { Training } from "./transport";

/** Who a training is assigned to, in a few words: `Everyone`, `Engineering, Sales`, `3 people`. */
export function audienceText(training: Training): string {
  const { everyone, groups, people } = training.audience;
  if (everyone) return translate("trainingList.everyone");
  const parts: string[] = groups.map((group) => group.name);
  const [only] = people;
  if (only) parts.push(people.length === 1 ? only.displayName : translate("trainingList.peopleCount", { count: people.length, value: inlineCount(people.length) }));
  return parts.join(", ") || translate("trainingList.nobody");
}

/** `4 of 6 complete`, counting everyone the training applies to (excluded people are left out). */
export function progressText(training: Training): string {
  const counted = training.counts.assigned - training.counts.excluded;
  return translate("trainingList.progress", { done: inlineCount(training.counts.complete), total: inlineCount(counted) });
}

const materialIcons = { video: "oc:inUse", link: "externalLink", file: "oc:policies", text: "oc:frameworks" } as const;

function trainingStatus({ counts }: Training) {
  if (counts.overdue > 0) return "overdue";
  if (counts.complete > 0 && counts.complete === counts.assigned - counts.excluded) return "complete";
  return null;
}

function TrainingState({ training }: { training: Training }) {
  const { t } = useTranslation("people");
  const progress = useRowColumns() ? progressText(training) : undefined;
  switch (trainingStatus(training)) {
    case "overdue":
      return <StatusMark form="attention" label={t("trainingList.overdueCount", { value: inlineCount(training.counts.overdue) })} detail={progress} />;
    case "complete":
      return <StatusMark form="done" label={t("trainingList.allComplete")} detail={progress} />;
    default:
      return progress ? <Text type="supporting" color="secondary" hasTabularNumbers>{progress}</Text> : null;
  }
}

function TrainingProgress({ training }: { training: Training }) {
  const { assigned, excluded, complete } = training.counts;
  const total = assigned - excluded;
  return total > 0 ? <ProgressBar label={training.title} isLabelHidden value={complete} max={total} /> : null;
}

/**
 * The Trainings tab: every active training as one-column list rows (title and its overdue count, then the material,
 * how often it repeats and who it is assigned to, with progress at the end), and the training's peek over the list.
 */
export default function TrainingList({
  access,
  route,
  onNavigate,
  onCreate,
  onScopeError,
}: {
  access: WorkspaceAccess;
  route: PeopleRoute;
  onNavigate: (next: Partial<PeopleRoute>, options?: { replace?: boolean; settled?: boolean }) => void;
  onCreate: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const { t, i18n } = useTranslation("people");
  const query = useQuery(trainingsQuery(access));
  const narrow = useIsNarrow();
  const all = query.data?.trainings ?? [];
  const groups = new Map(all.flatMap((training) => training.audience.groups.map(({ id, name }) => [id, name] as const)));
  if (route.group && !groups.has(route.group)) groups.set(route.group, t("peopleList.group"));
  const search = useDebouncedSearch(route.q, (q) => onNavigate({ q, peek: null }), { maxLength: TITLE_MAX });
  const term = route.q.trim().toLocaleLowerCase(i18n.language);
  const trainings = all.filter((training) =>
    (!route.group || training.audience.groups.some(({ id }) => id === route.group))
    && training.title.toLocaleLowerCase(i18n.language).includes(term));
  const filter = (
    <FilterSelector
      label={t("trainingList.assignedGroup")}
      isLabelHidden
      options={[
        { value: "any", label: t("peopleList.anyGroup") },
        ...Array.from(groups, ([value, label]) => ({ value, label })).sort((a, b) => a.label.localeCompare(b.label)),
      ]}
      value={route.group ?? "any"}
      defaultValue="any"
      onChange={(value) => onNavigate({ group: value === "any" ? null : value, peek: null, page: 1 })}
    />
  );
  const peekIndex = route.peek ? trainings.findIndex((training) => training.id === route.peek) : -1;
  const open = (id: string | null) => onNavigate({ peek: id }, { replace: route.peek !== null, settled: true });

  const hasStatus = trainings.some(trainingStatus);
  const columns: TableColumn<Training>[] = [{
    key: "training",
    header: t("trainingList.training"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (training) => (
      <RowSummary
        title={(
          <InlineRow wrap="nowrap">
            <Icon icon={materialIcons[training.materialKind]} size="sm" color="secondary" />
            <Link
              href={peopleHref({ ...route, peek: training.id })}
              aria-current={route.peek === training.id ? "true" : undefined}
              onClick={(event) => {
                if (!isPlainLinkClick(event)) return;
                event.preventDefault();
                open(training.id);
              }}
            >
              <bdi>{training.title}</bdi>
            </Link>
          </InlineRow>
        )}
        statusSize={hasStatus ? "long" : undefined}
        status={<TrainingState training={training} />}
        columns={[
          { key: "audience", size: "date", content: audienceText(training) },
          { key: "material", size: "short", content: materialLabels[training.materialKind] },
          { key: "renewal", size: "short", content: renewalText(training.renewalMonths) },
          { key: "progress", size: "person", content: <TrainingProgress training={training} /> },
        ]}
        meta={<InlineFacts items={[materialLabels[training.materialKind], renewalText(training.renewalMonths), audienceText(training)]} />}
        date={progressText(training)}
      />
    ),
  }];

  return (
    <ContentStack>
      {(all.length > 0 || route.q || route.group) && (
        <FilterBar label={t("trainingList.trainings")}>
          <TextInput type="search" label={t("trainingList.search")} placeholder={t("trainingList.search")}
            startIcon="search" isLabelHidden enterKeyHint="search" value={search.draft}
            onChange={search.onChange} onKeyDown={search.onKeyDown} />
          {groups.size > 0 && (narrow ? <NarrowFilters activeCount={route.group ? 1 : 0}>{filter}</NarrowFilters> : filter)}
        </FilterBar>
      )}
      <RowSections>
        {query.isPending ? (
          <RegionSkeleton label={t("trainingList.loadingTrainings")} rows={5} />
        ) : query.isError && !query.data ? (
          <PageFailure kind="load" title={t("trainingList.couldNotLoadTrainings")} isRetrying={query.isRefetching}
            onRetry={() => void query.refetch()} />
        ) : trainings.length === 0 && (route.group || term) ? (
          <EmptyState variant="no-results" action={<Button label={t("peopleList.clearFilters")} variant="secondary"
            onClick={() => onNavigate({ q: "", group: null, peek: null, page: 1 })} />}>
            {term ? t("trainingList.noSearchMatch") : t("trainingList.noGroupMatch")}
          </EmptyState>
        ) : trainings.length === 0 ? (
          <EmptyState variant="first-use" hint={t("trainingList.emptyTrainings")}
            action={<Button data-create-action="true" label={t("trainingList.newTraining")} variant="secondary" onClick={onCreate} />}>
            {t("trainingList.emptyTitle")}
          </EmptyState>
        ) : (
          <>
            {query.isError && (
              <PageFailure kind="refresh" title={t("trainingList.couldNotRefreshTrainings")} loadedAt={query.dataUpdatedAt || undefined}
                isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />
            )}
            <RowSection label={t("trainingList.assigned")} count={trainings.length}>
              <RegisterTable kind="records" aria-label={t("trainingList.trainings")} data={trainings} idKey="id" columns={columns} isOneColumnList />
            </RowSection>
          </>
        )}

        {query.data && query.data.unmatched.length > 0 && (
          <UnmatchedAccounts unmatched={query.data.unmatched} pageSize={query.data.pageSize}
            page={route.page} onChange={(page) => onNavigate({ page })} />
        )}
      </RowSections>

      <OverlayPresence value={route.peek}>
        {(trainingId) => (
          <TrainingPeek
            key={trainingId}
            access={access}
            trainingId={trainingId}
            onClose={() => open(null)}
            onPrevious={peekIndex > 0 ? () => open(trainings[peekIndex - 1]?.id ?? null) : undefined}
            onNext={peekIndex >= 0 && peekIndex < trainings.length - 1 ? () => open(trainings[peekIndex + 1]?.id ?? null) : undefined}
            hasNavigation={peekIndex >= 0 && trainings.length > 1}
            onArchived={() => open(null)}
            onScopeError={onScopeError}
          />
        )}
      </OverlayPresence>
    </ContentStack>
  );
}
