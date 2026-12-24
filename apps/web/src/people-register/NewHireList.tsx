import { useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQuery } from "@tanstack/react-query";
import { Fragment } from "react";
import type { WorkspaceAccess } from "../api";
import { isNotFoundError } from "../shared/apiError";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import {
  ContentStack,
  CountLinks,
  EmptyState,
  FilterBar,
  FilterFooter,
  FilterSelector,
  InlineFacts,
  PageFailure,
  RecordPages,
  RegisterTable,
  RowSummary,
} from "../ui/layout";
import { PersonTitle } from "../ui/layout/RowFacts";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import NewHirePeek from "./NewHirePeek";
import { hasStarted, progressText, type NewHireRecord } from "./newHiresTransport";
import { PeopleStatus } from "./PeopleStatus";
import { newHirePeekQuery, newHiresPageQuery } from "./queries";
import { isLeaverPeriod, isNewHireState, peopleHref, type NewHireStateFilter, type PeopleRoute } from "./route";

const FIRST_PAGE = { page: 1, peek: null } as const;

const PERIOD_OPTIONS = [
  { value: "all", get label() { return translate("leaverList.anyTime"); } },
  { value: "90d", get label() { return translate("leaverList.last90Days"); } },
  { value: "12m", get label() { return translate("leaverList.last12Months"); } },
  { value: "year", get label() { return translate("leaverList.thisYear"); } },
  { value: "last_year", get label() { return translate("leaverList.lastYear"); } },
];

const STATE_OPTIONS = [
  { value: "all", get label() { return translate("leaverList.everyState"); } },
  { value: "unfinished", get label() { return translate("newHires.unfinished"); } },
  { value: "overdue", get label() { return translate("newHires.overdue"); } },
  { value: "completed", get label() { return translate("newHires.completed"); } },
  { value: "left", get label() { return translate("newHires.leftOpen"); } },
];

/**
 * The New hires tab (DESIGN.md pattern 1, register, as one-column list rows, like Leavers): everyone who started in
 * the period, overdue first, then newest first, with where their checklist stands, the period and state in the URL, and one person's
 * checklist in a peek over the list.
 */
export default function NewHireList({ access, route, onNavigate, onAdd, onScopeError }: {
  access: WorkspaceAccess;
  route: PeopleRoute;
  onNavigate: (next: Partial<PeopleRoute>, options?: { replace?: boolean; settled?: boolean }) => void;
  onAdd: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("people");
  const narrow = useIsNarrow();
  const query = useQuery(newHiresPageQuery(access, { period: route.period, state: route.newHireState, page: route.page }));
  const data = query.data;
  const records = data?.records ?? [];
  const listed = route.peek ? records.find((record) => record.id === route.peek) : undefined;
  // A link from My work or a notice can name someone who is not on this page of the list.
  const linked = useQuery({
    ...newHirePeekQuery(access, route.peek ?? ""),
    enabled: route.peek !== null && !query.isPending && !listed,
  });
  const peekIndex = listed ? records.indexOf(listed) : -1;
  const showEmail = records.some((record) => record.person.email);
  const showDepartment = records.some((record) => record.person.department);
  const showDue = records.some((record) => record.nextDueOn);
  const hasFilters = route.period !== "all" || route.newHireState !== "all";
  const clearFilters = () => onNavigate({ period: "all", newHireState: "all", ...FIRST_PAGE });
  const open = (id: string | null) => onNavigate({ peek: id }, { replace: route.peek !== null, settled: true });
  const countText = data
    ? data.total > records.length
      ? t("newHires.shown", { total: inlineCount(data.total), shown: inlineCount(records.length) })
      : t("newHires.total", { count: data.total, value: inlineCount(data.total) })
    : undefined;
  const showState = (state: NewHireStateFilter) => ({
    href: peopleHref({ tab: "new-hires", period: route.period, newHireState: state }),
    isCurrent: route.newHireState === state,
    onClick: (event: React.MouseEvent) => {
      if (!isPlainLinkClick(event)) return;
      event.preventDefault();
      onNavigate({ ...FIRST_PAGE, newHireState: state });
    },
  });

  const columns: TableColumn<NewHireRecord>[] = [{
    key: "new-hire",
    header: t("newHires.newHire"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (record) => {
      const started = <>{hasStarted(record) ? t("newHires.started") : t("newHires.starts")} <DateText value={record.startOn} /></>;
      const due = record.nextDueOn && <>{t("leaverList.due")} <DateText value={record.nextDueOn} /></>;
      return (
        <RowSummary
          title={(
            <Link
              href={peopleHref({ ...route, peek: record.id })}
              aria-current={route.peek === record.id ? "true" : undefined}
              onClick={(event) => {
                if (!isPlainLinkClick(event)) return;
                event.preventDefault();
                open(record.id);
              }}
            >
              <PersonTitle name={record.person.displayName} />
            </Link>
          )}
          status={<PeopleStatus kind="new_hire" state={record.state} />}
          columns={[
            { key: "started", size: "date", content: started },
            ...(showEmail ? [{ key: "email", size: "text" as const, content: record.person.email }] : []),
            ...(showDepartment ? [{ key: "department", size: "text" as const, content: record.person.department }] : []),
            { key: "progress", size: "date", content: progressText(record) },
            ...(showDue ? [{ key: "due", size: "date" as const, content: due }] : []),
          ]}
          meta={<InlineFacts items={[
            <Fragment key="started">{started}</Fragment>,
            record.person.email,
            record.person.department,
          ]} />}
          metaTitle={[record.person.email, record.person.department].filter(Boolean).join(" · ")}
          date={due ? <InlineFacts items={[progressText(record), <Fragment key="due">{due}</Fragment>]} /> : progressText(record)}
        />
      );
    },
  }];

  return (
    <ContentStack>
      {data && data.summary.newHires > 0 && (
        <CountLinks
          aria-label={t("newHires.summary")}
          items={[
            { id: "overdue", label: <Text color="secondary">{t("newHires.overdue")}</Text>, count: data.summary.overdue, ...showState("overdue") },
            { id: "unfinished", label: <Text color="secondary">{t("newHires.unfinished")}</Text>, count: data.summary.overdue + data.summary.inProgress, ...showState("unfinished") },
            { id: "completed", label: <Text color="secondary">{t("newHires.completed")}</Text>, count: data.summary.completed, ...showState("completed") },
          ]}
        />
      )}
      <FilterBar
        label={t("newHires.filter")}
        count={narrow && countText ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : countText}
      >
        <FilterSelector
          label={t("newHires.started")}
          isLabelHidden
          options={PERIOD_OPTIONS}
          value={route.period}
          defaultValue="all"
          onChange={(value) => onNavigate({ period: isLeaverPeriod(value) ? value : "all", ...FIRST_PAGE })}
        />
        <FilterSelector
          label={t("leaverList.state")}
          isLabelHidden
          options={STATE_OPTIONS}
          value={route.newHireState}
          defaultValue="all"
          onChange={(value) => onNavigate({ newHireState: isNewHireState(value) ? value : "all", ...FIRST_PAGE })}
        />
      </FilterBar>

      {query.isError && data && (
        <PageFailure kind="refresh" title={t("newHires.couldNotRefresh")} loadedAt={query.dataUpdatedAt || undefined}
          isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />
      )}
      {query.isPending ? (
        <RegionSkeleton label={t("newHires.loading")} rows={6} />
      ) : query.isError && !data ? (
        <PageFailure kind="load" title={t("newHires.couldNotLoad")} isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()} />
      ) : records.length === 0 ? (
        hasFilters ? (
          <EmptyState variant="no-results"
            action={<Button label={t("leaverList.clearFilters")} variant="secondary" onClick={clearFilters} />}>
            {t("newHires.noMatch")}
          </EmptyState>
        ) : (
          <EmptyState variant="first-use" hint={t("newHires.empty")} action={<Button data-create-action="true" label={t("newHires.add")} variant="secondary" onClick={onAdd} />}>
            {t("newHires.emptyTitle")}
          </EmptyState>
        )
      ) : (
        <RegisterTable
          kind="records"
          aria-label={t("newHires.title")}
          data={records}
          idKey="id"
          columns={columns}
          isOneColumnList
          pagination={(
            <RecordPages label={t("newHires.pages")} page={route.page} hasMore={data ? data.page * data.pageSize < data.total : false}
              isDisabled={query.isFetching} pageSize={data?.pageSize} itemCount={records.length}
              onChange={(page) => onNavigate({ page, peek: null }, { settled: true })} />
          )}
        />
      )}

      {/* The summary covers the selected period before the state filter. */}
      {route.period === "all" && hasFilters && data && !query.isPlaceholderData && (
        <FilterFooter total={data.summary.newHires} matching={data.total} onClear={records.length ? clearFilters : undefined} />
      )}
      <OverlayPresence value={route.peek}>
        {() => (
          <NewHirePeek
            access={access}
            record={listed ?? linked.data}
            loading={query.isPending || (!listed && linked.isPending)}
            onRetry={!listed && linked.isError && !isNotFoundError(linked.error) ? () => void linked.refetch() : undefined}
            onClose={() => open(null)}
            onPrevious={peekIndex > 0 ? () => open(records[peekIndex - 1]?.id ?? null) : undefined}
            onNext={peekIndex >= 0 && peekIndex < records.length - 1 ? () => open(records[peekIndex + 1]?.id ?? null) : undefined}
            hasNavigation={peekIndex >= 0 && records.length > 1}
            onScopeError={onScopeError}
          />
        )}
      </OverlayPresence>
    </ContentStack>
  );
}
