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
import LeaverPeek, { OffboardingStatus } from "./LeaverPeek";
import { removalText, type OffboardingRecord } from "./offboardingTransport";
import { leaversPageQuery } from "./queries";
import {
  isLeaverPeriod,
  isLeaverState,
  peopleHref,
  type LeaverStateFilter,
  type PeopleRoute,
} from "./route";

const FIRST_PAGE = { page: 1, peek: null } as const;

const PERIOD_OPTIONS = [
  { value: "all", get label() { return translate("leaverList.anyTime"); } },
  { value: "90d", get label() { return translate("leaverList.last90Days"); } },
  { value: "12m", get label() { return translate("leaverList.last12Months"); } },
  { value: "year", get label() { return translate("leaverList.thisYear"); } },
  { value: "last_year", get label() { return translate("leaverList.lastYear"); } },
];

const stateOptions = (checklist: boolean) => [
  { value: "all", get label() { return translate("leaverList.everyState"); } },
  { value: "unresolved", label: checklist ? translate("leaverList.incomplete") : translate("leaverList.notRemovedYet") },
  { value: "overdue", get label() { return translate("leaverList.overdue"); } },
  { value: "late", label: checklist ? translate("leaverList.late") : translate("leaverList.removedLate") },
  { value: "on_time", label: checklist ? translate("leaverList.onTime") : translate("leaverList.removedOnTime") },
  { value: "nothing_to_check", get label() { return translate("status.offboarding.nothing_to_check"); } },
];

function leaverDue(record: OffboardingRecord) {
  return record.items.filter((item) => item.state === "open" || item.state === "overdue")
    .map((item) => item.deadlineOn).sort()[0];
}

function leaverProgress(record: OffboardingRecord, due: string | undefined) {
  return due
    ? <InlineFacts items={[removalText(record), <Fragment key="due">{translate("leaverList.due")} <DateText value={due} /></Fragment>]} />
    : removalText(record);
}

/**
 * The Leavers tab (DESIGN.md pattern 1, register, as one-column list rows): everyone who left in the period, newest end
 * date first, with where the removal of their access stands (overdue first in the counts), the period and state in the
 * URL, and a leaver's peek with each system and its proof over the list.
 */
export default function LeaverList({
  access,
  route,
  onNavigate,
  onOpenSetup,
  onScopeError,
}: {
  access: WorkspaceAccess;
  route: PeopleRoute;
  onNavigate: (next: Partial<PeopleRoute>, options?: { replace?: boolean; settled?: boolean }) => void;
  onOpenSetup: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("people");
  const narrow = useIsNarrow();
  const filters = { period: route.period, state: route.leaverState, page: route.page };
  const query = useQuery(leaversPageQuery(access, filters));
  const data = query.data;
  const hasChecklist = data?.systems.some((system) => system.kind === "checklist");
  const records = data?.records ?? [];
  const showEmail = records.some((record) => record.person.email);
  const showDepartment = records.some((record) => record.person.department);
  const showDue = records.some(leaverDue);
  const hasFilters = route.period !== "all" || route.leaverState !== "all";
  const peeked = route.peek ? records.find((record) => record.id === route.peek) : undefined;
  const peekIndex = peeked ? records.indexOf(peeked) : -1;
  const open = (id: string | null) => onNavigate({ peek: id }, { replace: route.peek !== null, settled: true });
  const hasMore = data ? data.page * data.pageSize < data.total : false;
  const countText = data
    ? data.total > records.length
      ? t("leaverList.shown", { total: inlineCount(data.total), shown: inlineCount(records.length) })
      : t("leaverList.total", { count: data.total, value: inlineCount(data.total) })
    : undefined;
  const showState = (state: LeaverStateFilter) => ({
    href: peopleHref({ tab: "leavers", period: route.period, leaverState: state }),
    isCurrent: route.leaverState === state,
    onClick: (event: React.MouseEvent) => {
      if (!isPlainLinkClick(event)) return;
      event.preventDefault();
      onNavigate({ ...FIRST_PAGE, leaverState: state });
    },
  });

  const columns: TableColumn<OffboardingRecord>[] = [{
    key: "leaver",
    header: t("leaverList.leaver"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (record) => {
      const due = leaverDue(record);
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
          status={<OffboardingStatus entry={record} />}
          columns={[
            { key: "left", size: "date", content: <>{t("leaverList.left")} <DateText value={record.leftOn} /></> },
            ...(showEmail ? [{ key: "email", size: "text" as const, content: record.person.email }] : []),
            ...(showDepartment ? [{ key: "department", size: "text" as const, content: record.person.department }] : []),
            { key: "progress", size: "date", content: removalText(record) },
            ...(showDue ? [{ key: "due", size: "date" as const, content: due && <>{t("leaverList.due")} <DateText value={due} /></> }] : []),
          ]}
          meta={<InlineFacts items={[
            <Fragment key="left">{t("leaverList.left")} <DateText value={record.leftOn} /></Fragment>,
            record.person.email,
            record.person.department,
          ]} />}
          metaTitle={[record.person.email, record.person.department].filter(Boolean).join(" · ")}
          date={leaverProgress(record, due)}
        />
      );
    },
  }];

  return (
    <ContentStack>
      {data && data.summary.leavers > 0 && (
        <CountLinks
          aria-label={t("leaverList.leaversSummary")}
          items={[
            { id: "overdue", label: <Text color="secondary">{t("leaverList.overdue")}</Text>, count: data.summary.overdue, ...showState("overdue") },
            { id: "open", label: <Text color="secondary">{t("leaverList.notDueYet")}</Text>, count: data.summary.open, ...showState("open") },
            { id: "late", label: <Text color="secondary">{hasChecklist ? t("leaverList.late") : t("leaverList.removedLate")}</Text>, count: data.summary.late, ...showState("late") },
            { id: "on_time", label: <Text color="secondary">{hasChecklist ? t("leaverList.onTime") : t("leaverList.removedOnTime")}</Text>, count: data.summary.onTime, ...showState("on_time") },
            ...(data.summary.nothingToCheck > 0
              ? [{ id: "nothing_to_check", label: <Text color="secondary">{t("status.offboarding.nothing_to_check")}</Text>, count: data.summary.nothingToCheck, ...showState("nothing_to_check") }]
              : []),
          ]}
        />
      )}
      <FilterBar
        label={t("leaverList.filterLeavers")}
        count={narrow && countText ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : countText}
      >
        <FilterSelector
          label={t("leaverList.left")}
          isLabelHidden
          showsRestingOption
          options={PERIOD_OPTIONS}
          value={route.period}
          defaultValue="all"
          onChange={(value) => onNavigate({ period: isLeaverPeriod(value) ? value : "all", ...FIRST_PAGE })}
        />
        <FilterSelector
          label={t("leaverList.state")}
          isLabelHidden
          options={stateOptions(Boolean(hasChecklist))}
          value={route.leaverState}
          defaultValue="all"
          onChange={(value) => onNavigate({ leaverState: isLeaverState(value) ? value : "all", ...FIRST_PAGE })}
        />
      </FilterBar>

      {query.isError && data && (
        <PageFailure kind="refresh" title={t("leaverList.couldNotRefreshLeavers")} loadedAt={query.dataUpdatedAt || undefined}
          isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />
      )}
      {query.isPending ? (
        <RegionSkeleton label={t("leaverList.loadingLeavers")} rows={6} />
      ) : query.isError && !data ? (
        <PageFailure kind="load" title={t("leaverList.couldNotLoadLeavers")} isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()} />
      ) : records.length === 0 ? (
        hasFilters ? (
          <EmptyState
            variant="no-results"
            action={<Button label={t("leaverList.clearFilters")} variant="secondary"
              onClick={() => onNavigate({ period: "all", leaverState: "all", ...FIRST_PAGE })} />}
          >
            {t("leaverList.noLeaversMatchTheFilters")}
          </EmptyState>
        ) : (
          <EmptyState variant="first-use"
            action={<Button label={hasChecklist ? t("leaverList.offboardingSettings") : t("leaverList.systemsDeadline")} variant="secondary" onClick={onOpenSetup} />}>
            {hasChecklist ? t("leaverList.emptyChecklist") : t("leaverList.emptySystems")}
          </EmptyState>
        )
      ) : (
        <>
          <RegisterTable
            kind="records"
            aria-label={t("leaverList.leavers")}
            data={records}
            idKey="id"
            columns={columns}
            isOneColumnList
            pagination={(
              <RecordPages label={t("leaverList.leaverPages")} page={route.page} hasMore={hasMore} isDisabled={query.isFetching}
                pageSize={data?.pageSize} itemCount={records.length}
                onChange={(page) => onNavigate({ page, peek: null }, { settled: true })} />
            )}
          />
        </>
      )}

      {/* Summary covers the selected period before the state filter. */}
      {route.period === "all" && hasFilters && data && !query.isPlaceholderData && (
        <FilterFooter total={data.summary.leavers} matching={data.total}
          onClear={records.length ? () => onNavigate({ period: "all", leaverState: "all", ...FIRST_PAGE }) : undefined} />
      )}
      <OverlayPresence value={route.peek}>
        {() => (
          <LeaverPeek
            access={access}
            record={peeked}
            removalDays={data?.settings.removalDays}
            checklistConfigured={Boolean(hasChecklist)}
            loading={query.isPending}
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
