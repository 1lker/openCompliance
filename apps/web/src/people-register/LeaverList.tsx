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
  FilterSelector,
  InlineFacts,
  PageFailure,
  RecordPages,
  RegisterTable,
  RowSummary,
} from "../ui/layout";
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
  { value: "all", label: "Any time" },
  { value: "90d", label: "Last 90 days" },
  { value: "12m", label: "Last 12 months" },
  { value: "year", label: "This year" },
  { value: "last_year", label: "Last year" },
];

const stateOptions = (checklist: boolean) => [
  { value: "all", label: "Every state" },
  { value: "unresolved", label: checklist ? "Incomplete" : "Not removed yet" },
  { value: "overdue", label: "Overdue" },
  { value: "late", label: checklist ? "Late" : "Removed late" },
  { value: "on_time", label: checklist ? "On time" : "Removed on time" },
];

function leaverProgress(record: OffboardingRecord) {
  const due = record.items.filter((item) => item.state === "open" || item.state === "overdue")
    .map((item) => item.deadlineOn).sort()[0];
  return due
    ? <InlineFacts items={[removalText(record), <Fragment key="due">Due <DateText value={due} /></Fragment>]} />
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
  const narrow = useIsNarrow();
  const filters = { period: route.period, state: route.leaverState, page: route.page };
  const query = useQuery(leaversPageQuery(access, filters));
  const data = query.data;
  const hasChecklist = data?.systems.some((system) => system.kind === "checklist");
  const records = data?.records ?? [];
  const hasFilters = route.period !== "all" || route.leaverState !== "all";
  const peeked = route.peek ? records.find((record) => record.id === route.peek) : undefined;
  const peekIndex = peeked ? records.indexOf(peeked) : -1;
  const open = (id: string | null) => onNavigate({ peek: id }, { replace: route.peek !== null, settled: true });
  const hasMore = data ? data.page * data.pageSize < data.total : false;
  const countText = data
    ? data.total > records.length
      ? `${records.length} of ${data.total} leavers`
      : `${data.total} ${data.total === 1 ? "leaver" : "leavers"}`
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
    header: "Leaver",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (record) => (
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
            <bdi>{record.person.displayName}</bdi>
          </Link>
        )}
        status={<OffboardingStatus entry={record} />}
        meta={<InlineFacts items={[
          <Fragment key="left">Left <DateText value={record.leftOn} /></Fragment>,
          record.person.email,
          record.person.department,
        ]} />}
        metaTitle={[record.person.email, record.person.department].filter(Boolean).join(" · ")}
        date={leaverProgress(record)}
      />
    ),
  }];

  return (
    <ContentStack>
      {data && data.summary.leavers > 0 && (
        <CountLinks
          aria-label="Leavers summary"
          items={[
            { id: "overdue", label: <Text color="secondary">Overdue</Text>, count: data.summary.overdue, ...showState("overdue") },
            { id: "open", label: <Text color="secondary">Not due yet</Text>, count: data.summary.open, ...showState("open") },
            { id: "late", label: <Text color="secondary">{hasChecklist ? "Late" : "Removed late"}</Text>, count: data.summary.late, ...showState("late") },
            { id: "on_time", label: <Text color="secondary">{hasChecklist ? "On time" : "Removed on time"}</Text>, count: data.summary.onTime, ...showState("on_time") },
          ]}
        />
      )}
      <FilterBar
        label="Filter leavers"
        count={narrow && countText ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : countText}
      >
        <FilterSelector
          label="Left"
          isLabelHidden
          options={PERIOD_OPTIONS}
          value={route.period}
          defaultValue="all"
          onChange={(value) => onNavigate({ period: isLeaverPeriod(value) ? value : "all", ...FIRST_PAGE })}
        />
        <FilterSelector
          label="State"
          isLabelHidden
          options={stateOptions(Boolean(hasChecklist))}
          value={route.leaverState}
          defaultValue="all"
          onChange={(value) => onNavigate({ leaverState: isLeaverState(value) ? value : "all", ...FIRST_PAGE })}
        />
      </FilterBar>

      {query.isError && data && (
        <PageFailure kind="refresh" title="Could not refresh leavers." loadedAt={query.dataUpdatedAt || undefined}
          isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />
      )}
      {query.isPending ? (
        <RegionSkeleton label="Loading leavers" rows={6} />
      ) : query.isError && !data ? (
        <PageFailure kind="load" title="Could not load leavers." isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()} />
      ) : records.length === 0 ? (
        hasFilters ? (
          <EmptyState
            variant="no-results"
            action={<Button label="Clear filters" variant="secondary"
              onClick={() => onNavigate({ period: "all", leaverState: "all", ...FIRST_PAGE })} />}
          >
            No leavers match the filters.
          </EmptyState>
        ) : (
          <EmptyState variant="first-use"
            action={<Button label={hasChecklist ? "Offboarding settings" : "Systems & deadline"} variant="secondary" onClick={onOpenSetup} />}>
            When someone leaves the directory, through the HR roster or the workspace, they appear here with each{" "}
            {hasChecklist ? "access removal and checklist item." : "system their access must be removed from and the proof that it was."}
          </EmptyState>
        )
      ) : (
        <>
          <RegisterTable
            kind="records"
            aria-label="Leavers"
            data={records}
            idKey="id"
            columns={columns}
            isOneColumnList
            pagination={(
              <RecordPages label="Leaver pages" page={route.page} hasMore={hasMore} isDisabled={query.isFetching}
                pageSize={data?.pageSize} itemCount={records.length}
                onChange={(page) => onNavigate({ page, peek: null }, { settled: true })} />
            )}
          />
        </>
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
