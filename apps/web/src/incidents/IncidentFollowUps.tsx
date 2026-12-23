import { personOption } from "../ui/people/personOption";
import { PersonCell } from "../ui/layout/RowFacts";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useMemo, useRef, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import type { ApiError, WorkspaceAccess } from "../api";
import { formatCount, overflowLabels } from "../i18n/incidents-actions-registers";
import { RegisterLifecycle } from "../i18n/RegisterLifecycle";
import { withRegisterLocale } from "../i18n/RegisterLocale";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  EmptyState,
  FilterBar,
  FilterSelector,
  InlineFacts,
  MachineText,
  NarrowFilters,
  Page,
  PageFailure,
  Pager,
  RegisterTable,
  RowSummary,
  ViewTabs,
} from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { personFact, personName } from "../ui/Person";
import { DueText } from "../ui/status/DueText";
import { WorkspacePending } from "../WorkspaceFeedback";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { CompleteFollowUpDialog } from "./forms";
import { incidentListTabs, isListMode, listTabRoute } from "./listTabs";
import { useFollowUpOwnerChoices, useIncidentCacheSync, useIncidentFollowUps } from "./queries";
import {
  buildIncidentsRegisterSearch,
  incidentDetailHref,
  incidentsRegisterHref,
  parseIncidentsRegisterRoute,
  registerReturnQuery,
  type FollowUpStatusFilter,
  type IncidentsRegisterRoute,
} from "./route";
import type { IncidentFollowUp } from "./types";

const STATUS_FILTERS: readonly FollowUpStatusFilter[] = ["open", "completed", "all"];

/**
 * The follow-up items of every incident's closing review, newest first (the Follow-ups list of Incidents): open ones
 * at rest, narrowed by status and owner, each row opening its incident. Shown to members who manage incidents.
 */
export default function IncidentFollowUps({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const route = useMemo(() => parseIncidentsRegisterRoute(search), [search]);
  const narrow = useIsNarrow();
  const toast = useActionToast();
  const { syncAfterFollowUpChange } = useIncidentCacheSync(access);
  const [completing, setCompleting] = useState<IncidentFollowUp | null>(null);

  const filterKey = JSON.stringify([route.followUpStatus, route.followUpOwner]);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(`${filterKey}|${route.before}`);
  // The cursors that led to this page, so Previous can step back through a newest-first list.
  const [cursorTrail, setCursorTrail] = useState<{ key: string; cursors: string[] }>({ key: filterKey, cursors: [] });
  if (cursorTrail.key !== filterKey) {
    setCursorTrail({ key: filterKey, cursors: route.before ? [route.before] : [] });
  }

  const list = useIncidentFollowUps(
    access,
    {
      before: route.before,
      owner: route.followUpOwner,
      status: route.followUpStatus === "all" ? null : route.followUpStatus,
    },
    onAccessChange,
  );
  const page = list.data;
  const followUps = page?.followUps ?? [];
  const ownerChoices = useFollowUpOwnerChoices(access).data;

  // Owners are offered by name: the workspace's members, then anyone a loaded row names (a former owner too).
  const knownOwners = useRef(new Map<string, string>());
  for (const member of ownerChoices ?? []) {
    if (member.displayName.trim()) knownOwners.current.set(member.memberId, member.displayName);
  }
  for (const item of followUps) knownOwners.current.set(item.ownerMemberId, personName(item.owner));
  const ownerOptions = [...knownOwners.current].map(([value, label]) => personOption(value, label));
  if (route.followUpOwner && !knownOwners.current.has(route.followUpOwner)) {
    ownerOptions.push({ value: route.followUpOwner, label: t("selectedOwner") });
  }
  ownerOptions.sort((left, right) => left.label.localeCompare(right.label));

  function updateRoute(patch: Partial<IncidentsRegisterRoute>) {
    onNavigateSearch(buildIncidentsRegisterSearch({ ...route, ...patch }), { replace: true, settled: true });
  }

  function updateFilters(patch: Pick<Partial<IncidentsRegisterRoute>, "followUpStatus" | "followUpOwner">) {
    setCursorTrail({ key: filterKey, cursors: [] });
    updateRoute({ ...patch, before: null });
  }

  const currentPage = route.before ? Math.max(cursorTrail.cursors.length, 1) + 1 : 1;
  const hasMore = (page?.nextBefore ?? null) !== null;

  function cursorFor(targetPage: number): { before: string | null; cursors: string[] } | null {
    if (targetPage > currentPage) {
      if (!page?.nextBefore) return null;
      return { before: page.nextBefore, cursors: [...cursorTrail.cursors, page.nextBefore] };
    }
    const cursors = cursorTrail.cursors.slice(0, Math.max(targetPage - 1, 0));
    return { before: cursors.at(-1) ?? null, cursors };
  }

  function goToPage(targetPage: number) {
    const target = cursorFor(targetPage);
    if (!target) return;
    setCursorTrail({ key: filterKey, cursors: target.cursors });
    updateRoute({ before: target.before });
  }

  const returnQuery = registerReturnQuery(route);
  const showsStatus = route.followUpStatus === "all";
  // A list of one status has one kind of date, which its column names; a mixed list says it on each row.
  const factHeaders = [
    { key: "incident", label: t("incident") },
    { key: "owner", label: t("owner") },
    ...(showsStatus
      ? [{ key: "status", label: t("status") }]
      : [{ key: "date", label: route.followUpStatus === "open" ? t("due") : t("completedStatus") }]),
  ];
  const filtered = route.followUpStatus !== "open" || route.followUpOwner !== null;

  const columns: TableColumn<IncidentFollowUp>[] = [{
    key: "follow-up",
    header: t("followUpItem_plain"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (item) => (
      <RowSummary
        title={(
          <Link href={incidentDetailHref(item.incidentId, { tab: "details", from: returnQuery })}>
            {item.title}
          </Link>
        )}
        // A list of one status does not repeat it on every row.
        status={showsStatus
          ? <RegisterLifecycle kind="treatment_item" state={item.status} />
          : undefined}
        meta={(
          <InlineFacts
            items={[
              // The incident reads as one fact, so its reference never stands alone on a narrow row.
              <Text key="incident" type="supporting">
                <MachineText as="span" type="supporting">{item.incidentReference}</MachineText> {item.incidentTitle}
              </Text>,
              personFact(item.owner, [], item.ownerActive ? undefined : false),
            ]}
          />
        )}
        date={item.status === "open" ? (
          <DueText
            date={item.dueOn}
            state={item.overdue ? "overdue" : "none"}
            prefix={t("due")}
            size="supporting"
          />
        ) : item.completedAt ? (
          <Trans
            ns="incidents-actions-registers"
            i18nKey="completed"
            components={{ date: <DateText value={item.completedAt} /> }}
          />
        ) : undefined}
        keepsMenuSlot
        menu={item.status === "open" ? (
          <MoreMenu
            label={t("moreActionsForRecord", { title: item.title })}
            alignment="end"
            items={[{ id: "complete", label: t("markCompleted"), onClick: () => setCompleting(item) }]}
          />
        ) : undefined}
        columns={[
          { key: "incident", size: "detail", content: <><MachineText as="span" type="supporting">{item.incidentReference}</MachineText> {item.incidentTitle}</> },
          { key: "owner", size: "person", content: <PersonCell person={item.owner} label={personFact(item.owner, [], item.ownerActive ? undefined : false)} /> },
          { key: "date", size: "time", content: item.status === "open" ? <DueText date={item.dueOn} state={item.overdue ? "overdue" : "none"} prefix={showsStatus ? t("due") : undefined} size="supporting" /> : !item.completedAt ? undefined : showsStatus ? <Trans ns="incidents-actions-registers" i18nKey="completed" components={{ date: <DateText value={item.completedAt} /> }} /> : <DateText value={item.completedAt} /> },
        ]}
      />
    ),
  }];

  const total = page?.total ?? 0;
  const countText = page
    ? total > followUps.length
      ? t("ofFollowUpItem", { count: total, length: formatCount(followUps.length), total: formatCount(total) })
      : t("followUpItemCount", { count: total, total: formatCount(total) })
    : undefined;

  const facets = (
    <>
      <FilterSelector
        label={t("status")}
        isLabelHidden
        defaultValue="open"
        isViewSwitch
        value={route.followUpStatus}
        options={STATUS_FILTERS.map((value) => ({
          value,
          label: value === "open" ? t("open") : value === "completed" ? t("completedStatus") : t("allStatuses"),
        }))}
        onChange={(value) => updateFilters({
          followUpStatus: STATUS_FILTERS.find((status) => status === value) ?? "open",
        })}
      />
      <Selector
        label={t("owner")}
        isLabelHidden
        placeholder={t("owner")}
        hasClear
        isOptional
        value={route.followUpOwner}
        options={ownerOptions}
        onChange={(value) => updateFilters({ followUpOwner: value ?? null })}
      />
    </>
  );
  const activeFacetCount = (route.followUpStatus !== "open" ? 1 : 0) + (route.followUpOwner ? 1 : 0);
  const filterBar = page ? (
    <FilterBar
      overflowLabels={overflowLabels}
      label={t("filterFollowUps")}
      count={narrow && countText ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : countText}
    >
      {narrow ? (
        <NarrowFilters
          activeCount={activeFacetCount}
          label={overflowLabels.more}
          triggerLabel={activeFacetCount ? overflowLabels.trigger(activeFacetCount) : t("filterButton")}
        >
          {facets}
        </NarrowFilters>
      ) : facets}
    </FilterBar>
  ) : undefined;

  const listTabs = (
    <ViewTabs
      label={t("incidentLists")}
      tabs={incidentListTabs(route, true)}
      currentId="follow-ups"
      onSelect={(value) => {
        if (!isListMode(value) || value === "follow-ups") return;
        onNavigateSearch(buildIncidentsRegisterSearch(listTabRoute(route, value)), { replace: true, settled: true });
      }}
      end={filterBar}
    />
  );

  // Recording an incident belongs to the incidents list, which opens its form on arrival.
  const recordIncident = (
    <Button data-create-action="true"
      id="record-incident"
      icon={<Icon icon="oc:add" />}
      label={t("recordIncident")}
      variant="primary"
      onClick={() => onNavigateSearch(
        buildIncidentsRegisterSearch({ ...listTabRoute(route, "incidents"), openCreate: true }),
        { replace: false },
      )}
    />
  );

  if (!page && list.isLoading) return <WorkspacePending view="incidents" />;

  if (list.unavailable) {
    return withRegisterLocale(
      <Page type="register" title={t("incidents")}>
        <PageUnavailable />
      </Page>,
    );
  }

  return withRegisterLocale(
    <Page
      type="register"
      title={t("incidents")}
      primaryAction={recordIncident}
      toolbar={listTabs}
      overlays={(
        <OverlayPresence value={completing}>
          {(followUp) => (
            <CompleteFollowUpDialog
              access={access}
              incidentId={followUp.incidentId}
              followUp={followUp}
              onClose={() => setCompleting(null)}
              onCompleted={() => {
                setCompleting(null);
                markSaved(followUp.id);
                syncAfterFollowUpChange(followUp.incidentId);
                toast.done(t("followUpItemCompleted"));
              }}
              onAccessChange={onAccessChange}
            />
          )}
        </OverlayPresence>
      )}
    >
      <ContentStack>
        {list.isError && (
          page ? (
            <PageFailure
              kind="refresh"
              announcement="alert"
              title={t("followUpsCouldNotBeRefreshed")}
              loadedAt={list.loadedAt || undefined}
              onRetry={list.retry}
            />
          ) : (
            <PageFailure kind="load" title={t("followUpsCouldNotBeLoaded")} onRetry={list.retry} />
          )
        )}

        {page && followUps.length > 0 ? (
          <RegisterTable
            kind="records"
            aria-label={t("followUps")}
            aria-busy={list.isFetching}
            data={followUps}
            idKey="id"
            columns={columns}
            factHeaders={factHeaders}
            isOneColumnList
            recentlySavedRowId={recentlySavedRowId}
            onRecentlySavedEnd={clearSaved}
            pagination={(route.before !== null || hasMore) ? (
              <Pager
                label={t("followUpPages")}
                page={currentPage}
                pageSize={REGISTER_PAGE_SIZE}
                itemCount={followUps.length}
                hasMore={hasMore}
                isDisabled={list.isFetching}
                onChange={goToPage}
                getPageHref={(targetPage) => {
                  // Page 1 has no cursor (before is null), so it must not fall back to the current page's.
                  const target = cursorFor(targetPage);
                  return incidentsRegisterHref({ ...route, before: target ? target.before : route.before });
                }}
              />
            ) : undefined}
          />
        ) : page && route.before !== null && total > 0 ? (
          <EmptyState
            variant="no-results"
            action={<Button label={t("goToTheFirstPage")} variant="secondary" onClick={() => goToPage(1)} />}
          >
            {t("noFollowUpsOnThisPage")}
          </EmptyState>
        ) : page && filtered ? (
          <EmptyState
            variant="no-results"
            headingLevel={2}
            action={(
              <Button
                label={t("clearFilters")}
                variant="secondary"
                onClick={() => updateFilters({ followUpStatus: "open", followUpOwner: null })}
              />
            )}
          >
            {t("noFollowUpsMatch")}
          </EmptyState>
        ) : page && (
          <EmptyState variant="first-use" headingLevel={2} hint={t("followUpsComeFromClosingReviews")}>
            {t("noOpenFollowUps")}
          </EmptyState>
        )}
      </ContentStack>
    </Page>,
  );
}
