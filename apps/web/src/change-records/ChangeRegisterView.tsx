import { PersonCell } from "../ui/layout/RowFacts";
import { sortHeader } from "../ui/layout/RegisterSort";
import { visibleProperties } from "../ui/listDisplay";
import { GroupedRegister, usePageGroups } from "../ui/layout/GroupedRegister";
import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/securityOperations";
import { formatCount } from "../ui/format";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useMemo, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { BULK_SELECTION_MAX, REGISTER_PAGE_SIZE } from "../shared/limits";
import { useIsAutoHeightViewport, useIsNarrow } from "../ui/breakpoints";
import { DateRangeFilter } from "../ui/layout/DateRangeFilter";
import { useActionToast } from "../ui/feedback";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  Actions,
  ContentStack,
  FilterBar,
  InlineFacts,
  NarrowFilters,
  Page,
  PageFailure,
  PageHeaderMenu,
  RowSummary,
  SelectionToolbarFrame,
  SelectionToolbarSlot,
  bulkCountLabel,
  useBulkSelection,
  type RowColumn,
} from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { personName } from "../ui/Person";
import { SortMenu } from "../ui/SortMenu";
import { EmptyState as OcEmptyState, Pager } from "../ui/states";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { canApproveChanges, canCreateChange, canManageChanges, type ChangeActionKind } from "./changeActions";
import {
  ApproveChangeDialog,
  CloseChangeDialog,
  NotCarriedOutDialog,
  EmergencyWindowSettingDialog,
  RejectChangeDialog,
  ReturnToDraftDialog,
  SeveralNotCarriedOutDialog,
  SubmitForApprovalDialog,
} from "./ChangeApprovalDialogs";
import { ChangeCsvImportDrawer } from "./ChangeCsvImportDrawer";
import { ChangeImplementationDrawer } from "./ChangeImplementationDrawer";
import { ChangeRecordFormDrawer } from "./ChangeRecordFormDrawer";
import { ChangeRecordPeek } from "./ChangeRecordPeek";
import { ChangeRowStatus, changeScheduleFact } from "./ChangeStatusText";
import {
  CHANGE_CATEGORIES,
  CHANGE_CATEGORY_SHORT_LABEL_KEYS,
  CHANGE_SOURCES,
  CHANGE_SOURCE_LABEL_KEYS,
  CHANGE_STATES,
  CHANGE_STATE_LABEL_KEYS,
  CHANGE_TYPES,
  CHANGE_TYPE_LABEL_KEYS,
  changeWorkLabelKeys,
} from "./constants";
import { useChangeMutationsSync, useChangeRegisterQuery, otherChangeApproverStatus } from "./queries";
import {
  buildChangeRegisterSearch,
  CHANGE_SORT_OPTIONS,
  DEFAULT_CHANGE_SORT,
  changePeekHref,
  changeRecordHref,
  changeRegisterHref,
  hasActiveChangeFilters,
  parseChangeRegisterRoute,
  type ChangeRegisterRoute,
} from "./route";
import type { ChangesToEnd } from "./transport";
import type {
  ChangeCategory,
  ChangeRecord,
  ChangeSettings,
  ChangeSource,
  ChangeState,
  ChangeType,
  CsvImportResult,
  ChangeSort,
} from "./types";
import { ActionLink } from "../ui/layout/ActionLink";
import { PageUnavailable } from "../routes/ViewUnavailable";

/**
 * Non-code change register (`/changes`).
 * Follows the Astryx `table-filter` template, `DESIGN.md` pattern 1 (register list + peek),
 * `DESIGN-BAR.md`, and `DESIGN-GATE.md` checks 1–14.
 */
export default function ChangeRegisterView({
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
  const { t } = useTranslation(["security-operations", "workspace-admin"]);
  const narrow = useIsNarrow();
  const isAutoHeight = useIsAutoHeightViewport();
  const toast = useActionToast();
  const route = useMemo(() => parseChangeRegisterRoute(search), [search]);
  const registerFilters = useMemo(() => {
    const { peekId: _peekId, ...filters } = route;
    return filters;
  }, [route]);

  const [creating, setCreating] = useState(false);
  const [importing, setImporting] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [activeAction, setActiveAction] = useState<{ kind: ChangeActionKind; record: ChangeRecord } | null>(null);

  const filterSig = JSON.stringify([route.q, route.from, route.to, route.state, route.type, route.category, route.source, route.work, route.workState, route.sort]);
  const savedRowScopeKey = JSON.stringify([filterSig, route.page]);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(savedRowScopeKey);

  const listFilters = {
    q: route.q,
    from: route.from,
    to: route.to,
    state: route.state,
    changeType: route.type,
    category: route.category,
    source: route.source,
    work: route.work,
    workState: route.workState,
    sort: route.sort,
    page: route.page,
  };
  const list = useChangeRegisterQuery(access, listFilters, onAccessChange);
  const { invalidateListAndRecord, invalidateSettings } = useChangeMutationsSync(access);

  const canCreate = canCreateChange(access);
  const canManage = canManageChanges(access);
  const closeRecord = activeAction?.kind === "close" ? activeAction.record : null;
  const closeOtherApprover = otherChangeApproverStatus(
    access,
    closeRecord,
    Boolean(
      closeRecord
      && closeRecord.changeType === "emergency"
      && closeRecord.state === "implemented"
      && closeRecord.approvedAt === null
      && canManage,
    ),
  );
  const filtered = hasActiveChangeFilters(route);

  const searchBox = useDebouncedSearch(route.q, (committed) => {
    onNavigateSearch(
      buildChangeRegisterSearch({
        ...route,
        q: committed,
        page: 1,
        peekId: null,
      }),
      { replace: true, settled: true },
    );
  }, { discardOn: `${route.page}|${route.peekId}` });

  function updateFilters(patch: Partial<Omit<ChangeRegisterRoute, "q">>) {
    const q = searchBox.takeCommittedDraft();
    onNavigateSearch(
      buildChangeRegisterSearch({
        ...route,
        // My work asks about approved changes only, so another state leaves its filter behind.
        ...(patch.state !== undefined && { work: null, workState: null }),
        ...patch,
        q,
        page: 1,
        peekId: null,
      }),
      { replace: true, settled: true },
    );
  }

  function clearFilters() {
    searchBox.reset("");
    onNavigateSearch(
      buildChangeRegisterSearch({
        q: "",
        from: "",
        to: "",
        state: null,
        type: null,
        category: null,
        source: null,
        work: null,
        workState: null,
        grouped: route.grouped,
        hidden: route.hidden,
        sort: route.sort,
        page: 1,
        peekId: null,
      }),
      { replace: true, settled: true },
    );
  }

  function openPeek(changeId: string, replace = route.peekId !== null) {
    onNavigateSearch(buildChangeRegisterSearch({ ...route, peekId: changeId }), { replace, settled: true });
  }

  function closePeek() {
    onNavigateSearch(buildChangeRegisterSearch({ ...route, peekId: null }), { unwindPeek: true, settled: true });
  }

  function targetPageRoute(targetPage: number): ChangeRegisterRoute {
    return { ...route, page: targetPage, peekId: null };
  }

  function goToPage(targetPage: number) {
    onNavigateSearch(buildChangeRegisterSearch(targetPageRoute(targetPage)), { replace: true, settled: true });
  }

  function handleRecordSaved(saved: ChangeRecord, message: string) {
    setCreating(false);
    setActiveAction(null);
    list.reinstate();
    list.remember(saved);
    markSaved(saved.id);
    invalidateListAndRecord(saved.id);
    toast.done(message);
    if (!narrow && !route.peekId) {
      openPeek(saved.id, false);
    }
  }

  function handleImported(result: CsvImportResult, message: string) {
    setImporting(false);
    list.reinstate();
    invalidateListAndRecord();
    toast.done(message || t("changes.importedCount", { count: result.createdCount, value: formatInlineCount(result.createdCount) }));
  }

  function handleSettingsSaved(_settings: ChangeSettings, message: string) {
    setSettingsOpen(false);
    invalidateSettings();
    toast.done(message);
  }

  const rows = list.items ?? [];
  const groups = usePageGroups(access, "changes", {
    rows, keyOf: route.grouped ? (row) => row.changeType : undefined, peekId: route.peekId,
  });
  // Only approved changes can end as not carried out, so the list offers a selection once it shows those alone.
  const canEndSeveral = canManage && !narrow && route.state === "approved";
  const selection = useBulkSelection({
    rows: groups.visible,
    idKey: "id",
    getLabel: (row) => row.title,
    limit: BULK_SELECTION_MAX,
    // "Every matching change" belongs to the filters it was offered under, so another filter starts a new selection.
    scopeKey: JSON.stringify([...sessionScopeKey(access), canEndSeveral, filterSig]),
  });
  // The matching changes the member took, by the digest the list had then.
  const [allMatching, setAllMatching] = useState<string | null>(null);
  const [toEnd, setToEnd] = useState<ChangesToEnd | null>(null);
  const picked = selection.items.length;
  const { matching } = list;
  const offersAll = matching !== null && selection.selectAll.value === true && matching.count > picked;
  // Unticking a row, or a list that changed since, narrows "every matching change" back to the rows ticked.
  const endsAll = canEndSeveral && offersAll && allMatching === matching.digest;
  if (allMatching !== null && !endsAll) setAllMatching(null);

  function clearSelection() {
    setAllMatching(null);
    selection.clear();
  }

  const shown = visibleProperties(route, route.grouped ? "type" : undefined);
  const peekIndex = route.peekId ? groups.visible.findIndex((item) => item.id === route.peekId) : -1;
  const peekRecord = peekIndex >= 0 ? groups.visible[peekIndex] : undefined;
  const previousRecord = peekIndex > 0 ? groups.visible[peekIndex - 1] : undefined;
  const nextRecord = peekIndex >= 0 && peekIndex < groups.visible.length - 1 ? groups.visible[peekIndex + 1] : undefined;
  // DESIGN.md 1.6: hide the peek while a form drawer is open so two drawers are never visible at once.
  const formDrawerOpen = creating || importing || activeAction?.kind === "edit" || activeAction?.kind === "implement";

  // Wide: the title opens the peek in place; narrow: it opens the record, as before.
  const titleLink = (record: ChangeRecord) => {
    const isCurrent = route.peekId === record.id;
    if (narrow) {
      return (
        <Link href={changeRecordHref(record.id, "overview", registerFilters)} aria-current={isCurrent ? "true" : undefined}>
          {record.title}
        </Link>
      );
    }
    return (
      <Link
        href={changePeekHref(route, record.id)}
        aria-current={isCurrent ? "true" : undefined}
        onClick={(event) => {
          if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
          event.preventDefault();
          openPeek(record.id, route.peekId !== null);
        }}
      >
        {record.title}
      </Link>
    );
  };

  // One column of two-line rows at every width (list-row spec): the title with its status at the end of the title
  // line, over the change number, type and requester, with the date the register sorts by at the end of that line, under
  // the status.
  const columns: TableColumn<ChangeRecord>[] = [{
    key: "change",
    header: t("changes.change"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (record) => (
      <RowSummary
        title={titleLink(record)}
        status={<ChangeRowStatus record={record} />}
        meta={(
          <InlineFacts
            items={[
              shown("number") && t("changes.number", { id: record.id }),
              shown("type") && t(CHANGE_TYPE_LABEL_KEYS[record.changeType]),
              shown("requester") && (record.requester ? personName(record.requester) : t("changes.unknownMember")),
            ]}
          />
        )}
        date={shown("schedule") && changeScheduleFact(record)}
        columns={([
          { key: "number", size: "short", content: t("changes.number", { id: record.id }) },
          { key: "type", size: "short", content: t(CHANGE_TYPE_LABEL_KEYS[record.changeType]) },
          { key: "requester", size: "person", content: record.requester ? <PersonCell person={record.requester} label={personName(record.requester)} /> : t("changes.unknownMember") },
          { key: "schedule", size: "time", content: changeScheduleFact(record) },
        ] satisfies RowColumn[]).filter(({ key }) => shown(key))}
      />
    ),
  }];

  const isEmptyRegister = Boolean(
    list.items && !filtered && route.page === 1 && list.total === 0 && rows.length === 0,
  );
  const showFilters = filtered || route.sort !== DEFAULT_CHANGE_SORT || route.page > 1 || Boolean(list.items && (list.total > 0 || rows.length > 0));
  const { hasMore } = list;
  // The count is a plain number; "of" appears only when this page holds part of what matches.
  const countText = list.items && !isEmptyRegister
    ? list.total > rows.length
      ? t("changes.partialCount", { count: list.total, shown: formatInlineCount(rows.length), total: formatInlineCount(list.total) })
      : t("changes.count", { count: list.total, value: formatInlineCount(list.total) })
    : undefined;

  const emergencyWindowHours = list.settings?.emergencyApprovalWindowHours ?? null;
  const emergencyWindowSummary = emergencyWindowHours !== null
    ? t("changes.hours", { count: emergencyWindowHours, value: formatCount(emergencyWindowHours) })
    : t("changes.notSet");
  const readOnlyWindowNote = !isEmptyRegister && !canManage && emergencyWindowHours !== null ? (
    <Text type="supporting" color="secondary">{t("changes.windowSummary", { duration: emergencyWindowSummary })}</Text>
  ) : undefined;

  const stateOptions = CHANGE_STATES.map((state) => ({ value: state, label: t(CHANGE_STATE_LABEL_KEYS[state]) }));
  const typeOptions = CHANGE_TYPES.map((type) => ({ value: type, label: t(CHANGE_TYPE_LABEL_KEYS[type]) }));
  const categoryOptions = CHANGE_CATEGORIES.map((category) => ({
    value: category,
    label: t(CHANGE_CATEGORY_SHORT_LABEL_KEYS[category]),
  }));
  const sourceOptions = CHANGE_SOURCES.map((source) => ({ value: source, label: t(CHANGE_SOURCE_LABEL_KEYS[source]) }));

  const activeSecondaryFilterCount = [
    // A first and a last day are one filter, the date range.
    route.from || route.to,
    route.state,
    route.type,
    route.category,
    route.source,
    route.work,
  ].filter(Boolean).length;

  const searchInput = (
    <TextInput
      label={t("changes.search")}
      isLabelHidden
      placeholder={t(narrow ? "changes.searchNarrow" : "changes.searchPlaceholder")}
      type="search"
      enterKeyHint="search"
      startIcon="search"
      hasClear
      value={searchBox.draft}
      onChange={searchBox.onChange}
      onKeyDown={searchBox.onKeyDown}
    />
  );

  const facetSelectors = (
    <>
      <Selector
        label={t("changes.state")}
        isLabelHidden
        placeholder={t("changes.state")}
        hasClear
        value={route.state ?? null}
        options={stateOptions}
        onChange={(value) => updateFilters({ state: (value as ChangeState | null) ?? null })}
      />
      <Selector
        label={t("changes.type")}
        isLabelHidden
        placeholder={t("changes.type")}
        hasClear
        value={route.type ?? null}
        options={typeOptions}
        onChange={(value) => updateFilters({ type: (value as ChangeType | null) ?? null })}
      />
      <Selector
        label={t("changes.category")}
        isLabelHidden
        placeholder={t("changes.category")}
        hasClear
        value={route.category ?? null}
        options={categoryOptions}
        onChange={(value) => updateFilters({ category: (value as ChangeCategory | null) ?? null })}
      />
      <Selector
        label={t("changes.source")}
        isLabelHidden
        placeholder={t("changes.source")}
        hasClear
        value={route.source ?? null}
        options={sourceOptions}
        onChange={(value) => updateFilters({ source: (value as ChangeSource | null) ?? null })}
      />
      {route.work && (
        <Selector
          label={t("changes.myWork")}
          isLabelHidden
          hasClear
          value={route.work}
          options={[{ value: route.work, label: changeWorkLabelKeys(route.work, route.workState).map((key) => t(key)).join(" · ") }]}
          onChange={(value) => { if (value === null) updateFilters({ work: null, workState: null }); }}
        />
      )}
    </>
  );

  // The period is one filter: a first and a last day chosen together.
  const periodFilter = (
    <DateRangeFilter
      label={t("changes.period")}
      from={route.from || undefined}
      to={route.to || undefined}
      onChange={(range) => updateFilters({ from: range.from ?? "", to: range.to ?? "" })}
    />
  );

  const primaryHeaderAction = canCreate ? (
    <Button data-create-action="true" data-command-id="create-change" label={t("changes.newChange")} variant="primary" onClick={() => setCreating(true)} />
  ) : undefined;

  const secondaryHeaderActions = canManage ? (
    <>
      <Button label={t("changes.importCsv")} variant="secondary" onClick={() => setImporting(true)} />
      <PageHeaderMenu
        label={t("changes.registerActions")}
        items={[
          {
            label: t("changes.emergencyWindow"),
            description: emergencyWindowSummary,
            onClick: () => setSettingsOpen(true),
          },
        ]}
      />
    </>
  ) : undefined;

  const overlays = (
    <>
      <ChangeRecordPeek
        access={access}
        isOpen={Boolean(route.peekId) && !formDrawerOpen}
        changeId={route.peekId}
        listRecord={peekRecord}
        registerFilters={registerFilters}
        hasNavigation={Boolean(previousRecord || nextRecord)}
        onPrevious={previousRecord ? () => openPeek(previousRecord.id, true) : undefined}
        onNext={nextRecord ? () => openPeek(nextRecord.id, true) : undefined}
        onClose={closePeek}
        onAction={(kind, record) => setActiveAction({ kind, record })}
        onAccessChange={onAccessChange}
      />

      <ChangeRecordFormDrawer
        isOpen={creating}
        access={access}
        record={null}
        onClose={() => setCreating(false)}
        onSaved={handleRecordSaved}
        onAccessChange={onAccessChange}
      />
      <ChangeRecordFormDrawer
        isOpen={activeAction?.kind === "edit"}
        access={access}
        record={activeAction?.kind === "edit" ? activeAction.record : null}
        onClose={() => setActiveAction(null)}
        onSaved={handleRecordSaved}
        onAccessChange={onAccessChange}
      />
      <ChangeImplementationDrawer
        isOpen={activeAction?.kind === "implement"}
        access={access}
        record={activeAction?.kind === "implement" ? activeAction.record : null}
        onClose={() => setActiveAction(null)}
        onSaved={handleRecordSaved}
        onAccessChange={onAccessChange}
      />
      <SubmitForApprovalDialog
        isOpen={activeAction?.kind === "submit"}
        access={access}
        record={activeAction?.kind === "submit" ? activeAction.record : null}
        onStale={invalidateListAndRecord}
        onClose={() => setActiveAction(null)}
        onSaved={handleRecordSaved}
        onAccessChange={onAccessChange}
      />
      <ReturnToDraftDialog
        isOpen={activeAction?.kind === "return_to_draft"}
        access={access}
        record={activeAction?.kind === "return_to_draft" ? activeAction.record : null}
        onClose={() => setActiveAction(null)}
        onSaved={handleRecordSaved}
        onAccessChange={onAccessChange}
      />
      <ApproveChangeDialog
        isOpen={activeAction?.kind === "approve"}
        access={access}
        record={activeAction?.kind === "approve" ? activeAction.record : null}
        onStale={invalidateListAndRecord}
        onClose={() => setActiveAction(null)}
        onSaved={handleRecordSaved}
        onAccessChange={onAccessChange}
      />
      <RejectChangeDialog
        isOpen={activeAction?.kind === "reject"}
        access={access}
        record={activeAction?.kind === "reject" ? activeAction.record : null}
        onStale={invalidateListAndRecord}
        onClose={() => setActiveAction(null)}
        onSaved={handleRecordSaved}
        onAccessChange={onAccessChange}
      />
      <NotCarriedOutDialog
        isOpen={activeAction?.kind === "not_carried_out"}
        access={access}
        record={activeAction?.kind === "not_carried_out" ? activeAction.record : null}
        onClose={() => setActiveAction(null)}
        onSaved={handleRecordSaved}
        onAccessChange={onAccessChange}
      />
      <SeveralNotCarriedOutDialog
        access={access}
        target={toEnd}
        onClose={(isStale) => {
          setToEnd(null);
          if (!isStale) return;
          clearSelection();
          invalidateListAndRecord();
        }}
        onSaved={(message) => {
          setToEnd(null);
          clearSelection();
          list.reinstate();
          invalidateListAndRecord();
          toast.done(message);
        }}
        onAccessChange={onAccessChange}
      />
      <CloseChangeDialog
        isOpen={activeAction?.kind === "close"}
        access={access}
        record={closeRecord}
        allowSoloEmergencyClose={closeOtherApprover === "none"}
        onApproverChange={() => {
          if (!closeRecord) return;
          setActiveAction({ kind: "close", record: { ...closeRecord, independentApproverAvailable: true } });
          invalidateListAndRecord(closeRecord.id);
        }}
        onClose={() => setActiveAction(null)}
        onSaved={handleRecordSaved}
        onAccessChange={onAccessChange}
      />
      <ChangeCsvImportDrawer
        isOpen={importing}
        access={access}
        onClose={() => setImporting(false)}
        onImported={handleImported}
        onAccessChange={onAccessChange}
      />
      <EmergencyWindowSettingDialog
        isOpen={settingsOpen}
        access={access}
        settings={list.settings}
        onClose={() => setSettingsOpen(false)}
        onSaved={handleSettingsSaved}
        onAccessChange={onAccessChange}
      />
    </>
  );

  if (list.status === "unavailable") {
    // An open form stays over the withdrawn register with what the member typed; the session decides whether the
    // screen stays.
    return (
      <Page
        type="register"
        overlays={formDrawerOpen || activeAction !== null ? overlays : undefined}
      >
        <PageUnavailable />
      </Page>
    );
  }

  const clearFiltersAction = filtered && rows.length > 0 ? (
    <Button label={t("changes.clearFilters")} variant="secondary" onClick={clearFilters} />
  ) : undefined;
  const changeSort = (sort: ChangeSort) => updateFilters({ sort });
  const sortHeaders = {
    title: sortHeader(route.sort, changeSort, t("changes.change"), "title_asc", "title_desc"),
    facts: shown("schedule") ? [{
      key: "schedule",
      ...sortHeader(route.sort, changeSort, t("changeSchedule"), "date_asc", "date_desc"),
    }] : [],
  };
  const factHeaders = [...([
    { key: "number", label: t("changeNumber") },
    { key: "type", label: t("changes.type") },
    { key: "requester", label: t("changes.requester") },
    { key: "schedule", label: t("changeSchedule") },
  ] as const).filter(({ key }) => shown(key)), { key: "status", label: t("changes.state") }];
  const sortControl = (
    <SortMenu
      settings={{
        display: route,
        groupLabel: t("changes.type"),
        pageOnly: true,
        properties: {
          number: t("changeNumber"),
          ...(!route.grouped ? { type: t("changes.type") } : {}),
          requester: t("changes.requester"),
          schedule: t("changeSchedule"),
        },
        onDisplayChange: (display) => onNavigateSearch(buildChangeRegisterSearch({ ...route, ...display }), { replace: true, settled: true }),
      }}
      options={CHANGE_SORT_OPTIONS.map(({ value, labelKey }) => ({ value, label: t(labelKey) }))}
      value={route.sort}
      onChange={changeSort}
    />
  );
  const toolbarEndContent = (
    <>
      {readOnlyWindowNote}
      {clearFiltersAction}
      {sortControl}
    </>
  );

  const registerToolbar = showFilters ? (
    narrow ? (
      <FilterBar
        label={t("changes.filterChanges")}
        count={countText ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : undefined}
        endContent={toolbarEndContent}
      >
        {searchInput}
        <NarrowFilters activeCount={activeSecondaryFilterCount}>
{periodFilter}
            {facetSelectors}
</NarrowFilters>
      </FilterBar>
    ) : (
      <FilterBar label={t("changes.filterChanges")} count={countText} endContent={toolbarEndContent}>
        {searchInput}
        {facetSelectors}
        {periodFilter}
      </FilterBar>
    )
  ) : undefined;

  const selectionToolbar = canEndSeveral && picked > 0 ? (
    <SelectionToolbarFrame
      aria-label={t("changes.selection")}
      selection={{ selectedCount: endsAll ? matching.count : picked, clearSelection }}
      label={t("changes.selection")}
      clearLabel={t("vulnerabilities.unselectAll")}
      renderSelectionLabel={(count) => (endsAll ? t("changes.allMatchingSelected", { value: formatInlineCount(count) }) : bulkCountLabel(count, offersAll ? matching.count : BULK_SELECTION_MAX))}
      startContent={(
        <Actions>
          <Button
            label={t("changes.recordNotCarriedOut")}
            variant="secondary"
            onClick={() => setToEnd(endsAll ? { filters: listFilters, matching } : { changeIds: selection.items.map(({ id }) => id) })}
          />
          {offersAll && (
            <Button
              label={endsAll ? t("changes.selectOnlyThisPage") : t("changes.selectAllMatching", { value: formatInlineCount(matching.count) })}
              variant="ghost"
              onClick={() => setAllMatching(endsAll ? null : matching.digest)}
            />
          )}
        </Actions>
      )}
    />
  ) : undefined;

  return (
    <Page
      type="register"
      primaryAction={primaryHeaderAction}
      secondaryActions={secondaryHeaderActions}
      toolbar={canEndSeveral ? <SelectionToolbarSlot filterBar={registerToolbar} selectionToolbar={selectionToolbar} /> : registerToolbar}
      overlays={overlays}
    >
      <ContentStack>
        {list.status === "error" && list.items && (
          <PageFailure
            kind="refresh"
            title={t("changes.refreshFailed")}
            description={list.loadedAt ? undefined : t("changes.lastList")}
            loadedAt={list.loadedAt || undefined}
            onRetry={list.retry}
          />
        )}

        {!list.items && list.status === "loading" ? (
          <PageSkeleton kind="register" label={t("changes.loadingChanges")} />
        ) : !list.items && list.status === "error" ? (
          <PageFailure
            kind="load"
            title={t("changes.loadFailed")}
            description={t("changes.retryRegister")}
            onRetry={list.retry}
          />
        ) : rows.length > 0 ? (
          <>
          {canManage && narrow && route.state === "approved" && list.total > 1 && (
            <Text type="supporting" color="secondary">{t("changes.endSeveralOnWideScreen")}</Text>
          )}
          <GroupedRegister
            groups={groups}
            groupLabel={(row) => t(CHANGE_TYPE_LABEL_KEYS[row.changeType])}
            kind="records"
            aria-label={t("changes.records")}
            aria-busy={list.busy}
            data={rows}
            idKey="id"
            columns={columns}
            factHeaders={factHeaders}
            sortHeaders={sortHeaders}
            isOneColumnList
            plugins={canEndSeveral ? { selection: selection.plugin } : undefined}
            selectAll={canEndSeveral ? selection.selectAll : undefined}
            recentlySavedRowId={recentlySavedRowId}
            onRecentlySavedEnd={clearSaved}
            pagination={(route.page > 1 || hasMore) ? (
              <Pager
                label={t("changes.registerPages")}
                page={route.page}
                pageSize={REGISTER_PAGE_SIZE}
                totalItems={list.total}
                hasMore={hasMore}
                onChange={goToPage}
                getPageHref={(target) => changeRegisterHref(targetPageRoute(target))}
              />
            ) : undefined}
          />
          {isAutoHeight && selectionToolbar}
          </>
        ) : route.page > 1 && list.total > 0 ? (
          <EmptyState
            isCompact
            headingLevel={2}
            title={t("changes.pageEmpty")}
            description={t("changes.pageEmptyHelp")}
            actions={<ActionLink href={changeRegisterHref(targetPageRoute(1))} label={t("changes.firstPage")} />}
          />
        ) : filtered ? (
          <OcEmptyState variant="no-results"
            headingLevel={2}
            action={<Button label={t("changes.clearFilters")} variant="secondary" onClick={clearFilters} />}>
            {t("changes.noMatches")}
          </OcEmptyState>
        ) : (
          <OcEmptyState variant="first-use" keepsFilters headingLevel={2}
            hint={canCreate
              ? t("changes.emptyHelp")
              : canApproveChanges(access) ? t("changes.approverEmptyHelp") : t("changes.auditEmptyHelp")}
            action={canCreate
              ? <Button data-create-action="true" data-command-id="create-change" label={t("changes.newChange")} variant="secondary" onClick={() => setCreating(true)} />
              : undefined}>
            {t("changes.empty")}
          </OcEmptyState>
        )}
      </ContentStack>
    </Page>
  );
}
