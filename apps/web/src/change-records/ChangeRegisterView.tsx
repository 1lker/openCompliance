import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useIsCompact, useIsNarrow } from "../ui/breakpoints";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  ContentStack,
  FilterBar,
  InlineFact,
  InlineFacts,
  InlineRow,
  ItemLines,
  Page,
  PageFailure,
  PageHeaderMenu,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { Person, personName, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { canCreateChange, canManageChanges, type ChangeActionKind } from "./changeActions";
import {
  ApproveChangeDialog,
  CloseChangeDialog,
  EmergencyWindowSettingDialog,
  RejectChangeDialog,
  ReturnToDraftDialog,
  SubmitForApprovalDialog,
} from "./ChangeApprovalDialogs";
import { ChangeCsvImportDrawer } from "./ChangeCsvImportDrawer";
import { ChangeImplementationDrawer } from "./ChangeImplementationDrawer";
import { ChangeRecordFormDrawer } from "./ChangeRecordFormDrawer";
import { ChangeRecordPeek } from "./ChangeRecordPeek";
import { ChangeStateText, EmergencyApprovalStatusText } from "./ChangeStatusText";
import {
  CHANGE_CATEGORIES,
  CHANGE_CATEGORY_SHORT_LABELS,
  CHANGE_SOURCES,
  CHANGE_SOURCE_LABELS,
  CHANGE_STATES,
  CHANGE_STATE_LABELS,
  CHANGE_TYPES,
  CHANGE_TYPE_LABELS,
  CHANGES_VIEW_DESCRIPTION,
} from "./constants";
import { useChangeMutationsSync, useChangeRegisterQuery, useHasOtherChangeApprover } from "./queries";
import {
  buildChangeRegisterSearch,
  changePeekHref,
  changeRecordHref,
  changeRegisterHref,
  hasActiveChangeFilters,
  parseChangeRegisterRoute,
  type ChangeRegisterRoute,
} from "./route";
import type {
  ChangeCategory,
  ChangeRecord,
  ChangeSettings,
  ChangeSource,
  ChangeState,
  ChangeType,
  CsvImportResult,
} from "./types";

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

function dateValue(value: string): DateInputProps["value"] {
  return ISO_DATE.test(value) ? (value as DateInputProps["value"]) : undefined;
}

function renderStateCell(record: ChangeRecord) {
  const needsEmergencyReviewNote =
    record.changeType === "emergency"
    && record.state === "implemented"
    && record.approvedAt === null
    && record.emergencyApprovalStatus !== "not_applicable";
  if (needsEmergencyReviewNote) {
    return (
      <EmergencyApprovalStatusText
        status={record.emergencyApprovalStatus}
        dueAt={record.emergencyApprovalDueAt}
        detail={record.emergencyApprovalDueAt
          ? <>due <DateText value={record.emergencyApprovalDueAt} /></>
          : undefined}
      />
    );
  }
  return (
    <ChangeStateText
      state={record.state}
      implementedWithoutApproval={record.implementedWithoutApproval}
    />
  );
}

function renderNarrowTimeSummary(record: ChangeRecord) {
  if (record.actualAt) {
    return (
      <Text type="supporting" color="secondary">
        Actual <DateText value={record.actualAt} withTime />
      </Text>
    );
  }
  if (record.plannedAt) {
    return (
      <Text type="supporting" color="secondary">
        Planned <DateText value={record.plannedAt} withTime />
      </Text>
    );
  }
  return <Text type="supporting" color="secondary">No time recorded</Text>;
}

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
  const narrow = useIsNarrow();
  const tablet = useIsCompact();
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

  // Cursor history for paging backward cleanly across cursor pages within the same filter set.
  const pageCursorsRef = useRef<{ filterSig: string; cursors: Array<string | null> }>({
    filterSig: "",
    cursors: [null],
  });
  const filterSig = JSON.stringify([route.q, route.from, route.to, route.state, route.type, route.category, route.source]);
  const savedRowScopeKey = JSON.stringify([filterSig, route.after, route.page]);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(savedRowScopeKey);
  if (pageCursorsRef.current.filterSig !== filterSig) {
    pageCursorsRef.current = { filterSig, cursors: [null] };
  }

  const list = useChangeRegisterQuery(
    access,
    {
      q: route.q,
      from: route.from,
      to: route.to,
      state: route.state,
      changeType: route.type,
      category: route.category,
      source: route.source,
      after: route.after,
    },
    onAccessChange,
  );
  const { invalidateListAndRecord, invalidateApprovers, invalidateSettings } = useChangeMutationsSync(access);

  const canCreate = canCreateChange(access);
  const canManage = canManageChanges(access);
  const closeRecord = activeAction?.kind === "close" ? activeAction.record : null;
  const closeOtherApprover = useHasOtherChangeApprover(
    access,
    closeRecord?.requesterMemberId ?? null,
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
        after: null,
        page: 1,
        peekId: null,
      }),
      { replace: true, settled: true },
    );
  });

  function updateFilters(patch: Partial<ChangeRegisterRoute>) {
    const q = "q" in patch ? (patch.q ?? "") : searchBox.takeCommittedDraft();
    if ("q" in patch) searchBox.reset(q);
    onNavigateSearch(
      buildChangeRegisterSearch({
        ...route,
        ...patch,
        q,
        after: null,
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
        after: null,
        page: 1,
        peekId: null,
      }),
      { replace: true, settled: true },
    );
  }

  function openPeek(changeId: string, replace = route.peekId !== null) {
    searchBox.discardPending();
    onNavigateSearch(buildChangeRegisterSearch({ ...route, peekId: changeId }), { replace, settled: true });
  }

  function closePeek() {
    onNavigateSearch(buildChangeRegisterSearch({ ...route, peekId: null }), { unwindPeek: true, settled: true });
  }

  function targetPageRoute(targetPage: number): ChangeRegisterRoute {
    if (targetPage <= 1) {
      return { ...route, after: null, page: 1, peekId: null };
    }
    if (targetPage > route.page && list.nextAfter) {
      return { ...route, after: list.nextAfter, page: route.page + 1, peekId: null };
    }
    const previousCursor = pageCursorsRef.current.cursors[targetPage - 1] ?? null;
    return { ...route, after: previousCursor, page: previousCursor ? targetPage : 1, peekId: null };
  }

  function goToPage(targetPage: number) {
    searchBox.discardPending();
    if (targetPage > route.page && list.nextAfter) {
      const nextStack = [...pageCursorsRef.current.cursors.slice(0, route.page), list.nextAfter];
      pageCursorsRef.current = { filterSig, cursors: nextStack };
    }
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
    toast.done(message || `Imported ${result.createdCount} ${result.createdCount === 1 ? "change" : "changes"}.`);
  }

  function handleSettingsSaved(_settings: ChangeSettings, message: string) {
    setSettingsOpen(false);
    invalidateSettings();
    toast.done(message);
  }

  const rows = list.items ?? [];
  const peekIndex = route.peekId ? rows.findIndex((item) => item.id === route.peekId) : -1;
  const peekRecord = peekIndex >= 0 ? rows[peekIndex] : undefined;
  const previousRecord = peekIndex > 0 ? rows[peekIndex - 1] : undefined;
  const nextRecord = peekIndex >= 0 && peekIndex < rows.length - 1 ? rows[peekIndex + 1] : undefined;
  // DESIGN.md 1.6: hide the peek while a form drawer is open so two drawers are never visible at once.
  const formDrawerOpen = creating || importing || activeAction?.kind === "edit" || activeAction?.kind === "implement";

  const renderChangeLinkCell = (record: ChangeRecord, supportingText: string) => {
    const href = changePeekHref(route, record.id);
    const isCurrent = route.peekId === record.id;
    return (
      <ItemLines>
        <Link
          href={href}
          hasUnderline
          aria-current={isCurrent ? "true" : undefined}
          onClick={(event) => {
            if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
            event.preventDefault();
            openPeek(record.id, route.peekId !== null);
          }}
        >
          {record.title}
        </Link>
        <Text type="supporting" color="secondary">
          {supportingText}
        </Text>
      </ItemLines>
    );
  };

  const narrowColumns: TableColumn<ChangeRecord>[] = [
    {
      key: "change",
      header: "Change",
      width: proportional(1),
      renderCell: (record) => {
        const href = narrow
          ? changeRecordHref(record.id, "overview", registerFilters)
          : changePeekHref(route, record.id);
        const requester = record.requester ? personName(record.requester) : UNKNOWN_MEMBER_LABEL;
        return (
          <ItemLines>
            <Link
              href={href}
              hasUnderline
              aria-current={route.peekId === record.id ? "true" : undefined}
              onClick={narrow ? undefined : (event) => {
                if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
                event.preventDefault();
                openPeek(record.id, route.peekId !== null);
              }}
            >
              {record.title}
            </Link>
            <InlineFacts>
              <InlineFact>Change #{record.id}</InlineFact>
              <InlineFact>{CHANGE_TYPE_LABELS[record.changeType]}</InlineFact>
              <InlineFact>{requester}</InlineFact>
              <InlineFact>{CHANGE_SOURCE_LABELS[record.source]}</InlineFact>
            </InlineFacts>
            <InlineFacts>
              <InlineFact>{renderStateCell(record)}</InlineFact>
              <InlineFact>{renderNarrowTimeSummary(record)}</InlineFact>
            </InlineFacts>
          </ItemLines>
        );
      },
    },
  ];

  const desktopColumns: TableColumn<ChangeRecord>[] = tablet
    ? [
      {
        key: "change",
        header: "Change",
        width: proportional(2.0, { minWidth: 220 }),
        renderCell: (record) => {
          const requester = record.requester ? personName(record.requester) : UNKNOWN_MEMBER_LABEL;
          return renderChangeLinkCell(
            record,
            `Change #${record.id}\u00a0· ${CHANGE_TYPE_LABELS[record.changeType]}\u00a0· ${requester}\u00a0· ${CHANGE_SOURCE_LABELS[record.source]}`,
          );
        },
      },
      {
        key: "state",
        header: "State",
        width: proportional(2.0, { minWidth: 245 }),
        renderCell: (record) => renderStateCell(record),
      },
      {
        key: "planned",
        header: "Planned",
        width: proportional(1, { minWidth: 130 }),
        renderCell: (record) => (
          record.plannedAt
            ? <Text color="secondary"><DateText value={record.plannedAt} withTime /></Text>
            : <Text color="secondary">Not set</Text>
        ),
      },
      {
        key: "actual",
        header: "Actual",
        width: proportional(1, { minWidth: 130 }),
        renderCell: (record) => (
          record.actualAt
            ? <Text><DateText value={record.actualAt} withTime /></Text>
            : <Text color="secondary">Not set</Text>
        ),
      },
    ]
    : [
      {
        key: "change",
        header: "Change",
        width: proportional(2.05, { minWidth: 220 }),
        renderCell: (record) => renderChangeLinkCell(
          record,
          `Change #${record.id}\u00a0· ${CHANGE_TYPE_LABELS[record.changeType]}\u00a0· ${record.systemName ?? CHANGE_CATEGORY_SHORT_LABELS[record.category]}`,
        ),
      },
      {
        key: "requester",
        header: "Requester",
        width: proportional(1.25, { minWidth: 168 }),
        renderCell: (record) => <Person person={record.requester} emptyLabel="Unknown member" />,
      },
      {
        key: "state",
        header: "State",
        width: proportional(1.85, { minWidth: 256 }),
        renderCell: (record) => renderStateCell(record),
      },
      {
        key: "planned",
        header: "Planned",
        width: proportional(1.0, { minWidth: 135 }),
        renderCell: (record) => (
          record.plannedAt
            ? <Text color="secondary"><DateText value={record.plannedAt} withTime /></Text>
            : <Text color="secondary">Not set</Text>
        ),
      },
      {
        key: "actual",
        header: "Actual",
        width: proportional(1.0, { minWidth: 135 }),
        renderCell: (record) => (
          record.actualAt
            ? <Text><DateText value={record.actualAt} withTime /></Text>
            : <Text color="secondary">Not set</Text>
        ),
      },
      {
        key: "source",
        header: "Source",
        width: proportional(0.85, { minWidth: 105 }),
        renderCell: (record) => <Text color="secondary">{CHANGE_SOURCE_LABELS[record.source]}</Text>,
      },
    ];

  const isEmptyRegister = Boolean(
    list.items && !filtered && route.page === 1 && list.total === 0 && rows.length === 0,
  );
  const showFilters = filtered || route.page > 1 || Boolean(list.items && (list.total > 0 || rows.length > 0));
  const countText = list.items && !isEmptyRegister
    ? `${rows.length} of ${list.total} ${list.total === 1 ? "change" : "changes"} · newest first`
    : undefined;

  const hasEmergencyRows = rows.some((item) => item.changeType === "emergency");
  const hasConfiguredWindow = list.settings?.emergencyApprovalWindowHours != null;
  const showWindowNotice = Boolean(
    !isEmptyRegister
    && list.settings
    && (hasConfiguredWindow || (canManage && hasEmergencyRows)),
  );
  const windowDescription = showWindowNotice && list.settings
    ? list.settings.emergencyApprovalWindowHours !== null
      ? `Emergency approval window: ${list.settings.emergencyApprovalWindowHours.toLocaleString("en")} ${
        list.settings.emergencyApprovalWindowHours === 1 ? "hour" : "hours"
      }.`
      : "Emergency approval window: Not configured."
    : undefined;

  const stateOptions = CHANGE_STATES.map((state) => ({ value: state, label: CHANGE_STATE_LABELS[state] }));
  const typeOptions = CHANGE_TYPES.map((type) => ({ value: type, label: CHANGE_TYPE_LABELS[type] }));
  const categoryOptions = CHANGE_CATEGORIES.map((category) => ({
    value: category,
    label: CHANGE_CATEGORY_SHORT_LABELS[category],
  }));
  const sourceOptions = CHANGE_SOURCES.map((source) => ({ value: source, label: CHANGE_SOURCE_LABELS[source] }));

  const hasPeriodFilter = Boolean(route.from || route.to);
  const [periodOpen, setPeriodOpen] = useState(hasPeriodFilter);
  const [prevHasPeriodFilter, setPrevHasPeriodFilter] = useState(hasPeriodFilter);
  if (hasPeriodFilter !== prevHasPeriodFilter) {
    setPrevHasPeriodFilter(hasPeriodFilter);
    if (hasPeriodFilter) {
      setPeriodOpen(true);
    }
  }
  const activeSecondaryFilterCount = [
    route.from,
    route.to,
    route.state,
    route.type,
    route.category,
    route.source,
  ].filter(Boolean).length;

  const searchInput = (
    <TextInput
      label="Search changes"
      isLabelHidden
      placeholder="Title, ticket or system"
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
        label="State"
        isLabelHidden
        placeholder="Any state"
        hasClear
        value={route.state ?? null}
        options={stateOptions}
        onChange={(value) => updateFilters({ state: (value as ChangeState | null) ?? null })}
      />
      <Selector
        label="Type"
        isLabelHidden
        placeholder="Any type"
        hasClear
        value={route.type ?? null}
        options={typeOptions}
        onChange={(value) => updateFilters({ type: (value as ChangeType | null) ?? null })}
      />
      <Selector
        label="Category"
        isLabelHidden
        placeholder="Any category"
        hasClear
        value={route.category ?? null}
        options={categoryOptions}
        onChange={(value) => updateFilters({ category: (value as ChangeCategory | null) ?? null })}
      />
      <Selector
        label="Source"
        isLabelHidden
        placeholder="Any source"
        hasClear
        value={route.source ?? null}
        options={sourceOptions}
        onChange={(value) => updateFilters({ source: (value as ChangeSource | null) ?? null })}
      />
    </>
  );

  const periodFilters = (
    <>
      <DateField
        label="Period from (UTC)"
        hasClear
        value={dateValue(route.from)}
        onChange={(value) => updateFilters({ from: value ?? "" })}
      />
      <DateField
        label="Period to (UTC)"
        hasClear
        value={dateValue(route.to)}
        onChange={(value) => updateFilters({ to: value ?? "" })}
      />
    </>
  );

  const primaryHeaderAction = canCreate ? (
    <Button label="New change" variant="primary" onClick={() => setCreating(true)} />
  ) : undefined;

  const secondaryHeaderActions = canManage ? (
    <>
      <Button label="Import CSV" variant="secondary" onClick={() => setImporting(true)} />
      <PageHeaderMenu
        label="More change register actions"
        items={[
          {
            label: "Emergency approval window",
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
        onClose={() => setActiveAction(null)}
        onSaved={handleRecordSaved}
        onAccessChange={onAccessChange}
      />
      <RejectChangeDialog
        isOpen={activeAction?.kind === "reject"}
        access={access}
        record={activeAction?.kind === "reject" ? activeAction.record : null}
        onClose={() => setActiveAction(null)}
        onSaved={handleRecordSaved}
        onAccessChange={onAccessChange}
      />
      <CloseChangeDialog
        isOpen={activeAction?.kind === "close"}
        access={access}
        record={closeRecord}
        allowSoloEmergencyClose={closeOtherApprover === "none"}
        onApproverChange={invalidateApprovers}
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
        description={CHANGES_VIEW_DESCRIPTION}
        overlays={formDrawerOpen || activeAction !== null ? overlays : undefined}
      >
        <PageFailure
          kind="denied"
          title="Changes unavailable"
          description="Could not confirm your access to this workspace's change register."
          action={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }

  const clearFiltersAction = filtered && rows.length > 0 ? (
    <Button label="Clear filters" variant="secondary" onClick={clearFilters} />
  ) : undefined;

  const registerToolbar = showFilters ? (
    narrow ? (
      <FilterBar label="Filter changes" count={countText} endContent={clearFiltersAction}>
        {searchInput}
        <Collapsible
          defaultIsOpen={false}
          trigger={(
            <Text as="span" type="label">
              {activeSecondaryFilterCount > 0 ? `Filters (${activeSecondaryFilterCount})` : "Filters"}
            </Text>
          )}
        >
          <FilterBar>
            {periodFilters}
            {facetSelectors}
          </FilterBar>
        </Collapsible>
      </FilterBar>
    ) : (
      <TightStack>
        <FilterBar label="Filter changes" count={countText} endContent={clearFiltersAction}>
          {searchInput}
          {facetSelectors}
          <Button
            label={hasPeriodFilter ? "Filter by period (active)" : "Filter by period"}
            variant="secondary"
            aria-expanded={periodOpen}
            onClick={() => setPeriodOpen((open) => !open)}
          />
        </FilterBar>
        {periodOpen && (
          <InlineRow vAlign="end">
            {periodFilters}
          </InlineRow>
        )}
      </TightStack>
    )
  ) : undefined;

  return (
    <Page
      type="register"
      description={CHANGES_VIEW_DESCRIPTION}
      primaryAction={primaryHeaderAction}
      secondaryActions={secondaryHeaderActions}
      toolbar={registerToolbar}
      overlays={overlays}
    >
      <ContentStack>
        {windowDescription && (
          <Text type="supporting" color="secondary">{windowDescription}</Text>
        )}

        {list.status === "error" && list.items && (
          <PageFailure
            kind="refresh"
            title="Changes could not be refreshed."
            description={list.loadedAt ? undefined : "Showing the last loaded list."}
            loadedAt={list.loadedAt || undefined}
            onRetry={list.retry}
          />
        )}

        {!list.items && list.status === "loading" ? (
          <RegionSkeleton label="Loading changes" rows={4} />
        ) : !list.items && list.status === "error" ? (
          <PageFailure
            kind="load"
            title="Changes could not be loaded."
            description="Try loading the change register again."
            onRetry={list.retry}
          />
        ) : rows.length > 0 ? (
          <RegisterTable
            kind="records"
            aria-label="Change records"
            aria-busy={list.busy}
            data={rows}
            idKey="id"
            verticalAlign="middle"
            columns={desktopColumns}
            narrowColumns={narrowColumns}
            recentlySavedRowId={recentlySavedRowId}
            onRecentlySavedEnd={clearSaved}
            pagination={(route.after || list.nextAfter) ? (
              <Pagination
                variant="none"
                label="Change register pages"
                page={route.page}
                hasMore={list.nextAfter !== null}
                onChange={goToPage}
                getPageHref={(target) => changeRegisterHref(targetPageRoute(target))}
              />
            ) : undefined}
          />
        ) : filtered ? (
          <EmptyState
            isCompact
            headingLevel={2}
            title="No changes match"
            description="Change or clear the filters to see more change records."
            actions={<Button label="Clear filters" variant="secondary" onClick={clearFilters} />}
          />
        ) : (
          <EmptyState
            isCompact
            headingLevel={2}
            title="No changes recorded yet"
            description={canCreate
              ? "Record an infrastructure, firewall, database or SaaS configuration change."
              : "Changes sampled for your audit engagements appear here."}
            actions={canCreate ? (
              <Button label="New change" variant="secondary" onClick={() => setCreating(true)} />
            ) : undefined}
          />
        )}
      </ContentStack>
    </Page>
  );
}
