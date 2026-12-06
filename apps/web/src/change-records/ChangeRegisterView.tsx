import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Selector } from "@astryxdesign/core/Selector";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { useActionToast } from "../ui/feedback";
import { PageHeaderActions, PageHeaderMenu } from "../ui/PageHeader";
import { Person, personName, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { Region } from "../ui/Region";
import { DueText } from "../ui/status/DueText";
import { canCreateChange, canManageChanges, type ChangeActionKind } from "./changeActions";
import {
  ApproveChangeDialog,
  CloseChangeDialog,
  EmergencyWindowSettingDialog,
  RejectChangeDialog,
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
} from "./constants";
import { useChangeMutationsSync, useChangeRegisterQuery } from "./queries";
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
  const stateMark = (
    <ChangeStateText
      state={record.state}
      implementedWithoutApproval={record.implementedWithoutApproval}
    />
  );
  if (!needsEmergencyReviewNote) return stateMark;
  return (
    <VStack gap={0.5}>
      {stateMark}
      {record.emergencyApprovalDueAt ? (
        <DueText
          date={record.emergencyApprovalDueAt}
          state={record.emergencyApprovalStatus === "overdue" ? "overdue" : "due_soon"}
          size="supporting"
        />
      ) : (
        <EmergencyApprovalStatusText
          status={record.emergencyApprovalStatus}
          dueAt={null}
          size="supporting"
        />
      )}
    </VStack>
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

function RegisterSkeleton() {
  return (
    <VStack gap={2} role="status" aria-busy="true" aria-label="Loading changes">
      {[0, 1, 2, 3].map((row) => (
        <Skeleton key={row} width="100%" height="var(--spacing-10)" />
      ))}
    </VStack>
  );
}

const tabletQuery = "(width < 64rem)";

/** True below 1024 px (DESIGN.md 4.8), where tablet register rows drop low-priority columns to avoid horizontal clipping. */
function useIsTablet(): boolean {
  const [tablet, setTablet] = useState(() => window.matchMedia(tabletQuery).matches);
  useEffect(() => {
    const media = window.matchMedia(tabletQuery);
    const update = () => setTablet(media.matches);
    update();
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);
  return tablet;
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
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean; settled?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const tablet = useIsTablet();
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
  const { invalidateListAndRecord, invalidateSettings } = useChangeMutationsSync(access);

  const canCreate = canCreateChange(access);
  const canManage = canManageChanges(access);
  const filtered = hasActiveChangeFilters(route);

  function updateFilters(patch: Partial<ChangeRegisterRoute>) {
    onNavigateSearch(
      buildChangeRegisterSearch({
        ...route,
        ...patch,
        after: null,
        page: 1,
        peekId: null,
      }),
      { replace: true, settled: true },
    );
  }

  function clearFilters() {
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

  function openPeek(changeId: string, replace = false) {
    onNavigateSearch(buildChangeRegisterSearch({ ...route, peekId: changeId }), { replace, settled: true });
  }

  function closePeek() {
    onNavigateSearch(buildChangeRegisterSearch({ ...route, peekId: null }), { replace: false, settled: true });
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
    if (targetPage > route.page && list.nextAfter) {
      const nextStack = [...pageCursorsRef.current.cursors.slice(0, route.page), list.nextAfter];
      pageCursorsRef.current = { filterSig, cursors: nextStack };
    }
    onNavigateSearch(buildChangeRegisterSearch(targetPageRoute(targetPage)), { replace: true, settled: true });
  }

  function handleRecordSaved(saved: ChangeRecord, message: string) {
    setCreating(false);
    setActiveAction(null);
    list.remember(saved);
    invalidateListAndRecord(saved.id);
    toast.done(message);
    if (!narrow && !route.peekId) {
      openPeek(saved.id, false);
    }
  }

  function handleImported(result: CsvImportResult, message: string) {
    setImporting(false);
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
  const hasPrevious = peekIndex > 0;
  const hasNext = peekIndex >= 0 && peekIndex < rows.length - 1;
  // DESIGN.md 1.6: hide the peek while a form drawer is open so two drawers are never visible at once.
  const formDrawerOpen = creating || importing || activeAction?.kind === "edit" || activeAction?.kind === "implement";

  const renderChangeLinkCell = (record: ChangeRecord, supportingText: string) => {
    const href = changePeekHref(route, record.id);
    const isCurrent = route.peekId === record.id;
    return (
      <VStack gap={0.5}>
        <Link
          href={href}
          hasUnderline
          aria-current={isCurrent ? "true" : undefined}
          onClick={(event) => {
            if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
            event.preventDefault();
            openPeek(record.id, false);
          }}
        >
          {record.title}
        </Link>
        <Text type="supporting" color="secondary">
          {supportingText}
        </Text>
      </VStack>
    );
  };

  const columns: TableColumn<ChangeRecord>[] = narrow
    ? [
      {
        key: "change",
        header: "Change",
        width: proportional(1),
        renderCell: (record) => {
          const href = changeRecordHref(record.id, "overview", registerFilters);
          const requester = record.requester ? personName(record.requester) : UNKNOWN_MEMBER_LABEL;
          return (
            <VStack gap={1}>
              <Link href={href} hasUnderline>{record.title}</Link>
              <Text type="supporting" color="secondary" className="oc-facts-line">
                <Fact>{CHANGE_TYPE_LABELS[record.changeType]}</Fact>
                <Fact>{requester}</Fact>
                <Fact>{CHANGE_SOURCE_LABELS[record.source]}</Fact>
              </Text>
              <HStack gap={3} wrap="wrap" vAlign="center">
                {renderStateCell(record)}
                {renderNarrowTimeSummary(record)}
              </HStack>
            </VStack>
          );
        },
      },
    ]
    : tablet
      ? [
        {
          key: "change",
          header: "Change",
          width: proportional(2.4),
          renderCell: (record) => {
            const requester = record.requester ? personName(record.requester) : UNKNOWN_MEMBER_LABEL;
            return renderChangeLinkCell(
              record,
              `${CHANGE_TYPE_LABELS[record.changeType]} · ${requester} · ${CHANGE_SOURCE_LABELS[record.source]}`,
            );
          },
        },
        {
          key: "state",
          header: "State",
          width: proportional(1.8),
          renderCell: (record) => renderStateCell(record),
        },
        {
          key: "planned",
          header: "Planned",
          width: proportional(1.4),
          renderCell: (record) => (
            record.plannedAt
              ? <Text color="secondary"><DateText value={record.plannedAt} withTime /></Text>
              : <Text color="secondary">Not set</Text>
          ),
        },
        {
          key: "actual",
          header: "Actual",
          width: proportional(1.4),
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
          width: proportional(2.9),
          renderCell: (record) => renderChangeLinkCell(
            record,
            `${CHANGE_TYPE_LABELS[record.changeType]} · ${record.systemName ?? CHANGE_CATEGORY_SHORT_LABELS[record.category]}`,
          ),
        },
        {
          key: "requester",
          header: "Requester",
          width: proportional(1.4),
          renderCell: (record) => <Person person={record.requester} emptyLabel="Unknown member" />,
        },
        {
          key: "state",
          header: "State",
          width: proportional(2.0),
          renderCell: (record) => renderStateCell(record),
        },
        {
          key: "planned",
          header: "Planned",
          width: proportional(1.5),
          renderCell: (record) => (
            record.plannedAt
              ? <Text color="secondary"><DateText value={record.plannedAt} withTime /></Text>
              : <Text color="secondary">Not set</Text>
          ),
        },
        {
          key: "actual",
          header: "Actual",
          width: proportional(1.5),
          renderCell: (record) => (
            record.actualAt
              ? <Text><DateText value={record.actualAt} withTime /></Text>
              : <Text color="secondary">Not set</Text>
          ),
        },
        {
          key: "source",
          header: "Source",
          width: proportional(1.0),
          renderCell: (record) => <Text color="secondary">{CHANGE_SOURCE_LABELS[record.source]}</Text>,
        },
      ];

  const countText = list.items
    ? `${rows.length} of ${list.total} ${list.total === 1 ? "change" : "changes"} · newest first`
    : undefined;

  const windowDescription = list.settings
    ? list.settings.emergencyApprovalWindowHours !== null
      ? `Emergency review window: ${list.settings.emergencyApprovalWindowHours.toLocaleString("en")} ${
        list.settings.emergencyApprovalWindowHours === 1 ? "hour" : "hours"
      }.`
      : "Emergency review window: Not configured."
    : undefined;

  const stateOptions = CHANGE_STATES.map((state) => ({ value: state, label: CHANGE_STATE_LABELS[state] }));
  const typeOptions = CHANGE_TYPES.map((type) => ({ value: type, label: CHANGE_TYPE_LABELS[type] }));
  const categoryOptions = CHANGE_CATEGORIES.map((category) => ({
    value: category,
    label: CHANGE_CATEGORY_SHORT_LABELS[category],
  }));
  const sourceOptions = CHANGE_SOURCES.map((source) => ({ value: source, label: CHANGE_SOURCE_LABELS[source] }));

  const activeSecondaryFilterCount = [
    route.from,
    route.to,
    route.state,
    route.type,
    route.category,
    route.source,
  ].filter(Boolean).length;

  const secondaryFilters = (
    <>
      <DateField
        label="Period from (UTC)"
        value={dateValue(route.from)}
        width={narrow ? "100%" : undefined}
        onChange={(value) => updateFilters({ from: value ?? "" })}
      />
      <DateField
        label="Period to (UTC)"
        value={dateValue(route.to)}
        width={narrow ? "100%" : undefined}
        onChange={(value) => updateFilters({ to: value ?? "" })}
      />
      <Selector
        label="State"
        placeholder="Any state"
        hasClear
        value={route.state ?? null}
        options={stateOptions}
        width={narrow ? "100%" : undefined}
        onChange={(value) => updateFilters({ state: (value as ChangeState | null) ?? null })}
      />
      <Selector
        label="Type"
        placeholder="Any type"
        hasClear
        value={route.type ?? null}
        options={typeOptions}
        width={narrow ? "100%" : undefined}
        onChange={(value) => updateFilters({ type: (value as ChangeType | null) ?? null })}
      />
      <Selector
        label="Category"
        placeholder="Any category"
        hasClear
        value={route.category ?? null}
        options={categoryOptions}
        width={narrow ? "100%" : undefined}
        onChange={(value) => updateFilters({ category: (value as ChangeCategory | null) ?? null })}
      />
      <Selector
        label="Source"
        placeholder="Any source"
        hasClear
        value={route.source ?? null}
        options={sourceOptions}
        width={narrow ? "100%" : undefined}
        onChange={(value) => updateFilters({ source: (value as ChangeSource | null) ?? null })}
      />
    </>
  );

  if (list.status === "unavailable") {
    return (
      <Banner
        status="warning"
        role="alert"
        title="Changes unavailable"
        description="Could not confirm your access to this workspace's change register."
        endContent={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
      />
    );
  }

  return (
    <VStack gap={4}>
      {(canCreate || canManage) && (
        <PageHeaderActions>
          {canManage && (
            <Button label="Import CSV" variant="secondary" onClick={() => setImporting(true)} />
          )}
          {canCreate && (
            <Button label="New change" variant="primary" onClick={() => setCreating(true)} />
          )}
          {canManage && (
            <PageHeaderMenu
              label="More change register actions"
              items={[
                {
                  label: "Emergency approval window",
                  onClick: () => setSettingsOpen(true),
                },
              ]}
            />
          )}
        </PageHeaderActions>
      )}

      <Region
        title="Change log"
        meta={countText}
        description={windowDescription}
        actions={filtered ? (
          <Button label="Clear filters" variant="secondary" onClick={clearFilters} />
        ) : undefined}
      >
        <VStack gap={4}>
          {narrow ? (
            <VStack gap={2}>
              <TextInput
                label="Search changes"
                placeholder="Title, ticket or system"
                type="search"
                value={route.q}
                width="100%"
                onChange={(value) => updateFilters({ q: value })}
              />
              <Collapsible
                defaultIsOpen={false}
                trigger={(
                  <Text as="span" type="label">
                    {activeSecondaryFilterCount > 0 ? `Filters (${activeSecondaryFilterCount})` : "Filters"}
                  </Text>
                )}
              >
                <VStack gap={3}>
                  {secondaryFilters}
                </VStack>
              </Collapsible>
            </VStack>
          ) : (
            <HStack gap={3} wrap="wrap" vAlign="end">
              <TextInput
                label="Search changes"
                placeholder="Title, ticket or system"
                type="search"
                value={route.q}
                onChange={(value) => updateFilters({ q: value })}
              />
              {secondaryFilters}
            </HStack>
          )}

          {list.status === "error" && list.items && (
            <Banner
              status="warning"
              role="status"
              title="Changes could not be refreshed."
              description={list.loadedAt
                ? <>Showing results loaded at <DateText value={list.loadedAt} withTime />.</>
                : "Showing the last loaded list."}
              endContent={<Button label="Retry" variant="secondary" onClick={list.retry} />}
            />
          )}

          {!list.items && list.status === "loading" ? (
            <RegisterSkeleton />
          ) : !list.items && list.status === "error" ? (
            <Banner
              status="error"
              role="alert"
              title="Changes could not be loaded."
              description="Try loading the change register again."
              endContent={<Button label="Retry" variant="secondary" onClick={list.retry} />}
            />
          ) : rows.length > 0 ? (
            <VStack gap={3} className="oc-whole-times">
              <Table
                aria-label="Change records"
                aria-busy={list.busy}
                data={rows}
                idKey="id"
                density="balanced"
                dividers="rows"
                hasHover
                verticalAlign="middle"
                columns={columns}
              />
              {(route.after || list.nextAfter) && (
                <Pagination
                  variant="none"
                  label="Change register pages"
                  page={route.page}
                  hasMore={list.nextAfter !== null}
                  onChange={goToPage}
                  getPageHref={(target) => changeRegisterHref(targetPageRoute(target))}
                />
              )}
            </VStack>
          ) : filtered ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title="No changes match"
              description="Change or clear the period or facet filters to see more change records."
              actions={<Button label="Clear filters" variant="secondary" onClick={clearFilters} />}
            />
          ) : (
            <EmptyState
              isCompact
              headingLevel={3}
              title="No changes recorded yet"
              description={canCreate
                ? "Record a non-code change such as an infrastructure, firewall, database or SaaS configuration update."
                : "Changes sampled for your audit engagements appear here."}
              actions={canCreate ? (
                <Button label="New change" variant="secondary" onClick={() => setCreating(true)} />
              ) : undefined}
            />
          )}
        </VStack>
      </Region>

      <ChangeRecordPeek
        access={access}
        isOpen={Boolean(route.peekId) && !formDrawerOpen}
        changeId={route.peekId}
        listRecord={peekRecord}
        registerFilters={registerFilters}
        hasPrevious={hasPrevious}
        hasNext={hasNext}
        onPrevious={() => {
          if (hasPrevious && rows[peekIndex - 1]) openPeek(rows[peekIndex - 1]!.id, true);
        }}
        onNext={() => {
          if (hasNext && rows[peekIndex + 1]) openPeek(rows[peekIndex + 1]!.id, true);
        }}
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
        record={activeAction?.kind === "close" ? activeAction.record : null}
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
    </VStack>
  );
}
