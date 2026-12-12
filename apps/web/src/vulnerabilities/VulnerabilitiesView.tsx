import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { useIsCompact, useIsNarrow } from "../ui/breakpoints";
import { DateField } from "../ui/DateField";
import {
  Actions,
  ContentStack,
  FilterBar,
  InlineFact,
  InlineFacts,
  InlineRow,
  ItemLines,
  Page,
  PageFailure,
  RegisterTable,
  RowHoverActions,
  TightStack,
} from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { PageHeaderMenu } from "../ui/PageHeader";
import { OwnerField } from "../ui/people/OwnerField";
import { Region } from "../ui/Region";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import {
  severityLabels,
  severityScaleLabels,
  sourceLabels,
  statusLabels,
  timelinessLabels,
  VULNERABILITY_SEVERITIES,
  VULNERABILITY_SOURCES,
  VULNERABILITY_STATUSES,
  VULNERABILITY_TIMELINESS_FILTERS,
} from "./labels";
import { useVulnerabilityOwnerSave } from "./ownerSave";
import {
  buildVulnerabilityRegisterSearch,
  hasActiveVulnerabilityFilters,
  parseVulnerabilityRegisterRoute,
  serializeRegisterFrom,
  vulnerabilityFullRecordHref,
  vulnerabilityRegisterHref,
  type VulnerabilityRegisterRoute,
} from "./route";
import {
  VulnerabilityDueCell,
  VulnerabilityStatusText,
} from "./status";
import { useVulnerabilityStatusToggle } from "./statusToggle";
import type {
  Vulnerability,
  VulnerabilityClosureAction,
  VulnerabilityListFilters,
  VulnerabilitySeverity,
  VulnerabilitySource,
  VulnerabilityStatus,
  VulnerabilitySummary,
  VulnerabilityTimeliness,
} from "./types";
import { useVulnerabilityList, useVulnerabilityPolicy } from "./useVulnerabilities";
import { buildVulnerabilityMenuItems, VulnerabilityClosureDrawers } from "./VulnerabilityClosureDrawers";
import { VulnerabilityFormDrawer } from "./VulnerabilityFormDrawer";
import { VulnerabilityImportDrawer } from "./VulnerabilityImportDrawer";
import { VulnerabilityPeek } from "./VulnerabilityPeek";
import { VulnerabilityPolicyDrawer } from "./VulnerabilityPolicyDrawer";

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

function dateInputValue(value: string | undefined): DateInputProps["value"] {
  return value && ISO_DATE.test(value) ? (value as DateInputProps["value"]) : undefined;
}

const STATUS_OPTIONS = VULNERABILITY_STATUSES.map((value) => ({ value, label: statusLabels[value] }));
const SEVERITY_OPTIONS = VULNERABILITY_SEVERITIES.map((value) => ({ value, label: severityLabels[value] }));
const SOURCE_OPTIONS = VULNERABILITY_SOURCES.map((value) => ({ value, label: sourceLabels[value] }));
const TIMELINESS_OPTIONS = VULNERABILITY_TIMELINESS_FILTERS.map((value) => ({ value, label: timelinessLabels[value] }));

function SummaryStrip({
  summary,
  route,
}: {
  summary: VulnerabilitySummary;
  route: VulnerabilityRegisterRoute;
}) {
  const filterHref = (patch: Partial<VulnerabilityListFilters>) =>
    vulnerabilityRegisterHref({
      filters: { ...route.filters, ...patch },
      before: null,
      page: 1,
      peekId: null,
    });

  const items: Array<{ label: string; count: number; patch: Partial<VulnerabilityListFilters> }> = [
    { label: "Open", count: summary.open, patch: { status: "open", timeliness: undefined } },
    { label: "Open past due", count: summary.openPastDue, patch: { timeliness: "open_past_due", status: undefined } },
    { label: "Fixed on time", count: summary.fixedOnTime, patch: { timeliness: "on_time", status: undefined } },
    { label: "Fixed late", count: summary.fixedLate, patch: { timeliness: "late", status: undefined } },
    { label: "Accepted", count: summary.accepted, patch: { status: "accepted", timeliness: undefined } },
  ];

  return (
    <InlineRow role="group" aria-label="Vulnerability summary">
      <InlineFacts tone="body">
        {items.map((item) => (
          <InlineFact key={item.label}>
            {item.count > 0 ? (
              <Link
                href={filterHref(item.patch)}
                aria-label={`${item.label}: ${item.count}`}
                hasUnderline
              >
                {item.label} <Text as="span" color="inherit" hasTabularNumbers>{item.count}</Text>
              </Link>
            ) : (
              <Text as="span" color="secondary" hasTabularNumbers>
                {item.label} {item.count}
              </Text>
            )}
          </InlineFact>
        ))}
      </InlineFacts>
    </InlineRow>
  );
}

/**
 * DESIGN.md pattern 1 (Astryx `table-filter` register with frameless `table-page` summary facts,
 * URL-backed filters, cursor pagination, and `PeekPanel` side inspector).
 */
export default function VulnerabilitiesView({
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
  const stacked = useIsNarrow();
  const compactDesktop = useIsCompact();
  const showOwnerColumn = !stacked && !compactDesktop;
  const operator = access.role === "operator";
  const route = useMemo(() => parseVulnerabilityRegisterRoute(search), [search]);
  const [searchDraft, setSearchDraft] = useState(route.filters.q ?? "");

  // Keep search input synchronized with Back/Forward URL changes.
  useEffect(() => {
    setSearchDraft(route.filters.q ?? "");
  }, [route.filters.q]);

  // Remember cursors for visited pages under the current filter key so Previous works across page 3 -> 2 -> 1.
  const filterKey = useMemo(() => JSON.stringify(route.filters), [route.filters]);
  const savedRowScopeKey = JSON.stringify([filterKey, route.before, route.page]);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(savedRowScopeKey);
  const pageCursorsRef = useRef<{ filterKey: string; byPage: Map<number, string | null> }>({
    filterKey,
    byPage: new Map([[1, null]]),
  });
  if (pageCursorsRef.current.filterKey !== filterKey) {
    pageCursorsRef.current = { filterKey, byPage: new Map([[1, null]]) };
  }
  pageCursorsRef.current.byPage.set(route.page, route.before);

  const list = useVulnerabilityList(access, route.filters, route.before, onAccessChange);
  // Read workspace policy on demand when the create or policy drawer opens.
  const [formModal, setFormModal] = useState<"create" | Vulnerability | null>(null);
  const [policyOpen, setPolicyOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [closureAction, setClosureAction] = useState<VulnerabilityClosureAction | null>(null);
  const policyQuery = useVulnerabilityPolicy(access, operator && (formModal !== null || policyOpen));

  const pageData = list.data;
  const currentData = list.current;
  const rows = pageData?.vulnerabilities ?? [];
  const nextBefore = currentData?.nextBefore ?? null;
  const hasFilters = hasActiveVulnerabilityFilters(route.filters);
  const isEmptyRegister = Boolean(
    currentData && !hasFilters && route.page === 1 && currentData.summary.total === 0 && currentData.vulnerabilities.length === 0,
  );
  const showListChrome = hasFilters
    || route.page > 1
    || Boolean(pageData && (!currentData || currentData.summary.total > 0 || currentData.vulnerabilities.length > 0));
  const secondaryFilterCount = [
    route.filters.status,
    route.filters.severity,
    route.filters.source,
    route.filters.timeliness,
    route.filters.foundFrom,
    route.filters.foundTo,
  ].filter(Boolean).length;
  const fromSearch = useMemo(() => serializeRegisterFrom(route), [route]);
  const ownerSave = useVulnerabilityOwnerSave(access);
  const statusToggle = useVulnerabilityStatusToggle(access, onAccessChange, (updated) => {
    markSaved(updated.id);
    list.patchVulnerabilityInLists(updated);
    list.invalidateLists();
  });
  // The owner changes where "Edit vulnerability" would: operators, while the vulnerability is open or in progress.
  const ownerField = (item: Vulnerability, size?: "supporting") => (
    <OwnerField
      access={access}
      owner={item.owner}
      operator={item.ownerActive}
      canChange={operator && (item.status === "open" || item.status === "in_progress")}
      onSave={(memberId, requestId) => ownerSave.save(item, memberId, requestId)}
      onReload={() => ownerSave.reload(item.id)}
      size={size}
      onAuthFailure={onAccessChange}
    />
  );

  const navigateRoute = (next: VulnerabilityRegisterRoute, options?: boolean | NavigateSearchOptions) => {
    const navOptions: NavigateSearchOptions = typeof options === "boolean" ? { replace: options } : (options ?? {});
    onNavigateSearch(buildVulnerabilityRegisterSearch(next), navOptions);
  };

  const updateFilters = (patch: Partial<VulnerabilityListFilters>) => {
    const merged: VulnerabilityListFilters = { ...route.filters, ...patch };
    navigateRoute({ filters: merged, before: null, page: 1, peekId: null }, true);
  };

  const clearFilters = () => {
    setSearchDraft("");
    navigateRoute({ filters: {}, before: null, page: 1, peekId: null }, true);
  };

  const goToFirstPage = () => {
    navigateRoute({ filters: route.filters, before: null, page: 1, peekId: null }, true);
  };

  const openPeek = (id: string) => {
    navigateRoute({ ...route, peekId: id }, { replace: route.peekId !== null, settled: true });
  };

  const stepPeek = (id: string) => {
    navigateRoute({ ...route, peekId: id }, { replace: true, settled: true });
  };

  const closePeek = () => {
    navigateRoute({ ...route, peekId: null }, { unwindPeek: true, settled: true });
  };

  const getPageHref = (targetPage: number): string => {
    if (targetPage <= 1) {
      return vulnerabilityRegisterHref({ filters: route.filters, before: null, page: 1, peekId: null });
    }
    if (targetPage > route.page && nextBefore) {
      return vulnerabilityRegisterHref({ filters: route.filters, before: nextBefore, page: targetPage, peekId: null });
    }
    const knownCursor = pageCursorsRef.current.byPage.get(targetPage) ?? null;
    if (knownCursor) {
      return vulnerabilityRegisterHref({ filters: route.filters, before: knownCursor, page: targetPage, peekId: null });
    }
    return vulnerabilityRegisterHref({ filters: route.filters, before: null, page: 1, peekId: null });
  };

  const peekIndex = route.peekId ? rows.findIndex((item) => item.id === route.peekId) : -1;
  const previousId = peekIndex > 0 ? rows[peekIndex - 1]?.id ?? null : null;
  const nextId = peekIndex >= 0 && peekIndex < rows.length - 1 ? rows[peekIndex + 1]?.id ?? null : null;
  const peekListed = peekIndex >= 0 ? rows[peekIndex] : undefined;

  const modalActive = formModal !== null || policyOpen || importOpen || closureAction !== null;

  const rowMenuItems = (item: Vulnerability) =>
    buildVulnerabilityMenuItems({
      access,
      vulnerability: item,
      onOpenFullRecord: () => {
        onNavigateSearch(
          `?view=vulnerabilities&vulnerability=${encodeURIComponent(item.id)}${fromSearch ? `&from=${encodeURIComponent(fromSearch)}` : ""}`,
        );
      },
      onEdit: (target) => setFormModal(target),
      onClosureAction: (action) => setClosureAction(action),
      includeMarkFixed: true,
      includeStatusToggle: false,
    });

  const searchInput = (
    <TextInput
      label="Search"
      isLabelHidden
      type="search"
      startIcon="search"
      hasClear
      placeholder="Search title or CVE"
      value={searchDraft}
      onChange={(value) => {
        setSearchDraft(value);
        if (value === "") updateFilters({ q: undefined });
      }}
      onEnter={() => updateFilters({ q: searchDraft.trim() || undefined })}
    />
  );

  const facetSelectors = (
    <>
      <Selector
        label="Status"
        isLabelHidden
        value={route.filters.status ?? null}
        options={STATUS_OPTIONS}
        placeholder="Any status"
        hasClear
        onChange={(value) => updateFilters({ status: (value as VulnerabilityStatus | null) ?? undefined })}
      />
      <Selector
        label="Severity"
        isLabelHidden
        value={route.filters.severity ?? null}
        options={SEVERITY_OPTIONS}
        placeholder="Any severity"
        hasClear
        onChange={(value) => updateFilters({ severity: (value as VulnerabilitySeverity | null) ?? undefined })}
      />
      <Selector
        label="Source"
        isLabelHidden
        value={route.filters.source ?? null}
        options={SOURCE_OPTIONS}
        placeholder="Any source"
        hasClear
        onChange={(value) => updateFilters({ source: (value as VulnerabilitySource | null) ?? undefined })}
      />
      <Selector
        label="Timeliness"
        isLabelHidden
        value={route.filters.timeliness ?? null}
        options={TIMELINESS_OPTIONS}
        placeholder="Any timeliness"
        hasClear
        onChange={(value) => updateFilters({ timeliness: (value as VulnerabilityTimeliness | null) ?? undefined })}
      />
    </>
  );

  const stackedDateRangeInputs = (
    <InlineRow vAlign="end">
      <DateField
        label="Found from (UTC)"
        hasClear
        value={dateInputValue(route.filters.foundFrom)}
        onChange={(value) => updateFilters({ foundFrom: value || undefined })}
      />
      <DateField
        label="Found to (UTC)"
        hasClear
        value={dateInputValue(route.filters.foundTo)}
        onChange={(value) => updateFilters({ foundTo: value || undefined })}
      />
    </InlineRow>
  );

  const desktopDateRangeInputs = (
    <InlineRow>
      <DateField
        label="Found from (UTC)"
        isLabelHidden
        placeholder="Found from"
        hasClear
        value={dateInputValue(route.filters.foundFrom)}
        onChange={(value) => updateFilters({ foundFrom: value || undefined })}
      />
      <DateField
        label="Found to (UTC)"
        isLabelHidden
        placeholder="Found to"
        hasClear
        value={dateInputValue(route.filters.foundTo)}
        onChange={(value) => updateFilters({ foundTo: value || undefined })}
      />
    </InlineRow>
  );

  const countText = pageData && (currentData || rows.length > 0)
    ? `${rows.length} ${rows.length === 1 ? "vulnerability" : "vulnerabilities"} shown · ${pageData.summary.total} total`
    : undefined;

  const desktopColumns: TableColumn<Vulnerability>[] = [
    {
      key: "vulnerability",
      header: "Vulnerability",
      width: proportional(2.6, { minWidth: 0 }),
      renderCell: (item) => {
        const peekHref = vulnerabilityRegisterHref({ ...route, peekId: item.id });
        const isCurrent = route.peekId === item.id;
        return (
          <ItemLines
            lead={(
              <Link
                href={peekHref}
                color="inherit"
                aria-current={isCurrent ? "true" : undefined}
                onClick={(event) => {
                  if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
                  event.preventDefault();
                  openPeek(item.id);
                }}
              >
                {item.title}
              </Link>
            )}
            supporting={(
              <InlineFacts>
                <InlineFact>{severityLabels[item.severity]}</InlineFact>
                {item.cvssScore !== null && (
                  <InlineFact>{`${item.cvssScore.toFixed(1)} ${severityScaleLabels[item.severityScale]}`}</InlineFact>
                )}
                <InlineFact>{sourceLabels[item.source]}</InlineFact>
                {item.affectedScope && <InlineFact>{item.affectedScope.name}</InlineFact>}
                {showOwnerColumn && item.scannerName && <InlineFact>{item.scannerName}</InlineFact>}
              </InlineFacts>
            )}
          >
            {!showOwnerColumn && ownerField(item)}
          </ItemLines>
        );
      },
    },
    ...(showOwnerColumn ? [{
      key: "owner",
      header: "Owner",
      width: proportional(1.3, { minWidth: 0 }),
      renderCell: (item: Vulnerability) => ownerField(item),
    }] : []),
    {
      key: "status",
      header: "Status",
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (item) => <VulnerabilityStatusText status={item.status} />,
    },
    {
      key: "deadline",
      header: "Deadline",
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: (item) => <VulnerabilityDueCell vulnerability={item} />,
    },
    ...(operator ? [{
      key: "actions",
      header: <VisuallyHidden>Actions</VisuallyHidden>,
      width: pixel(56),
      align: "end" as const,
      renderCell: (item: Vulnerability) => (
        <RowHoverActions>
          <MoreMenu
            label={`More actions for ${item.title}`}
            alignment="end"
            items={rowMenuItems(item)}
          />
        </RowHoverActions>
      ),
    }] : []),
  ];

  const narrowColumns: TableColumn<Vulnerability>[] = [
    {
      key: "vulnerability",
      header: "Vulnerability",
      width: proportional(1),
      renderCell: (item) => {
        const recordHref = vulnerabilityFullRecordHref(item.id, { from: fromSearch });
        return (
          <ItemLines
            lead={(
              <Link href={recordHref} color="inherit" aria-current={route.peekId === item.id ? "true" : undefined}>
                {item.title}
              </Link>
            )}
            supporting={(
              <InlineRow>
                {ownerField(item, "supporting")}
                <InlineFacts>
                  <InlineFact>{severityLabels[item.severity]}</InlineFact>
                  {item.affectedScope && <InlineFact>{item.affectedScope.name}</InlineFact>}
                </InlineFacts>
              </InlineRow>
            )}
            body={(
              <InlineRow>
                <VulnerabilityStatusText status={item.status} />
                <VulnerabilityDueCell vulnerability={item} />
              </InlineRow>
            )}
          />
        );
      },
    },
  ];

  const toolbar = stacked ? (
    <TightStack>
      <FilterBar label="Filter vulnerabilities">
        {searchInput}
      </FilterBar>
      <Collapsible
        defaultIsOpen={false}
        trigger={(
          <Text as="span" type="supporting" color="secondary">
            {secondaryFilterCount > 0 ? `More filters (${secondaryFilterCount})` : "More filters"}
          </Text>
        )}
      >
        <ContentStack>
          <InlineRow>{facetSelectors}</InlineRow>
          {stackedDateRangeInputs}
        </ContentStack>
      </Collapsible>
    </TightStack>
  ) : (
    <FilterBar label="Filter vulnerabilities">
      {searchInput}
      {facetSelectors}
      {desktopDateRangeInputs}
    </FilterBar>
  );

  if (list.unavailable) {
    return (
      <Page type="register">
        <PageFailure
          kind="denied"
          headingLevel={2}
          title="Vulnerabilities unavailable"
          description="Could not confirm workspace access for vulnerabilities."
          action={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }

  const importButton = (
    <Button
      label="Import CSV"
      variant="secondary"
      onClick={() => setImportOpen(true)}
    />
  );
  const addButton = (
    <Button
      label="Add vulnerability"
      variant="primary"
      onClick={() => setFormModal("create")}
    />
  );
  const registerMenu = (
    <PageHeaderMenu
      label="More vulnerability register actions"
      items={[
        { label: "Deadline policy", onClick: () => setPolicyOpen(true) },
      ]}
    />
  );
  const headerActions = operator ? (
    stacked ? (
      <>
        <Actions>{importButton}</Actions>
        <Actions>
          {addButton}
          {registerMenu}
        </Actions>
      </>
    ) : (
      <>
        {importButton}
        {addButton}
        {registerMenu}
      </>
    )
  ) : undefined;

  const showErrorBanner = Boolean(list.failure && (!pageData || (!currentData && rows.length === 0)));
  const showFilteredEmpty = !showErrorBanner
    && Boolean(pageData && (currentData || rows.length > 0))
    && rows.length === 0
    && route.page === 1
    && hasFilters;
  const staleBanner = list.failure && pageData && !showErrorBanner ? (
    <PageFailure
      kind="refresh"
      headingLevel={isEmptyRegister ? 2 : 3}
      title="Could not refresh vulnerabilities"
      description={list.loadedAt ? undefined : "Showing the last loaded list."}
      loadedAt={list.loadedAt || undefined}
      onRetry={list.retry}
    />
  ) : undefined;

  return (
    <Page
      type="register"
      actions={headerActions}
      toolbar={showListChrome ? toolbar : undefined}
      notice={isEmptyRegister ? staleBanner : undefined}
      facts={showListChrome && pageData ? <SummaryStrip summary={pageData.summary} route={route} /> : undefined}
      overlays={(
        <>
          <VulnerabilityPeek
            access={access}
            vulnerabilityId={modalActive ? null : route.peekId}
            listed={peekListed}
            fromSearch={fromSearch}
            previousId={previousId}
            nextId={nextId}
            onSelectSibling={stepPeek}
            onClose={closePeek}
            onEdit={(vulnerability) => setFormModal(vulnerability)}
            onClosureAction={(action) => setClosureAction(action)}
            onToggleStatus={statusToggle.toggle}
            statusToggleBusy={route.peekId ? statusToggle.isToggling(route.peekId) : false}
            onAccessChange={onAccessChange}
          />

          {operator && (
            <>
              <VulnerabilityFormDrawer
                access={access}
                vulnerability={formModal === "create" ? null : formModal}
                policy={policyQuery.data?.policy ?? null}
                isOpen={formModal !== null}
                onClose={() => setFormModal(null)}
                onSaved={(saved, mode) => {
                  setFormModal(null);
                  markSaved(saved.id);
                  list.patchVulnerabilityInLists(saved);
                  list.invalidateLists();
                  if (mode === "create" && !stacked) openPeek(saved.id);
                }}
                onAccessChange={onAccessChange}
              />

              <VulnerabilityClosureDrawers
                access={access}
                action={closureAction}
                onClose={() => setClosureAction(null)}
                onUpdated={({ vulnerability: updated, detail: nextDetail }) => {
                  markSaved(updated.id);
                  list.patchVulnerabilityInLists(updated);
                  list.invalidateLists();
                  if (nextDetail) {
                    setClosureAction((current) =>
                      current?.kind === "reviewer_selection" && current.vulnerability.id === updated.id
                        ? { ...current, vulnerability: updated, selections: nextDetail.reviewerSelections }
                        : current,
                    );
                  }
                }}
              />

              <VulnerabilityPolicyDrawer
                access={access}
                isOpen={policyOpen}
                onClose={() => setPolicyOpen(false)}
                onSaved={() => setPolicyOpen(false)}
                onAccessChange={onAccessChange}
              />

              <VulnerabilityImportDrawer
                access={access}
                isOpen={importOpen}
                onClose={() => setImportOpen(false)}
                onImported={() => {
                  list.invalidateLists();
                }}
                onAccessChange={onAccessChange}
              />
            </>
          )}
        </>
      )}
    >
      {isEmptyRegister ? (
        <EmptyState
          headingLevel={2}
          title="No vulnerabilities recorded"
          description={operator
            ? "Connect a scanner or add a vulnerability."
            : "Vulnerabilities selected in your audit engagements appear here."}
          actions={operator ? (
            <ContentStack>
              <InlineRow justify="center">
                <Button label="Add vulnerability" variant="secondary" onClick={() => setFormModal("create")} />
              </InlineRow>
              <InlineRow justify="center" role="group" aria-label="Scanner connectors">
                <InlineFacts tone="body">
                  <InlineFact>
                    <Mark kind="connector" id="snyk" inline>
                      <Link href={workspaceHref("snyk")} hasUnderline>Snyk</Link>
                    </Mark>
                  </InlineFact>
                  <InlineFact>
                    <Mark kind="connector" id="crowdstrike_falcon" inline>
                      <Link href={workspaceHref("crowdstrike-falcon")} hasUnderline>CrowdStrike Falcon</Link>
                    </Mark>
                  </InlineFact>
                  <InlineFact>
                    <Mark kind="connector" id="microsoft_defender_endpoint" inline>
                      <Link href={workspaceHref("microsoft-defender-endpoint")} hasUnderline>Defender for Endpoint</Link>
                    </Mark>
                  </InlineFact>
                </InlineFacts>
              </InlineRow>
            </ContentStack>
          ) : undefined}
        />
      ) : (
        <Region
          title="Recorded vulnerabilities"
          meta={countText}
          actions={hasFilters && !showFilteredEmpty ? <Button label="Clear filters" variant="secondary" onClick={clearFilters} /> : undefined}
        >
          <ContentStack>
            {staleBanner}

            {showErrorBanner ? (
              <PageFailure
                kind="load"
                headingLevel={3}
                title="Could not load vulnerabilities"
                description="Try loading the vulnerability register again."
                onRetry={list.retry}
              />
            ) : !pageData || (!currentData && rows.length === 0) ? (
              <RegionSkeleton label="Loading vulnerabilities" rows={4} />
            ) : rows.length > 0 ? (
              <RegisterTable
                kind="records"
                aria-label="Vulnerabilities"
                data={rows}
                idKey="id"
                columns={desktopColumns}
                narrowColumns={narrowColumns}
                verticalAlign="middle"
                recentlySavedRowId={recentlySavedRowId}
                onRecentlySavedEnd={clearSaved}
                pagination={(route.page > 1 || nextBefore !== null) ? (
                  <Pagination
                    variant="none"
                    label="Vulnerability pages"
                    page={route.page}
                    hasMore={nextBefore !== null}
                    onChange={() => undefined}
                    getPageHref={getPageHref}
                    isDisabled={!list.settled}
                  />
                ) : undefined}
              />
            ) : route.page > 1 ? (
              <EmptyState
                isCompact
                headingLevel={3}
                title="No vulnerabilities on this page"
                description="The list changed since this page was opened."
                actions={<Button label="Go to the first page" variant="secondary" onClick={goToFirstPage} />}
              />
            ) : hasFilters ? (
              <EmptyState
                isCompact
                headingLevel={3}
                title="No vulnerabilities match"
                description="Adjust or clear the active filters to see recorded vulnerabilities."
                actions={<Button label="Clear filters" variant="secondary" onClick={clearFilters} />}
              />
            ) : (
              <EmptyState
                isCompact
                headingLevel={3}
                title="No vulnerabilities on this page"
                description="Refresh to load the latest vulnerability list."
                actions={<Button label="Refresh" variant="secondary" onClick={list.retry} />}
              />
            )}
          </ContentStack>
        </Region>
      )}
    </Page>
  );
}
