import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { useIsNarrow } from "../ui/breakpoints";
import { DateField } from "../ui/DateField";
import {
  ContentStack,
  FilterBar,
  InlineFact,
  InlineFacts,
  InlineRow,
  Page,
  PageFailure,
  RegisterTable,
  RowSummary,
} from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { PageHeaderMenu } from "../ui/PageHeader";
import { personFact } from "../ui/Person";
import { OwnerField } from "../ui/people/OwnerField";
import { SortMenu } from "../ui/SortMenu";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import {
  severityLabels,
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
  VULNERABILITY_SORT_OPTIONS,
  vulnerabilityFullRecordHref,
  vulnerabilityRegisterHref,
  type VulnerabilityRegisterRoute,
} from "./route";
import {
  VulnerabilityDeadlineFact,
  VulnerabilitySeverityFact,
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

  const sort = route.filters.sort;
  const listFilters = useMemo(
    () => (route.filters.sort ? { ...route.filters, page: route.page } : route.filters),
    [route.filters, route.page],
  );
  const list = useVulnerabilityList(access, listFilters, route.before, onAccessChange);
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
  const hasMore = sort ? (currentData?.hasMore ?? false) : nextBefore !== null;
  const hasFilters = hasActiveVulnerabilityFilters(route.filters);
  const isEmptyRegister = Boolean(
    currentData && !hasFilters && route.page === 1 && currentData.summary.total === 0 && currentData.vulnerabilities.length === 0,
  );
  const showListChrome = hasFilters
    || Boolean(sort)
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
  const canChangeOwner = (item: Vulnerability) => operator && (item.status === "open" || item.status === "in_progress");
  const ownerField = (item: Vulnerability, size?: "supporting") => (
    <OwnerField
      access={access}
      owner={item.owner}
      operator={item.ownerActive}
      canChange={canChangeOwner(item)}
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
    navigateRoute({ filters: sort ? { sort } : {}, before: null, page: 1, peekId: null }, true);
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
    if (sort) {
      return vulnerabilityRegisterHref({ filters: route.filters, before: null, page: targetPage, peekId: null });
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
        placeholder="Status"
        hasClear
        onChange={(value) => updateFilters({ status: (value as VulnerabilityStatus | null) ?? undefined })}
      />
      <Selector
        label="Severity"
        isLabelHidden
        value={route.filters.severity ?? null}
        options={SEVERITY_OPTIONS}
        placeholder="Severity"
        hasClear
        onChange={(value) => updateFilters({ severity: (value as VulnerabilitySeverity | null) ?? undefined })}
      />
      <Selector
        label="Source"
        isLabelHidden
        value={route.filters.source ?? null}
        options={SOURCE_OPTIONS}
        placeholder="Source"
        hasClear
        onChange={(value) => updateFilters({ source: (value as VulnerabilitySource | null) ?? undefined })}
      />
      <Selector
        label="Timeliness"
        isLabelHidden
        value={route.filters.timeliness ?? null}
        options={TIMELINESS_OPTIONS}
        placeholder="Timeliness"
        hasClear
        onChange={(value) => updateFilters({ timeliness: (value as VulnerabilityTimeliness | null) ?? undefined })}
      />
    </>
  );

  const foundDateFields = (
    <>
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
    </>
  );

  const countText = pageData && (currentData || rows.length > 0)
    ? (rows.length === pageData.summary.total
      ? `${rows.length} ${rows.length === 1 ? "vulnerability" : "vulnerabilities"}`
      : `${rows.length} of ${pageData.summary.total} vulnerabilities`)
    : undefined;
  // An open vulnerability past its policy deadline is counted across every page, in ink, when there is one; the link
  // narrows the list to them.
  const openPastDue = pageData && !hasFilters ? pageData.summary.openPastDue : 0;
  const countFacts = countText && openPastDue > 0
    ? (
      <Text type="supporting" color="secondary" role="status" hasTabularNumbers>
        <InlineFacts
          items={[
            countText,
            <Link
              key="open-past-due"
              href={vulnerabilityRegisterHref({ filters: { ...route.filters, timeliness: "open_past_due" }, before: null, page: 1, peekId: null })}
              color="inherit"
              onClick={(event) => {
                if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
                event.preventDefault();
                updateFilters({ timeliness: "open_past_due" });
              }}
            >
              <Text as="span" type="supporting" color="primary">{`${openPastDue} open past due`}</Text>
            </Link>,
          ]}
        />
      </Text>
    )
    : countText;

  // Wide: the title opens the peek in place; narrow: it opens the record, as before.
  const titleLink = (item: Vulnerability) => {
    const isCurrent = route.peekId === item.id;
    if (stacked) {
      return (
        <Link
          href={vulnerabilityFullRecordHref(item.id, { from: fromSearch })}
          color="inherit"
          aria-current={isCurrent ? "true" : undefined}
        >
          {item.title}
        </Link>
      );
    }
    return (
      <Link
        href={vulnerabilityRegisterHref({ ...route, peekId: item.id })}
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
    );
  };

  // Where the vulnerability was found: the affected scope when one is linked, otherwise the scanner, otherwise the
  // source. The peek keeps all three, with the CVSS score.
  const foundIn = (item: Vulnerability) =>
    item.affectedScope?.name ?? item.scannerName ?? sourceLabels[item.source];

  // One column of two-line rows at every width (list-row spec): the title with its status at the end of the title
  // line, over owner, severity and where it was found, with the policy deadline at the end of that line, under the
  // status, and an operator's actions in the row's "…".
  const columns: TableColumn<Vulnerability>[] = [{
    key: "vulnerability",
    header: "Vulnerability",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (item) => (
      <RowSummary
        title={titleLink(item)}
        status={<VulnerabilityStatusText status={item.status} />}
        meta={canChangeOwner(item) ? (
          // The owner selector is a control, not phrasing text, so it leads the line beside the facts (as the row did
          // before) instead of inside their sentence.
          <InlineRow wrap="nowrap">
            {ownerField(item, "supporting")}
            <InlineFacts
              items={[
                <VulnerabilitySeverityFact key="severity" severity={item.severity} />,
                foundIn(item),
              ]}
            />
          </InlineRow>
        ) : (
          <InlineFacts
            items={[
              personFact(item.owner, [], item.ownerActive),
              <VulnerabilitySeverityFact key="severity" severity={item.severity} />,
              foundIn(item),
            ]}
          />
        )}
        date={<VulnerabilityDeadlineFact vulnerability={item} />}
        menu={operator ? (
          <MoreMenu
            label={`More actions for ${item.title}`}
            alignment="end"
            items={rowMenuItems(item)}
          />
        ) : undefined}
      />
    ),
  }];

  const showErrorBanner = Boolean(list.failure && (!pageData || (!currentData && rows.length === 0)));
  const showFilteredEmpty = !showErrorBanner
    && Boolean(pageData && (currentData || rows.length > 0))
    && rows.length === 0
    && route.page === 1
    && hasFilters;
  const clearFiltersButton = hasFilters && !showFilteredEmpty
    ? <Button label="Clear filters" variant="ghost" onClick={clearFilters} />
    : undefined;

  const sortControl = (
    <SortMenu
      options={VULNERABILITY_SORT_OPTIONS}
      value={sort ?? "newest"}
      onChange={(value) => updateFilters({ sort: value === "newest" ? undefined : value })}
    />
  );

  const toolbar = stacked ? (
    <FilterBar
      label="Filter vulnerabilities"
      count={countText ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : undefined}
      endContent={sortControl}
    >
      {searchInput}
      <Collapsible
        defaultIsOpen={secondaryFilterCount > 0}
        trigger={(
          <Text as="span" type="label">
            {secondaryFilterCount > 0 ? `Filters (${secondaryFilterCount})` : "Filters"}
          </Text>
        )}
      >
        <ContentStack>
          <FilterBar>{facetSelectors}</FilterBar>
          <InlineRow vAlign="end">{foundDateFields}</InlineRow>
        </ContentStack>
      </Collapsible>
      {clearFiltersButton}
    </FilterBar>
  ) : (
    <FilterBar label="Filter vulnerabilities" count={countFacts} endContent={sortControl}>
      {searchInput}
      {facetSelectors}
      <ContentStack>{foundDateFields}</ContentStack>
      {clearFiltersButton}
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
        { label: "Import CSV", onClick: () => setImportOpen(true) },
        { label: "Deadline policy", onClick: () => setPolicyOpen(true) },
      ]}
    />
  );
  const staleBanner = list.failure && pageData && !showErrorBanner ? (
    <PageFailure
      kind="refresh"
      headingLevel={2}
      title="Could not refresh vulnerabilities"
      description={list.loadedAt ? undefined : "Showing the last loaded list."}
      loadedAt={list.loadedAt || undefined}
      onRetry={list.retry}
    />
  ) : undefined;

  return (
    <Page
      type="register"
      primaryAction={operator ? addButton : undefined}
      secondaryActions={operator ? registerMenu : undefined}
      toolbar={showListChrome ? toolbar : undefined}
      notice={isEmptyRegister ? staleBanner : undefined}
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
            <InlineRow justify="center" role="group" aria-label="Scanner connectors">
              <InlineFacts tone="body">
                <InlineFact>
                  <Mark kind="connector" id="snyk" inline>
                    <Link href={workspaceHref("snyk")} color="inherit">Snyk</Link>
                  </Mark>
                </InlineFact>
                <InlineFact>
                  <Mark kind="connector" id="crowdstrike_falcon" inline>
                    <Link href={workspaceHref("crowdstrike-falcon")} color="inherit">CrowdStrike Falcon</Link>
                  </Mark>
                </InlineFact>
                <InlineFact>
                  <Mark kind="connector" id="microsoft_defender_endpoint" inline>
                    <Link href={workspaceHref("microsoft-defender-endpoint")} color="inherit">Defender for Endpoint</Link>
                  </Mark>
                </InlineFact>
              </InlineFacts>
            </InlineRow>
          ) : undefined}
        />
      ) : (
        <ContentStack>
          {staleBanner}

          {showErrorBanner ? (
            <PageFailure
              kind="load"
              headingLevel={2}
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
              columns={columns}
              isOneColumnList
              recentlySavedRowId={recentlySavedRowId}
              onRecentlySavedEnd={clearSaved}
              pagination={(route.page > 1 || hasMore) ? (
                <Pagination
                  variant="none"
                  label="Vulnerability pages"
                  page={route.page}
                  hasMore={hasMore}
                  onChange={() => undefined}
                  getPageHref={getPageHref}
                  isDisabled={!list.settled}
                />
              ) : undefined}
            />
          ) : route.page > 1 ? (
            <EmptyState
              isCompact
              headingLevel={2}
              title="No vulnerabilities on this page"
              description="The list changed since this page was opened."
              actions={<Button label="Go to the first page" variant="secondary" onClick={goToFirstPage} />}
            />
          ) : hasFilters ? (
            <EmptyState
              isCompact
              headingLevel={2}
              title="No vulnerabilities match"
              description="Adjust or clear the active filters to see recorded vulnerabilities."
              actions={<Button label="Clear filters" variant="secondary" onClick={clearFilters} />}
            />
          ) : (
            <EmptyState
              isCompact
              headingLevel={2}
              title="No vulnerabilities on this page"
              description="Refresh to load the latest vulnerability list."
              actions={<Button label="Refresh" variant="secondary" onClick={list.retry} />}
            />
          )}
        </ContentStack>
      )}
    </Page>
  );
}
