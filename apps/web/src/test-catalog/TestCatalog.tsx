import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Fragment, useCallback, useId, useMemo, type MouseEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import CustomRuleRecord from "../custom-rules/CustomRuleRecord";
import CustomRules from "../custom-rules/CustomRules";
import DefineCustomRuleDrawer from "../custom-rules/DefineCustomRuleDrawer";
import { useCustomCatalog } from "../custom-rules/queries";
import { useDefineCustomRule } from "../custom-rules/useDefineCustomRule";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { viewSearchForLocation } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  ContentStack,
  FilterBar,
  InlineFacts,
  InlineRow,
  ItemLines,
  MachineText,
  NavigationRoot,
  Page,
  PageFailure,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { CHECK_RESULT_COLUMN_WIDTH } from "../ui/status/CheckResultBadge";
import { WorkspacePending } from "../WorkspaceFeedback";
import { CheckTimestamp } from "../WorkspaceOverview";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { frameworkEditionKey, partitionRequirementGroups, useActiveFrameworks } from "./activeFrameworks";
import {
  cadenceText,
  EntryState,
  lastCompleteRun,
  NarrowEntryState,
  ScopeResult,
  TEST_STATUS_OPTIONS,
  testEntryStatus,
  versionLabel,
} from "./display";
import {
  buildCatalogSearch,
  CATALOG_PAGE_SIZE,
  catalogHref,
  EMPTY_FILTERS,
  parseTestsRoute,
  testRecordHref,
  type CatalogFilters,
  type CatalogTab,
  type TestStatusFilter,
} from "./route";
import TestPeek from "./TestPeek";
import TestRecord from "./TestRecord";
import { readCatalog, type TestCatalog as Catalog, type TestCatalogEntry, type UnknownTestRule } from "./transport";

type NavigateSearch = (nextSearch: string, options?: NavigateSearchOptions) => void;

function LastCompleteRun({ entry }: { entry: TestCatalogEntry }) {
  const value = lastCompleteRun(entry.scopes);
  return value ? <Text><DateText value={value} withTime /></Text> : <Text color="secondary">No complete run</Text>;
}

function Requirements({
  entry,
  activeFrameworks,
  allFrameworks,
  explicitFrameworks,
}: {
  entry: TestCatalogEntry;
  activeFrameworks: ReadonlySet<string> | null;
  allFrameworks: boolean;
  explicitFrameworks: readonly string[];
}) {
  const { shown, inactive, ordered } = partitionRequirementGroups(entry.requirements, activeFrameworks, explicitFrameworks);
  const visible = allFrameworks ? ordered : shown;
  const hiddenCount = allFrameworks ? 0 : inactive.length;
  return (
    <TightStack>
      {visible.map((group) => (
        <Text type="supporting" key={group.key}>
          <Text type="supporting" color="secondary">{group.name}</Text>{" "}
          {group.codes.map((requirement, index) => (
            <Fragment key={requirement.identifier}>
              {index > 0 && ", "}
              <MachineText as="span" type="supporting" title={requirement.title}>{requirement.identifier}</MachineText>
            </Fragment>
          ))}
        </Text>
      ))}
      {hiddenCount > 0 && (
        <Text type="supporting" color="secondary">
          {visible.length > 0
            ? `+${hiddenCount} other ${hiddenCount === 1 ? "framework" : "frameworks"}`
            : `${hiddenCount} inactive ${hiddenCount === 1 ? "framework" : "frameworks"}`}
        </Text>
      )}
    </TightStack>
  );
}

/** Requirement codes grouped by framework, formatted as one fact item in a narrow row's supporting line. */
function narrowSupportsContent(
  entry: TestCatalogEntry,
  activeFrameworks: ReadonlySet<string> | null,
  allFrameworks: boolean,
  explicitFrameworks: readonly string[],
) {
  const { shown, inactive, ordered } = partitionRequirementGroups(entry.requirements, activeFrameworks, explicitFrameworks);
  const visible = allFrameworks ? ordered : shown;
  const hiddenCount = allFrameworks ? 0 : inactive.length;
  if (visible.length === 0 && hiddenCount === 0) return null;
  if (visible.length === 0) {
    return <>Supports {hiddenCount} inactive {hiddenCount === 1 ? "framework" : "frameworks"}</>;
  }
  return (
    <>
      Supports{" "}
      {visible.map((group, groupIndex) => (
        <Fragment key={group.key}>
          {groupIndex > 0 && "; "}
          {group.name}{" "}
          {group.codes.map((requirement, codeIndex) => (
            <Fragment key={requirement.identifier}>
              {codeIndex > 0 && ", "}
              <MachineText as="span" type="supporting" title={requirement.title}>{requirement.identifier}</MachineText>
            </Fragment>
          ))}
        </Fragment>
      ))}
      {hiddenCount > 0 && ` (+${hiddenCount} other)`}
    </>
  );
}

function UnknownRules({ rules }: { rules: UnknownTestRule[] }) {
  if (rules.length === 0) return null;
  const results = (rule: UnknownTestRule) => (
    <TightStack>
      {rule.scopes.map((scope) => (
        <TightStack key={scope.targetId}>
          <ScopeResult scope={scope} showTarget ruleKnown={false} />
          <Text type="supporting" color="secondary"><DateText value={scope.checkedAt} withTime /></Text>
        </TightStack>
      ))}
    </TightStack>
  );
  const columns: TableColumn<UnknownTestRule>[] = [
    {
      key: "ruleId",
      header: "Rule",
      renderCell: (rule) => (
        <ItemLines
          lead={(
            <Mark kind="connector" id={rule.provider}>
              <MachineText>{rule.ruleId}</MachineText>
            </Mark>
          )}
          supporting={`${providerDisplay[rule.provider].label} · Unknown rule`}
        />
      ),
    },
    { key: "scopes", header: "Latest result", renderCell: results },
  ];
  const narrowColumns: TableColumn<UnknownTestRule>[] = [
    {
      key: "ruleId",
      header: "Rule",
      renderCell: (rule) => (
        <ItemLines
          lead={(
            <Mark kind="connector" id={rule.provider}>
              <MachineText>{rule.ruleId}</MachineText>
            </Mark>
          )}
          supporting={`${providerDisplay[rule.provider].label} · Unknown rule`}
        >
          {results(rule)}
        </ItemLines>
      ),
    },
  ];
  return (
    <Region
      title="Unknown tests"
      headingId="unknown-tests-heading"
      description="Stored results name a rule this release does not describe."
    >
      <RegisterTable
        kind="records"
        aria-labelledby="unknown-tests-heading"
        data={rules}
        idKey="ruleId"
        columns={columns}
        narrowColumns={narrowColumns}
      />
    </Region>
  );
}

function CatalogList({
  access,
  catalogTab,
  filters,
  peekRuleId,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  catalogTab: CatalogTab | null;
  filters: CatalogFilters;
  peekRuleId: string | null;
  onNavigateSearch: NavigateSearch;
  onAccessChange: (error?: ApiError) => void;
}) {
  const builtInTabId = useId();
  const customTabId = useId();
  const panelId = useId();
  const read = useCallback((signal: AbortSignal) => readCatalog(access, signal), [access]);
  const catalog = useFrameworkResource<Catalog>(read, onAccessChange);
  const custom = useCustomCatalog(access, filters.q);
  const activeFrameworks = useActiveFrameworks(access, onAccessChange);
  const entries = catalog.data?.value.entries ?? [];
  const reviewer = access.role === "reviewer";
  const hasActiveFrameworks = activeFrameworks !== null && activeFrameworks.size > 0;
  const showCustomTab = !reviewer
    || (custom.data?.total ?? 0) > 0
    || custom.searching
    || Boolean(custom.failure)
    || custom.unavailable
    || catalogTab === "custom";
  const hasTabs = entries.length > 0 && showCustomTab;
  const activeTab: CatalogTab = hasTabs && catalogTab === "custom" ? "custom" : "built-in";

  const searchBox = useDebouncedSearch(filters.q, (committed) => {
    const next: CatalogFilters = { ...filters, q: committed, page: 1 };
    onNavigateSearch(
      buildCatalogSearch(next, null, activeTab === "custom" ? "custom" : null),
      { replace: true, settled: true },
    );
  });
  const { discardPending, reset: resetSearch, takeCommittedDraft } = searchBox;

  const defineRule = useDefineCustomRule({
    access,
    catalog: custom,
    onAccessChange,
    onDefined: () => {
      if (hasTabs) {
        resetSearch("");
        onNavigateSearch(buildCatalogSearch(EMPTY_FILTERS, null, "custom"), { replace: true, settled: true });
      } else if (filters.q) {
        resetSearch("");
        onNavigateSearch(buildCatalogSearch(EMPTY_FILTERS, null, null), { replace: true, settled: true });
      }
    },
    onWithdrawn: () => {
      if (hasTabs && activeTab !== "custom") {
        onNavigateSearch(buildCatalogSearch(filters, null, "custom"), { replace: true, settled: true });
      }
    },
  });

  const providerOptions = useMemo(() => {
    const seen = new Set<TestCatalogEntry["provider"]>();
    for (const entry of entries) seen.add(entry.provider);
    return [...seen]
      .map((provider) => ({ value: provider, label: providerDisplay[provider].label }))
      .sort((left, right) => left.label.localeCompare(right.label));
  }, [entries]);

  const frameworkOptions = useMemo(() => {
    const byId = new Map<string, { label: string; active: boolean }>();
    for (const entry of entries) {
      for (const requirement of entry.requirements) {
        const isActive = activeFrameworks?.has(frameworkEditionKey(requirement.framework, requirement.edition)) ?? false;
        const existing = byId.get(requirement.framework);
        if (!existing) {
          byId.set(requirement.framework, { label: requirement.frameworkName, active: isActive });
        } else if (isActive && !existing.active) {
          existing.active = true;
        }
      }
    }
    return [...byId.entries()]
      .map(([value, info]) => ({ value, label: info.label, active: info.active }))
      .sort((left, right) => (left.active === right.active ? left.label.localeCompare(right.label) : left.active ? -1 : 1))
      .map(({ value, label }) => ({ value, label }));
  }, [activeFrameworks, entries]);

  const filtered = useMemo(() => {
    const needle = filters.q.trim().toLowerCase();
    return entries.filter((entry) => {
      if (filters.provider.length > 0 && !filters.provider.includes(entry.provider)) return false;
      if (filters.status.length > 0 && !filters.status.includes(testEntryStatus(entry, reviewer))) return false;
      if (filters.framework.length > 0 && !entry.requirements.some((req) => filters.framework.includes(req.framework))) return false;
      if (!needle) return true;
      const requirements = entry.requirements.map((req) => `${req.frameworkName} ${req.identifier}`).join(" ");
      return `${entry.title} ${entry.ruleId} ${providerDisplay[entry.provider].label} ${requirements}`.toLowerCase().includes(needle);
    });
  }, [entries, filters.framework, filters.provider, filters.q, filters.status, reviewer]);

  const pageStart = (filters.page - 1) * CATALOG_PAGE_SIZE;
  const pageRows = useMemo(
    () => filtered.slice(pageStart, pageStart + CATALOG_PAGE_SIZE),
    [filtered, pageStart],
  );
  const hasMore = pageStart + CATALOG_PAGE_SIZE < filtered.length;
  const showPagination = filtered.length > CATALOG_PAGE_SIZE || filters.page > 1;

  const updateFilters = useCallback(
    (patch: Partial<CatalogFilters>) => {
      let q = filters.q;
      if ("q" in patch) {
        q = patch.q ?? "";
        resetSearch(q);
      } else if ("page" in patch) {
        discardPending();
      } else {
        q = takeCommittedDraft();
      }
      const next: CatalogFilters = { ...filters, ...patch, q, page: patch.page ?? 1 };
      onNavigateSearch(buildCatalogSearch(next, null, activeTab === "custom" ? "custom" : null), { replace: true, settled: true });
    },
    [activeTab, discardPending, filters, onNavigateSearch, resetSearch, takeCommittedDraft],
  );

  const selectCatalogTab = useCallback(
    (value: string) => {
      const nextTab: CatalogTab = value === "custom" ? "custom" : "built-in";
      const q = takeCommittedDraft();
      onNavigateSearch(buildCatalogSearch({ ...filters, q }, null, nextTab === "custom" ? "custom" : null), { replace: true, settled: true });
    },
    [filters, onNavigateSearch, takeCommittedDraft],
  );

  const openPeek = useCallback(
    (ruleId: string, replace = false) => {
      discardPending();
      onNavigateSearch(buildCatalogSearch(filters, ruleId), { replace, settled: true });
    },
    [discardPending, filters, onNavigateSearch],
  );

  const closePeek = useCallback(() => {
    onNavigateSearch(buildCatalogSearch(filters, null), { unwindPeek: true, settled: true });
  }, [filters, onNavigateSearch]);

  const onPaginationClick = useCallback((event: MouseEvent) => {
    if (!isPlainLinkClick(event)) return;
    const link = event.target instanceof Element ? event.target.closest<HTMLAnchorElement>("a[href]") : null;
    if (!link) return;
    const destination = new URL(link.href, window.location.origin);
    if (destination.origin !== window.location.origin) return;
    event.preventDefault();
    event.stopPropagation();
    discardPending();
    onNavigateSearch(viewSearchForLocation(destination.pathname, destination.search), { replace: true, settled: true });
  }, [discardPending, onNavigateSearch]);

  const clearFilters = useCallback(() => {
    resetSearch("");
    onNavigateSearch(buildCatalogSearch(EMPTY_FILTERS, null), { replace: true, settled: true });
  }, [onNavigateSearch, resetSearch]);

  const peekEntry = peekRuleId ? entries.find((entry) => entry.ruleId === peekRuleId) ?? null : null;

  // "No tests to show" follows the page actually shown: only an unfiltered custom-rules page with zero rules counts
  // as an empty catalog. Search tests stays mounted while a cleared search loads or fails after an earlier search.
  const customUnfilteredTotal = custom.unfiltered && custom.data && (custom.current || custom.failure)
    ? custom.data.total
    : undefined;
  const noTests = entries.length === 0 && customUnfilteredTotal === 0;
  const searchable = entries.length > 0 || custom.searching || (custom.data?.total ?? 0) > 0
    || (custom.searchedBefore && !noTests && !custom.unavailable);

  const builtInTable = useMemo(() => {
    if (!searchable || entries.length === 0) return null;

    const narrowColumns: TableColumn<TestCatalogEntry>[] = [{
      key: "title",
      header: "Test",
      renderCell: (entry) => {
        const lastComplete = lastCompleteRun(entry.scopes);
        return (
          <ItemLines
            lead={(
              <Mark kind="connector" id={entry.provider}>
                <Link
                  href={testRecordHref(entry.ruleId, "runs", filters)}
                  hasUnderline
                  aria-current={peekRuleId === entry.ruleId ? "true" : undefined}
                >
                  {entry.title}
                </Link>
              </Mark>
            )}
            supporting={(
              <InlineFacts
                items={[
                  providerDisplay[entry.provider].label,
                  versionLabel(entry.version),
                  narrowSupportsContent(entry, activeFrameworks, filters.allFrameworks, filters.framework),
                ]}
              />
            )}
          >
            <InlineRow>
              <NarrowEntryState entry={entry} reviewer={reviewer} />
              <Text type="supporting" color="secondary">
                {lastComplete ? <>Last complete run <DateText value={lastComplete} withTime /></> : "No complete run"}
              </Text>
            </InlineRow>
          </ItemLines>
        );
      },
    }];

    const columns: TableColumn<TestCatalogEntry>[] = [
      {
        key: "title",
        header: "Test",
        width: proportional(2.4, { minWidth: 260 }),
        renderCell: (entry) => {
          const isCurrent = peekEntry?.ruleId === entry.ruleId;
          return (
            <ItemLines
              lead={(
                <Mark kind="connector" id={entry.provider}>
                  <Link
                    href={catalogHref(filters, entry.ruleId)}
                    hasUnderline
                    aria-current={isCurrent ? "true" : undefined}
                    onClick={(event) => {
                      if (!isPlainLinkClick(event)) return;
                      event.preventDefault();
                      // Push history only when opening from the closed list; replace when switching rows while open (DESIGN.md 1.4).
                      openPeek(entry.ruleId, peekRuleId !== null);
                    }}
                  >
                    {entry.title}
                  </Link>
                </Mark>
              )}
              supporting={`${providerDisplay[entry.provider].label} · ${versionLabel(entry.version)}`}
            />
          );
        },
      },
      {
        key: "state",
        header: "Latest result",
        width: proportional(1.5, { minWidth: CHECK_RESULT_COLUMN_WIDTH }),
        renderCell: (entry) => <EntryState entry={entry} reviewer={reviewer} />,
      },
      {
        key: "lastComplete",
        header: "Last complete run",
        width: proportional(1.15, { minWidth: 144 }),
        renderCell: (entry) => <LastCompleteRun entry={entry} />,
      },
      {
        key: "cadence",
        header: "Runs",
        width: proportional(1.1, { minWidth: 130 }),
        renderCell: (entry) => <Text>{cadenceText(entry.cadence, reviewer)}</Text>,
      },
      {
        key: "requirements",
        header: "Supports",
        width: proportional(1.65, { minWidth: 196 }),
        renderCell: (entry) => (
          <Requirements
            entry={entry}
            activeFrameworks={activeFrameworks}
            allFrameworks={filters.allFrameworks}
            explicitFrameworks={filters.framework}
          />
        ),
      },
    ];

    const emptyTable = filtered.length === 0 ? (
      <EmptyState
        title="No tests match"
        description="Try another search or clear the active filters."
        isCompact
        actions={(
          <Button
            label="Clear filters"
            variant="secondary"
            onClick={clearFilters}
          />
        )}
      />
    ) : (
      <EmptyState
        title="No tests on this page"
        description="The test list changed since this page was read; go to the first page to see the current tests."
        isCompact
        actions={(
          <Link
            href={catalogHref({ ...filters, page: 1 })}
            hasUnderline
            onClick={(event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              updateFilters({ page: 1 });
            }}
          >
            Go to the first page
          </Link>
        )}
      />
    );

    return (
      <RegisterTable
        kind="records"
        aria-label="Tests"
        data={pageRows}
        idKey="ruleId"
        columns={columns}
        narrowColumns={narrowColumns}
        emptyState={emptyTable}
        pagination={showPagination ? (
          <NavigationRoot onClick={onPaginationClick}>
            <Pagination
              variant="none"
              label="Tests pages"
              page={filters.page}
              hasMore={hasMore}
              onChange={() => undefined}
              getPageHref={(target) => catalogHref({ ...filters, page: target }, null)}
            />
          </NavigationRoot>
        ) : undefined}
      />
    );
  }, [
    activeFrameworks,
    clearFilters,
    entries.length,
    filtered.length,
    filters,
    hasMore,
    onPaginationClick,
    openPeek,
    pageRows,
    peekEntry?.ruleId,
    peekRuleId,
    reviewer,
    searchable,
    showPagination,
    updateFilters,
  ]);

  if (catalog.status === "unavailable") {
    return (
      <Page type="register">
        <EmptyState
          title="Tests unavailable"
          description="Tests are not available for your current workspace access. Ask a workspace administrator if you need access."
          headingLevel={2}
        />
      </Page>
    );
  }
  if (!catalog.data) {
    return catalog.status === "error" ? (
      <Page type="register">
        <PageFailure
          kind="load"
          title="Could not load tests."
          onRetry={() => void catalog.load()}
        />
      </Page>
    ) : <WorkspacePending view="tests" />;
  }

  const peekIndex = peekEntry ? pageRows.findIndex((entry) => entry.ruleId === peekEntry.ruleId) : -1;
  const onPrevious = peekIndex > 0 ? () => openPeek(pageRows[peekIndex - 1]!.ruleId, true) : undefined;
  const onNext = peekIndex >= 0 && peekIndex < pageRows.length - 1
    ? () => openPeek(pageRows[peekIndex + 1]!.ruleId, true)
    : undefined;

  const countText = showPagination && pageRows.length > 0
    ? `Showing ${pageStart + 1}–${pageStart + pageRows.length} of ${filtered.length} ${filtered.length === 1 ? "test" : "tests"}`
    : `${filtered.length} of ${entries.length} ${entries.length === 1 ? "test" : "tests"}`;

  const statusOptions = (reviewer
    ? TEST_STATUS_OPTIONS.filter((option) => option.value !== "disabled")
    : TEST_STATUS_OPTIONS
  ).map((option) => ({ ...option }));

  const builtInFilterBar = searchable ? (
    <FilterBar label="Filter tests" count={entries.length > 0 ? countText : undefined}>
      <TextInput
        label="Search tests"
        isLabelHidden
        placeholder="Search tests"
        enterKeyHint="search"
        startIcon="search"
        hasClear
        value={searchBox.draft}
        onChange={searchBox.onChange}
        onKeyDown={searchBox.onKeyDown}
      />
      {entries.length > 0 && (
        <>
          <MultiSelector
            label="Provider"
            isLabelHidden
            placeholder="Any provider"
            hasClear
            value={filters.provider}
            options={providerOptions}
            onChange={(values) => updateFilters({ provider: values })}
          />
          <MultiSelector
            label="Status"
            isLabelHidden
            placeholder="Any status"
            hasClear
            value={filters.status}
            options={statusOptions}
            onChange={(values) => updateFilters({ status: values as TestStatusFilter[] })}
          />
          <MultiSelector
            label="Framework"
            isLabelHidden
            placeholder="Any framework"
            hasClear
            value={filters.framework}
            options={frameworkOptions}
            onChange={(values) => updateFilters({ framework: values })}
          />
          {hasActiveFrameworks && (
            <SegmentedControl
              label="Frameworks shown"
              value={filters.allFrameworks ? "all" : "active"}
              onChange={(value) => updateFilters({ allFrameworks: value === "all" })}
            >
              <SegmentedControlItem value="active" label="Active frameworks" />
              <SegmentedControlItem value="all" label="All frameworks" />
            </SegmentedControl>
          )}
        </>
      )}
    </FilterBar>
  ) : undefined;

  const showCustomSearch = !custom.unavailable && ((custom.data?.total ?? 0) > 0 || custom.searching || custom.searchedBefore);
  const customFilterBar = showCustomSearch ? (
    <FilterBar label="Filter tests">
      <TextInput
        label="Search tests"
        isLabelHidden
        placeholder="Search tests"
        enterKeyHint="search"
        startIcon="search"
        hasClear
        value={searchBox.draft}
        onChange={searchBox.onChange}
        onKeyDown={searchBox.onKeyDown}
      />
    </FilterBar>
  ) : undefined;

  const primaryAction = defineRule.canDefine && !custom.unavailable ? (
    <Button label="Define custom rule" variant="primary" onClick={defineRule.open} />
  ) : undefined;

  const tabs = hasTabs ? (
    <TabList
      role="tablist"
      value={activeTab}
      onChange={selectCatalogTab}
      aria-label="Test views"
    >
      <Tab id={builtInTabId} value="built-in" label="Built-in tests" panelId={panelId} />
      <Tab id={customTabId} value="custom" label="Custom rules" panelId={panelId} />
    </TabList>
  ) : undefined;

  const notice = catalog.status === "error" ? (
    <PageFailure
      kind="refresh"
      announcement="alert"
      title="Could not refresh tests."
      description={<>Showing results loaded <CheckTimestamp value={catalog.data.loadedAt.toISOString()} />.</>}
      onRetry={() => void catalog.load()}
    />
  ) : undefined;

  const activePeek = peekEntry && !defineRule.isOpen
    ? { entry: peekEntry, hasNavigation: peekIndex >= 0 && pageRows.length > 1 }
    : null;

  const overlays = (
    <>
      <OverlayPresence value={activePeek}>
        {(active) => (
          <TestPeek
            access={access}
            entry={active.entry}
            filters={filters}
            activeFrameworks={activeFrameworks}
            onClose={closePeek}
            onPrevious={onPrevious}
            onNext={onNext}
            hasNavigation={active.hasNavigation}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={defineRule.isOpen}>
        <DefineCustomRuleDrawer
          busy={defineRule.busy}
          error={defineRule.error}
          onClose={defineRule.close}
          onSubmit={(input) => void defineRule.submit(input)}
        />
      </OverlayPresence>
    </>
  );

  const customRulesSection = (
    <CustomRules
      access={access}
      catalog={custom}
      showEmptyForReviewer={hasTabs && activeTab === "custom"}
      recentlySavedRowId={defineRule.recentlySavedRowId}
      onRecentlySavedEnd={defineRule.clearSaved}
      onAccessChange={onAccessChange}
    />
  );

  return (
    <Page
      type="register"
      description={reviewer
        ? "Tests behind the records selected for your audit engagements."
        : "What each connected source checks, which version runs and how it has run so far."}
      primaryAction={primaryAction}
      tabs={tabs}
      toolbar={hasTabs ? undefined : builtInFilterBar}
      notice={notice}
      overlays={overlays}
    >
      {hasTabs ? (
        <ContentStack
          id={panelId}
          role="tabpanel"
          aria-labelledby={activeTab === "custom" ? customTabId : builtInTabId}
        >
          {activeTab === "built-in" ? (
            <>
              {builtInFilterBar}
              {builtInTable}
              <UnknownRules rules={catalog.data.value.unknown} />
            </>
          ) : (
            <>
              {customFilterBar}
              {customRulesSection}
            </>
          )}
        </ContentStack>
      ) : (
        <>
          {noTests && (
            <EmptyState
              headingLevel={2}
              title="No tests to show"
              description={reviewer
                ? "Tests appear here once results are shared with your audit engagement."
                : "Connect a source to enable its tests."}
            />
          )}
          {builtInTable}
          {customRulesSection}
          <UnknownRules rules={catalog.data.value.unknown} />
        </>
      )}
    </Page>
  );
}

export default function TestCatalog({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: NavigateSearch;
  onAccessChange: (error?: ApiError) => void;
}) {
  const route = useMemo(() => parseTestsRoute(search), [search]);
  if (route.kind === "record") {
    return (
      <TestRecord
        key={route.ruleId}
        access={access}
        ruleId={route.ruleId}
        tab={route.tab}
        filters={route.filters}
        onNavigateSearch={onNavigateSearch}
        onAccessChange={onAccessChange}
      />
    );
  }
  if (route.kind === "custom") {
    return <CustomRuleRecord key={route.ruleId} access={access} ruleId={route.ruleId} onAccessChange={onAccessChange} />;
  }
  return (
    <CatalogList
      access={access}
      catalogTab={route.tab}
      filters={route.filters}
      peekRuleId={route.peekRuleId}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
