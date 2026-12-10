import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Fragment, useCallback, useMemo, type MouseEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import CustomRuleRecord from "../custom-rules/CustomRuleRecord";
import CustomRules from "../custom-rules/CustomRules";
import { useCustomCatalog } from "../custom-rules/queries";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { viewSearchForLocation } from "../routes/paths";
import { DateText } from "../ui/DateText";
import {
  FilterBar,
  InlineFacts,
  InlineRow,
  ItemLines,
  MachineText,
  NavigationRoot,
  Page,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { WorkspacePending } from "../WorkspaceFeedback";
import { CheckTimestamp } from "../WorkspaceOverview";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import {
  cadenceText,
  EntryState,
  lastCompleteRun,
  NarrowEntryState,
  requirementsByFramework,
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

function Requirements({ entry }: { entry: TestCatalogEntry }) {
  return (
    <TightStack>
      {requirementsByFramework(entry.requirements).map((group) => (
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
    </TightStack>
  );
}

/** Requirement codes grouped by framework, formatted as one fact item in a narrow row's supporting line. */
function narrowSupportsContent(entry: TestCatalogEntry) {
  const groups = requirementsByFramework(entry.requirements);
  if (groups.length === 0) return null;
  return (
    <>
      Supports{" "}
      {groups.map((group, groupIndex) => (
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
  filters,
  peekRuleId,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  filters: CatalogFilters;
  peekRuleId: string | null;
  onNavigateSearch: NavigateSearch;
  onAccessChange: (error?: ApiError) => void;
}) {
  const read = useCallback((signal: AbortSignal) => readCatalog(access, signal), [access]);
  const catalog = useFrameworkResource<Catalog>(read, onAccessChange);
  const custom = useCustomCatalog(access, filters.q);
  const entries = catalog.data?.value.entries ?? [];

  const providerOptions = useMemo(() => {
    const seen = new Set<TestCatalogEntry["provider"]>();
    for (const entry of entries) seen.add(entry.provider);
    return [...seen]
      .map((provider) => ({ value: provider, label: providerDisplay[provider].label }))
      .sort((left, right) => left.label.localeCompare(right.label));
  }, [entries]);

  const frameworkOptions = useMemo(() => {
    const byId = new Map<string, string>();
    for (const entry of entries) {
      for (const requirement of entry.requirements) {
        if (!byId.has(requirement.framework)) byId.set(requirement.framework, requirement.frameworkName);
      }
    }
    return [...byId.entries()]
      .map(([value, label]) => ({ value, label }))
      .sort((left, right) => left.label.localeCompare(right.label));
  }, [entries]);

  const filtered = useMemo(() => {
    const needle = filters.q.trim().toLowerCase();
    return entries.filter((entry) => {
      if (filters.provider.length > 0 && !filters.provider.includes(entry.provider)) return false;
      if (filters.status.length > 0 && !filters.status.includes(testEntryStatus(entry))) return false;
      if (filters.framework.length > 0 && !entry.requirements.some((req) => filters.framework.includes(req.framework))) return false;
      if (!needle) return true;
      const requirements = entry.requirements.map((req) => `${req.frameworkName} ${req.identifier}`).join(" ");
      return `${entry.title} ${entry.ruleId} ${providerDisplay[entry.provider].label} ${requirements}`.toLowerCase().includes(needle);
    });
  }, [entries, filters.framework, filters.provider, filters.q, filters.status]);

  const pageStart = (filters.page - 1) * CATALOG_PAGE_SIZE;
  const pageRows = useMemo(
    () => filtered.slice(pageStart, pageStart + CATALOG_PAGE_SIZE),
    [filtered, pageStart],
  );
  const hasMore = pageStart + CATALOG_PAGE_SIZE < filtered.length;
  const showPagination = filtered.length > CATALOG_PAGE_SIZE || filters.page > 1;

  const updateFilters = useCallback(
    (patch: Partial<CatalogFilters>) => {
      const next: CatalogFilters = { ...filters, ...patch, page: patch.page ?? 1 };
      onNavigateSearch(buildCatalogSearch(next, null), { replace: true, settled: true });
    },
    [filters, onNavigateSearch],
  );

  const openPeek = useCallback(
    (ruleId: string, replace = false) => {
      onNavigateSearch(buildCatalogSearch(filters, ruleId), { replace, settled: true });
    },
    [filters, onNavigateSearch],
  );

  const closePeek = useCallback(() => {
    onNavigateSearch(buildCatalogSearch(filters, null), { unwindPeek: true, settled: true });
  }, [filters, onNavigateSearch]);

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
        <Banner
          status="error"
          role="alert"
          title="Could not load tests."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void catalog.load()} />}
        />
      </Page>
    ) : <WorkspacePending view="tests" />;
  }

  const peekEntry = peekRuleId ? entries.find((entry) => entry.ruleId === peekRuleId) ?? null : null;
  const peekIndex = peekEntry ? pageRows.findIndex((entry) => entry.ruleId === peekEntry.ruleId) : -1;
  const onPrevious = peekIndex > 0 ? () => openPeek(pageRows[peekIndex - 1]!.ruleId, true) : undefined;
  const onNext = peekIndex >= 0 && peekIndex < pageRows.length - 1
    ? () => openPeek(pageRows[peekIndex + 1]!.ruleId, true)
    : undefined;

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
                narrowSupportsContent(entry),
              ]}
            />
          )}
        >
          <InlineRow>
            <NarrowEntryState entry={entry} />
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
      width: proportional(2),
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
    { key: "state", header: "Latest result", renderCell: (entry) => <EntryState entry={entry} /> },
    { key: "lastComplete", header: "Last complete run", renderCell: (entry) => <LastCompleteRun entry={entry} /> },
    { key: "cadence", header: "Runs", renderCell: (entry) => <Text>{cadenceText(entry.cadence)}</Text> },
    { key: "requirements", header: "Supports", renderCell: (entry) => <Requirements entry={entry} /> },
  ];

  const reviewer = access.role === "reviewer";
  // "No tests to show" follows the page actually shown: only an unfiltered custom-rules page with zero rules counts
  // as an empty catalog. Search tests stays mounted while a cleared search loads or fails after an earlier search.
  const customUnfilteredTotal = custom.unfiltered && custom.data && (custom.current || custom.failure)
    ? custom.data.total
    : undefined;
  const noTests = entries.length === 0 && customUnfilteredTotal === 0;
  const searchable = entries.length > 0 || custom.searching || (custom.data?.total ?? 0) > 0
    || (custom.searchedBefore && !noTests && !custom.unavailable);
  const countText = showPagination && pageRows.length > 0
    ? `Showing ${pageStart + 1}–${pageStart + pageRows.length} of ${filtered.length} ${filtered.length === 1 ? "test" : "tests"}`
    : `${filtered.length} of ${entries.length} ${entries.length === 1 ? "test" : "tests"}`;

  const onPaginationClick = (event: MouseEvent) => {
    if (!isPlainLinkClick(event)) return;
    const link = event.target instanceof Element ? event.target.closest<HTMLAnchorElement>("a[href]") : null;
    if (!link) return;
    const destination = new URL(link.href, window.location.origin);
    if (destination.origin !== window.location.origin) return;
    event.preventDefault();
    event.stopPropagation();
    onNavigateSearch(viewSearchForLocation(destination.pathname, destination.search), { replace: true, settled: true });
  };

  const emptyTable = filtered.length === 0 ? (
    <EmptyState
      title="No tests match"
      description="Try another search or clear the active filters."
      isCompact
      actions={(
        <Button
          label="Clear filters"
          variant="secondary"
          onClick={() => onNavigateSearch(buildCatalogSearch(EMPTY_FILTERS, null), { replace: true, settled: true })}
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

  const toolbar = searchable ? (
    <FilterBar label="Filter tests" count={entries.length > 0 ? countText : undefined}>
      <TextInput
        label="Search tests"
        isLabelHidden
        placeholder="Search tests"
        startIcon="search"
        hasClear
        value={filters.q}
        onChange={(value) => updateFilters({ q: value })}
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
            options={TEST_STATUS_OPTIONS.map((option) => ({ ...option }))}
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
        </>
      )}
    </FilterBar>
  ) : undefined;

  const notice = catalog.status === "error" ? (
    <Banner
      status="warning"
      role="alert"
      title="Could not refresh tests."
      description={<>Showing results loaded <CheckTimestamp value={catalog.data.loadedAt.toISOString()} />.</>}
      endContent={<Button label="Retry" variant="secondary" onClick={() => void catalog.load()} />}
    />
  ) : undefined;

  const overlays = (
    <OverlayPresence value={peekEntry ? { entry: peekEntry, hasNavigation: peekIndex >= 0 && pageRows.length > 1 } : null}>
      {(active) => (
        <TestPeek
          access={access}
          entry={active.entry}
          filters={filters}
          onClose={closePeek}
          onPrevious={onPrevious}
          onNext={onNext}
          hasNavigation={active.hasNavigation}
          onAccessChange={onAccessChange}
        />
      )}
    </OverlayPresence>
  );

  return (
    <Page
      type="register"
      description={reviewer
        ? "Tests behind the records selected for your audit engagements."
        : "What each connected source checks, which version runs and how it has run so far."}
      toolbar={toolbar}
      notice={notice}
      overlays={overlays}
    >
      {noTests && (
        <EmptyState
          headingLevel={2}
          title="No tests to show"
          description={reviewer
            ? "Tests appear here once the operator selects their results for your audit engagement."
            : "Connect a source to enable its tests."}
        />
      )}
      {searchable && entries.length > 0 && (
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
      )}
      <CustomRules access={access} catalog={custom} onAccessChange={onAccessChange} />
      <UnknownRules rules={catalog.data.value.unknown} />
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
  const route = parseTestsRoute(search);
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
      filters={route.filters}
      peekRuleId={route.peekRuleId}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
