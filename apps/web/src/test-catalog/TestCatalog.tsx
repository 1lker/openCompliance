import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useMemo, type MouseEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import CustomRuleRecord from "../custom-rules/CustomRuleRecord";
import CustomRules from "../custom-rules/CustomRules";
import { useCustomCatalog } from "../custom-rules/queries";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { useNarrowViewport } from "../policies/useNarrowViewport";
import { viewSearchForLocation } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { Mark } from "../ui/marks/Mark";
import { PageHeaderDescription } from "../ui/PageHeader";
import { Region } from "../ui/Region";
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
  hasActiveFilters,
  parseTestsRoute,
  testRecordHref,
  type CatalogFilters,
  type TestStatusFilter,
} from "./route";
import TestPeek from "./TestPeek";
import TestRecord from "./TestRecord";
import { readCatalog, type TestCatalog as Catalog, type TestCatalogEntry, type UnknownTestRule } from "./transport";
import "./test-catalog.css";

type NavigateSearch = (nextSearch: string, options?: NavigateSearchOptions) => void;

function isPlainLinkClick(event: MouseEvent): boolean {
  return !event.defaultPrevented
    && event.button === 0
    && !event.metaKey
    && !event.ctrlKey
    && !event.shiftKey
    && !event.altKey;
}

function LastCompleteRun({ entry }: { entry: TestCatalogEntry }) {
  const value = lastCompleteRun(entry.scopes);
  return value ? <Text type="body"><DateText value={value} withTime /></Text> : <Text type="body" color="secondary">No complete run</Text>;
}

function Requirements({ entry }: { entry: TestCatalogEntry }) {
  return (
    <VStack gap={1}>
      {requirementsByFramework(entry.requirements).map((group) => (
        <Text type="supporting" key={group.key}>
          <Text type="supporting" color="secondary">{group.name}</Text>{" "}
          {group.codes.map((requirement, index) => (
            <span key={requirement.identifier}>
              {index > 0 && ", "}
              <span className="test-catalog-mono" title={requirement.title}>{requirement.identifier}</span>
            </span>
          ))}
        </Text>
      ))}
    </VStack>
  );
}

/** Requirement codes grouped by framework, formatted as one Fact in a narrow row's supporting line. */
function NarrowSupports({ entry }: { entry: TestCatalogEntry }) {
  const groups = requirementsByFramework(entry.requirements);
  if (groups.length === 0) return null;
  return (
    <Fact>
      Supports{" "}
      {groups.map((group, groupIndex) => (
        <span key={group.key}>
          {groupIndex > 0 && "; "}
          {group.name}{" "}
          {group.codes.map((requirement, codeIndex) => (
            <span key={requirement.identifier}>
              {codeIndex > 0 && ", "}
              <span className="test-catalog-mono" title={requirement.title}>{requirement.identifier}</span>
            </span>
          ))}
        </span>
      ))}
    </Fact>
  );
}

function UnknownRules({ rules, narrow }: { rules: UnknownTestRule[]; narrow: boolean }) {
  if (rules.length === 0) return null;
  const results = (rule: UnknownTestRule) => (
    <VStack gap={2}>
      {rule.scopes.map((scope) => (
        <VStack gap={1} key={scope.targetId}>
          <ScopeResult scope={scope} showTarget ruleKnown={false} />
          <Text type="supporting" color="secondary"><DateText value={scope.checkedAt} withTime /></Text>
        </VStack>
      ))}
    </VStack>
  );
  return (
    <Region
      title="Unknown tests"
      headingId="unknown-tests-heading"
      description="Stored results name a rule this release does not describe."
    >
      <Table
        aria-labelledby="unknown-tests-heading"
        data={rules}
        idKey="ruleId"
        density="compact"
        dividers="rows"
        hasHover
        verticalAlign="middle"
        columns={[
          {
            key: "ruleId",
            header: "Rule",
            renderCell: (rule: UnknownTestRule) => (
              <VStack gap={1}>
                <Mark kind="connector" id={rule.provider}>
                  <Text type="body" className="test-catalog-mono">{rule.ruleId}</Text>
                </Mark>
                <Text type="supporting" color="secondary">{providerDisplay[rule.provider].label} · Unknown rule</Text>
                {narrow && results(rule)}
              </VStack>
            ),
          },
          ...(narrow ? [] : [{ key: "scopes", header: "Latest result", renderCell: results }]),
        ]}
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
  const narrow = useNarrowViewport();
  const custom = useCustomCatalog(access, filters.q, onAccessChange);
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
    onNavigateSearch(buildCatalogSearch(filters, null), { replace: true, settled: true });
  }, [filters, onNavigateSearch]);

  if (catalog.status === "unavailable") return <EmptyState title="Tests unavailable" headingLevel={2} />;
  if (!catalog.data) {
    return catalog.status === "error" ? (
      <Banner
        status="error"
        role="alert"
        title="Could not load tests."
        endContent={<Button label="Retry" variant="secondary" onClick={() => void catalog.load()} />}
      />
    ) : <WorkspacePending view="tests" />;
  }

  const peekEntry = peekRuleId ? entries.find((entry) => entry.ruleId === peekRuleId) ?? null : null;
  const peekIndex = peekEntry ? pageRows.findIndex((entry) => entry.ruleId === peekEntry.ruleId) : -1;
  const onPrevious = peekIndex > 0 ? () => openPeek(pageRows[peekIndex - 1]!.ruleId, true) : undefined;
  const onNext = peekIndex >= 0 && peekIndex < pageRows.length - 1
    ? () => openPeek(pageRows[peekIndex + 1]!.ruleId, true)
    : undefined;

  const titleCell = (entry: TestCatalogEntry) => {
    if (narrow) {
      const lastComplete = lastCompleteRun(entry.scopes);
      return (
        <VStack gap={1}>
          <Mark kind="connector" id={entry.provider}>
            <Link href={testRecordHref(entry.ruleId, "runs", filters)} hasUnderline>
              {entry.title}
            </Link>
          </Mark>
          <Text type="supporting" color="secondary" className="oc-facts-line">
            <Fact>{providerDisplay[entry.provider].label}</Fact>
            <Fact>{versionLabel(entry.version)}</Fact>
            <NarrowSupports entry={entry} />
          </Text>
          <HStack gap={2} vAlign="center" wrap="wrap">
            <NarrowEntryState entry={entry} />
            <Text type="supporting" color="secondary">
              {lastComplete ? <>Last complete run <DateText value={lastComplete} withTime /></> : "No complete run"}
            </Text>
          </HStack>
        </VStack>
      );
    }
    const isCurrent = peekEntry?.ruleId === entry.ruleId;
    return (
      <VStack gap={1}>
        <Mark kind="connector" id={entry.provider}>
          <Link
            href={catalogHref(filters, entry.ruleId)}
            hasUnderline
            aria-current={isCurrent ? "true" : undefined}
            onClick={(event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              openPeek(entry.ruleId);
            }}
          >
            {entry.title}
          </Link>
        </Mark>
        <Text type="supporting" color="secondary">
          {providerDisplay[entry.provider].label} · {versionLabel(entry.version)}
        </Text>
      </VStack>
    );
  };

  const columns = narrow
    ? [{ key: "title", header: "Test", renderCell: titleCell }]
    : [
      { key: "title", header: "Test", width: proportional(2), renderCell: titleCell },
      { key: "state", header: "Latest result", renderCell: (entry: TestCatalogEntry) => <EntryState entry={entry} /> },
      { key: "lastComplete", header: "Last complete run", renderCell: (entry: TestCatalogEntry) => <LastCompleteRun entry={entry} /> },
      { key: "cadence", header: "Runs", renderCell: (entry: TestCatalogEntry) => <Text type="body">{cadenceText(entry.cadence)}</Text> },
      { key: "requirements", header: "Supports", renderCell: (entry: TestCatalogEntry) => <Requirements entry={entry} /> },
    ];

  const reviewer = access.role === "reviewer";
  // "No tests to show" waits until a page of custom rules has answered for the search shown, or a page read before stays
  // shown under a failed read. Search tests stays while another page of them loads.
  const customTotal = custom.searchable && custom.data && (custom.current || custom.failure) ? custom.data.total : undefined;
  const noTests = entries.length === 0 && !custom.searching && customTotal === 0;
  const searchable = entries.length > 0 || custom.searching || (custom.data?.total ?? 0) > 0;
  const filteredActive = hasActiveFilters(filters);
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
      description={filteredActive ? "Try another search or clear the active filters." : undefined}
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
    <VStack gap={5} className="test-catalog">
      <PageHeaderDescription>
        {reviewer
          ? "Tests behind the records selected for your audit engagements."
          : "What each connected source checks, which version runs and how it has run so far."}
      </PageHeaderDescription>
      {catalog.status === "error" && (
        <Banner
          status="error"
          role="alert"
          title="Could not refresh tests."
          description={<>Showing results loaded <CheckTimestamp value={catalog.data.loadedAt.toISOString()} />.</>}
          endContent={<Button label="Retry" variant="secondary" onClick={() => void catalog.load()} />}
        />
      )}
      {noTests && (
        <EmptyState
          headingLevel={2}
          title="No tests to show"
          description={reviewer
            ? "Tests appear here once the operator selects their results for your audit engagement."
            : "Connect a source to enable its tests."}
        />
      )}
      {searchable && (
        <VStack gap={3}>
          <HStack gap={3} wrap="wrap" vAlign="center" justify="between" className="test-catalog-filters">
            <HStack gap={2} wrap="wrap" vAlign="center">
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
            </HStack>
            {entries.length > 0 && (
              <Text type="supporting" color="secondary" role="status" hasTabularNumbers className="test-catalog-count">
                {countText}
              </Text>
            )}
          </HStack>
          {entries.length > 0 && (
            <VStack gap={3}>
              <Table
                aria-label="Tests"
                data={pageRows}
                idKey="ruleId"
                density="compact"
                dividers="rows"
                hasHover
                verticalAlign="middle"
                columns={columns}
                emptyState={emptyTable}
              />
              {showPagination && (
                <HStack onClick={onPaginationClick}>
                  <Pagination
                    variant="none"
                    label="Tests pages"
                    page={filters.page}
                    hasMore={hasMore}
                    onChange={() => undefined}
                    getPageHref={(target) => catalogHref({ ...filters, page: target }, null)}
                  />
                </HStack>
              )}
            </VStack>
          )}
        </VStack>
      )}
      <CustomRules access={access} catalog={custom} narrow={narrow} onAccessChange={onAccessChange} />
      <UnknownRules rules={catalog.data.value.unknown} narrow={narrow} />
      {peekEntry && (
        <TestPeek
          access={access}
          entry={peekEntry}
          filters={filters}
          onClose={closePeek}
          onPrevious={onPrevious}
          onNext={onNext}
          hasNavigation={pageRows.length > 1}
          onAccessChange={onAccessChange}
        />
      )}
    </VStack>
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
