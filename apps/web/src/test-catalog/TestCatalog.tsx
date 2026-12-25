import { personOption } from "../ui/people/personOption";
import { CodeTags, PersonCell } from "../ui/layout/RowFacts";
import { SortMenu } from "../ui/SortMenu";
import { visibleProperties } from "../ui/listDisplay";
import { usePageGroups } from "../ui/layout/GroupedRegister";
import { GroupMark, type GroupTone } from "../ui/layout/GroupMark";
import { formatInlineCount, translate } from "../i18n/securityOperations";
import { testTitle } from "../i18n/testTitles";
import { translate as customText } from "../i18n/policiesRisksChecks";
import { searchText } from "../connectors/connectorText";
import { Trans, useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { EmptyState as OcEmptyState } from "../ui/states/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useCallback, useEffect, useMemo, useRef, type MouseEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import CustomRuleRecord from "../custom-rules/CustomRuleRecord";
import CustomRules, { customRulesCount } from "../custom-rules/CustomRules";
import CustomTestDrawer from "../custom-rules/CustomTestDrawer";
import DefineCustomRuleDrawer from "../custom-rules/DefineCustomRuleDrawer";
import { useCustomCatalog, useHasRetiredRules } from "../custom-rules/queries";
import { useDefineCustomRule } from "../custom-rules/useDefineCustomRule";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { frameworkGroup, groupFrameworks } from "../framework-packs/frameworkFamilies";
import { viewSearchForLocation, workspaceHref } from "../routes/paths";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText, RelativeTime } from "../ui/DateText";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  ActionLink,
  Actions,
  ContentStack,
  CountLinks,
  EmptyState as EmptyLine,
  FilterBar,
  FilterFooter,
  FilterSelector,
  NarrowFilters,
  InlineFacts,
  ItemLines,
  MachineText,
  NavigationRoot,
  Page,
  PageFailure,
  Region,
  RegisterTable,
  RowSection,
  RowSections,
  RowSummary,
  TightStack,
  ViewTabs,
} from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { personFact, personName } from "../ui/Person";
import { CHECK_RESULT_FORMS, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { Pager, PeekNotFound } from "../ui/states";
import { WorkspacePending } from "../WorkspaceFeedback";
import { CheckTimestamp } from "../WorkspaceOverview";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { frameworkEditionKey, partitionRequirementGroups, useActiveFrameworks } from "./activeFrameworks";
import {
  COUNTED_RESULTS,
  countResults,
  disabledReason,
  lastCompleteRun,
  matchesTestStatus,
  NarrowEntryState,
  ScopeResult,
  TEST_STATUS_OPTIONS,
  testEntryDisabled,
  testEntryLapsed,
  testEntryNotNeeded,
  isUnreadTarget,
  testEntryResult,
  testEntryWaitsForSource,
  resultReason,
} from "./display";
import {
  buildCatalogSearch,
  CATALOG_PAGE_SIZE,
  catalogHref,
  EMPTY_FILTERS,
  parseTestsRoute,
  TEST_STATUS_VALUES,
  testRecordHref,
  type CatalogFilters,
  type CatalogSort,
  type CatalogTab,
  type TestStatusFilter,
} from "./route";
import TestPeek from "./TestPeek";
import TestRecord from "./TestRecord";
import { readCatalog, type TestCatalog as Catalog, type TestCatalogEntry, type UnknownTestRule } from "./transport";

type NavigateSearch = (nextSearch: string, options?: NavigateSearchOptions) => void;

/**
 * The requirements a test supports, short (as Controls' requirement fact): the first two codes of the frameworks
 * shown (the active ones, every one with "All frameworks", plus a filtered one) and how many more; else nothing
 * (inactive frameworks are listed only on the test's Mappings tab).
 */
function supportsCodes(
  entry: TestCatalogEntry,
  activeFrameworks: ReadonlySet<string> | null,
  allFrameworks: boolean,
  explicitFrameworks: readonly string[],
): string[] {
  const { shown, ordered } = partitionRequirementGroups(entry.requirements, activeFrameworks, explicitFrameworks);
  const groups = allFrameworks ? ordered : shown;
  return [...new Set(groups.flatMap((group) => group.codes.map((requirement) => requirement.identifier)))];
}

function supportsFact(
  entry: TestCatalogEntry,
  activeFrameworks: ReadonlySet<string> | null,
  allFrameworks: boolean,
  explicitFrameworks: readonly string[],
): string | undefined {
  const codes = supportsCodes(entry, activeFrameworks, allFrameworks, explicitFrameworks);
  if (codes.length > 0) {
    const lead = codes.slice(0, 2).join(", ");
    return codes.length > 2 ? translate("tests.moreCodes", { lead, number: formatInlineCount(codes.length - 2) }) : lead;
  }
  return undefined;
}

/** The test's owner as one fact of its row; a reviewer, and a test nobody owns, show none. */
function ownerText(entry: TestCatalogEntry): string | undefined {
  return entry.owner ? personFact(entry.owner.person) : undefined;
}

/** How long ago the latest complete run was, in the row's date slot, or that there has been none. */
function LastCompleteRunFact({ entry }: { entry: TestCatalogEntry }) {
  const { t } = useTranslation("security-operations");
  const value = lastCompleteRun(entry.scopes);
  return value ? <Trans ns="security-operations" i18nKey="tests.ran" components={{ date: <RelativeTime value={value} isCompact /> }} /> : <>{t("tests.noCompleteRun")}</>;
}

/** Without a result filter the list is grouped by result, worst first, in the Status filter's order: a test whose
 * source is not connected and that has no result to show goes last, under Disabled. Each test is in one group, and the
 * groups that need action start open. */
const OPEN_SECTIONS: readonly CatalogSection[] = ["failed", "insufficient_evidence", "not_run", "lapsed"];

/** The last group: connected tests the workspace does not count, because no active framework needs them. */
const NOT_NEEDED = "not_needed";
/** Connected tests whose results no longer count, until they run again. No Status filter value names them. */
const LAPSED = "lapsed";
type CatalogSection = TestStatusFilter | typeof LAPSED | typeof NOT_NEEDED;
const SECTIONS: readonly CatalogSection[] = [
  ...TEST_STATUS_VALUES.filter((status) => status !== "disabled"), LAPSED, "disabled", NOT_NEEDED,
];

/**
 * Why a row has its result. Under the Not run heading, a test that only has past runs says that none is current; where
 * the row names its own result, that result says it already.
 */
function rowReason(entry: TestCatalogEntry, inResultGroup: boolean) {
  return resultReason(entry) ?? (inResultGroup && entry.hasPastRuns && !entry.notApplicable ? translate("tests.noCurrentResult") : undefined);
}

/** Whether the row fills the reason column. An exception that covers a failure stands under the title instead: few rows have one. */
function hasReasonColumn(entry: TestCatalogEntry, inResultGroup: boolean) {
  return testEntryResult(entry) !== "failed" && rowReason(entry, inResultGroup) !== undefined;
}

/** The rows a group lists: a result group its first page (its own filter shows the rest), a group no filter names every row. */
function sectionRows({ section, rows }: { section: CatalogSection; rows: TestCatalogEntry[] }): TestCatalogEntry[] {
  return section === NOT_NEEDED || section === LAPSED ? rows : rows.slice(0, CATALOG_PAGE_SIZE);
}

function resultSection(entry: TestCatalogEntry, reviewer: boolean): CatalogSection {
  if (entry.notApplicable) return "not_applicable";
  if (testEntryNotNeeded(entry, reviewer)) return NOT_NEEDED;
  return testEntryResult(entry) ?? (testEntryLapsed(entry) ? LAPSED : "disabled");
}

function sectionLabel(section: CatalogSection): string {
  if (section === NOT_NEEDED) return translate("tests.notNeeded");
  if (section === LAPSED) return translate("tests.noCurrentResult");
  return section === "disabled" ? translate("tests.disabled") : CHECK_RESULT_FORMS[section].label;
}

/** The mark each group's heading carries, the one its rows' results have. */
const SECTION_TONES: Record<CatalogSection, GroupTone> = {
  failed: "danger",
  insufficient_evidence: "gap",
  passed: "good",
  not_run: "idle",
  not_applicable: "idle",
  [LAPSED]: "idle",
  disabled: "idle",
  [NOT_NEEDED]: "idle",
};

/** Values of the Framework filter that are not a framework: which frameworks' codes the rows show. */
const ACTIVE_FRAMEWORKS = "active";
const ALL_FRAMEWORKS = "all";

/** Values of the Tests shown choice: the tests that can run (the default), or every built-in test. */
const CAN_RUN = "can-run";
const ALL_TESTS = "all";

/** Values of the Custom rules tab's filter: the rules in use (Active), or the retired ones (Archived). */
const IN_USE = "active";
const ARCHIVED = "archived";

function UnknownRules({ rules }: { rules: UnknownTestRule[] }) {
  const { t } = useTranslation("security-operations");
  if (rules.length === 0) return null;
  const results = (rule: UnknownTestRule) => (
    <TightStack>
      {rule.scopes.map((scope) => (
        <TightStack key={scope.targetId}>
          <ScopeResult scope={scope} showTarget ruleKnown={false} />
          {!isUnreadTarget(scope) && <Text type="supporting" color="secondary"><DateText value={scope.checkedAt} withTime /></Text>}
        </TightStack>
      ))}
    </TightStack>
  );
  const columns: TableColumn<UnknownTestRule>[] = [
    {
      key: "ruleId",
      header: t("common.rule"),
      renderCell: (rule) => (
        <ItemLines
          lead={(
            <Mark kind="connector" id={rule.provider}>
              <MachineText>{rule.ruleId}</MachineText>
            </Mark>
          )}
          supporting={t("tests.unknownRule", { provider: providerDisplay[rule.provider].label })}
        />
      ),
    },
    { key: "scopes", header: t("tests.latestResult"), renderCell: results },
  ];
  const narrowColumns: TableColumn<UnknownTestRule>[] = [
    {
      key: "ruleId",
      header: t("common.rule"),
      renderCell: (rule) => (
        <ItemLines
          lead={(
            <Mark kind="connector" id={rule.provider}>
              <MachineText>{rule.ruleId}</MachineText>
            </Mark>
          )}
          supporting={t("tests.unknownRule", { provider: providerDisplay[rule.provider].label })}
        >
          {results(rule)}
        </ItemLines>
      ),
    },
  ];
  return (
    <Region isDescriptionShown
      title={t("tests.unknownTests")}
      headingId="unknown-tests-heading"
      description={t("tests.unknownDescription")}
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
  const { t, i18n } = useTranslation("security-operations");
  const narrow = useIsNarrow();
  const read = useCallback((signal: AbortSignal) => readCatalog(access, signal), [access]);
  const catalog = useFrameworkResource<Catalog>(read, onAccessChange);
  const custom = useCustomCatalog(access, filters.q, filters.archived);
  // With no rule in use and none retired there is nothing to search or filter, only the empty state's next step.
  const noRuleInUse = !filters.archived && !custom.searching && !custom.searchedBefore && custom.data?.total === 0;
  const hasRetiredRules = useHasRetiredRules(access, access.role !== "reviewer" && !custom.unavailable && noRuleInUse);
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
  }, { discardOn: `${filters.page}|${peekRuleId}` });
  const { reset: resetSearch, takeCommittedDraft } = searchBox;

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
  }, [entries, t]);

  // Owners come from the tests themselves: everyone who owns one, plus the owner a link filtered by.
  const ownerOptions = useMemo(() => {
    const byId = new Map<string, string>();
    for (const entry of entries) {
      if (entry.owner) byId.set(entry.owner.person.id, personName(entry.owner.person));
    }
    const list = [...byId.entries()]
      .map(([value, label]) => personOption(value, label))
      .sort((left, right) => left.label.localeCompare(right.label));
    if (filters.owner && !byId.has(filters.owner)) {
      list.unshift({ value: filters.owner, label: filters.owner === access.memberId ? t("tests.yourTests") : t("tests.selectedOwner") });
    }
    return list;
  }, [access.memberId, entries, filters.owner, t]);

  const frameworkOptions = useMemo(() => {
    const byId = new Map<string, { label: string; active: boolean }>();
    for (const entry of entries) {
      for (const requirement of entry.requirements) {
        const isActive = activeFrameworks?.has(frameworkEditionKey(requirement.framework, requirement.edition)) ?? false;
        // A framework shipped in parts (SOC 2) is one option: its key stands for every part.
        const group = frameworkGroup(requirement.framework, requirement.frameworkName);
        const existing = byId.get(group.key);
        if (!existing) {
          byId.set(group.key, { label: group.name, active: isActive });
        } else if (isActive && !existing.active) {
          existing.active = true;
        }
      }
    }
    return [...byId.entries()]
      .map(([value, info]) => ({ value, label: info.label, active: info.active }))
      .sort((left, right) => (left.active === right.active ? left.label.localeCompare(right.label) : left.active ? -1 : 1))
      .map(({ value, label }) => ({ value, label }));
  }, [activeFrameworks, entries, t]);

  // The whole catalog is read at once, so the list, its pages and its counts all come from every test, never only the
  // page shown. The counts follow every filter but Status, which they choose between.
  const scoped = useMemo(() => {
    const needle = searchText(filters.q.trim(), i18n.language);
    return entries.filter((entry) => {
      if (filters.provider.length > 0 && !filters.provider.includes(entry.provider)) return false;
      if (filters.framework.length > 0 && !entry.requirements.some((req) => filters.framework.some((key) => groupFrameworks(key).includes(req.framework)))) return false;
      if (filters.owner && entry.owner?.person.id !== filters.owner) return false;
      if (!needle) return true;
      const requirements = entry.requirements.map((req) => `${req.frameworkName} ${req.identifier}`).join(" ");
      return searchText(`${testTitle(entry.title)} ${entry.title} ${entry.ruleId} ${providerDisplay[entry.provider].label} ${requirements}`, i18n.language).includes(needle);
    });
  }, [entries, filters.framework, filters.owner, filters.provider, filters.q, i18n.language]);
  // A test that waits for its source to be connected cannot run and has nothing to show, so the list leaves it out
  // until the operator asks for every test, or for the disabled ones by their status. Its Disabled count stays.
  const waitsForSource = useMemo(
    () => entries.some((entry) => testEntryWaitsForSource(entry, reviewer)),
    [entries, reviewer],
  );
  const showAll = filters.showAll || filters.status.includes("disabled");
  const listed = useMemo(
    () => (showAll ? scoped : scoped.filter((entry) => !testEntryWaitsForSource(entry, reviewer))),
    [reviewer, scoped, showAll],
  );
  const filtered = useMemo(() => {
    const rows = listed.filter((entry) => matchesTestStatus(entry, filters.status, reviewer));
    if (filters.sort === "catalog") return rows;
    const collator = new Intl.Collator(i18n.language, { numeric: true, sensitivity: "base" });
    return rows.sort((a, b) => {
      if (filters.sort === "provider" || filters.sort === "provider_desc") {
        const byProvider = collator.compare(providerDisplay[a.provider].label, providerDisplay[b.provider].label);
        if (byProvider) return filters.sort === "provider_desc" ? -byProvider : byProvider;
      }
      return filters.sort === "title_desc" ? collator.compare(testTitle(b.title), testTitle(a.title)) : collator.compare(testTitle(a.title), testTitle(b.title));
    });
  }, [filters.sort, filters.status, i18n.language, listed, reviewer]);
  const resultCounts = useMemo(() => countResults(scoped, reviewer), [reviewer, scoped]);
  const disabledCount = useMemo(
    () => (reviewer ? 0 : scoped.filter((entry) => testEntryDisabled(entry)).length),
    [reviewer, scoped],
  );
  // Nothing in the list because every test the filters match waits for its source: connecting one is the next step.
  const onlyWaitingTests = filtered.length === 0 && listed.length < scoped.length && filters.status.length === 0;

  const pageStart = (filters.page - 1) * CATALOG_PAGE_SIZE;
  const pageRows = useMemo(
    () => filtered.slice(pageStart, pageStart + CATALOG_PAGE_SIZE),
    [filtered, pageStart],
  );
  const hasMore = pageStart + CATALOG_PAGE_SIZE < filtered.length;
  const showPagination = filtered.length > CATALOG_PAGE_SIZE || filters.page > 1;

  const { grouped } = filters;
  const sections = useMemo(() => {
    if (!grouped || filters.status.length > 0 || filtered.length === 0) return null;
    const groups = SECTIONS
      .map((section) => ({ section, rows: filtered.filter((entry) => resultSection(entry, reviewer) === section) }))
      .filter(({ rows }) => rows.length > 0);
    const opensForAction = (section: CatalogSection) => OPEN_SECTIONS.includes(section);
    return groups.map((group) => ({ ...group, startsOpen: opensForAction(group.section) }));
  }, [filtered, filters.status.length, grouped, reviewer]);
  const { groupOpen, toggle: toggleGroup, setOpen } = usePageGroups(access, "tests");
  const openGroups = useMemo(
    () => (sections ?? []).filter(({ section, startsOpen }) => groupOpen(section, startsOpen)),
    [groupOpen, sections],
  );
  // A peek opened on a row of a folded group (a link, Back) opens that group, so the row it shows is in view.
  const peekFoldKey = sections && peekRuleId
    ? sections.find((group) => sectionRows(group).some((entry) => entry.ruleId === peekRuleId))?.section
    : undefined;
  const peekGroupFolded = peekFoldKey !== undefined && !openGroups.some(({ section }) => section === peekFoldKey);
  // Once for each test the peek opens on, so folding the group while the peek stays open holds.
  const openedForPeek = useRef<string | null>(null);
  useEffect(() => {
    if (peekFoldKey === undefined || openedForPeek.current === peekRuleId) {
      if (!peekRuleId) openedForPeek.current = null;
      return;
    }
    openedForPeek.current = peekRuleId;
    if (peekGroupFolded) setOpen(peekFoldKey, true);
  }, [peekFoldKey, peekGroupFolded, peekRuleId, setOpen]);
  // The rows the peek steps through: the page shown, or the shown rows of the open groups in order.
  const shownRows = useMemo(
    () => (sections ? openGroups.flatMap(sectionRows) : pageRows),
    [openGroups, pageRows, sections],
  );

  const updateFilters = useCallback(
    (patch: Partial<Omit<CatalogFilters, "q">>) => {
      // A page change on its own keeps the committed search; the hook drops what was still being typed.
      const q = "page" in patch ? filters.q : takeCommittedDraft();
      const next: CatalogFilters = { ...filters, ...patch, q, page: patch.page ?? 1 };
      onNavigateSearch(buildCatalogSearch(next, null, activeTab === "custom" ? "custom" : null), { replace: true, settled: true });
    },
    [activeTab, filters, onNavigateSearch, takeCommittedDraft],
  );

  const selectCatalogTab = useCallback(
    (value: string) => {
      const nextTab: CatalogTab = value === "custom" ? "custom" : "built-in";
      const q = takeCommittedDraft();
      onNavigateSearch(
        buildCatalogSearch({ ...filters, q, archived: false }, null, nextTab === "custom" ? "custom" : null),
        { replace: true, settled: true },
      );
    },
    [filters, onNavigateSearch, takeCommittedDraft],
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

  const onPaginationClick = useCallback((event: MouseEvent) => {
    if (!isPlainLinkClick(event)) return;
    const link = event.target instanceof Element ? event.target.closest<HTMLAnchorElement>("a[href]") : null;
    if (!link) return;
    const destination = new URL(link.href, window.location.origin);
    if (destination.origin !== window.location.origin) return;
    event.preventDefault();
    event.stopPropagation();
    onNavigateSearch(viewSearchForLocation(destination.pathname, destination.search), { replace: true, settled: true });
  }, [onNavigateSearch]);

  const clearFilters = useCallback(() => {
    resetSearch("");
    const { grouped, hidden, sort } = filters;
    onNavigateSearch(buildCatalogSearch({ ...EMPTY_FILTERS, grouped, hidden, sort }), { replace: true, settled: true });
  }, [filters, onNavigateSearch, resetSearch]);

  const peekEntry = peekRuleId ? entries.find((entry) => entry.ruleId === peekRuleId) ?? null : null;

  // "No tests to show" follows the page actually shown: only an unfiltered custom-rules page with zero rules counts
  // as an empty catalog. Search tests stays mounted while a cleared search loads or fails after an earlier search.
  const customUnfilteredTotal = custom.unfiltered && custom.data && (custom.current || custom.failure)
    ? custom.data.total
    : undefined;
  const noTests = entries.length === 0 && customUnfilteredTotal === 0;
  const searchable = entries.length > 0 || custom.searching || (custom.data?.total ?? 0) > 0
    || (custom.searchedBefore && !noTests && !custom.unavailable);

  const changeSort = useCallback((sort: CatalogSort) => updateFilters({ sort }), [updateFilters]);
  const builtInTable = useMemo(() => {
    if (!searchable || entries.length === 0) return null;

    // Keep the reason and last run on every row, even when the whole group shares them.
    // Inside a result group the header already names the result, so its rows do not say it again.
    const shown = visibleProperties(filters);
    // The columns' names, in the columns' order; a reason or a missing source is named only where a row gives one.
    const headersFor = (rows: readonly TestCatalogEntry[], inResultGroup: boolean) => [
      ...(!reviewer && rows.some((entry) => entry.state === "disabled") ? [{ key: "source", label: t("tests.source") }] : []),
      ...(shown("owner") && rows.some((entry) => entry.owner) ? [{ key: "owner", label: t("common.owner") }] : []),
      ...(shown("supports") ? [{ key: "supports", label: t("tests.requirements") }] : []),
      ...(rows.some((entry) => hasReasonColumn(entry, inResultGroup)) ? [{ key: "cadence", label: t("tests.reason") }] : []),
      ...(shown("run") ? [{ key: "run", label: t("tests.lastCompleteRun") }] : []),
      ...(inResultGroup ? [] : [{ key: "status", label: t("tests.result") }]),
    ];
    // The names stand over the first open group, and again over a group with a column that one does not have.
    const named = new Set<string>();
    const groupHeaders = (section: CatalogSection, rows: TestCatalogEntry[], inResultGroup: boolean) => {
      if (!openGroups.some((group) => group.section === section)) return undefined;
      const headers = headersFor(rows, inResultGroup);
      if (named.size > 0 && headers.every(({ key }) => named.has(key))) return undefined;
      for (const { key } of headers) named.add(key);
      return headers;
    };
    const columnsFor = (inResultGroup: boolean, rows: readonly TestCatalogEntry[]): TableColumn<TestCatalogEntry>[] => {
      const hasDisabledRows = !reviewer && rows.some((entry) => entry.state === "disabled");
      const hasOwners = shown("owner") && rows.some((entry) => entry.owner);
      const hasReasons = rows.some((entry) => hasReasonColumn(entry, inResultGroup));
      return [{
      key: "title",
      header: t("tests.test"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (entry) => {
        const isCurrent = peekRuleId === entry.ruleId;
        const disabled = entry.state === "disabled" && !reviewer;
        const reason = rowReason(entry, inResultGroup);
        const covered = testEntryResult(entry) === "failed";
        const source = disabled ? disabledReason(entry) : undefined;
        const supports = shown("supports") ? supportsFact(entry, activeFrameworks, filters.allFrameworks, filters.framework) : undefined;
        const owner = shown("owner") ? ownerText(entry) : undefined;
        const run = shown("run") ? <LastCompleteRunFact entry={entry} /> : undefined;
        return (
          <RowSummary
            title={(
              <Mark kind="connector" id={entry.provider} label={providerDisplay[entry.provider].label}>
                {narrow ? (
                  <Link href={testRecordHref(entry.ruleId, "runs", filters)} color="inherit">
                    {testTitle(entry.title)}
                  </Link>
                ) : (
                  <Link
                    href={catalogHref(filters, entry.ruleId)}
                    color="inherit"
                    tooltip={testTitle(entry.title)}
                    aria-current={isCurrent ? "true" : undefined}
                    onClick={(event) => {
                      if (!isPlainLinkClick(event)) return;
                      event.preventDefault();
                      // Push history only when opening from the closed list; replace when switching rows while open (DESIGN.md 1.4).
                      openPeek(entry.ruleId, peekRuleId !== null);
                    }}
                  >
                    {testTitle(entry.title)}
                  </Link>
                )}
              </Mark>
            )}
            status={inResultGroup ? undefined : <NarrowEntryState entry={entry} reviewer={reviewer} />}
            statusSize={inResultGroup ? "none" : "long"}
            columns={[
              // The source's place holds why a disabled test waits, so only a table with disabled tests keeps it.
              ...(hasDisabledRows ? [{ key: "source", size: "text" as const, content: source }] : []),
              ...(hasOwners ? [{ key: "owner", size: "person" as const, content: entry.owner && owner ? <PersonCell person={entry.owner.person} label={owner} /> : owner }] : []),
              ...(shown("supports") ? [{ key: "supports", size: "reference" as const, content: <CodeTags codes={supportsCodes(entry, activeFrameworks, filters.allFrameworks, filters.framework)} /> }] : []),
              // Why a test waits gets a place only in a table where some test waits, so no table keeps an empty column.
              ...(hasReasons ? [{ key: "cadence", size: "reason" as const, content: covered ? undefined : reason }] : []),
              ...(shown("run") ? [{ key: "run", size: "detail" as const, content: run }] : []),
            ]}
            factsUnderTitle
            stackedDetail={reason}
            columnsDetail={covered ? reason : undefined}
            meta={source || owner || supports ? <InlineFacts items={[source, owner, supports]} /> : undefined}
            date={run}
          />
        );
      },
    }];
    };

    const emptyTable = filtered.length === 0 ? (
      <OcEmptyState variant="no-results"
        hint={t("tests.trySearch")}
        action={(
          <Button
            label={t("tests.clearFilters")}
            variant="secondary"
            onClick={clearFilters}
          />
        )}>
        {t("tests.noMatches")}
      </OcEmptyState>
    ) : (
      <EmptyState
        title={t("tests.emptyPage")}
        description={t("tests.listChanged")}
        isCompact
        actions={(
          <ActionLink
            href={catalogHref({ ...filters, page: 1 })}
            label={t("tests.firstPage")}
            onClick={(event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              updateFilters({ page: 1 });
            }}
          />
        )}
      />
    );

    // Each count opens the list filtered to its result, keeping the other filters; zero counts link nowhere. Disabled
    // counts the tests whose source is not connected and opens them, so the counts cover every test. While no test has
    // a result, the results would only be zeros and are left out.
    const disabledItem = disabledCount > 0 ? [{
      id: "disabled",
      label: <LifecycleText kind="test" state="disabled" />,
      count: disabledCount,
      href: catalogHref({ ...filters, status: ["disabled"], page: 1 }),
      isCurrent: filters.status.length === 1 && filters.status[0] === "disabled",
      onClick: (event: MouseEvent) => {
        if (!isPlainLinkClick(event)) return;
        event.preventDefault();
        updateFilters({ status: ["disabled"] });
      },
    }] : [];
    const hasResults = COUNTED_RESULTS.some((result) => resultCounts[result] > 0);
    const counts = hasResults || disabledItem.length > 0 ? (
      <CountLinks
        aria-label={t("tests.testResults")}
        items={[...(hasResults ? COUNTED_RESULTS : []).map((result) => {
          const count = resultCounts[result];
          return {
            id: result,
            label: count > 0
              ? <CheckResultBadge result={result} />
              : <Text color="secondary">{CHECK_RESULT_FORMS[result].label}</Text>,
            count,
            href: catalogHref({ ...filters, status: [result], page: 1 }),
            isCurrent: filters.status.length === 1 && filters.status[0] === result,
            onClick: (event: MouseEvent) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              updateFilters({ status: [result] });
            },
          };
        }), ...disabledItem]}
      />
    ) : null;

    // Every test the filters match waits for its source: the Disabled count opens them, and the line says what to do.
    if (onlyWaitingTests) {
      const narrowed = filters.q.trim() !== "" || filters.provider.length > 0 || filters.framework.length > 0 || filters.owner !== null;
      return (
        <ContentStack>
          {counts}
          <EmptyLine
            variant={narrowed ? "no-results" : "first-use"}
            action={isRoleRestricted(access, "connectors")
              ? undefined
              : <ActionLink href={workspaceHref("connectors")} label={t("tests.setUpConnector")} />}
          >
            {narrowed ? t("tests.matchingTestsDisabled") : t("tests.testsDisabled")}
          </EmptyLine>
        </ContentStack>
      );
    }

    if (sections) {
      return (
        <RowSections>
          {sections.map(({ section, rows }) => {
            // A reviewer's test without a result of its own says so on its row.
            const inResultGroup = section !== NOT_NEEDED
              && !(reviewer && section === "disabled" && rows.some((entry) => entry.scopes.length === 0));
            const listed = sectionRows({ section, rows });
            return (
            <RowSection
              key={section}
              label={sectionLabel(section)}
              mark={<GroupMark tone={SECTION_TONES[section]} />}
              count={rows.length}
              isOpen={openGroups.some((group) => group.section === section)}
              onOpenChange={(isOpen) => toggleGroup(section, isOpen)}
            >
              <RegisterTable
                kind="records"
                factHeaders={groupHeaders(section, listed, inResultGroup)}
                factNames={headersFor(listed, inResultGroup)}
                aria-label={sectionLabel(section)}
                data={listed}
                idKey="ruleId"
                columns={columnsFor(inResultGroup, listed)}
                isOneColumnList
              />
              {section !== NOT_NEEDED && section !== LAPSED && rows.length > CATALOG_PAGE_SIZE ? (
                <Actions isFlush>
                  <ActionLink
                    href={catalogHref({ ...filters, status: [section], page: 1 })}
                    label={t("showMoreRows", { ns: "shell-home", value: formatInlineCount(rows.length - listed.length) })}
                    onClick={(event) => {
                      if (!isPlainLinkClick(event)) return;
                      event.preventDefault();
                      updateFilters({ status: [section] });
                    }}
                  />
                </Actions>
              ) : null}
            </RowSection>
            );
          })}
        </RowSections>
      );
    }

    return (
      <ContentStack>
        {counts}
        <RegisterTable
          kind="records"
          aria-label={t("tests.tests")}
          data={pageRows}
          idKey="ruleId"
          factHeaders={headersFor(pageRows, false)}
          columns={columnsFor(false, pageRows)}
          isOneColumnList
          emptyState={emptyTable}
          pagination={showPagination ? (
            <NavigationRoot onClick={onPaginationClick}>
              <Pager
                label={t("tests.testsPages")}
                page={filters.page}
                pageSize={CATALOG_PAGE_SIZE}
                totalItems={filtered.length}
                hasMore={hasMore}
                getPageHref={(target) => catalogHref({ ...filters, page: target }, null)}
              />
            </NavigationRoot>
          ) : undefined}
        />
      </ContentStack>
    );
  }, [
    access,
    activeFrameworks,
    clearFilters,
    disabledCount,
    entries.length,
    filtered.length,
    filters,
    hasMore,
    narrow,
    onlyWaitingTests,
    onPaginationClick,
    openPeek,
    pageRows,
    peekRuleId,
    resultCounts,
    reviewer,
    searchable,
    openGroups,
    sections,
    toggleGroup,
    showPagination,
    t,
    updateFilters,
  ]);

  if (catalog.status === "unavailable") {
    return (
      <Page type="register">
        <EmptyState
          title={t("tests.unavailable")}
          description={t("tests.denied")}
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
          title={t("tests.loadError")}
          onRetry={() => void catalog.load()}
        />
      </Page>
    ) : <WorkspacePending view="tests" />;
  }

  const peekIndex = peekEntry ? shownRows.findIndex((entry) => entry.ruleId === peekEntry.ruleId) : -1;
  const onPrevious = peekIndex > 0 ? () => openPeek(shownRows[peekIndex - 1]!.ruleId, true) : undefined;
  const onNext = peekIndex >= 0 && peekIndex < shownRows.length - 1
    ? () => openPeek(shownRows[peekIndex + 1]!.ruleId, true)
    : undefined;

  const countText = !sections && showPagination && pageRows.length > 0
    ? t("tests.showing", {
      count: filtered.length, start: formatInlineCount(pageStart + 1),
      end: formatInlineCount(pageStart + pageRows.length), total: formatInlineCount(filtered.length),
    })
    : filtered.length === entries.length ? t("tests.count", { count: entries.length, total: formatInlineCount(entries.length) })
      : t("tests.filtered", {
        count: entries.length, shown: formatInlineCount(filtered.length), total: formatInlineCount(entries.length),
      });

  const statusOptions = (reviewer
    ? TEST_STATUS_OPTIONS.filter((option) => option.value !== "disabled")
    : TEST_STATUS_OPTIONS
  ).map((option) => ({ ...option }));

  // Whose requirement codes the rows show: the active frameworks (the default) or every framework.
  // It narrows nothing; the Framework filter does that.
  const frameworksShown = filters.allFrameworks ? ALL_FRAMEWORKS : ACTIVE_FRAMEWORKS;

  const shownCount = (text: string | undefined) => narrow && text ? <VisuallyHidden role="status">{text}</VisuallyHidden> : text;

  const builtInFilterCount = [
    filters.provider.length > 0,
    filters.status.length > 0,
    filters.framework.length > 0,
    filters.owner !== null,
    waitsForSource && showAll,
  ].filter(Boolean).length;
  const builtInFilters = (
    <>
      <MultiSelector
        label={t("tests.provider")}
        isLabelHidden
        placeholder={t("tests.provider")}
        hasClear
        value={filters.provider}
        options={providerOptions}
        onChange={(values) => updateFilters({ provider: values })}
      />
      <MultiSelector
        label={t("common.status")}
        isLabelHidden
        placeholder={t("common.status")}
        hasClear
        value={filters.status}
        options={statusOptions}
        onChange={(values) => updateFilters({ status: values as TestStatusFilter[] })}
      />
      <MultiSelector
        label={t("tests.framework")}
        isLabelHidden
        placeholder={t("tests.framework")}
        hasClear
        value={filters.framework}
        options={frameworkOptions}
        onChange={(values) => updateFilters({ framework: values })}
      />
      {ownerOptions.length > 0 && (
        <Selector
          label={t("common.owner")}
          isLabelHidden
          placeholder={t("common.owner")}
          hasClear
          value={filters.owner}
          options={ownerOptions}
          onChange={(value) => updateFilters({ owner: value ?? null })}
        />
      )}
      {waitsForSource && (
        <FilterSelector
          label={t("tests.testsShown")}
          isLabelHidden
          defaultValue={CAN_RUN}
          isViewSwitch
          value={showAll ? ALL_TESTS : CAN_RUN}
          options={[
            { value: CAN_RUN, label: t("tests.runnable") },
            { value: ALL_TESTS, label: t("tests.allTests") },
          ]}
          onChange={(value) => updateFilters(value === ALL_TESTS
            ? { showAll: true }
            : { showAll: false, status: filters.status.filter((status) => status !== "disabled") })}
        />
      )}
      {hasActiveFrameworks && (
        <FilterSelector
          label={t("tests.frameworksShown")}
          isLabelHidden
          isScope
          defaultValue={ACTIVE_FRAMEWORKS}
          value={frameworksShown}
          options={[
            { value: ACTIVE_FRAMEWORKS, label: t("tests.activeFrameworks") },
            { value: ALL_FRAMEWORKS, label: t("tests.allFrameworks") },
          ]}
          onChange={(value) => updateFilters({ allFrameworks: value === ALL_FRAMEWORKS })}
        />
      )}
    </>
  );

  const displayOptions = (
    <SortMenu<CatalogSort>
      value={filters.sort}
      options={[
        { value: "catalog", label: t("tests.catalogOrder") },
        { value: "title", label: t("tests.testNameAscending") },
        { value: "title_desc", label: t("tests.testNameDescending") },
        { value: "provider", label: t("tests.provider") },
        { value: "provider_desc", label: t("tests.providerDescending") },
      ]}
      onChange={changeSort}
      settings={{
        display: filters,
        groupLabel: t("common.result"),
        groupingUnavailable: filters.status.length > 0,
        properties: {
          ...(!reviewer && { owner: t("common.owner") }),
          supports: t("tests.requirements"),
          run: t("tests.lastCompleteRun"),
        },
        onDisplayChange: (display) => updateFilters({
          ...display,
          page: display.grouped === grouped ? filters.page : 1,
        }),
      }}
    />
  );

  // Beside a peek, keep the count and display menu with the tabs so the filters get the full list width. Without tabs
  // (an auditor's list) there is no line above to keep them on, and they stay at the end of the filters.
  const splitToolbar = hasTabs && !narrow && peekRuleId !== null && activeTab === "built-in" && entries.length > 0;
  const builtInFilterBar = searchable ? (
    <FilterBar
      committedSearch={filters.q}
      label={t("tests.filterTests")}
      count={shownCount(!splitToolbar && entries.length > 0 ? countText : undefined)}
      endContent={splitToolbar ? undefined : displayOptions}
    >
      <TextInput
        label={t("tests.searchTests")}
        isLabelHidden
        placeholder={t("tests.searchTests")}
        enterKeyHint="search"
        startIcon="search"
        hasClear
        value={searchBox.draft}
        onChange={searchBox.onChange}
        onKeyDown={searchBox.onKeyDown}
      />
      {entries.length > 0 && (narrow ? (
        // Below 40rem the facets sit behind one "Filters" button on the search's line, as the controls register's do.
        <NarrowFilters activeCount={builtInFilterCount}>{builtInFilters}</NarrowFilters>
      ) : builtInFilters)}
    </FilterBar>
  ) : undefined;

  // An operator can always reach a retired rule, even when none is in use. Without built-in tests there are no tabs,
  // and this bar takes the built-in bar's place.
  const showCustomSearch = !custom.unavailable && (filters.archived || (custom.data?.total ?? 0) > 0
    || custom.searching || custom.searchedBefore || (!reviewer && (!noRuleInUse || hasRetiredRules)));
  const customFilterBar = showCustomSearch ? (
    <FilterBar committedSearch={filters.q} label={t("tests.filterTests")} count={hasTabs ? shownCount(customRulesCount(custom)) : undefined}>
      {/* On the Custom rules tab the search reads custom rules only, so it says so; alone it stays Search tests. */}
      <TextInput
        label={hasTabs ? t("tests.searchRules") : t("tests.searchTests")}
        isLabelHidden
        placeholder={hasTabs ? t("tests.searchRules") : t("tests.searchTests")}
        enterKeyHint="search"
        startIcon="search"
        hasClear
        value={searchBox.draft}
        onChange={searchBox.onChange}
        onKeyDown={searchBox.onKeyDown}
      />
      <FilterSelector
        label={t("tests.rulesShown")}
        isLabelHidden
        isScope
        defaultValue={IN_USE}
        value={filters.archived ? ARCHIVED : IN_USE}
        options={[
          { value: IN_USE, label: t("tests.active") },
          { value: ARCHIVED, label: t("tests.archived") },
        ]}
        onChange={(value) => updateFilters({ archived: value === ARCHIVED })}
      />
    </FilterBar>
  ) : undefined;

  const primaryAction = defineRule.canDefine && !custom.unavailable ? (
    <Button data-create-action="true" label={t("tests.defineRule")} variant="primary" onClick={defineRule.openRule} />
  ) : undefined;
  const secondaryActions = defineRule.canDefine && !custom.unavailable ? (
    <Button label={customText("customTests.create")} variant="secondary" onClick={defineRule.openTest} />
  ) : undefined;

  const listTab = (tab: CatalogTab) => ({
    id: tab,
    label: tab === "custom" ? t("tests.customRules") : t("tests.builtInTests"),
    href: catalogHref({ ...filters, page: 1 }, null, tab === "custom" ? "custom" : null),
  });
  // A new end slot drops the previous filter bar's measured minimum width when the toolbar splits.
  const tabs = (
    <ViewTabs
      key={splitToolbar ? "split" : "inline"}
      label={t("tests.testLists")}
      tabs={hasTabs ? [listTab("built-in"), listTab("custom")] : []}
      currentId={activeTab}
      onSelect={selectCatalogTab}
      end={splitToolbar ? (
        <Actions align="end">
          <Text type="supporting" color="secondary" role="status" hasTabularNumbers>{countText}</Text>
          {displayOptions}
        </Actions>
      ) : (hasTabs ? activeTab === "custom" : entries.length === 0) ? customFilterBar : builtInFilterBar}
    />
  );

  const notice = catalog.status === "error" ? (
    <PageFailure
      kind="refresh"
      announcement="alert"
      title={t("tests.refreshError")}
      description={<Trans ns="security-operations" i18nKey="tests.loadedAt" components={{ date: <CheckTimestamp value={catalog.data.loadedAt.toISOString()} /> }} />}
      onRetry={() => void catalog.load()}
    />
  ) : undefined;

  const activePeek = peekEntry && !defineRule.isOpen
    ? { entry: peekEntry, hasNavigation: peekIndex >= 0 && shownRows.length > 1 }
    : null;
  // A peek link that names no test in the catalog opens the peek with its not-found line, not an empty list.
  const missingPeekRuleId = peekRuleId && !peekEntry && !defineRule.isOpen ? peekRuleId : null;

  const overlays = (
    <>
      <OverlayPresence value={activePeek}>
        {(active) => (
          <TestPeek
            reviewer={reviewer}
            onReload={() => void catalog.load()}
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
      <OverlayPresence value={missingPeekRuleId}>
        {(ruleId) => (
          <PeekPanel title={t("tests.test")} size="wide" isOpen onClose={closePeek} focusKey={ruleId}>
            <PeekNotFound title={t("tests.notFound")} description={t("tests.missing")} />
          </PeekPanel>
        )}
      </OverlayPresence>
      <OverlayPresence value={defineRule.form === "rule"}>
        <DefineCustomRuleDrawer
          busy={defineRule.busy}
          error={defineRule.error}
          onClose={defineRule.close}
          onSubmit={(input) => void defineRule.submitRule(input)}
        />
      </OverlayPresence>
      <OverlayPresence value={defineRule.form === "test"}>
        <CustomTestDrawer
          access={access}
          busy={defineRule.busy}
          error={defineRule.error?.message}
          onClose={defineRule.close}
          onSubmit={(input) => void defineRule.submitTest(input)}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>
    </>
  );

  // Tests waiting for a source are hidden by the view itself, independently of the filters.
  const builtInList = (
    <>
      {builtInTable}
      <FilterFooter
        total={showAll ? entries.length : entries.filter((entry) => !testEntryWaitsForSource(entry, reviewer)).length}
        matching={filtered.length}
        onClear={filtered.length || onlyWaitingTests ? clearFilters : undefined}
      />
    </>
  );

  const customRulesSection = (
    <CustomRules
      access={access}
      catalog={custom}
      showEmptyForReviewer={hasTabs && activeTab === "custom"}
      isTabbed={hasTabs}
      recentlySavedRowId={defineRule.recentlySavedRowId}
      onRecentlySavedEnd={defineRule.clearSaved}
      onAccessChange={onAccessChange}
      archived={filters.archived}
    />
  );

  return (
    <Page
      type="register"
      primaryAction={primaryAction}
      secondaryActions={secondaryActions}
      tabs={tabs}
      toolbar={splitToolbar ? builtInFilterBar : undefined}
      notice={notice}
      overlays={overlays}
    >
      {hasTabs ? (
        <ContentStack>
          {activeTab === "built-in" ? (
            <>
              {builtInList}
              <UnknownRules rules={catalog.data.value.unknown} />
            </>
          ) : customRulesSection}
        </ContentStack>
      ) : (
        <>
          {noTests && (
            <EmptyState
              headingLevel={2}
              title={t("tests.noTests")}
              description={reviewer
                ? t("tests.sharedResults")
                : t("tests.connectSource")}
            />
          )}
          {builtInList}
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
