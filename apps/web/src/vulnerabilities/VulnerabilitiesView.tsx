import { PersonCell } from "../ui/layout/RowFacts";
import { sortHeader } from "../ui/layout/RegisterSort";
import { usePageGroups } from "../ui/layout/GroupedRegister";
import { visibleProperties } from "../ui/listDisplay";
import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/securityOperations";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { EmptyState as OcEmptyState } from "../ui/states/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { OwnerBatchDialog, type OwnerBatchRegister } from "../controls/BulkReassignOwnerDialog";
import {
  OWNER_CHANGE,
  skippedNoticeDescription,
  skippedNoticeTitle,
  STATUS_CHANGE,
  type BatchChange,
  type SkippedOwnerNotice,
} from "../controls/ownerBatch";
import { workspaceHref } from "../routes/paths";
import { useRegisterCsv } from "../register-export/useRegisterCsv";
import { BULK_SELECTION_MAX } from "../shared/limits";
import { useIsAutoHeightViewport, useIsNarrow } from "../ui/breakpoints";
import { DateRangeFilter } from "../ui/layout/DateRangeFilter";
import { useActionToast } from "../ui/feedback";
import {
  ActionLink,
  Actions,
  ContentStack,
  FilterBar,
  FilterFooter,
  InlineFact,
  InlineFacts,
  InlineRow,
  NarrowFilters,
  Page,
  PageFailure,
  RegisterTable,
  RowSection,
  RowSections,
  RowSummary,
  type RowColumn,
  SelectAllRow,
  SelectionToolbarFrame,
  SelectionToolbarSlot,
  useBulkSelection,
} from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PageHeaderMenu } from "../ui/PageHeader";
import { personFact } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { OwnerField } from "../ui/people/OwnerField";
import { SortMenu } from "../ui/SortMenu";
import { Pager } from "../ui/states";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import BulkVulnerabilityStatusDialog from "./BulkVulnerabilityStatusDialog";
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
import { ExploitedListText, ExploitedRowFact } from "./exploited";
import { LikelihoodListText, LikelihoodRowFact } from "./likelihood";
import { useVulnerabilityOwnerSave } from "./ownerSave";
import { isSectionedRegister, useVulnerabilitySections, type VulnerabilitySection, type VulnerabilitySectionKey } from "./sections";
import {
  buildVulnerabilityRegisterSearch,
  defaultVulnerabilitySort,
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
import { buildVulnerabilityListQuery, VULNERABILITY_PAGE_SIZE } from "./transport";
import type {
  BulkVulnerabilityResult,
  Vulnerability,
  VulnerabilityClosureAction,
  VulnerabilityEditableStatus,
  VulnerabilityListFilters,
  VulnerabilitySeverity,
  VulnerabilitySource,
  VulnerabilityStatus,
  VulnerabilityTimeliness,
  VulnerabilitySort,
} from "./types";
import { useVulnerabilityList, useVulnerabilityPolicy } from "./useVulnerabilities";
import { useVulnerabilityMutations } from "./useVulnerabilityMutations";
import { buildVulnerabilityMenuItems, VulnerabilityClosureDrawers } from "./VulnerabilityClosureDrawers";
import { VulnerabilityFormDrawer } from "./VulnerabilityFormDrawer";
import { VulnerabilityImportDrawer } from "./VulnerabilityImportDrawer";
import { VulnerabilityPeek } from "./VulnerabilityPeek";
import { VulnerabilityPolicyDrawer } from "./VulnerabilityPolicyDrawer";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { GroupMark, type GroupTone } from "../ui/layout/GroupMark";
import { TextLink } from "../ui/layout/TextLink";

function statusOptions() {
  return VULNERABILITY_STATUSES.map((value) => ({ value, label: statusLabels[value] }));
}

function severityOptions() {
  return VULNERABILITY_SEVERITIES.map((value) => ({ value, label: severityLabels[value] }));
}

function sourceOptions() {
  return VULNERABILITY_SOURCES.map((value) => ({ value, label: sourceLabels[value] }));
}

function timelinessOptions() {
  return VULNERABILITY_TIMELINESS_FILTERS.map((value) => ({ value, label: timelinessLabels[value] }));
}

/** The state of each group, as the mark before its name. */
const SECTION_TONES: Record<VulnerabilitySectionKey, GroupTone> = {
  past_due: "danger", open: "neutral", fixed: "good", accepted: "idle", false_positive: "idle",
};

const VULNERABILITY_NOUN = {
  get one() { return translate("vulnerabilities.noun", { count: 1 }); },
  get many() { return translate("vulnerabilities.noun", { count: 2 }); },
};

type BulkTarget = { id: string; title: string };

function bulkToast(count: number, outcome: "reassigned" | VulnerabilityEditableStatus): string {
  const options = { count, number: formatInlineCount(count) };
  if (outcome === "reassigned") return translate("vulnerabilities.reassigned", options);
  return outcome === "in_progress"
    ? translate("vulnerabilities.markedInProgress", options)
    : translate("vulnerabilities.returnedOpen", options);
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
  const { t } = useTranslation("security-operations");
  const stacked = useIsNarrow();
  const operator = reachesSection(access, "manageVulnerabilities");
  const canApprove = reachesSection(access, "decideVulnerabilityAcceptance");
  const route = useMemo(() => parseVulnerabilityRegisterRoute(search), [search]);
  const [searchDraft, setSearchDraft] = useState(route.filters.q ?? "");

  // Keep search input synchronized with Back/Forward URL changes.
  useEffect(() => {
    setSearchDraft(route.filters.q ?? "");
  }, [route.filters.q]);

  const filterKey = useMemo(() => JSON.stringify(route.filters), [route.filters]);
  const savedRowScopeKey = JSON.stringify([filterKey, route.page]);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(savedRowScopeKey);

  const sort = route.filters.sort;
  const listFilters = useMemo(
    () => ({ ...route.filters, page: route.page }),
    [route.filters, route.page],
  );
  // Without a status or timeliness filter the register is read and shown in sections by need; with one, as one list.
  const shownProperty = visibleProperties(route);
  const sectioned = route.grouped !== false && isSectionedRegister(route.filters);
  const list = useVulnerabilityList(access, listFilters, onAccessChange, !sectioned);
  const sectionList = useVulnerabilitySections(access, route.filters, sectioned, onAccessChange);
  const shown = sectioned ? sectionList : list;
  // A section shows its first rows whatever page the address names.
  const page = sectioned ? 1 : route.page;
  const toast = useActionToast();
  const isAutoHeight = useIsAutoHeightViewport();
  // Selecting rows is for an operator who manages the program, on the wide list only (as Controls); the narrow
  // list keeps its one-tap row actions.
  const canBulk = reachesSection(access, "reassignVulnerabilityOwners") && reachesSection(access, "changeVulnerabilityStatuses");
  const { bulkChangeOwner, readAfterUnconfirmed } = useVulnerabilityMutations(access);
  const changeOwners = bulkChangeOwner.mutateAsync;
  const [bulkOwnerTargets, setBulkOwnerTargets] = useState<BulkTarget[] | null>(null);
  const [bulkStatusTargets, setBulkStatusTargets] = useState<BulkTarget[] | null>(null);
  const bulkOwnerIds = useMemo(() => bulkOwnerTargets?.map((target) => target.id) ?? null, [bulkOwnerTargets]);
  const bulkStatusIds = useMemo(() => bulkStatusTargets?.map((target) => target.id) ?? null, [bulkStatusTargets]);
  const [skippedNotice, setSkippedNotice] = useState<{ notice: SkippedOwnerNotice; change: BatchChange } | null>(null);
  const skippedBannerRef = useRef<HTMLDivElement>(null);
  const tableRef = useRef<HTMLTableElement>(null);
  const pendingTableFocus = useRef(false);
  const focusAfterShowAll = useRef(false);
  useEffect(() => {
    if (skippedNotice) skippedBannerRef.current?.scrollIntoView({ block: "nearest" });
  }, [skippedNotice]);
  const ownerBatch = useMemo<OwnerBatchRegister<BulkVulnerabilityResult>>(() => ({
    noun: VULNERABILITY_NOUN,
    requestPrefix: "vuln-owner",
    describe: (count) => t("vulnerabilities.chooseBulkOwner", { count, number: formatInlineCount(count) }),
    reassign: (_access, ids, ownerMemberId, requestId, signal) =>
      changeOwners({ ids, ownerMemberId, requestId, signal }),
  }), [changeOwners, t]);
  // Read workspace policy on demand when the create or policy drawer opens.
  const [formModal, setFormModal] = useState<"create" | Vulnerability | null>(null);
  const [policyOpen, setPolicyOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [closureAction, setClosureAction] = useState<VulnerabilityClosureAction | null>(null);
  const policyQuery = useVulnerabilityPolicy(access, operator && (formModal !== null || policyOpen));

  const pageData = shown.data;
  const currentData = shown.current;
  const rows = pageData?.vulnerabilities ?? [];

  const drawnSections = (sectioned ? sectionList.sections : [])
    .filter((section) => (section.count ?? section.rows.length) > 0);
  const { groupOpen, toggle: toggleGroup, setOpen } = usePageGroups(access, "vulnerabilities");
  const openSections = drawnSections.filter(({ key, needsAction }) => groupOpen(key, needsAction));
  // The rows on screen, in order: what select-all, a Shift-click range and the peek's previous and next go through.
  const shownRows = sectioned ? openSections.flatMap((section) => section.rows) : rows;
  // A peek opened on a row of a folded section (a link, Back) opens that section once, so the row it shows is in view.
  const peekSection = route.peekId ? drawnSections.find((section) => section.rows.some((item) => item.id === route.peekId)) : undefined;
  const peekFoldKey = peekSection?.key;
  const peekSectionFolded = peekSection !== undefined && !openSections.some((section) => section.key === peekSection.key);
  const openedForPeek = useRef<string | null>(null);
  useEffect(() => {
    if (!route.peekId) {
      openedForPeek.current = null;
      return;
    }
    if (peekFoldKey === undefined || openedForPeek.current === route.peekId) return;
    openedForPeek.current = route.peekId;
    if (peekSectionFolded) setOpen(peekFoldKey, true);
  }, [peekFoldKey, peekSectionFolded, route.peekId, setOpen]);

  const bulkSelection = useBulkSelection({
    rows: shownRows,
    idKey: "id",
    getLabel: (vulnerability) => vulnerability.title,
    limit: BULK_SELECTION_MAX,
    scopeKey: JSON.stringify([access.workspaceId, access.memberId, access.role, canBulk]),
  });
  const tablePlugins = useMemo(
    () => (canBulk && !stacked ? { selection: bulkSelection.plugin } : undefined),
    [canBulk, stacked, bulkSelection.plugin],
  );
  // What a dialog or the notice under the register was opened for ends with the workspace, member, role or page.
  const bulkScopeKey = JSON.stringify([access.workspaceId, access.memberId, access.role, canBulk, filterKey, route.page]);
  const [shownBulkScope, setShownBulkScope] = useState(bulkScopeKey);
  if (shownBulkScope !== bulkScopeKey) {
    setShownBulkScope(bulkScopeKey);
    setBulkOwnerTargets(null);
    setBulkStatusTargets(null);
    setSkippedNotice(null);
  }
  useEffect(() => {
    pendingTableFocus.current = false;
  }, [bulkScopeKey]);
  useLayoutEffect(() => {
    if (!pendingTableFocus.current || bulkOwnerTargets !== null || bulkStatusTargets !== null) return;
    const table = tableRef.current;
    if (table) {
      pendingTableFocus.current = false;
      table.focus({ preventScroll: true });
    }
  }, [bulkOwnerTargets, bulkStatusTargets]);

  // A `Show all` link goes away with the click, which lists the group as one list; the first row of that list takes
  // focus once it has loaded.
  useLayoutEffect(() => {
    if (!focusAfterShowAll.current || sectioned || !currentData) return;
    focusAfterShowAll.current = false;
    tableRef.current?.querySelector<HTMLElement>("tbody a[href]")?.focus();
  }, [sectioned, currentData]);

  function selectedTargets(): BulkTarget[] {
    return bulkSelection.items.map(({ id, label }) => ({ id, title: label }));
  }

  function openBulkOwner() {
    const chosen = selectedTargets();
    if (chosen.length > 0) setBulkOwnerTargets(chosen);
  }

  function openBulkStatus() {
    const chosen = selectedTargets();
    if (chosen.length > 0) setBulkStatusTargets(chosen);
  }

  function finishBulk(
    result: BulkVulnerabilityResult,
    targets: readonly BulkTarget[],
    change: BatchChange,
    outcome: "reassigned" | VulnerabilityEditableStatus,
  ) {
    const titleById = new Map<string, string>();
    for (const vulnerability of rows) titleById.set(vulnerability.id, vulnerability.title);
    for (const target of targets) titleById.set(target.id, target.title);
    pendingTableFocus.current = true;
    bulkSelection.clear();
    setBulkOwnerTargets(null);
    setBulkStatusTargets(null);
    setSkippedNotice(
      result.skipped.length > 0
        ? {
          notice: {
            updatedCount: result.updated.length,
            skipped: result.skipped.map((item) => ({
              id: item.id,
              title: titleById.get(item.id) ?? t("vulnerabilities.unnamedVulnerability"),
              reason: item.reason,
            })),
          },
          change,
        }
        : null,
    );
    if (result.updated.length === 1) markSaved(result.updated[0]!.id);
    if (result.updated.length > 0) toast.done(bulkToast(result.updated.length, outcome));
  }
  const hasMore = currentData?.hasMore ?? false;
  const hasFilters = hasActiveVulnerabilityFilters(route.filters);
  const isEmptyRegister = Boolean(
    currentData && !hasFilters && page === 1 && currentData.summary.total === 0 && currentData.vulnerabilities.length === 0,
  );
  const showListChrome = hasFilters
    || Boolean(sort)
    || page > 1
    || Boolean(pageData && (!currentData || currentData.summary.total > 0 || currentData.vulnerabilities.length > 0));
  const secondaryFilterCount = [
    route.filters.status,
    route.filters.severity,
    route.filters.source,
    route.filters.timeliness,
    route.filters.exploited !== undefined,
    // A first and a last day are one filter, the date range.
    route.filters.foundFrom || route.filters.foundTo,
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
  const ownerField = (item: Vulnerability, isInColumn = false) => (
    <OwnerField
      access={access}
      owner={item.owner}
      operator={item.ownerActive}
      canChange={canChangeOwner(item)}
      onSave={(memberId, requestId) => ownerSave.save(item, memberId, requestId)}
      onReload={() => ownerSave.reload(item.id)}
      size="supporting"
      isBoundedToCell={isInColumn}
      isInColumn={isInColumn}
      onAuthFailure={onAccessChange}
    />
  );

  const navigateRoute = (next: VulnerabilityRegisterRoute, options?: boolean | NavigateSearchOptions) => {
    const navOptions: NavigateSearchOptions = typeof options === "boolean" ? { replace: options } : (options ?? {});
    onNavigateSearch(buildVulnerabilityRegisterSearch(next), navOptions);
  };

  const updateFilters = (patch: Partial<VulnerabilityListFilters>) => {
    const merged: VulnerabilityListFilters = { ...route.filters, ...patch };
    navigateRoute({ ...route, filters: merged, page: 1, peekId: null }, true);
  };

  const clearFilters = () => {
    setSearchDraft("");
    navigateRoute({ ...route, filters: sort ? { sort } : {}, page: 1, peekId: null }, true);
  };

  const goToFirstPage = () => {
    navigateRoute({ ...route, page: 1, peekId: null }, true);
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

  const getPageHref = (targetPage: number): string =>
    vulnerabilityRegisterHref({ ...route, page: targetPage, peekId: null });

  const peekIndex = route.peekId ? shownRows.findIndex((item) => item.id === route.peekId) : -1;
  const previousId = peekIndex > 0 ? shownRows[peekIndex - 1]?.id ?? null : null;
  const nextId = peekIndex >= 0 && peekIndex < shownRows.length - 1 ? shownRows[peekIndex + 1]?.id ?? null : null;
  const peekListed = route.peekId ? rows.find((item) => item.id === route.peekId) : undefined;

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
      label={t("vulnerabilities.search")}
      isLabelHidden
      type="search"
      startIcon="search"
      hasClear
      placeholder={t(stacked ? "vulnerabilities.searchNarrow" : "vulnerabilities.searchPlaceholder")}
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
        label={t("vulnerabilities.status")}
        isLabelHidden
        value={route.filters.status ?? null}
        options={statusOptions()}
        placeholder={t("vulnerabilities.status")}
        hasClear
        onChange={(value) => updateFilters({ status: (value as VulnerabilityStatus | null) ?? undefined })}
      />
      <Selector
        label={t("vulnerabilities.severity")}
        isLabelHidden
        value={route.filters.severity ?? null}
        options={severityOptions()}
        placeholder={t("vulnerabilities.severity")}
        hasClear
        onChange={(value) => updateFilters({ severity: (value as VulnerabilitySeverity | null) ?? undefined })}
      />
      <Selector
        label={t("vulnerabilities.source")}
        isLabelHidden
        value={route.filters.source ?? null}
        options={sourceOptions()}
        placeholder={t("vulnerabilities.source")}
        hasClear
        onChange={(value) => updateFilters({ source: (value as VulnerabilitySource | null) ?? undefined })}
      />
      <Selector
        label={t("vulnerabilities.timeliness")}
        isLabelHidden
        value={route.filters.timeliness ?? null}
        options={timelinessOptions()}
        placeholder={t("vulnerabilities.timeliness")}
        hasClear
        onChange={(value) => updateFilters({ timeliness: (value as VulnerabilityTimeliness | null) ?? undefined })}
      />
      <Selector
        label={t("vulnerabilities.exploited.label")}
        isLabelHidden
        value={route.filters.exploited === undefined ? null : String(route.filters.exploited)}
        options={[
          { value: "true", label: t("vulnerabilities.exploited.listed") },
          { value: "false", label: t("vulnerabilities.exploited.notListed") },
        ]}
        placeholder={t("vulnerabilities.exploited.label")}
        hasClear
        onChange={(value) => updateFilters({ exploited: value ? value === "true" : undefined })}
      />
    </>
  );

  const foundDateFields = (
    <DateRangeFilter
      label={t("vulnerabilities.found")}
      from={route.filters.foundFrom}
      to={route.filters.foundTo}
      onChange={(range) => updateFilters({ foundFrom: range.from, foundTo: range.to })}
    />
  );

  // Sections count what each one holds, rows past its first page included; one list counts the rows of its page.
  const listedCount = sectioned
    ? drawnSections.reduce((sum, section) => sum + (section.count ?? section.rows.length), 0)
    : rows.length;
  // The summary already applies the date range. A truncated section without a count is not a total.
  const complete = sectioned
    ? sectionList.sections.every((section) => section.count !== null)
    : page === 1 && !hasMore;
  // The file is one list, so it takes the order the sections rank by when the address names none.
  const csvParams = buildVulnerabilityListQuery({ ...route.filters, sort: route.filters.sort ?? defaultVulnerabilitySort(sectioned) });
  const csv = useRegisterCsv("vulnerabilities", pageData && listedCount > 0 ? csvParams : null, onAccessChange,
    complete ? listedCount : undefined);
  const countText = pageData && (currentData || rows.length > 0)
    ? (listedCount === pageData.summary.total
      ? t("vulnerabilities.listed", { count: listedCount, number: formatInlineCount(listedCount) })
      : t("vulnerabilities.listedOfTotal", { number: formatInlineCount(listedCount), total: formatInlineCount(pageData.summary.total) }))
    : undefined;
  // An open vulnerability past its policy deadline is counted across every page, in ink, when there is one; the link
  // narrows the list to them. Where the Past due section states the count, the link leaves it out.
  const openPastDue = pageData && !hasFilters ? pageData.summary.openPastDue : 0;
  const openExploited = pageData && !hasFilters ? pageData.summary.openExploited : 0;
  const filterLink = (key: string, label: string, filter: Partial<VulnerabilityListFilters>) => (
    <Link
      key={key}
      href={vulnerabilityRegisterHref({ ...route, filters: { ...route.filters, ...filter }, page: 1, peekId: null })}
      type="supporting"
      color="inherit"
      onClick={(event) => {
        if (!isPlainLinkClick(event)) return;
        event.preventDefault();
        updateFilters(filter);
      }}
    >
      <Text as="span" type="supporting" color="primary">{label}</Text>
    </Link>
  );
  // Filtered by it, the register says which list it was compared with.
  const comparedList = pageData && route.filters.exploited !== undefined ? pageData.exploitedList : undefined;
  // Ordered by it, the rows show the EPSS score, and the register the day of the scores.
  const isByLikelihood = route.filters.sort === "likelihood_first";
  const scoredList = pageData && isByLikelihood ? pageData.likelihoodList : undefined;
  const countFacts = countText && (openPastDue > 0 || openExploited > 0 || comparedList || scoredList)
    ? (
      <Text type="supporting" color="secondary" role="status" hasTabularNumbers>
        <InlineFacts
          items={[
            countText,
            openPastDue > 0 && filterLink("open-past-due",
              drawnSections.some((section) => section.key === "past_due")
                ? timelinessLabels.open_past_due
                : t("vulnerabilities.overdueCount", { number: formatInlineCount(openPastDue) }), { timeliness: "open_past_due" }),
            openExploited > 0 && filterLink("open-exploited",
              t("vulnerabilities.exploited.count", { number: formatInlineCount(openExploited) }), { exploited: true }),
            comparedList && <ExploitedListText key="list" list={comparedList} />,
            scoredList && <LikelihoodListText key="scores" list={scoredList} />,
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
  // Inside a group named after a status (Open, Fixed, Accepted, False positive), a row of that status shows no status:
  // the group heading already says it.
  const columnsFor = (groupStatus?: Vulnerability["status"]): TableColumn<Vulnerability>[] => [{
    key: "vulnerability",
    header: t("vulnerabilities.vulnerability"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (item) => {
      const isScored = Boolean(scoredList?.scoredAt) && item.cveIds.length > 0;
      const exploitation = item.knownExploited.length > 0 || isScored ? (
        <InlineFacts
          items={[
            item.knownExploited.length > 0 && <ExploitedRowFact key="listed" vulnerability={item} />,
            isScored && <LikelihoodRowFact key="likelihood" vulnerability={item} />,
          ]}
        />
      ) : undefined;
      return (
      <RowSummary
        title={titleLink(item)}
        status={item.status === groupStatus ? undefined : <VulnerabilityStatusText status={item.status} />}
        columns={([
          { key: "owner", size: operator ? "owner" : "person", content: canChangeOwner(item)
            ? ownerField(item, true)
            : <PersonCell person={item.owner} label={personFact(item.owner, [], item.ownerActive)} />, namesItself: canChangeOwner(item) },
          { key: "severity", size: "level", content: <VulnerabilitySeverityFact severity={item.severity} /> },
          { key: "source", size: "phrase", content: foundIn(item) },
          { key: "deadline", size: "due", content: <VulnerabilityDeadlineFact vulnerability={item} /> },
        ] satisfies RowColumn[]).filter(({ key }) => shownProperty(key))}
        meta={canChangeOwner(item) ? (
          // The owner selector is a control, not phrasing text, so it leads the line beside the facts (as the row did
          // before) instead of inside their sentence. Facts too long for the rest of the line go under it, so the name
          // is never cut in two.
          <InlineRow>
            {ownerField(item)}
            <InlineFacts
              items={[
                shownProperty("severity") && <VulnerabilitySeverityFact key="severity" severity={item.severity} />,
                shownProperty("source") && foundIn(item),
              ]}
            />
          </InlineRow>
        ) : (
          <InlineFacts
            items={[
              personFact(item.owner, [], item.ownerActive),
              shownProperty("severity") && <VulnerabilitySeverityFact key="severity" severity={item.severity} />,
              shownProperty("source") && foundIn(item),
            ]}
          />
        )}
        columnsDetail={exploitation}
        stackedDetail={exploitation}
        date={shownProperty("deadline") && <VulnerabilityDeadlineFact vulnerability={item} />}
        menu={rowMenuItems(item).length > 0 ? (
          <MoreMenu
            label={t("vulnerabilities.actionsFor", { title: item.title })}
            alignment="end"
            items={rowMenuItems(item)}
          />
        ) : undefined}
      />
      );
    },
  }];
  const defaultSort = defaultVulnerabilitySort(sectioned);
  const currentSort = sort ?? defaultSort;
  const changeSort = (next: VulnerabilitySort) => updateFilters({ sort: next === defaultSort ? undefined : next });
  const sortHeaders = {
    facts: [
      { key: "severity", ...sortHeader(currentSort, changeSort, t("vulnerabilities.severity"), "severity_asc", "severity_desc") },
      { key: "deadline", ...sortHeader(currentSort, changeSort, t("deadlineProperty"), "due_asc", "due_desc") },
    ].filter(({ key }) => shownProperty(key)),
  };
  const statusHeader = { key: "status", label: t("vulnerabilities.status") };
  const factHeaders = [
    { key: "owner", label: t("vulnerabilities.owner") },
    { key: "severity", label: t("vulnerabilities.severity") },
    { key: "source", label: t("vulnerabilities.source") },
    { key: "deadline", label: t("deadlineProperty") },
  ].filter(({ key }) => shownProperty(key));
  const columns = columnsFor();

  // One table for each section, under the list's one select-all, which selects the rows of the open sections only. A
  // section cut short at its first page ends with a link to the filter that lists all of it.
  const sectionView = (section: VulnerabilitySection) => {
    const isFirstOpen = openSections[0]?.key === section.key;
    const names = section.key === "past_due" ? [...factHeaders, statusHeader] : factHeaders;
    return (
      <RowSection
        key={section.key}
        label={section.label}
        mark={<GroupMark tone={SECTION_TONES[section.key]} />}
        count={section.count ?? undefined}
        isOpen={openSections.some((open) => open.key === section.key)}
        onOpenChange={(isOpen) => toggleGroup(section.key, isOpen)}
      >
        {section.rows.length > 0 ? (
          <RegisterTable
            kind="records"
            aria-label={section.label}
            tableRef={isFirstOpen ? tableRef : undefined}
            data={section.rows}
            idKey="id"
            columns={columnsFor(section.key === "past_due" ? undefined : section.key)}
            sortHeaders={isFirstOpen ? sortHeaders : undefined}
            factHeaders={isFirstOpen ? names : undefined}
            factNames={names}
            isOneColumnList
            plugins={tablePlugins}
            hasSelectAll={false}
            recentlySavedRowId={recentlySavedRowId}
            onRecentlySavedEnd={clearSaved}
          />
        ) : null}
        {section.more.length > 0 && (
          <Actions isFlush>
            {section.more.map(({ part, count, name }) => {
              // The list that holds the whole group reads in the order the group did: a group that ranked by urgency by
              // default keeps ranking by it.
              const listed = { ...part, ...(section.needsAction && !sort ? { sort: "urgency" as const } : {}) };
              const text = name !== null
                ? count !== null
                  ? t("vulnerabilities.showGroupCount", { group: name, number: formatInlineCount(count) })
                  : t("vulnerabilities.showGroup", { group: name })
                : count !== null
                  ? t("vulnerabilities.showCount", { number: formatInlineCount(count) })
                  : t("vulnerabilities.showAll");
              return (
                <ActionLink
                  key={part.timeliness ?? part.status}
                  href={vulnerabilityRegisterHref({ ...route, filters: { ...route.filters, ...listed }, page: 1, peekId: null })}
                  label={text}
                  aria-label={t("vulnerabilities.inSection", { action: text, section: section.label })}
                  onClick={(event) => {
                    if (!isPlainLinkClick(event)) return;
                    event.preventDefault();
                    focusAfterShowAll.current = true;
                    updateFilters(listed);
                  }}
                />
              );
            })}
          </Actions>
        )}
      </RowSection>
    );
  };

  const showErrorBanner = Boolean(shown.failure && (!pageData || (!currentData && rows.length === 0)));
  const showFilteredEmpty = !showErrorBanner
    && Boolean(pageData && (currentData || rows.length > 0))
    && rows.length === 0
    && page === 1
    && hasFilters;
  const showFooter = hasFilters && !route.filters.foundFrom && !route.filters.foundTo
    && complete && currentData && listedCount < currentData.summary.total;
  const clearFiltersButton = hasFilters && !showFooter && !showFilteredEmpty
    ? <Button label={t("vulnerabilities.clearFilters")} variant="ghost" icon={<Icon icon="close" />} onClick={clearFilters} />
    : undefined;

  // The menu names the order the list reads: with none in the address that is the register's default, which in
  // sections is the urgency order of the groups that need action, not newest first. Choosing the default leaves the
  // order out of the address.
  const sortControl = (
    <SortMenu
      settings={{
        display: route,
        groupLabel: t("byNeed"),
        groupingUnavailable: !isSectionedRegister(route.filters),
        properties: {
          severity: t("vulnerabilities.severity"),
          source: t("vulnerabilities.source"),
          deadline: t("deadlineProperty"),
        },
        onDisplayChange: (display) => navigateRoute({
          ...route, ...display,
          ...(display.grouped !== route.grouped ? { page: 1 } : {}),
        }, { replace: true, settled: true }),
      }}
      options={VULNERABILITY_SORT_OPTIONS}
      value={currentSort}
      onChange={changeSort}
    />
  );

  const filterToolbar = stacked ? (
    <FilterBar
      committedSearch={route.filters.q ?? ""}
      label={t("vulnerabilities.filter")}
      count={countText ? (
        <>
          <VisuallyHidden role="status">{countText}</VisuallyHidden>
          {comparedList && <Text type="supporting" color="secondary"><ExploitedListText list={comparedList} /></Text>}
          {scoredList && <Text type="supporting" color="secondary"><LikelihoodListText list={scoredList} /></Text>}
        </>
      ) : undefined}
      endContent={sortControl}
    >
      {searchInput}
      <NarrowFilters activeCount={secondaryFilterCount}>
        {facetSelectors}
        {foundDateFields}
      </NarrowFilters>
      {clearFiltersButton}
    </FilterBar>
  ) : (
    <FilterBar committedSearch={route.filters.q ?? ""} label={t("vulnerabilities.filter")} count={countFacts} endContent={sortControl}>
      {searchInput}
      {facetSelectors}
      {foundDateFields}
      {clearFiltersButton}
    </FilterBar>
  );

  const selectionToolbar = canBulk && !stacked && bulkSelection.state.hasSelection ? (
    <SelectionToolbarFrame
      aria-label={t("vulnerabilities.bulkActions")}
      selection={bulkSelection.state}
      label={t("vulnerabilities.selected")}
      clearLabel={t("vulnerabilities.unselectAll")}
      renderSelectionLabel={(count) => bulkSelection.countLabel(count)}
      startContent={(
        <Actions>
          <Button label={t("vulnerabilities.reassignOwner")} variant="secondary" onClick={openBulkOwner} />
          <Button label={t("vulnerabilities.changeStatus")} variant="secondary" onClick={openBulkStatus} />
        </Actions>
      )}
    />
  ) : undefined;

  const toolbar = canBulk && !stacked ? (
    <SelectionToolbarSlot
      filterBar={filterToolbar}
      selectionToolbar={!isAutoHeight ? selectionToolbar : undefined}
    />
  ) : filterToolbar;

  const skippedBanner = skippedNotice ? (
    <Banner
      ref={skippedBannerRef}
      status="info"
      role="status"
      title={skippedNoticeTitle(skippedNotice.notice, VULNERABILITY_NOUN, skippedNotice.change)}
      description={skippedNoticeDescription(skippedNotice.notice.skipped, VULNERABILITY_NOUN, skippedNotice.change)}
      isDismissable
      onDismiss={() => setSkippedNotice(null)}
    />
  ) : undefined;

  const addButton = (
    <Button data-create-action="true" data-command-id="create-vulnerability"
      label={t("vulnerabilities.add")}
      variant="primary"
      onClick={() => setFormModal("create")}
    />
  );
  const registerMenu = (
    <PageHeaderMenu
      label={t("vulnerabilities.moreActions")}
      items={[
        ...(operator ? [
          { label: t("vulnerabilities.importCsv"), onClick: () => setImportOpen(true) },
        ] : []),
        ...csv,
        ...(operator ? [
          { label: t("vulnerabilities.deadlinePolicy"), onClick: () => setPolicyOpen(true) },
        ] : []),
      ]}
    />
  );
  const staleBanner = shown.failure && pageData && !showErrorBanner ? (
    <PageFailure
      kind="refresh"
      headingLevel={2}
      title={t("vulnerabilities.refreshFailed")}
      description={shown.loadedAt ? undefined : t("vulnerabilities.lastList")}
      loadedAt={shown.loadedAt || undefined}
      onRetry={shown.retry}
    />
  ) : undefined;

  const overlays = (
    <>
      <OverlayPresence value={bulkOwnerIds}>
        {(activeTargetIds) => (
          <OwnerBatchDialog
            isOpen
            access={access}
            selectedIds={activeTargetIds}
            register={ownerBatch}
            onClose={() => setBulkOwnerTargets(null)}
            onSuccess={(result) => finishBulk(result, bulkOwnerTargets ?? [], OWNER_CHANGE, "reassigned")}
            onUnconfirmed={() => readAfterUnconfirmed(activeTargetIds)}
            onAccessChange={onAccessChange}
            returnFocusFallbackRef={tableRef}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={bulkStatusIds}>
        {(activeTargetIds) => (
          <BulkVulnerabilityStatusDialog
            isOpen
            access={access}
            selectedIds={activeTargetIds}
            onClose={() => setBulkStatusTargets(null)}
            onSuccess={(result, status) => finishBulk(result, bulkStatusTargets ?? [], STATUS_CHANGE, status)}
            onUnconfirmed={() => readAfterUnconfirmed(activeTargetIds)}
            onAccessChange={onAccessChange}
            returnFocusFallbackRef={tableRef}
          />
        )}
      </OverlayPresence>

      <VulnerabilityPeek
        access={access}
        vulnerabilityId={modalActive ? null : route.peekId}
        listed={peekListed}
        listedAgainst={pageData?.exploitedList}
        scoredAgainst={pageData?.likelihoodList}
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

      {(operator || canApprove) && (
        <VulnerabilityClosureDrawers
          access={access}
          action={closureAction}
          onClose={() => setClosureAction(null)}
          onAccessChange={onAccessChange}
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
      )}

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
  );

  // The overlays stay when the register withdraws: a drawer that holds a refused save keeps what was entered.
  if (shown.unavailable) {
    return (
      <Page type="register" overlays={modalActive ? overlays : undefined}>
        <PageUnavailable />
      </Page>
    );
  }

  return (
    <Page
      type="register"
      primaryAction={operator ? addButton : undefined}
      secondaryActions={operator || csv.length > 0 ? registerMenu : undefined}
      toolbar={showListChrome ? toolbar : undefined}
      notice={isEmptyRegister ? staleBanner : skippedBanner}
      overlays={overlays}
    >
      {isEmptyRegister ? (
        <EmptyState
          headingLevel={2}
          title={t("vulnerabilities.empty")}
          description={operator
            ? undefined
            : canApprove
              ? t("vulnerabilities.approverEmpty") : t("vulnerabilities.auditEmpty")}
          actions={operator ? (
            <InlineRow justify="center" role="group" aria-label={t("vulnerabilities.scannerConnectors")}>
              <InlineFacts tone="body">
                <InlineFact>
                  <Mark kind="connector" id="snyk" inline>
                    <TextLink href={workspaceHref("snyk")} color="inherit">{t("vulnerabilities.snyk")}</TextLink>
                  </Mark>
                </InlineFact>
                <InlineFact>
                  <Mark kind="connector" id="crowdstrike_falcon" inline>
                    <TextLink href={workspaceHref("crowdstrike-falcon")} color="inherit">{t("vulnerabilities.crowdStrike")}</TextLink>
                  </Mark>
                </InlineFact>
                <InlineFact>
                  <Mark kind="connector" id="microsoft_defender_endpoint" inline>
                    <TextLink href={workspaceHref("microsoft-defender-endpoint")} color="inherit">{t("vulnerabilities.defender")}</TextLink>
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
              title={t("vulnerabilities.loadFailed")}
              description={t("vulnerabilities.retryRegister")}
              onRetry={shown.retry}
            />
          ) : !pageData || (!currentData && rows.length === 0) ? (
            <RegionSkeleton label={t("vulnerabilities.loading")} rows={4} />
          ) : rows.length > 0 && sectioned ? (
            <ContentStack>
              {tablePlugins && <SelectAllRow selectAll={bulkSelection.selectAll} />}
              <RowSections>{drawnSections.map(sectionView)}</RowSections>
            </ContentStack>
          ) : rows.length > 0 ? (
            <RegisterTable
              kind="records"
              aria-label={t("vulnerabilities.heading")}
              tableRef={tableRef}
              data={rows}
              idKey="id"
              columns={columns}
              sortHeaders={sortHeaders}
              factHeaders={[...factHeaders, statusHeader]}
              isOneColumnList
              plugins={tablePlugins}
              recentlySavedRowId={recentlySavedRowId}
              onRecentlySavedEnd={clearSaved}
              pagination={(route.page > 1 || hasMore) ? (
                <Pager
                  label={t("vulnerabilities.pages")}
                  page={route.page}
                  pageSize={VULNERABILITY_PAGE_SIZE}
                  itemCount={rows.length}
                  hasMore={hasMore}
                  getPageHref={getPageHref}
                  isDisabled={!list.settled}
                />
              ) : undefined}
            />
          ) : page > 1 ? (
            <EmptyState
              isCompact
              headingLevel={2}
              title={t("vulnerabilities.emptyPage")}
              description={t("vulnerabilities.listChanged")}
              actions={<Button label={t("vulnerabilities.firstPage")} variant="secondary" onClick={goToFirstPage} />}
            />
          ) : hasFilters ? (
            <OcEmptyState variant="no-results"
              headingLevel={2}
              action={<Button label={t("vulnerabilities.clearFilters")} variant="secondary" onClick={clearFilters} />}>
              {t("vulnerabilities.noMatch")}
            </OcEmptyState>
          ) : (
            <EmptyState
              isCompact
              headingLevel={2}
              title={t("vulnerabilities.emptyPage")}
              description={t("vulnerabilities.refreshList")}
              actions={<Button label={t("vulnerabilities.refresh")} variant="secondary" onClick={shown.retry} />}
            />
          )}
          {showFooter && currentData && (
            <FilterFooter total={currentData.summary.total} matching={listedCount}
              onClear={showFilteredEmpty ? undefined : clearFilters} />
          )}
          {isAutoHeight && selectionToolbar}
        </ContentStack>
      )}
    </Page>
  );
}
