import { evidenceCount } from "./messages";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useRef, useState, type ReactNode, type Ref } from "react";
import {
  isCheckStatus,
  isConnectorProvider,
  type CheckCursor,
  type CheckPage,
  type CheckSource,
  type CheckStatus,
  type CheckSummary,
} from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import { hrefForViewSearch } from "../routes/paths";
import { SEARCH_DEBOUNCE_MS } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { isSharedByAll } from "../ui/listDisplay";
import { identifierEnding } from "../ui/truncate";
import { Mark } from "../ui/marks/Mark";
import { Actions, ContentStack, FilterBar, InlineFacts, InlineRow, NarrowFilters, RegisterTable, RowSection, RowSections, RowSummary } from "../ui/layout";
import { GroupMark, type GroupTone } from "../ui/layout/GroupMark";
import type { PageGroups } from "../ui/layout/GroupedRegister";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { useIsNarrow } from "../ui/breakpoints";
import { CHECK_RESULT_FORMS, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { clearReturnFocus, pendingReturnFocus } from "./returnFocus";
import {
  EMPTY_EVIDENCE_FILTERS,
  evidencePageSearch,
  hasActiveEvidenceFilters,
  openCheckSearch,
  parseEvidenceRoute,
  type EvidenceFilters,
} from "./route";

const RESULT_OPTIONS: { value: CheckStatus; label: string }[] = [
  { value: "failed", get label() { return CHECK_RESULT_FORMS.failed.label; } },
  { value: "insufficient_evidence", get label() { return CHECK_RESULT_FORMS.insufficient_evidence.label; } },
  { value: "passed", get label() { return CHECK_RESULT_FORMS.passed.label; } },
  { value: "not_applicable", get label() { return CHECK_RESULT_FORMS.not_applicable.label; } },
];

function connectorOptions(): { value: CheckSource["provider"]; label: string }[] {
  return (Object.keys(providerDisplay) as CheckSource["provider"][])
    .map((value) => ({ value, label: providerDisplay[value].label }))
    .sort((left, right) => left.label.localeCompare(right.label));
}

// A connector stores its target name in repository. Keep actual repository paths and script subjects.
function isAccount(check: CheckSummary) {
  return !!check.provider && !check.selfReported && !(check.provider === "github" && check.repository.includes("/"));
}

function providersWithMultipleAccounts(checks: CheckSummary[]) {
  const accounts = new Map<CheckSummary["provider"], string[]>();
  for (const check of checks) {
    if (!isAccount(check)) continue;
    const names = accounts.get(check.provider);
    if (names) names.push(check.repository);
    else accounts.set(check.provider, [check.repository]);
  }
  return new Set([...accounts]
    .filter(([, names]) => names.length > 1 && !isSharedByAll(names, (name) => name))
    .map(([provider]) => provider));
}

/** A check's title after its source's logo; a script's own check has none. */
function CheckTitle({ check, children }: { check: CheckSummary; children: ReactNode }) {
  return check.provider
    ? <Mark kind="connector" id={check.provider} label={providerDisplay[check.provider].label}>{children}</Mark>
    : children;
}

/** The mark each result group's heading carries, the one its rows' chips have. */
const RESULT_TONES: Record<CheckStatus, GroupTone> = {
  failed: "danger",
  insufficient_evidence: "gap",
  passed: "good",
  not_applicable: "idle",
};

export type CheckSearch = ReturnType<typeof useCheckSearch>;

/**
 * The Checks search, typed in the tabs row and read by the list: the draft waits a moment before it reaches the URL,
 * and Back, a filter or an opened check settles it first.
 */
export function useCheckSearch({ cursor, filters, active, onFiltersChange }: {
  cursor: CheckCursor | null;
  filters: EvidenceFilters;
  /** False while a check's own page replaces the list. */
  active: boolean;
  onFiltersChange?: (filters: EvidenceFilters, options?: { replace?: boolean }) => void;
}) {
  const pageSearch = evidencePageSearch(cursor, filters);
  const [searchDraft, setSearchDraft] = useState(filters.q);
  const lastCommittedQRef = useRef(filters.q.trim());
  const debounceTimerRef = useRef<number | null>(null);
  const prevPageSearchRef = useRef(pageSearch);
  const pendingSelfSearchRef = useRef<string | null>(null);
  const filtersRef = useRef(filters);
  filtersRef.current = filters;
  const onFiltersChangeRef = useRef(onFiltersChange);
  onFiltersChangeRef.current = onFiltersChange;

  const cancelPendingSearch = useCallback(() => {
    if (debounceTimerRef.current !== null) {
      window.clearTimeout(debounceTimerRef.current);
      debounceTimerRef.current = null;
    }
  }, []);

  // A search still being typed must not land once the list has given way to a check's own page.
  useEffect(() => {
    if (!active) return;
    return cancelPendingSearch;
  }, [active, cancelPendingSearch]);

  useEffect(() => {
    const onPopState = () => {
      cancelPendingSearch();
      pendingSelfSearchRef.current = null;
      if (window.location.pathname === "/evidence") {
        const nextQ = parseEvidenceRoute(window.location.search).q;
        lastCommittedQRef.current = nextQ;
        setSearchDraft(nextQ);
      }
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, [cancelPendingSearch]);

  useEffect(() => {
    if (pageSearch === prevPageSearchRef.current) return;
    prevPageSearchRef.current = pageSearch;
    const trimmed = filters.q.trim();
    if (pendingSelfSearchRef.current === pageSearch) {
      pendingSelfSearchRef.current = null;
      lastCommittedQRef.current = trimmed;
      return;
    }
    pendingSelfSearchRef.current = null;
    cancelPendingSearch();
    lastCommittedQRef.current = trimmed;
    setSearchDraft(filters.q);
  }, [cancelPendingSearch, filters.q, pageSearch]);

  const commitSearch = useCallback((draft: string) => {
    const trimmed = draft.replace(/\0/g, "").trim();
    const prevCommitted = lastCommittedQRef.current;
    const current = filtersRef.current;
    lastCommittedQRef.current = trimmed;
    if (trimmed === current.q.trim() && trimmed === prevCommitted) return;
    const nextFilters: EvidenceFilters = { ...current, q: trimmed };
    pendingSelfSearchRef.current = evidencePageSearch(null, nextFilters);
    onFiltersChangeRef.current?.(nextFilters, { replace: true });
  }, []);

  const handleSearchChange = useCallback((value: string) => {
    const next = value.replace(/\0/g, "");
    setSearchDraft(next);
    cancelPendingSearch();
    const trimmed = next.trim();
    if (trimmed === "") {
      commitSearch(next);
      return;
    }
    if (trimmed === filtersRef.current.q.trim() && trimmed === lastCommittedQRef.current) return;
    debounceTimerRef.current = window.setTimeout(() => {
      debounceTimerRef.current = null;
      commitSearch(next);
    }, SEARCH_DEBOUNCE_MS);
  }, [cancelPendingSearch, commitSearch]);

  /** Commits the typed search at once, on Enter. */
  function submit() {
    cancelPendingSearch();
    commitSearch(searchDraft);
  }

  /** Puts the committed search back in the field when a row opens before the typed one was sent. */
  function discardPending() {
    if (debounceTimerRef.current === null) return;
    cancelPendingSearch();
    setSearchDraft(filters.q);
  }

  function clearAll() {
    cancelPendingSearch();
    lastCommittedQRef.current = "";
    setSearchDraft("");
    const nextPageSearch = evidencePageSearch(null, EMPTY_EVIDENCE_FILTERS);
    if (nextPageSearch === pageSearch) return;
    pendingSelfSearchRef.current = nextPageSearch;
    onFiltersChange?.(EMPTY_EVIDENCE_FILTERS);
  }

  return { draft: searchDraft, onChange: handleSearchChange, submit, cancel: cancelPendingSearch, discardPending, clearAll };
}

export function CheckTable({
  checks,
  groups,
  resultCounts,
  cursor,
  selectedId,
  filters = EMPTY_EVIDENCE_FILTERS,
  newestHref,
  olderHref,
  selectedLinkRef,
  detailShown,
  onSelect,
  onClearFilters,
}: {
  checks: CheckSummary[];
  groups: PageGroups<CheckSummary>;
  resultCounts?: CheckPage["resultCounts"];
  cursor: CheckCursor | null;
  selectedId: string;
  /** The active URL filters for the Checks list. */
  filters?: EvidenceFilters;
  /** The first page, shown only while a later page is open. */
  newestHref?: string;
  /** The page after this one, shown only while one exists. */
  olderHref?: string;
  selectedLinkRef: Ref<HTMLAnchorElement>;
  /** True while the open check's pane (`#check-detail`) is on the page, so a row may name it as what it controls. */
  detailShown: boolean;
  onSelect: (check: CheckSummary) => void;
  /** Clears the search and every filter; absent where the list cannot be filtered. */
  onClearFilters?: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const pageSearch = evidencePageSearch(cursor, filters);
  const hasFilters = hasActiveEvidenceFilters(filters);

  const selectedElRef = useRef<HTMLAnchorElement | null>(null);
  const attachSelectedRef = useCallback((node: HTMLAnchorElement | null) => {
    selectedElRef.current = node;
    if (typeof selectedLinkRef === "function") {
      selectedLinkRef(node);
    } else if (selectedLinkRef && "current" in selectedLinkRef) {
      (selectedLinkRef as { current: HTMLAnchorElement | null }).current = node;
    }
  }, [selectedLinkRef]);

  useEffect(() => {
    if (!selectedId) return;
    const node = selectedElRef.current;
    if (!node) return;
    let container: HTMLElement | null = node.parentElement;
    while (container && container !== document.documentElement) {
      const style = window.getComputedStyle(container);
      if ((style.overflowY === "auto" || style.overflowY === "scroll") && container.scrollHeight > container.clientHeight) {
        break;
      }
      container = container.parentElement;
    }
    if (!container || container === document.documentElement) return;
    const rowRect = node.getBoundingClientRect();
    const paneRect = container.getBoundingClientRect();
    if (rowRect.top < paneRect.top) {
      container.scrollTop -= paneRect.top - rowRect.top;
    } else if (rowRect.bottom > paneRect.bottom) {
      container.scrollTop += rowRect.bottom - paneRect.bottom;
    }
  }, [selectedId]);

  const returnFocusId = pendingReturnFocus();

  function focusReturnRow(node: HTMLAnchorElement | null) {
    if (!node || pendingReturnFocus() === undefined) return;
    clearReturnFocus();
    node.focus();
  }

  const narrow = useIsNarrow();
  const multipleAccounts = providersWithMultipleAccounts(checks);

  // The groups that show a result keep one status width, so their columns line up.
  const hasLongStatus = checks.some((check) => check.status === "insufficient_evidence");

  function renderRow(check: CheckSummary) {
    const selected = check.id === selectedId;
    const account = isAccount(check);
    const showSubject = !account || multipleAccounts.has(check.provider);
    // Some connectors return a number as the name, sometimes prefixed with the provider.
    const accountId = account && showSubject
      ? check.repository.trim().match(/^(?:AWS account )?(\d+|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})$/i)?.[1]
      : undefined;
    const subject = accountId ? identifierEnding(accountId) : check.repository;
    const label = check.selfReported
      ? t("evidence.rowTitle", { title: check.title, subject, source: t("evidence.selfReported") })
      : showSubject ? t("evidence.rowTitleSimple", { title: check.title, subject }) : check.title;
    // The source's own name stands where one account makes the subject the same on every row; a wide list says it in words.
    const subjectFact = accountId
      ? <Identifier key="subject" value={accountId} label={t("evidence.subject")} isShort />
      : showSubject ? <bdi key="subject">{subject}</bdi> : undefined;
    const selfReported = check.selfReported ? t("evidence.selfReported") : undefined;
    // The Failed group's heading names the result once for its rows.
    const result = check.status === "failed" ? undefined
      : <CheckResultBadge key="result" result={check.status} size="supporting" />;
    const checked = <DateText key="checked" value={check.checkedAt} />;
    const provider = check.provider ? providerDisplay[check.provider].label : undefined;
    return (
      <RowSummary
        title={(
          <CheckTitle check={check}>
            <Link
              ref={selected ? attachSelectedRef : check.id === returnFocusId ? focusReturnRow : undefined}
              href={hrefForViewSearch(openCheckSearch(pageSearch, check))}
              color="inherit"
              label={label}
              aria-current={selected ? "true" : undefined}
              aria-controls={detailShown ? "check-detail" : undefined}
              onClick={(event) => {
                if (!isPlainLinkClick(event)) return;
                event.preventDefault();
                event.currentTarget.focus();
                onSelect(check);
              }}
            >
              {check.title}
            </Link>
          </CheckTitle>
        )}
        status={narrow ? undefined : result}
        statusSize={!result ? "none" : hasLongStatus ? "long" : undefined}
        factsUnderTitle
        // A phone keeps the result, source and date on one line under the title.
        meta={<InlineFacts items={narrow ? [result, subjectFact ?? provider, selfReported, checked] : [subjectFact ?? provider, selfReported]} />}
        date={narrow ? undefined : checked}
        columns={[
          { key: "source", size: "detail", content: <InlineFacts items={[subjectFact ?? provider, selfReported]} /> },
          { key: "checked", size: "person", content: checked },
        ]}
      />
    );
  }

  const columns: TableColumn<CheckSummary>[] = [{
    key: "check",
    header: t("evidence.check"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: renderRow,
  }];
  const factHeaders = [
    { key: "source", label: t("evidence.source") },
    { key: "checked", label: t("evidence.checked") },
  ];
  const resultHeader = { key: "status", label: t("evidence.result") };
  const isFailed = (section: { rows: CheckSummary[] }) => section.rows[0]!.status === "failed";
  const open = groups.sections.filter((section) => section.open);
  // The column names stand over the first open group, and again over the first one that has the Result column too.
  const namedGroups = new Set([open[0]?.key, open.find((section) => !isFailed(section))?.key]);

  const footer = (
    <InlineRow justify="between">
      <Text type="supporting" color="secondary">
        {evidenceCount("showing", checks.length)}
      </Text>
      {(newestHref || olderHref) && (
        <Actions aria-label={t("evidence.checksPages")}>
          {newestHref && <Button label={t("evidence.newestChecks")} href={newestHref} variant="secondary" />}
          {olderHref && <Button label={t("evidence.olderChecks")} href={olderHref} variant="secondary" />}
        </Actions>
      )}
    </InlineRow>
  );

  return (
    <ContentStack as="section" id="checks-heading" tabIndex={-1} aria-label={t("evidence.checks")}>
      {checks.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title={newestHref ? t("evidence.noChecksOnThisPage") : t("evidence.noChecksMatch")}
          description={newestHref
            ? t("evidence.theChecksChangedSinceThisPageWas")
            : t("evidence.tryAnotherSearchOrClearTheActive")}
          actions={newestHref ? (
            <Button label={t("evidence.newestChecks")} href={newestHref} variant="secondary" />
          ) : onClearFilters && hasFilters ? (
            <Button
              label={t("evidence.clearFilters")}
              variant="secondary"
              onClick={onClearFilters}
            />
          ) : undefined}
        />
      ) : (
        <ContentStack>
          <RowSections aria-label={t("evidence.checks")}>
            {groups.sections.map(({ key, rows, open }) => {
              const result = rows[0]!.status;
              return (
                <RowSection
                  key={key}
                  label={CHECK_RESULT_FORMS[result].label}
                  mark={<GroupMark tone={RESULT_TONES[result]} />}
                  count={resultCounts?.[result]}
                  isOpen={open}
                  onOpenChange={(isOpen) => groups.toggle(key, isOpen)}
                >
                  <RegisterTable
                    kind="records"
                    aria-label={CHECK_RESULT_FORMS[result].label}
                    data={rows}
                    idKey="id"
                    columns={columns}
                    isOneColumnList
                    factHeaders={!namedGroups.has(key) ? undefined
                      : result === "failed" ? factHeaders : [...factHeaders, resultHeader]}
                  />
                </RowSection>
              );
            })}
          </RowSections>
          {footer}
        </ContentStack>
      )}
    </ContentStack>
  );
}

/**
 * The Checks list's search and quiet filters, on the right of the Evidence tabs row: result, connector, runs, and
 * Clear filters while any is active. Changing one keeps what is typed in the search.
 */
export function CheckFilters({
  cursor,
  filters,
  checksCount,
  search,
  onFiltersChange,
}: {
  cursor: CheckCursor | null;
  filters: EvidenceFilters;
  checksCount: number;
  search: CheckSearch;
  onFiltersChange: (filters: EvidenceFilters) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const pageSearch = evidencePageSearch(cursor, filters);
  const hasFilters = hasActiveEvidenceFilters(filters);

  function commit(next: EvidenceFilters) {
    if (evidencePageSearch(null, next) === pageSearch) return;
    onFiltersChange(next);
  }

  function commitDiscreteFilter(patch: Partial<Pick<EvidenceFilters, "result" | "provider" | "latest">>) {
    search.cancel();
    commit({ ...filters, ...patch, q: search.draft.replace(/\0/g, "").trim() });
  }

  const narrow = useIsNarrow();
  const facets = (
    <>
      <Selector
        label={t("evidence.result")}
        isLabelHidden
        placeholder={t("evidence.result")}
        hasClear
        options={RESULT_OPTIONS}
        value={filters.result}
        onChange={(value) => commitDiscreteFilter({ result: isCheckStatus(value) ? value : null })}
      />
      <Selector
        label={t("evidence.connector")}
        isLabelHidden
        placeholder={t("evidence.connector")}
        hasSearch
        hasClear
        options={connectorOptions()}
        value={filters.provider}
        onChange={(value) => commitDiscreteFilter({ provider: isConnectorProvider(value) ? value : null })}
      />
      <Selector
        label={t("evidence.runs")}
        isLabelHidden
        placeholder={t("evidence.runs")}
        hasClear
        options={[{ value: "latest", label: t("evidence.latestRuns") }]}
        value={filters.latest ? "latest" : null}
        onChange={(value) => commitDiscreteFilter({ latest: value === "latest" })}
      />
    </>
  );

  return (
    <FilterBar label={t("evidence.filterChecksByResultAndConnector")} wrapBeforeFolding>
      <TextInput
        label={t("evidence.searchChecks")}
        isLabelHidden
        type="search"
        enterKeyHint="search"
        startIcon="search"
        placeholder={t("evidence.searchChecks")}
        hasClear
        value={search.draft}
        onChange={search.onChange}
        onKeyDown={(event) => {
          if (event.key !== "Enter") return;
          event.preventDefault();
          search.submit();
        }}
      />
      {narrow ? (
        // Below 40rem the facets sit behind one "Filters" button, as the controls register's do.
        <NarrowFilters activeCount={(filters.result ? 1 : 0) + (filters.provider ? 1 : 0) + (filters.latest ? 1 : 0)}>{facets}</NarrowFilters>
      ) : facets}
      {hasFilters && checksCount > 0 && (
        <Button
          label={t("evidence.clearFilters")}
          variant="ghost"
          icon={<Icon icon="close" />}
          onClick={search.clearAll}
        />
      )}
    </FilterBar>
  );
}
