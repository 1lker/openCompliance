import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useRef, useState, type Ref } from "react";
import {
  isCheckStatus,
  isConnectorProvider,
  type CheckCursor,
  type CheckSource,
  type CheckStatus,
  type CheckSummary,
} from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import { hrefForViewSearch } from "../routes/paths";
import { SEARCH_DEBOUNCE_MS } from "../shared/limits";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { Actions, ContentStack, FilterBar, InlineRow, ItemLines, MachineText, RegisterTable } from "../ui/layout";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { CHECK_RESULT_COLUMN_WIDTH, CHECK_RESULT_FORMS, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { checkSubjectText, SELF_REPORTED } from "./CheckSourceFacts";
import {
  EMPTY_EVIDENCE_FILTERS,
  evidencePageSearch,
  hasActiveEvidenceFilters,
  openCheckSearch,
  parseEvidenceRoute,
  type EvidenceFilters,
} from "./route";

const RESULT_OPTIONS: { value: CheckStatus; label: string }[] = [
  { value: "failed", label: CHECK_RESULT_FORMS.failed.label },
  { value: "insufficient_evidence", label: CHECK_RESULT_FORMS.insufficient_evidence.label },
  { value: "passed", label: CHECK_RESULT_FORMS.passed.label },
  { value: "not_applicable", label: CHECK_RESULT_FORMS.not_applicable.label },
];

const CONNECTOR_OPTIONS: { value: CheckSource["provider"]; label: string }[] = (
  Object.keys(providerDisplay) as CheckSource["provider"][]
)
  .map((value) => ({ value, label: providerDisplay[value].label }))
  .sort((left, right) => left.label.localeCompare(right.label));

export function CheckTable({
  checks,
  cursor,
  selectedId,
  filters = EMPTY_EVIDENCE_FILTERS,
  newestHref,
  olderHref,
  selectedLinkRef,
  onSelect,
  onFiltersChange,
}: {
  checks: CheckSummary[];
  cursor: CheckCursor | null;
  selectedId: string;
  /** The active URL filters for the Checks list. */
  filters?: EvidenceFilters;
  /** The first page, shown only while a later page is open. */
  newestHref?: string;
  /** The page after this one, shown only while one exists. */
  olderHref?: string;
  selectedLinkRef: Ref<HTMLAnchorElement>;
  onSelect: (check: CheckSummary) => void;
  onFiltersChange?: (filters: EvidenceFilters, options?: { replace?: boolean }) => void;
}) {
  const pageSearch = evidencePageSearch(cursor, filters);
  const hasFilters = hasActiveEvidenceFilters(filters);

  const [searchDraft, setSearchDraft] = useState(filters.q);
  const lastCommittedQRef = useRef(filters.q.trim());
  const debounceTimerRef = useRef<number | null>(null);
  const prevPageSearchRef = useRef(pageSearch);
  const pendingSelfSearchRef = useRef<string | null>(null);
  const filtersRef = useRef(filters);
  filtersRef.current = filters;
  const onFiltersChangeRef = useRef(onFiltersChange);
  onFiltersChangeRef.current = onFiltersChange;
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

  const cancelPendingSearch = useCallback(() => {
    if (debounceTimerRef.current !== null) {
      window.clearTimeout(debounceTimerRef.current);
      debounceTimerRef.current = null;
    }
  }, []);

  useEffect(() => () => {
    cancelPendingSearch();
  }, [cancelPendingSearch]);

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

  function commitDiscreteFilter(patch: Partial<Pick<EvidenceFilters, "result" | "provider">>) {
    cancelPendingSearch();
    const trimmedDraft = searchDraft.replace(/\0/g, "").trim();
    const nextFilters: EvidenceFilters = { ...filters, ...patch, q: trimmedDraft };
    lastCommittedQRef.current = trimmedDraft;
    const nextPageSearch = evidencePageSearch(null, nextFilters);
    if (nextPageSearch === pageSearch) return;
    pendingSelfSearchRef.current = nextPageSearch;
    onFiltersChange?.(nextFilters);
  }

  function handleClearFilters() {
    cancelPendingSearch();
    lastCommittedQRef.current = "";
    setSearchDraft("");
    const nextPageSearch = evidencePageSearch(null, EMPTY_EVIDENCE_FILTERS);
    if (nextPageSearch === pageSearch) return;
    pendingSelfSearchRef.current = nextPageSearch;
    onFiltersChange?.(EMPTY_EVIDENCE_FILTERS);
  }

  function renderTitleLink(check: CheckSummary, selected: boolean) {
    const href = hrefForViewSearch(openCheckSearch(pageSearch, check));
    const label = check.selfReported
      ? `${check.title} ${check.repository} ${SELF_REPORTED}`
      : `${check.title} ${check.repository}`;
    return (
      <Link
        ref={selected ? attachSelectedRef : undefined}
        href={href}
        color="inherit"
        aria-label={label}
        weight="semibold"
        aria-current={selected ? "true" : undefined}
        aria-controls="check-detail"
        onClick={(event) => {
          if (!isPlainLinkClick(event)) return;
          event.preventDefault();
          if (debounceTimerRef.current !== null) {
            cancelPendingSearch();
            setSearchDraft(filters.q);
          }
          onSelect(check);
        }}
      >
        {check.title}
      </Link>
    );
  }

  function renderSubject(check: CheckSummary, selected: boolean) {
    const isGitHubRepo = !check.selfReported && (!check.provider || check.provider === "github");
    const subject = <bdi><BreakAtSeparators value={checkSubjectText(check)} /></bdi>;
    return isGitHubRepo ? (
      <MachineText as="span" type="supporting" color={selected ? "primary" : "secondary"}>
        {subject}
      </MachineText>
    ) : (
      <Text as="span" type="supporting" color={selected ? "primary" : "secondary"}>
        {subject}
      </Text>
    );
  }

  const columns: TableColumn<CheckSummary>[] = [
    {
      key: "title",
      header: "Check",
      width: proportional(1, { minWidth: 160 }),
      renderCell: (check) => {
        const selected = check.id === selectedId;
        return (
          <ItemLines
            lead={renderTitleLink(check, selected)}
            supporting={renderSubject(check, selected)}
          />
        );
      },
    },
    // Status is the last column, so RegisterTable's LayoutContent end bleed (--spacing-6) reduces its inner width.
    {
      key: "status",
      header: "Status",
      width: pixel(CHECK_RESULT_COLUMN_WIDTH + 32),
      renderCell: (check) => <CheckResultBadge result={check.status} />,
    },
  ];

  const narrowColumns: TableColumn<CheckSummary>[] = [
    {
      key: "check",
      header: "Check",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (check) => {
        const selected = check.id === selectedId;
        return (
          <ItemLines
            lead={renderTitleLink(check, selected)}
            supporting={renderSubject(check, selected)}
          >
            <CheckResultBadge result={check.status} />
          </ItemLines>
        );
      },
    },
  ];

  const footer = (
    <InlineRow justify="between">
      <Text type="supporting" color="secondary">
        Showing {checks.length} {checks.length === 1 ? "check" : "checks"}, newest first
      </Text>
      {(newestHref || olderHref) && (
        <Actions aria-label="Checks pages">
          {newestHref && <Button label="Newest checks" href={newestHref} variant="ghost" />}
          {olderHref && <Button label="Older checks" href={olderHref} variant="secondary" />}
        </Actions>
      )}
    </InlineRow>
  );

  return (
    <ContentStack as="section" id="checks-heading" tabIndex={-1} aria-label="Checks">
      {onFiltersChange && (
        <FilterBar label="Filter checks">
          <TextInput
            label="Search checks"
            isLabelHidden
            type="search"
            enterKeyHint="search"
            startIcon="search"
            placeholder="Search checks"
            hasClear
            value={searchDraft}
            onChange={handleSearchChange}
            onKeyDown={(event) => {
              if (event.key === "Enter") {
                event.preventDefault();
                cancelPendingSearch();
                commitSearch(searchDraft);
              }
            }}
          />
          <Selector
            label="Result"
            isLabelHidden
            placeholder="All results"
            hasClear
            options={RESULT_OPTIONS}
            value={filters.result}
            onChange={(value) => commitDiscreteFilter({ result: isCheckStatus(value) ? value : null })}
          />
          <Selector
            label="Connector"
            isLabelHidden
            placeholder="All connectors"
            hasSearch
            hasClear
            options={CONNECTOR_OPTIONS}
            value={filters.provider}
            onChange={(value) => commitDiscreteFilter({ provider: isConnectorProvider(value) ? value : null })}
          />
          {hasFilters && checks.length > 0 && (
            <Button
              label="Clear filters"
              variant="ghost"
              onClick={handleClearFilters}
            />
          )}
        </FilterBar>
      )}
      {checks.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title={newestHref ? "No checks on this page" : "No checks match"}
          description={newestHref
            ? "The checks changed since this page was read; they start again on the newest page."
            : "Try another search or clear the active filters."}
          actions={newestHref ? (
            <Button label="Newest checks" href={newestHref} variant="secondary" />
          ) : onFiltersChange && hasFilters ? (
            <Button
              label="Clear filters"
              variant="secondary"
              onClick={handleClearFilters}
            />
          ) : undefined}
        />
      ) : (
        <RegisterTable
          kind="log"
          aria-label="Checks"
          data={checks}
          idKey="id"
          columns={columns}
          narrowColumns={narrowColumns}
          pagination={footer}
        />
      )}
    </ContentStack>
  );
}
