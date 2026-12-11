import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import type { Ref } from "react";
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
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { Actions, FilterBar, InlineRow, ItemLines, MachineText, Region, RegisterTable } from "../ui/layout";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { CHECK_RESULT_COLUMN_WIDTH, CHECK_RESULT_FORMS, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { checkSubjectText, SELF_REPORTED } from "./CheckSourceFacts";
import {
  EMPTY_EVIDENCE_FILTERS,
  evidencePageSearch,
  hasActiveEvidenceFilters,
  openCheckSearch,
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

  function renderTitleLink(check: CheckSummary, selected: boolean) {
    const href = hrefForViewSearch(openCheckSearch(pageSearch, check));
    const label = check.selfReported
      ? `${check.title} ${check.repository} ${SELF_REPORTED}`
      : `${check.title} ${check.repository}`;
    return (
      <Link
        ref={selected ? selectedLinkRef : undefined}
        href={href}
        aria-label={label}
        weight="semibold"
        aria-current={selected ? "true" : undefined}
        aria-controls="check-detail"
        onClick={(event) => {
          if (!isPlainLinkClick(event)) return;
          event.preventDefault();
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
    {
      key: "status",
      header: "Status",
      width: pixel(CHECK_RESULT_COLUMN_WIDTH),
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
    <Region title="Checks" headingId="checks-heading" isFocusTarget>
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
            value={filters.q}
            onChange={(value) => onFiltersChange({ ...filters, q: value }, { replace: true })}
          />
          <Selector
            label="Result"
            isLabelHidden
            placeholder="All results"
            hasClear
            isOptional
            options={RESULT_OPTIONS}
            value={filters.result}
            onChange={(value) => onFiltersChange({ ...filters, result: isCheckStatus(value) ? value : null })}
          />
          <Selector
            label="Connector"
            isLabelHidden
            placeholder="All connectors"
            hasSearch
            hasClear
            isOptional
            options={CONNECTOR_OPTIONS}
            value={filters.provider}
            onChange={(value) => onFiltersChange({ ...filters, provider: isConnectorProvider(value) ? value : null })}
          />
          {hasFilters && checks.length > 0 && (
            <Button
              label="Clear filters"
              variant="ghost"
              onClick={() => onFiltersChange(EMPTY_EVIDENCE_FILTERS)}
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
            <Link href={newestHref} hasUnderline>Newest checks</Link>
          ) : onFiltersChange && hasFilters ? (
            <Button
              label="Clear filters"
              variant="secondary"
              onClick={() => onFiltersChange(EMPTY_EVIDENCE_FILTERS)}
            />
          ) : undefined}
        />
      ) : (
        <RegisterTable
          kind="log"
          aria-labelledby="checks-heading"
          data={checks}
          idKey="id"
          columns={columns}
          narrowColumns={narrowColumns}
          pagination={footer}
        />
      )}
    </Region>
  );
}
