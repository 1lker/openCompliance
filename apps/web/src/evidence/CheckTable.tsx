import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { Ref } from "react";
import { isCheckStatus, type CheckCursor, type CheckStatus, type CheckSummary } from "../api";
import { hrefForViewSearch } from "../routes/paths";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { Actions, FilterBar, InlineRow, ItemLines, MachineText, Region, RegisterTable } from "../ui/layout";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { CHECK_RESULT_COLUMN_WIDTH, CHECK_RESULT_FORMS, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { checkSubjectText, SELF_REPORTED } from "./CheckSourceFacts";
import { evidencePageSearch, openCheckSearch } from "./route";

const ALL_RESULTS = "all";

const RESULT_OPTIONS: { value: string; label: string }[] = [
  { value: ALL_RESULTS, label: "All results" },
  { value: "failed", label: CHECK_RESULT_FORMS.failed.label },
  { value: "insufficient_evidence", label: CHECK_RESULT_FORMS.insufficient_evidence.label },
  { value: "passed", label: CHECK_RESULT_FORMS.passed.label },
  { value: "not_applicable", label: CHECK_RESULT_FORMS.not_applicable.label },
];

export function CheckTable({
  checks,
  cursor,
  selectedId,
  result = null,
  newestHref,
  olderHref,
  selectedLinkRef,
  onSelect,
  onResultChange,
}: {
  checks: CheckSummary[];
  cursor: CheckCursor | null;
  selectedId: string;
  /** The active result filter from the URL, or null when showing every result. */
  result?: CheckStatus | null;
  /** The first page, shown only while a later page is open. */
  newestHref?: string;
  /** The page after this one, shown only while one exists. */
  olderHref?: string;
  selectedLinkRef: Ref<HTMLAnchorElement>;
  onSelect: (check: CheckSummary) => void;
  onResultChange?: (result: CheckStatus | null) => void;
}) {
  const pageSearch = evidencePageSearch(cursor, result);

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
      {onResultChange && (
        <FilterBar label="Filter checks">
          <Selector
            label="Result"
            options={RESULT_OPTIONS}
            value={result ?? ALL_RESULTS}
            onChange={(value) => onResultChange(isCheckStatus(value) ? value : null)}
          />
          {result !== null && checks.length > 0 && (
            <Button label="Clear filter" variant="ghost" onClick={() => onResultChange(null)} />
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
            : "Choose All results to see every check."}
          actions={newestHref ? (
            <Link href={newestHref} hasUnderline>Newest checks</Link>
          ) : onResultChange && result !== null ? (
            <Button label="Clear filter" variant="secondary" onClick={() => onResultChange(null)} />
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
