import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { Ref } from "react";
import { isCheckStatus, type CheckStatus, type CheckSummary } from "../api";
import { Actions, FilterBar, InlineRow, MachineText, Region, RegisterTable, TableRowButton, TightStack } from "../ui/layout";
import { CHECK_RESULT_COLUMN_WIDTH, CHECK_RESULT_FORMS, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { checkSubjectText, SELF_REPORTED } from "./CheckSourceFacts";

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
  selectedId,
  result = null,
  newestHref,
  olderHref,
  selectedButtonRef,
  onSelect,
  onResultChange,
}: {
  checks: CheckSummary[];
  selectedId: string;
  /** The active result filter from the URL, or null when showing every result. */
  result?: CheckStatus | null;
  /** The first page, shown only while a later page is open. */
  newestHref?: string;
  /** The page after this one, shown only while one exists. */
  olderHref?: string;
  selectedButtonRef: Ref<HTMLButtonElement>;
  onSelect: (check: CheckSummary) => void;
  onResultChange?: (result: CheckStatus | null) => void;
}) {
  const columns: TableColumn<CheckSummary>[] = [
    {
      key: "title",
      header: "Check",
      width: proportional(1, { minWidth: 112 }),
      renderCell: (check) => {
        const selected = check.id === selectedId;
        const isGitHubRepo = !check.selfReported && (!check.provider || check.provider === "github");
        return (
          <TableRowButton
            selected={selected}
            aria-controls="check-detail"
            label={check.selfReported ? `${check.title} ${check.repository} ${SELF_REPORTED}` : `${check.title} ${check.repository}`}
            buttonRef={selected ? selectedButtonRef : undefined}
            onClick={() => onSelect(check)}
          >
            <TightStack as="span">
              <Text
                type="label"
                weight="semibold"
                color={selected ? "accent" : "primary"}
                display="block"
              >
                {check.title}
              </Text>
              {" "}
              {isGitHubRepo ? (
                <MachineText
                  as="span"
                  type="supporting"
                  color={selected ? "primary" : "secondary"}
                >
                  {checkSubjectText(check)}
                </MachineText>
              ) : (
                <Text
                  as="span"
                  type="supporting"
                  color={selected ? "primary" : "secondary"}
                  display="block"
                >
                  {checkSubjectText(check)}
                </Text>
              )}
            </TightStack>
          </TableRowButton>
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
    <Region title="Checks" headingId="checks-heading">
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
          hasHover={false}
          aria-labelledby="checks-heading"
          data={checks}
          idKey="id"
          columns={columns}
          pagination={footer}
        />
      )}
    </Region>
  );
}
