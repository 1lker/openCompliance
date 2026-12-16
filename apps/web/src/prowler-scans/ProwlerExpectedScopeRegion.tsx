import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useMemo, useState } from "react";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import {
  ContentStack,
  FilterBar,
  InlineFacts,
  InlineRow,
  ItemLines,
  MachineText,
  Region,
  RegisterTable,
} from "../ui/layout";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { CoverageText } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  EMPTY_FINDINGS_FILTERS,
  scopeItemKindLabel,
  type ProwlerEffectiveVerdict,
  type ProwlerFindingsFilters,
  type ProwlerScopeAssessmentView,
  type ProwlerScopeItemKind,
} from "./prowlerRecordTransport";

type ScopeStateFilter = "all" | "not_assessed" | "assessed";

const DIMENSION_OPTIONS: { value: ProwlerScopeItemKind; label: string }[] = [
  { value: "check", label: "Checks" },
  { value: "region", label: "Regions" },
  { value: "service", label: "Services" },
  { value: "check_region", label: "Check × region" },
];

export type ProwlerExpectedScopeRegionProps = {
  assessments: readonly ProwlerScopeAssessmentView[];
  onFilterFindings: (filters: ProwlerFindingsFilters) => void;
};

function renderScopeVerdict(item: ProwlerScopeAssessmentView) {
  if (item.assessmentState === "not_assessed" || item.effectiveVerdict === null) {
    return <Text color="secondary">No verdict</Text>;
  }
  return renderEffectiveVerdict(item.effectiveVerdict);
}

function renderEffectiveVerdict(verdict: ProwlerEffectiveVerdict) {
  switch (verdict) {
    case "passed":
      return <CheckResultBadge result="passed" />;
    case "failed":
      return <CheckResultBadge result="failed" />;
    case "insufficient_evidence":
      return <CheckResultBadge result="insufficient_evidence" />;
    case "excepted":
      return <LifecycleText kind="prowler_verdict" state="excepted" />;
  }
}

function findingsBreakdown(item: ProwlerScopeAssessmentView): string | undefined {
  const parts: string[] = [];
  if (item.passedCount > 0) parts.push(`${item.passedCount} passed`);
  if (item.failedCount > 0) parts.push(`${item.failedCount} failed`);
  if (item.mutedCount > 0) parts.push(`${item.mutedCount} suppressed`);
  if (item.exceptedCount > 0) parts.push(`${item.exceptedCount} excepted`);
  if (item.insufficientEvidenceCount > 0) parts.push(`${item.insufficientEvidenceCount} insufficient`);
  return parts.length > 0 ? parts.join(" · ") : undefined;
}

function filtersForScopeItem(item: ProwlerScopeAssessmentView): ProwlerFindingsFilters {
  switch (item.itemKind) {
    case "check":
      return { ...EMPTY_FINDINGS_FILTERS, checkId: item.itemKey };
    case "region":
      return { ...EMPTY_FINDINGS_FILTERS, region: item.itemKey };
    case "service":
      return { ...EMPTY_FINDINGS_FILTERS, service: item.itemKey };
    case "check_region": {
      const separator = item.itemKey.indexOf("@");
      if (separator > 0 && separator < item.itemKey.length - 1) {
        return {
          ...EMPTY_FINDINGS_FILTERS,
          checkId: item.itemKey.slice(0, separator),
          region: item.itemKey.slice(separator + 1),
        };
      }
      return { ...EMPTY_FINDINGS_FILTERS, checkId: item.itemKey };
    }
  }
}

export function ProwlerExpectedScopeRegion({
  assessments,
  onFilterFindings,
}: ProwlerExpectedScopeRegionProps) {
  const [stateFilter, setStateFilter] = useState<ScopeStateFilter>("all");
  const [kindFilter, setKindFilter] = useState<ProwlerScopeItemKind | null>(null);

  const assessedCount = useMemo(
    () => assessments.filter((item) => item.assessmentState === "assessed").length,
    [assessments],
  );
  const notAssessedCount = assessments.length - assessedCount;

  const visibleRows = useMemo(
    () =>
      assessments.filter((item) => {
        if (stateFilter !== "all" && item.assessmentState !== stateFilter) return false;
        if (kindFilter !== null && item.itemKind !== kindFilter) return false;
        return true;
      }),
    [assessments, stateFilter, kindFilter],
  );

  const meta = assessments.length > 0
    ? notAssessedCount > 0
      ? `${assessedCount} of ${assessments.length} assessed · ${notAssessedCount} not assessed`
      : `${assessedCount} of ${assessments.length} assessed`
    : undefined;

  const hasLocalFilter = stateFilter !== "all" || kindFilter !== null;

  const columns: TableColumn<ProwlerScopeAssessmentView>[] = useMemo(
    () => [
      {
        key: "item",
        header: "Scope item",
        width: proportional(2.4, { minWidth: 0 }),
        renderCell: (row) => (
          <ItemLines
            lead={(
              <MachineText>
                <BreakAtSeparators value={row.itemKey} />
              </MachineText>
            )}
            supporting={
              row.catalogRuleId
                ? (
                  <InlineFacts
                    items={[
                      scopeItemKindLabel(row.itemKind),
                      <BreakAtSeparators key="rule" value={row.catalogRuleId} />,
                    ]}
                  />
                )
                : scopeItemKindLabel(row.itemKind)
            }
          />
        ),
      },
      {
        key: "coverage",
        header: "Coverage",
        width: proportional(1.3, { minWidth: 0 }),
        renderCell: (row) =>
          row.assessmentState === "not_assessed"
            ? <CoverageText coverage="not_assessed" />
            : <CoverageText coverage="assessed" />,
      },
      {
        key: "verdict",
        header: "Verdict",
        width: proportional(1.4, { minWidth: 0 }),
        renderCell: (row) => renderScopeVerdict(row),
      },
      {
        key: "findings",
        header: "Findings",
        width: proportional(1.1, { minWidth: 0 }),
        renderCell: (row) =>
          row.assessmentState === "not_assessed" ? (
            <Text color="secondary" hasTabularNumbers>0 findings</Text>
          ) : (
            <ItemLines
              lead={(
                <Text hasTabularNumbers>
                  {row.findingCount} {row.findingCount === 1 ? "finding" : "findings"}
                </Text>
              )}
              supporting={findingsBreakdown(row)}
            />
          ),
      },
      {
        key: "action",
        header: <VisuallyHidden>Actions</VisuallyHidden>,
        align: "end",
        width: pixel(168),
        renderCell: (row) =>
          row.assessmentState === "assessed" ? (
            <Button
              label="View findings"
              variant="ghost"
              onClick={() => onFilterFindings(filtersForScopeItem(row))}
            />
          ) : null,
      },
    ],
    [onFilterFindings],
  );

  const narrowColumns: TableColumn<ProwlerScopeAssessmentView>[] = useMemo(
    () => [
      {
        key: "summary",
        header: "Expected scope",
        renderCell: (row) => (
          <ItemLines
            lead={(
              <MachineText>
                <BreakAtSeparators value={row.itemKey} />
              </MachineText>
            )}
            supporting={(
              <InlineFacts
                items={[
                  scopeItemKindLabel(row.itemKind),
                  row.catalogRuleId ? <BreakAtSeparators key="rule" value={row.catalogRuleId} /> : undefined,
                  `${row.findingCount} ${row.findingCount === 1 ? "finding" : "findings"}`,
                ]}
              />
            )}
            body={(
              <InlineRow justify="between">
                <InlineRow>
                  {row.assessmentState === "not_assessed"
                    ? <CoverageText coverage="not_assessed" />
                    : <CoverageText coverage="assessed" />}
                  {renderScopeVerdict(row)}
                </InlineRow>
                {row.assessmentState === "assessed" && (
                  <Button
                    label="View findings"
                    variant="ghost"
                    onClick={() => onFilterFindings(filtersForScopeItem(row))}
                  />
                )}
              </InlineRow>
            )}
          />
        ),
      },
    ],
    [onFilterFindings],
  );

  const countText = `${visibleRows.length} of ${assessments.length} ${assessments.length === 1 ? "item" : "items"}`;

  return (
    <Region
      title="Expected scope"
      headingId="prowler-expected-scope-heading"
      meta={meta}
      description="Expected checks, regions, services, and regional check pairs evaluated against this scan. Items without observed findings stay not assessed and never count as passing."
    >
      {assessments.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title="No expected scope was configured for this scan"
          description="Set expected checks, AWS regions, or services in Prowler import settings to flag unscanned scope on future imports."
        />
      ) : (
        <ContentStack>
          <FilterBar
            label="Filter expected scope"
            count={countText}
            endContent={hasLocalFilter ? (
              <Button
                label="Clear filters"
                variant="ghost"
                icon={<Icon icon="close" />}
                onClick={() => {
                  setStateFilter("all");
                  setKindFilter(null);
                }}
              />
            ) : undefined}
          >
            <SegmentedControl
              label="Scope coverage state"
              value={stateFilter}
              onChange={(value) => setStateFilter(value as ScopeStateFilter)}
            >
              <SegmentedControlItem value="all" label="All" />
              <SegmentedControlItem value="not_assessed" label="Not assessed" />
              <SegmentedControlItem value="assessed" label="Assessed" />
            </SegmentedControl>
            <Selector
              label="Scope dimension"
              isLabelHidden
              placeholder="Any dimension"
              hasClear
              value={kindFilter}
              options={DIMENSION_OPTIONS}
              onChange={(value) => setKindFilter((value as ProwlerScopeItemKind | null) ?? null)}
            />
          </FilterBar>

          {visibleRows.length === 0 ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title="No scope items match these filters"
              description="Clear the coverage or dimension filter to view every expected scope item for this scan."
              actions={(
                <Button
                  label="Clear filters"
                  variant="secondary"
                  onClick={() => {
                    setStateFilter("all");
                    setKindFilter(null);
                  }}
                />
              )}
            />
          ) : (
            <RegisterTable<ProwlerScopeAssessmentView>
              kind="records"
              aria-labelledby="prowler-expected-scope-heading"
              data={visibleRows}
              columns={columns}
              narrowColumns={narrowColumns}
              idKey={(row) => `${row.itemKind}:${row.itemKey}`}
            />
          )}
        </ContentStack>
      )}
    </Region>
  );
}
