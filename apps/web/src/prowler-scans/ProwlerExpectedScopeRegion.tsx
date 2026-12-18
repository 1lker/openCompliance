import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/securityOperations";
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
  FilterFooter,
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

export type ProwlerExpectedScopeRegionProps = {
  assessments: readonly ProwlerScopeAssessmentView[];
  onFilterFindings: (filters: ProwlerFindingsFilters) => void;
};

function renderScopeVerdict(item: ProwlerScopeAssessmentView) {
  if (item.assessmentState === "not_assessed" || item.effectiveVerdict === null) {
    return <Text color="secondary">{translate("prowler.scope.noVerdict")}</Text>;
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
  if (item.passedCount > 0) parts.push(translate("prowler.passedCount", { value: formatInlineCount(item.passedCount) }));
  if (item.failedCount > 0) parts.push(translate("prowler.failedCount", { value: formatInlineCount(item.failedCount) }));
  if (item.mutedCount > 0) parts.push(translate("prowler.mutedCount", { value: formatInlineCount(item.mutedCount) }));
  if (item.exceptedCount > 0) parts.push(translate("prowler.exceptedCount", { value: formatInlineCount(item.exceptedCount) }));
  if (item.insufficientEvidenceCount > 0) parts.push(translate("prowler.insufficientEvidenceCount", { value: formatInlineCount(item.insufficientEvidenceCount) }));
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
  const { t } = useTranslation("security-operations");
  const dimensionOptions: { value: ProwlerScopeItemKind; label: string }[] = [
    { value: "check", label: t("prowler.scope.checks") },
    { value: "region", label: t("prowler.scope.regions") },
    { value: "service", label: t("prowler.scope.services") },
    { value: "check_region", label: t("prowler.checkRegion") },
  ];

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
      ? t("prowler.scope.partial", {
        assessed: formatInlineCount(assessedCount),
        total: formatInlineCount(assessments.length),
        missing: formatInlineCount(notAssessedCount),
      })
      : t("prowler.assessedCount", {
        assessed: formatInlineCount(assessedCount),
        total: formatInlineCount(assessments.length),
      })
    : undefined;

  const hasLocalFilter = stateFilter !== "all" || kindFilter !== null;

  const columns: TableColumn<ProwlerScopeAssessmentView>[] = useMemo(
    () => [
      {
        key: "item",
        header: t("prowler.scope.item"),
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
        header: t("prowler.scope.coverage"),
        width: proportional(1.3, { minWidth: 0 }),
        renderCell: (row) =>
          row.assessmentState === "not_assessed"
            ? <CoverageText coverage="not_assessed" />
            : <CoverageText coverage="assessed" />,
      },
      {
        key: "verdict",
        header: t("prowler.verdict"),
        width: proportional(1.4, { minWidth: 0 }),
        renderCell: (row) => renderScopeVerdict(row),
      },
      {
        key: "findings",
        header: t("prowler.findings"),
        width: proportional(1.1, { minWidth: 0 }),
        renderCell: (row) =>
          row.assessmentState === "not_assessed" ? (
            <Text color="secondary" hasTabularNumbers>{t("prowler.findingCount", { count: 0, value: formatInlineCount(0) })}</Text>
          ) : (
            <ItemLines
              lead={(
                <Text hasTabularNumbers>
                  {t("prowler.findingCount", { count: row.findingCount, value: formatInlineCount(row.findingCount) })}
                </Text>
              )}
              supporting={findingsBreakdown(row)}
            />
          ),
      },
      {
        key: "action",
        header: <VisuallyHidden>{t("prowler.actions")}</VisuallyHidden>,
        align: "end",
        width: pixel(168),
        renderCell: (row) =>
          row.assessmentState === "assessed" ? (
            <Button
              label={t("prowler.viewFindings")}
              variant="ghost"
              onClick={() => onFilterFindings(filtersForScopeItem(row))}
            />
          ) : null,
      },
    ],
    [onFilterFindings, t],
  );

  const narrowColumns: TableColumn<ProwlerScopeAssessmentView>[] = useMemo(
    () => [
      {
        key: "summary",
        header: t("prowler.expectedScope"),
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
                  t("prowler.findingCount", { count: row.findingCount, value: formatInlineCount(row.findingCount) }),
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
                    label={t("prowler.viewFindings")}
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
    [onFilterFindings, t],
  );

  const countText = t("prowler.scope.visible", {
    count: assessments.length,
    visible: formatInlineCount(visibleRows.length),
    value: formatInlineCount(assessments.length),
  });

  return (
    <Region
      title={t("prowler.expectedScope")}
      headingId="prowler-expected-scope-heading"
      meta={meta}
      description={t("prowler.scope.description")}
    >
      {assessments.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title={t("prowler.scope.empty")}
          description={t("prowler.scope.setup")}
        />
      ) : (
        <ContentStack>
          <FilterBar
            label={t("prowler.scope.filter")}
            count={countText}
            extraFilters={stateFilter !== "all" ? [{
              key: "state", facet: t("prowler.scope.state"),
              value: stateFilter === "assessed" ? t("prowler.scope.assessed") : t("prowler.scope.notAssessed"),
              clear: () => setStateFilter("all"),
            }] : undefined}
            endContent={hasLocalFilter && visibleRows.length === assessments.length ? (
              <Button
                label={t("prowler.clearFilters")}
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
              label={t("prowler.scope.state")}
              value={stateFilter}
              onChange={(value) => setStateFilter(value as ScopeStateFilter)}
            >
              <SegmentedControlItem value="all" label={t("prowler.scope.all")} />
              <SegmentedControlItem value="not_assessed" label={t("prowler.scope.notAssessed")} />
              <SegmentedControlItem value="assessed" label={t("prowler.scope.assessed")} />
            </SegmentedControl>
            <Selector
              label={t("prowler.scope.dimension")}
              isLabelHidden
              placeholder={t("prowler.scope.anyDimension")}
              hasClear
              value={kindFilter}
              options={dimensionOptions}
              onChange={(value) => setKindFilter((value as ProwlerScopeItemKind | null) ?? null)}
            />
          </FilterBar>

          {visibleRows.length === 0 ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title={t("prowler.scope.noMatches")}
              description={t("prowler.scope.clearHint")}
              actions={(
                <Button
                  label={t("prowler.clearFilters")}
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
          <FilterFooter total={assessments.length} matching={visibleRows.length}
            onClear={visibleRows.length ? () => { setStateFilter("all"); setKindFilter(null); } : undefined} />
        </ContentStack>
      )}
    </Region>
  );
}
