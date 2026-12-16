import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { formatInlineCount, translate } from "../i18n/securityOperations";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useEffect, useMemo, useRef } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { hrefForViewSearch, prowlerScanRecordHref } from "../routes/paths";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import {
  ContentStack,
  FilterBar,
  InlineFacts,
  InlineRow,
  ItemLines,
  MachineText,
  PageFailure,
  Region,
  RegisterTable,
} from "../ui/layout";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { Pager } from "../ui/states";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  buildScanRecordSearch,
  EMPTY_FINDINGS_FILTERS,
  hasActiveFindingsFilters,
  type ProwlerCatalogResponse,
  type ProwlerEffectiveVerdict,
  type ProwlerFindingsFilters,
  type ProwlerFindingView,
  type ProwlerReportedVerdict,
  type ProwlerScanImportSummary,
  type ProwlerScopeAssessmentView,
} from "./prowlerRecordTransport";
import { useProwlerScanFindings } from "./useProwlerScanFindings";
import { TextLink } from "../ui/layout/TextLink";

export type ProwlerFindingsRegionProps = {
  access: WorkspaceAccess;
  scanId: string;
  scan: ProwlerScanImportSummary;
  scopeAssessments: readonly ProwlerScopeAssessmentView[];
  catalog: ProwlerCatalogResponse | null;
  filters: ProwlerFindingsFilters;
  after: string | null;
  selectedFindingId: string | null;
  currentSearch: string;
  onFiltersChange: (next: ProwlerFindingsFilters) => void;
  onAfterChange: (nextAfter: string | null) => void;
  onSelectFinding: (finding: ProwlerFindingView) => void;
  onFindingsLoaded?: (findings: readonly ProwlerFindingView[]) => void;
  onAccessChange: (error?: ApiError) => void;
};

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

function suppressionSummary(finding: ProwlerFindingView): string | undefined {
  if (!finding.scannerSuppressed) return undefined;
  if (finding.reportedVerdict === "pass") {
    return translate("prowler.finding.suppressedPassed");
  }
  if (finding.reportedVerdict === "insufficient_evidence") {
    return translate("prowler.finding.suppressedManual");
  }
  return finding.exceptionActive
    ? translate("prowler.finding.suppressedException")
    : translate("prowler.finding.suppressedFailed");
}

function sortedUnique(values: Iterable<string>): string[] {
  return [...new Set(values)].filter((value) => value.length > 0).sort((a, b) => a.localeCompare(b));
}

export function ProwlerFindingsRegion({
  access,
  scanId,
  scan,
  scopeAssessments,
  catalog,
  filters,
  after,
  selectedFindingId,
  currentSearch,
  onFiltersChange,
  onAfterChange,
  onSelectFinding,
  onFindingsLoaded,
  onAccessChange,
}: ProwlerFindingsRegionProps) {
  const { t } = useTranslation("security-operations");
  const suppressionOptions: { value: "true" | "false"; label: string }[] = [
    { value: "true", label: t("prowler.finding.suppressed") },
    { value: "false", label: t("prowler.finding.notSuppressed") },
  ];

  const verdictOptions: { value: ProwlerReportedVerdict; label: string }[] = [
    { value: "pass", label: t("prowler.pass") },
    { value: "fail", label: t("prowler.fail") },
    { value: "insufficient_evidence", label: t("prowler.insufficient") },
  ];

  const findingsQuery = useProwlerScanFindings(
    access,
    scanId,
    filters,
    after,
    true,
    onAfterChange,
  );

  // Retain observed check/region/service values for this scan so options remain selectable while filtered.
  const observedRef = useRef<{
    scanId: string;
    checks: Set<string>;
    regions: Set<string>;
    services: Set<string>;
  }>({
    scanId,
    checks: new Set(),
    regions: new Set(),
    services: new Set(),
  });

  if (observedRef.current.scanId !== scanId) {
    observedRef.current = {
      scanId,
      checks: new Set(),
      regions: new Set(),
      services: new Set(),
    };
  }

  const findings = findingsQuery.state.kind === "ready" ? findingsQuery.state.page.findings : [];

  for (const item of findings) {
    observedRef.current.checks.add(item.prowlerCheckId);
    observedRef.current.regions.add(item.region);
    observedRef.current.services.add(item.service);
  }

  useEffect(() => {
    if (!onFindingsLoaded) return;
    onFindingsLoaded(findingsQuery.state.kind === "ready" ? findingsQuery.state.page.findings : []);
  }, [findingsQuery.state, onFindingsLoaded]);

  const checkOptions = useMemo(() => {
    const values = new Set<string>([
      ...scan.expectedChecks,
      ...observedRef.current.checks,
      ...(catalog?.checks.map((entry) => entry.prowlerCheckId) ?? []),
    ]);
    for (const item of scopeAssessments) {
      if (item.itemKind === "check") values.add(item.itemKey);
      if (item.itemKind === "check_region") {
        const at = item.itemKey.indexOf("@");
        if (at > 0) values.add(item.itemKey.slice(0, at));
      }
    }
    if (filters.checkId) values.add(filters.checkId);
    return sortedUnique(values).map((value) => ({ value, label: value }));
  }, [catalog, filters.checkId, findings, scan.expectedChecks, scopeAssessments]);

  const regionOptions = useMemo(() => {
    const values = new Set<string>([
      ...scan.expectedRegions,
      ...observedRef.current.regions,
    ]);
    for (const item of scopeAssessments) {
      if (item.itemKind === "region") values.add(item.itemKey);
      if (item.itemKind === "check_region") {
        const at = item.itemKey.indexOf("@");
        if (at > 0 && at < item.itemKey.length - 1) values.add(item.itemKey.slice(at + 1));
      }
    }
    if (filters.region) values.add(filters.region);
    return sortedUnique(values).map((value) => ({ value, label: value }));
  }, [filters.region, findings, scan.expectedRegions, scopeAssessments]);

  const serviceOptions = useMemo(() => {
    const values = new Set<string>([
      ...scan.expectedServices,
      ...observedRef.current.services,
      ...(catalog?.services ?? []),
    ]);
    for (const item of scopeAssessments) {
      if (item.itemKind === "service") values.add(item.itemKey);
    }
    if (filters.service) values.add(filters.service);
    return sortedUnique(values).map((value) => ({ value, label: value }));
  }, [catalog, filters.service, findings, scan.expectedServices, scopeAssessments]);

  const controlOptions = useMemo(() => {
    const byId = new Map<string, string>();
    for (const check of catalog?.checks ?? []) {
      for (const control of check.matchedControls) {
        if (!byId.has(control.controlId)) {
          byId.set(control.controlId, control.title);
        }
      }
    }
    if (filters.controlId && !byId.has(filters.controlId)) {
      byId.set(filters.controlId, t("prowler.finding.control", { id: filters.controlId }));
    }
    return [...byId.entries()]
      .sort((a, b) => a[1].localeCompare(b[1]))
      .map(([value, label]) => ({ value, label }));
  }, [catalog, filters.controlId, t]);

  const filtered = hasActiveFindingsFilters(filters);

  const findingPeekHref = (findingId: string) =>
    hrefForViewSearch(buildScanRecordSearch(scanId, currentSearch, { findingId }));

  const columns: TableColumn<ProwlerFindingView>[] = useMemo(
    () => [
      {
        key: "finding",
        header: t("prowler.finding.finding"),
        width: proportional(3, { minWidth: 0 }),
        renderCell: (row) => (
          <ItemLines
            lead={(
              <Link
                href={findingPeekHref(row.id)}
                aria-current={selectedFindingId === row.id ? "true" : undefined}
                onClick={(event) => {
                  if (!isPlainLinkClick(event)) return;
                  event.preventDefault();
                  onSelectFinding(row);
                }}
              >
                {row.checkTitle}
              </Link>
            )}
            supporting={(
              <InlineFacts
                items={[
                  <MachineText key="check" type="supporting" color="secondary">
                    <BreakAtSeparators value={row.prowlerCheckId} />
                  </MachineText>,
                  row.service,
                  row.region,
                ]}
              />
            )}
            body={(
              <MachineText type="supporting" color="secondary">
                <BreakAtSeparators value={row.resourceId} />
              </MachineText>
            )}
          />
        ),
      },
      {
        key: "verdict",
        header: t("prowler.verdict"),
        width: proportional(1.9, { minWidth: 0 }),
        renderCell: (row) => (
          <ItemLines
            lead={renderEffectiveVerdict(row.effectiveVerdict)}
            supporting={suppressionSummary(row)}
          />
        ),
      },
      {
        key: "observed",
        header: t("prowler.observed"),
        width: proportional(1.5, { minWidth: 0 }),
        renderCell: (row) => (
          <ItemLines
            lead={<DateText value={row.observedAt} withTime />}
            supporting={
              row.superseded
                ? row.supersededByScanId
                  ? (
                    <TextLink
                      href={prowlerScanRecordHref(row.supersededByScanId)}
                    >
                      {t("prowler.finding.superseded")}
                    </TextLink>
                  )
                  : t("prowler.finding.superseded")
                : row.catalogRuleId
                  ? (
                    <MachineText type="supporting" color="secondary">
                      <BreakAtSeparators value={row.catalogRuleId} />
                    </MachineText>
                  )
                  : undefined
            }
          />
        ),
      },
      {
        key: "verification",
        header: <VisuallyHidden>{t("prowler.actions")}</VisuallyHidden>,
        align: "end",
        width: pixel(116),
        renderCell: (row) => (
          <Button
            label={t("prowler.finding.verify")}
            variant="ghost"
            onClick={() => onSelectFinding(row)}
          />
        ),
      },
    ],
    [currentSearch, onSelectFinding, scanId, selectedFindingId, t],
  );

  const narrowColumns: TableColumn<ProwlerFindingView>[] = useMemo(
    () => [
      {
        key: "summary",
        header: t("prowler.findings"),
        renderCell: (row) => (
          <ItemLines
            lead={(
              <Link
                href={findingPeekHref(row.id)}
                aria-current={selectedFindingId === row.id ? "true" : undefined}
                onClick={(event) => {
                  if (!isPlainLinkClick(event)) return;
                  event.preventDefault();
                  onSelectFinding(row);
                }}
              >
                {row.checkTitle}
              </Link>
            )}
            supporting={(
              <InlineFacts
                items={[
                  <MachineText key="check" type="supporting" color="secondary">
                    <BreakAtSeparators value={row.prowlerCheckId} />
                  </MachineText>,
                  row.service,
                  row.region,
                  <DateText key="date" value={row.observedAt} withTime />,
                ]}
              />
            )}
            body={(
              <InlineRow justify="between" vAlign="start" fill="start" wrap="nowrap">
                <ItemLines
                  lead={(
                    <InlineRow>
                      {renderEffectiveVerdict(row.effectiveVerdict)}
                      {row.superseded && (
                        row.supersededByScanId ? (
                          <TextLink
                            href={prowlerScanRecordHref(row.supersededByScanId)}
                          >
                            {t("prowler.finding.superseded")}
                          </TextLink>
                        ) : (
                          <LifecycleText kind="record" state="superseded" />
                        )
                      )}
                    </InlineRow>
                  )}
                  supporting={suppressionSummary(row)}
                />
                <Button
                  label={t("prowler.finding.verify")}
                  variant="ghost"
                  onClick={() => onSelectFinding(row)}
                />
              </InlineRow>
            )}
          />
        ),
      },
    ],
    [currentSearch, onSelectFinding, scanId, selectedFindingId, t],
  );

  const countText = findingsQuery.state.kind === "ready"
    ? [
      t("prowler.findingCount", { count: findings.length, value: formatInlineCount(findings.length) }),
      findingsQuery.pageNumber > 1 ? t("prowler.finding.page", { value: formatInlineCount(findingsQuery.pageNumber) }) : undefined,
      filtered ? t("prowler.finding.filtered") : undefined,
    ]
      .filter(Boolean)
      .join(" · ")
    : undefined;

  const showPagination = findingsQuery.state.kind === "ready"
    && (findingsQuery.pageNumber > 1 || findingsQuery.hasMore);

  const pagination = showPagination ? (
    <Pager
      page={findingsQuery.pageNumber}
      pageSize={REGISTER_PAGE_SIZE}
      itemCount={findings.length}
      hasMore={findingsQuery.hasMore}
      isDisabled={findingsQuery.isFetching}
      label={t("prowler.finding.pagination")}
      onChange={findingsQuery.goToPage}
    />
  ) : undefined;

  const meta = t("prowler.finding.count", { count: scan.findingCount, value: formatNumber(scan.findingCount) });

  return (
    <Region
      title={t("prowler.findings")}
      headingId="prowler-findings-heading"
      isFocusTarget
      meta={meta}
      description={t("prowler.finding.description")}
      aria-busy={findingsQuery.isFetching || undefined}
    >
      <ContentStack>
        <FilterBar
          label={t("prowler.finding.filter")}
          count={countText}
          endContent={filtered ? (
            <Button
              label={t("prowler.clearFilters")}
              variant="ghost"
              icon={<Icon icon="close" />}
              onClick={() => onFiltersChange(EMPTY_FINDINGS_FILTERS)}
            />
          ) : undefined}
        >
          <Selector
            label={t("prowler.prowlerCheck")}
            isLabelHidden
            placeholder={t("prowler.finding.anyCheck")}
            hasSearch
            hasClear
            value={filters.checkId}
            options={checkOptions}
            onChange={(value) => onFiltersChange({ ...filters, checkId: value ?? null })}
          />
          <Selector
            label={t("prowler.finding.region")}
            isLabelHidden
            placeholder={t("prowler.finding.anyRegion")}
            hasSearch
            hasClear
            value={filters.region}
            options={regionOptions}
            onChange={(value) => onFiltersChange({ ...filters, region: value ?? null })}
          />
          <Selector
            label={t("prowler.finding.service")}
            isLabelHidden
            placeholder={t("prowler.finding.anyService")}
            hasSearch
            hasClear
            value={filters.service}
            options={serviceOptions}
            onChange={(value) => onFiltersChange({ ...filters, service: value ?? null })}
          />
          <Selector
            label={t("prowler.reported")}
            isLabelHidden
            placeholder={t("prowler.finding.anyVerdict")}
            hasClear
            value={filters.verdict}
            options={verdictOptions}
            onChange={(value) =>
              onFiltersChange({ ...filters, verdict: (value as ProwlerReportedVerdict | null) ?? null })
            }
          />
          <Selector
            label={t("prowler.finding.suppression")}
            isLabelHidden
            placeholder={t("prowler.finding.anySuppression")}
            hasClear
            value={filters.suppressed === null ? null : String(filters.suppressed)}
            options={suppressionOptions}
            onChange={(value) =>
              onFiltersChange({
                ...filters,
                suppressed: value === "true" ? true : value === "false" ? false : null,
              })
            }
          />
          <Selector
            label={t("prowler.control")}
            isLabelHidden
            placeholder={t("prowler.finding.anyControl")}
            hasSearch
            hasClear
            value={filters.controlId}
            options={controlOptions}
            onChange={(value) => onFiltersChange({ ...filters, controlId: value ?? null })}
          />
        </FilterBar>

        {findingsQuery.refreshError && (
          <PageFailure
            kind="refresh"
            announcement="alert"
            title={t("prowler.finding.refreshFailed")}
            description={
              findingsQuery.refreshError.kind === "error"
              || findingsQuery.refreshError.kind === "conflict"
              || findingsQuery.refreshError.kind === "not_found"
                ? findingsQuery.refreshError.message
                : t("prowler.finding.stale")
            }
            onRetry={findingsQuery.retry}
          />
        )}

        {findingsQuery.state.kind === "loading" && (
          <RegionSkeleton label={t("prowler.finding.loading")} rows={4} />
        )}

        {(findingsQuery.state.kind === "error"
          || findingsQuery.state.kind === "conflict"
          || findingsQuery.state.kind === "not_found") && (
          <PageFailure
            kind={findingsQuery.state.kind === "conflict" ? "refresh" : "load"}
            announcement="alert"
            title={
              findingsQuery.state.kind === "not_found"
                ? t("prowler.finding.notFound")
                : t("prowler.finding.loadFailed")
            }
            description={findingsQuery.state.message}
            onRetry={findingsQuery.retry}
            action={filtered && findingsQuery.state.kind === "not_found" ? (
              <Button
                label={t("prowler.clearFilters")}
                variant="secondary"
                onClick={() => onFiltersChange(EMPTY_FINDINGS_FILTERS)}
              />
            ) : undefined}
          />
        )}

        {findingsQuery.state.kind === "denied" && (
          <PageFailure
            kind="denied"
            title={t("prowler.finding.unavailable")}
            description={t("prowler.finding.denied")}
          />
        )}

        {findingsQuery.state.kind === "unauthorized" && (
          <PageFailure
            kind="denied"
            title={t("prowler.finding.unavailable")}
            description={t("prowler.accessChanged")}
            action={<Button label={t("prowler.recheckAccess")} variant="secondary" onClick={() => onAccessChange()} />}
          />
        )}

        {findingsQuery.state.kind === "ready" && (
          findings.length === 0 ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title={filtered ? t("prowler.finding.noMatches") : t("prowler.finding.empty")}
              description={
                filtered
                  ? t("prowler.finding.clearHint")
                  : t("prowler.finding.none")
              }
              actions={
                filtered ? (
                  <Button
                    label={t("prowler.clearFilters")}
                    variant="secondary"
                    onClick={() => onFiltersChange(EMPTY_FINDINGS_FILTERS)}
                  />
                ) : undefined
              }
            />
          ) : (
            <RegisterTable<ProwlerFindingView>
              kind="records"
              aria-labelledby="prowler-findings-heading"
              aria-busy={findingsQuery.isFetching || undefined}
              data={findings}
              columns={columns}
              narrowColumns={narrowColumns}
              idKey="id"
              pagination={pagination}
            />
          )
        )}
      </ContentStack>
    </Region>
  );
}
