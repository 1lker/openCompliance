import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { useEffect, useMemo, useRef } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { hrefForViewSearch, prowlerScanRecordHref } from "../routes/paths";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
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
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { StatusMark } from "../ui/status/StatusMark";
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

const VERDICT_OPTIONS: { value: ProwlerReportedVerdict; label: string }[] = [
  { value: "pass", label: "Passed" },
  { value: "fail", label: "Failed" },
  { value: "insufficient_evidence", label: "Insufficient evidence" },
];

const SUPPRESSION_OPTIONS: { value: "true" | "false"; label: string }[] = [
  { value: "true", label: "Suppressed by scanner" },
  { value: "false", label: "Not suppressed" },
];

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
      return <StatusMark form="done" label="Excepted" />;
  }
}

function suppressionSummary(finding: ProwlerFindingView): string | undefined {
  if (!finding.scannerSuppressed) return undefined;
  if (finding.reportedVerdict === "pass") {
    return "Suppressed in Prowler · underlying check passed";
  }
  if (finding.reportedVerdict === "insufficient_evidence") {
    return "Suppressed in Prowler · manual verification required";
  }
  return finding.exceptionActive
    ? "Suppressed in Prowler · exception active"
    : "Suppressed in Prowler (counts as failed)";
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
  const findingsQuery = useProwlerScanFindings(
    access,
    scanId,
    filters,
    after,
    true,
    onAfterChange,
    onAccessChange,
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
      byId.set(filters.controlId, `Control #${filters.controlId}`);
    }
    return [...byId.entries()]
      .sort((a, b) => a[1].localeCompare(b[1]))
      .map(([value, label]) => ({ value, label }));
  }, [catalog, filters.controlId]);

  const filtered = hasActiveFindingsFilters(filters);

  const findingPeekHref = (findingId: string) =>
    hrefForViewSearch(buildScanRecordSearch(scanId, currentSearch, { findingId }));

  const columns: TableColumn<ProwlerFindingView>[] = useMemo(
    () => [
      {
        key: "finding",
        header: "Finding",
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
        header: "Verdict",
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
        header: "Observed",
        width: proportional(1.5, { minWidth: 0 }),
        renderCell: (row) => (
          <ItemLines
            lead={<DateText value={row.observedAt} withTime />}
            supporting={
              row.superseded
                ? row.supersededByScanId
                  ? (
                    <Link
                      href={prowlerScanRecordHref(row.supersededByScanId)}
                      hasUnderline
                    >
                      Superseded
                    </Link>
                  )
                  : "Superseded"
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
        header: "",
        align: "end",
        width: pixel(116),
        renderCell: (row) => (
          <Button
            label="Verify"
            variant="ghost"
            onClick={() => onSelectFinding(row)}
          />
        ),
      },
    ],
    [currentSearch, onSelectFinding, scanId, selectedFindingId],
  );

  const narrowColumns: TableColumn<ProwlerFindingView>[] = useMemo(
    () => [
      {
        key: "summary",
        header: "Findings",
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
                          <Link
                            href={prowlerScanRecordHref(row.supersededByScanId)}
                            hasUnderline
                          >
                            Superseded
                          </Link>
                        ) : (
                          <LifecycleText kind="record" state="superseded" />
                        )
                      )}
                    </InlineRow>
                  )}
                  supporting={suppressionSummary(row)}
                />
                <Button
                  label="Verify"
                  variant="ghost"
                  onClick={() => onSelectFinding(row)}
                />
              </InlineRow>
            )}
          />
        ),
      },
    ],
    [currentSearch, onSelectFinding, scanId, selectedFindingId],
  );

  const countText = findingsQuery.state.kind === "ready"
    ? [
      `Showing ${findings.length} ${findings.length === 1 ? "finding" : "findings"}`,
      findingsQuery.pageNumber > 1 ? `page ${findingsQuery.pageNumber}` : undefined,
      filtered ? "filtered" : undefined,
    ]
      .filter(Boolean)
      .join(" · ")
    : undefined;

  const showPagination = findingsQuery.state.kind === "ready"
    && (findingsQuery.pageNumber > 1 || findingsQuery.hasMore);

  const pagination = showPagination ? (
    <Pagination
      variant="none"
      page={findingsQuery.pageNumber}
      hasMore={findingsQuery.hasMore}
      isDisabled={findingsQuery.isFetching}
      label="Findings pagination"
      onChange={findingsQuery.goToPage}
    />
  ) : undefined;

  const meta = `${scan.findingCount.toLocaleString("en")} ${scan.findingCount === 1 ? "finding" : "findings"} in scan`;

  return (
    <Region
      title="Findings"
      headingId="prowler-findings-heading"
      isFocusTarget
      meta={meta}
      description="Individual findings recorded from this scan, enriched with live check-exception and supersession status. Open any finding to inspect or download its offline verification receipt."
      aria-busy={findingsQuery.isFetching || undefined}
    >
      <ContentStack>
        <FilterBar
          label="Filter findings"
          count={countText}
          endContent={filtered ? (
            <Button
              label="Clear filters"
              variant="ghost"
              onClick={() => onFiltersChange(EMPTY_FINDINGS_FILTERS)}
            />
          ) : undefined}
        >
          <Selector
            label="Prowler check"
            isLabelHidden
            placeholder="Any check"
            hasSearch
            hasClear
            value={filters.checkId}
            options={checkOptions}
            onChange={(value) => onFiltersChange({ ...filters, checkId: value ?? null })}
          />
          <Selector
            label="AWS region"
            isLabelHidden
            placeholder="Any region"
            hasSearch
            hasClear
            value={filters.region}
            options={regionOptions}
            onChange={(value) => onFiltersChange({ ...filters, region: value ?? null })}
          />
          <Selector
            label="AWS service"
            isLabelHidden
            placeholder="Any service"
            hasSearch
            hasClear
            value={filters.service}
            options={serviceOptions}
            onChange={(value) => onFiltersChange({ ...filters, service: value ?? null })}
          />
          <Selector
            label="Reported verdict"
            isLabelHidden
            placeholder="Any verdict"
            hasClear
            value={filters.verdict}
            options={VERDICT_OPTIONS}
            onChange={(value) =>
              onFiltersChange({ ...filters, verdict: (value as ProwlerReportedVerdict | null) ?? null })
            }
          />
          <Selector
            label="Scanner suppression"
            isLabelHidden
            placeholder="Any suppression"
            hasClear
            value={filters.suppressed === null ? null : String(filters.suppressed)}
            options={SUPPRESSION_OPTIONS}
            onChange={(value) =>
              onFiltersChange({
                ...filters,
                suppressed: value === "true" ? true : value === "false" ? false : null,
              })
            }
          />
          <Selector
            label="Control"
            isLabelHidden
            placeholder="Any control"
            hasSearch
            hasClear
            value={filters.controlId}
            options={controlOptions}
            onChange={(value) => onFiltersChange({ ...filters, controlId: value ?? null })}
          />
        </FilterBar>

        {findingsQuery.refreshError && (
          <Banner
            status="warning"
            role="alert"
            title="Could not refresh findings"
            description={
              findingsQuery.refreshError.kind === "error"
              || findingsQuery.refreshError.kind === "conflict"
              || findingsQuery.refreshError.kind === "not_found"
                ? findingsQuery.refreshError.message
                : "Refresh failed. The previous page remains visible."
            }
            endContent={
              <Button label="Retry" variant="secondary" onClick={findingsQuery.retry} />
            }
          />
        )}

        {findingsQuery.state.kind === "loading" && (
          <RegionSkeleton label="Loading scan findings" rows={4} />
        )}

        {(findingsQuery.state.kind === "error"
          || findingsQuery.state.kind === "conflict"
          || findingsQuery.state.kind === "not_found") && (
          <Banner
            status={findingsQuery.state.kind === "conflict" ? "warning" : "error"}
            role="alert"
            title={
              findingsQuery.state.kind === "not_found"
                ? "Findings not found"
                : "Could not load findings"
            }
            description={findingsQuery.state.message}
            endContent={(
              <InlineRow>
                {filtered && findingsQuery.state.kind === "not_found" && (
                  <Button
                    label="Clear filters"
                    variant="ghost"
                    onClick={() => onFiltersChange(EMPTY_FINDINGS_FILTERS)}
                  />
                )}
                <Button label="Retry" variant="secondary" onClick={findingsQuery.retry} />
              </InlineRow>
            )}
          />
        )}

        {findingsQuery.state.kind === "denied" && (
          <Banner
            status="warning"
            role="alert"
            title="Findings unavailable"
            description="Your role is not permitted to view findings for this Prowler scan."
          />
        )}

        {findingsQuery.state.kind === "unauthorized" && (
          <Banner
            status="error"
            role="alert"
            title="Sign-in required"
            description="Your session could not be verified to view findings for this scan."
            endContent={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
          />
        )}

        {findingsQuery.state.kind === "ready" && (
          findings.length === 0 ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title={filtered ? "No findings match these filters" : "No findings recorded in this scan"}
              description={
                filtered
                  ? "Clear one or more filters to see the rest of the findings from this scan."
                  : "This scan did not produce any findings to display."
              }
              actions={
                filtered ? (
                  <Button
                    label="Clear filters"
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
