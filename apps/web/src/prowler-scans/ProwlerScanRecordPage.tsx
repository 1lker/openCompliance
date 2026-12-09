import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { prowlerScanRecordHref } from "../routes/paths";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { ContentStack, Facts, MachineText, Page, TightStack } from "../ui/layout";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { ProwlerExpectedScopeRegion } from "./ProwlerExpectedScopeRegion";
import { ProwlerFindingsRegion } from "./ProwlerFindingsRegion";
import { ProwlerFindingVerificationDrawer } from "./ProwlerFindingVerificationDrawer";
import { ProwlerFrameworkSuggestionsRegion } from "./ProwlerFrameworkSuggestionsRegion";
import {
  accountSourceLabel,
  buildScanRecordSearch,
  parseScanRecordSearch,
  prowlerScansRegisterHref,
  type ProwlerFindingsFilters,
  type ProwlerFindingView,
  type ProwlerScanImportSummary,
  type ProwlerScopeAssessmentView,
} from "./prowlerRecordTransport";
import { ProwlerSourceRegion } from "./ProwlerSourceRegion";
import { useProwlerScanRecord } from "./useProwlerScanRecord";

export type ProwlerScanRecordPageProps = {
  access: WorkspaceAccess;
  scanId: string;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
};

function findingsCountBreakdown(scan: ProwlerScanImportSummary): string {
  const parts: string[] = [
    `${scan.passedCount.toLocaleString("en")} passed`,
    `${scan.failedCount.toLocaleString("en")} failed`,
  ];
  if (scan.mutedCount > 0) {
    parts.push(`${scan.mutedCount.toLocaleString("en")} suppressed`);
  }
  if (scan.insufficientEvidenceCount > 0) {
    parts.push(`${scan.insufficientEvidenceCount.toLocaleString("en")} insufficient`);
  }
  return parts.join(" · ");
}

function ScanRecordFacts({
  scan,
  scopeAssessments,
}: {
  scan: ProwlerScanImportSummary;
  scopeAssessments: readonly ProwlerScopeAssessmentView[];
}) {
  const assessedCount = scopeAssessments.filter((item) => item.assessmentState === "assessed").length;
  const notAssessedCount = scopeAssessments.length - assessedCount;

  return (
    <Facts placement="page" aria-label="Prowler scan key facts">
      <MetadataListItem label="AWS account">
        <TightStack>
          <MachineText>{scan.accountId}</MachineText>
          <Text type="supporting" color="secondary">{accountSourceLabel(scan.accountSource)}</Text>
        </TightStack>
      </MetadataListItem>
      <MetadataListItem label="Prowler version">
        <TightStack>
          <Text>Prowler {scan.scannerVersion}</Text>
          <Text type="supporting" color="secondary">OCSF {scan.ocsfSchemaVersion}</Text>
        </TightStack>
      </MetadataListItem>
      <MetadataListItem label="Observed window">
        {scan.observedFrom === scan.observedAt ? (
          <DateText value={scan.observedAt} withTime />
        ) : (
          <TightStack>
            <Text><DateText value={scan.observedFrom} withTime /></Text>
            <Text type="supporting" color="secondary">
              to <DateText value={scan.observedAt} withTime />
            </Text>
          </TightStack>
        )}
      </MetadataListItem>
      <MetadataListItem label="Findings">
        <TightStack>
          <Text hasTabularNumbers>
            {scan.findingCount.toLocaleString("en")} {scan.findingCount === 1 ? "finding" : "findings"}
          </Text>
          <Text type="supporting" color="secondary">{findingsCountBreakdown(scan)}</Text>
        </TightStack>
      </MetadataListItem>
      {scopeAssessments.length > 0 && (
        <MetadataListItem label="Expected scope">
          <TightStack>
            <Text hasTabularNumbers>
              {assessedCount} of {scopeAssessments.length} assessed
            </Text>
            <Text type="supporting" color="secondary">
              {notAssessedCount > 0
                ? `${notAssessedCount} not assessed`
                : "All expected items assessed"}
            </Text>
          </TightStack>
        </MetadataListItem>
      )}
    </Facts>
  );
}

export function ProwlerScanRecordPage({
  access,
  scanId,
  search,
  onNavigateSearch,
  onAccessChange,
}: ProwlerScanRecordPageProps) {
  const narrow = useIsNarrow();
  const headingRef = useRef<HTMLHeadingElement>(null);
  const route = useMemo(() => parseScanRecordSearch(search), [search]);
  const record = useProwlerScanRecord(access, scanId, onAccessChange);

  const [knownFindings, setKnownFindings] = useState<ReadonlyMap<string, ProwlerFindingView>>(
    () => new Map(),
  );
  const [pageFindings, setPageFindings] = useState<readonly ProwlerFindingView[]>([]);

  useEffect(() => {
    setKnownFindings(new Map());
    setPageFindings([]);
  }, [scanId, access.workspaceId, access.memberId, access.role]);

  const loadedDetail = record.state.kind === "ready" ? record.state.detail : null;
  const loadedScanId = loadedDetail?.import.id ?? null;

  useEffect(() => {
    if (!loadedDetail) {
      setKnownFindings(new Map());
      setPageFindings([]);
    }
  }, [loadedDetail]);

  useRecordTitle(loadedDetail ? loadedDetail.import.fileName : undefined);

  const hasOpenFindingPeekRef = useRef(route.findingId !== null);
  hasOpenFindingPeekRef.current = route.findingId !== null;

  useEffect(() => {
    if (loadedScanId && !hasOpenFindingPeekRef.current) {
      headingRef.current?.focus();
    }
  }, [loadedScanId]);

  const registerHref = prowlerScansRegisterHref(route.from);
  const breadcrumbCurrent = loadedDetail
    ? narrow
      ? `Scan #${loadedDetail.import.id}`
      : loadedDetail.import.fileName
    : scanId
      ? `Scan #${scanId}`
      : "Scan record";

  const breadcrumbs = (
    <Breadcrumbs label="Prowler scan navigation">
      <BreadcrumbItem href={registerHref}>Prowler scans</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{breadcrumbCurrent}</BreadcrumbItem>
    </Breadcrumbs>
  );

  const handleFiltersChange = useCallback(
    (nextFilters: ProwlerFindingsFilters) => {
      onNavigateSearch(
        buildScanRecordSearch(scanId, search, { filters: nextFilters, after: null }),
        { replace: true },
      );
    },
    [onNavigateSearch, scanId, search],
  );

  const handleFilterFindingsFromScope = useCallback(
    (nextFilters: ProwlerFindingsFilters) => {
      handleFiltersChange(nextFilters);
      const heading = document.getElementById("prowler-findings-heading");
      const reducedMotion = typeof window !== "undefined"
        && typeof window.matchMedia === "function"
        && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      heading?.scrollIntoView({ behavior: reducedMotion ? "instant" : "smooth", block: "start" });
      heading?.focus();
    },
    [handleFiltersChange],
  );

  const handleAfterChange = useCallback(
    (nextAfter: string | null) => {
      onNavigateSearch(
        buildScanRecordSearch(scanId, search, { after: nextAfter }),
        { replace: true },
      );
    },
    [onNavigateSearch, scanId, search],
  );

  const handleSelectFinding = useCallback(
    (finding: ProwlerFindingView) => {
      setKnownFindings((prev) => {
        const next = new Map(prev);
        next.set(finding.id, finding);
        return next;
      });
      onNavigateSearch(
        buildScanRecordSearch(scanId, search, { findingId: finding.id }),
        { replace: route.findingId !== null, settled: true },
      );
    },
    [onNavigateSearch, route.findingId, scanId, search],
  );

  const handleStepFinding = useCallback(
    (finding: ProwlerFindingView) => {
      setKnownFindings((prev) => {
        const next = new Map(prev);
        next.set(finding.id, finding);
        return next;
      });
      onNavigateSearch(
        buildScanRecordSearch(scanId, search, { findingId: finding.id }),
        { replace: true, settled: true },
      );
    },
    [onNavigateSearch, scanId, search],
  );

  const handleCloseFinding = useCallback(() => {
    onNavigateSearch(
      buildScanRecordSearch(scanId, search, { findingId: null }),
      { unwindPeek: true, settled: true },
    );
  }, [onNavigateSearch, scanId, search]);

  const handleFindingsLoaded = useCallback((loaded: readonly ProwlerFindingView[]) => {
    setPageFindings((prev) => (
      prev.length === loaded.length && prev.every((item, index) => item === loaded[index])
        ? prev
        : loaded
    ));
    if (loaded.length === 0) return;
    setKnownFindings((prev) => {
      let changed = false;
      for (const item of loaded) {
        if (prev.get(item.id) !== item) {
          changed = true;
          break;
        }
      }
      if (!changed) return prev;
      const next = new Map(prev);
      for (const item of loaded) next.set(item.id, item);
      return next;
    });
  }, []);

  if (record.state.kind === "unauthorized") {
    return (
      <Page type="record" hideHeader id="prowler-scan-record">
        <ContentStack>
          {breadcrumbs}
          <Banner
            status="error"
            role="alert"
            title={<Heading level={2}>Sign-in required</Heading>}
            description="Your session could not be verified for this Prowler scan."
            endContent={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
          />
        </ContentStack>
      </Page>
    );
  }

  if (record.state.kind === "denied") {
    return (
      <Page type="record" hideHeader id="prowler-scan-record">
        <ContentStack>
          {breadcrumbs}
          <Banner
            status="warning"
            role="alert"
            title={<Heading level={2}>Prowler scan unavailable</Heading>}
            description="Your workspace role is not permitted to view imported Prowler scans."
          />
        </ContentStack>
      </Page>
    );
  }

  if (record.state.kind === "not_found") {
    return (
      <Page type="record" hideHeader id="prowler-scan-record">
        <ContentStack>
          {breadcrumbs}
          <EmptyState
            headingLevel={1}
            title="Prowler scan not found"
            description="This scan does not exist in the current workspace or is no longer available."
            actions={<Button label="Back to Prowler scans" variant="secondary" href={registerHref} />}
          />
        </ContentStack>
      </Page>
    );
  }

  if (record.state.kind === "loading") {
    return (
      <Page type="record" hideHeader id="prowler-scan-record">
        <ContentStack>
          {breadcrumbs}
          <PageSkeleton kind="record" label="Loading Prowler scan record" />
        </ContentStack>
      </Page>
    );
  }

  if (record.state.kind === "conflict" || record.state.kind === "error") {
    return (
      <Page type="record" hideHeader id="prowler-scan-record">
        <ContentStack>
          {breadcrumbs}
          <Banner
            status={record.state.kind === "conflict" ? "warning" : "error"}
            role="alert"
            title={<Heading level={2}>Could not load Prowler scan</Heading>}
            description={record.state.message}
            endContent={<Button label="Retry" variant="secondary" onClick={record.retry} />}
          />
        </ContentStack>
      </Page>
    );
  }

  const { detail } = record.state;
  const scan = detail.import;
  const selectedFinding = route.findingId ? (knownFindings.get(route.findingId) ?? null) : null;
  const findingIndex = route.findingId
    ? pageFindings.findIndex((item) => item.id === route.findingId)
    : -1;
  const previousFinding = findingIndex > 0 ? pageFindings[findingIndex - 1] : undefined;
  const nextFinding = findingIndex >= 0 && findingIndex < pageFindings.length - 1
    ? pageFindings[findingIndex + 1]
    : undefined;

  const headerStatus = scan.isLatestByObservationTime
    ? <LifecycleText kind="record" state="active" />
    : <LifecycleText kind="record" state="superseded" />;

  const description = `Imported AWS JSON-OCSF scan for account ${scan.accountId}, covering expected scope, findings, framework suggestions, and the stored source report.`;

  const notice = record.refreshError ? (
    <Banner
      status="warning"
      role="alert"
      title="Could not refresh this Prowler scan"
      description={
        record.refreshError.kind === "conflict" || record.refreshError.kind === "error"
          ? record.refreshError.message
          : "The previously loaded scan record remains visible."
      }
      endContent={<Button label="Retry" variant="secondary" onClick={record.retry} />}
    />
  ) : !scan.isLatestByObservationTime && scan.supersededByScanId ? (
    <Banner
      status="info"
      title="Superseded by a newer scan"
      description="A scan with a later observation window is active for this workspace. Historical findings and scope assessments from this scan remain readable."
      endContent={(
        <Link href={prowlerScanRecordHref(scan.supersededByScanId)} hasUnderline>
          Open newer scan
        </Link>
      )}
    />
  ) : undefined;

  return (
    <Page
      type="record"
      id="prowler-scan-record"
      breadcrumbs={breadcrumbs}
      title={scan.fileName}
      mark={{ kind: "scanner", id: "prowler" }}
      status={headerStatus}
      description={description}
      headingRef={headingRef}
      notice={notice}
      isBusy={record.isFetching}
      facts={<ScanRecordFacts scan={scan} scopeAssessments={detail.scopeAssessments} />}
      overlays={(
        <ProwlerFindingVerificationDrawer
          access={access}
          scanId={scan.id}
          scanFileName={scan.fileName}
          findingId={route.findingId}
          finding={selectedFinding}
          onClose={handleCloseFinding}
          onPrevious={previousFinding ? () => handleStepFinding(previousFinding) : undefined}
          onNext={nextFinding ? () => handleStepFinding(nextFinding) : undefined}
          hasNavigation={findingIndex >= 0 && pageFindings.length > 1}
          onAccessChange={onAccessChange}
        />
      )}
    >
      <ProwlerExpectedScopeRegion
        assessments={detail.scopeAssessments}
        onFilterFindings={handleFilterFindingsFromScope}
      />
      <ProwlerFindingsRegion
        access={access}
        scanId={scan.id}
        scan={scan}
        scopeAssessments={detail.scopeAssessments}
        catalog={record.catalog}
        filters={route.filters}
        after={route.after}
        selectedFindingId={route.findingId}
        currentSearch={search}
        onFiltersChange={handleFiltersChange}
        onAfterChange={handleAfterChange}
        onSelectFinding={handleSelectFinding}
        onFindingsLoaded={handleFindingsLoaded}
        onAccessChange={onAccessChange}
      />
      <ProwlerFrameworkSuggestionsRegion
        access={access}
        scanId={scan.id}
        counts={detail.frameworkSuggestions}
        search={search}
        onNavigateSearch={onNavigateSearch}
        onAccessChange={onAccessChange}
        onDecisionRecorded={record.invalidateDetail}
      />
      <ProwlerSourceRegion
        access={access}
        scan={scan}
        onAccessChange={onAccessChange}
      />
    </Page>
  );
}

export default ProwlerScanRecordPage;
