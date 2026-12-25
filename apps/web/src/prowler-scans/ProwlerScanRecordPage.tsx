import { Trans, useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { formatInlineCount, translate } from "../i18n/securityOperations";
import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { prowlerScanRecordHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { ContentStack, Facts, MachineText, Page, PageFailure, TightStack } from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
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
import { ProwlerScanOutcome } from "./ProwlerScanOutcome";
import { ProwlerSourceRegion } from "./ProwlerSourceRegion";
import { useProwlerScanRecord } from "./useProwlerScanRecord";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { RecordNotFound } from "../ui/states";
import { ActionLink } from "../ui/layout/ActionLink";

export type ProwlerScanRecordPageProps = {
  access: WorkspaceAccess;
  scanId: string;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
};

function findingsCountBreakdown(scan: ProwlerScanImportSummary): string {
  const parts: string[] = [
    translate("prowler.passedCount", { value: formatNumber(scan.passedCount) }),
    translate("prowler.failedCount", { value: formatNumber(scan.failedCount) }),
  ];
  if (scan.mutedCount > 0) {
    parts.push(translate("prowler.mutedCount", { value: formatNumber(scan.mutedCount) }));
  }
  if (scan.insufficientEvidenceCount > 0) {
    parts.push(translate("prowler.insufficientEvidenceCount", { value: formatNumber(scan.insufficientEvidenceCount) }));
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
  const { t } = useTranslation("security-operations");
  const assessedCount = scopeAssessments.filter((item) => item.assessmentState === "assessed").length;
  const notAssessedCount = scopeAssessments.length - assessedCount;

  return (
    <Facts placement="page" aria-label={t("prowler.record.facts")}>
      <MetadataListItem label={t("prowler.awsAccount")}>
        <TightStack>
          <MachineText>{scan.accountId}</MachineText>
          <Text type="supporting" color="secondary">{accountSourceLabel(scan.accountSource)}</Text>
        </TightStack>
      </MetadataListItem>
      <MetadataListItem label={t("prowler.record.version")}>
        <TightStack>
          <Text>{t("prowler.version", { version: scan.scannerVersion })}</Text>
          <Text type="supporting" color="secondary">{t("prowler.schema", { version: scan.ocsfSchemaVersion })}</Text>
        </TightStack>
      </MetadataListItem>
      <MetadataListItem label={t("prowler.record.window")}>
        {scan.observedFrom === scan.observedAt ? (
          <DateText value={scan.observedAt} withTime />
        ) : (
          <TightStack>
            <Text><DateText value={scan.observedFrom} withTime /></Text>
            <Text type="supporting" color="secondary">
              <Trans ns="security-operations" i18nKey="prowler.record.end" components={{ date: <DateText value={scan.observedAt} withTime /> }} />
            </Text>
          </TightStack>
        )}
      </MetadataListItem>
      <MetadataListItem label={t("prowler.findings")}>
        <TightStack>
          <Text hasTabularNumbers>
            {t("prowler.findingCount", { count: scan.findingCount, value: formatNumber(scan.findingCount) })}
          </Text>
          <Text type="supporting" color="secondary">{findingsCountBreakdown(scan)}</Text>
        </TightStack>
      </MetadataListItem>
      {scopeAssessments.length > 0 && (
        <MetadataListItem label={t("prowler.expectedScope")}>
          <TightStack>
            <Text hasTabularNumbers>
              {t("prowler.assessedCount", {
                assessed: formatInlineCount(assessedCount),
                total: formatInlineCount(scopeAssessments.length),
              })}
            </Text>
            <Text type="supporting" color="secondary">
              {notAssessedCount > 0
                ? t("prowler.record.notAssessedCount", { value: formatInlineCount(notAssessedCount) })
                : t("prowler.record.allAssessed")}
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
  const { t } = useTranslation("security-operations");
  const host = usePageHostContext();
  const headingRef = useRef<HTMLHeadingElement>(null);
  const route = useMemo(() => parseScanRecordSearch(search), [search]);
  const record = useProwlerScanRecord(access, scanId);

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
  const breadcrumbCurrent = loadedDetail ? loadedDetail.import.fileName : t("prowler.record.record");

  const breadcrumbs = (
    <Breadcrumbs label={t("prowler.record.navigation")}>
      <BreadcrumbItem href={registerHref}>{t("prowler.scans")}</BreadcrumbItem>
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
      <Page type="record" id="prowler-scan-record" title={t("prowler.scan")} breadcrumbs={breadcrumbs}>
        <PageUnavailable back={{ href: registerHref, label: t("prowler.record.back") }} />
      </Page>
    );
  }

  if (record.state.kind === "denied") {
    return (
      <Page type="record" id="prowler-scan-record" title={t("prowler.scan")} breadcrumbs={breadcrumbs}>
        <PageFailure
          kind="denied"
          headingLevel={2}
          title={t("prowler.record.unavailable")}
          description={t("prowler.record.denied")}
        />
      </Page>
    );
  }

  if (record.state.kind === "not_found") {
    return (
      <Page type="record" id="prowler-scan-record" title={t("prowler.scan")} breadcrumbs={breadcrumbs}>
        <RecordNotFound title={t("prowler.record.notFound")} back={{ href: registerHref, label: t("prowler.record.back") }} />
      </Page>
    );
  }

  if (record.state.kind === "loading") {
    return (
      <Page type="record" hideHeader id="prowler-scan-record">
        <ContentStack>
          <WayfindingBreadcrumbs
            areaBreadcrumbs={host?.areaBreadcrumbs}
            screenBreadcrumbs={breadcrumbs}
          />
          <PageSkeleton kind="record" label={t("prowler.record.loading")} />
        </ContentStack>
      </Page>
    );
  }

  if (record.state.kind === "conflict" || record.state.kind === "error") {
    return (
      <Page type="record" id="prowler-scan-record" title={t("prowler.scan")} breadcrumbs={breadcrumbs}>
        <PageFailure
          kind={record.state.kind === "conflict" ? "refresh" : "load"}
          headingLevel={2}
          announcement="alert"
          title={t("prowler.record.loadFailed")}
          description={record.state.message}
          onRetry={record.retry}
        />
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

  const notice = record.refreshError ? (
    <PageFailure
      kind="refresh"
      announcement="alert"
      title={t("prowler.record.refreshFailed")}
      description={
        record.refreshError.kind === "conflict" || record.refreshError.kind === "error"
          ? record.refreshError.message
          : t("prowler.record.stale")
      }
      onRetry={record.retry}
    />
  ) : !scan.isLatestByObservationTime && scan.supersededByScanId ? (
    <Banner
      status="info"
      title={t("prowler.record.superseded")}
      description={t("prowler.record.history")}
      endContent={(
        <ActionLink href={prowlerScanRecordHref(scan.supersededByScanId)} label={t("prowler.record.newer")} />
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
      headingRef={headingRef}
      notice={notice}
      isBusy={record.isFetching}
      plainFacts
      leadFacts={[t("prowler.awsAccount"), t("prowler.findings")]}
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
        />
      )}
    >
      <ProwlerScanOutcome scan={scan} scopeAssessments={detail.scopeAssessments} />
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
