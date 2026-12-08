import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import type { ApiError, WorkspaceAccess } from "./api";
import { CreateFindingForm } from "./external-findings/CreateFindingForm";
import { FindingDetailSheet } from "./external-findings/FindingDetailSheet";
import { FindingPeek } from "./external-findings/FindingPeek";
import { FindingsSkeleton } from "./external-findings/FindingsFeedback";
import { FindingsFilterBar, FindingsList } from "./external-findings/FindingsList";
import { buildFindingsRouteSearch, filterFindings } from "./external-findings/helpers";
import { RecordReportDrawer } from "./external-findings/RecordReportDrawer";
import { useExternalFindings } from "./external-findings/useExternalFindings";
import { hrefForViewSearch } from "./routes/paths";
import { Page } from "./ui/layout";
import type { NavigateSearchOptions } from "./workspace-session/useWorkspaceNavigation";
import { CheckTimestamp } from "./WorkspaceOverview";

const FINDINGS_DESCRIPTION = "Findings from external testers, with their reports and retests.";

export interface ExternalFindingsProps {
  access: WorkspaceAccess;
  search: string;
  verifyingNavigation?: boolean;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}

/**
 * External Findings workspace view (DESIGN.md Pattern 1 heavy record):
 * - Full-width register with status column, URL-persisted filters, and Pagination
 * - Peek side panel (`PeekPanel`) opening beside the list with link to the full record page
 * - Full finding record page (`?finding=<id>`) with header strip, tabs, 3-layer report history, and remediation
 * - `New finding` and `Record report` / `Record retest` in `FormDrawer`
 */
export default function ExternalFindings({
  access,
  search,
  verifyingNavigation = false,
  onNavigateSearch,
  onAccessChange,
}: ExternalFindingsProps) {
  const vm = useExternalFindings({
    access,
    search,
    verifyingNavigation,
    onNavigateSearch,
    onAccessChange,
  });

  const reportDrawerProps = {
    isOpen: vm.reportForm.isOpen,
    onOpenChange: vm.reportForm.setOpen,
    isRetest: vm.reportForm.isRetest,
    latestReport: vm.reportForm.latestReport,
    assessedOn: vm.reportForm.assessedOn,
    onAssessedOnChange: vm.reportForm.setAssessedOn,
    fileLimits: vm.reportForm.fileLimits,
    documentMode: vm.reportForm.documentMode,
    onDocumentModeChange: vm.reportForm.setDocumentMode,
    file: vm.reportForm.file,
    onFileChange: vm.reportForm.setFile,
    documentReference: vm.reportForm.documentReference,
    onDocumentReferenceChange: vm.reportForm.setDocumentReference,
    documentDigest: vm.reportForm.documentDigest,
    onDocumentDigestChange: vm.reportForm.setDocumentDigest,
    summary: vm.reportForm.summary,
    onSummaryChange: vm.reportForm.setSummary,
    retestOutcome: vm.reportForm.retestOutcome,
    onRetestOutcomeChange: vm.reportForm.setRetestOutcome,
    submitted: vm.reportForm.submitted,
    busy: vm.reportForm.busy,
    error: vm.reportForm.error,
    validation: vm.reportForm.validation,
    onSubmit: vm.reportForm.submit,
  };

  if (verifyingNavigation) {
    return (
      <Page type="register" description={FINDINGS_DESCRIPTION}>
        <FindingsSkeleton />
      </Page>
    );
  }

  // Full finding record page (`/external-findings?finding=<id>`).
  if (vm.route.findingId !== null) {
    const staleBanner = vm.detailState.kind === "ready" && vm.detailState.stale ? (
      <Banner
        status="warning"
        role="status"
        title="Finding could not be refreshed"
        description={<>Showing results loaded at <CheckTimestamp value={vm.detailState.loadedAt} />.</>}
        endContent={<Button label="Retry" onClick={vm.retryRefresh} />}
      />
    ) : undefined;
    return (
      <FindingDetailSheet
        detailState={vm.detailState}
        activeTab={vm.route.tab}
        access={access}
        isTester={vm.isTester}
        isOperator={vm.isOperator}
        listHref={vm.listHref}
        detailHeadingRef={vm.detailHeadingRef}
        reportPage={vm.reportPage}
        loadingOlderReports={vm.loadingOlderReports}
        loadOlderReportsError={vm.loadOlderReportsError}
        staleBanner={staleBanner}
        overlays={vm.isTester && vm.reportForm.isOpen ? <RecordReportDrawer {...reportDrawerProps} /> : undefined}
        reportFormProps={reportDrawerProps}
        onTabChange={vm.setTab}
        onRetryDetail={vm.retryDetail}
        onReportPageChange={vm.onReportPageChange}
        onAccessChange={onAccessChange}
      />
    );
  }

  if (vm.listState.kind === "loading") {
    return (
      <Page type="register" description={FINDINGS_DESCRIPTION}>
        <FindingsSkeleton />
      </Page>
    );
  }

  if (vm.listState.kind === "unavailable") {
    return (
      <Page type="register" description={FINDINGS_DESCRIPTION}>
        <EmptyState
          title="External findings unavailable"
          description="External findings are not available in your current workspace scope."
          headingLevel={2}
        />
      </Page>
    );
  }

  if (vm.listState.kind === "error") {
    return (
      <Page type="register" description={FINDINGS_DESCRIPTION}>
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load external findings</Heading>}
          description="The findings could not be retrieved. Try again."
          endContent={<Button label="Retry" onClick={vm.retryList} />}
        />
      </Page>
    );
  }

  const findings = vm.listState.findings;
  const showStaleBanner = vm.listState.stale
    || (vm.detailState.kind === "ready" && vm.detailState.stale);
  const staleLoadedAt = vm.detailState.kind === "ready" && vm.detailState.stale
    ? vm.detailState.loadedAt
    : vm.listState.loadedAt;
  const peekSummary = vm.route.peekId ? findings.find((item) => item.id === vm.route.peekId) : undefined;
  const visible = filterFindings(findings, vm.route.q, vm.route.status);
  const peekIndex = vm.route.peekId ? visible.findIndex((item) => item.id === vm.route.peekId) : -1;
  const previousFindingId = peekIndex > 0 ? visible[peekIndex - 1]?.id : undefined;
  const nextFindingId = peekIndex >= 0 && peekIndex < visible.length - 1 ? visible[peekIndex + 1]?.id : undefined;
  const peekRecordHref = (tab: "reports" | "remediation" | "details" = "reports") =>
    vm.route.peekId
      ? hrefForViewSearch(buildFindingsRouteSearch({ ...vm.route, peekId: null, findingId: vm.route.peekId, tab }))
      : vm.listHref;

  const isEmptyRegister = findings.length === 0 && vm.route.after === null;

  const toolbar = !isEmptyRegister ? (
    <FindingsFilterBar
      findings={findings}
      route={vm.route}
      onSearchChange={vm.setSearch}
      onStatusChange={vm.setStatuses}
    />
  ) : undefined;

  const notice = showStaleBanner ? (
    <Banner
      status="warning"
      role="status"
      title="Findings could not be refreshed"
      description={<>Showing results loaded at <CheckTimestamp value={staleLoadedAt} />.</>}
      endContent={<Button label="Retry" onClick={vm.retryRefresh} />}
    />
  ) : undefined;

  const overlays = (
    <>
      {vm.route.peekId !== null && (
        <FindingPeek
          isOpen={!vm.reportForm.isOpen && !vm.createForm.isOpen}
          focusKey={vm.route.peekId}
          summary={peekSummary}
          detailState={vm.detailState}
          isTester={vm.isTester}
          isOperator={vm.isOperator}
          isDemoWorkspace={access.workspaceId === "demo"}
          isRetest={vm.reportForm.isRetest}
          viewer={access}
          fullRecordHref={peekRecordHref("reports")}
          reportsTabHref={peekRecordHref("reports")}
          remediationTabHref={peekRecordHref("remediation")}
          detailsTabHref={peekRecordHref("details")}
          onClose={vm.closePeek}
          onPrevious={previousFindingId ? () => vm.stepPeek(previousFindingId) : undefined}
          onNext={nextFindingId ? () => vm.stepPeek(nextFindingId) : undefined}
          hasNavigation={peekIndex >= 0 && visible.length > 1}
          onRetry={vm.retryDetail}
          onOpenReportDrawer={() => vm.reportForm.setOpen(true)}
        />
      )}

      {vm.isOperator && vm.createForm.isOpen && (
        <CreateFindingForm
          isOpen
          access={access}
          title={vm.createForm.title}
          onTitleChange={vm.createForm.setTitle}
          scope={vm.createForm.scope}
          onScopeChange={vm.createForm.setScope}
          testerId={vm.createForm.testerId}
          onTesterIdChange={vm.createForm.setTesterId}
          onReturnedTesterIdsChange={vm.createForm.setReturnedTesterIds}
          ownerId={vm.createForm.ownerId}
          onOwnerIdChange={vm.createForm.setOwnerId}
          onReturnedOwnerIdsChange={vm.createForm.setReturnedOwnerIds}
          submitted={vm.createForm.submitted}
          busy={vm.createForm.busy}
          error={vm.createForm.error}
          validation={vm.createForm.validation}
          onAuthFailure={(failure) => onAccessChange(failure?.status === 404 ? undefined : failure)}
          onSubmit={vm.createForm.submit}
          onCancel={() => {
            vm.createForm.close();
            window.requestAnimationFrame(() => vm.newFindingButtonRef.current?.focus());
          }}
        />
      )}

      {vm.isTester && vm.reportForm.isOpen && <RecordReportDrawer {...reportDrawerProps} />}
    </>
  );

  return (
    <Page
      type="register"
      description={FINDINGS_DESCRIPTION}
      primaryAction={vm.isOperator ? (
        <Button
          ref={vm.newFindingButtonRef}
          label="New finding"
          variant="primary"
          onClick={vm.createForm.open}
        />
      ) : undefined}
      toolbar={toolbar}
      notice={notice}
      overlays={overlays}
    >
      {isEmptyRegister ? (
        vm.isOperator ? (
          <EmptyState
            title="No external findings yet"
            description="Assign a scoped finding to an external tester to collect dated reports and retests."
            headingLevel={2}
            actions={<Button label="New finding" variant="secondary" onClick={vm.createForm.open} />}
          />
        ) : (
          <EmptyState
            title="No assigned findings"
            description="External findings assigned to you by a workspace operator will appear here."
            headingLevel={2}
          />
        )
      ) : (
        <FindingsList
          findings={findings}
          route={vm.route}
          selectedPeekId={vm.route.peekId}
          viewer={access}
          nextAfter={vm.listState.nextAfter}
          pageNumber={vm.pageNumber}
          getPageHref={vm.getPageHref}
          onClearFilters={vm.clearFilters}
          onOpenPeek={vm.openPeek}
        />
      )}
    </Page>
  );
}
