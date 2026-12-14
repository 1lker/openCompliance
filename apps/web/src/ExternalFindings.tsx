import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import type { ApiError, WorkspaceAccess } from "./api";
import { useState } from "react";
import { CreateFindingForm } from "./external-findings/CreateFindingForm";
import { EditFindingDrawer } from "./external-findings/EditFindingDrawer";
import { FindingDetailSheet } from "./external-findings/FindingDetailSheet";
import { FindingPeek } from "./external-findings/FindingPeek";
import { FindingsSkeleton } from "./external-findings/FindingsFeedback";
import { FindingsFilterBar, FindingsList } from "./external-findings/FindingsList";
import { buildFindingsRouteSearch, UNFILTERED_FINDINGS_KEY } from "./external-findings/helpers";
import { RecordReportDrawer } from "./external-findings/RecordReportDrawer";
import { useExternalFindings } from "./external-findings/useExternalFindings";
import { useFindingRemediation } from "./external-findings/useFindingRemediation";
import { hrefForViewSearch } from "./routes/paths";
import { Page, PageFailure } from "./ui/layout";
import { PageHostProvider } from "./ui/layout/PageHostContext";
import { OverlayPresence } from "./ui/overlay/OverlayPresence";
import { auditsListTabs } from "./audits/AuditsShell";
import type { NavigateSearchOptions } from "./workspace-session/useWorkspaceNavigation";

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
  const shownDetails = vm.detailState.kind === "ready" && vm.detailState.details.id === vm.activeFindingId
    ? vm.detailState
    : null;
  const remediation = useFindingRemediation({
    access,
    details: shownDetails?.details ?? null,
    latestReport: shownDetails?.latestReport,
    onAccessChange,
  });
  const [editingId, setEditingId] = useState<string | null>(null);
  const canEdit = vm.isOperator && access.workspaceId !== "demo";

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
      <Page type="register">
        <FindingsSkeleton />
      </Page>
    );
  }

  // Full finding record page (`/external-findings?finding=<id>`).
  if (vm.route.findingId !== null) {
    const staleBanner = vm.detailState.kind === "ready" && vm.detailState.stale ? (
      <PageFailure
        kind="refresh"
        title="Finding could not be refreshed"
        loadedAt={vm.detailState.loadedAt}
        onRetry={vm.retryRefresh}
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
        overlays={(
          <>
            <OverlayPresence value={vm.isTester && vm.reportForm.isOpen}>
              <RecordReportDrawer {...reportDrawerProps} />
            </OverlayPresence>
            <OverlayPresence value={canEdit && shownDetails && editingId === shownDetails.details.id ? shownDetails.details : null}>
              {(finding) => (
                <EditFindingDrawer
                  access={access}
                  finding={finding}
                  onClose={() => setEditingId(null)}
                  onSaved={vm.applyEditedFinding}
                  onStale={vm.refreshDetail}
                  onAccessChange={onAccessChange}
                />
              )}
            </OverlayPresence>
            {remediation.overlays}
          </>
        )}
        reportFormProps={reportDrawerProps}
        remediation={remediation}
        onEdit={canEdit && shownDetails ? () => setEditingId(shownDetails.details.id) : undefined}
        onTabChange={vm.setTab}
        onRetryDetail={vm.retryDetail}
        onReportPageChange={vm.onReportPageChange}
      />
    );
  }

  if (vm.listState.kind === "loading") {
    return (
      <Page type="register">
        <FindingsSkeleton />
      </Page>
    );
  }

  if (vm.listState.kind === "unavailable") {
    return (
      <Page type="register">
        <PageFailure
          kind="denied"
          headingLevel={2}
          title="External findings unavailable"
          action={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }

  if (vm.listState.kind === "error") {
    return (
      <Page type="register">
        <PageFailure
          kind="load"
          headingLevel={2}
          title="Could not load external findings"
          description="The findings could not be retrieved. Try again."
          onRetry={vm.retryList}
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
  const peekIndex = vm.route.peekId ? findings.findIndex((item) => item.id === vm.route.peekId) : -1;
  const previousFindingId = peekIndex > 0 ? findings[peekIndex - 1]?.id : undefined;
  const nextFindingId = peekIndex >= 0 && peekIndex < findings.length - 1 ? findings[peekIndex + 1]?.id : undefined;
  const peekRecordHref = vm.route.peekId
    ? hrefForViewSearch(buildFindingsRouteSearch({ ...vm.route, peekId: null, findingId: vm.route.peekId, tab: "reports" }))
    : vm.listHref;

  const hasFilters = vm.route.q.trim().length > 0 || vm.route.status.length > 0;
  const isEmptyRegister = !hasFilters
    && vm.route.after === null
    && findings.length === 0
    && vm.listState.loadedFilterKey === UNFILTERED_FINDINGS_KEY
    && vm.listState.loadedAfter === null
    && (vm.listState.total === null || vm.listState.total === 0);

  const toolbar = !isEmptyRegister ? (
    <FindingsFilterBar
      pageCount={findings.length}
      total={vm.listState.total}
      pageNumber={vm.pageNumber}
      hasMore={vm.listState.nextAfter !== null}
      route={vm.route}
      onSearchChange={vm.setSearch}
      onStatusChange={vm.setStatuses}
    />
  ) : undefined;

  const notice = showStaleBanner ? (
    <PageFailure
      kind="refresh"
      title="Findings could not be refreshed"
      loadedAt={staleLoadedAt}
      onRetry={vm.retryRefresh}
    />
  ) : undefined;

  const overlays = (
    <>
      <OverlayPresence value={vm.route.peekId}>
        {(peekId) => (
          <FindingPeek
            isOpen={!vm.reportForm.isOpen && !vm.createForm.isOpen && !remediation.hasOpenOverlay}
            focusKey={peekId}
            summary={peekSummary}
            detailState={vm.detailState}
            isTester={vm.isTester}
            isRetest={vm.reportForm.isRetest}
            viewer={access}
            fullRecordHref={peekRecordHref}
            onClose={vm.closePeek}
            onPrevious={previousFindingId ? () => vm.stepPeek(previousFindingId) : undefined}
            onNext={nextFindingId ? () => vm.stepPeek(nextFindingId) : undefined}
            hasNavigation={peekIndex >= 0 && findings.length > 1}
            onRetry={vm.retryDetail}
            onOpenReportDrawer={() => vm.reportForm.setOpen(true)}
            remediation={remediation}
          />
        )}
      </OverlayPresence>

      {vm.route.peekId && remediation.overlays}

      <OverlayPresence value={vm.isOperator && vm.createForm.isOpen}>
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
      </OverlayPresence>

      <OverlayPresence value={vm.isTester && vm.reportForm.isOpen}>
        <RecordReportDrawer {...reportDrawerProps} />
      </OverlayPresence>
    </>
  );

  return (
    <PageHostProvider areaTabs={auditsListTabs(access, "findings", toolbar)}>
      <Page
        type="register"
        primaryAction={vm.isOperator ? (
          <Button
            ref={vm.newFindingButtonRef}
            label="New finding"
            variant="primary"
            onClick={vm.createForm.open}
          />
        ) : undefined}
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
            busy={vm.listFetching}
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
    </PageHostProvider>
  );
}
