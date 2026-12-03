import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ApiError, WorkspaceAccess } from "./api";
import { CheckTimestamp } from "./WorkspaceOverview";
import { CreateFindingForm } from "./external-findings/CreateFindingForm";
import { FindingDetailSheet } from "./external-findings/FindingDetailSheet";
import { FindingsSkeleton } from "./external-findings/FindingsFeedback";
import { FindingsList } from "./external-findings/FindingsList";
import { useExternalFindings } from "./external-findings/useExternalFindings";
import "./external-findings/external-findings.css";

export interface ExternalFindingsProps {
  access: WorkspaceAccess;
  search: string;
  verifyingNavigation?: boolean;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}

/** External Findings workspace view composing scoped assignment, history inspection, and report submission. */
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

  if (verifyingNavigation || vm.listState.kind === "loading") {
    return <FindingsSkeleton />;
  }

  if (vm.listState.kind === "unavailable") {
    return (
      <EmptyState
        title="External findings unavailable"
        description="External findings are not available in your current workspace scope."
        headingLevel={2}
      />
    );
  }

  if (vm.listState.kind === "error") {
    return (
      <Banner
        status="error"
        role="alert"
        title={<Heading level={2}>Could not load external findings</Heading>}
        description="The findings could not be retrieved. Try again."
        endContent={<Button label="Retry" onClick={vm.retryList} />}
      />
    );
  }

  const findings = vm.listState.findings;
  const showStaleBanner = vm.listState.stale
    || (vm.detailState.kind === "ready" && vm.detailState.stale);
  const staleLoadedAt = vm.detailState.kind === "ready" && vm.detailState.stale
    ? vm.detailState.loadedAt
    : vm.listState.loadedAt;

  return (
    <VStack gap={5} className="findings-workspace">
      {showStaleBanner && (
        <Banner
          status="warning"
          role="status"
          title="Findings could not be refreshed"
          description={<>Showing results loaded at <CheckTimestamp value={staleLoadedAt} />.</>}
          endContent={<Button label="Retry" onClick={vm.retryRefresh} />}
        />
      )}

      {vm.statusAnnouncement && (
        <Banner
          status="success"
          role="status"
          title={vm.statusAnnouncement}
          isDismissable
          dismissLabel="Dismiss notification"
          onDismiss={() => vm.setStatusAnnouncement("")}
        />
      )}

      {vm.isOperator && (
        <HStack gap={3} wrap="wrap" justify="between" vAlign="center" className="findings-toolbar">
          <Text as="p" color="secondary">
            Assign scoped external findings to testers and inspect retained report history.
          </Text>
          <Button
            ref={vm.newFindingButtonRef}
            label={vm.createForm.isOpen ? "Close assignment form" : "New finding"}
            variant={vm.createForm.isOpen ? "secondary" : "primary"}
            onClick={() => {
              if (vm.createForm.isOpen) vm.createForm.close();
              else vm.createForm.open();
            }}
          />
        </HStack>
      )}

      {vm.isOperator && vm.createForm.isOpen && (
        <CreateFindingForm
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

      {findings.length === 0 && !vm.activeFindingId ? (
        vm.isOperator ? (
          <EmptyState
            title="No external findings yet"
            description="Assign a scoped finding to an external tester to collect dated reports and retests."
            headingLevel={2}
            actions={!vm.createForm.isOpen ? (
              <Button label="New finding" variant="primary" onClick={vm.createForm.open} />
            ) : undefined}
          />
        ) : (
          <EmptyState
            title="No assigned findings"
            description="External findings assigned to you by a workspace operator will appear here."
            headingLevel={2}
          />
        )
      ) : (
        <div className="findings-layout">
          {findings.length > 0 ? (
            <FindingsList
              findings={findings}
              selectedId={vm.activeFindingId}
              currentMemberId={access.memberId}
              nextAfter={vm.listState.nextAfter}
              loadingMore={vm.loadingMoreFindings}
              loadMoreError={vm.loadMoreFindingsError}
              listHeadingRef={vm.listHeadingRef}
              selectedButtonRef={vm.selectedButtonRef}
              onSelect={vm.selectFinding}
              onLoadMore={() => void vm.loadMoreFindings()}
            />
          ) : (
            <EmptyState
              title="No assigned findings"
              description="No findings appear in the current list."
              headingLevel={2}
              isCompact
            />
          )}

          <FindingDetailSheet
            detailState={vm.detailState}
            isTester={vm.isTester}
            currentMemberId={access.memberId}
            detailHeadingRef={vm.detailHeadingRef}
            loadingOlderReports={vm.loadingOlderReports}
            loadOlderReportsError={vm.loadOlderReportsError}
            reportFormProps={{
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
            }}
            onBackToFindings={vm.backToFindingsFromDetail}
            onBackFromUnavailable={vm.backToFindingsFromUnavailable}
            onRetryDetail={vm.retryDetail}
            onLoadOlderReports={() => void vm.loadOlderReports()}
          />
        </div>
      )}
    </VStack>
  );
}
