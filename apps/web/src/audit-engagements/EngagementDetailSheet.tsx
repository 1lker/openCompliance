import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, type RefCallback, type RefObject } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useMemberPeople } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import EngagementGitHubWindow from "./EngagementGitHubWindow";
import { EngagementAccessState, EngagementPeriodState } from "./EngagementStates";
import { EngagementFeedbackSection } from "./EngagementFeedbackSection";
import { FollowUpThreadPanel } from "./FollowUpThreadPanel";
import { focusNarrowHeading, formatSelectionLabel, selectionKey, selectionMatches } from "./helpers";
import { PinnedEvidencePanel } from "./PinnedEvidencePanel";
import PinnedDocumentVersions from "./PinnedDocumentVersions";
import PinnedManualEvidence from "./PinnedManualEvidence";
import PinnedProwlerEvidence from "./PinnedProwlerEvidence";
import PinnedStatement from "./PinnedStatement";
import { ReviewerFeedbackForms } from "./ReviewerFeedbackForms";
import type { AuditSelection, FeedbackSelection, ManualFeedbackTarget } from "./types";
import { useEngagementDetail } from "./useEngagementDetail";
import { useEngagementFeedbackLedger } from "./useEngagementFeedback";
import { personInSentence } from "../program-scope/ScopeRecords";

export function EngagementDetailSheet({
  access,
  engagementId,
  requestedItem,
  requestedFollowUpId,
  detailRefreshNonce,
  focusHeadingOnLoad,
  onHeadingFocused,
  onSelectItem,
  onSelectSample,
  selectedEvidenceHeadingRef,
  onOpenFollowUp,
  onCloseFollowUp,
  onRevoked,
  onBackToList,
  onEngagementMissing,
  onAuthFailure,
  headingRef,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  requestedItem?: AuditSelection | "invalid";
  requestedFollowUpId?: string;
  detailRefreshNonce: number;
  focusHeadingOnLoad: boolean;
  onHeadingFocused: () => void;
  onSelectItem: (selection?: AuditSelection) => void;
  onSelectSample: (selection: AuditSelection) => void;
  selectedEvidenceHeadingRef: RefCallback<HTMLHeadingElement>;
  onOpenFollowUp: (followUpId: string) => void;
  onCloseFollowUp: () => void;
  onRevoked: () => void;
  onBackToList: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
  headingRef: RefObject<HTMLHeadingElement | null>;
}) {
  const {
    detail,
    detailLoadedAt,
    detailLoading,
    detailError,
    detailStale,
    detailMissing,
    activeSelection,
    isInvalidItem,
    checkEvidence,
    reportEvidence,
    evidenceLoading,
    evidenceError,
    revokeOpen,
    setRevokeOpen,
    revokeBusy,
    revokeError,
    exportBusy,
    exportError,
    refreshDetail,
    retryEvidence,
    confirmRevoke,
    handleExportHandoff,
  } = useEngagementDetail({
    access,
    engagementId,
    requestedItem,
    detailRefreshNonce,
    onRevoked,
    onEngagementMissing,
    onAuthFailure,
  });

  const people = useMemberPeople(access.memberId);
  const manualInspector = useRef<((target: ManualFeedbackTarget) => void) | null>(null);
  function inspectFeedbackTarget(target: FeedbackSelection) {
    if (target.kind === "manual_evidence") manualInspector.current?.(target);
    else onSelectItem(target);
  }
  const hasFeedbackTargets = Boolean(detail?.selections.length || detail?.manualEvidenceSelections?.length);
  const {
    entries: feedbackEntries,
    nextBefore: feedbackNextBefore,
    loading: feedbackLoading,
    loadingMore: feedbackLoadingMore,
    error: feedbackError,
    refreshNonce: feedbackRefresh,
    refreshLedger,
    loadOlderFeedback,
  } = useEngagementFeedbackLedger({
    access,
    engagementId,
    enabled: hasFeedbackTargets,
    onEngagementMissing: refreshDetail,
    onAuthFailure,
  });

  useEffect(() => {
    if (!focusHeadingOnLoad || detailLoading || !detail) return;
    window.requestAnimationFrame(() => focusNarrowHeading(headingRef.current));
    onHeadingFocused();
  }, [detail, detailLoading, focusHeadingOnLoad, headingRef, onHeadingFocused]);

  if (detailLoading && !detail) {
    return (
      <VStack gap={4} className="engagements-detail-sheet">
        <Spinner label="Loading engagement details" />
      </VStack>
    );
  }

  if (detailMissing) {
    return (
      <VStack gap={4} className="engagements-detail-sheet">
        <EmptyState
          title="Engagement unavailable"
          description="This engagement could not be found or is no longer active in your scope."
          headingLevel={2}
          actions={<Button label="Back to engagements" variant="secondary" onClick={onBackToList} />}
        />
      </VStack>
    );
  }

  if (detailError && !detail) {
    return (
      <VStack gap={4} className="engagements-detail-sheet">
        <Banner
          status="error"
          role="alert"
          title={detailError}
          endContent={<Button label="Retry" onClick={refreshDetail} />}
        />
      </VStack>
    );
  }

  if (!detail) return null;

  const { engagement, selections } = detail;
  const revoked = Boolean(engagement.revokedAt);
  const canReadPinned = access.role === "operator" || (access.role === "reviewer" && !revoked && access.memberId === engagement.reviewerMemberId);
  const manualSelections = canReadPinned ? detail.manualEvidenceSelections ?? [] : [];
  const prowlerEvidence = canReadPinned ? detail.prowlerEvidence ?? [] : [];
  const pinnedStatement = canReadPinned ? detail.applicabilityStatement : undefined;
  const documentVersions = canReadPinned ? detail.documentVersions ?? [] : [];

  return (
    <VStack
      as="article"
      id="engagement-detail"
      aria-labelledby="selected-engagement"
      gap={5}
      className="engagements-detail-sheet"
    >
      <VStack as="header" gap={2}>
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          <Heading level={2} id="selected-engagement" tabIndex={-1} ref={headingRef}>
            {engagement.title}
          </Heading>
          <HStack gap={2} wrap="wrap">
            <Button
              label="Export handoff"
              variant="secondary"
              size="sm"
              className="engagements-touch-action"
              isLoading={exportBusy}
              onClick={() => void handleExportHandoff()}
            />
            {access.role === "operator" && !revoked && (
              <Button
                label="Revoke engagement"
                variant="destructive"
                size="sm"
                className="engagements-touch-action"
                onClick={() => setRevokeOpen(true)}
              />
            )}
          </HStack>
        </HStack>

        <HStack gap={2} wrap="wrap" vAlign="center">
          <EngagementAccessState revoked={revoked} />
          <EngagementPeriodState state={engagement.periodState} />
        </HStack>

        <Button
          label="Back to engagements"
          variant="ghost"
          icon={<Icon icon="chevronLeft" />}
          className="engagements-back-button"
          onClick={onBackToList}
        />
      </VStack>

      {detailStale && detailLoadedAt && (
        <Banner
          status="warning"
          role="status"
          title="Engagement details could not be refreshed"
          description={<>Showing data loaded at <DateText value={detailLoadedAt} withTime />.</>}
          endContent={<Button label="Retry" onClick={refreshDetail} />}
        />
      )}

      {revokeError && <Banner status="error" role="alert" title={revokeError} />}
      {exportError && <Banner status="error" role="alert" title={exportError} />}

      {revoked && access.role === "operator" && (
        <Banner
          status="warning"
          title="Engagement revoked"
          description="Assigned reviewer access has been revoked. You retain read-only inspection of pinned evidence and feedback history."
        />
      )}

      <div className="evidence-metadata-panel">
        <MetadataList label={{ position: "top" }} orientation="horizontal">
          <MetadataListItem label="Period (UTC)">
            <Text hasTabularNumbers>
              <DateText value={engagement.periodFrom} /> (inclusive) to{" "}
              <DateText value={engagement.periodUntil} /> (exclusive)
            </Text>
          </MetadataListItem>
          <MetadataListItem label="Reviewer">
            {people(engagement.reviewer ?? engagement.reviewerMemberId)}
          </MetadataListItem>
          <MetadataListItem label="Created by">
            {people(engagement.createdBy ?? engagement.createdByMemberId)}
          </MetadataListItem>
          <MetadataListItem label="Created">
            <DateText value={engagement.createdAt} withTime />
          </MetadataListItem>
          {engagement.revokedAt && (
            <MetadataListItem label="Revoked">
              <DateText value={engagement.revokedAt} withTime />
            </MetadataListItem>
          )}
          {engagement.revokedByMemberId && (
            <MetadataListItem label="Revoked by">
              {people(engagement.revokedBy ?? engagement.revokedByMemberId)}
            </MetadataListItem>
          )}
        </MetadataList>
      </div>

      <Divider />

      {((!pinnedStatement && !detail.githubWindowSample) || selections.length > 0 || manualSelections.length > 0 || prowlerEvidence.length > 0 || documentVersions.length > 0) && <VStack as="section" gap={3} aria-labelledby="selected-evidence-heading">
        <Heading level={3} id="selected-evidence-heading" ref={selectedEvidenceHeadingRef} tabIndex={-1}>
          Selected evidence ({selections.length + manualSelections.length + prowlerEvidence.length + documentVersions.length})
        </Heading>
        {selections.length > 0 && (
          <div className="engagements-selection-list">
            {selections.map((selection) => {
              const key = selectionKey(selection);
              const selected = activeSelection ? selectionMatches(activeSelection, selection) : false;
              const detailText = selection.kind === "check"
                ? selection.evidenceRevisionDigest
                : `${selection.findingId}/${selection.reportId}`;
              return (
                <Button
                  key={key}
                  aria-current={selected ? "true" : undefined}
                  label={`${formatSelectionLabel(selection)} ${detailText}`}
                  variant={selected ? "secondary" : "ghost"}
                  width="100%"
                  className="engagements-selection-button"
                  onClick={() => onSelectItem(selection)}
                >
                  <Text type="label" weight="semibold">{formatSelectionLabel(selection)}</Text>
                </Button>
              );
            })}
          </div>
        )}

        {(selections.length > 0 || isInvalidItem || (!manualSelections.length && !prowlerEvidence.length && !documentVersions.length)) && <PinnedEvidencePanel
          selection={activeSelection}
          checkEvidence={checkEvidence}
          reportEvidence={reportEvidence}
          loading={evidenceLoading}
          error={evidenceError || undefined}
          currentMemberId={access.memberId}
          onRetry={retryEvidence}
          onClearInvalid={() => onSelectItem(undefined)}
          isInvalidItem={isInvalidItem}
        />}

        {access.role === "reviewer" && !revoked && activeSelection && !isInvalidItem && (
          <ReviewerFeedbackForms
            access={access}
            engagementId={engagement.id}
            selection={activeSelection}
            onCommitted={refreshLedger}
            onEngagementMissing={refreshDetail}
            onAuthFailure={onAuthFailure}
          />
        )}
        {manualSelections.length > 0 && (
          <PinnedManualEvidence
            key={`manual:${engagement.id}`}
            inspectorRef={manualInspector}
            access={access}
            engagementId={engagement.id}
            selections={manualSelections}
            onAuthFailure={onAuthFailure}
            onEngagementMissing={refreshDetail}
          />
        )}
        {prowlerEvidence.length > 0 && (
          <PinnedProwlerEvidence items={prowlerEvidence} />
        )}
        {documentVersions.length > 0 && (
          <PinnedDocumentVersions
            key={`documents:${engagement.id}`}
            access={access}
            engagementId={engagement.id}
            revoked={revoked}
            items={documentVersions}
            onChanged={refreshDetail}
            onAuthFailure={onAuthFailure}
          />
        )}
      </VStack>}

      {pinnedStatement && (
        <PinnedStatement
          key={`statement:${engagement.id}:${pinnedStatement.id}`}
          access={access}
          engagementId={engagement.id}
          statement={pinnedStatement}
          onAuthFailure={onAuthFailure}
          onEngagementMissing={refreshDetail}
        />
      )}

      {canReadPinned && (access.role === "operator" || detail.githubWindowSample) && (
        <EngagementGitHubWindow key={engagement.id} access={access} detail={detail}
          onSelectSample={onSelectSample} onAuthFailure={onAuthFailure} onRefresh={refreshDetail} />
      )}

      {selections.length > 0 && <Divider />}

      {requestedFollowUpId && hasFeedbackTargets && (
        <FollowUpThreadPanel
          access={access}
          engagement={engagement}
          followUpId={requestedFollowUpId}
          refreshNonce={feedbackRefresh}
          onClose={onCloseFollowUp}
          onInspectSelection={inspectFeedbackTarget}
          onFeedbackCommitted={refreshLedger}
          onEngagementMissing={refreshDetail}
          onAuthFailure={onAuthFailure}
        />
      )}

      {hasFeedbackTargets && <EngagementFeedbackSection
        entries={feedbackEntries}
        nextBefore={feedbackNextBefore}
        loading={feedbackLoading}
        loadingMore={feedbackLoadingMore}
        error={feedbackError}
        onRetry={refreshLedger}
        onLoadOlder={() => void loadOlderFeedback()}
        onInspectSelection={inspectFeedbackTarget}
        onOpenFollowUp={onOpenFollowUp}
      />}

      <AlertDialog
        isOpen={revokeOpen}
        onOpenChange={setRevokeOpen}
        title="Revoke engagement access?"
        description={`Assigned reviewer ${personInSentence(engagement.reviewer ?? engagement.reviewerMemberId)} will immediately lose access to this engagement and its pinned evidence. You will retain read-only access to the engagement and feedback history.`}
        actionLabel="Revoke engagement"
        actionVariant="destructive"
        isActionLoading={revokeBusy}
        onAction={() => void confirmRevoke()}
      />
    </VStack>
  );
}
