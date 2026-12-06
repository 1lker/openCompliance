import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useQueryClient } from "@tanstack/react-query";
import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type RefCallback, type RefObject } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { SELF_REPORTED } from "../evidence/CheckSourceFacts";
import { setupChecklistKeys } from "../home/setupChecklist";
import { governanceKeys, useEveryGovernanceRecord } from "../internal-audits/queries";
import { nonconformityHref } from "../internal-audits/route";
import { listNonconformities } from "../internal-audits/transport";
import { myWorkKeys } from "../my-work/queries";
import { memberInSentence } from "../people/personRecord";
import { SIGNED_IN_PERSON_LABEL, useMemberPeople } from "../people/useMemberPeople";
import { Person, type PersonRecord } from "../ui/Person";
import { DateText } from "../ui/DateText";
import { isOpenEnded } from "../ui/format";
import { useIsNarrow } from "../my-work/useIsNarrow";
import EngagementGitHubWindow from "./EngagementGitHubWindow";
import OneTimeCodeDialog from "../members/OneTimeCodeDialog";
import type { OneTimeCode } from "../members/transport";
import { EngagementCommandDialogs, type EngagementDialog } from "./EngagementCommandDialogs";
import { EngagementLifecycleState, EngagementPeriodState } from "./EngagementStates";
import { EngagementTeamSection } from "./EngagementTeamSection";
import InviteReviewerDrawer from "./InviteReviewerDrawer";
import { useEngagementTeam } from "./useEngagementTeam";
import { EngagementFeedbackSection } from "./EngagementFeedbackSection";
import ExceptionToNonconformityDrawer from "./ExceptionToNonconformityDrawer";
import { FollowUpThreadPanel } from "./FollowUpThreadPanel";
import { focusNarrowHeading, formatSelectionLabel, pinnedSelectionLabel, selectionKey, selectionMatches, selectionTitles } from "./helpers";
import { HandoffExportPanel } from "../handoff-package/HandoffExportPanel";
import { PinnedEvidencePanel } from "./PinnedEvidencePanel";
import PinnedDocumentVersions from "./PinnedDocumentVersions";
import PinnedGovernanceRecords from "./PinnedGovernanceRecords";
import PinnedManualEvidence from "./PinnedManualEvidence";
import PinnedPolicies from "./PinnedPolicies";
import PinnedRisks from "./PinnedRisks";
import AddEvidenceDrawer from "./AddEvidenceDrawer";
import AssuranceChanges from "./AssuranceChanges";
import { heldPeriods, NeverInScope, neverInScopeRetiredOn, ScopeDates } from "../program-scope/ScopeStatus";
import EngagementContinuity from "./EngagementContinuity";
import { assuranceLabel, isAuditTypeStated, isPointInTime, NO_AUDIT_TYPE, type EngagementScopeEntry } from "./assurance";
import PinnedProwlerEvidence from "./PinnedProwlerEvidence";
import SetAuditTypeDialog from "./SetAuditTypeDialog";
import PinnedStatement from "./PinnedStatement";
import { ReviewerFeedbackForms } from "./ReviewerFeedbackForms";
import type { AuditFeedbackEvent, AuditSelection, FeedbackSelection, ManualFeedbackTarget } from "./types";
import { useEngagementDetail } from "./useEngagementDetail";
import { useEngagementFeedbackLedger } from "./useEngagementFeedback";
import { useActionToast } from "../ui/feedback";
import { useRecordTitle } from "../ui/documentTitle";

type ScopeStretches = NonNullable<EngagementScopeEntry["inScope"]>;

/** `In scope <dates>` for every stretch that held a day; an entry none of whose stretches did says so once, from its newest. */
function ScopeEntryDates({ inScope }: { inScope: ScopeStretches }) {
  const held = heldPeriods(inScope);
  const newest = inScope[inScope.length - 1];
  const never = held.length === 0 && newest ? neverInScopeRetiredOn(newest.inScopeFrom, newest.retiredOn) : undefined;
  if (never) return <NeverInScope retiredOn={never} />;
  return (
    <>
      In scope{" "}
      {held.map((dates, index) => (
        <Fragment key={dates.inScopeFrom}>
          {index > 0 && ", "}<ScopeDates from={dates.inScopeFrom} retiredOn={dates.retiredOn} />
        </Fragment>
      ))}
    </>
  );
}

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
    refreshDetail,
    retryEvidence,
    confirmRevoke,
  } = useEngagementDetail({
    access,
    engagementId,
    requestedItem,
    detailRefreshNonce,
    onRevoked,
    onEngagementMissing,
    onAuthFailure,
  });

  const people = useMemberPeople(access);
  const named = (person: PersonRecord | null | undefined, memberId: string, displayName: string | null | undefined) => person
    ? people(person)
    : displayName
    ? <Person person={{ id: memberId, displayName, active: true }}
      secondary={memberId === access.memberId ? SIGNED_IN_PERSON_LABEL : undefined} />
    : people(memberId);
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const [dialog, setDialog] = useState<EngagementDialog>();
  const [inviting, setInviting] = useState(false);
  const [addingEvidence, setAddingEvidence] = useState(false);
  const [settingType, setSettingType] = useState(false);
  const [raisingException, setRaisingException] = useState<AuditFeedbackEvent | null>(null);
  const addEvidenceButton = useRef<HTMLButtonElement>(null);
  const narrow = useIsNarrow();
  const [exporting, setExporting] = useState(false);
  const [issuedCode, setIssuedCode] = useState<{ name: string; memberId: string; code: OneTimeCode }>();
  const inviteButton = useRef<HTMLButtonElement>(null);
  const handleTeamChanged = useCallback(() => {
    refreshDetail();
    onRevoked();
  }, [onRevoked, refreshDetail]);
  const team = useEngagementTeam({ access, engagementId, onChanged: handleTeamChanged, onAuthFailure });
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

  const hasExceptionDispositions = useMemo(
    () => feedbackEntries.some((entry) => entry.kind === "disposition" && entry.disposition === "exception_noted"),
    [feedbackEntries],
  );
  const readEngagementNonconformities = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listNonconformities(access, { auditEngagementId: engagementId, before }, signal).then((page) => ({
        items: page.nonconformities,
        nextBefore: page.nextBefore,
      })),
    [access, engagementId],
  );
  const engagementNonconformities = useEveryGovernanceRecord(
    governanceKeys.engagementNonconformities(access, engagementId),
    readEngagementNonconformities,
    onAuthFailure,
    access.role === "operator" && hasExceptionDispositions,
  );
  const nonconformitiesByFeedbackId = useMemo(() => {
    const map = new Map<string, string>();
    for (const nc of engagementNonconformities.items) {
      if (nc.auditFeedbackId) map.set(nc.auditFeedbackId, nc.id);
    }
    return map;
  }, [engagementNonconformities.items]);

  useEffect(() => {
    if (!focusHeadingOnLoad || detailLoading || !detail) return;
    window.requestAnimationFrame(() => focusNarrowHeading(headingRef.current));
    onHeadingFocused();
  }, [detail, detailLoading, focusHeadingOnLoad, headingRef, onHeadingFocused]);

  useRecordTitle(detail?.engagement.title);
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
  const titles = selectionTitles(selections, detail.manualEvidenceSelections);
  const revoked = Boolean(engagement.revokedAt);
  const completed = engagement.state === "completed";
  const locked = revoked || completed;
  const operator = access.role === "operator";
  const leadReviewer = access.role === "reviewer"
    && detail.reviewers.some((reviewer) => reviewer.memberId === access.memberId && reviewer.lead && reviewer.removedAt === null);
  const canReadPinned = operator || (access.role === "reviewer" && !revoked);
  const menuItems = [
    ...(operator && !locked && !isAuditTypeStated(engagement.assuranceType)
      ? [{ label: "Set audit type", onClick: () => setSettingType(true) }] : []),
    ...(operator && !locked && engagement.accessEndsOn && !isOpenEnded(engagement.accessEndsOn)
      ? [{ label: "Extend access", onClick: () => setDialog("extend" as const) }] : []),
    ...((operator || leadReviewer) && !locked ? [{ label: "Complete engagement", onClick: () => setDialog("complete" as const) }] : []),
    ...(operator && completed && !revoked ? [{ label: "Reopen", onClick: () => setDialog("reopen" as const) }] : []),
    ...(operator && !revoked ? [
      { type: "divider" as const },
      { label: "Revoke engagement", variant: "destructive" as const, onClick: () => setRevokeOpen(true) },
    ] : []),
  ];
  async function runCommand(name: "release" | "complete" | "reopen" | "access", body?: { reason?: string; accessEndsOn?: string }, done?: string) {
    if (await team.command(name, body)) {
      setDialog(undefined);
      if (done) toast.done(done);
      window.requestAnimationFrame(() => headingRef.current?.focus());
    }
  }
  const manualSelections = canReadPinned ? detail.manualEvidenceSelections ?? [] : [];
  const prowlerEvidence = canReadPinned ? detail.prowlerEvidence ?? [] : [];
  const pinnedStatement = canReadPinned ? detail.applicabilityStatement : undefined;
  const documentVersions = canReadPinned ? detail.documentVersions ?? [] : [];
  const evidenceShown = (!pinnedStatement && !detail.githubWindowSample) || selections.length > 0
    || manualSelections.length > 0 || prowlerEvidence.length > 0 || documentVersions.length > 0;
  const canAddEvidence = operator && !locked;
  const heldPolicyIds = [...new Set((detail.policies ?? []).map((policy) => policy.policyId))];
  const addEvidence = canAddEvidence && (
    <Button ref={addEvidenceButton} label="Add evidence" variant="secondary" width={narrow ? "100%" : undefined}
      onClick={() => setAddingEvidence(true)} />
  );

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
          <HStack gap={2} wrap="wrap" vAlign="center">
            {operator && engagement.state === "draft" && !revoked && (
              <Button
                label="Release to audit team"
                variant="primary"
                size="sm"
                className="engagements-touch-action"
                isLoading={team.busy && !dialog}
                onClick={() => { team.clearError(); setDialog("release"); }}
              />
            )}
            {operator && !locked && (
              <Button
                ref={inviteButton}
                label="Invite reviewer"
                variant="secondary"
                size="sm"
                className="engagements-touch-action"
                onClick={() => { team.clearError(); setInviting(true); }}
              />
            )}
            <Button
              label="Export handoff"
              variant="secondary"
              size="sm"
              className="engagements-touch-action"
              onClick={() => setExporting(true)}
            />
            {menuItems.length > 0 && (
              <MoreMenu label="More engagement actions" size="lg" alignment="end" items={menuItems} />
            )}
          </HStack>
        </HStack>

        <HStack gap={3} wrap="wrap" vAlign="center">
          <EngagementLifecycleState engagement={engagement} />
          <EngagementPeriodState
            state={engagement.periodState}
            periodUntil={engagement.periodUntil}
            asOfOn={engagement.asOfOn ?? undefined}
          />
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
      {team.error && !dialog && !inviting && <Banner status="error" role="alert" title={team.error} />}

      {revoked && access.role === "operator" && (
        <Banner
          status="warning"
          title="Engagement revoked"
          description="Assigned reviewer access has been revoked. You retain read-only inspection of pinned evidence and feedback history."
        />
      )}

      {completed && !revoked && (
        <Banner
          status="info"
          isDismissable
          title="Engagement completed"
          description="Selections and dispositions are read-only, and the audit team's access has ended."
        />
      )}

      <div className="evidence-metadata-panel">
        <MetadataList label={{ position: "top" }} orientation="horizontal">
          <MetadataListItem label="Audit type">
            {isAuditTypeStated(engagement.assuranceType)
              ? <Text>{assuranceLabel(engagement.assuranceType)}</Text>
              : <Text color="secondary">{NO_AUDIT_TYPE}</Text>}
          </MetadataListItem>
          {engagement.asOfOn ? (
            <MetadataListItem label="As of (UTC)">
              <DateText value={engagement.asOfOn} />
            </MetadataListItem>
          ) : (
            <MetadataListItem label="Period (UTC)">
              <Text hasTabularNumbers>
                <DateText value={engagement.periodFrom} /> (inclusive) to{" "}
                <DateText value={engagement.periodUntil} /> (exclusive)
              </Text>
            </MetadataListItem>
          )}
          {engagement.frameworkPack && (
            <MetadataListItem label="Framework">
              <Text>{engagement.frameworkPack.name}, edition {engagement.frameworkPack.edition}</Text>
            </MetadataListItem>
          )}
          {engagement.scopeEntries && (
            <MetadataListItem label="Program scope">
              <VStack as="ul" gap={1} aria-label="Program scope entries">
                {engagement.scopeEntries.map((entry) => (
                  <VStack as="li" key={entry.id} gap={0}>
                    <Text>{entry.name}</Text>
                    {entry.inScope && entry.inScope.length > 0 && (
                      <Text color="secondary" hasTabularNumbers>
                        <ScopeEntryDates inScope={entry.inScope} />
                      </Text>
                    )}
                  </VStack>
                ))}
              </VStack>
            </MetadataListItem>
          )}
          {engagement.auditorFirm && (
            <MetadataListItem label="Auditor firm">
              <Text>{engagement.auditorFirm}</Text>
            </MetadataListItem>
          )}
          {engagement.releasedAt && (
            <MetadataListItem label="Released">
              <DateText value={engagement.releasedAt} withTime />
            </MetadataListItem>
          )}
          {engagement.completedAt && (
            <MetadataListItem label="Closed">
              <DateText value={engagement.completedAt} withTime />
            </MetadataListItem>
          )}
          {engagement.completedBy && (
            <MetadataListItem label="Closed by">
              <Person person={engagement.completedBy} />
            </MetadataListItem>
          )}
          <MetadataListItem label="Created by">
            {named(engagement.createdBy, engagement.createdByMemberId, engagement.createdByDisplayName)}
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
              {named(engagement.revokedBy, engagement.revokedByMemberId, engagement.revokedByDisplayName)}
            </MetadataListItem>
          )}
        </MetadataList>
      </div>

      {(operator || detail.reviewers.length > 0) && (
        <EngagementTeamSection
          engagement={engagement}
          reviewers={detail.reviewers}
          currentMemberId={access.memberId}
          canManage={operator && !locked}
          busy={team.busy}
          onRemove={async (reviewer) => {
            const done = await team.remove(reviewer.memberId);
            if (done) toast.done(`${memberInSentence(reviewer)} no longer has access to this engagement.`);
            return done;
          }}
        />
      )}

      <Divider />

      {(evidenceShown || canAddEvidence) && <VStack as="section" gap={3} aria-labelledby="selected-evidence-heading">
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          <Heading level={3} id="selected-evidence-heading" ref={selectedEvidenceHeadingRef} tabIndex={-1}>
            Selected evidence ({selections.length + manualSelections.length + prowlerEvidence.length + documentVersions.length})
          </Heading>
          {!narrow && addEvidence}
        </HStack>
        {narrow && addEvidence}
        {selections.length > 0 && detail.reviewSummary && (
          <MetadataList label={{ position: "top" }} orientation="horizontal" aria-label="Review of checks and reports">
            <MetadataListItem label="Accepted"><Text hasTabularNumbers>{detail.reviewSummary.accepted}</Text></MetadataListItem>
            <MetadataListItem label="Waiting for review">
              <Text hasTabularNumbers>{detail.reviewSummary.waitingForReview}</Text>
            </MetadataListItem>
            <MetadataListItem label="Flagged"><Text hasTabularNumbers>{detail.reviewSummary.flagged}</Text></MetadataListItem>
          </MetadataList>
        )}
        {selections.length > 0 && (
          <div className="engagements-selection-list">
            {selections.map((selection) => {
              const key = selectionKey(selection);
              const selected = activeSelection ? selectionMatches(activeSelection, selection) : false;
              const label = pinnedSelectionLabel(selection);
              const selfReported = selection.kind === "check" && Boolean(selection.selfReported);
              return (
                <Button
                  key={key}
                  aria-current={selected ? "true" : undefined}
                  label={selfReported ? `${label} ${SELF_REPORTED}` : label}
                  variant={selected ? "secondary" : "ghost"}
                  width="100%"
                  className="engagements-selection-button"
                  onClick={() => onSelectItem(selection)}
                >
                  <Text type="label" weight="semibold" display={selfReported ? "block" : undefined}>{label}</Text>
                  {selfReported ? (
                    <>
                      {" "}
                      <Text type="supporting" color={selected ? "primary" : "secondary"} display="block">{SELF_REPORTED}</Text>
                    </>
                  ) : null}
                </Button>
              );
            })}
          </div>
        )}

        {evidenceShown && (selections.length > 0 || isInvalidItem || (!manualSelections.length && !prowlerEvidence.length && !documentVersions.length)) && <PinnedEvidencePanel
          engagementId={engagementId}
          selection={activeSelection}
          checkEvidence={checkEvidence}
          reportEvidence={reportEvidence}
          loading={evidenceLoading}
          error={evidenceError || undefined}
          viewer={access}
          onRetry={retryEvidence}
          onClearInvalid={() => onSelectItem(undefined)}
          isInvalidItem={isInvalidItem}
        />}

        {access.role === "reviewer" && !locked && activeSelection && !isInvalidItem && (
          <ReviewerFeedbackForms
            access={access}
            engagementId={engagement.id}
            selection={activeSelection}
            onCommitted={() => { refreshLedger(); refreshDetail(); }}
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
            revoked={locked}
            items={documentVersions}
            onChanged={refreshDetail}
            onAuthFailure={onAuthFailure}
          />
        )}
      </VStack>}

      {detail.policies && detail.policies.length > 0 && (
        <PinnedPolicies items={detail.policies} pointInTime={isPointInTime(engagement.assuranceType)} />
      )}

      {detail.risks && detail.risks.length > 0 && (
        <>
          <Divider />
          <PinnedRisks items={detail.risks} />
          {((engagement.assuranceChanges && engagement.assuranceChanges.length > 0)
            || (canReadPinned && !isPointInTime(engagement.assuranceType))
            || Boolean(pinnedStatement)
            || (canReadPinned && (access.role === "operator" || Boolean(detail.githubWindowSample)))) && <Divider />}
        </>
      )}

      {canReadPinned && (
        <PinnedGovernanceRecords
          engagementId={engagement.id}
          internalAudits={detail.internalAudits ?? []}
          managementReviews={detail.managementReviews ?? []}
          nonconformities={detail.nonconformities ?? []}
        />
      )}

      {engagement.assuranceChanges && engagement.assuranceChanges.length > 0 && (
        <AssuranceChanges items={engagement.assuranceChanges} />
      )}

      {canReadPinned && !isPointInTime(engagement.assuranceType) && (
        <EngagementContinuity
          key={`continuity:${engagement.id}`}
          access={access}
          engagementId={engagement.id}
          periodState={engagement.periodState}
          loadedAt={detailLoadedAt}
          onAuthFailure={onAuthFailure}
        />
      )}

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
          titles={titles}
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
        titles={titles}
        entries={feedbackEntries}
        nextBefore={feedbackNextBefore}
        loading={feedbackLoading}
        loadingMore={feedbackLoadingMore}
        error={feedbackError}
        operator={operator}
        nonconformitiesByFeedbackId={nonconformitiesByFeedbackId}
        onRetry={refreshLedger}
        onLoadOlder={() => void loadOlderFeedback()}
        onInspectSelection={inspectFeedbackTarget}
        onOpenFollowUp={onOpenFollowUp}
        onRaiseNonconformity={(entry) => setRaisingException(entry)}
      />}

      <EngagementCommandDialogs
        open={revokeOpen ? "revoke" : dialog}
        engagement={engagement}
        busy={team.busy || revokeBusy}
        error={team.error}
        onClose={() => { setDialog(undefined); setRevokeOpen(false); team.clearError(); }}
        onRelease={() => {
          // The page shows a failure: the confirmation has no room for it.
          setDialog(undefined);
          void runCommand("release", {}, "Released to the audit team.");
        }}
        onExtend={(input) => void runCommand("access", input, "Access extended.")}
        onReopen={(input) => void runCommand("reopen", input, "Engagement reopened.")}
        onComplete={() => void runCommand("complete", {}, "Engagement completed.")}
        onRevoke={() => void confirmRevoke()}
      />

      <HandoffExportPanel
        access={access}
        engagementId={engagementId}
        isOpen={exporting}
        onClose={() => setExporting(false)}
        onMissing={() => {
          setExporting(false);
          refreshDetail();
        }}
        onAuthFailure={onAuthFailure}
      />

      {operator && !locked && settingType && (
        <SetAuditTypeDialog
          access={access}
          engagement={engagement}
          onSaved={() => {
            setSettingType(false);
            refreshDetail();
            onRevoked();
            toast.done("Audit type set");
          }}
          onCancel={() => setSettingType(false)}
          onAuthFailure={onAuthFailure}
        />
      )}

      {operator && !locked && addingEvidence && (
        <AddEvidenceDrawer
          access={access}
          engagement={engagement}
          heldPolicyIds={heldPolicyIds}
          heldRiskIds={(detail.risks ?? []).map((risk) => risk.id)}
          heldDocuments={documentVersions}
          heldInternalAuditIds={(detail.internalAudits ?? []).map((item) => item.id)}
          heldManagementReviewIds={(detail.managementReviews ?? []).map((item) => item.id)}
          heldNonconformityIds={(detail.nonconformities ?? []).map((item) => item.id)}
          heldCount={selections.length + manualSelections.length + prowlerEvidence.length + documentVersions.length
            + heldPolicyIds.length + (detail.risks?.length ?? 0) + (engagement.scopeEntries?.length ?? 0)
            + (detail.vendorIds?.length ?? 0) + (pinnedStatement ? 1 : 0) + (detail.githubWindowSample ? 1 : 0)
            + (detail.internalAudits?.length ?? 0) + (detail.managementReviews?.length ?? 0)
            + (detail.nonconformities?.length ?? 0)}
          onAdded={(added) => {
            setAddingEvidence(false);
            refreshDetail();
            toast.done(added ? "Evidence added to the engagement" : "The engagement already held this evidence");
            window.requestAnimationFrame(() => addEvidenceButton.current?.focus());
          }}
          onEngagementMissing={() => {
            setAddingEvidence(false);
            refreshDetail();
          }}
          onClose={() => {
            setAddingEvidence(false);
            window.requestAnimationFrame(() => addEvidenceButton.current?.focus());
          }}
          onAuthFailure={onAuthFailure}
        />
      )}

      {operator && (
        <InviteReviewerDrawer
          access={access}
          isOpen={inviting}
          team={detail.reviewers}
          busy={team.busy}
          error={team.error}
          onClose={() => {
            setInviting(false);
            window.requestAnimationFrame(() => inviteButton.current?.focus());
          }}
          onSubmit={(input, name) => {
            void team.invite(input).then((invited) => {
              if (!invited) return;
              setInviting(false);
              if (invited.accessCode) {
                setIssuedCode({ name, memberId: invited.reviewer.memberId, code: invited.accessCode });
              } else {
                toast.done(invited.reviewer.signedIn
                  ? `${name} is on the audit team.`
                  : `${name} is invited. The invitation completes at their first sign-in.`);
              }
            });
          }}
        />
      )}

      {operator && raisingException && (
        <ExceptionToNonconformityDrawer
          access={access}
          engagementId={engagement.id}
          engagementTitle={engagement.title}
          entry={raisingException}
          selectionLabel={formatSelectionLabel(raisingException.selection, titles)}
          onCreated={(created) => {
            setRaisingException(null);
            void queryClient.invalidateQueries({
              queryKey: governanceKeys.engagementNonconformities(access, engagement.id),
              exact: true,
            });
            void queryClient.invalidateQueries({ queryKey: governanceKeys.nonconformityLists(access) });
            void queryClient.invalidateQueries({ queryKey: myWorkKeys.queue(access), exact: true });
            void queryClient.invalidateQueries({ queryKey: setupChecklistKeys.read(access), exact: true });
            toast.done("Nonconformity raised", { href: nonconformityHref(created.nonconformity.id) });
          }}
          onClose={() => setRaisingException(null)}
          onAccessChange={onAuthFailure}
        />
      )}

      {issuedCode && (
        <OneTimeCodeDialog
          member={{
            memberId: issuedCode.memberId, displayName: issuedCode.name, contactEmail: null, role: "reviewer",
            deactivatedAt: null, identityLinked: false, codeExpiresAt: issuedCode.code.expiresAt, lastSignedInAt: null,
            exampleRoster: false,
          }}
          code={issuedCode.code}
          onClose={() => {
            setIssuedCode(undefined);
            window.requestAnimationFrame(() => inviteButton.current?.focus());
          }}
        />
      )}
    </VStack>
  );
}
