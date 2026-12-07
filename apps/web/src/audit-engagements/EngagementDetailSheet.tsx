import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useQueryClient } from "@tanstack/react-query";
import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type RefObject } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { SELF_REPORTED } from "../evidence/CheckSourceFacts";
import { setupChecklistKeys } from "../home/setupChecklist";
import { governanceKeys, useEveryGovernanceRecord } from "../internal-audits/queries";
import { nonconformityHref } from "../internal-audits/route";
import { listNonconformities } from "../internal-audits/transport";
import { myWorkKeys } from "../my-work/queries";
import { memberInSentence } from "../people/personRecord";
import { SIGNED_IN_PERSON_LABEL, useMemberPeople } from "../people/useMemberPeople";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { clearToasts, useActionToast } from "../ui/feedback";
import { isOpenEnded } from "../ui/format";
import { Mark } from "../ui/marks/Mark";
import { PageHeader, PageHeaderMenu } from "../ui/PageHeader";
import { Person, type PersonRecord } from "../ui/Person";
import { Region } from "../ui/Region";
import { useIsNarrow } from "../my-work/useIsNarrow";
import OneTimeCodeDialog from "../members/OneTimeCodeDialog";
import type { OneTimeCode } from "../members/transport";
import { HandoffExportPanel } from "../handoff-package/HandoffExportPanel";
import { heldPeriods, NeverInScope, neverInScopeRetiredOn, ScopeDates } from "../program-scope/ScopeStatus";
import AddEvidenceDrawer from "./AddEvidenceDrawer";
import AssuranceChanges from "./AssuranceChanges";
import { assuranceLabel, isAuditTypeStated, isPointInTime, NO_AUDIT_TYPE, type EngagementScopeEntry } from "./assurance";
import { EngagementCommandDialogs, type EngagementDialog } from "./EngagementCommandDialogs";
import EngagementContinuity from "./EngagementContinuity";
import { EngagementFeedbackSection } from "./EngagementFeedbackSection";
import EngagementGitHubWindow from "./EngagementGitHubWindow";
import { AccessWindowText } from "./EngagementList";
import { EngagementRecordSkeleton } from "./EngagementsSkeleton";
import { EngagementLifecycleState, EngagementPeriodState } from "./EngagementStates";
import { EngagementTeamSection } from "./EngagementTeamSection";
import ExceptionToNonconformityDrawer from "./ExceptionToNonconformityDrawer";
import { FollowUpThreadPanel } from "./FollowUpThreadPanel";
import { engagementHref, formatSelectionLabel, pinnedSelectionLabel, selectionKey, selectionMatches, selectionTitles } from "./helpers";
import InviteReviewerDrawer from "./InviteReviewerDrawer";
import PinnedDocumentVersions from "./PinnedDocumentVersions";
import { PinnedEvidencePanel } from "./PinnedEvidencePanel";
import PinnedGovernanceRecords from "./PinnedGovernanceRecords";
import PinnedManualEvidence from "./PinnedManualEvidence";
import PinnedPolicies from "./PinnedPolicies";
import PinnedProwlerEvidence from "./PinnedProwlerEvidence";
import PinnedRisks from "./PinnedRisks";
import PinnedStatement from "./PinnedStatement";
import { ReviewerFeedbackForms } from "./ReviewerFeedbackForms";
import SetAuditTypeDialog from "./SetAuditTypeDialog";
import type { AuditFeedbackEvent, AuditSelection, FeedbackSelection, ManualFeedbackTarget } from "./types";
import { useEngagementDetail } from "./useEngagementDetail";
import { useEngagementFeedbackLedger } from "./useEngagementFeedback";
import { useEngagementTeam } from "./useEngagementTeam";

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
  focusSelectedEvidence,
  onSelectedEvidenceFocused,
  onSelectItem,
  onSelectSample,
  onOpenFollowUp,
  onCloseFollowUp,
  onRevoked,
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
  focusSelectedEvidence: boolean;
  onSelectedEvidenceFocused: () => void;
  onSelectItem: (selection?: AuditSelection) => void;
  onSelectSample: (selection: AuditSelection) => void;
  onOpenFollowUp: (followUpId: string) => void;
  onCloseFollowUp: () => void;
  onRevoked: () => void;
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
    ? (
      <Person
        person={person}
        secondary={person.id === access.memberId ? SIGNED_IN_PERSON_LABEL : undefined}
        inline
      />
    )
    : displayName
    ? (
      <Person
        person={{ id: memberId, displayName, active: true }}
        secondary={memberId === access.memberId ? SIGNED_IN_PERSON_LABEL : undefined}
        inline
      />
    )
    : people(memberId);
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const [dialog, setDialog] = useState<EngagementDialog>();
  const [inviting, setInviting] = useState(false);
  const [addingEvidence, setAddingEvidence] = useState(false);
  const [settingType, setSettingType] = useState(false);
  const [raisingException, setRaisingException] = useState<AuditFeedbackEvent | null>(null);
  const addEvidenceButton = useRef<HTMLButtonElement>(null);
  const pinnedHeadingRef = useRef<HTMLHeadingElement>(null);
  const narrow = useIsNarrow();
  const [exporting, setExporting] = useState(false);
  useEffect(() => {
    if (exporting) clearToasts();
  }, [exporting]);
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
    if (requestedItem && requestedItem !== "invalid") {
      if (evidenceLoading) return;
      window.requestAnimationFrame(() => (pinnedHeadingRef.current ?? headingRef.current)?.focus());
      onHeadingFocused();
      return;
    }
    window.requestAnimationFrame(() => headingRef.current?.focus());
    onHeadingFocused();
  }, [detail, detailLoading, evidenceLoading, focusHeadingOnLoad, headingRef, onHeadingFocused, requestedItem]);

  useEffect(() => {
    if (!focusSelectedEvidence || detailLoading || !detail) return;
    window.requestAnimationFrame(() => {
      document.getElementById("selected-evidence-heading")?.focus();
    });
    onSelectedEvidenceFocused();
  }, [detail, detailLoading, focusSelectedEvidence, onSelectedEvidenceFocused]);

  useRecordTitle(detail?.engagement.title);

  const crumbs = (
    <Breadcrumbs label="Audit engagement navigation">
      <BreadcrumbItem href={workspaceHref("engagements")}>Audit engagements</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{detail?.engagement.title ?? "Audit engagement"}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detailLoading && !detail) {
    return (
      <VStack gap={4}>
        {crumbs}
        <EngagementRecordSkeleton />
      </VStack>
    );
  }

  if (detailMissing) {
    return (
      <VStack gap={4}>
        {crumbs}
        <EmptyState
          title="Engagement unavailable"
          description="This engagement could not be found or is no longer active in your scope."
          headingLevel={1}
          actions={<Link href={workspaceHref("engagements")} hasUnderline>Back to engagements</Link>}
        />
      </VStack>
    );
  }

  if (detailError && !detail) {
    return (
      <VStack gap={4}>
        {crumbs}
        <PageHeader title="Audit engagement" />
        <Banner
          status="error"
          role="alert"
          title={detailError}
          endContent={<Button label="Retry" variant="secondary" onClick={refreshDetail} />}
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
  const draft = operator && engagement.state === "draft" && !revoked;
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
  const totalEvidenceCount = selections.length + manualSelections.length + prowlerEvidence.length + documentVersions.length;
  const addEvidence = canAddEvidence ? (
    <Button
      ref={addEvidenceButton}
      label="Add evidence"
      variant="secondary"
      width={narrow ? "100%" : undefined}
      onClick={() => setAddingEvidence(true)}
    />
  ) : undefined;

  const primaryAction = draft ? (
    <Button
      label="Release to audit team"
      variant="primary"
      isLoading={team.busy && !dialog}
      onClick={() => { team.clearError(); setDialog("release"); }}
    />
  ) : (
    <Button
      label="Export handoff"
      variant="primary"
      onClick={() => setExporting(true)}
    />
  );

  const secondaryActions = (draft || menuItems.length > 0) ? (
    <>
      {draft && (
        <Button
          label="Export handoff"
          variant="secondary"
          width={narrow ? "100%" : undefined}
          onClick={() => setExporting(true)}
        />
      )}
      {menuItems.length > 0 && (
        <PageHeaderMenu label="More engagement actions" items={menuItems} />
      )}
    </>
  ) : undefined;

  return (
    <VStack
      as="article"
      id="engagement-detail"
      aria-label={engagement.title}
      gap={6}
    >
      <VStack gap={3}>
        {crumbs}
        <VStack gap={2}>
          <PageHeader
            title={engagement.title}
            headingRef={headingRef}
            primaryAction={primaryAction}
            secondaryActions={secondaryActions}
          />
          <HStack gap={3} wrap="wrap" vAlign="center">
            <EngagementLifecycleState engagement={engagement} />
            <EngagementPeriodState
              state={engagement.periodState}
              periodUntil={engagement.periodUntil}
              asOfOn={engagement.asOfOn ?? undefined}
            />
          </HStack>
        </VStack>
      </VStack>

      <Divider />

      {detailStale && detailLoadedAt && (
        <Banner
          status="warning"
          role="status"
          title="Engagement details could not be refreshed"
          description={<>Showing data loaded at <DateText value={detailLoadedAt} withTime />.</>}
          endContent={<Button label="Retry" variant="secondary" onClick={refreshDetail} />}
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

      <MetadataList columns="multi" orientation="vertical" label={{ position: "top" }}>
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
        <MetadataListItem label="Access">
          <Text hasTabularNumbers><AccessWindowText engagement={engagement} /></Text>
        </MetadataListItem>
        {engagement.frameworkPack && (
          <MetadataListItem label="Framework">
            <Mark kind="framework" id={engagement.frameworkPack.framework} inline>
              <Text>{engagement.frameworkPack.name}, edition {engagement.frameworkPack.edition}</Text>
            </Mark>
          </MetadataListItem>
        )}
        {engagement.auditorFirm && (
          <MetadataListItem label="Auditor firm">
            <Text>{engagement.auditorFirm}</Text>
          </MetadataListItem>
        )}
      </MetadataList>

      {(operator || detail.reviewers.length > 0) && (
        <>
          <Divider />
          <EngagementTeamSection
            engagement={engagement}
            reviewers={detail.reviewers}
            currentMemberId={access.memberId}
            canManage={operator && !locked}
            busy={team.busy}
            inviteButtonRef={inviteButton}
            onInvite={() => { team.clearError(); setInviting(true); }}
            onRemove={async (reviewer) => {
              const done = await team.remove(reviewer.memberId);
              if (done) toast.done(`${memberInSentence(reviewer)} no longer has access to this engagement.`);
              return done;
            }}
          />
        </>
      )}

      {(evidenceShown || canAddEvidence) && (
        <>
          <Divider />
          <VStack gap={6}>
            <Region
              title={`Selected evidence (${totalEvidenceCount})`}
              headingId="selected-evidence-heading"
              level={2}
              isFocusTarget
              actions={!narrow ? addEvidence : undefined}
            >
              <VStack gap={4}>
                {narrow && addEvidence}
                {selections.length > 0 && detail.reviewSummary && (
                  <MetadataList columns="multi" orientation="vertical" label={{ position: "top" }} aria-label="Review of checks and reports">
                    <MetadataListItem label="Accepted">
                      <Text hasTabularNumbers>{detail.reviewSummary.accepted}</Text>
                    </MetadataListItem>
                    <MetadataListItem label="Waiting for review">
                      <Text hasTabularNumbers>{detail.reviewSummary.waitingForReview}</Text>
                    </MetadataListItem>
                    <MetadataListItem label="Flagged">
                      <Text hasTabularNumbers>{detail.reviewSummary.flagged}</Text>
                    </MetadataListItem>
                  </MetadataList>
                )}
                {selections.length > 0 && (
                  <List hasDividers edge="flush" aria-label="Pinned checks and reports">
                    {selections.map((selection) => {
                      const key = selectionKey(selection);
                      const selected = activeSelection ? selectionMatches(activeSelection, selection) : false;
                      const label = pinnedSelectionLabel(selection);
                      const selfReported = selection.kind === "check" && Boolean(selection.selfReported);
                      return (
                        <ListItem
                          key={key}
                          label={(
                            <Link
                              href={engagementHref({ engagementId: engagement.id, item: selection, followUpId: requestedFollowUpId })}
                              aria-current={selected ? "true" : undefined}
                              onClick={(event) => {
                                if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
                                event.preventDefault();
                                onSelectItem(selection);
                              }}
                            >
                              {label}
                            </Link>
                          )}
                          description={selfReported ? <Text type="supporting" color="secondary">{SELF_REPORTED}</Text> : undefined}
                          endContent={selected ? <Text type="supporting" color="secondary">Selected</Text> : undefined}
                        />
                      );
                    })}
                  </List>
                )}
              </VStack>
            </Region>

            {evidenceShown && (selections.length > 0 || isInvalidItem || (!manualSelections.length && !prowlerEvidence.length && !documentVersions.length)) && (
              <>
                <Divider />
                <PinnedEvidencePanel
                  engagementId={engagementId}
                  selection={activeSelection}
                  checkEvidence={checkEvidence}
                  reportEvidence={reportEvidence}
                  loading={evidenceLoading}
                  error={evidenceError || undefined}
                  viewer={access}
                  headingRef={pinnedHeadingRef}
                  onRetry={retryEvidence}
                  onClearInvalid={() => onSelectItem(undefined)}
                  isInvalidItem={isInvalidItem}
                />
              </>
            )}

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
              <>
                <Divider />
                <PinnedManualEvidence
                  key={`manual:${engagement.id}`}
                  inspectorRef={manualInspector}
                  access={access}
                  engagementId={engagement.id}
                  selections={manualSelections}
                  onAuthFailure={onAuthFailure}
                  onEngagementMissing={refreshDetail}
                />
              </>
            )}

            {prowlerEvidence.length > 0 && (
              <>
                <Divider />
                <PinnedProwlerEvidence items={prowlerEvidence} />
              </>
            )}

            {documentVersions.length > 0 && (
              <>
                <Divider />
                <PinnedDocumentVersions
                  key={`documents:${engagement.id}`}
                  access={access}
                  engagementId={engagement.id}
                  revoked={locked}
                  items={documentVersions}
                  onChanged={refreshDetail}
                  onAuthFailure={onAuthFailure}
                />
              </>
            )}
          </VStack>
        </>
      )}

      {detail.policies && detail.policies.length > 0 && (
        <>
          <Divider />
          <PinnedPolicies items={detail.policies} pointInTime={isPointInTime(engagement.assuranceType)} />
        </>
      )}

      {detail.risks && detail.risks.length > 0 && (
        <>
          <Divider />
          <PinnedRisks items={detail.risks} />
        </>
      )}

      {canReadPinned
        && ((detail.internalAudits?.length ?? 0)
          + (detail.managementReviews?.length ?? 0)
          + (detail.nonconformities?.length ?? 0) > 0) && (
        <>
          <Divider />
          <PinnedGovernanceRecords
            engagementId={engagement.id}
            internalAudits={detail.internalAudits ?? []}
            managementReviews={detail.managementReviews ?? []}
            nonconformities={detail.nonconformities ?? []}
          />
        </>
      )}

      {engagement.scopeEntries && engagement.scopeEntries.length > 0 && (
        <>
          <Divider />
          <Region title="Program scope" headingId="engagement-scope-heading" level={2}>
            <List hasDividers edge="flush" aria-label="Program scope entries">
              {engagement.scopeEntries.map((entry) => (
                <ListItem
                  key={entry.id}
                  label={entry.name}
                  description={entry.inScope && entry.inScope.length > 0 ? (
                    <Text type="supporting" color="secondary" hasTabularNumbers>
                      <ScopeEntryDates inScope={entry.inScope} />
                    </Text>
                  ) : undefined}
                />
              ))}
            </List>
          </Region>
        </>
      )}

      {engagement.assuranceChanges && engagement.assuranceChanges.length > 0 && (
        <>
          <Divider />
          <AssuranceChanges items={engagement.assuranceChanges} />
        </>
      )}

      {canReadPinned && !isPointInTime(engagement.assuranceType) && (
        <>
          <Divider />
          <EngagementContinuity
            key={`continuity:${engagement.id}`}
            access={access}
            engagementId={engagement.id}
            periodState={engagement.periodState}
            loadedAt={detailLoadedAt}
            onAuthFailure={onAuthFailure}
          />
        </>
      )}

      {pinnedStatement && (
        <>
          <Divider />
          <PinnedStatement
            key={`statement:${engagement.id}:${pinnedStatement.id}`}
            access={access}
            engagementId={engagement.id}
            statement={pinnedStatement}
            onAuthFailure={onAuthFailure}
            onEngagementMissing={refreshDetail}
          />
        </>
      )}

      {canReadPinned && (access.role === "operator" || detail.githubWindowSample) && (
        <>
          <Divider />
          <EngagementGitHubWindow
            key={engagement.id}
            access={access}
            detail={detail}
            onSelectSample={onSelectSample}
            onAuthFailure={onAuthFailure}
            onRefresh={refreshDetail}
          />
        </>
      )}

      {requestedFollowUpId && hasFeedbackTargets && (
        <>
          <Divider />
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
        </>
      )}

      {hasFeedbackTargets && (
        <>
          <Divider />
          <EngagementFeedbackSection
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
          />
        </>
      )}

      <Divider />

      <Region title="Engagement details" headingId="engagement-details-heading" level={2}>
        <MetadataList columns="multi" orientation="vertical" label={{ position: "top" }}>
          <MetadataListItem label="Created">
            <DateText value={engagement.createdAt} withTime />
          </MetadataListItem>
          <MetadataListItem label="Created by">
            {named(engagement.createdBy, engagement.createdByMemberId, engagement.createdByDisplayName)}
          </MetadataListItem>
          {engagement.releasedAt && (
            <MetadataListItem label="Released">
              <DateText value={engagement.releasedAt} withTime />
            </MetadataListItem>
          )}
          {engagement.completedAt && (
            <MetadataListItem label="Closed">
              <VStack gap={0.5}>
                <DateText value={engagement.completedAt} withTime />
                {engagement.completedBy && <Person person={engagement.completedBy} inline />}
              </VStack>
            </MetadataListItem>
          )}
          {engagement.revokedAt && (
            <MetadataListItem label="Revoked">
              <VStack gap={0.5}>
                <DateText value={engagement.revokedAt} withTime />
                {engagement.revokedByMemberId
                  && named(engagement.revokedBy, engagement.revokedByMemberId, engagement.revokedByDisplayName)}
              </VStack>
            </MetadataListItem>
          )}
        </MetadataList>
      </Region>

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
          heldCount={totalEvidenceCount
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
            void queryClient.invalidateQueries({ queryKey: governanceKeys.selectorNonconformities(access), exact: true });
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
