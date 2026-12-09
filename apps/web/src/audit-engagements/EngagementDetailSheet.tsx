import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQueryClient } from "@tanstack/react-query";
import { Fragment, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type RefObject } from "react";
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
import { ContentStack, Facts, InlineRow, Page, Rows, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { PageHeaderMenu } from "../ui/PageHeader";
import { Person, type PersonRecord } from "../ui/Person";
import { Region } from "../ui/Region";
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
import {
  engagementHref,
  followUpsForTarget,
  formatSelectionLabel,
  latestDispositionsByTarget,
  pinnedSelectionLabel,
  policyRosterTargetKey,
  policyVersionSelectionKey,
  selectionKey,
  selectionMatches,
  selectionTitles,
} from "./helpers";
import InviteReviewerDrawer from "./InviteReviewerDrawer";
import PinnedDocumentVersions from "./PinnedDocumentVersions";
import { PinnedEvidencePanel } from "./PinnedEvidencePanel";
import PinnedGovernanceRecords from "./PinnedGovernanceRecords";
import PinnedManualEvidence from "./PinnedManualEvidence";
import PinnedPolicies from "./PinnedPolicies";
import PinnedPolicyRosters from "./PinnedPolicyRosters";
import PinnedProwlerEvidence from "./PinnedProwlerEvidence";
import PinnedRisks from "./PinnedRisks";
import PinnedStatement from "./PinnedStatement";
import PolicyInspectDrawer from "./PolicyInspectDrawer";
import PolicyRosterInspectDrawer from "./PolicyRosterInspectDrawer";
import {
  ReviewerFeedbackDrawers,
  ReviewerFeedbackForms,
  type FeedbackDrawerKind,
} from "./ReviewerFeedbackForms";
import SelectedIsoSoaSection from "./SelectedIsoSoaSection";
import SelectedRiskSnapshotsSection from "./SelectedRiskSnapshotsSection";
import SetAuditTypeDialog from "./SetAuditTypeDialog";
import type {
  AuditFeedbackEvent,
  AuditSelection,
  FeedbackSelection,
  ManualFeedbackTarget,
  PinnedSelection,
  PolicyFeedbackTarget,
} from "./types";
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
  const [inspectedPolicy, setInspectedPolicy] = useState<{ policyId: string; revision: number } | null>(null);
  const [inspectedPolicyRosterId, setInspectedPolicyRosterId] = useState<string | null>(null);
  const [policyFeedback, setPolicyFeedback] = useState<{
    target: PolicyFeedbackTarget;
    label: string;
    mode: Exclude<FeedbackDrawerKind, null>;
  } | null>(null);
  const addEvidenceButton = useRef<HTMLButtonElement>(null);
  const pinnedHeadingRef = useRef<HTMLHeadingElement>(null);
  const [exporting, setExporting] = useState(false);
  const [inlineFeedbackCloseSignal, setInlineFeedbackCloseSignal] = useState(0);
  const lastClickedButtonRef = useRef<HTMLButtonElement | null>(null);
  const policyInspectOpenerRef = useRef<HTMLElement | null>(null);
  const pendingInspectFocusRestoreRef = useRef(false);
  const policyPeekActiveRef = useRef(false);
  policyPeekActiveRef.current = Boolean(inspectedPolicy || inspectedPolicyRosterId || policyFeedback);
  useEffect(() => {
    const onClickCapture = (event: MouseEvent) => {
      lastClickedButtonRef.current =
        event.target instanceof Element ? event.target.closest<HTMLButtonElement>("button") : null;
    };
    document.addEventListener("click", onClickCapture, true);
    return () => document.removeEventListener("click", onClickCapture, true);
  }, []);
  useEffect(() => {
    pendingInspectFocusRestoreRef.current = false;
    policyInspectOpenerRef.current = null;
    setInspectedPolicy(null);
    setInspectedPolicyRosterId(null);
    setPolicyFeedback(null);
  }, [access.memberId, access.role, access.workspaceId, engagementId]);
  useLayoutEffect(() => {
    if (inspectedPolicy || inspectedPolicyRosterId || !pendingInspectFocusRestoreRef.current) return;
    pendingInspectFocusRestoreRef.current = false;
    const saved = policyInspectOpenerRef.current;
    policyInspectOpenerRef.current = null;
    const fallback = saved && saved.isConnected ? saved : headingRef.current;
    if (!fallback || !fallback.isConnected) return;
    fallback.focus();
    window.requestAnimationFrame(() => {
      if (policyPeekActiveRef.current) return;
      if (fallback.isConnected) fallback.focus();
    });
  }, [headingRef, inspectedPolicy, inspectedPolicyRosterId]);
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
  const isoSoaInspector = useRef<(() => void) | null>(null);
  const riskSnapshotInspector = useRef<((snapshotId: string) => void) | null>(null);
  function captureInspectOpener(): HTMLElement | null {
    const clicked = lastClickedButtonRef.current;
    lastClickedButtonRef.current = null;
    if (clicked && clicked.isConnected) {
      // WebKit does not focus a clicked button, and InfoDrawer returns focus to what had it.
      clicked.focus();
      return clicked;
    }
    const active = document.activeElement;
    return active instanceof HTMLElement && active !== document.body ? active : null;
  }
  function clearPageDrawers() {
    pendingInspectFocusRestoreRef.current = false;
    policyInspectOpenerRef.current = null;
    setInspectedPolicy(null);
    setInspectedPolicyRosterId(null);
    setPolicyFeedback(null);
    setExporting(false);
    setAddingEvidence(false);
    setInviting(false);
    setRaisingException(null);
  }
  function clearActiveDrawers() {
    clearPageDrawers();
    setInlineFeedbackCloseSignal((count) => count + 1);
  }
  function openPolicyInspect(policy: { policyId: string; revision: number }) {
    const trigger = captureInspectOpener();
    clearActiveDrawers();
    policyInspectOpenerRef.current = trigger;
    setInspectedPolicy(policy);
  }
  function openPolicyRosterInspect(rosterId: string) {
    const trigger = captureInspectOpener();
    clearActiveDrawers();
    policyInspectOpenerRef.current = trigger;
    setInspectedPolicyRosterId(rosterId);
  }
  function inspectFeedbackTarget(target: FeedbackSelection) {
    switch (target.kind) {
      case "manual_evidence":
        clearActiveDrawers();
        manualInspector.current?.(target);
        break;
      case "policy_version":
        openPolicyInspect({ policyId: target.policyId, revision: target.revision });
        break;
      case "policy_roster":
        openPolicyRosterInspect(target.policyRosterId);
        break;
      case "iso27001_soa":
        clearActiveDrawers();
        isoSoaInspector.current?.();
        break;
      case "risk_snapshot":
        clearActiveDrawers();
        riskSnapshotInspector.current?.(target.snapshotId);
        break;
      case "check":
      case "report":
        onSelectItem(target);
        break;
    }
  }
  const hasFeedbackTargets = Boolean(
    detail?.selections.length
    || detail?.manualEvidenceSelections?.length
    || detail?.policies?.length
    || detail?.policyRosters?.length
    || detail?.iso27001Soa
    || detail?.riskSnapshots?.length,
  );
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
  const dispositionsByTarget = useMemo(
    () => latestDispositionsByTarget(feedbackEntries),
    [feedbackEntries],
  );
  const inspectedPolicyFollowUps = useMemo(
    () => (inspectedPolicy
      ? followUpsForTarget(feedbackEntries, {
          kind: "policy_version",
          policyId: inspectedPolicy.policyId,
          revision: inspectedPolicy.revision,
        })
      : []),
    [feedbackEntries, inspectedPolicy],
  );
  const inspectedRosterFollowUps = useMemo(
    () => (inspectedPolicyRosterId
      ? followUpsForTarget(feedbackEntries, {
          kind: "policy_roster",
          policyRosterId: inspectedPolicyRosterId,
        })
      : []),
    [feedbackEntries, inspectedPolicyRosterId],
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

  const isoSoaDispositions = useMemo(() => {
    const soaId = detail?.iso27001Soa?.id;
    if (!soaId) return [];
    return feedbackEntries.filter(
      (entry) => entry.kind === "disposition"
        && entry.selection.kind === "iso27001_soa"
        && entry.selection.soaVersionId === soaId,
    );
  }, [detail?.iso27001Soa?.id, feedbackEntries]);

  const riskSnapshotDispositions = useMemo(() => {
    const map = new Map<string, AuditFeedbackEvent[]>();
    for (const entry of feedbackEntries) {
      if (entry.kind === "disposition" && entry.selection.kind === "risk_snapshot") {
        const list = map.get(entry.selection.snapshotId) ?? [];
        list.push(entry);
        map.set(entry.selection.snapshotId, list);
      }
    }
    return map;
  }, [feedbackEntries]);

  const prowlerChecks = useMemo(() => {
    if (!detail) return [];
    const canRead = access.role === "operator" || (access.role === "reviewer" && !detail.engagement.revokedAt);
    if (!canRead) return [];
    return detail.selections.filter(
      (selection): selection is Extract<PinnedSelection, { kind: "check" }> =>
        selection.kind === "check" && selection.checkId.startsWith("prowler-"),
    );
  }, [access.role, detail]);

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
      <Page type="record" hideHeader>
        <ContentStack>
          {crumbs}
          <EngagementRecordSkeleton />
        </ContentStack>
      </Page>
    );
  }

  if (detailMissing) {
    return (
      <Page type="record" hideHeader>
        <ContentStack>
          {crumbs}
          <EmptyState
            title="Engagement unavailable"
            description="This engagement could not be found or is no longer active in your scope."
            headingLevel={1}
            actions={<Link href={workspaceHref("engagements")} hasUnderline>Back to engagements</Link>}
          />
        </ContentStack>
      </Page>
    );
  }

  if (detailError && !detail) {
    return (
      <Page type="record" breadcrumbs={crumbs} title="Audit engagement">
        <Banner
          status="error"
          role="alert"
          title={detailError}
          endContent={<Button label="Retry" variant="secondary" onClick={refreshDetail} />}
        />
      </Page>
    );
  }

  if (!detail) return null;

  const { engagement, selections } = detail;
  const revoked = Boolean(engagement.revokedAt);
  const completed = engagement.state === "completed";
  const locked = revoked || completed;
  const operator = access.role === "operator";
  const draft = operator && engagement.state === "draft" && !revoked;
  const leadReviewer = access.role === "reviewer"
    && detail.reviewers.some((reviewer) => reviewer.memberId === access.memberId && reviewer.lead && reviewer.removedAt === null);
  const canReadPinned = operator || (access.role === "reviewer" && !revoked);
  const selectedIsoSoa = canReadPinned ? detail.iso27001Soa : undefined;
  const selectedRiskSnapshots = canReadPinned ? detail.riskSnapshots ?? [] : [];
  const isIso27001Engagement = engagement.assuranceType === "iso27001_stage1"
    || engagement.assuranceType === "iso27001_stage2"
    || engagement.assuranceType === "iso27001_surveillance"
    || engagement.frameworkPack?.framework === "iso-iec-27001";
  const canReviewSelections = access.role === "reviewer" && !locked;
  const pinnedPolicies = canReadPinned ? detail.policies ?? [] : [];
  const pinnedPolicyRosters = canReadPinned ? detail.policyRosters ?? [] : [];
  const titles = selectionTitles(
    selections,
    detail.manualEvidenceSelections,
    pinnedPolicies,
    pinnedPolicyRosters,
    selectedIsoSoa,
    selectedRiskSnapshots,
  );
  const menuItems = [
    ...(operator && !locked && !isAuditTypeStated(engagement.assuranceType)
      ? [{ label: "Set audit type", onClick: () => { clearActiveDrawers(); setSettingType(true); } }] : []),
    ...(operator && !locked && engagement.accessEndsOn && !isOpenEnded(engagement.accessEndsOn)
      ? [{ label: "Extend access", onClick: () => { clearActiveDrawers(); setDialog("extend" as const); } }] : []),
    ...((operator || leadReviewer) && !locked
      ? [{ label: "Complete engagement", onClick: () => { clearActiveDrawers(); setDialog("complete" as const); } }] : []),
    ...(operator && completed && !revoked
      ? [{ label: "Reopen", onClick: () => { clearActiveDrawers(); setDialog("reopen" as const); } }] : []),
    ...(operator && !revoked ? [
      { type: "divider" as const },
      { label: "Revoke engagement", variant: "destructive" as const, onClick: () => { clearActiveDrawers(); setRevokeOpen(true); } },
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
  const nonPolicyEvidenceCount = selections.length + manualSelections.length + prowlerEvidence.length + documentVersions.length;
  const totalEvidenceCount = nonPolicyEvidenceCount + pinnedPolicies.length + pinnedPolicyRosters.length;
  const evidenceShown = (!pinnedStatement && !detail.githubWindowSample && !selectedIsoSoa && selectedRiskSnapshots.length === 0)
    || totalEvidenceCount > 0;
  const canAddEvidence = operator && !locked;
  const heldPolicyIds = [...new Set(pinnedPolicies.map((policy) => policy.policyId))];
  const heldFrozenPolicyCount = pinnedPolicies.filter((policy) => policy.frozen).length;
  const heldDynamicPolicyIds = [...new Set(pinnedPolicies.filter((policy) => !policy.frozen).map((policy) => policy.policyId))];
  const heldPolicyCount = heldFrozenPolicyCount + heldDynamicPolicyIds.length;
  const addEvidence = canAddEvidence ? (
    <Button
      ref={addEvidenceButton}
      label="Add evidence"
      variant="secondary"
      onClick={() => {
        clearActiveDrawers();
        setAddingEvidence(true);
      }}
    />
  ) : undefined;

  const primaryAction = draft ? (
    <Button
      label="Release to audit team"
      variant="primary"
      isLoading={team.busy && !dialog}
      onClick={() => { clearActiveDrawers(); team.clearError(); setDialog("release"); }}
    />
  ) : (
    <Button
      label="Export handoff"
      variant="primary"
      onClick={() => {
        clearActiveDrawers();
        setExporting(true);
      }}
    />
  );

  const secondaryActions = (draft || menuItems.length > 0) ? (
    <>
      {draft && (
        <Button
          label="Export handoff"
          variant="secondary"
          onClick={() => {
            clearActiveDrawers();
            setExporting(true);
          }}
        />
      )}
      {menuItems.length > 0 && (
        <PageHeaderMenu label="More engagement actions" items={menuItems} />
      )}
    </>
  ) : undefined;

  const showPinnedPanel = evidenceShown && (
    selections.length > 0
    || isInvalidItem
    || (
      !manualSelections.length
      && !prowlerEvidence.length
      && !documentVersions.length
      && !pinnedPolicies.length
      && !pinnedPolicyRosters.length
    )
  );
  const showReviewerFeedback = access.role === "reviewer" && !locked && activeSelection && !isInvalidItem;

  const hasNotice = Boolean(
    (detailStale && detailLoadedAt)
    || revokeError
    || (team.error && !dialog && !inviting)
    || (revoked && access.role === "operator")
    || (completed && !revoked),
  );

  const notice = hasNotice ? (
    <ContentStack>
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
    </ContentStack>
  ) : undefined;

  const facts = (
    <Facts placement="page">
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
    </Facts>
  );

  const overlays = (
    <>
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
          heldPolicyVersions={pinnedPolicies
            .filter((policy) => policy.frozen)
            .map(({ policyId, revision }) => ({ policyId, revision }))}
          heldPolicyRosters={pinnedPolicyRosters.map(({ policyId, revision, asOfOn, roundNumber }) => ({
            policyId,
            revision,
            asOfOn,
            roundNumber,
          }))}
          heldRiskIds={(detail.risks ?? []).map((risk) => risk.id)}
          heldDocuments={documentVersions}
          heldInternalAuditIds={(detail.internalAudits ?? []).map((item) => item.id)}
          heldManagementReviewIds={(detail.managementReviews ?? []).map((item) => item.id)}
          heldNonconformityIds={(detail.nonconformities ?? []).map((item) => item.id)}
          heldIsoSoaVersionId={selectedIsoSoa?.id ?? null}
          heldRiskSnapshotIds={selectedRiskSnapshots.map((item) => item.id)}
          heldCount={nonPolicyEvidenceCount
            + heldPolicyCount + pinnedPolicyRosters.length
            + (detail.risks?.length ?? 0) + (engagement.scopeEntries?.length ?? 0)
            + (detail.vendorIds?.length ?? 0) + (pinnedStatement ? 1 : 0) + (detail.githubWindowSample ? 1 : 0)
            + (selectedIsoSoa ? 1 : 0) + selectedRiskSnapshots.length
            + (detail.internalAudits?.length ?? 0) + (detail.managementReviews?.length ?? 0)
            + (detail.nonconformities?.length ?? 0)}
          onAdded={(added) => {
            setAddingEvidence(false);
            refreshDetail();
            toast.done(added ? "Evidence added to the engagement" : "The engagement already held this evidence");
            window.requestAnimationFrame(() => addEvidenceButton.current?.focus());
          }}
          onPartialCommit={refreshDetail}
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

      {inspectedPolicy && (
        <PolicyInspectDrawer
          access={access}
          engagementId={engagement.id}
          target={inspectedPolicy}
          summary={pinnedPolicies.find((policy) =>
            policy.policyId === inspectedPolicy.policyId && policy.revision === inspectedPolicy.revision)}
          isOpen={!policyFeedback}
          canReview={access.role === "reviewer" && !locked}
          canRespond={operator && !locked}
          disposition={dispositionsByTarget.get(policyVersionSelectionKey(inspectedPolicy))}
          followUps={inspectedPolicyFollowUps}
          onClose={() => {
            pendingInspectFocusRestoreRef.current = true;
            setInspectedPolicy(null);
          }}
          onRecordDisposition={(target, label) => setPolicyFeedback({ target, label, mode: "disposition" })}
          onOpenFollowUpDrawer={(target, label) => setPolicyFeedback({ target, label, mode: "follow_up" })}
          onViewFollowUpThread={(followUpId) => {
            clearActiveDrawers();
            onOpenFollowUp(followUpId);
          }}
          onEngagementMissing={() => {
            setInspectedPolicy(null);
            refreshDetail();
          }}
          onAuthFailure={onAuthFailure}
        />
      )}

      {inspectedPolicyRosterId && (
        <PolicyRosterInspectDrawer
          access={access}
          engagementId={engagement.id}
          rosterId={inspectedPolicyRosterId}
          summary={pinnedPolicyRosters.find((roster) => roster.id === inspectedPolicyRosterId)}
          isOpen={!policyFeedback}
          canReview={access.role === "reviewer" && !locked}
          canRespond={operator && !locked}
          disposition={dispositionsByTarget.get(policyRosterTargetKey(inspectedPolicyRosterId))}
          followUps={inspectedRosterFollowUps}
          onClose={() => {
            pendingInspectFocusRestoreRef.current = true;
            setInspectedPolicyRosterId(null);
          }}
          onRecordDisposition={(target, label) => setPolicyFeedback({ target, label, mode: "disposition" })}
          onOpenFollowUpDrawer={(target, label) => setPolicyFeedback({ target, label, mode: "follow_up" })}
          onViewFollowUpThread={(followUpId) => {
            clearActiveDrawers();
            onOpenFollowUp(followUpId);
          }}
          onEngagementMissing={() => {
            setInspectedPolicyRosterId(null);
            refreshDetail();
          }}
          onAuthFailure={onAuthFailure}
        />
      )}

      {policyFeedback && access.role === "reviewer" && !locked && (
        <ReviewerFeedbackDrawers
          access={access}
          engagementId={engagement.id}
          selection={policyFeedback.target}
          selectionLabel={policyFeedback.label}
          activeDrawer={policyFeedback.mode}
          onClose={() => setPolicyFeedback(null)}
          onCommitted={() => {
            refreshLedger();
            refreshDetail();
          }}
          onEngagementMissing={() => {
            setPolicyFeedback(null);
            refreshDetail();
          }}
          onAuthFailure={onAuthFailure}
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
    </>
  );

  return (
    <Page
      id="engagement-detail"
      type="record"
      breadcrumbs={crumbs}
      title={engagement.title}
      headingId="engagement-detail-heading"
      headingRef={headingRef}
      status={(
        <InlineRow>
          <EngagementLifecycleState engagement={engagement} />
          <EngagementPeriodState
            state={engagement.periodState}
            periodUntil={engagement.periodUntil}
            asOfOn={engagement.asOfOn ?? undefined}
          />
        </InlineRow>
      )}
      primaryAction={primaryAction}
      secondaryActions={secondaryActions}
      notice={notice}
      facts={facts}
      overlays={overlays}
    >
      {(operator || detail.reviewers.length > 0) && (
        <EngagementTeamSection
          engagement={engagement}
          reviewers={detail.reviewers}
          currentMemberId={access.memberId}
          canManage={operator && !locked}
          busy={team.busy}
          inviteButtonRef={inviteButton}
          onInvite={() => {
            clearActiveDrawers();
            team.clearError();
            setInviting(true);
          }}
          onRemove={async (reviewer) => {
            const done = await team.remove(reviewer.memberId);
            if (done) toast.done(`${memberInSentence(reviewer)} no longer has access to this engagement.`);
            return done;
          }}
        />
      )}

      {(evidenceShown || canAddEvidence) && (
        <>
          <Region
            title={`Selected evidence (${totalEvidenceCount})`}
            headingId="selected-evidence-heading"
            level={2}
            isFocusTarget
            actions={addEvidence}
          >
            <ContentStack>
              {(selections.length > 0 || pinnedPolicies.length > 0 || pinnedPolicyRosters.length > 0) && detail.reviewSummary && (
                <Facts placement="page" aria-label="Review of checks and reports">
                  <MetadataListItem label="Accepted">
                    <Text hasTabularNumbers>{detail.reviewSummary.accepted}</Text>
                  </MetadataListItem>
                  <MetadataListItem label="Waiting for review">
                    <Text hasTabularNumbers>{detail.reviewSummary.waitingForReview}</Text>
                  </MetadataListItem>
                  <MetadataListItem label="Flagged">
                    <Text hasTabularNumbers>{detail.reviewSummary.flagged}</Text>
                  </MetadataListItem>
                </Facts>
              )}
              {selections.length > 0 && (
                <Rows aria-label="Pinned checks and reports">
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
                </Rows>
              )}
            </ContentStack>
          </Region>

          {(showPinnedPanel || showReviewerFeedback) && (
            <ContentStack>
              {showPinnedPanel && (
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
              )}

              {showReviewerFeedback && activeSelection && (
                <ReviewerFeedbackForms
                  access={access}
                  engagementId={engagement.id}
                  selection={activeSelection}
                  closeSignal={inlineFeedbackCloseSignal}
                  onOpenDrawer={clearPageDrawers}
                  onCommitted={() => { refreshLedger(); refreshDetail(); }}
                  onEngagementMissing={refreshDetail}
                  onAuthFailure={onAuthFailure}
                />
              )}
            </ContentStack>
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

          {(prowlerEvidence.length > 0 || prowlerChecks.length > 0) && (
            <PinnedProwlerEvidence
              items={prowlerEvidence}
              prowlerChecks={prowlerChecks}
              access={access}
              engagementId={engagement.id}
              activeSelection={activeSelection}
              onInspectCheck={onSelectItem}
              onAuthFailure={onAuthFailure}
            />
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
        </>
      )}

      {pinnedPolicies.length > 0 && (
        <PinnedPolicies
          items={pinnedPolicies}
          pointInTime={isPointInTime(engagement.assuranceType)}
          dispositions={dispositionsByTarget}
          activePolicy={inspectedPolicy}
          onInspect={(policy) => openPolicyInspect({ policyId: policy.policyId, revision: policy.revision })}
        />
      )}

      {pinnedPolicyRosters.length > 0 && (
        <PinnedPolicyRosters
          items={pinnedPolicyRosters}
          dispositions={dispositionsByTarget}
          activeRosterId={inspectedPolicyRosterId}
          onInspect={(roster) => openPolicyRosterInspect(roster.id)}
        />
      )}

      {detail.risks && detail.risks.length > 0 && (
        <PinnedRisks items={detail.risks} />
      )}

      {canReadPinned
        && ((detail.internalAudits?.length ?? 0)
          + (detail.managementReviews?.length ?? 0)
          + (detail.nonconformities?.length ?? 0) > 0) && (
        <PinnedGovernanceRecords
          engagementId={engagement.id}
          internalAudits={detail.internalAudits ?? []}
          managementReviews={detail.managementReviews ?? []}
          nonconformities={detail.nonconformities ?? []}
        />
      )}

      {engagement.scopeEntries && engagement.scopeEntries.length > 0 && (
        <Region title="Program scope" headingId="engagement-scope-heading" level={2}>
          <Rows aria-label="Program scope entries">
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
          </Rows>
        </Region>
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

      {(selectedIsoSoa || (canAddEvidence && isIso27001Engagement)) && (
        <SelectedIsoSoaSection
          key={`iso-soa:${engagement.id}:${selectedIsoSoa?.id ?? "none"}`}
          access={access}
          engagementId={engagement.id}
          soa={selectedIsoSoa}
          dispositions={isoSoaDispositions}
          canManage={canAddEvidence}
          canReview={canReviewSelections}
          inspectorRef={isoSoaInspector}
          onChanged={refreshDetail}
          onFeedbackCommitted={() => { refreshLedger(); refreshDetail(); }}
          onEngagementMissing={refreshDetail}
          onAuthFailure={onAuthFailure}
        />
      )}

      {(selectedRiskSnapshots.length > 0 || (canAddEvidence && isIso27001Engagement)) && (
        <SelectedRiskSnapshotsSection
          key={`risk-snapshots:${engagement.id}`}
          access={access}
          engagementId={engagement.id}
          snapshots={selectedRiskSnapshots}
          dispositionsBySnapshotId={riskSnapshotDispositions}
          canManage={canAddEvidence}
          canReview={canReviewSelections}
          inspectorRef={riskSnapshotInspector}
          onChanged={refreshDetail}
          onFeedbackCommitted={() => { refreshLedger(); refreshDetail(); }}
          onEngagementMissing={refreshDetail}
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
        <EngagementGitHubWindow
          key={engagement.id}
          access={access}
          detail={detail}
          onSelectSample={onSelectSample}
          onAuthFailure={onAuthFailure}
          onRefresh={refreshDetail}
        />
      )}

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

      {hasFeedbackTargets && (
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
          onRaiseNonconformity={(entry) => {
            clearActiveDrawers();
            setRaisingException(entry);
          }}
        />
      )}

      <Region title="Engagement details" headingId="engagement-details-heading" level={2}>
        <Facts placement="page">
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
              <TightStack>
                <DateText value={engagement.completedAt} withTime />
                {engagement.completedBy && <Person person={engagement.completedBy} inline />}
              </TightStack>
            </MetadataListItem>
          )}
          {engagement.revokedAt && (
            <MetadataListItem label="Revoked">
              <TightStack>
                <DateText value={engagement.revokedAt} withTime />
                {engagement.revokedByMemberId
                  && named(engagement.revokedBy, engagement.revokedByMemberId, engagement.revokedByDisplayName)}
              </TightStack>
            </MetadataListItem>
          )}
        </Facts>
      </Region>
    </Page>
  );
}
