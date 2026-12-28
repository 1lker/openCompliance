import { shortcuts } from "../ui/shortcuts";
import { RegisterPins } from "./PinnedGovernanceRecords";
import { LinkedAssessments } from "../assessments/Assessments";
import { translate, inlineCount } from "../i18n/auditEngagements";
import { listPopulations } from "./populationsTransport";
import { listRequests } from "./requestsTransport";
import { auditEngagementKeys } from "./queries";
import { TabCount } from "../ui/layout/TabCount";
import { Banner } from "@astryxdesign/core/Banner";
import { frameworkName } from "../framework-packs/frameworkFamilies";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { useAnnounce } from "@astryxdesign/core/hooks";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { useTranslation } from "react-i18next";
import { RecordNavigation, type PanelSection } from "../ui/layout/RecordNavigation";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type RefObject } from "react";
import { loadSession, type WorkspaceAccess } from "../api";
import { noteOwnCompletion } from "../access-ended/accessEnded";
import { SELF_REPORTED } from "../evidence/CheckSourceFacts";
import { captureExpandedMenuTrigger, restoreTriggerFocus } from "../shared/formFocus";
import { setupChecklistKeys } from "../home/setupChecklist";
import { governanceKeys, useEveryGovernanceRecord } from "../internal-audits/queries";
import { nonconformityHref } from "../internal-audits/route";
import { listNonconformities } from "../internal-audits/transport";
import { myWorkKeys } from "../my-work/queries";
import { memberInSentence } from "../people/personRecord";
import { useMemberPeople } from "../people/useMemberPeople";
import type { EngagementListParams } from "./types";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { RecordNotFound } from "../ui/states";
import { clearToasts, useActionToast } from "../ui/feedback";
import { formatCount, formatDate, isOpenEnded } from "../ui/format";
import { ContentStack, Facts, InlineFacts, InlineRow, ListRow, Page, PageFailure, Rows, TightStack, TruncatedMachineValue } from "../ui/layout";
import { PageHostProvider, type BreadcrumbSegment } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { Mark } from "../ui/marks/Mark";
import { FormDialog } from "../ui/overlay/Dialogs";
import {
  ACTIVE_MODAL_SELECTOR,
  focusAfterClosingModals,
  hasOpenMenuOrListbox,
  isDialogElementOpen,
  OverlayPresence,
} from "../ui/overlay/OverlayPresence";
import { PageHeaderMenu } from "../ui/PageHeader";
import { Person, personName, personStatus, type PersonRecord } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { Region } from "../ui/Region";
import { useEngagementProcessingExportsQuery } from "../processing-activities/queries";
import { DispositionText } from "../ui/status/DispositionText";
import { canChangeMembers, lacksViewCapability, meets, reachesSection } from "../workspace-session/capabilities";
import OneTimeCodeDialog from "../members/OneTimeCodeDialog";
import type { MemberRow, OneTimeCode } from "../members/transport";
import { HandoffExportPanel } from "../handoff-package/HandoffExportPanel";
import { opinionFact } from "./opinionNotice";
import { loadHandoffExports } from "../handoff-package/transport";
import { auditReadinessWords } from "../framework-packs/Readiness";
import { heldPeriods, NeverInScope, neverInScopeRetiredOn, ScopeDates } from "../program-scope/ScopeStatus";
import AddEvidenceDrawer from "./AddEvidenceDrawer";
import AssuranceChanges from "./AssuranceChanges";
import { assuranceLabel, isAuditTypeStated, isPointInTime, type EngagementScopeEntry } from "./assurance";
import ControlInspectDrawer from "./ControlInspectDrawer";
import { EngagementCommandDialogs, reasonDescription, type EngagementDialog } from "./EngagementCommandDialogs";
import EngagementContinuity from "./EngagementContinuity";
import type { PhaseKind } from "./phasesTransport";
import EngagementPopulations from "./EngagementPopulations";
import EngagementRequests from "./EngagementRequests";
import { EngagementFeedbackSection } from "./EngagementFeedbackSection";
import EngagementGitHubWindow from "./EngagementGitHubWindow";
import EngagementProcessingExports from "./EngagementProcessingExports";
import { AccessWindowText } from "./EngagementList";
import { EngagementOutcome, type OpenPoint } from "./EngagementOutcome";
import { EngagementRecordSkeleton } from "./EngagementsSkeleton";
import { EngagementLifecycleState, EngagementPeriodState } from "./EngagementStates";
import { EngagementTeamSection } from "./EngagementTeamSection";
import ExceptionToNonconformityDrawer from "./ExceptionToNonconformityDrawer";
import { ExportRestrictionsDialog } from "./ExportRestrictionsDrawer";
import { FollowUpThreadPanel } from "./FollowUpThreadPanel";
import {
  applicabilityStatementSelectionKey,
  buildHandoffRecordTitles,
  controlSelectionKey,
  countSelectedEvidence,
  engagementHref,
  followUpsForTarget,
  formatSelectionLabel,
  isReviewerInspectableSelection,
  isTombstonedUnredactedCheck,
  dayBefore,
  latestDispositionsByTarget,
  parseEngagementSection,
  buildEngagementsSearch,
  pinnedSelectionLabel,
  policyRosterTargetKey,
  policyVersionSelectionKey,
  restrictedExportClassLabel,
  selectionKey,
  selectionMatches,
  selectionTitles,
  withdrawnByPerson,
  type EngagementSectionId,
  wasInvited,
} from "./helpers";
import InviteReviewerDrawer from "./InviteReviewerDrawer";
import PinnedControls from "./PinnedControls";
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
import EngagementResponsibilities from "./EngagementResponsibilities";
import { RequirementsNotApplicable } from "./RequirementsNotApplicable";
import { frameworkLevelName } from "../framework-packs/frameworkLevel";
import { knownAreaLabel } from "../workspace-nav";
import { outsideLevelWords } from "../framework-packs/pack-display";
import { translate as controlsText } from "../i18n/controlsFrameworks";
import SelectedIsoSoaSection from "./SelectedIsoSoaSection";
import SelectedRiskSnapshotsSection from "./SelectedRiskSnapshotsSection";
import SetAuditTypeDialog from "./SetAuditTypeDialog";
import { listAuditEngagements, withdrawAuditCheckRevision, withdrawAuditExternalReport } from "./transport";
import type {
  AuditEngagement,
  AuditFeedbackEvent,
  AuditSelection,
  DispositionSelection,
  EngagementReviewer,
  FeedbackSelection,
  ManualFeedbackTarget,
  PinnedSelection,
  ReviewEvidenceKind,
} from "./types";
import { useStableRequestId } from "./useStableRequestId";
import { useEngagementDetail } from "./useEngagementDetail";
import { useEngagementFeedbackLedger } from "./useEngagementFeedback";
import { useEngagementTeam } from "./useEngagementTeam";
import { ActionLink } from "../ui/layout/ActionLink";
import { TextLink } from "../ui/layout/TextLink";
import { PinnedPages } from "./PinnedPages";

export type { EngagementSectionId } from "./helpers";

const MENU_OR_LISTBOX_SELECTOR =
  '[role="menu"], [role="menubar"], [role="menuitem"], [role="menuitemcheckbox"], [role="menuitemradio"], [role="listbox"], [role="option"]';

const EVIDENCE_REVIEW_KINDS: ReadonlySet<ReviewEvidenceKind> = new Set([
  "check",
  "report",
  "document_version",
  "evidence_request_upload",
  "control",
  "manual_evidence",
  "prowler_evidence",
]);

function isEditableTarget(target: EventTarget | null, isComposing = false): boolean {
  if (isComposing) return true;
  if (!(target instanceof Element)) return false;
  if (target instanceof HTMLElement && target.isContentEditable) return true;
  return target.closest(
    'input, textarea, select, [contenteditable="true"], [contenteditable=""], [contenteditable="plaintext-only"], [role="textbox"], [role="searchbox"], [role="combobox"]',
  ) !== null;
}

function hasAnyOpenDialog(): boolean {
  if (typeof document === "undefined") return false;
  if (document.querySelector(ACTIVE_MODAL_SELECTOR)) return true;
  return Array.from(document.querySelectorAll<HTMLDialogElement>("dialog")).some((dialog) =>
    isDialogElementOpen(dialog),
  );
}

/** The tab that holds the work of a phase; the report is written outside Open Compliance. */
const PHASE_SECTIONS: Partial<Record<PhaseKind, EngagementSectionId>> = {
  planning: "team",
  observation: "samples",
  evidence: "requests",
  fieldwork: "evidence",
  follow_ups: "feedback",
};

function RequestCount({ access, id }: { access: WorkspaceAccess; id: string }) {
  const list = useQuery({
    queryKey: auditEngagementKeys.requests(access, id),
    queryFn: ({ signal }) => listRequests(id, withRequestTimeout(signal)),
  });
  return <TabCount value={list.data?.requests.length} />;
}

function SampleCount({ access, id }: { access: WorkspaceAccess; id: string }) {
  const list = useQuery({
    queryKey: auditEngagementKeys.populations(access, id),
    queryFn: ({ signal }) => listPopulations(id, withRequestTimeout(signal)),
  });
  return <TabCount value={list.data?.populations.reduce((total, item) => total + item.sampleCount, 0)} />;
}

type ScopeStretches = NonNullable<EngagementScopeEntry["inScope"]>;

/** `In scope <dates>` for every stretch that held a day; an entry none of whose stretches did says so once, from its newest. */
function ScopeEntryDates({ inScope }: { inScope: ScopeStretches }) {
  const { t: auditT } = useTranslation("audit-engagements");
  const held = heldPeriods(inScope);
  const newest = inScope[inScope.length - 1];
  const never = held.length === 0 && newest ? neverInScopeRetiredOn(newest.inScopeFrom, newest.retiredOn) : undefined;
  if (never) return <NeverInScope retiredOn={never} />;
  return (
    <>{auditT("inScope")}{" "}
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
  register,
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
  onStartNext,
  onEngagementMissing,
  onAuthFailure,
  headingRef,
}: {
  access: WorkspaceAccess;
  register: EngagementListParams & { after?: string };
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
  /** Opens the create form with this engagement's scope, team and requests. */
  onStartNext: (engagement: AuditEngagement) => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
  headingRef: RefObject<HTMLHeadingElement | null>;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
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
    clearRevokeError,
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

  // Saved records-of-processing exports attached to the engagement: readable by an operator who manages the program
  // and by the engagement's audit team while their access lasts.
  const processingExports = useEngagementProcessingExportsQuery(
    access,
    engagementId,
    detail !== undefined && detail !== null && (access.role === "reviewer"
      ? !detail.engagement.revokedAt
      : access.role === "operator" && meets(access, "program_management:workspace")),
  );

  const announce = useAnnounce();
  const { search: routeSearch, onNavigateSearch: navigateWorkspaceSearch } = useWorkspaceRoute();
  const requestedSection = parseEngagementSection(new URLSearchParams(routeSearch).get("section"));
  const selectSection = useCallback(
    (nextId: string) => {
      const next = parseEngagementSection(nextId) ?? "overview";
      navigateWorkspaceSearch(buildEngagementsSearch({ ...register, engagementId, section: next }), { settled: true, replace: true });
    },
    [engagementId, navigateWorkspaceSearch, register],
  );
  const pendingInspectRef = useRef<Extract<
    FeedbackSelection,
    { kind: "manual_evidence" | "iso27001_soa" | "risk_snapshot" }
  > | null>(null);

  const people = useMemberPeople(access);
  const named = (person: PersonRecord | null | undefined, memberId: string, displayName: string | null | undefined) => person
    ? (
      <Person
        person={person}
        markers={person.id === access.memberId ? translate("you") : undefined}
        inline
      />
    )
    : displayName
    ? (
      <Person
        person={{ id: memberId, displayName, active: true }}
        markers={memberId === access.memberId ? translate("you") : undefined}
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
  const [editingRestrictions, setEditingRestrictions] = useState(false);
  const [withdrawingSelection, setWithdrawingSelection] = useState<PinnedSelection>();
  const [withdrawReason, setWithdrawReason] = useState("");
  const [withdrawSubmitted, setWithdrawSubmitted] = useState(false);
  const [withdrawBusy, setWithdrawBusy] = useState(false);
  const [withdrawError, setWithdrawError] = useState("");
  const withdrawController = useRef<AbortController | null>(null);
  const { getRequestId: getWithdrawRequestId, rotateRequestId: rotateWithdrawRequestId } = useStableRequestId(
    JSON.stringify([
      engagementId,
      withdrawingSelection ? selectionKey(withdrawingSelection) : "",
      withdrawReason.trim(),
    ]),
  );
  const restrictionsTriggerRef = useRef<HTMLElement | null>(null);
  const withdrawTriggerRef = useRef<HTMLElement | null>(null);
  const selectionMenuRefs = useRef(new Map<string, HTMLButtonElement | null>());
  const [threadEntryIds, setThreadEntryIds] = useState<ReadonlySet<string>>(() => new Set());
  const [raisingException, setRaisingException] = useState<AuditFeedbackEvent | null>(null);
  useEffect(() => () => withdrawController.current?.abort(), []);
  const [inspectedPolicy, setInspectedPolicy] = useState<{ policyId: string; revision: number } | null>(null);
  const [inspectedPolicyRosterId, setInspectedPolicyRosterId] = useState<string | null>(null);
  const [inspectedControl, setInspectedControl] = useState<{ controlId: string; revision: number } | null>(null);
  const [activeFeedback, setActiveFeedback] = useState<{
    target: DispositionSelection;
    label: string;
    mode: Exclude<FeedbackDrawerKind, null>;
  } | null>(null);
  const addEvidenceButton = useRef<HTMLButtonElement>(null);
  const actionsMenuRef = useRef<HTMLButtonElement>(null);
  const pinnedHeadingRef = useRef<HTMLHeadingElement>(null);
  const detailFocusNonceRef = useRef(0);
  const [pendingDetailFocus, setPendingDetailFocus] = useState<{ itemKey: string; nonce: number } | null>(null);
  const [exporting, setExporting] = useState(false);
  const [signingConfigured, setSigningConfigured] = useState(false);
  const [continuityStatus, setContinuityStatus] = useState<{ githubConnected: boolean; hasContent: boolean } | null>(null);
  const lastClickedButtonRef = useRef<HTMLButtonElement | null>(null);
  useEffect(() => {
    setContinuityStatus(null);
  }, [engagementId]);
  const policyInspectOpenerRef = useRef<HTMLElement | null>(null);
  const pendingInspectFocusRestoreRef = useRef(false);
  const inspectFocusCleanupRef = useRef<(() => void) | null>(null);
  const drawerFocusCleanupRef = useRef<(() => void) | null>(null);
  const addingEvidenceRef = useRef(addingEvidence);
  addingEvidenceRef.current = addingEvidence;
  const invitingRef = useRef(inviting);
  invitingRef.current = inviting;
  const policyPeekActiveRef = useRef(false);
  policyPeekActiveRef.current = Boolean(inspectedPolicy || inspectedPolicyRosterId || inspectedControl || activeFeedback);
  const scheduleDrawerFocus = useCallback((getTarget: () => HTMLElement | null | undefined) => {
    drawerFocusCleanupRef.current?.();
    drawerFocusCleanupRef.current = focusAfterClosingModals(getTarget);
  }, []);
  useEffect(() => () => {
    inspectFocusCleanupRef.current?.();
    inspectFocusCleanupRef.current = null;
    drawerFocusCleanupRef.current?.();
    drawerFocusCleanupRef.current = null;
  }, []);
  useEffect(() => {
    const onClickCapture = (event: MouseEvent) => {
      lastClickedButtonRef.current =
        event.target instanceof Element ? event.target.closest<HTMLButtonElement>("button") : null;
    };
    document.addEventListener("click", onClickCapture, true);
    return () => document.removeEventListener("click", onClickCapture, true);
  }, []);
  useEffect(() => {
    inspectFocusCleanupRef.current?.();
    inspectFocusCleanupRef.current = null;
    drawerFocusCleanupRef.current?.();
    drawerFocusCleanupRef.current = null;
    pendingInspectFocusRestoreRef.current = false;
    policyInspectOpenerRef.current = null;
    pendingInspectRef.current = null;
    setInspectedPolicy(null);
    setInspectedPolicyRosterId(null);
    setInspectedControl(null);
    setActiveFeedback(null);
    setPendingDetailFocus(null);
    setSigningConfigured(false);
  }, [access.memberId, access.role, access.workspaceId, engagementId]);
  useLayoutEffect(() => {
    if (inspectedPolicy || inspectedPolicyRosterId || inspectedControl || !pendingInspectFocusRestoreRef.current) return;
    pendingInspectFocusRestoreRef.current = false;
    const saved = policyInspectOpenerRef.current;
    policyInspectOpenerRef.current = null;
    const fallback = saved && saved.isConnected ? saved : headingRef.current;
    if (!fallback || !fallback.isConnected) return;
    inspectFocusCleanupRef.current?.();
    inspectFocusCleanupRef.current = focusAfterClosingModals(() => (
      policyPeekActiveRef.current || !fallback.isConnected ? null : fallback
    ));
  }, [headingRef, inspectedControl, inspectedPolicy, inspectedPolicyRosterId]);
  useEffect(() => {
    if (exporting) clearToasts();
  }, [exporting]);
  const [issuedCode, setIssuedCode] = useState<{
    member: MemberRow; code: OneTimeCode;
    /** Where focus goes once the link is copied. */
    opener?: HTMLElement | null;
  }>();
  const issuedCodeRef = useRef(issuedCode);
  issuedCodeRef.current = issuedCode;
  const inviteButton = useRef<HTMLButtonElement>(null);
  const handleHandoffClose = useCallback(() => setExporting(false), []);
  const handleHandoffMissing = useCallback(() => {
    setExporting(false);
    refreshDetail();
  }, [refreshDetail]);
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
    drawerFocusCleanupRef.current?.();
    drawerFocusCleanupRef.current = null;
    pendingInspectFocusRestoreRef.current = false;
    policyInspectOpenerRef.current = null;
    setInspectedPolicy(null);
    setInspectedPolicyRosterId(null);
    setInspectedControl(null);
    setActiveFeedback(null);
    setExporting(false);
    setAddingEvidence(false);
    setInviting(false);
    setRaisingException(null);
  }
  function clearActiveDrawers() {
    clearPageDrawers();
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
  function openControlInspect(control: { controlId: string; revision: number }) {
    const trigger = captureInspectOpener();
    clearActiveDrawers();
    policyInspectOpenerRef.current = trigger;
    setInspectedControl(control);
  }
  function openFeedbackDrawer(
    target: DispositionSelection,
    label: string,
    mode: Exclude<FeedbackDrawerKind, null>,
  ) {
    clearActiveDrawers();
    setActiveFeedback({ target, label, mode });
  }
  const inspectPinnedSelection = useCallback(
    (selection: AuditSelection) => {
      detailFocusNonceRef.current += 1;
      setPendingDetailFocus({ itemKey: selectionKey(selection), nonce: detailFocusNonceRef.current });
      onSelectItem(selection);
    },
    [onSelectItem],
  );
  function inspectFeedbackTarget(target: FeedbackSelection) {
    switch (target.kind) {
      case "manual_evidence":
        clearActiveDrawers();
        if (manualInspector.current) {
          manualInspector.current(target);
        } else {
          pendingInspectRef.current = target;
          selectSection("evidence");
        }
        break;
      case "policy_version":
        openPolicyInspect({ policyId: target.policyId, revision: target.revision });
        break;
      case "policy_roster":
        openPolicyRosterInspect(target.policyRosterId);
        break;
      case "control":
        openControlInspect({ controlId: target.controlId, revision: target.revision });
        break;
      case "document_version":
      case "prowler_evidence":
        clearActiveDrawers();
        selectSection("evidence");
        break;
      case "risk":
      case "applicability_statement":
        clearActiveDrawers();
        selectSection("governance");
        break;
      case "iso27001_soa":
        clearActiveDrawers();
        if (isoSoaInspector.current) {
          isoSoaInspector.current();
        } else {
          pendingInspectRef.current = target;
          selectSection("governance");
        }
        break;
      case "risk_snapshot":
        clearActiveDrawers();
        if (riskSnapshotInspector.current) {
          riskSnapshotInspector.current(target.snapshotId);
        } else {
          pendingInspectRef.current = target;
          selectSection("governance");
        }
        break;
      case "check":
      case "report":
        inspectPinnedSelection(target);
        break;
    }
  }
  const hasRecordedFeedback = Boolean(
    detail?.hasFeedback
    || (detail?.engagement.openFollowUps ?? 0) > 0
    || detail?.engagement.state === "in_review"
    || (detail?.reviewSummary && (detail.reviewSummary.accepted > 0 || detail.reviewSummary.flagged > 0)),
  );
  const hasFeedbackTargets = Boolean(
    requestedSection === "feedback"
    || requestedFollowUpId
    || activeFeedback
    || hasRecordedFeedback
    || detail?.selections.length
    || detail?.manualEvidenceSelections?.length
    || detail?.policies?.length
    || detail?.policyRosters?.length
    || detail?.iso27001Soa
    || detail?.riskSnapshots?.length,
  );
  const {
    entries: feedbackEntries,
    followUpStates: feedbackFollowUpStates,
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

  // The ledger loads a page at a time; where each record stands must not depend on which pages are loaded.
  const recordFeedback = detail?.recordFeedback;
  const recordEntries = useMemo(() => {
    if (!recordFeedback) return feedbackEntries;
    const loaded = new Set(feedbackEntries.map((entry) => entry.id));
    return [...feedbackEntries, ...recordFeedback.entries.filter((entry) => !loaded.has(entry.id))];
  }, [feedbackEntries, recordFeedback]);
  const hasExceptionDispositions = useMemo(
    () => recordEntries.some((entry) => entry.kind === "disposition" && entry.disposition === "exception_noted"),
    [recordEntries],
  );
  const dispositionsByTarget = useMemo(
    () => latestDispositionsByTarget(recordEntries),
    [recordEntries],
  );
  const inspectedPolicyFollowUps = useMemo(
    () => (inspectedPolicy
      ? followUpsForTarget(recordEntries, {
          kind: "policy_version",
          policyId: inspectedPolicy.policyId,
          revision: inspectedPolicy.revision,
        })
      : []),
    [recordEntries, inspectedPolicy],
  );
  const inspectedRosterFollowUps = useMemo(
    () => (inspectedPolicyRosterId
      ? followUpsForTarget(recordEntries, {
          kind: "policy_roster",
          policyRosterId: inspectedPolicyRosterId,
        })
      : []),
    [recordEntries, inspectedPolicyRosterId],
  );
  const inspectedControlFollowUps = useMemo(
    () => (inspectedControl
      ? followUpsForTarget(recordEntries, {
          kind: "control",
          controlId: inspectedControl.controlId,
          revision: inspectedControl.revision,
        })
      : []),
    [recordEntries, inspectedControl],
  );
  const readEngagementNonconformities = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listNonconformities(access, { auditEngagementId: engagementId, before }, signal).then((page) => ({
        items: page.nonconformities,
        nextBefore: page.nextBefore,
      })),
    [access, engagementId],
  );
  // Program management opens this page; internal audits and their corrective actions ask for more.
  const readsCorrectiveActions = !lacksViewCapability(access, "internal-audits");
  const engagementNonconformities = useEveryGovernanceRecord(
    governanceKeys.engagementNonconformities(access, engagementId),
    readEngagementNonconformities,
    access.role === "operator" && readsCorrectiveActions && hasExceptionDispositions,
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
    return recordEntries.filter(
      (entry) => entry.kind === "disposition"
        && entry.selection.kind === "iso27001_soa"
        && entry.selection.soaVersionId === soaId,
    );
  }, [detail?.iso27001Soa?.id, recordEntries]);

  const riskSnapshotDispositions = useMemo(() => {
    const map = new Map<string, AuditFeedbackEvent[]>();
    for (const entry of recordEntries) {
      if (entry.kind === "disposition" && entry.selection.kind === "risk_snapshot") {
        const list = map.get(entry.selection.snapshotId) ?? [];
        list.push(entry);
        map.set(entry.selection.snapshotId, list);
      }
    }
    return map;
  }, [recordEntries]);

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

  const evidenceVisible = useMemo(() => {
    if (!detail) return false;
    const { engagement } = detail;
    const revoked = Boolean(engagement.revokedAt);
    const locked = revoked || engagement.state === "completed";
    const operator = access.role === "operator";
    const canReadPinned = operator || (access.role === "reviewer" && !revoked);
    const pinnedStatement = canReadPinned ? detail.applicabilityStatement : undefined;
    const selectedIsoSoa = canReadPinned ? detail.iso27001Soa : undefined;
    const selectedRiskSnapshots = canReadPinned ? detail.riskSnapshots ?? [] : [];
    const selectedCount = countSelectedEvidence(detail, canReadPinned);
    const hasGovernancePinned = Boolean(
      pinnedStatement
      || detail.githubWindowSample
      || selectedIsoSoa
      || selectedRiskSnapshots.length > 0
      || (canReadPinned && (detail.policies?.length ?? 0) > 0)
      || (canReadPinned && (detail.policyRosters?.length ?? 0) > 0)
      || (canReadPinned && (detail.risks?.length ?? 0) > 0),
    );
    const evidenceShown = !hasGovernancePinned || selectedCount > 0;
    const hasEvidence = evidenceShown || (operator && !locked) || isInvalidItem;
    if (!hasEvidence) return false;
    if (requestedSection === "evidence") return true;
    return requestedItem !== undefined && !requestedFollowUpId;
  }, [access.role, detail, isInvalidItem, requestedFollowUpId, requestedItem, requestedSection]);

  const selectableSelections = useMemo(() => {
    if (!detail) return [];
    if (access.role !== "reviewer") return detail.selections;
    return detail.selections.filter(isReviewerInspectableSelection);
  }, [access.role, detail]);

  const activeSelectableIndex = activeSelection
    ? selectableSelections.findIndex((item) => selectionMatches(item, activeSelection))
    : -1;
  const activeAllIndex = detail && activeSelection
    ? detail.selections.findIndex((item) => selectionMatches(item, activeSelection))
    : -1;
  const previousSelection = activeSelectableIndex > 0
    ? selectableSelections[activeSelectableIndex - 1]
    : activeSelectableIndex === -1 && activeAllIndex > 0 && detail
      ? [...detail.selections.slice(0, activeAllIndex)].reverse().find(isReviewerInspectableSelection)
      : undefined;
  const nextSelection = activeSelectableIndex >= 0 && activeSelectableIndex < selectableSelections.length - 1
    ? selectableSelections[activeSelectableIndex + 1]
    : activeSelectableIndex === -1 && activeAllIndex >= 0 && detail
      ? detail.selections.slice(activeAllIndex + 1).find(isReviewerInspectableSelection)
      : undefined;

  const shouldProbeHandoffSigning = Boolean(detail)
    && access.role === "operator"
    && !(detail?.engagement.state === "draft" && !detail.engagement.revokedAt);

  useEffect(() => {
    if (!shouldProbeHandoffSigning) {
      setSigningConfigured(false);
      return undefined;
    }
    const controller = new AbortController();
    void loadHandoffExports(engagementId, withRequestTimeout(controller.signal)).then(
      (history) => {
        if (!controller.signal.aborted) setSigningConfigured(history.signingConfigured);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(failure)) {
          onAuthFailure(failure);
          return;
        }
        // Leave Export handoff secondary when signing status cannot be determined;
        // HandoffExportPanel surfaces load failures when opened.
      },
    );
    return () => controller.abort();
  }, [access.memberId, access.role, access.workspaceId, engagementId, onAuthFailure, shouldProbeHandoffSigning]);

  useEffect(() => {
    if (!pendingDetailFocus || detailLoading || !detail || !evidenceVisible || evidenceLoading) return;
    if (!activeSelection || selectionKey(activeSelection) !== pendingDetailFocus.itemKey) return;
    const heading = pinnedHeadingRef.current;
    if (!heading) {
      if (evidenceError) setPendingDetailFocus(null);
      return;
    }
    const label = pinnedSelectionLabel(activeSelection);
    const frame = window.requestAnimationFrame(() => {
      scheduleDrawerFocus(() => pinnedHeadingRef.current);
      announce(translate("showingLabel", { label }));
      setPendingDetailFocus((current) =>
        current && current.nonce === pendingDetailFocus.nonce ? null : current,
      );
    });
    return () => window.cancelAnimationFrame(frame);
  }, [
    activeSelection,
    announce,
    detail,
    detailLoading,
    evidenceError,
    evidenceLoading,
    evidenceVisible,
    pendingDetailFocus,
    scheduleDrawerFocus,
  ]);

  useEffect(() => {
    if (!evidenceVisible || (!previousSelection && !nextSelection)) return undefined;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
      if (isEditableTarget(event.target, event.isComposing)) return;
      if (hasAnyOpenDialog()) return;
      if (hasOpenMenuOrListbox()) return;
      if (event.target instanceof Element && event.target.closest(MENU_OR_LISTBOX_SELECTOR) !== null) return;
      if (event.key.toUpperCase() === shortcuts.next.text && nextSelection) {
        event.preventDefault();
        inspectPinnedSelection(nextSelection);
      } else if (event.key.toUpperCase() === shortcuts.previous.text && previousSelection) {
        event.preventDefault();
        inspectPinnedSelection(previousSelection);
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [evidenceVisible, inspectPinnedSelection, nextSelection, previousSelection]);

  useEffect(() => {
    if (!focusSelectedEvidence || !evidenceVisible || detailLoading || !detail) return;
    window.requestAnimationFrame(() => {
      document.getElementById("selected-evidence-heading")?.focus();
    });
    onSelectedEvidenceFocused();
  }, [detail, detailLoading, evidenceVisible, focusSelectedEvidence, onSelectedEvidenceFocused]);

  useEffect(() => {
    const pending = pendingInspectRef.current;
    if (!pending) return;
    if (pending.kind === "manual_evidence" && manualInspector.current) {
      pendingInspectRef.current = null;
      manualInspector.current(pending);
    } else if (pending.kind === "iso27001_soa" && isoSoaInspector.current) {
      pendingInspectRef.current = null;
      isoSoaInspector.current();
    } else if (pending.kind === "risk_snapshot" && riskSnapshotInspector.current) {
      pendingInspectRef.current = null;
      riskSnapshotInspector.current(pending.snapshotId);
    }
  }, [detail, requestedSection]);

  const { t } = useTranslation("recordNavigation");
  useRecordTitle(detail?.engagement.title);

  const crumbs = (
    <Breadcrumbs label={auditT("auditEngagementNavigation")}>
      <BreadcrumbItem href={engagementHref(register)}>{auditT("auditEngagements")}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{detail?.engagement.title ?? auditT("auditEngagement")}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detailLoading && !detail) {
    return (
      <PageHostProvider areaTabs={null}>
        <Page type="record" hideHeader>
          <ContentStack>
            <WayfindingBreadcrumbs
              label={auditT("auditEngagementNavigation")}
              areaBreadcrumbs={[{ label: auditT("audits") }]}
              screenBreadcrumbs={crumbs}
            />
            <EngagementRecordSkeleton />
          </ContentStack>
        </Page>
      </PageHostProvider>
    );
  }

  if (detailMissing) {
    return (
      <PageHostProvider areaTabs={null} title={auditT("auditEngagement")} areaBreadcrumbs={[{ label: auditT("audits") }]}>
        <Page type="record" breadcrumbs={crumbs} title={auditT("auditEngagement")}>
          <RecordNotFound
            title={auditT("engagementUnavailable")}
            description={auditT("thisEngagementCouldNotBeFoundOrIsNo")}
            back={{ href: engagementHref(register), label: auditT("backToEngagements") }}
          />
        </Page>
      </PageHostProvider>
    );
  }

  if (detailError && !detail) {
    return (
      <PageHostProvider areaTabs={null} title={auditT("auditEngagement")} areaBreadcrumbs={[{ label: auditT("audits") }]}>
        <Page type="record" breadcrumbs={crumbs} title={auditT("auditEngagement")}>
          <PageFailure
            kind="load"
            title={detailError}
            onRetry={refreshDetail}
          />
        </Page>
      </PageHostProvider>
    );
  }

  if (!detail) return null;

  const { engagement, selections } = detail;
  const revoked = Boolean(engagement.revokedAt);
  const completed = engagement.state === "completed";
  const locked = revoked || completed;
  const operator = access.role === "operator";
  const canManageProgram = operator && meets(access, "program_management:workspace");
  const restrictedClasses = engagement.restrictedExportClasses ?? [];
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
  const requirementsNotApplicable = canReadPinned ? detail.requirementsNotApplicable ?? [] : [];
  const excludedInStatement = canReadPinned ? detail.requirementsExcludedInStatement ?? 0 : 0;
  const hasNotApplicableSection = requirementsNotApplicable.length > 0 || excludedInStatement > 0;
  const pinnedPolicies = canReadPinned ? detail.policies ?? [] : [];
  const pinnedPolicyRosters = canReadPinned ? detail.policyRosters ?? [] : [];
  const pinnedControls = canReadPinned ? detail.controls ?? [] : [];
  const manualSelections = canReadPinned ? detail.manualEvidenceSelections ?? [] : [];
  const prowlerEvidence = canReadPinned ? detail.prowlerEvidence ?? [] : [];
  const pinnedStatement = canReadPinned ? detail.applicabilityStatement : undefined;
  const documentVersions = canReadPinned ? detail.documentVersions ?? [] : [];
  const titles = selectionTitles(
    selections,
    manualSelections,
    pinnedPolicies,
    pinnedPolicyRosters,
    selectedIsoSoa,
    selectedRiskSnapshots,
    documentVersions,
    pinnedControls,
    canReadPinned ? detail.risks ?? [] : [],
    pinnedStatement,
    prowlerEvidence,
  );
  const menuItems = [
    ...(canManageProgram && !engagement.revokedAt
      ? [{ label: auditT("startNextAudit"), onClick: () => { clearActiveDrawers(); onStartNext(engagement); } }] : []),
    ...(operator && !locked && !isAuditTypeStated(engagement.assuranceType)
      ? [{ label: auditT("setAuditType"), onClick: () => { clearActiveDrawers(); setSettingType(true); } }] : []),
    ...(canManageProgram && !locked
      ? [{
        label: auditT("editExportRestrictions"),
        onClick: () => {
          restrictionsTriggerRef.current = captureExpandedMenuTrigger()
            ?? document.querySelector<HTMLElement>(`button[aria-label="${CSS.escape(translate("moreEngagementActions"))}"]`);
          clearActiveDrawers();
          setEditingRestrictions(true);
        },
      }] : []),
    ...(operator && !locked && engagement.accessEndsOn && !isOpenEnded(engagement.accessEndsOn)
      ? [{ label: auditT("extendAccess"), onClick: () => { clearActiveDrawers(); setDialog("extend" as const); } }] : []),
    ...((operator || leadReviewer) && !locked
      ? [{ label: auditT("completeEngagement"), onClick: () => { clearActiveDrawers(); setDialog("complete" as const); } }] : []),
    ...(operator && completed && !revoked
      ? [{ label: auditT("reopen"), onClick: () => { clearActiveDrawers(); setDialog("reopen" as const); } }] : []),
    ...(operator && !revoked ? [
      { type: "divider" as const },
      { label: auditT("revokeEngagement"), variant: "destructive" as const, onClick: () => { clearActiveDrawers(); clearRevokeError(); setRevokeOpen(true); } },
    ] : []),
  ];
  function openWithdrawSelection(selection: PinnedSelection) {
    withdrawTriggerRef.current = selectionMenuRefs.current.get(selectionKey(selection)) ?? captureExpandedMenuTrigger();
    rotateWithdrawRequestId();
    setWithdrawingSelection(selection);
    setWithdrawReason("");
    setWithdrawSubmitted(false);
    setWithdrawError("");
  }
  function closeWithdrawSelection() {
    if (withdrawBusy) return;
    setWithdrawingSelection(undefined);
    const trigger = withdrawTriggerRef.current;
    withdrawTriggerRef.current = null;
    restoreTriggerFocus(trigger);
  }
  const trimmedWithdrawReason = withdrawReason.trim();
  const withdrawReasonError = !trimmedWithdrawReason
    ? auditT("enterAReasonForWithdrawingAccess")
    : codePointLength(trimmedWithdrawReason) > TEXT_MAX
      ? auditT("useUpToLimitCharacters", { limit: formatCount(TEXT_MAX) })
      : undefined;
  async function confirmWithdrawSelection() {
    setWithdrawSubmitted(true);
    if (!withdrawingSelection || withdrawReasonError || withdrawBusy) return;
    withdrawController.current?.abort();
    const controller = new AbortController();
    withdrawController.current = controller;
    setWithdrawBusy(true);
    setWithdrawError("");
    const signal = withRequestTimeout(controller.signal);
    const actor = { workspaceId: access.workspaceId, memberId: access.memberId };
    const requestId = getWithdrawRequestId("audit-withdraw");
    try {
      if (withdrawingSelection.kind === "check") {
        await withdrawAuditCheckRevision(
          engagement.id,
          withdrawingSelection.checkId,
          withdrawingSelection.evidenceRevisionDigest,
          actor,
          trimmedWithdrawReason,
          requestId,
          signal,
        );
      } else {
        await withdrawAuditExternalReport(
          engagement.id,
          withdrawingSelection.findingId,
          withdrawingSelection.reportId,
          actor,
          trimmedWithdrawReason,
          requestId,
          signal,
        );
      }
      if (controller.signal.aborted) return;
      rotateWithdrawRequestId();
      setWithdrawingSelection(undefined);
      toast.done(auditT("accessWithdrawn"));
      refreshDetail();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) onAuthFailure(failure);
      else if (apiErrorCode(failure) === "request_id_reused") {
        rotateWithdrawRequestId();
        setWithdrawError(auditT("thisRequestConflictsWithAnEarlierWithdrawalTryAgain"));
      } else setWithdrawError(auditT("accessCouldNotBeWithdrawnTryAgain"));
    } finally {
      if (!controller.signal.aborted) setWithdrawBusy(false);
    }
  }
  async function runCommand(name: "release" | "complete" | "reopen" | "access", body?: { reason?: string; accessEndsOn?: string }, done?: string) {
    if (await team.command(name, body)) {
      // Completing the reviewer's last audit ends their session too: the sign-in screen then says why.
      if (name === "complete" && access.role === "reviewer") {
        await loadSession().catch((error: unknown) => { if (isAuthError(error)) noteOwnCompletion(engagement.title); });
      }
      setDialog(undefined);
      if (done) toast.done(done);
      scheduleDrawerFocus(() => headingRef.current);
    }
  }
  async function issueSignInLink(reviewer: EngagementReviewer) {
    const change = await team.newSignInLink(reviewer.memberId);
    if (!change) return;
    if ("refused" in change) {
      toast.failed(change.refused);
      return;
    }
    // The menu has given focus back to its button by now.
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (change.accessCode) setIssuedCode({ member: change.member, code: change.accessCode, opener });
  }
  const selectedEvidenceCount = countSelectedEvidence(detail, canReadPinned);
  const hasGovernancePinned = Boolean(
    pinnedStatement
    || detail.githubWindowSample
    || selectedIsoSoa
    || selectedRiskSnapshots.length > 0
    || pinnedPolicies.length > 0
    || pinnedPolicyRosters.length > 0
    || (canReadPinned && (detail.risks?.length ?? 0) > 0),
  );
  const evidenceShown = !hasGovernancePinned || selectedEvidenceCount > 0;
  const canAddEvidence = operator && !locked;
  const heldPolicyIds = [...new Set(pinnedPolicies.map((policy) => policy.policyId))];
  const heldFrozenPolicyCount = pinnedPolicies.filter((policy) => policy.frozen).length;
  const heldDynamicPolicyIds = [...new Set(pinnedPolicies.filter((policy) => !policy.frozen).map((policy) => policy.policyId))];
  const heldPolicyCount = heldFrozenPolicyCount + heldDynamicPolicyIds.length;
  const addEvidence = canAddEvidence ? (
    <Button
      ref={addEvidenceButton}
      label={auditT("addEvidence")}
      variant="secondary"
      onClick={(event) => {
        event.currentTarget.focus();
        clearActiveDrawers();
        setAddingEvidence(true);
      }}
    />
  ) : undefined;

  const exportIsPrimary = !draft && operator && signingConfigured;
  const exportButton = (
    <Button
      label={auditT("exportHandoff")}
      variant={exportIsPrimary ? "primary" : "secondary"}
      onClick={(event) => {
        event.currentTarget.focus();
        clearActiveDrawers();
        setExporting(true);
      }}
    />
  );

  const primaryAction = draft ? (
    <Button
      label={auditT("releaseToAuditTeam")}
      variant="primary"
      isLoading={team.busy && !dialog}
      onClick={(event) => {
        event.currentTarget.focus();
        clearActiveDrawers();
        team.clearError();
        setDialog("release");
      }}
    />
  ) : exportIsPrimary ? exportButton : undefined;

  const secondaryActions = (!exportIsPrimary || menuItems.length > 0) ? (
    <>
      {!exportIsPrimary && exportButton}
      {menuItems.length > 0 && (
        <PageHeaderMenu ref={actionsMenuRef} label={auditT("moreEngagementActions")} items={menuItems} />
      )}
    </>
  ) : undefined;

  const showPinnedPanel = selections.length > 0 || isInvalidItem;
  const showReviewerFeedback = access.role === "reviewer" && !locked && activeSelection && !isInvalidItem
    && isReviewerInspectableSelection(activeSelection)
    && !isTombstonedUnredactedCheck(activeSelection);

  const hasNotice = Boolean(
    (detailStale && detailLoadedAt)
    || (revokeError && !revokeOpen)
    || (team.error && !dialog && !inviting)
    || (revoked && access.role === "operator")
    || (completed && !revoked),
  );

  const notice = hasNotice ? (
    <ContentStack>
      {detailStale && detailLoadedAt && (
        <PageFailure
          kind="refresh"
          title={auditT("engagementDetailsCouldNotBeRefreshed")}
          description={<>{auditT("showingDataLoadedAt")} <DateText value={detailLoadedAt} withTime />.</>}
          onRetry={refreshDetail}
        />
      )}

      {revokeError && !revokeOpen && <Banner status="error" role="alert" title={revokeError} />}
      {team.error && !dialog && !inviting && <Banner status="error" role="alert" title={team.error} />}

      {revoked && access.role === "operator" && (
        <Banner
          status="info"
          title={auditT("engagementRevoked")}
          description={auditT("assignedReviewerAccessHasBeenRevokedYouRetainRead")}
        />
      )}

      {completed && !revoked && (
        <Banner
          status="info"
          isDismissable
          title={auditT("engagementCompleted")}
          description={auditT("selectionsAndDispositionsAreReadOnlyAndTheAudit")}
        />
      )}
    </ContentStack>
  ) : undefined;

  const facts = (
    <Facts placement="page">
      <MetadataListItem label={auditT("auditType")}>
        {isAuditTypeStated(engagement.assuranceType)
          ? <Text>{assuranceLabel(engagement.assuranceType)}</Text>
          : operator && !locked
            ? (
              <TextLink
                onClick={() => {
                  clearActiveDrawers();
                  setSettingType(true);
                }}
              >{auditT("setAuditType")}</TextLink>
            )
            : <Text color="secondary">{auditT("notSet")}</Text>}
      </MetadataListItem>
      {engagement.asOfOn ? (
        <MetadataListItem label={auditT("asOfUTC")}>
          <DateText value={engagement.asOfOn} />
        </MetadataListItem>
      ) : (
        <MetadataListItem label={auditT("periodUTC")}>
          <Text hasTabularNumbers>
            <DateText value={engagement.periodFrom} /> – <DateText value={dayBefore(engagement.periodUntil)} />
          </Text>
        </MetadataListItem>
      )}
      <MetadataListItem label={auditT("access")}>
        <Text hasTabularNumbers><AccessWindowText engagement={engagement} /></Text>
      </MetadataListItem>
      {engagement.frameworkPack && (
        <MetadataListItem label={auditT("framework")}>
          <TightStack>
            <Mark kind="framework" id={engagement.frameworkPack.framework} inline>
              <Text>{auditT("valueEditionEdition", { value: frameworkName(engagement.frameworkPack), edition: engagement.frameworkPack.edition })}</Text>
            </Mark>
            {/* The figure below names its level itself; without one, as for an auditor, the level stands here. */}
            {detail.frameworkLevel && !detail.frameworkReadiness && (
              <Text type="supporting" color="secondary" hasTabularNumbers>
                {[
                  frameworkLevelName(detail.frameworkLevel),
                  outsideLevelWords(detail.frameworkLevel),
                  controlsText("frameworkLevel.since", { date: formatDate(detail.frameworkLevel.chosenAt) }),
                ].filter(Boolean).join(" · ")}
              </Text>
            )}
            {detail.frameworkReadiness && (
              <Text type="supporting" color="secondary" hasTabularNumbers>
                {auditReadinessWords(detail.frameworkReadiness)} {auditT("asOf2")}{" "}
                <DateText value={detail.frameworkReadiness.judgedOn} />
              </Text>
            )}
          </TightStack>
        </MetadataListItem>
      )}
      {engagement.auditorFirm && (
        <MetadataListItem label={auditT("auditorFirm")}>
          <Text>{engagement.auditorFirm}</Text>
        </MetadataListItem>
      )}
      <MetadataListItem label={auditT("auditOpinion")}>
        <Text>{opinionFact()}</Text>
      </MetadataListItem>
      {restrictedClasses.length > 0 && (
        <MetadataListItem label={auditT("exportRestrictions")}>
          <Text>{auditT("redactedOnly", { types: restrictedClasses.map(restrictedExportClassLabel).join(", ") })}</Text>
        </MetadataListItem>
      )}
      {canReadPinned && detail.featuresNotInMenu && (
        <MetadataListItem label={auditT("featuresNotInMenu")}>
          <Text>{detail.featuresNotInMenu.map(({ area, name }) => knownAreaLabel(area) ?? name).join(", ")}</Text>
        </MetadataListItem>
      )}
    </Facts>
  );

  const handoffRecordTitles = buildHandoffRecordTitles(selections, documentVersions);

  const overlays = (
    <>
      <EngagementCommandDialogs
        access={access}
        open={revokeOpen ? "revoke" : dialog}
        engagement={engagement}
        reviewers={detail.reviewers}
        reviewSummary={detail.reviewSummary}
        isReviewer={access.role === "reviewer"}
        menuTriggerRef={actionsMenuRef}
        busy={team.busy || revokeBusy}
        error={revokeOpen ? revokeError : team.error}
        onClose={() => { setDialog(undefined); setRevokeOpen(false); team.clearError(); clearRevokeError(); }}
        onRelease={() => {
          // The page shows a failure: the confirmation has no room for it.
          setDialog(undefined);
          void runCommand("release", {}, auditT("releasedToTheAuditTeam"));
        }}
        onExtend={(input) => void runCommand("access", input, auditT("accessExtended"))}
        onReopen={(input) => void runCommand("reopen", input, auditT("engagementReopened"))}
        onComplete={() => void runCommand("complete", {}, auditT("engagementCompleted2"))}
        onRevoke={() => {
          void confirmRevoke().then((revokedNow) => {
            if (!revokedNow) return;
            toast.done(auditT("engagementAccessRevoked"));
            scheduleDrawerFocus(() => headingRef.current);
          });
        }}
      />

      <HandoffExportPanel
        access={access}
        engagementId={engagementId}
        restrictedExportClasses={restrictedClasses}
        recordTitles={handoffRecordTitles}
        isOpen={exporting}
        onSigningConfiguredChange={setSigningConfigured}
        onClose={handleHandoffClose}
        onMissing={handleHandoffMissing}
        onAuthFailure={onAuthFailure}
      />

      <OverlayPresence value={canManageProgram && !locked && editingRestrictions}>
        <ExportRestrictionsDialog
          access={access}
          engagement={engagement}
          onStale={refreshDetail}
          onClose={() => {
            setEditingRestrictions(false);
            const trigger = restrictionsTriggerRef.current;
            restrictionsTriggerRef.current = null;
            restoreTriggerFocus(trigger);
          }}
          onSaved={() => {
            setEditingRestrictions(false);
            const trigger = restrictionsTriggerRef.current;
            restrictionsTriggerRef.current = null;
            restoreTriggerFocus(trigger);
            refreshDetail();
            onRevoked();
            toast.done(auditT("exportRestrictionsUpdated"));
          }}
          onAuthFailure={onAuthFailure}
        />
      </OverlayPresence>

      <FormDialog
        isOpen={withdrawingSelection !== undefined}
        onClose={closeWithdrawSelection}
        title={withdrawingSelection
          ? auditT("withdrawValue", { value: pinnedSelectionLabel(withdrawingSelection) })
          : auditT("withdrawAccess")}
        submitLabel={auditT("withdrawAccess2")}
        submitVariant="destructive"
        autoFocusCancel
        isSubmitting={withdrawBusy}
        error={withdrawError || undefined}
        onSubmit={() => void confirmWithdrawSelection()}
      >
        {withdrawingSelection && (
          <Text as="p">{auditT("withdrawRecordNotice", { record: pinnedSelectionLabel(withdrawingSelection) })}
          </Text>
        )}
        <TextArea
          label={auditT("reason2")}
          placeholder={auditT("explainWhyReviewerAccessIsBeingWithdrawn")}
          labelTooltip={reasonDescription()}
          value={withdrawReason}
          onChange={setWithdrawReason}
          maxLength={TEXT_MAX}
          isDisabled={withdrawBusy}
          status={withdrawSubmitted && withdrawReasonError ? { type: "error", message: withdrawReasonError } : undefined}
        />
      </FormDialog>

      <OverlayPresence value={operator && !locked && settingType}>
        <SetAuditTypeDialog
          access={access}
          engagement={engagement}
          onSaved={() => {
            setSettingType(false);
            refreshDetail();
            onRevoked();
            toast.done(auditT("auditTypeSet"));
          }}
          onStale={refreshDetail}
          onCancel={() => setSettingType(false)}
          onAuthFailure={onAuthFailure}
        />
      </OverlayPresence>

      <OverlayPresence value={operator && addingEvidence}>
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
          heldControlIds={pinnedControls.map((control) => control.controlId)}
          heldRiskIds={(detail.risks ?? []).map((risk) => risk.id)}
          heldDocuments={documentVersions}
          heldRegisterIds={detail.governanceRecords?.map(item => item.id)}
          heldInternalAuditIds={(detail.internalAudits ?? []).map((item) => item.id)}
          heldManagementReviewIds={(detail.managementReviews ?? []).map((item) => item.id)}
          heldNonconformityIds={(detail.nonconformities ?? []).map((item) => item.id)}
          heldIsoSoaVersionId={selectedIsoSoa?.id ?? null}
          heldRiskSnapshotIds={selectedRiskSnapshots.map((item) => item.id)}
          heldCount={selectedEvidenceCount
            + heldPolicyCount + pinnedPolicyRosters.length
            + (detail.risks?.length ?? 0) + (engagement.scopeEntries?.length ?? 0)
            + (detail.vendorIds?.length ?? 0) + (pinnedStatement ? 1 : 0) + (detail.githubWindowSample ? 1 : 0)
            + (selectedIsoSoa ? 1 : 0) + selectedRiskSnapshots.length
            + (detail.governanceRecords?.length ?? 0) + (detail.internalAudits?.length ?? 0) + (detail.managementReviews?.length ?? 0)
            + (detail.nonconformities?.length ?? 0)}
          onAdded={(added) => {
            setAddingEvidence(false);
            refreshDetail();
            toast.done(added ? auditT("evidenceAddedToTheEngagement") : auditT("theEngagementAlreadyHeldThisEvidence"));
            scheduleDrawerFocus(() => (addingEvidenceRef.current ? null : (addEvidenceButton.current ?? headingRef.current)));
          }}
          onPartialCommit={refreshDetail}
          onEngagementMissing={() => {
            setAddingEvidence(false);
            refreshDetail();
          }}
          onClose={() => {
            setAddingEvidence(false);
            scheduleDrawerFocus(() => (addingEvidenceRef.current ? null : (addEvidenceButton.current ?? headingRef.current)));
          }}
          onAuthFailure={onAuthFailure}
        />
      </OverlayPresence>

      {operator && (
        <InviteReviewerDrawer
          access={access}
          isOpen={inviting}
          team={detail.reviewers}
          busy={team.busy}
          error={team.error}
          onClose={() => {
            setInviting(false);
            scheduleDrawerFocus(() => (invitingRef.current || issuedCodeRef.current ? null : inviteButton.current));
          }}
          onSubmit={(input, name) => {
            void team.invite(input).then((invited) => {
              if (!invited) return;
              setInviting(false);
              if (invited.accessCode) {
                setIssuedCode({
                  member: {
                    memberId: invited.reviewer.memberId, displayName: name,
                    contactEmail: input.person.kind === "new" ? input.person.contactEmail ?? null : null, role: "reviewer",
                    deactivatedAt: null, identityLinked: false, codeExpiresAt: invited.accessCode.expiresAt, invitationIssued: true, lastSignedInAt: null,
                    exampleRoster: false, standing: "needsAction",
                  },
                  code: invited.accessCode,
                });
              } else {
                // Without a link nobody was invited: an existing member, or a person linked to their provider account.
                toast.done(auditT("nameIsOnTheAuditTeam", { name }));
                scheduleDrawerFocus(() => (invitingRef.current || issuedCodeRef.current ? null : inviteButton.current));
              }
            });
          }}
        />
      )}

      <OverlayPresence value={operator && raisingException ? raisingException : null}>
        {(activeException) => (
          <ExceptionToNonconformityDrawer
            access={access}
            engagementId={engagement.id}
            engagementTitle={engagement.title}
            entry={activeException}
            selectionLabel={formatSelectionLabel(activeException.selection, titles)}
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
              toast.done(auditT("nonconformityRaised"), readsCorrectiveActions ? { href: nonconformityHref(created.nonconformity.id) } : undefined);
            }}
            onClose={() => setRaisingException(null)}
            onAccessChange={onAuthFailure}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={inspectedPolicy}>
        {(activePolicy) => (
          <PolicyInspectDrawer
            access={access}
            engagementId={engagement.id}
            target={activePolicy}
            summary={pinnedPolicies.find((policy) =>
              policy.policyId === activePolicy.policyId && policy.revision === activePolicy.revision)}
            isOpen={!activeFeedback}
            canReview={access.role === "reviewer" && !locked}
            canRespond={operator && !locked}
            disposition={dispositionsByTarget.get(policyVersionSelectionKey(activePolicy))}
            followUps={inspectedPolicyFollowUps}
            onClose={() => {
              pendingInspectFocusRestoreRef.current = true;
              setInspectedPolicy(null);
            }}
            onRecordDisposition={(target, label) => setActiveFeedback({ target, label, mode: "disposition" })}
            onOpenFollowUpDrawer={(target, label) => setActiveFeedback({ target, label, mode: "follow_up" })}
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
      </OverlayPresence>

      <OverlayPresence value={inspectedPolicyRosterId}>
        {(activeRosterId) => (
          <PolicyRosterInspectDrawer
            access={access}
            engagementId={engagement.id}
            rosterId={activeRosterId}
            summary={pinnedPolicyRosters.find((roster) => roster.id === activeRosterId)}
            isOpen={!activeFeedback}
            canReview={access.role === "reviewer" && !locked}
            canRespond={operator && !locked}
            disposition={dispositionsByTarget.get(policyRosterTargetKey(activeRosterId))}
            followUps={inspectedRosterFollowUps}
            onClose={() => {
              pendingInspectFocusRestoreRef.current = true;
              setInspectedPolicyRosterId(null);
            }}
            onRecordDisposition={(target, label) => setActiveFeedback({ target, label, mode: "disposition" })}
            onOpenFollowUpDrawer={(target, label) => setActiveFeedback({ target, label, mode: "follow_up" })}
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
      </OverlayPresence>

      <OverlayPresence value={inspectedControl}>
        {(activeControl) => (
          <ControlInspectDrawer
            control={pinnedControls.find((control) =>
              control.controlId === activeControl.controlId && control.revision === activeControl.revision) ?? null}
            isOpen={!activeFeedback}
            canReview={access.role === "reviewer" && !locked}
            canRespond={operator && !locked}
            disposition={dispositionsByTarget.get(controlSelectionKey(activeControl))}
            followUps={inspectedControlFollowUps}
            onClose={() => {
              pendingInspectFocusRestoreRef.current = true;
              setInspectedControl(null);
            }}
            onRecordDisposition={(target, label) => setActiveFeedback({ target, label, mode: "disposition" })}
            onOpenFollowUpDrawer={(target, label) => setActiveFeedback({ target, label, mode: "follow_up" })}
            onViewFollowUpThread={(followUpId) => {
              clearActiveDrawers();
              onOpenFollowUp(followUpId);
            }}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={activeFeedback && access.role === "reviewer" && !locked ? activeFeedback : null}>
        {(currentFeedback) => (
          <ReviewerFeedbackDrawers
            access={access}
            engagementId={engagement.id}
            selection={currentFeedback.target}
            selectionLabel={currentFeedback.label}
            activeDrawer={currentFeedback.mode}
            onClose={() => setActiveFeedback(null)}
            onAskFollowUp={() => setActiveFeedback({ ...currentFeedback, mode: "follow_up" })}
            onCommitted={(kind, recordedDisposition) => {
              refreshLedger();
              refreshDetail();
              void queryClient.invalidateQueries({ queryKey: myWorkKeys.queue(access) });
              if (
                kind === "disposition"
                && recordedDisposition === "accepted"
                && (currentFeedback.target.kind === "check" || currentFeedback.target.kind === "report")
                && selectableSelections.length > 1
              ) {
                const currentKey = selectionKey(currentFeedback.target);
                const currentIndex = selectableSelections.findIndex((item) => selectionKey(item) === currentKey);
                const start = currentIndex >= 0 ? currentIndex + 1 : 0;
                for (let offset = 0; offset < selectableSelections.length; offset += 1) {
                  const candidate = selectableSelections[(start + offset) % selectableSelections.length];
                  if (!candidate || isTombstonedUnredactedCheck(candidate)) continue;
                  const key = selectionKey(candidate);
                  if (key === currentKey || dispositionsByTarget.has(key)) continue;
                  inspectPinnedSelection(candidate);
                  break;
                }
              }
            }}
            onEngagementMissing={() => {
              setActiveFeedback(null);
              refreshDetail();
            }}
            onAuthFailure={onAuthFailure}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={issuedCode ?? null}>
        {(activeCode) => (
          <OneTimeCodeDialog
            access={access}
            member={activeCode.member}
            code={activeCode.code}
            onClose={() => {
              setIssuedCode(undefined);
              scheduleDrawerFocus(() => (issuedCodeRef.current || invitingRef.current ? null
                : activeCode.opener?.isConnected ? activeCode.opener : inviteButton.current));
            }}
          />
        )}
      </OverlayPresence>
    </>
  );

  const hasTeamSection = operator || detail.reviewers.length > 0;
  const hasEvidenceSection = evidenceShown || canAddEvidence || isInvalidItem;
  const hasGovernanceRecords = canReadPinned
    && ((detail.governanceRecords?.length ?? 0) + (detail.internalAudits?.length ?? 0)
      + (detail.managementReviews?.length ?? 0)
      + (detail.nonconformities?.length ?? 0) > 0);
  const hasContinuitySection = canReadPinned && !isPointInTime(engagement.assuranceType);
  const hasIsoSoaSection = Boolean(selectedIsoSoa || (canAddEvidence && isIso27001Engagement));
  const hasRiskSnapshotsSection = selectedRiskSnapshots.length > 0 || (canAddEvidence && isIso27001Engagement);
  const hasGitHubWindowSection = canReadPinned && (access.role === "operator" || Boolean(detail.githubWindowSample));
  const responsibilitiesShared = canReadPinned && detail.responsibilitiesShared === true;
  const canShareResponsibilities = canManageProgram && !locked;
  /** What the tab lists of the records chosen for this engagement; its shared and live sections are not records. */
  const governanceCount = heldPolicyCount + pinnedPolicyRosters.length
    + (detail.risks?.length ?? 0) + (engagement.scopeEntries?.length ?? 0) + (pinnedStatement ? 1 : 0)
    + (engagement.assuranceChanges?.length ?? 0)
    + (selectedIsoSoa ? 1 : 0) + selectedRiskSnapshots.length + (detail.githubWindowSample ? 1 : 0)
    + requirementsNotApplicable.length;
  const hasResponsibilitiesSection = responsibilitiesShared || canShareResponsibilities;
  const hasPinnedPoliciesOrScope = Boolean(
    pinnedPolicies.length > 0
    || pinnedPolicyRosters.length > 0
    || (detail.risks && detail.risks.length > 0)
    || (engagement.scopeEntries && engagement.scopeEntries.length > 0)
    || (engagement.assuranceChanges && engagement.assuranceChanges.length > 0)
    || hasIsoSoaSection
    || hasRiskSnapshotsSection
    || responsibilitiesShared
    || pinnedStatement
    || hasNotApplicableSection
    || Boolean(detail.githubWindowSample),
  );
  // A failed read is shown inside the tab, but does not create the tab on its own.
  const hasProcessingExports = canReadPinned && processingExports.exports.length > 0;
  const hasGovernanceSection = Boolean(
    hasPinnedPoliciesOrScope
    || hasResponsibilitiesSection
    || hasProcessingExports
    || hasContinuitySection
    || hasGitHubWindowSection,
  );
  const hasFeedbackSection = hasFeedbackTargets;
  const hasSamplesSection = canReadPinned && !draft && !isPointInTime(engagement.assuranceType);
  // A draft can already hold requests: those asked again from an earlier engagement, or prepared before release.
  const hasRequestsSection = canReadPinned;

  // The ledger's total from the detail, so the tab carries it on first paint; the ledger is append-only, so entries it
  // has read since the detail loaded only raise it. Without a total (an older server), the entries read so far, with
  // "+" while older pages are unread.
  const feedbackTabCount = detail.feedbackCount !== undefined
    ? Math.max(detail.feedbackCount, feedbackEntries.length)
    : feedbackEntries.length > 0 && feedbackNextBefore !== null ? `${feedbackEntries.length}+` : feedbackEntries.length;

  const govRecordCount = canReadPinned
    ? (detail.governanceRecords?.length ?? 0) + (detail.internalAudits?.length ?? 0)
      + (detail.managementReviews?.length ?? 0)
      + (detail.nonconformities?.length ?? 0)
    : 0;

  const availableSections: PanelSection<EngagementSectionId>[] = [
    { id: "overview", label: t("overview") },
    ...(hasTeamSection ? [{ id: "team" as const, label: t("team"), endContent: <TabCount value={detail.reviewers.length} /> }] : []),
    ...(hasEvidenceSection
      ? [{
        id: "evidence" as const,
        label: t("evidence"),
        endContent: <TabCount value={selectedEvidenceCount} />,
      }]
      : []),
    ...(hasGovernanceSection ? [{
        id: "governance" as const,
        label: t("governance"),
        endContent: <TabCount value={governanceCount} />,
      }] : []),
    ...(hasGovernanceRecords
      ? [{
        id: "records" as const,
        label: t("records"),
        endContent: <TabCount value={govRecordCount} />,
      }]
      : []),
    ...(hasRequestsSection ? [{ id: "requests" as const, label: t("requests"), endContent: <RequestCount access={access} id={engagement.id} /> }] : []),
    ...(hasSamplesSection ? [{ id: "samples" as const, label: t("samples"), endContent: <SampleCount access={access} id={engagement.id} /> }] : []),
    ...(hasFeedbackSection
      ? [{
        id: "feedback" as const,
        label: t("feedback"),
        endContent: <TabCount value={detail.feedbackCount === undefined && (feedbackLoading || feedbackError)
          ? undefined : feedbackTabCount} />,
      }]
      : []),
    { id: "details", label: t("details") },
  ];
  const availableSectionIds = new Set<EngagementSectionId>(availableSections.map((item) => item.id));
  let activeSection: EngagementSectionId =
    requestedSection && availableSectionIds.has(requestedSection) ? requestedSection : "overview";
  // When a deep link names a section that does not render an open item or follow-up panel,
  // promote to that panel's section so the deep-linked record stays reachable.
  if (requestedItem !== undefined && activeSection !== "evidence" && !requestedFollowUpId && hasEvidenceSection) {
    activeSection = "evidence";
  } else if (requestedFollowUpId && activeSection !== "feedback" && hasFeedbackSection) {
    activeSection = "feedback";
  }
  const isOverview = activeSection === "overview";
  const showTeam = activeSection === "team" && hasTeamSection;
  const showEvidence = activeSection === "evidence" && hasEvidenceSection;
  const showGovernance = activeSection === "governance" && hasGovernanceSection;
  const showRecords = activeSection === "records" && hasGovernanceRecords;
  const showFeedback = activeSection === "feedback" && hasFeedbackSection;
  const showSamples = activeSection === "samples" && hasSamplesSection;
  const showRequests = activeSection === "requests" && hasRequestsSection;
  const showDetails = activeSection === "details";

  const activeReviewerCount = detail.reviewers.filter((reviewer) => reviewer.removedAt === null).length;
  const pendingSignIns = detail.reviewers.filter((reviewer) => reviewer.removedAt === null && !reviewer.signedIn);
  const pendingSignInCount = pendingSignIns.length;
  const allPendingInvited = pendingSignIns.every(wasInvited);
  const reviewSummaryTotal = detail.reviewSummary
    ? detail.reviewSummary.accepted
      + detail.reviewSummary.waitingForReview
      + detail.reviewSummary.flagged
      + detail.reviewSummary.notProvided
    : 0;
  const hasReviewSummary = Boolean(canReadPinned && detail.reviewSummary && reviewSummaryTotal > 0);
  const accessEnded = !locked && engagement.state === "access_ended";
  const accessScheduled = !locked && engagement.state === "access_scheduled";
  const reviewOpen = !draft && !locked && !accessEnded && !accessScheduled;
  const openFollowUpCount = engagement.openFollowUps ?? 0;
  const answeredFollowUpCount = Math.min(openFollowUpCount, engagement.answeredFollowUps ?? 0);
  const unansweredFollowUpCount = Math.max(0, openFollowUpCount - answeredFollowUpCount);
  const flaggedCount = canReadPinned ? (detail.reviewSummary?.flagged ?? 0) : 0;
  const waitingForReviewCount = canReadPinned ? (detail.reviewSummary?.waitingForReview ?? 0) : 0;
  const missingCheckRedactionsCount = selections.filter(
    (selection) => selection.kind === "check" && Boolean(selection.redactionMissing) && !selection.withdrawnAt,
  ).length;
  const missingDocumentRedactionsCount = documentVersions.filter(
    (doc) => Boolean(doc.redactionMissing) && !doc.withdrawnAt,
  ).length;
  const missingRedactionsCount = missingCheckRedactionsCount + missingDocumentRedactionsCount;
  const missingRedactionsLabel = missingCheckRedactionsCount > 0 && missingDocumentRedactionsCount > 0
    ? auditT("quantityMissingARedactedCopy", { quantity: translate("counts.item", { count: missingRedactionsCount, value: inlineCount(missingRedactionsCount) }) })
    : missingCheckRedactionsCount > 0
      ? auditT("quantityMissingARedactedCopy", { quantity: translate("counts.check", { count: missingCheckRedactionsCount, value: inlineCount(missingCheckRedactionsCount) }) })
      : auditT("quantityMissingARedactedCopy", { quantity: translate("counts.document", { count: missingDocumentRedactionsCount, value: inlineCount(missingDocumentRedactionsCount) }) });
  const missingRedactionsDetail = operator
    ? missingCheckRedactionsCount > 0 && missingDocumentRedactionsCount === 0
      ? auditT("prepareRedactedCopiesBeforeReviewersCanInspectTheseChecks")
      : missingDocumentRedactionsCount > 0 && missingCheckRedactionsCount === 0
        ? auditT("prepareRedactedCopiesBeforeReviewersCanDownloadTheseDocuments")
        : auditT("prepareRedactedCopiesBeforeReviewersCanAccessTheseChecks")
    : auditT("waitingForRedactedCopiesFromTheOperator");
  const reviewSummaryByKind = detail.reviewSummary?.byKind ?? [];
  const hasEvidenceWaitingForReview = reviewSummaryByKind.length > 0
    ? reviewSummaryByKind.some((entry) => EVIDENCE_REVIEW_KINDS.has(entry.kind) && entry.waitingForReview > 0)
    : selectedEvidenceCount > 0;
  const waitingForReviewSection: EngagementSectionId | undefined = hasEvidenceWaitingForReview && hasEvidenceSection
    ? "evidence"
    : hasGovernanceSection
      ? "governance"
      : hasEvidenceSection
        ? "evidence"
        : undefined;
  const hasAnyIncludedRecords = selectedEvidenceCount > 0 || hasGovernancePinned || hasGovernanceRecords;

  const unanswered: OpenPoint[] = !locked && !accessScheduled && unansweredFollowUpCount > 0
    ? [{
      id: "open-follow-ups",
      form: "attention" as const,
      label: translate("counts.openFollowUpWaitingOnOperator", { count: unansweredFollowUpCount, value: inlineCount(unansweredFollowUpCount) }),
      detail: operator
        ? auditT("reviewerQuestionsWaitingForYourResponse")
        : auditT("questionsWaitingForAnOperatorResponse"),
      section: hasFeedbackSection ? ("feedback" as const) : undefined,
    }]
    : [];
  const answered: OpenPoint[] = !locked && !accessScheduled && answeredFollowUpCount > 0
    ? [{
      id: "answered-follow-ups",
      form: operator ? ("progress" as const) : ("attention" as const),
      label: translate(operator ? "outcome.followUpsWait" : "counts.answeredFollowUp", { count: answeredFollowUpCount, value: inlineCount(answeredFollowUpCount) }),
      section: hasFeedbackSection ? ("feedback" as const) : undefined,
    }]
    : [];
  /** What stops a release or keeps the audit team out, before any other open point. */
  const blockers: readonly OpenPoint[] = [
    ...(accessEnded && operator && waitingForReviewCount > 0
      ? [{
        id: "access-ended",
        form: "attention" as const,
        label: auditT("reviewerAccessEnded"),
        detail: auditT("extendAccessFromTheActionsMenuIfMoreReview"),
      }]
      : []),
    ...(!locked && missingRedactionsCount > 0
      ? [{
        id: "missing-redactions",
        form: "attention" as const,
        label: missingRedactionsLabel,
        detail: missingRedactionsDetail,
        section: hasEvidenceSection ? ("evidence" as const) : undefined,
      }]
      : []),
    ...(draft && activeReviewerCount === 0
      ? [{
        id: "draft-no-reviewers",
        form: "attention" as const,
        label: auditT("noReviewersAssigned"),
        detail: auditT("inviteAtLeastOneReviewerBeforeReleasingThisEngagement"),
        section: hasTeamSection ? ("team" as const) : undefined,
      }]
      : []),
    ...(reviewOpen && operator && activeReviewerCount === 0
      ? [{
        id: "no-active-reviewers",
        form: "attention" as const,
        label: auditT("noActiveReviewers"),
        detail: auditT("inviteAReviewerSoTheAuditTeamCanInspect"),
        section: hasTeamSection ? ("team" as const) : undefined,
      }]
      : []),
    ...(draft && !hasAnyIncludedRecords
      ? [{
        id: "draft-no-records",
        form: "attention" as const,
        label: auditT("noRecordsSelected"),
        detail: auditT("addEvidenceOrPoliciesForTheAuditTeamTo"),
        section: hasEvidenceSection ? ("evidence" as const) : undefined,
      }]
      : []),
  ];
  /** The review's own work; an auditor reads the answers to their questions first. */
  const openPoints: readonly OpenPoint[] = [
    ...(operator ? [unanswered, answered] : [answered, unanswered]).flat(),
    ...(!locked && !accessScheduled && flaggedCount > 0
      ? [{
        id: "flagged-items",
        form: "attention" as const,
        label: translate("counts.flaggedItem", { count: flaggedCount, value: inlineCount(flaggedCount) }),
        section: hasFeedbackSection ? ("feedback" as const) : undefined,
      }]
      : []),
    ...(reviewOpen && waitingForReviewCount > 0
      ? [{
        id: "waiting-for-review",
        form: "progress" as const,
        label: auditT("quantityWaitingForReview", { quantity: translate("counts.item", { count: waitingForReviewCount, value: inlineCount(waitingForReviewCount) }) }),
        section: waitingForReviewSection,
      }]
      : []),
    ...(!locked && !accessEnded && !accessScheduled && operator && pendingSignInCount > 0
      ? [{
        id: "pending-sign-ins",
        form: "progress" as const,
        label: auditT("quantityNotYetSignedIn", { quantity: translate(allPendingInvited ? "counts.invitedReviewer" : "counts.reviewer", { count: pendingSignInCount, value: inlineCount(pendingSignInCount) }) }),
        detail: allPendingInvited ? auditT("invitationCompletesAtFirstSignIn") : undefined,
        section: hasTeamSection ? ("team" as const) : undefined,
      }]
      : []),
  ];

  const navigation = (
    <RecordNavigation key={engagement.id}
      label={t("engagementSections")} current={activeSection}
      sections={availableSections.map((section) => ({
        ...section,
        href: engagementHref({ ...register, engagementId: engagement.id, section: section.id }),
        onSelect: () => selectSection(section.id),
      }))}
      source={{
        access, queryKey: auditEngagementKeys.switcher, id: engagement.id, switchLabel: t("engagement"), onAccessChange: onAuthFailure,
        href: (engagementId) => engagementHref({ ...register, engagementId, section: activeSection }),
        read: async (search, cursor, signal) => {
          const page = await listAuditEngagements(cursor ?? undefined, signal, { q: search });
          return {
            access: page.access, next: page.nextAfter,
            records: page.engagements.map(({ id, title }) => ({ id, label: title })),
          };
        },
      }}
    />
  );

  const itemNavigation = activeSelection && !isInvalidItem && (previousSelection || nextSelection) ? (
    <InlineRow aria-label={auditT("pinnedEvidenceNavigation")}>
      <Text type="supporting" color="secondary" hasTabularNumbers>
        {activeSelectableIndex >= 0
          ? auditT("itemValueOfValueNext", { value: activeSelectableIndex + 1, valueNext: inlineCount(selectableSelections.length) })
          : translate("counts.availableItem", { count: selectableSelections.length, value: inlineCount(selectableSelections.length) })}
      </Text>
      <IconButton
        label={auditT("previousItem")}
        tooltip={auditT("previousItemK")}
        variant="ghost"
        icon={<Icon icon="arrowUp" size="sm" color="inherit" />}
        isDisabled={!previousSelection}
        onClick={() => { if (previousSelection) inspectPinnedSelection(previousSelection); }}
      />
      <IconButton
        label={auditT("nextItem")}
        tooltip={auditT("nextItemJ")}
        variant="ghost"
        icon={<Icon icon="arrowDown" size="sm" color="inherit" />}
        isDisabled={!nextSelection}
        onClick={() => { if (nextSelection) inspectPinnedSelection(nextSelection); }}
      />
    </InlineRow>
  ) : undefined;

  const engagementAreaBreadcrumbs: readonly BreadcrumbSegment[] = [
    { label: auditT("audits") },
    { label: auditT("auditEngagements"), href: engagementHref(register) },
    { label: engagement.title, href: engagementHref({ ...register, engagementId: engagement.id }) },
  ];

  return (
    <PageHostProvider
      areaTabs={null}
      title={engagement.title}
      areaBreadcrumbs={engagementAreaBreadcrumbs}
    >
      <Page
        id="engagement-detail"
        type="record"
        breadcrumbs={crumbs}
        title={engagement.title}
        headingId="engagement-detail-heading"
        headingRef={headingRef}
        tabs={navigation}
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
        plainFacts
        leadFacts={[
          engagement.asOfOn ? auditT("asOfUTC") : auditT("periodUTC"),
          auditT("access"),
          auditT("exportRestrictions"),
          ...(isAuditTypeStated(engagement.assuranceType) ? [] : [auditT("auditType")]),
        ]}
        overlays={overlays}
      >
        {(isOverview || hasReviewSummary) && (
          <EngagementOutcome
            key={`outcome:${engagement.id}`}
            access={access}
            engagement={engagement}
            facts={{
              isOperator: operator,
              reviewers: activeReviewerCount,
              items: reviewSummaryTotal || selectedEvidenceCount,
              hasRecords: hasAnyIncludedRecords,
              missingRedactions: missingRedactionsCount,
              unansweredFollowUps: unansweredFollowUpCount,
              answeredFollowUps: answeredFollowUpCount,
            }}
            summary={hasReviewSummary ? detail.reviewSummary : undefined}
            hasRequests={hasRequestsSection}
            isSlim={!isOverview}
            canEditDates={operator && !locked}
            targetOf={(kind) => {
              const section = PHASE_SECTIONS[kind];
              return section && availableSectionIds.has(section) ? { onSelect: () => selectSection(section) } : undefined;
            }}
            blockers={blockers}
            openPoints={openPoints}
            hrefOf={(section) => engagementHref({ ...register, engagementId: engagement.id, section })}
            onSelectSection={selectSection}
            onAuthFailure={onAuthFailure}
          />
        )}

        {showTeam && (
          <EngagementTeamSection
            engagement={engagement}
            reviewers={detail.reviewers}
            currentMemberId={access.memberId}
            hasContentAbove={hasReviewSummary}
            canManage={operator && !locked}
            busy={team.busy}
            inviteButtonRef={inviteButton}
            onInvite={() => {
              clearActiveDrawers();
              team.clearError();
              setInviting(true);
            }}
            onNewLink={canChangeMembers(access) ? (reviewer) => void issueSignInLink(reviewer) : undefined}
            onRemove={async (reviewer) => {
              const done = await team.remove(reviewer.memberId);
              if (done) toast.done(auditT("reviewerNoLongerHasAccessToThisEngagement", { reviewer: memberInSentence(reviewer) }));
              return done;
            }}
          />
        )}

        {showEvidence && (
          <Region
            title={auditT("selectedEvidenceHeading")}
            headingId="selected-evidence-heading"
            level={2}
            isTitleHidden={!hasReviewSummary && !addEvidence}
            isFocusTarget
            actions={addEvidence}
          >
            {selectedEvidenceCount === 0 && !isInvalidItem && (
              <EmptyState
                isCompact
                headingLevel={3}
                title={hasGovernancePinned || hasGovernanceRecords ? auditT("noEvidenceItemsSelected") : auditT("noEvidenceSelectedYet")}
                description={
                  hasGovernancePinned || hasGovernanceRecords
                    ? auditT("policiesRisksAndScopeRecordsForThisEngagementLive")
                    : canAddEvidence
                      ? undefined
                      : auditT("noChecksReportsDocumentsOrControlsWereSelectedFor")
                }
                actions={
                  hasGovernanceSection && (hasGovernancePinned || hasGovernanceRecords) ? (
                    <ActionLink
                      href={engagementHref({ ...register, engagementId: engagement.id, section: "governance" })}
                      label={auditT("openPoliciesScope")}
                      onClick={(event) => {
                        if (!isPlainLinkClick(event)) return;
                        event.preventDefault();
                        selectSection("governance");
                      }}
                    />
                  ) : undefined
                }
              />
            )}
            {selections.length > 0 && (
                <PinnedPages items={selections} label={auditT("pinnedChecksAndReports")} activeIndex={activeSelection ? selections.findIndex((selection) => selectionMatches(activeSelection, selection)) : -1}>
                  {(shown) => (
                    <Rows aria-label={auditT("pinnedChecksAndReports")}>
                      {shown.map((selection) => {
                        const key = selectionKey(selection);
                        const selected = activeSelection ? selectionMatches(activeSelection, selection) : false;
                        const label = selection.kind === "check" && selection.title === "[Withdrawn]"
                          ? auditT("withdrawnCheck")
                          : selection.kind === "check" && selection.title === "[Redacted]"
                            ? auditT("restrictedCheck")
                            : pinnedSelectionLabel(selection);
                        const labelStartsWithWithdrawn = label === auditT("withdrawnCheck") || /^withdrawn\b/i.test(label);
                        const selfReported = selection.kind === "check" && Boolean(selection.selfReported);
                        const isWithdrawn = Boolean(selection.withdrawnAt);
                        const withdrawnActor = isWithdrawn ? withdrawnByPerson(selection) : null;
                        const redaction = selection.kind === "check" && selection.redacted ? selection.redaction : null;
                        const isRedactionMissing = selection.kind === "check" && Boolean(selection.redactionMissing);
                        const isTombstoned = selection.kind === "check" && Boolean(selection.tombstonedAt) && !redaction;
                        const hideReviewerOpen = access.role === "reviewer" && (isWithdrawn || isRedactionMissing);
                        const showWithdrawMenu = canManageProgram && !locked && !isWithdrawn;
                        const itemDisposition = !isWithdrawn ? dispositionsByTarget.get(key) : undefined;
                        const itemOpenFollowUps = !isWithdrawn
                          ? followUpsForTarget(recordEntries, selection)
                            .map((entry) => ({
                              ...entry,
                              turnState: feedbackFollowUpStates[entry.id]
                                ?? (entry.resolved ? "resolved" : recordFeedback?.followUpStates[entry.id])
                                ?? (entry.replyCount > 0
                                    ? "waiting_on_reviewer"
                                    : "waiting_on_operator"),
                            }))
                            .filter((entry) => entry.turnState !== "resolved")
                          : [];
                        const firstOpenFollowUp = itemOpenFollowUps[0];
                        const supportingItems = [
                          selected ? auditT("selected") : false,
                          firstOpenFollowUp ? (
                            <TextLink
                              key="follow-up"
                              href={engagementHref({
                                ...register,
                                engagementId: engagement.id,
                                section: "feedback",
                                followUpId: firstOpenFollowUp.id,
                              })}
                              onClick={(event) => {
                                if (!isPlainLinkClick(event)) return;
                                event.preventDefault();
                                onOpenFollowUp(firstOpenFollowUp.id);
                              }}
                            >
                              {firstOpenFollowUp.turnState === "waiting_on_reviewer"
                                ? auditT("answeredFollowUp")
                                : auditT("openFollowUp")}
                            </TextLink>
                          ) : false,
                          selfReported ? SELF_REPORTED : false,
                          redaction ? (
                            <Fragment key="redacted-digest">{auditT("redactedCopy")} <TruncatedMachineValue value={redaction.redactedDigest} as="span" />
                            </Fragment>
                          ) : false,
                          redaction ? auditT("redactedFieldsValue", { value: redaction.redactedFields.join(", ") }) : false,
                          isTombstoned && selection.kind === "check" && selection.tombstonedAt ? (
                            <Fragment key="tombstoned">{auditT("tombstoned")} <DateText value={selection.tombstonedAt} withTime />
                            </Fragment>
                          ) : false,
                          isWithdrawn && !labelStartsWithWithdrawn ? auditT("withdrawn") : false,
                          isWithdrawn && withdrawnActor ? (
                            <bdi key="withdrawn-by">{personName(withdrawnActor)}</bdi>
                          ) : false,
                          isWithdrawn && withdrawnActor ? personStatus(withdrawnActor) : false,
                          isWithdrawn && selection.withdrawnAt ? (
                            <DateText key="withdrawn-at" value={selection.withdrawnAt} withTime />
                          ) : false,
                        ].filter(Boolean);
                        const bodyLine = isRedactionMissing && !isWithdrawn
                          ? auditT("aRedactedCopyHasNotYetBeenPreparedFor")
                          : isWithdrawn && selection.withdrawnReason
                            ? auditT("reasonWithdrawnReason", { withdrawnReason: selection.withdrawnReason })
                            : null;
                        return (
                          <ListRow
                            key={key}
                            title={label}
                            isCurrent={selected}
                            href={hideReviewerOpen
                              ? undefined
                              : engagementHref({ ...register, engagementId: engagement.id, section: "evidence", item: selection })}
                            onActivate={hideReviewerOpen ? undefined : () => inspectPinnedSelection(selection)}
                            status={itemDisposition ? <DispositionText disposition={itemDisposition.disposition} /> : undefined}
                            wrapMeta
                            meta={supportingItems.length > 0 ? <InlineFacts items={supportingItems} /> : undefined}
                            body={bodyLine ? <Text color="secondary">{bodyLine}</Text> : undefined}
                            keepsMenuSlot={canManageProgram && !locked}
                            menu={showWithdrawMenu ? (
                              <MoreMenu
                                ref={(el) => {
                                  if (el) selectionMenuRefs.current.set(key, el);
                                  else selectionMenuRefs.current.delete(key);
                                }}
                                label={auditT("moreActionsForLabel", { label })}
                                alignment="end"
                                items={[
                                  {
                                    label: auditT("withdrawAccess2"),
                                    variant: "destructive",
                                    onClick: () => openWithdrawSelection(selection),
                                  },
                                ]}
                              />
                            ) : undefined}
                          />
                        );
                      })}
                    </Rows>
                  )}
                </PinnedPages>
              )}
          </Region>
        )}

        {showEvidence && showPinnedPanel && (
          <ContentStack>
            <PinnedEvidencePanel
              engagementId={engagementId}
              selection={activeSelection}
              pinnedSelection={activeSelection}
              checkEvidence={checkEvidence}
              reportEvidence={reportEvidence}
              loading={evidenceLoading}
              error={evidenceError || undefined}
              viewer={access}
              headingRef={pinnedHeadingRef}
              headerNavigation={itemNavigation}
              headerActions={showReviewerFeedback && activeSelection ? (
                <ReviewerFeedbackForms
                  onOpenMode={(mode) => openFeedbackDrawer(activeSelection, pinnedSelectionLabel(activeSelection), mode)}
                />
              ) : undefined}
              onRetry={retryEvidence}
              onClearInvalid={() => onSelectItem(undefined)}
              isInvalidItem={isInvalidItem}
            />
          </ContentStack>
        )}

        {showEvidence && manualSelections.length > 0 && (
          <PinnedManualEvidence
            key={`manual:${engagement.id}`}
            inspectorRef={manualInspector}
            access={access}
            engagementId={engagement.id}
            selections={manualSelections}
            dispositions={dispositionsByTarget}
            onOpenFeedback={canReviewSelections ? openFeedbackDrawer : undefined}
            onAuthFailure={onAuthFailure}
            onEngagementMissing={refreshDetail}
          />
        )}

        {showEvidence && (prowlerEvidence.length > 0 || prowlerChecks.length > 0) && (
          <PinnedProwlerEvidence
            items={prowlerEvidence}
            prowlerChecks={prowlerChecks}
            access={access}
            engagementId={engagement.id}
            activeSelection={activeSelection}
            dispositions={dispositionsByTarget}
            onInspectCheck={inspectPinnedSelection}
            onOpenFeedback={canReviewSelections ? openFeedbackDrawer : undefined}
            onAuthFailure={onAuthFailure}
          />
        )}

        {showEvidence && documentVersions.length > 0 && (
          <PinnedDocumentVersions
            key={`documents:${engagement.id}`}
            access={access}
            engagementId={engagement.id}
            revoked={locked}
            items={documentVersions}
            dispositions={dispositionsByTarget}
            onOpenFeedback={canReviewSelections ? openFeedbackDrawer : undefined}
            onChanged={refreshDetail}
            onAuthFailure={onAuthFailure}
          />
        )}

        {showEvidence && pinnedControls.length > 0 && (
          <PinnedControls
            items={pinnedControls}
            dispositions={dispositionsByTarget}
            activeControl={inspectedControl}
            onInspect={(control) => openControlInspect({ controlId: control.controlId, revision: control.revision })}
          />
        )}

        {showGovernance && (
          <>
            {pinnedPolicies.length > 0 && (
              <PinnedPolicies
                items={pinnedPolicies}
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
              <PinnedRisks
                items={detail.risks}
                dispositions={dispositionsByTarget}
                onOpenFeedback={canReviewSelections ? openFeedbackDrawer : undefined}
              />
            )}

            {engagement.scopeEntries && engagement.scopeEntries.length > 0 && (
              <Region title={auditT("programScope")} headingId="engagement-scope-heading" level={2}>
                <Rows aria-label={auditT("programScopeEntries")}>
                  {engagement.scopeEntries.map((entry) => (
                    <ListItem
                      key={entry.id}
                      label={<Text dir="auto">{entry.name}</Text>}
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

            <LinkedAssessments kind="dpia" access={access} engagement={engagement.id} />
            <LinkedAssessments kind="transfer" access={access} engagement={engagement.id} />
            {(hasProcessingExports || (canReadPinned && processingExports.isError)) && (
              <EngagementProcessingExports
                access={access}
                engagementId={engagement.id}
                list={processingExports}
                canRemove={canManageProgram && !locked}
                onAuthFailure={onAuthFailure}
              />
            )}

            {hasNotApplicableSection && (
              <RequirementsNotApplicable requirements={requirementsNotApplicable} excludedInStatement={excludedInStatement} />
            )}

            {hasResponsibilitiesSection && (
              <EngagementResponsibilities
                key={`responsibilities:${engagement.id}`}
                access={access}
                engagementId={engagement.id}
                shared={responsibilitiesShared}
                canManage={canShareResponsibilities}
                onChanged={refreshDetail}
                onEngagementMissing={refreshDetail}
                onAuthFailure={onAuthFailure}
              />
            )}

            {hasContinuitySection && (
              <EngagementContinuity
                key={`continuity:${engagement.id}`}
                access={access}
                engagementId={engagement.id}
                periodState={engagement.periodState}
                loadedAt={detailLoadedAt}
                onContinuityStatus={setContinuityStatus}
                onAuthFailure={onAuthFailure}
              />
            )}

            {hasIsoSoaSection && (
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

            {hasRiskSnapshotsSection && (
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
                disposition={dispositionsByTarget.get(applicabilityStatementSelectionKey(pinnedStatement.id))}
                onOpenFeedback={canReviewSelections ? openFeedbackDrawer : undefined}
                onAuthFailure={onAuthFailure}
                onEngagementMissing={refreshDetail}
              />
            )}

            {hasGitHubWindowSection && (
              <EngagementGitHubWindow
                key={engagement.id}
                access={access}
                detail={detail}
                githubConnected={continuityStatus?.githubConnected}
                onSelectSample={onSelectSample}
                onAuthFailure={onAuthFailure}
                onRefresh={refreshDetail}
              />
            )}

            {!hasPinnedPoliciesOrScope
              && (!hasContinuitySection || (continuityStatus !== null && !continuityStatus.hasContent))
              && (!hasGitHubWindowSection || continuityStatus?.githubConnected === false) && (
              <EmptyState
                headingLevel={2}
                title={auditT("noPoliciesOrScopePinned")}
                actions={canAddEvidence ? (
                  <Button
                    label={auditT("addEvidence")}
                    variant="secondary"
                    onClick={() => {
                      clearActiveDrawers();
                      setAddingEvidence(true);
                    }}
                  />
                ) : undefined}
              />
            )}
          </>
        )}

        {showRequests && (
          <EngagementRequests
            key={`requests:${engagement.id}`}
            access={access}
            engagement={engagement}
            controls={pinnedControls.map((control) => ({ controlId: control.controlId, title: control.title }))}
            locked={locked}
            onAuthFailure={onAuthFailure}
          />
        )}

        {showSamples && (
          <EngagementPopulations
            key={`populations:${engagement.id}`}
            access={access}
            engagement={engagement}
            controls={pinnedControls.map((control) => ({ controlId: control.controlId, title: control.title }))}
            locked={locked}
            onAuthFailure={onAuthFailure}
          />
        )}

        {showRecords && canReadPinned && Boolean(detail.governanceRecords?.length) && (
          <RegisterPins records={detail.governanceRecords ?? []} engagementId={engagement.id} />
        )}
        {showRecords && hasGovernanceRecords && (
          <PinnedGovernanceRecords
            engagementId={engagement.id}
            internalAudits={detail.internalAudits ?? []}
            managementReviews={detail.managementReviews ?? []}
            nonconformities={detail.nonconformities ?? []}
            opensInternalAudits={readsCorrectiveActions}
          />
        )}

        {showFeedback && requestedFollowUpId && hasFeedbackTargets && (
          <FollowUpThreadPanel
            titles={titles}
            access={access}
            engagement={engagement}
            followUpId={requestedFollowUpId}
            refreshNonce={feedbackRefresh}
            onClose={onCloseFollowUp}
            onEntriesShown={setThreadEntryIds}
            onInspectSelection={inspectFeedbackTarget}
            onFeedbackCommitted={() => {
              refreshLedger();
              refreshDetail();
              void queryClient.invalidateQueries({ queryKey: myWorkKeys.queue(access) });
            }}
            onEngagementMissing={refreshDetail}
            onAuthFailure={onAuthFailure}
          />
        )}

        {showFeedback && hasFeedbackTargets && (
          <EngagementFeedbackSection
            engagementId={engagement.id}
            isTitleHidden={!requestedFollowUpId && !hasReviewSummary}
            titles={titles}
            entries={feedbackEntries}
            shownInThread={threadEntryIds}
            followUpStates={feedbackFollowUpStates}
            nextBefore={feedbackNextBefore}
            loading={feedbackLoading}
            loadingMore={feedbackLoadingMore}
            error={feedbackError}
            operator={operator}
            nonconformitiesByFeedbackId={readsCorrectiveActions ? nonconformitiesByFeedbackId : undefined}
            onRetry={refreshLedger}
            onLoadOlder={() => void loadOlderFeedback()}
            onInspectSelection={inspectFeedbackTarget}
            onOpenFollowUp={onOpenFollowUp}
            onRaiseNonconformity={reachesSection(access, "assignableMembers") ? (entry) => {
              clearActiveDrawers();
              setRaisingException(entry);
            } : undefined}
          />
        )}

        {showDetails && (
          <Region title={auditT("engagementDetails")} headingId="engagement-details-heading" level={2}>
            <Facts placement="page">
              <MetadataListItem label={auditT("created")}>
                <DateText value={engagement.createdAt} withTime />
              </MetadataListItem>
              <MetadataListItem label={auditT("createdBy")}>
                {named(engagement.createdBy, engagement.createdByMemberId, engagement.createdByDisplayName)}
              </MetadataListItem>
              {engagement.releasedAt && (
                <MetadataListItem label={auditT("released")}>
                  <DateText value={engagement.releasedAt} withTime />
                </MetadataListItem>
              )}
              {engagement.completedAt && (
                <MetadataListItem label={auditT("closed")}>
                  <TightStack>
                    <DateText value={engagement.completedAt} withTime />
                    {engagement.completedBy && (
                      <Person
                        person={engagement.completedBy}
                        markers={engagement.completedBy.id === access.memberId ? translate("you") : undefined}
                        inline
                      />
                    )}
                  </TightStack>
                </MetadataListItem>
              )}
              {engagement.revokedAt && (
                <MetadataListItem label={auditT("revoked")}>
                  <TightStack>
                    <DateText value={engagement.revokedAt} withTime />
                    {engagement.revokedByMemberId
                      && named(engagement.revokedBy, engagement.revokedByMemberId, engagement.revokedByDisplayName)}
                  </TightStack>
                </MetadataListItem>
              )}
            </Facts>
            {restrictedClasses.length > 0 && (
              <Text color="secondary">{auditT("exportRedactedOnly", { types: restrictedClasses.map(restrictedExportClassLabel).join(", ") })}
              </Text>
            )}
          </Region>
        )}
      </Page>
    </PageHostProvider>
  );
}
