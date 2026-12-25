import { Icon } from "@astryxdesign/core/Icon";
import { useIncompletePdf } from "../pdf-characters/useIncompletePdf";
import { useIsNarrow } from "../ui/breakpoints";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { withoutTitleHeading } from "../ui/forms/markdownSource";
import { BackLink } from "../ui/layout/BackLink";
import { SignatureRequests } from "./SignatureRequests";
import { Trans, useTranslation } from "react-i18next";
import { translate, formatInlineCount } from "../i18n/policiesRisksChecks";
import { getPolicyDistribution } from "../policy-acknowledgements/transport";
import { listPolicyControls } from "./linksTransport";
import { lifecycleEntry } from "../ui/status/LifecycleText";
import { CommentCount } from "../comments/CommentCount";
import { RecordStatusSelect } from "../ui/status/RecordStatusSelect";
import { TabCount } from "../ui/layout/TabCount";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import RecordComments from "../comments/RecordComments";
import { MemberPerson } from "../people/useMemberPeople";
import AudienceDirectoryDrawer from "../policy-acknowledgements/AudienceDirectoryDrawer";
import PolicyAcknowledgements from "../policy-acknowledgements/PolicyAcknowledgements";
import PolicyAssignDrawer from "../policy-acknowledgements/PolicyAssignDrawer";
import PolicyDistributionSettingsDialog from "../policy-acknowledgements/PolicyDistributionSettingsDialog";
import { ContentStack, ProseMeasure, Region, Facts, InlineFacts, Page, PageHeaderMenu, useTabPanelIds } from "../ui/layout";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { OwnerField } from "../ui/people/OwnerField";
import { MarkdownText } from "../ui/forms/MarkdownEditorPreview";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { meets, reachesSection } from "../workspace-session/capabilities";
import { trustCenterHref } from "../trust-center/admin/route";
import { PolicyDate } from "./dates";
import { usePolicyOwnerSave } from "./ownerSave";
import PlaceholderRefusal from "./PlaceholderRefusal";
import PolicyComparison from "./PolicyComparison";
import TemplateComparison from "./TemplateComparison";
import PolicyControls from "./PolicyControls";
import PolicyExceptions, { isOpenException, usePolicyExceptions } from "./PolicyExceptions";
import { PolicyPublishConfirmation, PolicyReviewForm } from "./PolicyDecisionForm";
import { RevisionSelector } from "./RevisionSelector";
import PolicyDraftForm from "./PolicyDraftForm";
import {
  ChangeEffectiveDateDialog,
  ChangeReviewIntervalDialog,
  MarkPolicyReviewedDialog,
  RetirePolicyDialog,
} from "./PolicyGovernanceDialogs";
import { ParticipantField } from "./PolicyParticipants";
import PolicyHistory from "./PolicyHistory";
import { PolicySignOff } from "./PolicyRevisionView";
import { OutdatedTextNotice, PolicyLanguageSwitch, usePolicyTextLanguage } from "./PolicyTextLanguage";
import { textIn } from "./secondText";
import PolicyRosterDrawer from "./PolicyRosterDrawer";
import { policyLinkKeys, useLinkQuery } from "./queries";
import { shippedPlaceholders } from "./templatePlaceholders";
import { listPolicyTemplates } from "./templatesTransport";
import { AwaitingAcknowledgements } from "./AwaitingAcknowledgements";
import { inForceAcknowledgements, PolicyOutcome } from "./PolicyOutcome";
import PolicyStatus, { PolicyNextReview } from "./PolicyStatus";
import type { PolicyRecordTab } from "./policyRoute";
import { TRUST_CENTER_FACT } from "./trustCenterEffect";
import {
  downloadPolicyRevision,
  hasNewerTemplate,
  type PolicyDownloadFormat,
  type PolicyDetail,
  type PolicyRecipientState,
} from "./transport";
import type { PolicyAction, PolicyRecordController } from "./usePolicyRecord";
import { saveBlob } from "../shared/download";

export type { PolicyRecordTab };
type ViewModel = PolicyRecordController;
type Main = { label: string; action: PolicyAction | "submit" | "revise" };

type RosterTarget = {
  revision: number;
  effectiveFrom: string;
  initialAsOf?: string;
};

type PolicyCapabilities = {
  canManage: boolean;
  canReview: boolean;
  canPublish: boolean;
};

function mainAction(detail: PolicyDetail, { canManage, canReview, canPublish }: PolicyCapabilities): Main | undefined {
  const { currentRevision } = detail;
  if (currentRevision.state === "in_review") {
    return canReview ? { label: translate("policies.reviewRevision"), action: "review" } : undefined;
  }
  if (currentRevision.state === "draft") {
    return canManage ? { label: translate("policies.submitForReview"), action: "submit" } : undefined;
  }
  if (currentRevision.state === "approved" && !currentRevision.publication) {
    if (canPublish) return { label: translate("policies.putInForce"), action: "publish" };
    return canManage ? { label: translate("policies.newDraftRevision"), action: "revise" } : undefined;
  }
  return canManage ? { label: translate("policies.newDraftRevision"), action: "revise" } : undefined;
}

export default function PolicyRecord({
  access,
  detail,
  vm,
  breadcrumbs,
  initialTab = "revision",
  initialStatus,
  onRouteChange,
  onEdit,
  onAccessChange,
  notice,
}: {
  access: WorkspaceAccess;
  detail: PolicyDetail;
  vm: ViewModel;
  breadcrumbs: ReactNode;
  initialTab?: PolicyRecordTab;
  initialStatus?: PolicyRecipientState;
  onRouteChange?: (next: { tab: PolicyRecordTab; status?: PolicyRecipientState }) => void;
  /** Opens the editor at its own address; without it the editor opens in place. */
  onEdit?: (editor: "draft" | "revision") => void;
  onAccessChange?: (error?: ApiError) => void;
  /** A banner about how the policy came to be, shown while no refusal or failure takes its place. */
  notice?: ReactNode;
}) {
  const narrow = useIsNarrow();
  const { t } = useTranslation("policies-risks-checks");
  const { policy, currentRevision, lastPublishedRevision, inForceRevision } = detail;
  const { action, error } = vm;
  const [tab, setTab] = useState<PolicyRecordTab>(initialTab);
  const [earlier, setEarlier] = useState<PolicyDetail["currentRevision"]>();
  const historical = tab === "revision" ? earlier : undefined;
  const shown = historical ?? currentRevision;
  const { language, setLanguage } = usePolicyTextLanguage(shown.secondText);
  const text = textIn(shown, language);
  const { tabId, panelId } = useTabPanelIds<PolicyRecordTab>();
  const [statusFilter, setStatusFilter] = useState<PolicyRecipientState | undefined>(initialStatus);
  const [assignOpen, setAssignOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [directoryOpen, setDirectoryOpen] = useState(false);
  const [intervalDialogOpen, setIntervalDialogOpen] = useState(false);
  const [markReviewedOpen, setMarkReviewedOpen] = useState(false);
  const [rescheduleOpen, setRescheduleOpen] = useState(false);
  const [retireOpen, setRetireOpen] = useState(false);
  const [rosterTarget, setRosterTarget] = useState<RosterTarget | null>(null);
  const [distributionVersion, setDistributionVersion] = useState(0);
  const [preferredRoundId, setPreferredRoundId] = useState<string | undefined>(undefined);
  const [downloading, setDownloading] = useState(false);
  const incompletePdf = useIncompletePdf();
  const toast = useActionToast();

  const heading = useRef<HTMLHeadingElement>(null);
  const opener = useRef<HTMLElement | null>(null);
  const prior = useRef<PolicyAction | undefined>(undefined);
  const overlayOpener = useRef<HTMLElement | null>(null);
  const lastClickedButtonRef = useRef<HTMLButtonElement | null>(null);
  const actionRef = useRef(action);
  actionRef.current = action;

  const anyOverlayOpen =
    assignOpen
    || settingsOpen
    || directoryOpen
    || intervalDialogOpen
    || markReviewedOpen
    || rescheduleOpen
    || retireOpen
    || rosterTarget !== null;
  const anyOverlayOpenRef = useRef(anyOverlayOpen);
  anyOverlayOpenRef.current = anyOverlayOpen;
  const wasOverlayOpen = useRef(false);

  useEffect(() => {
    const onClickCapture = (event: MouseEvent) => {
      lastClickedButtonRef.current =
        event.target instanceof Element ? event.target.closest<HTMLButtonElement>("button") : null;
    };
    document.addEventListener("click", onClickCapture, true);
    return () => document.removeEventListener("click", onClickCapture, true);
  }, []);

  useEffect(() => {
    setEarlier(undefined);
    setTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    setStatusFilter(initialStatus);
  }, [initialStatus]);

  // The heading takes focus when a different policy opens, not when the open one changes (an owner saved in place).
  useLayoutEffect(() => {
    return focusAfterClosingModals(() => heading.current);
  }, [detail.policy.id]);

  useLayoutEffect(() => {
    // The opener may be gone: the refusal banner's button unmounts as the drawer opens.
    const wasAction = prior.current;
    prior.current = action;
    if (!action && wasAction) {
      return focusAfterClosingModals(() => (actionRef.current ? null : opener.current?.isConnected ? opener.current : heading.current));
    }
  }, [action]);

  useLayoutEffect(() => {
    const closed = wasOverlayOpen.current && !anyOverlayOpen && !action;
    wasOverlayOpen.current = anyOverlayOpen;
    if (!closed) return;
    const saved = overlayOpener.current;
    overlayOpener.current = null;
    return focusAfterClosingModals(() => (
      anyOverlayOpenRef.current || actionRef.current
        ? null
        : saved && saved.isConnected
          ? saved
          : heading.current
    ));
  }, [action, anyOverlayOpen]);

  const canManage = reachesSection(access, "managePolicies");
  const participants = currentRevision.participants ?? [];
  const approvers = participants.filter((p) => p.duty === "approver");
  const waitingForSignatures = currentRevision.state === "approved"
    && participants.some((p) => p.duty === "signatory" && !p.signedAt);
  const canReview = reachesSection(access, "reviewPolicy")
    && !(currentRevision.state === "draft" && participants.length)
    && (!approvers.length || approvers.some((p) => p.person.id === access.memberId && !p.decision));
  const canPublish = reachesSection(access, "publishPolicy");
  const approved = currentRevision.review?.decision === "approved";
  const scheduledFuture = currentRevision.state === "approved" && currentRevision.publication !== null;
  const isDraft = currentRevision.state === "draft";
  const main = waitingForSignatures ? undefined : mainAction(detail, { canManage, canReview, canPublish });
  const disabled = !vm.canChoose;
  const retired = policy.retiredAt !== null;
  const participantsEditable = canManage && isDraft && !disabled && !retired;
  const saveOwner = usePolicyOwnerSave(access);
  const controls = useLinkQuery(
    policyLinkKeys.policyControls(access, policy.id),
    (signal) => listPolicyControls(access, policy.id, signal),
  );
  const canSeeExceptions = reachesSection(access, "policyExceptions");
  const exceptions = usePolicyExceptions(access, policy.id, undefined, canSeeExceptions).page;
  // Open exceptions come first, so the count is whole unless they fill the page and go on.
  const openExceptions = exceptions?.items.filter((exception) => isOpenException(exception, policy)).length ?? 0;
  const isCountWhole = !exceptions?.nextBefore || openExceptions < exceptions.items.length;
  const queryClient = useQueryClient();
  const distributionRead = useLinkQuery(
    [...policyLinkKeys.all(access), "distribution", policy.id, distributionVersion],
    (signal) => getPolicyDistribution(access, policy.id, signal),
  );
  const refreshDistribution = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: [...policyLinkKeys.all(access), "distribution", policy.id] });
    void queryClient.invalidateQueries({ queryKey: [...policyLinkKeys.all(access), "awaiting", policy.id] });
  }, [access, policy.id, queryClient]);
  const distribution = distributionRead.data;
  const acknowledgements = inForceAcknowledgements(policy.inForceRevision, distributionRead);
  const waitingPeople = acknowledgements.status === "ready" ? acknowledgements.counts.overdue + acknowledgements.counts.pending : 0;
  const recipients = distribution?.latestOpenCounts?.requiredTotal
    ?? distribution?.rounds[0]?.counts.requiredTotal
    ?? distribution?.legacyAssignmentsCount;
  const templates = useLinkQuery(policyLinkKeys.templates(access), (signal) => listPolicyTemplates(access, signal), undefined,
    reachesSection(access, "policyTemplates"));
  const placeholders = useMemo(() => shippedPlaceholders(templates.data), [templates.data]);

  function headerMenuButton(): HTMLButtonElement | null {
    return document.querySelector<HTMLButtonElement>(`button[aria-label="${CSS.escape(t("policies.morePolicyActions"))}"]`);
  }

  function captureOverlayTrigger(explicit?: HTMLElement | null): HTMLElement | null {
    const clicked = lastClickedButtonRef.current;
    lastClickedButtonRef.current = null;
    const trigger =
      explicit && explicit.isConnected
        ? explicit
        : clicked && clicked.isConnected
          ? clicked
          : document.activeElement instanceof HTMLElement && document.activeElement !== document.body
            ? document.activeElement
            : null;
    if (trigger && trigger.isConnected) trigger.focus();
    return trigger;
  }

  function clearOverlays() {
    setRosterTarget(null);
    setAssignOpen(false);
    setSettingsOpen(false);
    setDirectoryOpen(false);
    setIntervalDialogOpen(false);
    setMarkReviewedOpen(false);
    setRescheduleOpen(false);
    setRetireOpen(false);
  }

  useEffect(() => {
    if (action) {
      overlayOpener.current = null;
      clearOverlays();
    }
  }, [action]);

  function selectTab(next: PolicyRecordTab, nextStatus?: PolicyRecipientState) {
    setEarlier(undefined);
    setTab(next);
    const resolvedStatus = next === "acknowledgements" ? nextStatus : undefined;
    setStatusFilter(resolvedStatus);
    onRouteChange?.({ tab: next, status: resolvedStatus });
  }

  function run(next: Main["action"], event?: { currentTarget: HTMLElement }) {
    overlayOpener.current = null;
    clearOverlays();
    const trigger = event?.currentTarget ?? headerMenuButton();
    if (trigger && trigger.isConnected) trigger.focus();
    opener.current = trigger ?? opener.current;
    if (next === "submit") vm.submit({ kind: "submit", base: currentRevision });
    else if (onEdit && (next === "edit_draft" || next === "revise")) {
      if (vm.canChoose && !vm.action) onEdit(next === "edit_draft" ? "draft" : "revision");
    } else vm.start(next);
  }

  /** Reads the file before saving it, so a failure is told in a toast and the record stays on screen. */
  async function download(format: PolicyDownloadFormat, allowMissingCharacters = false) {
    if (downloading) return;
    setDownloading(true);
    try {
      const file = await downloadPolicyRevision(currentRevision, format, withRequestTimeout(), allowMissingCharacters);
      saveBlob(file.blob, file.filename);
    } catch (failure: unknown) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) vm.rejectScope(failure);
      else if (!incompletePdf.offer(failure, () => void download(format, true))) {
        toast.failed(t("policies.couldNotDownloadThePolicyTryAgain"), { retry: () => void download(format) });
      }
    } finally {
      setDownloading(false);
    }
  }

  function openMenuDialog(openDialog: () => void) {
    clearOverlays();
    overlayOpener.current = captureOverlayTrigger(headerMenuButton());
    openDialog();
  }

  const transitions: Main[] = main && !retired ? [main] : [];
  if (canManage && !isDraft && !retired && main?.action !== "revise") {
    transitions.push({ label: t("policies.newDraftRevision"), action: "revise" });
  }
  if (canReview && isDraft && !retired) transitions.push({ label: t("policies.reviewRevision"), action: "review" });
  // A policy in force that nobody was asked to read has not reached anyone: assigning it is then the main action, and a
  // new draft is one item down in the menu.
  const showAssign = canManage && Boolean(inForceRevision) && !retired;
  const mayAssignFirst = showAssign && main?.action === "revise";
  const isAssignMain = mayAssignFirst && acknowledgements.status === "ready" && acknowledgements.counts.requiredTotal === 0;
  // Which of the two is the main action is known once the assignments are read; until then the button only keeps its place.
  const isMainPending = mayAssignFirst && acknowledgements.status === "loading";
  const items: DropdownMenuOption[] = [];
  if (isAssignMain) items.push({ label: main.label, isDisabled: disabled, onClick: () => run("revise") });
  if (canManage && isDraft) {
    items.push({ label: t("policies.editDraft"), isDisabled: disabled || retired, onClick: () => run("edit_draft") });
  }
  if (canPublish && scheduledFuture && !retired) {
    items.push({
      label: t("policies.changeEffectiveDate"),
      isDisabled: disabled,
      onClick: () => openMenuDialog(() => setRescheduleOpen(true)),
    });
  }
  if (canManage && !retired) {
    items.push({
      label: t("policies.changeReviewInterval"),
      isDisabled: disabled,
      onClick: () => openMenuDialog(() => setIntervalDialogOpen(true)),
    });
    if (inForceRevision !== null) {
      items.push({
        label: t("policies.markReviewed"),
        isDisabled: disabled,
        onClick: () => openMenuDialog(() => setMarkReviewedOpen(true)),
      });
    }
  }
  if (inForceRevision !== null && !retired && meets(access, "program_management:workspace")) {
    items.push({
      label: t(policy.trustCenter ? "policies.trustCenter.change" : "policies.trustCenter.open"),
      href: trustCenterHref({ section: "policies", q: inForceRevision.title }),
    });
  }
  if (approved) {
    items.push(
      ...(items.length > 0 ? [{ type: "divider" as const }] : []),
      { label: t("policies.downloadMarkdown"), isDisabled: downloading, onClick: () => void download("markdown") },
      { label: t("policies.downloadPDF"), isDisabled: downloading, onClick: () => void download("pdf") },
    );
  }
  if (canManage) {
    items.push(
      ...(approved ? [{ type: "divider" as const }] : []),
      {
        label: t("policies.distributionSettings"),
        isDisabled: disabled || retired,
        onClick: () => openMenuDialog(() => setSettingsOpen(true)),
      },
      {
        label: t("policies.audienceDirectoryExclusions"),
        isDisabled: disabled,
        onClick: () => openMenuDialog(() => setDirectoryOpen(true)),
      },
    );
  }

  if (canManage && !retired) {
    // Destructive items go last, after a divider (DESIGN.md "Menus").
    items.push({ type: "divider" as const }, {
      label: t("policies.retirePolicy"),
      variant: "destructive" as const,
      isDisabled: disabled,
      onClick: () => openMenuDialog(() => setRetireOpen(true)),
    });
  }

  const sameAsInForce = policy.inForceRevision !== null && policy.inForceRevision === currentRevision.revision;
  const reviewEvery = policy.reviewIntervalMonths === null
    ? null
    : t(policy.inForceRevision !== null ? "policies.intervalInline" : "policies.interval", {
        count: policy.reviewIntervalMonths, value: formatInlineCount(policy.reviewIntervalMonths),
      });
  const facts = (
    <ContentStack as="section" aria-label={t("policies.policyFacts")}>
      <Facts
        placement="page"
        items={[
          {
            label: t("policies.owner"),
            value: policy.owner ? (
              <OwnerField
                access={access}
                owner={policy.owner}
                canChange={canManage && !retired && !disabled}
                onSave={async (memberId, requestId) => {
                  const owner = await saveOwner(policy.id, memberId, requestId);
                  if (owner) vm.showOwner(owner);
                  else vm.reload();
                }}
                onReload={vm.reload}
                onAuthFailure={(failure) => { if (failure) vm.rejectScope(failure); }}
              />
            ) : <MemberPerson person={policy.owner} />,
          },
          // A duty no one holds is said only where it can still be filled: on a read-only revision "None assigned"
          // repeats what the sign-off below already shows.
          ...(["approver", "signatory"] as const).filter((duty) => participantsEditable
            || currentRevision.participants?.some((participant) => participant.duty === duty)).map((duty) => ({
            label: duty === "approver" ? t("policies.approvers") : t("policies.signatories"),
            value: (
              <ParticipantField
                duty={duty}
                access={access}
                revision={currentRevision}
                editable={participantsEditable}
                onRefresh={vm.reload}
                onAuthFailure={vm.rejectScope}
              />
            ),
          })),
          // Nothing in force yet is what the header's Draft chip already says, so the fact is left out until a revision is.
          ...(policy.inForceRevision === null ? [] : [{
            label: sameAsInForce ? t("policies.effectiveFrom") : t("policies.inForce"),
            value:
              sameAsInForce ? (
                <PolicyDate value={policy.effectiveFrom} missing="" />
              ) : (
                <>
                  <Trans ns="policies-risks-checks" i18nKey="policies.effectiveSince"
                    values={{ revision: formatInlineCount(policy.inForceRevision) }}
                    components={{ date: <PolicyDate value={policy.effectiveFrom} missing="" /> }} />
                </>
              ),
          }]),
          ...(policy.inForceRevision !== null
            ? [{
              label: t("policies.nextReview"),
              value: <InlineFacts tone="body" items={[<PolicyNextReview key="date" policy={policy} />, reviewEvery]} />,
            }]
            : reviewEvery ? [{ label: t("policies.reviewInterval"), value: reviewEvery }] : []),
          ...(policy.trustCenter && policy.inForceRevision !== null && !retired ? [{
            label: t("policies.trustCenter.name"),
            value: t(TRUST_CENTER_FACT[policy.trustCenter], { value: formatInlineCount(policy.inForceRevision) }),
          }] : []),
          // The Revision tab's section title names the latest revision while it is open, so the fact would say it twice.
          ...(tab === "revision" && !historical ? [] : [
            { label: t("policies.latestRevision"), value: <Text as="span" hasTabularNumbers>{t("policies.numberedRevision", { value: formatInlineCount(currentRevision.revision) })}</Text> },
          ]),
        ]}
      />
    </ContentStack>
  );

  const tabs = (
    <TabList
      role="tablist"
      value={tab}
      onChange={(value) => selectTab(value as PolicyRecordTab, value === "acknowledgements" ? statusFilter : undefined)}
      aria-label={t("policies.policySections")}
    >
      <Tab id={tabId("revision")} panelId={panelId("revision")} value="revision" label={t("policies.revision")} />
      <Tab
        id={tabId("acknowledgements")}
        panelId={panelId("acknowledgements")}
        value="acknowledgements"
        label={t("policies.acknowledgements")}
        endContent={<TabCount value={recipients || undefined} />}
      />
      <Tab id={tabId("controls")} panelId={panelId("controls")} value="controls" label={t("policies.controls")} endContent={<TabCount value={controls.data?.filter((link) => !link.unlinkedAt).length || undefined} />} />
      {canSeeExceptions && (
        <Tab id={tabId("exceptions")} panelId={panelId("exceptions")} value="exceptions" label={t("policyExceptions.title")}
          endContent={<TabCount value={isCountWhole ? openExceptions || undefined : undefined} />} />
      )}
      <Tab id={tabId("history")} panelId={panelId("history")} value="history" label={t("policies.history")} />
      <Tab id={tabId("comments")} panelId={panelId("comments")} value="comments" label={t("policies.comments")} endContent={<CommentCount hideZero access={access} kind="policy" recordId={policy.id} />} />
    </TabList>
  );

  const pageNotice =
    !action && (error || vm.refusal || notice) ? (
      <>
        {error && <Banner status="error" role="alert" title={error} />}
        {notice && !error && !vm.refusal && notice}
        {vm.refusal && (
          <PlaceholderRefusal
            placeholders={vm.refusal}
            subject="draft"
            isOpen
            description={
              isDraft
                ? t("policies.replaceInDraft")
                : t("policies.replaceInNewDraft")
            }
            endContent={
              canManage ? (
                <Button
                  label={isDraft ? t("policies.editDraft") : t("policies.newDraftRevision")}
                  variant="secondary"
                  isDisabled={disabled || retired}
                  onClick={(event) => run(isDraft ? "edit_draft" : "revise", event)}
                />
              ) : undefined
            }
          />
        )}
      </>
    ) : undefined;

  const openAssign = (event: { currentTarget: HTMLElement }) => {
    // WebKit does not focus a clicked button, and the drawer returns focus to what had it.
    event.currentTarget.focus();
    clearOverlays();
    overlayOpener.current = event.currentTarget;
    setAssignOpen(true);
  };
  const secondaryHeaderActions =
    showAssign || items.length > 0 ? (
      <>
        {showAssign && !isAssignMain && (
          <Button
            label={t("policies.assignPolicy")}
            variant="secondary"
            isDisabled={disabled}
            onClick={openAssign}
          />
        )}
        {items.length > 0 && <PageHeaderMenu label={t("policies.morePolicyActions")} items={items} />}
      </>
    ) : undefined;

  const overlays = (
    <>
      <PolicyFormDrawers access={access} detail={detail} vm={vm} placeholders={placeholders} />
      <OverlayPresence value={canManage && !retired && intervalDialogOpen}>
        <ChangeReviewIntervalDialog
          access={access}
          policy={policy}
          isOpen
          onClose={() => setIntervalDialogOpen(false)}
          onSaved={(updated) => {
            vm.showPolicy(updated);
            if (scheduledFuture) vm.reload();
          }}
          onScopeError={vm.rejectScope}
        />
      </OverlayPresence>
      <OverlayPresence value={canManage && !retired && markReviewedOpen && inForceRevision ? inForceRevision : null}>
        {(activeInForceRevision) => (
          <MarkPolicyReviewedDialog
            access={access}
            policy={policy}
            inForceRevision={activeInForceRevision}
            isOpen
            onClose={() => setMarkReviewedOpen(false)}
            onSaved={(updated) => vm.showPolicy(updated)}
            onScopeError={vm.rejectScope}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={canPublish && scheduledFuture && !retired && rescheduleOpen}>
        <ChangeEffectiveDateDialog
          access={access}
          policy={policy}
          revision={currentRevision}
          isOpen
          onClose={() => setRescheduleOpen(false)}
          onSaved={vm.reload}
          onScopeError={vm.rejectScope}
        />
      </OverlayPresence>
      <OverlayPresence value={canManage && !retired && retireOpen}>
        <RetirePolicyDialog
          access={access}
          policy={policy}
          isOpen
          onClose={() => setRetireOpen(false)}
          onRetired={vm.reload}
          onScopeError={vm.rejectScope}
        />
      </OverlayPresence>
      <OverlayPresence value={showAssign && inForceRevision && assignOpen ? inForceRevision : null}>
        {(activeInForceRevision) => (
          <PolicyAssignDrawer
            access={access}
            policy={policy}
            inForceRevision={activeInForceRevision}
            isOpen
            onClose={() => setAssignOpen(false)}
            onAssigned={(roundId) => {
              setAssignOpen(false);
              setPreferredRoundId(roundId);
              setDistributionVersion((version) => version + 1);
              selectTab("acknowledgements");
            }}
            onScopeError={vm.rejectScope}
          />
        )}
      </OverlayPresence>
      {canManage && (
        <>
          <PolicyDistributionSettingsDialog
            access={access}
            policyId={policy.id}
            policyTitle={policy.title}
            isOpen={settingsOpen}
            onClose={() => setSettingsOpen(false)}
            onSaved={() => setDistributionVersion((version) => version + 1)}
            onScopeError={vm.rejectScope}
          />
          <AudienceDirectoryDrawer
            access={access}
            policyId={policy.id}
            policyTitle={policy.title}
            isOpen={directoryOpen}
            onClose={() => setDirectoryOpen(false)}
            onChanged={() => setDistributionVersion((version) => version + 1)}
            onScopeError={vm.rejectScope}
          />
        </>
      )}
      <OverlayPresence value={rosterTarget}>
        {(activeTarget) => (
          <PolicyRosterDrawer
            access={access}
            policyId={policy.id}
            policyTitle={policy.title}
            revision={activeTarget.revision}
            effectiveFrom={activeTarget.effectiveFrom}
            initialAsOf={activeTarget.initialAsOf}
            isOpen
            onClose={() => setRosterTarget(null)}
            onScopeError={vm.rejectScope}
          />
        )}
      </OverlayPresence>
    </>
  );

  const revisionText = (
    <ProseMeasure>
        <ContentStack>
          {/* Where the policy came from belongs with its text; the facts strip keeps its five facts (DESIGN.md 4.1). */}
          {/* A template of the policy's own name would only repeat the title, unless a newer version waits. */}
          {policy.template && (policy.template.title !== policy.title || hasNewerTemplate(policy.template)) && (
            <InlineFacts
              items={[
                t("policies.startedFrom", { title: policy.template.title ?? t("policies.aTemplateThisReleaseNoLongerShips") }),
                t("policies.templateVersion", { value: formatInlineCount(policy.template.version) }),
                hasNewerTemplate(policy.template) ? t("policies.versionAvailable", { value: formatInlineCount(policy.template.latestVersion) }) : undefined,
              ]}
            />
          )}
          {shown.secondText && <PolicyLanguageSwitch second={shown.secondText} value={language} onChange={setLanguage} />}
          <PeekBlock isFramed>
            {/* The page title is the first text's, so the other text brings its own. */}
            {text.title !== shown.title && <Heading level={2}>{text.title}</Heading>}
            <MarkdownText text={withoutTitleHeading(text.content, text.title)} placeholders={placeholders} />
          </PeekBlock>
        </ContentStack>
      </ProseMeasure>
  );

  return (
    <Page
      type="record"
      breadcrumbs={breadcrumbs}
      title={shown.title}
      headingRef={heading}
      status={!transitions.length && <PolicyStatus state={policy.currentState} />}
      primaryAction={historical ? undefined : (
        <>
          {transitions.length > 0 && (
            <RecordStatusSelect
              label={t("policies.policyStatus")}
              value={lifecycleEntry("policy", policy.currentState).label}
              transitions={transitions.map(({ label, action }) => ({
                label,
                onClick: (trigger) => run(action, trigger ? { currentTarget: trigger } : undefined),
              }))}
              isDisabled={disabled}
            />
          )}
          {main && !retired && (
            <Button
              data-create-action={main.action === "revise" && !isAssignMain ? "true" : undefined}
              label={isAssignMain ? t("policies.assignPolicy") : main.label}
              data-record-action-row={narrow && main.action === "revise" ? "true" : undefined}
              isIconOnly={narrow && main.action === "revise" && !isAssignMain}
              icon={narrow && main.action === "revise" && !isAssignMain ? <Icon icon="oc:add" /> : undefined}
              tooltip={narrow && main.action === "revise" && !isAssignMain ? main.label : undefined}
              variant="primary"
              isDisabled={disabled}
              isLoading={isMainPending}
              onClick={(event) => (isAssignMain ? openAssign(event) : run(main.action, event))}
            >
              {/* On a phone the button shares its line with the status, so it says only the verb; its name stays whole. */}
              {narrow && isAssignMain ? t("policies.assignShort") : undefined}
            </Button>
          )}
        </>
      )}
      secondaryActions={historical ? <BackLink variant="secondary" label={t("policies.backToLatest")} onClick={() => setEarlier(undefined)} /> : secondaryHeaderActions}
      tabs={tabs}
      tabPanel={{ id: panelId(tab), labelledBy: tabId(tab) }}
      facts={facts}
      plainFacts
      leadFacts={[t("policies.owner"), t("policies.nextReview")]}
      notice={(historical ? undefined : pageNotice) ?? (tab === "revision" && shown.outdatedLanguage
        ? <OutdatedTextNotice revision={shown} /> : undefined)}
      overlays={overlays}
    >
      {tab === "revision" && !historical && (
        <PolicyOutcome detail={detail} acknowledgements={acknowledgements} onOpenHistory={() => selectTab("history")} />
      )}
      {tab === "revision" && !historical && !retired && waitingPeople > 0 && distribution?.latestOpenRoundId && (
        <AwaitingAcknowledgements access={access} policyId={policy.id} roundId={distribution.latestOpenRoundId} waiting={waitingPeople}
          version={distributionVersion} onOpenAll={() => selectTab("acknowledgements")} />
      )}
      {tab === "revision" && (
        <ContentStack as="section" aria-label={historical ? t("policies.earlierRevision") : t("policies.currentRevision")}>
          {/* One revision needs no "Revision 1" heading of its own: the page title already names the document. */}
          {historical || currentRevision.revision > 1 ? (
            <Region title={t(historical ? "policies.readOnlyRevision" : "policies.numberedRevision", { value: formatInlineCount(shown.revision) })}
              actions={currentRevision.revision > 1 && (
                <RevisionSelector access={access} latest={currentRevision} onSelect={setEarlier} onAccessError={vm.rejectScope} />
              )}>
              {revisionText}
            </Region>
          ) : revisionText}
          <PolicySignOff revision={shown} policy={policy} />
          {shown.publication && <SignatureRequests access={access} policy={{ id: policy.id, title: textIn(shown, shown.secondText?.prevailingLanguage).title, revision: shown.revision }}
            onAuthFailure={canManage ? vm.rejectScope : undefined} />}
          {!historical && hasNewerTemplate(policy.template) && (
            <TemplateComparison access={access} policyId={policy.id} template={policy.template} onScopeError={vm.rejectScope} />
          )}
          {!historical && inForceRevision && inForceRevision.revision !== currentRevision.revision && (
            <PolicyComparison
              access={access}
              policyId={policy.id}
              from={inForceRevision.revision}
              to={currentRevision.revision}
              secondText={currentRevision.secondText ?? inForceRevision.secondText}
              onScopeError={vm.rejectScope}
            />
          )}
        </ContentStack>
      )}
      {tab === "acknowledgements" && (
        <PolicyAcknowledgements
          access={access}
          policy={policy}
          inForceRevision={inForceRevision}
          lastPublishedRevision={lastPublishedRevision}
          initialStatus={statusFilter}
          onStatusChange={(nextStatus) => {
            setStatusFilter(nextStatus);
            onRouteChange?.({ tab: "acknowledgements", status: nextStatus });
          }}
          canManage={canManage}
          onAssign={showAssign && !isAssignMain && !disabled ? openAssign : undefined}
          refreshKey={distributionVersion}
          onChanged={refreshDistribution}
          preferredRoundId={preferredRoundId}
          onPreferredRoundApplied={() => setPreferredRoundId(undefined)}
          onScopeError={vm.rejectScope}
        />
      )}
      {tab === "controls" && (
        <PolicyControls
          access={access}
          policy={policy}
          canWrite={!disabled}
          canManage={canManage}
          onAccessError={vm.rejectScope}
          onAccessChange={onAccessChange}
        />
      )}
      {tab === "exceptions" && canSeeExceptions && (
        <PolicyExceptions access={access} policy={policy} canWrite={!disabled} onAccessError={vm.rejectScope} />
      )}
      {tab === "history" && (
        <PolicyHistory
          access={access}
          policy={policy}
          onOpenRoster={(revision, effectiveFrom, initialAsOf) => {
            const trigger = captureOverlayTrigger();
            clearOverlays();
            overlayOpener.current = trigger;
            setRosterTarget({ revision, effectiveFrom, initialAsOf });
          }}
          onAccessError={vm.rejectScope}
        />
      )}
      {tab === "comments" && (
        <RecordComments key={`comments:${policy.id}`} access={access} kind="policy" recordId={policy.id} onAccessError={vm.rejectScope} />
      )}
      {incompletePdf.dialog}
    </Page>
  );
}

function PolicyFormDrawers({ access, detail, vm, placeholders }: {
  access: WorkspaceAccess;
  detail: PolicyDetail;
  vm: ViewModel;
  placeholders: readonly string[];
}) {
  const { policy, currentRevision } = detail;
  const { action, error, errorCode, writing } = vm;
  const active =
    action === "edit_draft" || action === "revise" || action === "review" || action === "publish"
      ? action
      : null;
  const hasPublished = policy.latestPublishedRevision !== null;
  return (
    <OverlayPresence value={active}>
      {(activeAction) => {
        if (activeAction === "edit_draft") {
          return (
            <PolicyDraftForm
              access={access}
              initial={currentRevision}
              mode="edit"
              requiresChangeClass={hasPublished && currentRevision.revision > 1}
              placeholders={placeholders}
              busy={writing}
              error={error}
              onCancel={vm.cancel}
              onSave={(draft, change) => vm.submit({ kind: "edit_draft", base: currentRevision, draft, change })}
            />
          );
        }
        if (activeAction === "revise") {
          return (
            <PolicyDraftForm
              access={access}
              initial={currentRevision}
              mode="revise"
              requiresChangeClass={hasPublished}
              placeholders={placeholders}
              busy={writing}
              error={error}
              onCancel={vm.cancel}
              onSave={(draft, change) => vm.submit({ kind: "revise", base: currentRevision, draft, change })}
            />
          );
        }
        if (activeAction === "review") {
          return (
            <PolicyReviewForm
              policy={policy}
              revision={currentRevision}
              busy={writing}
              error={error}
              errorCode={errorCode}
              refusal={vm.refusal}
              onCancel={vm.cancel}
              memberId={access.memberId}
              onSave={(review) => vm.submit({ kind: "review", base: currentRevision, review })}
            />
          );
        }
        return (
          <PolicyPublishConfirmation
            policy={policy}
            revision={currentRevision}
            busy={writing}
            error={error}
            onCancel={vm.cancel}
            onPublish={() => vm.submit({ kind: "publish", base: currentRevision })}
          />
        );
      }}
    </OverlayPresence>
  );
}
