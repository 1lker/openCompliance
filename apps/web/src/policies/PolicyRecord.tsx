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
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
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
import { reachesSection } from "../workspace-session/capabilities";
import { PolicyDate } from "./dates";
import { usePolicyOwnerSave } from "./ownerSave";
import PlaceholderRefusal from "./PlaceholderRefusal";
import PolicyComparison from "./PolicyComparison";
import TemplateComparison from "./TemplateComparison";
import PolicyControls from "./PolicyControls";
import { PolicyPublishConfirmation, PolicyReviewForm } from "./PolicyDecisionForm";
import { RevisionSelector } from "./RevisionSelector";
import PolicyDraftForm from "./PolicyDraftForm";
import {
  ChangeEffectiveDateDialog,
  ChangeReviewIntervalDialog,
  MarkPolicyReviewedDialog,
} from "./PolicyGovernanceDialogs";
import { ParticipantField } from "./PolicyParticipants";
import PolicyHistory from "./PolicyHistory";
import { PolicySignOff } from "./PolicyRevisionView";
import PolicyRosterDrawer from "./PolicyRosterDrawer";
import { policyLinkKeys, useLinkQuery } from "./queries";
import { shippedPlaceholders } from "./templatePlaceholders";
import { listPolicyTemplates } from "./templatesTransport";
import PolicyStatus, { PolicyNextReview } from "./PolicyStatus";
import type { PolicyRecordTab } from "./policyRoute";
import {
  downloadPolicyRevision,
  hasNewerTemplate,
  triggerBlobDownload,
  type PolicyDownloadFormat,
  type PolicyDetail,
  type PolicyRecipientState,
} from "./transport";
import type { PolicyAction, PolicyRecordController } from "./usePolicyRecord";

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
    return canReview ? { label: "Review revision", action: "review" } : undefined;
  }
  if (currentRevision.state === "draft") {
    return canManage ? { label: "Submit for review", action: "submit" } : undefined;
  }
  if (currentRevision.state === "approved" && !currentRevision.publication) {
    if (canPublish) return { label: "Schedule revision", action: "publish" };
    return canManage ? { label: "New draft revision", action: "revise" } : undefined;
  }
  return canManage ? { label: "New draft revision", action: "revise" } : undefined;
}

export default function PolicyRecord({
  access,
  detail,
  vm,
  breadcrumbs,
  initialTab = "revision",
  initialStatus,
  onRouteChange,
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
  onAccessChange?: (error?: ApiError) => void;
  /** A banner about how the policy came to be, shown while no refusal or failure takes its place. */
  notice?: ReactNode;
}) {
  const { policy, currentRevision, lastPublishedRevision, inForceRevision } = detail;
  const { action, error } = vm;
  const [tab, setTab] = useState<PolicyRecordTab>(initialTab);
  const [earlier, setEarlier] = useState<PolicyDetail["currentRevision"]>();
  const historical = tab === "revision" ? earlier : undefined;
  const shown = historical ?? currentRevision;
  const { tabId, panelId } = useTabPanelIds<PolicyRecordTab>();
  const [statusFilter, setStatusFilter] = useState<PolicyRecipientState | undefined>(initialStatus);
  const [assignOpen, setAssignOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [directoryOpen, setDirectoryOpen] = useState(false);
  const [intervalDialogOpen, setIntervalDialogOpen] = useState(false);
  const [markReviewedOpen, setMarkReviewedOpen] = useState(false);
  const [rescheduleOpen, setRescheduleOpen] = useState(false);
  const [rosterTarget, setRosterTarget] = useState<RosterTarget | null>(null);
  const [distributionVersion, setDistributionVersion] = useState(0);
  const [preferredRoundId, setPreferredRoundId] = useState<string | undefined>(undefined);
  const [downloading, setDownloading] = useState(false);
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
  const saveOwner = usePolicyOwnerSave(access);
  const controls = useLinkQuery(
    policyLinkKeys.policyControls(access, policy.id),
    (signal) => listPolicyControls(access, policy.id, signal),
  );
  const distribution = useLinkQuery(
    [...policyLinkKeys.all(access), "distribution", policy.id, distributionVersion],
    (signal) => getPolicyDistribution(access, policy.id, signal),
  ).data;
  const recipients = distribution?.latestOpenCounts?.requiredTotal
    ?? distribution?.rounds[0]?.counts.requiredTotal
    ?? distribution?.legacyAssignmentsCount;
  const templates = useLinkQuery(policyLinkKeys.templates(access), (signal) => listPolicyTemplates(access, signal), undefined,
    reachesSection(access, "policyTemplates"));
  const placeholders = useMemo(() => shippedPlaceholders(templates.data), [templates.data]);

  function headerMenuButton(): HTMLButtonElement | null {
    return document.querySelector<HTMLButtonElement>('button[aria-label="More policy actions"]');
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
    else vm.start(next);
  }

  /** Reads the file before saving it, so a failure is told in a toast and the record stays on screen. */
  async function download(format: PolicyDownloadFormat) {
    if (downloading) return;
    setDownloading(true);
    try {
      const file = await downloadPolicyRevision(currentRevision, format, withRequestTimeout());
      triggerBlobDownload(file.blob, file.filename);
    } catch (failure: unknown) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) vm.rejectScope(failure);
      else toast.failed("Could not download the policy. Try again.", { retry: () => void download(format) });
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
    transitions.push({ label: "New draft revision", action: "revise" });
  }
  if (canReview && isDraft && !retired) transitions.push({ label: "Review revision", action: "review" });
  const items: DropdownMenuOption[] = [];
  if (canManage && isDraft) {
    items.push({ label: "Edit draft", isDisabled: disabled || retired, onClick: () => run("edit_draft") });
  }
  if (canPublish && scheduledFuture && !retired) {
    items.push({
      label: "Change effective date",
      isDisabled: disabled,
      onClick: () => openMenuDialog(() => setRescheduleOpen(true)),
    });
  }
  if (canManage && !retired) {
    items.push({
      label: "Change review interval",
      isDisabled: disabled,
      onClick: () => openMenuDialog(() => setIntervalDialogOpen(true)),
    });
    if (inForceRevision !== null) {
      items.push({
        label: "Mark reviewed",
        isDisabled: disabled,
        onClick: () => openMenuDialog(() => setMarkReviewedOpen(true)),
      });
    }
  }
  if (approved) {
    items.push(
      ...(items.length > 0 ? [{ type: "divider" as const }] : []),
      { label: "Download Markdown", isDisabled: downloading, onClick: () => void download("markdown") },
      { label: "Download PDF", isDisabled: downloading, onClick: () => void download("pdf") },
    );
  }
  if (canManage) {
    items.push(
      ...(approved ? [{ type: "divider" as const }] : []),
      {
        label: "Distribution settings",
        isDisabled: disabled || retired,
        onClick: () => openMenuDialog(() => setSettingsOpen(true)),
      },
      {
        label: "Audience directory & exclusions",
        isDisabled: disabled,
        onClick: () => openMenuDialog(() => setDirectoryOpen(true)),
      },
    );
  }

  const sameAsInForce = policy.inForceRevision !== null && policy.inForceRevision === currentRevision.revision;
  const reviewEvery = policy.reviewIntervalMonths === null
    ? null
    : `Every ${policy.reviewIntervalMonths} ${policy.reviewIntervalMonths === 1 ? "month" : "months"}`;
  const facts = (
    <ContentStack as="section" aria-label="Policy facts">
      <Facts
        placement="page"
        items={[
          {
            label: "Owner",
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
          ...(["approver", "signatory"] as const).map((duty) => ({
            label: duty === "approver" ? "Approvers" : "Signatories",
            value: (
              <ParticipantField
                duty={duty}
                access={access}
                revision={currentRevision}
                editable={canManage && isDraft && !disabled && !retired}
                onRefresh={vm.reload}
                onAuthFailure={vm.rejectScope}
              />
            ),
          })),
          {
            label: sameAsInForce ? "Effective from" : "In force",
            value:
              policy.inForceRevision === null ? (
                "Nothing in force yet"
              ) : sameAsInForce ? (
                <PolicyDate value={policy.effectiveFrom} missing="" />
              ) : (
                <>
                  Revision {policy.inForceRevision} since <PolicyDate value={policy.effectiveFrom} missing="" />
                </>
              ),
          },
          ...(policy.inForceRevision !== null
            ? [{
              label: "Next review",
              value: <InlineFacts tone="body" items={[<PolicyNextReview key="date" policy={policy} />, reviewEvery?.toLowerCase()]} />,
            }]
            : reviewEvery ? [{ label: "Review interval", value: reviewEvery }] : []),
          { label: "Latest revision", value: <Text as="span" hasTabularNumbers>Revision {currentRevision.revision}</Text> },
        ]}
      />
    </ContentStack>
  );

  const tabs = (
    <TabList
      role="tablist"
      value={tab}
      onChange={(value) => selectTab(value as PolicyRecordTab, value === "acknowledgements" ? statusFilter : undefined)}
      aria-label="Policy sections"
    >
      <Tab id={tabId("revision")} panelId={panelId("revision")} value="revision" label="Revision" />
      <Tab
        id={tabId("acknowledgements")}
        panelId={panelId("acknowledgements")}
        value="acknowledgements"
        label="Acknowledgements"
        endContent={<TabCount value={recipients} />}
      />
      <Tab id={tabId("controls")} panelId={panelId("controls")} value="controls" label="Controls" endContent={<TabCount value={controls.data?.filter((link) => !link.unlinkedAt).length} />} />
      <Tab id={tabId("history")} panelId={panelId("history")} value="history" label="History" />
      <Tab id={tabId("comments")} panelId={panelId("comments")} value="comments" label="Comments" endContent={<CommentCount access={access} kind="policy" recordId={policy.id} />} />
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
                ? "It cannot be submitted for review until each one is replaced in the draft."
                : "It cannot be submitted for review until each one is replaced in a new draft revision."
            }
            endContent={
              canManage ? (
                <Button
                  label={isDraft ? "Edit draft" : "New draft revision"}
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

  const showAssign = canManage && Boolean(inForceRevision) && !retired;
  const secondaryHeaderActions =
    showAssign || items.length > 0 ? (
      <>
        {showAssign && (
          <Button
            label="Assign policy"
            variant="secondary"
            isDisabled={disabled}
            onClick={(event) => {
              // WebKit does not focus a clicked button, and the drawer returns focus to what had it.
              event.currentTarget.focus();
              clearOverlays();
              overlayOpener.current = event.currentTarget;
              setAssignOpen(true);
            }}
          />
        )}
        {items.length > 0 && <PageHeaderMenu label="More policy actions" items={items} />}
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
              label="Policy status"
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
              label={main.label}
              variant="primary"
              isDisabled={disabled}
              onClick={(event) => run(main.action, event)}
            />
          )}
        </>
      )}
      secondaryActions={historical ? <Button variant="secondary" label="Back to latest" onClick={() => setEarlier(undefined)} /> : secondaryHeaderActions}
      tabs={tabs}
      tabPanel={{ id: panelId(tab), labelledBy: tabId(tab) }}
      facts={facts}
      notice={historical ? undefined : pageNotice}
      overlays={overlays}
    >
      {tab === "revision" && (
        <ContentStack as="section" aria-label={historical ? "Earlier revision" : "Current revision"}>
          <Region title={`Revision ${shown.revision}${historical ? " · Read only" : ""}`}
            actions={currentRevision.revision > 1 && (
              <RevisionSelector access={access} latest={currentRevision} onSelect={setEarlier} onAccessError={vm.rejectScope} />
            )}>
            <ProseMeasure>
              <ContentStack>
                {/* Where the policy came from belongs with its text; the facts strip keeps its five facts (DESIGN.md 4.1). */}
                {policy.template && (
                  <InlineFacts
                    items={[
                      `Started from ${policy.template.title ?? "a template this release no longer ships"}`,
                      `version ${policy.template.version}`,
                      hasNewerTemplate(policy.template) ? `version ${policy.template.latestVersion} available` : undefined,
                    ]}
                  />
                )}
                <MarkdownText text={shown.content} placeholders={placeholders} />
              </ContentStack>
            </ProseMeasure>
          </Region>
          <PolicySignOff revision={shown} policy={policy} />
          {!historical && hasNewerTemplate(policy.template) && (
            <TemplateComparison access={access} policyId={policy.id} template={policy.template} onScopeError={vm.rejectScope} />
          )}
          {!historical && inForceRevision && inForceRevision.revision !== currentRevision.revision && (
            <PolicyComparison
              access={access}
              policyId={policy.id}
              from={inForceRevision.revision}
              to={currentRevision.revision}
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
          refreshKey={distributionVersion}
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
