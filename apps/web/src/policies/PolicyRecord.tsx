import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import AudienceDirectoryDrawer from "../policy-acknowledgements/AudienceDirectoryDrawer";
import PolicyAcknowledgements from "../policy-acknowledgements/PolicyAcknowledgements";
import PolicyAssignDrawer from "../policy-acknowledgements/PolicyAssignDrawer";
import PolicyDistributionSettingsDialog from "../policy-acknowledgements/PolicyDistributionSettingsDialog";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, Page, PageHeaderMenu } from "../ui/layout";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { OwnerField } from "../ui/people/OwnerField";
import { reachesSection } from "../workspace-session/capabilities";
import { PolicyDate } from "./dates";
import { usePolicyOwnerSave } from "./ownerSave";
import PlaceholderRefusal from "./PlaceholderRefusal";
import PolicyComparison from "./PolicyComparison";
import PolicyControls from "./PolicyControls";
import { PolicyPublishConfirmation, PolicyReviewForm } from "./PolicyDecisionForm";
import PolicyDraftForm from "./PolicyDraftForm";
import PolicyHistory from "./PolicyHistory";
import PolicyRevisionView from "./PolicyRevisionView";
import PolicyRosterDrawer from "./PolicyRosterDrawer";
import PolicyStatus, { PolicyNextReview } from "./PolicyStatus";
import PolicyTimeline from "./PolicyTimeline";
import type { PolicyRecordTab } from "./policyRoute";
import { policyExportPath, type PolicyDetail, type PolicyRecipientState } from "./transport";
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
  notice,
}: {
  access: WorkspaceAccess;
  detail: PolicyDetail;
  vm: ViewModel;
  breadcrumbs: ReactNode;
  initialTab?: PolicyRecordTab;
  initialStatus?: PolicyRecipientState;
  onRouteChange?: (next: { tab: PolicyRecordTab; status?: PolicyRecipientState }) => void;
  /** A banner about how the policy came to be, shown while no refusal or failure takes its place. */
  notice?: ReactNode;
}) {
  const { policy, currentRevision, lastPublishedRevision, inForceRevision } = detail;
  const { action, error } = vm;
  const [tab, setTab] = useState<PolicyRecordTab>(initialTab);
  const [statusFilter, setStatusFilter] = useState<PolicyRecipientState | undefined>(initialStatus);
  const [assignOpen, setAssignOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [directoryOpen, setDirectoryOpen] = useState(false);
  const [rosterTarget, setRosterTarget] = useState<RosterTarget | null>(null);
  const [distributionVersion, setDistributionVersion] = useState(0);
  const [preferredRoundId, setPreferredRoundId] = useState<string | undefined>(undefined);

  const heading = useRef<HTMLHeadingElement>(null);
  const opener = useRef<HTMLElement | null>(null);
  const prior = useRef<PolicyAction | undefined>(undefined);
  const overlayOpener = useRef<HTMLElement | null>(null);
  const lastClickedButtonRef = useRef<HTMLButtonElement | null>(null);
  const actionRef = useRef(action);
  actionRef.current = action;

  const anyOverlayOpen = assignOpen || settingsOpen || directoryOpen || rosterTarget !== null;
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
  const canReview = reachesSection(access, "reviewPolicy");
  const canPublish = reachesSection(access, "publishPolicy");
  const approved = currentRevision.review?.decision === "approved";
  const main = mainAction(detail, { canManage, canReview, canPublish });
  const disabled = !vm.canChoose;
  const retired = policy.retiredAt !== null;
  const saveOwner = usePolicyOwnerSave(access);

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
  }

  useEffect(() => {
    if (action) {
      overlayOpener.current = null;
      clearOverlays();
    }
  }, [action]);

  function selectTab(next: PolicyRecordTab, nextStatus?: PolicyRecipientState) {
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
    else vm.start(next === "revise" ? "revise" : next);
  }

  const items: DropdownMenuOption[] = [];
  if (canReview && main?.action !== "review" && currentRevision.state === "draft") {
    items.push({ label: "Review revision", isDisabled: disabled, onClick: () => run("review") });
  }
  if (canManage && main?.action !== "revise") {
    items.push({ label: "New draft revision", isDisabled: disabled || retired, onClick: () => run("revise") });
  }
  if (approved) {
    items.push({ label: `Export revision ${currentRevision.revision}`, href: policyExportPath(currentRevision) });
  }
  if (canManage) {
    items.push(
      {
        label: "Distribution settings",
        isDisabled: disabled || retired,
        onClick: () => {
          clearOverlays();
          overlayOpener.current = captureOverlayTrigger(headerMenuButton());
          setSettingsOpen(true);
        },
      },
      {
        label: "Audience directory & exclusions",
        isDisabled: disabled,
        onClick: () => {
          clearOverlays();
          overlayOpener.current = captureOverlayTrigger(headerMenuButton());
          setDirectoryOpen(true);
        },
      },
    );
  }

  const sameAsInForce = policy.inForceRevision !== null && policy.inForceRevision === currentRevision.revision;
  const facts = (
    <ContentStack as="section" aria-label="Policy facts">
      <Facts
        placement="page"
        items={[
          { label: "Status", value: <PolicyStatus state={policy.currentState} /> },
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
          {
            label: "Next review",
            value: (
              <>
                <PolicyNextReview policy={policy} />
                {policy.reviewIntervalMonths !== null && (
                  <Text as="span" type="supporting" color="secondary">
                    {" "}
                    · every {policy.reviewIntervalMonths} months
                  </Text>
                )}
              </>
            ),
          },
          {
            label: "Latest revision",
            value: (
              <Text as="span" hasTabularNumbers>
                Revision {currentRevision.revision} by{" "}
                <bdi>{personInSentence(currentRevision.createdBy ?? currentRevision.createdByMemberId)}</bdi>,{" "}
                <DateText value={currentRevision.createdAt} withTime />
              </Text>
            ),
          },
        ]}
      />
    </ContentStack>
  );

  const tabs = (
    <TabList
      value={tab}
      onChange={(value) => selectTab(value as PolicyRecordTab, value === "acknowledgements" ? statusFilter : undefined)}
      aria-label="Policy sections"
    >
      <Tab value="revision" label="Revision" />
      <Tab value="acknowledgements" label="Acknowledgements" />
      <Tab value="timeline" label="Timeline" />
      <Tab value="controls" label="Controls" />
      <Tab value="history" label="History" />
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
            description="It cannot be submitted for review until each one is replaced in a new draft revision."
            endContent={
              canManage ? (
                <Button
                  label="New draft revision"
                  variant="secondary"
                  isDisabled={disabled || retired}
                  onClick={(event) => run("revise", event)}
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
            label="Assign"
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
      <PolicyFormDrawers access={access} detail={detail} vm={vm} />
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
      title={policy.title}
      headingRef={heading}
      primaryAction={
        main ? (
          <Button
            label={main.label}
            variant="primary"
            isDisabled={disabled || (main.action === "revise" && retired)}
            onClick={(event) => run(main.action, event)}
          />
        ) : undefined
      }
      secondaryActions={secondaryHeaderActions}
      tabs={tabs}
      facts={facts}
      notice={pageNotice}
      overlays={overlays}
    >
      {tab === "revision" && (
        <ContentStack as="section" aria-label="Current revision">
          <PolicyRevisionView revision={currentRevision} headingLevel={2} showStatus={false} />
          {inForceRevision && inForceRevision.revision !== currentRevision.revision && (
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
      {tab === "timeline" && (
        <PolicyTimeline
          access={access}
          policy={policy}
          onOpenRoster={(revision, effectiveFrom, initialAsOf) => {
            const trigger = captureOverlayTrigger();
            clearOverlays();
            overlayOpener.current = trigger;
            setRosterTarget({ revision, effectiveFrom, initialAsOf });
          }}
          onScopeError={vm.rejectScope}
        />
      )}
      {tab === "controls" && (
        <PolicyControls
          access={access}
          policy={policy}
          canWrite={!disabled}
          canManage={canManage}
        />
      )}
      {tab === "history" && (
        <PolicyHistory
          access={access}
          policyId={policy.id}
          onOpenAcknowledgements={() => selectTab("acknowledgements")}
          onOpenTimeline={() => selectTab("timeline")}
          onAccessError={vm.rejectScope}
        />
      )}
    </Page>
  );
}

function PolicyFormDrawers({ access, detail, vm }: { access: WorkspaceAccess; detail: PolicyDetail; vm: ViewModel }) {
  const { currentRevision } = detail;
  const { action, error, writing } = vm;
  const active = action === "revise" || action === "review" || action === "publish" ? action : null;
  return (
    <OverlayPresence value={active}>
      {(activeAction) => {
        if (activeAction === "revise") {
          return (
            <PolicyDraftForm
              initial={currentRevision}
              busy={writing}
              error={error}
              onCancel={vm.cancel}
              onSave={(draft, change) => change && vm.submit({ kind: "revise", base: currentRevision, draft, change })}
            />
          );
        }
        if (activeAction === "review") {
          return (
            <PolicyReviewForm
              revision={currentRevision}
              busy={writing}
              error={error}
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
