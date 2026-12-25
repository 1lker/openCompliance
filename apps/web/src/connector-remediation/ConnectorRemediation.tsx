import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { Check, WorkspaceAccess } from "../api";
import { evidenceHref } from "../overview-workflow/workflowState";
import { CloseDecisionDialog } from "../remediation/CloseDecisionDialog";
import { FixDocumentFact, TaskActor } from "../remediation/RemediationFacts";
import { RemediationHistoryList } from "../remediation/RemediationHistoryList";
import RemediationTaskDrawer from "../remediation/RemediationTaskDrawer";
import { SendBackFixDialog } from "../remediation/SendBackFixDialog";
import type { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Actions, ContentStack, Facts, InlineRow, PageFailure, TightStack } from "../ui/layout";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { OwnerField } from "../ui/people/OwnerField";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { RemediationStatusText } from "../ui/status/RemediationStatusText";
import { WrittenText } from "../ui/WrittenText";
import { isScopeDecision } from "../connectors/providerDisplay";
import { reachesSection } from "../workspace-session/capabilities";
import AssignTaskDrawer, { SEVERITY_LABEL } from "./AssignTaskDrawer";
import type { RemediationTask } from "./transport";
import { ownTaskFirst, useConnectorRemediation, type ConnectorRemediationController } from "./useConnectorRemediation";
import { TextLink } from "../ui/layout/TextLink";
import { TASK_OWNER } from "../shared/ownerEligibility";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";

/** How the task closed: the later complete passing run (linked), or the member who verified the recorded fix. */
function Closure({ task }: { task: RemediationTask }) {
  const { t } = useTranslation("evidence-connectors");
  if (task.closedBy === "run" && task.proofCheckId) {
    return (
      <TightStack>
        <TextLink href={evidenceHref(task.proofCheckId)} color="inherit">{t("connectors.laterCompleteRunPassed")}</TextLink>
        {task.proofCheckedAt && <Text type="supporting" color="secondary"><DateText value={task.proofCheckedAt} withTime /></Text>}
      </TightStack>
    );
  }
  if (task.closedBy === "evidence") {
    return <TaskActor person={task.verifiedBy} at={task.verifiedAt} selfVerified={task.selfVerified} />;
  }
  return <Text color="secondary">{t("connectors.notAvailable")}</Text>;
}

/** True for a PR-scoped `github.change-approval` task, which supports fix document, decision, and same-PR pass closure. */
function isRetrospectiveTask(task: RemediationTask | null | undefined) {
  return task?.sourceKind === "connector_check" && task.ruleId === "github.change-approval";
}

/** The sources whose task closes when program management verifies the fix its assignee recorded. */
function closesByFix(task: RemediationTask | null | undefined) {
  return task?.sourceKind === "review_disposition"
    || task?.sourceKind === "external_finding"
    || isRetrospectiveTask(task);
}

/**
 * Remediation of a failed connector check. The task belongs to the check's subject (rule and
 * target), so every failing run of it shows the same task; the server marks it fixed as soon as a
 * later complete run of the subject passes. A task that closes by a fix document (a review
 * disposition's) is fixed once its assignee records the document, and closes when a member with
 * program management verifies the fix here, or reopens when program management sends it back.
 */
export default function ConnectorRemediation({ check, access, controller, onAccessChange }: {
  check: Check;
  access: WorkspaceAccess;
  controller?: ConnectorRemediationController;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const internalController = useConnectorRemediation({
    access, checkId: check.id, onAccessChange, enabled: controller === undefined && access.role === "operator",
  });
  const {
    state, takesTask, reload, assign, readOpenTask, changeOwner, dueDates, verify, verifying, sendBack, sendingBack, closeByDecision, closing,
  } = controller ?? internalController;
  const toast = useActionToast();
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [fixDrawerOpen, setFixDrawerOpen] = useState(false);
  /** The task as it was when its send back dialog opened, so the reason is given on the fix that was read. */
  const [sendBackTask, setSendBackTask] = useState<RemediationTask | null>(null);
  const [fixOutdated, setFixOutdated] = useState(false);
  const [sendBackError, setSendBackError] = useState("");
  const [closeDecisionOpen, setCloseDecisionOpen] = useState(false);
  const [closeDecisionError, setCloseDecisionError] = useState("");
  const opener = useRef<HTMLButtonElement>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const wasDrawerOpen = useRef(false);

  useEffect(() => {
    setFixDrawerOpen(false);
    setSendBackTask(null);
    setFixOutdated(false);
    setSendBackError("");
    setCloseDecisionOpen(false);
    setCloseDecisionError("");
  }, [check.id]);

  useLayoutEffect(() => {
    const hadDrawer = wasDrawerOpen.current;
    wasDrawerOpen.current = drawerOpen;
    if (hadDrawer && !drawerOpen) {
      return focusAfterClosingModals(() => opener.current ?? headingRef.current);
    }
  }, [drawerOpen]);

  const mayAssign = access.role === "operator" && reachesSection(access, "assignRemediation");
  const isClosed = (status: RemediationTask["status"]) =>
    status === "verified" || status === "closed_without_proof";
  const tasks = state.phase === "loading" ? undefined : state.tasks;
  const task = tasks ? ownTaskFirst(tasks, check.id).find((item) => !isClosed(item.status)) ?? tasks[0] ?? null : undefined;
  // A fixed task still counts as open: it waits for its fix to be verified, and its owner no longer changes.
  const fixed = task?.status === "fixed";
  const open = task?.status === "open";
  const closed = task != null && isClosed(task.status);
  const byFix = closesByFix(task);
  const retrospective = isRetrospectiveTask(task);
  const isAssignee = Boolean(task && !task.unowned && task.owner?.id === access.memberId);
  const canRecordFix = Boolean(open && retrospective && isAssignee && !task?.fixDocument);
  // While its source is gone or its resource is left out no run may ever close the task, so a decision with a note can.
  const lacksProof = Boolean(task?.connectorDisconnected || task?.resourcesLeftOutAt);
  const canCloseByDecision = Boolean(open && (retrospective || lacksProof) && mayAssign && !task?.fixDocument);
  const mayManageFix = Boolean(fixed && byFix && access.role === "operator" && reachesSection(access, "verifyRemediation"));
  // Another member verifies a fix, unless no one else in the workspace holds program management.
  const mayVerify = Boolean(mayManageFix && task && (task.fixedBy?.id !== access.memberId || task.fixerMayVerify));
  const maySendBack = mayManageFix;
  // A recorded fix stands in for the facts of the failure: who fixed it, with which document, and who verified it.
  const fixFacts = byFix && task?.fixedAt != null;
  // A run that failed after the fix was verified or closed needs a new task.
  const failedAgain = (task?.status === "verified" && task.proofCheckedAt !== null
    && Date.parse(check.checkedAt) > Date.parse(task.proofCheckedAt))
    || ((task?.status === "closed_without_proof" || (task?.status === "verified" && task.proofCheckedAt === null))
      && task.verifiedAt !== null
      && task.checkId !== check.id
      && Date.parse(check.checkedAt) > Date.parse(task.verifiedAt));
  const history = open || !failedAgain ? task?.history ?? [] : [];

  function close() {
    setDrawerOpen(false);
  }

  function closeSendBack() {
    if (sendingBack) return;
    setSendBackTask(null);
    setSendBackError("");
    if (fixOutdated) {
      setFixOutdated(false);
      reload();
    }
  }

  async function submitSendBack(reason: string) {
    if (!sendBackTask) return;
    setSendBackError("");
    const result = await sendBack(sendBackTask, reason);
    if (result === "outdated") {
      setFixOutdated(true);
      setSendBackError(t("shell-home:savedChanges.decideAgain"));
      return;
    }
    if (result === "failed") {
      setSendBackError(t("connectors.couldNotSendTheFixBackTry"));
      return;
    }
    setSendBackTask(null);
    setSendBackError("");
  }

  function closeDecisionModal() {
    if (closing) return;
    setCloseDecisionOpen(false);
    setCloseDecisionError("");
  }

  async function submitCloseDecision(note: string) {
    if (!task) return;
    setCloseDecisionError("");
    const result = await closeByDecision(task.id, note);
    if (result === "failed") {
      setCloseDecisionError(t("connectors.couldNotCloseTheTaskTryAgain"));
      return;
    }
    setCloseDecisionOpen(false);
    setCloseDecisionError("");
  }

  const canInlineOwner = Boolean(mayAssign && open);
  // The server opens no task on a repository out of scope: no run could prove its fix.
  const outOfScope = Boolean(check.outOfScope);
  // How the open task closes. No later run reads a check that is out of scope.
  const closure = !task || !open ? undefined
    : retrospective ? "connectors.closesWithAVerifiedFixDocumentA"
      : byFix ? "security-operations:remediation.documentClosure"
        : task.resourcesLeftOutAt ? "security-operations:remediation.leftOutClosure"
          : outOfScope ? (task.connectorDisconnected ? "security-operations:remediation.decisionClosure" : undefined)
            : task.connectorDisconnected ? "security-operations:remediation.disconnectedClosure"
              : "security-operations:remediation.passingClosure";
  const showAssign = Boolean(mayAssign && !outOfScope && takesTask && tasks !== undefined && (task === null || failedAgain));
  const openRetrospectiveActions = [
    ...(canRecordFix ? [{ id: "record-fix", label: t("connectors.recordFix"), onClick: () => setFixDrawerOpen(true) }] : []),
    ...(canCloseByDecision ? [{
      id: "close-decision",
      label: t("connectors.closeByDecision"),
      onClick: () => { setCloseDecisionError(""); setCloseDecisionOpen(true); },
    }] : []),
  ];
  const soleOpenAction = openRetrospectiveActions.length === 1 ? openRetrospectiveActions[0] : undefined;
  const onlyMenuAction = !showAssign && openRetrospectiveActions.length >= 2 && !(mayVerify || maySendBack);
  const hasActions = showAssign || openRetrospectiveActions.length > 0 || Boolean((mayVerify || maySendBack) && task);
  const actionControls = (
    <>
      {showAssign && (
        <Button ref={opener} label={open ? t("connectors.changeOwner") : t("connectors.assignOwner")} variant="secondary"
          onClick={() => setDrawerOpen(true)} />
      )}
      {soleOpenAction && (
        <Button
          label={soleOpenAction.label}
          variant="secondary"
          isDisabled={closing}
          onClick={soleOpenAction.onClick}
        />
      )}
      {openRetrospectiveActions.length >= 2 && (
        <MoreMenu
          label={t("connectors.moreRemediationActions")}
          alignment="end"
          isDisabled={closing}
          items={openRetrospectiveActions}
        />
      )}
      {mayVerify && task && (
        <Button label={t("connectors.verifyFix")} variant="secondary"
          isLoading={verifying} isDisabled={verifying || sendingBack} onClick={() => void verify(task)} />
      )}
      {maySendBack && task && (
        <Button label={t("connectors.sendBack")} variant="secondary"
          isDisabled={verifying || sendingBack}
          onClick={() => { setSendBackError(""); setSendBackTask(task); }} />
      )}
    </>
  );

  if (access.role !== "operator") {
    return (
      <ContentStack as="section" aria-labelledby="connector-remediation-heading">
        <InlineRow>
          <Heading level={2} id="connector-remediation-heading">{t("connectors.remediation")}</Heading>
          <Text type="supporting" color="secondary">{t("connectors.readOnly")}</Text>
        </InlineRow>
        <Text as="p" color="secondary">{t("connectors.managedByWorkspaceOperators")}</Text>
      </ContentStack>
    );
  }

  return (
    <ContentStack as="section" aria-labelledby="connector-remediation-heading">
      <InlineRow justify="between" wrap={onlyMenuAction ? "nowrap" : "wrap"}>
        <Heading level={2} id="connector-remediation-heading" tabIndex={-1} ref={headingRef}>{t("connectors.remediation")}</Heading>
        {hasActions && (
          <Actions align="end" stretchBelow={onlyMenuAction ? undefined : "narrow"}>
            {actionControls}
          </Actions>
        )}
      </InlineRow>

      {state.phase === "error" && (
        <PageFailure
          kind="load"
          title={t("connectors.couldNotLoadTheRemediationTask")}
          onRetry={() => void reload()}
        />
      )}

      {state.phase === "loading" && (
        <RegionSkeleton label={t("connectors.loadingRemediation")} rows={2} />
      )}

      {(task === null || failedAgain) && (
        <Text as="p" color="secondary">
          {outOfScope
            ? t(isScopeDecision(check) ? "controls-frameworks:outOfScopeNoFix" : "controls-frameworks:sourceLeftNoFix")
            : mayAssign && takesTask === false ? t("connectors.takesNoTaskReason")
              : t(mayAssign ? "connectors.noOneOwnsTheFixYetAssign" : "connectors.noOneOwnsTheFixYetOperators")}
        </Text>
      )}

      {task && !failedAgain && (
        <Facts placement="peek">
          <MetadataListItem label={t("connectors.status")}>
            <TightStack>
              <RemediationStatusText status={task.status} closedByDecision={task.closedBy === "decision"} />
              {closure && <Text type="supporting" color="secondary">{t(closure)}</Text>}
            </TightStack>
          </MetadataListItem>
          {!fixFacts && (
            <MetadataListItem label={t("connectors.owner")}>
              {canInlineOwner ? (
                <OwnerField
                  access={access}
                  owner={task.unowned ? null : task.owner}
                  eligible={TASK_OWNER}
                  canChange
                  onSave={(memberId, requestId) => changeOwner(memberId, task.owner?.id ?? "", task.severity, requestId)}
                  onReload={() => void reload()}
                  onAuthFailure={onAccessChange}
                />
              ) : (
                <Person person={open && task.unowned ? null : task.owner} />
              )}
            </MetadataListItem>
          )}
          {task.severity && (
            <MetadataListItem label={t("connectors.severityLabel")}><Text>{SEVERITY_LABEL[task.severity]}</Text></MetadataListItem>
          )}
          {!closed && (
            <MetadataListItem label={t("connectors.due")}>
              <TightStack>
                <DueText date={task.dueOn} state={task.overdue ? "overdue" : "none"} />
                {task.dueReason && task.defaultDueOn && (
                  <Text type="supporting" color="secondary">
                    {t("connectors.default")} <DateText value={task.defaultDueOn} />. {task.dueReason}
                  </Text>
                )}
              </TightStack>
            </MetadataListItem>
          )}
          {!fixFacts && (
            <MetadataListItem label={t("connectors.firstFailedRun")}><DateText value={task.failedAt} withTime /></MetadataListItem>
          )}
          {fixFacts && (
            <MetadataListItem label={t("connectors.fixedBy")}><TaskActor person={task.fixedBy} at={task.fixedAt} /></MetadataListItem>
          )}
          {fixFacts && task.fixDocument && (
            <MetadataListItem label={t("connectors.fixDocument")}><FixDocumentFact document={task.fixDocument} access={access} /></MetadataListItem>
          )}
          {(task.status === "closed_without_proof" || (task.status === "verified" && task.closedBy === "decision")) && (
            <>
              <MetadataListItem label={t("connectors.closedBy")}>
                <TaskActor person={task.verifiedBy} at={task.verifiedAt} />
              </MetadataListItem>
              {task.closureNote && (
                <MetadataListItem label={t("connectors.closureNote")}>
                  <WrittenText>{task.closureNote}</WrittenText>
                </MetadataListItem>
              )}
            </>
          )}
          {task.status === "verified" && task.closedBy !== "decision" && (
            <MetadataListItem label={t("connectors.verifiedBy")}><Closure task={task} /></MetadataListItem>
          )}
        </Facts>
      )}

      {history.length > 0 && (
        <ContentStack as="section" aria-labelledby="connector-remediation-history-heading">
          <Text type="label" id="connector-remediation-history-heading">{t("connectors.taskHistory")}</Text>
          <RemediationHistoryList
            history={history}
            access={access}
            ariaLabelledBy="connector-remediation-history-heading"
            kind="log"
            openedAutomatically={task?.openedAutomatically ?? false}
          />
        </ContentStack>
      )}

      {mayAssign && (
        <AssignTaskDrawer
          isOpen={drawerOpen}
          access={access}
          task={open ? task ?? null : null}
          onClose={close}
          onAssign={assign}
          readOpenTask={readOpenTask}
          onOutdated={() => void reload()}
          loadDueDates={dueDates}
          onAccessChange={onAccessChange}
        />
      )}

      <OverlayPresence value={maySendBack ? sendBackTask : null}>
        {(activeTask) => (
          <SendBackFixDialog
            taskTitle={activeTask.title}
            busy={sendingBack}
            error={sendBackError}
            onSubmit={(reason) => void submitSendBack(reason)}
            onClose={closeSendBack}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={closeDecisionOpen && canCloseByDecision && task ? task : null}>
        {(activeTask) => (
          <CloseDecisionDialog
            taskTitle={activeTask.title}
            busy={closing}
            error={closeDecisionError}
            onSubmit={(note) => void submitCloseDecision(note)}
            onClose={closeDecisionModal}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={fixDrawerOpen && task ? task.id : null}>
        {(activeTaskId) => (
          <RemediationTaskDrawer
            access={access}
            taskId={activeTaskId}
            currentCheckId={check.id}
            onClose={() => setFixDrawerOpen(false)}
            onAccessError={(failure) => {
              onAccessChange(failure as ApiError | undefined);
              stopUnlessDeferred(() => setFixDrawerOpen(false));
            }}
            onFixed={(message) => {
              setFixDrawerOpen(false);
              toast.done(message);
              void reload();
            }}
          />
        )}
      </OverlayPresence>
    </ContentStack>
  );
}
