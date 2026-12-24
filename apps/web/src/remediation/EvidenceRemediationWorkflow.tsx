import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import type { ApiError, Check, WorkspaceAccess } from "../api";
import { isScopeDecision } from "../connectors/providerDisplay";
import { useIsNarrow } from "../ui/breakpoints";
import { Actions, ContentStack, InlineRow, PageFailure } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CoverageText } from "../ui/status/CoverageText";
import { RemediationOwnerPanel } from "./RemediationOwnerPanel";
import { RemediationStatusText, RemediationTimeline } from "./RemediationPrimitives";
import { RemediationProofPanel } from "./RemediationProofPanel";
import type { CheckRemediationRetryAction, RemediationCheckRef } from "./types";
import { useCheckRemediation, type CheckRemediationController } from "./useCheckRemediation";

export interface EvidenceRemediationWorkflowProps {
  check: Check;
  checks: readonly RemediationCheckRef[];
  access: WorkspaceAccess;
  controller?: CheckRemediationController;
  onAccessChange: (error?: ApiError) => void;
}

export function EvidenceRemediationWorkflow({
  check,
  checks,
  access,
  controller,
  onAccessChange,
}: EvidenceRemediationWorkflowProps) {
  const { t } = useTranslation("security-operations");
  const internalController = useCheckRemediation({
    check,
    checks,
    access,
    onAccessChange,
    enabled: controller === undefined,
  });
  const {
    isOperator,
    state,
    ready,
    task,
    runsComplete,
    runsFetchError,
    runsRetryMode,
    failureRun,
    failureRunId,
    observedAt,
    editing,
    reloading,
    loadingOlderRemediations,
    loadingOlderRuns,
    refreshingRuns,
    busyMutation,
    evidenceSubBusy,
    feedback,
    isRemediationIncomplete,
    isFailureRunLookupIncomplete,
    isUnconfirmedNonScheduled,
    isConfirmedNonScheduled,
    canRenderPanels,
    eligibleCandidates,
    reload,
    startEditing,
    cancelEditing,
    continueRemediationSearch,
    fetchCheckScheduleRuns,
    submitOwner,
    submitProof,
  } = controller ?? internalController;

  const narrow = useIsNarrow();
  const dialogFeedback = editing && task && (feedback?.source === "assign" || feedback?.source === "permission")
    ? feedback
    : undefined;
  const hasDialogAlert = dialogFeedback !== undefined;
  const proofPanelShowsRunsError = canRenderPanels
    && task !== null
    && !task.proof
    && runsFetchError !== null
    && runsRetryMode !== "reload";
  const showFeedback = Boolean(feedback)
    && !(editing && task)
    && !(feedback?.source === "runs" && (proofPanelShowsRunsError || isUnconfirmedNonScheduled));
  const hasTopAlert = state.kind === "error" || showFeedback;
  const suppressProofRunsError = hasTopAlert || hasDialogAlert || runsRetryMode === "reload";
  const feedbackRetryAction = feedback?.retryAction;
  // The server opens no task on a repository out of scope: no run could prove its fix.
  const outOfScope = Boolean(check.outOfScope);
  const refreshAction = isOperator && state.kind !== "unavailable" ? (
    <Button
      label={t("common.refresh")}
      variant="secondary"
      isLoading={reloading}
      isDisabled={state.kind === "loading" || reloading || busyMutation !== undefined}
      onClick={reload}
    />
  ) : undefined;

  function handleFeedbackRetry(action: CheckRemediationRetryAction) {
    if (action === "reload") {
      reload();
    } else if (action === "older_remediations") {
      void continueRemediationSearch();
    } else if (action === "older_runs") {
      void fetchCheckScheduleRuns("older");
    } else {
      void fetchCheckScheduleRuns("fresh");
    }
  }

  return (
    <ContentStack as="section" aria-labelledby="remediation-heading">
      <InlineRow justify="between" vAlign="center">
        <InlineRow>
          <Heading level={2} id="remediation-heading">{t("remediation.remediation")}</Heading>
          {isOperator && isRemediationIncomplete && (
            <CoverageText coverage="history_incomplete" />
          )}
          {isOperator && isFailureRunLookupIncomplete && (
            <CoverageText coverage="lookup_incomplete" />
          )}
          {isOperator && canRenderPanels && (
            <RemediationStatusText status={task ? (task.proof ? "verified" : "open") : "unassigned"} />
          )}
          {!isOperator && <Text type="supporting" color="secondary">{t("remediation.readOnly")}</Text>}
        </InlineRow>
        {!narrow && refreshAction}
      </InlineRow>
      {narrow && refreshAction && (
        <Actions stretchBelow="narrow">{refreshAction}</Actions>
      )}

      {!isOperator ? (
        <Text as="p" color="secondary">{t("remediation.managedByOperators")}</Text>
      ) : (
        <>
          {state.kind === "loading" && (
            <RegionSkeleton label={t("remediation.loadingWorkflow")} rows={2} />
          )}

          {state.kind === "unavailable" && (
            <Text as="p" color="secondary">{t("remediation.unavailable")}</Text>
          )}

          {state.kind === "error" && (
            <PageFailure
              kind="load"
              title={state.timedOut ? t("remediation.lookupTimeout") : t("remediation.loadError")}
              onRetry={reload}
            />
          )}

          {showFeedback && feedback && (
            <PageFailure
              kind={feedback.status === "error" ? "load" : "refresh"}
              announcement="alert"
              title={feedback.title}
              description={feedback.description}
              action={
                feedbackRetryAction ? (
                  <Button
                    label={t("common.retry")}
                    variant="secondary"
                    isDisabled={evidenceSubBusy}
                    onClick={() => handleFeedbackRetry(feedbackRetryAction)}
                  />
                ) : undefined
              }
            />
          )}

          {!showFeedback && isRemediationIncomplete && (
            <Banner
              status="warning"
              title={t("remediation.olderTasksPending")}
              endContent={
                <Button
                  label={t("remediation.searchOlderPages")}
                  variant="secondary"
                  isLoading={loadingOlderRemediations}
                  isDisabled={evidenceSubBusy}
                  onClick={() => void continueRemediationSearch()}
                />
              }
            />
          )}

          {!showFeedback && isFailureRunLookupIncomplete && (
            <Banner
              status="warning"
              title={t("remediation.failedRunMissing")}
              endContent={
                <Button
                  label={t("remediation.loadOlderRuns")}
                  variant="secondary"
                  isLoading={loadingOlderRuns}
                  isDisabled={evidenceSubBusy}
                  onClick={() => void fetchCheckScheduleRuns("older")}
                />
              }
            />
          )}

          {!showFeedback && !reloading && runsRetryMode !== "reload" && isUnconfirmedNonScheduled && (
            <PageFailure
              kind="load"
              title={runsFetchError === "timeout" ? t("remediation.runsTimeout") : t("remediation.runsLoadError")}
              action={
                <Button
                  label={t("common.retry")}
                  variant="secondary"
                  isDisabled={evidenceSubBusy}
                  onClick={reload}
                />
              }
            />
          )}

          {isConfirmedNonScheduled && (
            <Text as="p" color="secondary">{t("remediation.notScheduled")}</Text>
          )}

          {canRenderPanels && ready && (
            <ContentStack>
              {outOfScope && !task && <Text as="p" color="secondary">{t(isScopeDecision(check) ? "controls-frameworks:outOfScopeNoFix" : "controls-frameworks:sourceLeftNoFix")}</Text>}
              <RemediationOwnerPanel
                task={task}
                access={access}
                canAssign={Boolean(failureRunId) && (!outOfScope || task !== null) && !reloading}
                editing={editing}
                busy={busyMutation === "assign"}
                feedback={dialogFeedback}
                onStartEdit={startEditing}
                onCancelEdit={cancelEditing}
                onAssign={(ownerMemberId) => void submitOwner(ownerMemberId)}
                onAuthFailure={onAccessChange}
              />

              <RemediationProofPanel
                viewer={access}
                failureCheckId={check.id}
                failureRunId={failureRunId}
                observedAt={observedAt}
                repository={check.repository}
                failureRun={failureRun}
                task={task}
                eligibleCandidates={eligibleCandidates}
                runsComplete={runsComplete}
                runsFetchError={runsFetchError}
                announceRunsError={!suppressProofRunsError && !(editing && task)}
                suppressRunsError={suppressProofRunsError}
                reloading={reloading || busyMutation === "assign"}
                loadingOlderRuns={loadingOlderRuns}
                refreshingRuns={refreshingRuns}
                busy={busyMutation === "verify"}
                onAttachProof={(candidate) => void submitProof(candidate)}
                onLoadOlderRuns={ready.runsNextBefore ? () => void fetchCheckScheduleRuns("older") : undefined}
                onRefreshRuns={() => void fetchCheckScheduleRuns("fresh")}
                onRetryRuns={
                  runsRetryMode === "older" && ready.runsNextBefore
                    ? () => void fetchCheckScheduleRuns("older")
                    : () => void fetchCheckScheduleRuns("fresh")
                }
              />

              <RemediationTimeline
                viewer={access}
                failureCheckId={check.id}
                failureRunId={failureRunId}
                observedAt={observedAt}
                failureRun={failureRun}
                task={task}
                failureDetail={check.observations[0]?.detail ?? check.description}
              />
            </ContentStack>
          )}
        </>
      )}
    </ContentStack>
  );
}
