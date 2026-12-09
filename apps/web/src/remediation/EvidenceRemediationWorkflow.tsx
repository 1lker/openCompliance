import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import type { ApiError, Check, WorkspaceAccess } from "../api";
import { useIsNarrow } from "../ui/breakpoints";
import { Actions, ContentStack, InlineRow } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CoverageText } from "../ui/status/CoverageText";
import { RemediationOwnerPanel } from "./RemediationOwnerPanel";
import { RemediationStatusText, RemediationTimeline } from "./RemediationPrimitives";
import { RemediationProofPanel } from "./RemediationProofPanel";
import type { CheckRemediationRetryAction, RemediationCheckRef } from "./types";
import { useCheckRemediation } from "./useCheckRemediation";

export interface EvidenceRemediationWorkflowProps {
  check: Check;
  checks: readonly RemediationCheckRef[];
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}

export function EvidenceRemediationWorkflow({
  check,
  checks,
  access,
  onAccessChange,
}: EvidenceRemediationWorkflowProps) {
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
  } = useCheckRemediation({ check, checks, access, onAccessChange });

  const narrow = useIsNarrow();
  const proofPanelShowsRunsError = canRenderPanels && task !== null && !task.proof && runsFetchError !== null;
  const showFeedback = Boolean(feedback)
    && !(editing && task)
    && !(feedback?.source === "runs" && (proofPanelShowsRunsError || isUnconfirmedNonScheduled));
  const feedbackRetryAction = feedback?.retryAction;
  const refreshAction = isOperator && state.kind !== "unavailable" ? (
    <Button
      label="Refresh"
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
      <Divider />

      <InlineRow justify="between" vAlign="center">
        <InlineRow>
          <Heading level={3} id="remediation-heading">Remediation</Heading>
          {isOperator && isRemediationIncomplete && (
            <CoverageText coverage="history_incomplete" />
          )}
          {isOperator && isFailureRunLookupIncomplete && (
            <CoverageText coverage="lookup_incomplete" />
          )}
          {isOperator && canRenderPanels && (
            <RemediationStatusText status={task ? (task.proof ? "verified" : "open") : "unassigned"} />
          )}
          {!isOperator && <Text type="supporting" color="secondary">Read-only</Text>}
        </InlineRow>
        {!narrow && refreshAction}
      </InlineRow>
      {narrow && refreshAction && (
        <Actions stretchBelow="narrow">{refreshAction}</Actions>
      )}

      {!isOperator ? (
        <Text as="p" color="secondary">Managed by workspace operators.</Text>
      ) : (
        <>
          {state.kind === "loading" && (
            <RegionSkeleton label="Loading remediation workflow" rows={2} />
          )}

          {state.kind === "unavailable" && (
            <Text as="p" color="secondary">GitHub remediation is not available in this workspace.</Text>
          )}

          {state.kind === "error" && (
            <Banner
              status="error"
              role="alert"
              title={state.timedOut ? "Remediation lookup timed out." : "Could not load remediation."}
              endContent={
                <Button
                  label="Retry"
                  variant="secondary"
                  onClick={reload}
                />
              }
            />
          )}

          {showFeedback && feedback && (
            <Banner
              status={feedback.status}
              role="alert"
              title={feedback.title}
              description={feedback.description}
              endContent={
                feedbackRetryAction ? (
                  <Button
                    label="Retry"
                    variant="secondary"
                    isDisabled={evidenceSubBusy}
                    onClick={() => handleFeedbackRetry(feedbackRetryAction)}
                  />
                ) : undefined
              }
            />
          )}

          {isRemediationIncomplete && (
            <Banner
              status="warning"
              title="Older remediation tasks not loaded yet."
              endContent={
                <Button
                  label="Search older pages"
                  variant="secondary"
                  isLoading={loadingOlderRemediations}
                  isDisabled={evidenceSubBusy}
                  onClick={() => void continueRemediationSearch()}
                />
              }
            />
          )}

          {isFailureRunLookupIncomplete && (
            <Banner
              status="warning"
              title="Failed run not found in recent runs."
              endContent={
                <Button
                  label="Load older runs"
                  variant="secondary"
                  isLoading={loadingOlderRuns}
                  isDisabled={evidenceSubBusy}
                  onClick={() => void fetchCheckScheduleRuns("older")}
                />
              }
            />
          )}

          {isUnconfirmedNonScheduled && (
            <Banner
              status="error"
              role="alert"
              title={runsFetchError === "timeout" ? "Scheduled run lookup timed out." : "Could not load scheduled runs."}
              endContent={
                <Button
                  label="Retry"
                  variant="secondary"
                  isDisabled={evidenceSubBusy}
                  onClick={reload}
                />
              }
            />
          )}

          {isConfirmedNonScheduled && (
            <Text as="p" color="secondary">Not from a scheduled GitHub run.</Text>
          )}

          {canRenderPanels && ready && (
            <ContentStack>
              <RemediationOwnerPanel
                task={task}
                access={access}
                canAssign={Boolean(failureRunId) && !reloading}
                editing={editing}
                busy={busyMutation === "assign"}
                feedback={feedback}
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
                announceRunsError
                loadingOlderRuns={loadingOlderRuns}
                refreshingRuns={refreshingRuns}
                busy={busyMutation === "verify"}
                onAttachProof={(candidate) => void submitProof(candidate)}
                onLoadOlderRuns={ready.runsNextBefore ? () => void fetchCheckScheduleRuns("older") : undefined}
                onRefreshRuns={() => void fetchCheckScheduleRuns("fresh")}
                onRetryRuns={
                  runsRetryMode === "reload"
                    ? reload
                    : runsRetryMode === "older" && ready.runsNextBefore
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

export default EvidenceRemediationWorkflow;
