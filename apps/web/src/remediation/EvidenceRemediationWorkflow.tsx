import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import type { ApiError, Check, WorkspaceAccess } from "../api";
import { ContentStack, InlineRow, TightStack } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CoverageText } from "../ui/status/CoverageText";
import { RemediationOwnerPanel } from "./RemediationOwnerPanel";
import { RemediationStatusText, RemediationTimeline } from "./RemediationPrimitives";
import { RemediationProofPanel } from "./RemediationProofPanel";
import type { RemediationCheckRef } from "./types";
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

  return (
    <ContentStack as="section" aria-labelledby="remediation-heading">
      <Divider />

      <TightStack>
        <InlineRow justify="between">
          <Heading level={3} id="remediation-heading">Remediation</Heading>
          <InlineRow>
            {isOperator && isRemediationIncomplete && (
              <CoverageText coverage="history_incomplete" />
            )}
            {isOperator && isFailureRunLookupIncomplete && (
              <CoverageText coverage="lookup_incomplete" />
            )}
            {isOperator && canRenderPanels && (
              <RemediationStatusText status={task ? (task.proof ? "verified" : "open") : "unassigned"} />
            )}
            {isOperator && state.kind !== "unavailable" && (
              <Button
                label="Refresh"
                variant="ghost"
                size="sm"
                isLoading={reloading}
                isDisabled={state.kind === "loading" || reloading || busyMutation !== undefined}
                onClick={reload}
              />
            )}
            {!isOperator && <Text type="supporting" color="secondary">Read-only</Text>}
          </InlineRow>
        </InlineRow>
        <Text as="p" type="supporting" color="secondary">
          Track corrective ownership and later passing scheduled runs while preserving the recorded Failed outcome.
        </Text>
      </TightStack>

      {!isOperator ? (
        <TightStack>
          <Text type="label" weight="semibold">Operator-managed remediation</Text>
          <Text as="p" type="supporting" color="secondary">
            Remediation assignment and proof verification are managed by workspace operators. The recorded Failed outcome and observations above remain preserved for independent review.
          </Text>
        </TightStack>
      ) : (
        <>
          {state.kind === "loading" && (
            <RegionSkeleton label="Loading remediation workflow" rows={2} />
          )}

          {state.kind === "unavailable" && (
            <TightStack>
              <Text type="label" weight="semibold">Remediation tracking unavailable</Text>
              <Text as="p" type="supporting" color="secondary">
                GitHub remediation tracking is unavailable in this workspace mode. The recorded check outcome and observations remain preserved above.
              </Text>
            </TightStack>
          )}

          {state.kind === "error" && (
            <Banner
              status="error"
              role="alert"
              title={state.timedOut ? "Remediation lookup timed out" : "Could not load remediation workflow"}
              description={
                state.timedOut
                  ? "Remediation details did not respond before the timeout. Refresh or retry to inspect current status."
                  : "Remediation details could not be retrieved. Try again."
              }
              endContent={
                <Button
                  label="Retry"
                  variant="secondary"
                  onClick={reload}
                />
              }
            />
          )}

          {feedback && !(editing && task) && (
            <Banner
              status={feedback.status}
              role="alert"
              title={feedback.title}
              description={feedback.description}
            />
          )}

          {isRemediationIncomplete && (
            <Banner
              status="warning"
              title="Remediation lookup incomplete"
              description="Scanned the latest pages of GitHub remediations without reaching the end of workspace history. Search older pages to confirm whether a remediation task already exists before assigning ownership."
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
              title="Scheduled run lookup incomplete"
              description="Older scheduled GitHub runs exist beyond the scanned pages, so the originating run for this check has not been confirmed yet."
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
            <TightStack>
              <Text type="label" weight="semibold">Scheduled run status not confirmed</Text>
              <Text as="p" type="supporting" color="secondary">
                Latest scheduled GitHub runs could not be confirmed because the refresh failed. Previously loaded run results may be out of date; refresh to verify whether a scheduled run exists for this check.
              </Text>
            </TightStack>
          )}

          {isConfirmedNonScheduled && (
            <TightStack>
              <Text type="label" weight="semibold">Not linked to a scheduled GitHub run</Text>
              <Text as="p" type="supporting" color="secondary">
                Remediation tasks are linked to failed scheduled GitHub runs. Run a scheduled check to assign remediation ownership and attach later passing proof.
              </Text>
            </TightStack>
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
                loadingOlderRuns={loadingOlderRuns}
                refreshingRuns={refreshingRuns}
                busy={busyMutation === "verify"}
                onAttachProof={(candidate) => void submitProof(candidate)}
                onLoadOlderRuns={ready.runsNextBefore ? () => void fetchCheckScheduleRuns("older") : undefined}
                onRefreshRuns={() => void fetchCheckScheduleRuns("fresh")}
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
