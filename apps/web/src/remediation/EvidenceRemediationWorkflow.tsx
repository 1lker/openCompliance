import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ApiError, Check, WorkspaceAccess } from "../api";
import type { RemediationCheckRef } from "./types";
import { RemediationOwnerPanel } from "./RemediationOwnerPanel";
import { RemediationStatusBadge, RemediationTimeline } from "./RemediationPrimitives";
import { RemediationProofPanel } from "./RemediationProofPanel";
import { useCheckRemediation } from "./useCheckRemediation";
import "./remediation.css";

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
    <VStack as="section" gap={4} className="remediation-section" aria-labelledby="remediation-heading">
      <Divider />

      <VStack gap={1}>
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          <Heading level={3} id="remediation-heading">Remediation</Heading>
          <HStack gap={2} wrap="wrap" vAlign="center">
            {isOperator && isRemediationIncomplete && (
              <Badge
                className="remediation-badge"
                variant="warning"
                icon={<Icon icon="warning" />}
                label={<span className="remediation-badge-label">History scan incomplete</span>}
              />
            )}
            {isOperator && isFailureRunLookupIncomplete && (
              <Badge
                className="remediation-badge"
                variant="warning"
                icon={<Icon icon="warning" />}
                label={<span className="remediation-badge-label">Run lookup incomplete</span>}
              />
            )}
            {isOperator && canRenderPanels && (
              <RemediationStatusBadge status={task ? (task.proof ? "verified" : "open") : "unassigned"} />
            )}
            {isOperator && state.kind !== "unavailable" && (
              <Button
                label="Refresh"
                variant="ghost"
                size="sm"
                className="remediation-action-button"
                isLoading={reloading}
                isDisabled={state.kind === "loading" || reloading || busyMutation !== undefined}
                onClick={reload}
              />
            )}
            {!isOperator && <Badge variant="neutral" label="Read-only" />}
          </HStack>
        </HStack>
        <Text as="p" type="supporting" color="secondary">
          Track corrective ownership and later passing scheduled runs while preserving the recorded Failed outcome.
        </Text>
      </VStack>

      {!isOperator ? (
        <Card variant="muted" padding={4} className="remediation-card">
          <VStack gap={2}>
            <Text type="label" weight="semibold">Operator-managed remediation</Text>
            <Text as="p" type="supporting" color="secondary">
              Remediation assignment and proof verification are managed by workspace operators. The recorded Failed outcome and observations above remain preserved for independent review.
            </Text>
          </VStack>
        </Card>
      ) : (
        <>
          {state.kind === "loading" && (
            <Card variant="muted" padding={4}>
              <HStack justify="center" paddingBlock={2}>
                <Spinner label="Loading remediation workflow" />
              </HStack>
            </Card>
          )}

          {state.kind === "unavailable" && (
            <Card variant="muted" padding={4} className="remediation-card">
              <VStack gap={2}>
                <Text type="label" weight="semibold">Remediation tracking unavailable</Text>
                <Text as="p" type="supporting" color="secondary">
                  GitHub remediation tracking is unavailable in this workspace mode. The recorded check outcome and observations remain preserved above.
                </Text>
              </VStack>
            </Card>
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
                  className="remediation-action-button"
                  onClick={reload}
                />
              }
            />
          )}

          {feedback && (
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
                  className="remediation-action-button"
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
                  className="remediation-action-button"
                  isLoading={loadingOlderRuns}
                  isDisabled={evidenceSubBusy}
                  onClick={() => void fetchCheckScheduleRuns("older")}
                />
              }
            />
          )}

          {isUnconfirmedNonScheduled && (
            <Card variant="muted" padding={4} className="remediation-card">
              <VStack gap={2}>
                <Text type="label" weight="semibold">Scheduled run status not confirmed</Text>
                <Text as="p" type="supporting" color="secondary">
                  Latest scheduled GitHub runs could not be confirmed because the refresh failed. Previously loaded run results may be out of date; refresh to verify whether a scheduled run exists for this check.
                </Text>
              </VStack>
            </Card>
          )}

          {isConfirmedNonScheduled && (
            <Card variant="muted" padding={4} className="remediation-card">
              <VStack gap={2}>
                <Text type="label" weight="semibold">Not linked to a scheduled GitHub run</Text>
                <Text as="p" type="supporting" color="secondary">
                  Remediation tasks are linked to failed scheduled GitHub runs. Run a scheduled check to assign remediation ownership and attach later passing proof.
                </Text>
              </VStack>
            </Card>
          )}

          {canRenderPanels && ready && (
            <VStack gap={4}>
              <RemediationOwnerPanel
                task={task}
                access={access}
                canAssign={Boolean(failureRunId) && !reloading}
                editing={editing}
                busy={busyMutation === "assign"}
                onStartEdit={startEditing}
                onCancelEdit={cancelEditing}
                onAssign={(ownerMemberId) => void submitOwner(ownerMemberId)}
                onAuthFailure={onAccessChange}
              />

              <RemediationProofPanel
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
                failureCheckId={check.id}
                failureRunId={failureRunId}
                observedAt={observedAt}
                failureRun={failureRun}
                task={task}
                failureDetail={check.observations[0]?.detail ?? check.description}
              />
            </VStack>
          )}
        </>
      )}
    </VStack>
  );
}

export default EvidenceRemediationWorkflow;
