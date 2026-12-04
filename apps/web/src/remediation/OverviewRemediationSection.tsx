import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import type { RemediationSnapshot } from "../overview-workflow/workflowState";
import { evidenceHref } from "../WorkspaceOverview";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { OverviewAssignPanel } from "./OverviewAssignPanel";
import { RemediationOwner, RemediationStatusText, TabularTimestamp } from "./RemediationPrimitives";
import { RemediationProofPanel } from "./RemediationProofPanel";
import { selectEligibleProofCandidates, taskOwnerId } from "./selectors";
import type { RemediationCheckRef } from "./types";
import { useOverviewRemediations } from "./useOverviewRemediations";
import "./remediation.css";

export interface OverviewRemediationSectionProps {
  access: WorkspaceAccess;
  checks: readonly RemediationCheckRef[];
  onAccessChange: (error?: ApiError) => void;
  onSnapshot?: (snapshot: RemediationSnapshot) => void;
}

export function OverviewRemediationSection({
  access,
  checks,
  onAccessChange,
  onSnapshot,
}: OverviewRemediationSectionProps) {
  const {
    state,
    ready,
    reloading,
    busyPage,
    feedback,
    showAssignForm,
    activeVerifyTaskId,
    runs,
    runsError,
    runsComplete,
    runsNextBefore,
    loadingRuns,
    loadingOlderRuns,
    selectedFailureKey,
    setSelectedFailureKey,
    selectedFailure,
    selectedOwner,
    setSelectedOwner,
    busyAction,
    assignableFailures,
    reload,
    changePage,
    fetchScheduleRuns,
    toggleAssignForm,
    toggleVerifyTask,
    handleCreateAssignment,
    handleVerifyTask,
  } = useOverviewRemediations({ access, checks, onAccessChange });

  useEffect(() => {
    if (!onSnapshot) return;
    if (state.kind === "unavailable" || state.kind === "denied") {
      onSnapshot({ phase: "unavailable" });
      return;
    }
    if (state.kind === "error") {
      onSnapshot({ phase: "error" });
      return;
    }
    if (ready) {
      const openTasks = ready.page.tasks.filter((task) => task.proof == null).length;
      onSnapshot({
        phase: "ready",
        openTasks,
        totalTasksShown: ready.page.tasks.length,
      });
      return;
    }
    onSnapshot({ phase: "loading" });
  }, [onSnapshot, ready, state.kind]);

  if (state.kind === "unavailable") return null;

  return (
    <VStack
      as="section"
      gap={2}
      className="workspace-overview remediation-section overview-workflow-section"
      aria-labelledby="github-remediations-heading"
    >
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap" className="overview-section-header">
        <Heading level={2} id="github-remediations-heading" tabIndex={-1}>
          GitHub remediations
        </Heading>
        <HStack gap={2} wrap="wrap">
          <Button
            label="Refresh"
            variant="ghost"
            size="sm"
            className="remediation-action-button"
            isLoading={reloading}
            isDisabled={state.kind === "loading" || reloading || busyAction !== undefined}
            onClick={reload}
          />
          {ready && (
            <Button
              label={showAssignForm ? "Close assignment" : "Assign failed run"}
              variant="secondary"
              size="sm"
              className="remediation-action-button"
              isDisabled={busyAction !== undefined || reloading}
              onClick={toggleAssignForm}
            />
          )}
        </HStack>
      </HStack>

      {state.kind === "loading" && <Spinner label="Loading GitHub remediations" />}

      {state.kind === "error" && (
        <Banner
          status="error"
          role="alert"
          title={state.timedOut ? "Remediation lookup timed out" : "Could not load GitHub remediations"}
          description={
            state.timedOut
              ? "GitHub remediation tasks did not respond before the timeout. Refresh or retry to load current tasks."
              : "Remediation tasks could not be retrieved. Try again."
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

      {ready && showAssignForm && (
        <OverviewAssignPanel
          access={access}
          assignableFailures={assignableFailures}
          selectedFailureKey={selectedFailureKey}
          selectedFailure={selectedFailure}
          selectedOwner={selectedOwner}
          loadingRuns={loadingRuns}
          loadingOlderRuns={loadingOlderRuns}
          reloading={reloading}
          runsComplete={runsComplete}
          runsNextBefore={runsNextBefore}
          runsError={runsError}
          busyAction={busyAction}
          onSelectFailureKey={setSelectedFailureKey}
          onSelectOwner={setSelectedOwner}
          onRefreshRuns={() => void fetchScheduleRuns({ append: false })}
          onLoadOlderRuns={() => {
            if (runsNextBefore) void fetchScheduleRuns({ startBefore: runsNextBefore, append: true });
          }}
          onSubmit={(event) => void handleCreateAssignment(event)}
          onAuthFailure={onAccessChange}
        />
      )}

      {ready &&
        (ready.page.tasks.length === 0 ? (
          <Text as="p" color="secondary" className="overview-quiet-empty">
            Assigned GitHub remediation tasks will appear here.
          </Text>
        ) : (
          <VStack gap={3}>
            <VStack gap={0} className="overview-surface">
              {ready.page.tasks.map((task) => {
                const isVerified = task.proof != null;
                const ownerRemoved = !task.ownerMemberId;
                const ownerId = taskOwnerId(task);
                const failureRun = runs?.find((run) => run.id === task.failureRunId) ?? null;
                const proofCandidates = runs
                  ? selectEligibleProofCandidates(task, failureRun, runs, checks)
                  : [];
                const verifyingThis = activeVerifyTaskId === task.id;

                return (
                  <VStack key={task.id} gap={3} className="remediation-card overview-remediation-row">
                    <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
                      <HStack gap={2} wrap="wrap" vAlign="center">
                        <CheckResultBadge result="failed" />
                        <RemediationStatusText status={isVerified ? "verified" : "open"} />
                        {task.historyTruncated && (
                          <Text type="supporting" color="secondary">Latest 30 history entries</Text>
                        )}
                        <Code color="secondary" className="remediation-code-wrap">
                          Task {task.id}
                        </Code>
                      </HStack>
                      {!isVerified && (
                        <Button
                          label={verifyingThis ? "Hide proof picker" : "Verify with passing run"}
                          variant="secondary"
                          size="sm"
                          className="remediation-action-button"
                          isDisabled={busyAction !== undefined || reloading}
                          onClick={() => toggleVerifyTask(task.id)}
                        />
                      )}
                    </HStack>

                    <MetadataList label={{ position: "top" }} orientation="horizontal">
                      <MetadataListItem label="Failed check">
                        <Link href={evidenceHref(task.failureCheckId)} hasUnderline>
                          <Code className="remediation-code-wrap">{task.failureCheckId}</Code>
                        </Link>
                      </MetadataListItem>
                      <MetadataListItem label="Failed run">
                        <Code className="remediation-code-wrap">{task.failureRunId}</Code>
                      </MetadataListItem>
                      <MetadataListItem label="Observed (UTC)">
                        <TabularTimestamp value={task.observedAt} />
                      </MetadataListItem>
                      <MetadataListItem label="Owner">
                        <VStack gap={0.5}>
                          {ownerId && <RemediationOwner memberId={ownerId} currentMemberId={access.memberId} />}
                          {ownerRemoved && (
                            <Text type="supporting" color="secondary">
                              Former operator removed
                            </Text>
                          )}
                        </VStack>
                      </MetadataListItem>
                      <MetadataListItem label="History entries">
                        <Text type="supporting" hasTabularNumbers>
                          {task.historyTruncated
                            ? `${task.history.length}+ retained`
                            : String(task.history.length)}
                        </Text>
                      </MetadataListItem>
                    </MetadataList>

                    {task.proof && (
                      <VStack gap={1.5} className="remediation-plan-block">
                        <HStack gap={2} wrap="wrap" vAlign="center">
                          <Text type="supporting" weight="semibold">
                            Later passing proof
                          </Text>
                          <CheckResultBadge result="passed" />
                        </HStack>
                        <HStack gap={2} wrap="wrap" vAlign="center">
                          <Link href={evidenceHref(task.proof.checkId)} hasUnderline>
                            <Code className="remediation-code-wrap">{task.proof.checkId}</Code>
                          </Link>
                          <Text type="supporting" color="secondary">
                            Run <Code color="secondary">{task.proof.runId}</Code>
                          </Text>
                          <Text type="supporting" color="secondary">
                            Verified by <Code>{task.proof.verifiedBy}</Code> on{" "}
                            <TabularTimestamp value={task.proof.verifiedAt} />
                          </Text>
                        </HStack>
                      </VStack>
                    )}

                    {verifyingThis &&
                      !isVerified &&
                      (loadingRuns ? (
                        <Spinner label="Loading passing scheduled runs" />
                      ) : (
                        <RemediationProofPanel
                          failureCheckId={task.failureCheckId}
                          failureRunId={task.failureRunId}
                          observedAt={task.observedAt}
                          failureRun={failureRun}
                          task={task}
                          eligibleCandidates={proofCandidates}
                          runsComplete={runsComplete}
                          runsFetchError={runsError}
                          loadingOlderRuns={loadingOlderRuns}
                          refreshingRuns={loadingRuns}
                          busy={busyAction === "verify"}
                          linkFailureCheck
                          onAttachProof={(candidate) => void handleVerifyTask(task, candidate)}
                          onLoadOlderRuns={
                            runsNextBefore
                              ? () => void fetchScheduleRuns({ startBefore: runsNextBefore, append: true })
                              : undefined
                          }
                          onRefreshRuns={() => void fetchScheduleRuns({ append: false })}
                        />
                      ))}
                  </VStack>
                );
              })}
            </VStack>

            {(ready.older || ready.page.nextBefore) && (
              <HStack gap={2} wrap="wrap">
                {ready.older && (
                  <Button
                    label="Latest remediations"
                    size="sm"
                    className="remediation-action-button"
                    isLoading={busyPage === "latest"}
                    isDisabled={busyPage !== undefined || reloading}
                    onClick={() => void changePage("latest")}
                  />
                )}
                {ready.page.nextBefore && (
                  <Button
                    label="Older remediations"
                    size="sm"
                    className="remediation-action-button"
                    isLoading={busyPage === "older"}
                    isDisabled={busyPage !== undefined || reloading}
                    onClick={() => void changePage("older")}
                  />
                )}
              </HStack>
            )}
          </VStack>
        ))}
    </VStack>
  );
}
