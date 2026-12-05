import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import type { ApiError, WorkspaceAccess } from "../api";
import { evidenceHref } from "../WorkspaceOverview";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { reachesSection } from "../workspace-session/capabilities";
import { OverviewAssignPanel } from "./OverviewAssignPanel";
import { RemediationPerson, RemediationStatusText, TabularTimestamp } from "./RemediationPrimitives";
import { RemediationProofPanel } from "./RemediationProofPanel";
import { selectEligibleProofCandidates } from "./selectors";
import type { RemediationCheckRef } from "./types";
import { useOverviewRemediations } from "./useOverviewRemediations";
import "./remediation.css";

export interface OverviewRemediationSectionProps {
  access: WorkspaceAccess;
  checks: readonly RemediationCheckRef[];
  onAccessChange: (error?: ApiError) => void;
}

export function OverviewRemediationSection({
  access,
  checks,
  onAccessChange,
}: OverviewRemediationSectionProps) {
  // Assigning and verifying pick a scheduled run, which only members who read the schedule see.
  const readsRuns = reachesSection(access, "githubSchedule");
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

  if (state.kind === "unavailable") return null;

  return (
    <Region
      title="GitHub remediations"
      mark={{ kind: "connector", id: "github" }}
      headingId="github-remediations-heading"
      isFocusTarget
      className="workspace-overview remediation-section overview-workflow-section"
      actions={(
        <HStack gap={2} wrap="wrap">
          <Button
            label="Refresh"
            variant="secondary"
            className="remediation-action-button"
            isLoading={reloading}
            isDisabled={state.kind === "loading" || reloading || busyAction !== undefined}
            onClick={reload}
          />
          {ready && readsRuns && (
            <Button
              label={showAssignForm ? "Close assignment" : "Assign failed run"}
              variant="secondary"
              className="remediation-action-button"
              isDisabled={busyAction !== undefined || reloading}
              onClick={toggleAssignForm}
            />
          )}
        </HStack>
      )}
    >

      {state.kind === "loading" && (
        <>
          <VisuallyHidden role="status">Loading GitHub remediations</VisuallyHidden>
          <Panel aria-busy="true">
            <VStack gap={3} aria-hidden="true">
              <Skeleton width="45%" height="var(--spacing-5)" />
              <Skeleton width="85%" height="var(--spacing-8)" />
            </VStack>
          </Panel>
        </>
      )}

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
          <EmptyState
            isCompact
            headingLevel={3}
            title="No GitHub remediation tasks yet"
            description="Choose Assign failed run to give a failed scheduled run an owner."
          />
        ) : (
          <VStack gap={3}>
            <Panel layout="rows">
              {ready.page.tasks.map((task) => {
                const isVerified = task.proof != null;
                const failureRun = runs?.find((run) => run.id === task.failureRunId) ?? null;
                const proofCandidates = runs
                  ? selectEligibleProofCandidates(task, failureRun, runs, checks)
                  : [];
                const verifyingThis = activeVerifyTaskId === task.id;

                const failedCheck = checks.find((entry) => entry.id === task.failureCheckId);

                return (
                  <VStack key={task.id} gap={3} className="remediation-card">
                    <VStack gap={1}>
                      <HStack gap={2} wrap="wrap" vAlign="center">
                        <Link href={evidenceHref(task.failureCheckId)} hasUnderline>
                          {failedCheck?.title ?? "Failed check"}
                        </Link>
                        <CheckResultBadge result="failed" />
                        <RemediationStatusText status={isVerified ? "verified" : "open"} />
                      </HStack>
                      <HStack gap={2} wrap="wrap" vAlign="center">
                        <Text type="supporting" color="secondary">Task {task.id}</Text>
                        {task.historyTruncated && (
                          <>
                            <Text type="supporting" color="secondary" aria-hidden>·</Text>
                            <Text type="supporting" color="secondary">Latest 30 history entries</Text>
                          </>
                        )}
                      </HStack>
                    </VStack>

                    <MetadataList label={{ position: "top" }} orientation="horizontal">
                      <MetadataListItem label="Observed">
                        <TabularTimestamp value={task.observedAt} />
                      </MetadataListItem>
                      <MetadataListItem label="Owner">
                        <RemediationPerson person={task.owner ?? null} viewer={access} />
                      </MetadataListItem>
                      {task.proof && (
                        <MetadataListItem label="Verified by">
                          <RemediationPerson person={task.proof.verifiedByPerson} viewer={access} />
                        </MetadataListItem>
                      )}
                      {task.proof && (
                        <MetadataListItem label="Verified">
                          <VStack gap={0.5}>
                            <TabularTimestamp value={task.proof.verifiedAt} />
                            <Link href={evidenceHref(task.proof.checkId)} hasUnderline>
                              <Text type="supporting">Later passing check</Text>
                            </Link>
                          </VStack>
                        </MetadataListItem>
                      )}
                      <MetadataListItem label="History entries">
                        <Text type="body" hasTabularNumbers>
                          {task.historyTruncated
                            ? `${task.history.length}+ retained`
                            : String(task.history.length)}
                        </Text>
                      </MetadataListItem>
                    </MetadataList>

                    {!isVerified && readsRuns && (
                      <HStack justify="end">
                        <Button
                          label={verifyingThis ? "Hide proof picker" : "Verify with passing run"}
                          variant="secondary"
                          size="sm"
                          className="remediation-action-button"
                          isDisabled={busyAction !== undefined || reloading}
                          onClick={() => toggleVerifyTask(task.id)}
                        />
                      </HStack>
                    )}

                    {verifyingThis &&
                      !isVerified &&
                      (loadingRuns ? (
                        <Spinner label="Loading passing scheduled runs" />
                      ) : (
                        <RemediationProofPanel
                          viewer={access}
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
            </Panel>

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
    </Region>
  );
}
