import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { ApiError, WorkspaceAccess } from "../api";
import { LoadedAt, metaLine, useHomeRead } from "../home/homeReads";
import { Actions, ContentStack, DividerRows, Facts, InlineFacts, InlineRow, ItemLines, PageFailure, Region, TightStack } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { evidenceHref } from "../WorkspaceOverview";
import { reachesSection } from "../workspace-session/capabilities";
import { OverviewAssignPanel } from "./OverviewAssignPanel";
import { RemediationPerson, RemediationStatusText, TabularTimestamp } from "./RemediationPrimitives";
import { RemediationProofPanel } from "./RemediationProofPanel";
import { selectEligibleProofCandidates } from "./selectors";
import type { RemediationCheckRef } from "./types";
import { useOverviewRemediations } from "./useOverviewRemediations";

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
    refreshFailed,
    loadedAt,
    busyPage,
    pageRetryDirection,
    feedback,
    showAssignForm,
    activeVerifyTaskId,
    runs,
    runsError,
    runsRetryMode,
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

  const readFailed = state.kind === "error" || (state.kind === "ready" && refreshFailed);
  useHomeRead("remediations", { failed: readFailed, hasResult: Boolean(ready), retry: reload });
  const assignPanelHandlesRunsError = showAssignForm
    && activeVerifyTaskId === null
    && !loadingRuns
    && runsError !== null
    && assignableFailures.length > 0;
  const proofPanelHandlesRunsError = activeVerifyTaskId !== null
    && !showAssignForm
    && !loadingRuns
    && runsError !== null
    && Boolean(ready?.page.tasks.some((task) => task.id === activeVerifyTaskId && task.proof == null));
  const showFeedback = Boolean(feedback)
    && !(feedback?.source === "runs" && (proofPanelHandlesRunsError || assignPanelHandlesRunsError));
  const feedbackAction = feedback?.source === "runs" ? (
    <Button
      label="Retry"
      variant="secondary"
      isDisabled={busyAction !== undefined || reloading || loadingRuns || loadingOlderRuns}
      onClick={() => void fetchScheduleRuns(
        runsRetryMode === "older" && runsNextBefore
          ? { startBefore: runsNextBefore, append: true }
          : { append: false },
      )}
    />
  ) : feedback?.source === "remediations"
    && pageRetryDirection !== null
    && (pageRetryDirection === "latest" || Boolean(ready?.page.nextBefore)) ? (
      <Button
        label="Retry"
        variant="secondary"
        isDisabled={busyAction !== undefined || busyPage !== undefined || reloading}
        onClick={() => void changePage(pageRetryDirection)}
      />
    ) : undefined;

  if (state.kind === "unavailable") return null;

  const showRefresh = !readFailed;
  const showAssign = Boolean(ready && readsRuns);
  const regionActions = showRefresh || showAssign ? (
    <>
      {showRefresh && (
        <Button
          label="Refresh"
          variant="secondary"
          isLoading={reloading}
          isDisabled={state.kind === "loading" || reloading || busyAction !== undefined}
          onClick={reload}
        />
      )}
      {showAssign && (
        <Button
          label={showAssignForm ? "Close assignment" : "Assign failed run"}
          variant="secondary"
          isDisabled={busyAction !== undefined || reloading}
          onClick={toggleAssignForm}
        />
      )}
    </>
  ) : undefined;

  return (
    <Region
      title="GitHub remediations"
      mark={{ kind: "connector", id: "github" }}
      headingId="github-remediations-heading"
      isFocusTarget
      meta={ready && metaLine([refreshFailed && loadedAt && <LoadedAt value={loadedAt} />])}
      actions={regionActions}
    >
      {state.kind === "loading" && (
        <RegionSkeleton label="Loading GitHub remediations" rows={2} />
      )}

      {state.kind === "error" && (
        <Text color="secondary">Not available</Text>
      )}

      {showFeedback && feedback && (
        <PageFailure
          kind={feedback.status === "error" ? "load" : "refresh"}
          announcement="alert"
          title={feedback.title}
          description={feedback.description}
          action={feedbackAction}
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
          announceRunsError={!showFeedback}
          suppressRunsError={showFeedback}
          busyAction={busyAction}
          onSelectFailureKey={setSelectedFailureKey}
          onSelectOwner={setSelectedOwner}
          onRefreshRuns={() => void fetchScheduleRuns({ append: false })}
          onRetryRuns={
            runsRetryMode === "older" && runsNextBefore
              ? () => void fetchScheduleRuns({ startBefore: runsNextBefore, append: true })
              : () => void fetchScheduleRuns({ append: false })
          }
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
            description="Tracked fixes for failed checks appear here."
          />
        ) : (
          <ContentStack>
            <DividerRows>
              {ready.page.tasks.map((task) => {
                const isVerified = task.proof != null;
                const failureRun = runs?.find((run) => run.id === task.failureRunId) ?? null;
                const proofCandidates = runs
                  ? selectEligibleProofCandidates(task, failureRun, runs, checks)
                  : [];
                const verifyingThis = activeVerifyTaskId === task.id;

                const failedCheck = checks.find((entry) => entry.id === task.failureCheckId);

                return (
                  <ContentStack key={task.id}>
                    <ItemLines
                      lead={(
                        <InlineRow>
                          <Link href={evidenceHref(task.failureCheckId)} hasUnderline>
                            {failedCheck?.title ?? "Failed check"}
                          </Link>
                          <CheckResultBadge result="failed" />
                          <RemediationStatusText status={isVerified ? "verified" : "open"} />
                        </InlineRow>
                      )}
                      supporting={(
                        <InlineFacts
                          items={[
                            <Text key="id" type="supporting" color="secondary">Task {task.id}</Text>,
                            task.historyTruncated && (
                              <Text key="trunc" type="supporting" color="secondary">Latest 30 history entries</Text>
                            ),
                          ]}
                        />
                      )}
                    />

                    <Facts>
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
                          <TightStack>
                            <TabularTimestamp value={task.proof.verifiedAt} />
                            <Link href={evidenceHref(task.proof.checkId)} hasUnderline>
                              <Text type="supporting">Later passing check</Text>
                            </Link>
                          </TightStack>
                        </MetadataListItem>
                      )}
                      <MetadataListItem label="History entries">
                        <Text hasTabularNumbers>
                          {task.historyTruncated
                            ? `${task.history.length}+ retained`
                            : String(task.history.length)}
                        </Text>
                      </MetadataListItem>
                    </Facts>

                    {!isVerified && readsRuns && (
                      <Actions align="end" stretchBelow="narrow">
                        <Button
                          label={verifyingThis ? "Hide proof picker" : "Verify with passing run"}
                          variant="secondary"
                          isDisabled={busyAction !== undefined || reloading}
                          onClick={() => toggleVerifyTask(task.id)}
                        />
                      </Actions>
                    )}

                    {verifyingThis &&
                      !isVerified &&
                      (loadingRuns ? (
                        <RegionSkeleton label="Loading passing scheduled runs" rows={2} />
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
                          announceRunsError={!showFeedback}
                          suppressRunsError={showFeedback}
                          reloading={reloading || busyAction === "assign"}
                          loadingOlderRuns={loadingOlderRuns}
                          refreshingRuns={loadingRuns}
                          busy={busyAction === "verify"}
                          linkFailureCheck
                          showCoverageWindow
                          onAttachProof={(candidate) => void handleVerifyTask(task, candidate)}
                          onLoadOlderRuns={
                            runsNextBefore
                              ? () => void fetchScheduleRuns({ startBefore: runsNextBefore, append: true })
                              : undefined
                          }
                          onRefreshRuns={() => void fetchScheduleRuns({ append: false })}
                          onRetryRuns={
                            runsRetryMode === "older" && runsNextBefore
                              ? () => void fetchScheduleRuns({ startBefore: runsNextBefore, append: true })
                              : () => void fetchScheduleRuns({ append: false })
                          }
                        />
                      ))}
                  </ContentStack>
                );
              })}
            </DividerRows>

            {(ready.older || ready.page.nextBefore) && (
              <Actions>
                {ready.older && (
                  <Button
                    label="Latest remediations"
                    isLoading={busyPage === "latest"}
                    isDisabled={busyPage !== undefined || reloading}
                    onClick={() => void changePage("latest")}
                  />
                )}
                {ready.page.nextBefore && (
                  <Button
                    label="Older remediations"
                    isLoading={busyPage === "older"}
                    isDisabled={busyPage !== undefined || reloading}
                    onClick={() => void changePage("older")}
                  />
                )}
              </Actions>
            )}
          </ContentStack>
        ))}
    </Region>
  );
}
