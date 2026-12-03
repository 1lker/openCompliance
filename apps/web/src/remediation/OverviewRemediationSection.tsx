import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Code } from "@astryxdesign/core/Code";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ApiError, WorkspaceAccess } from "../api";
import { CheckResult, evidenceHref } from "../WorkspaceOverview";
import { OverviewAssignPanel } from "./OverviewAssignPanel";
import { RemediationStatusBadge, TabularTimestamp } from "./RemediationPrimitives";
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
    <VStack as="section" gap={4} className="workspace-overview remediation-section" aria-labelledby="github-remediations-heading">
      <Divider />
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <Heading level={2} id="github-remediations-heading">GitHub remediations</Heading>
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
            <Button label="Retry" variant="secondary" className="remediation-action-button" onClick={reload} />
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
          owners={ready.page.owners}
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
        />
      )}

      {ready && (
        ready.page.tasks.length === 0 ? (
          <Text as="p" color="secondary">
            Assigned GitHub remediation tasks will appear here.
          </Text>
        ) : (
          <VStack gap={3}>
            {ready.page.tasks.map((task) => {
              const isVerified = task.proof != null;
              const ownerRemoved = !task.ownerMemberId;
              const failureRun = runs?.find((run) => run.id === task.failureRunId) ?? null;
              const proofCandidates = runs
                ? selectEligibleProofCandidates(task, failureRun, runs, checks)
                : [];
              const verifyingThis = activeVerifyTaskId === task.id;

              return (
                <Card key={task.id} className="remediation-card" padding={4}>
                  <VStack gap={3}>
                    <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
                      <HStack gap={2} wrap="wrap" vAlign="center">
                        <CheckResult status="failed" />
                        <RemediationStatusBadge status={isVerified ? "verified" : "open"} />
                        {ownerRemoved && <Badge variant="neutral" label="Owner removed" />}
                        {task.historyTruncated && <Badge variant="neutral" label="Latest 30 history entries" />}
                        <Code color="secondary" className="remediation-code-wrap">Task {task.id}</Code>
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
                        {task.ownerMemberId ? (
                          <Code className="remediation-code-wrap">{task.ownerMemberId}</Code>
                        ) : (
                          <Text type="supporting" color="secondary">Former operator removed</Text>
                        )}
                      </MetadataListItem>
                      <MetadataListItem label="History entries">
                        <Text type="supporting" hasTabularNumbers>
                          {task.historyTruncated ? `${task.history.length}+ retained` : String(task.history.length)}
                        </Text>
                      </MetadataListItem>
                    </MetadataList>

                    {task.proof && (
                      <VStack gap={2} className="remediation-plan-block">
                        <HStack gap={2} wrap="wrap" vAlign="center">
                          <Text type="supporting" weight="semibold">Later passing proof</Text>
                          <CheckResult status="passed" />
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

                    {verifyingThis && !isVerified && (
                      loadingRuns ? (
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
                      )
                    )}
                  </VStack>
                </Card>
              );
            })}

            {(ready.older || ready.page.nextBefore) && (
              <HStack gap={2} wrap="wrap">
                {ready.older && (
                  <Button
                    label="Latest remediations"
                    className="remediation-action-button"
                    isLoading={busyPage === "latest"}
                    isDisabled={busyPage !== undefined || reloading}
                    onClick={() => void changePage("latest")}
                  />
                )}
                {ready.page.nextBefore && (
                  <Button
                    label="Older remediations"
                    className="remediation-action-button"
                    isLoading={busyPage === "older"}
                    isDisabled={busyPage !== undefined || reloading}
                    onClick={() => void changePage("older")}
                  />
                )}
              </HStack>
            )}
          </VStack>
        )
      )}
    </VStack>
  );
}
