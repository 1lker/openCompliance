import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useId, useMemo, useState, type FormEvent } from "react";
import type { WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import { workspaceHref } from "../routes/paths";
import { formatDateTime } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import { Actions, ContentStack, Facts, InlineRow, MachineText, PageFailure, TightStack, TileGrid } from "../ui/layout";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { truncateMiddle } from "../ui/truncate";
import { isRoleRestricted } from "../workspace-session/selectors";
import { CheckTimestamp, evidenceHref } from "../WorkspaceOverview";
import { RemediationPerson, TabularTimestamp } from "./RemediationPrimitives";
import type {
  EligibleProofCandidate,
  RemediationTask,
  RunsFetchErrorKind,
  ScheduleRun,
} from "./types";

export interface RemediationProofPanelProps {
  viewer: WorkspaceAccess;
  failureCheckId: string;
  failureRunId: string | null;
  observedAt: string;
  repository?: string;
  failureRun: ScheduleRun | null;
  task: RemediationTask | null;
  eligibleCandidates: readonly EligibleProofCandidate[];
  runsComplete?: boolean;
  runsFetchError?: RunsFetchErrorKind;
  /** Announce scheduled-run fetch failures as an alert when no parent banner already does. */
  announceRunsError?: boolean;
  /** Hide the panel's runs error banner when a higher-priority parent or dialog alert is shown. */
  suppressRunsError?: boolean;
  reloading?: boolean;
  loadingOlderRuns?: boolean;
  refreshingRuns?: boolean;
  busy: boolean;
  linkFailureCheck?: boolean;
  showCoverageWindow?: boolean;
  onAttachProof: (candidate: EligibleProofCandidate) => void;
  onLoadOlderRuns?: () => void;
  onRefreshRuns?: () => void;
  onRetryRuns?: () => void;
}

export function RemediationProofPanel({
  viewer,
  failureCheckId,
  failureRunId,
  observedAt,
  repository,
  failureRun,
  task,
  eligibleCandidates,
  runsComplete = true,
  runsFetchError = null,
  announceRunsError = false,
  suppressRunsError = false,
  reloading = false,
  loadingOlderRuns = false,
  refreshingRuns = false,
  busy,
  linkFailureCheck = false,
  showCoverageWindow = false,
  onAttachProof,
  onLoadOlderRuns,
  onRefreshRuns,
  onRetryRuns,
}: RemediationProofPanelProps) {
  const headingId = useId();
  const attachedProof = task?.proof ?? null;
  const controlsDisabled = busy || reloading || loadingOlderRuns || refreshingRuns;
  const showRunsErrorBanner = !attachedProof && task !== null && runsFetchError != null && !suppressRunsError;
  const [selectedKey, setSelectedKey] = useState("");

  useEffect(() => {
    setSelectedKey("");
  }, [failureCheckId, task?.id, attachedProof?.checkId]);

  const selectedCandidate = useMemo(
    () => eligibleCandidates.find((candidate) => `${candidate.runId}:${candidate.checkId}` === selectedKey) ?? null,
    [eligibleCandidates, selectedKey],
  );

  const selectorOptions = useMemo(
    () => eligibleCandidates.map((candidate) => ({
      value: `${candidate.runId}:${candidate.checkId}`,
      label: `Run ${candidate.runId} · ${candidate.checkId}`,
      description: `Passed · Observed ${formatDateTime(candidate.observedAt)}`,
    })),
    [eligibleCandidates],
  );

  function handleAttach(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedCandidate || controlsDisabled) return;
    onAttachProof(selectedCandidate);
  }

  return (
    <ContentStack as="section" aria-labelledby={headingId}>
      <InlineRow justify="between">
        <Text type="label" id={headingId}>Verification proof</Text>
        {!attachedProof && onRefreshRuns && (
          <Actions stretchBelow="narrow">
            <Button
              label="Check for new runs"
              variant="secondary"
              isLoading={refreshingRuns}
              isDisabled={controlsDisabled}
              onClick={onRefreshRuns}
            />
          </Actions>
        )}
      </InlineRow>

      <TileGrid maxColumns={2} aria-label="Failure and verification comparison">
        <ContentStack>
          <InlineRow justify="between">
            <Text type="label" weight="semibold">Original failure</Text>
            <CheckResultBadge result="failed" />
          </InlineRow>
          <Facts placement="peek">
            <MetadataListItem label="Failed check">
              {linkFailureCheck ? (
                <Link href={evidenceHref(failureCheckId)} hasUnderline>
                  <MachineText as="span">{truncateMiddle(failureCheckId)}</MachineText>
                </Link>
              ) : (
                <Identifier value={failureCheckId} label="failed check" />
              )}
            </MetadataListItem>
            {repository && (
              <MetadataListItem label="Repository">
                <MachineText>{repository}</MachineText>
              </MetadataListItem>
            )}
            <MetadataListItem label="Observed">
              <TabularTimestamp value={observedAt} />
            </MetadataListItem>
            {(failureRunId || failureRun) && (
              <MetadataListItem label="Scheduled run">
                <MachineText>{failureRun?.id ?? failureRunId}</MachineText>
              </MetadataListItem>
            )}
            {showCoverageWindow && failureRun && (
              <MetadataListItem label="Coverage window">
                <Text type="supporting" hasTabularNumbers>
                  <CheckTimestamp value={failureRun.windowFrom} /> to{" "}
                  <CheckTimestamp value={failureRun.windowUntil} />
                </Text>
              </MetadataListItem>
            )}
          </Facts>
        </ContentStack>

        {attachedProof ? (
          <ContentStack>
            <InlineRow justify="between">
              <Text type="label" weight="semibold">Later passing proof</Text>
              <CheckResultBadge result="passed" />
            </InlineRow>
            <Facts placement="peek">
              <MetadataListItem label="Passing check">
                <Link href={evidenceHref(attachedProof.checkId)} hasUnderline>
                  <MachineText as="span">{truncateMiddle(attachedProof.checkId)}</MachineText>
                </Link>
              </MetadataListItem>
              <MetadataListItem label="Passing scheduled run">
                <MachineText>{attachedProof.runId}</MachineText>
              </MetadataListItem>
              <MetadataListItem label="Observed">
                <TabularTimestamp value={attachedProof.observedAt} />
              </MetadataListItem>
              <MetadataListItem label="Verified by">
                <InlineRow>
                  <RemediationPerson person={attachedProof.verifiedByPerson} viewer={viewer} />
                  <Text type="supporting" color="secondary" hasTabularNumbers>
                    <CheckTimestamp value={attachedProof.verifiedAt} />
                  </Text>
                </InlineRow>
              </MetadataListItem>
            </Facts>
          </ContentStack>
        ) : selectedCandidate ? (
          <ContentStack>
            <InlineRow justify="between">
              <Text type="label" weight="semibold">Selected proof candidate</Text>
              <CheckResultBadge result="passed" />
            </InlineRow>
            <Facts placement="peek">
              <MetadataListItem label="Passing check">
                <Identifier value={selectedCandidate.checkId} label="passing check" />
              </MetadataListItem>
              <MetadataListItem label="Passing scheduled run">
                <MachineText>{selectedCandidate.runId}</MachineText>
              </MetadataListItem>
              <MetadataListItem label="Observed">
                <TabularTimestamp value={selectedCandidate.observedAt} />
              </MetadataListItem>
            </Facts>
          </ContentStack>
        ) : (
          <TightStack>
            <Text type="label" weight="semibold">Later passing proof</Text>
            <Text as="p" color="secondary">None attached.</Text>
          </TightStack>
        )}
      </TileGrid>

      {showRunsErrorBanner && (
        <PageFailure
          kind="load"
          announcement={announceRunsError ? "alert" : "status"}
          title={
            runsFetchError === "timeout"
              ? "Scheduled run lookup timed out."
              : "Could not load scheduled runs."
          }
          action={
            onRetryRuns ? (
              <Button
                label="Retry"
                variant="secondary"
                isDisabled={controlsDisabled}
                onClick={onRetryRuns}
              />
            ) : undefined
          }
        />
      )}

      {!attachedProof && task !== null && !runsComplete && runsFetchError == null && (
        <Banner
          status="warning"
          title={failureRun ? "Older runs not loaded yet" : "Failed run not found in recent runs"}
          endContent={
            onLoadOlderRuns ? (
              <Button
                label="Load older runs"
                variant="secondary"
                isLoading={loadingOlderRuns}
                isDisabled={controlsDisabled}
                onClick={onLoadOlderRuns}
              />
            ) : undefined
          }
        />
      )}

      {!attachedProof && (
        task === null ? (
          <Text as="p" color="secondary">Assign an owner before attaching proof.</Text>
        ) : eligibleCandidates.length > 0 ? (
          <form
            aria-label="Attach verification proof"
            onSubmit={handleAttach}
          >
            <ContentStack>
              <FormLayout defaultOptionality="required">
                <Selector
                  label="Later passing run check"
                  placeholder="Select a later passing check"
                  options={selectorOptions}
                  value={selectedKey || undefined}
                  onChange={setSelectedKey}
                  isDisabled={controlsDisabled}
                />
              </FormLayout>

              <Actions stretchBelow="narrow">
                <Button
                  type="submit"
                  variant="primary"
                  label="Attach proof and verify"
                  isLoading={busy}
                  isDisabled={!selectedCandidate || controlsDisabled}
                />
              </Actions>
            </ContentStack>
          </form>
        ) : runsFetchError != null || !runsComplete ? null : (
          <Text as="p" color="secondary">
            No passing run after <TabularTimestamp value={observedAt} /> yet.{" "}
            {isRoleRestricted(viewer, "github")
              ? "Only a workspace administrator can change the GitHub connection and its schedule."
              : <Link href={workspaceHref("github")} type="inherit" hasUnderline>{providerDisplay.github.setup.label}</Link>}
          </Text>
        )
      )}
    </ContentStack>
  );
}
