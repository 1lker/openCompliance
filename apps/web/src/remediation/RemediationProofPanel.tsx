import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useMemo, useState, type FormEvent } from "react";
import { CheckTimestamp, evidenceHref } from "../WorkspaceOverview";
import type { MemberViewer } from "../people/useMemberPeople";
import { formatDateTime } from "../ui/format";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { RemediationPerson, TabularTimestamp } from "./RemediationPrimitives";
import type {
  EligibleProofCandidate,
  RemediationTask,
  RunsFetchErrorKind,
  ScheduleRun,
} from "./types";

export interface RemediationProofPanelProps {
  viewer: MemberViewer;
  failureCheckId: string;
  failureRunId: string | null;
  observedAt: string;
  repository?: string;
  failureRun: ScheduleRun | null;
  task: RemediationTask | null;
  eligibleCandidates: readonly EligibleProofCandidate[];
  runsComplete?: boolean;
  runsFetchError?: RunsFetchErrorKind;
  loadingOlderRuns?: boolean;
  refreshingRuns?: boolean;
  busy: boolean;
  linkFailureCheck?: boolean;
  onAttachProof: (candidate: EligibleProofCandidate) => void;
  onLoadOlderRuns?: () => void;
  onRefreshRuns?: () => void;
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
  loadingOlderRuns = false,
  refreshingRuns = false,
  busy,
  linkFailureCheck = false,
  onAttachProof,
  onLoadOlderRuns,
  onRefreshRuns,
}: RemediationProofPanelProps) {
  const attachedProof = task?.proof ?? null;
  const controlsDisabled = busy || loadingOlderRuns || refreshingRuns;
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
    <Card className="remediation-card" padding={4}>
      <VStack gap={4}>
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          <Heading level={4}>Verification proof</Heading>
          {!attachedProof && onRefreshRuns && (
            <Button
              label="Check for new runs"
              variant="ghost"
              size="sm"
              className="remediation-action-button"
              isLoading={refreshingRuns}
              isDisabled={controlsDisabled}
              onClick={onRefreshRuns}
            />
          )}
        </HStack>

        <div className="remediation-comparison" role="group" aria-label="Failure and verification comparison">
          <VStack gap={3} className="remediation-comparison-pane">
            <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
              <Text type="label" weight="semibold">Original failure</Text>
              <CheckResultBadge result="failed" />
            </HStack>
            <MetadataList label={{ position: "top" }} orientation="vertical">
              <MetadataListItem label="Failed check ID">
                {linkFailureCheck ? (
                  <Link href={evidenceHref(failureCheckId)} hasUnderline>
                    <Code className="remediation-code-wrap">{failureCheckId}</Code>
                  </Link>
                ) : (
                  <Code className="remediation-code-wrap">{failureCheckId}</Code>
                )}
              </MetadataListItem>
              {repository && (
                <MetadataListItem label="Repository">
                  <Code className="remediation-code-wrap">{repository}</Code>
                </MetadataListItem>
              )}
              {failureRun?.sourceScope && (
                <MetadataListItem label="Source scope">
                  <HStack as="span" gap={1.5} wrap="wrap" vAlign="center">
                    <Text type="supporting" color="secondary">Installation</Text>
                    <Code color="secondary">{failureRun.sourceScope.installationId}</Code>
                    <Text type="supporting" color="secondary">Repo ID</Text>
                    <Code color="secondary">{failureRun.sourceScope.repositoryId}</Code>
                  </HStack>
                </MetadataListItem>
              )}
              <MetadataListItem label="Observed">
                <TabularTimestamp value={observedAt} />
              </MetadataListItem>
              {(failureRunId || failureRun) && (
                <MetadataListItem label="Scheduled run">
                  <HStack as="span" gap={2} wrap="wrap" vAlign="center">
                    <Code className="remediation-code-wrap">{failureRun?.id ?? failureRunId}</Code>
                    {failureRun && (
                      <Code color="secondary" className="remediation-code-wrap">
                        {failureRun.ruleVersion}
                      </Code>
                    )}
                  </HStack>
                </MetadataListItem>
              )}
              {failureRun && (
                <MetadataListItem label="Coverage window">
                  <Text type="supporting" hasTabularNumbers className="remediation-time">
                    <CheckTimestamp value={failureRun.windowFrom} /> to{" "}
                    <CheckTimestamp value={failureRun.windowUntil} />
                  </Text>
                </MetadataListItem>
              )}
            </MetadataList>
          </VStack>

          {attachedProof ? (
            <VStack gap={3} className="remediation-comparison-pane">
              <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
                <Text type="label" weight="semibold">Later passing proof</Text>
                <CheckResultBadge result="passed" />
              </HStack>
              <MetadataList label={{ position: "top" }} orientation="vertical">
                <MetadataListItem label="Passing check ID">
                  <Link href={evidenceHref(attachedProof.checkId)} hasUnderline>
                    <Code className="remediation-code-wrap">{attachedProof.checkId}</Code>
                  </Link>
                </MetadataListItem>
                <MetadataListItem label="Passing scheduled run">
                  <Code className="remediation-code-wrap">{attachedProof.runId}</Code>
                </MetadataListItem>
                <MetadataListItem label="Observed">
                  <TabularTimestamp value={attachedProof.observedAt} />
                </MetadataListItem>
                <MetadataListItem label="Verified by">
                  <HStack as="span" gap={2} wrap="wrap" vAlign="center">
                    <RemediationPerson person={attachedProof.verifiedByPerson} viewer={viewer} />
                    <Text type="supporting" color="secondary" hasTabularNumbers className="remediation-time">
                      <CheckTimestamp value={attachedProof.verifiedAt} />
                    </Text>
                  </HStack>
                </MetadataListItem>
              </MetadataList>
            </VStack>
          ) : selectedCandidate ? (
            <VStack gap={3} className="remediation-comparison-pane">
              <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
                <Text type="label" weight="semibold">Selected proof candidate</Text>
                <CheckResultBadge result="passed" />
              </HStack>
              <MetadataList label={{ position: "top" }} orientation="vertical">
                <MetadataListItem label="Passing check ID">
                  <Code className="remediation-code-wrap">{selectedCandidate.checkId}</Code>
                </MetadataListItem>
                <MetadataListItem label="Passing scheduled run">
                  <HStack as="span" gap={2} wrap="wrap" vAlign="center">
                    <Code className="remediation-code-wrap">{selectedCandidate.runId}</Code>
                    <Code color="secondary" className="remediation-code-wrap">
                      {selectedCandidate.ruleVersion}
                    </Code>
                  </HStack>
                </MetadataListItem>
                <MetadataListItem label="Observed">
                  <TabularTimestamp value={selectedCandidate.observedAt} />
                </MetadataListItem>
                <MetadataListItem label="Chronology check">
                  <Text type="supporting" color="secondary">
                    Complete passing run observed after original failure
                  </Text>
                </MetadataListItem>
              </MetadataList>
            </VStack>
          ) : (
            <VStack gap={2} className="remediation-comparison-pane remediation-comparison-pane--empty">
              <Text type="label" weight="semibold">Later passing proof</Text>
              <Text as="p" type="supporting" color="secondary">
                No passing verification proof is attached yet. Verification requires a later complete passing scheduled run observed strictly after{" "}
                <TabularTimestamp value={observedAt} />.
              </Text>
            </VStack>
          )}
        </div>

        {!attachedProof && task !== null && runsFetchError != null && eligibleCandidates.length > 0 && (
          <Banner
            status="warning"
            title="Scheduled run list not refreshed"
            description="Latest scheduled GitHub runs could not be confirmed; showing previously loaded candidates. Check for new runs or refresh to verify current runs."
          />
        )}

        {!attachedProof && task !== null && !runsComplete && (
          <Banner
            status="warning"
            title="Scheduled run scan incomplete"
            description={
              failureRun
                ? "Older scheduled runs remain beyond the scanned pages. Load older runs to inspect earlier passing checks."
                : "The originating failed scheduled run was not located in the scanned pages yet. Load older runs to resolve its source scope and inspect eligible passing checks."
            }
            endContent={
              onLoadOlderRuns ? (
                <Button
                  label="Load older runs"
                  variant="secondary"
                  className="remediation-action-button"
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
            <Text as="p" type="supporting" color="secondary">
              Assign a remediation owner above before attaching a later passing run check as verification proof.
            </Text>
          ) : eligibleCandidates.length > 0 ? (
            <form
              aria-label="Attach verification proof"
              className="remediation-form"
              onSubmit={handleAttach}
            >
              <VStack gap={3}>
                <Selector
                  label="Later passing run check"
                  description="Only complete Passed scheduled runs matching the original installation and repository ID after the failure are eligible."
                  placeholder="Select a later passing check"
                  options={selectorOptions}
                  value={selectedKey || undefined}
                  onChange={setSelectedKey}
                  isDisabled={controlsDisabled}
                  width="100%"
                />

                <HStack gap={2} wrap="wrap">
                  <Button
                    type="submit"
                    variant="primary"
                    className="remediation-action-button"
                    label="Attach proof and verify"
                    isLoading={busy}
                    isDisabled={!selectedCandidate || controlsDisabled}
                  />
                </HStack>
              </VStack>
            </form>
          ) : runsFetchError != null ? (
            <Text as="p" type="supporting" color="secondary">
              {runsFetchError === "timeout"
                ? "Latest scheduled GitHub runs could not be confirmed because the lookup timed out. Previously loaded run results may be out of date; check for new runs or refresh before concluding no passing run exists."
                : "Latest scheduled GitHub runs could not be confirmed because the refresh failed. Previously loaded run results may be out of date; check for new runs or refresh before concluding no passing run exists."}
            </Text>
          ) : !runsComplete ? (
            <Text as="p" type="supporting" color="secondary">
              No eligible passing run was found in the scanned pages, and older scheduled runs remain uninspected. Load older runs or refresh runs to continue.
            </Text>
          ) : (
            <Text as="p" type="supporting" color="secondary">
              No later complete passing scheduled run is available after <TabularTimestamp value={observedAt} /> yet. Run a later passing scheduled check to attach proof.
            </Text>
          )
        )}
      </VStack>
    </Card>
  );
}
