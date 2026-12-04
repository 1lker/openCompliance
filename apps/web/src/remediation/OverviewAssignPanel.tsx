import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Selector } from "@astryxdesign/core/Selector";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { AssignmentMemberSelector } from "../assignment-members/AssignmentMemberSelector";
import { formatDateTime } from "../ui/format";
import type { EligibleFailureCandidate, RunsFetchErrorKind } from "./types";

export interface OverviewAssignPanelProps {
  access: WorkspaceAccess;
  assignableFailures: readonly EligibleFailureCandidate[];
  selectedFailureKey: string;
  selectedFailure: EligibleFailureCandidate | null;
  selectedOwner: string;
  loadingRuns: boolean;
  loadingOlderRuns: boolean;
  reloading: boolean;
  runsComplete: boolean;
  runsNextBefore: string | null;
  runsError: RunsFetchErrorKind;
  busyAction?: "assign" | "verify";
  onSelectFailureKey: (value: string) => void;
  onSelectOwner: (value: string) => void;
  onRefreshRuns: () => void;
  onLoadOlderRuns: () => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
  onAuthFailure: (error?: ApiError) => void;
}

export function OverviewAssignPanel({
  access,
  assignableFailures,
  selectedFailureKey,
  selectedFailure,
  selectedOwner,
  loadingRuns,
  loadingOlderRuns,
  reloading,
  runsComplete,
  runsNextBefore,
  runsError,
  busyAction,
  onSelectFailureKey,
  onSelectOwner,
  onRefreshRuns,
  onLoadOlderRuns,
  onSubmit,
  onAuthFailure,
}: OverviewAssignPanelProps) {
  return (
    <Card className="remediation-card" padding={4}>
      <VStack gap={3}>
        <Heading level={3}>Assign remediation owner</Heading>
        {loadingRuns ? (
          <Spinner label="Loading failed scheduled runs" />
        ) : (
          <>
            {runsError !== null && assignableFailures.length > 0 && (
              <Banner
                status="warning"
                title="Scheduled run list not refreshed"
                description="Latest scheduled GitHub runs could not be confirmed; showing previously loaded runs."
              />
            )}
            {!runsComplete && (
              <Banner
                status="warning"
                title="Scheduled run scan incomplete"
                description="Additional older scheduled runs exist beyond the scanned pages."
                endContent={
                  runsNextBefore ? (
                    <Button
                      label="Load older runs"
                      variant="secondary"
                      className="remediation-action-button"
                      isLoading={loadingOlderRuns}
                      isDisabled={busyAction !== undefined || loadingOlderRuns || reloading}
                      onClick={onLoadOlderRuns}
                    />
                  ) : undefined
                }
              />
            )}
            {assignableFailures.length === 0 ? (
              runsError !== null ? (
                <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
                  <Text as="p" type="supporting" color="secondary">
                    {runsError === "timeout"
                      ? "Latest scheduled GitHub runs could not be confirmed because the lookup timed out. Refresh or check for new runs before concluding no failed runs need assignment."
                      : "Latest scheduled GitHub runs could not be confirmed because the refresh failed. Refresh or check for new runs before concluding no failed runs need assignment."}
                  </Text>
                  <Button
                    label="Check for new runs"
                    variant="secondary"
                    size="sm"
                    className="remediation-action-button"
                    onClick={onRefreshRuns}
                  />
                </HStack>
              ) : (
                <Text as="p" type="supporting" color="secondary">
                  {runsComplete
                    ? "No unverified failed scheduled runs are available to assign."
                    : "No unverified failed scheduled runs were found in the scanned pages, and older runs remain uninspected."}
                </Text>
              )
            ) : (
              <form aria-label="Assign failed scheduled run" className="remediation-form" onSubmit={onSubmit}>
                <VStack gap={3}>
                  <div className="remediation-form-grid">
                    <Selector
                      label="Failed scheduled run check"
                      placeholder="Select a failed run check"
                      options={assignableFailures.map((item) => ({
                        value: `${item.runId}:${item.checkId}`,
                        label: `Run ${item.runId} · ${item.checkId}`,
                        description: `Failed · Observed ${formatDateTime(item.observedAt)}`,
                      }))}
                      value={selectedFailureKey || undefined}
                      onChange={onSelectFailureKey}
                      isDisabled={busyAction !== undefined}
                      width="100%"
                    />
                    <AssignmentMemberSelector
                      access={access}
                      role="operator"
                      label="Remediation owner"
                      placeholder="Select an operator"
                      value={selectedOwner}
                      onChange={onSelectOwner}
                      onAuthFailure={onAuthFailure}
                      isRequired
                      isDisabled={busyAction !== undefined}
                      width="100%"
                    />
                  </div>
                  <HStack gap={2} wrap="wrap">
                    <Button
                      type="submit"
                      variant="primary"
                      className="remediation-action-button"
                      label="Assign owner"
                      isLoading={busyAction === "assign"}
                      isDisabled={!selectedFailure || !selectedOwner || busyAction !== undefined}
                    />
                  </HStack>
                </VStack>
              </form>
            )}
          </>
        )}
      </VStack>
    </Card>
  );
}
