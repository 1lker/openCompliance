import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import type { FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { formatDateTime } from "../ui/format";
import { Actions, ContentStack, FormRow, InlineRow, PageFailure } from "../ui/layout";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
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
  /** Announce scheduled-run refresh failures as an alert when no parent banner already does. */
  announceRunsError?: boolean;
  /** Hide the panel's runs refresh failure banner when a parent failure banner is already shown. */
  suppressRunsError?: boolean;
  busyAction?: "assign" | "verify";
  onSelectFailureKey: (value: string) => void;
  onSelectOwner: (value: string) => void;
  onRefreshRuns: () => void;
  onRetryRuns?: () => void;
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
  announceRunsError = false,
  suppressRunsError = false,
  busyAction,
  onSelectFailureKey,
  onSelectOwner,
  onRefreshRuns,
  onRetryRuns,
  onLoadOlderRuns,
  onSubmit,
  onAuthFailure,
}: OverviewAssignPanelProps) {
  const retryDisabled = busyAction !== undefined || loadingRuns || loadingOlderRuns || reloading;
  return (
    <ContentStack>
      <Heading level={3}>Assign remediation owner</Heading>
      {loadingRuns ? (
        <RegionSkeleton label="Loading failed scheduled runs" rows={2} />
      ) : (
        <>
          {runsError !== null && assignableFailures.length > 0 && !suppressRunsError && (
            <PageFailure
              kind="refresh"
              announcement={announceRunsError ? "alert" : "status"}
              title={runsError === "timeout" ? "Scheduled run lookup timed out" : "Scheduled run list not refreshed"}
              description={
                runsError === "timeout"
                  ? "Latest scheduled GitHub runs timed out; showing previously loaded runs."
                  : "Latest scheduled GitHub runs could not be confirmed; showing previously loaded runs."
              }
              action={(
                <Button
                  label="Retry"
                  variant="secondary"
                  isDisabled={retryDisabled}
                  onClick={onRetryRuns ?? onRefreshRuns}
                />
              )}
            />
          )}
          {!runsComplete && runsError === null && (
            <Banner
              status="warning"
              title="Scheduled run scan incomplete"
              description="Additional older scheduled runs exist beyond the scanned pages."
              endContent={
                runsNextBefore ? (
                  <Button
                    label="Load older runs"
                    variant="secondary"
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
              <InlineRow justify="between">
                <Text as="p" color="secondary">
                  {runsError === "timeout"
                    ? "Latest scheduled GitHub runs could not be confirmed because the lookup timed out. Refresh or check for new runs before concluding no failed runs need assignment."
                    : "Latest scheduled GitHub runs could not be confirmed because the refresh failed. Refresh or check for new runs before concluding no failed runs need assignment."}
                </Text>
                <Button
                  label="Check for new runs"
                  variant="secondary"
                  onClick={onRefreshRuns}
                />
              </InlineRow>
            ) : (
              <Text as="p" color="secondary">
                {runsComplete
                  ? "No unverified failed scheduled runs are available to assign."
                  : "No unverified failed scheduled runs were found in the scanned pages, and older runs remain uninspected."}
              </Text>
            )
          ) : (
            <form aria-label="Assign failed scheduled run" onSubmit={onSubmit}>
              <ContentStack>
                <FormRow>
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
                  />
                  <PersonPicker
                    access={access}
                    role="operator"
                    label="Remediation owner"
                    placeholder="Select an operator"
                    value={selectedOwner}
                    onChange={onSelectOwner}
                    onAuthFailure={onAuthFailure}
                    isRequired
                    isDisabled={busyAction !== undefined}
                  />
                </FormRow>
                <Actions>
                  <Button
                    type="submit"
                    variant="primary"
                    label="Assign owner"
                    isLoading={busyAction === "assign"}
                    isDisabled={!selectedFailure || !selectedOwner || busyAction !== undefined}
                  />
                </Actions>
              </ContentStack>
            </form>
          )}
        </>
      )}
    </ContentStack>
  );
}
