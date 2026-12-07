import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Selector } from "@astryxdesign/core/Selector";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import type { FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { formatDateTime } from "../ui/format";
import { Actions, ContentStack, FormRow, InlineRow } from "../ui/layout";
import { PersonPicker } from "../ui/pickers/PersonPicker";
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
    <ContentStack>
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
                <Text as="p" type="supporting" color="secondary">
                  {runsError === "timeout"
                    ? "Latest scheduled GitHub runs could not be confirmed because the lookup timed out. Refresh or check for new runs before concluding no failed runs need assignment."
                    : "Latest scheduled GitHub runs could not be confirmed because the refresh failed. Refresh or check for new runs before concluding no failed runs need assignment."}
                </Text>
                <Button
                  label="Check for new runs"
                  variant="secondary"
                  size="sm"
                  onClick={onRefreshRuns}
                />
              </InlineRow>
            ) : (
              <Text as="p" type="supporting" color="secondary">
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
