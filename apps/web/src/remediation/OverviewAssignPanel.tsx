import { dateLabel } from "../i18n/securityOperations";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import type { FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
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
  const { t } = useTranslation("security-operations");
  const retryDisabled = busyAction !== undefined || loadingRuns || loadingOlderRuns || reloading;
  return (
    <ContentStack>
      <Heading level={3}>{t("remediation.assignRemediationOwner")}</Heading>
      {loadingRuns ? (
        <RegionSkeleton label={t("remediation.loadingFailures")} rows={2} />
      ) : (
        <>
          {runsError !== null && assignableFailures.length > 0 && !suppressRunsError && (
            <PageFailure
              kind="refresh"
              announcement={announceRunsError ? "alert" : "status"}
              title={runsError === "timeout" ? t("remediation.runsTimeoutTitle") : t("remediation.runsNotRefreshed")}
              description={
                runsError === "timeout"
                  ? t("remediation.runsTimedOutCached")
                  : t("remediation.runsUnconfirmedCached")
              }
              action={(
                <Button
                  label={t("common.retry")}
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
              title={t("remediation.scanIncomplete")}
              description={t("remediation.olderRunsExist")}
              endContent={
                runsNextBefore ? (
                  <Button
                    label={t("remediation.loadOlderRuns")}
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
                    ? t("remediation.confirmAfterTimeout")
                    : t("remediation.confirmAfterFailure")}
                </Text>
                <Button
                  label={t("remediation.checkNewRuns")}
                  variant="secondary"
                  onClick={onRefreshRuns}
                />
              </InlineRow>
            ) : (
              <Text as="p" color="secondary">
                {runsComplete
                  ? t("remediation.noFailures")
                  : t("remediation.noFailuresOnPages")}
              </Text>
            )
          ) : (
            <form aria-label={t("remediation.assignFailure")} onSubmit={onSubmit}>
              <ContentStack>
                <FormRow>
                  <Selector
                    label={t("remediation.failedRunCheck")}
                    placeholder={t("remediation.selectFailed")}
                    options={assignableFailures.map((item) => ({
                      value: `${item.runId}:${item.checkId}`,
                      label: t("remediation.runLabel", { run: item.runId, check: item.checkId }),
                      description: t("remediation.failedObserved", { date: dateLabel(item.observedAt, true) }),
                    }))}
                    value={selectedFailureKey || undefined}
                    onChange={onSelectFailureKey}
                    isDisabled={busyAction !== undefined}
                  />
                  <PersonPicker
                    access={access}
                    role="operator"
                    label={t("remediation.remediationOwner")}
                    placeholder={t("remediation.selectOperator")}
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
                    label={t("remediation.assignOwner")}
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
