import { dateLabel } from "../i18n/securityOperations";
import { Trans, useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useId, useMemo, useState, type FormEvent } from "react";
import type { WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import { workspaceHref } from "../routes/paths";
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
import { TextLink } from "../ui/layout/TextLink";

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
  const { t } = useTranslation("security-operations");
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
      label: t("remediation.runLabel", { run: candidate.runId, check: candidate.checkId }),
      description: t("remediation.passedObserved", { date: dateLabel(candidate.observedAt, true) }),
    })),
    [eligibleCandidates, t],
  );

  function handleAttach(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedCandidate || controlsDisabled) return;
    onAttachProof(selectedCandidate);
  }

  return (
    <ContentStack as="section" aria-labelledby={headingId}>
      <InlineRow justify="between">
        <Text type="label" id={headingId}>{t("remediation.proof")}</Text>
        {!attachedProof && onRefreshRuns && (
          <Actions stretchBelow="narrow">
            <Button
              label={t("remediation.checkNewRuns")}
              variant="secondary"
              isLoading={refreshingRuns}
              isDisabled={controlsDisabled}
              onClick={onRefreshRuns}
            />
          </Actions>
        )}
      </InlineRow>

      <TileGrid maxColumns={2} aria-label={t("remediation.comparison")}>
        <ContentStack>
          <InlineRow justify="between">
            <Text type="label" weight="semibold">{t("remediation.originalFailure")}</Text>
            <CheckResultBadge result="failed" />
          </InlineRow>
          <Facts placement="peek">
            <MetadataListItem label={t("remediation.failedCheck")}>
              {linkFailureCheck ? (
                <TextLink href={evidenceHref(failureCheckId)}>
                  <MachineText as="span">{truncateMiddle(failureCheckId)}</MachineText>
                </TextLink>
              ) : (
                <Identifier value={failureCheckId} label={t("remediation.failedCheckId")} />
              )}
            </MetadataListItem>
            {repository && (
              <MetadataListItem label={t("common.repository")}>
                <MachineText>{repository}</MachineText>
              </MetadataListItem>
            )}
            <MetadataListItem label={t("remediation.observed")}>
              <TabularTimestamp value={observedAt} />
            </MetadataListItem>
            {(failureRunId || failureRun) && (
              <MetadataListItem label={t("remediation.scheduledRun")}>
                <MachineText>{failureRun?.id ?? failureRunId}</MachineText>
              </MetadataListItem>
            )}
            {showCoverageWindow && failureRun && (
              <MetadataListItem label={t("remediation.coverageWindow")}>
                <Text type="supporting" hasTabularNumbers>
                  <Trans ns="security-operations" i18nKey="remediation.coverageDates" components={{
                    start: <CheckTimestamp value={failureRun.windowFrom} />,
                    end: <CheckTimestamp value={failureRun.windowUntil} />,
                  }} />
                </Text>
              </MetadataListItem>
            )}
          </Facts>
        </ContentStack>

        {attachedProof ? (
          <ContentStack>
            <InlineRow justify="between">
              <Text type="label" weight="semibold">{t("remediation.laterProof")}</Text>
              <CheckResultBadge result="passed" />
            </InlineRow>
            <Facts placement="peek">
              <MetadataListItem label={t("remediation.passingCheck")}>
                <TextLink href={evidenceHref(attachedProof.checkId)}>
                  <MachineText as="span">{truncateMiddle(attachedProof.checkId)}</MachineText>
                </TextLink>
              </MetadataListItem>
              <MetadataListItem label={t("remediation.passingRun")}>
                <MachineText>{attachedProof.runId}</MachineText>
              </MetadataListItem>
              <MetadataListItem label={t("remediation.observed")}>
                <TabularTimestamp value={attachedProof.observedAt} />
              </MetadataListItem>
              <MetadataListItem label={t("remediation.verifiedBy")}>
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
              <Text type="label" weight="semibold">{t("remediation.selectedProof")}</Text>
              <CheckResultBadge result="passed" />
            </InlineRow>
            <Facts placement="peek">
              <MetadataListItem label={t("remediation.passingCheck")}>
                <Identifier value={selectedCandidate.checkId} label={t("remediation.passingCheckId")} />
              </MetadataListItem>
              <MetadataListItem label={t("remediation.passingRun")}>
                <MachineText>{selectedCandidate.runId}</MachineText>
              </MetadataListItem>
              <MetadataListItem label={t("remediation.observed")}>
                <TabularTimestamp value={selectedCandidate.observedAt} />
              </MetadataListItem>
            </Facts>
          </ContentStack>
        ) : (
          <TightStack>
            <Text type="label" weight="semibold">{t("remediation.laterProof")}</Text>
            <Text as="p" color="secondary">{t("remediation.noneAttached")}</Text>
          </TightStack>
        )}
      </TileGrid>

      {showRunsErrorBanner && (
        <PageFailure
          kind="load"
          announcement={announceRunsError ? "alert" : "status"}
          title={
            runsFetchError === "timeout"
              ? t("remediation.runsTimeout")
              : t("remediation.runsLoadError")
          }
          action={
            onRetryRuns ? (
              <Button
                label={t("common.retry")}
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
          title={failureRun ? t("remediation.olderRunsPending") : t("remediation.failedRunMissing")}
          endContent={
            onLoadOlderRuns ? (
              <Button
                label={t("remediation.loadOlderRuns")}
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
          <Text as="p" color="secondary">{t("remediation.assignBeforeProof")}</Text>
        ) : eligibleCandidates.length > 0 ? (
          <form
            aria-label={t("remediation.attachVerificationProof")}
            onSubmit={handleAttach}
          >
            <ContentStack>
              <FormLayout defaultOptionality="required">
                <Selector
                  label={t("remediation.laterRunCheck")}
                  placeholder={t("remediation.selectLaterCheck")}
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
                  label={t("remediation.attachAndVerify")}
                  isLoading={busy}
                  isDisabled={!selectedCandidate || controlsDisabled}
                />
              </Actions>
            </ContentStack>
          </form>
        ) : runsFetchError != null || !runsComplete ? null : (
          <Text as="p" color="secondary">
            <Trans ns="security-operations" i18nKey="remediation.noPassingRun" components={{ date: <TabularTimestamp value={observedAt} /> }} />{" "}
            {isRoleRestricted(viewer, "github")
              ? t("remediation.adminOnly")
              : <TextLink href={workspaceHref("github")} type="inherit">{providerDisplay.github.setup.label}</TextLink>}
          </Text>
        )
      )}
    </ContentStack>
  );
}
