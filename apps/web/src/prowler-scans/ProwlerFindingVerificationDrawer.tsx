import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/securityOperations";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { prowlerScanRecordHref, workspaceHref } from "../routes/paths";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, InlineRow, MachineText, PageFailure } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  reportedVerdictLabel,
  type ProwlerEffectiveVerdict,
  type ProwlerFindingView,
  type ProwlerReportedVerdict,
} from "./prowlerRecordTransport";
import { formatVerifyProwlerEvidenceCommand } from "./prowlerShared";
import { useProwlerFindingVerification } from "./useProwlerScanFindings";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

export type ProwlerFindingVerificationDrawerProps = {
  access: WorkspaceAccess;
  scanId: string;
  scanFileName: string;
  findingId: string | null;
  finding: ProwlerFindingView | null;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
};

function renderEffectiveVerdict(verdict: ProwlerEffectiveVerdict) {
  switch (verdict) {
    case "passed":
      return <CheckResultBadge result="passed" />;
    case "failed":
      return <CheckResultBadge result="failed" />;
    case "insufficient_evidence":
      return <CheckResultBadge result="insufficient_evidence" />;
    case "excepted":
      return <LifecycleText kind="prowler_verdict" state="excepted" />;
  }
}

function renderReportedVerdict(verdict: ProwlerReportedVerdict) {
  switch (verdict) {
    case "pass":
      return <CheckResultBadge result="passed" />;
    case "fail":
      return <CheckResultBadge result="failed" />;
    case "insufficient_evidence":
      return <CheckResultBadge result="insufficient_evidence" />;
  }
}

function suppressionDescription(
  reportedVerdict: ProwlerReportedVerdict,
  exceptionActive: boolean,
): string {
  switch (reportedVerdict) {
    case "pass":
      return translate("prowler.verification.suppressedPassed");
    case "insufficient_evidence":
      return translate("prowler.verification.suppressedManual");
    case "fail":
      return exceptionActive
        ? translate("prowler.verification.suppressedException")
        : translate("prowler.verification.suppressedFailed");
  }
}

export function ProwlerFindingVerificationDrawer({
  access,
  scanId,
  scanFileName,
  findingId,
  finding,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
}: ProwlerFindingVerificationDrawerProps) {
  const { t } = useTranslation("security-operations");
  const toast = useActionToast();
  const verification = useProwlerFindingVerification(access, scanId, findingId);
  const isOpen = Boolean(findingId);

  const receipt = verification.state.kind === "ready" ? verification.state.receipt : null;

  const handleDownloadReceipt = useCallback(() => {
    if (!receipt || !findingId) return;
    const json = `${JSON.stringify(receipt, null, 2)}\n`;
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `prowler-finding-${findingId}-receipt.json`;
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast.done(t("prowler.verification.downloaded"));
  }, [findingId, receipt, toast, t]);

  const title = finding?.checkTitle
    ?? (receipt ? receipt.finding.prowlerCheckId : t("prowler.verification.title"));
  const titleContent = !finding && receipt
    ? <BreakAtSeparators value={receipt.finding.prowlerCheckId} />
    : undefined;

  const subtitle = finding
    ? (
      <>
        <BreakAtSeparators value={finding.prowlerCheckId} /> · {finding.region}
      </>
    )
    : receipt
      ? t("prowler.verification.serviceRegion", { service: receipt.finding.service, region: receipt.finding.region })
      : findingId
        ? t("prowler.verification.id", { id: findingId })
        : undefined;

  const receiptFileName = findingId ? `prowler-finding-${findingId}-receipt.json` : "receipt.json";
  const cliCommand = formatVerifyProwlerEvidenceCommand(receiptFileName, scanFileName);

  const suppressed = finding?.scannerSuppressed ?? receipt?.finding.scannerSuppressed ?? false;

  const footer = receipt ? (
    <Button
      label={t("prowler.verification.download")}
      variant="secondary"
      onClick={handleDownloadReceipt}
    />
  ) : undefined;

  return (
    <PeekPanel
      title={title}
      titleContent={titleContent}
      subtitle={subtitle}
      isOpen={isOpen}
      wholeTimes
      focusKey={findingId}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      footer={footer}
    >
      {verification.state.kind === "loading" && (
        <PeekSkeleton label={t("prowler.verification.loading")} />
      )}

      {(verification.state.kind === "not_found"
        || verification.state.kind === "conflict"
        || verification.state.kind === "error"
        || verification.state.kind === "denied"
        || verification.state.kind === "unauthorized") && (
        <PageFailure
          kind={
            verification.state.kind === "denied"
              ? "denied"
              : verification.state.kind === "conflict"
                ? "refresh"
                : "load"
          }
          announcement="alert"
          title={
            verification.state.kind === "not_found"
              ? t("prowler.verification.notFound")
              : verification.state.kind === "denied"
                ? t("prowler.verification.unavailable")
                : verification.state.kind === "unauthorized"
                  ? t("prowler.verification.signIn")
                  : t("prowler.verification.loadFailed")
          }
          description={
            verification.state.kind === "denied"
              ? t("prowler.verification.denied")
              : verification.state.kind === "unauthorized"
                ? t("prowler.verification.expired")
                : verification.state.message
          }
          isRetrying={verification.isFetching}
          onRetry={
            verification.state.kind === "error" || verification.state.kind === "conflict"
              ? verification.retry
              : undefined
          }
        />
      )}

      {receipt && (
        <>
          <PeekBlock title={t("prowler.verification.status")}>
            <ContentStack>
              <InlineRow>
                {finding
                  ? renderEffectiveVerdict(finding.effectiveVerdict)
                  : renderReportedVerdict(receipt.finding.reportedVerdict)}
                <Text type="supporting" color="secondary">
                  {t("prowler.verification.rawStatus", { code: receipt.finding.rawStatusCode })}
                </Text>
              </InlineRow>

              {suppressed && (
                <Text color="secondary">
                  {suppressionDescription(
                    finding?.reportedVerdict ?? receipt.finding.reportedVerdict,
                    Boolean(finding?.exceptionActive),
                  )}
                </Text>
              )}

              {finding?.superseded && (
                <Text color="secondary">
                  {t("prowler.verification.superseded")}{" "}
                  {finding.supersededByScanId && (
                    <TextLink
                      href={prowlerScanRecordHref(finding.supersededByScanId)}
                    >
                      {t("prowler.verification.openNewer")}
                    </TextLink>
                  )}
                </Text>
              )}

              <ActionLink isFlush href={workspaceHref("evidence", { check: receipt.finding.checkId })} label={t("prowler.verification.openEvidence")} />
            </ContentStack>
          </PeekBlock>

          <PeekBlock title={t("prowler.verification.receipt")}>
            <Facts placement="peek" aria-label={t("prowler.verification.fields")}>
              <MetadataListItem label={t("prowler.verification.format")}>
                <MachineText>{receipt.format}</MachineText>
              </MetadataListItem>
              <MetadataListItem label={t("prowler.verification.digest")}>
                <Identifier
                  value={receipt.finding.sourceDigest}
                  label={t("prowler.verification.digestLabel")}
                />
              </MetadataListItem>
              <MetadataListItem label={t("prowler.verification.checkId")}>
                <Identifier
                  value={receipt.finding.checkId}
                  label={t("prowler.verification.checkIdLabel")}
                />
              </MetadataListItem>
              <MetadataListItem label={t("prowler.verification.uid")}>
                <Identifier
                  value={receipt.finding.findingUid}
                  label={t("prowler.verification.uidLabel")}
                />
              </MetadataListItem>
              <MetadataListItem label={t("prowler.verification.index")}>
                <Text hasTabularNumbers>{formatInlineCount(receipt.finding.findingIndex)}</Text>
              </MetadataListItem>
              <MetadataListItem label={t("prowler.prowlerCheck")}>
                <MachineText>
                  <BreakAtSeparators value={receipt.finding.prowlerCheckId} />
                </MachineText>
              </MetadataListItem>
              <MetadataListItem label={t("prowler.verification.resource")}>
                <MachineText>
                  <BreakAtSeparators value={receipt.finding.resourceId} />
                </MachineText>
              </MetadataListItem>
              <MetadataListItem label={t("prowler.awsAccount")}>
                <MachineText>{receipt.finding.accountId}</MachineText>
              </MetadataListItem>
              <MetadataListItem label={t("prowler.verification.regionAndService")}>
                <Text>
                  {t("prowler.verification.regionService", {
                    region: receipt.finding.region,
                    service: receipt.finding.service,
                  })}
                </Text>
              </MetadataListItem>
              <MetadataListItem label={t("prowler.verification.scanner")}>
                <Text>
                  {t("prowler.verification.scannerVersions", {
                    version: receipt.finding.scannerVersion,
                    schema: receipt.finding.ocsfSchemaVersion,
                  })}
                </Text>
              </MetadataListItem>
              <MetadataListItem label={t("prowler.observed")}>
                <DateText value={receipt.finding.observedAt} withTime />
              </MetadataListItem>
              <MetadataListItem label={t("prowler.reported")}>
                <Text>
                  {t("prowler.verification.reported", {
                    verdict: reportedVerdictLabel(receipt.finding.reportedVerdict),
                    code: receipt.finding.rawStatusCode,
                  })}
                </Text>
              </MetadataListItem>
              <MetadataListItem label={t("prowler.verification.suppressed")}>
                <Text>{receipt.finding.scannerSuppressed ? t("prowler.verification.yes") : t("prowler.verification.no")}</Text>
              </MetadataListItem>
            </Facts>
          </PeekBlock>

          <PeekBlock title={t("prowler.verification.offline")}>
            <Text color="secondary">
              {t("prowler.verification.instructions")}
            </Text>
            <Identifier
              value={cliCommand}
              label={t("prowler.verification.command")}
              isWhole
            />
          </PeekBlock>
        </>
      )}
    </PeekPanel>
  );
}
