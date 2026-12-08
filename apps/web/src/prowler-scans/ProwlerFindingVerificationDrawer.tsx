import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { prowlerScanRecordHref, workspaceHref } from "../routes/paths";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, InlineRow, MachineText } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { StatusMark } from "../ui/status/StatusMark";
import {
  reportedVerdictLabel,
  type ProwlerEffectiveVerdict,
  type ProwlerFindingView,
  type ProwlerReportedVerdict,
} from "./prowlerRecordTransport";
import { formatVerifyProwlerEvidenceCommand } from "./prowlerShared";
import { useProwlerFindingVerification } from "./useProwlerScanFindings";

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
  onAccessChange: (error?: ApiError) => void;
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
      return <StatusMark form="done" label="Excepted" />;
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
      return "Suppressed in Prowler. The underlying Prowler check passed; scanner muting is recorded for transparency.";
    case "insufficient_evidence":
      return "Suppressed in Prowler. Prowler requires manual verification, so this finding is recorded as insufficient evidence.";
    case "fail":
      return exceptionActive
        ? "Suppressed in Prowler and covered by an active approved check exception."
        : "Suppressed in Prowler. Imported as failed until an approved Open Compliance check exception covers it.";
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
  onAccessChange,
}: ProwlerFindingVerificationDrawerProps) {
  const toast = useActionToast();
  const verification = useProwlerFindingVerification(access, scanId, findingId, onAccessChange);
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
    toast.done("Verification receipt downloaded");
  }, [findingId, receipt, toast]);

  const title = finding?.checkTitle
    ?? (receipt ? receipt.finding.prowlerCheckId : "Finding verification");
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
      ? `${receipt.finding.service} · ${receipt.finding.region}`
      : findingId
        ? `Finding #${findingId}`
        : undefined;

  const receiptFileName = findingId ? `prowler-finding-${findingId}-receipt.json` : "receipt.json";
  const cliCommand = formatVerifyProwlerEvidenceCommand(receiptFileName, scanFileName);

  const suppressed = finding?.scannerSuppressed ?? receipt?.finding.scannerSuppressed ?? false;

  const footer = receipt ? (
    <Button
      label="Download receipt JSON"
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
        <PeekSkeleton label="Loading finding verification receipt" />
      )}

      {(verification.state.kind === "not_found"
        || verification.state.kind === "conflict"
        || verification.state.kind === "error"
        || verification.state.kind === "denied"
        || verification.state.kind === "unauthorized") && (
        <Banner
          status={
            verification.state.kind === "conflict" || verification.state.kind === "denied"
              ? "warning"
              : "error"
          }
          role="alert"
          title={
            verification.state.kind === "not_found"
              ? "Verification receipt not found"
              : verification.state.kind === "denied"
                ? "Verification receipt unavailable"
                : verification.state.kind === "unauthorized"
                  ? "Sign-in required"
                  : "Could not load verification receipt"
          }
          description={
            verification.state.kind === "denied"
              ? "Your role is not permitted to read this finding's verification receipt."
              : verification.state.kind === "unauthorized"
                ? "Your session expired. Sign in again to inspect this verification receipt."
                : verification.state.message
          }
          endContent={
            verification.state.kind === "error" || verification.state.kind === "conflict" ? (
              <Button
                label="Retry"
                variant="secondary"
                isDisabled={verification.isFetching}
                onClick={verification.retry}
              />
            ) : undefined
          }
        />
      )}

      {receipt && (
        <>
          <PeekBlock title="Finding status">
            <ContentStack>
              <InlineRow>
                {finding
                  ? renderEffectiveVerdict(finding.effectiveVerdict)
                  : renderReportedVerdict(receipt.finding.reportedVerdict)}
                <Text type="supporting" color="secondary">
                  Raw status: {receipt.finding.rawStatusCode}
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
                  Superseded by a newer Prowler scan.{" "}
                  {finding.supersededByScanId && (
                    <Link
                      href={prowlerScanRecordHref(finding.supersededByScanId)}
                      hasUnderline
                    >
                      Open superseding scan
                    </Link>
                  )}
                </Text>
              )}

              <Link
                href={workspaceHref("evidence", { check: receipt.finding.checkId })}
                hasUnderline
              >
                Open recorded check in Evidence
              </Link>
            </ContentStack>
          </PeekBlock>

          <PeekBlock title="Verification receipt">
            <Facts placement="peek" aria-label="Finding verification receipt fields">
              <MetadataListItem label="Format">
                <MachineText>{receipt.format}</MachineText>
              </MetadataListItem>
              <MetadataListItem label="Source digest">
                <Identifier
                  value={receipt.finding.sourceDigest}
                  label="source report SHA-256 digest"
                />
              </MetadataListItem>
              <MetadataListItem label="Check ID">
                <Identifier
                  value={receipt.finding.checkId}
                  label="recorded check ID"
                />
              </MetadataListItem>
              <MetadataListItem label="Finding UID">
                <Identifier
                  value={receipt.finding.findingUid}
                  label="finding UID"
                />
              </MetadataListItem>
              <MetadataListItem label="Finding index">
                <Text hasTabularNumbers>{receipt.finding.findingIndex}</Text>
              </MetadataListItem>
              <MetadataListItem label="Prowler check">
                <MachineText>
                  <BreakAtSeparators value={receipt.finding.prowlerCheckId} />
                </MachineText>
              </MetadataListItem>
              <MetadataListItem label="Resource">
                <MachineText>
                  <BreakAtSeparators value={receipt.finding.resourceId} />
                </MachineText>
              </MetadataListItem>
              <MetadataListItem label="AWS account">
                <MachineText>{receipt.finding.accountId}</MachineText>
              </MetadataListItem>
              <MetadataListItem label="Region & service">
                <Text>
                  {receipt.finding.region} · {receipt.finding.service}
                </Text>
              </MetadataListItem>
              <MetadataListItem label="Scanner">
                <Text>
                  Prowler {receipt.finding.scannerVersion} · OCSF {receipt.finding.ocsfSchemaVersion}
                </Text>
              </MetadataListItem>
              <MetadataListItem label="Observed">
                <DateText value={receipt.finding.observedAt} withTime />
              </MetadataListItem>
              <MetadataListItem label="Reported verdict">
                <Text>
                  {reportedVerdictLabel(receipt.finding.reportedVerdict)} ({receipt.finding.rawStatusCode})
                </Text>
              </MetadataListItem>
              <MetadataListItem label="Scanner suppressed">
                <Text>{receipt.finding.scannerSuppressed ? "Yes" : "No"}</Text>
              </MetadataListItem>
            </Facts>
          </PeekBlock>

          <PeekBlock title="Offline verification">
            <Text color="secondary">
              Download this receipt and the original report from the Source section, then run:
            </Text>
            <Identifier
              value={cliCommand}
              label="offline verification CLI command"
              isWhole
            />
          </PeekBlock>
        </>
      )}
    </PeekPanel>
  );
}
