import { Code } from "@astryxdesign/core/Code";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { Check } from "../api";
import {
  parsePinnedProwlerCheck,
  type FindingVerificationReceipt,
  type ParsedPinnedProwlerCheck,
  type ProwlerEffectiveVerdict,
  type ProwlerEvidence,
  type ProwlerFindingView,
} from "../controls/prowlerEvidenceTransport";
import { MemberPerson } from "../people/useMemberPeople";
import { prowlerScanRecordHref } from "../routes/paths";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, InlineFacts, InlineRow, MachineText, TightStack } from "../ui/layout";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { ImportFreshnessText, ScannerCoverageText, ScannerVerdictText } from "../ui/status/ScannerReportText";
import { StatusMark } from "../ui/status/StatusMark";
import { CheckTimestamp } from "../WorkspaceOverview";
import { PeriodAnswerText } from "./EngagementStates";
import type { RecordPeriod } from "./types";

export { parsePinnedProwlerCheck, type ParsedPinnedProwlerCheck };

function ProwlerFindingVerdict({ verdict }: { verdict: ProwlerEffectiveVerdict }) {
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

export function ProwlerFindingMetadata({
  finding,
  controlId,
  controlTitle,
  receipt,
  periodAnswer,
  periodFailed = false,
  showDisclaimer = false,
}: {
  finding: ProwlerFindingView;
  controlId?: string;
  controlTitle?: string;
  receipt?: FindingVerificationReceipt;
  periodAnswer?: RecordPeriod | null;
  periodFailed?: boolean;
  showDisclaimer?: boolean;
}) {
  return (
    <ContentStack>
      <InlineRow>
        <ProwlerFindingVerdict verdict={finding.effectiveVerdict} />
        {finding.superseded && <LifecycleText kind="record" state="superseded" />}
        {periodAnswer !== undefined && (
          <PeriodAnswerText answer={periodAnswer ?? undefined} failed={periodFailed} />
        )}
      </InlineRow>
      <InlineFacts
        items={[
          controlId
            ? (controlTitle ? `${controlTitle} (control ${controlId})` : `Control ${controlId}`)
            : undefined,
          `Scan #${finding.scanId}`,
          receipt ? `Prowler ${receipt.finding.scannerVersion}` : undefined,
          finding.region,
          finding.service,
          finding.scannerSuppressed ? `Muted in scanner (${finding.rawStatusCode})` : undefined,
          <>Observed <CheckTimestamp value={finding.observedAt} /></>,
        ]}
      />
      {finding.suppressionNote && (
        <Text as="p" color="secondary">{finding.suppressionNote}</Text>
      )}
      {showDisclaimer && (
        <Text as="p" color="secondary">
          Scanner reported verdicts remain separate from control readiness and reviewer disposition.
        </Text>
      )}
      <Facts placement="stack">
        <MetadataListItem label="Resource">
          <Code size="inherit">
            <BreakAtSeparators value={finding.resourceId} />
          </Code>
        </MetadataListItem>
        <MetadataListItem label="Scanner check">
          <Code size="inherit">
            <bdi>
              <BreakAtSeparators value={finding.prowlerCheckId} />
            </bdi>
          </Code>
        </MetadataListItem>
        <MetadataListItem label="Check">
          <Identifier value={finding.checkId} label="Prowler check ID" />
        </MetadataListItem>
        {receipt && (
          <MetadataListItem label="AWS account">
            <MachineText><bdi>{receipt.finding.accountId}</bdi></MachineText>
          </MetadataListItem>
        )}
        {receipt && (
          <MetadataListItem label="Source fingerprint">
            <Identifier value={receipt.finding.sourceDigest} label="source fingerprint" />
          </MetadataListItem>
        )}
      </Facts>
    </ContentStack>
  );
}

export function PinnedProwlerCheckMetadata({
  check,
  scanId,
}: {
  check: Check;
  /** Operator-only scan link ID when resolved from workspace scans; always omitted for reviewers. */
  scanId?: string;
}) {
  const parsed = parsePinnedProwlerCheck(check);

  return (
    <TightStack>
      <InlineFacts
        items={[
          parsed.prowlerCheckId ? (
            <MachineText type="supporting">
              <bdi>
                <BreakAtSeparators value={parsed.prowlerCheckId} />
              </bdi>
            </MachineText>
          ) : (
            parsed.scannerVersion ? `Prowler ${parsed.scannerVersion}` : "Prowler scan"
          ),
          <>Observed <CheckTimestamp value={parsed.checkedAt} /></>,
          scanId ? (
            <Link href={prowlerScanRecordHref(scanId)} hasUnderline>
              Scan #{scanId}
            </Link>
          ) : (
            parsed.region
          ),
        ]}
      />
      <InlineFacts
        items={[
          <MachineText type="supporting" color="secondary">
            <bdi>
              <BreakAtSeparators value={parsed.resourceId} />
            </bdi>
          </MachineText>,
          parsed.suppressionNote ?? (parsed.scannerSuppressed ? "Muted in scanner" : undefined),
        ]}
      />
    </TightStack>
  );
}

export default function ProwlerEvidenceMetadata({
  controlId,
  controlTitle,
  evidence,
  periodAnswer,
  periodFailed = false,
  showDisclaimer = false,
  factsPlacement = "page",
}: {
  controlId: string;
  controlTitle?: string;
  evidence: ProwlerEvidence;
  /** The server's period answer; `null` while it is being checked, omitted when no period applies. */
  periodAnswer?: RecordPeriod | null;
  /** The period check failed, so a missing answer will not arrive by itself. */
  periodFailed?: boolean;
  showDisclaimer?: boolean;
  factsPlacement?: "page" | "stack";
}) {
  return (
    <ContentStack>
      <InlineRow>
        <ScannerVerdictText verdict={evidence.reportedVerdict} />
        <ScannerCoverageText coverage={evidence.reportedCoverage} />
        <ImportFreshnessText freshness={evidence.freshnessAtImport} />
        {periodAnswer !== undefined && <PeriodAnswerText answer={periodAnswer ?? undefined} failed={periodFailed} />}
      </InlineRow>
      <InlineFacts
        items={[
          controlTitle ? `${controlTitle} (control ${controlId})` : `Control ${controlId}`,
          `Revision ${evidence.controlRevision}`,
          <>AWS account <MachineText type="supporting" color="secondary"><bdi>{evidence.accountId}</bdi></MachineText></>,
          <>Observed <CheckTimestamp value={evidence.observedAt} /></>,
          <>Recorded <CheckTimestamp value={evidence.recordedAt} /></>,
        ]}
      />
      {showDisclaimer && (
        <Text as="p" color="secondary">
          Scanner reported verdict, collection coverage, and freshness at import remain separate from control readiness and reviewer disposition.
        </Text>
      )}
      <Facts placement={factsPlacement}>
        <MetadataListItem label="Resource">
          <Code size="inherit">
            <bdi>
              <BreakAtSeparators value={evidence.resourceId} />
            </bdi>
          </Code>
        </MetadataListItem>
        <MetadataListItem label="Scanner check">
          <Code size="inherit">
            <bdi>
              <BreakAtSeparators value={evidence.checkId} />
            </bdi>
          </Code>
        </MetadataListItem>
        <MetadataListItem label="Prowler result">
          <Identifier value={evidence.id} label="Prowler result ID" />
        </MetadataListItem>
        <MetadataListItem label="Source fingerprint">
          <Identifier value={evidence.sourceDigest} label="source fingerprint" />
        </MetadataListItem>
        <MetadataListItem label="Submitted by">
          <MemberPerson person={evidence.submittedBy} />
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );
}
