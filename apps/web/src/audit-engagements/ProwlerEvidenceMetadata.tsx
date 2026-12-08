import { Code } from "@astryxdesign/core/Code";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { Check } from "../api";
import {
  parsePinnedProwlerCheck,
  type ParsedPinnedProwlerCheck,
  type ProwlerEvidence,
} from "../controls/prowlerEvidenceTransport";
import { MemberPerson } from "../people/useMemberPeople";
import { prowlerScanRecordHref } from "../routes/paths";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, InlineFacts, InlineRow, MachineText, TightStack } from "../ui/layout";
import { ImportFreshnessText, ScannerCoverageText, ScannerVerdictText } from "../ui/status/ScannerReportText";
import { CheckTimestamp } from "../WorkspaceOverview";
import { PeriodAnswerText } from "./EngagementStates";
import type { RecordPeriod } from "./types";

export { parsePinnedProwlerCheck, type ParsedPinnedProwlerCheck };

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
