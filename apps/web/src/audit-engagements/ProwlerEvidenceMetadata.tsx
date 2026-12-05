import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ProwlerEvidence } from "../controls/prowlerEvidenceTransport";
import { MemberPerson } from "../people/useMemberPeople";
import { Identifier } from "../ui/Identifier";
import { CheckTimestamp } from "../WorkspaceOverview";
import { ImportFreshnessText, ScannerCoverageText, ScannerVerdictText } from "../ui/status/ScannerReportText";
import { PeriodAnswerText } from "./EngagementStates";
import type { RecordPeriod } from "./types";

export default function ProwlerEvidenceMetadata({
  controlId,
  controlTitle,
  evidence,
  periodAnswer,
  periodFailed = false,
  showDisclaimer = false,
}: {
  controlId: string;
  controlTitle?: string;
  evidence: ProwlerEvidence;
  /** The server's period answer; `null` while it is being checked, omitted when no period applies. */
  periodAnswer?: RecordPeriod | null;
  /** The period check failed, so a missing answer will not arrive by itself. */
  periodFailed?: boolean;
  showDisclaimer?: boolean;
}) {
  return (
    <VStack gap={2}>
      <HStack gap={2} wrap="wrap" vAlign="center">
        <ScannerVerdictText verdict={evidence.reportedVerdict} />
        <ScannerCoverageText coverage={evidence.reportedCoverage} />
        <ImportFreshnessText freshness={evidence.freshnessAtImport} />
        {periodAnswer !== undefined && <PeriodAnswerText answer={periodAnswer ?? undefined} failed={periodFailed} />}
      </HStack>
      {showDisclaimer && (
        <Text as="p" type="supporting" color="secondary">
          Scanner reported verdict, collection coverage, and freshness at import remain separate from control readiness and reviewer disposition.
        </Text>
      )}
      <MetadataList label={{ position: "top" }} orientation="horizontal">
        <MetadataListItem label="Control">
          <HStack gap={1.5} wrap="wrap" vAlign="center">
            <Code className="engagements-code"><bdi>{controlId}</bdi></Code>
            {controlTitle && <Text>{controlTitle}</Text>}
          </HStack>
        </MetadataListItem>
        <MetadataListItem label="Control revision">
          <Text hasTabularNumbers>{evidence.controlRevision}</Text>
        </MetadataListItem>
        <MetadataListItem label="Prowler result">
          <Identifier value={evidence.id} label="Prowler result ID" />
        </MetadataListItem>
        <MetadataListItem label="Scanner">
          <Text>Prowler {evidence.scannerVersion}</Text>
        </MetadataListItem>
        <MetadataListItem label="Scanner check">
          <Code className="engagements-code"><bdi>{evidence.checkId}</bdi></Code>
        </MetadataListItem>
        <MetadataListItem label="Observed">
          <CheckTimestamp value={evidence.observedAt} />
        </MetadataListItem>
        <MetadataListItem label="AWS account">
          <Code className="engagements-code"><bdi>{evidence.accountId}</bdi></Code>
        </MetadataListItem>
        <MetadataListItem label="Resource">
          <Code className="engagements-code"><bdi>{evidence.resourceId}</bdi></Code>
        </MetadataListItem>
        <MetadataListItem label="Source fingerprint">
          <Identifier value={evidence.sourceDigest} label="source fingerprint" />
        </MetadataListItem>
        <MetadataListItem label="Submitted by">
          <MemberPerson person={evidence.submittedBy} />
        </MetadataListItem>
        <MetadataListItem label="Recorded">
          <CheckTimestamp value={evidence.recordedAt} />
        </MetadataListItem>
      </MetadataList>
    </VStack>
  );
}
