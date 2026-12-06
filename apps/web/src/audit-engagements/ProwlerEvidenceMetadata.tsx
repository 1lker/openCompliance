import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ProwlerEvidence } from "../controls/prowlerEvidenceTransport";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { MemberPerson } from "../people/useMemberPeople";
import { Fact } from "../ui/Fact";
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
  const narrow = useIsNarrow();
  return (
    <VStack gap={2}>
      <HStack gap={2} wrap="wrap" vAlign="center">
        <ScannerVerdictText verdict={evidence.reportedVerdict} />
        <ScannerCoverageText coverage={evidence.reportedCoverage} />
        <ImportFreshnessText freshness={evidence.freshnessAtImport} />
        {periodAnswer !== undefined && <PeriodAnswerText answer={periodAnswer ?? undefined} failed={periodFailed} />}
      </HStack>
      <Text type="supporting" color="secondary" className="oc-facts-line">
        <Fact>
          {controlTitle ? `${controlTitle} (control ${controlId})` : `Control ${controlId}`}
        </Fact>
        <Fact>Revision {evidence.controlRevision}</Fact>
        <Fact>AWS account <span className="oc-machine-text"><bdi>{evidence.accountId}</bdi></span></Fact>
        <Fact>Observed <CheckTimestamp value={evidence.observedAt} /></Fact>
        <Fact>Recorded <CheckTimestamp value={evidence.recordedAt} /></Fact>
      </Text>
      {showDisclaimer && (
        <Text as="p" type="supporting" color="secondary">
          Scanner reported verdict, collection coverage, and freshness at import remain separate from control readiness and reviewer disposition.
        </Text>
      )}
      <MetadataList label={{ position: "top" }} orientation={narrow ? "vertical" : "horizontal"}>
        <MetadataListItem label="Resource">
          <Code size="inherit"><bdi>{evidence.resourceId}</bdi></Code>
        </MetadataListItem>
        <MetadataListItem label="Scanner check">
          <Code size="inherit"><bdi>{evidence.checkId}</bdi></Code>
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
      </MetadataList>
    </VStack>
  );
}
