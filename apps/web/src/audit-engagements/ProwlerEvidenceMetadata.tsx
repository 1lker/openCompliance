import { Code } from "@astryxdesign/core/Code";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { ProwlerEvidence } from "../controls/prowlerEvidenceTransport";
import { MemberPerson } from "../people/useMemberPeople";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, InlineFacts, InlineRow, MachineText } from "../ui/layout";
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
      <Facts placement="page">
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
      </Facts>
    </ContentStack>
  );
}
