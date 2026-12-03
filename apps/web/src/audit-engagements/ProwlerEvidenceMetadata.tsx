import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ProwlerEvidence } from "../controls/prowlerEvidenceTransport";
import { CheckTimestamp } from "../WorkspaceOverview";
import {
  PeriodCoverageBadge,
  ProwlerCoverageBadge,
  ProwlerFreshnessBadge,
  ProwlerVerdictBadge,
} from "./EngagementBadges";
import { prowlerObservedUtcDate } from "./helpers";

export default function ProwlerEvidenceMetadata({
  controlId,
  controlTitle,
  evidence,
  periodFrom,
  periodUntil,
  showDisclaimer = false,
}: {
  controlId: string;
  controlTitle?: string;
  evidence: ProwlerEvidence;
  periodFrom?: string;
  periodUntil?: string;
  showDisclaimer?: boolean;
}) {
  const observedDate = prowlerObservedUtcDate(evidence.observedAt);
  return (
    <VStack gap={2}>
      <HStack gap={2} wrap="wrap" vAlign="center">
        <ProwlerVerdictBadge verdict={evidence.reportedVerdict} />
        <ProwlerCoverageBadge coverage={evidence.reportedCoverage} />
        <ProwlerFreshnessBadge freshness={evidence.freshnessAtImport} />
        {periodFrom !== undefined && periodUntil !== undefined && (
          <PeriodCoverageBadge date={observedDate} periodFrom={periodFrom} periodUntil={periodUntil} />
        )}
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
        <MetadataListItem label="Prowler result ID">
          <Code className="engagements-code"><bdi>{evidence.id}</bdi></Code>
        </MetadataListItem>
        <MetadataListItem label="Scanner">
          <Text>Prowler {evidence.scannerVersion}</Text>
        </MetadataListItem>
        <MetadataListItem label="Scanner check">
          <Code className="engagements-code"><bdi>{evidence.checkId}</bdi></Code>
        </MetadataListItem>
        <MetadataListItem label="Observed (UTC)">
          <CheckTimestamp value={evidence.observedAt} />
        </MetadataListItem>
        <MetadataListItem label="AWS account">
          <Code className="engagements-code"><bdi>{evidence.accountId}</bdi></Code>
        </MetadataListItem>
        <MetadataListItem label="Resource">
          <Code className="engagements-code"><bdi>{evidence.resourceId}</bdi></Code>
        </MetadataListItem>
        <MetadataListItem label="Source digest">
          <Code className="engagements-code"><bdi>{evidence.sourceDigest}</bdi></Code>
        </MetadataListItem>
        <MetadataListItem label="Submitted by">
          <Code className="engagements-code"><bdi>{evidence.submittedByMemberId}</bdi></Code>
        </MetadataListItem>
        <MetadataListItem label="Recorded (UTC)">
          <CheckTimestamp value={evidence.recordedAt} />
        </MetadataListItem>
      </MetadataList>
    </VStack>
  );
}
