import { Code } from "@astryxdesign/core/Code";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { EvidenceAcceptanceText, EvidenceFile } from "../controls/ManualEvidenceDetails";
import type { ManualEvidence } from "../controls/manualEvidenceTransport";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { MemberPerson } from "../people/useMemberPeople";
import { Fact } from "../ui/Fact";
import { Identifier } from "../ui/Identifier";
import { CalendarDate, CheckTimestamp } from "../WorkspaceOverview";

/** Selected manual evidence in an engagement. Only an operator downloads its stored file from the document library. */
export default function ManualEvidenceMetadata({ evidence, canDownload }: { evidence: ManualEvidence; canDownload: boolean }) {
  const narrow = useIsNarrow();
  return (
    <VStack gap={2}>
      <VStack gap={0.5}>
        <Text type="label">{evidence.title}</Text>
        <Text type="supporting" color="secondary" className="oc-facts-line">
          <Fact>Control revision {evidence.controlRevision}</Fact>
          <Fact>Evidence date <CalendarDate value={evidence.evidenceOn} /></Fact>
          <Fact>Uploaded <CheckTimestamp value={evidence.recordedAt} /></Fact>
        </Text>
      </VStack>
      <MetadataList label={{ position: "top" }} orientation={narrow ? "vertical" : "horizontal"}>
        <MetadataListItem label="Stored file">
          <EvidenceFile file={evidence.document} canDownload={canDownload} />
        </MetadataListItem>
        <MetadataListItem label="Custodian document reference">
          <Code size="inherit"><bdi>{evidence.documentReference}</bdi></Code>
        </MetadataListItem>
        <MetadataListItem label="Fingerprint">
          <Identifier value={evidence.documentDigest} label="document fingerprint" />
        </MetadataListItem>
        <MetadataListItem label="Submitted by">
          <MemberPerson person={evidence.submittedBy} />
        </MetadataListItem>
        {evidence.acceptance && (
          <MetadataListItem label="Review">
            <EvidenceAcceptanceText acceptance={evidence.acceptance} />
          </MetadataListItem>
        )}
      </MetadataList>
    </VStack>
  );
}
