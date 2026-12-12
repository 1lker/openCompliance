import { Code } from "@astryxdesign/core/Code";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { EvidenceAcceptanceText, EvidenceFile } from "../controls/ManualEvidenceDetails";
import type { ManualEvidence } from "../controls/manualEvidenceTransport";
import { MemberPerson } from "../people/useMemberPeople";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, InlineFacts, TightStack } from "../ui/layout";
import { CalendarDate, CheckTimestamp } from "../WorkspaceOverview";

/** Selected manual evidence in an engagement. Only an operator downloads its stored file from the document library. */
export default function ManualEvidenceMetadata({ evidence, canDownload }: { evidence: ManualEvidence; canDownload: boolean }) {
  return (
    <ContentStack>
      <TightStack>
        <Text type="label">{evidence.title}</Text>
        <InlineFacts
          separator="space"
          items={[
            <Text key="rev" as="span" type="supporting" color="secondary">Control revision {evidence.controlRevision}</Text>,
            <Text key="date" as="span" type="supporting" color="secondary">Evidence date <CalendarDate value={evidence.evidenceOn} /></Text>,
            <Text key="uploaded" as="span" type="supporting" color="secondary">Uploaded <CheckTimestamp value={evidence.recordedAt} /></Text>,
          ]}
        />
      </TightStack>
      <Facts placement="page">
        <MetadataListItem label="Stored file">
          <EvidenceFile file={evidence.document} canDownload={canDownload} />
        </MetadataListItem>
        <MetadataListItem label="Custodian document reference">
          <Code size="inherit"><bdi>{evidence.documentReference}</bdi></Code>
        </MetadataListItem>
        {evidence.documentDigest && (
          <MetadataListItem label="Fingerprint">
            <Identifier value={evidence.documentDigest} label="document fingerprint" />
          </MetadataListItem>
        )}
        <MetadataListItem label="Submitted by">
          <MemberPerson person={evidence.submittedBy} />
        </MetadataListItem>
        {evidence.acceptance && (
          <MetadataListItem label="Review">
            <EvidenceAcceptanceText acceptance={evidence.acceptance} />
          </MetadataListItem>
        )}
      </Facts>
    </ContentStack>
  );
}
