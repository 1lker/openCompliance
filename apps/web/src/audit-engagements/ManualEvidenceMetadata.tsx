import { Code } from "@astryxdesign/core/Code";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import type { ManualEvidence } from "../controls/manualEvidenceTransport";
import { DigestValue } from "../evidence-documents/DigestValue";
import { ReferenceOnly } from "../evidence-documents/ReferenceOnly";
import { CalendarDate, CheckTimestamp } from "../WorkspaceOverview";

export default function ManualEvidenceMetadata({ evidence }: { evidence: ManualEvidence }) {
  return (
    <MetadataList label={{ position: "top" }}>
      <MetadataListItem label="Title">{evidence.title}</MetadataListItem>
      <MetadataListItem label="Stored file"><ReferenceOnly /></MetadataListItem>
      <MetadataListItem label="Evidence date"><CalendarDate value={evidence.evidenceOn} /></MetadataListItem>
      <MetadataListItem label="Custodian document reference">
        <Code className="engagements-code"><bdi>{evidence.documentReference}</bdi></Code>
      </MetadataListItem>
      <MetadataListItem label="SHA-256 checksum">
        <DigestValue digest={evidence.documentDigest} />
      </MetadataListItem>
      <MetadataListItem label="Control revision">{evidence.controlRevision}</MetadataListItem>
      <MetadataListItem label="Submitted by"><bdi>{evidence.submittedByMemberId}</bdi></MetadataListItem>
      <MetadataListItem label="Recorded"><CheckTimestamp value={evidence.recordedAt} compact /></MetadataListItem>
    </MetadataList>
  );
}
