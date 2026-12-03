import { Code } from "@astryxdesign/core/Code";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import type { ManualEvidence } from "../controls/manualEvidenceTransport";
import { CheckTimestamp } from "../WorkspaceOverview";
import { DigestCell } from "./DigestCell";

export default function ManualEvidenceMetadata({ evidence }: { evidence: ManualEvidence }) {
  return (
    <MetadataList label={{ position: "top" }}>
      <MetadataListItem label="Title">{evidence.title}</MetadataListItem>
      <MetadataListItem label="Evidence date">
        <time dateTime={evidence.evidenceOn}>{evidence.evidenceOn}</time>
      </MetadataListItem>
      <MetadataListItem label="Custodian document reference">
        <Code className="engagements-code"><bdi>{evidence.documentReference}</bdi></Code>
      </MetadataListItem>
      <MetadataListItem label="SHA-256 checksum">
        <DigestCell value={evidence.documentDigest} label="document digest" />
      </MetadataListItem>
      <MetadataListItem label="Control revision">{evidence.controlRevision}</MetadataListItem>
      <MetadataListItem label="Submitted by"><Code>{evidence.submittedByMemberId}</Code></MetadataListItem>
      <MetadataListItem label="Recorded"><CheckTimestamp value={evidence.recordedAt} /></MetadataListItem>
    </MetadataList>
  );
}
