import { Code } from "@astryxdesign/core/Code";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { EvidenceAcceptanceText } from "../controls/ManualEvidenceDetails";
import type { ManualEvidence } from "../controls/manualEvidenceTransport";
import { ReferenceOnly } from "../evidence-documents/ReferenceOnly";
import { CalendarDate, CheckTimestamp } from "../WorkspaceOverview";
import { DigestCell } from "./DigestCell";

export default function ManualEvidenceMetadata({ evidence }: { evidence: ManualEvidence }) {
  return (
    <MetadataList label={{ position: "top" }}>
      <MetadataListItem label="Title">{evidence.title}</MetadataListItem>
      <MetadataListItem label="Stored file"><ReferenceOnly /></MetadataListItem>
      <MetadataListItem label="Evidence date"><CalendarDate value={evidence.evidenceOn} /></MetadataListItem>
      <MetadataListItem label="Uploaded"><CheckTimestamp value={evidence.recordedAt} compact /></MetadataListItem>
      <MetadataListItem label="Custodian document reference">
        <Code className="engagements-code"><bdi>{evidence.documentReference}</bdi></Code>
      </MetadataListItem>
      <MetadataListItem label="SHA-256 checksum">
        <DigestCell value={evidence.documentDigest} label="document digest" />
      </MetadataListItem>
      <MetadataListItem label="Control revision">{evidence.controlRevision}</MetadataListItem>
      <MetadataListItem label="Submitted by"><bdi>{evidence.submittedByMemberId}</bdi></MetadataListItem>
      {evidence.acceptance && (
        <MetadataListItem label="Review"><EvidenceAcceptanceText acceptance={evidence.acceptance} /></MetadataListItem>
      )}
    </MetadataList>
  );
}
