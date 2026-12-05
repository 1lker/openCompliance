import { Code } from "@astryxdesign/core/Code";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { EvidenceAcceptanceText, EvidenceFile } from "../controls/ManualEvidenceDetails";
import type { ManualEvidence } from "../controls/manualEvidenceTransport";
import { CalendarDate, CheckTimestamp } from "../WorkspaceOverview";
import { MemberPerson } from "../people/useMemberPeople";
import { Identifier } from "../ui/Identifier";

/** Selected manual evidence in an engagement. Only an operator downloads its stored file from the document library. */
export default function ManualEvidenceMetadata({ evidence, canDownload }: { evidence: ManualEvidence; canDownload: boolean }) {
  return (
    <MetadataList label={{ position: "top" }}>
      <MetadataListItem label="Title">{evidence.title}</MetadataListItem>
      <MetadataListItem label="Stored file"><EvidenceFile file={evidence.document} canDownload={canDownload} /></MetadataListItem>
      <MetadataListItem label="Evidence date"><CalendarDate value={evidence.evidenceOn} /></MetadataListItem>
      <MetadataListItem label="Uploaded"><CheckTimestamp value={evidence.recordedAt} /></MetadataListItem>
      <MetadataListItem label="Custodian document reference">
        <Code className="engagements-code"><bdi>{evidence.documentReference}</bdi></Code>
      </MetadataListItem>
      <MetadataListItem label="Fingerprint">
        <Identifier value={evidence.documentDigest} label="document fingerprint" />
      </MetadataListItem>
      <MetadataListItem label="Control revision">{evidence.controlRevision}</MetadataListItem>
      <MetadataListItem label="Submitted by"><MemberPerson person={evidence.submittedBy} /></MetadataListItem>
      {evidence.acceptance && (
        <MetadataListItem label="Review"><EvidenceAcceptanceText acceptance={evidence.acceptance} /></MetadataListItem>
      )}
    </MetadataList>
  );
}
