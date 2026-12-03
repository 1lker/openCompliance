import { Code } from "@astryxdesign/core/Code";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { CalendarDate, CheckTimestamp } from "../WorkspaceOverview";
import MemberName from "../identifiers/MemberName";
import TruncatedIdentifier from "../identifiers/TruncatedIdentifier";
import type { ManualEvidence } from "./manualEvidenceTransport";

export default function ManualEvidenceDetails({ evidence }: { evidence: ManualEvidence }) {
  const { controlRevision, evidenceOn, documentReference, documentDigest, submittedByMemberId, recordedAt } = evidence;
  return (
    <VStack gap={1}>
      <Text type="supporting">Control revision {controlRevision}</Text>
      <Text type="supporting">Evidence date <CalendarDate value={evidenceOn} /></Text>
      <Text type="supporting">Document reference <Code style={{ overflowWrap: "anywhere" }}>{documentReference}</Code></Text>
      <TruncatedIdentifier value={documentDigest} copyLabel="Copy document checksum" />
      <Text type="supporting">Recorded by <MemberName memberId={submittedByMemberId} /> on <CheckTimestamp value={recordedAt} compact /></Text>
    </VStack>
  );
}
