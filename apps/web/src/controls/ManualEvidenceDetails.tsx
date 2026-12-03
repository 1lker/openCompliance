import { Code } from "@astryxdesign/core/Code";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { CheckTimestamp } from "../WorkspaceOverview";
import type { ManualEvidence } from "./manualEvidenceTransport";

export default function ManualEvidenceDetails({ evidence }: { evidence: ManualEvidence }) {
  const { controlRevision, evidenceOn, documentReference, documentDigest, submittedByMemberId, recordedAt } = evidence;
  return (
    <VStack gap={1}>
      <Text type="supporting">Control revision {controlRevision}</Text>
      <Text type="supporting">Evidence date <time dateTime={evidenceOn}>{evidenceOn}</time></Text>
      <Text type="supporting">Document reference <Code style={{ overflowWrap: "anywhere" }}>{documentReference}</Code></Text>
      <Code style={{ overflowWrap: "anywhere" }}>{documentDigest}</Code>
      <Text type="supporting">Recorded by <Code>{submittedByMemberId}</Code> on <CheckTimestamp value={recordedAt} /></Text>
    </VStack>
  );
}
